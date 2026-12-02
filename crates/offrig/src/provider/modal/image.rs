//! Layer-0 **Base Snapshot** validation and Modal `ImageGetOrCreate` rendering (`ADR-0010`,
//! `ADR-0018`).
//!
//! Honors two live-verified Modal image-builder requirements (Phase 1 Gate 3):
//! 1. Preserve trailing `\` line continuations inside `dockerfile_commands` (Modal joins
//!    commands with `\n` and parses them with a PEG grammar).
//! 2. Set `Image.platform` ONLY on root `base_images = []` layers, omitting it (`""`) on
//!    derived `base_images = [{ docker_tag: "base", image_id }]` layers.
//!
//! Also accounts for Modal ignoring `USER` directives during builds and at Sandbox runtime:
//! every Layer-0 image writes `/usr/local/lib/offrig/runtime-user` (`uid:gid:uname:home`)
//! and runs `mise`/`setup` via explicit privilege drop (`setpriv`/`chroot`/`runuser`/`su`).

use std::collections::VecDeque;
use std::fs;

use crate::config::{DockerMode, ModalRuntime};
use crate::provider::base_image::{
    DAYTONA_RUNTIME_USER_FILE, DOCKER_APT_GPG_FINGERPRINT, base64_encode,
    detect_local_build_context_inputs, shell_single_quote,
};
use crate::provider::modal::catalog::modal_platform_str;
use crate::provider::modal::proto::{BaseImage, Image};
use crate::provider::{BaseSnapshotBuild, BaseSnapshotSpec, ProviderError};

/// Curated Ubuntu 24.04 runtime user identity persisted in `/usr/local/lib/offrig/runtime-user`.
pub const CURATED_RUNTIME_USER: &str = "1000:1000:ubuntu:/home/ubuntu";
/// Default runtime user identity for `CustomImage` on Modal (UID 0 since Modal ignores `USER`
/// during build probes and `offrig` does not duplicate Docker registry credential helpers).
pub const CUSTOM_IMAGE_DEFAULT_RUNTIME_USER: &str = "0:0:root:/root";

/// Dockerfile instructions rejected by Modal's image builder (`docs/research/modal.md §1.5`).
const MODAL_UNSUPPORTED_DIRECTIVES: &[&str] = &[
    "EXPOSE",
    "HEALTHCHECK",
    "LABEL",
    "ONBUILD",
    "STOPSIGNAL",
    "VOLUME",
];

/// Plan describing the 1- or 2-step Modal `ImageGetOrCreate` sequence for a [`BaseSnapshotSpec`].
#[derive(Debug, Clone, PartialEq)]
pub enum ModalBaseBuildPlan {
    /// Single root `ImageGetOrCreate` (`base_images = []`, `platform = "linux/amd64|arm64"`).
    Single { image: Image },
    /// Two-step derived build: ensure cached curated parent first (`base_env_hash`), then
    /// build a derived layer referencing `base_images = [{ docker_tag: "base", image_id }]`
    /// with `platform = ""` omitted (Phase 1 Gate 3 requirement).
    CuratedDerived {
        base_env_hash: String,
        base_image: Image,
        derived_commands: Vec<String>,
    },
}

/// Validate `spec` upfront against Modal's runtime capabilities and image-builder rules
/// BEFORE making any cache or build RPC (`#39` invariant).
pub fn validate_modal_base_spec(
    spec: &BaseSnapshotSpec,
    runtime: ModalRuntime,
) -> Result<(), ProviderError> {
    let docker_mode = match &spec.build {
        BaseSnapshotBuild::CuratedDefault { .. } => DockerMode::Off,
        BaseSnapshotBuild::CuratedDerived { docker_mode, .. }
        | BaseSnapshotBuild::CustomImage { docker_mode, .. }
        | BaseSnapshotBuild::CustomDockerfile { docker_mode, .. } => *docker_mode,
    };
    validate_modal_docker_mode(docker_mode, runtime)?;

    if let BaseSnapshotBuild::CustomDockerfile {
        worktree_root,
        dockerfile_rel_path,
        ..
    } = &spec.build
    {
        let full_path = worktree_root.join(dockerfile_rel_path);
        let raw_df = fs::read_to_string(&full_path).map_err(|err| {
            ProviderError::ImageBuild(format!(
                "failed reading custom Dockerfile `{}`: {err}",
                full_path.display()
            ))
        })?;
        validate_modal_custom_dockerfile(&raw_df, dockerfile_rel_path)?;
    }

    Ok(())
}

/// Validate `docker_mode` against the Modal Rig's `runtime` (`gvisor` vs `vm`).
pub fn validate_modal_docker_mode(
    docker_mode: DockerMode,
    runtime: ModalRuntime,
) -> Result<(), ProviderError> {
    match docker_mode {
        DockerMode::Off => Ok(()),
        DockerMode::Host => Err(ProviderError::Unsupported {
            provider: "modal",
            operation:
                "`run.docker = \"host\"` (hosted Modal Sandboxes have no host Docker socket)".into(),
        }),
        DockerMode::Dind => {
            if runtime != ModalRuntime::Vm {
                return Err(ProviderError::Other(
                    "`run.docker = \"dind\"` requires `runtime = \"vm\"` on Modal Rigs \
                     (Modal's default `gvisor` runtime cannot run `dockerd`); set \
                     `runtime = \"vm\"` under `[rigs.<name>]` in `~/.config/offrig/config.toml` \
                     (CPU-only, no `gpu`)"
                        .to_string(),
                ));
            }
            Ok(())
        }
    }
}

/// Statically validate a user `CustomDockerfile` for Modal image-builder compatibility:
/// - Rejects local build-context `COPY`/`ADD` and `RUN --mount=type=bind` without `from=`.
/// - Rejects Modal-unsupported directives (`EXPOSE`, `HEALTHCHECK`, `LABEL`, `ONBUILD`,
///   `STOPSIGNAL`, `VOLUME`).
/// - Rejects Dockerfile-level `${VAR:-default}` / `${VAR:+alt}` parameter expansions outside
///   `RUN` shell bodies (unsupported by Modal's Dockerfile parser).
/// - Requires at least one `FROM` instruction.
pub fn validate_modal_custom_dockerfile(
    dockerfile_text: &str,
    dockerfile_rel_path: &str,
) -> Result<(), ProviderError> {
    if let Err(offending) = detect_local_build_context_inputs(dockerfile_text) {
        let preview = offending
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ProviderError::ImageBuild(format!(
            "ModalProvider cannot build `env.dockerfile` (`{dockerfile_rel_path}`) because it \
             references local build-context inputs ({preview}); publish the image to an OCI \
             registry and set `[env] image = \"...\"`, inline files via `RUN`, or run on a \
             `local`/`ssh` Rig"
        )));
    }

    let mut has_from = false;
    let mut unsupported: Vec<String> = Vec::new();
    let mut pending_heredocs: VecDeque<String> = VecDeque::new();
    let mut logical = String::new();

    for raw in dockerfile_text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(marker) = pending_heredocs.front() {
            if line.trim() == marker.as_str() {
                pending_heredocs.pop_front();
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if logical.is_empty() && trimmed.is_empty() {
            continue;
        }
        if let Some(before) = line.strip_suffix('\\') {
            logical.push_str(before);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let stmt = std::mem::take(&mut logical);
        check_dockerfile_statement(
            &stmt,
            &mut has_from,
            &mut pending_heredocs,
            &mut unsupported,
        );
    }
    if !logical.is_empty() {
        check_dockerfile_statement(
            &logical,
            &mut has_from,
            &mut pending_heredocs,
            &mut unsupported,
        );
    }

    if !has_from {
        return Err(ProviderError::ImageBuild(format!(
            "custom Dockerfile `{dockerfile_rel_path}` contains no `FROM` instruction"
        )));
    }
    if !unsupported.is_empty() {
        let preview = unsupported
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ProviderError::ImageBuild(format!(
            "ModalProvider cannot build `env.dockerfile` (`{dockerfile_rel_path}`) because Modal's \
             image builder does not support: {preview}. Remove those directives or pre-build and \
             reference the image via `[env] image = \"...\"`"
        )));
    }
    Ok(())
}

fn check_dockerfile_statement(
    stmt: &str,
    has_from: &mut bool,
    pending_heredocs: &mut VecDeque<String>,
    unsupported: &mut Vec<String>,
) {
    let trimmed = stmt.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let Some(instr) = parts.next() else {
        return;
    };
    let rest = parts.next().unwrap_or("").trim();
    let upper = instr.to_ascii_uppercase();

    if upper == "FROM" {
        *has_from = true;
    }
    if MODAL_UNSUPPORTED_DIRECTIVES.contains(&upper.as_str()) {
        unsupported.push(upper.clone());
    }
    // Modal's Dockerfile PEG parser does not support `${VAR:-default}` / `${VAR:+alt}`
    // parameter expansions in Dockerfile instructions outside `RUN` shell bodies.
    if upper != "RUN" && has_dockerfile_param_modifier(rest) {
        unsupported.push(format!("{upper} (`${{VAR:-...}}` interpolation)"));
    }
    if matches!(upper.as_str(), "RUN" | "COPY" | "ADD") {
        collect_heredoc_markers(rest, pending_heredocs);
    }
}

fn has_dockerfile_param_modifier(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'$'
            && bytes[i + 1] == b'{'
            && let Some(close_rel) = text[i + 2..].find('}')
        {
            let inner = &text[i + 2..i + 2 + close_rel];
            if inner.contains(":-") || inner.contains(":+") || inner.contains(":?") {
                return true;
            }
            i += 2 + close_rel + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn collect_heredoc_markers(text: &str, out: &mut VecDeque<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                i += 3;
                continue;
            }
            let mut j = i + 2;
            if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let quote = if j < bytes.len() && matches!(bytes[j], b'\'' | b'"') {
                let q = bytes[j];
                j += 1;
                Some(q)
            } else {
                None
            };
            let start = j;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        break;
                    }
                } else if b.is_ascii_whitespace() || matches!(b, b';' | b')' | b'&' | b'|') {
                    break;
                }
                j += 1;
            }
            if j > start {
                let marker = &text[start..j];
                if marker
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    out.push_back(marker.to_string());
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

/// Extract the final stage's last declared `USER` instruction from a Dockerfile (if any).
pub fn extract_final_stage_user(dockerfile_text: &str) -> Option<String> {
    let mut current_user: Option<String> = None;
    let mut pending_heredocs: VecDeque<String> = VecDeque::new();
    let mut logical = String::new();

    for raw in dockerfile_text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(marker) = pending_heredocs.front() {
            if line.trim() == marker.as_str() {
                pending_heredocs.pop_front();
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if logical.is_empty() && trimmed.is_empty() {
            continue;
        }
        if let Some(before) = line.strip_suffix('\\') {
            logical.push_str(before);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let stmt = std::mem::take(&mut logical);
        let mut parts = stmt.trim().splitn(2, char::is_whitespace);
        if let Some(instr) = parts.next() {
            let rest = parts.next().unwrap_or("").trim();
            if instr.eq_ignore_ascii_case("FROM") {
                // New stage resets USER to default until a subsequent USER appears.
                current_user = None;
            } else if instr.eq_ignore_ascii_case("USER") && !rest.is_empty() {
                current_user = Some(rest.to_string());
            } else if instr.eq_ignore_ascii_case("RUN")
                || instr.eq_ignore_ascii_case("COPY")
                || instr.eq_ignore_ascii_case("ADD")
            {
                collect_heredoc_markers(rest, &mut pending_heredocs);
            }
        }
    }
    current_user
}

/// Split Dockerfile text into `dockerfile_commands` entries for Modal's `Image` message,
/// **preserving trailing `\` line continuations and heredoc bodies** (live Phase 1 Gate 3
/// requirement) while stripping top-level blank/comment lines and `USER` directives.
pub fn split_dockerfile_commands_for_modal(dockerfile_text: &str) -> Vec<String> {
    let mut cmds = Vec::new();
    let mut current = String::new();
    let mut pending_heredocs: VecDeque<String> = VecDeque::new();

    for raw in dockerfile_text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(delim) = pending_heredocs.front() {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(line);
            if line.trim() == delim {
                pending_heredocs.pop_front();
                if pending_heredocs.is_empty() {
                    let finished = std::mem::take(&mut current);
                    let first_word = finished.split_whitespace().next().unwrap_or("");
                    if !first_word.eq_ignore_ascii_case("USER") {
                        cmds.push(finished);
                    }
                }
            }
            continue;
        }

        let trimmed = line.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if !current.is_empty() && trimmed.starts_with('#') {
            continue;
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(line);
        if !trimmed.ends_with('\\') {
            collect_heredoc_markers(&current, &mut pending_heredocs);
            if pending_heredocs.is_empty() {
                let finished = std::mem::take(&mut current);
                let first_word = finished.split_whitespace().next().unwrap_or("");
                if !first_word.eq_ignore_ascii_case("USER") {
                    cmds.push(finished);
                }
            }
        }
    }
    if !current.trim().is_empty() {
        let first_word = current.split_whitespace().next().unwrap_or("");
        if !first_word.eq_ignore_ascii_case("USER") {
            cmds.push(current);
        }
    }
    cmds
}

/// Render a POSIX `sh` privilege-drop snippet reading `/usr/local/lib/offrig/runtime-user`
/// (`uid:gid:uname:home`) and failing closed via `setpriv` → `chroot --userspec` → `runuser` → `su`.
pub fn render_modal_privilege_drop_snippet(
    direct_cmd: &str,
    sh_c_arg: &str,
    use_exec: bool,
) -> String {
    let exec_prefix = if use_exec { "exec " } else { "" };
    format!(
        "if [ \"$(id -u)\" -eq 0 ] && [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then \
           IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
           if [ -n \"$_uid\" ] && [ \"$_uid\" != \"0\" ]; then \
             if command -v setpriv >/dev/null 2>&1; then \
               if [ -n \"$_uname\" ]; then \
                 HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}setpriv --reuid=\"$_uid\" --regid=\"$_gid\" --init-groups {direct_cmd}; \
               else \
                 HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}setpriv --reuid=\"$_uid\" --regid=\"$_gid\" --clear-groups {direct_cmd}; \
               fi; \
             elif command -v chroot >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}chroot --userspec=\"$_uid:$_gid\" / {direct_cmd}; \
             elif [ -n \"$_uname\" ] && command -v runuser >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}runuser -u \"$_uname\" -- {direct_cmd}; \
             elif [ -n \"$_uname\" ] && command -v su >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}su -p \"$_uname\" -s /bin/sh -c {sh_c_arg}; \
             else \
               echo 'offrig: cannot drop privileges to non-root runtime user (missing setpriv/chroot/runuser/su)' >&2; exit 1; \
             fi; \
           else \
             {exec_prefix}{direct_cmd}; \
           fi; \
         else \
           {exec_prefix}{direct_cmd}; \
         fi"
    )
}

/// Render a [`BaseSnapshotSpec`] into a [`ModalBaseBuildPlan`].
pub fn build_modal_base_plan(
    spec: &BaseSnapshotSpec,
    runtime: ModalRuntime,
) -> Result<ModalBaseBuildPlan, ProviderError> {
    validate_modal_base_spec(spec, runtime)?;
    let platform = modal_platform_str(spec.arch).to_string();

    match &spec.build {
        BaseSnapshotBuild::CuratedDefault { dockerfile } => {
            let mut cmds = split_dockerfile_commands_for_modal(dockerfile);
            cmds.push(render_write_curated_runtime_user_cmd());
            Ok(ModalBaseBuildPlan::Single {
                image: Image {
                    base_images: Vec::new(),
                    dockerfile_commands: cmds,
                    platform,
                },
            })
        }
        BaseSnapshotBuild::CuratedDerived {
            base_dockerfile,
            base_env_hash,
            docker_mode,
            packages,
            mise_files,
            setup,
        } => {
            let mut base_cmds = split_dockerfile_commands_for_modal(base_dockerfile);
            base_cmds.push(render_write_curated_runtime_user_cmd());
            let base_image = Image {
                base_images: Vec::new(),
                dockerfile_commands: base_cmds,
                platform,
            };

            let mut derived_cmds = vec!["FROM base".to_string()];
            if *docker_mode != DockerMode::Off {
                derived_cmds.push(render_modal_docker_install_cmd(*docker_mode, false));
            }
            if !packages.is_empty() {
                derived_cmds.push(format!(
                    "RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {} && \
                     rm -rf /var/lib/apt/lists/*",
                    packages.join(" ")
                ));
            }
            append_modal_inline_mise_and_setup(&mut derived_cmds, mise_files, setup.as_deref());
            derived_cmds.push("WORKDIR /workspace".to_string());

            Ok(ModalBaseBuildPlan::CuratedDerived {
                base_env_hash: base_env_hash.clone(),
                base_image,
                derived_commands: derived_cmds,
            })
        }
        BaseSnapshotBuild::CustomImage {
            image,
            docker_mode,
            packages,
            mise_files,
            setup,
        } => {
            let mut cmds = vec![format!("FROM {image}")];
            append_modal_custom_wrapper(
                &mut cmds,
                None,
                *docker_mode,
                packages,
                mise_files,
                setup.as_deref(),
            );
            Ok(ModalBaseBuildPlan::Single {
                image: Image {
                    base_images: Vec::new(),
                    dockerfile_commands: cmds,
                    platform,
                },
            })
        }
        BaseSnapshotBuild::CustomDockerfile {
            worktree_root,
            dockerfile_rel_path,
            docker_mode,
            packages,
            mise_files,
            setup,
            ..
        } => {
            let full_path = worktree_root.join(dockerfile_rel_path);
            let raw_df = fs::read_to_string(&full_path).map_err(|err| {
                ProviderError::ImageBuild(format!(
                    "failed reading custom Dockerfile `{}`: {err}",
                    full_path.display()
                ))
            })?;
            let declared_user = extract_final_stage_user(&raw_df);
            let mut cmds = split_dockerfile_commands_for_modal(&raw_df);
            append_modal_custom_wrapper(
                &mut cmds,
                declared_user.as_deref(),
                *docker_mode,
                packages,
                mise_files,
                setup.as_deref(),
            );
            Ok(ModalBaseBuildPlan::Single {
                image: Image {
                    base_images: Vec::new(),
                    dockerfile_commands: cmds,
                    platform,
                },
            })
        }
    }
}

/// Construct a derived Modal [`Image`] message referencing `parent_image_id` as `FROM base`,
/// omitting `platform` (`""`) per Modal's derived-layer rule (Phase 1 Gate 3).
pub fn derived_modal_image(parent_image_id: &str, commands: Vec<String>) -> Image {
    Image {
        base_images: vec![BaseImage {
            image_id: parent_image_id.to_string(),
            docker_tag: "base".to_string(),
        }],
        dockerfile_commands: commands,
        platform: String::new(),
    }
}

fn render_write_curated_runtime_user_cmd() -> String {
    format!(
        "RUN set -eu; mkdir -p /usr/local/lib/offrig; \
         printf '%s\\n' '{CURATED_RUNTIME_USER}' > {DAYTONA_RUNTIME_USER_FILE}; \
         chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
         chmod 0755 /usr/local/lib/offrig; chmod 0644 {DAYTONA_RUNTIME_USER_FILE}; \
         chown -R 1000:1000 /workspace /var/lib/offrig /var/cache/offrig"
    )
}

fn render_modal_docker_install_cmd(docker_mode: DockerMode, custom_image: bool) -> String {
    let (pkgs, present_check, missing_msg) = match docker_mode {
        DockerMode::Off => return String::new(),
        DockerMode::Host => (
            "docker-ce-cli docker-compose-plugin docker-buildx-plugin",
            "command -v docker >/dev/null 2>&1",
            "offrig: run.docker = \"host\" requires the Docker CLI (`docker`) in custom images",
        ),
        DockerMode::Dind => (
            "docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin iptables fuse-overlayfs",
            "command -v docker >/dev/null 2>&1 && command -v dockerd >/dev/null 2>&1",
            "offrig: run.docker = \"dind\" requires `docker` and `dockerd` in custom images; pre-install Docker Engine or use a Debian/Ubuntu base image",
        ),
    };
    let guard_prefix = if custom_image {
        format!(
            "if {present_check}; then exit 0; fi; \
             if ! command -v apt-get >/dev/null 2>&1 || [ ! -r /etc/os-release ]; then \
               echo '{missing_msg}' >&2; exit 1; \
             fi; \
             . /etc/os-release; \
             if [ \"${{ID:-}}\" != \"ubuntu\" ] && [ \"${{ID:-}}\" != \"debian\" ]; then \
               echo '{missing_msg}' >&2; exit 1; \
             fi; "
        )
    } else {
        ". /etc/os-release; ".to_string()
    };
    format!(
        "RUN set -eu; {guard_prefix}\
         install -m 0755 -d /etc/apt/keyrings; \
         DEBIAN_FRONTEND=noninteractive apt-get update; \
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg; \
         curl -fsSL \"https://download.docker.com/linux/${{ID}}/gpg\" -o /etc/apt/keyrings/docker.asc; \
         chmod a+r /etc/apt/keyrings/docker.asc; \
         gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep -q '^fpr:.*:{DOCKER_APT_GPG_FINGERPRINT}:$'; \
         arch=\"$(dpkg --print-architecture)\"; \
         printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\\n' \"$arch\" \"$ID\" \"${{VERSION_CODENAME}}\" > /etc/apt/sources.list.d/docker.list; \
         DEBIAN_FRONTEND=noninteractive apt-get update; \
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {pkgs}; \
         rm -rf /var/lib/apt/lists/*"
    )
}

fn append_modal_custom_wrapper(
    cmds: &mut Vec<String>,
    declared_user: Option<&str>,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) {
    if docker_mode != DockerMode::Off {
        cmds.push(render_modal_docker_install_cmd(docker_mode, true));
    }
    if !packages.is_empty() {
        let pkg_list = packages.join(" ");
        cmds.push(format!(
            "RUN set -eu; \
             if command -v apt-get >/dev/null 2>&1; then \
               DEBIAN_FRONTEND=noninteractive apt-get update && \
               DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {pkg_list} && \
               rm -rf /var/lib/apt/lists/*; \
             elif command -v apk >/dev/null 2>&1; then \
               apk add --no-cache {pkg_list}; \
             elif command -v dnf >/dev/null 2>&1; then \
               dnf install -y {pkg_list} && dnf clean all; \
             else \
               echo 'offrig: no supported package manager (apt-get/apk/dnf) in custom image' >&2; exit 1; \
             fi"
        ));
    }

    // Resolve declared USER (if present in CustomDockerfile) into `uid:gid:uname:home`,
    // defaulting to `0:0:root:/root` for CustomImage or unspecified USER.
    let user_setup = match declared_user.map(str::trim).filter(|u| !u.is_empty()) {
        None => format!(
            "printf '%s\\n' '{CUSTOM_IMAGE_DEFAULT_RUNTIME_USER}' > {DAYTONA_RUNTIME_USER_FILE}; \
             _uid=0; _gid=0;"
        ),
        Some(raw_user) => {
            let quoted = shell_single_quote(raw_user);
            format!(
                "OFFRIG_USER={quoted}; \
                 case \"$OFFRIG_USER\" in \
                   *:*) \
                     _u=\"${{OFFRIG_USER%%:*}}\"; _g=\"${{OFFRIG_USER#*:}}\"; \
                     case \"$_u\" in ''|*[!0-9]*) _uid=\"$(id -u \"$_u\")\"; _uname=\"$_u\" ;; *) _uid=\"$_u\"; _uname=\"$(awk -F: -v id=\"$_u\" '$3==id{{print $1; exit}}' /etc/passwd 2>/dev/null || true)\" ;; esac; \
                     case \"$_g\" in ''|*[!0-9]*) _gid=\"$(awk -F: -v n=\"$_g\" '$1==n{{print $3; found=1}} END{{if(!found) exit 1}}' /etc/group)\" ;; *) _gid=\"$_g\" ;; esac; \
                     ;; \
                   *) \
                     case \"$OFFRIG_USER\" in \
                       ''|*[!0-9]*) _uid=\"$(id -u \"$OFFRIG_USER\")\"; _gid=\"$(id -g \"$OFFRIG_USER\")\"; _uname=\"$OFFRIG_USER\" ;; \
                       *) _uid=\"$OFFRIG_USER\"; _gid=\"$(awk -F: -v id=\"$OFFRIG_USER\" '$3==id{{print $4; exit}}' /etc/passwd 2>/dev/null || true)\"; _gid=\"${{_gid:-0}}\"; _uname=\"$(awk -F: -v id=\"$OFFRIG_USER\" '$3==id{{print $1; exit}}' /etc/passwd 2>/dev/null || true)\" ;; \
                     esac; \
                     ;; \
                 esac; \
                 _uhome=\"$(awk -F: -v id=\"$_uid\" '$3==id{{print $6; exit}}' /etc/passwd 2>/dev/null || true)\"; \
                 printf '%s:%s:%s:%s\\n' \"$_uid\" \"$_gid\" \"${{_uname:-}}\" \"${{_uhome:-}}\" > {DAYTONA_RUNTIME_USER_FILE};"
            )
        }
    };

    cmds.push(format!(
        "RUN set -eu; \
         mkdir -p /usr/local/lib/offrig /workspace /var/lib/offrig \
           /var/cache/offrig/pnpm-store /var/cache/offrig/pnpm-home \
           /var/cache/offrig/cargo /var/cache/offrig/uv /var/cache/offrig/turbo \
           /var/cache/offrig/mise /var/cache/offrig/mise-cache; \
         {user_setup} \
         chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
         chmod 0755 /usr/local/lib/offrig; chmod 0644 {DAYTONA_RUNTIME_USER_FILE}; \
         chown -R \"${{_uid:-0}}:${{_gid:-0}}\" /workspace /var/lib/offrig /var/cache/offrig"
    ));

    cmds.push(
        "ENV OFFRIG_IN_SANDBOX=1 \
         PNPM_HOME=/var/cache/offrig/pnpm-home \
         CARGO_HOME=/var/cache/offrig/cargo \
         UV_CACHE_DIR=/var/cache/offrig/uv \
         TURBO_CACHE_DIR=/var/cache/offrig/turbo \
         MISE_DATA_DIR=/var/cache/offrig/mise \
         MISE_CACHE_DIR=/var/cache/offrig/mise-cache \
         MISE_TRUSTED_CONFIG_PATHS=/workspace \
         PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH\""
            .to_string(),
    );

    append_modal_inline_mise_and_setup(cmds, mise_files, setup);
    cmds.push("WORKDIR /workspace".to_string());
}

fn append_modal_inline_mise_and_setup(
    cmds: &mut Vec<String>,
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) {
    let exec_as_runtime = |inner: &str| -> String {
        let inner_q = shell_single_quote(inner);
        let direct = format!("/bin/sh -eu -c {inner_q}");
        render_modal_privilege_drop_snippet(&direct, &inner_q, false)
    };

    if !mise_files.is_empty() {
        let mut sorted = mise_files.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let mut script = String::from("set -eu; mkdir -p /tmp/offrig-mise; ");
        let mut trust_cmds = Vec::new();
        for (rel, bytes) in &sorted {
            let dest = format!("/tmp/offrig-mise/{rel}");
            let dest_q = shell_single_quote(&dest);
            let b64 = base64_encode(bytes);
            script.push_str(&format!(
                "mkdir -p \"$(dirname {dest_q})\"; printf '%s' '{b64}' | base64 -d > {dest_q}; "
            ));
            trust_cmds.push(format!("mise trust {dest_q}"));
        }
        let mise_exec = format!(
            "if ! command -v mise >/dev/null 2>&1; then \
               echo 'offrig: mise is not installed in this image' >&2; exit 1; \
             fi; \
             cd /tmp/offrig-mise; {}; mise install --yes && mise reshim",
            trust_cmds.join("; ")
        );
        script.push_str(&exec_as_runtime(&mise_exec));
        script.push_str("; rm -rf /tmp/offrig-mise");
        cmds.push(format!("RUN {script}"));
    }

    if let Some(setup_script) = setup
        && !setup_script.trim().is_empty()
    {
        let b64 = base64_encode(setup_script.as_bytes());
        let run_part = exec_as_runtime("/bin/sh -e /tmp/offrig-setup.sh");
        cmds.push(format!(
            "RUN set -eu; printf '%s' '{b64}' | base64 -d > /tmp/offrig-setup.sh; \
             chmod 0755 /tmp/offrig-setup.sh; {run_part}; rm -f /tmp/offrig-setup.sh"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
    use crate::provider::{ResourceSpec, TargetArch};

    #[test]
    fn split_preserves_backslash_continuations_and_strips_user_directives() {
        let df = "\
# comment
FROM ubuntu:24.04
RUN apt-get update && \\
    apt-get install -y curl
USER ubuntu
WORKDIR /workspace
";
        let cmds = split_dockerfile_commands_for_modal(df);
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0], "FROM ubuntu:24.04");
        assert!(
            cmds[1].contains("&& \\\n    apt-get install -y curl"),
            "cmd={}",
            cmds[1]
        );
        assert_eq!(cmds[2], "WORKDIR /workspace");
    }

    #[test]
    fn curated_derived_plan_omits_platform_on_derived_image() {
        let spec = BaseSnapshotSpec {
            arch: TargetArch::Aarch64,
            env_hash: "abcdef0123456789".into(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
                base_env_hash: "1111111111112222".into(),
                docker_mode: DockerMode::Dind,
                packages: vec!["jq".into()],
                mise_files: vec![("mise.toml".into(), b"[tools]\n".to_vec())],
                setup: Some("echo hi".into()),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        };
        // DinD rejected under gvisor, accepted under vm.
        assert!(build_modal_base_plan(&spec, ModalRuntime::Gvisor).is_err());
        let plan = build_modal_base_plan(&spec, ModalRuntime::Vm).unwrap();
        match plan {
            ModalBaseBuildPlan::CuratedDerived {
                base_image,
                derived_commands,
                ..
            } => {
                assert_eq!(base_image.platform, "linux/arm64");
                assert!(base_image.base_images.is_empty());
                let derived = derived_modal_image("im-parent", derived_commands);
                assert_eq!(derived.platform, "");
                assert_eq!(derived.base_images.len(), 1);
                assert_eq!(derived.base_images[0].docker_tag, "base");
            }
            _ => panic!("expected CuratedDerived"),
        }
    }

    #[test]
    fn custom_dockerfile_validation_catches_unsupported_directives_and_extracts_final_user() {
        let good = "\
FROM alpine:3.20 AS builder
USER nobody
RUN echo built > /out

FROM ubuntu:24.04
COPY --from=builder /out /out
USER 1000:1000
";
        assert!(validate_modal_custom_dockerfile(good, "Dockerfile").is_ok());
        assert_eq!(extract_final_stage_user(good).as_deref(), Some("1000:1000"));

        let bad_expose = "FROM ubuntu:24.04\nEXPOSE 8080\n";
        let err = validate_modal_custom_dockerfile(bad_expose, "Dockerfile").unwrap_err();
        assert!(err.to_string().contains("EXPOSE"));

        let bad_local_copy = "FROM ubuntu:24.04\nCOPY ./src /app\n";
        let err2 = validate_modal_custom_dockerfile(bad_local_copy, "Dockerfile").unwrap_err();
        assert!(err2.to_string().contains("COPY ./src"));

        let bad_interp = "FROM ubuntu:24.04\nENV FOO=${BAR:-baz}\n";
        let err3 = validate_modal_custom_dockerfile(bad_interp, "Dockerfile").unwrap_err();
        assert!(err3.to_string().contains("ENV"));
    }

    #[test]
    fn dockerfile_splitter_preserves_heredoc_bodies() {
        let df = "\
FROM ubuntu:24.04
RUN <<EOF
echo line1
# comment inside heredoc
echo line2
EOF
WORKDIR /workspace
";
        let cmds = split_dockerfile_commands_for_modal(df);
        assert_eq!(cmds.len(), 3, "cmds={cmds:?}");
        assert_eq!(cmds[0], "FROM ubuntu:24.04");
        assert!(cmds[1].starts_with("RUN <<EOF\n"));
        assert!(cmds[1].contains("# comment inside heredoc"));
        assert!(cmds[1].ends_with("\nEOF"));
        assert_eq!(cmds[2], "WORKDIR /workspace");
    }
}
