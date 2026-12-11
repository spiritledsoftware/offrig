use std::collections::{BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use futures_util::Stream;
use tokio::sync::mpsc;

use crate::config::DockerMode;
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ProviderError, ResourceSpec, TargetArch,
};

/// Official Docker APT repository signing key GPG fingerprint (`docs/research/m4a-ssh-rig-and-nested-docker.md`).
pub const DOCKER_APT_GPG_FINGERPRINT: &str = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88";

/// Curated Ubuntu 24.04 glibc Dockerfile embedded directly into the `offrig` binary.
pub const CURATED_UBUNTU_2404_DOCKERFILE: &str =
    include_str!("../../assets/base.ubuntu2404.Dockerfile");

const BASE_HASH_DOMAIN_PREFIX: &[u8] = b"offrig-base-v1\0";
const ENV_V2_DOMAIN_PREFIX: &[u8] = b"offrig-env-v2\0";
const RAW_DOCKERFILE_DOMAIN_PREFIX: &[u8] = b"offrig-raw-df-v1\0";
pub const WRAPPER_SCHEMA_VERSION: &str = "wrapper-v2";

/// Compute the content-addressed Layer-0 **Base Snapshot** `env_hash` for the
/// zero-customization curated Ubuntu 24.04 fast path.
///
/// Includes target architecture and exact Dockerfile bytes, never the `offrigd` version.
pub fn compute_base_env_hash(arch: TargetArch, dockerfile: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BASE_HASH_DOMAIN_PREFIX);
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(dockerfile.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Build the default curated **Base Snapshot** spec for `arch`.
pub fn curated_base_snapshot_spec(arch: TargetArch) -> BaseSnapshotSpec {
    let env_hash = compute_base_env_hash(arch, CURATED_UBUNTU_2404_DOCKERFILE);
    BaseSnapshotSpec {
        arch,
        env_hash,
        build: BaseSnapshotBuild::CuratedDefault {
            dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    }
}

/// Compute the content-addressed Layer-0 `env_hash` (`BLAKE3("offrig-env-v2\0" || ...)`)
/// for customized curated, custom `env.image`, or custom `env.dockerfile` environments.
///
/// Keeps `DockerMode::Off` hashes byte-for-byte identical to M1–M3 (`ADR-0012`).
pub fn compute_env_v2_hash(
    arch: TargetArch,
    source_kind: &str,
    source_digest: &str,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENV_V2_DOMAIN_PREFIX);
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(WRAPPER_SCHEMA_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(source_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(source_digest.as_bytes());
    hasher.update(b"\0");

    let mut sorted_pkgs: Vec<&str> = packages.iter().map(String::as_str).collect();
    sorted_pkgs.sort_unstable();
    sorted_pkgs.dedup();
    hasher.update(b"pkgs\0");
    for pkg in sorted_pkgs {
        hasher.update(pkg.as_bytes());
        hasher.update(b"\0");
    }

    let mut sorted_mise: Vec<(&str, [u8; 32])> = mise_files
        .iter()
        .map(|(p, bytes)| (p.as_str(), *blake3::hash(bytes).as_bytes()))
        .collect();
    sorted_mise.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    hasher.update(b"mise\0");
    for (rel, digest) in sorted_mise {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&digest);
    }

    hasher.update(b"setup\0");
    if let Some(s) = setup {
        hasher.update(s.as_bytes());
    }
    match docker_mode {
        DockerMode::Off => {}
        DockerMode::Host => {
            hasher.update(b"\0docker\0host-v1");
        }
        DockerMode::Dind => {
            hasher.update(b"\0docker\0dind-v1");
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Format the OCI image tag for a Layer-0 **Base Snapshot**.
pub fn base_snapshot_tag(arch: TargetArch, env_hash: &str) -> String {
    let short = &env_hash[..env_hash.len().min(12)];
    format!("offrig/base:{}-{short}", arch.as_str())
}

/// Format the OCI image tag for an intermediate custom `env.dockerfile` build.
pub fn base_intermediate_tag(arch: TargetArch, raw_hash: &str) -> String {
    let short = &raw_hash[..raw_hash.len().min(12)];
    format!("offrig/base-raw:{}-{short}", arch.as_str())
}

/// Format the OCI image tag for a Layer-1 **Deps Snapshot**.
pub fn deps_snapshot_tag(repo_id: &str, arch: TargetArch, lock_hash: &str) -> String {
    let short = &lock_hash[..lock_hash.len().min(12)];
    format!("offrig/deps:{repo_id}-{}-{short}", arch.as_str())
}

/// Format the OCI image tag for a **Saved Snapshot**.
pub fn saved_snapshot_tag(name: &str) -> String {
    format!("offrig/saved:{name}")
}

/// Pack a `Dockerfile` string into an in-memory tar archive for image build.
pub fn build_dockerfile_tar_context(dockerfile: &str) -> Result<Vec<u8>, ProviderError> {
    build_wrapper_tar_context(dockerfile, &[], None)
}

/// Pack a generated wrapper `Dockerfile`, optional detected `mise` config files under
/// `offrig-mise/`, and an optional multiline `offrig-setup.sh` script into an in-memory
/// tar archive for `bollard::Docker::build_image`.
pub fn build_wrapper_tar_context(
    dockerfile: &str,
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> Result<Vec<u8>, ProviderError> {
    let mut builder = tar::Builder::new(Vec::new());
    append_tar_bytes(&mut builder, "Dockerfile", dockerfile.as_bytes(), 0o644)?;
    for (rel_path, bytes) in mise_files {
        let tar_path = format!("offrig-mise/{rel_path}");
        append_tar_bytes(&mut builder, &tar_path, bytes, 0o644)?;
    }
    if let Some(script) = setup
        && !script.trim().is_empty()
    {
        let body = if script.ends_with('\n') {
            script.to_string()
        } else {
            format!("{script}\n")
        };
        append_tar_bytes(&mut builder, "offrig-setup.sh", body.as_bytes(), 0o755)?;
    }
    let mut tar_bytes = builder.into_inner().map_err(|err| {
        ProviderError::ImageBuild(format!("failed finalizing build context: {err}"))
    })?;
    tar_bytes.flush().map_err(|err| {
        ProviderError::ImageBuild(format!("failed flushing build context: {err}"))
    })?;
    Ok(tar_bytes)
}

fn append_tar_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), ProviderError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    builder
        .append_data(&mut header, path, bytes)
        .map_err(|err| ProviderError::ImageBuild(format!("failed packing `{path}`: {err}")))
}

/// Render a thin derived Layer-0 Dockerfile layering optional nested Docker (`ADR-0012`),
/// `packages`, `mise` toolchains, and `setup` `FROM` the cached curated Ubuntu 24.04
/// **Base Snapshot** (`ADR-0010`).
pub fn render_curated_derived_dockerfile(
    parent_tag: &str,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> String {
    let mut out = format!("FROM {parent_tag}\n");
    if docker_mode != DockerMode::Off {
        out.push_str("USER root\n");
        append_docker_install_layer(&mut out, docker_mode, false);
        out.push_str("USER ubuntu\n");
    }
    if !packages.is_empty() {
        out.push_str("USER root\n");
        out.push_str(
            "RUN DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\\n",
        );
        for pkg in packages {
            out.push_str(&format!("    {pkg} \\\n"));
        }
        out.push_str("    && rm -rf /var/lib/apt/lists/*\n");
        out.push_str("USER ubuntu\n");
    }

    append_mise_layer(&mut out, mise_files, Some("ubuntu:ubuntu"));
    append_setup_layer(&mut out, setup, Some("ubuntu:ubuntu"));

    out.push_str("WORKDIR /workspace\n");
    out
}

/// Render the thin Layer-0 wrapper Dockerfile for custom `env.image` or `env.dockerfile`
/// preserving the image's declared `USER` (`ADR-0010`, `ADR-0012`).
pub fn render_custom_wrapper_dockerfile(
    parent_tag: &str,
    declared_user: Option<&str>,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> String {
    let mut out = format!("FROM {parent_tag}\n");
    out.push_str("USER root\n");

    if docker_mode != DockerMode::Off {
        append_docker_install_layer(&mut out, docker_mode, true);
    }

    if !packages.is_empty() {
        let pkg_list = packages.join(" ");
        out.push_str(&format!(
            "RUN set -eu; \\\n\
             if command -v apt-get >/dev/null 2>&1; then \\\n\
               DEBIAN_FRONTEND=noninteractive apt-get update && \\\n\
               DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {pkg_list} && \\\n\
               rm -rf /var/lib/apt/lists/*; \\\n\
             elif command -v apk >/dev/null 2>&1; then \\\n\
               apk add --no-cache {pkg_list}; \\\n\
             elif command -v dnf >/dev/null 2>&1; then \\\n\
               dnf install -y {pkg_list} && dnf clean all; \\\n\
             else \\\n\
               echo 'offrig: no supported package manager (apt-get/apk/dnf) in custom image' >&2; exit 1; \\\n\
             fi\n"
        ));
    }

    let user_trimmed = declared_user.map(str::trim).filter(|u| !u.is_empty());

    // Create `/usr/local/lib/offrig` (0755 root:root) and workspace/state/cache directories,
    // chowning the latter to the resolved uid:gid of `declared_user` (defaulting unmapped
    // numeric UID's GID to 0 per ADR-0010).
    let chown_script = match user_trimmed {
        None => "chown -R 0:0 /workspace /var/lib/offrig /var/cache/offrig".to_string(),
        Some(raw_user) => {
            let quoted = shell_single_quote(raw_user);
            format!(
                "OFFRIG_USER={quoted}; \\\n\
                 case \"$OFFRIG_USER\" in \\\n\
                   *:*) \\\n\
                     u=\"${{OFFRIG_USER%%:*}}\"; g=\"${{OFFRIG_USER#*:}}\"; \\\n\
                     case \"$u\" in ''|*[!0-9]*) uid=\"$(id -u \"$u\")\" ;; *) uid=\"$u\" ;; esac; \\\n\
                     case \"$g\" in ''|*[!0-9]*) gid=\"$(awk -F: -v n=\"$g\" '$1==n{{print $3; found=1}} END{{if(!found) exit 1}}' /etc/group)\" ;; *) gid=\"$g\" ;; esac; \\\n\
                     ;; \\\n\
                   *) \\\n\
                     case \"$OFFRIG_USER\" in \\\n\
                       ''|*[!0-9]*) uid=\"$(id -u \"$OFFRIG_USER\")\"; gid=\"$(id -g \"$OFFRIG_USER\")\" ;; \\\n\
                       *) uid=\"$OFFRIG_USER\"; gid=\"$(id -g \"$OFFRIG_USER\" 2>/dev/null || echo 0)\" ;; \\\n\
                     esac; \\\n\
                     ;; \\\n\
                 esac; \\\n\
                 chown -R \"$uid:$gid\" /workspace /var/lib/offrig /var/cache/offrig"
            )
        }
    };

    out.push_str(&format!(
        "RUN set -eu; \\\n\
         mkdir -p /usr/local/lib/offrig; \\\n\
         chown 0:0 /usr/local/lib/offrig; \\\n\
         chmod 0755 /usr/local/lib/offrig; \\\n\
         mkdir -p /workspace /var/lib/offrig /var/cache/offrig/pnpm-store /var/cache/offrig/pnpm-home /var/cache/offrig/cargo /var/cache/offrig/uv /var/cache/offrig/turbo /var/cache/offrig/mise /var/cache/offrig/mise-cache; \\\n\
         {chown_script}\n"
    ));

    out.push_str(
        "ENV OFFRIG_IN_SANDBOX=1 \\\n\
         PNPM_HOME=/var/cache/offrig/pnpm-home \\\n\
         CARGO_HOME=/var/cache/offrig/cargo \\\n\
         UV_CACHE_DIR=/var/cache/offrig/uv \\\n\
         TURBO_CACHE_DIR=/var/cache/offrig/turbo \\\n\
         MISE_DATA_DIR=/var/cache/offrig/mise \\\n\
         MISE_CACHE_DIR=/var/cache/offrig/mise-cache \\\n\
         MISE_TRUSTED_CONFIG_PATHS=/workspace \\\n\
         PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH\"\n",
    );

    if let Some(u) = user_trimmed {
        out.push_str(&format!("USER {u}\n"));
    }

    append_mise_layer(&mut out, mise_files, user_trimmed);
    append_setup_layer(&mut out, setup, user_trimmed);

    out.push_str("WORKDIR /workspace\n");
    out
}

fn append_docker_install_layer(out: &mut String, docker_mode: DockerMode, custom_image: bool) {
    let (pkgs, present_check, missing_msg) = match docker_mode {
        DockerMode::Off => return,
        DockerMode::Host => (
            "docker-ce-cli docker-compose-plugin docker-buildx-plugin",
            "command -v docker >/dev/null 2>&1",
            "offrig: run.docker = \"host\" requires the Docker CLI (`docker`) in custom images; \
             pre-install `docker` or use a Debian/Ubuntu base image",
        ),
        DockerMode::Dind => (
            "docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin iptables fuse-overlayfs",
            "command -v docker >/dev/null 2>&1 && command -v dockerd >/dev/null 2>&1",
            "offrig: run.docker = \"dind\" requires `docker` and `dockerd` in custom images; \
             pre-install Docker Engine or use a Debian/Ubuntu base image",
        ),
    };

    let guard_prefix = if custom_image {
        format!(
            "if {present_check}; then exit 0; fi; \\\n\
             if ! command -v apt-get >/dev/null 2>&1 || [ ! -r /etc/os-release ]; then \\\n\
               echo '{missing_msg}' >&2; exit 1; \\\n\
             fi; \\\n\
             . /etc/os-release; \\\n\
             if [ \"${{ID:-}}\" != \"ubuntu\" ] && [ \"${{ID:-}}\" != \"debian\" ]; then \\\n\
               echo '{missing_msg}' >&2; exit 1; \\\n\
             fi; \\\n"
        )
    } else {
        ". /etc/os-release; \\\n".to_string()
    };

    out.push_str(&format!(
        "RUN set -eu; \\\n\
         {guard_prefix}\
         install -m 0755 -d /etc/apt/keyrings; \\\n\
         DEBIAN_FRONTEND=noninteractive apt-get update; \\\n\
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg; \\\n\
         curl -fsSL \"https://download.docker.com/linux/${{ID}}/gpg\" -o /etc/apt/keyrings/docker.asc; \\\n\
         chmod a+r /etc/apt/keyrings/docker.asc; \\\n\
         gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep -q '^fpr:.*:{DOCKER_APT_GPG_FINGERPRINT}:$'; \\\n\
         arch=\"$(dpkg --print-architecture)\"; \\\n\
         printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\\n' \"$arch\" \"$ID\" \"${{VERSION_CODENAME}}\" > /etc/apt/sources.list.d/docker.list; \\\n\
         DEBIAN_FRONTEND=noninteractive apt-get update; \\\n\
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {pkgs}; \\\n\
         rm -rf /var/lib/apt/lists/*\n"
    ));
}

fn append_setup_layer(out: &mut String, setup: Option<&str>, chown_user: Option<&str>) {
    let Some(script) = setup else {
        return;
    };
    if script.trim().is_empty() {
        return;
    }
    if let Some(owner) = chown_user {
        out.push_str(&format!(
            "COPY --chown={owner} offrig-setup.sh /tmp/offrig-setup.sh\n"
        ));
    } else {
        out.push_str("COPY offrig-setup.sh /tmp/offrig-setup.sh\n");
    }
    out.push_str("RUN /bin/sh -e /tmp/offrig-setup.sh && rm -f /tmp/offrig-setup.sh\n");
}

/// Default cap on rendered inline `dockerfileContent` sent to Daytona `POST /api/snapshots` (`1 MiB`).
pub const DEFAULT_DAYTONA_MAX_DOCKERFILE_BYTES: usize = 1024 * 1024;
/// Environment variable overriding [`DEFAULT_DAYTONA_MAX_DOCKERFILE_BYTES`].
pub const ENV_DAYTONA_MAX_DOCKERFILE_BYTES: &str = "OFFRIG_DAYTONA_MAX_DOCKERFILE_BYTES";

/// Path inside `CustomImage`/`CustomDockerfile` Daytona **Base Snapshots** storing the
/// image's build-time `uid:gid:uname:home` captured by `offrig_probe` (`ADR-0013`).
pub const DAYTONA_RUNTIME_USER_FILE: &str = "/usr/local/lib/offrig/runtime-user";

/// Pure-Rust RFC 4648 standard base64 encoder (used to inline `mise` files and `setup`
/// scripts safely into Daytona inline Dockerfiles with zero BuildKit heredoc assumptions).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn daytona_max_dockerfile_bytes() -> Result<usize, ProviderError> {
    match std::env::var(ENV_DAYTONA_MAX_DOCKERFILE_BYTES) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<usize>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(ProviderError::InvalidEnv {
                env_var: ENV_DAYTONA_MAX_DOCKERFILE_BYTES,
                value: raw,
                reason: "must be a positive integer byte count".to_string(),
            }),
        },
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(DEFAULT_DAYTONA_MAX_DOCKERFILE_BYTES),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProviderError::InvalidEnv {
            env_var: ENV_DAYTONA_MAX_DOCKERFILE_BYTES,
            value: "<non-unicode>".to_string(),
            reason: "value must be valid UTF-8".to_string(),
        }),
    }
}

/// Parse leading Dockerfile parser directives (`# escape=...`, `# syntax=...`),
/// returning `(escape_char, directive_lines_consumed)`.
fn parse_leading_dockerfile_directives(lines: &[&str]) -> (char, usize) {
    let mut escape_char = '\\';
    let mut consumed = 0usize;
    for line in lines {
        let trimmed = line.trim_end_matches('\r').trim();
        if let Some(rest) = trimmed.strip_prefix('#') {
            let body = rest.trim();
            if let Some((k, v)) = body.split_once('=') {
                if k.trim().eq_ignore_ascii_case("escape") {
                    let val = v.trim();
                    if val == "`" {
                        escape_char = '`';
                    } else if val == "\\" {
                        escape_char = '\\';
                    }
                    consumed += 1;
                    continue;
                } else if k.trim().eq_ignore_ascii_case("syntax") {
                    consumed += 1;
                    continue;
                }
            }
        }
        break;
    }
    (escape_char, consumed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeredocMarker {
    delimiter: String,
    strip_tabs: bool,
}

impl HeredocMarker {
    fn is_closing_line(&self, line_no_cr: &str) -> bool {
        let candidate = if self.strip_tabs {
            line_no_cr.trim_start_matches('\t')
        } else {
            line_no_cr
        };
        candidate == self.delimiter
    }
}

struct LogicalDockerfileLine {
    /// 0-based index in `dockerfile_text.lines()` of the final physical line of this
    /// logical instruction.
    end_line_idx: usize,
    /// Joined logical instruction text with line continuations resolved.
    text: String,
}

impl LogicalDockerfileLine {
    fn split_instruction(&self) -> Option<(&str, &str)> {
        split_dockerfile_instruction(&self.text)
    }
}

fn split_dockerfile_instruction(logical: &str) -> Option<(&str, &str)> {
    let trimmed = logical.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let instr = parts.next()?;
    if instr.is_empty() {
        return None;
    }
    let rest = parts.next().unwrap_or("").trim();
    Some((instr, rest))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyAddKind {
    Copy,
    Add,
}

impl CopyAddKind {
    fn from_instruction(instr: &str) -> Option<Self> {
        if instr.eq_ignore_ascii_case("COPY") {
            Some(Self::Copy)
        } else if instr.eq_ignore_ascii_case("ADD") {
            Some(Self::Add)
        } else {
            None
        }
    }
}

fn strip_leading_options<'a>(mut remaining: &'a str, mut on_opt: impl FnMut(&'a str)) -> &'a str {
    while remaining.starts_with("--") {
        let (opt, tail) = match remaining.split_once(char::is_whitespace) {
            Some((o, t)) => (o, t.trim_start()),
            None => (remaining, ""),
        };
        on_opt(opt);
        remaining = tail;
    }
    remaining
}

fn is_valid_heredoc_delimiter(delim: &str) -> bool {
    !delim.is_empty()
        && delim
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn parse_heredoc_source(src: &str) -> Option<HeredocMarker> {
    let after_hd = src.strip_prefix("<<")?;
    if after_hd.starts_with('<') {
        return None;
    }
    let (strip_tabs, rest) = match after_hd.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, after_hd),
    };
    let delimiter = if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner
    } else if let Some(inner) = rest.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else if let Some(inner) = rest.strip_prefix('\\') {
        inner
    } else {
        rest
    };
    if !is_valid_heredoc_delimiter(delimiter) {
        return None;
    }
    Some(HeredocMarker {
        delimiter: delimiter.to_string(),
        strip_tabs,
    })
}

fn extract_heredoc_markers(text: &str, out: &mut VecDeque<HeredocMarker>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut arith_stack: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];

        if in_single_quote {
            if b == b'\'' {
                in_single_quote = false;
            }
            i += 1;
            continue;
        }

        if in_double_quote {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
            } else {
                if b == b'"' {
                    in_double_quote = false;
                }
                i += 1;
            }
            continue;
        }

        if let Some(inner_parens) = arith_stack.last_mut() {
            if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
                arith_stack.push(0);
                i += 3;
            } else if b == b'(' {
                *inner_parens += 1;
                i += 1;
            } else if b == b')' {
                if *inner_parens > 0 {
                    *inner_parens -= 1;
                    i += 1;
                } else if bytes.get(i + 1) == Some(&b')') {
                    arith_stack.pop();
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }

        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }

        if b == b'\'' {
            in_single_quote = true;
            i += 1;
            continue;
        }

        if b == b'"' {
            in_double_quote = true;
            i += 1;
            continue;
        }

        if b == b'#'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')'
                ))
        {
            break;
        }

        if b == b'$' && bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') {
            arith_stack.push(0);
            i += 3;
            continue;
        }

        if b == b'(' && bytes.get(i + 1) == Some(&b'(') {
            arith_stack.push(0);
            i += 2;
            continue;
        }

        if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            // Consume runs of 3+ `<` completely (`<<<` here-strings, `<<<<...`).
            if bytes.get(i + 2) == Some(&b'<') {
                while i < bytes.len() && bytes[i] == b'<' {
                    i += 1;
                }
                continue;
            }
            let mut j = i + 2;
            let strip_tabs = if bytes.get(j) == Some(&b'-') {
                j += 1;
                true
            } else {
                false
            };
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if matches!(bytes.get(j), Some(b'\'' | b'"')) {
                let q = bytes[j];
                j += 1;
                let start = j;
                while j < bytes.len() && bytes[j] != q {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == q {
                    let marker = &text[start..j];
                    if is_valid_heredoc_delimiter(marker) {
                        out.push_back(HeredocMarker {
                            delimiter: marker.to_string(),
                            strip_tabs,
                        });
                    }
                    i = j + 1;
                } else {
                    // Unterminated quote: do not push a phantom delimiter.
                    i += 2;
                }
            } else {
                if bytes.get(j) == Some(&b'\\') {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() {
                    let ch = bytes[j];
                    if ch.is_ascii_whitespace()
                        || matches!(ch, b';' | b')' | b'&' | b'|' | b'>' | b'<')
                    {
                        break;
                    }
                    j += 1;
                }
                let marker = &text[start..j];
                if is_valid_heredoc_delimiter(marker) {
                    out.push_back(HeredocMarker {
                        delimiter: marker.to_string(),
                        strip_tabs,
                    });
                }
                i = j;
            }
        } else {
            i += 1;
        }
    }
}

fn enqueue_instruction_heredocs(logical: &str, pending_heredocs: &mut VecDeque<HeredocMarker>) {
    let Some((instr, rest)) = split_dockerfile_instruction(logical) else {
        return;
    };
    if rest.is_empty() {
        return;
    }

    if instr.eq_ignore_ascii_case("RUN") {
        let remaining = strip_leading_options(rest, |_| {});
        let is_json_exec =
            remaining.starts_with('[') && serde_json::from_str::<Vec<String>>(remaining).is_ok();
        if !is_json_exec {
            extract_heredoc_markers(remaining, pending_heredocs);
        }
        return;
    }

    if let Some(kind) = CopyAddKind::from_instruction(instr)
        && let ParsedCopyAdd::Parsed { heredocs, .. } = parse_copy_add_sources(kind, rest)
    {
        pending_heredocs.extend(heredocs);
    }
}

/// Scan a Dockerfile into logical instructions, honoring leading `# escape=`/`# syntax=`
/// parser directives, comments inside continuations, and BuildKit `RUN`/`COPY`/`ADD`
/// heredoc bodies (`<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"`, `<<\EOF`, and multiple
/// heredocs per instruction).
fn scan_dockerfile_instructions(dockerfile_text: &str) -> (char, Vec<LogicalDockerfileLine>) {
    let lines: Vec<&str> = dockerfile_text.lines().collect();
    let (escape_char, consumed) = parse_leading_dockerfile_directives(&lines);

    let mut out = Vec::new();
    let mut pending_heredocs: VecDeque<HeredocMarker> = VecDeque::new();
    let mut current = String::new();
    let mut last_content_line_idx: Option<usize> = None;

    for (idx, &raw) in lines.iter().enumerate().skip(consumed) {
        let line_no_cr = raw.trim_end_matches('\r');
        if let Some(marker) = pending_heredocs.front() {
            if marker.is_closing_line(line_no_cr) {
                pending_heredocs.pop_front();
            }
            continue;
        }
        let trimmed = line_no_cr.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        last_content_line_idx = Some(idx);
        if let Some(before_esc) = line_no_cr
            .trim_end_matches([' ', '\t'])
            .strip_suffix(escape_char)
        {
            current.push_str(before_esc);
            current.push(' ');
            continue;
        }
        current.push_str(line_no_cr);
        let logical = std::mem::take(&mut current);
        let end_line_idx = last_content_line_idx.take().unwrap_or(idx);
        enqueue_instruction_heredocs(&logical, &mut pending_heredocs);
        out.push(LogicalDockerfileLine {
            end_line_idx,
            text: logical,
        });
    }
    if !current.is_empty() {
        out.push(LogicalDockerfileLine {
            end_line_idx: last_content_line_idx.unwrap_or_else(|| lines.len().saturating_sub(1)),
            text: current,
        });
    }

    (escape_char, out)
}

fn is_remote_add_source(src: &str) -> bool {
    src.starts_with("http://")
        || src.starts_with("https://")
        || src.starts_with("git://")
        || src.starts_with("git@")
        || src.starts_with("ssh://")
}

enum ParsedCopyAdd {
    Skip,
    InvalidJson,
    MissingDest(String),
    Parsed {
        local_sources: Vec<String>,
        heredocs: Vec<HeredocMarker>,
    },
}

fn parse_copy_add_sources(kind: CopyAddKind, rest: &str) -> ParsedCopyAdd {
    if rest.is_empty() {
        return ParsedCopyAdd::Skip;
    }

    let mut skip_stage = false;
    let remaining = strip_leading_options(rest, |opt| {
        if kind == CopyAddKind::Copy && opt.starts_with("--from=") {
            skip_stage = true;
        }
    });
    if skip_stage {
        return ParsedCopyAdd::Skip;
    }

    if remaining.starts_with('[') {
        let tokens = match serde_json::from_str::<Vec<String>>(remaining) {
            Ok(v) => v,
            Err(_) => return ParsedCopyAdd::InvalidJson,
        };
        if tokens.len() < 2 {
            return ParsedCopyAdd::MissingDest(remaining.to_string());
        }
        let mut local_sources = Vec::new();
        for src in &tokens[..tokens.len() - 1] {
            if kind == CopyAddKind::Add && is_remote_add_source(src) {
                continue;
            }
            local_sources.push(src.clone());
        }
        return ParsedCopyAdd::Parsed {
            local_sources,
            heredocs: Vec::new(),
        };
    }

    let raw_tokens: Vec<&str> = remaining.split_whitespace().collect();
    if raw_tokens.len() < 2 {
        return ParsedCopyAdd::MissingDest(remaining.to_string());
    }

    let mut local_sources = Vec::new();
    let mut heredocs = Vec::new();
    for &raw_src in &raw_tokens[..raw_tokens.len() - 1] {
        if let Some(marker) = parse_heredoc_source(raw_src) {
            heredocs.push(marker);
            continue;
        }
        let unquoted = raw_src.trim_matches('"').trim_matches('\'');
        if kind == CopyAddKind::Add && is_remote_add_source(unquoted) {
            continue;
        }
        local_sources.push(unquoted.to_string());
    }
    ParsedCopyAdd::Parsed {
        local_sources,
        heredocs,
    }
}

/// Detect whether `dockerfile_text` references any local build-context inputs that cannot
/// be satisfied by Daytona's inline `buildInfo.dockerfileContent` API (`ADR-0013`).
///
/// Honors `# escape=<char>` parser directives, comments inside continuations, and
/// `RUN`/`COPY`/`ADD` heredoc blocks. Allows `COPY --from=`, `COPY`/`ADD <<EOF`, and
/// remote `ADD` URLs (`http://`, `https://`, `git://`, `git@`, `ssh://`). Fails closed
/// on local `COPY`/`ADD`, unresolved `$VAR`/`${VAR}`, unparseable JSON arrays, and
/// `RUN --mount=type=bind` lacking `from=`.
pub fn detect_local_build_context_inputs(dockerfile_text: &str) -> Result<(), Vec<String>> {
    let (_, instructions) = scan_dockerfile_instructions(dockerfile_text);
    let mut offending: Vec<String> = Vec::new();

    for inst in &instructions {
        inspect_logical_dockerfile_line(inst, &mut offending);
    }

    if offending.is_empty() {
        Ok(())
    } else {
        Err(offending)
    }
}

fn inspect_logical_dockerfile_line(inst: &LogicalDockerfileLine, offending: &mut Vec<String>) {
    let Some((instr, rest)) = inst.split_instruction() else {
        return;
    };

    if instr.eq_ignore_ascii_case("RUN") {
        // Check leading `--mount=...` options for host build-context bind mounts.
        strip_leading_options(rest, |opt| {
            if let Some(mount_val) = opt.strip_prefix("--mount=") {
                let fields: Vec<&str> = mount_val.split(',').collect();
                let is_bind = fields
                    .iter()
                    .any(|f| f.trim().eq_ignore_ascii_case("type=bind"))
                    || !fields
                        .iter()
                        .any(|f| f.trim().to_ascii_lowercase().starts_with("type="));
                let has_from = fields
                    .iter()
                    .any(|f| f.trim().to_ascii_lowercase().starts_with("from="));
                if is_bind && !has_from {
                    offending.push(format!("RUN {opt}"));
                }
            }
        });
        return;
    }

    let Some(kind) = CopyAddKind::from_instruction(instr) else {
        return;
    };

    match parse_copy_add_sources(kind, rest) {
        ParsedCopyAdd::Skip => {}
        ParsedCopyAdd::InvalidJson => {
            offending.push(format!("{instr} (unparseable JSON array form)"));
        }
        ParsedCopyAdd::MissingDest(remaining) => {
            offending.push(format!("{instr} {remaining}"));
        }
        ParsedCopyAdd::Parsed { local_sources, .. } => {
            for src in local_sources {
                offending.push(format!("{instr} {src}"));
            }
        }
    }
}

/// Render a POSIX `sh` snippet that drops privileges from `root` to the runtime user
/// persisted in [`DAYTONA_RUNTIME_USER_FILE`] (`uid:gid:username:home`) via `setpriv`,
/// `chroot --userspec`, or `su`.
///
/// Used both during Daytona inline Dockerfile `mise`/`setup` execution (`use_exec = false`)
/// and when launching `offrigd worker` over SSH (`use_exec = true`).
pub(crate) fn render_runtime_user_drop_snippet(
    direct_cmd: &str,
    su_sh_c_arg: &str,
    use_exec: bool,
) -> String {
    let exec_prefix = if use_exec { "exec " } else { "" };
    format!(
        "if [ \"$(id -u)\" -eq 0 ] && [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then \
           IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
           if [ -n \"$_uid\" ] && [ \"$_uid\" != \"0\" ]; then \
             if command -v setpriv >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}setpriv --reuid=\"$_uid\" --regid=\"$_gid\" --init-groups {direct_cmd}; \
             elif command -v chroot >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" {exec_prefix}chroot --userspec=\"$_uid:$_gid\" / {direct_cmd}; \
             elif [ -n \"$_uname\" ] && command -v su >/dev/null 2>&1; then \
               {exec_prefix}su -p \"$_uname\" -s /bin/sh -c {su_sh_c_arg}; \
             else \
               echo 'offrig: cannot drop privileges to non-root runtime user (missing setpriv/chroot/su)' >&2; exit 1; \
             fi; \
           else \
             {exec_prefix}{direct_cmd}; \
           fi; \
         else \
           {exec_prefix}{direct_cmd}; \
         fi"
    )
}

fn append_daytona_inline_mise_and_setup(
    out: &mut String,
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
    drop_to_runtime_user: bool,
) {
    let exec_as_runtime = |inner: &str| -> String {
        if !drop_to_runtime_user {
            return inner.to_string();
        }
        let inner_q = shell_single_quote(inner);
        let direct = format!("/bin/sh -eu -c {inner_q}");
        render_runtime_user_drop_snippet(&direct, &inner_q, false)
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
        out.push_str(&format!("RUN {script}\n"));
    }

    if let Some(setup_script) = setup
        && !setup_script.trim().is_empty()
    {
        let b64 = base64_encode(setup_script.as_bytes());
        let run_part = exec_as_runtime("/bin/sh -e /tmp/offrig-setup.sh");
        out.push_str(&format!(
            "RUN set -eu; printf '%s' '{b64}' | base64 -d > /tmp/offrig-setup.sh; \
             chmod 0755 /tmp/offrig-setup.sh; {run_part}; rm -f /tmp/offrig-setup.sh\n"
        ));
    }
}

fn append_daytona_custom_probe_wrapper(
    out: &mut String,
    from_stage_or_image: &str,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
    escape_is_backtick: bool,
) -> Result<(), ProviderError> {
    if docker_mode == DockerMode::Host {
        return Err(ProviderError::Other(
            "`run.docker = \"host\"` is not supported on DaytonaProvider".to_string(),
        ));
    }
    // Emit Stage 1 (`offrig_probe`) capturing the base image's declared `USER` without
    // requiring laptop-to-registry HTTP inspect (`ADR-0013`).
    out.push_str(&format!(
        "\nFROM {from_stage_or_image} AS offrig_probe\n\
         RUN mkdir -p /tmp && uid=\"$(id -u 2>/dev/null || awk '/^Uid:/{{print $2}}' /proc/self/status)\"; \
         gid=\"$(id -g 2>/dev/null || awk '/^Gid:/{{print $2}}' /proc/self/status)\"; \
         uname=\"$(id -un 2>/dev/null || true)\"; \
         uhome=\"${{HOME:-}}\"; \
         printf '%s:%s:%s:%s\\n' \"$uid\" \"$gid\" \"$uname\" \"$uhome\" > /tmp/.offrig-runtime-user\n"
    ));

    out.push_str(&format!(
        "\nFROM {from_stage_or_image}\n\
         USER root\n"
    ));

    if docker_mode != DockerMode::Off {
        let mut docker_layer = String::new();
        append_docker_install_layer(&mut docker_layer, docker_mode, true);
        if escape_is_backtick {
            docker_layer = docker_layer.replace(" \\\n", " `\n");
        }
        out.push_str(&docker_layer);
    }

    if !packages.is_empty() {
        let pkg_list = packages.join(" ");
        out.push_str(&format!(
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
             fi\n"
        ));
    }

    out.push_str(&format!(
        "COPY --from=offrig_probe /tmp/.offrig-runtime-user {DAYTONA_RUNTIME_USER_FILE}\n"
    ));
    out.push_str(&format!(
        "RUN set -eu; \
         mkdir -p /usr/local/lib/offrig; \
         chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
         chmod 0755 /usr/local/lib/offrig; \
         chmod 0644 {DAYTONA_RUNTIME_USER_FILE}; \
         IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
         mkdir -p /workspace /var/lib/offrig /var/cache/offrig/pnpm-store /var/cache/offrig/pnpm-home /var/cache/offrig/cargo /var/cache/offrig/uv /var/cache/offrig/turbo /var/cache/offrig/mise /var/cache/offrig/mise-cache; \
         chown -R \"${{_uid:-0}}:${{_gid:-0}}\" /workspace /var/lib/offrig /var/cache/offrig\n"
    ));
    out.push_str(
        "ENV OFFRIG_IN_SANDBOX=1 \
         PNPM_HOME=/var/cache/offrig/pnpm-home \
         CARGO_HOME=/var/cache/offrig/cargo \
         UV_CACHE_DIR=/var/cache/offrig/uv \
         TURBO_CACHE_DIR=/var/cache/offrig/turbo \
         MISE_DATA_DIR=/var/cache/offrig/mise \
         MISE_CACHE_DIR=/var/cache/offrig/mise-cache \
         MISE_TRUSTED_CONFIG_PATHS=/workspace \
         PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH\"\n",
    );

    append_daytona_inline_mise_and_setup(out, mise_files, setup, true);
    out.push_str("WORKDIR /workspace\n");
    Ok(())
}

fn ensure_final_from_has_stage(
    dockerfile_text: &str,
) -> Result<(String, String, bool), ProviderError> {
    let lines: Vec<&str> = dockerfile_text.lines().collect();
    let (escape_char, instructions) = scan_dockerfile_instructions(dockerfile_text);
    let escape_is_backtick = escape_char == '`';

    let mut used_stages: BTreeSet<String> = BTreeSet::new();
    let mut last_from_idx: Option<usize> = None;
    let mut last_from_alias: Option<String> = None;

    for inst in &instructions {
        let Some((instr, rest)) = inst.split_instruction() else {
            continue;
        };
        if instr.eq_ignore_ascii_case("FROM") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut alias = None;
            for w in tokens.windows(2) {
                if w[0].eq_ignore_ascii_case("AS") {
                    alias = Some(w[1].to_string());
                    used_stages.insert(w[1].to_ascii_lowercase());
                }
            }
            last_from_idx = Some(inst.end_line_idx);
            last_from_alias = alias;
        }
    }

    let Some(final_idx) = last_from_idx else {
        return Err(ProviderError::ImageBuild(
            "custom Dockerfile contains no `FROM` instruction".to_string(),
        ));
    };

    if let Some(existing_alias) = last_from_alias {
        return Ok((
            dockerfile_text.to_string(),
            existing_alias,
            escape_is_backtick,
        ));
    }

    let mut stage = "offrig_custom_final".to_string();
    let mut counter = 1u32;
    while used_stages.contains(&stage) {
        stage = format!("offrig_custom_final_{counter}");
        counter += 1;
    }

    let escape_char = if escape_is_backtick { '`' } else { '\\' };
    let mut rewritten = String::with_capacity(dockerfile_text.len() + stage.len() + 8);
    for (idx, raw) in lines.iter().enumerate() {
        if idx == final_idx {
            let line = raw.trim_end_matches('\r');
            let base_line = line
                .trim_end_matches([' ', '\t'])
                .strip_suffix(escape_char)
                .map_or(line, |prefix| prefix.trim_end_matches([' ', '\t']));
            rewritten.push_str(base_line);
            rewritten.push_str(" AS ");
            rewritten.push_str(&stage);
            rewritten.push('\n');
        } else {
            rewritten.push_str(raw.trim_end_matches('\r'));
            rewritten.push('\n');
        }
    }
    Ok((rewritten, stage, escape_is_backtick))
}

/// Render any [`BaseSnapshotSpec`] into a single inline Dockerfile string for Daytona
/// `POST /api/snapshots` (`buildInfo.dockerfileContent`, `ADR-0013`).
pub fn render_daytona_inline_dockerfile(spec: &BaseSnapshotSpec) -> Result<String, ProviderError> {
    let rendered = match &spec.build {
        BaseSnapshotBuild::CuratedDefault { dockerfile } => dockerfile.clone(),
        BaseSnapshotBuild::CuratedDerived {
            base_dockerfile,
            docker_mode,
            packages,
            mise_files,
            setup,
            ..
        } => {
            if *docker_mode == DockerMode::Host {
                return Err(ProviderError::Other(
                    "`run.docker = \"host\"` is not supported on DaytonaProvider".to_string(),
                ));
            }
            let mut out = base_dockerfile.clone();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if *docker_mode != DockerMode::Off {
                out.push_str("USER root\n");
                append_docker_install_layer(&mut out, *docker_mode, false);
                out.push_str("USER ubuntu\n");
            }
            if !packages.is_empty() {
                out.push_str("USER root\n");
                out.push_str(&format!(
                    "RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {} && \
                     rm -rf /var/lib/apt/lists/*\n",
                    packages.join(" ")
                ));
                out.push_str("USER ubuntu\n");
            }
            append_daytona_inline_mise_and_setup(&mut out, mise_files, setup.as_deref(), false);
            out.push_str("WORKDIR /workspace\n");
            out
        }
        BaseSnapshotBuild::CustomImage {
            image,
            docker_mode,
            packages,
            mise_files,
            setup,
        } => {
            let mut out = String::new();
            append_daytona_custom_probe_wrapper(
                &mut out,
                image,
                *docker_mode,
                packages,
                mise_files,
                setup.as_deref(),
                false,
            )?;
            out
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
            if let Err(offending) = detect_local_build_context_inputs(&raw_df) {
                let preview = offending
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(ProviderError::ImageBuild(format!(
                    "DaytonaProvider cannot build `env.dockerfile` (`{dockerfile_rel_path}`) \
                     because it references local build-context inputs ({preview}); Daytona \
                     `POST /api/snapshots` accepts inline Dockerfile content only with no \
                     build-context upload. Publish the image to an OCI registry and set \
                     `[env] image = \"...\"`, inline small files via `COPY <<EOF`, or run on \
                     a `local`/`ssh` Rig."
                )));
            }
            let (mut out, stage, escape_is_backtick) = ensure_final_from_has_stage(&raw_df)?;
            append_daytona_custom_probe_wrapper(
                &mut out,
                &stage,
                *docker_mode,
                packages,
                mise_files,
                setup.as_deref(),
                escape_is_backtick,
            )?;
            out
        }
    };

    let max_bytes = daytona_max_dockerfile_bytes()?;
    if rendered.len() > max_bytes {
        return Err(ProviderError::ImageBuild(format!(
            "daytona_dockerfile_max_bytes exceeded ({} bytes > {max_bytes} bytes); \
             raise it via {ENV_DAYTONA_MAX_DOCKERFILE_BYTES}",
            rendered.len()
        )));
    }
    Ok(rendered)
}

fn append_mise_layer(out: &mut String, mise_files: &[(String, Vec<u8>)], chown_user: Option<&str>) {
    if mise_files.is_empty() {
        return;
    }
    if let Some(owner) = chown_user {
        out.push_str(&format!(
            "COPY --chown={owner} offrig-mise/ /tmp/offrig-mise/\n"
        ));
    } else {
        out.push_str("COPY offrig-mise/ /tmp/offrig-mise/\n");
    }
    // Invoke `mise trust <explicit-file>` per copied file (never `mise trust --all`,
    // which skips hidden directories like `.config/mise.toml`).
    let mut trust_cmds = Vec::with_capacity(mise_files.len());
    for (rel_path, _) in mise_files {
        let target = format!("/tmp/offrig-mise/{rel_path}");
        trust_cmds.push(format!("mise trust {}", shell_single_quote(&target)));
    }
    let trust_chain = trust_cmds.join(" && ");
    out.push_str(&format!(
        "RUN set -eu; \\\n\
         command -v mise >/dev/null 2>&1 || {{ echo 'offrig: mise is not installed in this image' >&2; exit 1; }}; \\\n\
         cd /tmp/offrig-mise; \\\n\
         {trust_chain}; \\\n\
         mise install --yes && mise reshim; \\\n\
         cd / && rm -rf /tmp/offrig-mise\n"
    ));
}

pub(crate) fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

// ---------------------------------------------------------------------------
// BuildKit root-anchored `.dockerignore` matcher + Dockerfile COPY/ADD hashing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct IgnorePattern {
    negated: bool,
    segments: Vec<String>,
}

/// Root-anchored BuildKit `.dockerignore` matcher checking `<dockerfile>.dockerignore`
/// first, then `.dockerignore` at the Worktree root (`docs/research/m2-runtime-and-crates.md`).
#[derive(Debug, Clone, Default)]
pub struct DockerignoreRules {
    patterns: Vec<IgnorePattern>,
}

impl DockerignoreRules {
    pub fn load(worktree_root: &Path, dockerfile_rel: &str) -> Result<Self, ProviderError> {
        let specific = worktree_root.join(format!("{dockerfile_rel}.dockerignore"));
        let default = worktree_root.join(".dockerignore");
        let chosen = if specific.is_file() {
            Some(specific)
        } else if default.is_file() {
            Some(default)
        } else {
            None
        };
        let Some(path) = chosen else {
            return Ok(Self::default());
        };
        let raw = fs::read_to_string(&path).map_err(|err| {
            ProviderError::ImageBuild(format!("failed reading `{}`: {err}", path.display()))
        })?;
        Ok(Self::parse(&raw))
    }

    pub fn parse(content: &str) -> Self {
        let mut patterns = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = match line.strip_prefix('!') {
                Some(tail) => (true, tail.trim()),
                None => (false, line),
            };
            let cleaned = rest.trim_matches('/');
            if cleaned.is_empty() {
                continue;
            }
            let segments: Vec<String> = cleaned
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .map(str::to_owned)
                .collect();
            if !segments.is_empty() {
                patterns.push(IgnorePattern { negated, segments });
            }
        }
        Self { patterns }
    }

    /// Returns `true` if `rel_path` (POSIX relative path from context root) is ignored.
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        let mut ignored = false;
        for pat in &self.patterns {
            if pattern_matches_path_or_ancestor(&pat.segments, &segs) {
                ignored = !pat.negated;
            }
        }
        ignored
    }

    /// Returns `true` if a directory can be skipped outright (ignored and no later `!` rule
    /// could re-include anything inside it).
    pub fn can_prune_dir(&self, dir_rel_path: &str) -> bool {
        let trimmed = dir_rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        let mut ignored = false;
        let mut last_idx: Option<usize> = None;
        for (idx, pat) in self.patterns.iter().enumerate() {
            if pattern_matches_path_or_ancestor(&pat.segments, &segs) {
                ignored = !pat.negated;
                last_idx = Some(idx);
            }
        }
        if !ignored {
            return false;
        }
        let start = last_idx.map_or(0, |i| i + 1);
        for pat in &self.patterns[start..] {
            if pat.negated && pattern_can_match_descendant(&pat.segments, &segs) {
                return false;
            }
        }
        true
    }
}

fn pattern_matches_path_or_ancestor(pattern: &[String], path_segs: &[&str]) -> bool {
    for prefix_len in 1..=path_segs.len() {
        if match_segments_dp(pattern, &path_segs[..prefix_len]) {
            return true;
        }
    }
    false
}

fn pattern_can_match_descendant(pattern: &[String], dir_segs: &[&str]) -> bool {
    let m = pattern.len();
    let mut dp = vec![false; m + 1];
    dp[0] = true;
    for j in 0..m {
        if dp[j] && pattern[j] == "**" {
            dp[j + 1] = true;
        }
    }
    for &seg in dir_segs {
        let mut next = vec![false; m + 1];
        if dp[m] {
            next[m] = true;
        }
        for j in 0..m {
            if !dp[j] {
                continue;
            }
            if pattern[j] == "**" {
                next[j] = true;
                next[j + 1] = true;
            } else if match_wild(&pattern[j], seg) {
                next[j + 1] = true;
            }
        }
        for j in 0..m {
            if next[j] && pattern[j] == "**" {
                next[j + 1] = true;
            }
        }
        dp = next;
    }
    dp.into_iter().any(|x| x)
}

fn match_segments_dp(pattern: &[String], path_segs: &[&str]) -> bool {
    let m = pattern.len();
    let mut dp = vec![false; m + 1];
    dp[0] = true;
    for j in 0..m {
        if dp[j] && pattern[j] == "**" {
            dp[j + 1] = true;
        }
    }
    for &seg in path_segs {
        let mut next = vec![false; m + 1];
        for j in 0..m {
            if !dp[j] {
                continue;
            }
            if pattern[j] == "**" {
                next[j] = true;
                next[j + 1] = true;
            } else if match_wild(&pattern[j], seg) {
                next[j + 1] = true;
            }
        }
        for j in 0..m {
            if next[j] && pattern[j] == "**" {
                next[j + 1] = true;
            }
        }
        dp = next;
    }
    dp[m]
}

fn match_wild(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Result of parsing `COPY`/`ADD` instructions in a custom `Dockerfile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerfileCopyInputs {
    /// Concrete local source specs (may contain globs) relative to the Worktree root.
    Referenced(Vec<String>),
    /// Unresolved `$VAR` / `${VAR}` encountered: fall back to hashing full filtered context.
    FullContextFallback,
}

/// Parse `COPY`/`ADD` instructions from a Dockerfile (handling `# escape=` directives,
/// line continuations, `--from=` skips, remote `ADD` URLs, `RUN`/`COPY`/`ADD` heredocs,
/// and JSON exec form).
pub fn parse_dockerfile_copy_inputs(dockerfile_text: &str) -> DockerfileCopyInputs {
    let (_, instructions) = scan_dockerfile_instructions(dockerfile_text);
    let mut sources = Vec::new();

    for inst in &instructions {
        let Some((instr, rest)) = inst.split_instruction() else {
            continue;
        };
        let Some(kind) = CopyAddKind::from_instruction(instr) else {
            continue;
        };

        match parse_copy_add_sources(kind, rest) {
            ParsedCopyAdd::Skip | ParsedCopyAdd::MissingDest(_) => continue,
            ParsedCopyAdd::InvalidJson => return DockerfileCopyInputs::FullContextFallback,
            ParsedCopyAdd::Parsed { local_sources, .. } => {
                for src in local_sources {
                    if src.contains('$') {
                        return DockerfileCopyInputs::FullContextFallback;
                    }
                    sources.push(src);
                }
            }
        }
    }

    DockerfileCopyInputs::Referenced(sources)
}

/// Lexically normalize a Dockerfile `COPY`/`ADD` source spec into context-root-relative
/// path segments, clamping excess leading `..` at the context root (matching BuildKit's
/// `path.Join("/", src)`). An empty `Vec` represents the context root (`.`).
fn normalize_copy_source_segments(spec: &str) -> Vec<String> {
    let mut segs: Vec<String> = Vec::new();
    for seg in spec.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segs.last().map(String::as_str) == Some("**") {
                // `**` matches zero or more segments, so `a/**/../b` can match `b`,
                // `a/b`, or `a/x/b`. Because consecutive `**` are collapsed, `segs[len - 2]`
                // is guaranteed to be a non-`**` segment; remove it and collapse any newly
                // adjacent `**` so the matched set remains a sound superset.
                if segs.len() >= 2 {
                    segs.remove(segs.len() - 2);
                    if segs.len() >= 2 && segs[segs.len() - 2] == "**" {
                        segs.pop();
                    }
                }
            } else {
                segs.pop();
            }
            continue;
        }
        if seg == "**" && segs.last().map(String::as_str) == Some("**") {
            continue;
        }
        segs.push(seg.to_owned());
    }
    segs
}

/// Compute the deterministic BLAKE3 digest for a custom `env.dockerfile` and its
/// referenced local build context inputs (honoring `.dockerignore` and rejecting
/// escaping symlinks).
pub fn compute_custom_dockerfile_hash(
    worktree_root: &Path,
    dockerfile_rel: &str,
    arch: TargetArch,
) -> Result<String, ProviderError> {
    let df_full = worktree_root.join(dockerfile_rel);
    if !df_full.is_file() {
        return Err(ProviderError::ImageBuild(format!(
            "configured `env.dockerfile` `{dockerfile_rel}` does not exist in Worktree `{}`",
            worktree_root.display()
        )));
    }
    let canonical_root = fs::canonicalize(worktree_root).map_err(|err| {
        ProviderError::ImageBuild(format!("failed canonicalizing Worktree root: {err}"))
    })?;
    let canonical_df = fs::canonicalize(&df_full).map_err(|err| {
        ProviderError::ImageBuild(format!("failed canonicalizing `{dockerfile_rel}`: {err}"))
    })?;
    if !canonical_df.starts_with(&canonical_root) {
        return Err(ProviderError::ImageBuild(format!(
            "`env.dockerfile` `{dockerfile_rel}` escapes the Worktree root"
        )));
    }

    let df_bytes = fs::read(&df_full).map_err(|err| {
        ProviderError::ImageBuild(format!("failed reading `{dockerfile_rel}`: {err}"))
    })?;
    let df_text = String::from_utf8_lossy(&df_bytes);
    let ignore = DockerignoreRules::load(worktree_root, dockerfile_rel)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(RAW_DOCKERFILE_DOMAIN_PREFIX);
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(dockerfile_rel.as_bytes());
    hasher.update(b"\0");
    hasher.update(&df_bytes);
    hasher.update(b"\0");

    let mut files_to_hash: BTreeSet<String> = BTreeSet::new();
    match parse_dockerfile_copy_inputs(&df_text) {
        DockerfileCopyInputs::FullContextFallback => {
            collect_context_files(worktree_root, worktree_root, &ignore, &mut files_to_hash)?;
        }
        DockerfileCopyInputs::Referenced(specs) => {
            if !specs.is_empty() {
                let mut all_context = BTreeSet::new();
                collect_context_files(worktree_root, worktree_root, &ignore, &mut all_context)?;
                for spec in specs {
                    let pat_segs = normalize_copy_source_segments(&spec);
                    if pat_segs.is_empty() {
                        files_to_hash.extend(all_context.iter().cloned());
                        continue;
                    }
                    for rel in &all_context {
                        let path_segs: Vec<&str> = rel.split('/').collect();
                        if pattern_matches_path_or_ancestor(&pat_segs, &path_segs)
                            || (pattern_can_match_descendant(&pat_segs, &path_segs)
                                && fs::symlink_metadata(worktree_root.join(rel))
                                    .is_ok_and(|m| m.file_type().is_symlink()))
                        {
                            files_to_hash.insert(rel.clone());
                        }
                    }
                }
            }
        }
    }

    for rel in files_to_hash {
        let full = worktree_root.join(&rel);
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            ProviderError::ImageBuild(format!("failed stating `{rel}` for context hash: {err}"))
        })?;
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full).map_err(|err| {
                ProviderError::ImageBuild(format!("failed reading symlink `{rel}`: {err}"))
            })?;
            // Reject symlinks escaping the Worktree root.
            let resolved = fs::canonicalize(&full).map_err(|err| {
                ProviderError::ImageBuild(format!(
                    "broken or unreadable symlink `{rel}` in Docker build context: {err}"
                ))
            })?;
            if !resolved.starts_with(&canonical_root) {
                return Err(ProviderError::ImageBuild(format!(
                    "symlink `{rel}` -> `{}` escapes the Worktree root",
                    target.display()
                )));
            }
            hasher.update(b"L\0");
            hasher.update(target.to_string_lossy().as_bytes());
            hasher.update(b"\0");
        } else if meta.file_type().is_file() {
            let file_hash = hash_file_stream(&full)?;
            hasher.update(b"F\0");
            hasher.update(&file_hash);
        }
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_context_files(
    root: &Path,
    dir: &Path,
    ignore: &DockerignoreRules,
    out: &mut BTreeSet<String>,
) -> Result<(), ProviderError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        ProviderError::ImageBuild(format!("failed reading `{}`: {err}", dir.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ProviderError::ImageBuild(format!("failed iterating `{}`: {err}", dir.display()))
        })?;
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_posix = crate::sync::path_to_posix(rel);
        if rel_posix == ".git" || rel_posix.starts_with(".git/") {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            ProviderError::ImageBuild(format!("failed stating `{rel_posix}`: {err}"))
        })?;
        if meta.file_type().is_dir() {
            if ignore.can_prune_dir(&rel_posix) {
                continue;
            }
            collect_context_files(root, &path, ignore, out)?;
        } else if !ignore.is_ignored(&rel_posix) {
            out.insert(rel_posix);
        }
    }
    Ok(())
}

fn hash_file_stream(path: &Path) -> Result<[u8; 32], ProviderError> {
    let mut f = File::open(path).map_err(|err| {
        ProviderError::ImageBuild(format!("failed opening `{}`: {err}", path.display()))
    })?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|err| {
            ProviderError::ImageBuild(format!("failed reading `{}`: {err}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Stream a Worktree build context as a tar byte stream for `bollard::body_try_stream`,
/// honoring `<dockerfile>.dockerignore` / `.dockerignore` and skipping `.git/`.
pub fn stream_worktree_tar_context(
    worktree_root: PathBuf,
    dockerfile_rel: String,
) -> Result<impl Stream<Item = Result<Bytes, io::Error>> + Send + 'static, ProviderError> {
    let ignore = DockerignoreRules::load(&worktree_root, &dockerfile_rel)?;
    let canonical_root = fs::canonicalize(&worktree_root).map_err(|err| {
        ProviderError::ImageBuild(format!("failed canonicalizing Worktree root: {err}"))
    })?;

    let (tx, mut rx) = mpsc::channel::<Result<Bytes, io::Error>>(16);
    tokio::task::spawn_blocking(move || {
        let writer = TarStreamWriter::new(tx.clone());
        let mut tar = tar::Builder::new(writer);
        tar.follow_symlinks(false);
        let res = (|| -> io::Result<()> {
            let mut files = BTreeSet::new();
            collect_context_files(&worktree_root, &worktree_root, &ignore, &mut files)
                .map_err(|err| io::Error::other(err.to_string()))?;
            // Always ensure the Dockerfile itself is present even if matched by `.dockerignore`.
            files.insert(dockerfile_rel.clone());
            for rel in files {
                let full = worktree_root.join(&rel);
                let Ok(meta) = fs::symlink_metadata(&full) else {
                    continue;
                };
                // Referenced escaping symlinks are already rejected during env_hash computation;
                // skip any unreferenced escaping/broken symlinks rather than sending them to Docker.
                if meta.file_type().is_symlink() {
                    let Ok(resolved) = fs::canonicalize(&full) else {
                        continue;
                    };
                    if !resolved.starts_with(&canonical_root) {
                        continue;
                    }
                }
                tar.append_path_with_name(&full, &rel)?;
            }
            let mut sink = tar.into_inner()?;
            sink.flush()?;
            Ok(())
        })();
        if let Err(err) = res {
            let _ = tx.blocking_send(Err(err));
        }
    });

    Ok(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))
}

struct TarStreamWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    buf: Vec<u8>,
}

impl TarStreamWriter {
    fn new(tx: mpsc::Sender<Result<Bytes, io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(64 * 1024),
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(64 * 1024));
        self.tx
            .blocking_send(Ok(Bytes::from(chunk)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "docker build stream closed"))
    }
}

impl Write for TarStreamWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 64 * 1024 {
            self.flush_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dockerignore_supports_buildkit_root_anchoring_and_negation_under_star() {
        let rules = DockerignoreRules::parse("*\n!src/\n!Cargo.toml\nsrc/*.tmp\n");
        assert!(rules.is_ignored("README.md"));
        assert!(!rules.is_ignored("Cargo.toml"));
        assert!(!rules.is_ignored("src"));
        assert!(!rules.is_ignored("src/main.rs"));
        assert!(rules.is_ignored("src/a.tmp"));
        assert!(!rules.can_prune_dir("src"));
        assert!(rules.can_prune_dir("dist"));
    }

    #[test]
    fn dockerfile_copy_parser_skips_from_urls_heredocs_and_detects_vars() {
        let df = r#"
FROM rust:1.85 AS builder
COPY --from=other /app/bin /usr/local/bin/
ADD https://example.com/tool.tgz /tmp/
COPY <<EOF /etc/motd
hello
EOF
COPY Cargo.toml Cargo.lock \
     ./
COPY ["src", "/app/src"]
"#;
        assert_eq!(
            parse_dockerfile_copy_inputs(df),
            DockerfileCopyInputs::Referenced(vec![
                "Cargo.toml".to_string(),
                "Cargo.lock".to_string(),
                "src".to_string(),
            ])
        );

        let df_var = "FROM alpine\nCOPY $SRC_DIR /app\n";
        assert_eq!(
            parse_dockerfile_copy_inputs(df_var),
            DockerfileCopyInputs::FullContextFallback
        );
    }

    #[test]
    fn dockerfile_copy_parser_matches_local_context_detector_across_heredocs() {
        let heredoc_only = "\
FROM alpine:3.20
RUN <<EOF
echo hi \\
COPY fake1.txt /tmp/
ADD fake2.txt /tmp/
EOF
RUN <<-'TAB_END'
	COPY fake_tab.txt /tmp/
	TAB_END
RUN <<\"QUOTED\"
COPY fake_quoted.txt /tmp/
QUOTED
RUN [ -f /etc/os-release ] && cat <<EOF
COPY fake_test_cmd.txt /tmp/
EOF
RUN <<\\EOF
COPY fake_bs_run.txt /tmp/
EOF
COPY <<\\EOF /app/
COPY fake_bs_copy.txt /tmp/
EOF
COPY <<A <<B /tmp/dest/
COPY fake_a.txt /tmp/
A
COPY fake_b.txt /tmp/
B
RUN echo \"<<\" && cat <<script.py>/tmp/out
COPY fake_redirect.txt /tmp/
script.py
RUN echo $(( ((1 + 2) * 3) << 4 )) && cat <<NESTED
COPY fake_nested_arith.txt /tmp/
NESTED
";
        assert!(detect_local_build_context_inputs(heredoc_only).is_ok());
        assert_eq!(
            parse_dockerfile_copy_inputs(heredoc_only),
            DockerfileCopyInputs::Referenced(Vec::new())
        );

        let with_real_copies = "\
# escape=`
FROM alpine:3.20
COPY before.txt `   

     /app/
RUN echo $((1 << 4)) && python3 -c 'print(1 << 8)'
RUN echo \"use <<EOF\" # <<FAKE
RUN cat <<<<<EOF
RUN echo setup `
    && cat <<EOF
COPY inside_run.txt /tmp/
EOF
COPY <<EOF /etc/motd
COPY inside_copy.txt /tmp/
EOF
COPY real.txt /app/
COPY [\"<<EOF\", \"/dest\"]
COPY \"<<EOF\" /dest2
";
        assert_eq!(
            detect_local_build_context_inputs(with_real_copies),
            Err(vec![
                "COPY before.txt".to_string(),
                "COPY real.txt".to_string(),
                "COPY <<EOF".to_string(),
                "COPY <<EOF".to_string(),
            ])
        );
        assert_eq!(
            parse_dockerfile_copy_inputs(with_real_copies),
            DockerfileCopyInputs::Referenced(vec![
                "before.txt".to_string(),
                "real.txt".to_string(),
                "<<EOF".to_string(),
                "<<EOF".to_string(),
            ])
        );
    }

    #[cfg(unix)]
    #[test]
    fn custom_dockerfile_hash_ignores_unreferenced_escaping_symlinks_and_rejects_referenced() {
        let base = std::env::temp_dir().join(format!(
            "offrig-base-image-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let outer = base.join("outer");
        let wt = base.join("wt");
        fs::create_dir_all(&outer).unwrap();
        fs::create_dir_all(&wt).unwrap();
        let outside_file = outer.join("outside.txt");
        fs::write(&outside_file, "secret").unwrap();

        fs::write(wt.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        fs::write(
            wt.join("Dockerfile"),
            "FROM alpine:3.20\nCOPY Cargo.toml /app/\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_file, wt.join("unreferenced-link")).unwrap();

        let h = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64)
            .expect("unreferenced escaping symlink must not fail env_hash");
        assert_eq!(h.len(), 64);

        fs::write(
            wt.join("Dockerfile"),
            "FROM alpine:3.20\nCOPY unreferenced-link /app/\n",
        )
        .unwrap();
        let err = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64)
            .expect_err("referenced escaping symlink must be rejected");
        assert!(err.to_string().contains("escapes the Worktree root"));

        // Sub-path traversal through a symlinked directory escaping the Worktree root must also be rejected.
        std::os::unix::fs::symlink(&outer, wt.join("escaped-dir")).unwrap();
        fs::write(
            wt.join("Dockerfile"),
            "FROM alpine:3.20\nCOPY escaped-dir/outside.txt /app/\n",
        )
        .unwrap();
        let dir_err = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64)
            .expect_err("COPY through an escaping directory symlink must be rejected");
        assert!(dir_err.to_string().contains("escapes the Worktree root"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn custom_dockerfile_hash_normalizes_dotdot_in_copy_sources() {
        let base = std::env::temp_dir().join(format!(
            "offrig-base-image-dotdot-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let wt = base.join("wt");
        fs::create_dir_all(wt.join("sub")).unwrap();
        fs::create_dir_all(wt.join("a/b")).unwrap();
        fs::write(wt.join("secret.txt"), "v1").unwrap();
        fs::write(wt.join("other.txt"), "other-v1").unwrap();

        // Issue #153 reproduction: `COPY sub/../secret.txt /app/` must track `secret.txt`.
        fs::write(
            wt.join("Dockerfile"),
            "FROM alpine:3.20\nCOPY sub/../secret.txt /app/\n",
        )
        .unwrap();
        let h1 = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
        fs::write(wt.join("secret.txt"), "v2").unwrap();
        let h2 = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
        assert_ne!(
            h1, h2,
            "mutating secret.txt must invalidate env_hash for COPY sub/../secret.txt"
        );
        fs::write(wt.join("other.txt"), "other-v1b").unwrap();
        let h2_other =
            compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
        assert_eq!(
            h2, h2_other,
            "mutating unrelated other.txt must not invalidate COPY sub/../secret.txt"
        );

        // Consecutive/dynamically-adjacent `**` + `..` must still track `secret.txt`.
        for copy_spec in [
            "a/b/../../secret.txt",
            "a/**/**/../secret.txt",
            "a/**/b/**/../../secret.txt",
        ] {
            fs::write(
                wt.join("Dockerfile"),
                format!("FROM alpine:3.20\nCOPY {copy_spec} /app/\n"),
            )
            .unwrap();
            let before =
                compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
            fs::write(wt.join("secret.txt"), format!("mut-{copy_spec}")).unwrap();
            let after =
                compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
            assert_ne!(
                before, after,
                "mutating secret.txt must invalidate env_hash for COPY {copy_spec}"
            );
        }

        // `COPY sub/.. /app/` normalizes to context root (`.`) and must track sibling files.
        fs::write(
            wt.join("Dockerfile"),
            "FROM alpine:3.20\nCOPY sub/.. /app/\n",
        )
        .unwrap();
        let h5 = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
        fs::write(wt.join("other.txt"), "other-v2").unwrap();
        let h6 = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64).unwrap();
        assert_ne!(
            h5, h6,
            "COPY sub/.. must normalize to context root and track all context files"
        );

        // Escaping symlink referenced via `..` must still be rejected.
        #[cfg(unix)]
        {
            let outer = base.join("outer");
            fs::create_dir_all(&outer).unwrap();
            let outside_file = outer.join("outside.txt");
            fs::write(&outside_file, "outside").unwrap();
            std::os::unix::fs::symlink(&outside_file, wt.join("escape_link")).unwrap();
            fs::write(
                wt.join("Dockerfile"),
                "FROM alpine:3.20\nCOPY sub/../escape_link /app/\n",
            )
            .unwrap();
            let err = compute_custom_dockerfile_hash(&wt, "Dockerfile", TargetArch::X86_64)
                .expect_err("COPY sub/../escape_link must reject escaping symlink");
            assert!(err.to_string().contains("escapes the Worktree root"));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
