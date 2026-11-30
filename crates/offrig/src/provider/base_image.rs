use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use futures_util::Stream;
use tokio::sync::mpsc;

use crate::config::DockerMode;
use crate::provider::{BaseSnapshotBuild, BaseSnapshotSpec, ProviderError, TargetArch};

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

fn shell_single_quote(raw: &str) -> String {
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

/// Parse `COPY`/`ADD` instructions from a Dockerfile (handling line continuations,
/// `--from=` skips, URLs, heredocs, and JSON exec form).
pub fn parse_dockerfile_copy_inputs(dockerfile_text: &str) -> DockerfileCopyInputs {
    let mut logical_lines = Vec::new();
    let mut current = String::new();
    for raw in dockerfile_text.lines() {
        let trimmed_end = raw.trim_end_matches('\r');
        let trimmed = trimmed_end.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(before_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(before_slash);
            current.push(' ');
        } else {
            current.push_str(trimmed_end);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        logical_lines.push(current);
    }

    let mut sources = Vec::new();
    let mut in_heredoc_end: Option<String> = None;

    for line in logical_lines {
        if let Some(ref marker) = in_heredoc_end {
            if line.trim() == marker {
                in_heredoc_end = None;
            }
            continue;
        }

        let trimmed = line.trim();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(instr) = parts.next() else {
            continue;
        };
        if !instr.eq_ignore_ascii_case("COPY") && !instr.eq_ignore_ascii_case("ADD") {
            continue;
        }
        let rest = parts.next().unwrap_or("").trim();
        if rest.is_empty() {
            continue;
        }

        // Parse leading `--flag=val` options.
        let mut skip_stage = false;
        let mut remaining = rest;
        while remaining.starts_with("--") {
            let (opt, tail) = match remaining.split_once(char::is_whitespace) {
                Some((o, t)) => (o, t.trim_start()),
                None => (remaining, ""),
            };
            if opt.starts_with("--from=") {
                skip_stage = true;
            }
            remaining = tail;
        }
        if skip_stage {
            continue;
        }

        // Parse tokens (JSON array form or whitespace-separated shell form).
        let tokens: Vec<String> = if remaining.starts_with('[') {
            match serde_json::from_str::<Vec<String>>(remaining) {
                Ok(v) => v,
                Err(_) => return DockerfileCopyInputs::FullContextFallback,
            }
        } else {
            remaining
                .split_whitespace()
                .map(|t| t.trim_matches('"').trim_matches('\'').to_string())
                .collect()
        };

        if tokens.len() < 2 {
            continue;
        }

        // All tokens except the final destination are source arguments.
        for src in &tokens[..tokens.len() - 1] {
            if let Some(after_hd) = src.strip_prefix("<<") {
                let marker = after_hd
                    .trim_start_matches('-')
                    .trim_matches('"')
                    .trim_matches('\'');
                if !marker.is_empty() {
                    in_heredoc_end = Some(marker.to_string());
                }
                continue;
            }
            if src.starts_with("http://")
                || src.starts_with("https://")
                || src.starts_with("git://")
                || src.starts_with("git@")
            {
                continue;
            }
            if src.contains('$') {
                return DockerfileCopyInputs::FullContextFallback;
            }
            sources.push(src.clone());
        }
    }

    DockerfileCopyInputs::Referenced(sources)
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
                    let norm_spec = spec.trim_start_matches("./").trim_matches('/');
                    if norm_spec.is_empty() || norm_spec == "." {
                        files_to_hash.extend(all_context.iter().cloned());
                        continue;
                    }
                    let pat_segs: Vec<String> = norm_spec
                        .split('/')
                        .filter(|s| !s.is_empty() && *s != ".")
                        .map(str::to_owned)
                        .collect();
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
    fn base_env_hash_includes_arch_and_is_deterministic() {
        let arm = curated_base_snapshot_spec(TargetArch::Aarch64);
        let amd = curated_base_snapshot_spec(TargetArch::X86_64);
        assert_eq!(arm.env_hash.len(), 64);
        assert_ne!(arm.env_hash, amd.env_hash);
        assert_eq!(
            arm.env_hash,
            compute_base_env_hash(TargetArch::Aarch64, CURATED_UBUNTU_2404_DOCKERFILE)
        );
        assert!(base_snapshot_tag(arm.arch, &arm.env_hash).starts_with("offrig/base:aarch64-"));
    }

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
    fn wrapper_dockerfile_uses_explicit_mise_trust_and_preserves_declared_user() {
        let mise = vec![
            (".config/mise.toml".to_string(), b"[tools]\n".to_vec()),
            (".tool-versions".to_string(), b"node 22\n".to_vec()),
        ];
        let df = render_custom_wrapper_dockerfile(
            "node:22-bookworm",
            Some("1000"),
            DockerMode::Off,
            &["ripgrep".to_string()],
            &mise,
            Some("echo line1\necho line2"),
        );
        assert!(df.contains("MISE_TRUSTED_CONFIG_PATHS=/workspace"));
        assert!(df.contains("USER 1000"));
        assert!(df.contains("mise trust '/tmp/offrig-mise/.config/mise.toml'"));
        assert!(df.contains("mise trust '/tmp/offrig-mise/.tool-versions'"));
        assert!(!df.contains("mise trust --all"));
        assert!(df.contains("COPY --chown=1000 offrig-setup.sh /tmp/offrig-setup.sh"));
        assert!(df.contains("RUN /bin/sh -e /tmp/offrig-setup.sh && rm -f /tmp/offrig-setup.sh"));

        let tar_bytes =
            build_wrapper_tar_context(&df, &mise, Some("echo line1\necho line2")).unwrap();
        let mut archive = tar::Archive::new(io::Cursor::new(tar_bytes));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"Dockerfile".to_string()));
        assert!(names.contains(&"offrig-setup.sh".to_string()));
        assert!(names.contains(&"offrig-mise/.config/mise.toml".to_string()));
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
    fn docker_mode_hashes_preserve_off_invariance_and_render_pinned_apt_layers() {
        let off = compute_env_v2_hash(
            TargetArch::X86_64,
            "curated",
            "digest",
            DockerMode::Off,
            &[],
            &[],
            None,
        );
        let host = compute_env_v2_hash(
            TargetArch::X86_64,
            "curated",
            "digest",
            DockerMode::Host,
            &[],
            &[],
            None,
        );
        let dind = compute_env_v2_hash(
            TargetArch::X86_64,
            "curated",
            "digest",
            DockerMode::Dind,
            &[],
            &[],
            None,
        );
        assert_ne!(off, host);
        assert_ne!(off, dind);
        assert_ne!(host, dind);

        let host_df = render_curated_derived_dockerfile(
            "offrig/base:x86_64-abc",
            DockerMode::Host,
            &["ripgrep".to_string()],
            &[],
            None,
        );
        assert!(host_df.contains(DOCKER_APT_GPG_FINGERPRINT));
        assert!(host_df.contains("docker-ce-cli docker-compose-plugin docker-buildx-plugin"));
        assert!(!host_df.contains("containerd.io"));
        // Docker layer comes before repo packages for cache reuse.
        assert!(host_df.find("docker-ce-cli").unwrap() < host_df.find("ripgrep").unwrap());

        let dind_df = render_curated_derived_dockerfile(
            "offrig/base:x86_64-abc",
            DockerMode::Dind,
            &[],
            &[],
            None,
        );
        assert!(dind_df.contains("docker-ce docker-ce-cli containerd.io"));
        assert!(dind_df.contains("fuse-overlayfs"));

        let custom_dind = render_custom_wrapper_dockerfile(
            "alpine:3.20",
            Some("1000"),
            DockerMode::Dind,
            &[],
            &[],
            None,
        );
        assert!(custom_dind.contains("command -v dockerd"));
    }
}
