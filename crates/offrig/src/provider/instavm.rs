//! Hosted Firecracker microVM `InstaVmProvider` implementing [`Provider`] over
//! InstaVM's REST API (`https://api.instavm.io`) and non-PTY OpenSSH `exec` Worker
//! streams (`instavm.dev`) (`docs/research/instavm.md`, `ADR-0024`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::config::{
    DEFAULT_HOLD_CAP_MINUTES, DEFAULT_REMOTE_IDLE_MINUTES, DockerMode,
    validate_instavm_idle_minutes,
};
use crate::flock::FlockGuard;
use crate::provider::base_image::{
    CURATED_UBUNTU_2404_DOCKERFILE, base64_encode, shell_single_quote,
};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::sidecar::{ENV_CACHE_DIR, WorkerSidecar, WorkerSidecarLocator};
use crate::provider::ssh::{
    resolve_ssh_bin, resolve_ssh_keygen_bin, validate_ssh_config_path, validate_ssh_hostname,
    validate_ssh_user,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderDiagnostics, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter,
    SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo,
    SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches,
    parse_optional_timeout_env, repo_id_hash8, repo_id_matches,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const ENV_INSTAVM_HTTP_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_HTTP_TIMEOUT_SECS";
pub const ENV_INSTAVM_BUILD_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_BUILD_TIMEOUT_SECS";
pub const ENV_INSTAVM_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_INSTAVM_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_SANDBOX_TIMEOUT_SECS";
pub const ENV_INSTAVM_SSH_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_SSH_TIMEOUT_SECS";
pub const ENV_INSTAVM_DIND_TIMEOUT_SECS: &str = "OFFRIG_INSTAVM_DIND_TIMEOUT_SECS";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SSH_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;

pub const DEFAULT_INSTAVM_CPU: u32 = 2;
pub const DEFAULT_INSTAVM_MEMORY_MIB: u64 = 4096;
pub const ALLOWED_INSTAVM_CPUS: [u32; 5] = [1, 2, 4, 6, 8];
pub const MIN_INSTAVM_MEMORY_MIB: u64 = 256;
pub const MAX_INSTAVM_MEMORY_MIB: u64 = 8192;
pub const MAX_INSTAVM_DISK_GB: u64 = 16;
pub const MAX_INSTAVM_SAVED_NAME_LEN: usize = 63;

const MAX_ERROR_BODY_CHARS: usize = 512;
const MAX_RETRYABLE_RETRY_AFTER_SECS: u64 = 35;
const SSH_STDERR_RING_LIMIT: usize = 8 * 1024;
const MAX_SUCCESSOR_HOPS: usize = 16;

const HDR_API_KEY: &str = "X-API-Key";
const HDR_IDEMPOTENCY_KEY: &str = "Idempotency-Key";

const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const WORKER_ENV_SCRIPT_PATH: &str = "/usr/local/lib/offrig/env.sh";
const WORKER_RUNTIME_USER_PATH: &str = "/usr/local/lib/offrig/runtime-user";
const SUPERVISOR_REMOTE_SOCKET: &str = "/run/offrig/supervisor.sock";
const STREAM_GO_SENTINEL: &str = "OFFRIG_STREAM_GO";
const NEED_SETUP_PREFIX: &str = "OFFRIG_NEED_SETUP:";

const LBL_MANAGED: &str = "dev.offrig.managed";
const LBL_SANDBOX_ID: &str = "dev.offrig.sandbox_id";
const LBL_KIND: &str = "dev.offrig.kind";
const LBL_ENV_HASH: &str = "dev.offrig.env_hash";
const LBL_REPO: &str = "dev.offrig.repo";
const LBL_LOCK_HASH: &str = "dev.offrig.lock_hash";
const LBL_WORKTREE: &str = "dev.offrig.worktree";
const LBL_WORKTREE_PATH: &str = "dev.offrig.worktree_path";
const LBL_ARCH: &str = "dev.offrig.arch";
const LBL_NAME: &str = "dev.offrig.name";
const LBL_DOCKER_MODE: &str = "dev.offrig.docker_mode";
const LBL_SNAPSHOT: &str = "dev.offrig.snapshot";
const LBL_SNAPSHOT_ID: &str = "dev.offrig.snapshot_id";
const LBL_CPU: &str = "dev.offrig.cpu";
const LBL_MEMORY_MIB: &str = "dev.offrig.memory_mib";
const LBL_DISK_MIB: &str = "dev.offrig.disk_mib";
const LBL_HOLD_CAP_MINUTES: &str = "dev.offrig.hold_cap_minutes";

static UNIQUE_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration & timeouts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct InstaVmProviderConfig {
    pub rig_name: String,
    pub api_url: String,
    pub ssh_host: String,
    pub api_key: SecretValue,
    pub api_key_descriptor: String,
    pub idle_minutes: Option<u64>,
    pub hold_cap_minutes: Option<u64>,
    pub ssh_bin: Option<String>,
    pub ssh_keygen_bin: Option<String>,
    pub worker_bin: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct TimeoutBudget {
    duration: Duration,
    limit_name: &'static str,
    env_var: &'static str,
}

impl TimeoutBudget {
    fn to_error(self) -> ProviderError {
        ProviderError::Timeout {
            limit: self.limit_name,
            timeout_secs: self.duration.as_secs(),
            env_var: self.env_var,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct InstaVmRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    ssh: Duration,
    dind: Duration,
}

impl InstaVmRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http_secs = parse_optional_timeout_env(ENV_INSTAVM_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_INSTAVM_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_INSTAVM_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_INSTAVM_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let ssh_secs = parse_optional_timeout_env(ENV_INSTAVM_SSH_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SSH_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_INSTAVM_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        Ok(Self {
            http: Duration::from_secs(http_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            ssh: Duration::from_secs(ssh_secs),
            dind: Duration::from_secs(dind_secs),
        })
    }
}

// ---------------------------------------------------------------------------
// Resource sizing & normalization (`ADR-0024`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstaVmResourceProfile {
    pub cpu: u32,
    pub memory_mib: u64,
    /// `0` denotes unset (`disk_size_gb` omitted); `1..=16` denotes explicit ceil-GiB disk.
    pub disk_gb: u64,
}

impl InstaVmResourceProfile {
    pub fn to_token(self) -> String {
        format!("c{}m{}d{}", self.cpu, self.memory_mib, self.disk_gb)
    }

    pub fn parse_token(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix('c')?;
        let (cpu_s, rest) = rest.split_once('m')?;
        let (mem_s, disk_s) = rest.split_once('d')?;
        let cpu = cpu_s.parse::<u32>().ok()?;
        let memory_mib = mem_s.parse::<u64>().ok()?;
        let disk_gb = disk_s.parse::<u64>().ok()?;
        if !ALLOWED_INSTAVM_CPUS.contains(&cpu)
            || !(MIN_INSTAVM_MEMORY_MIB..=MAX_INSTAVM_MEMORY_MIB).contains(&memory_mib)
            || disk_gb > MAX_INSTAVM_DISK_GB
        {
            return None;
        }
        Some(Self {
            cpu,
            memory_mib,
            disk_gb,
        })
    }

    pub fn disk_mib(self) -> Option<u64> {
        (self.disk_gb > 0).then(|| self.disk_gb.saturating_mul(1024))
    }

    pub fn disk_size_gb(self) -> Option<u64> {
        (self.disk_gb > 0).then_some(self.disk_gb)
    }

    pub fn to_resource_spec(self) -> ResourceSpec {
        ResourceSpec {
            cpu: Some(self.cpu),
            memory_mib: Some(self.memory_mib),
            disk_mib: self.disk_mib(),
        }
    }
}

/// Normalize a [`ResourceSpec`] into InstaVM's effective resource granularity
/// (`2 vCPU / 4096 MiB` defaults, ceil-GiB `disk_mib` when set).
pub fn normalize_instavm_resource_spec(spec: &ResourceSpec) -> ResourceSpec {
    let disk_mib = spec.disk_mib.map(|d| {
        if d == 0 {
            0
        } else {
            d.div_ceil(1024).saturating_mul(1024)
        }
    });
    ResourceSpec {
        cpu: Some(spec.cpu.unwrap_or(DEFAULT_INSTAVM_CPU)),
        memory_mib: Some(spec.memory_mib.unwrap_or(DEFAULT_INSTAVM_MEMORY_MIB)),
        disk_mib,
    }
}

/// Validate a [`ResourceSpec`] against InstaVM's API bounds upfront (`cpu ∈ {1, 2, 4, 6, 8}`,
/// `memory_mib ∈ 256..=8192`, ceil-GiB `disk_mib ∈ 1..=16` GiB when set).
pub fn validate_instavm_resources(
    spec: &ResourceSpec,
) -> Result<InstaVmResourceProfile, ProviderError> {
    let cpu = spec.cpu.unwrap_or(DEFAULT_INSTAVM_CPU);
    if !ALLOWED_INSTAVM_CPUS.contains(&cpu) {
        return Err(ProviderError::InvalidResource(format!(
            "InstaVM `cpu = {cpu}` is invalid: must be one of 1, 2, 4, 6, or 8 \
             (note: InstaVM Free tier requires `cpu = 2`; adjust `[resources].cpu`)"
        )));
    }
    let memory_mib = spec.memory_mib.unwrap_or(DEFAULT_INSTAVM_MEMORY_MIB);
    if !(MIN_INSTAVM_MEMORY_MIB..=MAX_INSTAVM_MEMORY_MIB).contains(&memory_mib) {
        return Err(ProviderError::InvalidResource(format!(
            "InstaVM `memory_mib = {memory_mib}` is invalid: must be between \
             {MIN_INSTAVM_MEMORY_MIB} and {MAX_INSTAVM_MEMORY_MIB} MiB (adjust `[resources].memory_mib`)"
        )));
    }
    let disk_gb = match spec.disk_mib {
        None => 0,
        Some(0) => {
            return Err(ProviderError::InvalidResource(
                "InstaVM `disk_mib = 0` is invalid: must be at least 1 MiB \
                 (adjust `[resources].disk_mib`)"
                    .to_string(),
            ));
        }
        Some(mib) => {
            let gb = mib.div_ceil(1024);
            if gb > MAX_INSTAVM_DISK_GB {
                return Err(ProviderError::InvalidResource(format!(
                    "InstaVM `disk_mib = {mib}` ({gb} GiB) exceeds InstaVM maximum of \
                     {MAX_INSTAVM_DISK_GB} GiB ({} MiB; adjust `[resources].disk_mib`)",
                    MAX_INSTAVM_DISK_GB * 1024
                )));
            }
            gb
        }
    };
    Ok(InstaVmResourceProfile {
        cpu,
        memory_mib,
        disk_gb,
    })
}

// ---------------------------------------------------------------------------
// Pinned OCI image validation & reversible Snapshot naming (`ADR-0003`, `ADR-0024`)
// ---------------------------------------------------------------------------

/// Validate a custom `[env].image` reference for InstaVM `POST /v1/snapshots`.
///
/// InstaVM rejects moving `:latest` and untagged image references with HTTP 400.
/// Handles registry hostports (`registry.example.com:5000/org/app:v1`) cleanly.
pub fn validate_instavm_oci_image(raw: &str) -> Result<String, ProviderError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProviderError::ImageBuild(format!(
            "invalid InstaVM `env.image` `{raw}`: image reference must be non-empty and contain no whitespace"
        )));
    }
    if let Some((repo, digest)) = trimmed.split_once('@') {
        if repo.is_empty() {
            return Err(ProviderError::ImageBuild(format!(
                "invalid InstaVM `env.image` `{trimmed}`: missing image name before `@`"
            )));
        }
        let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
            ProviderError::ImageBuild(format!(
                "invalid InstaVM `env.image` `{trimmed}`: digest must use `@sha256:<64-hex>`"
            ))
        })?;
        if !is_lower_hex_exact(hex, 64) {
            return Err(ProviderError::ImageBuild(format!(
                "invalid InstaVM `env.image` `{trimmed}`: `@sha256:` digest must be 64 lowercase hex characters"
            )));
        }
        return Ok(trimmed.to_string());
    }
    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let Some((name_part, tag)) = last_segment.split_once(':') else {
        return Err(ProviderError::ImageBuild(format!(
            "InstaVM requires an explicit non-`latest` tag or `@sha256:` digest on `env.image` \
             (got untagged `{trimmed}`; example: `debian:bookworm-slim` or `ubuntu:24.04@sha256:...`; \
             note: InstaVM Layer-0 builds require Debian/Ubuntu `apt-get`-based OCI images)"
        )));
    };
    if name_part.is_empty() || tag.is_empty() || tag.eq_ignore_ascii_case("latest") {
        return Err(ProviderError::ImageBuild(format!(
            "InstaVM rejects moving `:latest` or empty tags on `env.image` (got `{trimmed}`; \
             pin an explicit version tag or `@sha256:` digest; note: InstaVM Layer-0 builds \
             require Debian/Ubuntu `apt-get`-based OCI images)"
        )));
    }
    Ok(trimmed.to_string())
}

fn curated_ubuntu_2404_oci_image() -> String {
    for line in CURATED_UBUNTU_2404_DOCKERFILE.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("FROM ") {
            let image_ref = rest.split_whitespace().next().unwrap_or("").trim();
            if !image_ref.is_empty() {
                if !image_ref.contains('/') {
                    return format!("docker.io/library/{image_ref}");
                }
                return image_ref.to_string();
            }
        }
    }
    "docker.io/library/ubuntu:24.04".to_string()
}

fn parse_curated_dockerfile_arg(key: &str, fallback: &str) -> String {
    let prefix = format!("ARG {key}=");
    for line in CURATED_UBUNTU_2404_DOCKERFILE.lines() {
        if let Some(val) = line.trim().strip_prefix(&prefix) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    fallback.to_string()
}

fn arch_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

fn parse_arch_token(tok: &str) -> Option<TargetArch> {
    match tok {
        "amd64" => Some(TargetArch::X86_64),
        "arm64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn hash12(hash: &str) -> Result<String, ProviderError> {
    let lower = hash.trim().to_ascii_lowercase();
    if lower.len() < 12 || !is_lower_hex_exact(&lower[..12], 12) {
        return Err(ProviderError::Other(format!(
            "InstaVM Snapshot naming requires at least 12 hex characters (got `{hash}`)"
        )));
    }
    Ok(lower[..12].to_string())
}

/// Validate a user-chosen `offrig snap save <name>` identifier for InstaVM
/// (`1..=63` ASCII chars matching `^[a-z0-9][a-z0-9_-]*$`).
pub fn validate_instavm_saved_snapshot_name(name: &str) -> Result<(), ProviderError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_INSTAVM_SAVED_NAME_LEN {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for InstaVM: must be 1..={MAX_INSTAVM_SAVED_NAME_LEN} \
             ASCII characters matching `^[a-z0-9][a-z0-9_-]*$`"
        )));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for InstaVM: must start with a lowercase ASCII \
             letter or digit `[a-z0-9]`"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for InstaVM: only lowercase letters, digits, \
             `-`, and `_` are allowed"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInstaVmSnapshotName {
    pub kind: SnapshotKind,
    pub arch: TargetArch,
    pub env_hash: String,
    pub lock_hash: Option<String>,
    pub repo: Option<String>,
    pub saved_name: Option<String>,
    pub resources: Option<InstaVmResourceProfile>,
}

/// Format Layer-0 **Base Snapshot** name: `offrig-base-<arch>-<env12>-c<cpu>m<mem>d<disk_gb>`.
pub fn format_instavm_base_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    profile: InstaVmResourceProfile,
) -> Result<String, ProviderError> {
    let env12 = hash12(env_hash)?;
    Ok(format!(
        "offrig-base-{}-{env12}-{}",
        arch_token(arch),
        profile.to_token()
    ))
}

/// Format Layer-1 **Deps Snapshot** name: `offrig-deps-<arch>-<env12>-<lock12>-c<cpu>m<mem>d<disk_gb>-<repo8>`.
pub fn format_instavm_deps_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: &str,
    profile: InstaVmResourceProfile,
    repo_id: &str,
) -> Result<String, ProviderError> {
    let env12 = hash12(env_hash)?;
    let lock12 = hash12(lock_hash)?;
    let repo8 = repo_id_hash8(repo_id);
    Ok(format!(
        "offrig-deps-{}-{env12}-{lock12}-{}-{repo8}",
        arch_token(arch),
        profile.to_token()
    ))
}

/// Format imperative **Saved Snapshot** name:
/// `offrig-saved-<arch>-<env12|none>-<lock12|none>-<repo8|none>-<name>`.
pub fn format_instavm_saved_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
    saved_name: &str,
) -> Result<String, ProviderError> {
    validate_instavm_saved_snapshot_name(saved_name)?;
    let env_tok = if env_hash.trim().is_empty() {
        "none".to_string()
    } else {
        hash12(env_hash)?
    };
    let lock_tok = match lock_hash.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => hash12(h)?,
        None => "none".to_string(),
    };
    let repo_tok = match repo_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => repo_id_hash8(r),
        None => "none".to_string(),
    };
    Ok(format!(
        "offrig-saved-{}-{env_tok}-{lock_tok}-{repo_tok}-{saved_name}",
        arch_token(arch)
    ))
}

/// Parse an InstaVM `Snapshot.name` into structured `offrig` inventory metadata (`ADR-0003`).
pub fn parse_instavm_snapshot_name(name: &str) -> Option<ParsedInstaVmSnapshotName> {
    if let Some(rest) = name.strip_prefix("offrig-base-") {
        let mut parts = rest.split('-');
        let arch = parse_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        let res_tok = parts.next()?;
        if parts.next().is_some() || !is_lower_hex_exact(env12, 12) {
            return None;
        }
        let resources = InstaVmResourceProfile::parse_token(res_tok)?;
        return Some(ParsedInstaVmSnapshotName {
            kind: SnapshotKind::Base,
            arch,
            env_hash: env12.to_string(),
            lock_hash: None,
            repo: None,
            saved_name: None,
            resources: Some(resources),
        });
    }
    if let Some(rest) = name.strip_prefix("offrig-deps-") {
        let mut parts = rest.split('-');
        let arch = parse_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        let lock12 = parts.next()?;
        let res_tok = parts.next()?;
        let repo8 = parts.next()?;
        if parts.next().is_some()
            || !is_lower_hex_exact(env12, 12)
            || !is_lower_hex_exact(lock12, 12)
            || !is_lower_hex_exact(repo8, 8)
        {
            return None;
        }
        let resources = InstaVmResourceProfile::parse_token(res_tok)?;
        return Some(ParsedInstaVmSnapshotName {
            kind: SnapshotKind::Deps,
            arch,
            env_hash: env12.to_string(),
            lock_hash: Some(lock12.to_string()),
            repo: Some(format!("hash:{repo8}")),
            saved_name: None,
            resources: Some(resources),
        });
    }
    if let Some(rest) = name.strip_prefix("offrig-saved-") {
        let mut parts = rest.splitn(5, '-');
        let arch = parse_arch_token(parts.next()?)?;
        let env_tok = parts.next()?;
        let lock_tok = parts.next()?;
        let repo_tok = parts.next()?;
        let saved_name = parts.next()?;

        let env_hash = if env_tok == "none" {
            String::new()
        } else if is_lower_hex_exact(env_tok, 12) {
            env_tok.to_string()
        } else {
            return None;
        };
        let lock_hash = if lock_tok == "none" {
            None
        } else if is_lower_hex_exact(lock_tok, 12) {
            Some(lock_tok.to_string())
        } else {
            return None;
        };
        let repo = if repo_tok == "none" {
            None
        } else if is_lower_hex_exact(repo_tok, 8) {
            Some(format!("hash:{repo_tok}"))
        } else {
            return None;
        };
        validate_instavm_saved_snapshot_name(saved_name).ok()?;
        return Some(ParsedInstaVmSnapshotName {
            kind: SnapshotKind::Saved,
            arch,
            env_hash,
            lock_hash,
            repo,
            saved_name: Some(saved_name.to_string()),
            resources: None,
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Wire DTOs (`https://api.instavm.io/openapi.json` + live-verified Gate 1–8)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ErrorBodyDto {
    #[serde(default)]
    detail: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl ErrorBodyDto {
    fn extract_message(&self) -> Option<String> {
        if let Some(ref detail) = self.detail {
            match detail {
                serde_json::Value::String(s) if !s.trim().is_empty() => return Some(s.clone()),
                serde_json::Value::Null => {}
                other => return Some(other.to_string()),
            }
        }
        if let Some(ref err) = self.error
            && !err.trim().is_empty()
        {
            return Some(err.clone());
        }
        if let Some(ref msg) = self.message
            && !msg.trim().is_empty()
        {
            return Some(msg.clone());
        }
        None
    }
}

#[derive(Debug, Serialize)]
struct SnapshotBuildArgsDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    extra_apt_packages: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_size_gb: Option<u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    envs: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    post_build_cmd: Option<String>,
}

#[derive(Debug, Serialize)]
struct SnapshotCreateRequestDto {
    oci_image: String,
    name: String,
    vcpu_count: u32,
    memory_mb: u64,
    #[serde(rename = "type")]
    snapshot_type: &'static str,
    build_args: SnapshotBuildArgsDto,
}

#[derive(Debug, Clone, Deserialize)]
struct SnapshotInfoDto {
    #[serde(rename = "id", alias = "snapshot_id")]
    snapshot_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(rename = "type", default)]
    snapshot_type: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SnapshotListEnvelopeDto {
    Wrapped { snapshots: Vec<SnapshotInfoDto> },
    Bare(Vec<SnapshotInfoDto>),
}

impl SnapshotListEnvelopeDto {
    fn into_vec(self) -> Vec<SnapshotInfoDto> {
        match self {
            Self::Wrapped { snapshots } => snapshots,
            Self::Bare(v) => v,
        }
    }
}

#[derive(Debug, Serialize)]
struct VmSnapshotRequestDto {
    name: String,
}

#[derive(Debug, Deserialize)]
struct VmSnapshotResponseDto {
    snapshot_id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    last_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct VmCreateRequestDto {
    snapshot_id: String,
    vcpu_count: u32,
    memory_mb: u64,
    vm_lifetime_seconds: serde_json::Value,
    auto_suspend: bool,
    auto_resume: bool,
    snapshot_on_terminate: bool,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct VmInfoResponseDto {
    #[serde(alias = "sandbox_id")]
    vm_id: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default, alias = "start_time")]
    started_at: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
    #[serde(default)]
    vcpu_count: Option<u32>,
    #[serde(default)]
    memory_mb: Option<u64>,
    #[serde(default, alias = "template_id")]
    snapshot_id: Option<String>,
    #[serde(default)]
    successor_vm_id: Option<String>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, serde_json::Value>>,
}

impl VmInfoResponseDto {
    fn metadata_strings(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(ref map) = self.metadata {
            for (k, v) in map {
                match v {
                    serde_json::Value::String(s) => {
                        out.insert(k.clone(), s.clone());
                    }
                    serde_json::Value::Bool(b) => {
                        out.insert(k.clone(), b.to_string());
                    }
                    serde_json::Value::Number(n) => {
                        out.insert(k.clone(), n.to_string());
                    }
                    _ => {}
                }
            }
        }
        out
    }

    fn effective_created_at(&self) -> Option<String> {
        self.created_at.clone().or_else(|| self.started_at.clone())
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SessionSandboxesEnvelopeDto {
    Sandboxes { sandboxes: Vec<VmInfoResponseDto> },
    Vms { vms: Vec<VmInfoResponseDto> },
    Bare(Vec<VmInfoResponseDto>),
}

impl SessionSandboxesEnvelopeDto {
    fn into_vec(self) -> Vec<VmInfoResponseDto> {
        match self {
            Self::Sandboxes { sandboxes } => sandboxes,
            Self::Vms { vms } => vms,
            Self::Bare(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
struct VmResumeResponseDto {
    #[serde(alias = "sandbox_id")]
    vm_id: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TerminationStatusDto {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    cleanup_complete: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct SshKeyItemDto {
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SshKeyListEnvelopeDto {
    Wrapped { keys: Vec<SshKeyItemDto> },
    Bare(Vec<SshKeyItemDto>),
}

impl SshKeyListEnvelopeDto {
    fn into_vec(self) -> Vec<SshKeyItemDto> {
        match self {
            Self::Wrapped { keys } => keys,
            Self::Bare(v) => v,
        }
    }
}

#[derive(Debug, Serialize)]
struct RegisterSshKeyRequestDto {
    public_key: String,
}

struct ValidatedBasePlan {
    oci_image: String,
    docker_mode: DockerMode,
    packages: Vec<String>,
    mise_files: Vec<(String, Vec<u8>)>,
    setup: Option<String>,
    is_curated: bool,
    profile: InstaVmResourceProfile,
}

#[derive(Debug, Clone)]
struct SshAuthFiles {
    priv_key: PathBuf,
    known_hosts: PathBuf,
}

#[derive(Debug, Clone)]
struct VmHint {
    vm_id: String,
    session_id: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum RetryPolicy {
    Idempotent,
    IdempotencyKey,
    SnapshotRateLimit,
    NoRetry,
}

#[derive(Debug, Clone, Copy)]
enum NotFoundKind<'a> {
    Sandbox(&'a str),
    Snapshot(&'a str),
    Generic,
}

// ---------------------------------------------------------------------------
// `InstaVmProvider`
// ---------------------------------------------------------------------------

pub struct InstaVmProvider {
    cfg: InstaVmProviderConfig,
    client: Client,
    timeouts: InstaVmRuntimeLimits,
    /// Self-healing hint map: logical `SandboxId` -> latest observed `(vm_id, session_id, ssh_host)`.
    vm_hints: RwLock<HashMap<String, VmHint>>,
    /// Cached normalized SSH public key body once verified registered on InstaVM.
    registered_pubkey: tokio::sync::Mutex<Option<String>>,
    /// Per-VM upload serialization so concurrent streams don't race binary upload.
    upload_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl InstaVmProvider {
    pub fn new(cfg: InstaVmProviderConfig) -> Result<Self, ProviderError> {
        if let Some(idle) = cfg.idle_minutes {
            validate_instavm_idle_minutes(idle, &cfg.rig_name).map_err(ProviderError::Other)?;
        }
        let timeouts = InstaVmRuntimeLimits::from_env()?;
        let client = super::http_client_builder()
            .connect_timeout(timeouts.http.min(Duration::from_secs(15)))
            .timeout(timeouts.http)
            .user_agent(format!("offrig/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed constructing InstaVM HTTP client: {err}"))
            })?;
        Ok(Self {
            cfg,
            client,
            timeouts,
            vm_hints: RwLock::new(HashMap::new()),
            registered_pubkey: tokio::sync::Mutex::new(None),
            upload_locks: Mutex::new(HashMap::new()),
        })
    }

    fn effective_idle_minutes(&self) -> u64 {
        self.cfg.idle_minutes.unwrap_or(DEFAULT_REMOTE_IDLE_MINUTES)
    }

    fn effective_hold_cap_minutes(&self, metadata: &BTreeMap<String, String>) -> u64 {
        let raw = metadata
            .get(LBL_HOLD_CAP_MINUTES)
            .and_then(|s| s.parse::<u64>().ok())
            .or(self.cfg.hold_cap_minutes)
            .unwrap_or(DEFAULT_HOLD_CAP_MINUTES);
        if raw == 0 {
            self.effective_idle_minutes()
        } else {
            raw
        }
    }

    fn effective_ssh_bin(&self) -> String {
        self.cfg.ssh_bin.clone().unwrap_or_else(resolve_ssh_bin)
    }

    fn effective_ssh_keygen_bin(&self) -> String {
        self.cfg
            .ssh_keygen_bin
            .clone()
            .unwrap_or_else(resolve_ssh_keygen_bin)
    }

    fn redact(&self, text: &str) -> String {
        redact_instavm_text(text, self.cfg.api_key.expose())
    }

    fn endpoint_url(&self, path: &str) -> String {
        let base = self.cfg.api_url.trim_end_matches('/');
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    fn remember_hint(&self, logical_id: &str, dto: &VmInfoResponseDto) {
        if let Ok(mut guard) = self.vm_hints.write() {
            guard.insert(
                logical_id.to_string(),
                VmHint {
                    vm_id: dto.vm_id.clone(),
                    session_id: dto.session_id.clone(),
                },
            );
        }
    }

    fn remember_hint_parts(&self, logical_id: &str, vm_id: String, session_id: Option<String>) {
        if let Ok(mut guard) = self.vm_hints.write() {
            guard.insert(logical_id.to_string(), VmHint { vm_id, session_id });
        }
    }

    fn forget_hint(&self, logical_id: &str) {
        if let Ok(mut guard) = self.vm_hints.write() {
            guard.remove(logical_id);
        }
    }

    fn vm_upload_lock(&self, vm_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .upload_locks
            .lock()
            .expect("instavm upload_locks mutex");
        Arc::clone(
            guard
                .entry(vm_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        policy: RetryPolicy,
        request_timeout: Option<TimeoutBudget>,
    ) -> Result<(StatusCode, String), ProviderError> {
        const GENERAL_BACKOFFS_MS: [u64; 3] = [250, 750, 1500];
        const SNAP_429_BACKOFFS_MS: [u64; 2] = [2_000, 5_000];
        let max_attempts = match policy {
            RetryPolicy::NoRetry => 1,
            RetryPolicy::SnapshotRateLimit => 3,
            RetryPolicy::Idempotent | RetryPolicy::IdempotencyKey => 4,
        };
        let idempotency_key = matches!(policy, RetryPolicy::IdempotencyKey).then(generate_uuid_v4);
        let url = self.endpoint_url(path);
        let eff_budget = request_timeout.unwrap_or(TimeoutBudget {
            duration: self.timeouts.http,
            limit_name: "instavm_http_timeout",
            env_var: ENV_INSTAVM_HTTP_TIMEOUT_SECS,
        });

        for attempt in 0..max_attempts {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .timeout(eff_budget.duration)
                .header(HDR_API_KEY, self.cfg.api_key.expose())
                .header(reqwest::header::ACCEPT, "application/json");
            if let Some(ref key) = idempotency_key {
                req = req.header(HDR_IDEMPOTENCY_KEY, key.as_str());
            }
            if let Some(json_body) = body {
                req = req.json(json_body);
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let retry_after_secs = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let text = resp.text().await.unwrap_or_default();

                    let retryable = match policy {
                        RetryPolicy::NoRetry => false,
                        RetryPolicy::SnapshotRateLimit => {
                            status == StatusCode::TOO_MANY_REQUESTS
                                && retry_after_secs
                                    .is_none_or(|s| s <= MAX_RETRYABLE_RETRY_AFTER_SECS)
                        }
                        RetryPolicy::Idempotent | RetryPolicy::IdempotencyKey => {
                            is_retryable_status(status, retry_after_secs)
                        }
                    };

                    if retryable && attempt + 1 < max_attempts {
                        let delay = match retry_after_secs {
                            Some(0) => Duration::from_millis(50),
                            Some(s) => Duration::from_secs(s.min(MAX_RETRYABLE_RETRY_AFTER_SECS)),
                            None => match policy {
                                RetryPolicy::SnapshotRateLimit => Duration::from_millis(
                                    SNAP_429_BACKOFFS_MS
                                        [attempt.min(SNAP_429_BACKOFFS_MS.len() - 1)],
                                ),
                                _ => Duration::from_millis(
                                    GENERAL_BACKOFFS_MS[attempt.min(GENERAL_BACKOFFS_MS.len() - 1)],
                                ),
                            },
                        };
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok((status, text));
                }
                Err(err) => {
                    let can_retry = matches!(
                        policy,
                        RetryPolicy::Idempotent | RetryPolicy::IdempotencyKey
                    ) && attempt + 1 < max_attempts;
                    if err.is_timeout() && !can_retry {
                        return Err(eff_budget.to_error());
                    }
                    if can_retry {
                        tokio::time::sleep(Duration::from_millis(
                            GENERAL_BACKOFFS_MS[attempt.min(GENERAL_BACKOFFS_MS.len() - 1)],
                        ))
                        .await;
                        continue;
                    }
                    let msg = self.redact(&err.to_string());
                    return Err(ProviderError::Transport(format!(
                        "InstaVM HTTP request `{method} {path}` failed: {msg}"
                    )));
                }
            }
        }
        unreachable!("retry loop always returns")
    }

    fn map_http_error(
        &self,
        status: StatusCode,
        body: &str,
        context: &str,
        not_found_kind: NotFoundKind<'_>,
    ) -> ProviderError {
        let parsed = serde_json::from_str::<ErrorBodyDto>(body).ok();
        let raw_msg = parsed
            .as_ref()
            .and_then(ErrorBodyDto::extract_message)
            .unwrap_or_else(|| body.to_string());
        let preview = truncate_and_redact(&raw_msg, MAX_ERROR_BODY_CHARS, |s| self.redact(s));
        let lower = preview.to_ascii_lowercase();

        match status {
            StatusCode::UNAUTHORIZED => {
                let msg = format!(
                    "InstaVM API authentication failed (401) on {context} using `{}`: {preview}",
                    self.cfg.api_key_descriptor
                );
                if context == "probe" {
                    ProviderError::DaemonUnreachable(msg)
                } else {
                    ProviderError::Transport(msg)
                }
            }
            StatusCode::FORBIDDEN => {
                if context == "probe" {
                    return ProviderError::DaemonUnreachable(format!(
                        "InstaVM API authorization failed (403) on probe using `{}`: {preview}",
                        self.cfg.api_key_descriptor
                    ));
                }
                if lower.contains("cpu") || lower.contains("vcpu") || lower.contains("core") {
                    return ProviderError::InvalidResource(format!(
                        "InstaVM plan limit rejected {context} (403): {preview} \
                         (InstaVM Free tier is locked to `cpu = 2`; set `[resources].cpu = 2` \
                         or upgrade to InstaVM Pro)"
                    ));
                }
                ProviderError::Transport(format!(
                    "InstaVM authorization/plan quota error (403) on {context} using `{}`: {preview} \
                     (note: InstaVM Free tier limits accounts to 5 concurrent active VMs and 2 vCPU)",
                    self.cfg.api_key_descriptor
                ))
            }
            StatusCode::TOO_MANY_REQUESTS => ProviderError::Transport(format!(
                "InstaVM rate limit exceeded (429) on {context}: {preview} \
                 (note: InstaVM Free tier enforces a shared 2/min snapshot rate limit across \
                 Base, Deps, and Saved Snapshots; wait ~60 s and retry)"
            )),
            StatusCode::NOT_FOUND => match not_found_kind {
                NotFoundKind::Sandbox(id) => ProviderError::SandboxNotFound(id.to_string()),
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotNotFound(id.to_string()),
                NotFoundKind::Generic => {
                    ProviderError::Other(format!("InstaVM {context} returned 404: {preview}"))
                }
            },
            StatusCode::CONFLICT => match not_found_kind {
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotInUse(id.to_string()),
                _ => ProviderError::Other(format!("InstaVM {context} conflict (409): {preview}")),
            },
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                if let NotFoundKind::Snapshot(id) = not_found_kind
                    && (lower.contains("in use")
                        || lower.contains("in_use")
                        || lower.contains("referenced")
                        || lower.contains("running vm")
                        || lower.contains("attached"))
                {
                    return ProviderError::SnapshotInUse(id.to_string());
                }
                if context.contains("base_snapshot") {
                    ProviderError::ImageBuild(format!(
                        "InstaVM {context} rejected ({status}): {preview}"
                    ))
                } else if lower.contains("vcpu")
                    || lower.contains("memory")
                    || lower.contains("disk")
                    || lower.contains("resource")
                {
                    ProviderError::InvalidResource(format!(
                        "InstaVM {context} rejected ({status}): {preview}"
                    ))
                } else {
                    ProviderError::Other(format!("InstaVM {context} failed ({status}): {preview}"))
                }
            }
            _ => ProviderError::Other(format!("InstaVM {context} failed ({status}): {preview}")),
        }
    }

    // -----------------------------------------------------------------------
    // Snapshot inventory & Layer-0 helpers
    // -----------------------------------------------------------------------

    fn validate_base_snapshot_spec(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<ValidatedBasePlan, ProviderError> {
        if spec.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "instavm",
                operation: format!(
                    "Firecracker microVMs support `x86_64` only (requested `{}`)",
                    spec.arch.as_str()
                )
                .into(),
            });
        }
        let profile = validate_instavm_resources(&spec.resources)?;
        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => Ok(ValidatedBasePlan {
                oci_image: curated_ubuntu_2404_oci_image(),
                docker_mode: DockerMode::Off,
                packages: Vec::new(),
                mise_files: Vec::new(),
                setup: None,
                is_curated: true,
                profile,
            }),
            BaseSnapshotBuild::CuratedDerived {
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                if *docker_mode == DockerMode::Host {
                    return Err(ProviderError::Unsupported {
                        provider: "instavm",
                        operation: "`docker = \"host\"` (ADR-0005; use `docker = \"dind\"` or `\"off\"`)"
                            .into(),
                    });
                }
                Ok(ValidatedBasePlan {
                    oci_image: curated_ubuntu_2404_oci_image(),
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                    is_curated: true,
                    profile,
                })
            }
            BaseSnapshotBuild::CustomImage {
                image,
                docker_mode,
                packages,
                mise_files,
                setup,
            } => {
                if *docker_mode == DockerMode::Host {
                    return Err(ProviderError::Unsupported {
                        provider: "instavm",
                        operation: "`docker = \"host\"` (ADR-0005; use `docker = \"dind\"` or `\"off\"`)"
                            .into(),
                    });
                }
                let validated = validate_instavm_oci_image(image)?;
                Ok(ValidatedBasePlan {
                    oci_image: validated,
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                    is_curated: false,
                    profile,
                })
            }
            BaseSnapshotBuild::CustomDockerfile { .. } => Err(ProviderError::Unsupported {
                provider: "instavm",
                operation: "`env.dockerfile` builds in v1 (InstaVM `POST /v1/snapshots` builds \
                            from a pinned Debian/Ubuntu OCI image + `build_args`; use `[env].image`, \
                            `[env].packages`, `mise.toml`, and `[env].setup` instead)"
                    .into(),
            }),
        }
    }

    async fn fetch_raw_snapshots(&self) -> Result<Vec<SnapshotInfoDto>, ProviderError> {
        let (status, body) = self
            .send_request(
                Method::GET,
                "/v1/snapshots",
                None,
                RetryPolicy::Idempotent,
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "list_snapshots",
                NotFoundKind::Generic,
            ));
        }
        let env: SnapshotListEnvelopeDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid InstaVM /v1/snapshots JSON: {err}"))
        })?;
        Ok(env.into_vec())
    }

    async fn poll_snapshot_ready(
        &self,
        snapshot_id: &str,
        budget: TimeoutBudget,
        context: &str,
    ) -> Result<SnapshotInfoDto, ProviderError> {
        let deadline = Instant::now() + budget.duration;
        let path = format!("/v1/snapshots/{}", pct_encode_segment(snapshot_id));
        let mut poll_ms = 1_000u64;
        loop {
            let (status, body) = self
                .send_request(Method::GET, &path, None, RetryPolicy::Idempotent, None)
                .await?;
            if !status.is_success() {
                return Err(self.map_http_error(
                    status,
                    &body,
                    context,
                    NotFoundKind::Snapshot(snapshot_id),
                ));
            }
            let dto: SnapshotInfoDto = serde_json::from_str(&body).map_err(|err| {
                ProviderError::Other(format!("invalid InstaVM snapshot status JSON: {err}"))
            })?;
            let st = dto.status.to_ascii_lowercase();
            if st == "ready" {
                return Ok(dto);
            }
            if matches!(st.as_str(), "failed" | "error") {
                let err_detail = dto
                    .last_error
                    .as_deref()
                    .map(|s| self.redact(s))
                    .unwrap_or_else(|| "unknown build error".to_string());
                return Err(ProviderError::ImageBuild(format!(
                    "InstaVM Snapshot `{snapshot_id}` build failed: {err_detail}"
                )));
            }
            if Instant::now() >= deadline {
                return Err(budget.to_error());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(Duration::from_millis(poll_ms).min(remaining)).await;
            poll_ms = (poll_ms + 1_000).min(5_000);
        }
    }

    // -----------------------------------------------------------------------
    // VM resolution & lifecycle helpers
    // -----------------------------------------------------------------------

    async fn get_vm_by_raw_id(
        &self,
        vm_id: &str,
        logical_id_for_err: &str,
    ) -> Result<VmInfoResponseDto, ProviderError> {
        let path = format!("/v1/vms/{}", pct_encode_segment(vm_id));
        let (status, body) = self
            .send_request(Method::GET, &path, None, RetryPolicy::Idempotent, None)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "get_vm",
                NotFoundKind::Sandbox(logical_id_for_err),
            ));
        }
        serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid InstaVM /v1/vms/{{id}} JSON: {err}"))
        })
    }

    async fn query_sandboxes_by_metadata(
        &self,
        metadata_filter: &serde_json::Value,
        limit: usize,
    ) -> Result<Vec<VmInfoResponseDto>, ProviderError> {
        let meta_json = serde_json::to_string(metadata_filter).map_err(|err| {
            ProviderError::Other(format!("failed serializing metadata filter: {err}"))
        })?;
        let path = format!(
            "/v1/sessions/sandboxes?metadata={}&limit={limit}",
            pct_encode_segment(&meta_json)
        );
        let (status, body) = self
            .send_request(Method::GET, &path, None, RetryPolicy::Idempotent, None)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "list_sandboxes",
                NotFoundKind::Generic,
            ));
        }
        let env: SessionSandboxesEnvelopeDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!(
                "invalid InstaVM /v1/sessions/sandboxes JSON: {err}"
            ))
        })?;
        Ok(env.into_vec())
    }

    /// Resolve a stable logical `SandboxId` (`offrig-sb-...`) to its current live/suspended
    /// InstaVM `VmInfoResponseDto`, self-healing across `resume`-minted `vm_id`s and separate
    /// CLI/Local-daemon processes via `successor_vm_id` traversal and `?metadata=` lookup.
    async fn resolve_vm(&self, logical_id: &SandboxId) -> Result<VmInfoResponseDto, ProviderError> {
        let cached = self
            .vm_hints
            .read()
            .ok()
            .and_then(|g| g.get(&logical_id.0).cloned());

        if let Some(hint) = cached {
            let mut cur_id = hint.vm_id;
            for _ in 0..MAX_SUCCESSOR_HOPS {
                match self.get_vm_by_raw_id(&cur_id, &logical_id.0).await {
                    Ok(dto) => {
                        if let Some(ref next_id) = dto.successor_vm_id
                            && !next_id.is_empty()
                            && next_id != &cur_id
                        {
                            cur_id = next_id.clone();
                            continue;
                        }
                        if is_live_or_suspended_vm_status(&dto.status) {
                            self.remember_hint(&logical_id.0, &dto);
                            return Ok(dto);
                        }
                        break;
                    }
                    Err(ProviderError::SandboxNotFound(_)) => break,
                    Err(err) => return Err(err),
                }
            }
        }

        // Refresh from control plane using logical `dev.offrig.sandbox_id` metadata filter.
        let filter = serde_json::json!({
            LBL_MANAGED: "true",
            LBL_SANDBOX_ID: logical_id.0,
        });
        let candidates = self.query_sandboxes_by_metadata(&filter, 100).await?;
        let mut live: Vec<VmInfoResponseDto> = candidates
            .into_iter()
            .filter(|dto| {
                dto.successor_vm_id.as_deref().is_none_or(str::is_empty)
                    && is_live_or_suspended_vm_status(&dto.status)
                    && dto
                        .metadata_strings()
                        .get(LBL_SANDBOX_ID)
                        .is_some_and(|v| v == &logical_id.0)
            })
            .collect();
        live.sort_by(|a, b| {
            b.effective_created_at()
                .cmp(&a.effective_created_at())
                .then_with(|| b.vm_id.cmp(&a.vm_id))
        });

        if let Some(best) = live.into_iter().next() {
            // Hydrate via `GET /v1/vms/{vm_id}` so we get `ssh_host`, `session_id`, and latest status.
            let hydrated = match self.get_vm_by_raw_id(&best.vm_id, &logical_id.0).await {
                Ok(mut full) => {
                    if full.metadata.is_none() {
                        full.metadata = best.metadata;
                    }
                    if full.session_id.is_none() {
                        full.session_id = best.session_id;
                    }
                    full
                }
                Err(_) => best,
            };
            if is_live_or_suspended_vm_status(&hydrated.status) {
                self.remember_hint(&logical_id.0, &hydrated);
                return Ok(hydrated);
            }
        }

        self.forget_hint(&logical_id.0);
        Err(ProviderError::SandboxNotFound(logical_id.0.clone()))
    }

    async fn wait_vm_status(
        &self,
        vm_id: &str,
        logical_id: &str,
        target_states: &[&str],
        budget: TimeoutBudget,
        context: &str,
    ) -> Result<VmInfoResponseDto, ProviderError> {
        let deadline = Instant::now() + budget.duration;
        let mut poll_ms = 500u64;
        loop {
            let dto = self.get_vm_by_raw_id(vm_id, logical_id).await?;
            let st = dto.status.to_ascii_lowercase();
            if target_states.iter().any(|t| *t == st) {
                self.remember_hint(logical_id, &dto);
                return Ok(dto);
            }
            if is_terminal_vm_status(&st) {
                return Err(ProviderError::Other(format!(
                    "InstaVM Sandbox `{logical_id}` (vm `{vm_id}`) entered terminal state `{}` during {context}",
                    dto.status
                )));
            }
            if Instant::now() >= deadline {
                return Err(budget.to_error());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(Duration::from_millis(poll_ms).min(remaining)).await;
            poll_ms = (poll_ms + 500).min(2_500);
        }
    }

    async fn resume_vm(
        &self,
        logical_id: &SandboxId,
        suspended_dto: &VmInfoResponseDto,
    ) -> Result<VmInfoResponseDto, ProviderError> {
        let path = format!(
            "/v1/vms/{}/resume?wait=true",
            pct_encode_segment(&suspended_dto.vm_id)
        );
        let (status, body) = self
            .send_request(
                Method::POST,
                &path,
                None,
                RetryPolicy::NoRetry,
                Some(TimeoutBudget {
                    duration: self.timeouts.sandbox.max(self.timeouts.http),
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                }),
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "start_sandbox (resume)",
                NotFoundKind::Sandbox(&logical_id.0),
            ));
        }
        let resumed: VmResumeResponseDto = serde_json::from_str(&body)
            .map_err(|err| ProviderError::Other(format!("invalid InstaVM /resume JSON: {err}")))?;
        self.remember_hint_parts(
            &logical_id.0,
            resumed.vm_id.clone(),
            resumed
                .session_id
                .or_else(|| suspended_dto.session_id.clone()),
        );
        let st = resumed.status.as_deref().unwrap_or("").to_ascii_lowercase();
        if matches!(st.as_str(), "active" | "running")
            && let Ok(full) = self.get_vm_by_raw_id(&resumed.vm_id, &logical_id.0).await
        {
            self.remember_hint(&logical_id.0, &full);
            return Ok(full);
        }
        self.wait_vm_status(
            &resumed.vm_id,
            &logical_id.0,
            &["active", "running"],
            TimeoutBudget {
                duration: self.timeouts.sandbox,
                limit_name: "instavm_sandbox_timeout",
                env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
            },
            "resume",
        )
        .await
    }

    fn vm_dto_to_sandbox_info(&self, dto: &VmInfoResponseDto) -> Option<SandboxInfo> {
        let labels = dto.metadata_strings();
        if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
            return None;
        }
        let logical_id = labels.get(LBL_SANDBOX_ID)?.clone();
        let kind = labels
            .get(LBL_KIND)
            .and_then(|s| SandboxKind::from_label(s))
            .unwrap_or(SandboxKind::Sandbox);
        let state = map_vm_status_to_sandbox_state(&dto.status)?;
        let env_hash = labels.get(LBL_ENV_HASH).cloned().unwrap_or_default();
        let lock_hash = labels.get(LBL_LOCK_HASH).cloned().unwrap_or_default();
        let worktree_hash = labels.get(LBL_WORKTREE).cloned().unwrap_or_default();
        let worktree_path = labels.get(LBL_WORKTREE_PATH).cloned();
        let repo_id = labels.get(LBL_REPO).cloned();
        let image = labels.get(LBL_SNAPSHOT).cloned();
        let image_id = labels
            .get(LBL_SNAPSHOT_ID)
            .cloned()
            .or_else(|| dto.snapshot_id.clone());
        let arch = labels
            .get(LBL_ARCH)
            .and_then(|s| TargetArch::parse(s))
            .or(Some(TargetArch::X86_64));
        let docker_mode = labels
            .get(LBL_DOCKER_MODE)
            .and_then(|s| parse_docker_mode(s))
            .unwrap_or(DockerMode::Off);
        let name = labels
            .get(LBL_NAME)
            .cloned()
            .unwrap_or_else(|| logical_id.clone());
        let cpu = dto
            .vcpu_count
            .or_else(|| labels.get(LBL_CPU).and_then(|s| s.parse::<u32>().ok()))
            .unwrap_or(DEFAULT_INSTAVM_CPU);
        let memory_mib = dto
            .memory_mb
            .or_else(|| {
                labels
                    .get(LBL_MEMORY_MIB)
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(DEFAULT_INSTAVM_MEMORY_MIB);
        let disk_mib = labels
            .get(LBL_DISK_MIB)
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&d| d > 0);
        let resources = ResourceSpec {
            cpu: Some(cpu),
            memory_mib: Some(memory_mib),
            disk_mib,
        };
        Some(SandboxInfo {
            id: SandboxId(logical_id),
            name,
            kind,
            state,
            env_hash,
            lock_hash,
            applied_lock_hash: None,
            worktree_hash,
            worktree_path,
            repo_id,
            image,
            image_id,
            arch,
            created_at: dto.effective_created_at(),
            resources,
            docker_mode,
            labels,
        })
    }

    // -----------------------------------------------------------------------
    // Isolated SSH keypair, account registration, & OpenSSH exec helpers
    // -----------------------------------------------------------------------

    async fn ensure_ssh_key_ready(
        &self,
        force_verify: bool,
    ) -> Result<SshAuthFiles, ProviderError> {
        let keygen_bin = self.effective_ssh_keygen_bin();
        let (priv_key, pub_line, known_hosts) =
            ensure_managed_instavm_ssh_keypair(&keygen_bin, self.cfg.cache_dir.as_deref()).await?;
        let normalized = normalize_ssh_pubkey(&pub_line)?;

        let mut cached = self.registered_pubkey.lock().await;
        if !force_verify && cached.as_deref() == Some(normalized.as_str()) {
            return Ok(SshAuthFiles {
                priv_key,
                known_hosts,
            });
        }

        // Check existing account keys first (`GET /v1/ssh-keys`).
        let (get_status, get_body) = self
            .send_request(
                Method::GET,
                "/v1/ssh-keys",
                None,
                RetryPolicy::Idempotent,
                None,
            )
            .await?;
        if !get_status.is_success() {
            return Err(self.map_http_error(
                get_status,
                &get_body,
                "list_ssh_keys",
                NotFoundKind::Generic,
            ));
        }
        let existing: SshKeyListEnvelopeDto = serde_json::from_str(&get_body).map_err(|err| {
            ProviderError::Other(format!("invalid InstaVM /v1/ssh-keys JSON: {err}"))
        })?;
        let already_present = existing.into_vec().into_iter().any(|item| {
            let raw = item.public_key.as_deref().or(item.key.as_deref());
            raw.and_then(|k| normalize_ssh_pubkey(k).ok())
                .is_some_and(|n| n == normalized)
        });

        if !already_present {
            let key_comment = format_instavm_ssh_key_name(&normalized);
            let payload = serde_json::to_value(RegisterSshKeyRequestDto {
                public_key: format!("{normalized} {key_comment}"),
            })
            .map_err(|err| {
                ProviderError::Other(format!("failed serializing /v1/ssh-keys request: {err}"))
            })?;
            let (post_status, post_body) = self
                .send_request(
                    Method::POST,
                    "/v1/ssh-keys",
                    Some(&payload),
                    RetryPolicy::Idempotent,
                    None,
                )
                .await?;
            if !post_status.is_success() && post_status != StatusCode::CONFLICT {
                return Err(self.map_http_error(
                    post_status,
                    &post_body,
                    "register_ssh_key",
                    NotFoundKind::Generic,
                ));
            }
        }

        *cached = Some(normalized);
        Ok(SshAuthFiles {
            priv_key,
            known_hosts,
        })
    }

    fn resolve_ssh_target(
        &self,
        dto: &VmInfoResponseDto,
    ) -> Result<InstaVmSshTarget, ProviderError> {
        let raw_target = dto.ssh_host.as_deref().filter(|s| !s.is_empty());
        let (user, host_port) = match raw_target {
            Some(s) => {
                if s.chars()
                    .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
                {
                    return Err(ProviderError::Transport(
                        "invalid InstaVM SSH target: must not contain control characters or non-space whitespace"
                            .to_string(),
                    ));
                }
                let trimmed = s.trim_matches(' ');
                if trimmed.is_empty() || trimmed.contains(' ') {
                    return Err(ProviderError::Transport(
                        "invalid InstaVM SSH target: must be non-empty without whitespace"
                            .to_string(),
                    ));
                }
                match trimmed.split_once('@') {
                    Some((u, h)) => {
                        if u.is_empty() || h.is_empty() {
                            return Err(ProviderError::Transport(
                                "invalid InstaVM SSH target: user and host around `@` must be non-empty"
                                    .to_string(),
                            ));
                        }
                        (u.to_string(), h.to_string())
                    }
                    None => (dto.vm_id.clone(), trimmed.to_string()),
                }
            }
            None => (dto.vm_id.clone(), self.cfg.ssh_host.clone()),
        };
        let (host, port) = parse_ssh_host_port(&host_port)?;
        validate_ssh_user("user", &user)?;
        validate_ssh_hostname("host", &host)?;
        Ok(InstaVmSshTarget { user, host, port })
    }

    fn build_ssh_command(
        &self,
        target: &InstaVmSshTarget,
        auth: &SshAuthFiles,
        remote_cmd: &str,
    ) -> Result<Command, ProviderError> {
        validate_ssh_user("user", &target.user)?;
        validate_ssh_hostname("host", &target.host)?;
        if target.port == Some(0) {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH port: port must be in 1..=65535".to_string(),
            ));
        }
        let known_hosts_str = validate_ssh_config_path("known_hosts path", &auth.known_hosts)?;
        let known_hosts_opt = if known_hosts_str.contains([' ', '\'']) {
            format!("UserKnownHostsFile=\"{known_hosts_str}\"")
        } else {
            format!("UserKnownHostsFile={known_hosts_str}")
        };
        let ssh_bin = self.effective_ssh_bin();
        let mut cmd = Command::new(&ssh_bin);
        cmd.arg("-F")
            .arg("/dev/null")
            .arg("-T")
            .arg("-e")
            .arg("none")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("IdentityAgent=none")
            .arg("-o")
            .arg("ForwardX11=no")
            .arg("-o")
            .arg("ForwardAgent=no")
            .arg("-o")
            .arg("ClearAllForwardings=yes")
            .arg("-o")
            .arg("ControlMaster=no")
            .arg("-o")
            .arg("ControlPath=none")
            .arg("-o")
            .arg("StrictHostKeyChecking=accept-new")
            .arg("-o")
            .arg(known_hosts_opt)
            .arg("-o")
            .arg("GlobalKnownHostsFile=/dev/null")
            .arg("-o")
            .arg(format!("ConnectTimeout={}", self.timeouts.ssh.as_secs()))
            .arg("-o")
            .arg("ServerAliveInterval=15")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg("-i")
            .arg(&auth.priv_key);
        if let Some(port) = target.port {
            cmd.arg("-p").arg(port.to_string());
        }
        cmd.arg("--")
            .arg(format!("{}@{}", target.user, target.host))
            .arg(remote_cmd)
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Ok(cmd)
    }

    async fn run_ssh_command_to_completion(
        &self,
        target: &InstaVmSshTarget,
        auth: &SshAuthFiles,
        remote_cmd: &str,
        stdin_bytes: Option<&[u8]>,
        budget: TimeoutBudget,
        label: &str,
    ) -> Result<String, ProviderError> {
        let mut child = self
            .build_ssh_command(target, auth, remote_cmd)?
            .spawn()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed spawning `{}` for InstaVM {label}: {err}",
                    self.effective_ssh_bin()
                ))
            })?;

        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take().ok_or_else(|| {
            ProviderError::Transport(format!("missing stdout pipe on InstaVM {label}"))
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| {
            ProviderError::Transport(format!("missing stderr pipe on InstaVM {label}"))
        })?;

        let io_fut = async {
            let write_fut = async {
                if let Some(mut s) = stdin.take() {
                    if let Some(bytes) = stdin_bytes {
                        s.write_all(bytes).await?;
                    }
                    let _ = s.shutdown().await;
                }
                io::Result::Ok(())
            };
            let read_out_fut = async {
                let mut buf = Vec::new();
                stdout.read_to_end(&mut buf).await?;
                io::Result::Ok(buf)
            };
            let read_err_fut = async {
                let mut buf = Vec::new();
                stderr.read_to_end(&mut buf).await?;
                io::Result::Ok(buf)
            };
            let (w_res, out_res, err_res) = tokio::join!(write_fut, read_out_fut, read_err_fut);
            let status = child.wait().await?;
            Ok::<_, io::Error>((w_res, out_res?, err_res?, status))
        };

        let (w_res, out_bytes, err_bytes, status) =
            match tokio::time::timeout(budget.duration, io_fut).await {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(err)) => {
                    return Err(ProviderError::Transport(format!(
                        "InstaVM SSH {label} I/O failed: {err}"
                    )));
                }
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(budget.to_error());
                }
            };

        let out_str = String::from_utf8_lossy(&out_bytes).to_string();
        let err_str = String::from_utf8_lossy(&err_bytes).to_string();
        if !status.success() {
            let redacted_err =
                truncate_and_redact(err_str.trim(), MAX_ERROR_BODY_CHARS, |s| self.redact(s));
            let redacted_out =
                truncate_and_redact(out_str.trim(), MAX_ERROR_BODY_CHARS, |s| self.redact(s));
            return Err(ProviderError::Transport(format!(
                "InstaVM SSH {label} failed ({status}): stderr={redacted_err}; stdout={redacted_out}"
            )));
        }
        if let Err(w_err) = w_res {
            return Err(ProviderError::Transport(format!(
                "InstaVM SSH {label} failed writing stdin: {w_err}"
            )));
        }
        Ok(out_str)
    }

    async fn upload_worker_over_ssh(
        &self,
        vm_id: &str,
        target: &InstaVmSshTarget,
        auth: &SshAuthFiles,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        let lock = self.vm_upload_lock(vm_id);
        let _guard = lock.lock().await;
        let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
        let cmd = build_instavm_upload_worker_cmd(nonce);
        let out = self
            .run_ssh_command_to_completion(
                target,
                auth,
                &cmd,
                Some(&sidecar.bytes),
                TimeoutBudget {
                    duration: self.timeouts.ssh.max(Duration::from_secs(60)),
                    limit_name: "instavm_ssh_timeout",
                    env_var: ENV_INSTAVM_SSH_TIMEOUT_SECS,
                },
                "offrigd upload",
            )
            .await?;
        let reported = out.trim();
        if reported != sidecar.fingerprint {
            return Err(ProviderError::Transport(format!(
                "InstaVM uploaded `offrigd` fingerprint mismatch (expected `{}`, got `{reported}`)",
                sidecar.fingerprint
            )));
        }
        Ok(())
    }

    async fn spawn_ssh_worker_bootstrap(
        &self,
        target: &InstaVmSshTarget,
        auth: &SshAuthFiles,
        remote_cmd: &str,
    ) -> Result<InstaVmBootstrapAttempt, ProviderError> {
        let mut child = self
            .build_ssh_command(target, auth, remote_cmd)?
            .spawn()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed spawning `{}` for InstaVM Worker stream: {err}",
                    self.effective_ssh_bin()
                ))
            })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            ProviderError::Transport("missing stdin pipe on InstaVM SSH subprocess".to_string())
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            ProviderError::Transport("missing stdout pipe on InstaVM SSH subprocess".to_string())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            ProviderError::Transport("missing stderr pipe on InstaVM SSH subprocess".to_string())
        })?;

        let stderr_ring: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let stderr_clone = Arc::clone(&stderr_ring);
        tokio::spawn(async move {
            let mut reader = stderr;
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut ring) = stderr_clone.lock() {
                            ring.extend_from_slice(&buf[..n]);
                            if ring.len() > SSH_STDERR_RING_LIMIT {
                                let excess = ring.len() - SSH_STDERR_RING_LIMIT;
                                ring.drain(..excess);
                            }
                        }
                    }
                }
            }
        });

        let mut line_buf = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        let deadline = Instant::now() + self.timeouts.ssh;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(ProviderError::Timeout {
                    limit: "instavm_ssh_timeout",
                    timeout_secs: self.timeouts.ssh.as_secs(),
                    env_var: ENV_INSTAVM_SSH_TIMEOUT_SECS,
                });
            }
            match tokio::time::timeout(remaining, stdout.read(&mut byte)).await {
                Ok(Ok(0)) => {
                    let status = child.wait().await.ok();
                    let err_txt = stderr_ring
                        .lock()
                        .map(|g| String::from_utf8_lossy(&g).trim().to_string())
                        .unwrap_or_default();
                    let err_clean = self.redact(&err_txt);
                    if is_ssh_auth_failure(&err_clean) {
                        return Ok(InstaVmBootstrapAttempt::AuthFailed(err_clean));
                    }
                    return Err(ProviderError::Transport(format!(
                        "InstaVM SSH bootstrap closed before `{STREAM_GO_SENTINEL}` \
                         (status={status:?}, stderr={err_clean})"
                    )));
                }
                Ok(Ok(_)) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    if line_buf.len() < 4096 {
                        line_buf.push(byte[0]);
                    }
                }
                Ok(Err(err)) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(ProviderError::Transport(format!(
                        "InstaVM SSH bootstrap read error: {err}"
                    )));
                }
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(ProviderError::Timeout {
                        limit: "instavm_ssh_timeout",
                        timeout_secs: self.timeouts.ssh.as_secs(),
                        env_var: ENV_INSTAVM_SSH_TIMEOUT_SECS,
                    });
                }
            }
        }

        let line = String::from_utf8_lossy(&line_buf)
            .trim_end_matches('\r')
            .trim()
            .to_string();
        if line == STREAM_GO_SENTINEL {
            return Ok(InstaVmBootstrapAttempt::Ready(Box::pin(SshChildStream {
                stdin,
                stdout,
                child,
            })));
        }
        if let Some(rest) = line.strip_prefix(NEED_SETUP_PREFIX) {
            let _ = child.wait().await;
            let parts: Vec<&str> = rest.split(':').collect();
            let need_upload = parts.first().copied() == Some("1");
            let need_supervisor = parts.get(1).copied() == Some("1");
            let need_docker = parts.get(2).copied() == Some("1");
            return Ok(InstaVmBootstrapAttempt::NeedSetup {
                need_upload,
                need_supervisor,
                need_docker,
            });
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        let err_txt = stderr_ring
            .lock()
            .map(|g| String::from_utf8_lossy(&g).trim().to_string())
            .unwrap_or_default();
        Err(ProviderError::Transport(format!(
            "unexpected InstaVM SSH bootstrap banner `{}` (stderr={})",
            self.redact(&line),
            self.redact(&err_txt)
        )))
    }

    async fn quiesce_vm_for_snapshot(&self, dto: &VmInfoResponseDto) -> Result<(), ProviderError> {
        let auth = self.ensure_ssh_key_ready(false).await?;
        let target = self.resolve_ssh_target(dto)?;
        let cmd = build_instavm_quiesce_cmd();
        let budget = TimeoutBudget {
            duration: self.timeouts.ssh.max(Duration::from_secs(30)),
            limit_name: "instavm_ssh_timeout",
            env_var: ENV_INSTAVM_SSH_TIMEOUT_SECS,
        };
        match self
            .run_ssh_command_to_completion(
                &target,
                &auth,
                &cmd,
                None,
                budget,
                "pre-snapshot quiesce",
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_ssh_auth_failure(&err.to_string()) => {
                let auth = self.ensure_ssh_key_ready(true).await?;
                self.run_ssh_command_to_completion(
                    &target,
                    &auth,
                    &cmd,
                    None,
                    budget,
                    "pre-snapshot quiesce (retry)",
                )
                .await?;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn open_worker_stream_with_retry(
        &self,
        dto: &VmInfoResponseDto,
        info: &SandboxInfo,
        sidecar: &WorkerSidecar,
        force_key_reverify: bool,
    ) -> Result<BoxedStream, ProviderError> {
        let auth = self.ensure_ssh_key_ready(force_key_reverify).await?;
        let target = self.resolve_ssh_target(dto)?;
        let enable_dind = info.docker_mode == DockerMode::Dind;
        let hold_cap = self.effective_hold_cap_minutes(&info.labels);
        let bootstrap_cmd = build_instavm_bootstrap_cmd(&sidecar.fingerprint, enable_dind);

        let mut last_bootstrap_err: Option<ProviderError> = None;
        let mut attempt_result: Option<InstaVmBootstrapAttempt> = None;
        for attempt in 0..3u32 {
            match self
                .spawn_ssh_worker_bootstrap(&target, &auth, &bootstrap_cmd)
                .await
            {
                Ok(res) => {
                    attempt_result = Some(res);
                    break;
                }
                Err(err) if attempt < 2 && is_transient_ssh_boot_error(&err) => {
                    last_bootstrap_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(1_500 * u64::from(attempt + 1))).await;
                }
                Err(err) => return Err(err),
            }
        }
        let bootstrap_attempt = match attempt_result {
            Some(res) => res,
            None => {
                return Err(last_bootstrap_err.unwrap_or_else(|| {
                    ProviderError::Transport("InstaVM SSH bootstrap failed".to_string())
                }));
            }
        };

        match bootstrap_attempt {
            InstaVmBootstrapAttempt::Ready(stream) => Ok(stream),
            InstaVmBootstrapAttempt::AuthFailed(err_txt) => {
                if !force_key_reverify {
                    return Box::pin(self.open_worker_stream_with_retry(dto, info, sidecar, true))
                        .await;
                }
                Err(ProviderError::Transport(format!(
                    "InstaVM SSH authentication failed even after re-registering managed ed25519 key: {err_txt}"
                )))
            }
            InstaVmBootstrapAttempt::NeedSetup {
                need_upload,
                need_supervisor,
                need_docker,
            } => {
                if need_upload {
                    self.upload_worker_over_ssh(&dto.vm_id, &target, &auth, sidecar)
                        .await?;
                }
                if need_supervisor || (enable_dind && need_docker) {
                    let wait_for_docker = enable_dind && need_docker;
                    let ssh_timeout_secs = self.timeouts.ssh.as_secs();
                    let dind_timeout_secs = self.timeouts.dind.as_secs();
                    let sup_cmd = build_instavm_ensure_supervisor_cmd(
                        wait_for_docker,
                        hold_cap,
                        ssh_timeout_secs,
                        dind_timeout_secs,
                    );
                    let budget = if wait_for_docker {
                        TimeoutBudget {
                            duration: self
                                .timeouts
                                .dind
                                .saturating_add(self.timeouts.ssh)
                                .saturating_add(Duration::from_secs(10)),
                            limit_name: "instavm_dind_timeout",
                            env_var: ENV_INSTAVM_DIND_TIMEOUT_SECS,
                        }
                    } else {
                        TimeoutBudget {
                            duration: self.timeouts.ssh.max(Duration::from_secs(30)),
                            limit_name: "instavm_ssh_timeout",
                            env_var: ENV_INSTAVM_SSH_TIMEOUT_SECS,
                        }
                    };
                    self.run_ssh_command_to_completion(
                        &target,
                        &auth,
                        &sup_cmd,
                        None,
                        budget,
                        if wait_for_docker {
                            "supervisor + DinD startup"
                        } else {
                            "supervisor startup"
                        },
                    )
                    .await?;
                }
                let exec_cmd = build_instavm_exec_worker_cmd();
                match self
                    .spawn_ssh_worker_bootstrap(&target, &auth, &exec_cmd)
                    .await?
                {
                    InstaVmBootstrapAttempt::Ready(stream) => Ok(stream),
                    InstaVmBootstrapAttempt::AuthFailed(err_txt) => Err(ProviderError::Transport(
                        format!("InstaVM SSH authentication failed launching Worker: {err_txt}"),
                    )),
                    InstaVmBootstrapAttempt::NeedSetup { .. } => Err(ProviderError::Transport(
                        "InstaVM Worker bootstrap unexpectedly requested setup twice".to_string(),
                    )),
                }
            }
        }
    }
    async fn find_matching_base_snapshots(
        &self,
        target_name: &str,
    ) -> Result<Vec<SnapshotInfoDto>, ProviderError> {
        let existing = self.fetch_raw_snapshots().await?;
        let mut matches: Vec<SnapshotInfoDto> = existing
            .into_iter()
            .filter(|s| is_user_ready_snapshot(s) && s.name.as_deref() == Some(target_name))
            .collect();
        matches.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        Ok(matches)
    }
}

#[async_trait]
impl Provider for InstaVmProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let (status, body) = self
            .send_request(
                Method::GET,
                "/v1/sessions/sandboxes?limit=1",
                None,
                RetryPolicy::Idempotent,
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, "probe", NotFoundKind::Generic));
        }
        Ok(RigCapabilities {
            arch: TargetArch::X86_64,
            runtime_kind: ContainerRuntimeKind::InstaVm,
            runtime_version: Some("firecracker".to_string()),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: false,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            max_cpu: Some(8),
            max_memory_mib: Some(MAX_INSTAVM_MEMORY_MIB),
            max_disk_mib: Some(MAX_INSTAVM_DISK_GB * 1024),
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let plan = self.validate_base_snapshot_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let target_name =
            format_instavm_base_snapshot_name(spec.arch, &spec.env_hash, plan.profile)?;
        let matches = self.find_matching_base_snapshots(&target_name).await?;
        Ok(matches.into_iter().next().map(|hit| SnapshotRef {
            id: SnapshotId(hit.snapshot_id),
            tag: target_name,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        }))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let ValidatedBasePlan {
            oci_image,
            docker_mode,
            packages,
            mise_files,
            setup,
            is_curated,
            profile,
        } = self.validate_base_snapshot_spec(spec)?;
        let target_name = format_instavm_base_snapshot_name(spec.arch, &spec.env_hash, profile)?;

        let prior_matches = self.find_matching_base_snapshots(&target_name).await?;

        if !spec.force_rebuild
            && let Some(hit) = prior_matches.first()
        {
            return Ok(SnapshotRef {
                id: SnapshotId(hit.snapshot_id.clone()),
                tag: target_name,
                env_hash: spec.env_hash.clone(),
                arch: spec.arch,
            });
        }

        let post_build_script = render_instavm_base_post_build_script(
            is_curated,
            docker_mode,
            &packages,
            &mise_files,
            setup.as_deref(),
        );
        let post_build_b64 = base64_encode(post_build_script.as_bytes());
        let post_build_cmd = format!(
            "sh -eu -c {}",
            shell_single_quote(&format!("printf %s {post_build_b64} | base64 -d | sh -eu"))
        );

        let mut envs = BTreeMap::new();
        envs.insert("LANG".to_string(), "en_US.UTF-8".to_string());
        envs.insert("LC_ALL".to_string(), "en_US.UTF-8".to_string());
        envs.insert("OFFRIG_IN_SANDBOX".to_string(), "1".to_string());
        envs.insert(
            "PNPM_HOME".to_string(),
            "/var/cache/offrig/pnpm-home".to_string(),
        );
        envs.insert(
            "CARGO_HOME".to_string(),
            "/var/cache/offrig/cargo".to_string(),
        );
        envs.insert(
            "UV_CACHE_DIR".to_string(),
            "/var/cache/offrig/uv".to_string(),
        );
        envs.insert(
            "TURBO_CACHE_DIR".to_string(),
            "/var/cache/offrig/turbo".to_string(),
        );
        envs.insert(
            "MISE_DATA_DIR".to_string(),
            "/var/cache/offrig/mise".to_string(),
        );
        envs.insert(
            "MISE_CACHE_DIR".to_string(),
            "/var/cache/offrig/mise-cache".to_string(),
        );
        envs.insert(
            "MISE_TRUSTED_CONFIG_PATHS".to_string(),
            "/workspace".to_string(),
        );

        let req_body = SnapshotCreateRequestDto {
            oci_image,
            name: target_name.clone(),
            vcpu_count: profile.cpu,
            memory_mb: profile.memory_mib,
            snapshot_type: "user",
            build_args: SnapshotBuildArgsDto {
                // On CustomImage, always omit `extra_apt_packages` (installed via portable probe in post_build_cmd).
                extra_apt_packages: None,
                disk_size_gb: profile.disk_size_gb(),
                envs,
                post_build_cmd: Some(post_build_cmd),
            },
        };
        let payload = serde_json::to_value(&req_body).map_err(|err| {
            ProviderError::Other(format!(
                "failed serializing InstaVM POST /v1/snapshots body: {err}"
            ))
        })?;
        let (status, body) = self
            .send_request(
                Method::POST,
                "/v1/snapshots",
                Some(&payload),
                RetryPolicy::SnapshotRateLimit,
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "ensure_base_snapshot",
                NotFoundKind::Generic,
            ));
        }
        let created: SnapshotInfoDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!(
                "invalid InstaVM POST /v1/snapshots response JSON: {err}"
            ))
        })?;
        let ready = if created.status.eq_ignore_ascii_case("ready") {
            created
        } else {
            self.poll_snapshot_ready(
                &created.snapshot_id,
                TimeoutBudget {
                    duration: self.timeouts.build,
                    limit_name: "instavm_build_timeout",
                    env_var: ENV_INSTAVM_BUILD_TIMEOUT_SECS,
                },
                "ensure_base_snapshot",
            )
            .await?
        };

        // Clean up superseded snapshots on `--force` rebuild.
        for old in prior_matches {
            if old.snapshot_id != ready.snapshot_id {
                let _ = self.delete_snapshot(&SnapshotId(old.snapshot_id)).await;
            }
        }

        Ok(SnapshotRef {
            id: SnapshotId(ready.snapshot_id),
            tag: target_name,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        if !matches!(meta.kind, SnapshotKind::Deps | SnapshotKind::Saved) {
            return Err(ProviderError::Unsupported {
                provider: "instavm",
                operation: format!(
                    "capture_snapshot for kind `{}` (use ensure_base_snapshot)",
                    meta.kind.as_label()
                )
                .into(),
            });
        }

        let mut dto = self.resolve_vm(sandbox_id).await?;
        let mut was_suspended = false;
        let st = dto.status.to_ascii_lowercase();
        if matches!(st.as_str(), "suspending" | "snapshot_volume_transition") {
            dto = self
                .wait_vm_status(
                    &dto.vm_id,
                    &sandbox_id.0,
                    &["suspended"],
                    TimeoutBudget {
                        duration: self.timeouts.sandbox,
                        limit_name: "instavm_sandbox_timeout",
                        env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                    },
                    "capture_snapshot wait suspend",
                )
                .await?;
        }
        if dto.status.eq_ignore_ascii_case("suspended") {
            was_suspended = true;
            dto = self.resume_vm(sandbox_id, &dto).await?;
        }

        let labels = dto.metadata_strings();
        let snap_name = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "InstaVmProvider::capture_snapshot(Deps) requires `meta.repo`".to_string(),
                    )
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "InstaVmProvider::capture_snapshot(Deps) requires `meta.lock_hash`"
                            .to_string(),
                    )
                })?;
                let cpu = dto
                    .vcpu_count
                    .or_else(|| labels.get(LBL_CPU).and_then(|s| s.parse::<u32>().ok()))
                    .unwrap_or(DEFAULT_INSTAVM_CPU);
                let memory_mib = dto
                    .memory_mb
                    .or_else(|| {
                        labels
                            .get(LBL_MEMORY_MIB)
                            .and_then(|s| s.parse::<u64>().ok())
                    })
                    .unwrap_or(DEFAULT_INSTAVM_MEMORY_MIB);
                let disk_gb = labels
                    .get(LBL_DISK_MIB)
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|m| m.div_ceil(1024))
                    .unwrap_or(0);
                let profile = InstaVmResourceProfile {
                    cpu,
                    memory_mib,
                    disk_gb,
                };
                format_instavm_deps_snapshot_name(meta.arch, &meta.env_hash, lock, profile, repo)?
            }
            SnapshotKind::Saved => {
                let saved_name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "InstaVmProvider::capture_snapshot(Saved) requires `meta.name`".to_string(),
                    )
                })?;
                format_instavm_saved_snapshot_name(
                    meta.arch,
                    &meta.env_hash,
                    meta.lock_hash.as_deref(),
                    meta.repo.as_deref(),
                    saved_name,
                )?
            }
            SnapshotKind::Base | SnapshotKind::BaseIntermediate => unreachable!(),
        };

        // For Saved Snapshots, record any existing snapshots with the same user name for overwrite cleanup.
        let prior_saved_ids: Vec<String> = if meta.kind == SnapshotKind::Saved {
            let target_saved = meta.name.as_deref();
            self.fetch_raw_snapshots()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|s| {
                    is_user_ready_snapshot(s)
                        && s.name
                            .as_deref()
                            .and_then(parse_instavm_snapshot_name)
                            .is_some_and(|p| {
                                p.kind == SnapshotKind::Saved
                                    && p.saved_name.as_deref() == target_saved
                            })
                })
                .map(|s| s.snapshot_id)
                .collect()
        } else {
            Vec::new()
        };

        // Pre-snapshot quiesce: stop `offrigd supervisor` (and managed `dockerd`), wait for
        // workers, and clean `/run/offrig/*` so forked Sandboxes never inherit stale builder state.
        let capture_result: Result<SnapshotRef, ProviderError> = async {
            self.quiesce_vm_for_snapshot(&dto).await?;

            let path = format!(
                "/v1/vms/{}/snapshot?wait=true",
                pct_encode_segment(&dto.vm_id)
            );
            let payload = serde_json::to_value(VmSnapshotRequestDto {
                name: snap_name.clone(),
            })
            .map_err(|err| {
                ProviderError::Other(format!("failed serializing VM snapshot request: {err}"))
            })?;
            let (status, body) = self
                .send_request(
                    Method::POST,
                    &path,
                    Some(&payload),
                    RetryPolicy::SnapshotRateLimit,
                    Some(TimeoutBudget {
                        duration: self.timeouts.snapshot.max(self.timeouts.http),
                        limit_name: "instavm_snapshot_timeout",
                        env_var: ENV_INSTAVM_SNAPSHOT_TIMEOUT_SECS,
                    }),
                )
                .await?;
            if !status.is_success() {
                return Err(self.map_http_error(
                    status,
                    &body,
                    "capture_snapshot",
                    NotFoundKind::Sandbox(&sandbox_id.0),
                ));
            }
            let resp: VmSnapshotResponseDto = serde_json::from_str(&body).map_err(|err| {
                ProviderError::Other(format!("invalid InstaVM VM snapshot response JSON: {err}"))
            })?;
            let snap_id = if resp.status.eq_ignore_ascii_case("ready") || resp.status.is_empty() {
                resp.snapshot_id
            } else if resp.status.eq_ignore_ascii_case("failed") {
                let err_detail = resp
                    .last_error
                    .as_deref()
                    .map(|s| self.redact(s))
                    .unwrap_or_else(|| "unknown error".to_string());
                return Err(ProviderError::Other(format!(
                    "InstaVM VM snapshot `{}` failed: {err_detail}",
                    resp.snapshot_id
                )));
            } else {
                self.poll_snapshot_ready(
                    &resp.snapshot_id,
                    TimeoutBudget {
                        duration: self.timeouts.snapshot,
                        limit_name: "instavm_snapshot_timeout",
                        env_var: ENV_INSTAVM_SNAPSHOT_TIMEOUT_SECS,
                    },
                    "capture_snapshot",
                )
                .await?
                .snapshot_id
            };

            // Clean up superseded Saved Snapshots on `--force` overwrite.
            for old_id in prior_saved_ids {
                if old_id != snap_id {
                    let _ = self.delete_snapshot(&SnapshotId(old_id)).await;
                }
            }

            Ok(SnapshotRef {
                id: SnapshotId(snap_id),
                tag: snap_name,
                env_hash: meta.env_hash.clone(),
                arch: meta.arch,
            })
        }
        .await;

        if was_suspended {
            let _ = self.stop_sandbox(sandbox_id).await;
        }

        capture_result
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let raw = self.fetch_raw_snapshots().await?;
        let target_profile = match &filter.resources {
            Some(spec) => Some(validate_instavm_resources(spec)?),
            None => None,
        };
        let mut out = Vec::new();
        for dto in raw {
            if !is_user_ready_snapshot(&dto) {
                continue;
            }
            let Some(ref raw_name) = dto.name else {
                continue;
            };
            let Some(parsed) = parse_instavm_snapshot_name(raw_name) else {
                continue;
            };
            if let Some(kind) = filter.kind
                && parsed.kind != kind
            {
                continue;
            }
            if let Some(arch) = filter.arch
                && parsed.arch != arch
            {
                continue;
            }
            if let Some(ref env_h) = filter.env_hash
                && !hash_prefix_matches(&parsed.env_hash, env_h)
            {
                continue;
            }
            if let Some(ref lock_h) = filter.lock_hash
                && !parsed
                    .lock_hash
                    .as_deref()
                    .is_some_and(|h| hash_prefix_matches(h, lock_h))
            {
                continue;
            }
            if let Some(ref repo) = filter.repo
                && !parsed
                    .repo
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, repo))
            {
                continue;
            }
            if let Some(want_profile) = target_profile
                && let Some(snap_profile) = parsed.resources
                && snap_profile != want_profile
            {
                continue;
            }

            let mut labels = BTreeMap::new();
            labels.insert(LBL_MANAGED.to_string(), "true".to_string());
            labels.insert(LBL_KIND.to_string(), parsed.kind.as_label().to_string());
            labels.insert(LBL_ARCH.to_string(), parsed.arch.as_str().to_string());
            if !parsed.env_hash.is_empty() {
                labels.insert(LBL_ENV_HASH.to_string(), parsed.env_hash.clone());
            }
            if let Some(ref lock) = parsed.lock_hash {
                labels.insert(LBL_LOCK_HASH.to_string(), lock.clone());
            }
            if let Some(ref repo) = parsed.repo {
                labels.insert(LBL_REPO.to_string(), repo.clone());
            }
            if let Some(ref saved) = parsed.saved_name {
                labels.insert(LBL_NAME.to_string(), saved.clone());
            }
            if let Some(res) = parsed.resources {
                labels.insert("dev.offrig.resources".to_string(), res.to_token());
                if let Some(disk_mib) = res.disk_mib() {
                    labels.insert(LBL_DISK_MIB.to_string(), disk_mib.to_string());
                }
            }

            out.push(SnapshotInfo {
                id: SnapshotId(dto.snapshot_id),
                tag: raw_name.clone(),
                kind: parsed.kind,
                name: parsed.saved_name,
                env_hash: parsed.env_hash,
                parent_env_hash: None,
                repo: parsed.repo,
                lock_hash: parsed.lock_hash,
                arch: Some(parsed.arch),
                created_at: dto.created_at,
                size_bytes: dto.size_bytes,
                source_sandbox: None,
                labels,
            });
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.0.cmp(&a.id.0))
        });
        Ok(out)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let path = format!("/v1/snapshots/{}", pct_encode_segment(&id.0));
        let (status, body) = self
            .send_request(Method::DELETE, &path, None, RetryPolicy::Idempotent, None)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        Err(self.map_http_error(
            status,
            &body,
            "delete_snapshot",
            NotFoundKind::Snapshot(&id.0),
        ))
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "instavm",
                operation: "`docker = \"host\"` (ADR-0005; use `docker = \"dind\"` or `\"off\"`)"
                    .into(),
            });
        }
        if let Some(ref policy) = req.runtime_policy {
            validate_instavm_idle_minutes(policy.idle_minutes, &self.cfg.rig_name)
                .map_err(ProviderError::Other)?;
        }
        let profile = validate_instavm_resources(&req.resources)?;

        // Register the isolated ed25519 SSH keypair idempotently pre-boot.
        let _ = self.ensure_ssh_key_ready(false).await?;

        let logical_id = format_logical_sandbox_id(req.kind, &req.worktree_hash);
        let is_persistent = req.kind == SandboxKind::Sandbox;

        let mut metadata = BTreeMap::new();
        metadata.insert(LBL_MANAGED.to_string(), "true".to_string());
        metadata.insert(LBL_SANDBOX_ID.to_string(), logical_id.clone());
        metadata.insert(LBL_KIND.to_string(), req.kind.as_label().to_string());
        metadata.insert(LBL_ENV_HASH.to_string(), req.snapshot.env_hash.clone());
        metadata.insert(LBL_REPO.to_string(), req.repo_id.clone());
        metadata.insert(LBL_LOCK_HASH.to_string(), req.lock_hash.clone());
        metadata.insert(LBL_WORKTREE.to_string(), req.worktree_hash.clone());
        metadata.insert(
            LBL_WORKTREE_PATH.to_string(),
            truncate_str(&req.worktree_path, 240),
        );
        metadata.insert(LBL_ARCH.to_string(), req.snapshot.arch.as_str().to_string());
        metadata.insert(LBL_NAME.to_string(), logical_id.clone());
        metadata.insert(
            LBL_DOCKER_MODE.to_string(),
            docker_mode_label(req.docker_mode).to_string(),
        );
        metadata.insert(LBL_SNAPSHOT.to_string(), req.snapshot.tag.clone());
        metadata.insert(LBL_SNAPSHOT_ID.to_string(), req.snapshot.id.0.clone());
        metadata.insert(LBL_CPU.to_string(), profile.cpu.to_string());
        metadata.insert(LBL_MEMORY_MIB.to_string(), profile.memory_mib.to_string());
        if let Some(disk_mib) = profile.disk_mib() {
            metadata.insert(LBL_DISK_MIB.to_string(), disk_mib.to_string());
        }
        if let Some(ref policy) = req.runtime_policy {
            let hc = if policy.hold_cap_minutes == 0 {
                policy.idle_minutes
            } else {
                policy.hold_cap_minutes
            };
            metadata.insert(LBL_HOLD_CAP_MINUTES.to_string(), hc.to_string());
        }

        // Persistent Sandboxes enable `auto_suspend: true` at `vm_lifetime_seconds: "max"`
        // (`auto_resume: false`, `snapshot_on_terminate: false`); ephemeral Builders/Isolated
        // disable all three (`ADR-0024`). Never pass `vault_ids` or secrets in `env`.
        let create_body = VmCreateRequestDto {
            snapshot_id: req.snapshot.id.0.clone(),
            vcpu_count: profile.cpu,
            memory_mb: profile.memory_mib,
            vm_lifetime_seconds: serde_json::Value::String("max".to_string()),
            auto_suspend: is_persistent,
            auto_resume: false,
            snapshot_on_terminate: false,
            metadata,
        };
        let payload = serde_json::to_value(&create_body).map_err(|err| {
            ProviderError::Other(format!(
                "failed serializing InstaVM POST /v1/vms body: {err}"
            ))
        })?;
        let (status, body) = self
            .send_request(
                Method::POST,
                "/v1/vms?wait=true",
                Some(&payload),
                RetryPolicy::IdempotencyKey,
                Some(TimeoutBudget {
                    duration: self.timeouts.sandbox.max(self.timeouts.http),
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                }),
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "create_sandbox",
                NotFoundKind::Generic,
            ));
        }
        let mut created: VmInfoResponseDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid InstaVM POST /v1/vms response JSON: {err}"))
        })?;
        if created.metadata.is_none() {
            created.metadata = Some(
                create_body
                    .metadata
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                    .collect(),
            );
        }
        if created.vcpu_count.is_none() {
            created.vcpu_count = Some(profile.cpu);
        }
        if created.memory_mb.is_none() {
            created.memory_mb = Some(profile.memory_mib);
        }
        self.remember_hint(&logical_id, &created);

        let st = created.status.to_ascii_lowercase();
        let ready = if matches!(st.as_str(), "active" | "running") || st.is_empty() {
            if st.is_empty() {
                created.status = "active".to_string();
            }
            created
        } else {
            self.wait_vm_status(
                &created.vm_id,
                &logical_id,
                &["active", "running"],
                TimeoutBudget {
                    duration: self.timeouts.sandbox,
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                },
                "create_sandbox",
            )
            .await?
        };

        self.vm_dto_to_sandbox_info(&ready).ok_or_else(|| {
            ProviderError::Other(format!(
                "newly created InstaVM Sandbox `{logical_id}` missing expected offrig metadata"
            ))
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut dto = self.resolve_vm(id).await?;
        let st = dto.status.to_ascii_lowercase();
        if matches!(st.as_str(), "active" | "running") {
            return Ok(());
        }
        if matches!(st.as_str(), "starting" | "creating" | "provisioning") {
            self.wait_vm_status(
                &dto.vm_id,
                &id.0,
                &["active", "running"],
                TimeoutBudget {
                    duration: self.timeouts.sandbox,
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                },
                "start_sandbox",
            )
            .await?;
            return Ok(());
        }
        if matches!(st.as_str(), "suspending" | "snapshot_volume_transition") {
            dto = self
                .wait_vm_status(
                    &dto.vm_id,
                    &id.0,
                    &["suspended"],
                    TimeoutBudget {
                        duration: self.timeouts.sandbox,
                        limit_name: "instavm_sandbox_timeout",
                        env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                    },
                    "start_sandbox wait suspend",
                )
                .await?;
        }
        let _ = self.resume_vm(id, &dto).await?;
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let dto = self.resolve_vm(id).await?;
        let st = dto.status.to_ascii_lowercase();
        if st == "suspended" {
            return Ok(());
        }
        if matches!(st.as_str(), "suspending" | "snapshot_volume_transition") {
            self.wait_vm_status(
                &dto.vm_id,
                &id.0,
                &["suspended"],
                TimeoutBudget {
                    duration: self.timeouts.sandbox,
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                },
                "stop_sandbox",
            )
            .await?;
            return Ok(());
        }
        let path = format!("/v1/vms/{}/suspend", pct_encode_segment(&dto.vm_id));
        let (status, body) = self
            .send_request(
                Method::POST,
                &path,
                None,
                RetryPolicy::Idempotent,
                Some(TimeoutBudget {
                    duration: self.timeouts.sandbox.max(self.timeouts.http),
                    limit_name: "instavm_sandbox_timeout",
                    env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
                }),
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "stop_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        self.wait_vm_status(
            &dto.vm_id,
            &id.0,
            &["suspended"],
            TimeoutBudget {
                duration: self.timeouts.sandbox,
                limit_name: "instavm_sandbox_timeout",
                env_var: ENV_INSTAVM_SANDBOX_TIMEOUT_SECS,
            },
            "stop_sandbox",
        )
        .await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        // Ephemeral Builders/Isolated VMs disable `auto_suspend` and never `resume`, so their
        // `vm_id` cannot rotate; fast-pathing from `vm_hints` lets a short 5 s builder cleanup
        // timeout dispatch `DELETE` immediately. Persistent Sandboxes (`offrig-sb-*`) can rotate
        // `vm_id` on `resume` while ancestors remain in `status: "killed"` (where `DELETE` may
        // still return 200), so always resolve the live leaf VM via `resolve_vm` first.
        let is_ephemeral = id.0.starts_with("offrig-bld-") || id.0.starts_with("offrig-iso-");
        let cached_hint = if is_ephemeral {
            self.vm_hints
                .read()
                .ok()
                .and_then(|g| g.get(&id.0).cloned())
        } else {
            None
        };

        let (mut vm_id, mut session_id) = match cached_hint {
            Some(h) => (h.vm_id, h.session_id),
            None => match self.resolve_vm(id).await {
                Ok(dto) => (dto.vm_id, dto.session_id),
                Err(ProviderError::SandboxNotFound(_)) => {
                    self.forget_hint(&id.0);
                    return Ok(());
                }
                Err(err) => return Err(err),
            },
        };

        let path = format!("/v1/vms/{}", pct_encode_segment(&vm_id));
        let (mut status, mut body) = self
            .send_request(Method::DELETE, &path, None, RetryPolicy::Idempotent, None)
            .await?;

        // If our cached hint pointed at a superseded/404 VM, refresh once and delete the live leaf.
        if status == StatusCode::NOT_FOUND {
            self.forget_hint(&id.0);
            if let Ok(dto) = self.resolve_vm(id).await
                && dto.vm_id != vm_id
            {
                vm_id = dto.vm_id;
                session_id = dto.session_id;
                let retry_path = format!("/v1/vms/{}", pct_encode_segment(&vm_id));
                let res = self
                    .send_request(
                        Method::DELETE,
                        &retry_path,
                        None,
                        RetryPolicy::Idempotent,
                        None,
                    )
                    .await?;
                status = res.0;
                body = res.1;
            }
        }
        self.forget_hint(&id.0);
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "delete_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }

        // Best-effort poll `GET /v1/vms/termination-status/{session_id}` until cleanup finishes.
        if let Some(ref sid) = session_id
            && !sid.is_empty()
        {
            let poll_path = format!("/v1/vms/termination-status/{}", pct_encode_segment(sid));
            let deadline = Instant::now() + self.timeouts.sandbox.min(Duration::from_secs(30));
            let mut poll_ms = 200u64;
            while Instant::now() < deadline {
                match self
                    .send_request(Method::GET, &poll_path, None, RetryPolicy::NoRetry, None)
                    .await
                {
                    Ok((st, txt)) if st.is_success() => {
                        if let Ok(ts) = serde_json::from_str::<TerminationStatusDto>(&txt) {
                            let state_done = ts
                                .state
                                .as_deref()
                                .or(ts.status.as_deref())
                                .is_some_and(|s| is_terminal_vm_status(&s.to_ascii_lowercase()));
                            if state_done && ts.cleanup_complete.unwrap_or(true) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    Ok((StatusCode::NOT_FOUND, _)) => break,
                    _ => break,
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                tokio::time::sleep(Duration::from_millis(poll_ms).min(remaining)).await;
                poll_ms = (poll_ms + 200).min(1_000);
            }
        }
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        _id: &SandboxId,
        _resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        Err(ProviderError::Unsupported {
            provider: "instavm",
            operation: "live Sandbox resize in v1 (update `[resources]` and run \
                        `offrig sandbox reset` or pass `--recreate`)"
                .into(),
        })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let query_meta = serde_json::json!({ LBL_MANAGED: "true" });
        let mut raw = self.query_sandboxes_by_metadata(&query_meta, 1000).await?;
        raw.sort_by(|a, b| {
            b.effective_created_at()
                .cmp(&a.effective_created_at())
                .then_with(|| b.vm_id.cmp(&a.vm_id))
        });

        let mut seen_logical = HashSet::new();
        let mut out = Vec::new();
        for dto in raw {
            // Hide superseded ancestors and terminal ("killed"/"terminated"/"ended") VMs.
            if dto
                .successor_vm_id
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                continue;
            }
            if !is_live_or_suspended_vm_status(&dto.status) {
                continue;
            }
            let Some(info) = self.vm_dto_to_sandbox_info(&dto) else {
                continue;
            };
            if !seen_logical.insert(info.id.0.clone()) {
                continue;
            }
            self.remember_hint(&info.id.0, &dto);

            if !filter.include_ephemeral
                && filter.kind.is_none()
                && info.kind != SandboxKind::Sandbox
            {
                continue;
            }
            if let Some(k) = filter.kind
                && info.kind != k
            {
                continue;
            }
            if let Some(ref wt) = filter.worktree_hash
                && &info.worktree_hash != wt
            {
                continue;
            }
            if let Some(ref repo) = filter.repo_id
                && !info
                    .repo_id
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, repo))
            {
                continue;
            }
            out.push(info);
        }
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let dto = self.resolve_vm(id).await?;
        let st = dto.status.to_ascii_lowercase();
        if !matches!(st.as_str(), "active" | "running") {
            return Err(ProviderError::Transport(format!(
                "InstaVM Sandbox `{}` is in state `{}` (must be active/running before opening Worker stream)",
                id.0, dto.status
            )));
        }
        let info = self.vm_dto_to_sandbox_info(&dto).ok_or_else(|| {
            ProviderError::SandboxNotFound(format!("{} (not managed by offrig)", id.0))
        })?;
        let arch = info.arch.unwrap_or(TargetArch::X86_64);
        let sidecar = match &self.cfg.worker_bin {
            Some(path) => crate::provider::sidecar::load_and_verify_linux_elf(path, arch)?,
            None => WorkerSidecarLocator.locate(arch)?,
        };
        self.open_worker_stream_with_retry(&dto, &info, &sidecar, false)
            .await
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        normalize_instavm_resource_spec(spec)
    }

    fn tracks_disk_resources(&self) -> bool {
        true
    }

    fn snapshots_capture_memory(&self) -> bool {
        true
    }

    fn uses_client_idle_stop(&self) -> bool {
        true
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_instavm_saved_snapshot_name(name)
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let idle = self.effective_idle_minutes();
        let mut warnings = Vec::new();
        let mut hints = Vec::new();
        if idle > 60 {
            warnings.push(format!(
                "`idle_minutes = {idle}` exceeds InstaVM Free tier's 1 h (`vm_lifetime_seconds = \"max\"` = 3600 s) auto-suspend ceiling"
            ));
            hints.push(
                "Lower `idle_minutes` to <= 60 on InstaVM Free tier or upgrade to InstaVM Pro."
                    .to_string(),
            );
        }
        let base_detail = format!(
            "instavm Firecracker microVM runtime (api={}, ssh_host={}, idle={}m, \
             live_snapshot=yes [memory+disk; Deps Snapshots must be secret-free and `snap save` \
             requires `--allow-secrets`], dind=yes [ext4 /rom/overlay/docker + iptables-legacy; \
             Free-tier DNS blocks Docker Hub `registry-1.docker.io`/`auth.docker.io` while \
             `ghcr.io`, local builds, and Pro work], resize=no; Free tier: 2 vCPU lock, \
             5 concurrent VMs, 2/min shared snapshot rate limit; Debian/Ubuntu OCI images only)",
            self.cfg.api_url, self.cfg.ssh_host, idle
        );
        let compatibility_note = if warnings.is_empty() {
            Some((false, base_detail, None))
        } else {
            Some((
                true,
                format!("{base_detail}; WARNING: {}", warnings.join("; ")),
                Some(hints.join(" ")),
            ))
        };
        Ok(ProviderDiagnostics {
            start_blocked: None,
            compatibility_note,
            gateway_image_digest: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Layer-0 `post_build_cmd` script renderer (never persists artifacts in `/tmp`)
// ---------------------------------------------------------------------------

pub fn render_instavm_base_post_build_script(
    is_curated: bool,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> String {
    let mise_version = parse_curated_dockerfile_arg("MISE_VERSION", "v2026.11.15");
    let mise_sha_x64 = parse_curated_dockerfile_arg(
        "MISE_SHA256_X64",
        "9501e2f4379c876c11040f56d7d0d954230ae950795e6454d943b3748b063276",
    );
    let mise_sha_arm64 = parse_curated_dockerfile_arg(
        "MISE_SHA256_ARM64",
        "756df5651b8211eeb2038d15b5d1d320ac970e4bbb7f5e116cc27e55d6ed5440",
    );

    let mut script = String::new();
    script.push_str(
        "set -eu\n\
         export DEBIAN_FRONTEND=noninteractive\n\
         RUNTIME_USER=\"$(id -un)\"\n\
         TARGET_HOME=\"${HOME:-/root}\"\n",
    );

    if is_curated {
        let mut apt_pkgs: Vec<&str> = vec![
            "build-essential",
            "pkg-config",
            "libssl-dev",
            "zlib1g-dev",
            "libffi-dev",
            "curl",
            "git",
            "ripgrep",
            "fd-find",
            "jq",
            "ca-certificates",
            "locales",
            "procps",
            "iproute2",
            "openssh-client",
            "sudo",
            "xz-utils",
        ];
        for pkg in packages {
            if !pkg.trim().is_empty() {
                apt_pkgs.push(pkg.trim());
            }
        }
        let quoted_pkgs = apt_pkgs
            .iter()
            .map(|p| shell_single_quote(p))
            .collect::<Vec<_>>()
            .join(" ");
        script.push_str(&format!(
            "apt-get update\n\
             apt-get install -y --no-install-recommends {quoted_pkgs}\n\
             locale-gen en_US.UTF-8 || true\n"
        ));
    } else if !packages.is_empty() {
        let quoted_pkgs = packages
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| shell_single_quote(p.trim()))
            .collect::<Vec<_>>()
            .join(" ");
        if !quoted_pkgs.is_empty() {
            script.push_str(&format!(
                "if command -v apt-get >/dev/null 2>&1; then\n\
                   apt-get update && apt-get install -y --no-install-recommends {quoted_pkgs}\n\
                 elif command -v apk >/dev/null 2>&1; then\n\
                   apk add --no-cache {quoted_pkgs}\n\
                 elif command -v dnf >/dev/null 2>&1; then\n\
                   dnf install -y {quoted_pkgs}\n\
                 else\n\
                   echo 'no supported package manager (apt-get/apk/dnf) found for [env].packages' >&2; exit 1\n\
                 fi\n"
            ));
        }
    }

    if docker_mode == DockerMode::Dind {
        // Live-verified DinD on InstaVM (`ADR-0024` / Gate 3 addendum):
        // Use Debian `docker.io` + `iptables` (reachable on Free tier via apt;
        // `download.docker.com` is blocked on Free-tier DNS), select `iptables-legacy`,
        // disable systemd auto-start so `offrigd supervisor --dind` owns `dockerd` after
        // `/rom/overlay/docker` is bind-mounted onto `/var/lib/docker`, and set only
        // `"storage-driver": "overlay2"` in `/etc/docker/daemon.json` (do NOT set `exec-opts`,
        // because unmodified `offrigd` passes `--exec-opt=native.cgroupdriver=cgroupfs` on CLI).
        script.push_str(
            "apt-get update\n\
             apt-get install -y --no-install-recommends docker.io iptables\n\
             if command -v update-alternatives >/dev/null 2>&1; then\n\
               [ -x /usr/sbin/iptables-legacy ] && update-alternatives --set iptables /usr/sbin/iptables-legacy || true\n\
               [ -x /usr/sbin/ip6tables-legacy ] && update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy || true\n\
             fi\n\
             if command -v systemctl >/dev/null 2>&1; then\n\
               systemctl disable docker.service docker.socket containerd.service 2>/dev/null || true\n\
             fi\n\
             rm -f /etc/systemd/system/multi-user.target.wants/docker.service \
                   /etc/systemd/system/sockets.target.wants/docker.socket \
                   /etc/systemd/system/multi-user.target.wants/containerd.service\n\
             mkdir -p /etc/docker\n\
             printf '%s\\n' '{\"storage-driver\": \"overlay2\"}' > /etc/docker/daemon.json\n",
        );
    }

    // Install SHA256-verified `mise` (ensure `curl`, `ca-certificates`, `xz-utils` on custom images).
    script.push_str(&format!(
        "if ! command -v curl >/dev/null 2>&1 || ! command -v xz >/dev/null 2>&1; then\n\
           if command -v apt-get >/dev/null 2>&1; then\n\
             apt-get update && apt-get install -y --no-install-recommends curl ca-certificates xz-utils\n\
           fi\n\
         fi\n\
         rm -rf /var/lib/apt/lists/*\n\
         arch_tok=\"$(uname -m)\"\n\
         case \"$arch_tok\" in\n\
           x86_64|amd64) mise_arch=\"x64\"; expected_sha=\"{mise_sha_x64}\" ;;\n\
           aarch64|arm64) mise_arch=\"arm64\"; expected_sha=\"{mise_sha_arm64}\" ;;\n\
           *) echo \"unsupported architecture: $arch_tok\" >&2; exit 1 ;;\n\
         esac\n\
         tarball=\"mise-{mise_version}-linux-${{mise_arch}}.tar.xz\"\n\
         curl -fsSL \"https://github.com/jdx/mise/releases/download/{mise_version}/${{tarball}}\" -o \"/tmp/${{tarball}}\"\n\
         echo \"${{expected_sha}}  /tmp/${{tarball}}\" | sha256sum -c -\n\
         tar -xJf \"/tmp/${{tarball}}\" -C /tmp\n\
         install -m 0755 /tmp/mise/bin/mise /usr/local/bin/mise\n\
         rm -rf \"/tmp/${{tarball}}\" /tmp/mise\n"
    ));

    // Persist offrig directories, pnpm config, `/usr/local/lib/offrig/env.sh`, and `runtime-user`
    // outside `/tmp` (since `/tmp` is ephemeral on InstaVM).
    script.push_str(&format!(
        "install -d -m 0755 /usr/local/lib/offrig /workspace /var/lib/offrig \
         /var/cache/offrig /var/cache/offrig/pnpm-store /var/cache/offrig/pnpm-home \
         /var/cache/offrig/cargo /var/cache/offrig/uv /var/cache/offrig/turbo \
         /var/cache/offrig/mise /var/cache/offrig/mise-cache \
         \"$TARGET_HOME/.config\" \"$TARGET_HOME/.config/pnpm\"\n\
         printf 'storeDir: /var/cache/offrig/pnpm-store\\nconfirmModulesPurge: false\\n' > \"$TARGET_HOME/.config/pnpm/config.yaml\"\n\
         printf '%s:%s:%s:%s\\n' \"$(id -u)\" \"$(id -g)\" \"$RUNTIME_USER\" \"$TARGET_HOME\" > {WORKER_RUNTIME_USER_PATH}\n\
         cat > {WORKER_ENV_SCRIPT_PATH} <<'OFFRIG_ENV_EOF'\n\
         export LANG=en_US.UTF-8\n\
         export LC_ALL=en_US.UTF-8\n\
         export OFFRIG_IN_SANDBOX=1\n\
         export PNPM_HOME=/var/cache/offrig/pnpm-home\n\
         export CARGO_HOME=/var/cache/offrig/cargo\n\
         export UV_CACHE_DIR=/var/cache/offrig/uv\n\
         export TURBO_CACHE_DIR=/var/cache/offrig/turbo\n\
         export MISE_DATA_DIR=/var/cache/offrig/mise\n\
         export MISE_CACHE_DIR=/var/cache/offrig/mise-cache\n\
         export MISE_TRUSTED_CONFIG_PATHS=/workspace\n\
         export PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH\"\n\
         OFFRIG_ENV_EOF\n\
         chmod 0644 {WORKER_ENV_SCRIPT_PATH} {WORKER_RUNTIME_USER_PATH}\n\
         . {WORKER_ENV_SCRIPT_PATH}\n"
    ));

    if !mise_files.is_empty() {
        script.push_str("MISE_STAGE=/usr/local/lib/offrig/.mise-stage\nrm -rf \"$MISE_STAGE\" && mkdir -p \"$MISE_STAGE\"\n");
        for (rel_path, bytes) in mise_files {
            let b64 = base64_encode(bytes);
            let rel_q = shell_single_quote(rel_path);
            script.push_str(&format!(
                "dest=\"$MISE_STAGE/\"{rel_q}\n\
                 mkdir -p \"$(dirname \"$dest\")\"\n\
                 printf %s {b64} | base64 -d > \"$dest\"\n"
            ));
        }
        script.push_str(
            "(cd \"$MISE_STAGE\" && MISE_TRUSTED_CONFIG_PATHS=\"$MISE_STAGE:/workspace\" mise install --yes)\n\
             rm -rf \"$MISE_STAGE\"\n",
        );
    }

    if let Some(setup_cmd) = setup
        && !setup_cmd.trim().is_empty()
    {
        let setup_b64 = base64_encode(setup_cmd.as_bytes());
        script.push_str(&format!(
            "(cd /workspace && printf %s {setup_b64} | base64 -d | sh -eu)\n"
        ));
    }

    script
}

// ---------------------------------------------------------------------------
// SSH bootstrap, upload, supervisor/DinD, & quiesce scripts
// ---------------------------------------------------------------------------

struct InstaVmSshTarget {
    user: String,
    host: String,
    port: Option<u16>,
}

enum InstaVmBootstrapAttempt {
    Ready(BoxedStream),
    AuthFailed(String),
    NeedSetup {
        need_upload: bool,
        need_supervisor: bool,
        need_docker: bool,
    },
}

struct SshChildStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
    child: Child,
}

impl AsyncRead for SshChildStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshChildStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

impl Drop for SshChildStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn resolve_worker_bin_snippet() -> String {
    format!(
        "WORKER_BIN={WORKER_REMOTE_PATH}; \
         if [ ! -x \"$WORKER_BIN\" ] && [ -x \"$HOME/.local/lib/offrig/offrigd\" ]; then \
           WORKER_BIN=\"$HOME/.local/lib/offrig/offrigd\"; \
         fi"
    )
}

fn build_instavm_upload_worker_cmd(nonce: u64) -> String {
    let body = format!(
        "if [ \"$(id -u)\" -eq 0 ] || sudo -n true 2>/dev/null; then \
           SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
           $SUDO mkdir -p /usr/local/lib/offrig /run/offrig; \
           TMP=\"/usr/local/lib/offrig/.offrigd.tmp.{nonce}.$$\"; \
           install_bin() {{ \
             if ! $SUDO sh -eu -c \"cat > \\\"$TMP\\\" && chown 0:0 \\\"$TMP\\\" && chmod 0755 \\\"$TMP\\\" && mv -f \\\"$TMP\\\" {WORKER_REMOTE_PATH}\"; then \
               $SUDO rm -f \"$TMP\" 2>/dev/null || true; exit 1; \
             fi; \
           }}; \
           if command -v flock >/dev/null 2>&1; then \
             exec 9>/run/offrig/worker-upload.lock; flock -x 9; install_bin; \
           else \
             install_bin; \
           fi; \
           {WORKER_REMOTE_PATH} --fingerprint; \
         else \
           DEST_DIR=\"$HOME/.local/lib/offrig\"; \
           DEST=\"$DEST_DIR/offrigd\"; \
           TMP=\"$DEST_DIR/.offrigd.tmp.{nonce}.$$\"; \
           mkdir -p \"$DEST_DIR\"; \
           if ! (cat > \"$TMP\" && chmod 0755 \"$TMP\" && mv -f \"$TMP\" \"$DEST\"); then \
             rm -f \"$TMP\" 2>/dev/null || true; exit 1; \
           fi; \
           \"$DEST\" --fingerprint; \
         fi"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

fn build_instavm_bootstrap_cmd(expected_fingerprint: &str, require_dind: bool) -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let dind_probe = if require_dind {
        format!(
            "if \"$WORKER_BIN\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --require-dind >/dev/null 2>&1; then \
               need_sup=0; need_docker=0; \
             else \
               need_sup=1; need_docker=1; \
             fi"
        )
    } else {
        format!(
            "need_docker=0; \
             if \"$WORKER_BIN\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} >/dev/null 2>&1; then \
               need_sup=0; \
             else \
               need_sup=1; \
             fi"
        )
    };
    let expected_q = shell_single_quote(expected_fingerprint);
    let body = format!(
        "{worker_snippet}; \
         need_upload=1; \
         if [ -x \"$WORKER_BIN\" ]; then \
           cur_fp=\"$(\"$WORKER_BIN\" --fingerprint 2>/dev/null || true)\"; \
           if [ \"$cur_fp\" = {expected_q} ]; then need_upload=0; fi; \
         fi; \
         if [ \"$need_upload\" = 1 ]; then \
           need_sup=1; need_docker={}; \
         else \
           {dind_probe}; \
         fi; \
         if [ \"$need_upload\" = 0 ] && [ \"$need_sup\" = 0 ] && [ \"$need_docker\" = 0 ]; then \
           if [ -r {WORKER_ENV_SCRIPT_PATH} ]; then . {WORKER_ENV_SCRIPT_PATH}; fi; \
           printf '{STREAM_GO_SENTINEL}\\n'; \
           {exec_worker}; \
         fi; \
         printf '{NEED_SETUP_PREFIX}%s:%s:%s\\n' \"$need_upload\" \"$need_sup\" \"$need_docker\"",
        if require_dind { "1" } else { "0" },
        exec_worker = render_instavm_exec_worker_with_runtime_user(),
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

fn build_instavm_ensure_supervisor_cmd(
    enable_dind: bool,
    hold_cap_minutes: u64,
    ssh_timeout_secs: u64,
    dind_timeout_secs: u64,
) -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let dind_prep = if enable_dind {
        "sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true; \
         mkdir -p /rom/overlay/docker /var/lib/docker; \
         if command -v mountpoint >/dev/null 2>&1; then \
           mountpoint -q /var/lib/docker || mount --bind /rom/overlay/docker /var/lib/docker; \
         else \
           grep -q ' /var/lib/docker ' /proc/mounts || mount --bind /rom/overlay/docker /var/lib/docker; \
         fi; \
         rm -f /run/offrig/dind.ready /run/offrig/dind.failed; "
    } else {
        ""
    };
    let probe_flags = if enable_dind { " --require-dind" } else { "" };
    let sup_flags = if enable_dind { " --dind" } else { "" };
    let wait_timeout = if enable_dind {
        dind_timeout_secs
    } else {
        ssh_timeout_secs
    };

    let inner = format!(
        "mkdir -p /run/offrig; \
         start_sup() {{ \
           if \"$2\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET}{probe_flags} >/dev/null 2>&1; then \
             return 0; \
           fi; \
           {dind_prep}\
           if command -v setsid >/dev/null 2>&1; then \
             setsid \"$2\" supervisor --background --idle-minutes 0 --hold-cap-minutes {hold_cap_minutes}{sup_flags} --socket-user \"$1\" </dev/null >/run/offrig/supervisor.log 2>&1 9>&- & \
           else \
             nohup \"$2\" supervisor --background --idle-minutes 0 --hold-cap-minutes {hold_cap_minutes}{sup_flags} --socket-user \"$1\" </dev/null >/run/offrig/supervisor.log 2>&1 9>&- & \
           fi; \
           \"$2\" wait-ready --socket {SUPERVISOR_REMOTE_SOCKET}{probe_flags} --timeout-secs {wait_timeout}; \
         }}; \
         if command -v flock >/dev/null 2>&1; then \
           exec 9>/run/offrig/supervisor-start.lock; flock -x 9; start_sup \"$1\" \"$2\"; \
         else \
           i=0; while ! mkdir /run/offrig/supervisor-start.lockdir 2>/dev/null; do \
             i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.1; \
           done; \
           trap 'rmdir /run/offrig/supervisor-start.lockdir 2>/dev/null || true' EXIT INT TERM; \
           start_sup \"$1\" \"$2\"; \
         fi"
    );
    let inner_q = shell_single_quote(&inner);
    let outer = format!(
        "{worker_snippet}; \
         SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
         SOCKET_USER=\"$(id -u):$(id -g)\"; \
         $SUDO sh -eu -c {inner_q} _ \"$SOCKET_USER\" \"$WORKER_BIN\""
    );
    format!("sh -eu -c {}", shell_single_quote(&outer))
}

fn render_instavm_exec_worker_with_runtime_user() -> String {
    format!(
        "if [ \"$(id -u)\" -eq 0 ] && [ -r {WORKER_RUNTIME_USER_PATH} ]; then \
           IFS=: read -r _uid _gid _uname _uhome < {WORKER_RUNTIME_USER_PATH}; \
           if [ -n \"$_uid\" ] && [ \"$_uid\" != \"0\" ]; then \
             if command -v setpriv >/dev/null 2>&1; then \
               if [ -n \"$_uname\" ]; then \
                 HOME=\"${{_uhome:-$HOME}}\" exec setpriv --reuid=\"$_uid\" --regid=\"$_gid\" --init-groups \"$WORKER_BIN\" worker; \
               else \
                 HOME=\"${{_uhome:-$HOME}}\" exec setpriv --reuid=\"$_uid\" --regid=\"$_gid\" --clear-groups \"$WORKER_BIN\" worker; \
               fi; \
             elif command -v chroot >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" exec chroot --userspec=\"$_uid:$_gid\" / \"$WORKER_BIN\" worker; \
             elif [ -n \"$_uname\" ] && command -v runuser >/dev/null 2>&1; then \
               HOME=\"${{_uhome:-$HOME}}\" exec runuser -u \"$_uname\" -- \"$WORKER_BIN\" worker; \
             else \
               echo 'offrig: cannot drop privileges to non-root runtime user (missing setpriv/chroot/runuser)' >&2; exit 1; \
             fi; \
           else \
             exec \"$WORKER_BIN\" worker; \
           fi; \
         else \
           exec \"$WORKER_BIN\" worker; \
         fi"
    )
}

fn build_instavm_exec_worker_cmd() -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let exec_worker = render_instavm_exec_worker_with_runtime_user();
    let body = format!(
        "{worker_snippet}; \
         if [ -r {WORKER_ENV_SCRIPT_PATH} ]; then . {WORKER_ENV_SCRIPT_PATH}; fi; \
         printf '{STREAM_GO_SENTINEL}\\n'; \
         {exec_worker}"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

/// Pre-snapshot quiesce command run inside the VM before `POST /v1/vms/{vm_id}/snapshot?wait=true`:
/// stops `offrigd supervisor` (`SIGTERM` -> grace -> `SIGKILL`), waits for any `offrigd worker`
/// to exit, and removes `/run/offrig/*` and non-root run dirs so forked Sandboxes never inherit
/// stale builder sockets, PIDs, or `started` `ctime` markers (`ADR-0024`).
fn build_instavm_quiesce_cmd() -> String {
    let body = "SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
        PIDS=\"\"; \
        if [ -r /run/offrig/supervisor.pid ]; then \
          PIDS=\"$(cat /run/offrig/supervisor.pid 2>/dev/null || true)\"; \
        fi; \
        if command -v pgrep >/dev/null 2>&1; then \
          MORE=\"$(pgrep -f '[o]ffrigd supervisor' 2>/dev/null || true)\"; \
          PIDS=\"$PIDS $MORE\"; \
        else \
          for p in /proc/[0-9]*; do \
            pid=\"${p#/proc/}\"; \
            [ \"$pid\" = \"$$\" ] || [ \"$pid\" = \"$PPID\" ] && continue; \
            cmd=\"$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null || true)\"; \
            case \"$cmd\" in *'offrigd'*' supervisor'*) PIDS=\"$PIDS $pid\" ;; esac; \
          done; \
        fi; \
        for pid in $PIDS; do \
          [ -z \"$pid\" ] || [ \"$pid\" = \"$$\" ] || [ \"$pid\" = \"$PPID\" ] && continue; \
          $SUDO kill -TERM \"$pid\" 2>/dev/null || true; \
        done; \
        i=0; \
        while [ $i -lt 50 ]; do \
          alive=0; \
          for pid in $PIDS; do \
            [ -z \"$pid\" ] || [ \"$pid\" = \"$$\" ] || [ \"$pid\" = \"$PPID\" ] && continue; \
            if $SUDO kill -0 \"$pid\" 2>/dev/null; then alive=1; break; fi; \
          done; \
          [ \"$alive\" = 0 ] && break; \
          i=$((i+1)); sleep 0.1; \
        done; \
        for pid in $PIDS; do \
          [ -z \"$pid\" ] || [ \"$pid\" = \"$$\" ] || [ \"$pid\" = \"$PPID\" ] && continue; \
          if $SUDO kill -0 \"$pid\" 2>/dev/null; then \
            $SUDO kill -KILL \"$pid\" 2>/dev/null || true; \
          fi; \
        done; \
        if command -v pgrep >/dev/null 2>&1; then \
          j=0; \
          while [ $j -lt 30 ]; do \
            wpids=\"$(pgrep -f '[o]ffrigd worker' 2>/dev/null || true)\"; \
            [ -z \"$wpids\" ] && break; \
            j=$((j+1)); sleep 0.1; \
          done; \
        fi; \
        $SUDO rm -rf /run/offrig/* \"$HOME/.local/run/offrig\"/* /tmp/offrig-* 2>/dev/null || true";
    format!("sh -eu -c {}", shell_single_quote(body))
}

// ---------------------------------------------------------------------------
// Isolated ed25519 keypair & `known_hosts` cache (`0700` dir, `0600` files)
// ---------------------------------------------------------------------------

fn resolve_instavm_cache_dir(explicit: Option<&Path>) -> Result<PathBuf, ProviderError> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Ok(env_dir) = std::env::var(ENV_CACHE_DIR)
        && !env_dir.trim().is_empty()
    {
        return Ok(PathBuf::from(env_dir));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Ok(p.join("offrig"));
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".cache").join("offrig"));
    }
    Err(ProviderError::Transport(
        "cannot locate cache directory for InstaVM SSH keypair (`HOME` is unset)".to_string(),
    ))
}

async fn ensure_managed_instavm_ssh_keypair(
    keygen_bin: &str,
    explicit_cache_dir: Option<&Path>,
) -> Result<(PathBuf, String, PathBuf), ProviderError> {
    let keygen = keygen_bin.to_string();
    let cache_dir = resolve_instavm_cache_dir(explicit_cache_dir)?;
    tokio::task::spawn_blocking(move || {
        ensure_managed_instavm_ssh_keypair_sync(&keygen, &cache_dir)
    })
    .await
    .map_err(|err| ProviderError::Transport(format!("InstaVM keygen task failed: {err}")))?
}

fn ensure_managed_instavm_ssh_keypair_sync(
    keygen_bin: &str,
    cache_dir: &Path,
) -> Result<(PathBuf, String, PathBuf), ProviderError> {
    let key_dir = cache_dir.join("instavm");
    fs::create_dir_all(&key_dir).map_err(|err| {
        ProviderError::Transport(format!(
            "failed creating InstaVM key directory `{}`: {err}",
            key_dir.display()
        ))
    })?;
    let uid = rustix::process::getuid().as_raw();
    let dir_meta = fs::symlink_metadata(&key_dir).map_err(|err| {
        ProviderError::Transport(format!("failed stat on `{}`: {err}", key_dir.display()))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || dir_meta.uid() != uid {
        return Err(ProviderError::Transport(format!(
            "refusing unsafe InstaVM key directory `{}`",
            key_dir.display()
        )));
    }
    fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
        ProviderError::Transport(format!(
            "failed chmod 0700 on `{}`: {err}",
            key_dir.display()
        ))
    })?;

    let lock_path = key_dir.join("instavm_id_ed25519.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|err| {
            ProviderError::Transport(format!(
                "failed opening InstaVM key lock `{}`: {err}",
                lock_path.display()
            ))
        })?;
    flock(&lock_file, FlockOperation::LockExclusive).map_err(|err| {
        ProviderError::Transport(format!(
            "failed acquiring flock on `{}`: {err}",
            lock_path.display()
        ))
    })?;
    let _lock_guard = FlockGuard::from_locked_file(lock_file);

    let priv_path = key_dir.join("instavm_id_ed25519");
    let pub_path = key_dir.join("instavm_id_ed25519.pub");
    let known_hosts_path = key_dir.join("instavm_known_hosts");

    // Ensure dedicated `0600` `instavm_known_hosts` file exists.
    if !known_hosts_path.exists() {
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&known_hosts_path);
    }
    if let Ok(kh_meta) = fs::symlink_metadata(&known_hosts_path) {
        if kh_meta.file_type().is_symlink() || kh_meta.uid() != uid {
            return Err(ProviderError::Transport(format!(
                "refusing unsafe InstaVM known_hosts file `{}`",
                known_hosts_path.display()
            )));
        }
        let _ = fs::set_permissions(&known_hosts_path, fs::Permissions::from_mode(0o600));
    }

    let mut need_gen = true;
    if let (Ok(pm), Ok(pubm)) = (
        fs::symlink_metadata(&priv_path),
        fs::symlink_metadata(&pub_path),
    ) && !pm.file_type().is_symlink()
        && !pubm.file_type().is_symlink()
        && pm.uid() == uid
        && pubm.uid() == uid
    {
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            ProviderError::Transport(format!(
                "failed chmod 0600 on `{}`: {err}",
                priv_path.display()
            ))
        })?;
        need_gen = false;
    }

    if need_gen {
        let _ = fs::remove_file(&priv_path);
        let _ = fs::remove_file(&pub_path);
        let out = std::process::Command::new(keygen_bin)
            .args(["-t", "ed25519", "-N", "", "-C", "offrig-instavm", "-f"])
            .arg(&priv_path)
            .arg("-q")
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed executing `{keygen_bin}` to generate InstaVM ed25519 keypair: {err}"
                ))
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(ProviderError::Transport(format!(
                "`{keygen_bin}` failed ({}): {}",
                out.status,
                stderr.trim()
            )));
        }
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            ProviderError::Transport(format!(
                "failed chmod 0600 on `{}`: {err}",
                priv_path.display()
            ))
        })?;
        let _ = fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644));
    }

    let pub_key = fs::read_to_string(&pub_path)
        .map_err(|err| {
            ProviderError::Transport(format!(
                "failed reading InstaVM public key `{}`: {err}",
                pub_path.display()
            ))
        })?
        .trim()
        .to_string();
    if pub_key.is_empty() {
        return Err(ProviderError::Transport(format!(
            "InstaVM public key `{}` is empty",
            pub_path.display()
        )));
    }
    Ok((priv_path, pub_key, known_hosts_path))
}

fn normalize_ssh_pubkey(raw: &str) -> Result<String, ProviderError> {
    let mut parts = raw.split_whitespace();
    let key_type = parts
        .next()
        .ok_or_else(|| ProviderError::Transport("InstaVM SSH public key is empty".to_string()))?;
    let body = parts.next().ok_or_else(|| {
        ProviderError::Transport("InstaVM SSH public key missing base64 body".to_string())
    })?;
    Ok(format!("{key_type} {body}"))
}

fn format_instavm_ssh_key_name(normalized_pubkey: &str) -> String {
    let digest = Sha256::digest(normalized_pubkey.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("offrig-{hex}")
}

// ---------------------------------------------------------------------------
// Small pure utilities
// ---------------------------------------------------------------------------

fn is_user_ready_snapshot(dto: &SnapshotInfoDto) -> bool {
    dto.snapshot_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("user"))
        && dto.status.eq_ignore_ascii_case("ready")
}

fn is_live_or_suspended_vm_status(raw: &str) -> bool {
    matches!(
        raw.to_ascii_lowercase().as_str(),
        "active"
            | "running"
            | "starting"
            | "creating"
            | "provisioning"
            | "suspended"
            | "suspending"
            | "snapshot_volume_transition"
    )
}

fn is_terminal_vm_status(lower: &str) -> bool {
    matches!(
        lower,
        "killed" | "terminated" | "ended" | "failed" | "deleted" | "error"
    )
}

fn map_vm_status_to_sandbox_state(raw: &str) -> Option<SandboxState> {
    match raw.to_ascii_lowercase().as_str() {
        "active" | "running" => Some(SandboxState::Running),
        "starting" | "creating" | "provisioning" => Some(SandboxState::Created),
        "suspended" | "suspending" | "snapshot_volume_transition" => Some(SandboxState::Stopped),
        _ => None,
    }
}

fn format_logical_sandbox_id(kind: SandboxKind, worktree_hash: &str) -> String {
    match kind {
        SandboxKind::Sandbox => {
            let wt12: String = worktree_hash
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(12)
                .collect::<String>()
                .to_ascii_lowercase();
            let suffix = if wt12.is_empty() {
                random_hex_12()
            } else {
                wt12
            };
            format!("offrig-sb-{suffix}")
        }
        SandboxKind::Isolated => format!("offrig-iso-{}", random_hex_12()),
        SandboxKind::Builder => format!("offrig-bld-{}", random_hex_12()),
    }
}

fn random_hex_12() -> String {
    let seq = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&now.to_le_bytes());
    hasher.update(&RandomState::new().build_hasher().finish().to_le_bytes());
    hasher.finalize().to_hex()[..12].to_string()
}

fn generate_uuid_v4() -> String {
    let seq = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"offrig-instavm-idemp\0");
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(&now.to_le_bytes());
    hasher.update(&RandomState::new().build_hasher().finish().to_le_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn is_retryable_status(status: StatusCode, retry_after_secs: Option<u64>) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return retry_after_secs.is_none_or(|s| s <= MAX_RETRYABLE_RETRY_AFTER_SECS);
    }
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn is_ssh_auth_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("publickey")
        || lower.contains("authentication failed")
}

fn is_transient_ssh_boot_error(err: &ProviderError) -> bool {
    let ProviderError::Transport(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("connection closed by remote host")
        || lower.contains("banner exchange")
        || lower.contains("closed before")
}

fn parse_ssh_host_port(raw: &str) -> Result<(String, Option<u16>), ProviderError> {
    if raw
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err(ProviderError::Transport(
            "invalid InstaVM SSH host: must not contain control characters or non-space whitespace"
                .to_string(),
        ));
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err(ProviderError::Transport(
            "InstaVM SSH host is empty".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH host: unclosed IPv6 bracket".to_string(),
            ));
        };
        if host.is_empty() {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH host: empty IPv6 host".to_string(),
            ));
        }
        if after.is_empty() {
            return Ok((host.to_string(), None));
        }
        let Some(port_s) = after.strip_prefix(':') else {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH host: unexpected trailing characters after `]`".to_string(),
            ));
        };
        let port = port_s.parse::<u16>().map_err(|_| {
            ProviderError::Transport("invalid InstaVM SSH port: expected 1..=65535".to_string())
        })?;
        if port == 0 {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH port: port must be in 1..=65535".to_string(),
            ));
        }
        return Ok((host.to_string(), Some(port)));
    }
    if trimmed.matches(':').count() == 1 {
        let (host, port_s) = trimmed.rsplit_once(':').expect("single colon");
        if host.is_empty() {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH host: empty host before `:`".to_string(),
            ));
        }
        let port = port_s.parse::<u16>().map_err(|_| {
            ProviderError::Transport("invalid InstaVM SSH port: expected 1..=65535".to_string())
        })?;
        if port == 0 {
            return Err(ProviderError::Transport(
                "invalid InstaVM SSH port: port must be in 1..=65535".to_string(),
            ));
        }
        return Ok((host.to_string(), Some(port)));
    }
    Ok((trimmed.to_string(), None))
}

fn docker_mode_label(mode: DockerMode) -> &'static str {
    match mode {
        DockerMode::Off => "off",
        DockerMode::Dind => "dind",
        DockerMode::Host => "host",
    }
}

fn parse_docker_mode(raw: &str) -> Option<DockerMode> {
    match raw {
        "off" => Some(DockerMode::Off),
        "dind" => Some(DockerMode::Dind),
        "host" => Some(DockerMode::Host),
        _ => None,
    }
}

fn redact_instavm_text(text: &str, api_key: &str) -> String {
    redact_secrets(text, &[api_key])
}

fn truncate_and_redact<F>(raw: &str, max_chars: usize, redact: F) -> String
where
    F: Fn(&str) -> String,
{
    let cleaned = redact(raw);
    truncate_str(&cleaned, max_chars)
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn pct_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_validation_and_normalization_enforce_instavm_bounds() {
        let def = validate_instavm_resources(&ResourceSpec::default()).unwrap();
        assert_eq!(
            def,
            InstaVmResourceProfile {
                cpu: 2,
                memory_mib: 4096,
                disk_gb: 0
            }
        );
        assert_eq!(def.to_token(), "c2m4096d0");
        assert_eq!(
            normalize_instavm_resource_spec(&ResourceSpec {
                cpu: None,
                memory_mib: None,
                disk_mib: Some(5000),
            }),
            ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(4096),
                disk_mib: Some(5120),
            }
        );
        // Allowed CPUs: 1, 2, 4, 6, 8
        for ok_cpu in [1, 2, 4, 6, 8] {
            assert!(
                validate_instavm_resources(&ResourceSpec {
                    cpu: Some(ok_cpu),
                    ..Default::default()
                })
                .is_ok()
            );
        }
        for bad_cpu in [0, 3, 5, 7, 9, 16] {
            assert!(matches!(
                validate_instavm_resources(&ResourceSpec {
                    cpu: Some(bad_cpu),
                    ..Default::default()
                }),
                Err(ProviderError::InvalidResource(_))
            ));
        }
        assert!(matches!(
            validate_instavm_resources(&ResourceSpec {
                memory_mib: Some(128),
                ..Default::default()
            }),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_instavm_resources(&ResourceSpec {
                memory_mib: Some(16384),
                ..Default::default()
            }),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_instavm_resources(&ResourceSpec {
                disk_mib: Some(17 * 1024),
                ..Default::default()
            }),
            Err(ProviderError::InvalidResource(_))
        ));
    }

    #[test]
    fn oci_image_validation_rejects_untagged_and_latest_and_handles_registry_ports() {
        assert!(validate_instavm_oci_image("debian:bookworm-slim").is_ok());
        assert!(validate_instavm_oci_image("registry.example.com:5000/org/app:1.2.3").is_ok());
        assert!(
            validate_instavm_oci_image(
                "ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"
            )
            .is_ok()
        );
        assert!(validate_instavm_oci_image("ubuntu").is_err());
        assert!(validate_instavm_oci_image("ubuntu:latest").is_err());
        assert!(validate_instavm_oci_image("registry.example.com:5000/org/app").is_err());
        assert!(validate_instavm_oci_image("registry.example.com:5000/org/app:latest").is_err());
    }

    #[test]
    fn snapshot_naming_grammar_roundtrips_base_deps_and_saved() {
        let profile = InstaVmResourceProfile {
            cpu: 2,
            memory_mib: 4096,
            disk_gb: 8,
        };
        let env_h = "abcdef0123456789abcdef0123456789";
        let lock_h = "11223344556677889900aabbccddeeff";
        let base = format_instavm_base_snapshot_name(TargetArch::X86_64, env_h, profile).unwrap();
        assert_eq!(base, "offrig-base-amd64-abcdef012345-c2m4096d8");
        let parsed_base = parse_instavm_snapshot_name(&base).unwrap();
        assert_eq!(parsed_base.kind, SnapshotKind::Base);
        assert_eq!(parsed_base.resources, Some(profile));

        let deps = format_instavm_deps_snapshot_name(
            TargetArch::X86_64,
            env_h,
            lock_h,
            profile,
            "github-acme-web",
        )
        .unwrap();
        assert!(deps.len() <= 64);
        let parsed_deps = parse_instavm_snapshot_name(&deps).unwrap();
        assert_eq!(parsed_deps.kind, SnapshotKind::Deps);
        assert_eq!(parsed_deps.lock_hash.as_deref(), Some("112233445566"));
        assert!(repo_id_matches(
            parsed_deps.repo.as_deref().unwrap(),
            "github-acme-web"
        ));

        let saved_name = "checkpoint_after-debug-2026";
        let saved = format_instavm_saved_snapshot_name(
            TargetArch::X86_64,
            env_h,
            Some(lock_h),
            Some("github-acme-web"),
            saved_name,
        )
        .unwrap();
        let parsed_saved = parse_instavm_snapshot_name(&saved).unwrap();
        assert_eq!(parsed_saved.kind, SnapshotKind::Saved);
        assert_eq!(parsed_saved.saved_name.as_deref(), Some(saved_name));

        assert!(parse_instavm_snapshot_name("my-unrelated-user-snap").is_none());
        assert!(validate_instavm_saved_snapshot_name("BadUpper").is_err());
        assert!(validate_instavm_saved_snapshot_name("-bad-lead").is_err());
        assert!(validate_instavm_saved_snapshot_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn post_build_script_includes_dind_and_avoids_persistent_tmp_artifacts() {
        let script = render_instavm_base_post_build_script(
            true,
            DockerMode::Dind,
            &["sqlite3".to_string()],
            &[(
                "mise.toml".to_string(),
                b"[tools]\nnode = \"22\"\n".to_vec(),
            )],
            Some("echo hi"),
        );
        assert!(script.contains("docker.io"));
        assert!(script.contains("iptables-legacy"));
        assert!(script.contains("docker.service"));
        assert!(script.contains("/etc/docker/daemon.json"));
        assert!(script.contains("overlay2"));
        assert!(!script.contains("exec-opts"));
        assert!(!script.contains("download.docker.com"));
        assert!(script.contains("/usr/local/lib/offrig/env.sh"));
        assert!(script.contains("/usr/local/lib/offrig/runtime-user"));
        assert!(script.contains("MISE_STAGE=/usr/local/lib/offrig/.mise-stage"));
    }

    #[test]
    fn quiesce_cmd_never_self_matches_pgrep_and_has_proc_fallback() {
        let cmd = build_instavm_quiesce_cmd();
        assert!(cmd.contains("[o]ffrigd supervisor"));
        assert!(cmd.contains("[o]ffrigd worker"));
        assert!(cmd.contains("/proc/[0-9]*"));
        assert!(!cmd.contains("pgrep -f 'offrigd supervisor'"));
    }

    #[test]
    fn ensure_supervisor_cmd_bind_mounts_rom_overlay_docker_for_dind() {
        let cmd = build_instavm_ensure_supervisor_cmd(true, 45, 30, 60);
        assert!(cmd.contains("net.ipv4.ip_forward=1"));
        assert!(cmd.contains("/rom/overlay/docker"));
        assert!(cmd.contains("/var/lib/docker"));
        assert!(cmd.contains("--idle-minutes 0 --hold-cap-minutes 45 --dind"));
        assert!(cmd.contains("--require-dind"));
    }

    #[test]
    fn ssh_target_and_command_builder_reject_malicious_corpus_and_enforce_separator() {
        use crate::provider::ssh::test_corpus;

        let provider = InstaVmProvider::new(InstaVmProviderConfig {
            rig_name: "instavm".to_string(),
            api_url: "https://api.instavm.io".to_string(),
            ssh_host: "instavm.dev".to_string(),
            api_key: SecretValue::new("ivm_test_key".to_string()),
            api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
            idle_minutes: Some(15),
            hold_cap_minutes: Some(60),
            ssh_bin: Some("ssh".to_string()),
            ssh_keygen_bin: None,
            worker_bin: None,
            cache_dir: None,
        })
        .unwrap();

        let make_dto = |vm_id: &str, ssh_host: Option<&str>| VmInfoResponseDto {
            vm_id: vm_id.to_string(),
            session_id: None,
            status: "running".to_string(),
            created_at: None,
            started_at: None,
            ssh_host: ssh_host.map(str::to_string),
            vcpu_count: None,
            memory_mb: None,
            snapshot_id: None,
            successor_vm_id: None,
            metadata: None,
        };

        // Valid target and command builder place `--` immediately before `user@host`,
        // leaving UserKnownHostsFile unquoted without spaces and quoted with spaces.
        let valid_target = provider
            .resolve_ssh_target(&make_dto("vmid-abc-1", Some("vmid-abc-1@instavm.dev:2222")))
            .unwrap();
        assert_eq!(valid_target.user, "vmid-abc-1");
        assert_eq!(valid_target.host, "instavm.dev");
        assert_eq!(valid_target.port, Some(2222));

        let auth_no_space = SshAuthFiles {
            priv_key: PathBuf::from("/tmp/offrig/id_ed25519"),
            known_hosts: PathBuf::from("/tmp/offrig/instavm_known_hosts"),
        };
        let cmd = provider
            .build_ssh_command(&valid_target, &auth_no_space, "true")
            .unwrap();
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let sep_idx = args
            .iter()
            .position(|a| a == "--")
            .expect("missing `--` separator in InstaVM ssh args");
        assert_eq!(
            args.get(sep_idx + 1).map(String::as_str),
            Some("vmid-abc-1@instavm.dev")
        );
        assert_eq!(args.get(sep_idx + 2).map(String::as_str), Some("true"));
        assert!(args.contains(&"UserKnownHostsFile=/tmp/offrig/instavm_known_hosts".to_string()));

        let auth_with_space = SshAuthFiles {
            priv_key: PathBuf::from("/tmp/offrig/id_ed25519"),
            known_hosts: PathBuf::from("/tmp/my dir/instavm_known_hosts"),
        };
        let cmd_sp = provider
            .build_ssh_command(&valid_target, &auth_with_space, "true")
            .unwrap();
        let args_sp: Vec<String> = cmd_sp
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args_sp.contains(&"UserKnownHostsFile=\"/tmp/my dir/instavm_known_hosts\"".to_string())
        );

        let auth_with_quote = SshAuthFiles {
            priv_key: PathBuf::from("/tmp/offrig/id_ed25519"),
            known_hosts: PathBuf::from("/tmp/O'Brien/instavm_known_hosts"),
        };
        let cmd_qt = provider
            .build_ssh_command(&valid_target, &auth_with_quote, "true")
            .unwrap();
        let args_qt: Vec<String> = cmd_qt
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args_qt
                .contains(&"UserKnownHostsFile=\"/tmp/O'Brien/instavm_known_hosts\"".to_string())
        );

        // Reject port 0 and bracketed-IPv6 trailing garbage in parse_ssh_host_port and build_ssh_command.
        assert_eq!(
            parse_ssh_host_port("[::1]:2222").unwrap(),
            ("::1".to_string(), Some(2222))
        );
        assert_eq!(
            parse_ssh_host_port("[::1]").unwrap(),
            ("::1".to_string(), None)
        );
        for bad_hp in [
            "instavm.dev:0",
            "instavm.dev:notaport",
            "[::1]:0",
            "[::1]trailing",
            "[::1]:abc",
            "[]",
            "instavm.dev\nProxyCommand id",
        ] {
            assert!(
                parse_ssh_host_port(bad_hp).is_err(),
                "parse_ssh_host_port must reject `{bad_hp:?}`"
            );
        }
        assert!(
            provider
                .build_ssh_command(
                    &InstaVmSshTarget {
                        user: "vmid-abc-1".to_string(),
                        host: "instavm.dev".to_string(),
                        port: Some(0),
                    },
                    &auth_no_space,
                    "true",
                )
                .is_err()
        );

        // Reject interior spaces around `@` in ssh_host.
        for bad_target in ["vm-1@ instavm.dev", "vm-1 @instavm.dev"] {
            assert!(
                provider
                    .resolve_ssh_target(&make_dto("vmid-abc-1", Some(bad_target)))
                    .is_err(),
                "resolve_ssh_target must reject interior space `{bad_target:?}`"
            );
        }

        // Reject every malicious user, hostname, and known_hosts path from the shared corpus.
        for &bad_user in test_corpus::MALICIOUS_SSH_USERS {
            assert!(
                provider
                    .resolve_ssh_target(&make_dto(bad_user, None))
                    .is_err(),
                "resolve_ssh_target must reject user `{bad_user:?}`"
            );
            assert!(
                provider
                    .build_ssh_command(
                        &InstaVmSshTarget {
                            user: bad_user.to_string(),
                            host: "instavm.dev".to_string(),
                            port: None,
                        },
                        &auth_no_space,
                        "true",
                    )
                    .is_err(),
                "build_ssh_command must reject user `{bad_user:?}`"
            );
        }
        for &bad_host in test_corpus::MALICIOUS_SSH_HOSTNAMES {
            assert!(
                provider
                    .build_ssh_command(
                        &InstaVmSshTarget {
                            user: "vmid-abc-1".to_string(),
                            host: bad_host.to_string(),
                            port: None,
                        },
                        &auth_no_space,
                        "true",
                    )
                    .is_err(),
                "build_ssh_command must reject host `{bad_host:?}`"
            );
            if !bad_host.is_empty() && !matches!(bad_host, "[::1]" | "evil.test:22") {
                assert!(
                    provider
                        .resolve_ssh_target(&make_dto(
                            "vmid-abc-1",
                            Some(&format!("vmid-abc-1@{bad_host}")),
                        ))
                        .is_err(),
                    "resolve_ssh_target must reject ssh_host with `{bad_host:?}`"
                );
            }
        }
        // Bracketed IPv6 and `host:port` are accepted at the `ssh_host` endpoint layer
        // and parsed into bare host + optional port before `build_ssh_command`.
        let ipv6_target = provider
            .resolve_ssh_target(&make_dto("vmid-abc-1", Some("vmid-abc-1@[::1]")))
            .unwrap();
        assert_eq!(ipv6_target.host, "::1");
        assert_eq!(ipv6_target.port, None);
        let hp_target = provider
            .resolve_ssh_target(&make_dto("vmid-abc-1", Some("vmid-abc-1@evil.test:22")))
            .unwrap();
        assert_eq!(hp_target.host, "evil.test");
        assert_eq!(hp_target.port, Some(22));
        for &bad_path in test_corpus::MALICIOUS_SSH_CONFIG_PATHS {
            let bad_auth = SshAuthFiles {
                priv_key: PathBuf::from("/tmp/offrig/id_ed25519"),
                known_hosts: PathBuf::from(bad_path),
            };
            assert!(
                provider
                    .build_ssh_command(&valid_target, &bad_auth, "true")
                    .is_err(),
                "build_ssh_command must reject known_hosts path `{bad_path:?}`"
            );
        }
        assert!(crate::config::validate_instavm_ssh_host("-oProxyCommand=id").is_err());
    }
}
