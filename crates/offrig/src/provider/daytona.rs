//! Hosted-sandbox `DaytonaProvider` implementing [`Provider`] over Daytona's production
//! v0/v1 REST API (`https://app.daytona.io/api`, `v0.238.0`) and short-lived OpenSSH
//! gateway (`docs/research/daytona.md`, `ADR-0013`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::stream::{self, StreamExt};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::config::DockerMode;
use crate::provider::base_image::{
    DAYTONA_RUNTIME_USER_FILE, render_daytona_inline_dockerfile, shell_single_quote,
};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator};
use crate::provider::ssh::{
    ensure_ssh_socket_dir, resolve_ssh_bin, validate_ssh_config_path, validate_ssh_hostname,
    validate_ssh_user,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches, parse_optional_timeout_env,
    validate_resource_spec,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const DEFAULT_DAYTONA_CPU: u32 = 2;
pub const DEFAULT_DAYTONA_MEMORY_GIB: u32 = 4;
pub const DEFAULT_DAYTONA_DISK_GIB: u32 = 10;

pub const DAYTONA_CLOUD_MAX_CPU: u32 = 16;
pub const DAYTONA_CLOUD_MAX_MEMORY_MIB: u64 = 32 * 1024;
pub const DAYTONA_CLOUD_MAX_DISK_MIB: u64 = 256 * 1024;

pub const ENV_DAYTONA_HTTP_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_HTTP_TIMEOUT_SECS";
pub const ENV_DAYTONA_BUILD_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_BUILD_TIMEOUT_SECS";
pub const ENV_DAYTONA_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_DAYTONA_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_SANDBOX_TIMEOUT_SECS";
pub const ENV_DAYTONA_DELETE_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_DELETE_TIMEOUT_SECS";
pub const ENV_DAYTONA_SSH_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_SSH_TIMEOUT_SECS";
pub const ENV_DAYTONA_DIND_TIMEOUT_SECS: &str = "OFFRIG_DAYTONA_DIND_TIMEOUT_SECS";
pub const ENV_DAYTONA_SSH_TOKEN_MINUTES: &str = "OFFRIG_DAYTONA_SSH_TOKEN_MINUTES";
pub const ENV_DAYTONA_MAX_PAGES: &str = "OFFRIG_DAYTONA_MAX_PAGES";
pub const ENV_DAYTONA_ARCH: &str = "OFFRIG_DAYTONA_ARCH";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 300;
const DEFAULT_DELETE_TIMEOUT_SECS: u64 = 120;
const DEFAULT_SSH_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;
const DEFAULT_SSH_TOKEN_MINUTES: u64 = 60;
const MIN_SSH_TOKEN_MINUTES: u64 = 5;
const MAX_SSH_TOKEN_MINUTES: u64 = 1440;

const DEFAULT_MAX_PAGINATION_PAGES: usize = 100;
const SANDBOX_HYDRATION_CONCURRENCY: usize = 8;
const DEFAULT_LIST_VISIBILITY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ERROR_BODY_CHARS: usize = 512;
const SSH_STDERR_RING_LIMIT: usize = 8 * 1024;
const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const SUPERVISOR_REMOTE_SOCKET: &str = "/run/offrig/supervisor.sock";
const STREAM_GO_SENTINEL: &str = "OFFRIG_STREAM_GO";
const NEED_SETUP_PREFIX: &str = "OFFRIG_NEED_SETUP:";

const LBL_MANAGED: &str = "dev.offrig.managed";
const LBL_KIND: &str = "dev.offrig.kind";
const LBL_ENV_HASH: &str = "dev.offrig.env_hash";
const LBL_REPO: &str = "dev.offrig.repo";
const LBL_LOCK_HASH: &str = "dev.offrig.lock_hash";
const LBL_WORKTREE: &str = "dev.offrig.worktree";
const LBL_WORKTREE_PATH: &str = "dev.offrig.worktree_path";
const LBL_ARCH: &str = "dev.offrig.arch";
const LBL_CREATED_AT: &str = "dev.offrig.created_at";
const LBL_NAME: &str = "dev.offrig.name";
const LBL_DOCKER_MODE: &str = "dev.offrig.docker_mode";
const LBL_RESOURCES: &str = "dev.offrig.resources";

static UNIQUE_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration & timeouts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DaytonaProviderConfig {
    pub rig_name: String,
    pub api_url: String,
    pub api_key: SecretValue,
    pub api_key_descriptor: String,
    pub target: Option<String>,
    pub auto_stop_minutes: Option<u64>,
    pub auto_archive_days: Option<u64>,
    pub ssh_bin: Option<String>,
    pub worker_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct DaytonaRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    delete: Duration,
    list_visibility: Duration,
    ssh: Duration,
    dind: Duration,
    ssh_token_minutes: u64,
    max_pages: usize,
}

impl DaytonaRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http_secs = parse_optional_timeout_env(ENV_DAYTONA_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_DAYTONA_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_DAYTONA_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_DAYTONA_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let delete_secs = parse_optional_timeout_env(ENV_DAYTONA_DELETE_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DELETE_TIMEOUT_SECS);
        let ssh_secs = parse_optional_timeout_env(ENV_DAYTONA_SSH_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SSH_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_DAYTONA_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let ssh_token_minutes = parse_optional_timeout_env(ENV_DAYTONA_SSH_TOKEN_MINUTES)?
            .unwrap_or(DEFAULT_SSH_TOKEN_MINUTES);
        if !(MIN_SSH_TOKEN_MINUTES..=MAX_SSH_TOKEN_MINUTES).contains(&ssh_token_minutes) {
            return Err(ProviderError::InvalidEnv {
                env_var: ENV_DAYTONA_SSH_TOKEN_MINUTES,
                value: ssh_token_minutes.to_string(),
                reason: format!(
                    "must be between {MIN_SSH_TOKEN_MINUTES} and {MAX_SSH_TOKEN_MINUTES} minutes"
                ),
            });
        }
        let max_pages = match parse_optional_timeout_env(ENV_DAYTONA_MAX_PAGES)? {
            Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
            None => DEFAULT_MAX_PAGINATION_PAGES,
        };
        Ok(Self {
            http: Duration::from_secs(http_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            delete: Duration::from_secs(delete_secs),
            list_visibility: DEFAULT_LIST_VISIBILITY_TIMEOUT,
            ssh: Duration::from_secs(ssh_secs),
            dind: Duration::from_secs(dind_secs),
            ssh_token_minutes,
            max_pages,
        })
    }
}

// ---------------------------------------------------------------------------
// Resource profile & bijective `offrig-` Snapshot naming grammar (`ADR-0013`)
// ---------------------------------------------------------------------------

/// Integer Daytona resource profile (`cpu`, `memory_gib`, `disk_gib`) baked into
/// Layer-0 **Base Snapshots** and Layer-1 **Deps Snapshots**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaytonaResourceProfile {
    pub cpu: u32,
    pub memory_gib: u32,
    pub disk_gib: u32,
}

impl DaytonaResourceProfile {
    pub fn from_spec(spec: &ResourceSpec) -> Result<Self, ProviderError> {
        let cpu = spec.cpu.unwrap_or(DEFAULT_DAYTONA_CPU);
        let memory_gib = match spec.memory_mib {
            Some(mib) => mib_to_gib_ceil(mib)?,
            None => DEFAULT_DAYTONA_MEMORY_GIB,
        };
        let disk_gib = match spec.disk_mib {
            Some(mib) => mib_to_gib_ceil(mib)?,
            None => DEFAULT_DAYTONA_DISK_GIB,
        };
        Ok(Self {
            cpu,
            memory_gib,
            disk_gib,
        })
    }

    pub fn to_token(self) -> String {
        format!("c{}m{}d{}", self.cpu, self.memory_gib, self.disk_gib)
    }

    pub fn parse_token(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix('c')?;
        let (cpu_s, rest) = rest.split_once('m')?;
        let (mem_s, disk_s) = rest.split_once('d')?;
        let parse_pos = |s: &str| -> Option<u32> {
            if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u32>().ok().filter(|&v| v > 0)
        };
        Some(Self {
            cpu: parse_pos(cpu_s)?,
            memory_gib: parse_pos(mem_s)?,
            disk_gib: parse_pos(disk_s)?,
        })
    }

    pub fn to_resource_spec(self) -> ResourceSpec {
        ResourceSpec {
            cpu: Some(self.cpu),
            memory_mib: Some(u64::from(self.memory_gib).saturating_mul(1024)),
            disk_mib: Some(u64::from(self.disk_gib).saturating_mul(1024)),
        }
    }
}

pub fn mib_to_gib_ceil(mib: u64) -> Result<u32, ProviderError> {
    let gib = mib.div_ceil(1024).max(1);
    u32::try_from(gib).map_err(|_| {
        ProviderError::InvalidResource(format!("resource size `{mib}` MiB overflows u32 GiB"))
    })
}

fn arch_to_daytona_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

fn parse_daytona_arch_token(raw: &str) -> Option<TargetArch> {
    match raw {
        "amd64" => Some(TargetArch::X86_64),
        "arm64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn short12(hash: &str) -> &str {
    let end = hash.len().min(12);
    &hash[..end]
}

fn is_valid_hex12(s: &str) -> bool {
    s.len() == 12
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Decoded metadata from a reversible `offrig-` Daytona **Snapshot** name (`ADR-0013`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDaytonaSnapshotName {
    pub kind: SnapshotKind,
    pub arch: TargetArch,
    pub env_hash: String,
    pub lock_hash: Option<String>,
    pub repo: Option<String>,
    pub saved_name: Option<String>,
    pub resources: Option<DaytonaResourceProfile>,
}

pub fn format_base_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    resources: DaytonaResourceProfile,
) -> String {
    format!(
        "offrig-base-{}-{}-{}",
        arch_to_daytona_token(arch),
        short12(env_hash),
        resources.to_token()
    )
}

pub fn format_deps_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: &str,
    resources: DaytonaResourceProfile,
    repo_id: &str,
) -> String {
    format!(
        "offrig-deps-{}-{}-{}-{}-{}",
        arch_to_daytona_token(arch),
        short12(env_hash),
        short12(lock_hash),
        resources.to_token(),
        repo_id
    )
}

pub fn format_saved_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
    saved_name: &str,
) -> String {
    let env_part = if env_hash.is_empty() {
        "none"
    } else {
        short12(env_hash)
    };
    let lock_part = match lock_hash.filter(|s| !s.is_empty()) {
        Some(l) => short12(l),
        None => "none",
    };
    let repo_clean = repo_id.unwrap_or("");
    if repo_clean.is_empty() {
        format!(
            "offrig-saved-{}-{}-{}-r0-{}",
            arch_to_daytona_token(arch),
            env_part,
            lock_part,
            saved_name
        )
    } else {
        format!(
            "offrig-saved-{}-{}-{}-r{}-{}-{}",
            arch_to_daytona_token(arch),
            env_part,
            lock_part,
            repo_clean.len(),
            repo_clean,
            saved_name
        )
    }
}

pub fn format_saved_snapshot_name_with_generation(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
    saved_name: &str,
    generation: &str,
) -> String {
    let env_part = if env_hash.is_empty() {
        "none"
    } else {
        short12(env_hash)
    };
    let lock_part = match lock_hash.filter(|s| !s.is_empty()) {
        Some(l) => short12(l),
        None => "none",
    };
    let repo_clean = repo_id.unwrap_or("");
    if repo_clean.is_empty() {
        format!(
            "offrig-saved-{}-{}-{}-r0g{}-{}",
            arch_to_daytona_token(arch),
            env_part,
            lock_part,
            generation,
            saved_name
        )
    } else {
        format!(
            "offrig-saved-{}-{}-{}-r{}g{}-{}-{}",
            arch_to_daytona_token(arch),
            env_part,
            lock_part,
            repo_clean.len(),
            generation,
            repo_clean,
            saved_name
        )
    }
}

pub fn parse_daytona_snapshot_name(raw: &str) -> Option<ParsedDaytonaSnapshotName> {
    if let Some(rest) = raw.strip_prefix("offrig-base-") {
        let mut parts = rest.split('-');
        let arch = parse_daytona_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        let res_tok = parts.next()?;
        if parts.next().is_some() || !is_valid_hex12(env12) {
            return None;
        }
        let resources = DaytonaResourceProfile::parse_token(res_tok)?;
        return Some(ParsedDaytonaSnapshotName {
            kind: SnapshotKind::Base,
            arch,
            env_hash: env12.to_string(),
            lock_hash: None,
            repo: None,
            saved_name: None,
            resources: Some(resources),
        });
    }

    if let Some(rest) = raw.strip_prefix("offrig-deps-") {
        let mut parts = rest.splitn(5, '-');
        let arch = parse_daytona_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        let lock12 = parts.next()?;
        let res_tok = parts.next()?;
        let repo_id = parts.next()?;
        if !is_valid_hex12(env12) || !is_valid_hex12(lock12) || repo_id.is_empty() {
            return None;
        }
        let resources = DaytonaResourceProfile::parse_token(res_tok)?;
        return Some(ParsedDaytonaSnapshotName {
            kind: SnapshotKind::Deps,
            arch,
            env_hash: env12.to_string(),
            lock_hash: Some(lock12.to_string()),
            repo: Some(repo_id.to_string()),
            saved_name: None,
            resources: Some(resources),
        });
    }

    if let Some(rest) = raw.strip_prefix("offrig-saved-") {
        let mut parts = rest.splitn(5, '-');
        let arch = parse_daytona_arch_token(parts.next()?)?;
        let env_part = parts.next()?;
        let lock_part = parts.next()?;
        let rlen_part = parts.next()?;
        let tail = parts.next()?;

        let env_hash = if env_part == "none" {
            String::new()
        } else if is_valid_hex12(env_part) {
            env_part.to_string()
        } else {
            return None;
        };
        let lock_hash = if lock_part == "none" {
            None
        } else if is_valid_hex12(lock_part) {
            Some(lock_part.to_string())
        } else {
            return None;
        };

        let after_r = rlen_part.strip_prefix('r')?;
        let len_digits = if let Some((digits, gen_tok)) = after_r.split_once('g') {
            if gen_tok.is_empty()
                || gen_tok.len() > 16
                || !gen_tok
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return None;
            }
            digits
        } else {
            after_r
        };
        if len_digits.is_empty() || !len_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let repo_len: usize = len_digits.parse().ok()?;
        let (repo, saved_name) = if repo_len == 0 {
            if tail.is_empty() {
                return None;
            }
            (None, tail.to_string())
        } else {
            if tail.len() <= repo_len || !tail.is_char_boundary(repo_len) {
                return None;
            }
            let repo_slice = &tail[..repo_len];
            let after_repo = tail[repo_len..].strip_prefix('-')?;
            if after_repo.is_empty() {
                return None;
            }
            (Some(repo_slice.to_string()), after_repo.to_string())
        };

        return Some(ParsedDaytonaSnapshotName {
            kind: SnapshotKind::Saved,
            arch,
            env_hash,
            lock_hash,
            repo,
            saved_name: Some(saved_name),
            resources: None,
        });
    }

    None
}

// ---------------------------------------------------------------------------
// Daytona v0/v1 REST DTOs (`https://app.daytona.io/api`, `v0.238.0`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegionDto {
    id: String,
    name: String,
    #[serde(default)]
    ssh_gateway_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotDto {
    id: String,
    name: String,
    state: String,
    #[serde(default)]
    general: Option<bool>,
    #[serde(default)]
    cpu: Option<u32>,
    #[serde(default)]
    mem: Option<u32>,
    #[serde(default)]
    disk: Option<u32>,
    #[serde(default)]
    size: Option<f64>,
    #[serde(default)]
    error_reason: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    region_ids: Vec<String>,
    #[serde(default)]
    source_sandbox_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaginatedSnapshotsDto {
    #[serde(default)]
    items: Vec<SnapshotDto>,
    #[serde(default)]
    total_pages: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateBuildInfoReq {
    dockerfile_content: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSnapshotReq {
    name: String,
    cpu: u32,
    memory: u32,
    disk: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<String>,
    build_info: CreateBuildInfoReq,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSandboxSnapshotReq {
    name: String,
    include_memory: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateDaytonaSandboxReq {
    name: String,
    snapshot: String,
    labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_stop_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_archive_interval: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResizeDaytonaSandboxReq {
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxDto {
    id: String,
    #[serde(default)]
    name: Option<String>,
    state: String,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    cpu: Option<u32>,
    #[serde(default)]
    memory: Option<u32>,
    #[serde(default)]
    disk: Option<u32>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    error_reason: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaginatedSandboxesDto {
    #[serde(default)]
    items: Vec<SandboxDto>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshAccessDto {
    token: String,
    #[serde(default)]
    ssh_command: Option<String>,
}

// ---------------------------------------------------------------------------
// DaytonaProvider
// ---------------------------------------------------------------------------

pub struct DaytonaProvider {
    cfg: DaytonaProviderConfig,
    timeouts: DaytonaRuntimeLimits,
    client: Client,
    ssh_bin: String,
    cached_region_ssh_gateway: Mutex<Option<String>>,
    resolved_target_region_id: Mutex<Option<String>>,
}

impl DaytonaProvider {
    pub fn new(cfg: DaytonaProviderConfig) -> Result<Self, ProviderError> {
        let timeouts = DaytonaRuntimeLimits::from_env()?;
        let connect_timeout = timeouts.http.min(Duration::from_secs(10));
        let client = super::http_client_builder()
            .connect_timeout(connect_timeout)
            .timeout(timeouts.http)
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed constructing Daytona HTTP client: {err}"))
            })?;
        let ssh_bin = cfg
            .ssh_bin
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(resolve_ssh_bin);
        Ok(Self {
            cfg,
            timeouts,
            client,
            ssh_bin,
            cached_region_ssh_gateway: Mutex::new(None),
            resolved_target_region_id: Mutex::new(None),
        })
    }

    #[doc(hidden)]
    pub fn with_delete_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.delete = timeout;
        self
    }

    #[doc(hidden)]
    pub fn with_list_visibility_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.list_visibility = timeout;
        self
    }

    /// Fetch `GET /regions`, validate and resolve `self.cfg.target` (matching region `id`
    /// or display `name`), and cache both the canonical region `id` and SSH gateway URL.
    /// Returns `(api_version_header, resolved_target_id)`.
    async fn fetch_and_resolve_regions(
        &self,
        op: &str,
    ) -> Result<(Option<String>, Option<String>), ProviderError> {
        let (reg_status, reg_ver, reg_body) = self
            .send_request(Method::GET, "/regions", None, true)
            .await?;
        if !reg_status.is_success() {
            return Err(self.map_http_error(reg_status, &reg_body, op, NotFoundKind::Generic));
        }
        let regions: Vec<RegionDto> = serde_json::from_str(&reg_body).map_err(|err| {
            ProviderError::DaemonUnreachable(format!(
                "invalid Daytona `/regions` JSON response: {err}"
            ))
        })?;

        let resolved_id = if let Some(ref target) = self.cfg.target {
            if let Some(found) = regions
                .iter()
                .find(|r| r.id == *target || r.name == *target)
            {
                if let Ok(mut guard) = self.resolved_target_region_id.lock() {
                    *guard = Some(found.id.clone());
                }
                if let Some(ref gw) = found.ssh_gateway_url
                    && let Ok(mut guard) = self.cached_region_ssh_gateway.lock()
                {
                    *guard = Some(gw.clone());
                }
                Some(found.id.clone())
            } else {
                let names: Vec<&str> = regions.iter().map(|r| r.id.as_str()).collect();
                return Err(ProviderError::DaemonUnreachable(format!(
                    "configured Daytona target `{target}` not found at {}; available regions: {}",
                    self.cfg.api_url,
                    if names.is_empty() {
                        "(none)".to_string()
                    } else {
                        names.join(", ")
                    }
                )));
            }
        } else {
            if let Some(first_gw) = regions.iter().find_map(|r| r.ssh_gateway_url.clone())
                && let Ok(mut guard) = self.cached_region_ssh_gateway.lock()
            {
                *guard = Some(first_gw);
            }
            None
        };

        Ok((reg_ver, resolved_id))
    }

    /// Resolve a configured `--target` (which may be a Daytona region `id` or `name`)
    /// to its canonical region `id`, using the cached lookup when available.
    async fn resolve_effective_target_id(&self) -> Result<Option<String>, ProviderError> {
        if self.cfg.target.is_none() {
            return Ok(None);
        }
        if let Ok(guard) = self.resolved_target_region_id.lock()
            && let Some(ref cached) = *guard
        {
            return Ok(Some(cached.clone()));
        }
        let (_, resolved) = self.fetch_and_resolve_regions("regions").await?;
        Ok(resolved)
    }

    fn redact(&self, text: &str, extra_secrets: &[&str]) -> String {
        let mut list = Vec::with_capacity(1 + extra_secrets.len());
        list.push(self.cfg.api_key.expose());
        list.extend_from_slice(extra_secrets);
        redact_secrets(text, &list)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.cfg.api_url.trim_end_matches('/'), path)
    }

    fn is_daytona_cloud(&self) -> bool {
        extract_url_host(&self.cfg.api_url)
            .is_some_and(|h| h.eq_ignore_ascii_case("app.daytona.io"))
    }

    fn resolve_target_arch() -> Result<TargetArch, ProviderError> {
        match std::env::var(ENV_DAYTONA_ARCH) {
            Ok(raw) if !raw.trim().is_empty() => {
                TargetArch::parse(&raw).ok_or_else(|| ProviderError::InvalidEnv {
                    env_var: ENV_DAYTONA_ARCH,
                    value: raw,
                    reason: "expected `x86_64`/`amd64` or `aarch64`/`arm64`".to_string(),
                })
            }
            Ok(_) | Err(std::env::VarError::NotPresent) => Ok(TargetArch::X86_64),
            Err(std::env::VarError::NotUnicode(_)) => Err(ProviderError::InvalidEnv {
                env_var: ENV_DAYTONA_ARCH,
                value: "<non-unicode>".to_string(),
                reason: "value must be valid UTF-8".to_string(),
            }),
        }
    }

    /// Execute one Daytona REST request with bounded retry semantics:
    /// - `idempotent == true`: retry transport errors and `429`/`500`/`502`/`503`/`504`.
    /// - `idempotent == false` (create mutations): retry only `429`/`503`.
    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        idempotent: bool,
    ) -> Result<(StatusCode, Option<String>, String), ProviderError> {
        let url = self.url(path);
        const MAX_ATTEMPTS: usize = 3;
        const BACKOFFS_MS: [u64; 2] = [250, 750];

        let mut attempt = 0usize;
        while attempt < MAX_ATTEMPTS {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .bearer_auth(self.cfg.api_key.expose())
                .header(reqwest::header::ACCEPT, "application/json");
            if let Some(json_body) = body {
                req = req.json(json_body);
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let api_ver = resp
                        .headers()
                        .get("x-daytona-api-version")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let retry_after = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .map(|s| Duration::from_secs(s.min(10)));
                    let text = resp.text().await.unwrap_or_default();

                    let retryable_status = if idempotent {
                        matches!(
                            status,
                            StatusCode::TOO_MANY_REQUESTS
                                | StatusCode::INTERNAL_SERVER_ERROR
                                | StatusCode::BAD_GATEWAY
                                | StatusCode::SERVICE_UNAVAILABLE
                                | StatusCode::GATEWAY_TIMEOUT
                        )
                    } else {
                        matches!(
                            status,
                            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
                        )
                    };

                    if retryable_status && attempt + 1 < MAX_ATTEMPTS {
                        let delay = retry_after
                            .unwrap_or_else(|| Duration::from_millis(BACKOFFS_MS[attempt]));
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Ok((status, api_ver, text));
                }
                Err(err) => {
                    if err.is_timeout() && (!idempotent || attempt + 1 >= MAX_ATTEMPTS) {
                        return Err(ProviderError::Timeout {
                            limit: "daytona_http_timeout",
                            timeout_secs: self.timeouts.http.as_secs(),
                            env_var: ENV_DAYTONA_HTTP_TIMEOUT_SECS,
                        });
                    }
                    if idempotent && attempt + 1 < MAX_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(BACKOFFS_MS[attempt])).await;
                        attempt += 1;
                        continue;
                    }
                    let msg = self.redact(&err.to_string(), &[]);
                    return Err(ProviderError::Transport(format!(
                        "Daytona HTTP request `{method} {path}` failed: {msg}"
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
        not_found_kind: NotFoundKind,
    ) -> ProviderError {
        let preview = truncate_and_redact(body, MAX_ERROR_BODY_CHARS, |s| self.redact(s, &[]));
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                let msg = format!(
                    "Daytona API authentication/authorization failed ({status}) on {context} \
                     using `{}`: {preview}",
                    self.cfg.api_key_descriptor
                );
                if context == "probe" {
                    ProviderError::DaemonUnreachable(msg)
                } else {
                    ProviderError::Transport(msg)
                }
            }
            StatusCode::PAYMENT_REQUIRED | StatusCode::TOO_MANY_REQUESTS => {
                ProviderError::Transport(format!(
                    "Daytona {context} rejected ({status}): {preview}"
                ))
            }
            StatusCode::NOT_FOUND => match not_found_kind {
                NotFoundKind::Sandbox(id) => ProviderError::SandboxNotFound(id.to_string()),
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotNotFound(id.to_string()),
                NotFoundKind::Generic => {
                    ProviderError::Other(format!("Daytona {context} returned 404: {preview}"))
                }
            },
            StatusCode::CONFLICT => match not_found_kind {
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotInUse(id.to_string()),
                _ => ProviderError::Other(format!("Daytona {context} conflict (409): {preview}")),
            },
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                if context.contains("base_snapshot") {
                    ProviderError::ImageBuild(format!(
                        "Daytona {context} rejected ({status}): {preview}"
                    ))
                } else if preview.to_ascii_lowercase().contains("resource")
                    || preview.to_ascii_lowercase().contains("cpu")
                    || preview.to_ascii_lowercase().contains("memory")
                    || preview.to_ascii_lowercase().contains("disk")
                {
                    ProviderError::InvalidResource(format!(
                        "Daytona {context} rejected ({status}): {preview} \
                         (check `[resources]` in `offrig.toml`; Daytona ceilings: \
                         {} vCPU / {} GiB RAM / {} GiB disk)",
                        DAYTONA_CLOUD_MAX_CPU,
                        DAYTONA_CLOUD_MAX_MEMORY_MIB / 1024,
                        DAYTONA_CLOUD_MAX_DISK_MIB / 1024,
                    ))
                } else {
                    ProviderError::Other(format!("Daytona {context} failed ({status}): {preview}"))
                }
            }
            _ => ProviderError::Other(format!("Daytona {context} failed ({status}): {preview}")),
        }
    }

    async fn get_snapshot_by_name_or_id(
        &self,
        id_or_name: &str,
    ) -> Result<Option<SnapshotDto>, ProviderError> {
        let encoded = pct_encode_segment(id_or_name);
        let path = format!("/snapshots/{encoded}");
        let (status, _, body) = self.send_request(Method::GET, &path, None, true).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "get_snapshot",
                NotFoundKind::Snapshot(id_or_name),
            ));
        }
        let dto: SnapshotDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Daytona SnapshotDto JSON: {err}"))
        })?;
        Ok(Some(dto))
    }

    async fn get_sandbox_dto(&self, id: &SandboxId) -> Result<SandboxDto, ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandbox/{encoded}");
        let (status, _, body) = self.send_request(Method::GET, &path, None, true).await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "get_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        serde_json::from_str(&body)
            .map_err(|err| ProviderError::Other(format!("invalid Daytona SandboxDto JSON: {err}")))
    }

    async fn wait_snapshot_active(
        &self,
        name_or_id: &str,
        timeout: Duration,
        limit_name: &'static str,
        env_var: &'static str,
        is_base_build: bool,
    ) -> Result<SnapshotDto, ProviderError> {
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            if let Some(dto) = self.get_snapshot_by_name_or_id(name_or_id).await? {
                match dto.state.to_ascii_lowercase().as_str() {
                    "active" => return Ok(dto),
                    "error" | "build_failed" | "failed" => {
                        let reason = dto
                            .error_reason
                            .as_deref()
                            .map(|r| self.redact(r, &[]))
                            .unwrap_or_else(|| format!("snapshot entered state `{}`", dto.state));
                        let hint = snapshot_failure_hint(&reason);
                        let full = format!(
                            "Daytona Snapshot `{}` failed (state={}): {reason}{hint}",
                            dto.name, dto.state
                        );
                        return if is_base_build {
                            Err(ProviderError::ImageBuild(full))
                        } else {
                            Err(ProviderError::Other(full))
                        };
                    }
                    _ => {}
                }
            }
            if started.elapsed() >= timeout {
                return Err(ProviderError::Timeout {
                    limit: limit_name,
                    timeout_secs: timeout.as_secs(),
                    env_var,
                });
            }
            tokio::time::sleep(poll_delay_build(step)).await;
            step += 1;
        }
    }

    async fn delete_snapshot_and_wait(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/snapshots/{encoded}");
        let (status, _, body) = self.send_request(Method::DELETE, &path, None, true).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "delete_snapshot",
                NotFoundKind::Snapshot(&id.0),
            ));
        }

        let started = Instant::now();
        let mut step = 0usize;
        loop {
            match self.get_snapshot_by_name_or_id(&id.0).await? {
                None => return Ok(()),
                Some(dto) => {
                    let st = dto.state.to_ascii_lowercase();
                    if st == "deleted" {
                        return Ok(());
                    }
                    if st == "error" {
                        let reason = dto
                            .error_reason
                            .as_deref()
                            .map(|r| self.redact(r, &[]))
                            .unwrap_or_else(|| "snapshot delete failed".to_string());
                        return Err(ProviderError::Other(format!(
                            "Daytona Snapshot `{}` delete entered error state: {reason}",
                            id.0
                        )));
                    }
                }
            }
            if started.elapsed() >= self.timeouts.delete {
                return Err(ProviderError::Timeout {
                    limit: "daytona_delete_timeout",
                    timeout_secs: self.timeouts.delete.as_secs(),
                    env_var: ENV_DAYTONA_DELETE_TIMEOUT_SECS,
                });
            }
            tokio::time::sleep(poll_delay_fast(step)).await;
            step += 1;
        }
    }

    async fn wait_sandbox_state(
        &self,
        id: &SandboxId,
        target_states: &[&str],
    ) -> Result<SandboxDto, ProviderError> {
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            let dto = self.get_sandbox_dto(id).await?;
            let state_lower = dto.state.to_ascii_lowercase();
            if target_states.iter().any(|&s| s == state_lower) {
                return Ok(dto);
            }
            if matches!(
                state_lower.as_str(),
                "error" | "build_failed" | "destroyed" | "deleted"
            ) {
                let reason = dto
                    .error_reason
                    .as_deref()
                    .map(|r| self.redact(r, &[]))
                    .unwrap_or_else(|| format!("sandbox entered state `{}`", dto.state));
                return Err(ProviderError::Other(format!(
                    "Daytona Sandbox `{}` failed (state={}): {reason}",
                    id.0, dto.state
                )));
            }
            if started.elapsed() >= self.timeouts.sandbox {
                return Err(ProviderError::Timeout {
                    limit: "daytona_sandbox_timeout",
                    timeout_secs: self.timeouts.sandbox.as_secs(),
                    env_var: ENV_DAYTONA_SANDBOX_TIMEOUT_SECS,
                });
            }
            tokio::time::sleep(poll_delay_fast(step)).await;
            step += 1;
        }
    }

    fn snapshot_dto_to_info(
        &self,
        dto: &SnapshotDto,
        resolved_target_id: Option<&str>,
    ) -> Option<SnapshotInfo> {
        if dto.general == Some(true) {
            return None;
        }
        let st = dto.state.to_ascii_lowercase();
        if matches!(st.as_str(), "removing" | "deleted") {
            return None;
        }
        if let Some(ref target) = self.cfg.target
            && !dto.region_ids.is_empty()
            && !dto
                .region_ids
                .iter()
                .any(|r| r == target || resolved_target_id == Some(r.as_str()))
        {
            return None;
        }
        let parsed = parse_daytona_snapshot_name(&dto.name)?;
        let mut labels = BTreeMap::new();
        labels.insert(LBL_MANAGED.to_string(), "true".to_string());
        labels.insert(LBL_KIND.to_string(), parsed.kind.as_label().to_string());
        labels.insert(LBL_ARCH.to_string(), parsed.arch.as_str().to_string());
        if !parsed.env_hash.is_empty() {
            labels.insert(LBL_ENV_HASH.to_string(), parsed.env_hash.clone());
        }
        if let Some(ref repo) = parsed.repo {
            labels.insert(LBL_REPO.to_string(), repo.clone());
        }
        if let Some(ref lock) = parsed.lock_hash {
            labels.insert(LBL_LOCK_HASH.to_string(), lock.clone());
        }
        if let Some(ref saved) = parsed.saved_name {
            labels.insert(LBL_NAME.to_string(), saved.clone());
        }
        if let Some(res) = parsed.resources {
            labels.insert(LBL_RESOURCES.to_string(), res.to_token());
        } else if let (Some(c), Some(m), Some(d)) = (dto.cpu, dto.mem, dto.disk)
            && c > 0
            && m > 0
            && d > 0
        {
            labels.insert(
                LBL_RESOURCES.to_string(),
                DaytonaResourceProfile {
                    cpu: c,
                    memory_gib: m,
                    disk_gib: d,
                }
                .to_token(),
            );
        }

        let size_bytes = dto.size.and_then(|gb| {
            if gb.is_finite() && gb >= 0.0 {
                Some((gb * 1024.0 * 1024.0 * 1024.0).round() as u64)
            } else {
                None
            }
        });

        Some(SnapshotInfo {
            id: SnapshotId(dto.id.clone()),
            tag: dto.name.clone(),
            kind: parsed.kind,
            name: parsed.saved_name,
            env_hash: parsed.env_hash,
            parent_env_hash: None,
            repo: parsed.repo,
            lock_hash: parsed.lock_hash,
            arch: Some(parsed.arch),
            created_at: dto.created_at.clone(),
            size_bytes,
            source_sandbox: dto.source_sandbox_id.clone(),
            labels,
        })
    }

    fn sandbox_dto_to_info(
        &self,
        dto: &SandboxDto,
        resolved_target_id: Option<&str>,
    ) -> Option<SandboxInfo> {
        let state_lower = dto.state.to_ascii_lowercase();
        if matches!(state_lower.as_str(), "destroyed" | "deleted" | "destroying") {
            return None;
        }
        let labels = dto.labels.clone().unwrap_or_default();
        if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
            return None;
        }
        if let Some(ref target) = self.cfg.target
            && let Some(ref sb_target) = dto.target
            && !sb_target.is_empty()
            && sb_target != target
            && resolved_target_id != Some(sb_target.as_str())
        {
            return None;
        }
        let kind = labels
            .get(LBL_KIND)
            .and_then(|v| SandboxKind::from_label(v))
            .unwrap_or(SandboxKind::Sandbox);
        let state = match state_lower.as_str() {
            "started" => SandboxState::Running,
            "stopped" => SandboxState::Stopped,
            "archived" | "archiving" => SandboxState::Archived,
            "creating" => SandboxState::Created,
            other => SandboxState::Other(other.to_string()),
        };
        let env_hash = labels.get(LBL_ENV_HASH).cloned().unwrap_or_default();
        let lock_hash = labels.get(LBL_LOCK_HASH).cloned().unwrap_or_default();
        let worktree_hash = labels.get(LBL_WORKTREE).cloned().unwrap_or_default();
        let worktree_path = labels.get(LBL_WORKTREE_PATH).cloned();
        let repo_id = labels.get(LBL_REPO).cloned();
        let arch = labels.get(LBL_ARCH).and_then(|a| TargetArch::parse(a));
        let docker_mode = labels
            .get(LBL_DOCKER_MODE)
            .and_then(|v| DockerMode::from_label(v))
            .unwrap_or(DockerMode::Off);
        let resources = ResourceSpec {
            cpu: dto.cpu.filter(|&v| v > 0),
            memory_mib: dto.memory.filter(|&v| v > 0).map(|g| u64::from(g) * 1024),
            disk_mib: dto.disk.filter(|&v| v > 0).map(|g| u64::from(g) * 1024),
        };
        Some(SandboxInfo {
            id: SandboxId(dto.id.clone()),
            name: dto.name.clone().unwrap_or_else(|| dto.id.clone()),
            kind,
            state,
            env_hash,
            lock_hash,
            applied_lock_hash: None,
            worktree_hash,
            worktree_path,
            repo_id,
            image: dto.snapshot.clone(),
            image_id: None,
            arch,
            created_at: dto
                .created_at
                .clone()
                .or_else(|| labels.get(LBL_CREATED_AT).cloned()),
            resources,
            docker_mode,
            labels,
        })
    }

    fn matches_sandbox_filter(info: &SandboxInfo, filter: &SandboxFilter) -> bool {
        if !filter.include_ephemeral && filter.kind.is_none() && info.kind != SandboxKind::Sandbox {
            return false;
        }
        if filter.kind.is_some_and(|k| info.kind != k) {
            return false;
        }
        if filter
            .worktree_hash
            .as_deref()
            .is_some_and(|wt| info.worktree_hash != wt)
        {
            return false;
        }
        if filter
            .repo_id
            .as_deref()
            .is_some_and(|r| info.repo_id.as_deref() != Some(r))
        {
            return false;
        }
        true
    }

    async fn fetch_sandbox_list_page(
        &self,
        cursor: Option<&str>,
        context: &str,
    ) -> Result<PaginatedSandboxesDto, ProviderError> {
        let path = match cursor {
            Some(c) => format!("/sandbox?limit=100&cursor={}", pct_encode_segment(c)),
            None => "/sandbox?limit=100".to_string(),
        };
        let (status, _, body) = self.send_request(Method::GET, &path, None, true).await?;
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, context, NotFoundKind::Generic));
        }
        serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Daytona PaginatedSandboxesDto JSON: {err}"))
        })
    }

    async fn sandbox_visible_in_raw_list(
        &self,
        expected: &SandboxInfo,
        resolved_target: Option<&str>,
    ) -> Result<bool, ProviderError> {
        let max_pages = self.timeouts.max_pages;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for _ in 0..max_pages {
            let page = self
                .fetch_sandbox_list_page(cursor.as_deref(), "create_sandbox_visibility")
                .await?;
            for dto in &page.items {
                if dto.id == expected.id.0
                    && let Some(listed) = self.sandbox_dto_to_info(dto, resolved_target)
                    && listed.kind == expected.kind
                    && listed.worktree_hash == expected.worktree_hash
                {
                    return Ok(true);
                }
            }
            match page.next_cursor.filter(|c| !c.is_empty()) {
                Some(next) if seen_cursors.insert(next.clone()) => cursor = Some(next),
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    async fn wait_sandbox_list_visible(
        &self,
        expected: &SandboxInfo,
        resolved_target: Option<&str>,
    ) {
        let timeout = self.timeouts.list_visibility;
        if timeout.is_zero() {
            return;
        }
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            match self
                .sandbox_visible_in_raw_list(expected, resolved_target)
                .await
            {
                Ok(true) => return,
                Ok(false) => {}
                Err(_) => return,
            }
            let Some(remaining) = timeout
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
            else {
                return;
            };
            tokio::time::sleep(poll_delay_fast(step).min(remaining)).await;
            step += 1;
        }
    }

    async fn mint_ssh_access(&self, id: &SandboxId) -> Result<SshAccessDto, ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!(
            "/sandbox/{encoded}/ssh-access?expiresInMinutes={}",
            self.timeouts.ssh_token_minutes
        );
        let (status, _, body) = self.send_request(Method::POST, &path, None, false).await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "ssh_access",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        serde_json::from_str(&body)
            .map_err(|err| ProviderError::Transport(format!("invalid Daytona SshAccessDto: {err}")))
    }

    fn resolve_ssh_gateway(&self, ssh_dto: &SshAccessDto) -> Result<(String, u16), ProviderError> {
        if let Some(cmd) = ssh_dto.ssh_command.as_deref().filter(|s| !s.is_empty()) {
            let (host, port) = parse_ssh_command_host_port(cmd).ok_or_else(|| {
                ProviderError::Transport(
                    "invalid Daytona `sshCommand`: malformed gateway host or port".to_string(),
                )
            })?;
            validate_ssh_hostname("gateway host", &host)?;
            if port == 0 {
                return Err(ProviderError::Transport(
                    "invalid Daytona SSH gateway port: port must be in 1..=65535".to_string(),
                ));
            }
            return Ok((host, port));
        }
        if let Ok(guard) = self.cached_region_ssh_gateway.lock()
            && let Some(gw) = guard.as_deref().filter(|s| !s.is_empty())
        {
            let (host, port) = parse_host_port_from_url_or_host(gw).ok_or_else(|| {
                ProviderError::Transport(
                    "invalid Daytona region `sshGatewayUrl`: malformed host or port".to_string(),
                )
            })?;
            validate_ssh_hostname("region sshGatewayUrl host", &host)?;
            if port == 0 {
                return Err(ProviderError::Transport(
                    "invalid Daytona region `sshGatewayUrl` port: port must be in 1..=65535"
                        .to_string(),
                ));
            }
            return Ok((host, port));
        }
        let default_host = extract_url_host(&self.cfg.api_url)
            .map(|h| format!("ssh.{h}"))
            .unwrap_or_else(|| "ssh.app.daytona.io".to_string());
        validate_ssh_hostname("fallback gateway host", &default_host)?;
        Ok((default_host, 22))
    }

    async fn run_ssh_command_with_input(
        &self,
        cfg_path: &Path,
        remote_cmd: &str,
        stdin_bytes: Option<&[u8]>,
        timeout_policy: TimeoutPolicy,
        ssh_token: &str,
    ) -> Result<String, ProviderError> {
        let mut cmd = Command::new(&self.ssh_bin);
        cmd.env("OFFRIG_SHIM", "off")
            .arg("-F")
            .arg(cfg_path)
            .arg("-T")
            .arg("-e")
            .arg("none")
            .arg("--")
            .arg("daytona-gw")
            .arg(remote_cmd)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            ProviderError::Transport(format!(
                "failed spawning `{}` for Daytona SSH gateway: {err}",
                self.ssh_bin
            ))
        })?;

        let child_stdin = child.stdin.take();
        let write_fut = async {
            if let Some(bytes) = stdin_bytes
                && let Some(mut stdin) = child_stdin
            {
                stdin.write_all(bytes).await?;
                stdin.shutdown().await?;
            }
            Ok::<(), io::Error>(())
        };

        let mut stdout = child.stdout.take().expect("stdout piped");
        let mut stderr = child.stderr.take().expect("stderr piped");

        let io_fut = async {
            let out_fut = async {
                let mut buf = Vec::new();
                stdout.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, io::Error>(buf)
            };
            let err_fut = async {
                let mut buf = Vec::new();
                (&mut stderr)
                    .take((SSH_STDERR_RING_LIMIT + 1) as u64)
                    .read_to_end(&mut buf)
                    .await?;
                Ok::<Vec<u8>, io::Error>(buf)
            };
            let (w_res, out_res, err_res, status_res) =
                tokio::join!(write_fut, out_fut, err_fut, child.wait());
            // Ignore EPIPE on stdin if child exited early; report child exit status instead.
            let _ = w_res;
            Ok::<_, io::Error>((out_res?, err_res?, status_res?))
        };

        let (out_bytes, err_bytes, status) =
            match tokio::time::timeout(timeout_policy.duration, io_fut).await {
                Ok(Ok(res)) => res,
                Ok(Err(err)) => {
                    let msg = self.redact(&err.to_string(), &[ssh_token]);
                    return Err(ProviderError::Transport(format!(
                        "Daytona SSH command I/O failed: {msg}"
                    )));
                }
                Err(_) => {
                    let _ = child.kill().await;
                    return Err(ProviderError::Timeout {
                        limit: timeout_policy.limit,
                        timeout_secs: timeout_policy.duration.as_secs(),
                        env_var: timeout_policy.env_var,
                    });
                }
            };

        let stdout_text = self.redact(&String::from_utf8_lossy(&out_bytes), &[ssh_token]);
        let stderr_text = self.redact(&String::from_utf8_lossy(&err_bytes), &[ssh_token]);

        if !status.success() {
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string());
            let detail = stderr_text.trim();
            let extra = if detail.is_empty() {
                stdout_text.trim()
            } else {
                detail
            };
            return Err(ProviderError::Transport(format!(
                "Daytona SSH command failed (exit {code}): {extra}"
            )));
        }

        Ok(stdout_text)
    }

    async fn upload_worker_over_ssh(
        &self,
        cfg_path: &Path,
        sidecar: &WorkerSidecar,
        ssh_token: &str,
    ) -> Result<(), ProviderError> {
        let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
        let remote_cmd = build_upload_worker_shell_cmd(nonce);
        let out = self
            .run_ssh_command_with_input(
                cfg_path,
                &remote_cmd,
                Some(&sidecar.bytes),
                TimeoutPolicy {
                    duration: self.timeouts.ssh,
                    limit: "daytona_ssh_timeout",
                    env_var: ENV_DAYTONA_SSH_TIMEOUT_SECS,
                },
                ssh_token,
            )
            .await?;
        let actual = out.lines().last().unwrap_or("").trim();
        if actual != sidecar.fingerprint {
            return Err(ProviderError::WorkerSidecar(format!(
                "uploaded `offrigd` fingerprint mismatch on Daytona Sandbox (expected `{}`, got `{actual}`)",
                sidecar.fingerprint
            )));
        }
        Ok(())
    }

    async fn ensure_supervisor_over_ssh(
        &self,
        cfg_path: &Path,
        ssh_token: &str,
        enable_dind: bool,
    ) -> Result<(), ProviderError> {
        let timeout_secs = self.timeouts.dind.as_secs();
        let remote_cmd = build_ensure_supervisor_shell_cmd(enable_dind, timeout_secs);
        self.run_ssh_command_with_input(
            cfg_path,
            &remote_cmd,
            None,
            TimeoutPolicy {
                duration: self.timeouts.dind + Duration::from_secs(5),
                limit: "daytona_dind_timeout",
                env_var: ENV_DAYTONA_DIND_TIMEOUT_SECS,
            },
            ssh_token,
        )
        .await
        .map_err(|err| match err {
            ProviderError::Timeout { .. } => ProviderError::Timeout {
                limit: "daytona_dind_timeout",
                timeout_secs,
                env_var: ENV_DAYTONA_DIND_TIMEOUT_SECS,
            },
            ProviderError::Transport(msg) if msg.contains("docker_ready_timeout") => {
                ProviderError::Timeout {
                    limit: "daytona_dind_timeout",
                    timeout_secs,
                    env_var: ENV_DAYTONA_DIND_TIMEOUT_SECS,
                }
            }
            ProviderError::Transport(msg) if msg.contains("OFFRIG_DOCKER_TIMEOUT_SECS") => {
                ProviderError::Transport(
                    msg.replace("OFFRIG_DOCKER_TIMEOUT_SECS", ENV_DAYTONA_DIND_TIMEOUT_SECS),
                )
            }
            other => other,
        })?;
        Ok(())
    }

    async fn spawn_ssh_worker_bootstrap(
        &self,
        cfg_guard: TempSshConfigGuard,
        remote_cmd: &str,
        ssh_token: &str,
    ) -> Result<BootstrapAttempt, ProviderError> {
        let mut cmd = Command::new(&self.ssh_bin);
        cmd.env("OFFRIG_SHIM", "off")
            .arg("-F")
            .arg(&cfg_guard.config_path)
            .arg("-T")
            .arg("-e")
            .arg("none")
            .arg("--")
            .arg("daytona-gw")
            .arg(remote_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            ProviderError::Transport(format!(
                "failed spawning `{}` for Daytona Worker stream: {err}",
                self.ssh_bin
            ))
        })?;

        let stdin = child.stdin.take().expect("stdin piped");
        let mut stdout = child.stdout.take().expect("stdout piped");
        let stderr = child.stderr.take().expect("stderr piped");

        let secrets_arc = Arc::new(vec![
            self.cfg.api_key.expose().to_string(),
            ssh_token.to_string(),
        ]);
        let stderr_ring: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let ring_clone = Arc::clone(&stderr_ring);
        let secrets_clone = Arc::clone(&secrets_arc);
        let stderr_task = tokio::spawn(async move {
            let mut r = stderr;
            let mut chunk = [0u8; 1024];
            loop {
                match r.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let s = String::from_utf8_lossy(&chunk[..n]);
                        let secret_refs: Vec<&str> =
                            secrets_clone.iter().map(String::as_str).collect();
                        let clean = redact_secrets(&s, &secret_refs);
                        if let Ok(mut guard) = ring_clone.lock() {
                            guard.extend_from_slice(clean.as_bytes());
                            if guard.len() > SSH_STDERR_RING_LIMIT {
                                let drain = guard.len() - SSH_STDERR_RING_LIMIT;
                                guard.drain(..drain);
                            }
                        }
                    }
                }
            }
        });

        // Read first `\n`-terminated sentinel line (capped at 128 bytes) bounded by `daytona_ssh_timeout`.
        let (line_buf, leftover) =
            match read_ssh_bootstrap_sentinel_line(&mut stdout, self.timeouts.ssh).await {
                Ok(res) => res,
                Err(err) => {
                    let _ = child.kill().await;
                    stderr_task.abort();
                    return Err(match err {
                        ProviderError::Transport(msg) => {
                            ProviderError::Transport(self.redact(&msg, &[ssh_token]))
                        }
                        other => other,
                    });
                }
            };

        let line = String::from_utf8_lossy(&line_buf)
            .trim_end_matches('\r')
            .to_string();

        if line == STREAM_GO_SENTINEL {
            return Ok(BootstrapAttempt::Ready(Box::pin(DaytonaSshStream {
                child,
                stdin,
                stdout,
                leftover,
                leftover_pos: 0,
                _cfg_guard: cfg_guard,
                _stderr_task: stderr_task,
            })));
        }

        if let Some(flags) = line.strip_prefix(NEED_SETUP_PREFIX) {
            let _ = child.wait().await;
            stderr_task.abort();
            let mut parts = flags.split(':');
            let need_upload = parts.next() == Some("1");
            let need_dind = parts.next() == Some("1");
            return Ok(BootstrapAttempt::NeedSetup {
                cfg_guard,
                need_upload,
                need_dind,
            });
        }

        let _ = child.wait().await;
        let _ = tokio::time::timeout(Duration::from_millis(250), stderr_task).await;
        let raw_err_tail = stderr_ring
            .lock()
            .map(|g| String::from_utf8_lossy(&g).trim().to_string())
            .unwrap_or_default();
        // Re-redact assembled ring to close any cross-chunk split boundary leak.
        let err_tail = self.redact(&raw_err_tail, &[ssh_token]);
        let clean_line = self.redact(&line, &[ssh_token]);
        Err(ProviderError::Transport(format!(
            "unexpected Daytona SSH bootstrap output `{clean_line}` (stderr: {err_tail})"
        )))
    }
    async fn validate_base_snapshot_spec(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<(DaytonaResourceProfile, String), ProviderError> {
        let docker_mode = match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => DockerMode::Off,
            BaseSnapshotBuild::CuratedDerived { docker_mode, .. }
            | BaseSnapshotBuild::CustomImage { docker_mode, .. }
            | BaseSnapshotBuild::CustomDockerfile { docker_mode, .. } => *docker_mode,
        };
        if docker_mode == DockerMode::Host {
            return Err(ProviderError::Other(
                "`run.docker = \"host\"` is not supported on DaytonaProvider".to_string(),
            ));
        }

        let caps = self.probe().await?;
        validate_resource_spec("DaytonaProvider", &caps, &spec.resources, false)?;
        let profile = DaytonaResourceProfile::from_spec(&spec.resources)?;
        let name = format_base_snapshot_name(spec.arch, &spec.env_hash, profile);
        Ok((profile, name))
    }

    async fn list_snapshots_inner(
        &self,
        filter: &SnapshotFilter,
        dedup_saved: bool,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let wanted_profile = match &filter.resources {
            Some(res) => Some(DaytonaResourceProfile::from_spec(res)?),
            None => None,
        };
        let resolved_target = self.resolve_effective_target_id().await?;
        let max_pages = self.timeouts.max_pages;

        let mut all_items = Vec::new();
        let mut completed = false;
        for page in 1..=max_pages {
            let path = format!("/snapshots?name=offrig-&page={page}&limit=200");
            let (status, _, body) = self.send_request(Method::GET, &path, None, true).await?;
            if !status.is_success() {
                return Err(self.map_http_error(
                    status,
                    &body,
                    "list_snapshots",
                    NotFoundKind::Generic,
                ));
            }
            let page_dto: PaginatedSnapshotsDto = serde_json::from_str(&body).map_err(|err| {
                ProviderError::Other(format!("invalid Daytona PaginatedSnapshotsDto JSON: {err}"))
            })?;
            let items_empty = page_dto.items.is_empty();
            for dto in &page_dto.items {
                if let Some(info) = self.snapshot_dto_to_info(dto, resolved_target.as_deref()) {
                    if dedup_saved
                        && info.kind == SnapshotKind::Saved
                        && !dto.state.eq_ignore_ascii_case("active")
                    {
                        continue;
                    }
                    all_items.push(info);
                }
            }
            if items_empty || page >= page_dto.total_pages.max(1) {
                completed = true;
                break;
            }
        }
        if !completed {
            return Err(ProviderError::Other(format!(
                "daytona_pagination_limit exceeded after {max_pages} pages while listing \
                 Snapshots (raise via {ENV_DAYTONA_MAX_PAGES}, narrow the filter, or prune unused \
                 Snapshots with `offrig snap prune`)"
            )));
        }

        let candidates: Vec<SnapshotInfo> = if dedup_saved {
            // Deduplicate `SnapshotKind::Saved` by logical `name` keeping the newest
            // `(created_at, id)` BEFORE applying metadata filters so a failed post-capture
            // cleanup of a superseded generation never returns duplicates or resurrects old
            // generations.
            let mut non_saved = Vec::new();
            let mut newest_saved: BTreeMap<String, SnapshotInfo> = BTreeMap::new();
            let mut unnamed_saved = Vec::new();
            for info in all_items {
                if info.kind == SnapshotKind::Saved {
                    if let Some(ref name) = info.name {
                        let replace = match newest_saved.get(name) {
                            None => true,
                            Some(cur) => {
                                let new_key =
                                    (info.created_at.as_deref().unwrap_or(""), info.id.0.as_str());
                                let cur_key =
                                    (cur.created_at.as_deref().unwrap_or(""), cur.id.0.as_str());
                                new_key > cur_key
                            }
                        };
                        if replace {
                            newest_saved.insert(name.clone(), info);
                        }
                    } else {
                        unnamed_saved.push(info);
                    }
                } else {
                    non_saved.push(info);
                }
            }
            non_saved.extend(newest_saved.into_values());
            non_saved.extend(unnamed_saved);
            non_saved
        } else {
            all_items
        };

        let mut results = Vec::new();
        for info in candidates {
            if filter.kind.is_some_and(|k| info.kind != k) {
                continue;
            }
            if filter
                .env_hash
                .as_deref()
                .is_some_and(|h| !hash_prefix_matches(&info.env_hash, h))
            {
                continue;
            }
            if filter
                .repo
                .as_deref()
                .is_some_and(|r| info.repo.as_deref() != Some(r))
            {
                continue;
            }
            if filter.lock_hash.as_deref().is_some_and(|l| {
                !info
                    .lock_hash
                    .as_deref()
                    .is_some_and(|sl| hash_prefix_matches(sl, l))
            }) {
                continue;
            }
            if filter.arch.is_some_and(|a| info.arch != Some(a)) {
                continue;
            }
            if let Some(wanted) = wanted_profile
                && matches!(info.kind, SnapshotKind::Base | SnapshotKind::Deps)
                && info.labels.get(LBL_RESOURCES).map(String::as_str)
                    != Some(wanted.to_token().as_str())
            {
                continue;
            }
            results.push(info);
        }
        Ok(results)
    }
}

#[derive(Debug, Clone, Copy)]
struct TimeoutPolicy {
    duration: Duration,
    limit: &'static str,
    env_var: &'static str,
}

enum BootstrapAttempt {
    Ready(BoxedStream),
    NeedSetup {
        cfg_guard: TempSshConfigGuard,
        need_upload: bool,
        need_dind: bool,
    },
}

enum NotFoundKind<'a> {
    Sandbox(&'a str),
    Snapshot(&'a str),
    Generic,
}

#[async_trait]
impl Provider for DaytonaProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let (reg_ver, _) = self.fetch_and_resolve_regions("probe").await?;

        // Verify Sandbox API scope with API key (avoiding JWT-only `/organizations`).
        let (sb_status, sb_ver, sb_body) = self
            .send_request(Method::GET, "/sandbox?limit=1", None, true)
            .await?;
        if !sb_status.is_success() {
            return Err(self.map_http_error(sb_status, &sb_body, "probe", NotFoundKind::Generic));
        }

        let arch = Self::resolve_target_arch()?;
        let (max_cpu, max_memory_mib, max_disk_mib) = if self.is_daytona_cloud() {
            (
                Some(DAYTONA_CLOUD_MAX_CPU),
                Some(DAYTONA_CLOUD_MAX_MEMORY_MIB),
                Some(DAYTONA_CLOUD_MAX_DISK_MIB),
            )
        } else {
            (None, None, None)
        };

        Ok(RigCapabilities {
            arch,
            runtime_kind: ContainerRuntimeKind::Daytona,
            runtime_version: sb_ver.or(reg_ver),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: false,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            max_cpu,
            max_memory_mib,
            max_disk_mib,
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let (_profile, name) = self.validate_base_snapshot_spec(spec).await?;
        if spec.force_rebuild {
            return Ok(None);
        }
        if let Some(existing) = self.get_snapshot_by_name_or_id(&name).await?
            && existing.state.eq_ignore_ascii_case("active")
        {
            return Ok(Some(SnapshotRef {
                id: SnapshotId(existing.id),
                tag: existing.name,
                env_hash: spec.env_hash.clone(),
                arch: spec.arch,
            }));
        }
        Ok(None)
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let (profile, name) = self.validate_base_snapshot_spec(spec).await?;

        if let Some(existing) = self.get_snapshot_by_name_or_id(&name).await? {
            let st = existing.state.to_ascii_lowercase();
            if !spec.force_rebuild {
                if st == "active" {
                    return Ok(SnapshotRef {
                        id: SnapshotId(existing.id),
                        tag: existing.name,
                        env_hash: spec.env_hash.clone(),
                        arch: spec.arch,
                    });
                }
                if matches!(st.as_str(), "pending" | "building" | "pulling") {
                    let ready = self
                        .wait_snapshot_active(
                            &name,
                            self.timeouts.build,
                            "daytona_build_timeout",
                            ENV_DAYTONA_BUILD_TIMEOUT_SECS,
                            true,
                        )
                        .await?;
                    return Ok(SnapshotRef {
                        id: SnapshotId(ready.id),
                        tag: ready.name,
                        env_hash: spec.env_hash.clone(),
                        arch: spec.arch,
                    });
                }
            }
            // Replace failed/stale snapshot or force rebuild (wait for async `removing -> 404`).
            self.delete_snapshot_and_wait(&SnapshotId(existing.id))
                .await?;
        }

        let dockerfile_content = render_daytona_inline_dockerfile(spec)?;
        let resolved_region = self.resolve_effective_target_id().await?;
        let payload = serde_json::to_value(CreateSnapshotReq {
            name: name.clone(),
            cpu: profile.cpu,
            memory: profile.memory_gib,
            disk: profile.disk_gib,
            region_id: resolved_region,
            build_info: CreateBuildInfoReq { dockerfile_content },
        })
        .map_err(|e| ProviderError::Other(format!("failed serializing CreateSnapshotReq: {e}")))?;

        let (status, _, body) = self
            .send_request(Method::POST, "/snapshots", Some(&payload), false)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, "base_snapshot", NotFoundKind::Generic));
        }

        let ready = self
            .wait_snapshot_active(
                &name,
                self.timeouts.build,
                "daytona_build_timeout",
                ENV_DAYTONA_BUILD_TIMEOUT_SECS,
                true,
            )
            .await?;

        Ok(SnapshotRef {
            id: SnapshotId(ready.id),
            tag: ready.name,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let sb_dto = self.get_sandbox_dto(sandbox_id).await?;
        let profile = DaytonaResourceProfile {
            cpu: sb_dto.cpu.filter(|&v| v > 0).unwrap_or(DEFAULT_DAYTONA_CPU),
            memory_gib: sb_dto
                .memory
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_DAYTONA_MEMORY_GIB),
            disk_gib: sb_dto
                .disk
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_DAYTONA_DISK_GIB),
        };

        let mut superseded_saved_ids: Vec<SnapshotId> = Vec::new();
        let target_name = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot metadata missing `repo`".to_string())
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot metadata missing `lock_hash`".to_string())
                })?;
                let name =
                    format_deps_snapshot_name(meta.arch, &meta.env_hash, lock, profile, repo);
                if let Some(existing) = self.get_snapshot_by_name_or_id(&name).await? {
                    self.delete_snapshot_and_wait(&SnapshotId(existing.id))
                        .await?;
                }
                name
            }
            SnapshotKind::Saved => {
                let saved_name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot metadata missing `name`".to_string())
                })?;
                // Capture Saved Snapshots under a fresh generation-suffixed name FIRST so a
                // failed capture never destroys the previously active Saved Snapshot.
                let existing_saved = self
                    .list_snapshots_inner(
                        &SnapshotFilter {
                            kind: Some(SnapshotKind::Saved),
                            ..Default::default()
                        },
                        false,
                    )
                    .await?;
                for s in &existing_saved {
                    if s.name.as_deref() == Some(saved_name) {
                        superseded_saved_ids.push(s.id.clone());
                    }
                }
                let mut gen_hex = unique_ephemeral_tag();
                let mut candidate = format_saved_snapshot_name_with_generation(
                    meta.arch,
                    &meta.env_hash,
                    meta.lock_hash.as_deref(),
                    meta.repo.as_deref(),
                    saved_name,
                    &gen_hex,
                );
                if existing_saved.iter().any(|s| s.tag == candidate) {
                    gen_hex = unique_ephemeral_tag();
                    candidate = format_saved_snapshot_name_with_generation(
                        meta.arch,
                        &meta.env_hash,
                        meta.lock_hash.as_deref(),
                        meta.repo.as_deref(),
                        saved_name,
                        &gen_hex,
                    );
                }
                candidate
            }
            other => {
                return Err(ProviderError::Other(format!(
                    "DaytonaProvider::capture_snapshot does not support kind `{}`",
                    other.as_label()
                )));
            }
        };

        let encoded = pct_encode_segment(&sandbox_id.0);
        let path = format!("/sandbox/{encoded}/snapshot");
        let payload = serde_json::to_value(CreateSandboxSnapshotReq {
            name: target_name.clone(),
            include_memory: false,
        })
        .map_err(|e| {
            ProviderError::Other(format!("failed serializing CreateSandboxSnapshotReq: {e}"))
        })?;

        let (status, _, body) = self
            .send_request(Method::POST, &path, Some(&payload), false)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "capture_snapshot",
                NotFoundKind::Sandbox(&sandbox_id.0),
            ));
        }

        let ready = self
            .wait_snapshot_active(
                &target_name,
                self.timeouts.snapshot,
                "daytona_snapshot_timeout",
                ENV_DAYTONA_SNAPSHOT_TIMEOUT_SECS,
                false,
            )
            .await?;

        // Best-effort cleanup of superseded Saved Snapshot(s) now that the new capture is `active`.
        let new_id = SnapshotId(ready.id);
        for old_id in superseded_saved_ids {
            if old_id != new_id {
                let _ = self.delete_snapshot_and_wait(&old_id).await;
            }
        }

        Ok(SnapshotRef {
            id: new_id,
            tag: ready.name,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        self.list_snapshots_inner(filter, true).await
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        self.delete_snapshot_and_wait(id).await
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        let effective_docker_mode = match req.kind {
            SandboxKind::Builder => DockerMode::Off,
            SandboxKind::Sandbox | SandboxKind::Isolated => req.docker_mode,
        };
        if effective_docker_mode == DockerMode::Host {
            return Err(ProviderError::Other(
                "`run.docker = \"host\"` is not supported on DaytonaProvider".to_string(),
            ));
        }
        let caps = self.probe().await?;
        validate_resource_spec("DaytonaProvider", &caps, &req.resources, false)?;

        let short_wt = short12(&req.worktree_hash);
        let ephem_tag = unique_ephemeral_tag();
        let sb_name = match req.kind {
            SandboxKind::Sandbox => format!("offrig-sb-{short_wt}"),
            SandboxKind::Isolated => format!("offrig-iso-{short_wt}-{ephem_tag}"),
            SandboxKind::Builder => format!("offrig-bld-{short_wt}-{ephem_tag}"),
        };

        let created_at = now_rfc3339();
        let mut labels = BTreeMap::new();
        labels.insert(LBL_MANAGED.to_string(), "true".to_string());
        labels.insert(LBL_KIND.to_string(), req.kind.as_label().to_string());
        labels.insert(LBL_WORKTREE.to_string(), req.worktree_hash.clone());
        labels.insert(LBL_WORKTREE_PATH.to_string(), req.worktree_path.clone());
        labels.insert(LBL_REPO.to_string(), req.repo_id.clone());
        labels.insert(LBL_ENV_HASH.to_string(), req.snapshot.env_hash.clone());
        labels.insert(LBL_LOCK_HASH.to_string(), req.lock_hash.clone());
        labels.insert(LBL_ARCH.to_string(), req.snapshot.arch.as_str().to_string());
        labels.insert(LBL_CREATED_AT.to_string(), created_at);
        labels.insert(
            LBL_DOCKER_MODE.to_string(),
            effective_docker_mode.as_str().to_string(),
        );

        let resolved_target = self.resolve_effective_target_id().await?;
        let auto_archive_interval = self
            .cfg
            .auto_archive_days
            .map(|days| days.saturating_mul(1440));
        let effective_auto_stop = self
            .cfg
            .auto_stop_minutes
            .or_else(|| req.runtime_policy.as_ref().map(|p| p.idle_minutes));
        // Daytona rejects `cpu`/`memory`/`disk` alongside `snapshot` (HTTP 400);
        // compute and disk come from the Layer-0/Layer-1 Snapshot (`ADR-0013`).
        let payload = serde_json::to_value(CreateDaytonaSandboxReq {
            name: sb_name,
            snapshot: req.snapshot.tag.clone(),
            labels,
            target: resolved_target.clone(),
            auto_stop_interval: effective_auto_stop,
            auto_archive_interval,
        })
        .map_err(|e| {
            ProviderError::Other(format!("failed serializing CreateDaytonaSandboxReq: {e}"))
        })?;

        let (status, _, body) = self
            .send_request(Method::POST, "/sandbox", Some(&payload), false)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "create_sandbox",
                NotFoundKind::Generic,
            ));
        }

        let created: SandboxDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Daytona create_sandbox JSON: {err}"))
        })?;
        let sandbox_id = SandboxId(created.id.clone());
        let post_create = async {
            let ready = self.wait_sandbox_state(&sandbox_id, &["started"]).await?;
            self.sandbox_dto_to_info(&ready, resolved_target.as_deref())
                .ok_or_else(|| {
                    ProviderError::Other(format!(
                        "newly created Daytona Sandbox `{}` missing expected offrig labels",
                        ready.id
                    ))
                })
        }
        .await;
        let info = match post_create {
            Ok(info) => info,
            Err(err) => {
                let _ = tokio::time::timeout(
                    self.timeouts.http.min(Duration::from_secs(30)),
                    self.delete_sandbox(&sandbox_id),
                )
                .await;
                return Err(err);
            }
        };

        if req.kind == SandboxKind::Sandbox {
            self.wait_sandbox_list_visible(&info, resolved_target.as_deref())
                .await;
        }

        Ok(info)
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let current = self.get_sandbox_dto(id).await?;
        if current.state.eq_ignore_ascii_case("started") {
            return Ok(());
        }
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandbox/{encoded}/start");
        let (status, _, body) = self.send_request(Method::POST, &path, None, true).await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "start_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        let _ = self.wait_sandbox_state(id, &["started"]).await?;
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let current = self.get_sandbox_dto(id).await?;
        let st = current.state.to_ascii_lowercase();
        if matches!(st.as_str(), "stopped" | "archived") {
            return Ok(());
        }
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandbox/{encoded}/stop");
        let (status, _, body) = self.send_request(Method::POST, &path, None, true).await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "stop_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        let _ = self
            .wait_sandbox_state(id, &["stopped", "archived"])
            .await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandbox/{encoded}");
        let (status, _, body) = self.send_request(Method::DELETE, &path, None, true).await?;
        if status != StatusCode::NOT_FOUND && !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "delete_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }

        let started = Instant::now();
        let mut step = 0usize;
        loop {
            match self.get_sandbox_dto(id).await {
                Err(ProviderError::SandboxNotFound(_)) => return Ok(()),
                Err(err) => return Err(err),
                Ok(dto) => {
                    let st = dto.state.to_ascii_lowercase();
                    if matches!(st.as_str(), "destroyed" | "deleted") {
                        return Ok(());
                    }
                    if st == "error" {
                        let reason = dto
                            .error_reason
                            .as_deref()
                            .map(|r| self.redact(r, &[]))
                            .unwrap_or_else(|| "sandbox delete failed".to_string());
                        return Err(ProviderError::Other(format!(
                            "Daytona Sandbox `{}` delete entered error state: {reason}",
                            id.0
                        )));
                    }
                }
            }
            let Some(remaining) = self
                .timeouts
                .delete
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
            else {
                return Err(ProviderError::Timeout {
                    limit: "daytona_delete_timeout",
                    timeout_secs: self.timeouts.delete.as_secs(),
                    env_var: ENV_DAYTONA_DELETE_TIMEOUT_SECS,
                });
            };
            tokio::time::sleep(poll_delay_fast(step).min(remaining)).await;
            step += 1;
        }
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        let caps = self.probe().await?;
        validate_resource_spec("DaytonaProvider", &caps, resources, false)?;

        let payload = serde_json::to_value(ResizeDaytonaSandboxReq {
            cpu: resources.cpu,
            memory: resources.memory_mib.map(mib_to_gib_ceil).transpose()?,
            disk: resources.disk_mib.map(mib_to_gib_ceil).transpose()?,
        })
        .map_err(|e| {
            ProviderError::Other(format!("failed serializing ResizeDaytonaSandboxReq: {e}"))
        })?;

        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandbox/{encoded}/resize");
        let (status, _, body) = self
            .send_request(Method::POST, &path, Some(&payload), false)
            .await?;
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) {
            return Err(ProviderError::Unsupported {
                provider: "daytona",
                operation: "resize_sandbox (update `[resources]` in `offrig.toml` and run `offrig sandbox reset` or pass `--recreate`)".into(),
            });
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "resize_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }

        let resolved_target = self.resolve_effective_target_id().await?;
        let updated: SandboxDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Daytona resize_sandbox JSON: {err}"))
        })?;
        self.sandbox_dto_to_info(&updated, resolved_target.as_deref())
            .ok_or_else(|| {
                ProviderError::Other(format!(
                    "resized Daytona Sandbox `{}` missing expected offrig labels",
                    updated.id
                ))
            })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let resolved_target = self.resolve_effective_target_id().await?;
        let max_pages = self.timeouts.max_pages;
        let mut candidate_ids: Vec<SandboxId> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut exhausted = false;

        for _ in 0..max_pages {
            let page = self
                .fetch_sandbox_list_page(cursor.as_deref(), "list_sandboxes")
                .await?;
            for dto in &page.items {
                let Some(info) = self.sandbox_dto_to_info(dto, resolved_target.as_deref()) else {
                    continue;
                };
                if !Self::matches_sandbox_filter(&info, filter) {
                    continue;
                }
                if seen_ids.insert(dto.id.clone()) {
                    candidate_ids.push(SandboxId(dto.id.clone()));
                }
            }
            match page.next_cursor.filter(|c| !c.is_empty()) {
                Some(next) if seen_cursors.insert(next.clone()) => cursor = Some(next),
                _ => {
                    exhausted = true;
                    break;
                }
            }
        }

        if !exhausted {
            return Err(ProviderError::Other(format!(
                "daytona_pagination_limit exceeded after {max_pages} pages while listing \
                 Sandboxes (raise via {ENV_DAYTONA_MAX_PAGES} or remove unused Sandboxes with \
                 `offrig sandbox rm` / `offrig sandbox stop`)"
            )));
        }

        // Hydrate matched candidates via authoritative `GET /api/sandbox/{id}` to reconcile
        // Daytona's ~2 s `GET /api/sandbox` list-projection eventual-consistency lag.
        let mut hydrated_stream = stream::iter(candidate_ids)
            .map(|id| async move {
                match self.get_sandbox_dto(&id).await {
                    Ok(dto) => Ok(Some(dto)),
                    Err(ProviderError::SandboxNotFound(_)) => Ok(None),
                    Err(err) => Err(err),
                }
            })
            .buffered(SANDBOX_HYDRATION_CONCURRENCY);

        let mut results = Vec::new();
        while let Some(item) = hydrated_stream.next().await {
            let Some(dto) = item? else {
                continue;
            };
            let Some(info) = self.sandbox_dto_to_info(&dto, resolved_target.as_deref()) else {
                continue;
            };
            if Self::matches_sandbox_filter(&info, filter) {
                results.push(info);
            }
        }

        Ok(results)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let resolved_target = self.resolve_effective_target_id().await?;
        let dto = self.get_sandbox_dto(id).await?;
        if !dto.state.eq_ignore_ascii_case("started") {
            return Err(ProviderError::Transport(format!(
                "Daytona Sandbox `{}` is in state `{}` (must be `started` before opening Worker stream)",
                id.0, dto.state
            )));
        }
        let info = self
            .sandbox_dto_to_info(&dto, resolved_target.as_deref())
            .ok_or_else(|| {
                ProviderError::SandboxNotFound(format!("{} (not managed by offrig)", id.0))
            })?;
        let arch = info.arch.unwrap_or(Self::resolve_target_arch()?);
        let sidecar = match &self.cfg.worker_bin {
            Some(path) => crate::provider::sidecar::load_and_verify_linux_elf(path, arch)?,
            None => WorkerSidecarLocator.locate(arch)?,
        };

        let ssh_dto = self.mint_ssh_access(id).await?;
        let (gw_host, gw_port) = self.resolve_ssh_gateway(&ssh_dto)?;
        let cfg_guard = TempSshConfigGuard::create(
            &gw_host,
            gw_port,
            &ssh_dto.token,
            self.timeouts.ssh.as_secs(),
        )?;

        let enable_dind = info.docker_mode == DockerMode::Dind;
        let bootstrap_cmd = build_bootstrap_shell_cmd(&sidecar.fingerprint, enable_dind);

        match self
            .spawn_ssh_worker_bootstrap(cfg_guard, &bootstrap_cmd, &ssh_dto.token)
            .await?
        {
            BootstrapAttempt::Ready(stream) => Ok(stream),
            BootstrapAttempt::NeedSetup {
                cfg_guard,
                need_upload,
                need_dind: need_supervisor,
            } => {
                if need_upload {
                    self.upload_worker_over_ssh(&cfg_guard.config_path, &sidecar, &ssh_dto.token)
                        .await?;
                }
                if need_supervisor {
                    self.ensure_supervisor_over_ssh(
                        &cfg_guard.config_path,
                        &ssh_dto.token,
                        enable_dind,
                    )
                    .await?;
                }
                let exec_cmd = build_exec_worker_shell_cmd();
                match self
                    .spawn_ssh_worker_bootstrap(cfg_guard, &exec_cmd, &ssh_dto.token)
                    .await?
                {
                    BootstrapAttempt::Ready(stream) => Ok(stream),
                    BootstrapAttempt::NeedSetup { .. } => Err(ProviderError::Transport(
                        "Daytona Worker bootstrap unexpectedly requested setup twice".to_string(),
                    )),
                }
            }
        }
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        ResourceSpec {
            cpu: spec.cpu,
            memory_mib: spec
                .memory_mib
                .map(|m| m.div_ceil(1024).max(1).saturating_mul(1024)),
            disk_mib: spec
                .disk_mib
                .map(|d| d.div_ceil(1024).max(1).saturating_mul(1024)),
        }
    }
}

// ---------------------------------------------------------------------------
// Remote SSH bootstrap helpers & guarded stream
// ---------------------------------------------------------------------------

fn build_upload_worker_shell_cmd(nonce: u64) -> String {
    let body = format!(
        "SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
         TMP=\"/usr/local/lib/offrig/.offrigd.tmp.{nonce}.$$\"; \
         $SUDO mkdir -p /usr/local/lib/offrig; \
         if ! $SUDO sh -eu -c \"cat > \\\"$TMP\\\" && chown 0:0 \\\"$TMP\\\" && chmod 0755 \\\"$TMP\\\" && mv -f \\\"$TMP\\\" {WORKER_REMOTE_PATH}\"; then \
           $SUDO rm -f \"$TMP\" 2>/dev/null || true; exit 1; \
         fi; \
         {WORKER_REMOTE_PATH} --fingerprint"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

fn unique_ephemeral_tag() -> String {
    let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let digest = blake3::hash(format!("{}-{nanos}-{nonce}", std::process::id()).as_bytes())
        .to_hex()
        .to_string();
    digest[..8].to_string()
}

fn supervisor_probe_expr(require_dind: bool) -> String {
    if require_dind {
        format!(
            "{WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --require-dind --match-self >/dev/null 2>&1"
        )
    } else {
        format!(
            "{WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --match-self >/dev/null 2>&1"
        )
    }
}

fn build_ensure_supervisor_shell_cmd(enable_dind: bool, timeout_secs: u64) -> String {
    // Hold one lock across both supervisor launch AND `wait-ready --socket` so concurrent cold
    // starts serialize cleanly (avoiding competing supervisors or `dockerd` daemons),
    // while `9>&-` ensures the detached supervisor does not inherit the flock descriptor.
    // `--background` disables PID-1 idle exit so Daytona's native `autoStopInterval` owns
    // stopping compute while `supervisor` enforces memory guard, SecretScan, and Hold cap.
    let probe_expr = supervisor_probe_expr(enable_dind);
    let dind_flag = if enable_dind { " --dind" } else { "" };
    let wait_dind_flag = if enable_dind { " --require-dind" } else { "" };
    let inner_root = format!(
        "mkdir -p /run/offrig /var/log; \
         start_and_wait_supervisor() {{ \
           if {probe_expr}; then \
             return 0; \
           fi; \
           {WORKER_REMOTE_PATH} stop-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --if-stale --timeout-secs 10 || true; \
           rm -f /run/offrig/dind.ready /run/offrig/dind.failed; \
           nohup {WORKER_REMOTE_PATH} supervisor --background{dind_flag} --socket-user \"$1\" </dev/null >/var/log/offrig-supervisor.log 2>&1 9>&- & \
           {WORKER_REMOTE_PATH} wait-ready --socket {SUPERVISOR_REMOTE_SOCKET}{wait_dind_flag} --match-self --timeout-secs {timeout_secs}; \
         }}; \
         if command -v flock >/dev/null 2>&1; then \
           exec 9>/run/offrig/supervisor-start.lock; flock -x 9; start_and_wait_supervisor \"$1\"; \
         else \
           i=0; while ! mkdir /run/offrig/supervisor-start.lockdir 2>/dev/null; do \
             i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.1; \
           done; \
           trap 'rmdir /run/offrig/supervisor-start.lockdir 2>/dev/null || true' EXIT INT TERM; \
           start_and_wait_supervisor \"$1\"; \
         fi"
    );
    let inner_root_q = shell_single_quote(&inner_root);
    let outer_body = format!(
        "SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
         if [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then \
           IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
           SOCKET_USER=\"${{_uid:-0}}:${{_gid:-0}}\"; \
         else \
           SOCKET_USER=\"$(id -u):$(id -g)\"; \
         fi; \
         $SUDO sh -eu -c {inner_root_q} _ \"$SOCKET_USER\""
    );
    format!("sh -eu -c {}", shell_single_quote(&outer_body))
}

fn exec_worker_snippet() -> String {
    let sudo_inner = "export PATH=\"$3\" HOME=\"$4\"; exec \"$1\" worker --drop-user \"$2\"";
    let sudo_inner_q = shell_single_quote(sudo_inner);
    format!(
        "printf '{STREAM_GO_SENTINEL}\\n'; \
         if [ \"$(id -u)\" -eq 0 ]; then \
           if [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then \
             IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
             if [ -n \"${{_uid:-}}\" ] && [ \"$_uid\" != \"0\" ]; then \
               HOME=\"${{_uhome:-$HOME}}\" exec {WORKER_REMOTE_PATH} worker --drop-user \"$_uid:${{_gid:-0}}\"; \
             else \
               exec {WORKER_REMOTE_PATH} worker; \
             fi; \
           else \
             exec {WORKER_REMOTE_PATH} worker; \
           fi; \
         elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then \
           if sudo -n -E true >/dev/null 2>&1; then \
             exec sudo -n -E sh -c {sudo_inner_q} _ {WORKER_REMOTE_PATH} \"$(id -u):$(id -g)\" \"$PATH\" \"$HOME\"; \
           else \
             exec sudo -n sh -c {sudo_inner_q} _ {WORKER_REMOTE_PATH} \"$(id -u):$(id -g)\" \"$PATH\" \"$HOME\"; \
           fi; \
         else \
           exec {WORKER_REMOTE_PATH} worker; \
         fi"
    )
}

fn build_bootstrap_shell_cmd(expected_fingerprint: &str, require_dind: bool) -> String {
    // Always verify live `offrigd supervisor` socket liveness via `probe-supervisor`
    // (immune to stale runtime files or PID reuse on Saved Snapshot forks).
    let probe_expr = supervisor_probe_expr(require_dind);
    let sup_check = format!(
        "if [ \"$need_upload\" = 0 ] && {probe_expr}; then need_sup=0; else need_sup=1; fi;"
    );
    let exec_part = exec_worker_snippet();
    let body = format!(
        "if [ -x {WORKER_REMOTE_PATH} ] && [ \"$({WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)\" = \"{expected_fingerprint}\" ]; then need_upload=0; else need_upload=1; fi; \
         {sup_check} \
         if [ \"$need_upload\" = 0 ] && [ \"$need_sup\" = 0 ]; then \
           {exec_part}; \
         else \
           printf \"{NEED_SETUP_PREFIX}%s:%s\\n\" \"$need_upload\" \"$need_sup\"; \
         fi"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

fn build_exec_worker_shell_cmd() -> String {
    let exec_part = exec_worker_snippet();
    format!("sh -eu -c {}", shell_single_quote(&exec_part))
}

async fn read_ssh_bootstrap_sentinel_line<R: AsyncRead + Unpin>(
    stdout: &mut R,
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>), ProviderError> {
    let mut line_buf = Vec::with_capacity(128);
    let mut leftover = Vec::new();
    let read_fut = async {
        let mut tmp = [0u8; 128];
        loop {
            let n = stdout.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if let Some(pos) = tmp[..n].iter().position(|&b| b == b'\n') {
                line_buf.extend_from_slice(&tmp[..pos]);
                leftover.extend_from_slice(&tmp[pos + 1..n]);
                break;
            }
            line_buf.extend_from_slice(&tmp[..n]);
            if line_buf.len() >= 128 {
                break;
            }
        }
        Ok::<(), io::Error>(())
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(Ok(())) => Ok((line_buf, leftover)),
        Ok(Err(err)) => Err(ProviderError::Transport(format!(
            "Daytona SSH bootstrap I/O failed: {err}"
        ))),
        Err(_) => Err(ProviderError::Timeout {
            limit: "daytona_ssh_timeout",
            timeout_secs: timeout.as_secs(),
            env_var: ENV_DAYTONA_SSH_TIMEOUT_SECS,
        }),
    }
}

struct TempSshConfigGuard {
    dir_path: PathBuf,
    config_path: PathBuf,
}

impl TempSshConfigGuard {
    fn create(
        host: &str,
        port: u16,
        token: &str,
        connect_timeout_secs: u64,
    ) -> Result<Self, ProviderError> {
        validate_ssh_hostname("gateway host", host)?;
        validate_ssh_user("access token", token)?;
        if port == 0 {
            return Err(ProviderError::Transport(
                "invalid Daytona SSH gateway port: port must be in 1..=65535".to_string(),
            ));
        }
        let known_hosts = ensure_daytona_known_hosts_path()?;
        Self::create_with_known_hosts(host, port, token, connect_timeout_secs, &known_hosts)
    }

    fn create_with_known_hosts(
        host: &str,
        port: u16,
        token: &str,
        connect_timeout_secs: u64,
        known_hosts: &Path,
    ) -> Result<Self, ProviderError> {
        validate_ssh_hostname("gateway host", host)?;
        validate_ssh_user("access token", token)?;
        if port == 0 {
            return Err(ProviderError::Transport(
                "invalid Daytona SSH gateway port: port must be in 1..=65535".to_string(),
            ));
        }
        let known_hosts_str = validate_ssh_config_path("known_hosts path", known_hosts)?;

        let parent = ensure_ssh_socket_dir()?;
        let uid = rustix::process::getuid().as_raw();
        let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir_path = parent.join(format!("daytona-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir_path).map_err(|err| {
            ProviderError::Transport(format!(
                "failed creating private Daytona SSH dir `{}`: {err}",
                dir_path.display()
            ))
        })?;
        fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            let _ = fs::remove_dir_all(&dir_path);
            ProviderError::Transport(format!(
                "failed chmod 0700 on `{}`: {err}",
                dir_path.display()
            ))
        })?;
        let meta = fs::symlink_metadata(&dir_path).map_err(|err| {
            let _ = fs::remove_dir_all(&dir_path);
            ProviderError::Transport(format!("failed stat on `{}`: {err}", dir_path.display()))
        })?;
        if meta.file_type().is_symlink() || meta.uid() != uid {
            let _ = fs::remove_dir_all(&dir_path);
            return Err(ProviderError::Transport(format!(
                "refusing unsafe Daytona SSH directory `{}`",
                dir_path.display()
            )));
        }

        let config_path = dir_path.join("ssh_config");
        let cfg_body = format!(
            "Host daytona-gw\n\
             \x20\x20HostName {host}\n\
             \x20\x20Port {port}\n\
             \x20\x20User {token}\n\
             \x20\x20IdentitiesOnly yes\n\
             \x20\x20IdentityAgent none\n\
             \x20\x20PubkeyAuthentication no\n\
             \x20\x20BatchMode yes\n\
             \x20\x20ClearAllForwardings yes\n\
             \x20\x20ControlMaster no\n\
             \x20\x20ControlPath none\n\
             \x20\x20StrictHostKeyChecking accept-new\n\
             \x20\x20UserKnownHostsFile \"{known_hosts_str}\"\n\
             \x20\x20GlobalKnownHostsFile /dev/null\n\
             \x20\x20ConnectTimeout {connect_timeout_secs}\n\
             \x20\x20ServerAliveInterval 15\n\
             \x20\x20ServerAliveCountMax 3\n"
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config_path)
            .map_err(|err| {
                let _ = fs::remove_dir_all(&dir_path);
                ProviderError::Transport(format!(
                    "failed creating Daytona SSH config `{}`: {err}",
                    config_path.display()
                ))
            })?;
        io::Write::write_all(&mut file, cfg_body.as_bytes()).map_err(|err| {
            let _ = fs::remove_dir_all(&dir_path);
            ProviderError::Transport(format!(
                "failed writing Daytona SSH config `{}`: {err}",
                config_path.display()
            ))
        })?;
        drop(file);
        Ok(Self {
            dir_path,
            config_path,
        })
    }
}

impl Drop for TempSshConfigGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config_path);
        let _ = fs::remove_dir_all(&self.dir_path);
    }
}

fn ensure_daytona_known_hosts_path() -> Result<PathBuf, ProviderError> {
    let base = if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        PathBuf::from(xdg).join("offrig")
    } else if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        PathBuf::from(home).join(".cache/offrig")
    } else {
        ensure_ssh_socket_dir()?
    };
    fs::create_dir_all(&base).map_err(|err| {
        ProviderError::Transport(format!(
            "failed creating cache dir `{}` for Daytona known_hosts: {err}",
            base.display()
        ))
    })?;
    let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
    let kh = base.join("daytona_known_hosts");
    if !kh.exists() {
        let _ = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&kh);
    }
    Ok(kh)
}

/// Bidirectional stream wrapping an active Daytona OpenSSH `offrigd worker` child process,
/// draining any buffered bytes read after `OFFRIG_STREAM_GO\n` and cleaning up the
/// temporary `0600` SSH config on drop.
struct DaytonaSshStream {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    leftover: Vec<u8>,
    leftover_pos: usize,
    _cfg_guard: TempSshConfigGuard,
    _stderr_task: tokio::task::JoinHandle<()>,
}

impl Drop for DaytonaSshStream {
    fn drop(&mut self) {
        self._stderr_task.abort();
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for DaytonaSshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.leftover_pos < self.leftover.len() {
            let avail = &self.leftover[self.leftover_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.leftover_pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for DaytonaSshStream {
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

// ---------------------------------------------------------------------------
// Small pure helpers
// ---------------------------------------------------------------------------

fn pct_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.starts_with('[') {
        authority.split_once(']').map(|(h, _)| &h[1..])
    } else {
        Some(authority.split(':').next().unwrap_or(authority))
    }
}

fn parse_host_port_from_url_or_host(raw: &str) -> Option<(String, u16)> {
    if raw
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return None;
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.contains(' ') {
        return None;
    }
    let authority = if let Some(stripped) = trimmed
        .strip_prefix("ssh://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        stripped.split('/').next()?
    } else {
        if trimmed.contains('/') {
            return None;
        }
        trimmed
    };
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((host.to_string(), 22));
        }
        let port_s = after.strip_prefix(':')?;
        let port = port_s.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    if authority.matches(':').count() == 1 {
        let (host, port_s) = authority.rsplit_once(':')?;
        if host.is_empty() {
            return None;
        }
        let port = port_s.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    Some((authority.to_string(), 22))
}

/// Parse `(host, port)` from Daytona's `sshCommand` (for example `"ssh <token>@ssh.app.daytona.io"`
/// or `"ssh -p 2222 <token>@proxy.app.daytona.io"`).
pub(crate) fn parse_ssh_command_host_port(ssh_cmd: &str) -> Option<(String, u16)> {
    if ssh_cmd
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return None;
    }
    let tokens: Vec<&str> = ssh_cmd.split_whitespace().collect();
    let mut port = 22u16;
    let mut host: Option<String> = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].trim_matches('\'').trim_matches('"');
        if tok == "-p" {
            let next = tokens.get(i + 1)?;
            let parsed = next
                .trim_matches('\'')
                .trim_matches('"')
                .parse::<u16>()
                .ok()?;
            if parsed == 0 {
                return None;
            }
            port = parsed;
            i += 2;
            continue;
        }
        if tok.starts_with('-') && tok.contains('@') {
            return None;
        }
        if let Some((u, h)) = tok.split_once('@') {
            if u.is_empty() || h.is_empty() {
                return None;
            }
            host = Some(h.to_string());
        }
        i += 1;
    }
    host.map(|h| (h, port))
}

fn truncate_and_redact(body: &str, max_chars: usize, redact_fn: impl Fn(&str) -> String) -> String {
    let clean = redact_fn(body.trim());
    if clean.chars().count() <= max_chars {
        clean
    } else {
        let cut: String = clean.chars().take(max_chars).collect();
        format!("{cut}...")
    }
}

fn jitter_duration(base_ms: u64) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // ±10% jitter derived from subsec nanos (zero extra dependencies).
    let span = (base_ms / 5).max(1);
    let offset = nanos % span;
    let adjusted = base_ms.saturating_sub(span / 2).saturating_add(offset);
    Duration::from_millis(adjusted.max(50))
}

fn poll_delay_fast(step: usize) -> Duration {
    const SCHEDULE_MS: [u64; 4] = [250, 500, 1000, 2000];
    let base = SCHEDULE_MS[step.min(SCHEDULE_MS.len() - 1)];
    jitter_duration(base)
}

fn poll_delay_build(step: usize) -> Duration {
    const SCHEDULE_MS: [u64; 5] = [500, 1000, 1500, 2250, 3000];
    let base = SCHEDULE_MS[step.min(SCHEDULE_MS.len() - 1)];
    jitter_duration(base)
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn snapshot_failure_hint(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("no space left") || lower.contains("enospc") {
        " (raise `[resources].disk_mib` in `offrig.toml` and rebuild/reset; \
         reclaim org snapshot storage with `offrig snap prune --dry-run`; \
         if using `docker = \"dind\"`, prune unused inner images)"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_name_grammar_roundtrips_base_deps_and_saved_with_hyphens() {
        let env = "a1b2c3d4e5f69999999999999999999999999999999999999999999999999999";
        let lock = "0123456789ab8888888888888888888888888888888888888888888888888888";
        let res = DaytonaResourceProfile {
            cpu: 4,
            memory_gib: 8,
            disk_gib: 20,
        };

        let base = format_base_snapshot_name(TargetArch::X86_64, env, res);
        assert_eq!(base, "offrig-base-amd64-a1b2c3d4e5f6-c4m8d20");
        let pb = parse_daytona_snapshot_name(&base).unwrap();
        assert_eq!(pb.kind, SnapshotKind::Base);
        assert_eq!(pb.arch, TargetArch::X86_64);
        assert_eq!(pb.env_hash, "a1b2c3d4e5f6");
        assert_eq!(pb.resources, Some(res));

        let repo = "my-cool--app-deadbeef1234";
        let deps = format_deps_snapshot_name(TargetArch::Aarch64, env, lock, res, repo);
        assert_eq!(
            deps,
            "offrig-deps-arm64-a1b2c3d4e5f6-0123456789ab-c4m8d20-my-cool--app-deadbeef1234"
        );
        let pd = parse_daytona_snapshot_name(&deps).unwrap();
        assert_eq!(pd.kind, SnapshotKind::Deps);
        assert_eq!(pd.arch, TargetArch::Aarch64);
        assert_eq!(pd.repo.as_deref(), Some(repo));
        assert_eq!(pd.lock_hash.as_deref(), Some("0123456789ab"));
        assert_eq!(pd.resources, Some(res));

        let saved = format_saved_snapshot_name(
            TargetArch::X86_64,
            env,
            Some(lock),
            Some(repo),
            "Before--Upgrade_1.0",
        );
        let ps = parse_daytona_snapshot_name(&saved).unwrap();
        assert_eq!(ps.kind, SnapshotKind::Saved);
        assert_eq!(ps.repo.as_deref(), Some(repo));
        assert_eq!(ps.saved_name.as_deref(), Some("Before--Upgrade_1.0"));

        let saved_no_repo = format_saved_snapshot_name(TargetArch::X86_64, "", None, None, "snap1");
        let ps2 = parse_daytona_snapshot_name(&saved_no_repo).unwrap();
        assert_eq!(ps2.env_hash, "");
        assert_eq!(ps2.lock_hash, None);
        assert_eq!(ps2.repo, None);
        assert_eq!(ps2.saved_name.as_deref(), Some("snap1"));

        // Non-offrig and ad-hoc names rejected.
        assert!(parse_daytona_snapshot_name("daytona-small").is_none());
        assert!(parse_daytona_snapshot_name("offrig-debug").is_none());
        assert!(parse_daytona_snapshot_name("offrig-base-amd64-nothex123456-c2m4d10").is_none());

        // Generation-suffixed Saved Snapshots (P1-28) round-trip cleanly even when `saved_name`
        // contains `-g...` suffixes, and invalid generation tokens are rejected.
        let saved_gen = format_saved_snapshot_name_with_generation(
            TargetArch::X86_64,
            env,
            Some(lock),
            Some(repo),
            "snap-g1234abcd",
            "deadbeef",
        );
        assert!(saved_gen.contains(&format!("-r{}gdeadbeef-", repo.len())));
        let psg = parse_daytona_snapshot_name(&saved_gen).unwrap();
        assert_eq!(psg.kind, SnapshotKind::Saved);
        assert_eq!(psg.arch, TargetArch::X86_64);
        assert_eq!(psg.env_hash, "a1b2c3d4e5f6");
        assert_eq!(psg.lock_hash.as_deref(), Some("0123456789ab"));
        assert_eq!(psg.repo.as_deref(), Some(repo));
        assert_eq!(psg.saved_name.as_deref(), Some("snap-g1234abcd"));

        let saved_gen_no_repo = format_saved_snapshot_name_with_generation(
            TargetArch::X86_64,
            "",
            None,
            None,
            "snap-g99",
            "0123456789abcdef",
        );
        let psg2 = parse_daytona_snapshot_name(&saved_gen_no_repo).unwrap();
        assert_eq!(psg2.repo, None);
        assert_eq!(psg2.saved_name.as_deref(), Some("snap-g99"));

        for bad in [
            "offrig-saved-amd64-none-none-r0g-snap1",
            "offrig-saved-amd64-none-none-r0gABCDEF01-snap1",
            "offrig-saved-amd64-none-none-r0gzzzz-snap1",
            "offrig-saved-amd64-none-none-r0g0123456789abcdef0-snap1",
        ] {
            assert!(
                parse_daytona_snapshot_name(bad).is_none(),
                "must reject invalid generation token `{bad}`"
            );
        }
    }

    #[test]
    fn daytona_ssh_guard_and_gateway_reject_malicious_corpus_and_port_zero() {
        use crate::provider::ssh::test_corpus;

        let provider = DaytonaProvider::new(DaytonaProviderConfig {
            rig_name: "daytona".to_string(),
            api_url: "https://app.daytona.io/api".to_string(),
            api_key: SecretValue::new("dtn_api_key_test".to_string()),
            api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
            target: None,
            auto_stop_minutes: None,
            auto_archive_days: None,
            ssh_bin: None,
            worker_bin: None,
        })
        .unwrap();

        // Valid sshCommand & TempSshConfigGuard succeed.
        let valid_dto = SshAccessDto {
            token: "tok123==".to_string(),
            ssh_command: Some("ssh -p 2222 tok123==@ssh.app.daytona.io".to_string()),
        };
        assert_eq!(
            provider.resolve_ssh_gateway(&valid_dto).unwrap(),
            ("ssh.app.daytona.io".to_string(), 2222)
        );
        let guard = TempSshConfigGuard::create_with_known_hosts(
            "ssh.app.daytona.io",
            2222,
            "tok123==",
            15,
            Path::new("/tmp/offrig/daytona known_hosts"),
        )
        .unwrap();
        let cfg_text = fs::read_to_string(&guard.config_path).unwrap();
        assert!(cfg_text.contains("Host daytona-gw\n"));
        assert!(cfg_text.contains("HostName ssh.app.daytona.io\n"));
        assert!(cfg_text.contains("Port 2222\n"));
        assert!(cfg_text.contains("User tok123==\n"));
        assert!(cfg_text.contains("UserKnownHostsFile \"/tmp/offrig/daytona known_hosts\"\n"));
        drop(guard);

        // TempSshConfigGuard rejects port 0 and all malicious hosts, users/tokens, and config paths.
        assert!(
            TempSshConfigGuard::create_with_known_hosts(
                "ssh.app.daytona.io",
                0,
                "tok123",
                15,
                Path::new("/tmp/kh"),
            )
            .is_err()
        );
        for &bad_host in test_corpus::MALICIOUS_SSH_HOSTNAMES {
            assert!(
                TempSshConfigGuard::create_with_known_hosts(
                    bad_host,
                    22,
                    "tok123",
                    15,
                    Path::new("/tmp/kh"),
                )
                .is_err(),
                "TempSshConfigGuard must reject host `{bad_host:?}`"
            );
        }
        for &bad_user in test_corpus::MALICIOUS_SSH_USERS {
            assert!(
                TempSshConfigGuard::create_with_known_hosts(
                    "ssh.app.daytona.io",
                    22,
                    bad_user,
                    15,
                    Path::new("/tmp/kh"),
                )
                .is_err(),
                "TempSshConfigGuard must reject token/user `{bad_user:?}`"
            );
        }
        for &bad_path in test_corpus::MALICIOUS_SSH_CONFIG_PATHS {
            assert!(
                TempSshConfigGuard::create_with_known_hosts(
                    "ssh.app.daytona.io",
                    22,
                    "tok123",
                    15,
                    Path::new(bad_path),
                )
                .is_err(),
                "TempSshConfigGuard must reject known_hosts path `{bad_path:?}`"
            );
        }

        // parse_ssh_command_host_port rejects control chars, port 0, non-numeric -p, dangling -p.
        for bad_cmd in [
            "ssh -p 0 tok123@ssh.app.daytona.io",
            "ssh -p notaport tok123@ssh.app.daytona.io",
            "ssh -p",
            "ssh tok123@ssh.app.daytona.io\nProxyCommand id",
            "ssh tok123@ssh.app.daytona.io\r",
            "ssh -oProxyCommand=a@b ssh.app.daytona.io",
            "ssh @ssh.app.daytona.io",
            "ssh tok123@",
            "completely-malformed",
        ] {
            assert!(
                parse_ssh_command_host_port(bad_cmd).is_none(),
                "parse_ssh_command_host_port must reject `{bad_cmd:?}`"
            );
        }

        // parse_host_port_from_url_or_host rejects control chars, port 0, bad bracketed IPv6.
        for bad_gw in [
            "ssh.daytona.io:0",
            "ssh.daytona.io:abc",
            "[::1]:0",
            "[::1]trailing",
            "evil.test/path",
            "ssh.daytona.io\nProxyCommand id",
            "ssh.daytona.io\u{00A0}",
        ] {
            assert!(
                parse_host_port_from_url_or_host(bad_gw).is_none(),
                "parse_host_port_from_url_or_host must reject `{bad_gw:?}`"
            );
        }

        // resolve_ssh_gateway must fail closed when a present non-empty sshCommand is malformed
        // instead of silently falling back to cached_region_ssh_gateway or api_url.
        *provider.cached_region_ssh_gateway.lock().unwrap() =
            Some("ssh.eu.daytona.local:2222".to_string());
        for bad_cmd in [
            "malformed-no-at-sign",
            "ssh -p 0 tok123@ssh.app.daytona.io",
            "ssh -p abc tok123@ssh.app.daytona.io",
            "ssh tok123@-oProxyCommand=id",
            "ssh tok123@host1@host2",
            "ssh tok123@ssh.app.daytona.io\nProxyCommand id",
            "\n",
        ] {
            let dto = SshAccessDto {
                token: "tok123".to_string(),
                ssh_command: Some(bad_cmd.to_string()),
            };
            assert!(
                provider.resolve_ssh_gateway(&dto).is_err(),
                "resolve_ssh_gateway must fail closed on malformed sshCommand `{bad_cmd:?}`"
            );
        }
    }

    #[test]
    fn daytona_rejected_ssh_token_never_leaks_in_display_or_debug() {
        let secret_marker = "dtn_secret_tok_9f8e7d6c";
        let provider = DaytonaProvider::new(DaytonaProviderConfig {
            rig_name: "daytona".to_string(),
            api_url: "https://app.daytona.io/api".to_string(),
            api_key: SecretValue::new("dtn_api_key_test".to_string()),
            api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
            target: None,
            auto_stop_minutes: None,
            auto_archive_days: None,
            ssh_bin: None,
            worker_bin: None,
        })
        .unwrap();

        for bad_token in [
            format!("{secret_marker}\nProxyCommand id"),
            format!("-o{secret_marker}"),
            format!("={secret_marker}"),
            format!("{secret_marker}@evil"),
            format!("{secret_marker}%n"),
            format!("{secret_marker} extra"),
        ] {
            let err = TempSshConfigGuard::create_with_known_hosts(
                "ssh.app.daytona.io",
                22,
                &bad_token,
                15,
                Path::new("/tmp/kh"),
            )
            .err()
            .expect("malicious token must be rejected");
            let disp = format!("{err}");
            let dbg = format!("{err:?}");
            assert!(
                !disp.contains(secret_marker) && !dbg.contains(secret_marker),
                "Daytona token leaked in ProviderError: disp={disp} dbg={dbg}"
            );
        }

        // Malformed sshCommand embedding the token must also never leak it.
        for bad_cmd in [
            format!("ssh -p 0 {secret_marker}@ssh.app.daytona.io"),
            format!("ssh {secret_marker}@host\nProxyCommand id"),
            format!("ssh {secret_marker}@a@b"),
            format!("not-an-ssh-cmd-{secret_marker}"),
        ] {
            let dto = SshAccessDto {
                token: secret_marker.to_string(),
                ssh_command: Some(bad_cmd),
            };
            let err = provider
                .resolve_ssh_gateway(&dto)
                .expect_err("malformed sshCommand must be rejected");
            let disp = format!("{err}");
            let dbg = format!("{err:?}");
            assert!(
                !disp.contains(secret_marker) && !dbg.contains(secret_marker),
                "Daytona token from sshCommand leaked in ProviderError: disp={disp} dbg={dbg}"
            );
        }
    }

    #[test]
    fn daytona_resource_and_enospc_error_hints() {
        let provider = DaytonaProvider::new(DaytonaProviderConfig {
            rig_name: "daytona".to_string(),
            api_url: "https://app.daytona.io/api".to_string(),
            api_key: SecretValue::new("dtn_api_key_test".to_string()),
            api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
            target: None,
            auto_stop_minutes: None,
            auto_archive_days: None,
            ssh_bin: None,
            worker_bin: None,
        })
        .unwrap();

        for status in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
            let err = provider.map_http_error(
                status,
                r#"{"message":"requested disk exceeds plan limit"}"#,
                "create_sandbox",
                NotFoundKind::Generic,
            );
            match err {
                ProviderError::InvalidResource(msg) => {
                    assert!(msg.contains("[resources]"), "missing [resources]: {msg}");
                    assert!(msg.contains("offrig.toml"), "missing offrig.toml: {msg}");
                    assert!(
                        msg.contains("16 vCPU / 32 GiB RAM / 256 GiB disk"),
                        "missing Daytona ceilings: {msg}"
                    );
                }
                other => panic!("expected InvalidResource for {status}, got {other:?}"),
            }
        }

        for reason in [
            "write failed: no space left on device",
            "layer extraction failed (ENOSPC)",
        ] {
            let hint = snapshot_failure_hint(reason);
            assert!(
                hint.contains("[resources].disk_mib"),
                "missing disk_mib: {hint}"
            );
            assert!(hint.contains("offrig.toml"), "missing offrig.toml: {hint}");
            assert!(
                hint.contains("offrig snap prune --dry-run"),
                "missing snap prune hint: {hint}"
            );
        }
        assert_eq!(snapshot_failure_hint("network timeout"), "");
    }

    #[tokio::test]
    async fn ssh_bootstrap_sentinel_reader_propagates_io_error_and_timeout() {
        struct PartialThenErrReader {
            emitted_partial: bool,
        }
        impl AsyncRead for PartialThenErrReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if !self.emitted_partial {
                    self.emitted_partial = true;
                    buf.put_slice(b"OFFRIG_");
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "ssh pipe broke mid-sentinel",
                )))
            }
        }

        let mut err_reader = PartialThenErrReader {
            emitted_partial: false,
        };
        let err = read_ssh_bootstrap_sentinel_line(&mut err_reader, Duration::from_secs(1))
            .await
            .expect_err("I/O error inside timeout future must be propagated, not dropped");
        match err {
            ProviderError::Transport(msg) => {
                assert!(
                    msg.contains("ssh pipe broke mid-sentinel"),
                    "expected underlying I/O error in Transport message, got: {msg}"
                );
            }
            other => panic!("expected ProviderError::Transport, got {other:?}"),
        }

        struct HangingReader;
        impl AsyncRead for HangingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let mut hanging = HangingReader;
        let timeout_err = read_ssh_bootstrap_sentinel_line(&mut hanging, Duration::from_millis(20))
            .await
            .expect_err("stalled bootstrap reader must time out");
        assert!(matches!(
            timeout_err,
            ProviderError::Timeout {
                limit: "daytona_ssh_timeout",
                env_var: ENV_DAYTONA_SSH_TIMEOUT_SECS,
                ..
            }
        ));
    }
}
