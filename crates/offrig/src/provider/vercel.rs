//! Hosted Firecracker microVM `VercelProvider` implementing [`Provider`] over Vercel
//! Sandbox's REST API (`https://api.vercel.com`) and `openInteractive` WebSocket
//! controller (`docs/research/vercel-sandbox.md`, `ADR-0026`).
//!
//! Key platform invariants verified in Phase 1:
//! - `openInteractive` (`POST /v2/sandboxes/sessions/{sid}/interactive` with JSON `{}`)
//!   provides an 8-bit binary clean raw-PTY WebSocket transport (`stty raw -echo -opost
//!   -isig -ixon -icrnl` + `OFFRIG_STREAM_GO` sync marker + 25 s client WS Ping keepalive).
//! - Option A fail-closed secret-session tainting via [`Provider::secret_session_tainter`]:
//!   clean Worktree Sandboxes run `persistent: true`; staging any secret or `0x04` git
//!   credential synchronously `PATCH`es `{ persistent: false }` once per session. Explicit
//!   `stop_sandbox`/`resize_sandbox` runs `offrigd secret-scan`, quiesces supervisor, takes
//!   an explicit `POST /v3/.../snapshot`, and restores `PATCH { persistent: true, currentSnapshotId }`.
//!   Unattended tainted stop/timeout is recovered in `start_sandbox` via
//!   `DELETE ?deleteOrphanSnapshots=false` + same-name `POST /v4/sandboxes` from the verified
//!   `currentSnapshotId` (avoiding Vercel's server-side `GET ?resume=true` hang).
//! - Mandatory R6 fallback: **always** pass `keepLastSnapshots: null` (Vercel's
//!   `deleteEvicted: true` is not cross-sandbox ref-safe) and explicitly ref-check & delete
//!   superseded/orphaned Worktree snapshots.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::config::{
    DEFAULT_VERCEL_BASE_IMAGE, DEFAULT_VERCEL_IDLE_MINUTES, DockerMode, MIN_MEMORY_MIB,
    validate_vercel_idle_minutes, validate_vercel_snapshot_expiration_days,
};
use crate::provider::base_image::{CURATED_UBUNTU_2404_DOCKERFILE, shell_single_quote};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    LBL_LAST_STOP_WARNING, Provider, ProviderDiagnostics, ProviderError, ResourceSpec,
    RigCapabilities, SandboxFilter, SandboxId, SandboxInfo, SandboxKind, SandboxState,
    SecretSessionTainter, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind, SnapshotMeta,
    SnapshotRef, TargetArch, ensure_rustls_crypto_provider, hash_prefix_matches,
    http_client_builder, parse_optional_timeout_env, repo_id_hash8, repo_id_matches,
};
use crate::secrets::{SecretValue, redact_secrets_with_base64};

pub const ENV_VERCEL_HTTP_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_HTTP_TIMEOUT_SECS";
pub const ENV_VERCEL_BUILD_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_BUILD_TIMEOUT_SECS";
pub const ENV_VERCEL_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_VERCEL_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_SANDBOX_TIMEOUT_SECS";
pub const ENV_VERCEL_WS_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_WS_TIMEOUT_SECS";
pub const ENV_VERCEL_DIND_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_DIND_TIMEOUT_SECS";
pub const ENV_VERCEL_SECRET_SCAN_TIMEOUT_SECS: &str = "OFFRIG_VERCEL_SECRET_SCAN_TIMEOUT_SECS";
pub const ENV_VERCEL_MAX_PAGES: &str = "OFFRIG_VERCEL_MAX_PAGES";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 1_800;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 180;
const DEFAULT_WS_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 120;
const DEFAULT_SECRET_SCAN_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MAX_PAGES: usize = 50;

pub const DEFAULT_VERCEL_CPU: u32 = 2;
pub const VERCEL_MEMORY_MIB_PER_VCPU: u64 = 2_048;
pub const VERCEL_FIXED_DISK_MIB: u64 = 65_536;
pub const MAX_VERCEL_CPU: u32 = 32;
pub const MAX_VERCEL_SAVED_NAME_LEN: usize = 64;

const HOBBY_MAX_CPU: u32 = 4;
const HOBBY_MAX_MEMORY_MIB: u64 = 8_192;
const HOBBY_MAX_SESSION_MS: u64 = 45 * 60 * 1_000;

const PRO_MAX_CPU: u32 = 8;
const PRO_MAX_MEMORY_MIB: u64 = 16_384;
const PRO_MAX_SESSION_MS: u64 = 24 * 60 * 60 * 1_000;

const ENTERPRISE_MAX_CPU: u32 = 32;
const ENTERPRISE_MAX_MEMORY_MIB: u64 = 65_536;
const ENTERPRISE_MAX_SESSION_MS: u64 = 24 * 60 * 60 * 1_000;

const MIN_EXTEND_TIMEOUT_MS: u64 = 10_000;
const POST_CREATE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const WS_DUPLEX_BUF_BYTES: usize = 256 * 1024;
const WORKER_ERR_TAIL_MAX_BYTES: usize = 8 * 1024;
const MAX_ERROR_BODY_CHARS: usize = 512;
const MAX_TAG_VALUE_BYTES: usize = 256;

const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const WORKER_ERR_PATH: &str = "/var/lib/offrig/worker.err";
const WORKER_ENV_SH_PATH: &str = "/usr/local/lib/offrig/env.sh";
const WORKER_ENV_SH_MARKER: &str = "# offrig-vercel-env-v1";
const SUPERVISOR_REMOTE_SOCKET: &str = "/run/offrig/supervisor.sock";
const SUPERVISOR_STARTED_MARKER: &str = "/run/offrig/supervisor.started";
const SUPERVISOR_LOG_PATH: &str = "/run/offrig/supervisor.log";
const WORKER_UID_GID: &str = "1000:1000";
const WS_HANDSHAKE_MAX_BYTES: usize = 64 * 1024;

const STREAM_GO_MARKER: &[u8] = b"OFFRIG_STREAM_GO";
const STREAM_COLD_MARKER: &[u8] = b"OFFRIG_STREAM_COLD";

const CBOR_SEQ_ACCEPT: &str = "application/vnd.vercel.sandbox.command-stream+cbor-seq";

const TAG_MANAGED: &str = "dev.offrig.managed";
const TAG_ROLE: &str = "dev.offrig.role";
const TAG_META: &str = "dev.offrig.meta";
const TAG_WT: &str = "dev.offrig.wt";
const TAG_SAVED: &str = "dev.offrig.saved";
const TAG_WARN: &str = "dev.offrig.warn";

const ROLE_SNAP_BASE: &str = "snap:base";
const ROLE_SNAP_DEPS: &str = "snap:deps";
const ROLE_SNAP_SAVED: &str = "snap:saved";
const ROLE_SBX_SANDBOX: &str = "sbx:sandbox";
const ROLE_SBX_ISOLATED: &str = "sbx:isolated";
const ROLE_SBX_BUILDER: &str = "sbx:builder";

const TAINTED_STOP_WARNING: &str = "unattended stop/timeout skipped auto-snapshot because active \
    secrets or git credentials were staged in the previous session";

const VERCEL_ENV_SH: &str = "\
# offrig-vercel-env-v1
export OFFRIG_IN_SANDBOX=1
export HOME=/home/ubuntu
export CARGO_HOME=/var/cache/offrig/cargo
export NPM_CONFIG_CACHE=/var/cache/offrig/npm
export PNPM_HOME=/var/cache/offrig/pnpm-home
export PNPM_STORE_DIR=/var/cache/offrig/pnpm-store
export UV_CACHE_DIR=/var/cache/offrig/uv
export PIP_CACHE_DIR=/var/cache/offrig/pip
export GOMODCACHE=/var/cache/offrig/go/pkg/mod
export TURBO_CACHE_DIR=/var/cache/offrig/turbo
export MISE_DATA_DIR=/var/cache/offrig/mise
export MISE_CACHE_DIR=/var/cache/offrig/mise-cache
export MISE_TRUSTED_CONFIG_PATHS=/workspace
export PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:${HOME}/.local/bin:${PATH}\"
";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration, runtime budgets, & resource validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct VercelProviderConfig {
    pub rig_name: String,
    pub project: String,
    pub team: Option<String>,
    pub token: SecretValue,
    pub token_descriptor: String,
    pub region: String,
    pub arch: Option<TargetArch>,
    pub base_image: String,
    pub snapshot_expiration_days: u64,
    pub api_url: String,
    pub idle_minutes: Option<u64>,
    pub worker_bin: Option<PathBuf>,
    pub lease_refresh_override: Option<Duration>,
    pub ws_ping_interval_override: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
struct TimeoutBudget {
    limit: &'static str,
    env_var: &'static str,
    duration: Duration,
}

impl TimeoutBudget {
    fn to_error(self) -> ProviderError {
        ProviderError::Timeout {
            limit: self.limit,
            timeout_secs: self.duration.as_secs(),
            env_var: self.env_var,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct VercelRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    ws: Duration,
    dind: Duration,
    secret_scan: Duration,
    max_pages: usize,
}

impl VercelRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http = parse_optional_timeout_env(ENV_VERCEL_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build = match parse_optional_timeout_env(ENV_VERCEL_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot = parse_optional_timeout_env(ENV_VERCEL_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox = parse_optional_timeout_env(ENV_VERCEL_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let ws = parse_optional_timeout_env(ENV_VERCEL_WS_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_WS_TIMEOUT_SECS);
        let dind = parse_optional_timeout_env(ENV_VERCEL_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let secret_scan = parse_optional_timeout_env(ENV_VERCEL_SECRET_SCAN_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SECRET_SCAN_TIMEOUT_SECS);
        let max_pages =
            parse_optional_positive_usize_env(ENV_VERCEL_MAX_PAGES)?.unwrap_or(DEFAULT_MAX_PAGES);
        Ok(Self {
            http: Duration::from_secs(http),
            build: Duration::from_secs(build),
            snapshot: Duration::from_secs(snapshot),
            sandbox: Duration::from_secs(sandbox),
            ws: Duration::from_secs(ws),
            dind: Duration::from_secs(dind),
            secret_scan: Duration::from_secs(secret_scan),
            max_pages,
        })
    }

    fn http_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel HTTP",
            env_var: ENV_VERCEL_HTTP_TIMEOUT_SECS,
            duration: self.http,
        }
    }

    fn build_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel Base Snapshot build",
            env_var: ENV_VERCEL_BUILD_TIMEOUT_SECS,
            duration: self.build,
        }
    }

    fn snapshot_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel snapshot",
            env_var: ENV_VERCEL_SNAPSHOT_TIMEOUT_SECS,
            duration: self.snapshot,
        }
    }

    fn sandbox_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel Sandbox command",
            env_var: ENV_VERCEL_SANDBOX_TIMEOUT_SECS,
            duration: self.sandbox,
        }
    }

    fn ws_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel interactive WebSocket",
            env_var: ENV_VERCEL_WS_TIMEOUT_SECS,
            duration: self.ws,
        }
    }

    fn dind_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel supervisor/DinD readiness",
            env_var: ENV_VERCEL_DIND_TIMEOUT_SECS,
            duration: self.dind,
        }
    }

    fn secret_scan_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Vercel pre-snapshot secret scan",
            env_var: ENV_VERCEL_SECRET_SCAN_TIMEOUT_SECS,
            duration: self.secret_scan,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VercelPlan {
    Hobby,
    Pro,
    Enterprise,
    Unknown,
}

impl VercelPlan {
    fn from_billing_plan(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hobby" => Self::Hobby,
            "pro" => Self::Pro,
            "enterprise" => Self::Enterprise,
            _ => Self::Unknown,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Hobby => "hobby",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
            Self::Unknown => "unknown",
        }
    }

    fn max_cpu(self) -> u32 {
        match self {
            Self::Hobby => HOBBY_MAX_CPU,
            Self::Pro | Self::Unknown => PRO_MAX_CPU,
            Self::Enterprise => ENTERPRISE_MAX_CPU,
        }
    }

    fn max_memory_mib(self) -> u64 {
        match self {
            Self::Hobby => HOBBY_MAX_MEMORY_MIB,
            Self::Pro | Self::Unknown => PRO_MAX_MEMORY_MIB,
            Self::Enterprise => ENTERPRISE_MAX_MEMORY_MIB,
        }
    }

    fn max_session_ms(self) -> u64 {
        match self {
            Self::Hobby => HOBBY_MAX_SESSION_MS,
            Self::Pro | Self::Unknown => PRO_MAX_SESSION_MS,
            Self::Enterprise => ENTERPRISE_MAX_SESSION_MS,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedPlanInfo {
    plan: VercelPlan,
    team_slug: Option<String>,
}

/// Validated Vercel compute profile (`vcpus` in `{1, 2, 4, 6, 8, ...}`, `memory = vcpus * 2048`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VercelResourceProfile {
    pub vcpus: u32,
    pub memory_mib: u64,
}

/// Normalize a [`ResourceSpec`] into Vercel's effective compute profile (strict 2 GiB/vCPU
/// ratio, fixed 64 GiB NVMe disk omitted from drift tracking). Idempotent for all inputs.
pub fn normalize_vercel_resource_spec(spec: &ResourceSpec) -> ResourceSpec {
    let vcpus = match (spec.cpu, spec.memory_mib) {
        (Some(c), _) => c,
        (None, Some(m)) if m > 0 => u32::try_from(m.div_ceil(VERCEL_MEMORY_MIB_PER_VCPU))
            .unwrap_or(u32::MAX)
            .max(1),
        _ => DEFAULT_VERCEL_CPU,
    };
    ResourceSpec {
        cpu: Some(vcpus),
        memory_mib: Some(u64::from(vcpus).saturating_mul(VERCEL_MEMORY_MIB_PER_VCPU)),
        disk_mib: None,
    }
}

/// Validate a [`ResourceSpec`] against Vercel Sandbox's strict API rules:
/// - `cpu` must be `1` or an even integer in `2..=32` (default `2`).
/// - `memory_mib` must equal `cpu * 2048` (strict 2 GiB/vCPU ratio).
/// - `disk_mib` is fixed at 64 GiB (`65_536` MiB) NVMe; values `0` or `> 65_536` are rejected,
///   and resizing `disk_mib` is rejected when `reject_disk` is `true`.
pub fn validate_vercel_resources(
    spec: &ResourceSpec,
    reject_disk: bool,
) -> Result<VercelResourceProfile, ProviderError> {
    if let Some(disk) = spec.disk_mib {
        if reject_disk {
            return Err(ProviderError::InvalidResource(format!(
                "Vercel Sandbox uses a fixed 64 GiB ({VERCEL_FIXED_DISK_MIB} MiB) NVMe disk and \
                 does not support resizing `disk_mib` (omit `[resources].disk_mib` / `--disk`)"
            )));
        }
        if disk == 0 {
            return Err(ProviderError::InvalidResource(
                "`disk_mib` must be at least 1 MiB (adjust `[resources].disk_mib`)".to_string(),
            ));
        }
        if disk > VERCEL_FIXED_DISK_MIB {
            return Err(ProviderError::InvalidResource(format!(
                "requested `disk_mib = {disk}` exceeds Vercel Sandbox fixed NVMe disk capacity \
                 ({VERCEL_FIXED_DISK_MIB} MiB / 64 GiB); lower `[resources].disk_mib`"
            )));
        }
    }

    let vcpus = match (spec.cpu, spec.memory_mib) {
        (Some(c), _) => c,
        (None, Some(mem)) => {
            if mem < MIN_MEMORY_MIB {
                return Err(ProviderError::InvalidResource(format!(
                    "`memory_mib` must be at least {MIN_MEMORY_MIB} MiB (adjust `[resources].memory_mib`)"
                )));
            }
            if mem % VERCEL_MEMORY_MIB_PER_VCPU != 0 {
                return Err(ProviderError::InvalidResource(format!(
                    "Vercel Sandbox `memory_mib = {mem}` is invalid: memory must equal \
                     `vcpus * {VERCEL_MEMORY_MIB_PER_VCPU}` MiB (2 GiB per vCPU; adjust `[resources].memory_mib`)"
                )));
            }
            let derived = mem / VERCEL_MEMORY_MIB_PER_VCPU;
            u32::try_from(derived).map_err(|_| {
                ProviderError::InvalidResource(format!(
                    "Vercel Sandbox `memory_mib = {mem}` exceeds maximum vCPU range (adjust `[resources].memory_mib`)"
                ))
            })?
        }
        (None, None) => DEFAULT_VERCEL_CPU,
    };

    if vcpus == 0 || vcpus > MAX_VERCEL_CPU || (vcpus != 1 && !vcpus.is_multiple_of(2)) {
        return Err(ProviderError::InvalidResource(format!(
            "Vercel Sandbox `cpu = {vcpus}` is invalid: must be 1 or an even integer in \
             2..={MAX_VERCEL_CPU} (adjust `[resources].cpu`)"
        )));
    }

    let expected_mem = u64::from(vcpus) * VERCEL_MEMORY_MIB_PER_VCPU;
    if let Some(mem) = spec.memory_mib {
        if mem < MIN_MEMORY_MIB {
            return Err(ProviderError::InvalidResource(format!(
                "`memory_mib` must be at least {MIN_MEMORY_MIB} MiB (adjust `[resources].memory_mib`)"
            )));
        }
        if mem != expected_mem {
            return Err(ProviderError::InvalidResource(format!(
                "Vercel Sandbox requires `memory_mib == cpu * {VERCEL_MEMORY_MIB_PER_VCPU}` \
                 (for `cpu = {vcpus}`, expected `memory_mib = {expected_mem}`, got `{mem}`; \
                 adjust `[resources].memory_mib`)"
            )));
        }
    }

    Ok(VercelResourceProfile {
        vcpus,
        memory_mib: expected_mem,
    })
}

/// Validate a user-chosen `offrig snap save <name>` identifier for Vercel Sandbox:
/// `1..=64` ASCII chars matching `^[A-Za-z0-9][A-Za-z0-9_-]*$` (strictly rejecting `.`,
/// spaces, `/`, etc., matching Vercel's `NamedSandbox.name` pattern `^[a-zA-Z0-9_-]{1,128}$`).
pub fn validate_vercel_saved_snapshot_name(name: &str) -> Result<(), ProviderError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_VERCEL_SAVED_NAME_LEN {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for Vercel Sandbox: must be \
             1..={MAX_VERCEL_SAVED_NAME_LEN} ASCII characters matching `^[A-Za-z0-9][A-Za-z0-9_-]*$` \
             (periods `.` are not permitted in Vercel Sandbox names)"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for Vercel Sandbox: must start with an ASCII \
             letter or digit (`^[A-Za-z0-9][A-Za-z0-9_-]*$`)"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for Vercel Sandbox: only ASCII letters, digits, \
             `-`, and `_` are allowed (`^[A-Za-z0-9][A-Za-z0-9_-]*$`; periods `.` are forbidden)"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Naming & compact tag encoding (<= 5 tags, <= 256 B/value, ^[a-zA-Z0-9_-]{1,128}$)
// ---------------------------------------------------------------------------

fn arch_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

fn parse_arch_token(raw: &str) -> Option<TargetArch> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => Some(TargetArch::X86_64),
        "arm64" | "aarch64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn base_image_hash8(base_image: &str) -> Option<String> {
    if base_image == DEFAULT_VERCEL_BASE_IMAGE {
        None
    } else {
        let mut h = blake3::Hasher::new();
        h.update(b"offrig-vercel-base-img-v1\0");
        h.update(base_image.as_bytes());
        let hex = h.finalize().to_hex();
        Some(hex[..8].to_string())
    }
}

fn short_hex(raw: &str, max_len: usize) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let take = trimmed.len().min(max_len);
    trimmed[..take].to_string()
}

fn sanitize_name_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn format_base_anchor_name(
    region: &str,
    arch: TargetArch,
    env_hash: &str,
    base_image: &str,
) -> String {
    let reg = sanitize_name_component(region);
    let env12 = short_hex(env_hash, 12);
    match base_image_hash8(base_image) {
        Some(img8) => format!("offrig-snap-base-{reg}-{}-{env12}-{img8}", arch_token(arch)),
        None => format!("offrig-snap-base-{reg}-{}-{env12}", arch_token(arch)),
    }
}

const SAVED_ANCHOR_NONCE_LEN: usize = 6;

fn format_saved_anchor_prefix(region: &str, name: &str) -> String {
    let reg = sanitize_name_component(region);
    format!("offrig-snap-saved-{reg}-{name}-")
}

fn format_saved_anchor_name(region: &str, name: &str, gen6: &str) -> String {
    format!("{}{gen6}", format_saved_anchor_prefix(region, name))
}

fn saved_anchor_name_matches(anchor_name: &str, region: &str, name: &str) -> bool {
    let prefix = format_saved_anchor_prefix(region, name);
    anchor_name.strip_prefix(&prefix).is_some_and(|suffix| {
        suffix.len() == SAVED_ANCHOR_NONCE_LEN
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_saved_anchor_for_name(anchor: &NamedSandboxDto, region: &str, name: &str) -> bool {
    let Some(tags) = anchor.tags.as_ref() else {
        return false;
    };
    if tags.get(TAG_ROLE).map(String::as_str) != Some(ROLE_SNAP_SAVED) {
        return false;
    }
    if !anchor
        .region
        .as_deref()
        .is_none_or(|r| r.eq_ignore_ascii_case(region))
    {
        return false;
    }
    if let Some(tag_name) = tags
        .get(TAG_SAVED)
        .and_then(|v| parse_kv_tag(v).remove("n"))
        .filter(|s| !s.is_empty())
    {
        return tag_name == name;
    }
    saved_anchor_name_matches(&anchor.name, region, name)
}

fn format_worktree_sandbox_name(wt_hash: &str, nonce6: &str) -> String {
    format!("offrig-sbx-{}-{nonce6}", short_hex(wt_hash, 12))
}

fn format_isolated_sandbox_name(wt_hash: &str, nonce8: &str) -> String {
    format!("offrig-iso-{}-{nonce8}", short_hex(wt_hash, 12))
}

fn format_builder_sandbox_name(nonce12: &str) -> String {
    format!("offrig-bld-{nonce12}")
}

fn encode_repo_tag_value(repo_id: &str) -> String {
    if !repo_id.is_empty()
        && repo_id.len() <= 72
        && !repo_id.contains(';')
        && !repo_id.contains('=')
        && !repo_id.chars().any(|c| c.is_control())
    {
        repo_id.to_string()
    } else if repo_id.is_empty() {
        String::new()
    } else {
        format!("hash:{}", repo_id_hash8(repo_id))
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[allow(clippy::too_many_arguments)]
fn encode_meta_tag(
    env_hash: &str,
    lock_hash: Option<&str>,
    repo: Option<&str>,
    arch: TargetArch,
    docker_mode: DockerMode,
    base_img_hash8: Option<&str>,
    vcpus: Option<u32>,
    full_env: bool,
) -> String {
    let mut parts = Vec::new();
    let e = if full_env {
        short_hex(env_hash, 64)
    } else {
        short_hex(env_hash, 16)
    };
    if !e.is_empty() {
        parts.push(format!("e={e}"));
    }
    if let Some(l) = lock_hash
        && !l.is_empty()
    {
        parts.push(format!("l={}", short_hex(l, 16)));
    }
    if let Some(r) = repo
        && !r.is_empty()
    {
        parts.push(format!("r={}", encode_repo_tag_value(r)));
    }
    parts.push(format!("ar={}", arch_token(arch)));
    let d = match docker_mode {
        DockerMode::Dind => "dind",
        DockerMode::Off | DockerMode::Host => "off",
    };
    parts.push(format!("d={d}"));
    if let Some(c) = vcpus {
        parts.push(format!("c={c}"));
    }
    if let Some(bi) = base_img_hash8 {
        parts.push(format!("bi={bi}"));
    }
    let joined = parts.join(";");
    truncate_utf8_bytes(&joined, MAX_TAG_VALUE_BYTES).to_string()
}

fn encode_wt_tag(wt_hash: &str, wt_path: &str) -> String {
    let h = short_hex(wt_hash, 64);
    let prefix = format!("h={h};p=");
    let budget = MAX_TAG_VALUE_BYTES.saturating_sub(prefix.len());
    let clean_path: String = wt_path
        .chars()
        .filter(|c| !c.is_control() && *c != ';')
        .collect();
    let p = truncate_utf8_bytes(&clean_path, budget);
    format!("{prefix}{p}")
}

fn encode_saved_tag(name: &str, source_sandbox: Option<&str>) -> String {
    let prefix = format!("n={name}");
    if let Some(src) = source_sandbox
        && !src.is_empty()
    {
        let sep = ";s=";
        let budget = MAX_TAG_VALUE_BYTES.saturating_sub(prefix.len() + sep.len());
        let clean: String = src
            .chars()
            .filter(|c| !c.is_control() && *c != ';')
            .collect();
        let s = truncate_utf8_bytes(&clean, budget);
        format!("{prefix}{sep}{s}")
    } else {
        prefix
    }
}

fn parse_kv_tag(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for seg in raw.split(';') {
        if let Some((k, v)) = seg.split_once('=')
            && !k.is_empty()
        {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn next_hex_nonce(len: usize) -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = blake3::Hasher::new();
    h.update(b"offrig-vercel-nonce-v1\0");
    h.update(&std::process::id().to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&nanos.to_le_bytes());
    let hex = h.finalize().to_hex();
    hex[..len.min(64)].to_string()
}

// ---------------------------------------------------------------------------
// Upstream Vercel Sandbox REST wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NamedSandboxDto {
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    persistent: Option<bool>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    snapshot_expiration: Option<u64>,
    #[serde(default)]
    current_session_id: Option<String>,
    #[serde(default)]
    current_snapshot_id: Option<String>,
    #[serde(default)]
    source_snapshot_id: Option<String>,
    #[serde(default)]
    resources: Option<VercelResourcesDto>,
    #[serde(default)]
    vcpus: Option<u32>,
    #[serde(default)]
    memory: Option<u64>,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    created_at: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VercelResourcesDto {
    #[serde(default)]
    vcpus: Option<u32>,
    #[serde(default)]
    memory: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionDto {
    id: String,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    created_at: Option<serde_json::Value>,
    #[serde(default)]
    started_at: Option<serde_json::Value>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotDto {
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    created_at: Option<serde_json::Value>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateSandboxResponse {
    sandbox: NamedSandboxDto,
    #[serde(default)]
    session: Option<SessionDto>,
}

#[derive(Debug, Deserialize)]
struct GetSandboxResponse {
    sandbox: NamedSandboxDto,
    #[serde(default)]
    session: Option<SessionDto>,
}

#[derive(Debug, Deserialize)]
struct ListSandboxesResponse {
    #[serde(default)]
    sandboxes: Vec<NamedSandboxDto>,
    #[serde(default)]
    pagination: Option<VercelPaginationDto>,
}

#[derive(Debug, Deserialize)]
struct ListSnapshotsResponse {
    #[serde(default)]
    snapshots: Vec<SnapshotDto>,
    #[serde(default)]
    pagination: Option<VercelPaginationDto>,
}

#[derive(Debug, Deserialize)]
struct GetSnapshotResponse {
    snapshot: SnapshotDto,
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotResponse {
    snapshot: SnapshotDto,
}

#[derive(Debug, Deserialize)]
struct ExtendTimeoutResponse {
    #[serde(default)]
    session: Option<SessionDto>,
}

#[derive(Debug, Deserialize)]
struct VercelPaginationDto {
    #[serde(default)]
    next: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct InteractiveResponse {
    url: String,
    token: String,
}

#[derive(Debug, Deserialize)]
struct TeamResponse {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    billing: Option<BillingDto>,
}

#[derive(Debug, Deserialize)]
struct UserEnvelopeResponse {
    #[serde(default)]
    user: Option<UserDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserDto {
    #[serde(default)]
    default_team_id: Option<String>,
    #[serde(default)]
    billing: Option<BillingDto>,
}

#[derive(Debug, Deserialize)]
struct BillingDto {
    #[serde(default)]
    plan: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    #[serde(default)]
    error: Option<ApiErrorDetail>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorDetail {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSandboxBody {
    project_id: String,
    name: String,
    region: String,
    architecture: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<SandboxSourceBody>,
    resources: VercelResourcesBody,
    timeout: u64,
    persistent: bool,
    snapshot_expiration: u64,
    /// ALWAYS serialized as `null` (R6: `deleteEvicted: true` is not cross-sandbox ref-safe).
    keep_last_snapshots: Option<serde_json::Value>,
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxSourceBody {
    #[serde(rename = "type")]
    source_type: &'static str,
    snapshot_id: String,
}

#[derive(Debug, Serialize)]
struct VercelResourcesBody {
    vcpus: u32,
    memory: u64,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchSandboxBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<VercelResourcesBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persistent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_expiration: Option<u64>,
    /// When `include_keep_last_null` is set via `Some(None)`, serializes `"keepLastSnapshots": null`.
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_last_snapshots: Option<Option<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_snapshot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tags: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RunCmdBody<'a> {
    command: &'a str,
    args: &'a [&'a str],
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    sudo: bool,
    wait: bool,
    logs: bool,
}

#[derive(Debug, Serialize)]
struct CreateSnapshotBody {
    expiration: u64,
}

#[derive(Debug, Serialize)]
struct ExtendTimeoutBody {
    duration: u64,
}

// ---------------------------------------------------------------------------
// Per-Sandbox cached session & taint state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CachedSessionState {
    session_id: String,
    role: String,
    started_at_ms: u64,
    timeout_ms: u64,
    desired_idle_ms: u64,
    persistent: Option<bool>,
    tainted_session_id: Option<String>,
    worker_opened: bool,
    docker_mode: DockerMode,
    arch: TargetArch,
}

#[derive(Debug, Clone)]
struct ParsedBaseSpec {
    image: String,
    docker_mode: DockerMode,
    packages: Vec<String>,
    mise_files: Vec<(String, Vec<u8>)>,
    setup: Option<String>,
    is_custom_image: bool,
}

// ---------------------------------------------------------------------------
// Guarded WebSocket DuplexStream wrapper (`#229` + 25 s WS Ping keepalive)
// ---------------------------------------------------------------------------

struct VercelWorkerStream {
    io: tokio::io::DuplexStream,
    close_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for VercelWorkerStream {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
    }
}

impl AsyncRead for VercelWorkerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for VercelWorkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Inner shared state so `VercelProvider` and `VercelSecretSessionTainter` share state
// ---------------------------------------------------------------------------

struct VercelProviderInner {
    config: VercelProviderConfig,
    http: Client,
    limits: VercelRuntimeLimits,
    inferred_team: Mutex<Option<String>>,
    plan_cache: Mutex<Option<CachedPlanInfo>>,
    sessions: Mutex<HashMap<String, CachedSessionState>>,
    sandbox_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    min_active_timeout_secs: AtomicU64,
}

/// Hosted Firecracker microVM **Provider** for Vercel Sandbox (`ADR-0026`).
pub struct VercelProvider {
    inner: Arc<VercelProviderInner>,
}

struct VercelSecretSessionTainter {
    inner: Arc<VercelProviderInner>,
}

impl VercelProvider {
    pub fn new(config: VercelProviderConfig) -> Result<Self, ProviderError> {
        ensure_rustls_crypto_provider();
        if let Some(idle) = config.idle_minutes {
            validate_vercel_idle_minutes(idle, &config.rig_name)
                .map_err(ProviderError::InvalidResource)?;
        }
        validate_vercel_snapshot_expiration_days(config.snapshot_expiration_days)
            .map_err(ProviderError::InvalidResource)?;
        let limits = VercelRuntimeLimits::from_env()?;
        let http = http_client_builder()
            .connect_timeout(limits.http)
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed constructing Vercel HTTP client: {err}"))
            })?;
        let inferred = config
            .team
            .clone()
            .or_else(|| infer_team_from_jwt(config.token.expose()));
        Ok(Self {
            inner: Arc::new(VercelProviderInner {
                config,
                http,
                limits,
                inferred_team: Mutex::new(inferred),
                plan_cache: Mutex::new(None),
                sessions: Mutex::new(HashMap::new()),
                sandbox_locks: Mutex::new(HashMap::new()),
                min_active_timeout_secs: AtomicU64::new(0),
            }),
        })
    }
}

impl VercelProviderInner {
    fn redact(&self, text: &str) -> String {
        redact_secrets_with_base64(text, &[self.config.token.expose()])
    }

    fn redact_with_extra(&self, text: &str, extra: &[&str]) -> String {
        let mut secrets = Vec::with_capacity(1 + extra.len());
        secrets.push(self.config.token.expose());
        for s in extra {
            if !s.is_empty() {
                secrets.push(*s);
            }
        }
        redact_secrets_with_base64(text, &secrets)
    }

    fn sandbox_lock(&self, sandbox_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.sandbox_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(sandbox_name.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn remove_sandbox_lock(&self, sandbox_name: &str) {
        self.sandbox_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sandbox_name);
    }

    fn record_active_timeout_ms(&self, timeout_ms: u64) {
        let secs = (timeout_ms / 1_000).max(60);
        let mut cur = self.min_active_timeout_secs.load(Ordering::Relaxed);
        loop {
            let next = if cur == 0 { secs } else { cur.min(secs) };
            if next == cur {
                break;
            }
            match self.min_active_timeout_secs.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    async fn ensure_plan(&self) -> VercelPlan {
        if let Some(info) = self
            .plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return info.plan;
        }
        self.discover_plan().await.plan
    }

    fn effective_idle_minutes(&self) -> u64 {
        self.config
            .idle_minutes
            .unwrap_or(DEFAULT_VERCEL_IDLE_MINUTES)
    }

    fn effective_idle_ms(&self) -> u64 {
        let desired = self.effective_idle_minutes().saturating_mul(60_000);
        let plan_cap = self.effective_plan().max_session_ms();
        desired.min(plan_cap)
    }

    fn snapshot_expiration_ms(&self) -> u64 {
        self.config
            .snapshot_expiration_days
            .saturating_mul(86_400_000)
    }

    fn effective_team(&self) -> Option<String> {
        self.inferred_team
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn effective_plan(&self) -> VercelPlan {
        self.plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|p| p.plan)
            .unwrap_or(VercelPlan::Unknown)
    }

    fn team_query_param(&self) -> Option<(&'static str, String)> {
        let team = self.effective_team()?;
        if team.starts_with("team_") {
            Some(("teamId", team))
        } else {
            Some(("slug", team))
        }
    }

    fn project_id_query(&self) -> Vec<(&'static str, String)> {
        let mut q = vec![("projectId", self.config.project.clone())];
        if let Some(t) = self.team_query_param() {
            q.push(t);
        }
        q
    }

    fn project_list_query(&self) -> Vec<(&'static str, String)> {
        let mut q = vec![("project", self.config.project.clone())];
        if let Some(t) = self.team_query_param() {
            q.push(t);
        }
        q
    }

    fn api_url(&self, path: &str, query: &[(&str, String)]) -> String {
        let mut url = format!("{}{path}", self.config.api_url.trim_end_matches('/'));
        if !query.is_empty() {
            url.push('?');
            for (idx, (k, v)) in query.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&percent_encode(k));
                url.push('=');
                url.push_str(&percent_encode(v));
            }
        }
        url
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.config.token.expose())
    }

    fn parse_api_error(&self, body: &[u8]) -> (Option<String>, String) {
        if let Ok(env) = serde_json::from_slice::<ApiErrorEnvelope>(body)
            && let Some(err) = env.error
        {
            let code = err.code.filter(|c| !c.is_empty());
            let msg = err
                .message
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
            let safe = truncate_utf8_bytes(&self.redact(&msg), MAX_ERROR_BODY_CHARS).to_string();
            return (code, safe);
        }
        let raw = String::from_utf8_lossy(body);
        let safe = truncate_utf8_bytes(&self.redact(raw.trim()), MAX_ERROR_BODY_CHARS).to_string();
        (None, safe)
    }

    fn map_http_error(
        &self,
        op: &str,
        status: StatusCode,
        body: &[u8],
        not_found_target: Option<(&'static str, &str)>,
    ) -> ProviderError {
        let (code, msg) = self.parse_api_error(body);
        let code_str = code.as_deref().unwrap_or("");

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return ProviderError::DaemonUnreachable(format!(
                "Vercel Sandbox authentication failed on {op} (HTTP {}): {msg}; check `{}` \
                 (`OFFRIG_VERCEL_TOKEN`, `VERCEL_TOKEN`, `VERCEL_OIDC_TOKEN`, or `[rigs.{}].token`)",
                status.as_u16(),
                self.config.token_descriptor,
                self.config.rig_name,
            ));
        }

        if status == StatusCode::GONE || code_str == "snapshot_not_found" {
            let target = not_found_target.map(|(_, id)| id).unwrap_or("snapshot");
            return ProviderError::SnapshotNotFound(format!(
                "{target} (Vercel snapshot expired or deleted; run `offrig sandbox reset` to recreate): {msg}"
            ));
        }

        if status == StatusCode::NOT_FOUND
            && let Some((kind, id)) = not_found_target
        {
            return match kind {
                "sandbox" => ProviderError::SandboxNotFound(id.to_string()),
                "snapshot" => ProviderError::SnapshotNotFound(id.to_string()),
                _ => ProviderError::Other(format!(
                    "Vercel Sandbox {op} returned HTTP 404 for `{id}`: {msg}"
                )),
            };
        }

        if code_str == "sandbox_timeout_invalid" {
            return ProviderError::Other(format!(
                "Vercel Sandbox session timeout limit reached on {op} \
                 (Hobby: 45 min, Pro/Enterprise: 24 h; adjust `[rigs.{}].idle_minutes` or upgrade plan): {msg}",
                self.config.rig_name
            ));
        }

        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::PAYMENT_REQUIRED {
            return ProviderError::Transport(format!(
                "Vercel Sandbox rate/plan limit on {op} (HTTP {}): {msg}",
                status.as_u16()
            ));
        }

        if status == StatusCode::BAD_REQUEST
            && (msg.contains("resources.vcpus") || msg.contains("resources.memory"))
        {
            return ProviderError::InvalidResource(format!(
                "Vercel Sandbox rejected resources on {op} (HTTP 400): {msg}"
            ));
        }

        ProviderError::Other(format!(
            "Vercel Sandbox {op} failed (HTTP {}{}): {msg}",
            status.as_u16(),
            if code_str.is_empty() {
                String::new()
            } else {
                format!(" {code_str}")
            }
        ))
    }

    async fn send_json<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
        budget: TimeoutBudget,
        op: &str,
    ) -> Result<(StatusCode, Bytes), ProviderError> {
        let url = self.api_url(path, query);
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", self.auth_header())
            .timeout(budget.duration);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(self.redact(&format!("Vercel {op} failed: {err}")))
            }
        })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(
                    self.redact(&format!("failed reading Vercel {op} response: {err}")),
                )
            }
        })?;
        Ok((status, bytes))
    }

    async fn get_sandbox(
        &self,
        name: &str,
        resume: bool,
    ) -> Result<GetSandboxResponse, ProviderError> {
        let path = format!("/v2/sandboxes/{}", percent_encode(name));
        let mut query = self.project_id_query();
        if resume {
            query.push(("resume", "true".to_string()));
        }
        let (status, bytes) = self
            .send_json::<()>(
                Method::GET,
                &path,
                &query,
                None,
                self.limits.http_budget(),
                "GET /v2/sandboxes/{name}",
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                "GET /v2/sandboxes/{name}",
                status,
                &bytes,
                Some(("sandbox", name)),
            ));
        }
        parse_sandbox_envelope(&bytes, name)
    }

    async fn get_sandbox_optional(
        &self,
        name: &str,
    ) -> Result<Option<GetSandboxResponse>, ProviderError> {
        let path = format!("/v2/sandboxes/{}", percent_encode(name));
        let query = self.project_id_query();
        let (status, bytes) = self
            .send_json::<()>(
                Method::GET,
                &path,
                &query,
                None,
                self.limits.http_budget(),
                "GET /v2/sandboxes/{name}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                "GET /v2/sandboxes/{name}",
                status,
                &bytes,
                Some(("sandbox", name)),
            ));
        }
        let parsed = parse_sandbox_envelope(&bytes, name)?;
        Ok(Some(parsed))
    }

    async fn patch_sandbox(
        &self,
        name: &str,
        body: &PatchSandboxBody,
    ) -> Result<NamedSandboxDto, ProviderError> {
        let path = format!("/v2/sandboxes/{}", percent_encode(name));
        let query = self.project_id_query();
        let (status, bytes) = self
            .send_json(
                Method::PATCH,
                &path,
                &query,
                Some(body),
                self.limits.http_budget(),
                "PATCH /v2/sandboxes/{name}",
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                "PATCH /v2/sandboxes/{name}",
                status,
                &bytes,
                Some(("sandbox", name)),
            ));
        }
        let resp = parse_sandbox_envelope(&bytes, name)?;
        Ok(resp.sandbox)
    }

    async fn delete_sandbox_api(
        &self,
        name: &str,
        delete_orphan_snapshots: bool,
    ) -> Result<(), ProviderError> {
        let path = format!("/v2/sandboxes/{}", percent_encode(name));
        let mut query = self.project_id_query();
        query.push((
            "deleteOrphanSnapshots",
            if delete_orphan_snapshots {
                "true".to_string()
            } else {
                "false".to_string()
            },
        ));
        let (status, bytes) = self
            .send_json::<()>(
                Method::DELETE,
                &path,
                &query,
                None,
                self.limits.http_budget(),
                "DELETE /v2/sandboxes/{name}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                "DELETE /v2/sandboxes/{name}",
                status,
                &bytes,
                Some(("sandbox", name)),
            ));
        }
        Ok(())
    }

    async fn best_effort_cleanup_sandbox(&self, name: &str) {
        let _ = tokio::time::timeout(
            POST_CREATE_CLEANUP_TIMEOUT,
            self.delete_sandbox_api(name, false),
        )
        .await;
    }

    async fn create_sandbox_api(
        &self,
        body: &CreateSandboxBody,
    ) -> Result<CreateSandboxResponse, ProviderError> {
        let query: Vec<(&str, String)> = self.team_query_param().into_iter().collect();
        let (status, bytes) = self
            .send_json(
                Method::POST,
                "/v4/sandboxes",
                &query,
                Some(body),
                self.limits.sandbox_budget(),
                "POST /v4/sandboxes",
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error("POST /v4/sandboxes", status, &bytes, None));
        }
        serde_json::from_slice(&bytes).map_err(|err| {
            ProviderError::Transport(format!("invalid Vercel /v4/sandboxes JSON: {err}"))
        })
    }

    async fn stop_session_api(&self, session_id: &str) -> Result<(), ProviderError> {
        let path = format!("/v2/sandboxes/sessions/{}/stop", percent_encode(session_id));
        let query = self.project_id_query();
        let empty = serde_json::json!({});
        let (status, bytes) = self
            .send_json(
                Method::POST,
                &path,
                &query,
                Some(&empty),
                self.limits.http_budget(),
                "POST /v2/sandboxes/sessions/{sid}/stop",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                "POST /v2/sandboxes/sessions/{sid}/stop",
                status,
                &bytes,
                None,
            ));
        }
        Ok(())
    }

    async fn create_session_snapshot_api(
        &self,
        session_id: &str,
    ) -> Result<SnapshotDto, ProviderError> {
        let path = format!(
            "/v3/sandboxes/sessions/{}/snapshot",
            percent_encode(session_id)
        );
        let query = self.project_id_query();
        let body = CreateSnapshotBody {
            expiration: self.snapshot_expiration_ms(),
        };
        let (status, bytes) = self
            .send_json(
                Method::POST,
                &path,
                &query,
                Some(&body),
                self.limits.snapshot_budget(),
                "POST /v3/sandboxes/sessions/{sid}/snapshot",
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                "POST /v3/sandboxes/sessions/{sid}/snapshot",
                status,
                &bytes,
                None,
            ));
        }
        let resp: CreateSnapshotResponse = serde_json::from_slice(&bytes).map_err(|err| {
            ProviderError::Transport(format!("invalid Vercel snapshot creation JSON: {err}"))
        })?;
        Ok(resp.snapshot)
    }

    async fn get_snapshot_api(&self, snap_id: &str) -> Result<Option<SnapshotDto>, ProviderError> {
        let path = format!("/v2/sandboxes/snapshots/{}", percent_encode(snap_id));
        let query = self.project_id_query();
        let (status, bytes) = self
            .send_json::<()>(
                Method::GET,
                &path,
                &query,
                None,
                self.limits.http_budget(),
                "GET /v2/sandboxes/snapshots/{id}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                "GET /v2/sandboxes/snapshots/{id}",
                status,
                &bytes,
                Some(("snapshot", snap_id)),
            ));
        }
        if let Ok(env) = serde_json::from_slice::<GetSnapshotResponse>(&bytes) {
            return Ok(Some(env.snapshot));
        }
        let direct: SnapshotDto = serde_json::from_slice(&bytes).map_err(|err| {
            ProviderError::Transport(format!(
                "invalid Vercel snapshot JSON for `{snap_id}`: {err}"
            ))
        })?;
        Ok(Some(direct))
    }

    async fn delete_snapshot_api(&self, snap_id: &str) -> Result<(), ProviderError> {
        let path = format!("/v2/sandboxes/snapshots/{}", percent_encode(snap_id));
        let query = self.project_id_query();
        let (status, bytes) = self
            .send_json::<()>(
                Method::DELETE,
                &path,
                &query,
                None,
                self.limits.http_budget(),
                "DELETE /v2/sandboxes/snapshots/{id}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            return Ok(());
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                "DELETE /v2/sandboxes/snapshots/{id}",
                status,
                &bytes,
                Some(("snapshot", snap_id)),
            ));
        }
        Ok(())
    }

    async fn list_managed_sandboxes_all(&self) -> Result<Vec<NamedSandboxDto>, ProviderError> {
        let mut all = Vec::new();
        let mut until: Option<String> = None;
        for _ in 0..self.limits.max_pages {
            let mut query = self.project_list_query();
            query.push(("tags", format!("{TAG_MANAGED}:true")));
            query.push(("limit", "50".to_string()));
            if let Some(ref cursor) = until {
                query.push(("until", cursor.clone()));
            }
            let (status, bytes) = self
                .send_json::<()>(
                    Method::GET,
                    "/v2/sandboxes",
                    &query,
                    None,
                    self.limits.http_budget(),
                    "GET /v2/sandboxes",
                )
                .await?;
            if !status.is_success() {
                return Err(self.map_http_error("GET /v2/sandboxes", status, &bytes, None));
            }
            let page: ListSandboxesResponse = serde_json::from_slice(&bytes).map_err(|err| {
                ProviderError::Transport(format!("invalid Vercel list sandboxes JSON: {err}"))
            })?;
            all.extend(page.sandboxes);
            let next = page
                .pagination
                .and_then(|p| p.next)
                .and_then(json_cursor_to_string);
            match next {
                Some(c) if !c.is_empty() && until.as_deref() != Some(c.as_str()) => {
                    until = Some(c);
                }
                _ => return Ok(all),
            }
        }
        Err(ProviderError::Other(format!(
            "Vercel sandbox listing exceeded pagination limit ({} pages); raise it via {ENV_VERCEL_MAX_PAGES}",
            self.limits.max_pages
        )))
    }

    async fn list_active_snapshots_map(
        &self,
    ) -> Result<HashMap<String, SnapshotDto>, ProviderError> {
        let mut active = HashMap::new();
        let mut until: Option<String> = None;
        for _ in 0..self.limits.max_pages {
            let mut query = self.project_list_query();
            query.push(("limit", "50".to_string()));
            if let Some(ref cursor) = until {
                query.push(("until", cursor.clone()));
            }
            let (status, bytes) = self
                .send_json::<()>(
                    Method::GET,
                    "/v2/sandboxes/snapshots",
                    &query,
                    None,
                    self.limits.http_budget(),
                    "GET /v2/sandboxes/snapshots",
                )
                .await?;
            if !status.is_success() {
                return Err(self.map_http_error(
                    "GET /v2/sandboxes/snapshots",
                    status,
                    &bytes,
                    None,
                ));
            }
            let page: ListSnapshotsResponse = serde_json::from_slice(&bytes).map_err(|err| {
                ProviderError::Transport(format!("invalid Vercel list snapshots JSON: {err}"))
            })?;
            for snap in page.snapshots {
                if snap.status.eq_ignore_ascii_case("created") {
                    active.insert(snap.id.clone(), snap);
                }
            }
            let next = page
                .pagination
                .and_then(|p| p.next)
                .and_then(json_cursor_to_string);
            match next {
                Some(c) if !c.is_empty() && until.as_deref() != Some(c.as_str()) => {
                    until = Some(c);
                }
                _ => return Ok(active),
            }
        }
        Err(ProviderError::Other(format!(
            "Vercel snapshot listing exceeded pagination limit ({} pages); raise it via {ENV_VERCEL_MAX_PAGES}",
            self.limits.max_pages
        )))
    }

    /// Best-effort orphan check & explicit snapshot deletion so Hobby's 15 GB active snapshot
    /// cap is reclaimed immediately rather than relying on asynchronous orphan GC (G3).
    async fn delete_snapshot_if_unreferenced(
        &self,
        snap_id: &str,
        ignore_sandbox_names: &HashSet<&str>,
    ) {
        let Ok(sandboxes) = self.list_managed_sandboxes_all().await else {
            return;
        };
        let still_referenced = sandboxes.iter().any(|sb| {
            !ignore_sandbox_names.contains(sb.name.as_str())
                && effective_sandbox_snapshot_id(sb) == Some(snap_id)
        });
        if !still_referenced {
            let _ = self.delete_snapshot_api(snap_id).await;
        }
    }

    fn cache_session_from_dto(&self, sb: &NamedSandboxDto, session: Option<&SessionDto>) {
        self.cache_session_from_dto_with_idle(sb, session, None);
    }

    fn cache_session_from_dto_with_idle(
        &self,
        sb: &NamedSandboxDto,
        session: Option<&SessionDto>,
        explicit_desired_idle_ms: Option<u64>,
    ) {
        let Some(sid) = session
            .map(|s| s.id.as_str())
            .or(sb.current_session_id.as_deref())
        else {
            return;
        };
        let role = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .cloned()
            .unwrap_or_else(|| ROLE_SBX_SANDBOX.to_string());
        let meta = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_META))
            .map(|v| parse_kv_tag(v))
            .unwrap_or_default();
        let docker_mode = match meta.get("d").map(String::as_str) {
            Some("dind") => DockerMode::Dind,
            _ => DockerMode::Off,
        };
        let arch = session
            .and_then(|s| s.architecture.as_deref())
            .or(sb.architecture.as_deref())
            .or_else(|| meta.get("ar").map(String::as_str))
            .and_then(parse_arch_token)
            .unwrap_or_else(|| self.config.arch.unwrap_or(TargetArch::X86_64));
        let started_at_ms = session
            .and_then(|s| {
                s.started_at
                    .as_ref()
                    .or(s.created_at.as_ref())
                    .and_then(json_timestamp_ms)
            })
            .unwrap_or_else(now_epoch_ms);
        let timeout_ms = session
            .and_then(|s| s.timeout)
            .or(sb.timeout)
            .unwrap_or_else(|| self.effective_idle_ms());

        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let prev_same = map.get(&sb.name).filter(|prev| prev.session_id == sid);
        let existing_tainted = prev_same.and_then(|prev| prev.tainted_session_id.clone());
        let existing_worker_opened = prev_same.is_some_and(|prev| prev.worker_opened);
        let desired_idle_ms = explicit_desired_idle_ms
            .or_else(|| prev_same.map(|prev| prev.desired_idle_ms))
            .or(sb.timeout)
            .unwrap_or_else(|| self.effective_idle_ms());
        map.insert(
            sb.name.clone(),
            CachedSessionState {
                session_id: sid.to_string(),
                role,
                started_at_ms,
                timeout_ms,
                desired_idle_ms,
                persistent: sb.persistent,
                tainted_session_id: existing_tainted,
                worker_opened: existing_worker_opened,
                docker_mode,
                arch,
            },
        );
        drop(map);
        self.record_active_timeout_ms(desired_idle_ms);
    }

    fn mark_worker_opened(&self, sandbox_name: &str, session_id: &str) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(sandbox_name)
            && entry.session_id == session_id
        {
            entry.worker_opened = true;
        }
    }

    fn clear_cached_session(&self, name: &str) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(name);
    }

    /// Execute a command inside a running Vercel Session via `POST /v2/sandboxes/sessions/{sid}/cmd`
    /// with `wait: true, logs: true` and CBOR-seq / NDJSON / JSON decoding (E1b).
    async fn run_cmd(
        &self,
        session_id: &str,
        command: &str,
        args: &[&str],
        cwd: Option<&str>,
        sudo: bool,
        budget: TimeoutBudget,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), ProviderError> {
        let path = format!("/v2/sandboxes/sessions/{}/cmd", percent_encode(session_id));
        let query = self.project_id_query();
        let url = self.api_url(&path, &query);
        let body = RunCmdBody {
            command,
            args,
            cwd,
            sudo,
            wait: true,
            logs: true,
        };
        let resp = self
            .http
            .post(&url)
            .header("Authorization", self.auth_header())
            .header("Accept", CBOR_SEQ_ACCEPT)
            .json(&body)
            .timeout(budget.duration)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    budget.to_error()
                } else {
                    ProviderError::Transport(self.redact(&format!(
                        "Vercel POST /cmd failed on session `{session_id}`: {err}"
                    )))
                }
            })?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = resp.bytes().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(self.redact(&format!(
                    "failed reading Vercel POST /cmd response on `{session_id}`: {err}"
                )))
            }
        })?;
        if !status.is_success() {
            return Err(self.map_http_error(
                "POST /v2/sandboxes/sessions/{sid}/cmd",
                status,
                &bytes,
                None,
            ));
        }
        if content_type.contains("cbor-seq") {
            decode_cbor_cmd_stream(&bytes).map_err(|msg| {
                ProviderError::Transport(self.redact(&format!(
                    "failed decoding Vercel CBOR-seq command stream on `{session_id}`: {msg}"
                )))
            })
        } else {
            decode_json_or_ndjson_cmd_response(&bytes).map_err(|msg| {
                ProviderError::Transport(self.redact(&format!(
                    "failed decoding Vercel JSON/NDJSON command response on `{session_id}`: {msg}"
                )))
            })
        }
    }

    /// Upload one or more files into a running Vercel Session via `POST /fs/write`
    /// (`Content-Type: application/gzip`, `x-cwd: <cwd>`, E1b: 4.3× faster than `/stdin`).
    async fn upload_files_fs_write(
        &self,
        session_id: &str,
        cwd: &str,
        files: &[(&str, &[u8], u32)],
        budget: TimeoutBudget,
    ) -> Result<(), ProviderError> {
        let mut tar_buf = Vec::new();
        {
            let mut tar_builder = tar::Builder::new(&mut tar_buf);
            for &(rel_path, content, mode) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(mode);
                header.set_uid(1000);
                header.set_gid(1000);
                header.set_cksum();
                tar_builder
                    .append_data(&mut header, rel_path, content)
                    .map_err(|err| {
                        ProviderError::WorkerSidecar(format!(
                            "failed packing tar entry `{rel_path}` for Vercel /fs/write: {err}"
                        ))
                    })?;
            }
            tar_builder.finish().map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed finalizing tar archive for Vercel /fs/write: {err}"
                ))
            })?;
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf).map_err(|err| {
            ProviderError::WorkerSidecar(format!("failed gzipping Vercel /fs/write payload: {err}"))
        })?;
        let gzipped = gz.finish().map_err(|err| {
            ProviderError::WorkerSidecar(format!(
                "failed finishing gzipped Vercel /fs/write payload: {err}"
            ))
        })?;

        let path = format!(
            "/v2/sandboxes/sessions/{}/fs/write",
            percent_encode(session_id)
        );
        let query = self.project_id_query();
        let url = self.api_url(&path, &query);
        let resp = self
            .http
            .post(&url)
            .header("Authorization", self.auth_header())
            .header(reqwest::header::CONTENT_TYPE, "application/gzip")
            .header("x-cwd", cwd)
            .body(gzipped)
            .timeout(budget.duration)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    budget.to_error()
                } else {
                    ProviderError::Transport(self.redact(&format!(
                        "Vercel POST /fs/write failed on session `{session_id}`: {err}"
                    )))
                }
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            return Err(self.map_http_error(
                "POST /v2/sandboxes/sessions/{sid}/fs/write",
                status,
                &bytes,
                None,
            ));
        }
        Ok(())
    }

    /// Best-effort discover team plan via `GET /v2/teams/{team}` or `GET /v2/user` (`E2`).
    async fn discover_plan(&self) -> CachedPlanInfo {
        let mut team_id = self.effective_team();
        if team_id.is_none()
            && let Ok((status, bytes)) = self
                .send_json::<()>(
                    Method::GET,
                    "/v2/user",
                    &[],
                    None,
                    self.limits.http_budget(),
                    "GET /v2/user",
                )
                .await
            && status.is_success()
            && let Ok(env) = serde_json::from_slice::<UserEnvelopeResponse>(&bytes)
            && let Some(user) = env.user
        {
            if let Some(default_team) = user.default_team_id.filter(|t| !t.is_empty()) {
                *self.inferred_team.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(default_team.clone());
                team_id = Some(default_team);
            } else if let Some(plan_str) = user.billing.and_then(|b| b.plan) {
                let info = CachedPlanInfo {
                    plan: VercelPlan::from_billing_plan(&plan_str),
                    team_slug: None,
                };
                *self.plan_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
                return info;
            }
        }

        if let Some(team) = team_id {
            let path = format!("/v2/teams/{}", percent_encode(&team));
            if let Ok((status, bytes)) = self
                .send_json::<()>(
                    Method::GET,
                    &path,
                    &[],
                    None,
                    self.limits.http_budget(),
                    "GET /v2/teams/{team}",
                )
                .await
                && status.is_success()
                && let Ok(team_resp) = serde_json::from_slice::<TeamResponse>(&bytes)
            {
                let plan = team_resp
                    .billing
                    .and_then(|b| b.plan)
                    .map(|p| VercelPlan::from_billing_plan(&p))
                    .unwrap_or(VercelPlan::Unknown);
                let info = CachedPlanInfo {
                    plan,
                    team_slug: team_resp.slug,
                };
                *self.plan_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
                return info;
            }
        }

        let fallback = CachedPlanInfo {
            plan: VercelPlan::Unknown,
            team_slug: None,
        };
        let mut cache = self.plan_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.get_or_insert(fallback).clone()
    }

    fn locate_sidecar(&self, arch: TargetArch) -> Result<WorkerSidecar, ProviderError> {
        match &self.config.worker_bin {
            Some(explicit) => {
                WorkerSidecarLocator.locate_with(arch, Some(explicit.clone()), None, None, None)
            }
            None => WorkerSidecarLocator.locate(arch),
        }
    }

    async fn taint_session_impl(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let lock = self.sandbox_lock(&id.0);
        let _guard = lock.lock().await;

        let cached = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id.0)
            .cloned();

        if let Some(ref c) = cached
            && (c.tainted_session_id.as_deref() == Some(c.session_id.as_str())
                || c.role == ROLE_SBX_ISOLATED
                || c.role == ROLE_SBX_BUILDER)
        {
            return Ok(());
        }

        let got = self.get_sandbox(&id.0, false).await?;
        let sb = &got.sandbox;
        if !sb.status.eq_ignore_ascii_case("running") {
            return Err(ProviderError::Transport(format!(
                "cannot taint Vercel Sandbox `{}` before staging secrets: expected status `running`, got `{}`",
                id.0, sb.status
            )));
        }

        let role = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .map(String::as_str)
            .unwrap_or(ROLE_SBX_SANDBOX);
        let current_sid = got
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| sb.current_session_id.clone());

        if role == ROLE_SBX_ISOLATED || role == ROLE_SBX_BUILDER {
            self.cache_session_from_dto(sb, got.session.as_ref());
            return Ok(());
        }

        if sb.persistent == Some(false) {
            if let Some(sid) = current_sid {
                self.cache_session_from_dto(sb, got.session.as_ref());
                let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = map.get_mut(&id.0) {
                    entry.tainted_session_id = Some(sid);
                    entry.persistent = Some(false);
                }
            }
            return Ok(());
        }

        // Fail-closed: PATCH { persistent: false, keepLastSnapshots: null } MUST succeed
        // whenever `sb.persistent != Some(false)` (including `None`) before any secret is staged.
        let patch = PatchSandboxBody {
            persistent: Some(false),
            keep_last_snapshots: Some(None),
            ..Default::default()
        };
        let updated = self.patch_sandbox(&id.0, &patch).await?;
        self.cache_session_from_dto(&updated, got.session.as_ref());
        if let Some(sid) = current_sid {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get_mut(&id.0) {
                entry.tainted_session_id = Some(sid);
                entry.persistent = Some(false);
            }
        }
        Ok(())
    }

    /// Stop a live Vercel session WITHOUT taking a snapshot (`persistent: false` + `POST /stop`),
    /// preserving the prior clean snapshot when a pre-save `SecretScan` aborts or detects a leak.
    async fn discard_stop_session_impl(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let lock = self.sandbox_lock(&id.0);
        let _guard = lock.lock().await;

        let got = self.get_sandbox(&id.0, false).await?;
        let sb = &got.sandbox;
        if sb.status.eq_ignore_ascii_case("stopped") {
            self.clear_cached_session(&id.0);
            return Ok(());
        }

        if sb.persistent != Some(false) {
            self.patch_sandbox(
                &id.0,
                &PatchSandboxBody {
                    persistent: Some(false),
                    keep_last_snapshots: Some(None),
                    ..Default::default()
                },
            )
            .await?;
        }

        if let Some(sid) = got
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| sb.current_session_id.clone())
        {
            self.stop_session_api(&sid).await?;
        }
        self.clear_cached_session(&id.0);
        Ok(())
    }

    async fn start_sandbox_locked(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let got = self.get_sandbox(&id.0, false).await?;
        let sb = &got.sandbox;
        if sb.status.eq_ignore_ascii_case("running") {
            self.cache_session_from_dto(sb, got.session.as_ref());
            return Ok(());
        }

        let is_wt = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .is_some_and(|r| r == ROLE_SBX_SANDBOX);

        // CRITICAL G2 RECOVERY: If a persistent Worktree Sandbox stopped while tainted
        // (`persistent == Some(false)`), `GET ?resume=true` hangs server-side >84 s on Vercel.
        // Verify effective snapshot (`currentSnapshotId.or(sourceSnapshotId)`) is alive (else
        // fail loud with `offrig sandbox reset`), then `DELETE ?deleteOrphanSnapshots=false` and
        // recreate with the exact same `name` (with bounded retry, reconciliation, and 1-vCPU
        // anchor preservation fallback).
        if is_wt && sb.persistent == Some(false) {
            let Some(snap_id) = effective_sandbox_snapshot_id(sb).map(str::to_string) else {
                return Err(ProviderError::SnapshotNotFound(format!(
                    "{} (no snapshot available after tainted stop; run `offrig sandbox reset`)",
                    id.0
                )));
            };
            let snap_alive = self
                .get_snapshot_api(&snap_id)
                .await?
                .is_some_and(|s| s.status.eq_ignore_ascii_case("created"));
            if !snap_alive {
                return Err(ProviderError::SnapshotNotFound(format!(
                    "{snap_id} (Vercel snapshot expired or deleted; run `offrig sandbox reset`)"
                )));
            }

            let (cpu_opt, mem_opt, arch_opt) = resolve_sandbox_compute(sb);
            let vcpus = cpu_opt.unwrap_or(DEFAULT_VERCEL_CPU);
            let memory = mem_opt.unwrap_or(u64::from(vcpus) * VERCEL_MEMORY_MIB_PER_VCPU);
            let region = sb
                .region
                .clone()
                .unwrap_or_else(|| self.config.region.clone());
            let architecture = arch_token(
                arch_opt.unwrap_or_else(|| self.config.arch.unwrap_or(TargetArch::X86_64)),
            )
            .to_string();
            let plan = self.ensure_plan().await;
            let timeout = sb
                .timeout
                .unwrap_or_else(|| self.effective_idle_ms())
                .min(plan.max_session_ms())
                .max(60_000);
            let snapshot_expiration = sb
                .snapshot_expiration
                .unwrap_or_else(|| self.snapshot_expiration_ms());
            let mut tags = sb.tags.clone().unwrap_or_default();
            tags.remove(TAG_WARN);

            self.delete_sandbox_api(&id.0, false).await?;
            self.clear_cached_session(&id.0);

            let recreate_body = CreateSandboxBody {
                project_id: self.config.project.clone(),
                name: id.0.clone(),
                region: region.clone(),
                architecture: architecture.clone(),
                image: None,
                source: Some(SandboxSourceBody {
                    source_type: "snapshot",
                    snapshot_id: snap_id.clone(),
                }),
                resources: VercelResourcesBody { vcpus, memory },
                timeout,
                persistent: true,
                snapshot_expiration,
                keep_last_snapshots: None,
                tags: tags.clone(),
            };

            let backoffs = [Duration::from_millis(200), Duration::from_millis(500)];
            let mut last_err: Option<ProviderError> = None;
            for attempt in 0..=backoffs.len() {
                match self.create_sandbox_api(&recreate_body).await {
                    Ok(recreated) => {
                        self.cache_session_from_dto_with_idle(
                            &recreated.sandbox,
                            recreated.session.as_ref(),
                            Some(timeout),
                        );
                        return Ok(());
                    }
                    Err(err) => {
                        // Reconcile in case a timed-out POST actually succeeded server-side.
                        if let Ok(Some(existing)) = self.get_sandbox_optional(&id.0).await {
                            if existing.sandbox.status.eq_ignore_ascii_case("running") {
                                self.cache_session_from_dto_with_idle(
                                    &existing.sandbox,
                                    existing.session.as_ref(),
                                    Some(timeout),
                                );
                                return Ok(());
                            }
                            if existing.sandbox.persistent == Some(true)
                                && let Ok(resumed) = self.get_sandbox(&id.0, true).await
                            {
                                self.cache_session_from_dto_with_idle(
                                    &resumed.sandbox,
                                    resumed.session.as_ref(),
                                    Some(timeout),
                                );
                                return Ok(());
                            }
                        }
                        last_err = Some(err);
                        if attempt < backoffs.len() {
                            tokio::time::sleep(backoffs[attempt]).await;
                        }
                    }
                }
            }

            let recreate_err = last_err.unwrap_or_else(|| {
                ProviderError::Transport(format!(
                    "failed recreating Vercel Sandbox `{}` during G2 recovery",
                    id.0
                ))
            });

            // Fallback: attempt a minimal 1-vCPU stopped anchor restore so `NamedSandbox` and
            // `snap_id` are never silently orphaned if capacity/resources rejected recreation.
            let anchor_restored = async {
                let anchor_body = CreateSandboxBody {
                    project_id: self.config.project.clone(),
                    name: id.0.clone(),
                    region,
                    architecture,
                    image: None,
                    source: Some(SandboxSourceBody {
                        source_type: "snapshot",
                        snapshot_id: snap_id.clone(),
                    }),
                    resources: VercelResourcesBody {
                        vcpus: 1,
                        memory: VERCEL_MEMORY_MIB_PER_VCPU,
                    },
                    timeout: 60_000,
                    persistent: false,
                    snapshot_expiration,
                    keep_last_snapshots: None,
                    tags: tags.clone(),
                };
                let created = self.create_sandbox_api(&anchor_body).await?;
                if let Some(sid) = created
                    .session
                    .as_ref()
                    .map(|s| s.id.as_str())
                    .or(created.sandbox.current_session_id.as_deref())
                {
                    self.stop_session_api(sid).await?;
                }
                // Keep `persistent: false` so the next `start_sandbox` retry uses G2 delete+recreate
                // rather than `GET ?resume=true` (which hangs on Vercel after a non-snapshotted stop).
                self.patch_sandbox(
                    &id.0,
                    &PatchSandboxBody {
                        persistent: Some(false),
                        snapshot_expiration: Some(snapshot_expiration),
                        keep_last_snapshots: Some(None),
                        current_snapshot_id: Some(snap_id.clone()),
                        resources: Some(VercelResourcesBody { vcpus, memory }),
                        tags: Some(tags),
                        ..Default::default()
                    },
                )
                .await?;
                Ok::<(), ProviderError>(())
            }
            .await
            .is_ok();

            if anchor_restored {
                return Err(ProviderError::Transport(format!(
                    "G2 recovery recreate failed for Vercel Sandbox `{}` ({recreate_err}); \
                     preserved Sandbox anchor in stopped state pointing to snapshot `{snap_id}` — retry to resume",
                    id.0
                )));
            }
            return Err(ProviderError::Transport(format!(
                "G2 recovery recreate failed for Vercel Sandbox `{}` ({recreate_err}); \
                 1-vCPU anchor fallback also failed — Layer-2 snapshot `{snap_id}` remains preserved on Vercel",
                id.0
            )));
        }

        // Standard fast resume path (~331 ms): GET /v2/sandboxes/{name}?projectId=...&resume=true.
        // Note: HTTP 410 `snapshot_not_found` fails loud via `map_http_error` (never silently wipes!).
        let resumed = self.get_sandbox(&id.0, true).await?;
        self.cache_session_from_dto(&resumed.sandbox, resumed.session.as_ref());
        Ok(())
    }

    async fn stop_sandbox_locked(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let got = self.get_sandbox(&id.0, false).await?;
        let sb = &got.sandbox;
        if sb.status.eq_ignore_ascii_case("stopped") {
            self.clear_cached_session(&id.0);
            return Ok(());
        }

        let Some(sid) = got
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| sb.current_session_id.clone())
        else {
            self.clear_cached_session(&id.0);
            return Ok(());
        };

        let is_wt = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .is_some_and(|r| r == ROLE_SBX_SANDBOX);

        if is_wt {
            let cached_requires_scan = self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id.0)
                .is_some_and(|c| {
                    c.tainted_session_id.as_deref() == Some(sid.as_str()) || c.worker_opened
                });
            let require_supervisor = sb.persistent != Some(true) || cached_requires_scan;

            // Option A clean stop: secret-scan -> quiesce -> explicit snapshot -> PATCH persistent:true.
            self.run_pre_snapshot_secret_scan(&id.0, &sid, require_supervisor)
                .await?;
            self.quiesce_supervisor(&sid).await;

            let prev_snap_id = effective_sandbox_snapshot_id(sb).map(str::to_string);
            let snap = self.create_session_snapshot_api(&sid).await?;

            let mut updated_tags = sb.tags.clone();
            if let Some(ref mut t) = updated_tags {
                t.remove(TAG_WARN);
            }
            self.patch_sandbox(
                &id.0,
                &PatchSandboxBody {
                    persistent: Some(true),
                    snapshot_expiration: Some(self.snapshot_expiration_ms()),
                    keep_last_snapshots: Some(None),
                    current_snapshot_id: Some(snap.id.clone()),
                    tags: updated_tags,
                    ..Default::default()
                },
            )
            .await?;
            self.clear_cached_session(&id.0);

            // R6 explicit orphan cleanup: reclaim superseded Worktree-only snapshot promptly.
            if let Some(old_snap) = prev_snap_id
                && old_snap != snap.id
            {
                let ignore = HashSet::new();
                self.delete_snapshot_if_unreferenced(&old_snap, &ignore)
                    .await;
            }
            return Ok(());
        }

        // Ephemeral (`Isolated` / `Builder`): stop session without snapshotting.
        self.stop_session_api(&sid).await?;
        self.clear_cached_session(&id.0);
        Ok(())
    }

    /// Run `offrigd secret-scan --socket /run/offrig/supervisor.sock --json` via `POST /cmd`
    /// (`sudo: true` so it can read `0600 root:root` `supervisor.token`, `#227`).
    ///
    /// Fails CLOSED if `offrigd` or `supervisor.sock` is missing on a tainted/active sandbox,
    /// or if exit `0` returns unparseable JSON or `clean != true`.
    async fn run_pre_snapshot_secret_scan(
        &self,
        sandbox_name: &str,
        session_id: &str,
        require_supervisor: bool,
    ) -> Result<(), ProviderError> {
        let timeout_secs = self.limits.secret_scan.as_secs().max(5);
        let script = render_pre_snapshot_secret_scan_script(timeout_secs, require_supervisor);
        let (code, stdout, stderr) = self
            .run_cmd(
                session_id,
                "sh",
                &["-c", &script],
                None,
                true,
                self.limits.secret_scan_budget(),
            )
            .await?;
        match code {
            0 => {
                #[derive(Deserialize)]
                struct ScanMatch {
                    path: String,
                    secret_name: String,
                }
                #[derive(Deserialize)]
                struct ScanJson {
                    clean: bool,
                    #[serde(default)]
                    matches: Vec<ScanMatch>,
                    #[serde(default)]
                    message: Option<String>,
                }
                match serde_json::from_slice::<ScanJson>(&stdout) {
                    Ok(parsed) if parsed.clean && parsed.matches.is_empty() => Ok(()),
                    Ok(parsed) if !parsed.matches.is_empty() => {
                        let items: Vec<String> = parsed
                            .matches
                            .iter()
                            .take(10)
                            .map(|m| format!("{} (secret: {})", m.path, m.secret_name))
                            .collect();
                        Err(ProviderError::Other(format!(
                            "pre-snapshot secret scan aborted stop/snapshot of Vercel Sandbox \
                             `{sandbox_name}`: {} leaked file(s): {}",
                            parsed.matches.len(),
                            items.join(", ")
                        )))
                    }
                    Ok(parsed) => {
                        let extra = parsed
                            .message
                            .as_deref()
                            .map(|m| format!(": {}", self.redact(m)))
                            .unwrap_or_default();
                        Err(ProviderError::Other(format!(
                            "pre-snapshot secret scan returned non-clean report on exit 0 for \
                             Vercel Sandbox `{sandbox_name}`{extra}"
                        )))
                    }
                    Err(err) => Err(ProviderError::Other(format!(
                        "pre-snapshot secret scan returned unparseable JSON on exit 0 for \
                         Vercel Sandbox `{sandbox_name}` (fail-closed): {err}"
                    ))),
                }
            }
            10 => {
                let detail = self.redact(&format_secret_scan_leak_detail(&stdout, &stderr));
                Err(ProviderError::Other(format!(
                    "pre-snapshot secret scan aborted stop/snapshot of Vercel Sandbox \
                     `{sandbox_name}` (exit 10): {}",
                    truncate_utf8_bytes(&detail, MAX_ERROR_BODY_CHARS)
                )))
            }
            11 => Err(self.limits.secret_scan_budget().to_error()),
            12 => {
                let detail = self.redact(String::from_utf8_lossy(&stderr).trim());
                Err(ProviderError::Other(format!(
                    "pre-snapshot secret scan failed closed on Vercel Sandbox `{sandbox_name}`: \
                     {} (refusing to snapshot without an active `offrigd` supervisor scan)",
                    truncate_utf8_bytes(&detail, MAX_ERROR_BODY_CHARS)
                )))
            }
            other => {
                let err_tail = self.redact(String::from_utf8_lossy(&stderr).trim());
                Err(ProviderError::Other(format!(
                    "pre-snapshot secret scan failed on Vercel Sandbox `{sandbox_name}` \
                     (exit {other}): {}",
                    truncate_utf8_bytes(&err_tail, MAX_ERROR_BODY_CHARS)
                )))
            }
        }
    }

    async fn quiesce_supervisor(&self, session_id: &str) {
        let script = format!(
            "if [ -S {SUPERVISOR_REMOTE_SOCKET} ] && [ -x {WORKER_REMOTE_PATH} ]; then \
               {WORKER_REMOTE_PATH} stop-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} \
                 --timeout-secs 10 || true; \
             fi; \
             rm -f {SUPERVISOR_STARTED_MARKER} 2>/dev/null || true"
        );
        let _ = self
            .run_cmd(
                session_id,
                "sh",
                &["-c", &script],
                None,
                true,
                self.limits.http_budget(),
            )
            .await;
    }

    async fn provision_worker_and_supervisor(
        &self,
        sandbox_name: &str,
        session_id: &str,
        sidecar: &WorkerSidecar,
        docker_mode: DockerMode,
    ) -> Result<(), ProviderError> {
        let nonce = next_hex_nonce(12);
        let upload_name = format!("offrigd.upload.{nonce}");
        let upload_tmp = format!("/tmp/{upload_name}");
        let staging_prefix = format!("/usr/local/lib/offrig/.offrigd.new.{nonce}");

        self.upload_files_fs_write(
            session_id,
            "/tmp",
            &[(&upload_name, &sidecar.bytes, 0o755)],
            self.limits.sandbox_budget(),
        )
        .await?;

        let dind_flag = if docker_mode == DockerMode::Dind {
            " --dind"
        } else {
            ""
        };
        let require_dind = if docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        let dind_timeout = self.limits.dind.as_secs();

        // Atomic flock-serialized installation with `trap` cleanup, `chown 0:0 && chmod 0755 && mv -f`,
        // `SUPERVISOR_IPC_VERSION` + fingerprint handshake, and `stop-supervisor --if-stale` (`#227`/`#230`).
        let env_preamble = vercel_env_bootstrap_script();
        let inner_script = format!(
            "set -eu\n\
             {env_preamble}\
             UPLOAD_TMP={upload_tmp_q}\n\
             STAGING=\"{staging_prefix}.$$\"\n\
             EXPECTED_FP={fp_q}\n\
             LOCK_FILE=\"/run/offrig/worker-provision.lock\"\n\
             LOCK_DIR=\"/run/offrig/worker-provision.lockdir\"\n\
             LOCKED_DIR=0\n\
             cleanup() {{\n\
               rm -f \"$UPLOAD_TMP\" \"$STAGING\" 2>/dev/null || true\n\
               if [ \"$LOCKED_DIR\" = \"1\" ]; then\n\
                 rmdir \"$LOCK_DIR\" 2>/dev/null || true\n\
               fi\n\
             }}\n\
             trap cleanup EXIT\n\
             if command -v flock >/dev/null 2>&1; then\n\
               exec 9>\"$LOCK_FILE\"\n\
               flock -x 9\n\
             else\n\
               i=0\n\
               while ! mkdir \"$LOCK_DIR\" 2>/dev/null; do\n\
                 i=$((i + 1))\n\
                 if [ \"$i\" -ge 300 ]; then\n\
                   echo \"timed out waiting for $LOCK_DIR\" >&2\n\
                   exit 1\n\
                 fi\n\
                 sleep 0.1\n\
               done\n\
               LOCKED_DIR=1\n\
             fi\n\
             UPGRADED=0\n\
             if [ ! -x {WORKER_REMOTE_PATH} ] || [ \"$({WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)\" != \"$EXPECTED_FP\" ]; then\n\
               cp \"$UPLOAD_TMP\" \"$STAGING\"\n\
               chown 0:0 \"$STAGING\"\n\
               chmod 0755 \"$STAGING\"\n\
               mv -f \"$STAGING\" {WORKER_REMOTE_PATH}\n\
               UPGRADED=1\n\
             fi\n\
             rm -f \"$UPLOAD_TMP\"\n\
             if [ \"$UPGRADED\" = \"1\" ] || ! {WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET}{require_dind} --match-self >/dev/null 2>&1; then\n\
               {WORKER_REMOTE_PATH} stop-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --if-stale --timeout-secs 10 || true\n\
               : > {SUPERVISOR_STARTED_MARKER}\n\
               setsid {WORKER_REMOTE_PATH} supervisor --background --idle-minutes 0{dind_flag} --socket-user {WORKER_UID_GID} </dev/null >{SUPERVISOR_LOG_PATH} 2>&1 9>&- &\n\
               {WORKER_REMOTE_PATH} wait-ready --socket {SUPERVISOR_REMOTE_SOCKET}{require_dind} --match-self --timeout-secs {dind_timeout}\n\
             fi",
            upload_tmp_q = shell_single_quote(&upload_tmp),
            fp_q = shell_single_quote(&sidecar.fingerprint),
        );

        let (code, _stdout, stderr) = self
            .run_cmd(
                session_id,
                "sh",
                &["-c", &inner_script],
                None,
                true,
                self.limits.dind_budget(),
            )
            .await?;
        if code != 0 {
            let err_text = String::from_utf8_lossy(&stderr);
            if err_text.contains("docker_ready_timeout")
                || err_text.contains("supervisor_ready_timeout")
            {
                return Err(self.limits.dind_budget().to_error());
            }
            let rewritten =
                err_text.replace("OFFRIG_DOCKER_TIMEOUT_SECS", ENV_VERCEL_DIND_TIMEOUT_SECS);
            return Err(ProviderError::WorkerSidecar(format!(
                "failed installing `offrigd` / starting supervisor on Vercel Sandbox \
                 `{sandbox_name}` (exit={code}): {}",
                truncate_utf8_bytes(&self.redact(rewritten.trim()), MAX_ERROR_BODY_CHARS)
            )));
        }
        Ok(())
    }

    async fn read_worker_err_tail(&self, session_id: &str, err_path: &str) -> String {
        let script = format!(
            "if [ -f {p} ]; then head -c {WORKER_ERR_TAIL_MAX_BYTES} {p}; rm -f {p}; fi",
            p = shell_single_quote(err_path)
        );
        match self
            .run_cmd(
                session_id,
                "sh",
                &["-c", &script],
                None,
                false,
                self.limits.http_budget(),
            )
            .await
        {
            Ok((_, out, _)) => self.redact(String::from_utf8_lossy(&out).trim()),
            Err(_) => String::new(),
        }
    }

    async fn try_open_interactive_worker_stream(
        &self,
        sandbox_name: &str,
        session_id: &str,
        fingerprint: &str,
        docker_mode: DockerMode,
    ) -> Result<Option<BoxedStream>, ProviderError> {
        let path = format!(
            "/v2/sandboxes/sessions/{}/interactive",
            percent_encode(session_id)
        );
        let query = self.project_id_query();
        // G1 gotcha: POST /interactive MUST send JSON body `{}` with Content-Type: application/json (else 415).
        let empty = serde_json::json!({});
        let (status, bytes) = self
            .send_json(
                Method::POST,
                &path,
                &query,
                Some(&empty),
                self.limits.ws_budget(),
                "POST /v2/sandboxes/sessions/{sid}/interactive",
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                "POST /v2/sandboxes/sessions/{sid}/interactive",
                status,
                &bytes,
                Some(("sandbox", sandbox_name)),
            ));
        }
        let interactive: InteractiveResponse = serde_json::from_slice(&bytes).map_err(|err| {
            ProviderError::Transport(format!("invalid Vercel /interactive response JSON: {err}"))
        })?;

        let (health_url, ws_url) = derive_interactive_urls(&interactive.url, &interactive.token)?;
        let ws_secrets = [interactive.token.as_str()];

        // Poll controller `/health` (up to 5 retries, 100 ms base backoff).
        let mut backoff = Duration::from_millis(100);
        let mut health_ok = false;
        for attempt in 0..5 {
            match self
                .http
                .get(&health_url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    health_ok = true;
                    break;
                }
                _ if attempt < 4 => {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
                Ok(resp) => {
                    return Err(ProviderError::Transport(self.redact_with_extra(
                        &format!(
                            "Vercel interactive controller `/health` returned HTTP {} for `{sandbox_name}`",
                            resp.status().as_u16()
                        ),
                        &ws_secrets,
                    )));
                }
                Err(err) => {
                    return Err(ProviderError::Transport(self.redact_with_extra(
                        &format!(
                            "Vercel interactive controller `/health` failed for `{sandbox_name}`: {err}"
                        ),
                        &ws_secrets,
                    )));
                }
            }
        }
        if !health_ok {
            return Err(ProviderError::Transport(format!(
                "Vercel interactive controller `/health` did not become ready for `{sandbox_name}`"
            )));
        }

        let ws_req = ws_url.as_str().into_client_request().map_err(|err| {
            ProviderError::Transport(self.redact_with_extra(
                &format!("invalid Vercel interactive WebSocket URL: {err}"),
                &ws_secrets,
            ))
        })?;
        let ws_budget = self.limits.ws_budget();
        let (ws, _) =
            tokio::time::timeout(ws_budget.duration, tokio_tungstenite::connect_async(ws_req))
                .await
                .map_err(|_| ws_budget.to_error())?
                .map_err(|err| {
                    ProviderError::Transport(self.redact_with_extra(
                &format!("Vercel interactive WebSocket connect failed for `{sandbox_name}`: {err}"),
                &ws_secrets,
            ))
                })?;

        let (mut ws_tx, mut ws_rx) = ws.split();

        let worker_err_path = WORKER_ERR_PATH;
        let require_dind = if docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        let warm_script = format!(
            "stty raw -echo -opost -isig -ixon -icrnl 2>/dev/null || true; \
             if [ -d /var/lib/offrig ]; then exec 2>{err_path}; fi; \
             if [ -x {WORKER_REMOTE_PATH} ] && \
                [ \"$({WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)\" = {fp} ] && \
                [ -f {WORKER_ENV_SH_PATH} ] && \
                grep -qxF {marker} {WORKER_ENV_SH_PATH} 2>/dev/null && \
                sudo -n {WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET}{require_dind} --match-self >/dev/null 2>&1; then \
               printf 'OFFRIG_STREAM_GO'; \
               exec sudo -n sh -c 'export PATH=\"$1\" HOME=\"$2\"; . {WORKER_ENV_SH_PATH}; exec {WORKER_REMOTE_PATH} worker --workspace /workspace --state-dir /var/lib/offrig --runtime-dir /run/offrig --drop-user {WORKER_UID_GID}' _ \"$PATH\" \"$HOME\"; \
             else \
               printf 'OFFRIG_STREAM_COLD'; \
               exit 42; \
             fi",
            fp = shell_single_quote(fingerprint),
            marker = shell_single_quote(WORKER_ENV_SH_MARKER),
            err_path = shell_single_quote(worker_err_path),
        );

        let start_frame = serde_json::json!({
            "type": "start",
            "command": "sh",
            "args": ["-c", warm_script],
            "cols": 80,
            "rows": 24,
        })
        .to_string();
        ws_tx
            .send(Message::Text(start_frame.into()))
            .await
            .map_err(|err| {
                ProviderError::Transport(self.redact_with_extra(
                    &format!(
                        "failed sending Vercel interactive start frame for `{sandbox_name}`: {err}"
                    ),
                    &ws_secrets,
                ))
            })?;

        let mut pre_buf: Vec<u8> = Vec::new();
        let mut early_stdout: Vec<u8> = Vec::new();
        let mut go_seen = false;
        let mut cold_seen = false;
        let mut handshake_overflow = false;
        let mut exit_code: Option<i32> = None;

        let handshake_res = tokio::time::timeout(ws_budget.duration, async {
            while let Some(msg_res) = ws_rx.next().await {
                let msg = msg_res.map_err(|err| {
                    ProviderError::Transport(self.redact_with_extra(
                        &format!(
                            "Vercel interactive WebSocket handshake error on `{sandbox_name}`: {err}"
                        ),
                        &ws_secrets,
                    ))
                })?;
                match msg {
                    Message::Binary(data) => {
                        pre_buf.extend_from_slice(&data);
                        if let Some(pos) = find_subslice(&pre_buf, STREAM_GO_MARKER) {
                            let after = pos + STREAM_GO_MARKER.len();
                            if after < pre_buf.len() {
                                early_stdout.extend_from_slice(&pre_buf[after..]);
                            }
                            go_seen = true;
                            break;
                        }
                        if find_subslice(&pre_buf, STREAM_COLD_MARKER).is_some() {
                            cold_seen = true;
                            break;
                        }
                        if pre_buf.len() > WS_HANDSHAKE_MAX_BYTES {
                            handshake_overflow = true;
                            break;
                        }
                    }
                    Message::Text(txt) => {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt.trim())
                            && val.get("type").and_then(|v| v.as_str()) == Some("exit")
                        {
                            exit_code = val.get("code").and_then(|v| v.as_i64()).map(|c| c as i32);
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws_tx.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<(), ProviderError>(())
        })
        .await;

        match handshake_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                drop(ws_tx);
                drop(ws_rx);
                return Err(e);
            }
            Err(_) => {
                drop(ws_tx);
                drop(ws_rx);
                return Err(ws_budget.to_error());
            }
        }

        if !go_seen {
            drop(ws_tx);
            drop(ws_rx);
            if cold_seen || exit_code == Some(42) {
                return Ok(None);
            }
            if handshake_overflow {
                let pre_text =
                    self.redact_with_extra(String::from_utf8_lossy(&pre_buf).trim(), &ws_secrets);
                return Err(ProviderError::WorkerSidecar(format!(
                    "Vercel worker stream on `{sandbox_name}` exceeded the 64 KiB \
                     ({WS_HANDSHAKE_MAX_BYTES} B) pre-`OFFRIG_STREAM_GO` handshake output cap: {}",
                    truncate_utf8_bytes(&pre_text, MAX_ERROR_BODY_CHARS)
                )));
            }
            let err_tail = self.read_worker_err_tail(session_id, worker_err_path).await;
            let pre_text =
                self.redact_with_extra(String::from_utf8_lossy(&pre_buf).trim(), &ws_secrets);
            let detail = if !err_tail.is_empty() {
                self.redact_with_extra(&err_tail, &ws_secrets)
            } else {
                truncate_utf8_bytes(&pre_text, MAX_ERROR_BODY_CHARS).to_string()
            };
            return Err(ProviderError::WorkerSidecar(format!(
                "Vercel worker stream on `{sandbox_name}` closed before `OFFRIG_STREAM_GO` \
                 (exit={exit_code:?}): {detail}"
            )));
        }

        self.mark_worker_opened(sandbox_name, session_id);

        let (client_io, bridge_io) = tokio::io::duplex(WS_DUPLEX_BUF_BYTES);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        let (close_tx, mut rx_close) = tokio::sync::watch::channel(false);
        let mut tx_close = close_tx.subscribe();
        let (tx_abort_tx, mut tx_abort_rx) = tokio::sync::oneshot::channel::<()>();
        let (rx_abort_tx, mut rx_abort_rx) = tokio::sync::oneshot::channel::<()>();
        let pong_flush_notify = Arc::new(tokio::sync::Notify::new());
        let pong_flush_rx = Arc::clone(&pong_flush_notify);
        let ping_interval = self
            .config
            .ws_ping_interval_override
            .unwrap_or(WS_PING_INTERVAL);

        // Reader task: forwards server binary frames -> bridge_wr; drains EOF stdout cleanly (`#229`).
        tokio::spawn(async move {
            if !early_stdout.is_empty() {
                let write_ok = tokio::select! {
                    biased;
                    _ = rx_close.changed() => false,
                    _ = &mut rx_abort_rx => false,
                    res = bridge_wr.write_all(&early_stdout) => res.is_ok(),
                };
                if !write_ok {
                    let _ = tx_abort_tx.send(());
                    drop(ws_rx);
                    return;
                }
            }
            loop {
                tokio::select! {
                    biased;
                    _ = rx_close.changed() => break,
                    _ = &mut rx_abort_rx => break,
                    maybe_msg = ws_rx.next() => {
                        let Some(Ok(msg)) = maybe_msg else {
                            break;
                        };
                        match msg {
                            Message::Binary(data) => {
                                if !data.is_empty() {
                                    let write_ok = tokio::select! {
                                        biased;
                                        _ = rx_close.changed() => false,
                                        _ = &mut rx_abort_rx => false,
                                        res = bridge_wr.write_all(&data) => res.is_ok(),
                                    };
                                    if !write_ok {
                                        break;
                                    }
                                }
                            }
                            Message::Ping(_) => {
                                // tungstenite queues the Pong on the shared stream; wake ws_tx to flush it promptly.
                                pong_flush_notify.notify_one();
                            }
                            Message::Text(txt) => {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt.trim())
                                    && val.get("type").and_then(|v| v.as_str()) == Some("exit")
                                {
                                    break;
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
            let _ = tx_abort_tx.send(());
            let _ = bridge_wr.shutdown().await;
            drop(ws_rx);
        });

        // Writer task: forwards bridge_rd -> server binary frames + 25 s client WS Ping keepalive (G1).
        tokio::spawn(async move {
            let mut buf = vec![0u8; WS_WRITE_CHUNK_BYTES];
            let mut ping_ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + ping_interval,
                ping_interval,
            );
            ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ping_seq: u64 = 0;

            loop {
                tokio::select! {
                    biased;
                    _ = tx_close.changed() => break,
                    _ = &mut tx_abort_rx => break,
                    _ = pong_flush_rx.notified() => {
                        if ws_tx.flush().await.is_err() {
                            break;
                        }
                    }
                    _ = ping_ticker.tick() => {
                        ping_seq += 1;
                        let payload = Bytes::from(format!("offrig-ping-{ping_seq}"));
                        if ws_tx.send(Message::Ping(payload)).await.is_err() {
                            break;
                        }
                    }
                    read_res = bridge_rd.read(&mut buf) => {
                        match read_res {
                            Ok(0) => {
                                // Client half-closed stdin: keep draining stdout in `ws_rx` AND
                                // keep sending 25 s WS Pings + flushing server Pongs until server
                                // exits or `VercelWorkerStream` is dropped (`#229`).
                                loop {
                                    tokio::select! {
                                        biased;
                                        _ = tx_close.changed() => break,
                                        _ = &mut tx_abort_rx => break,
                                        _ = pong_flush_rx.notified() => {
                                            if ws_tx.flush().await.is_err() {
                                                break;
                                            }
                                        }
                                        _ = ping_ticker.tick() => {
                                            ping_seq += 1;
                                            let payload = Bytes::from(format!("offrig-ping-{ping_seq}"));
                                            if ws_tx.send(Message::Ping(payload)).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                break;
                            }
                            Ok(n) => {
                                if ws_tx
                                    .send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = rx_abort_tx.send(());
            let _ =
                tokio::time::timeout(Duration::from_millis(500), ws_tx.send(Message::Close(None)))
                    .await;
            drop(ws_tx);
        });

        Ok(Some(Box::pin(VercelWorkerStream {
            io: client_io,
            close_tx,
        })))
    }

    fn validate_base_spec(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<(VercelResourceProfile, ParsedBaseSpec), ProviderError> {
        let profile = validate_vercel_resources(&spec.resources, false)?;
        let parsed = match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => ParsedBaseSpec {
                image: self.config.base_image.clone(),
                docker_mode: DockerMode::Off,
                packages: Vec::new(),
                mise_files: Vec::new(),
                setup: None,
                is_custom_image: false,
            },
            BaseSnapshotBuild::CuratedDerived {
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                if *docker_mode == DockerMode::Host {
                    return Err(ProviderError::Unsupported {
                        provider: "vercel",
                        operation: "`run.docker = \"host\"` (hosted Vercel Sandboxes are \
                            Firecracker microVMs with no host Docker socket; use `docker = \"dind\"`)"
                            .into(),
                    });
                }
                ParsedBaseSpec {
                    image: self.config.base_image.clone(),
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                    is_custom_image: false,
                }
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
                        provider: "vercel",
                        operation: "`run.docker = \"host\"` (hosted Vercel Sandboxes are \
                            Firecracker microVMs with no host Docker socket; use `docker = \"dind\"`)"
                            .into(),
                    });
                }
                let trimmed = image.trim();
                if !trimmed.starts_with("vcr.vercel.com/")
                    || trimmed.len() <= "vcr.vercel.com/".len()
                {
                    return Err(ProviderError::Unsupported {
                        provider: "vercel",
                        operation: format!(
                            "non-VCR custom image `{trimmed}` (Vercel Sandbox only supports \
                             images hosted in Vercel Container Registry `vcr.vercel.com/<team>/<project>/<repo>[:tag]`, \
                             which must also include `/usr/bin/sudo` with passwordless sudoers)"
                        )
                        .into(),
                    });
                }
                ParsedBaseSpec {
                    image: trimmed.to_string(),
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                    is_custom_image: true,
                }
            }
            BaseSnapshotBuild::CustomDockerfile { .. } => {
                return Err(ProviderError::Unsupported {
                    provider: "vercel",
                    operation: "custom `[env].dockerfile` (Vercel Sandbox does not expose a \
                        remote Dockerfile build API; push an image to Vercel Container Registry \
                        `vcr.vercel.com/...` and set `[env].image`, or use `[env].packages` and \
                        `[env].setup`)"
                        .into(),
                });
            }
        };
        Ok((profile, parsed))
    }

    async fn run_layer0_provisioning(
        &self,
        session_id: &str,
        parsed: &ParsedBaseSpec,
    ) -> Result<(), ProviderError> {
        // Stage any mise config files via /fs/write into `/tmp/offrig-mise-stage`.
        if !parsed.mise_files.is_empty() {
            let mut staged_entries: Vec<(String, &[u8], u32)> = Vec::new();
            for (rel, content) in &parsed.mise_files {
                let clean = rel.trim_start_matches('/');
                staged_entries.push((
                    format!("offrig-mise-stage/{clean}"),
                    content.as_slice(),
                    0o644,
                ));
            }
            let refs: Vec<(&str, &[u8], u32)> = staged_entries
                .iter()
                .map(|(p, b, m)| (p.as_str(), *b, *m))
                .collect();
            self.upload_files_fs_write(session_id, "/tmp", &refs, self.limits.build_budget())
                .await?;
        }

        let mut root_script = vercel_env_bootstrap_script();

        if parsed.docker_mode == DockerMode::Dind {
            root_script.push_str(
                "if ! command -v dockerd >/dev/null 2>&1; then\n\
                   export DEBIAN_FRONTEND=noninteractive\n\
                   apt-get update -qq\n\
                   apt-get install -y -qq --no-install-recommends docker.io iptables ca-certificates\n\
                   rm -rf /var/lib/apt/lists/*\n\
                 fi\n",
            );
        }

        if !parsed.mise_files.is_empty() {
            let mise_version = parse_curated_dockerfile_arg("MISE_VERSION", "v2026.12.21");
            let mise_sha_x64 = parse_curated_dockerfile_arg(
                "MISE_SHA256_X64",
                "e8c01e000951df171ffa0b5fcdcaf730ac2975d72d1340931b9dddbf2c44319e",
            );
            let mise_sha_arm64 = parse_curated_dockerfile_arg(
                "MISE_SHA256_ARM64",
                "b235f46599d79305e058d844a2fc4e5c08a4c2123521c88f3b81f015fad3e343",
            );
            root_script.push_str(&format!(
                "if ! command -v mise >/dev/null 2>&1; then\n\
                   if ! command -v curl >/dev/null 2>&1 || ! command -v xz >/dev/null 2>&1 || [ ! -d /etc/ssl/certs ]; then\n\
                     if command -v apt-get >/dev/null 2>&1; then\n\
                       DEBIAN_FRONTEND=noninteractive apt-get update -qq\n\
                       DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends curl ca-certificates xz-utils\n\
                       rm -rf /var/lib/apt/lists/*\n\
                     elif command -v apk >/dev/null 2>&1; then\n\
                       apk add --no-cache curl ca-certificates xz\n\
                     elif command -v dnf >/dev/null 2>&1; then\n\
                       dnf install -y curl ca-certificates xz && dnf clean all\n\
                     fi\n\
                   fi\n\
                   case \"$(uname -m)\" in\n\
                     x86_64|amd64) mise_arch=\"x64\"; expected_sha=\"{mise_sha_x64}\" ;;\n\
                     aarch64|arm64) mise_arch=\"arm64\"; expected_sha=\"{mise_sha_arm64}\" ;;\n\
                     *) echo \"offrig: unsupported architecture for mise: $(uname -m)\" >&2; exit 1 ;;\n\
                   esac\n\
                   tarball=\"mise-{mise_version}-linux-${{mise_arch}}.tar.xz\"\n\
                   curl -fsSL \"https://github.com/jdx/mise/releases/download/{mise_version}/${{tarball}}\" -o \"/tmp/${{tarball}}\"\n\
                   printf '%s  %s\\n' \"${{expected_sha}}\" \"/tmp/${{tarball}}\" | sha256sum -c -\n\
                   tar -xJf \"/tmp/${{tarball}}\" -C /tmp\n\
                   install -m 0755 /tmp/mise/bin/mise /usr/local/bin/mise\n\
                   rm -rf \"/tmp/${{tarball}}\" /tmp/mise\n\
                 fi\n"
            ));
        }

        if !parsed.packages.is_empty() {
            let pkg_list: String = parsed
                .packages
                .iter()
                .map(|p| shell_single_quote(p))
                .collect::<Vec<_>>()
                .join(" ");
            if parsed.is_custom_image {
                root_script.push_str(&format!(
                    "if command -v apt-get >/dev/null 2>&1; then\n\
                       DEBIAN_FRONTEND=noninteractive apt-get update -qq\n\
                       DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends {pkg_list}\n\
                       rm -rf /var/lib/apt/lists/*\n\
                     elif command -v apk >/dev/null 2>&1; then\n\
                       apk add --no-cache {pkg_list}\n\
                     elif command -v dnf >/dev/null 2>&1; then\n\
                       dnf install -y {pkg_list} && dnf clean all\n\
                     else\n\
                       echo 'offrig: no supported package manager (apt-get/apk/dnf) in custom VCR image' >&2; exit 1\n\
                     fi\n"
                ));
            } else {
                root_script.push_str(&format!(
                    "export DEBIAN_FRONTEND=noninteractive\n\
                     apt-get update -qq\n\
                     apt-get install -y -qq --no-install-recommends {pkg_list}\n\
                     rm -rf /var/lib/apt/lists/*\n"
                ));
            }
        }

        let (code, _out, err) = self
            .run_cmd(
                session_id,
                "sh",
                &["-c", &root_script],
                None,
                true,
                self.limits.build_budget(),
            )
            .await?;
        if code != 0 {
            let redacted = self.redact(String::from_utf8_lossy(&err).trim());
            let detail = truncate_utf8_bytes(&redacted, MAX_ERROR_BODY_CHARS);
            return Err(ProviderError::ImageBuild(format!(
                "Vercel Layer-0 base provisioning failed (exit={code}): {detail}"
            )));
        }

        if !parsed.mise_files.is_empty() {
            let mise_script = format!(
                "set -eu\n\
                 . {WORKER_ENV_SH_PATH}\n\
                 cp -R /tmp/offrig-mise-stage/. /workspace/\n\
                 cd /workspace\n\
                 mise trust -y /workspace\n\
                 mise install -y\n\
                 rm -rf /tmp/offrig-mise-stage\n"
            );
            let (mcode, _mout, merr) = self
                .run_cmd(
                    session_id,
                    "sh",
                    &["-c", &mise_script],
                    Some("/workspace"),
                    false,
                    self.limits.build_budget(),
                )
                .await?;
            if mcode != 0 {
                let redacted = self.redact(String::from_utf8_lossy(&merr).trim());
                let detail = truncate_utf8_bytes(&redacted, MAX_ERROR_BODY_CHARS);
                return Err(ProviderError::ImageBuild(format!(
                    "Vercel Layer-0 mise installation failed (exit={mcode}): {detail}"
                )));
            }
        }

        if let Some(ref setup) = parsed.setup
            && !setup.trim().is_empty()
        {
            let setup_body = format!("set -eu\n. {WORKER_ENV_SH_PATH}\ncd /workspace\n{setup}\n");
            let (scode, _sout, serr) = self
                .run_cmd(
                    session_id,
                    "sh",
                    &["-c", &setup_body],
                    Some("/workspace"),
                    false,
                    self.limits.build_budget(),
                )
                .await?;
            if scode != 0 {
                let redacted = self.redact(String::from_utf8_lossy(&serr).trim());
                let detail = truncate_utf8_bytes(&redacted, MAX_ERROR_BODY_CHARS);
                return Err(ProviderError::ImageBuild(format!(
                    "Vercel Layer-0 `[env].setup` script failed (exit={scode}): {detail}"
                )));
            }
        }

        Ok(())
    }

    fn dto_to_sandbox_info(
        &self,
        sb: &NamedSandboxDto,
        active_snapshots: Option<&HashMap<String, SnapshotDto>>,
    ) -> Option<SandboxInfo> {
        let tags = sb.tags.as_ref()?;
        let role = tags.get(TAG_ROLE)?.as_str();
        let kind = match role {
            ROLE_SBX_SANDBOX => SandboxKind::Sandbox,
            ROLE_SBX_ISOLATED => SandboxKind::Isolated,
            ROLE_SBX_BUILDER => SandboxKind::Builder,
            _ => return None,
        };
        if let Some(ref reg) = sb.region
            && !reg.eq_ignore_ascii_case(&self.config.region)
        {
            return None;
        }
        let meta = tags
            .get(TAG_META)
            .map(|v| parse_kv_tag(v))
            .unwrap_or_default();
        let wt = tags
            .get(TAG_WT)
            .map(|v| parse_kv_tag(v))
            .unwrap_or_default();

        let env_hash = meta.get("e").cloned().unwrap_or_default();
        let lock_hash = meta.get("l").cloned().unwrap_or_default();
        let repo_id = meta.get("r").cloned().filter(|s| !s.is_empty());
        let (cpu, memory_mib, arch) = resolve_sandbox_compute(sb);
        let docker_mode = match meta.get("d").map(String::as_str) {
            Some("dind") => DockerMode::Dind,
            _ => DockerMode::Off,
        };
        let worktree_hash = wt.get("h").cloned().unwrap_or_default();
        let worktree_path = wt.get("p").cloned().filter(|s| !s.is_empty());

        let mut state = match sb.status.to_ascii_lowercase().as_str() {
            "running" => SandboxState::Running,
            "stopped" | "stopping" => SandboxState::Stopped,
            "created" | "pending" => SandboxState::Created,
            other => SandboxState::Other(other.to_string()),
        };

        let mut labels = tags.clone();
        let eff_snap = effective_sandbox_snapshot_id(sb).map(str::to_string);

        // Cross-check stopped Worktree Sandboxes for expired/deleted snapshots & tainted stops.
        if kind == SandboxKind::Sandbox && state == SandboxState::Stopped {
            if let Some(active_map) = active_snapshots {
                let snap_alive = eff_snap
                    .as_deref()
                    .is_some_and(|sid| active_map.contains_key(sid));
                if !snap_alive {
                    state = SandboxState::Other("expired".to_string());
                }
            }
            if sb.persistent == Some(false) && !labels.contains_key(LBL_LAST_STOP_WARNING) {
                labels.insert(
                    LBL_LAST_STOP_WARNING.to_string(),
                    TAINTED_STOP_WARNING.to_string(),
                );
            }
        }
        if let Some(warn) = tags.get(TAG_WARN)
            && !warn.is_empty()
            && !labels.contains_key(LBL_LAST_STOP_WARNING)
        {
            labels.insert(LBL_LAST_STOP_WARNING.to_string(), warn.clone());
        }

        let resources = ResourceSpec {
            cpu,
            memory_mib,
            disk_mib: None,
        };

        Some(SandboxInfo {
            id: SandboxId(sb.name.clone()),
            name: sb.name.clone(),
            kind,
            state,
            env_hash,
            lock_hash,
            applied_lock_hash: None,
            worktree_hash,
            worktree_path,
            repo_id,
            image: eff_snap.clone(),
            image_id: eff_snap,
            arch,
            created_at: sb.created_at.as_ref().and_then(json_timestamp_iso),
            resources,
            docker_mode,
            labels,
        })
    }

    fn dto_to_snapshot_info(
        &self,
        anchor: &NamedSandboxDto,
        snap: &SnapshotDto,
    ) -> Option<SnapshotInfo> {
        let tags = anchor.tags.as_ref()?;
        let role = tags.get(TAG_ROLE)?.as_str();
        let kind = match role {
            ROLE_SNAP_BASE => SnapshotKind::Base,
            ROLE_SNAP_DEPS => SnapshotKind::Deps,
            ROLE_SNAP_SAVED => SnapshotKind::Saved,
            _ => return None,
        };
        if let Some(ref reg) = anchor.region
            && !reg.eq_ignore_ascii_case(&self.config.region)
        {
            return None;
        }
        let meta = tags
            .get(TAG_META)
            .map(|v| parse_kv_tag(v))
            .unwrap_or_default();
        let saved = tags
            .get(TAG_SAVED)
            .map(|v| parse_kv_tag(v))
            .unwrap_or_default();

        let env_hash = meta.get("e").cloned().unwrap_or_default();
        let lock_hash = meta.get("l").cloned().filter(|s| !s.is_empty());
        let repo = meta.get("r").cloned().filter(|s| !s.is_empty());
        let arch = snap
            .architecture
            .as_deref()
            .or(anchor.architecture.as_deref())
            .or_else(|| meta.get("ar").map(String::as_str))
            .and_then(parse_arch_token);
        let name = if kind == SnapshotKind::Saved {
            saved.get("n").cloned()
        } else {
            None
        };
        let source_sandbox = if kind == SnapshotKind::Saved {
            saved.get("s").cloned().filter(|s| !s.is_empty())
        } else {
            None
        };
        let tag = match kind {
            SnapshotKind::Base => format!("vercel:base:{}", anchor.name),
            SnapshotKind::Deps => format!("vercel:deps:{}", anchor.name),
            SnapshotKind::Saved => {
                format!("vercel:saved:{}", name.as_deref().unwrap_or(&anchor.name))
            }
            SnapshotKind::BaseIntermediate => format!("vercel:base-int:{}", anchor.name),
        };

        let id = if kind == SnapshotKind::Saved {
            SnapshotId(format!("{}@{}", snap.id, anchor.name))
        } else {
            SnapshotId(snap.id.clone())
        };

        Some(SnapshotInfo {
            id,
            tag,
            kind,
            name,
            env_hash,
            parent_env_hash: None,
            repo,
            lock_hash,
            arch,
            created_at: snap
                .created_at
                .as_ref()
                .or(anchor.created_at.as_ref())
                .and_then(json_timestamp_iso),
            size_bytes: snap.size_bytes,
            source_sandbox,
            labels: tags.clone(),
        })
    }
}

#[async_trait]
impl SecretSessionTainter for VercelSecretSessionTainter {
    async fn taint_session(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.taint_session_impl(id).await
    }

    async fn discard_stop_session(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.discard_stop_session_impl(id).await
    }
}

#[async_trait]
impl Provider for VercelProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let mut query = self.inner.project_list_query();
        query.push(("limit", "1".to_string()));
        let (status, bytes) = self
            .inner
            .send_json::<()>(
                Method::GET,
                "/v2/sandboxes",
                &query,
                None,
                self.inner.limits.http_budget(),
                "GET /v2/sandboxes (probe)",
            )
            .await?;
        if !status.is_success() {
            return Err(self.inner.map_http_error(
                "GET /v2/sandboxes (probe)",
                status,
                &bytes,
                None,
            ));
        }

        let plan_info = self.inner.discover_plan().await;
        let plan = plan_info.plan;
        let version = match plan_info.team_slug {
            Some(slug) => format!(
                "vercel-sandbox (plan={}, team={slug}, region={})",
                plan.as_str(),
                self.inner.config.region
            ),
            None => format!(
                "vercel-sandbox (plan={}, region={})",
                plan.as_str(),
                self.inner.config.region
            ),
        };
        Ok(RigCapabilities {
            arch: self.inner.config.arch.unwrap_or(TargetArch::X86_64),
            runtime_kind: ContainerRuntimeKind::Vercel,
            runtime_version: Some(version),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: true,
            supports_live_snapshot: false,
            supports_shared_snapshots: true,
            max_cpu: Some(plan.max_cpu()),
            max_memory_mib: Some(plan.max_memory_mib()),
            max_disk_mib: Some(VERCEL_FIXED_DISK_MIB),
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let (_profile, parsed) = self.inner.validate_base_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let anchor_name = format_base_anchor_name(
            &self.inner.config.region,
            spec.arch,
            &spec.env_hash,
            &parsed.image,
        );
        let Some(got) = self.inner.get_sandbox_optional(&anchor_name).await? else {
            return Ok(None);
        };
        let sb = &got.sandbox;
        let is_base_role = sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .is_some_and(|r| r == ROLE_SNAP_BASE);
        if !is_base_role || !sb.status.eq_ignore_ascii_case("stopped") {
            return Ok(None);
        }
        let Some(ref snap_id) = sb.current_snapshot_id else {
            return Ok(None);
        };
        let Some(snap) = self.inner.get_snapshot_api(snap_id).await? else {
            return Ok(None);
        };
        if !snap.status.eq_ignore_ascii_case("created") {
            return Ok(None);
        }
        Ok(Some(SnapshotRef {
            id: SnapshotId(snap.id),
            tag: format!("vercel:base:{anchor_name}"),
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        }))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let (profile, parsed) = self.inner.validate_base_spec(spec)?;
        if !spec.force_rebuild
            && let Some(hit) = self.lookup_base_snapshot(spec).await?
        {
            return Ok(hit);
        }

        let anchor_name = format_base_anchor_name(
            &self.inner.config.region,
            spec.arch,
            &spec.env_hash,
            &parsed.image,
        );
        let img8 = base_image_hash8(&parsed.image);
        let mut base_tags = BTreeMap::new();
        base_tags.insert(TAG_MANAGED.to_string(), "true".to_string());
        base_tags.insert(TAG_ROLE.to_string(), ROLE_SNAP_BASE.to_string());
        base_tags.insert(
            TAG_META.to_string(),
            encode_meta_tag(
                &spec.env_hash,
                None,
                None,
                spec.arch,
                parsed.docker_mode,
                img8.as_deref(),
                None,
                true,
            ),
        );

        let existing_anchor = self.inner.get_sandbox_optional(&anchor_name).await?;
        let use_temp_builder = existing_anchor.is_some();
        let build_name = if use_temp_builder {
            format_builder_sandbox_name(&next_hex_nonce(12))
        } else {
            anchor_name.clone()
        };

        let mut build_tags = BTreeMap::new();
        build_tags.insert(TAG_MANAGED.to_string(), "true".to_string());
        build_tags.insert(TAG_ROLE.to_string(), ROLE_SBX_BUILDER.to_string());
        build_tags.insert(
            TAG_META.to_string(),
            encode_meta_tag(
                &spec.env_hash,
                None,
                None,
                spec.arch,
                parsed.docker_mode,
                img8.as_deref(),
                Some(profile.vcpus),
                true,
            ),
        );

        let plan = self.inner.ensure_plan().await;
        let build_timeout_ms = self
            .inner
            .limits
            .build
            .as_millis()
            .min(u128::from(plan.max_session_ms())) as u64;

        let create_body = CreateSandboxBody {
            project_id: self.inner.config.project.clone(),
            name: build_name.clone(),
            region: self.inner.config.region.clone(),
            architecture: arch_token(spec.arch).to_string(),
            image: Some(parsed.image.clone()),
            source: None,
            resources: VercelResourcesBody {
                vcpus: profile.vcpus,
                memory: profile.memory_mib,
            },
            timeout: build_timeout_ms.max(60_000),
            persistent: false,
            snapshot_expiration: self.inner.snapshot_expiration_ms(),
            keep_last_snapshots: None,
            tags: build_tags,
        };

        let created = self.inner.create_sandbox_api(&create_body).await?;
        let Some(build_sid) = created
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| created.sandbox.current_session_id.clone())
        else {
            self.inner.best_effort_cleanup_sandbox(&build_name).await;
            return Err(ProviderError::ImageBuild(format!(
                "Vercel /v4/sandboxes omitted session ID when creating Layer-0 builder `{build_name}`"
            )));
        };

        let build_res = async {
            self.inner
                .run_layer0_provisioning(&build_sid, &parsed)
                .await?;
            let snap = self.inner.create_session_snapshot_api(&build_sid).await?;
            Ok::<SnapshotDto, ProviderError>(snap)
        }
        .await;

        let snap = match build_res {
            Ok(s) => s,
            Err(err) => {
                self.inner.best_effort_cleanup_sandbox(&build_name).await;
                return Err(err);
            }
        };

        let patch_body = PatchSandboxBody {
            persistent: Some(true),
            snapshot_expiration: Some(self.inner.snapshot_expiration_ms()),
            keep_last_snapshots: Some(None),
            current_snapshot_id: Some(snap.id.clone()),
            tags: Some(base_tags),
            ..Default::default()
        };

        if use_temp_builder {
            let old_snap_id = existing_anchor
                .as_ref()
                .and_then(|a| a.sandbox.current_snapshot_id.clone());

            // If `existing_anchor` is non-stopped (e.g. a previously crashed build or
            // `seed_non_ready_base_snapshot`), stop its session with `persistent: false` BEFORE
            // promoting so it never stays `running` or auto-snapshots over the new Base Snapshot.
            if let Some(ref existing) = existing_anchor
                && !existing.sandbox.status.eq_ignore_ascii_case("stopped")
            {
                let stop_res = async {
                    if existing.sandbox.persistent != Some(false) {
                        self.inner
                            .patch_sandbox(
                                &anchor_name,
                                &PatchSandboxBody {
                                    persistent: Some(false),
                                    keep_last_snapshots: Some(None),
                                    ..Default::default()
                                },
                            )
                            .await?;
                    }
                    if let Some(existing_sid) = existing
                        .session
                        .as_ref()
                        .map(|s| s.id.as_str())
                        .or(existing.sandbox.current_session_id.as_deref())
                    {
                        self.inner.stop_session_api(existing_sid).await?;
                    }
                    Ok::<(), ProviderError>(())
                }
                .await;
                if let Err(err) = stop_res {
                    self.inner.best_effort_cleanup_sandbox(&build_name).await;
                    let _ = self.inner.delete_snapshot_api(&snap.id).await;
                    return Err(err);
                }
            }

            let promote_res = self.inner.patch_sandbox(&anchor_name, &patch_body).await;
            self.inner.best_effort_cleanup_sandbox(&build_name).await;
            if let Err(err) = promote_res {
                let _ = self.inner.delete_snapshot_api(&snap.id).await;
                return Err(err);
            }
            if let Some(old_id) = old_snap_id
                && old_id != snap.id
            {
                let ignore = HashSet::new();
                self.inner
                    .delete_snapshot_if_unreferenced(&old_id, &ignore)
                    .await;
            }
        } else if let Err(err) = self.inner.patch_sandbox(&anchor_name, &patch_body).await {
            self.inner.best_effort_cleanup_sandbox(&anchor_name).await;
            let _ = self.inner.delete_snapshot_api(&snap.id).await;
            return Err(err);
        }

        Ok(SnapshotRef {
            id: SnapshotId(snap.id),
            tag: format!("vercel:base:{anchor_name}"),
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let lock = self.inner.sandbox_lock(&sandbox_id.0);
        let _guard = lock.lock().await;

        match meta.kind {
            SnapshotKind::Saved => {
                let name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "Saved Snapshot capture requires a non-empty `meta.name`".to_string(),
                    )
                })?;
                validate_vercel_saved_snapshot_name(name)?;

                let got = self.inner.get_sandbox(&sandbox_id.0, false).await?;
                let sb = &got.sandbox;
                let is_running = sb.status.eq_ignore_ascii_case("running");
                let (snap_id, prev_wt_snap_id) = if is_running {
                    let sid = got
                        .session
                        .as_ref()
                        .map(|s| s.id.clone())
                        .or_else(|| sb.current_session_id.clone())
                        .ok_or_else(|| {
                            ProviderError::Transport(format!(
                                "Vercel Sandbox `{}` is running without an active session ID",
                                sandbox_id.0
                            ))
                        })?;
                    let prev_snap = effective_sandbox_snapshot_id(sb).map(str::to_string);
                    self.inner.quiesce_supervisor(&sid).await;
                    let snap = self.inner.create_session_snapshot_api(&sid).await?;
                    self.inner.clear_cached_session(&sandbox_id.0);
                    // Restore `persistent: true` + `currentSnapshotId` on persistent Worktree Sandboxes
                    // so subsequent `start_sandbox` resumes cleanly in ~331 ms (G2).
                    let is_wt = sb
                        .tags
                        .as_ref()
                        .and_then(|t| t.get(TAG_ROLE))
                        .is_some_and(|r| r == ROLE_SBX_SANDBOX);
                    if is_wt {
                        let mut updated_tags = sb.tags.clone();
                        if let Some(ref mut t) = updated_tags {
                            t.remove(TAG_WARN);
                        }
                        self.inner
                            .patch_sandbox(
                                &sandbox_id.0,
                                &PatchSandboxBody {
                                    persistent: Some(true),
                                    keep_last_snapshots: Some(None),
                                    current_snapshot_id: Some(snap.id.clone()),
                                    tags: updated_tags,
                                    ..Default::default()
                                },
                            )
                            .await?;
                    }
                    (snap.id, if is_wt { prev_snap } else { None })
                } else {
                    let Some(existing_snap) = effective_sandbox_snapshot_id(sb).map(str::to_string)
                    else {
                        return Err(ProviderError::SnapshotNotFound(format!(
                            "stopped Vercel Sandbox `{}` has no snapshot available",
                            sandbox_id.0
                        )));
                    };
                    let alive = self
                        .inner
                        .get_snapshot_api(&existing_snap)
                        .await?
                        .is_some_and(|s| s.status.eq_ignore_ascii_case("created"));
                    if !alive {
                        return Err(ProviderError::SnapshotNotFound(format!(
                            "{existing_snap} (snapshot on `{}` expired or deleted; run `offrig sandbox reset`)",
                            sandbox_id.0
                        )));
                    }
                    (existing_snap, None)
                };

                // Generation-scoped Saved Snapshot anchor (`#230`): create new generation BEFORE
                // deleting superseded generations so failed overwrites never drop the prior anchor.
                let existing_anchors: Vec<NamedSandboxDto> = self
                    .inner
                    .list_managed_sandboxes_all()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| is_saved_anchor_for_name(s, &self.inner.config.region, name))
                    .collect();

                let anchor_name = format_saved_anchor_name(
                    &self.inner.config.region,
                    name,
                    &next_hex_nonce(SAVED_ANCHOR_NONCE_LEN),
                );
                let mut saved_tags = BTreeMap::new();
                saved_tags.insert(TAG_MANAGED.to_string(), "true".to_string());
                saved_tags.insert(TAG_ROLE.to_string(), ROLE_SNAP_SAVED.to_string());
                saved_tags.insert(
                    TAG_META.to_string(),
                    encode_meta_tag(
                        &meta.env_hash,
                        meta.lock_hash.as_deref(),
                        meta.repo.as_deref(),
                        meta.arch,
                        DockerMode::Off,
                        None,
                        None,
                        false,
                    ),
                );
                saved_tags.insert(
                    TAG_SAVED.to_string(),
                    encode_saved_tag(name, meta.source_sandbox.as_deref()),
                );

                let anchor_body = CreateSandboxBody {
                    project_id: self.inner.config.project.clone(),
                    name: anchor_name.clone(),
                    region: self.inner.config.region.clone(),
                    architecture: arch_token(meta.arch).to_string(),
                    image: None,
                    source: Some(SandboxSourceBody {
                        source_type: "snapshot",
                        snapshot_id: snap_id.clone(),
                    }),
                    resources: VercelResourcesBody {
                        vcpus: 1,
                        memory: VERCEL_MEMORY_MIB_PER_VCPU,
                    },
                    timeout: 60_000,
                    persistent: false,
                    snapshot_expiration: self.inner.snapshot_expiration_ms(),
                    keep_last_snapshots: None,
                    tags: saved_tags.clone(),
                };
                let created_anchor = self.inner.create_sandbox_api(&anchor_body).await?;
                let anchor_sid = created_anchor
                    .session
                    .as_ref()
                    .map(|s| s.id.clone())
                    .or_else(|| created_anchor.sandbox.current_session_id.clone());

                let finalize_res = async {
                    if let Some(sid) = anchor_sid {
                        self.inner.stop_session_api(&sid).await?;
                    }
                    self.inner
                        .patch_sandbox(
                            &anchor_name,
                            &PatchSandboxBody {
                                persistent: Some(true),
                                snapshot_expiration: Some(self.inner.snapshot_expiration_ms()),
                                keep_last_snapshots: Some(None),
                                current_snapshot_id: Some(snap_id.clone()),
                                tags: Some(saved_tags),
                                ..Default::default()
                            },
                        )
                        .await?;
                    Ok::<(), ProviderError>(())
                }
                .await;

                if let Err(err) = finalize_res {
                    self.inner.best_effort_cleanup_sandbox(&anchor_name).await;
                    return Err(err);
                }

                // Best-effort remove superseded generation anchors (and unreferenced old snapshots).
                for old in existing_anchors {
                    if old.name == anchor_name {
                        continue;
                    }
                    let _ = self.inner.delete_sandbox_api(&old.name, false).await;
                    if let Some(old_snap) = old.current_snapshot_id
                        && old_snap != snap_id
                    {
                        let ignore = HashSet::new();
                        self.inner
                            .delete_snapshot_if_unreferenced(&old_snap, &ignore)
                            .await;
                    }
                }
                if let Some(prev_wt) = prev_wt_snap_id
                    && prev_wt != snap_id
                {
                    let ignore = HashSet::new();
                    self.inner
                        .delete_snapshot_if_unreferenced(&prev_wt, &ignore)
                        .await;
                }

                Ok(SnapshotRef {
                    id: SnapshotId(format!("{snap_id}@{anchor_name}")),
                    tag: format!("vercel:saved:{name}"),
                    env_hash: meta.env_hash.clone(),
                    arch: meta.arch,
                })
            }
            SnapshotKind::Deps => {
                let got = self.inner.get_sandbox(&sandbox_id.0, false).await?;
                let sb = &got.sandbox;
                let sid = got
                    .session
                    .as_ref()
                    .map(|s| s.id.clone())
                    .or_else(|| sb.current_session_id.clone())
                    .ok_or_else(|| {
                        ProviderError::Transport(format!(
                            "Vercel Deps builder `{}` has no active session ID",
                            sandbox_id.0
                        ))
                    })?;

                self.inner.quiesce_supervisor(&sid).await;
                let snap = self.inner.create_session_snapshot_api(&sid).await?;
                self.inner.clear_cached_session(&sandbox_id.0);

                let prev_meta = sb
                    .tags
                    .as_ref()
                    .and_then(|t| t.get(TAG_META))
                    .map(|v| parse_kv_tag(v))
                    .unwrap_or_default();
                let docker_mode = match prev_meta.get("d").map(String::as_str) {
                    Some("dind") => DockerMode::Dind,
                    _ => DockerMode::Off,
                };
                let bi = prev_meta.get("bi").cloned();

                let mut deps_tags = BTreeMap::new();
                deps_tags.insert(TAG_MANAGED.to_string(), "true".to_string());
                deps_tags.insert(TAG_ROLE.to_string(), ROLE_SNAP_DEPS.to_string());
                deps_tags.insert(
                    TAG_META.to_string(),
                    encode_meta_tag(
                        &meta.env_hash,
                        meta.lock_hash.as_deref(),
                        meta.repo.as_deref(),
                        meta.arch,
                        docker_mode,
                        bi.as_deref(),
                        None,
                        false,
                    ),
                );

                // Promote the builder NamedSandbox in-place into a stopped persistent `snap:deps` anchor (G3).
                if let Err(err) = self
                    .inner
                    .patch_sandbox(
                        &sandbox_id.0,
                        &PatchSandboxBody {
                            persistent: Some(true),
                            snapshot_expiration: Some(self.inner.snapshot_expiration_ms()),
                            keep_last_snapshots: Some(None),
                            current_snapshot_id: Some(snap.id.clone()),
                            tags: Some(deps_tags),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    let _ = self.inner.delete_snapshot_api(&snap.id).await;
                    return Err(err);
                }

                // Best-effort clean up superseded `snap:deps` anchors matching `(repo, env_hash, lock_hash, arch)`.
                if let Ok(all_sandboxes) = self.inner.list_managed_sandboxes_all().await {
                    let target_arch = Some(meta.arch);
                    for old in all_sandboxes {
                        if old.name == sandbox_id.0 {
                            continue;
                        }
                        if old
                            .region
                            .as_deref()
                            .is_some_and(|r| !r.eq_ignore_ascii_case(&self.inner.config.region))
                        {
                            continue;
                        }
                        let Some(tags) = old.tags.as_ref() else {
                            continue;
                        };
                        if tags.get(TAG_ROLE).map(String::as_str) != Some(ROLE_SNAP_DEPS) {
                            continue;
                        }
                        let kv = tags
                            .get(TAG_META)
                            .map(|v| parse_kv_tag(v))
                            .unwrap_or_default();
                        let old_env = kv.get("e").map(String::as_str).unwrap_or("");
                        let old_lock = kv.get("l").map(String::as_str);
                        let old_repo = kv.get("r").map(String::as_str);
                        let old_arch = old
                            .architecture
                            .as_deref()
                            .or_else(|| kv.get("ar").map(String::as_str))
                            .and_then(parse_arch_token);
                        let env_match = hash_prefix_matches(old_env, &meta.env_hash);
                        let lock_match = match (old_lock, meta.lock_hash.as_deref()) {
                            (Some(a), Some(b)) => hash_prefix_matches(a, b),
                            (None, None) => true,
                            _ => false,
                        };
                        let repo_match = match (old_repo, meta.repo.as_deref()) {
                            (Some(a), Some(b)) => repo_id_matches(a, b),
                            (None, None) => true,
                            _ => false,
                        };
                        if env_match && lock_match && repo_match && old_arch == target_arch {
                            let _ = self.inner.delete_sandbox_api(&old.name, false).await;
                            if let Some(old_snap) = old.current_snapshot_id
                                && old_snap != snap.id
                            {
                                let ignore = HashSet::new();
                                self.inner
                                    .delete_snapshot_if_unreferenced(&old_snap, &ignore)
                                    .await;
                            }
                        }
                    }
                }

                Ok(SnapshotRef {
                    id: SnapshotId(snap.id),
                    tag: format!("vercel:deps:{}", sandbox_id.0),
                    env_hash: meta.env_hash.clone(),
                    arch: meta.arch,
                })
            }
            SnapshotKind::Base | SnapshotKind::BaseIntermediate => {
                Err(ProviderError::Unsupported {
                    provider: "vercel",
                    operation:
                        "capturing Base Snapshot via capture_snapshot (use ensure_base_snapshot)"
                            .into(),
                })
            }
        }
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let (sandboxes, active_snaps) = tokio::try_join!(
            self.inner.list_managed_sandboxes_all(),
            self.inner.list_active_snapshots_map(),
        )?;

        let mut results: Vec<SnapshotInfo> = Vec::new();
        for sb in &sandboxes {
            let Some(ref snap_id) = sb.current_snapshot_id else {
                continue;
            };
            let Some(snap) = active_snaps.get(snap_id) else {
                continue;
            };
            let Some(info) = self.inner.dto_to_snapshot_info(sb, snap) else {
                continue;
            };
            if let Some(k) = filter.kind
                && info.kind != k
            {
                continue;
            }
            if !filter.include_intermediate && info.kind == SnapshotKind::BaseIntermediate {
                continue;
            }
            if let Some(ref eh) = filter.env_hash
                && !hash_prefix_matches(&info.env_hash, eh)
            {
                continue;
            }
            if let Some(ref repo) = filter.repo
                && !info
                    .repo
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, repo))
            {
                continue;
            }
            if let Some(ref lh) = filter.lock_hash
                && !info
                    .lock_hash
                    .as_deref()
                    .is_some_and(|l| hash_prefix_matches(l, lh))
            {
                continue;
            }
            if let Some(arch) = filter.arch
                && info.arch != Some(arch)
            {
                continue;
            }
            results.push(info);
        }

        // Deduplicate any generation-scoped Saved Snapshots by `name` and any superseded
        // Deps Snapshots by `(repo, env_hash, lock_hash, arch)`, keeping the newest `created_at`.
        let mut best_saved: HashMap<String, usize> = HashMap::new();
        let mut best_deps: HashMap<
            (Option<String>, String, Option<String>, Option<TargetArch>),
            usize,
        > = HashMap::new();
        let mut deduped: Vec<SnapshotInfo> = Vec::with_capacity(results.len());
        for info in results {
            if info.kind == SnapshotKind::Saved
                && let Some(ref name) = info.name
            {
                if let Some(&idx) = best_saved.get(name) {
                    if info.created_at >= deduped[idx].created_at {
                        deduped[idx] = info;
                    }
                    continue;
                }
                best_saved.insert(name.clone(), deduped.len());
            } else if info.kind == SnapshotKind::Deps {
                let key = (
                    info.repo.clone(),
                    info.env_hash.clone(),
                    info.lock_hash.clone(),
                    info.arch,
                );
                if let Some(&idx) = best_deps.get(&key) {
                    if info.created_at >= deduped[idx].created_at {
                        deduped[idx] = info;
                    }
                    continue;
                }
                best_deps.insert(key, deduped.len());
            }
            deduped.push(info);
        }

        Ok(deduped)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let (raw_snap_id, anchor_opt) = split_snapshot_id(&id.0);
        let sandboxes = self.inner.list_managed_sandboxes_all().await?;

        // A `sbx:*` Sandbox actively references `raw_snap_id` only via its effective active
        // snapshot (`currentSnapshotId.or(sourceSnapshotId)`), NOT historical `sourceSnapshotId`
        // once it has moved onto a newer `currentSnapshotId`.
        let sbx_in_use = sandboxes
            .iter()
            .any(|sb| is_sbx_role(sb) && effective_sandbox_snapshot_id(sb) == Some(raw_snap_id));

        if let Some(target_anchor) = anchor_opt {
            let Some(anchor) = sandboxes
                .iter()
                .find(|sb| is_snap_role(sb) && sb.name == target_anchor)
            else {
                return Err(ProviderError::SnapshotNotFound(id.0.clone()));
            };
            self.inner.delete_sandbox_api(&anchor.name, false).await?;

            // Only delete the underlying Vercel snapshot if no remaining `snap:*` anchor
            // and no active `sbx:*` sandbox still references `raw_snap_id`.
            let other_snap_anchor_refs = sandboxes.iter().any(|sb| {
                is_snap_role(sb)
                    && sb.name != target_anchor
                    && effective_sandbox_snapshot_id(sb) == Some(raw_snap_id)
            });
            if !sbx_in_use && !other_snap_anchor_refs {
                let _ = self.inner.delete_snapshot_api(raw_snap_id).await;
            }
            return Ok(());
        }

        if sbx_in_use {
            return Err(ProviderError::SnapshotInUse(id.0.clone()));
        }

        let target_anchors: Vec<&NamedSandboxDto> = sandboxes
            .iter()
            .filter(|sb| {
                let role = sb
                    .tags
                    .as_ref()
                    .and_then(|t| t.get(TAG_ROLE))
                    .map(String::as_str);
                matches!(role, Some(ROLE_SNAP_BASE | ROLE_SNAP_DEPS))
                    && effective_sandbox_snapshot_id(sb) == Some(raw_snap_id)
            })
            .collect();

        let saved_anchor_refs = sandboxes.iter().any(|sb| {
            sb.tags
                .as_ref()
                .and_then(|t| t.get(TAG_ROLE))
                .is_some_and(|r| r == ROLE_SNAP_SAVED)
                && effective_sandbox_snapshot_id(sb) == Some(raw_snap_id)
        });

        if target_anchors.is_empty() && !saved_anchor_refs {
            let live = self
                .inner
                .get_snapshot_api(raw_snap_id)
                .await?
                .is_some_and(|s| s.status.eq_ignore_ascii_case("created"));
            if !live {
                return Err(ProviderError::SnapshotNotFound(id.0.clone()));
            }
        }

        for anchor in &target_anchors {
            self.inner.delete_sandbox_api(&anchor.name, false).await?;
        }
        if !saved_anchor_refs {
            self.inner.delete_snapshot_api(raw_snap_id).await?;
        }
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "vercel",
                operation: "`run.docker = \"host\"` (hosted Vercel Sandboxes are Firecracker \
                    microVMs with no host Docker socket; use `docker = \"dind\"`)"
                    .into(),
            });
        }
        let profile = validate_vercel_resources(&req.resources, false)?;
        let eff_idle_minutes = req
            .runtime_policy
            .as_ref()
            .map(|p| p.idle_minutes)
            .unwrap_or_else(|| self.inner.effective_idle_minutes());
        validate_vercel_idle_minutes(eff_idle_minutes, &self.inner.config.rig_name)
            .map_err(ProviderError::InvalidResource)?;

        let plan = self.inner.ensure_plan().await;
        let desired_idle_ms = eff_idle_minutes
            .saturating_mul(60_000)
            .min(plan.max_session_ms());

        let (name, role, persistent) = match req.kind {
            SandboxKind::Sandbox => (
                format_worktree_sandbox_name(&req.worktree_hash, &next_hex_nonce(6)),
                ROLE_SBX_SANDBOX,
                true,
            ),
            SandboxKind::Isolated => (
                format_isolated_sandbox_name(&req.worktree_hash, &next_hex_nonce(8)),
                ROLE_SBX_ISOLATED,
                false,
            ),
            SandboxKind::Builder => (
                format_builder_sandbox_name(&next_hex_nonce(12)),
                ROLE_SBX_BUILDER,
                false,
            ),
        };

        let img8 = base_image_hash8(&self.inner.config.base_image);
        let mut tags = BTreeMap::new();
        tags.insert(TAG_MANAGED.to_string(), "true".to_string());
        tags.insert(TAG_ROLE.to_string(), role.to_string());
        tags.insert(
            TAG_META.to_string(),
            encode_meta_tag(
                &req.snapshot.env_hash,
                (!req.lock_hash.is_empty()).then_some(req.lock_hash.as_str()),
                (!req.repo_id.is_empty()).then_some(req.repo_id.as_str()),
                req.snapshot.arch,
                req.docker_mode,
                img8.as_deref(),
                Some(profile.vcpus),
                false,
            ),
        );
        tags.insert(
            TAG_WT.to_string(),
            encode_wt_tag(&req.worktree_hash, &req.worktree_path),
        );

        let timeout_ms = if req.kind == SandboxKind::Builder {
            self.inner
                .limits
                .build
                .as_millis()
                .min(u128::from(plan.max_session_ms())) as u64
        } else {
            desired_idle_ms
        };

        let (raw_snap_id, _anchor) = split_snapshot_id(&req.snapshot.id.0);
        let body = CreateSandboxBody {
            project_id: self.inner.config.project.clone(),
            name: name.clone(),
            region: self.inner.config.region.clone(),
            architecture: arch_token(req.snapshot.arch).to_string(),
            image: None,
            source: Some(SandboxSourceBody {
                source_type: "snapshot",
                snapshot_id: raw_snap_id.to_string(),
            }),
            resources: VercelResourcesBody {
                vcpus: profile.vcpus,
                memory: profile.memory_mib,
            },
            timeout: timeout_ms.max(60_000),
            persistent,
            snapshot_expiration: self.inner.snapshot_expiration_ms(),
            keep_last_snapshots: None,
            tags,
        };

        let created = self.inner.create_sandbox_api(&body).await?;
        self.inner.cache_session_from_dto_with_idle(
            &created.sandbox,
            created.session.as_ref(),
            Some(desired_idle_ms.max(60_000)),
        );

        let Some(info) = self.inner.dto_to_sandbox_info(&created.sandbox, None) else {
            self.inner.best_effort_cleanup_sandbox(&name).await;
            return Err(ProviderError::Transport(format!(
                "created Vercel Sandbox `{name}` did not carry expected offrig tags"
            )));
        };
        Ok(info)
    }

    async fn rollback_sandbox(
        &self,
        existing_sandbox: Option<&SandboxId>,
        _snapshot: &SnapshotInfo,
        req: &CreateSandboxReq,
    ) -> Result<SandboxInfo, ProviderError> {
        // Validate `req` and target snapshot liveness BEFORE deleting any existing Sandbox.
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "vercel",
                operation: "`run.docker = \"host\"` (hosted Vercel Sandboxes are Firecracker \
                    microVMs with no host Docker socket; use `docker = \"dind\"`)"
                    .into(),
            });
        }
        validate_vercel_resources(&req.resources, false)?;
        if let Some(ref policy) = req.runtime_policy {
            validate_vercel_idle_minutes(policy.idle_minutes, &self.inner.config.rig_name)
                .map_err(ProviderError::InvalidResource)?;
        }
        let (raw_snap_id, _anchor) = split_snapshot_id(&req.snapshot.id.0);
        let snap_alive = self
            .inner
            .get_snapshot_api(raw_snap_id)
            .await?
            .is_some_and(|s| s.status.eq_ignore_ascii_case("created"));
        if !snap_alive {
            return Err(ProviderError::SnapshotNotFound(format!(
                "{raw_snap_id} (target rollback snapshot expired or deleted)"
            )));
        }

        if let Some(existing) = existing_sandbox {
            self.delete_sandbox(existing).await?;
        }
        let created = self.create_sandbox(req).await?;
        if let Err(err) = self.start_sandbox(&created.id).await {
            self.inner.best_effort_cleanup_sandbox(&created.id.0).await;
            return Err(err);
        }
        Ok(created)
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let lock = self.inner.sandbox_lock(&id.0);
        let _guard = lock.lock().await;
        self.inner.start_sandbox_locked(id).await
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let lock = self.inner.sandbox_lock(&id.0);
        let _guard = lock.lock().await;
        self.inner.stop_sandbox_locked(id).await
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let lock = self.inner.sandbox_lock(&id.0);
        let guard = lock.lock().await;

        let Some(got) = self.inner.get_sandbox_optional(&id.0).await? else {
            self.inner.clear_cached_session(&id.0);
            drop(guard);
            self.inner.remove_sandbox_lock(&id.0);
            return Ok(());
        };
        let sb = &got.sandbox;

        // Do NOT delete a Builder that was promoted in-place into a `snap:deps` anchor (G3).
        if sb
            .tags
            .as_ref()
            .and_then(|t| t.get(TAG_ROLE))
            .is_some_and(|r| r == ROLE_SNAP_DEPS)
        {
            self.inner.clear_cached_session(&id.0);
            drop(guard);
            self.inner.remove_sandbox_lock(&id.0);
            return Ok(());
        }

        let prev_snap = effective_sandbox_snapshot_id(sb).map(str::to_string);
        self.inner.delete_sandbox_api(&id.0, true).await?;
        self.inner.clear_cached_session(&id.0);

        // Best-effort explicit ref-check + delete of orphaned Worktree-only snapshot (G3).
        if let Some(snap_id) = prev_snap {
            let mut ignore = HashSet::new();
            ignore.insert(id.0.as_str());
            self.inner
                .delete_snapshot_if_unreferenced(&snap_id, &ignore)
                .await;
        }
        drop(guard);
        self.inner.remove_sandbox_lock(&id.0);
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        let profile = validate_vercel_resources(resources, true)?;
        let lock = self.inner.sandbox_lock(&id.0);
        let _guard = lock.lock().await;

        let got = self.inner.get_sandbox(&id.0, false).await?;
        let was_running = got.sandbox.status.eq_ignore_ascii_case("running");

        if was_running {
            self.inner.stop_sandbox_locked(id).await?;
        }

        let mut updated_tags = got.sandbox.tags.clone();
        if let Some(ref mut t) = updated_tags {
            t.remove(TAG_WARN);
            if let Some(meta_raw) = t.get(TAG_META).cloned() {
                let mut kv = parse_kv_tag(&meta_raw);
                kv.insert("c".to_string(), profile.vcpus.to_string());
                let rebuilt: String = kv
                    .into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(";");
                t.insert(
                    TAG_META.to_string(),
                    truncate_utf8_bytes(&rebuilt, MAX_TAG_VALUE_BYTES).to_string(),
                );
            }
        }

        if let Err(err) = self
            .inner
            .patch_sandbox(
                &id.0,
                &PatchSandboxBody {
                    resources: Some(VercelResourcesBody {
                        vcpus: profile.vcpus,
                        memory: profile.memory_mib,
                    }),
                    keep_last_snapshots: Some(None),
                    tags: updated_tags,
                    ..Default::default()
                },
            )
            .await
        {
            if was_running {
                let _ = self.inner.start_sandbox_locked(id).await;
            }
            return Err(err);
        }

        if was_running {
            self.inner.start_sandbox_locked(id).await?;
        }

        let refreshed = self.inner.get_sandbox(&id.0, false).await?;
        self.inner
            .dto_to_sandbox_info(&refreshed.sandbox, None)
            .ok_or_else(|| {
                ProviderError::Transport(format!(
                    "resized Vercel Sandbox `{}` missing offrig metadata tags",
                    id.0
                ))
            })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let raw_sandboxes = self.inner.list_managed_sandboxes_all().await?;

        // Only fetch snapshots if at least one stopped Worktree Sandbox is present.
        let needs_snapshot_check = raw_sandboxes.iter().any(|sb| {
            let is_wt = sb
                .tags
                .as_ref()
                .and_then(|t| t.get(TAG_ROLE))
                .is_some_and(|r| r == ROLE_SBX_SANDBOX);
            let is_stopped = sb.status.eq_ignore_ascii_case("stopped")
                || sb.status.eq_ignore_ascii_case("stopping");
            let same_region = sb
                .region
                .as_deref()
                .is_none_or(|r| r.eq_ignore_ascii_case(&self.inner.config.region));
            is_wt && is_stopped && same_region
        });
        let active_snaps = if needs_snapshot_check {
            Some(self.inner.list_active_snapshots_map().await?)
        } else {
            None
        };

        let mut out = Vec::new();
        for sb in &raw_sandboxes {
            let Some(info) = self.inner.dto_to_sandbox_info(sb, active_snaps.as_ref()) else {
                continue;
            };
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
                && !hash_prefix_matches(&info.worktree_hash, wt)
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
        let got = self.inner.get_sandbox(&id.0, false).await?;
        let sb = &got.sandbox;
        if !sb.status.eq_ignore_ascii_case("running") {
            return Err(ProviderError::Transport(format!(
                "Vercel Sandbox `{}` is not running (status={}); call `start_sandbox` first",
                id.0, sb.status
            )));
        }
        let sid = got
            .session
            .as_ref()
            .map(|s| s.id.clone())
            .or_else(|| sb.current_session_id.clone())
            .ok_or_else(|| {
                ProviderError::Transport(format!(
                    "Vercel Sandbox `{}` is running without an active session ID",
                    id.0
                ))
            })?;
        self.inner.cache_session_from_dto(sb, got.session.as_ref());

        let (arch, docker_mode) = {
            let map = self
                .inner
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.get(&id.0)
                .map(|c| (c.arch, c.docker_mode))
                .unwrap_or((TargetArch::X86_64, DockerMode::Off))
        };

        let sidecar = self.inner.locate_sidecar(arch)?;

        // Fast warm path first (zero upload / zero extra control-plane calls when warm).
        if let Some(stream) = self
            .inner
            .try_open_interactive_worker_stream(&id.0, &sid, &sidecar.fingerprint, docker_mode)
            .await?
        {
            return Ok(stream);
        }

        // Cold / stale path: upload sidecar via `POST /fs/write`, atomic `flock` install,
        // `stop-supervisor --if-stale`, launch `offrigd supervisor --background`, then retry.
        self.inner
            .provision_worker_and_supervisor(&id.0, &sid, &sidecar, docker_mode)
            .await?;

        self.inner
            .try_open_interactive_worker_stream(&id.0, &sid, &sidecar.fingerprint, docker_mode)
            .await?
            .ok_or_else(|| {
                ProviderError::WorkerSidecar(format!(
                    "Vercel Sandbox `{}` remained cold after installing `offrigd` and starting supervisor",
                    id.0
                ))
            })
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        normalize_vercel_resource_spec(spec)
    }

    fn supports_shared_snapshots(&self) -> bool {
        true
    }

    fn lease_refresh_interval(&self) -> Option<Duration> {
        if let Some(d) = self.inner.config.lease_refresh_override {
            return Some(d);
        }
        let rig_secs = self.inner.effective_idle_minutes().saturating_mul(60);
        let active_min = self.inner.min_active_timeout_secs.load(Ordering::Relaxed);
        let eff_secs = if active_min > 0 {
            rig_secs.min(active_min)
        } else {
            rig_secs
        };
        let half = (eff_secs / 2).clamp(15, 300);
        Some(Duration::from_secs(half))
    }

    async fn refresh_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let cached = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id.0)
            .cloned();

        let (sid, started_at_ms, current_timeout_ms, cached_desired_ms) = match cached {
            Some(c) => (
                c.session_id,
                c.started_at_ms,
                c.timeout_ms,
                c.desired_idle_ms,
            ),
            None => {
                let got = self.inner.get_sandbox(&id.0, false).await?;
                if !got.sandbox.status.eq_ignore_ascii_case("running") {
                    return Ok(());
                }
                self.inner
                    .cache_session_from_dto(&got.sandbox, got.session.as_ref());
                let Some(c) = self
                    .inner
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id.0)
                    .cloned()
                else {
                    return Ok(());
                };
                (
                    c.session_id,
                    c.started_at_ms,
                    c.timeout_ms,
                    c.desired_idle_ms,
                )
            }
        };

        let plan = self.inner.ensure_plan().await;
        let plan_max_ms = plan.max_session_ms();
        let now_ms = now_epoch_ms();
        let elapsed_ms = now_ms.saturating_sub(started_at_ms);
        let remaining_ms = current_timeout_ms.saturating_sub(elapsed_ms);
        let desired_idle_ms = cached_desired_ms.min(plan_max_ms);
        let needed = desired_idle_ms.saturating_sub(remaining_ms);
        let headroom = plan_max_ms.saturating_sub(current_timeout_ms);
        let extension = needed.min(headroom);

        if extension < MIN_EXTEND_TIMEOUT_MS {
            return Ok(());
        }

        let path = format!(
            "/v2/sandboxes/sessions/{}/extend-timeout",
            percent_encode(&sid)
        );
        let query = self.inner.project_id_query();
        let body = ExtendTimeoutBody {
            duration: extension,
        };
        let (status, bytes) = self
            .inner
            .send_json(
                Method::POST,
                &path,
                &query,
                Some(&body),
                self.inner.limits.http_budget(),
                "POST /v2/sandboxes/sessions/{sid}/extend-timeout",
            )
            .await?;
        if !status.is_success() {
            return Err(self.inner.map_http_error(
                "POST /v2/sandboxes/sessions/{sid}/extend-timeout",
                status,
                &bytes,
                Some(("sandbox", &id.0)),
            ));
        }

        let new_timeout = serde_json::from_slice::<ExtendTimeoutResponse>(&bytes)
            .ok()
            .and_then(|r| r.session)
            .and_then(|s| s.timeout)
            .unwrap_or_else(|| current_timeout_ms.saturating_add(extension));
        let mut map = self
            .inner
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&id.0)
            && entry.session_id == sid
        {
            entry.timeout_ms = new_timeout;
        }
        Ok(())
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let plan_info = {
            let cached = self
                .inner
                .plan_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            match cached {
                Some(c) => c,
                None => self.inner.discover_plan().await,
            }
        };
        let note = match plan_info.plan {
            VercelPlan::Hobby => Some((
                true,
                format!(
                    "Vercel Hobby plan (region={}): max 4 vCPU / 8192 MiB RAM, 45 min max session \
                     duration, 15 GB active snapshot storage cap, 10 concurrent running sandboxes",
                    self.inner.config.region
                ),
                Some(
                    "Upgrade to Pro for 24 h sessions and 8 vCPU / 16 GiB RAM, or prune unused \
                     snapshots with `offrig snap prune` to stay under Hobby's 15 GB active cap."
                        .to_string(),
                ),
            )),
            VercelPlan::Pro | VercelPlan::Enterprise => Some((
                false,
                format!(
                    "Vercel {} plan (region={}): max {} vCPU / {} MiB RAM, 24 h max session duration",
                    plan_info.plan.as_str(),
                    self.inner.config.region,
                    plan_info.plan.max_cpu(),
                    plan_info.plan.max_memory_mib(),
                ),
                None,
            )),
            VercelPlan::Unknown => Some((
                false,
                format!(
                    "Vercel Sandbox (region={}; plan could not be determined from token scope)",
                    self.inner.config.region
                ),
                None,
            )),
        };
        Ok(ProviderDiagnostics {
            start_blocked: None,
            compatibility_note: note,
            gateway_image_digest: None,
        })
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_vercel_saved_snapshot_name(name)
    }

    fn secret_session_tainter(&self) -> Option<Arc<dyn SecretSessionTainter>> {
        Some(Arc::new(VercelSecretSessionTainter {
            inner: Arc::clone(&self.inner),
        }))
    }
}

// ---------------------------------------------------------------------------
// Helpers: bootstrap script, URL derivation, CBOR-seq / JSON command decoding
// ---------------------------------------------------------------------------

fn parse_sandbox_envelope(bytes: &[u8], name: &str) -> Result<GetSandboxResponse, ProviderError> {
    if let Ok(env) = serde_json::from_slice::<GetSandboxResponse>(bytes) {
        return Ok(env);
    }
    let sandbox: NamedSandboxDto = serde_json::from_slice(bytes).map_err(|err| {
        ProviderError::Transport(format!("invalid Vercel sandbox JSON for `{name}`: {err}"))
    })?;
    Ok(GetSandboxResponse {
        sandbox,
        session: None,
    })
}

fn render_pre_snapshot_secret_scan_script(timeout_secs: u64, require_supervisor: bool) -> String {
    let missing_action = if require_supervisor {
        "echo 'offrigd or supervisor socket missing on tainted/active sandbox' >&2; exit 12"
            .to_string()
    } else {
        format!(
            "if [ -e {SUPERVISOR_STARTED_MARKER} ] || [ -S {SUPERVISOR_REMOTE_SOCKET} ]; then \
               echo 'offrigd supervisor socket missing after supervisor started in this boot' >&2; exit 12; \
             fi; \
             printf '{{\"clean\":true,\"matches\":[],\"skipped_unstarted\":true}}\\n'"
        )
    };
    format!(
        "if [ -S {SUPERVISOR_REMOTE_SOCKET} ] && [ -x {WORKER_REMOTE_PATH} ]; then \
           exec {WORKER_REMOTE_PATH} secret-scan --socket {SUPERVISOR_REMOTE_SOCKET} \
             --timeout-secs {timeout_secs} --json; \
         else \
           {missing_action}; \
         fi"
    )
}

fn vercel_env_bootstrap_script() -> String {
    format!(
        "set -eu\n\
         mkdir -p /workspace /home/ubuntu /var/cache/offrig/cargo /var/cache/offrig/npm \
         /var/cache/offrig/pnpm-home /var/cache/offrig/pnpm-store /var/cache/offrig/uv \
         /var/cache/offrig/pip /var/cache/offrig/go/pkg/mod /var/cache/offrig/turbo \
         /var/cache/offrig/mise /var/cache/offrig/mise-cache /var/lib/offrig /run/offrig \
         /usr/local/lib/offrig\n\
         chown 0:0 /usr/local/lib/offrig\n\
         chmod 0755 /usr/local/lib/offrig\n\
         chown -R {WORKER_UID_GID} /workspace /home/ubuntu /var/cache/offrig /var/lib/offrig\n\
         cat <<'OFFRIG_ENV_EOF' > {WORKER_ENV_SH_PATH}\n\
         {VERCEL_ENV_SH}\
         OFFRIG_ENV_EOF\n\
         chmod 0644 {WORKER_ENV_SH_PATH}\n\
         ln -sf {WORKER_ENV_SH_PATH} /etc/profile.d/offrig.sh\n"
    )
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn derive_interactive_urls(raw_url: &str, token: &str) -> Result<(String, String), ProviderError> {
    let parsed = reqwest::Url::parse(raw_url).map_err(|err| {
        ProviderError::Transport(format!("invalid Vercel /interactive URL: {err}"))
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        ProviderError::Transport("Vercel /interactive URL missing host".to_string())
    })?;
    let host_port = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let (http_scheme, ws_scheme) = match parsed.scheme() {
        "https" | "wss" => ("https", "wss"),
        "http" | "ws" => {
            if !is_loopback_host(host) {
                return Err(ProviderError::Transport(format!(
                    "refusing plaintext `{}` Vercel /interactive URL for non-loopback host `{host}` \
                     (HTTPS/WSS is required outside localhost)",
                    parsed.scheme()
                )));
            }
            ("http", "ws")
        }
        other => {
            return Err(ProviderError::Transport(format!(
                "unsupported Vercel /interactive URL scheme `{other}`"
            )));
        }
    };
    let health_url = format!("{http_scheme}://{host_port}/health");
    let path = parsed.path();
    let sep = if parsed.query().is_some() { "&" } else { "?" };
    let existing_q = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
    let ws_url = format!(
        "{ws_scheme}://{host_port}{path}{existing_q}{sep}token={}",
        percent_encode(token)
    );
    Ok((health_url, ws_url))
}

fn effective_sandbox_snapshot_id(sb: &NamedSandboxDto) -> Option<&str> {
    sb.current_snapshot_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| sb.source_snapshot_id.as_deref().filter(|s| !s.is_empty()))
}

fn resolve_sandbox_compute(sb: &NamedSandboxDto) -> (Option<u32>, Option<u64>, Option<TargetArch>) {
    let meta = sb
        .tags
        .as_ref()
        .and_then(|t| t.get(TAG_META))
        .map(|v| parse_kv_tag(v))
        .unwrap_or_default();
    let cpu = sb
        .resources
        .as_ref()
        .and_then(|r| r.vcpus)
        .or(sb.vcpus)
        .or_else(|| meta.get("c").and_then(|v| v.parse::<u32>().ok()));
    let memory = sb
        .resources
        .as_ref()
        .and_then(|r| r.memory)
        .or(sb.memory)
        .or_else(|| cpu.map(|c| u64::from(c) * VERCEL_MEMORY_MIB_PER_VCPU));
    let arch = sb
        .architecture
        .as_deref()
        .or_else(|| meta.get("ar").map(String::as_str))
        .and_then(parse_arch_token);
    (cpu, memory, arch)
}

fn split_snapshot_id(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('@') {
        Some((snap, anchor)) if !snap.is_empty() && !anchor.is_empty() => (snap, Some(anchor)),
        _ => (raw, None),
    }
}

fn is_sbx_role(sb: &NamedSandboxDto) -> bool {
    sb.tags
        .as_ref()
        .and_then(|t| t.get(TAG_ROLE))
        .is_some_and(|r| r.starts_with("sbx:"))
}

fn is_snap_role(sb: &NamedSandboxDto) -> bool {
    sb.tags
        .as_ref()
        .and_then(|t| t.get(TAG_ROLE))
        .is_some_and(|r| r.starts_with("snap:"))
}

fn parse_optional_positive_usize_env(var: &'static str) -> Result<Option<usize>, ProviderError> {
    let Ok(raw) = std::env::var(var) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<usize>() {
        Ok(v) if v > 0 => Ok(Some(v)),
        _ => Err(ProviderError::InvalidEnv {
            env_var: var,
            value: raw,
            reason: "expected a positive integer page count (>= 1)".to_string(),
        }),
    }
}

fn parse_curated_dockerfile_arg(arg_name: &str, fallback: &str) -> String {
    let prefix = format!("ARG {arg_name}=");
    for line in CURATED_UBUNTU_2404_DOCKERFILE.lines() {
        if let Some(rest) = line.trim().strip_prefix(&prefix) {
            let val = rest.trim().trim_matches('"');
            if !val.is_empty() {
                return val.to_string();
            }
        }
    }
    fallback.to_string()
}

fn infer_team_from_jwt(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = base64url_decode(payload_b64)?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("owner_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn format_secret_scan_leak_detail(stdout: &[u8], stderr: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(stdout)
        && let Some(matches) = val.get("matches").and_then(|m| m.as_array())
        && !matches.is_empty()
    {
        let items: Vec<String> = matches
            .iter()
            .take(10)
            .filter_map(|m| {
                let path = m.get("path")?.as_str()?;
                let name = m.get("secret_name")?.as_str()?;
                Some(format!("{path} (secret: {name})"))
            })
            .collect();
        if !items.is_empty() {
            return format!("{} leaked file(s): {}", matches.len(), items.join(", "));
        }
    }
    let err = String::from_utf8_lossy(stderr).trim().to_string();
    if !err.is_empty() {
        err
    } else {
        "secret match detected in sandbox filesystem".to_string()
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn json_cursor_to_string(v: serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_timestamp_ms(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => {
            if let Ok(ms) = s.parse::<u64>() {
                return Some(ms);
            }
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .ok()
                .map(|dt| (dt.unix_timestamp_nanos() / 1_000_000) as u64)
        }
        _ => None,
    }
}

fn json_timestamp_iso(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => {
            let ms = n.as_i64()?;
            let dt =
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()?;
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        }
        _ => None,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal RFC 8742 CBOR-seq + JSON/NDJSON decoder for `POST /cmd` (`E1b`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum CborVal<'a> {
    Uint(u64),
    NegInt(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<CborVal<'a>>),
    Map(Vec<(CborVal<'a>, CborVal<'a>)>),
    Null,
    Bool,
    Float,
}

fn take_cbor_bytes<'a>(
    input: &'a [u8],
    pos: &mut usize,
    len: usize,
    overflow_msg: &str,
    eof_msg: &str,
) -> Result<&'a [u8], String> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| overflow_msg.to_string())?;
    if end > input.len() {
        return Err(eof_msg.to_string());
    }
    let slice = &input[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_cbor_head(input: &[u8], pos: &mut usize) -> Result<(u8, u64), String> {
    if *pos >= input.len() {
        return Err("unexpected EOF in CBOR header".to_string());
    }
    let b = input[*pos];
    *pos += 1;
    let major = b >> 5;
    let ai = b & 0x1f;
    let val = match ai {
        0..=23 => u64::from(ai),
        24 => {
            if *pos >= input.len() {
                return Err("unexpected EOF in 1-byte CBOR arg".to_string());
            }
            let v = u64::from(input[*pos]);
            *pos += 1;
            v
        }
        25 => {
            let bytes = take_cbor_bytes(
                input,
                pos,
                2,
                "CBOR header offset overflow",
                "unexpected EOF in 2-byte CBOR arg",
            )?;
            let v = u16::from_be_bytes([bytes[0], bytes[1]]);
            u64::from(v)
        }
        26 => {
            let bytes = take_cbor_bytes(
                input,
                pos,
                4,
                "CBOR header offset overflow",
                "unexpected EOF in 4-byte CBOR arg",
            )?;
            let v = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            u64::from(v)
        }
        27 => {
            let bytes = take_cbor_bytes(
                input,
                pos,
                8,
                "CBOR header offset overflow",
                "unexpected EOF in 8-byte CBOR arg",
            )?;
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        }
        31 => u64::MAX, // indefinite length marker
        _ => return Err(format!("unsupported CBOR additional info {ai}")),
    };
    Ok((major, val))
}

fn decode_cbor_item<'a>(
    input: &'a [u8],
    pos: &mut usize,
    depth: usize,
) -> Result<CborVal<'a>, String> {
    if depth > 16 {
        return Err("CBOR nesting depth limit exceeded".to_string());
    }
    let (major, arg) = read_cbor_head(input, pos)?;
    match major {
        0 => Ok(CborVal::Uint(arg)),
        1 => {
            let n = i64::try_from(arg).map(|v| -1 - v).unwrap_or(i64::MIN);
            Ok(CborVal::NegInt(n))
        }
        2 => {
            if arg == u64::MAX {
                return Err("indefinite-length CBOR byte string unsupported".to_string());
            }
            let len = usize::try_from(arg).map_err(|_| "CBOR byte string length overflow")?;
            let slice = take_cbor_bytes(
                input,
                pos,
                len,
                "CBOR byte string length overflow",
                "unexpected EOF in CBOR byte string",
            )?;
            Ok(CborVal::Bytes(slice))
        }
        3 => {
            if arg == u64::MAX {
                return Err("indefinite-length CBOR text string unsupported".to_string());
            }
            let len = usize::try_from(arg).map_err(|_| "CBOR text string length overflow")?;
            let raw = take_cbor_bytes(
                input,
                pos,
                len,
                "CBOR text string length overflow",
                "unexpected EOF in CBOR text string",
            )?;
            let slice = std::str::from_utf8(raw)
                .map_err(|e| format!("invalid UTF-8 in CBOR text string: {e}"))?;
            Ok(CborVal::Text(slice))
        }
        4 => {
            let mut items = Vec::new();
            if arg == u64::MAX {
                while *pos < input.len() && input[*pos] != 0xff {
                    items.push(decode_cbor_item(input, pos, depth + 1)?);
                }
                if *pos >= input.len() {
                    return Err("unterminated indefinite CBOR array".to_string());
                }
                *pos += 1;
            } else {
                let len = usize::try_from(arg).map_err(|_| "CBOR array length overflow")?;
                items.reserve(len.min(64));
                for _ in 0..len {
                    items.push(decode_cbor_item(input, pos, depth + 1)?);
                }
            }
            Ok(CborVal::Array(items))
        }
        5 => {
            let mut pairs = Vec::new();
            if arg == u64::MAX {
                while *pos < input.len() && input[*pos] != 0xff {
                    let k = decode_cbor_item(input, pos, depth + 1)?;
                    let v = decode_cbor_item(input, pos, depth + 1)?;
                    pairs.push((k, v));
                }
                if *pos >= input.len() {
                    return Err("unterminated indefinite CBOR map".to_string());
                }
                *pos += 1;
            } else {
                let len = usize::try_from(arg).map_err(|_| "CBOR map length overflow")?;
                pairs.reserve(len.min(64));
                for _ in 0..len {
                    let k = decode_cbor_item(input, pos, depth + 1)?;
                    let v = decode_cbor_item(input, pos, depth + 1)?;
                    pairs.push((k, v));
                }
            }
            Ok(CborVal::Map(pairs))
        }
        6 => decode_cbor_item(input, pos, depth + 1), // skip CBOR semantic tag
        7 => match arg {
            20 | 21 => Ok(CborVal::Bool),
            22 | 23 => Ok(CborVal::Null),
            _ => Ok(CborVal::Float),
        },
        _ => Err(format!("invalid CBOR major type {major}")),
    }
}

/// Decode RFC 8742 CBOR sequence returned by Vercel `POST /cmd` with `logs: true`:
/// - `[1, bstr]` -> stdout bytes
/// - `[2, bstr]` -> stderr bytes
/// - `[3, map]`  -> stream error
/// - `[128, map]` -> command status object (`exitCode`)
pub(crate) fn decode_cbor_cmd_stream(bytes: &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let mut pos = 0usize;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;

    while pos < bytes.len() {
        let item = decode_cbor_item(bytes, &mut pos, 0)?;
        let CborVal::Array(mut elems) = item else {
            continue;
        };
        if elems.len() < 2 {
            continue;
        }
        let payload = elems.remove(1);
        let tag = match elems.remove(0) {
            CborVal::Uint(n) => n,
            _ => continue,
        };
        match tag {
            1 => match payload {
                CborVal::Bytes(b) => stdout.extend_from_slice(b),
                CborVal::Text(s) => stdout.extend_from_slice(s.as_bytes()),
                _ => {}
            },
            2 => match payload {
                CborVal::Bytes(b) => stderr.extend_from_slice(b),
                CborVal::Text(s) => stderr.extend_from_slice(s.as_bytes()),
                _ => {}
            },
            3 => {
                if let CborVal::Map(pairs) = payload {
                    for (k, v) in pairs {
                        if matches!(k, CborVal::Text("message"))
                            && let CborVal::Text(msg) = v
                        {
                            return Err(format!("Vercel command stream error: {msg}"));
                        }
                    }
                }
                return Err("Vercel command stream returned error frame".to_string());
            }
            128 => {
                if let CborVal::Map(pairs) = payload {
                    for (k, v) in pairs {
                        if matches!(k, CborVal::Text("exitCode")) {
                            match v {
                                CborVal::Uint(n) => exit_code = Some(n as i32),
                                CborVal::NegInt(n) => exit_code = Some(n as i32),
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let code =
        exit_code.ok_or_else(|| "CBOR-seq command stream ended without exitCode".to_string())?;
    Ok((code, stdout, stderr))
}

fn decode_json_or_ndjson_cmd_response(bytes: &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("command response was not valid UTF-8: {e}"))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("invalid command JSON line: {e}"))?;
        if let Some(cmd) = val.get("command")
            && let Some(ec) = cmd.get("exitCode").and_then(|v| v.as_i64())
        {
            exit_code = Some(ec as i32);
        }
        if let Some(ec) = val.get("exitCode").and_then(|v| v.as_i64()) {
            exit_code = Some(ec as i32);
        }
        if let Some(out) = val.get("stdout").and_then(|v| v.as_str()) {
            stdout.extend_from_slice(out.as_bytes());
        }
        if let Some(err) = val.get("stderr").and_then(|v| v.as_str()) {
            stderr.extend_from_slice(err.as_bytes());
        }
        if let (Some(stream), Some(data)) = (
            val.get("stream").and_then(|v| v.as_str()),
            val.get("data").and_then(|v| v.as_str()),
        ) {
            match stream {
                "stdout" => stdout.extend_from_slice(data.as_bytes()),
                "stderr" => stderr.extend_from_slice(data.as_bytes()),
                _ => {}
            }
        }
    }

    let code =
        exit_code.ok_or_else(|| "JSON/NDJSON command response omitted exitCode".to_string())?;
    Ok((code, stdout, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_validation_and_normalization_enforce_vercel_rules() {
        let default_norm = normalize_vercel_resource_spec(&ResourceSpec::default());
        assert_eq!(default_norm.cpu, Some(2));
        assert_eq!(default_norm.memory_mib, Some(4096));
        assert_eq!(default_norm.disk_mib, None);
        assert_eq!(normalize_vercel_resource_spec(&default_norm), default_norm);

        // Valid profiles: 1, 2, 4, 8 vCPUs with exact 2048 MiB/vCPU or omitted memory.
        assert_eq!(
            validate_vercel_resources(&ResourceSpec::default(), false).unwrap(),
            VercelResourceProfile {
                vcpus: 2,
                memory_mib: 4096,
            }
        );
        assert_eq!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(1),
                    memory_mib: None,
                    disk_mib: None,
                },
                false
            )
            .unwrap(),
            VercelResourceProfile {
                vcpus: 1,
                memory_mib: 2048,
            }
        );
        assert_eq!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: None,
                    memory_mib: Some(8192),
                    disk_mib: None,
                },
                false
            )
            .unwrap(),
            VercelResourceProfile {
                vcpus: 4,
                memory_mib: 8192,
            }
        );

        // Reject cpu=0, odd cpu=3, mismatched memory, and disk > 64 GiB.
        assert!(matches!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(0),
                    ..Default::default()
                },
                false
            ),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(3),
                    memory_mib: Some(6144),
                    disk_mib: None,
                },
                false
            ),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(2),
                    memory_mib: Some(2048),
                    disk_mib: None,
                },
                false
            ),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(2),
                    memory_mib: Some(4096),
                    disk_mib: Some(65_537),
                },
                false
            ),
            Err(ProviderError::InvalidResource(_))
        ));
        assert!(matches!(
            validate_vercel_resources(
                &ResourceSpec {
                    cpu: Some(2),
                    memory_mib: Some(4096),
                    disk_mib: Some(10_240),
                },
                true
            ),
            Err(ProviderError::InvalidResource(_))
        ));
    }

    #[test]
    fn saved_snapshot_name_validator_rejects_dots_and_invalid_chars() {
        assert!(validate_vercel_saved_snapshot_name("clean-snap_1").is_ok());
        assert!(validate_vercel_saved_snapshot_name("A1").is_ok());
        assert!(validate_vercel_saved_snapshot_name("").is_err());
        assert!(validate_vercel_saved_snapshot_name("v1.0").is_err());
        assert!(validate_vercel_saved_snapshot_name("-leading").is_err());
        assert!(validate_vercel_saved_snapshot_name("has space").is_err());
        assert!(validate_vercel_saved_snapshot_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn cbor_seq_decoder_parses_stdout_stderr_and_exit_code() {
        // [1, h'6f7574'] [2, h'657272'] [128, {"exitCode": 0}]
        let mut buf = Vec::new();
        // Item 1: array(2), uint(1), bstr(3) "out"
        buf.extend_from_slice(&[0x82, 0x01, 0x43, b'o', b'u', b't']);
        // Item 2: array(2), uint(2), bstr(3) "err"
        buf.extend_from_slice(&[0x82, 0x02, 0x43, b'e', b'r', b'r']);
        // Item 3: array(2), uint(128) = 0x18 0x80, map(1), tstr(8) "exitCode", uint(0)
        buf.extend_from_slice(&[0x82, 0x18, 0x80, 0xa1, 0x68]);
        buf.extend_from_slice(b"exitCode");
        buf.push(0x00);

        let (code, out, err) = decode_cbor_cmd_stream(&buf).unwrap();
        assert_eq!(code, 0);
        assert_eq!(out, b"out");
        assert_eq!(err, b"err");
    }

    #[test]
    fn saved_anchor_cleanup_does_not_match_hyphen_prefix_siblings() {
        let make_anchor = |name: &str, region: Option<&str>, saved_tag: Option<&str>| {
            let mut tags = BTreeMap::new();
            tags.insert(TAG_ROLE.to_string(), ROLE_SNAP_SAVED.to_string());
            if let Some(st) = saved_tag {
                tags.insert(TAG_SAVED.to_string(), st.to_string());
            }
            NamedSandboxDto {
                name: name.to_string(),
                status: "stopped".to_string(),
                region: region.map(str::to_string),
                architecture: None,
                persistent: Some(true),
                timeout: None,
                snapshot_expiration: None,
                current_session_id: None,
                current_snapshot_id: Some("snap_1".to_string()),
                source_snapshot_id: None,
                resources: None,
                vcpus: None,
                memory: None,
                tags: Some(tags),
                created_at: None,
            }
        };

        // Exact anchor matches with tag and with tag-missing fallback.
        let foo_tagged = make_anchor(
            "offrig-snap-saved-iad1-foo-1a2b3c",
            Some("iad1"),
            Some("n=foo"),
        );
        let foo_untagged = make_anchor("offrig-snap-saved-iad1-foo-1a2b3c", Some("iad1"), None);
        assert!(is_saved_anchor_for_name(&foo_tagged, "iad1", "foo"));
        assert!(is_saved_anchor_for_name(&foo_untagged, "iad1", "foo"));

        // Sibling snapshots sharing hyphen prefix must NEVER match `foo`.
        let foo_bar_tagged = make_anchor(
            "offrig-snap-saved-iad1-foo-bar-9f8e7d",
            Some("iad1"),
            Some("n=foo-bar"),
        );
        let foo_bar_untagged =
            make_anchor("offrig-snap-saved-iad1-foo-bar-9f8e7d", Some("iad1"), None);
        let foo_hex_sibling = make_anchor(
            "offrig-snap-saved-iad1-foo-1a2b3c-deadbe",
            Some("iad1"),
            None,
        );
        assert!(!is_saved_anchor_for_name(&foo_bar_tagged, "iad1", "foo"));
        assert!(!is_saved_anchor_for_name(&foo_bar_untagged, "iad1", "foo"));
        assert!(!is_saved_anchor_for_name(&foo_hex_sibling, "iad1", "foo"));

        // Sibling matches its own exact name, not another region.
        assert!(is_saved_anchor_for_name(&foo_bar_tagged, "iad1", "foo-bar"));
        assert!(is_saved_anchor_for_name(
            &foo_bar_untagged,
            "iad1",
            "foo-bar"
        ));
        assert!(!is_saved_anchor_for_name(&foo_tagged, "sfo1", "foo"));
    }

    #[test]
    fn cbor_decoder_rejects_overflowing_byte_and_text_lengths() {
        // Major 2 (bstr), ai=27 (8-byte arg), length = u64::MAX - 1 (overflows `*pos + len` on 64-bit).
        let mut bstr_overflow = vec![0x5b];
        bstr_overflow.extend_from_slice(&(u64::MAX - 1).to_be_bytes());
        bstr_overflow.extend_from_slice(b"tail");
        let err = decode_cbor_cmd_stream(&bstr_overflow)
            .expect_err("overflowing CBOR byte string length must fail closed");
        assert!(
            err.contains("overflow") || err.contains("EOF"),
            "unexpected error: {err}"
        );

        // Major 3 (tstr), ai=27 (8-byte arg), length = u64::MAX - 1.
        let mut tstr_overflow = vec![0x7b];
        tstr_overflow.extend_from_slice(&(u64::MAX - 1).to_be_bytes());
        tstr_overflow.extend_from_slice(b"tail");
        let err = decode_cbor_cmd_stream(&tstr_overflow)
            .expect_err("overflowing CBOR text string length must fail closed");
        assert!(
            err.contains("overflow") || err.contains("EOF"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn interactive_urls_reject_non_loopback_plaintext_and_split_snapshot_ids() {
        assert!(derive_interactive_urls("http://sb-123.vercel.run/ws/interactive", "tok").is_err());
        assert!(derive_interactive_urls("ws://sb-123.vercel.run/ws/interactive", "tok").is_err());
        let (h, w) =
            derive_interactive_urls("https://sb-123.vercel.run/ws/interactive", "tok").unwrap();
        assert_eq!(h, "https://sb-123.vercel.run/health");
        assert_eq!(w, "wss://sb-123.vercel.run/ws/interactive?token=tok");
        let (lh, lw) =
            derive_interactive_urls("http://127.0.0.1:9999/ws/interactive", "tok").unwrap();
        assert_eq!(lh, "http://127.0.0.1:9999/health");
        assert_eq!(lw, "ws://127.0.0.1:9999/ws/interactive?token=tok");

        assert_eq!(split_snapshot_id("snap_1"), ("snap_1", None));
        assert_eq!(
            split_snapshot_id("snap_1@offrig-snap-saved-iad1-foo-abcdef"),
            ("snap_1", Some("offrig-snap-saved-iad1-foo-abcdef"))
        );
    }

    #[test]
    fn pre_snapshot_secret_scan_script_uses_boot_sentinel_when_optional_and_fails_closed_when_required()
     {
        let optional = render_pre_snapshot_secret_scan_script(60, false);
        let else_optional = optional
            .split_once("else ")
            .expect("script must have else branch")
            .1;
        assert!(
            else_optional.contains(&format!("[ -e {SUPERVISOR_STARTED_MARKER} ]")),
            "optional scan must gate on ephemeral per-boot sentinel: {else_optional}"
        );
        assert!(
            !else_optional.contains(WORKER_REMOTE_PATH),
            "optional scan must NOT fail closed merely because persistent offrigd exists in snapshot: {else_optional}"
        );
        assert!(else_optional.contains("skipped_unstarted"));

        let required = render_pre_snapshot_secret_scan_script(60, true);
        let else_required = required
            .split_once("else ")
            .expect("script must have else branch")
            .1;
        assert!(
            else_required.contains("exit 12") && !else_required.contains("skipped_unstarted"),
            "required scan must unconditionally fail closed with exit 12: {else_required}"
        );
    }
}
