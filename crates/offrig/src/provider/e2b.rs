//! Hosted Firecracker microVM `E2bProvider` implementing [`Provider`] over E2B's
//! control-plane REST API (`https://api.e2b.app`, plus BYOC/self-hosted overrides)
//! and guest `envd` Connect-RPC (`docs/research/e2b.md`, `ADR-0019`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream};
use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER,
};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::config::{
    DEFAULT_REMOTE_IDLE_MINUTES, DockerMode, validate_e2b_idle_minutes,
    validate_e2b_paused_retention_days,
};
use crate::provider::base_image::{
    DAYTONA_RUNTIME_USER_FILE, DOCKER_APT_GPG_FINGERPRINT, base64_encode,
    render_runtime_user_drop_snippet, shell_single_quote,
};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::e2b_connect::{
    ConnectFrame, ProcessEvent, SIGNAL_SIGTERM, decode_start_response, encode_close_stdin_request,
    encode_send_input_request, encode_send_signal_request, encode_start_request,
    try_pop_connect_frame, wrap_connect_frame,
};
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderDiagnostics, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter,
    SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo,
    SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches, http_client_builder,
    parse_optional_timeout_env, repo_id_hash8, repo_id_matches,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const ENV_E2B_HTTP_TIMEOUT_SECS: &str = "OFFRIG_E2B_HTTP_TIMEOUT_SECS";
pub const ENV_E2B_BUILD_TIMEOUT_SECS: &str = "OFFRIG_E2B_BUILD_TIMEOUT_SECS";
pub const ENV_E2B_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_E2B_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_E2B_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_E2B_SANDBOX_TIMEOUT_SECS";
pub const ENV_E2B_ENVD_TIMEOUT_SECS: &str = "OFFRIG_E2B_ENVD_TIMEOUT_SECS";
pub const ENV_E2B_DIND_TIMEOUT_SECS: &str = "OFFRIG_E2B_DIND_TIMEOUT_SECS";
pub const ENV_E2B_MAX_PAGES: &str = "OFFRIG_E2B_MAX_PAGES";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 1_800;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 180;
const DEFAULT_ENVD_TIMEOUT_SECS: u64 = 60;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 120;
const DEFAULT_MAX_PAGINATION_PAGES: usize = 50;

pub const DEFAULT_E2B_CPU: u32 = 2;
pub const DEFAULT_E2B_MEMORY_MIB: u64 = 4_096;
pub const MIN_E2B_MEMORY_MIB: u64 = 256;
pub const MAX_E2B_CPU: u32 = 32;
pub const MAX_E2B_SAVED_NAME_LEN: usize = 63;

const EPHEMERAL_MAX_TIMEOUT_SECS: u64 = 1_800;
const UNARY_COALESCE_MAX_BYTES: usize = 1024 * 1024;
const DUPLEX_BUFFER_BYTES: usize = 256 * 1024;
const STDIN_CHANNEL_CAPACITY: usize = 16;
const STDERR_RING_LIMIT: usize = 16 * 1024;
const MAX_ERROR_BODY_CHARS: usize = 512;
const MAX_METADATA_VALUE_BYTES: usize = 256;
const MAX_BUILD_TERMINAL_DRAIN_PAGES: usize = 20;
const HYDRATION_CONCURRENCY: usize = 8;
const ENVD_PORT: u16 = 49983;
const MIN_ENVD_VERSION: (u64, u64, u64) = (0, 5, 7);

const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const WORKER_ENV_SCRIPT_PATH: &str = "/usr/local/lib/offrig/env.sh";
const SUPERVISOR_REMOTE_SOCKET: &str = "/run/offrig/supervisor.sock";
const SUPERVISOR_LOG_PATH: &str = "/run/offrig/supervisor.log";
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
const LBL_DISK_MIB: &str = "dev.offrig.disk_mib";
const LBL_TIMEOUT_SECS: &str = "dev.offrig.timeout_secs";
const LBL_SNAPSHOT: &str = "dev.offrig.snapshot";
const LBL_RESOURCES: &str = "dev.offrig.resources";

const HDR_API_KEY: &str = "x-api-key";
const HDR_ACCESS_TOKEN: &str = "x-access-token";
const HDR_SANDBOX_ID: &str = "e2b-sandbox-id";
const HDR_SANDBOX_PORT: &str = "e2b-sandbox-port";
const HDR_IDEMPOTENCY_KEY: &str = "idempotency-key";
const HDR_SHOULD_RETRY: &str = "should-retry";
const HDR_NEXT_TOKEN: &str = "x-next-token";
const HDR_CONNECT_VERSION: &str = "connect-protocol-version";
const HDR_KEEPALIVE_INTERVAL: &str = "keepalive-ping-interval";
const ROOT_BASIC_AUTH: &str = "Basic cm9vdDo=";

const CLOUD_DOMAINS: [&str; 3] = ["e2b.app", "e2b.dev", "e2b.pro"];

static UNIQUE_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration, limits, & resource profile validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct E2bProviderConfig {
    pub rig_name: String,
    pub domain: String,
    pub api_url: String,
    pub sandbox_url: Option<String>,
    pub api_key: SecretValue,
    pub api_key_descriptor: String,
    pub idle_minutes: Option<u64>,
    pub paused_retention_days: Option<u64>,
    pub worker_bin: Option<PathBuf>,
    pub lease_refresh_override: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
struct E2bRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    envd: Duration,
    dind: Duration,
    max_pages: usize,
}

impl E2bRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http_secs = parse_optional_timeout_env(ENV_E2B_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_E2B_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_E2B_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_E2B_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let envd_secs = parse_optional_timeout_env(ENV_E2B_ENVD_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_ENVD_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_E2B_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let max_pages = match parse_optional_timeout_env(ENV_E2B_MAX_PAGES)? {
            Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
            None => DEFAULT_MAX_PAGINATION_PAGES,
        };
        Ok(Self {
            http: Duration::from_secs(http_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            envd: Duration::from_secs(envd_secs),
            dind: Duration::from_secs(dind_secs),
            max_pages,
        })
    }
}

/// Validated E2B compute/disk resource profile baked into Layer-0/Layer-1 aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E2bResourceProfile {
    pub cpu: u32,
    pub memory_mib: u64,
    /// `0` denotes unset (`minFreeDiskMb` omitted so E2B team defaults apply).
    pub disk_mib: u64,
}

impl E2bResourceProfile {
    pub fn to_token(self) -> String {
        format!("c{}m{}d{}", self.cpu, self.memory_mib, self.disk_mib)
    }

    pub fn parse_token(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix('c')?;
        let (cpu_s, rest) = rest.split_once('m')?;
        let (mem_s, disk_s) = rest.split_once('d')?;
        let cpu = cpu_s.parse::<u32>().ok()?;
        let memory_mib = mem_s.parse::<u64>().ok()?;
        let disk_mib = disk_s.parse::<u64>().ok()?;
        if cpu == 0 || memory_mib == 0 {
            return None;
        }
        Some(Self {
            cpu,
            memory_mib,
            disk_mib,
        })
    }

    pub fn to_resource_spec(self) -> ResourceSpec {
        ResourceSpec {
            cpu: Some(self.cpu),
            memory_mib: Some(self.memory_mib),
            disk_mib: (self.disk_mib > 0).then_some(self.disk_mib),
        }
    }
}

/// Normalize a [`ResourceSpec`] into E2B's effective default resource profile
/// (`2 vCPU / 4096 MiB` when omitted, preserving configured `disk_mib`).
pub fn normalize_e2b_resource_spec(spec: &ResourceSpec) -> ResourceSpec {
    ResourceSpec {
        cpu: Some(spec.cpu.unwrap_or(DEFAULT_E2B_CPU)),
        memory_mib: Some(spec.memory_mib.unwrap_or(DEFAULT_E2B_MEMORY_MIB)),
        disk_mib: spec.disk_mib,
    }
}

/// Validate a [`ResourceSpec`] against E2B's API rules upfront (`cpu` is `1` or even
/// `<= 32`; `memory_mib` is even `>= 256`; `disk_mib` when set is `>= 1`).
pub fn validate_e2b_resources(spec: &ResourceSpec) -> Result<E2bResourceProfile, ProviderError> {
    let cpu = spec.cpu.unwrap_or(DEFAULT_E2B_CPU);
    if cpu == 0 || cpu > MAX_E2B_CPU || (cpu != 1 && !cpu.is_multiple_of(2)) {
        return Err(ProviderError::InvalidResource(format!(
            "E2B `cpu = {cpu}` is invalid: must be 1 or an even integer in 2..={MAX_E2B_CPU}"
        )));
    }
    let memory_mib = spec.memory_mib.unwrap_or(DEFAULT_E2B_MEMORY_MIB);
    if memory_mib < MIN_E2B_MEMORY_MIB || !memory_mib.is_multiple_of(2) {
        return Err(ProviderError::InvalidResource(format!(
            "E2B `memory_mib = {memory_mib}` is invalid: must be an even integer >= {MIN_E2B_MEMORY_MIB} MiB"
        )));
    }
    let disk_mib = match spec.disk_mib {
        None => 0,
        Some(0) => {
            return Err(ProviderError::InvalidResource(
                "`disk_mib` must be at least 1 MiB".to_string(),
            ));
        }
        Some(d) => {
            if u32::try_from(d).is_err() {
                return Err(ProviderError::InvalidResource(format!(
                    "`disk_mib = {d}` exceeds E2B `minFreeDiskMb` 32-bit range"
                )));
            }
            d
        }
    };
    Ok(E2bResourceProfile {
        cpu,
        memory_mib,
        disk_mib,
    })
}

// ---------------------------------------------------------------------------
// Reversible E2B Snapshot alias grammar (`<= 128` chars, `^[a-z0-9-_]+$`)
// ---------------------------------------------------------------------------

fn arch_alias_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

fn parse_arch_alias_token(tok: &str) -> Option<TargetArch> {
    match tok {
        "amd64" => Some(TargetArch::X86_64),
        "arm64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn hash12(hash: &str) -> Result<String, ProviderError> {
    let lower = hash.trim().to_ascii_lowercase();
    if lower.len() < 12
        || !lower[..12]
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(ProviderError::Other(format!(
            "expected at least 12 hex characters for Snapshot hash prefix, got `{hash}`"
        )));
    }
    Ok(lower[..12].to_string())
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Validate a user-chosen `offrig snap save <name>` identifier for E2B (`1..=63` ASCII chars
/// matching `^[a-z0-9][a-z0-9_-]*$`) so the bare alias never exceeds 116 chars under E2B's
/// 128-char cap and complies with E2B's `^[a-z0-9-_]+$` alias regex (`ADR-0019`).
pub fn validate_e2b_saved_snapshot_name(name: &str) -> Result<(), ProviderError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_E2B_SAVED_NAME_LEN {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for E2B: must be 1..={MAX_E2B_SAVED_NAME_LEN} \
             ASCII characters matching `^[a-z0-9][a-z0-9_-]*$` (E2B aliases accept lowercase \
             letters, digits, `-`, and `_` only)"
        )));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for E2B: must start with a lowercase ASCII \
             letter or digit (`^[a-z0-9][a-z0-9_-]*$`)"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for E2B: only lowercase ASCII letters, digits, \
             `-`, and `_` are allowed by E2B template/snapshot aliases (`^[a-z0-9][a-z0-9_-]*$`)"
        )));
    }
    Ok(())
}

/// Encode Layer-0 **Base Snapshot** bare alias (`<= 46` chars).
pub fn format_e2b_base_alias(
    arch: TargetArch,
    env_hash: &str,
    profile: E2bResourceProfile,
) -> Result<String, ProviderError> {
    let env12 = hash12(env_hash)?;
    Ok(format!(
        "offrig-base-{}-{env12}-{}",
        arch_alias_token(arch),
        profile.to_token()
    ))
}

/// Encode Layer-1 **Deps Snapshot** bare alias (`<= 67` chars).
pub fn format_e2b_deps_alias(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: &str,
    profile: E2bResourceProfile,
    repo_id: &str,
) -> Result<String, ProviderError> {
    let env12 = hash12(env_hash)?;
    let lock12 = hash12(lock_hash)?;
    let repo8 = repo_id_hash8(repo_id);
    Ok(format!(
        "offrig-deps-{}-{env12}-{lock12}-{}-{repo8}",
        arch_alias_token(arch),
        profile.to_token()
    ))
}

/// Encode **Saved Snapshot** bare alias (`<= 116` chars).
pub fn format_e2b_saved_alias(
    arch: TargetArch,
    env_hash: Option<&str>,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
    name: &str,
) -> Result<String, ProviderError> {
    validate_e2b_saved_snapshot_name(name)?;
    let env_tok = match env_hash.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => hash12(h)?,
        None => "none".to_string(),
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
        "offrig-saved-{}-{env_tok}-{lock_tok}-{repo_tok}-{name}",
        arch_alias_token(arch)
    ))
}

/// Parsed inventory fields recovered reversibly from an `offrig`-managed E2B alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedE2bAlias {
    pub bare_alias: String,
    pub kind: SnapshotKind,
    pub arch: TargetArch,
    pub env_hash: String,
    pub lock_hash: Option<String>,
    pub repo: Option<String>,
    pub saved_name: Option<String>,
    pub resources: Option<E2bResourceProfile>,
}

/// Strip optional `<team-slug>/` namespace and accept only untagged or `:default` tags.
fn extract_default_bare_alias(raw: &str) -> Option<&str> {
    let without_ns = raw.rsplit_once('/').map_or(raw, |(_, rest)| rest);
    match without_ns.split_once(':') {
        None => Some(without_ns),
        Some((bare, "default")) => Some(bare),
        Some(_) => None,
    }
}

/// Parse an E2B template/snapshot name or alias (optionally namespaced `<team>/<alias>` or
/// `:default`-tagged) into reversible `offrig` inventory metadata. Returns `None` for
/// non-`offrig` resources or non-default tags.
pub fn parse_e2b_snapshot_alias(raw: &str) -> Option<ParsedE2bAlias> {
    let bare = extract_default_bare_alias(raw)?;
    if let Some(rest) = bare.strip_prefix("offrig-base-") {
        let mut parts = rest.split('-');
        let arch = parse_arch_alias_token(parts.next()?)?;
        let env12 = parts.next()?;
        let res_tok = parts.next()?;
        if parts.next().is_some() || !is_lower_hex_exact(env12, 12) {
            return None;
        }
        let resources = E2bResourceProfile::parse_token(res_tok)?;
        return Some(ParsedE2bAlias {
            bare_alias: bare.to_string(),
            kind: SnapshotKind::Base,
            arch,
            env_hash: env12.to_string(),
            lock_hash: None,
            repo: None,
            saved_name: None,
            resources: Some(resources),
        });
    }
    if let Some(rest) = bare.strip_prefix("offrig-deps-") {
        let mut parts = rest.split('-');
        let arch = parse_arch_alias_token(parts.next()?)?;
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
        let resources = E2bResourceProfile::parse_token(res_tok)?;
        return Some(ParsedE2bAlias {
            bare_alias: bare.to_string(),
            kind: SnapshotKind::Deps,
            arch,
            env_hash: env12.to_string(),
            lock_hash: Some(lock12.to_string()),
            repo: Some(format!("hash:{repo8}")),
            saved_name: None,
            resources: Some(resources),
        });
    }
    if let Some(rest) = bare.strip_prefix("offrig-saved-") {
        let mut parts = rest.splitn(5, '-');
        let arch = parse_arch_alias_token(parts.next()?)?;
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
        validate_e2b_saved_snapshot_name(saved_name).ok()?;
        return Some(ParsedE2bAlias {
            bare_alias: bare.to_string(),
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
// Control-plane REST DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildRequestV3 {
    name: String,
    cpu_count: u32,
    #[serde(rename = "memoryMB")]
    memory_mb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_free_disk_mb: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateRequestResponseV3 {
    #[serde(rename = "templateID")]
    template_id: String,
    #[serde(rename = "buildID")]
    build_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct E2bBuildStep {
    #[serde(rename = "type")]
    pub step_type: String,
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildStartV2 {
    #[serde(skip_serializing_if = "Option::is_none")]
    from_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_template: Option<String>,
    steps: Vec<E2bBuildStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    force: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildStatusResponse {
    status: String,
    #[serde(default)]
    log_entries: Vec<TemplateBuildLogEntry>,
    #[serde(default)]
    reason: Option<TemplateBuildErrorReason>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildLogEntry {
    #[serde(default)]
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildErrorReason {
    #[serde(default)]
    message: String,
    #[serde(default)]
    step: Option<String>,
    #[serde(default)]
    log_entries: Vec<TemplateBuildLogEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateListItem {
    #[serde(rename = "templateID")]
    template_id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    build_status: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default, rename = "diskSizeMB")]
    disk_size_mb: Option<u64>,
    #[serde(default)]
    default_build: Option<TemplateBuildMeta>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateV2Info {
    #[serde(rename = "templateID")]
    template_id: String,
    #[serde(default)]
    build_status: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    default_build: Option<TemplateBuildMeta>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TemplateBuildMeta {
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default, rename = "diskSizeMB")]
    disk_size_mb: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxSnapshotRequest {
    name: String,
    memory: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotTemplateItem {
    #[serde(rename = "snapshotID")]
    snapshot_id: String,
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoResumeConfig {
    enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SandboxNetworkConfig {
    allow_public_traffic: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NewSandboxV2 {
    #[serde(rename = "templateID")]
    template_id: String,
    timeout: u64,
    auto_pause: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_pause_memory: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_resume: Option<AutoResumeConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_retention_seconds: Option<u64>,
    metadata: BTreeMap<String, String>,
    network: SandboxNetworkConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxCreateOrConnectResponse {
    #[serde(rename = "sandboxID")]
    sandbox_id: String,
    #[serde(rename = "templateID", default)]
    template_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    envd_version: Option<String>,
    #[serde(default)]
    envd_access_token: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    cpu_count: Option<u32>,
    #[serde(default, rename = "memoryMB")]
    memory_mb: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedSandboxDto {
    #[serde(rename = "sandboxID")]
    sandbox_id: String,
    #[serde(rename = "templateID", default)]
    template_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    cpu_count: Option<u32>,
    #[serde(default, rename = "memoryMB")]
    memory_mb: Option<u64>,
    #[serde(default)]
    started_at: Option<String>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxDetailDto {
    #[serde(rename = "sandboxID")]
    #[allow(dead_code)]
    sandbox_id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    envd_version: Option<String>,
    #[serde(default)]
    envd_access_token: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    cpu_count: Option<u32>,
    #[serde(default, rename = "memoryMB")]
    memory_mb: Option<u64>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectSandboxRequest {
    timeout: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PauseSandboxRequest {
    memory: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TimeoutSandboxRequest {
    timeout: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
}

// ---------------------------------------------------------------------------
// Layer-0 Build System 2.0 Dockerfile parser & `env.sh` renderer
// ---------------------------------------------------------------------------

/// Parsed single-stage `CustomDockerfile` ready for E2B Build System 2.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedE2bDockerfile {
    pub from_image: String,
    pub steps: Vec<E2bBuildStep>,
    pub env_entries: Vec<(String, String)>,
    pub final_user: Option<String>,
}

/// Escape shell metacharacters while preserving intentional `$PATH` / `${PATH}` references.
/// When `escape_quotes_and_backslash` is `true`, also escapes `"` and `\` for double-quoted shell literals.
fn escape_shell_preserving_path(raw: &str, escape_quotes_and_backslash: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let ch = raw[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        match ch {
            '"' if escape_quotes_and_backslash => out.push_str("\\\""),
            '\\' if escape_quotes_and_backslash => out.push_str("\\\\"),
            '`' => out.push_str("\\`"),
            '$' => {
                let rest = &raw[i..];
                if rest.starts_with("$PATH")
                    && rest[5..]
                        .chars()
                        .next()
                        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                {
                    out.push_str("$PATH");
                    i += 5;
                    continue;
                }
                if rest.starts_with("${PATH}") {
                    out.push_str("${PATH}");
                    i += 7;
                    continue;
                }
                out.push_str("\\$");
            }
            other => out.push(other),
        }
        i += ch_len;
    }
    out
}

/// Render `/usr/local/lib/offrig/env.sh` preserving all effective `ENV` pairs so
/// `open_worker_stream` restores them before `exec offrigd worker` (`ADR-0019`).
pub fn render_e2b_env_script(extra_envs: &[(String, String)], include_locale: bool) -> String {
    let mut out = String::new();
    if include_locale {
        out.push_str("export LANG='en_US.UTF-8'\n");
        out.push_str("export LC_ALL='en_US.UTF-8'\n");
    }
    out.push_str("export OFFRIG_IN_SANDBOX='1'\n");
    out.push_str("export PNPM_HOME='/var/cache/offrig/pnpm-home'\n");
    out.push_str("export CARGO_HOME='/var/cache/offrig/cargo'\n");
    out.push_str("export UV_CACHE_DIR='/var/cache/offrig/uv'\n");
    out.push_str("export TURBO_CACHE_DIR='/var/cache/offrig/turbo'\n");
    out.push_str("export MISE_DATA_DIR='/var/cache/offrig/mise'\n");
    out.push_str("export MISE_CACHE_DIR='/var/cache/offrig/mise-cache'\n");
    out.push_str("export MISE_TRUSTED_CONFIG_PATHS='/workspace'\n");

    for (k, v) in extra_envs {
        if k == "PATH" {
            let escaped = escape_shell_preserving_path(v, true);
            out.push_str(&format!("export PATH=\"{escaped}\"\n"));
        } else if is_valid_posix_env_key(k) {
            out.push_str(&format!("export {k}={}\n", shell_single_quote(v)));
        }
    }

    out.push_str(
        "export PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH\"\n",
    );
    out
}

fn is_valid_posix_env_key(k: &str) -> bool {
    let mut chars = k.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn step_write_env_sh(extra_envs: &[(String, String)], include_locale: bool) -> E2bBuildStep {
    let script = render_e2b_env_script(extra_envs, include_locale);
    let b64 = base64_encode(script.as_bytes());
    E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![format!(
            "set -eu; mkdir -p /usr/local/lib/offrig; \
             printf '%s' '{b64}' | base64 -d > {WORKER_ENV_SCRIPT_PATH}; \
             chown 0:0 {WORKER_ENV_SCRIPT_PATH}; chmod 0644 {WORKER_ENV_SCRIPT_PATH}; \
             if [ -d /etc/profile.d ]; then cp {WORKER_ENV_SCRIPT_PATH} /etc/profile.d/offrig.sh && chmod 0644 /etc/profile.d/offrig.sh; fi"
        )],
        force: None,
    }
}

fn parse_leading_directives(lines: &[&str]) -> (char, usize) {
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

fn substitute_args(input: &str, args: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = input[i + 2..].find('}') {
                    let expr = &input[i + 2..i + 2 + rel_end];
                    let (key, default_val) = if let Some((k, d)) = expr.split_once(":-") {
                        (k, Some(d))
                    } else if let Some((k, d)) = expr.split_once('-') {
                        (k, Some(d))
                    } else {
                        (expr, None)
                    };
                    if let Some(val) = args.get(key) {
                        out.push_str(val);
                        i += 3 + rel_end;
                        continue;
                    } else if let Some(def) = default_val {
                        out.push_str(def);
                        i += 3 + rel_end;
                        continue;
                    }
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let key = &input[start..end];
                    if let Some(val) = args.get(key) {
                        out.push_str(val);
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_env_pairs(rest: &str) -> Vec<(String, String)> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // Check legacy `ENV KEY VALUE` form (first whitespace-delimited token has no `=`).
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    if !first_tok.contains('=') {
        if let Some((k, v)) = trimmed.split_once(char::is_whitespace) {
            return vec![(k.trim().to_string(), unquote_dockerfile_val(v.trim()))];
        }
        return Vec::new();
    }

    // Modern `ENV KEY=VAL KEY2="VAL 2"` form.
    let mut pairs = Vec::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && !chars[i].is_whitespace() {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect();
        if i >= chars.len() || chars[i] != '=' {
            break;
        }
        i += 1; // skip '='
        let mut val = String::new();
        if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
            let q = chars[i];
            i += 1;
            while i < chars.len() && chars[i] != q {
                if q == '"' && chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    val.push(chars[i]);
                } else {
                    val.push(chars[i]);
                }
                i += 1;
            }
            if i < chars.len() && chars[i] == q {
                i += 1;
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    val.push(chars[i]);
                } else {
                    val.push(chars[i]);
                }
                i += 1;
            }
        }
        if !key.is_empty() {
            pairs.push((key, val));
        }
    }
    pairs
}

fn unquote_dockerfile_val(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn extract_heredoc_spec(token: &str) -> Option<(String, bool)> {
    let rest = token.strip_prefix("<<")?;
    if rest.starts_with('<') {
        return None;
    }
    let (strip_tabs, rest) = match rest.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let marker = rest.trim_matches('"').trim_matches('\'');
    if marker.is_empty()
        || !marker
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((marker.to_string(), strip_tabs))
}

fn extract_run_heredocs(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                i += 3;
                continue;
            }
            let mut j = i + 2;
            let strip_tabs = if j < bytes.len() && bytes[j] == b'-' {
                j += 1;
                true
            } else {
                false
            };
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            let quote = if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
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
                } else if b.is_ascii_whitespace()
                    || b == b';'
                    || b == b')'
                    || b == b'&'
                    || b == b'|'
                {
                    break;
                }
                j += 1;
            }
            if j > start {
                let marker = &text[start..j];
                if marker
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    out.push((marker.to_string(), strip_tabs));
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// Parse and validate a self-contained single-stage Dockerfile into E2B Build System 2.0 steps.
///
/// Fails fast with `ProviderError::Unsupported` on multi-stage `FROM`, local/remote `COPY`/`ADD`
/// (accepting inline `COPY <<EOF` heredocs), `RUN --mount=`, `SHELL`, `ONBUILD`, `HEALTHCHECK`,
/// and `STOPSIGNAL` (`ADR-0019`).
pub fn parse_e2b_dockerfile(dockerfile_text: &str) -> Result<ParsedE2bDockerfile, ProviderError> {
    let lines: Vec<&str> = dockerfile_text.lines().collect();
    let (escape_char, consumed) = parse_leading_directives(&lines);

    struct LogicalInstr {
        text: String,
        heredoc_bodies: Vec<String>,
    }

    // Collect logical instructions along with any attached heredoc bodies.
    let mut logicals: Vec<LogicalInstr> = Vec::new();
    let mut current = String::new();
    let mut idx = consumed;
    while idx < lines.len() {
        let raw = lines[idx].trim_end_matches('\r');
        idx += 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if current.is_empty() && trimmed.is_empty() {
            continue;
        }
        if let Some(before_esc) = raw.strip_suffix(escape_char) {
            current.push_str(before_esc);
            current.push(' ');
            continue;
        }
        current.push_str(raw);
        let logical = std::mem::take(&mut current);

        // Identify any heredocs initiated by RUN / COPY / ADD on this instruction.
        let mut pending: VecDeque<(String, bool)> = VecDeque::new();
        let mut parts = logical.trim().splitn(2, char::is_whitespace);
        if let Some(instr) = parts.next() {
            let rest = parts.next().unwrap_or("").trim();
            if instr.eq_ignore_ascii_case("RUN") {
                for hd in extract_run_heredocs(rest) {
                    pending.push_back(hd);
                }
            } else if instr.eq_ignore_ascii_case("COPY") || instr.eq_ignore_ascii_case("ADD") {
                let mut rem = rest;
                while rem.starts_with("--") {
                    rem = match rem.split_once(char::is_whitespace) {
                        Some((_, tail)) => tail.trim_start(),
                        None => "",
                    };
                }
                let toks: Vec<&str> = rem.split_whitespace().collect();
                if toks.len() >= 2 {
                    for src in &toks[..toks.len() - 1] {
                        if let Some(hd) = extract_heredoc_spec(src) {
                            pending.push_back(hd);
                        }
                    }
                }
            }
        }

        let mut bodies = Vec::with_capacity(pending.len());
        while let Some((marker, strip_tabs)) = pending.pop_front() {
            let mut body = String::new();
            while idx < lines.len() {
                let hline = lines[idx].trim_end_matches('\r');
                idx += 1;
                if hline.trim() == marker {
                    break;
                }
                let content_line = if strip_tabs {
                    hline.trim_start_matches('\t')
                } else {
                    hline
                };
                body.push_str(content_line);
                body.push('\n');
            }
            bodies.push(body);
        }

        logicals.push(LogicalInstr {
            text: logical,
            heredoc_bodies: bodies,
        });
    }
    if !current.is_empty() {
        logicals.push(LogicalInstr {
            text: current,
            heredoc_bodies: Vec::new(),
        });
    }

    let mut from_image: Option<String> = None;
    let mut args_map: BTreeMap<String, String> = BTreeMap::new();
    let mut steps: Vec<E2bBuildStep> = Vec::new();
    let mut env_entries: Vec<(String, String)> = Vec::new();
    let mut final_user: Option<String> = None;

    for item in logicals {
        let trimmed = item.text.trim();
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(instr_raw) = parts.next() else {
            continue;
        };
        let instr = instr_raw.to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim();

        match instr.as_str() {
            "FROM" => {
                if from_image.is_some() {
                    return Err(ProviderError::Unsupported {
                        provider: "e2b",
                        operation: "multi-stage FROM in env.dockerfile (publish a prebuilt OCI image via `[env].image` or use a single-stage Dockerfile)".into(),
                    });
                }
                let mut rem = rest;
                while rem.starts_with("--") {
                    rem = match rem.split_once(char::is_whitespace) {
                        Some((_, t)) => t.trim_start(),
                        None => "",
                    };
                }
                let img_tok = rem.split_whitespace().next().unwrap_or("");
                let resolved = substitute_args(img_tok, &args_map);
                if resolved.is_empty() {
                    return Err(ProviderError::ImageBuild(
                        "custom Dockerfile `FROM` instruction is missing an image reference"
                            .to_string(),
                    ));
                }
                from_image = Some(resolved);
            }
            "ARG" => {
                if let Some((k, v)) = rest.split_once('=') {
                    let key = k.trim();
                    let val = substitute_args(&unquote_dockerfile_val(v.trim()), &args_map);
                    if !key.is_empty() {
                        args_map.insert(key.to_string(), val);
                    }
                }
            }
            "RUN" => {
                let mut rem = rest;
                while rem.starts_with("--") {
                    let (opt, tail) = match rem.split_once(char::is_whitespace) {
                        Some((o, t)) => (o, t.trim_start()),
                        None => (rem, ""),
                    };
                    if opt.to_ascii_lowercase().starts_with("--mount=") {
                        return Err(ProviderError::Unsupported {
                            provider: "e2b",
                            operation: "RUN --mount= in env.dockerfile (not supported by E2B Build System 2.0)".into(),
                        });
                    }
                    rem = tail;
                }
                let mut cmd = if rem.starts_with('[') {
                    let argv: Vec<String> = serde_json::from_str(rem).map_err(|err| {
                        ProviderError::ImageBuild(format!(
                            "invalid JSON exec form in Dockerfile `RUN`: {err}"
                        ))
                    })?;
                    argv.iter()
                        .map(|a| shell_single_quote(a))
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    rem.to_string()
                };
                if !item.heredoc_bodies.is_empty() {
                    // Reattach heredoc body lines verbatim for shell execution.
                    let markers = extract_run_heredocs(rem);
                    for (body, (marker, _)) in item.heredoc_bodies.iter().zip(markers.iter()) {
                        cmd.push('\n');
                        cmd.push_str(body);
                        cmd.push_str(marker);
                    }
                }
                if !args_map.is_empty() {
                    let mut prefix = String::new();
                    for (k, v) in &args_map {
                        if is_valid_posix_env_key(k) {
                            prefix.push_str(&format!("export {k}={}; ", shell_single_quote(v)));
                        }
                    }
                    cmd = format!("{prefix}{cmd}");
                }
                steps.push(E2bBuildStep {
                    step_type: "RUN".to_string(),
                    args: vec![cmd],
                    force: None,
                });
            }
            "ENV" => {
                let pairs = parse_env_pairs(rest);
                if pairs.is_empty() {
                    continue;
                }
                let mut step_args = Vec::with_capacity(pairs.len() * 2);
                for (k, raw_v) in pairs {
                    let resolved = substitute_args(&raw_v, &args_map);
                    env_entries.push((k.clone(), resolved.clone()));
                    step_args.push(k);
                    step_args.push(escape_shell_preserving_path(&resolved, false));
                }
                steps.push(E2bBuildStep {
                    step_type: "ENV".to_string(),
                    args: step_args,
                    force: None,
                });
            }
            "USER" => {
                let user = substitute_args(rest, &args_map);
                if !user.is_empty() {
                    final_user = Some(user.clone());
                    steps.push(E2bBuildStep {
                        step_type: "USER".to_string(),
                        args: vec![user],
                        force: None,
                    });
                }
            }
            "WORKDIR" => {
                let dir = substitute_args(rest, &args_map);
                if !dir.is_empty() {
                    steps.push(E2bBuildStep {
                        step_type: "WORKDIR".to_string(),
                        args: vec![dir],
                        force: None,
                    });
                }
            }
            "COPY" => {
                let mut chown: Option<String> = None;
                let mut chmod: Option<String> = None;
                let mut rem = rest;
                while rem.starts_with("--") {
                    let (opt, tail) = match rem.split_once(char::is_whitespace) {
                        Some((o, t)) => (o, t.trim_start()),
                        None => (rem, ""),
                    };
                    if opt.to_ascii_lowercase().starts_with("--from=") {
                        return Err(ProviderError::Unsupported {
                            provider: "e2b",
                            operation: "COPY --from= in env.dockerfile (multi-stage builds are unsupported on E2B)".into(),
                        });
                    } else if let Some(v) = opt.strip_prefix("--chown=") {
                        chown = Some(v.to_string());
                    } else if let Some(v) = opt.strip_prefix("--chmod=") {
                        chmod = Some(v.to_string());
                    }
                    rem = tail;
                }
                let toks: Vec<&str> = rem.split_whitespace().collect();
                if toks.len() != 2 || extract_heredoc_spec(toks[0]).is_none() {
                    return Err(ProviderError::Unsupported {
                        provider: "e2b",
                        operation: "local/remote COPY in env.dockerfile (inline small files via `COPY <<EOF` or publish an OCI image via `[env].image`)".into(),
                    });
                }
                let body = item.heredoc_bodies.first().cloned().unwrap_or_default();
                let dest = substitute_args(toks[1], &args_map);
                let dest_q = shell_single_quote(&dest);
                let b64 = base64_encode(body.as_bytes());
                let mut cmd = format!(
                    "set -eu; mkdir -p \"$(dirname {dest_q})\"; printf '%s' '{b64}' | base64 -d > {dest_q}"
                );
                if let Some(owner) = chown {
                    cmd.push_str(&format!("; chown {} {dest_q}", shell_single_quote(&owner)));
                }
                if let Some(mode) = chmod {
                    cmd.push_str(&format!("; chmod {} {dest_q}", shell_single_quote(&mode)));
                }
                steps.push(E2bBuildStep {
                    step_type: "RUN".to_string(),
                    args: vec![cmd],
                    force: None,
                });
            }
            "ADD" => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation: "ADD in env.dockerfile (use `RUN curl ...`, inline `COPY <<EOF`, or publish an OCI image via `[env].image`)".into(),
                });
            }
            "SHELL" => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation: "SHELL in env.dockerfile (not supported by E2B Build System 2.0)"
                        .into(),
                });
            }
            "ONBUILD" => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation: "ONBUILD in env.dockerfile (not supported by E2B Build System 2.0)"
                        .into(),
                });
            }
            "HEALTHCHECK" => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation:
                        "HEALTHCHECK in env.dockerfile (not supported by E2B Build System 2.0)"
                            .into(),
                });
            }
            "STOPSIGNAL" => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation:
                        "STOPSIGNAL in env.dockerfile (not supported by E2B Build System 2.0)"
                            .into(),
                });
            }
            // Harmless OCI metadata instructions ignored by E2B's Build System 2.0.
            "LABEL" | "EXPOSE" | "VOLUME" | "CMD" | "ENTRYPOINT" | "MAINTAINER" => {}
            _ => {}
        }
    }

    let Some(from_image) = from_image else {
        return Err(ProviderError::ImageBuild(
            "custom Dockerfile contains no `FROM` instruction".to_string(),
        ));
    };

    Ok(ParsedE2bDockerfile {
        from_image,
        steps,
        env_entries,
        final_user,
    })
}

fn step_docker_dind_install(custom_image: bool) -> E2bBuildStep {
    let missing_msg = "offrig: run.docker = \"dind\" requires `docker` and `dockerd` in custom images; pre-install Docker Engine or use a Debian/Ubuntu base image";
    let guard_prefix = if custom_image {
        format!(
            "if command -v docker >/dev/null 2>&1 && command -v dockerd >/dev/null 2>&1; then exit 0; fi; \
             if ! command -v apt-get >/dev/null 2>&1 || [ ! -r /etc/os-release ]; then echo '{missing_msg}' >&2; exit 1; fi; \
             . /etc/os-release; \
             if [ \"${{ID:-}}\" != \"ubuntu\" ] && [ \"${{ID:-}}\" != \"debian\" ]; then echo '{missing_msg}' >&2; exit 1; fi; "
        )
    } else {
        ". /etc/os-release; ".to_string()
    };

    E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![format!(
            "set -eu; {guard_prefix}\
             install -m 0755 -d /etc/apt/keyrings; \
             DEBIAN_FRONTEND=noninteractive apt-get update; \
             DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg; \
             curl -fsSL \"https://download.docker.com/linux/${{ID}}/gpg\" -o /etc/apt/keyrings/docker.asc; \
             chmod a+r /etc/apt/keyrings/docker.asc; \
             gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep -q '^fpr:.*:{DOCKER_APT_GPG_FINGERPRINT}:$'; \
             arch=\"$(dpkg --print-architecture)\"; \
             printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\\n' \"$arch\" \"$ID\" \"${{VERSION_CODENAME}}\" > /etc/apt/sources.list.d/docker.list; \
             DEBIAN_FRONTEND=noninteractive apt-get update; \
             DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin iptables fuse-overlayfs; \
             rm -rf /var/lib/apt/lists/*"
        )],
        force: None,
    }
}

fn step_install_packages(packages: &[String], custom_image: bool) -> E2bBuildStep {
    let quoted_pkgs = packages
        .iter()
        .map(|p| shell_single_quote(p))
        .collect::<Vec<_>>()
        .join(" ");
    let cmd = if custom_image {
        format!(
            "set -eu; \
             if command -v apt-get >/dev/null 2>&1; then \
               DEBIAN_FRONTEND=noninteractive apt-get update && \
               DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {quoted_pkgs} && \
               rm -rf /var/lib/apt/lists/*; \
             elif command -v apk >/dev/null 2>&1; then \
               apk add --no-cache {quoted_pkgs}; \
             elif command -v dnf >/dev/null 2>&1; then \
               dnf install -y {quoted_pkgs} && dnf clean all; \
             else \
               echo 'offrig: no supported package manager (apt-get/apk/dnf) in custom image' >&2; exit 1; \
             fi"
        )
    } else {
        format!(
            "set -eu; DEBIAN_FRONTEND=noninteractive apt-get update && \
             DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {quoted_pkgs} && \
             rm -rf /var/lib/apt/lists/*"
        )
    };
    E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![cmd],
        force: None,
    }
}

fn append_e2b_mise_and_setup_steps(
    steps: &mut Vec<E2bBuildStep>,
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
    drop_to_runtime_user: bool,
) {
    let exec_as_runtime = |inner: &str| -> String {
        let with_env =
            format!("[ -r {WORKER_ENV_SCRIPT_PATH} ] && . {WORKER_ENV_SCRIPT_PATH}; {inner}");
        if !drop_to_runtime_user {
            return with_env;
        }
        let inner_q = shell_single_quote(&with_env);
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
        steps.push(E2bBuildStep {
            step_type: "RUN".to_string(),
            args: vec![script],
            force: None,
        });
    }

    if let Some(setup_script) = setup
        && !setup_script.trim().is_empty()
    {
        let b64 = base64_encode(setup_script.as_bytes());
        let run_part = exec_as_runtime("/bin/sh -e /tmp/offrig-setup.sh");
        steps.push(E2bBuildStep {
            step_type: "RUN".to_string(),
            args: vec![format!(
                "set -eu; printf '%s' '{b64}' | base64 -d > /tmp/offrig-setup.sh; \
                 chmod 0755 /tmp/offrig-setup.sh; {run_part}; rm -f /tmp/offrig-setup.sh"
            )],
            force: None,
        });
    }
}

fn build_curated_default_plan(
    dockerfile: &str,
) -> Result<(String, Vec<E2bBuildStep>), ProviderError> {
    let mut parsed = parse_e2b_dockerfile(dockerfile)?;
    // Ensure `/usr/local/lib/offrig/runtime-user` (ubuntu) and `/usr/local/lib/offrig/env.sh`
    // are written as root before switching to `USER ubuntu` / `WORKDIR /workspace`.
    let mut steps = Vec::with_capacity(parsed.steps.len() + 4);
    steps.append(&mut parsed.steps);
    steps.push(E2bBuildStep {
        step_type: "USER".to_string(),
        args: vec!["root".to_string()],
        force: None,
    });
    steps.push(E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![format!(
            "set -eu; mkdir -p /usr/local/lib/offrig; \
             uid=\"$(id -u ubuntu)\"; gid=\"$(id -g ubuntu)\"; \
             printf '%s:%s:ubuntu:/home/ubuntu\\n' \"$uid\" \"$gid\" > {DAYTONA_RUNTIME_USER_FILE}; \
             chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
             chmod 0755 /usr/local/lib/offrig; chmod 0644 {DAYTONA_RUNTIME_USER_FILE}"
        )],
        force: None,
    });
    steps.push(step_write_env_sh(&[], true));
    steps.push(E2bBuildStep {
        step_type: "USER".to_string(),
        args: vec!["ubuntu".to_string()],
        force: None,
    });
    steps.push(E2bBuildStep {
        step_type: "WORKDIR".to_string(),
        args: vec!["/workspace".to_string()],
        force: None,
    });
    Ok((parsed.from_image, steps))
}

fn build_curated_derived_steps(
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> Vec<E2bBuildStep> {
    let mut steps = Vec::new();
    if docker_mode == DockerMode::Dind || !packages.is_empty() {
        steps.push(E2bBuildStep {
            step_type: "USER".to_string(),
            args: vec!["root".to_string()],
            force: None,
        });
        if docker_mode == DockerMode::Dind {
            steps.push(step_docker_dind_install(false));
        }
        if !packages.is_empty() {
            steps.push(step_install_packages(packages, false));
        }
        steps.push(E2bBuildStep {
            step_type: "USER".to_string(),
            args: vec!["ubuntu".to_string()],
            force: None,
        });
    }
    append_e2b_mise_and_setup_steps(&mut steps, mise_files, setup, false);
    steps.push(E2bBuildStep {
        step_type: "WORKDIR".to_string(),
        args: vec!["/workspace".to_string()],
        force: None,
    });
    steps
}

fn build_custom_image_steps(
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> Vec<E2bBuildStep> {
    // E2B BaseBuilder hardcodes defaultUser = "root" and discards OCI Config.User (`ADR-0019`).
    let mut steps = vec![
        E2bBuildStep {
            step_type: "USER".to_string(),
            args: vec!["root".to_string()],
            force: None,
        },
        E2bBuildStep {
            step_type: "RUN".to_string(),
            args: vec![format!(
                "set -eu; mkdir -p /usr/local/lib/offrig /workspace /var/lib/offrig \
                 /var/cache/offrig/pnpm-store /var/cache/offrig/pnpm-home /var/cache/offrig/cargo \
                 /var/cache/offrig/uv /var/cache/offrig/turbo /var/cache/offrig/mise /var/cache/offrig/mise-cache; \
                 printf '0:0:root:/root\\n' > {DAYTONA_RUNTIME_USER_FILE}; \
                 chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
                 chmod 0755 /usr/local/lib/offrig; chmod 0644 {DAYTONA_RUNTIME_USER_FILE}; \
                 chown -R 0:0 /workspace /var/lib/offrig /var/cache/offrig"
            )],
            force: None,
        },
        step_write_env_sh(&[], false),
    ];
    if docker_mode == DockerMode::Dind {
        steps.push(step_docker_dind_install(true));
    }
    if !packages.is_empty() {
        steps.push(step_install_packages(packages, true));
    }
    append_e2b_mise_and_setup_steps(&mut steps, mise_files, setup, false);
    steps.push(E2bBuildStep {
        step_type: "WORKDIR".to_string(),
        args: vec!["/workspace".to_string()],
        force: None,
    });
    steps
}

fn build_custom_dockerfile_plan(
    parsed: ParsedE2bDockerfile,
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> (String, Vec<E2bBuildStep>) {
    let mut steps = parsed.steps;
    // Probe effective runtime user while still under the Dockerfile's declared USER.
    steps.push(E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![
            "mkdir -p /tmp && \
             uid=\"$(id -u 2>/dev/null || awk '/^Uid:/{print $2}' /proc/self/status)\"; \
             gid=\"$(id -g 2>/dev/null || awk '/^Gid:/{print $2}' /proc/self/status)\"; \
             uname=\"$(id -un 2>/dev/null || true)\"; \
             uhome=\"${HOME:-}\"; \
             printf '%s:%s:%s:%s\\n' \"$uid\" \"$gid\" \"$uname\" \"$uhome\" > /tmp/.offrig-runtime-user"
                .to_string(),
        ],
        force: None,
    });
    steps.push(E2bBuildStep {
        step_type: "USER".to_string(),
        args: vec!["root".to_string()],
        force: None,
    });
    steps.push(E2bBuildStep {
        step_type: "RUN".to_string(),
        args: vec![format!(
            "set -eu; mkdir -p /usr/local/lib/offrig; \
             mv -f /tmp/.offrig-runtime-user {DAYTONA_RUNTIME_USER_FILE}; \
             chown 0:0 /usr/local/lib/offrig {DAYTONA_RUNTIME_USER_FILE}; \
             chmod 0755 /usr/local/lib/offrig; chmod 0644 {DAYTONA_RUNTIME_USER_FILE}; \
             IFS=: read -r _uid _gid _uname _uhome < {DAYTONA_RUNTIME_USER_FILE}; \
             mkdir -p /workspace /var/lib/offrig /var/cache/offrig/pnpm-store \
             /var/cache/offrig/pnpm-home /var/cache/offrig/cargo /var/cache/offrig/uv \
             /var/cache/offrig/turbo /var/cache/offrig/mise /var/cache/offrig/mise-cache; \
             chown -R \"${{_uid:-0}}:${{_gid:-0}}\" /workspace /var/lib/offrig /var/cache/offrig"
        )],
        force: None,
    });
    steps.push(step_write_env_sh(&parsed.env_entries, false));
    if docker_mode == DockerMode::Dind {
        steps.push(step_docker_dind_install(true));
    }
    if !packages.is_empty() {
        steps.push(step_install_packages(packages, true));
    }
    append_e2b_mise_and_setup_steps(&mut steps, mise_files, setup, true);
    if let Some(u) = parsed.final_user {
        steps.push(E2bBuildStep {
            step_type: "USER".to_string(),
            args: vec![u],
            force: None,
        });
    }
    steps.push(E2bBuildStep {
        step_type: "WORKDIR".to_string(),
        args: vec!["/workspace".to_string()],
        force: None,
    });
    (parsed.from_image, steps)
}

// ---------------------------------------------------------------------------
// E2bProvider struct, endpoint cache, & HTTP transport
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedSandboxEndpoint {
    envd_access_token: SecretValue,
    domain: Option<String>,
    envd_version: Option<String>,
    docker_mode: Option<DockerMode>,
}

impl fmt::Debug for CachedSandboxEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedSandboxEndpoint")
            .field("envd_access_token", &self.envd_access_token)
            .field("domain", &self.domain)
            .field("envd_version", &self.envd_version)
            .field("docker_mode", &self.docker_mode)
            .finish()
    }
}

#[derive(Clone, Copy)]
enum NotFoundKind<'a> {
    Sandbox(&'a str),
    Snapshot(&'a str),
    Other,
}

pub struct E2bProvider {
    cfg: E2bProviderConfig,
    limits: E2bRuntimeLimits,
    api_client: Client,
    envd_h2_client: Client,
    envd_upload_client: Client,
    endpoint_cache: Mutex<HashMap<String, CachedSandboxEndpoint>>,
    docker_modes: Mutex<HashMap<String, DockerMode>>,
    /// Per-Sandbox effective E2B `timeout` in seconds (honoring repo `[resources].idle_minutes`
    /// via `CreateSandboxReq::runtime_policy` or `dev.offrig.timeout_secs` metadata).
    sandbox_timeouts: Mutex<HashMap<String, u64>>,
    /// Minimum positive `timeout` observed across active Sandboxes (or `u64::MAX` when none)
    /// so `lease_refresh_interval` never lags behind a shorter repo `[resources].idle_minutes`.
    min_active_timeout_secs: AtomicU64,
    sandbox_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl fmt::Debug for E2bProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2bProvider")
            .field("rig_name", &self.cfg.rig_name)
            .field("domain", &self.cfg.domain)
            .field("api_url", &self.cfg.api_url)
            .field("sandbox_url", &self.cfg.sandbox_url)
            .field("api_key", &self.cfg.api_key)
            .field("idle_minutes", &self.cfg.idle_minutes)
            .field("paused_retention_days", &self.cfg.paused_retention_days)
            .finish()
    }
}

impl E2bProvider {
    pub fn new(cfg: E2bProviderConfig) -> Result<Self, ProviderError> {
        let idle = cfg.idle_minutes.unwrap_or(DEFAULT_REMOTE_IDLE_MINUTES);
        validate_e2b_idle_minutes(idle, &cfg.rig_name).map_err(ProviderError::Other)?;
        if let Some(days) = cfg.paused_retention_days {
            validate_e2b_paused_retention_days(days).map_err(ProviderError::Other)?;
        }
        let limits = E2bRuntimeLimits::from_env()?;

        // Apply per-request `.timeout(...)` in `send_api_request_with_timeout` so long
        // synchronous snapshot/sandbox calls are not truncated by `limits.http`.
        let api_client = http_client_builder()
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed building E2B HTTP client: {err}"))
            })?;

        let envd_h2_client = http_client_builder()
            .connect_timeout(Duration::from_secs(15))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Some(Duration::from_secs(25)))
            .http2_keep_alive_timeout(Duration::from_secs(20))
            .http2_keep_alive_while_idle(true)
            .http2_adaptive_window(true)
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed building E2B envd HTTP/2 client: {err}"))
            })?;

        let envd_upload_client = http_client_builder()
            .http1_only()
            .connect_timeout(Duration::from_secs(15))
            .timeout(limits.envd)
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed building E2B upload HTTP/1.1 client: {err}"
                ))
            })?;

        Ok(Self {
            cfg,
            limits,
            api_client,
            envd_h2_client,
            envd_upload_client,
            endpoint_cache: Mutex::new(HashMap::new()),
            docker_modes: Mutex::new(HashMap::new()),
            sandbox_timeouts: Mutex::new(HashMap::new()),
            min_active_timeout_secs: AtomicU64::new(u64::MAX),
            sandbox_locks: Mutex::new(HashMap::new()),
        })
    }

    fn effective_idle_minutes(&self) -> u64 {
        self.cfg.idle_minutes.unwrap_or(DEFAULT_REMOTE_IDLE_MINUTES)
    }

    fn timeout_secs(&self) -> u64 {
        self.effective_idle_minutes().saturating_mul(60)
    }

    fn record_sandbox_timeout(&self, sandbox_id: &str, timeout_secs: u64) {
        if timeout_secs == 0 {
            return;
        }
        let mut map = self.sandbox_timeouts.lock().unwrap();
        map.insert(sandbox_id.to_string(), timeout_secs);
        let next_min = map.values().copied().min().unwrap_or(u64::MAX);
        self.min_active_timeout_secs
            .store(next_min, Ordering::Relaxed);
    }

    fn forget_sandbox_timeout(&self, sandbox_id: &str) {
        let mut map = self.sandbox_timeouts.lock().unwrap();
        if map.remove(sandbox_id).is_some() {
            let next_min = map.values().copied().min().unwrap_or(u64::MAX);
            self.min_active_timeout_secs
                .store(next_min, Ordering::Relaxed);
        }
    }

    fn effective_timeout_for_sandbox(&self, sandbox_id: &str) -> u64 {
        self.sandbox_timeouts
            .lock()
            .unwrap()
            .get(sandbox_id)
            .copied()
            .unwrap_or_else(|| self.timeout_secs())
    }

    fn paused_retention_secs(&self) -> Option<u64> {
        self.cfg
            .paused_retention_days
            .map(|d| d.saturating_mul(86_400))
    }

    fn redact(&self, text: &str, extra: &[&str]) -> String {
        redact_e2b_text(text, self.cfg.api_key.expose(), extra)
    }

    fn sandbox_lock(&self, sandbox_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.sandbox_locks.lock().unwrap();
        Arc::clone(
            guard
                .entry(sandbox_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn remember_docker_mode(&self, sandbox_id: &str, mode: DockerMode) {
        self.docker_modes
            .lock()
            .unwrap()
            .insert(sandbox_id.to_string(), mode);
    }

    fn cache_endpoint(
        &self,
        sandbox_id: &str,
        token: Option<&str>,
        domain: Option<&str>,
        envd_version: Option<&str>,
        docker_mode: Option<DockerMode>,
    ) {
        if let Some(mode) = docker_mode {
            self.remember_docker_mode(sandbox_id, mode);
        }
        let Some(tok) = token.filter(|t| !t.is_empty()) else {
            return;
        };
        let remembered_mode = self.docker_modes.lock().unwrap().get(sandbox_id).copied();
        let mut guard = self.endpoint_cache.lock().unwrap();
        let prev_mode = guard.get(sandbox_id).and_then(|e| e.docker_mode);
        guard.insert(
            sandbox_id.to_string(),
            CachedSandboxEndpoint {
                envd_access_token: SecretValue::new(tok.to_string()),
                domain: domain.map(str::to_string),
                envd_version: envd_version.map(str::to_string),
                docker_mode: docker_mode.or(prev_mode).or(remembered_mode),
            },
        );
    }

    fn evict_endpoint(&self, sandbox_id: &str, purge_metadata: bool) {
        self.endpoint_cache.lock().unwrap().remove(sandbox_id);
        if purge_metadata {
            self.docker_modes.lock().unwrap().remove(sandbox_id);
            self.forget_sandbox_timeout(sandbox_id);
            self.sandbox_locks.lock().unwrap().remove(sandbox_id);
        }
    }

    fn resolve_envd_target(
        &self,
        sandbox_id: &str,
        sandbox_domain: Option<&str>,
    ) -> (String, bool) {
        if let Some(ref explicit) = self.cfg.sandbox_url {
            return (explicit.trim_end_matches('/').to_string(), true);
        }
        let dom = sandbox_domain
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.cfg.domain.as_str());
        if CLOUD_DOMAINS.iter().any(|c| dom.eq_ignore_ascii_case(c)) {
            (format!("https://sandbox.{dom}"), true)
        } else {
            (format!("https://{ENVD_PORT}-{sandbox_id}.{dom}"), false)
        }
    }

    fn envd_routing_headers(&self, sandbox_id: &str, use_routing_headers: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if use_routing_headers {
            if let Ok(v) = HeaderValue::from_str(sandbox_id) {
                headers.insert(HeaderName::from_static(HDR_SANDBOX_ID), v);
            }
            headers.insert(
                HeaderName::from_static(HDR_SANDBOX_PORT),
                HeaderValue::from_static("49983"),
            );
        }
        headers
    }

    async fn send_api_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        idempotency_key: Option<&str>,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), ProviderError> {
        self.send_api_request_with_timeout(
            method,
            path,
            body,
            idempotency_key,
            self.limits.http,
            "e2b_http_timeout",
            ENV_E2B_HTTP_TIMEOUT_SECS,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_api_request_with_timeout(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        idempotency_key: Option<&str>,
        request_timeout: Duration,
        timeout_limit: &'static str,
        timeout_env_var: &'static str,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), ProviderError> {
        let url = format!("{}{}", self.cfg.api_url.trim_end_matches('/'), path);
        let max_attempts = 4usize;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let mut req = self
                .api_client
                .request(method.clone(), &url)
                .timeout(request_timeout)
                .header(HDR_API_KEY, self.cfg.api_key.expose());
            if let Some(key) = idempotency_key {
                req = req.header(HDR_IDEMPOTENCY_KEY, key);
            }
            if let Some(payload) = body {
                req = req.json(payload);
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(err) => {
                    let msg = self.redact(&err.to_string(), &[]);
                    if attempt < max_attempts && (err.is_timeout() || err.is_connect()) {
                        tokio::time::sleep(Duration::from_millis(250 * (1 << (attempt - 1)))).await;
                        continue;
                    }
                    if err.is_timeout() {
                        return Err(ProviderError::Timeout {
                            limit: timeout_limit,
                            timeout_secs: request_timeout.as_secs(),
                            env_var: timeout_env_var,
                        });
                    }
                    return Err(ProviderError::Transport(format!(
                        "E2B API {method} {path} failed: {msg}"
                    )));
                }
            };

            let status = resp.status();
            let headers = resp.headers().clone();
            let raw = resp.bytes().await.map_err(|err| {
                if err.is_timeout() {
                    return ProviderError::Timeout {
                        limit: timeout_limit,
                        timeout_secs: request_timeout.as_secs(),
                        env_var: timeout_env_var,
                    };
                }
                let msg = self.redact(&err.to_string(), &[]);
                ProviderError::Transport(format!(
                    "failed reading E2B API response for {method} {path}: {msg}"
                ))
            })?;

            let should_retry_false = headers
                .get(HDR_SHOULD_RETRY)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("false"));
            let transient_status = status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::BAD_GATEWAY
                || status == StatusCode::SERVICE_UNAVAILABLE
                || status == StatusCode::GATEWAY_TIMEOUT;

            if attempt < max_attempts && transient_status && !should_retry_false {
                let delay = parse_retry_after_delay(&headers)
                    .unwrap_or_else(|| Duration::from_millis(300 * (1 << (attempt - 1))));
                tokio::time::sleep(delay).await;
                continue;
            }

            return Ok((status, headers, raw.to_vec()));
        }
    }

    fn map_api_error(
        &self,
        status: StatusCode,
        body: &[u8],
        op: &str,
        not_found: NotFoundKind<'_>,
    ) -> ProviderError {
        if status == StatusCode::NOT_FOUND {
            match not_found {
                NotFoundKind::Sandbox(id) => return sandbox_not_found_error(id),
                NotFoundKind::Snapshot(id) => {
                    return ProviderError::SnapshotNotFound(id.to_string());
                }
                NotFoundKind::Other => {}
            }
        }
        let detail = self.extract_api_error_detail(body);
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return ProviderError::DaemonUnreachable(format!(
                "E2B API rejected {op} with HTTP {} (verify `{}`): {detail}",
                status.as_u16(),
                self.cfg.api_key_descriptor
            ));
        }
        if status == StatusCode::PAYMENT_REQUIRED || status == StatusCode::TOO_MANY_REQUESTS {
            return ProviderError::Transport(format!(
                "E2B API {op} rejected with HTTP {}: {detail}",
                status.as_u16()
            ));
        }
        ProviderError::Other(format!(
            "E2B API {op} failed with HTTP {}: {detail}",
            status.as_u16()
        ))
    }

    fn extract_api_error_detail(&self, body: &[u8]) -> String {
        let raw_str = String::from_utf8_lossy(body);
        if let Ok(parsed) = serde_json::from_slice::<ApiErrorBody>(body) {
            let msg = parsed
                .message
                .or(parsed.error)
                .unwrap_or_else(|| raw_str.trim().to_string());
            let combined = match parsed.error_code {
                Some(code) if !code.is_empty() => format!("[{code}] {msg}"),
                _ => msg,
            };
            return truncate_and_redact(&combined, MAX_ERROR_BODY_CHARS, |s| self.redact(s, &[]));
        }
        truncate_and_redact(raw_str.trim(), MAX_ERROR_BODY_CHARS, |s| {
            self.redact(s, &[])
        })
    }

    async fn get_sandbox_detail(&self, id: &str) -> Result<SandboxDetailDto, ProviderError> {
        let path = format!("/sandboxes/{}", pct_encode_segment(id));
        let (status, _, body) = self
            .send_api_request(Method::GET, &path, None, None)
            .await?;
        if !status.is_success() {
            return Err(self.map_api_error(
                status,
                &body,
                "get_sandbox",
                NotFoundKind::Sandbox(id),
            ));
        }
        let dto: SandboxDetailDto = serde_json::from_slice(&body).map_err(|err| {
            ProviderError::Transport(format!("invalid E2B sandbox detail JSON: {err}"))
        })?;
        let docker_mode = dto
            .metadata
            .as_ref()
            .and_then(|m| m.get(LBL_DOCKER_MODE))
            .and_then(|v| DockerMode::from_label(v))
            .unwrap_or(DockerMode::Off);
        if let Some(secs) = dto
            .metadata
            .as_ref()
            .and_then(|m| m.get(LBL_TIMEOUT_SECS))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&t| t > 0)
        {
            self.record_sandbox_timeout(id, secs);
        }
        self.cache_endpoint(
            id,
            dto.envd_access_token.as_deref(),
            dto.domain.as_deref(),
            dto.envd_version.as_deref(),
            Some(docker_mode),
        );
        Ok(dto)
    }

    async fn get_template_v2_info(
        &self,
        bare_alias_or_id: &str,
    ) -> Result<Option<TemplateV2Info>, ProviderError> {
        let path = format!("/v2/templates/{}", pct_encode_segment(bare_alias_or_id));
        let (status, _, body) = self
            .send_api_request(Method::GET, &path, None, None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_api_error(
                status,
                &body,
                "get_template",
                NotFoundKind::Snapshot(bare_alias_or_id),
            ));
        }
        let info: TemplateV2Info = serde_json::from_slice(&body).map_err(|err| {
            ProviderError::Transport(format!("invalid E2B template info JSON: {err}"))
        })?;
        Ok(Some(info))
    }

    fn validate_base_spec(
        spec: &BaseSnapshotSpec,
    ) -> Result<(E2bResourceProfile, Option<ParsedE2bDockerfile>), ProviderError> {
        if spec.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "e2b",
                operation: "non-x86_64 Base Snapshot (E2B runs x86_64 Firecracker microVMs)".into(),
            });
        }
        let docker_mode = match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => DockerMode::Off,
            BaseSnapshotBuild::CuratedDerived { docker_mode, .. }
            | BaseSnapshotBuild::CustomImage { docker_mode, .. }
            | BaseSnapshotBuild::CustomDockerfile { docker_mode, .. } => *docker_mode,
        };
        if docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "e2b",
                operation: "run.docker = \"host\" (E2B Sandboxes are hosted Firecracker microVMs; use docker = \"dind\")".into(),
            });
        }
        let profile = validate_e2b_resources(&spec.resources)?;
        let parsed_df = if let BaseSnapshotBuild::CustomDockerfile {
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
            Some(parse_e2b_dockerfile(&raw_df)?)
        } else {
            None
        };
        Ok((profile, parsed_df))
    }

    async fn run_template_build(
        &self,
        alias: &str,
        profile: E2bResourceProfile,
        from_image: Option<String>,
        from_template: Option<String>,
        steps: Vec<E2bBuildStep>,
        force: bool,
    ) -> Result<String, ProviderError> {
        let req_v3 = TemplateBuildRequestV3 {
            name: alias.to_string(),
            cpu_count: profile.cpu,
            memory_mb: profile.memory_mib,
            min_free_disk_mb: (profile.disk_mib > 0).then_some(profile.disk_mib),
        };
        let req_v3_json = serde_json::to_value(&req_v3).map_err(|err| {
            ProviderError::ImageBuild(format!("failed serializing E2B template request: {err}"))
        })?;
        let idem1 = next_idempotency_key("tpl-req");
        let (status, _, body) = self
            .send_api_request(
                Method::POST,
                "/v3/templates",
                Some(&req_v3_json),
                Some(&idem1),
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_api_error(status, &body, "create_template", NotFoundKind::Other));
        }
        let created: TemplateRequestResponseV3 = serde_json::from_slice(&body).map_err(|err| {
            ProviderError::ImageBuild(format!("invalid E2B /v3/templates response JSON: {err}"))
        })?;

        let start_req = TemplateBuildStartV2 {
            from_image,
            from_template,
            steps,
            force: force.then_some(true),
        };
        let start_json = serde_json::to_value(&start_req).map_err(|err| {
            ProviderError::ImageBuild(format!(
                "failed serializing E2B template build start: {err}"
            ))
        })?;
        let start_path = format!(
            "/v2/templates/{}/builds/{}",
            pct_encode_segment(&created.template_id),
            pct_encode_segment(&created.build_id)
        );
        let idem2 = next_idempotency_key("tpl-build");
        let (start_status, _, start_body) = self
            .send_api_request(Method::POST, &start_path, Some(&start_json), Some(&idem2))
            .await?;
        if !start_status.is_success() {
            return Err(self.map_api_error(
                start_status,
                &start_body,
                "start_template_build",
                NotFoundKind::Snapshot(alias),
            ));
        }

        self.poll_template_build(&created.template_id, &created.build_id, alias)
            .await?;
        Ok(created.template_id)
    }

    async fn poll_template_build(
        &self,
        template_id: &str,
        build_id: &str,
        alias: &str,
    ) -> Result<(), ProviderError> {
        let started = Instant::now();
        let mut logs_offset = 0usize;
        let mut recent_logs: VecDeque<String> = VecDeque::with_capacity(40);
        let mut poll_step = 0usize;
        let base_path = format!(
            "/templates/{}/builds/{}/status",
            pct_encode_segment(template_id),
            pct_encode_segment(build_id)
        );

        loop {
            let path = format!("{base_path}?logsOffset={logs_offset}&limit=100");
            let (status, _, body) = self
                .send_api_request(Method::GET, &path, None, None)
                .await?;
            if !status.is_success() {
                return Err(self.map_api_error(
                    status,
                    &body,
                    "poll_template_build",
                    NotFoundKind::Snapshot(alias),
                ));
            }
            let st: TemplateBuildStatusResponse = serde_json::from_slice(&body).map_err(|err| {
                ProviderError::ImageBuild(format!("invalid E2B build status JSON: {err}"))
            })?;
            for entry in &st.log_entries {
                if recent_logs.len() >= 40 {
                    recent_logs.pop_front();
                }
                recent_logs.push_back(entry.message.clone());
            }
            logs_offset += st.log_entries.len();

            match st.status.to_ascii_lowercase().as_str() {
                "ready" => return Ok(()),
                "error" => {
                    // Drain up to MAX_BUILD_TERMINAL_DRAIN_PAGES trailing log pages.
                    for _ in 0..MAX_BUILD_TERMINAL_DRAIN_PAGES {
                        if st.log_entries.len() < 100 {
                            break;
                        }
                        let drain_path = format!("{base_path}?logsOffset={logs_offset}&limit=100");
                        let Ok((ds, _, db)) = self
                            .send_api_request(Method::GET, &drain_path, None, None)
                            .await
                        else {
                            break;
                        };
                        if !ds.is_success() {
                            break;
                        }
                        let Ok(dst) = serde_json::from_slice::<TemplateBuildStatusResponse>(&db)
                        else {
                            break;
                        };
                        if dst.log_entries.is_empty() {
                            break;
                        }
                        for entry in &dst.log_entries {
                            if recent_logs.len() >= 40 {
                                recent_logs.pop_front();
                            }
                            recent_logs.push_back(entry.message.clone());
                        }
                        logs_offset += dst.log_entries.len();
                        if dst.log_entries.len() < 100 {
                            break;
                        }
                    }

                    let mut parts = Vec::new();
                    if let Some(ref reason) = st.reason {
                        if let Some(ref step) = reason.step
                            && !step.is_empty()
                        {
                            parts.push(format!("step `{step}`"));
                        }
                        if !reason.message.is_empty() {
                            parts.push(reason.message.clone());
                        }
                        for e in &reason.log_entries {
                            if !e.message.is_empty() {
                                recent_logs.push_back(e.message.clone());
                            }
                        }
                    }
                    let tail: String = recent_logs
                        .iter()
                        .rev()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join(" | ");
                    if !tail.is_empty() {
                        parts.push(format!("logs: {tail}"));
                    }
                    let combined = parts.join(": ");
                    let hint = if combined.to_ascii_lowercase().contains("no space left")
                        || combined.to_ascii_lowercase().contains("enospc")
                    {
                        " (raise `[resources].disk_mib` in `offrig.toml` and rebuild)"
                    } else {
                        ""
                    };
                    let safe = truncate_and_redact(&combined, MAX_ERROR_BODY_CHARS, |s| {
                        self.redact(s, &[])
                    });
                    return Err(ProviderError::ImageBuild(format!(
                        "E2B Base Snapshot `{alias}` build failed: {safe}{hint}"
                    )));
                }
                _ => {}
            }

            if started.elapsed() >= self.limits.build {
                return Err(ProviderError::Timeout {
                    limit: "e2b_build_timeout",
                    timeout_secs: self.limits.build.as_secs(),
                    env_var: ENV_E2B_BUILD_TIMEOUT_SECS,
                });
            }
            let delay_ms = match poll_step {
                0 => 500,
                1 => 1_000,
                _ => 2_000,
            };
            poll_step += 1;
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    async fn ensure_cached_endpoint(
        &self,
        sandbox_id: &str,
        failed_token: Option<&str>,
    ) -> Result<CachedSandboxEndpoint, ProviderError> {
        let is_usable = |cached: &CachedSandboxEndpoint| {
            cached.docker_mode.is_some()
                && failed_token.is_none_or(|ft| cached.envd_access_token.expose() != ft)
        };
        if failed_token.is_none()
            && let Some(cached) = self.endpoint_cache.lock().unwrap().get(sandbox_id).cloned()
            && is_usable(&cached)
        {
            return Ok(cached);
        }
        let lock = self.sandbox_lock(sandbox_id);
        let _guard = lock.lock().await;
        // Single-flight check: another concurrent caller may have already refreshed the token
        // (or hydrated `docker_mode`) while we waited on the per-Sandbox lock.
        if let Some(cached) = self.endpoint_cache.lock().unwrap().get(sandbox_id).cloned()
            && is_usable(&cached)
        {
            return Ok(cached);
        }
        let detail = self.get_sandbox_detail(sandbox_id).await?;
        if detail.state.eq_ignore_ascii_case("paused") {
            return Err(ProviderError::Transport(format!(
                "E2B Sandbox `{sandbox_id}` is paused (call `start_sandbox` before opening Worker stream)"
            )));
        }
        self.endpoint_cache
            .lock()
            .unwrap()
            .get(sandbox_id)
            .cloned()
            .ok_or_else(|| {
                ProviderError::Transport(format!(
                    "E2B Sandbox `{sandbox_id}` detail omitted `envdAccessToken`"
                ))
            })
    }

    fn locate_sidecar(&self) -> Result<WorkerSidecar, ProviderError> {
        match &self.cfg.worker_bin {
            Some(explicit) => WorkerSidecarLocator.locate_with(
                TargetArch::X86_64,
                Some(explicit.clone()),
                None,
                None,
                None,
            ),
            None => WorkerSidecarLocator.locate(TargetArch::X86_64),
        }
    }

    async fn start_envd_process(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        cmd: &str,
        args: &[String],
        stdin: bool,
    ) -> Result<reqwest::Response, (Option<StatusCode>, ProviderError)> {
        let (base_url, use_routing) = self.resolve_envd_target(sandbox_id, ep.domain.as_deref());
        let url = format!("{base_url}/process.Process/Start");
        let payload = encode_start_request(cmd, args, &[], None, stdin);
        let framed = wrap_connect_frame(0x00, &payload)
            .map_err(|err| (None, ProviderError::Transport(err.to_string())))?;

        let mut headers = self.envd_routing_headers(sandbox_id, use_routing);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/connect+proto"),
        );
        headers.insert(
            HeaderName::from_static(HDR_CONNECT_VERSION),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static(HDR_KEEPALIVE_INTERVAL),
            HeaderValue::from_static("25"),
        );
        headers.insert(AUTHORIZATION, HeaderValue::from_static(ROOT_BASIC_AUTH));
        headers.insert(
            HeaderName::from_static(HDR_ACCESS_TOKEN),
            HeaderValue::from_str(ep.envd_access_token.expose()).map_err(|err| {
                (
                    None,
                    ProviderError::Transport(format!("invalid envd access token header: {err}")),
                )
            })?,
        );

        let resp = tokio::time::timeout(
            self.limits.envd,
            self.envd_h2_client
                .post(&url)
                .headers(headers)
                .body(framed)
                .send(),
        )
        .await
        .map_err(|_| {
            (
                None,
                ProviderError::Timeout {
                    limit: "e2b_envd_timeout",
                    timeout_secs: self.limits.envd.as_secs(),
                    env_var: ENV_E2B_ENVD_TIMEOUT_SECS,
                },
            )
        })?
        .map_err(|err| {
            let msg = self.redact(&err.to_string(), &[ep.envd_access_token.expose()]);
            (
                None,
                ProviderError::Transport(format!("E2B envd Process.Start request failed: {msg}")),
            )
        })?;

        let status = resp.status();
        if !status.is_success() {
            let raw = resp.bytes().await.unwrap_or_default();
            let detail =
                truncate_and_redact(&String::from_utf8_lossy(&raw), MAX_ERROR_BODY_CHARS, |s| {
                    self.redact(s, &[ep.envd_access_token.expose()])
                });
            return Err((
                Some(status),
                ProviderError::Transport(format!(
                    "E2B envd Process.Start returned HTTP {}: {detail}",
                    status.as_u16()
                )),
            ));
        }
        Ok(resp)
    }

    async fn run_envd_oneshot_script(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        script: &str,
        timeout: Duration,
        limit_name: &'static str,
        env_var: &'static str,
    ) -> Result<(i32, String, String), ProviderError> {
        let resp = self
            .start_envd_process(
                sandbox_id,
                ep,
                "/bin/sh",
                &["-c".to_string(), script.to_string()],
                false,
            )
            .await
            .map_err(|(_, e)| e)?;

        let mut stream = resp.bytes_stream();
        let mut frame_buf = BytesMut::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            while let Some(frame) = try_pop_connect_frame(&mut frame_buf)
                .map_err(|err| ProviderError::Transport(format!("E2B envd frame error: {err}")))?
            {
                match frame {
                    ConnectFrame::Proto(payload) => match decode_start_response(&payload)
                        .map_err(|err| ProviderError::Transport(err.to_string()))?
                    {
                        ProcessEvent::Data {
                            stdout: so,
                            stderr: se,
                        } => {
                            stdout.extend_from_slice(&so);
                            stderr.extend_from_slice(&se);
                            if stderr.len() > STDERR_RING_LIMIT {
                                let drain = stderr.len() - STDERR_RING_LIMIT;
                                stderr.drain(..drain);
                            }
                        }
                        ProcessEvent::End { exit_code: ec, .. } => {
                            exit_code = Some(ec);
                        }
                        ProcessEvent::Start { .. }
                        | ProcessEvent::KeepAlive
                        | ProcessEvent::Unknown => {}
                    },
                    ConnectFrame::EndStream(end) => {
                        if let Some(err) = end.error {
                            let detail = self.redact(
                                &format!("{}: {}", err.code, err.message.unwrap_or_default()),
                                &[ep.envd_access_token.expose()],
                            );
                            return Err(ProviderError::Transport(format!(
                                "E2B envd command failed: {detail}"
                            )));
                        }
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ProviderError::Timeout {
                    limit: limit_name,
                    timeout_secs: timeout.as_secs(),
                    env_var,
                });
            }
            match tokio::time::timeout(remaining, stream.next()).await {
                Ok(Some(Ok(chunk))) => frame_buf.extend_from_slice(&chunk),
                Ok(Some(Err(err))) => {
                    let msg = self.redact(&err.to_string(), &[ep.envd_access_token.expose()]);
                    return Err(ProviderError::Transport(format!(
                        "E2B envd stream read failed: {msg}"
                    )));
                }
                Ok(None) => break,
                Err(_) => {
                    return Err(ProviderError::Timeout {
                        limit: limit_name,
                        timeout_secs: timeout.as_secs(),
                        env_var,
                    });
                }
            }
        }

        let code = exit_code.unwrap_or(0);
        let so_str = self.redact(
            &String::from_utf8_lossy(&stdout),
            &[ep.envd_access_token.expose()],
        );
        let se_str = truncate_and_redact(
            &String::from_utf8_lossy(&stderr),
            MAX_ERROR_BODY_CHARS,
            |s| self.redact(s, &[ep.envd_access_token.expose()]),
        );
        Ok((code, so_str, se_str))
    }

    async fn upload_worker_raw_http1(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        sidecar: &WorkerSidecar,
        tmp_path: &str,
    ) -> Result<(), ProviderError> {
        let (base_url, use_routing) = self.resolve_envd_target(sandbox_id, ep.domain.as_deref());
        let url = format!(
            "{base_url}/files?path={}&username=root",
            pct_encode_segment(tmp_path)
        );
        let mut headers = self.envd_routing_headers(sandbox_id, use_routing);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            HeaderName::from_static(HDR_ACCESS_TOKEN),
            HeaderValue::from_str(ep.envd_access_token.expose()).map_err(|err| {
                ProviderError::Transport(format!("invalid envd access token header: {err}"))
            })?,
        );

        let resp = self
            .envd_upload_client
            .post(&url)
            .headers(headers)
            .body(sidecar.bytes.clone())
            .send()
            .await
            .map_err(|err| {
                let msg = self.redact(&err.to_string(), &[ep.envd_access_token.expose()]);
                if err.is_timeout() {
                    ProviderError::Timeout {
                        limit: "e2b_envd_timeout",
                        timeout_secs: self.limits.envd.as_secs(),
                        env_var: ENV_E2B_ENVD_TIMEOUT_SECS,
                    }
                } else {
                    ProviderError::Transport(format!("E2B POST /files upload failed: {msg}"))
                }
            })?;
        let status = resp.status();
        if !status.is_success() {
            let raw = resp.bytes().await.unwrap_or_default();
            let detail =
                truncate_and_redact(&String::from_utf8_lossy(&raw), MAX_ERROR_BODY_CHARS, |s| {
                    self.redact(s, &[ep.envd_access_token.expose()])
                });
            return Err(ProviderError::Transport(format!(
                "E2B POST /files upload returned HTTP {}: {detail}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    async fn attempt_warm_worker_stream(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        sidecar: &WorkerSidecar,
    ) -> Result<E2bBootstrapAttempt, (Option<StatusCode>, ProviderError)> {
        let dind_flag = if ep.docker_mode == Some(DockerMode::Dind) {
            "--require-dind"
        } else {
            ""
        };
        let fp_q = shell_single_quote(&sidecar.fingerprint);
        let direct_worker =
            format!("{WORKER_REMOTE_PATH} worker --socket {SUPERVISOR_REMOTE_SOCKET}");
        let su_worker = shell_single_quote(&format!(
            "[ -r {WORKER_ENV_SCRIPT_PATH} ] && . {WORKER_ENV_SCRIPT_PATH}; exec {direct_worker}"
        ));
        let drop_exec = render_runtime_user_drop_snippet(&direct_worker, &su_worker, true);

        let bootstrap_script = format!(
            "set -eu\n\
             WANT={fp_q}\n\
             NEED_BIN=0\n\
             if [ ! -x {WORKER_REMOTE_PATH} ] || [ \"$({WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)\" != \"$WANT\" ]; then NEED_BIN=1; fi\n\
             NEED_SUP=0\n\
             if [ \"$NEED_BIN\" -eq 1 ] || ! {WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} {dind_flag} >/dev/null 2>&1; then NEED_SUP=1; fi\n\
             if [ \"$NEED_BIN\" -eq 1 ] || [ \"$NEED_SUP\" -eq 1 ]; then\n\
               printf '{NEED_SETUP_PREFIX}%d:%d\\n' \"$NEED_BIN\" \"$NEED_SUP\"\n\
               exit 0\n\
             fi\n\
             printf '{STREAM_GO_SENTINEL}\\n'\n\
             [ -r {WORKER_ENV_SCRIPT_PATH} ] && . {WORKER_ENV_SCRIPT_PATH}\n\
             {drop_exec}\n"
        );

        let resp = self
            .start_envd_process(
                sandbox_id,
                ep,
                "/bin/sh",
                &["-c".to_string(), bootstrap_script],
                true,
            )
            .await?;

        let mut body_stream = resp.bytes_stream();
        let mut frame_buf = BytesMut::new();
        let mut line_buf = Vec::<u8>::new();
        let mut stderr_ring = Vec::<u8>::new();
        let mut pid: Option<u32> = None;
        let deadline = tokio::time::Instant::now() + self.limits.envd;

        let (first_line, leftover) = loop {
            while let Some(frame) = try_pop_connect_frame(&mut frame_buf)
                .map_err(|err| (None, ProviderError::Transport(err.to_string())))?
            {
                match frame {
                    ConnectFrame::Proto(payload) => match decode_start_response(&payload)
                        .map_err(|err| (None, ProviderError::Transport(err.to_string())))?
                    {
                        ProcessEvent::Start { pid: p } => {
                            pid = Some(p);
                        }
                        ProcessEvent::Data { stdout, stderr } => {
                            if !stderr.is_empty() {
                                stderr_ring.extend_from_slice(&stderr);
                                if stderr_ring.len() > STDERR_RING_LIMIT {
                                    let drain = stderr_ring.len() - STDERR_RING_LIMIT;
                                    stderr_ring.drain(..drain);
                                }
                            }
                            if !stdout.is_empty() {
                                line_buf.extend_from_slice(&stdout);
                                if let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
                                    let line = String::from_utf8_lossy(&line_buf[..nl])
                                        .trim_end_matches('\r')
                                        .to_string();
                                    let rest = line_buf[nl + 1..].to_vec();
                                    return self.finish_bootstrap_handshake(
                                        sandbox_id,
                                        ep,
                                        pid,
                                        line,
                                        rest,
                                        frame_buf,
                                        body_stream,
                                        stderr_ring,
                                    );
                                }
                                if line_buf.len() > 8192 {
                                    return Err((
                                        None,
                                        ProviderError::Transport(
                                            "E2B Worker bootstrap emitted >8 KiB before sentinel newline"
                                                .to_string(),
                                        ),
                                    ));
                                }
                            }
                        }
                        ProcessEvent::End {
                            exit_code,
                            status,
                            error,
                            ..
                        } => {
                            let tok = ep.envd_access_token.expose();
                            let se = truncate_and_redact(
                                &String::from_utf8_lossy(&stderr_ring),
                                MAX_ERROR_BODY_CHARS,
                                |s| self.redact(s, &[tok]),
                            );
                            let safe_status =
                                truncate_and_redact(&status, MAX_ERROR_BODY_CHARS, |s| {
                                    self.redact(s, &[tok])
                                });
                            let safe_err = truncate_and_redact(
                                error.as_deref().unwrap_or_default(),
                                MAX_ERROR_BODY_CHARS,
                                |s| self.redact(s, &[tok]),
                            );
                            return Err((
                                None,
                                ProviderError::Transport(format!(
                                    "E2B Worker bootstrap exited before ready sentinel (exit={exit_code}, status={safe_status}, error={safe_err}, stderr={se})"
                                )),
                            ));
                        }
                        ProcessEvent::KeepAlive | ProcessEvent::Unknown => {}
                    },
                    ConnectFrame::EndStream(end) => {
                        let se = truncate_and_redact(
                            &String::from_utf8_lossy(&stderr_ring),
                            MAX_ERROR_BODY_CHARS,
                            |s| self.redact(s, &[ep.envd_access_token.expose()]),
                        );
                        let msg = end
                            .error
                            .map(|e| format!("{}: {}", e.code, e.message.unwrap_or_default()))
                            .unwrap_or_else(|| "EOF".to_string());
                        let safe = self.redact(&msg, &[ep.envd_access_token.expose()]);
                        return Err((
                            None,
                            ProviderError::Transport(format!(
                                "E2B Worker bootstrap stream ended early ({safe}; stderr: {se})"
                            )),
                        ));
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err((
                    None,
                    ProviderError::Timeout {
                        limit: "e2b_envd_timeout",
                        timeout_secs: self.limits.envd.as_secs(),
                        env_var: ENV_E2B_ENVD_TIMEOUT_SECS,
                    },
                ));
            }
            match tokio::time::timeout(remaining, body_stream.next()).await {
                Ok(Some(Ok(chunk))) => frame_buf.extend_from_slice(&chunk),
                Ok(Some(Err(err))) => {
                    let msg = self.redact(&err.to_string(), &[ep.envd_access_token.expose()]);
                    return Err((
                        None,
                        ProviderError::Transport(format!("E2B Worker bootstrap read error: {msg}")),
                    ));
                }
                Ok(None) => {
                    let line = String::from_utf8_lossy(&line_buf)
                        .trim_end_matches('\r')
                        .to_string();
                    break (line, Vec::new());
                }
                Err(_) => {
                    return Err((
                        None,
                        ProviderError::Timeout {
                            limit: "e2b_envd_timeout",
                            timeout_secs: self.limits.envd.as_secs(),
                            env_var: ENV_E2B_ENVD_TIMEOUT_SECS,
                        },
                    ));
                }
            }
        };

        self.finish_bootstrap_handshake(
            sandbox_id,
            ep,
            pid,
            first_line,
            leftover,
            frame_buf,
            body_stream,
            stderr_ring,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_bootstrap_handshake<S>(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        pid: Option<u32>,
        first_line: String,
        leftover: Vec<u8>,
        mut frame_buf: BytesMut,
        mut body_stream: S,
        initial_stderr: Vec<u8>,
    ) -> Result<E2bBootstrapAttempt, (Option<StatusCode>, ProviderError)>
    where
        S: futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Unpin + Send + 'static,
    {
        if first_line == STREAM_GO_SENTINEL {
            let Some(pid) = pid else {
                return Err((
                    None,
                    ProviderError::Transport(
                        "E2B envd Process.Start omitted StartEvent pid before OFFRIG_STREAM_GO"
                            .to_string(),
                    ),
                ));
            };

            let (base_url, use_routing) =
                self.resolve_envd_target(sandbox_id, ep.domain.as_deref());
            let routing_headers = self.envd_routing_headers(sandbox_id, use_routing);
            let envd_ctx = EnvdUnaryCtx {
                client: self.envd_h2_client.clone(),
                base_url,
                routing_headers,
                access_token: ep.envd_access_token.clone(),
                api_key: self.cfg.api_key.clone(),
                rpc_timeout: self.limits.envd,
            };

            let (app_half, bridge_half) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
            let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_half);
            let (stdin_tx, mut stdin_rx) = mpsc::channel::<Bytes>(STDIN_CHANNEL_CAPACITY);
            let exited = Arc::new(AtomicBool::new(false));
            let exited_notify = Arc::new(Notify::new());
            let close_stdin_sent = Arc::new(AtomicBool::new(false));

            // Reader task: decode Connect frames -> bridge_write.
            // Keep draining Connect frames after `bridge_write` closes so `ProcessEvent::End` /
            // `EndStream` can still flip `exited` and wake `Drop`'s 500 ms grace wait.
            let exited_r = Arc::clone(&exited);
            let exited_notify_r = Arc::clone(&exited_notify);
            let reader_task = tokio::spawn(async move {
                let mut bridge_closed = false;
                if !leftover.is_empty() && bridge_write.write_all(&leftover).await.is_err() {
                    bridge_closed = true;
                }
                loop {
                    while let Ok(Some(frame)) = try_pop_connect_frame(&mut frame_buf) {
                        match frame {
                            ConnectFrame::Proto(payload) => match decode_start_response(&payload) {
                                Ok(ProcessEvent::Data { stdout, .. }) => {
                                    if !bridge_closed
                                        && !stdout.is_empty()
                                        && bridge_write.write_all(&stdout).await.is_err()
                                    {
                                        bridge_closed = true;
                                    }
                                }
                                Ok(ProcessEvent::End { .. }) => {
                                    exited_r.store(true, Ordering::Release);
                                    exited_notify_r.notify_waiters();
                                    if !bridge_closed {
                                        let _ = bridge_write.shutdown().await;
                                    }
                                    return;
                                }
                                Ok(
                                    ProcessEvent::Start { .. }
                                    | ProcessEvent::KeepAlive
                                    | ProcessEvent::Unknown,
                                ) => {}
                                Err(_) => {
                                    if !bridge_closed {
                                        let _ = bridge_write.shutdown().await;
                                    }
                                    return;
                                }
                            },
                            ConnectFrame::EndStream(_) => {
                                exited_r.store(true, Ordering::Release);
                                exited_notify_r.notify_waiters();
                                if !bridge_closed {
                                    let _ = bridge_write.shutdown().await;
                                }
                                return;
                            }
                        }
                    }

                    match body_stream.next().await {
                        Some(Ok(chunk)) => frame_buf.extend_from_slice(&chunk),
                        Some(Err(_)) | None => {
                            exited_r.store(true, Ordering::Release);
                            exited_notify_r.notify_waiters();
                            if !bridge_closed {
                                let _ = bridge_write.shutdown().await;
                            }
                            return;
                        }
                    }
                }
            });

            // Duplex-to-channel pump task (`bridge_read` -> `mpsc(16)`).
            let pump_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match bridge_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stdin_tx
                                .send(Bytes::copy_from_slice(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });

            // Serialized unary `SendInput` sender with greedy `try_recv` coalescing up to `1 MiB`.
            let sender_ctx = envd_ctx.clone();
            let close_stdin_sender = Arc::clone(&close_stdin_sent);
            let exited_sender = Arc::clone(&exited);
            let sender_task = tokio::spawn(async move {
                let mut pending_carry: Option<Bytes> = None;
                loop {
                    let first = match pending_carry.take() {
                        Some(c) => c,
                        None => match stdin_rx.recv().await {
                            Some(c) => c,
                            None => break,
                        },
                    };
                    let mut batch = Vec::with_capacity(first.len().min(UNARY_COALESCE_MAX_BYTES));
                    if first.len() > UNARY_COALESCE_MAX_BYTES {
                        batch.extend_from_slice(&first[..UNARY_COALESCE_MAX_BYTES]);
                        pending_carry = Some(first.slice(UNARY_COALESCE_MAX_BYTES..));
                    } else {
                        batch.extend_from_slice(&first);
                        while batch.len() < UNARY_COALESCE_MAX_BYTES {
                            match stdin_rx.try_recv() {
                                Ok(next) => {
                                    let room = UNARY_COALESCE_MAX_BYTES - batch.len();
                                    if next.len() <= room {
                                        batch.extend_from_slice(&next);
                                    } else {
                                        batch.extend_from_slice(&next[..room]);
                                        pending_carry = Some(next.slice(room..));
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    if sender_ctx.send_input(pid, &batch).await.is_err() {
                        return;
                    }
                }
                if !exited_sender.load(Ordering::Acquire)
                    && !close_stdin_sender.load(Ordering::Acquire)
                    && sender_ctx
                        .close_stdin(pid, Duration::from_millis(2500))
                        .await
                        .is_ok()
                {
                    close_stdin_sender.store(true, Ordering::Release);
                }
            });

            return Ok(E2bBootstrapAttempt::Ready(Box::pin(E2bWorkerStream {
                stream: app_half,
                pid,
                envd_ctx,
                exited,
                exited_notify,
                close_stdin_sent,
                reader_task: Some(reader_task),
                pump_task,
                sender_task,
            })));
        }

        if let Some(rest) = first_line.strip_prefix(NEED_SETUP_PREFIX) {
            let mut parts = rest.split(':');
            let need_upload = parts.next() == Some("1");
            let need_supervisor = parts.next() == Some("1");
            return Ok(E2bBootstrapAttempt::NeedSetup {
                need_upload,
                need_supervisor,
            });
        }

        let se = truncate_and_redact(
            &String::from_utf8_lossy(&initial_stderr),
            MAX_ERROR_BODY_CHARS,
            |s| self.redact(s, &[ep.envd_access_token.expose()]),
        );
        let sanitized = self.redact(&first_line, &[ep.envd_access_token.expose()]);
        Err((
            None,
            ProviderError::Transport(format!(
                "unexpected E2B Worker bootstrap output `{sanitized}` (stderr: {se})"
            )),
        ))
    }

    async fn run_cold_bootstrap_setup(
        &self,
        sandbox_id: &str,
        ep: &CachedSandboxEndpoint,
        sidecar: &WorkerSidecar,
        need_upload: bool,
        need_supervisor: bool,
    ) -> Result<(), ProviderError> {
        let lock = self.sandbox_lock(sandbox_id);
        let _guard = lock.lock().await;

        if need_upload {
            let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
            let tmp_path = format!("/usr/local/lib/offrig/.offrigd.tmp.{nonce}");
            self.upload_worker_raw_http1(sandbox_id, ep, sidecar, &tmp_path)
                .await?;
            let tmp_q = shell_single_quote(&tmp_path);
            let fp_q = shell_single_quote(&sidecar.fingerprint);
            let install_script = format!(
                "set -eu\n\
                 mkdir -p /usr/local/lib/offrig\n\
                 chown 0:0 /usr/local/lib/offrig && chmod 0755 /usr/local/lib/offrig\n\
                 exec 9>/usr/local/lib/offrig/.install.lock\n\
                 if command -v flock >/dev/null 2>&1; then flock 9; fi\n\
                 if [ -x {WORKER_REMOTE_PATH} ] && [ \"$({WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)\" = {fp_q} ]; then\n\
                   rm -f {tmp_q}\n\
                 else\n\
                   chown 0:0 {tmp_q} && chmod 0755 {tmp_q} && mv -f {tmp_q} {WORKER_REMOTE_PATH}\n\
                 fi\n"
            );
            let (code, _, stderr) = self
                .run_envd_oneshot_script(
                    sandbox_id,
                    ep,
                    &install_script,
                    self.limits.envd,
                    "e2b_envd_timeout",
                    ENV_E2B_ENVD_TIMEOUT_SECS,
                )
                .await?;
            if code != 0 {
                return Err(ProviderError::Transport(format!(
                    "E2B atomic offrigd install failed (exit={code}): {stderr}"
                )));
            }
        }

        if need_supervisor || need_upload {
            let is_dind = ep.docker_mode == Some(DockerMode::Dind);
            let dind_flag = if is_dind { "--dind" } else { "" };
            let req_dind_flag = if is_dind { "--require-dind" } else { "" };
            let wait_timeout = if is_dind {
                self.limits.dind
            } else {
                self.limits.envd
            };
            let wait_secs = wait_timeout.as_secs().max(5);
            let sup_script = format!(
                "set -eu\n\
                 mkdir -p /run/offrig\n\
                 exec 9>/run/offrig/.setup.lock\n\
                 if command -v flock >/dev/null 2>&1; then flock 9; fi\n\
                 _uid=0; _gid=0\n\
                 if [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then\n\
                   IFS=: read -r _ruid _rgid _runame _ruhome < {DAYTONA_RUNTIME_USER_FILE} || true\n\
                   [ -n \"${{_ruid:-}}\" ] && _uid=\"$_ruid\"\n\
                   [ -n \"${{_rgid:-}}\" ] && _gid=\"$_rgid\"\n\
                 fi\n\
                 if ! {WORKER_REMOTE_PATH} probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} {req_dind_flag} >/dev/null 2>&1; then\n\
                   nohup {WORKER_REMOTE_PATH} supervisor --background --idle-minutes 0 {dind_flag} --runtime-dir /run/offrig --socket-user \"$_uid:$_gid\" </dev/null >{SUPERVISOR_LOG_PATH} 2>&1 9>&- &\n\
                 fi\n\
                 {WORKER_REMOTE_PATH} wait-ready --socket {SUPERVISOR_REMOTE_SOCKET} {req_dind_flag} --timeout {wait_secs}\n"
            );
            let (limit_name, env_var) = if is_dind {
                ("e2b_dind_timeout", ENV_E2B_DIND_TIMEOUT_SECS)
            } else {
                ("e2b_envd_timeout", ENV_E2B_ENVD_TIMEOUT_SECS)
            };
            let (code, _, stderr) = self
                .run_envd_oneshot_script(
                    sandbox_id,
                    ep,
                    &sup_script,
                    wait_timeout + Duration::from_secs(10),
                    limit_name,
                    env_var,
                )
                .await?;
            if code != 0 {
                return Err(ProviderError::Transport(format!(
                    "E2B supervisor bootstrap failed (exit={code}): {stderr}"
                )));
            }
        }
        Ok(())
    }

    fn sandbox_dto_to_info(&self, dto: &ListedSandboxDto) -> Option<SandboxInfo> {
        let labels = dto.metadata.clone().unwrap_or_default();
        if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
            return None;
        }
        let kind = labels
            .get(LBL_KIND)
            .and_then(|v| SandboxKind::from_label(v))
            .unwrap_or(SandboxKind::Sandbox);
        let state = match dto.state.to_ascii_lowercase().as_str() {
            "running" => SandboxState::Running,
            "paused" => SandboxState::Stopped,
            "creating" => SandboxState::Created,
            other => SandboxState::Other(other.to_string()),
        };
        let env_hash = labels.get(LBL_ENV_HASH).cloned().unwrap_or_default();
        let lock_hash = labels.get(LBL_LOCK_HASH).cloned().unwrap_or_default();
        let worktree_hash = labels.get(LBL_WORKTREE).cloned().unwrap_or_default();
        let worktree_path = labels.get(LBL_WORKTREE_PATH).cloned();
        let repo_id = labels.get(LBL_REPO).cloned();
        let arch = labels
            .get(LBL_ARCH)
            .and_then(|a| TargetArch::parse(a))
            .or(Some(TargetArch::X86_64));
        let docker_mode = labels
            .get(LBL_DOCKER_MODE)
            .and_then(|v| DockerMode::from_label(v))
            .unwrap_or(DockerMode::Off);
        self.remember_docker_mode(&dto.sandbox_id, docker_mode);
        if let Some(secs) = labels
            .get(LBL_TIMEOUT_SECS)
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&t| t > 0)
        {
            self.record_sandbox_timeout(&dto.sandbox_id, secs);
        }
        // Decouple requested `minFreeDiskMb` from E2B's variable total `diskSizeMB` (`ADR-0019`).
        let disk_mib = labels
            .get(LBL_DISK_MIB)
            .and_then(|raw| raw.parse::<u64>().ok())
            .filter(|&d| d > 0);
        let resources = ResourceSpec {
            cpu: dto.cpu_count.filter(|&c| c > 0),
            memory_mib: dto.memory_mb.filter(|&m| m > 0),
            disk_mib,
        };
        let name = labels
            .get(LBL_NAME)
            .cloned()
            .unwrap_or_else(|| dto.sandbox_id.clone());
        let created_at = labels
            .get(LBL_CREATED_AT)
            .cloned()
            .or_else(|| dto.started_at.clone());
        let image = labels
            .get(LBL_SNAPSHOT)
            .cloned()
            .or_else(|| dto.alias.clone());
        let image_id = (!dto.template_id.is_empty()).then(|| dto.template_id.clone());

        Some(SandboxInfo {
            id: SandboxId(dto.sandbox_id.clone()),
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
            created_at,
            resources,
            docker_mode,
            labels,
        })
    }
}

enum E2bBootstrapAttempt {
    Ready(BoxedStream),
    NeedSetup {
        need_upload: bool,
        need_supervisor: bool,
    },
}

#[derive(Clone)]
struct EnvdUnaryCtx {
    client: Client,
    base_url: String,
    routing_headers: HeaderMap,
    access_token: SecretValue,
    api_key: SecretValue,
    rpc_timeout: Duration,
}

impl EnvdUnaryCtx {
    async fn post_unary(
        &self,
        path: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        let url = format!("{}{path}", self.base_url);
        let mut headers = self.routing_headers.clone();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/proto"));
        headers.insert(
            HeaderName::from_static(HDR_CONNECT_VERSION),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_static(HDR_ACCESS_TOKEN),
            HeaderValue::from_str(self.access_token.expose())
                .map_err(|e| format!("invalid token header: {e}"))?,
        );

        let resp = tokio::time::timeout(
            timeout,
            self.client.post(&url).headers(headers).body(body).send(),
        )
        .await
        .map_err(|_| {
            format!(
                "envd {path} exceeded e2b_envd_timeout ({}s; configure via {ENV_E2B_ENVD_TIMEOUT_SECS})",
                timeout.as_secs()
            )
        })?
        .map_err(|err| {
            if err.is_timeout() {
                return format!(
                    "envd {path} exceeded e2b_envd_timeout ({}s; configure via {ENV_E2B_ENVD_TIMEOUT_SECS})",
                    timeout.as_secs()
                );
            }
            redact_e2b_text(
                &err.to_string(),
                self.api_key.expose(),
                &[self.access_token.expose()],
            )
        })?;
        let status = resp.status();
        let raw = resp.bytes().await.unwrap_or_default().to_vec();
        Ok((status, raw))
    }

    async fn send_input(&self, pid: u32, chunk: &[u8]) -> Result<(), String> {
        let req = encode_send_input_request(pid, chunk);
        let (status, body) = self
            .post_unary("/process.Process/SendInput", req, self.rpc_timeout)
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(truncate_and_redact(
                &String::from_utf8_lossy(&body),
                MAX_ERROR_BODY_CHARS,
                |s| redact_e2b_text(s, self.api_key.expose(), &[self.access_token.expose()]),
            ))
        }
    }

    async fn close_stdin(&self, pid: u32, timeout: Duration) -> Result<bool, String> {
        let req = encode_close_stdin_request(pid);
        let (status, body) = self
            .post_unary("/process.Process/CloseStdin", req, timeout)
            .await?;
        if status.is_success() {
            return Ok(true);
        }
        let lower = String::from_utf8_lossy(&body).to_ascii_lowercase();
        if status == StatusCode::NOT_FOUND || lower.contains("not_found") {
            return Ok(false);
        }
        Err(truncate_and_redact(
            &String::from_utf8_lossy(&body),
            MAX_ERROR_BODY_CHARS,
            |s| redact_e2b_text(s, self.api_key.expose(), &[self.access_token.expose()]),
        ))
    }

    async fn send_signal(&self, pid: u32, signal: u32, timeout: Duration) {
        let req = encode_send_signal_request(pid, signal);
        let _ = self
            .post_unary("/process.Process/SendSignal", req, timeout)
            .await;
    }
}

/// Bidirectional [`BoxedStream`] bridging `offrigd worker` over E2B `envd`
/// server-streaming `Process.Start` + serialized coalesced unary `Process.SendInput`,
/// with non-blocking 5 s `Drop` teardown (`CloseStdin` -> 500 ms grace -> `SIGTERM`).
struct E2bWorkerStream {
    stream: DuplexStream,
    pid: u32,
    envd_ctx: EnvdUnaryCtx,
    exited: Arc<AtomicBool>,
    exited_notify: Arc<Notify>,
    close_stdin_sent: Arc<AtomicBool>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
    pump_task: tokio::task::JoinHandle<()>,
    sender_task: tokio::task::JoinHandle<()>,
}

impl AsyncRead for E2bWorkerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for E2bWorkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for E2bWorkerStream {
    fn drop(&mut self) {
        self.pump_task.abort();
        self.sender_task.abort();

        let reader_task = self.reader_task.take();
        if self.exited.load(Ordering::Acquire) {
            if let Some(task) = reader_task {
                task.abort();
            }
            return;
        }
        let ctx = self.envd_ctx.clone();
        let pid = self.pid;
        let exited = Arc::clone(&self.exited);
        let exited_notify = Arc::clone(&self.exited_notify);
        let close_stdin_sent = Arc::clone(&self.close_stdin_sent);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    let should_wait_and_sigterm = if !close_stdin_sent.swap(true, Ordering::AcqRel)
                    {
                        match ctx.close_stdin(pid, Duration::from_millis(2500)).await {
                            Ok(true) => true,
                            Ok(false) => false, // Process already exited (`not_found`).
                            Err(_) => {
                                ctx.send_signal(pid, SIGNAL_SIGTERM, Duration::from_secs(2))
                                    .await;
                                false
                            }
                        }
                    } else {
                        // `CloseStdin` was already sent on half-close; still wait for exit and
                        // escalate to `SIGTERM` if the worker hangs.
                        true
                    };

                    if should_wait_and_sigterm && !exited.load(Ordering::Acquire) {
                        let notified = exited_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !exited.load(Ordering::Acquire) {
                            let _ =
                                tokio::time::timeout(Duration::from_millis(500), notified).await;
                        }
                        if !exited.load(Ordering::Acquire) {
                            ctx.send_signal(pid, SIGNAL_SIGTERM, Duration::from_secs(2))
                                .await;
                        }
                    }
                })
                .await;
                if let Some(task) = reader_task {
                    task.abort();
                }
            });
        } else if let Some(task) = reader_task {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// `Provider` trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl Provider for E2bProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let (sb_status, _, sb_body) = self
            .send_api_request(Method::GET, "/v2/sandboxes?limit=1", None, None)
            .await?;
        if !sb_status.is_success() {
            return Err(self.map_api_error(
                sb_status,
                &sb_body,
                "probe (/v2/sandboxes)",
                NotFoundKind::Other,
            ));
        }

        let (tpl_status, _, tpl_body) = self
            .send_api_request(Method::GET, "/v2/templates?limit=1", None, None)
            .await?;
        if !tpl_status.is_success() {
            return Err(self.map_api_error(
                tpl_status,
                &tpl_body,
                "probe (/v2/templates)",
                NotFoundKind::Other,
            ));
        }

        Ok(RigCapabilities {
            arch: TargetArch::X86_64,
            runtime_kind: ContainerRuntimeKind::E2b,
            runtime_version: Some("v2".to_string()),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: false,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            max_cpu: Some(MAX_E2B_CPU),
            max_memory_mib: None,
            max_disk_mib: None,
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let (profile, _) = Self::validate_base_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let alias = format_e2b_base_alias(spec.arch, &spec.env_hash, profile)?;
        let Some(info) = self.get_template_v2_info(&alias).await? else {
            return Ok(None);
        };
        let is_ready = info
            .build_status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("ready"));
        if is_ready && info.default_build.is_some() {
            Ok(Some(SnapshotRef {
                id: SnapshotId(info.template_id),
                tag: alias,
                env_hash: spec.env_hash.clone(),
                arch: spec.arch,
            }))
        } else {
            Ok(None)
        }
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let (profile, parsed_df) = Self::validate_base_spec(spec)?;
        if let Some(hit) = self.lookup_base_snapshot(spec).await? {
            return Ok(hit);
        }
        let alias = format_e2b_base_alias(spec.arch, &spec.env_hash, profile)?;

        let (from_image, from_template, steps) = match &spec.build {
            BaseSnapshotBuild::CuratedDefault { dockerfile } => {
                let (img, steps) = build_curated_default_plan(dockerfile)?;
                (Some(img), None, steps)
            }
            BaseSnapshotBuild::CuratedDerived {
                base_dockerfile,
                base_env_hash,
                docker_mode,
                packages,
                mise_files,
                setup,
            } => {
                let parent_spec = BaseSnapshotSpec {
                    arch: spec.arch,
                    env_hash: base_env_hash.clone(),
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: base_dockerfile.clone(),
                    },
                    force_rebuild: spec.force_rebuild && spec.no_cache,
                    no_cache: spec.no_cache,
                    resources: spec.resources.clone(),
                };
                let parent_ref = self.ensure_base_snapshot(&parent_spec).await?;
                let steps = build_curated_derived_steps(
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                (None, Some(parent_ref.tag), steps)
            }
            BaseSnapshotBuild::CustomImage {
                image,
                docker_mode,
                packages,
                mise_files,
                setup,
            } => {
                let steps =
                    build_custom_image_steps(*docker_mode, packages, mise_files, setup.as_deref());
                (Some(image.clone()), None, steps)
            }
            BaseSnapshotBuild::CustomDockerfile {
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                let parsed = parsed_df.expect("validated CustomDockerfile parsed");
                let (img, steps) = build_custom_dockerfile_plan(
                    parsed,
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                (Some(img), None, steps)
            }
        };

        let template_id = self
            .run_template_build(
                &alias,
                profile,
                from_image,
                from_template,
                steps,
                spec.no_cache,
            )
            .await?;

        Ok(SnapshotRef {
            id: SnapshotId(template_id),
            tag: alias,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let mut superseded_saved_ids: Vec<SnapshotId> = Vec::new();

        let alias = match meta.kind {
            SnapshotKind::Deps => {
                let lock_hash = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "Deps Snapshot capture requires `meta.lock_hash`".to_string(),
                    )
                })?;
                let repo_id = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot capture requires `meta.repo`".to_string())
                })?;
                let detail = self.get_sandbox_detail(&sandbox_id.0).await?;
                let disk_mib = detail
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get(LBL_DISK_MIB))
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let profile = E2bResourceProfile {
                    cpu: detail.cpu_count.unwrap_or(DEFAULT_E2B_CPU),
                    memory_mib: detail.memory_mb.unwrap_or(DEFAULT_E2B_MEMORY_MIB),
                    disk_mib,
                };
                format_e2b_deps_alias(meta.arch, &meta.env_hash, lock_hash, profile, repo_id)?
            }
            SnapshotKind::Saved => {
                let saved_name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot capture requires `meta.name`".to_string())
                })?;
                validate_e2b_saved_snapshot_name(saved_name)?;
                let alias = format_e2b_saved_alias(
                    meta.arch,
                    Some(&meta.env_hash),
                    meta.lock_hash.as_deref(),
                    meta.repo.as_deref(),
                    saved_name,
                )?;
                // Track all existing Saved Snapshots with the same name but different metadata alias
                // so we can clean them up after capturing the replacement (`ADR-0019`).
                if let Ok(existing) = self
                    .list_snapshots(&SnapshotFilter {
                        kind: Some(SnapshotKind::Saved),
                        ..Default::default()
                    })
                    .await
                {
                    superseded_saved_ids.extend(
                        existing
                            .into_iter()
                            .filter(|s| s.name.as_deref() == Some(saved_name))
                            .map(|s| s.id),
                    );
                }
                alias
            }
            SnapshotKind::Base | SnapshotKind::BaseIntermediate => {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation:
                        "capture_snapshot for Base/BaseIntermediate (use ensure_base_snapshot)"
                            .into(),
                });
            }
        };

        let payload = serde_json::to_value(SandboxSnapshotRequest {
            name: alias.clone(),
            // Unconditional filesystem-only snapshot: never persist guest RAM (`ADR-0019`).
            memory: false,
        })
        .map_err(|err| {
            ProviderError::Other(format!("failed serializing snapshot request: {err}"))
        })?;
        let path = format!("/sandboxes/{}/snapshots", pct_encode_segment(&sandbox_id.0));
        let idem = next_idempotency_key("snap");

        let (status, _, body) = tokio::time::timeout(
            self.limits.snapshot,
            self.send_api_request_with_timeout(
                Method::POST,
                &path,
                Some(&payload),
                Some(&idem),
                self.limits.snapshot,
                "e2b_snapshot_timeout",
                ENV_E2B_SNAPSHOT_TIMEOUT_SECS,
            ),
        )
        .await
        .map_err(|_| ProviderError::Timeout {
            limit: "e2b_snapshot_timeout",
            timeout_secs: self.limits.snapshot.as_secs(),
            env_var: ENV_E2B_SNAPSHOT_TIMEOUT_SECS,
        })??;

        if !status.is_success() {
            let body_lower = String::from_utf8_lossy(&body).to_ascii_lowercase();
            if status == StatusCode::BAD_REQUEST
                && body_lower.contains("snapshot_filesystem_only_disabled")
            {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation: "filesystem-only one-to-many Snapshots (`memory: false` is disabled for this E2B team; offrig refuses to capture guest RAM into shared Snapshots per ADR-0019)".into(),
                });
            }
            if status == StatusCode::CONFLICT
                && body_lower.contains("snapshot_filesystem_only_unsupported_node")
            {
                return Err(ProviderError::Unsupported {
                    provider: "e2b",
                    operation: "filesystem-only one-to-many Snapshots on this E2B orchestrator node (offrig refuses to downgrade to `memory: true` per ADR-0019)".into(),
                });
            }
            return Err(self.map_api_error(
                status,
                &body,
                "capture_snapshot",
                NotFoundKind::Sandbox(&sandbox_id.0),
            ));
        }

        let created: SnapshotTemplateItem = serde_json::from_slice(&body).map_err(|err| {
            ProviderError::Transport(format!("invalid E2B snapshot capture JSON: {err}"))
        })?;

        for old_id in superseded_saved_ids {
            if old_id.0 != created.snapshot_id {
                let _ = self.delete_snapshot(&old_id).await;
            }
        }

        Ok(SnapshotRef {
            id: SnapshotId(created.snapshot_id),
            tag: alias,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let want_base = filter.kind.is_none() || filter.kind == Some(SnapshotKind::Base);
        let want_snaps = filter.kind.is_none()
            || matches!(filter.kind, Some(SnapshotKind::Deps | SnapshotKind::Saved));
        let filter_profile = filter
            .resources
            .as_ref()
            .map(normalize_e2b_resource_spec)
            .map(|r| E2bResourceProfile {
                cpu: r.cpu.unwrap_or(DEFAULT_E2B_CPU),
                memory_mib: r.memory_mib.unwrap_or(DEFAULT_E2B_MEMORY_MIB),
                disk_mib: r.disk_mib.unwrap_or(0),
            });

        let mut results: Vec<SnapshotInfo> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        if want_base {
            let mut next_token: Option<String> = None;
            let mut seen_cursors: HashSet<String> = HashSet::new();
            let mut completed = false;
            for _ in 0..self.limits.max_pages {
                let path = match &next_token {
                    Some(tok) => format!(
                        "/v2/templates?limit=100&nextToken={}",
                        pct_encode_segment(tok)
                    ),
                    None => "/v2/templates?limit=100".to_string(),
                };
                let (status, headers, body) = self
                    .send_api_request(Method::GET, &path, None, None)
                    .await?;
                if !status.is_success() {
                    return Err(self.map_api_error(
                        status,
                        &body,
                        "list_snapshots (/v2/templates)",
                        NotFoundKind::Other,
                    ));
                }
                let items: Vec<TemplateListItem> =
                    serde_json::from_slice(&body).map_err(|err| {
                        ProviderError::Transport(format!("invalid E2B /v2/templates JSON: {err}"))
                    })?;
                for item in items {
                    let is_ready = item
                        .build_status
                        .as_deref()
                        .is_none_or(|s| s.eq_ignore_ascii_case("ready"));
                    if !is_ready {
                        continue;
                    }
                    let parsed = item
                        .names
                        .iter()
                        .chain(item.aliases.iter())
                        .find_map(|n| parse_e2b_snapshot_alias(n))
                        .filter(|p| p.kind == SnapshotKind::Base);
                    let Some(parsed) = parsed else {
                        continue;
                    };
                    if !snapshot_matches_filter(&parsed, filter, filter_profile) {
                        continue;
                    }
                    if !seen_ids.insert(item.template_id.clone()) {
                        continue;
                    }
                    let created_at = item
                        .default_build
                        .as_ref()
                        .and_then(|b| b.created_at.clone())
                        .or(item.created_at);
                    let size_bytes = item
                        .default_build
                        .as_ref()
                        .and_then(|b| b.disk_size_mb)
                        .or(item.disk_size_mb)
                        .map(|mb| mb.saturating_mul(1024 * 1024));
                    results.push(build_snapshot_info(
                        item.template_id,
                        parsed,
                        created_at,
                        size_bytes,
                    ));
                }

                next_token = extract_next_token(&headers);
                match &next_token {
                    Some(tok) if seen_cursors.insert(tok.clone()) => {}
                    _ => {
                        completed = true;
                        break;
                    }
                }
            }
            if !completed {
                return Err(ProviderError::Transport(format!(
                    "E2B pagination limit `e2b_max_pages` ({} pages; configure via {ENV_E2B_MAX_PAGES}) exceeded while listing /v2/templates",
                    self.limits.max_pages
                )));
            }
        }

        if want_snaps {
            let mut matched_snaps: Vec<(String, ParsedE2bAlias)> = Vec::new();
            let mut next_token: Option<String> = None;
            let mut seen_cursors: HashSet<String> = HashSet::new();
            let mut completed = false;
            for _ in 0..self.limits.max_pages {
                let path = match &next_token {
                    Some(tok) => {
                        format!("/snapshots?limit=100&nextToken={}", pct_encode_segment(tok))
                    }
                    None => "/snapshots?limit=100".to_string(),
                };
                let (status, headers, body) = self
                    .send_api_request(Method::GET, &path, None, None)
                    .await?;
                if !status.is_success() {
                    return Err(self.map_api_error(
                        status,
                        &body,
                        "list_snapshots (/snapshots)",
                        NotFoundKind::Other,
                    ));
                }
                let items: Vec<SnapshotTemplateItem> =
                    serde_json::from_slice(&body).map_err(|err| {
                        ProviderError::Transport(format!("invalid E2B /snapshots JSON: {err}"))
                    })?;
                for item in items {
                    let parsed = item
                        .names
                        .iter()
                        .find_map(|n| parse_e2b_snapshot_alias(n))
                        .filter(|p| matches!(p.kind, SnapshotKind::Deps | SnapshotKind::Saved));
                    let Some(parsed) = parsed else {
                        continue;
                    };
                    if !snapshot_matches_filter(&parsed, filter, filter_profile) {
                        continue;
                    }
                    if !seen_ids.insert(item.snapshot_id.clone()) {
                        continue;
                    }
                    matched_snaps.push((item.snapshot_id, parsed));
                }

                next_token = extract_next_token(&headers);
                match &next_token {
                    Some(tok) if seen_cursors.insert(tok.clone()) => {}
                    _ => {
                        completed = true;
                        break;
                    }
                }
            }
            if !completed {
                return Err(ProviderError::Transport(format!(
                    "E2B pagination limit `e2b_max_pages` ({} pages; configure via {ENV_E2B_MAX_PAGES}) exceeded while listing /snapshots",
                    self.limits.max_pages
                )));
            }

            // Hydrate matched Deps/Saved entries concurrently via `GET /v2/templates/{bare_alias}`.
            let hydrated: Vec<SnapshotInfo> = stream::iter(matched_snaps)
                .map(|(snap_id, parsed)| async move {
                    let meta = self
                        .get_template_v2_info(&parsed.bare_alias)
                        .await
                        .ok()
                        .flatten();
                    let created_at = meta.as_ref().and_then(|m| {
                        m.default_build
                            .as_ref()
                            .and_then(|b| b.created_at.clone())
                            .or_else(|| m.created_at.clone())
                    });
                    let size_bytes = meta
                        .as_ref()
                        .and_then(|m| m.default_build.as_ref())
                        .and_then(|b| b.disk_size_mb)
                        .map(|mb| mb.saturating_mul(1024 * 1024));
                    build_snapshot_info(snap_id, parsed, created_at, size_bytes)
                })
                .buffer_unordered(HYDRATION_CONCURRENCY)
                .collect()
                .await;
            results.extend(hydrated);
        }

        Ok(results)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let stripped = id.0.split_once(':').map_or(id.0.as_str(), |(b, _)| b);
        let path = format!("/templates/{}", pct_encode_segment(stripped));
        let (status, _, body) = self
            .send_api_request(Method::DELETE, &path, None, None)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SnapshotNotFound(id.0.clone()));
        }
        let body_lower = String::from_utf8_lossy(&body).to_ascii_lowercase();
        if status == StatusCode::BAD_REQUEST && body_lower.contains("sandboxes using it") {
            return Err(ProviderError::SnapshotInUse(id.0.clone()));
        }
        Err(self.map_api_error(
            status,
            &body,
            "delete_snapshot",
            NotFoundKind::Snapshot(&id.0),
        ))
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "e2b",
                operation: "run.docker = \"host\" (E2B Sandboxes are hosted Firecracker microVMs; use docker = \"dind\")".into(),
            });
        }
        let eff_idle = req
            .runtime_policy
            .as_ref()
            .map(|p| p.idle_minutes)
            .unwrap_or_else(|| self.effective_idle_minutes());
        validate_e2b_idle_minutes(eff_idle, &self.cfg.rig_name).map_err(ProviderError::Other)?;
        let profile = validate_e2b_resources(&req.resources)?;

        let idle_secs = eff_idle.saturating_mul(60);
        let is_persistent = req.kind == SandboxKind::Sandbox;
        let timeout_secs = if is_persistent {
            idle_secs
        } else {
            idle_secs.min(EPHEMERAL_MAX_TIMEOUT_SECS)
        };

        let created_at = now_utc_rfc3339();
        let wt8 = &req.worktree_hash[..req.worktree_hash.len().min(8)];
        let sb_name = format!("offrig-{}-{wt8}", req.repo_slug);

        let mut metadata = BTreeMap::new();
        metadata.insert(LBL_MANAGED.to_string(), "true".to_string());
        metadata.insert(LBL_KIND.to_string(), req.kind.as_label().to_string());
        metadata.insert(LBL_ENV_HASH.to_string(), req.snapshot.env_hash.clone());
        metadata.insert(LBL_LOCK_HASH.to_string(), req.lock_hash.clone());
        metadata.insert(LBL_WORKTREE.to_string(), req.worktree_hash.clone());
        metadata.insert(
            LBL_WORKTREE_PATH.to_string(),
            truncate_utf8_bytes(&req.worktree_path, MAX_METADATA_VALUE_BYTES),
        );
        metadata.insert(
            LBL_REPO.to_string(),
            truncate_utf8_bytes(&req.repo_id, MAX_METADATA_VALUE_BYTES),
        );
        metadata.insert(LBL_ARCH.to_string(), req.snapshot.arch.as_str().to_string());
        metadata.insert(LBL_CREATED_AT.to_string(), created_at.clone());
        metadata.insert(
            LBL_NAME.to_string(),
            truncate_utf8_bytes(&sb_name, MAX_METADATA_VALUE_BYTES),
        );
        metadata.insert(
            LBL_DOCKER_MODE.to_string(),
            req.docker_mode.as_str().to_string(),
        );
        metadata.insert(LBL_DISK_MIB.to_string(), profile.disk_mib.to_string());
        metadata.insert(LBL_TIMEOUT_SECS.to_string(), timeout_secs.to_string());
        metadata.insert(
            LBL_SNAPSHOT.to_string(),
            truncate_utf8_bytes(&req.snapshot.tag, MAX_METADATA_VALUE_BYTES),
        );

        let body_req = NewSandboxV2 {
            template_id: req.snapshot.id.0.clone(),
            timeout: timeout_secs,
            auto_pause: is_persistent,
            auto_pause_memory: is_persistent.then_some(true),
            auto_resume: is_persistent.then_some(AutoResumeConfig { enabled: false }),
            paused_retention_seconds: is_persistent
                .then(|| self.paused_retention_secs())
                .flatten(),
            metadata: metadata.clone(),
            network: SandboxNetworkConfig {
                allow_public_traffic: false,
            },
        };
        let payload = serde_json::to_value(&body_req).map_err(|err| {
            ProviderError::Other(format!("failed serializing create_sandbox: {err}"))
        })?;
        let idem = next_idempotency_key("sb-create");

        let (status, _, body) = tokio::time::timeout(
            self.limits.sandbox,
            self.send_api_request_with_timeout(
                Method::POST,
                "/v2/sandboxes",
                Some(&payload),
                Some(&idem),
                self.limits.sandbox,
                "e2b_sandbox_timeout",
                ENV_E2B_SANDBOX_TIMEOUT_SECS,
            ),
        )
        .await
        .map_err(|_| ProviderError::Timeout {
            limit: "e2b_sandbox_timeout",
            timeout_secs: self.limits.sandbox.as_secs(),
            env_var: ENV_E2B_SANDBOX_TIMEOUT_SECS,
        })??;

        if !status.is_success() {
            return Err(self.map_api_error(status, &body, "create_sandbox", NotFoundKind::Other));
        }

        let created: SandboxCreateOrConnectResponse =
            serde_json::from_slice(&body).map_err(|err| {
                ProviderError::Transport(format!("invalid E2B create_sandbox JSON: {err}"))
            })?;
        // Cache envdAccessToken + domain in memory; trafficAccessToken is never retained.
        self.record_sandbox_timeout(&created.sandbox_id, timeout_secs);
        self.cache_endpoint(
            &created.sandbox_id,
            created.envd_access_token.as_deref(),
            created.domain.as_deref(),
            created.envd_version.as_deref(),
            Some(req.docker_mode),
        );

        let effective_resources = ResourceSpec {
            cpu: created.cpu_count.or(Some(profile.cpu)),
            memory_mib: created.memory_mb.or(Some(profile.memory_mib)),
            disk_mib: (profile.disk_mib > 0).then_some(profile.disk_mib),
        };

        Ok(SandboxInfo {
            id: SandboxId(created.sandbox_id),
            name: sb_name,
            kind: req.kind,
            state: SandboxState::Running,
            env_hash: req.snapshot.env_hash.clone(),
            lock_hash: req.lock_hash.clone(),
            applied_lock_hash: None,
            worktree_hash: req.worktree_hash.clone(),
            worktree_path: Some(req.worktree_path.clone()),
            repo_id: Some(req.repo_id.clone()),
            image: Some(created.alias.unwrap_or_else(|| req.snapshot.tag.clone())),
            image_id: (!created.template_id.is_empty())
                .then_some(created.template_id)
                .or_else(|| Some(req.snapshot.id.0.clone())),
            arch: Some(req.snapshot.arch),
            created_at: Some(created_at),
            resources: effective_resources,
            docker_mode: req.docker_mode,
            labels: metadata,
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/v2/sandboxes/{}/connect", pct_encode_segment(&id.0));
        let mut recovered_without_memory = false;

        loop {
            let req = ConnectSandboxRequest {
                timeout: self.effective_timeout_for_sandbox(&id.0),
                memory: recovered_without_memory.then_some(false),
            };
            let payload = serde_json::to_value(&req).map_err(|err| {
                ProviderError::Other(format!("failed serializing connect_sandbox: {err}"))
            })?;

            let (status, _, body) = tokio::time::timeout(
                self.limits.sandbox,
                self.send_api_request_with_timeout(
                    Method::POST,
                    &path,
                    Some(&payload),
                    None,
                    self.limits.sandbox,
                    "e2b_sandbox_timeout",
                    ENV_E2B_SANDBOX_TIMEOUT_SECS,
                ),
            )
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "e2b_sandbox_timeout",
                timeout_secs: self.limits.sandbox.as_secs(),
                env_var: ENV_E2B_SANDBOX_TIMEOUT_SECS,
            })??;

            if status.is_success() {
                if let Ok(resp) = serde_json::from_slice::<SandboxCreateOrConnectResponse>(&body) {
                    self.cache_endpoint(
                        &id.0,
                        resp.envd_access_token.as_deref(),
                        resp.domain.as_deref(),
                        resp.envd_version.as_deref(),
                        None,
                    );
                }
                return Ok(());
            }

            if status == StatusCode::NOT_FOUND {
                self.evict_endpoint(&id.0, true);
                return Err(sandbox_not_found_error(&id.0));
            }

            // Single automatic `{ timeout, memory: false }` cold-boot recovery on unresponsive guest (`ADR-0019`).
            let body_lower = String::from_utf8_lossy(&body).to_ascii_lowercase();
            if status == StatusCode::CONFLICT
                && !recovered_without_memory
                && body_lower.contains("sandbox_snapshot_guest_agent_unresponsive")
            {
                recovered_without_memory = true;
                continue;
            }

            return Err(self.map_api_error(
                status,
                &body,
                "start_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.evict_endpoint(&id.0, false);
        let path = format!("/sandboxes/{}/pause", pct_encode_segment(&id.0));
        let payload = serde_json::to_value(PauseSandboxRequest { memory: true })
            .map_err(|err| ProviderError::Other(format!("failed serializing pause: {err}")))?;
        let started = Instant::now();

        for attempt in 0..4usize {
            let remaining = self.limits.sandbox.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(ProviderError::Timeout {
                    limit: "e2b_sandbox_timeout",
                    timeout_secs: self.limits.sandbox.as_secs(),
                    env_var: ENV_E2B_SANDBOX_TIMEOUT_SECS,
                });
            }
            let (status, _, body) = self
                .send_api_request_with_timeout(
                    Method::POST,
                    &path,
                    Some(&payload),
                    None,
                    remaining,
                    "e2b_sandbox_timeout",
                    ENV_E2B_SANDBOX_TIMEOUT_SECS,
                )
                .await?;
            if status.is_success() {
                return Ok(());
            }
            if status == StatusCode::NOT_FOUND {
                self.evict_endpoint(&id.0, true);
                return Err(sandbox_not_found_error(&id.0));
            }
            if status == StatusCode::CONFLICT {
                let body_lower = String::from_utf8_lossy(&body).to_ascii_lowercase();
                if body_lower.contains("already paused") {
                    return Ok(());
                }
                if body_lower.contains("was resumed while it was being paused") && attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                }
                if body_lower.contains("pausing") {
                    // Poll `GET /sandboxes/{id}` until paused (or resumed -> retry once).
                    let mut step = 0usize;
                    loop {
                        let detail = self.get_sandbox_detail(&id.0).await?;
                        let st = detail.state.to_ascii_lowercase();
                        if st == "paused" {
                            self.evict_endpoint(&id.0, false);
                            return Ok(());
                        }
                        if st == "running" {
                            break;
                        }
                        if started.elapsed() >= self.limits.sandbox {
                            return Err(ProviderError::Timeout {
                                limit: "e2b_sandbox_timeout",
                                timeout_secs: self.limits.sandbox.as_secs(),
                                env_var: ENV_E2B_SANDBOX_TIMEOUT_SECS,
                            });
                        }
                        let wait_ms = if step < 3 { 300 } else { 1_000 };
                        step += 1;
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    }
                    continue;
                }
            }
            return Err(self.map_api_error(
                status,
                &body,
                "stop_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }

        Err(ProviderError::Other(format!(
            "E2B Sandbox `{}` could not reach paused state after concurrent resume retries",
            id.0
        )))
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.evict_endpoint(&id.0, true);
        let path = format!("/sandboxes/{}", pct_encode_segment(&id.0));
        let (status, _, body) = self
            .send_api_request(Method::DELETE, &path, None, None)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        Err(self.map_api_error(
            status,
            &body,
            "delete_sandbox",
            NotFoundKind::Sandbox(&id.0),
        ))
    }

    async fn resize_sandbox(
        &self,
        _id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        validate_e2b_resources(resources)?;
        Err(ProviderError::Unsupported {
            provider: "e2b",
            operation: "resize_sandbox (E2B Sandboxes have fixed resources; update `[resources]` and run `offrig sandbox reset` or pass `--recreate`)".into(),
        })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let mut results: Vec<SandboxInfo> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut next_token: Option<String> = None;

        let mut completed = false;
        for _ in 0..self.limits.max_pages {
            let mut path = "/v2/sandboxes?metadata=dev.offrig.managed%3Dtrue&limit=100".to_string();
            if let Some(ref tok) = next_token {
                path.push_str("&nextToken=");
                path.push_str(&pct_encode_segment(tok));
            }
            let (status, headers, body) = self
                .send_api_request(Method::GET, &path, None, None)
                .await?;
            if !status.is_success() {
                return Err(self.map_api_error(
                    status,
                    &body,
                    "list_sandboxes",
                    NotFoundKind::Other,
                ));
            }
            let items: Vec<ListedSandboxDto> = serde_json::from_slice(&body).map_err(|err| {
                ProviderError::Transport(format!("invalid E2B /v2/sandboxes JSON: {err}"))
            })?;
            for dto in items {
                let Some(info) = self.sandbox_dto_to_info(&dto) else {
                    continue;
                };
                if !seen_ids.insert(info.id.0.clone()) {
                    continue;
                }
                // #39 conformance: hide Builder/Isolated only when `!include_ephemeral && kind.is_none()`.
                if let Some(want_kind) = filter.kind {
                    if info.kind != want_kind {
                        continue;
                    }
                } else if !filter.include_ephemeral && info.kind != SandboxKind::Sandbox {
                    continue;
                }
                if let Some(ref wt) = filter.worktree_hash
                    && info.worktree_hash != *wt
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
                results.push(info);
            }

            next_token = extract_next_token(&headers);
            match &next_token {
                Some(tok) if seen_cursors.insert(tok.clone()) => {}
                _ => {
                    completed = true;
                    break;
                }
            }
        }
        if !completed {
            return Err(ProviderError::Transport(format!(
                "E2B pagination limit `e2b_max_pages` ({} pages; configure via {ENV_E2B_MAX_PAGES}) exceeded while listing /v2/sandboxes",
                self.limits.max_pages
            )));
        }

        Ok(results)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let sidecar = self.locate_sidecar()?;
        let mut ep = self.ensure_cached_endpoint(&id.0, None).await?;
        check_min_envd_version(ep.envd_version.as_deref())?;

        // 1-RTT warm attempt with single-flight 401 refresh retry.
        let first_attempt = match self.attempt_warm_worker_stream(&id.0, &ep, &sidecar).await {
            Ok(a) => a,
            Err((Some(StatusCode::UNAUTHORIZED), _)) => {
                let failed_token = ep.envd_access_token.expose().to_string();
                ep = self
                    .ensure_cached_endpoint(&id.0, Some(&failed_token))
                    .await?;
                check_min_envd_version(ep.envd_version.as_deref())?;
                self.attempt_warm_worker_stream(&id.0, &ep, &sidecar)
                    .await
                    .map_err(|(_, e)| e)?
            }
            Err((_, e)) => return Err(e),
        };

        match first_attempt {
            E2bBootstrapAttempt::Ready(stream) => Ok(stream),
            E2bBootstrapAttempt::NeedSetup {
                need_upload,
                need_supervisor,
            } => {
                self.run_cold_bootstrap_setup(&id.0, &ep, &sidecar, need_upload, need_supervisor)
                    .await?;
                match self
                    .attempt_warm_worker_stream(&id.0, &ep, &sidecar)
                    .await
                    .map_err(|(_, e)| e)?
                {
                    E2bBootstrapAttempt::Ready(stream) => Ok(stream),
                    E2bBootstrapAttempt::NeedSetup { .. } => Err(ProviderError::Transport(
                        "E2B Worker bootstrap unexpectedly requested setup twice".to_string(),
                    )),
                }
            }
        }
    }

    fn recreate_hint(&self, _sandbox: &SandboxInfo) -> Option<String> {
        Some("offrig sandbox reset".to_string())
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        normalize_e2b_resource_spec(spec)
    }

    fn tracks_disk_resources(&self) -> bool {
        true
    }

    fn lease_refresh_interval(&self) -> Option<Duration> {
        if let Some(ov) = self.cfg.lease_refresh_override {
            return Some(ov);
        }
        let configured = self.timeout_secs();
        let observed = self.min_active_timeout_secs.load(Ordering::Relaxed);
        let effective = configured.min(observed);
        Some(Duration::from_secs((effective / 3).clamp(30, 300)))
    }

    async fn refresh_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/sandboxes/{}/timeout", pct_encode_segment(&id.0));
        let payload = serde_json::to_value(TimeoutSandboxRequest {
            timeout: self.effective_timeout_for_sandbox(&id.0),
        })
        .map_err(|err| {
            ProviderError::Other(format!("failed serializing timeout refresh: {err}"))
        })?;
        let (status, _, body) = self
            .send_api_request(Method::POST, &path, Some(&payload), None)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        Err(self.map_api_error(status, &body, "refresh_lease", NotFoundKind::Sandbox(&id.0)))
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let idle = self.effective_idle_minutes();
        let routing_desc = if let Some(ref sb) = self.cfg.sandbox_url {
            format!("explicit sandbox_url={sb}")
        } else if CLOUD_DOMAINS
            .iter()
            .any(|c| self.cfg.domain.eq_ignore_ascii_case(c))
        {
            format!("cloud header-routed https://sandbox.{}", self.cfg.domain)
        } else {
            format!("BYOC subdomain https://49983-<id>.{}", self.cfg.domain)
        };
        let retention_desc = match self.cfg.paused_retention_days {
            Some(d) => format!("{d}d"),
            None => "indefinite".to_string(),
        };

        let mut warnings = Vec::new();
        let mut hints = Vec::new();
        if idle > 60 {
            warnings.push(format!(
                "`idle_minutes = {idle}` exceeds E2B Cloud Hobby's 1 h continuous-runtime cap (Pro supports up to 24 h)"
            ));
            hints.push(
                "Lower `idle_minutes` to <= 60 on E2B Cloud Hobby or upgrade to E2B Pro."
                    .to_string(),
            );
        }
        if is_non_loopback_plaintext_http(&self.cfg.api_url)
            || self
                .cfg
                .sandbox_url
                .as_deref()
                .is_some_and(is_non_loopback_plaintext_http)
        {
            warnings.push(
                "non-loopback plaintext `http://` endpoint configured (credentials and Worker streams are unencrypted)".to_string(),
            );
            hints.push("Use `https://` for non-loopback E2B endpoints.".to_string());
        }

        let base_detail = format!(
            "e2b Firecracker microVM runtime (api={}, data_plane={routing_desc}, idle={}m, \
             paused_retention={retention_desc}, live_snapshot=yes [memory:false], resize=no; \
             bare `env.image` runs as `root` per E2B BaseBuilder — use a 2-line `env.dockerfile` \
             with `FROM`/`USER` for non-root)",
            self.cfg.api_url, idle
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

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_e2b_saved_snapshot_name(name)
    }
}

// ---------------------------------------------------------------------------
// Pure helpers (filtering, redaction, semver, encoding, timestamps)
// ---------------------------------------------------------------------------

fn snapshot_matches_filter(
    parsed: &ParsedE2bAlias,
    filter: &SnapshotFilter,
    filter_profile: Option<E2bResourceProfile>,
) -> bool {
    if let Some(kind) = filter.kind
        && parsed.kind != kind
    {
        return false;
    }
    if let Some(arch) = filter.arch
        && parsed.arch != arch
    {
        return false;
    }
    if let Some(ref want_env) = filter.env_hash
        && !hash_prefix_matches(&parsed.env_hash, want_env)
    {
        return false;
    }
    if let Some(ref want_lock) = filter.lock_hash
        && !parsed
            .lock_hash
            .as_deref()
            .is_some_and(|l| hash_prefix_matches(l, want_lock))
    {
        return false;
    }
    if let Some(ref want_repo) = filter.repo
        && !parsed
            .repo
            .as_deref()
            .is_some_and(|r| repo_id_matches(r, want_repo))
    {
        return false;
    }
    if let (Some(want_res), Some(have_res)) = (filter_profile, parsed.resources)
        && have_res != want_res
    {
        return false;
    }
    true
}

fn build_snapshot_info(
    id: String,
    parsed: ParsedE2bAlias,
    created_at: Option<String>,
    size_bytes: Option<u64>,
) -> SnapshotInfo {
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
        labels.insert(LBL_RESOURCES.to_string(), res.to_token());
    }

    SnapshotInfo {
        id: SnapshotId(id),
        tag: parsed.bare_alias,
        kind: parsed.kind,
        name: parsed.saved_name,
        env_hash: parsed.env_hash,
        parent_env_hash: None,
        repo: parsed.repo,
        lock_hash: parsed.lock_hash,
        arch: Some(parsed.arch),
        created_at,
        size_bytes,
        source_sandbox: None,
        labels,
    }
}

fn check_min_envd_version(raw: Option<&str>) -> Result<(), ProviderError> {
    let Some(ver) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let clean = ver.trim_start_matches('v');
    let core = clean.split(['-', '+']).next().unwrap_or(clean);
    let mut parts = core.split('.');
    let (Some(maj), Some(min), Some(pat)) = (
        parts.next().and_then(|s| s.parse::<u64>().ok()),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
    ) else {
        return Ok(());
    };
    if (maj, min, pat) < MIN_ENVD_VERSION {
        return Err(ProviderError::Unsupported {
            provider: "e2b",
            operation:
                "envd version < 0.5.7 (rebuild the Base Snapshot so E2B provisions envd >= 0.5.7)"
                    .into(),
        });
    }
    Ok(())
}

/// Scrub `api_key`, any extra secret values (`envdAccessToken`, `trafficAccessToken`),
/// `e2b_` prefixed API keys, and sensitive JSON/header fields before error rendering.
pub fn redact_e2b_text(text: &str, api_key: &str, extra: &[&str]) -> String {
    let mut secrets: Vec<&str> = Vec::with_capacity(1 + extra.len());
    if !api_key.is_empty() {
        secrets.push(api_key);
    }
    for &s in extra {
        if !s.is_empty() {
            secrets.push(s);
        }
    }
    let mut out = redact_secrets(text, &secrets);
    out = redact_prefixed_tokens(&out, "e2b_");
    for field in [
        "envdAccessToken",
        "trafficAccessToken",
        "apiKey",
        "accessToken",
    ] {
        out = redact_json_field_value(&out, field);
        out = redact_kv_field_value(&out, field);
    }
    for header in [
        "X-API-Key",
        "x-api-key",
        "X-Access-Token",
        "x-access-token",
        "E2b-Traffic-Access-Token",
        "e2b-traffic-access-token",
    ] {
        out = redact_header_value(&out, header);
    }
    out
}

fn redact_prefixed_tokens(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if tok_len >= 4 {
            out.push_str("<redacted>");
            rest = &after[tok_len..];
        } else {
            out.push_str(prefix);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn redact_json_field_value(input: &str, field: &str) -> String {
    let needle = format!("\"{field}\"");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(&needle) {
        out.push_str(&rest[..pos + needle.len()]);
        rest = &rest[pos + needle.len()..];
        let trimmed_start = rest.len() - rest.trim_start().len();
        if !rest[trimmed_start..].starts_with(':') {
            continue;
        }
        out.push_str(&rest[..trimmed_start + 1]);
        rest = &rest[trimmed_start + 1..];
        let ws = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws]);
        rest = &rest[ws..];
        if let Some(after_q) = rest.strip_prefix('"') {
            let mut end = 0usize;
            let bytes = after_q.as_bytes();
            let mut escaped = false;
            while end < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[end] == b'\\' {
                    escaped = true;
                } else if bytes[end] == b'"' {
                    break;
                }
                end += 1;
            }
            if end < bytes.len() {
                out.push_str("\"<redacted>\"");
                rest = &after_q[end + 1..];
            } else {
                out.push_str("\"<redacted>");
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn redact_kv_field_value(input: &str, field: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(field) {
        out.push_str(&rest[..pos + field.len()]);
        rest = &rest[pos + field.len()..];
        let mut cursor = rest;
        if let Some(after_q) = cursor.strip_prefix('"') {
            cursor = after_q;
        }
        let ws1 = cursor.len() - cursor.trim_start_matches(' ').len();
        let sep = &cursor[ws1..];
        let Some(after_sep) = sep.strip_prefix('=').or_else(|| sep.strip_prefix(':')) else {
            continue;
        };
        let sep_end = rest.len() - after_sep.len();
        out.push_str(&rest[..sep_end]);
        rest = after_sep;
        let ws2 = rest.len() - rest.trim_start_matches(' ').len();
        out.push_str(&rest[..ws2]);
        rest = &rest[ws2..];
        if let Some(after_q) = rest.strip_prefix('"') {
            let mut end = 0usize;
            let bytes = after_q.as_bytes();
            let mut escaped = false;
            while end < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[end] == b'\\' {
                    escaped = true;
                } else if bytes[end] == b'"' {
                    break;
                }
                end += 1;
            }
            if end < bytes.len() {
                out.push_str("\"<redacted>\"");
                rest = &after_q[end + 1..];
            } else {
                out.push_str("\"<redacted>");
                rest = "";
            }
        } else {
            let val_len = rest
                .bytes()
                .take_while(|b| {
                    !b.is_ascii_whitespace()
                        && *b != b','
                        && *b != b'"'
                        && *b != b'\''
                        && *b != b'}'
                })
                .count();
            if val_len > 0 {
                out.push_str("<redacted>");
                rest = &rest[val_len..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn redact_header_value(input: &str, header: &str) -> String {
    let needle = format!("{header}:");
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(&needle) {
        out.push_str(&rest[..pos + needle.len()]);
        rest = &rest[pos + needle.len()..];
        let ws = rest.len() - rest.trim_start_matches(' ').len();
        out.push_str(&rest[..ws]);
        rest = &rest[ws..];
        let val_len = rest
            .bytes()
            .take_while(|b| !b.is_ascii_whitespace() && *b != b',' && *b != b'"' && *b != b'\'')
            .count();
        if val_len > 0 {
            out.push_str("<redacted>");
            rest = &rest[val_len..];
        }
    }
    out.push_str(rest);
    out
}

/// Redact secrets **before** truncating to `max_chars` so partial secret prefixes can never leak.
fn truncate_and_redact<F>(raw: &str, max_chars: usize, redactor: F) -> String
where
    F: FnOnce(&str) -> String,
{
    let cleaned = redactor(raw);
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let truncated: String = cleaned.chars().take(max_chars).collect();
    format!("{truncated}...")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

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

fn sandbox_not_found_error(id: &str) -> ProviderError {
    ProviderError::SandboxNotFound(format!(
        "{id} (Sandbox expired or deleted; run `offrig sandbox reset` to recreate)"
    ))
}

fn extract_next_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(HDR_NEXT_TOKEN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_retry_after_delay(headers: &HeaderMap) -> Option<Duration> {
    let secs = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(secs.clamp(1, 30)))
}

fn next_idempotency_key(prefix: &str) -> String {
    let seq = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let rnd = RandomState::new().build_hasher().finish();
    format!(
        "offrig-{prefix}-{}-{seq}-{nanos:x}-{rnd:08x}",
        std::process::id()
    )
}

fn now_utc_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn is_non_loopback_plaintext_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let lower = host.to_ascii_lowercase();
    !(lower == "localhost" || lower == "127.0.0.1" || lower == "::1")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;

    #[test]
    fn alias_grammar_round_trips_base_deps_and_saved_with_namespace_and_tags() {
        let env_hash = "a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123";
        let lock_hash = "9876543210ab0123456789abcdef0123456789abcdef0123456789abcdef0123";
        let profile = E2bResourceProfile {
            cpu: 2,
            memory_mib: 4096,
            disk_mib: 0,
        };

        let base = format_e2b_base_alias(TargetArch::X86_64, env_hash, profile).unwrap();
        assert_eq!(base, "offrig-base-amd64-a1b2c3d4e5f6-c2m4096d0");
        assert!(base.len() <= 46);
        let p_base = parse_e2b_snapshot_alias(&format!("acme-team/{base}:default")).unwrap();
        assert_eq!(p_base.kind, SnapshotKind::Base);
        assert_eq!(p_base.arch, TargetArch::X86_64);
        assert_eq!(p_base.env_hash, "a1b2c3d4e5f6");
        assert_eq!(p_base.resources, Some(profile));
        // Non-default tags are ignored.
        assert!(parse_e2b_snapshot_alias(&format!("acme-team/{base}:v2")).is_none());

        let deps = format_e2b_deps_alias(
            TargetArch::X86_64,
            env_hash,
            lock_hash,
            profile,
            "github-a-b",
        )
        .unwrap();
        assert!(deps.len() <= 67);
        let p_deps = parse_e2b_snapshot_alias(&deps).unwrap();
        assert_eq!(p_deps.kind, SnapshotKind::Deps);
        assert_eq!(p_deps.lock_hash.as_deref(), Some("9876543210ab"));
        assert!(repo_id_matches(
            p_deps.repo.as_deref().unwrap(),
            "github-a-b"
        ));

        let saved = format_e2b_saved_alias(
            TargetArch::X86_64,
            Some(env_hash),
            Some(lock_hash),
            Some("github-a-b"),
            "debug-checkpoint_1",
        )
        .unwrap();
        assert!(saved.len() <= 116);
        let p_saved = parse_e2b_snapshot_alias(&format!("myteam/{saved}:default")).unwrap();
        assert_eq!(p_saved.kind, SnapshotKind::Saved);
        assert_eq!(p_saved.saved_name.as_deref(), Some("debug-checkpoint_1"));
        assert!(repo_id_matches(
            p_saved.repo.as_deref().unwrap(),
            "github-a-b"
        ));

        // Non-offrig template names return None.
        assert!(parse_e2b_snapshot_alias("base").is_none());
        assert!(parse_e2b_snapshot_alias("acme/custom-template:default").is_none());
    }

    #[test]
    fn saved_snapshot_name_validation_enforces_e2b_grammar() {
        assert!(validate_e2b_saved_snapshot_name("a").is_ok());
        assert!(validate_e2b_saved_snapshot_name("debug_1-2").is_ok());
        assert!(validate_e2b_saved_snapshot_name(&"a".repeat(63)).is_ok());
        assert!(validate_e2b_saved_snapshot_name("").is_err());
        assert!(validate_e2b_saved_snapshot_name(&"a".repeat(64)).is_err());
        assert!(validate_e2b_saved_snapshot_name("BadUpper").is_err());
        assert!(validate_e2b_saved_snapshot_name("has.dot").is_err());
        assert!(validate_e2b_saved_snapshot_name("-leading").is_err());
        assert!(validate_e2b_saved_snapshot_name("_leading").is_err());
    }

    #[test]
    fn resource_validation_enforces_e2b_cpu_memory_and_disk_rules() {
        let def = validate_e2b_resources(&ResourceSpec::default()).unwrap();
        assert_eq!(def.cpu, 2);
        assert_eq!(def.memory_mib, 4096);
        assert_eq!(def.disk_mib, 0);

        assert!(
            validate_e2b_resources(&ResourceSpec {
                cpu: Some(1),
                memory_mib: Some(256),
                disk_mib: Some(10_240),
            })
            .is_ok()
        );
        // Odd CPU > 1 rejected.
        assert!(
            validate_e2b_resources(&ResourceSpec {
                cpu: Some(3),
                ..Default::default()
            })
            .is_err()
        );
        // CPU > 32 rejected.
        assert!(
            validate_e2b_resources(&ResourceSpec {
                cpu: Some(34),
                ..Default::default()
            })
            .is_err()
        );
        // Odd memory rejected.
        assert!(
            validate_e2b_resources(&ResourceSpec {
                memory_mib: Some(513),
                ..Default::default()
            })
            .is_err()
        );
        // Memory < 256 rejected.
        assert!(
            validate_e2b_resources(&ResourceSpec {
                memory_mib: Some(128),
                ..Default::default()
            })
            .is_err()
        );
        // disk_mib == 0 rejected.
        assert!(
            validate_e2b_resources(&ResourceSpec {
                disk_mib: Some(0),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn dockerfile_parser_supports_single_stage_heredocs_and_escapes_env_literals() {
        let df = r#"
FROM node:22-bookworm
ARG TOOL_VER=1.2.3
ENV LITERAL_DOLLAR="foo$bar" BACKTICK="a`b" PATH="/opt/bin:$PATH"
COPY <<EOF /etc/demo.conf
hello=world
EOF
RUN echo "$TOOL_VER"
USER node
WORKDIR /app
"#;
        let parsed = parse_e2b_dockerfile(df).unwrap();
        assert_eq!(parsed.from_image, "node:22-bookworm");
        assert_eq!(parsed.final_user.as_deref(), Some("node"));

        // E2B ENV step escapes literal `$` and backticks while preserving `$PATH`.
        let env_step = parsed
            .steps
            .iter()
            .find(|s| s.step_type == "ENV")
            .expect("ENV step");
        assert_eq!(
            env_step.args,
            vec![
                "LITERAL_DOLLAR",
                "foo\\$bar",
                "BACKTICK",
                "a\\`b",
                "PATH",
                "/opt/bin:$PATH",
            ]
        );

        // ARG values are exported to child commands inside translated RUN steps.
        let run_step = parsed
            .steps
            .iter()
            .find(|s| s.step_type == "RUN" && s.args[0].contains("echo"))
            .expect("RUN step");
        assert!(
            run_step.args[0].starts_with("export TOOL_VER='1.2.3'; "),
            "expected exported ARG prefix in `{}`",
            run_step.args[0]
        );

        // Persisted `/usr/local/lib/offrig/env.sh` quotes literals safely and preserves `$PATH`.
        let env_sh = render_e2b_env_script(&parsed.env_entries, false);
        assert!(env_sh.contains("export OFFRIG_IN_SANDBOX='1'"));
        assert!(env_sh.contains("export LITERAL_DOLLAR='foo$bar'"));
        assert!(env_sh.contains("export BACKTICK='a`b'"));
        assert!(env_sh.contains("export PATH=\"/opt/bin:$PATH\""));
    }

    #[test]
    fn dockerfile_parser_rejects_multistage_copy_add_mounts_and_unsupported_directives() {
        assert!(matches!(
            parse_e2b_dockerfile("FROM alpine AS a\nFROM ubuntu\n"),
            Err(ProviderError::Unsupported {
                provider: "e2b",
                ..
            })
        ));
        assert!(matches!(
            parse_e2b_dockerfile("FROM ubuntu\nCOPY . /app\n"),
            Err(ProviderError::Unsupported {
                provider: "e2b",
                ..
            })
        ));
        assert!(matches!(
            parse_e2b_dockerfile("FROM ubuntu\nADD https://example.com/a.tar /app\n"),
            Err(ProviderError::Unsupported {
                provider: "e2b",
                ..
            })
        ));
        assert!(matches!(
            parse_e2b_dockerfile(
                "FROM ubuntu\nRUN --mount=type=cache,target=/root/.cache echo hi\n"
            ),
            Err(ProviderError::Unsupported {
                provider: "e2b",
                ..
            })
        ));
        for directive in [
            "SHELL [\"/bin/bash\", \"-c\"]",
            "ONBUILD RUN echo hi",
            "HEALTHCHECK CMD true",
            "STOPSIGNAL SIGINT",
        ] {
            let df = format!("FROM ubuntu\n{directive}\n");
            assert!(
                matches!(
                    parse_e2b_dockerfile(&df),
                    Err(ProviderError::Unsupported {
                        provider: "e2b",
                        ..
                    })
                ),
                "expected Unsupported for {directive}"
            );
        }
    }

    #[test]
    fn curated_ubuntu_dockerfile_parses_cleanly_into_e2b_steps() {
        let (from_img, steps) = build_curated_default_plan(CURATED_UBUNTU_2404_DOCKERFILE).unwrap();
        assert!(from_img.starts_with("ubuntu:24.04@sha256:"));
        assert!(steps.iter().any(|s| s.step_type == "RUN"
            && s.args[0].contains("export DEBIAN_FRONTEND='noninteractive'; ")));
        assert!(
            steps
                .iter()
                .any(|s| s.step_type == "RUN" && s.args[0].contains("env.sh"))
        );
        assert!(
            steps
                .iter()
                .any(|s| s.step_type == "USER" && s.args[0] == "ubuntu")
        );
    }

    #[test]
    fn redaction_scrubs_api_key_envd_and_traffic_tokens_before_truncation() {
        let raw = format!(
            "{} {{\"envdAccessToken\":\"secret-envd-tok\",\"trafficAccessToken\":\"secret-traffic-tok\"}} X-API-Key: e2b_live_1234567890",
            "x".repeat(600)
        );
        let redacted = truncate_and_redact(&raw, 512, |s| {
            redact_e2b_text(s, "custom-api-key-abc", &["secret-envd-tok"])
        });
        assert!(!redacted.contains("secret-envd-tok"));
        assert!(!redacted.contains("secret-traffic-tok"));
        assert!(!redacted.contains("e2b_live_1234567890"));

        let short = redact_e2b_text(
            "{\"envdAccessToken\":\"tok1\",\"trafficAccessToken\":\"tok2\"} e2b_abc12345 custom-key-xyz",
            "custom-key-xyz",
            &["tok1"],
        );
        assert!(!short.contains("tok1"));
        assert!(!short.contains("tok2"));
        assert!(!short.contains("e2b_abc12345"));
        assert!(!short.contains("custom-key-xyz"));
    }

    #[test]
    fn min_envd_version_enforces_0_5_7_floor() {
        assert!(check_min_envd_version(Some("0.12.1")).is_ok());
        assert!(check_min_envd_version(Some("v0.5.7")).is_ok());
        assert!(check_min_envd_version(None).is_ok());
        assert!(matches!(
            check_min_envd_version(Some("0.5.6")),
            Err(ProviderError::Unsupported {
                provider: "e2b",
                ..
            })
        ));
    }
}
