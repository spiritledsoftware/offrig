//! Hosted-VM `BoatProvider` implementing [`Provider`] over `boat.dev`'s Public API v1
//! (`https://boat.dev/api/v1`) and isolated per-Sandbox OpenSSH streams
//! (`docs/research/boat-dev.md`, `ADR-0016`).

use std::collections::hash_map::{Entry, RandomState};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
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
use reqwest::{Client, Method, StatusCode};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::config::{
    BoatMachineType, DEFAULT_REMOTE_IDLE_MINUTES, DockerMode, MAX_BOAT_IDLE_MINUTES, MIN_MEMORY_MIB,
};
use crate::provider::base_image::{
    CURATED_UBUNTU_2404_DOCKERFILE, DOCKER_APT_GPG_FINGERPRINT, base64_encode, shell_single_quote,
};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::sidecar::{ENV_CACHE_DIR, WorkerSidecar, WorkerSidecarLocator};
use crate::provider::ssh::{
    ensure_ssh_socket_dir, resolve_ssh_bin, resolve_ssh_keygen_bin, validate_ssh_config_path,
    validate_ssh_hostname, validate_ssh_known_hosts_key, validate_ssh_user,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderDiagnostics, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter,
    SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo,
    SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches,
    parse_optional_timeout_env, repo_id_hash8, repo_id_matches,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const ENV_BOAT_HTTP_TIMEOUT_SECS: &str = "OFFRIG_BOAT_HTTP_TIMEOUT_SECS";
pub const ENV_BOAT_BUILD_TIMEOUT_SECS: &str = "OFFRIG_BOAT_BUILD_TIMEOUT_SECS";
pub const ENV_BOAT_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_BOAT_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_BOAT_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_BOAT_SANDBOX_TIMEOUT_SECS";
pub const ENV_BOAT_SSH_TIMEOUT_SECS: &str = "OFFRIG_BOAT_SSH_TIMEOUT_SECS";
pub const ENV_BOAT_DIND_TIMEOUT_SECS: &str = "OFFRIG_BOAT_DIND_TIMEOUT_SECS";
pub const ENV_BOAT_MAX_PAGES: &str = "OFFRIG_BOAT_MAX_PAGES";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 600;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SSH_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MAX_PAGINATION_PAGES: usize = 100;

/// Boat `POST /saved-snapshots` enforces `^[a-z0-9][a-z0-9-]{0,62}$` (63 chars max).
pub const MAX_BOAT_SNAPSHOT_NAME_LEN: usize = 63;
/// Fixed prefix `offrig-s-<flags1><meta25>-` occupies 36 chars, leaving 1..=27 chars for
/// user-chosen `offrig snap save <name>` names (`ADR-0016`).
pub const MAX_BOAT_SAVED_USER_NAME_LEN: usize = 27;
/// Maximum `stdin` size accepted by Boat `POST /sandboxes/{id}/commands` (5 MiB).
pub const MAX_BOAT_COMMAND_STDIN_BYTES: usize = 5 * 1024 * 1024;
/// Maximum label value length in bytes enforced by `boat.dev`.
const MAX_BOAT_LABEL_VALUE_BYTES: usize = 256;
const MAX_ERROR_BODY_CHARS: usize = 512;
const SSH_STDERR_RING_LIMIT: usize = 8 * 1024;

const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const WORKER_ENV_SCRIPT_PATH: &str = "/usr/local/lib/offrig/env.sh";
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
const LBL_SNAPSHOT: &str = "dev.offrig.snapshot";

const HDR_BOAT_ORG: &str = "X-Boat-Org";
const HDR_IDEMPOTENCY_KEY: &str = "Idempotency-Key";
const HDR_CONFIRM_DELETE: &str = "X-Ascii-Confirm-Delete";

static UNIQUE_NONCE: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration, diagnostics, & timeouts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BoatProviderConfig {
    pub rig_name: String,
    pub api_url: String,
    pub api_key: SecretValue,
    pub api_key_descriptor: String,
    pub org: Option<String>,
    pub machine_type: BoatMachineType,
    pub idle_minutes: Option<u64>,
    pub no_env: bool,
    pub ssh_bin: Option<String>,
    pub ssh_keygen_bin: Option<String>,
    pub worker_bin: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub lease_refresh_override: Option<Duration>,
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
struct BoatRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    ssh: Duration,
    dind: Duration,
    max_pages: usize,
}

impl BoatRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http_secs = parse_optional_timeout_env(ENV_BOAT_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_BOAT_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_BOAT_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_BOAT_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let ssh_secs = parse_optional_timeout_env(ENV_BOAT_SSH_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SSH_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_BOAT_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let max_pages = match parse_optional_timeout_env(ENV_BOAT_MAX_PAGES)? {
            Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
            None => DEFAULT_MAX_PAGINATION_PAGES,
        };
        Ok(Self {
            http: Duration::from_secs(http_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            ssh: Duration::from_secs(ssh_secs),
            dind: Duration::from_secs(dind_secs),
            max_pages,
        })
    }
}

// ---------------------------------------------------------------------------
// Machine tier ceiling-fit & 63-char `/saved-snapshots` grammar (`ADR-0016`)
// ---------------------------------------------------------------------------

/// Ceiling-fit a requested [`ResourceSpec`] to the smallest qualifying Boat VM class,
/// falling back to `default_tier` when no resource field is explicitly requested.
pub fn select_boat_machine_type(
    spec: &ResourceSpec,
    default_tier: BoatMachineType,
) -> Result<BoatMachineType, ProviderError> {
    if let Some(cpu) = spec.cpu
        && cpu < 1
    {
        return Err(ProviderError::InvalidResource(
            "`cpu` must be at least 1".to_string(),
        ));
    }
    if let Some(mem) = spec.memory_mib
        && mem < MIN_MEMORY_MIB
    {
        return Err(ProviderError::InvalidResource(format!(
            "`memory_mib` must be at least {MIN_MEMORY_MIB} MiB"
        )));
    }
    if let Some(disk) = spec.disk_mib
        && disk == 0
    {
        return Err(ProviderError::InvalidResource(
            "`disk_mib` must be at least 1 MiB".to_string(),
        ));
    }
    if spec.cpu.is_none() && spec.memory_mib.is_none() && spec.disk_mib.is_none() {
        return Ok(default_tier);
    }

    for tier in BoatMachineType::ALL {
        let cpu_ok = spec.cpu.is_none_or(|c| c <= tier.vcpu());
        let mem_ok = spec.memory_mib.is_none_or(|m| m <= tier.memory_mib());
        let disk_ok = spec.disk_mib.is_none_or(|d| d <= tier.disk_mib());
        if cpu_ok && mem_ok && disk_ok {
            return Ok(tier);
        }
    }

    let max = BoatMachineType::Xlarge;
    Err(ProviderError::InvalidResource(format!(
        "requested resources (cpu={:?}, memory_mib={:?}, disk_mib={:?}) exceed Boat maximum \
         `xlarge` machine tier ({} vCPU, {} MiB RAM, {} MiB disk); lower `[resources]` in \
         `offrig.toml` / `~/.config/offrig/config.toml` or `[rigs.<name>].machine_type`",
        spec.cpu,
        spec.memory_mib,
        spec.disk_mib,
        max.vcpu(),
        max.memory_mib(),
        max.disk_mib()
    )))
}

fn arch_to_boat_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

fn parse_boat_arch_token(raw: &str) -> Option<TargetArch> {
    match raw {
        "amd64" => Some(TargetArch::X86_64),
        "arm64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn short12(hash: &str) -> Result<String, ProviderError> {
    let lower = hash.to_ascii_lowercase();
    if lower.len() < 12 || !is_lower_hex(&lower[..12], 12) {
        return Err(ProviderError::Other(format!(
            "Boat Snapshot naming requires a >=12-char hexadecimal hash (got `{hash}`)"
        )));
    }
    Ok(lower[..12].to_string())
}

fn encode_u128_base36_25(mut val: u128) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = [b'0'; 25];
    for slot in buf.iter_mut().rev() {
        let rem = (val % 36) as usize;
        *slot = DIGITS[rem];
        val /= 36;
    }
    debug_assert_eq!(val, 0, "u128 always fits in 25 base36 digits");
    String::from_utf8(buf.to_vec()).expect("ASCII base36")
}

fn decode_u128_base36_25(raw: &str) -> Option<u128> {
    if raw.len() != 25 {
        return None;
    }
    let mut acc: u128 = 0;
    for b in raw.bytes() {
        let d: u128 = match b {
            b'0'..=b'9' => (b - b'0') as u128,
            b'a'..=b'z' => (b - b'a' + 10) as u128,
            _ => return None,
        };
        acc = acc.checked_mul(36)?.checked_add(d)?;
    }
    Some(acc)
}

/// Validate a user-chosen `offrig snap save <name>` identifier against Boat's 63-char
/// `/saved-snapshots` limit (`ADR-0016`: 1..=27 lowercase `[a-z0-9-]` starting with `[a-z0-9]`).
pub fn validate_boat_saved_user_name(name: &str) -> Result<(), ProviderError> {
    if name.is_empty() {
        return Err(ProviderError::Other(
            "Saved Snapshot name must not be empty on Boat Rigs".to_string(),
        ));
    }
    if name.len() > MAX_BOAT_SAVED_USER_NAME_LEN {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` ({} chars) exceeds Boat's {MAX_BOAT_SAVED_USER_NAME_LEN}-char \
             user name budget (Boat `/saved-snapshots` caps full names at {MAX_BOAT_SNAPSHOT_NAME_LEN} chars)",
            name.len()
        )));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` must start with a lowercase letter or digit `[a-z0-9]` \
             (Boat `/saved-snapshots` requires `^[a-z0-9][a-z0-9-]{{0,62}}$`)"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` must contain only lowercase letters, digits, and `-` \
             (Boat `/saved-snapshots` requires `^[a-z0-9][a-z0-9-]{{0,62}}$`)"
        )));
    }
    Ok(())
}

/// Decoded metadata from a reversible 63-char `offrig-` Boat `/saved-snapshots` name (`ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBoatSnapshotName {
    pub kind: SnapshotKind,
    pub arch: TargetArch,
    pub env_hash: String,
    pub lock_hash: Option<String>,
    /// Encoded as `"hash:<8hex>"` for Deps/Saved snapshots when a repo is present.
    pub repo: Option<String>,
    pub saved_name: Option<String>,
}

/// Format a Layer-0 **Base Snapshot** name: `offrig-base-<arch>-<env12>` (30 chars).
pub fn format_boat_base_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
) -> Result<String, ProviderError> {
    let env12 = short12(env_hash)?;
    let name = format!("offrig-base-{}-{env12}", arch_to_boat_token(arch));
    debug_assert!(name.len() <= MAX_BOAT_SNAPSHOT_NAME_LEN);
    Ok(name)
}

/// Format a Layer-1 **Deps Snapshot** name:
/// `offrig-deps-<arch>-<env12>-<lock12>-<repo8>` (52 chars).
pub fn format_boat_deps_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: &str,
    repo_id: &str,
) -> Result<String, ProviderError> {
    if repo_id.is_empty() {
        return Err(ProviderError::Other(
            "Boat Deps Snapshot requires a non-empty `repo_id`".to_string(),
        ));
    }
    let env12 = short12(env_hash)?;
    let lock12 = short12(lock_hash)?;
    let repo8 = repo_id_hash8(repo_id);
    let name = format!(
        "offrig-deps-{}-{env12}-{lock12}-{repo8}",
        arch_to_boat_token(arch)
    );
    debug_assert!(name.len() <= MAX_BOAT_SNAPSHOT_NAME_LEN);
    Ok(name)
}

/// Format a Layer-2 **Saved Snapshot** name:
/// `offrig-s-<flags1><meta25>-<name>` (36 + 1..=27 <= 63 chars).
pub fn format_boat_saved_snapshot_name(
    arch: TargetArch,
    env_hash: &str,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
    saved_name: &str,
) -> Result<String, ProviderError> {
    validate_boat_saved_user_name(saved_name)?;

    let mut flags: u8 = if arch == TargetArch::Aarch64 { 1 } else { 0 };
    let env48: u64 = if !env_hash.is_empty() {
        flags |= 1 << 1;
        let env12 = short12(env_hash)?;
        u64::from_str_radix(&env12, 16).expect("validated 12 hex")
    } else {
        0
    };
    let lock48: u64 = if let Some(lh) = lock_hash.filter(|s| !s.is_empty()) {
        flags |= 1 << 2;
        let lock12 = short12(lh)?;
        u64::from_str_radix(&lock12, 16).expect("validated 12 hex")
    } else {
        0
    };
    let repo32: u32 = if let Some(r) = repo_id.filter(|s| !s.is_empty()) {
        flags |= 1 << 3;
        let repo8 = if let Some(h) = r.strip_prefix("hash:") {
            if is_lower_hex(h, 8) {
                h.to_string()
            } else {
                repo_id_hash8(r)
            }
        } else {
            repo_id_hash8(r)
        };
        u32::from_str_radix(&repo8, 16).expect("validated 8 hex")
    } else {
        0
    };

    let packed: u128 = ((env48 as u128) << 80) | ((lock48 as u128) << 32) | (repo32 as u128);
    let meta25 = encode_u128_base36_25(packed);
    let name = format!("offrig-s-{flags:x}{meta25}-{saved_name}");
    debug_assert!(name.len() <= MAX_BOAT_SNAPSHOT_NAME_LEN);
    Ok(name)
}

/// Parse an `offrig-` Boat `/saved-snapshots` name back into structured metadata.
/// Returns `None` for non-`offrig` or malformed names.
pub fn parse_boat_snapshot_name(raw: &str) -> Option<ParsedBoatSnapshotName> {
    if raw.is_empty() || raw.len() > MAX_BOAT_SNAPSHOT_NAME_LEN {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }

    if let Some(rest) = raw.strip_prefix("offrig-base-") {
        let mut parts = rest.split('-');
        let arch = parse_boat_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        if parts.next().is_some() || !is_lower_hex(env12, 12) {
            return None;
        }
        return Some(ParsedBoatSnapshotName {
            kind: SnapshotKind::Base,
            arch,
            env_hash: env12.to_string(),
            lock_hash: None,
            repo: None,
            saved_name: None,
        });
    }

    if let Some(rest) = raw.strip_prefix("offrig-deps-") {
        let mut parts = rest.split('-');
        let arch = parse_boat_arch_token(parts.next()?)?;
        let env12 = parts.next()?;
        let lock12 = parts.next()?;
        let repo8 = parts.next()?;
        if parts.next().is_some()
            || !is_lower_hex(env12, 12)
            || !is_lower_hex(lock12, 12)
            || !is_lower_hex(repo8, 8)
        {
            return None;
        }
        return Some(ParsedBoatSnapshotName {
            kind: SnapshotKind::Deps,
            arch,
            env_hash: env12.to_string(),
            lock_hash: Some(lock12.to_string()),
            repo: Some(format!("hash:{repo8}")),
            saved_name: None,
        });
    }

    if let Some(rest) = raw.strip_prefix("offrig-s-") {
        let (header, saved_name) = rest.split_once('-')?;
        if header.len() != 26 {
            return None;
        }
        validate_boat_saved_user_name(saved_name).ok()?;
        let flags = u8::from_str_radix(&header[..1], 16).ok()?;
        let packed = decode_u128_base36_25(&header[1..])?;
        let arch = if (flags & 1) != 0 {
            TargetArch::Aarch64
        } else {
            TargetArch::X86_64
        };
        let has_env = (flags & (1 << 1)) != 0;
        let has_lock = (flags & (1 << 2)) != 0;
        let has_repo = (flags & (1 << 3)) != 0;

        let env48 = ((packed >> 80) & 0xffff_ffff_ffff) as u64;
        let lock48 = ((packed >> 32) & 0xffff_ffff_ffff) as u64;
        let repo32 = (packed & 0xffff_ffff) as u32;

        if (!has_env && env48 != 0) || (!has_lock && lock48 != 0) || (!has_repo && repo32 != 0) {
            return None;
        }

        return Some(ParsedBoatSnapshotName {
            kind: SnapshotKind::Saved,
            arch,
            env_hash: if has_env {
                format!("{env48:012x}")
            } else {
                String::new()
            },
            lock_hash: has_lock.then(|| format!("{lock48:012x}")),
            repo: has_repo.then(|| format!("hash:{repo32:08x}")),
            saved_name: Some(saved_name.to_string()),
        });
    }

    None
}

// ---------------------------------------------------------------------------
// Wire DTOs (`boat.dev` Public API v1)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoatErrorEnvelope {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<BoatNestedError>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BoatNestedError {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl BoatErrorEnvelope {
    fn effective_code(&self) -> Option<&str> {
        self.error
            .as_ref()
            .and_then(|e| e.code.as_deref())
            .or(self.code.as_deref())
    }

    fn effective_message(&self) -> Option<&str> {
        self.error
            .as_ref()
            .and_then(|e| e.message.as_deref())
            .or(self.message.as_deref())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LimitsResponseDto {
    #[serde(default)]
    can_start: bool,
    #[serde(default)]
    start_blocked_reason: Option<String>,
    #[serde(default)]
    blocked_reason: Option<String>,
    #[serde(default)]
    billing_status: Option<String>,
    #[serde(default)]
    contact_message: Option<String>,
    #[serde(default)]
    sandbox_plan_key: Option<String>,
    #[serde(default)]
    machine_types: Vec<MachineTypeLimitDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MachineTypeLimitDto {
    #[serde(rename = "type")]
    machine_type: String,
    #[serde(default)]
    available: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MeResponseDto {
    #[serde(default)]
    user: Option<MeUserDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MeUserDto {
    #[serde(default)]
    zero_data_retention: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxEnvelopeDto {
    sandbox: SandboxDto,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSandboxesResponseDto {
    #[serde(default)]
    sandboxes: Vec<SandboxDto>,
    #[serde(default)]
    page_info: Option<PageInfoDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageInfoDto {
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    has_more: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StopOperationDto {
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SandboxDto {
    id: String,
    #[serde(default)]
    name: Option<String>,
    state: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    data_expired_at: Option<String>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    hydrated: Option<bool>,
    #[serde(rename = "type", default)]
    machine_type: Option<String>,
    #[serde(default)]
    vcpu: Option<u32>,
    #[serde(rename = "memoryGB", default)]
    memory_gb: Option<u64>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_u64")]
    ttl_seconds: Option<Option<u64>>,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    stop: Option<StopOperationDto>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSandboxBody {
    #[serde(rename = "type")]
    machine_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    ttl_seconds: Option<u64>,
    no_env: bool,
    name: String,
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResumeSandboxBody {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    machine_type: Option<&'static str>,
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PatchLeaseBody {
    ttl_seconds: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RunCommandBody {
    command: String,
    stdin: String,
    detached: bool,
}

fn deserialize_optional_nullable_u64<'de, D>(
    deserializer: D,
) -> Result<Option<Option<u64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u64>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ProcessIdDto {
    Int(u64),
    Str(String),
}

impl ProcessIdDto {
    fn into_path_segment(self) -> Option<String> {
        match self {
            Self::Int(n) if n > 0 => Some(n.to_string()),
            Self::Int(_) => None,
            Self::Str(s) => {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandStartedDto {
    #[serde(default)]
    process_id: Option<ProcessIdDto>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandStatusDto {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    running: Option<bool>,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    oom_killed: Option<bool>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedSnapshotDto {
    name: String,
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    source_sandbox_id: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedSnapshotEnvelopeDto {
    snapshot: SavedSnapshotDto,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSavedSnapshotsResponseDto {
    #[serde(default)]
    snapshots: Vec<SavedSnapshotDto>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSavedSnapshotBody {
    sandbox_id: String,
    name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AddSshKeyBody {
    key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyResponseDto {
    #[serde(default)]
    ssh_user: Option<String>,
    #[serde(default)]
    machine_ip: Option<String>,
    #[serde(default)]
    ssh_endpoint: Option<String>,
    #[serde(default)]
    host_key: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum RetryPolicy {
    Idempotent,
    IdempotencyKey,
    NoRetry,
}

#[derive(Debug, Clone, Copy)]
enum NotFoundKind<'a> {
    Sandbox(&'a str),
    Snapshot(&'a str),
    Generic,
}

// ---------------------------------------------------------------------------
// `BoatProvider`
// ---------------------------------------------------------------------------

pub struct BoatProvider {
    cfg: BoatProviderConfig,
    client: Client,
    timeouts: BoatRuntimeLimits,
    /// Per-Sandbox effective `ttlSeconds` (honoring `[resources].idle_minutes` via
    /// `CreateSandboxReq::runtime_policy`, or Boat's reported `ttlSeconds`).
    sandbox_ttls: Mutex<HashMap<String, Option<u64>>>,
    /// Minimum positive `ttlSeconds` observed across active Sandboxes (or `u64::MAX` if none)
    /// so `lease_refresh_interval` never lags behind a shorter `[resources].idle_minutes`.
    min_active_ttl_secs: AtomicU64,
}

impl BoatProvider {
    pub fn new(cfg: BoatProviderConfig) -> Result<Self, ProviderError> {
        if let Some(idle) = cfg.idle_minutes
            && idle > MAX_BOAT_IDLE_MINUTES
        {
            return Err(ProviderError::InvalidResource(format!(
                "`idle_minutes = {idle}` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes \
                 (30 days; adjust `[rigs.{rig}].idle_minutes` or `[resources].idle_minutes`, or set `0` to disable auto-stop)",
                rig = cfg.rig_name
            )));
        }
        let timeouts = BoatRuntimeLimits::from_env()?;
        let client = super::http_client_builder()
            .connect_timeout(timeouts.http.min(Duration::from_secs(15)))
            .timeout(timeouts.http)
            .user_agent(format!("offrig/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed constructing Boat HTTP client: {err}"))
            })?;
        Ok(Self {
            cfg,
            client,
            timeouts,
            sandbox_ttls: Mutex::new(HashMap::new()),
            min_active_ttl_secs: AtomicU64::new(u64::MAX),
        })
    }

    fn record_sandbox_ttl(&self, sandbox_id: &str, ttl: Option<u64>) {
        if let Ok(mut map) = self.sandbox_ttls.lock() {
            map.insert(sandbox_id.to_string(), ttl);
            if let Some(secs) = ttl
                && secs > 0
            {
                self.min_active_ttl_secs.fetch_min(secs, Ordering::Relaxed);
            }
        }
    }

    fn record_observed_sandbox_ttl(&self, sandbox_id: &str, ttl: Option<Option<u64>>) {
        let Some(observed) = ttl else {
            // `ttlSeconds` was omitted from the JSON payload; preserve fallback to Rig TTL.
            return;
        };
        if let Ok(mut map) = self.sandbox_ttls.lock()
            && let Entry::Vacant(entry) = map.entry(sandbox_id.to_string())
        {
            entry.insert(observed);
            if let Some(secs) = observed
                && secs > 0
            {
                self.min_active_ttl_secs.fetch_min(secs, Ordering::Relaxed);
            }
        }
    }

    fn forget_sandbox_ttl(&self, sandbox_id: &str) {
        if let Ok(mut map) = self.sandbox_ttls.lock()
            && map.remove(sandbox_id).is_some()
        {
            let next_min = map
                .values()
                .flatten()
                .copied()
                .filter(|&secs| secs > 0)
                .min()
                .unwrap_or(u64::MAX);
            self.min_active_ttl_secs.store(next_min, Ordering::Relaxed);
        }
    }

    fn effective_ttl_for_sandbox(&self, sandbox_id: &str) -> Option<u64> {
        if let Ok(map) = self.sandbox_ttls.lock()
            && let Some(recorded) = map.get(sandbox_id)
        {
            return *recorded;
        }
        self.ttl_seconds()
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

    /// Compute Boat `ttlSeconds` from configured `idle_minutes`:
    /// `0` -> `None` (`null` disables auto-stop), omitted -> `900` (`15m`).
    pub fn ttl_seconds(&self) -> Option<u64> {
        match self.cfg.idle_minutes {
            Some(0) => None,
            Some(mins) => Some(mins.saturating_mul(60)),
            None => Some(DEFAULT_REMOTE_IDLE_MINUTES.saturating_mul(60)),
        }
    }

    fn builder_ttl_seconds(&self) -> Option<u64> {
        // Ephemeral Layer-0 builder VMs always carry a bounded TTL safety net
        // (at least build timeout + 5m, capped at Boat's 30-day max).
        let build_secs = self.timeouts.build.as_secs().saturating_add(300);
        let configured = self.ttl_seconds().unwrap_or(1800);
        Some(configured.max(build_secs).min(MAX_BOAT_IDLE_MINUTES * 60))
    }

    fn redact(&self, text: &str, extra: &[&str]) -> String {
        redact_boat_text(text, self.cfg.api_key.expose(), extra)
    }

    fn endpoint_url(&self, path: &str) -> String {
        let base = self.cfg.api_url.trim_end_matches('/');
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        extra_headers: &[(&str, &str)],
        policy: RetryPolicy,
    ) -> Result<(StatusCode, String), ProviderError> {
        const BACKOFFS_MS: [u64; 3] = [250, 750, 1500];
        let max_attempts = match policy {
            RetryPolicy::NoRetry => 1,
            RetryPolicy::Idempotent | RetryPolicy::IdempotencyKey => 4,
        };
        let idempotency_key = matches!(policy, RetryPolicy::IdempotencyKey).then(generate_uuid_v4);
        let url = self.endpoint_url(path);

        for attempt in 0..max_attempts {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .bearer_auth(self.cfg.api_key.expose())
                .header(reqwest::header::ACCEPT, "application/json");
            if let Some(ref org) = self.cfg.org {
                req = req.header(HDR_BOAT_ORG, org.as_str());
            }
            if let Some(ref key) = idempotency_key {
                req = req.header(HDR_IDEMPOTENCY_KEY, key.as_str());
            }
            for (k, v) in extra_headers {
                req = req.header(*k, *v);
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

                    let env = parse_error_envelope(&text);
                    let err_code = env.as_ref().and_then(BoatErrorEnvelope::effective_code);

                    let retryable = match policy {
                        RetryPolicy::NoRetry => false,
                        RetryPolicy::Idempotent => {
                            is_retryable_status(status, err_code, retry_after_secs)
                        }
                        RetryPolicy::IdempotencyKey => {
                            is_retryable_status(status, err_code, retry_after_secs)
                                || (status == StatusCode::CONFLICT
                                    && err_code == Some("idempotency_in_progress"))
                        }
                    };

                    if retryable && attempt + 1 < max_attempts {
                        let delay = retry_after_secs
                            .filter(|&s| s > 0)
                            .map(|s| Duration::from_secs(s.min(MAX_RETRYABLE_RETRY_AFTER_SECS)))
                            .unwrap_or_else(|| {
                                Duration::from_millis(
                                    BACKOFFS_MS[attempt.min(BACKOFFS_MS.len() - 1)],
                                )
                            });
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok((status, text));
                }
                Err(err) => {
                    let can_retry =
                        !matches!(policy, RetryPolicy::NoRetry) && attempt + 1 < max_attempts;
                    if err.is_timeout() && !can_retry {
                        return Err(ProviderError::Timeout {
                            limit: "boat_http_timeout",
                            timeout_secs: self.timeouts.http.as_secs(),
                            env_var: ENV_BOAT_HTTP_TIMEOUT_SECS,
                        });
                    }
                    if can_retry {
                        tokio::time::sleep(Duration::from_millis(
                            BACKOFFS_MS[attempt.min(BACKOFFS_MS.len() - 1)],
                        ))
                        .await;
                        continue;
                    }
                    let msg = self.redact(&err.to_string(), &[]);
                    return Err(ProviderError::Transport(format!(
                        "Boat HTTP request `{method} {path}` failed: {msg}"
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
        let parsed = parse_error_envelope(body);
        let code = parsed
            .as_ref()
            .and_then(BoatErrorEnvelope::effective_code)
            .unwrap_or("");
        let msg_raw = parsed
            .as_ref()
            .and_then(BoatErrorEnvelope::effective_message)
            .unwrap_or(body);
        let preview = truncate_and_redact(msg_raw, MAX_ERROR_BODY_CHARS, |s| self.redact(s, &[]));

        if code == "ambiguous_org" {
            return ProviderError::Other(format!(
                "Boat organization selector `{}` is ambiguous (`ambiguous_org`): {preview} \
                 (pass the exact `team_...` id or `personal` via `--org` / `BOAT_ORG`)",
                self.cfg.org.as_deref().unwrap_or("")
            ));
        }
        if code == "snapshot_data_expired" {
            return ProviderError::Other(format!(
                "Boat Sandbox disk data expired after 14 days of archival (`snapshot_data_expired`): \
                 {preview}. Recreate it with `offrig sandbox reset` or pass `--recreate`."
            ));
        }
        if code == "type_too_small" {
            return ProviderError::InvalidResource(format!(
                "Boat cannot resize Sandbox down to the requested machine tier (`type_too_small`): {preview}"
            ));
        }
        if code == "save_in_progress"
            && let NotFoundKind::Snapshot(id) = not_found_kind
        {
            return ProviderError::SnapshotInUse(id.to_string());
        }

        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                let msg = format!(
                    "Boat API authentication/authorization failed ({status}) on {context} \
                     using `{}`: {preview}",
                    self.cfg.api_key_descriptor
                );
                if context == "probe" {
                    ProviderError::DaemonUnreachable(msg)
                } else {
                    ProviderError::Transport(msg)
                }
            }
            StatusCode::PAYMENT_REQUIRED => ProviderError::Transport(format!(
                "Boat account/wallet cannot start Sandboxes ({status}) on {context}: {preview}"
            )),
            StatusCode::TOO_MANY_REQUESTS => ProviderError::Transport(format!(
                "Boat rate/capacity limit ({status}) on {context}: {preview}"
            )),
            StatusCode::NOT_FOUND => match not_found_kind {
                NotFoundKind::Sandbox(id) => ProviderError::SandboxNotFound(id.to_string()),
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotNotFound(id.to_string()),
                NotFoundKind::Generic => {
                    ProviderError::Other(format!("Boat {context} returned 404: {preview}"))
                }
            },
            StatusCode::CONFLICT => match not_found_kind {
                NotFoundKind::Snapshot(id) => ProviderError::SnapshotInUse(id.to_string()),
                _ => ProviderError::Other(format!(
                    "Boat {context} conflict (409{}{}): {preview}",
                    if code.is_empty() { "" } else { " " },
                    code
                )),
            },
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                if context.contains("base_snapshot") {
                    ProviderError::ImageBuild(format!(
                        "Boat {context} rejected ({status}): {preview}"
                    ))
                } else if preview.to_ascii_lowercase().contains("resource")
                    || preview.to_ascii_lowercase().contains("machine")
                    || preview.to_ascii_lowercase().contains("type")
                {
                    ProviderError::InvalidResource(format!(
                        "Boat {context} rejected ({status}): {preview}"
                    ))
                } else {
                    ProviderError::Other(format!("Boat {context} failed ({status}): {preview}"))
                }
            }
            _ => ProviderError::Other(format!("Boat {context} failed ({status}): {preview}")),
        }
    }

    async fn fetch_limits(&self, context: &str) -> Result<LimitsResponseDto, ProviderError> {
        let (status, body) = self
            .send_request(Method::GET, "/limits", None, &[], RetryPolicy::Idempotent)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, context, NotFoundKind::Generic));
        }
        serde_json::from_str(&body)
            .map_err(|err| ProviderError::Other(format!("invalid Boat /limits JSON: {err}")))
    }

    async fn fetch_me(&self) -> Result<MeResponseDto, ProviderError> {
        let (status, body) = self
            .send_request(Method::GET, "/me", None, &[], RetryPolicy::Idempotent)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, "me", NotFoundKind::Generic));
        }
        serde_json::from_str(&body)
            .map_err(|err| ProviderError::Other(format!("invalid Boat /me JSON: {err}")))
    }

    fn capabilities_from_limits(
        limits: &LimitsResponseDto,
    ) -> (RigCapabilities, Vec<BoatMachineType>) {
        let mut available_tiers = Vec::new();
        for mt in &limits.machine_types {
            if mt.available
                && let Ok(parsed) = BoatMachineType::parse_config_str(&mt.machine_type)
                && !available_tiers.contains(&parsed)
            {
                available_tiers.push(parsed);
            }
        }
        available_tiers.sort();
        let max_tier = available_tiers
            .last()
            .copied()
            .unwrap_or(BoatMachineType::Xlarge);
        let version = match limits.sandbox_plan_key.as_deref() {
            Some(plan) if !plan.trim().is_empty() => format!("v1 ({plan})"),
            _ => "v1".to_string(),
        };
        let caps = RigCapabilities {
            arch: TargetArch::X86_64,
            runtime_kind: ContainerRuntimeKind::Boat,
            runtime_version: Some(version),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: true,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            max_cpu: Some(max_tier.vcpu()),
            max_memory_mib: Some(max_tier.memory_mib()),
            max_disk_mib: Some(max_tier.disk_mib()),
        };
        (caps, available_tiers)
    }

    async fn check_can_start_and_tier(
        &self,
        tier: Option<BoatMachineType>,
        context: &str,
    ) -> Result<(), ProviderError> {
        let limits = self.fetch_limits(context).await?;
        if !limits.can_start {
            let reason = limits
                .start_blocked_reason
                .as_deref()
                .or(limits.blocked_reason.as_deref())
                .or(limits.billing_status.as_deref())
                .or(limits.contact_message.as_deref())
                .unwrap_or("account is not permitted to start Sandboxes");
            return Err(ProviderError::Other(format!(
                "Boat account cannot start Sandboxes (`canStart = false`, {reason}); \
                 verify billing/subscription status or select another organization via `--org` / `BOAT_ORG`"
            )));
        }
        if let Some(wanted) = tier
            && let Some(entry) = limits
                .machine_types
                .iter()
                .find(|m| m.machine_type.eq_ignore_ascii_case(wanted.as_str()))
            && !entry.available
        {
            let why = entry
                .reason
                .as_deref()
                .unwrap_or("unavailable on current plan");
            return Err(ProviderError::InvalidResource(format!(
                "Boat machine tier `{}` ({} vCPU, {} MiB RAM, {} MiB disk) is unavailable on this account: {why}",
                wanted.as_str(),
                wanted.vcpu(),
                wanted.memory_mib(),
                wanted.disk_mib()
            )));
        }
        Ok(())
    }

    async fn get_sandbox_dto(&self, id: &SandboxId) -> Result<SandboxDto, ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}");
        let (status, body) = self
            .send_request(Method::GET, &path, None, &[], RetryPolicy::Idempotent)
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "get_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        let env: SandboxEnvelopeDto = serde_json::from_str(&body)
            .map_err(|err| ProviderError::Other(format!("invalid Boat Sandbox JSON: {err}")))?;
        self.record_observed_sandbox_ttl(&env.sandbox.id, env.sandbox.ttl_seconds);
        Ok(env.sandbox)
    }

    async fn get_saved_snapshot(
        &self,
        name: &str,
    ) -> Result<Option<SavedSnapshotDto>, ProviderError> {
        let encoded = pct_encode_segment(name);
        let path = format!("/saved-snapshots/{encoded}");
        let (status, body) = self
            .send_request(Method::GET, &path, None, &[], RetryPolicy::Idempotent)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "get_saved_snapshot",
                NotFoundKind::Snapshot(name),
            ));
        }
        let env: SavedSnapshotEnvelopeDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Boat SavedSnapshot JSON: {err}"))
        })?;
        Ok(Some(env.snapshot))
    }

    async fn wait_saved_snapshot_ready(
        &self,
        name: &str,
        budget: TimeoutBudget,
        is_base_build: bool,
    ) -> Result<SavedSnapshotDto, ProviderError> {
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            if let Some(dto) = self.get_saved_snapshot(name).await? {
                match dto.status.to_ascii_lowercase().as_str() {
                    "ready" => return Ok(dto),
                    "failed" | "error" => {
                        let reason = dto
                            .error
                            .as_deref()
                            .map(|r| self.redact(r, &[]))
                            .unwrap_or_else(|| format!("snapshot entered status `{}`", dto.status));
                        let msg = format!("Boat Saved Snapshot `{name}` failed: {reason}");
                        return if is_base_build {
                            Err(ProviderError::ImageBuild(msg))
                        } else {
                            Err(ProviderError::Other(msg))
                        };
                    }
                    _ => {}
                }
            }
            if started.elapsed() >= budget.duration {
                return Err(budget.to_error());
            }
            tokio::time::sleep(poll_delay(step)).await;
            step += 1;
        }
    }

    async fn wait_sandbox_ready_and_hydrated(
        &self,
        id: &SandboxId,
    ) -> Result<SandboxDto, ProviderError> {
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            let dto = self.get_sandbox_dto(id).await?;
            let st = dto.state.to_ascii_lowercase();
            if matches!(st.as_str(), "ready" | "idle" | "running") && dto.hydrated != Some(false) {
                return Ok(dto);
            }
            if st == "cancelled" {
                return Err(ProviderError::SandboxNotFound(id.0.clone()));
            }
            if st == "error" {
                let reason = dto
                    .error
                    .as_deref()
                    .map(|r| self.redact(r, &[]))
                    .unwrap_or_else(|| "sandbox entered error state".to_string());
                return Err(ProviderError::Other(format!(
                    "Boat Sandbox `{}` failed (state=error): {reason}",
                    id.0
                )));
            }
            if started.elapsed() >= self.timeouts.sandbox {
                return Err(ProviderError::Timeout {
                    limit: "boat_sandbox_timeout",
                    timeout_secs: self.timeouts.sandbox.as_secs(),
                    env_var: ENV_BOAT_SANDBOX_TIMEOUT_SECS,
                });
            }
            tokio::time::sleep(poll_delay(step)).await;
            step += 1;
        }
    }

    async fn wait_sandbox_archived(&self, id: &SandboxId) -> Result<SandboxDto, ProviderError> {
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            let dto = self.get_sandbox_dto(id).await?;
            let st = dto.state.to_ascii_lowercase();
            if st == "archived" {
                return Ok(dto);
            }
            if st == "cancelled" {
                return Err(ProviderError::SandboxNotFound(id.0.clone()));
            }
            if st == "error" {
                let reason = dto
                    .error
                    .as_deref()
                    .map(|r| self.redact(r, &[]))
                    .unwrap_or_else(|| "sandbox entered error state during stop".to_string());
                return Err(ProviderError::Other(format!(
                    "Boat Sandbox `{}` failed while stopping: {reason}",
                    id.0
                )));
            }
            // Note: `stop.status == "failing"` is auto-retried by Boat without billing;
            // keep polling without escalating to `force: true` (`ADR-0016`).
            let _ = dto.stop.as_ref().and_then(|s| s.status.as_deref());
            if started.elapsed() >= self.timeouts.sandbox {
                return Err(ProviderError::Timeout {
                    limit: "boat_sandbox_timeout",
                    timeout_secs: self.timeouts.sandbox.as_secs(),
                    env_var: ENV_BOAT_SANDBOX_TIMEOUT_SECS,
                });
            }
            tokio::time::sleep(poll_delay(step)).await;
            step += 1;
        }
    }

    async fn run_detached_setup_command(
        &self,
        sandbox_id: &SandboxId,
        script: &str,
    ) -> Result<(), ProviderError> {
        if script.len() > MAX_BOAT_COMMAND_STDIN_BYTES {
            return Err(ProviderError::ImageBuild(format!(
                "Boat setup script ({} bytes) exceeds boat_command_stdin_limit ({MAX_BOAT_COMMAND_STDIN_BYTES} bytes, \
                 Boat `POST /commands` API cap); reduce `[env].setup` or `mise` config files in `offrig.toml`",
                script.len()
            )));
        }
        let encoded_id = pct_encode_segment(&sandbox_id.0);
        let path = format!("/sandboxes/{encoded_id}/commands");
        let payload = serde_json::to_value(RunCommandBody {
            command: "sh -eu".to_string(),
            stdin: script.to_string(),
            detached: true,
        })
        .map_err(|err| ProviderError::ImageBuild(format!("failed serializing command: {err}")))?;

        let (status, body) = self
            .send_request(
                Method::POST,
                &path,
                Some(&payload),
                &[],
                RetryPolicy::NoRetry,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "base_snapshot_command",
                NotFoundKind::Sandbox(&sandbox_id.0),
            ));
        }
        let started_dto: CommandStartedDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::ImageBuild(format!("invalid Boat POST /commands JSON: {err}"))
        })?;
        let Some(process_id) = started_dto
            .process_id
            .and_then(ProcessIdDto::into_path_segment)
        else {
            return Err(ProviderError::ImageBuild(
                "Boat detached POST /commands response missing `processId`".to_string(),
            ));
        };

        let poll_path = format!(
            "/sandboxes/{encoded_id}/commands/{}",
            pct_encode_segment(&process_id)
        );
        let started = Instant::now();
        let mut step = 0usize;
        loop {
            let (st, text) = self
                .send_request(Method::GET, &poll_path, None, &[], RetryPolicy::Idempotent)
                .await?;
            if !st.is_success() {
                return Err(self.map_http_error(
                    st,
                    &text,
                    "base_snapshot_command_poll",
                    NotFoundKind::Sandbox(&sandbox_id.0),
                ));
            }
            let cmd: CommandStatusDto = serde_json::from_str(&text).map_err(|err| {
                ProviderError::ImageBuild(format!("invalid Boat command status JSON: {err}"))
            })?;
            let status_lower = cmd.status.as_deref().unwrap_or("").to_ascii_lowercase();
            let done = cmd.running == Some(false)
                || matches!(
                    status_lower.as_str(),
                    "completed" | "exited" | "failed" | "killed" | "oom_killed" | "done"
                );
            if done {
                if cmd.oom_killed == Some(true) {
                    return Err(ProviderError::ImageBuild(
                        "Boat Base Snapshot setup command was OOM-killed (`oomKilled = true`); \
                         raise `[resources].memory_mib` or `machine_type`"
                            .to_string(),
                    ));
                }
                if cmd.exit_code == Some(0)
                    || (cmd.exit_code.is_none() && status_lower == "completed")
                {
                    return Ok(());
                }
                let stderr_tail = cmd
                    .stderr
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or(cmd.stdout.as_deref())
                    .unwrap_or("");
                let detail =
                    truncate_and_redact(stderr_tail, MAX_ERROR_BODY_CHARS, |s| self.redact(s, &[]));
                return Err(ProviderError::ImageBuild(format!(
                    "Boat Base Snapshot setup command failed (exit_code={:?}, status=`{}`): {detail}",
                    cmd.exit_code,
                    cmd.status.as_deref().unwrap_or("unknown")
                )));
            }
            if started.elapsed() >= self.timeouts.build {
                return Err(ProviderError::Timeout {
                    limit: "boat_build_timeout",
                    timeout_secs: self.timeouts.build.as_secs(),
                    env_var: ENV_BOAT_BUILD_TIMEOUT_SECS,
                });
            }
            tokio::time::sleep(poll_delay(step)).await;
            step += 1;
        }
    }

    async fn trigger_saved_snapshot(
        &self,
        sandbox_id: &SandboxId,
        snap_name: &str,
        is_base_build: bool,
    ) -> Result<SavedSnapshotDto, ProviderError> {
        let payload = serde_json::to_value(CreateSavedSnapshotBody {
            sandbox_id: sandbox_id.0.clone(),
            name: snap_name.to_string(),
        })
        .map_err(|err| ProviderError::Other(format!("failed serializing saved snapshot: {err}")))?;
        let (status, body) = self
            .send_request(
                Method::POST,
                "/saved-snapshots",
                Some(&payload),
                &[],
                RetryPolicy::Idempotent,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                if is_base_build {
                    "base_snapshot_save"
                } else {
                    "capture_snapshot"
                },
                NotFoundKind::Sandbox(&sandbox_id.0),
            ));
        }
        let budget = if is_base_build {
            TimeoutBudget {
                duration: self.timeouts.build,
                limit_name: "boat_build_timeout",
                env_var: ENV_BOAT_BUILD_TIMEOUT_SECS,
            }
        } else {
            TimeoutBudget {
                duration: self.timeouts.snapshot,
                limit_name: "boat_snapshot_timeout",
                env_var: ENV_BOAT_SNAPSHOT_TIMEOUT_SECS,
            }
        };
        self.wait_saved_snapshot_ready(snap_name, budget, is_base_build)
            .await
    }

    async fn resume_sandbox_with_retry(
        &self,
        id: &SandboxId,
        machine_type: Option<BoatMachineType>,
    ) -> Result<SandboxDto, ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}/resume");
        let payload = serde_json::to_value(ResumeSandboxBody {
            machine_type: machine_type.map(BoatMachineType::as_str),
            ttl_seconds: self.effective_ttl_for_sandbox(&id.0),
        })
        .map_err(|err| ProviderError::Other(format!("failed serializing resume body: {err}")))?;

        let started = Instant::now();
        let mut step = 0usize;
        loop {
            let (status, body) = self
                .send_request(
                    Method::POST,
                    &path,
                    Some(&payload),
                    &[],
                    RetryPolicy::Idempotent,
                )
                .await?;
            if status.is_success() {
                break;
            }
            let parsed = parse_error_envelope(&body);
            let code = parsed.as_ref().and_then(BoatErrorEnvelope::effective_code);
            if status == StatusCode::CONFLICT && code == Some("sandbox_stopping") {
                if started.elapsed() >= self.timeouts.sandbox {
                    return Err(ProviderError::Timeout {
                        limit: "boat_sandbox_timeout",
                        timeout_secs: self.timeouts.sandbox.as_secs(),
                        env_var: ENV_BOAT_SANDBOX_TIMEOUT_SECS,
                    });
                }
                tokio::time::sleep(poll_delay(step)).await;
                step += 1;
                continue;
            }
            return Err(self.map_http_error(
                status,
                &body,
                "resume_sandbox",
                NotFoundKind::Sandbox(&id.0),
            ));
        }

        self.wait_sandbox_ready_and_hydrated(id).await
    }

    fn sandbox_dto_to_info(&self, dto: &SandboxDto) -> Option<SandboxInfo> {
        // In org wallets, never touch teammates' sandboxes (`access` is "use" or "view").
        if let Some(ref access) = dto.access
            && !access.eq_ignore_ascii_case("owner")
        {
            return None;
        }
        let state_lower = dto.state.to_ascii_lowercase();
        if state_lower == "cancelled" {
            return None;
        }
        let labels = dto.labels.as_ref()?;
        if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
            return None;
        }
        let kind = labels
            .get(LBL_KIND)
            .and_then(|s| SandboxKind::from_label(s))
            .unwrap_or(SandboxKind::Sandbox);
        let state = map_boat_sandbox_state(&state_lower, dto.data_expired_at.is_some());

        let tier = dto
            .machine_type
            .as_deref()
            .and_then(|s| BoatMachineType::parse_config_str(s).ok())
            .or_else(|| {
                labels
                    .get(LBL_RESOURCES)
                    .and_then(|s| BoatMachineType::parse_config_str(s).ok())
            });
        let resources = match tier {
            Some(t) => t.to_resource_spec(),
            None => ResourceSpec {
                cpu: dto.vcpu,
                memory_mib: dto.memory_gb.map(|g| g.saturating_mul(1024)),
                disk_mib: None,
            },
        };

        let name = labels
            .get(LBL_NAME)
            .cloned()
            .or_else(|| dto.name.clone())
            .unwrap_or_else(|| dto.id.clone());

        Some(SandboxInfo {
            id: SandboxId(dto.id.clone()),
            name,
            kind,
            state,
            env_hash: labels.get(LBL_ENV_HASH).cloned().unwrap_or_default(),
            lock_hash: labels.get(LBL_LOCK_HASH).cloned().unwrap_or_default(),
            applied_lock_hash: None,
            worktree_hash: labels.get(LBL_WORKTREE).cloned().unwrap_or_default(),
            worktree_path: labels
                .get(LBL_WORKTREE_PATH)
                .filter(|s| !s.is_empty())
                .cloned(),
            repo_id: labels.get(LBL_REPO).filter(|s| !s.is_empty()).cloned(),
            image: labels.get(LBL_SNAPSHOT).filter(|s| !s.is_empty()).cloned(),
            image_id: labels.get(LBL_SNAPSHOT).filter(|s| !s.is_empty()).cloned(),
            arch: labels
                .get(LBL_ARCH)
                .and_then(|s| TargetArch::parse(s))
                .or(Some(TargetArch::X86_64)),
            created_at: dto
                .created_at
                .clone()
                .or_else(|| labels.get(LBL_CREATED_AT).cloned()),
            resources,
            docker_mode: labels
                .get(LBL_DOCKER_MODE)
                .and_then(|s| DockerMode::from_label(s))
                .unwrap_or(DockerMode::Off),
            labels: labels.clone(),
        })
    }

    async fn authorize_ssh_key(
        &self,
        id: &SandboxId,
        public_key: &str,
    ) -> Result<SshKeyResponseDto, ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}/sshkey");
        let payload = serde_json::to_value(AddSshKeyBody {
            key: public_key.to_string(),
        })
        .map_err(|err| {
            ProviderError::Transport(format!("failed serializing sshkey body: {err}"))
        })?;
        let (status, body) = self
            .send_request(
                Method::POST,
                &path,
                Some(&payload),
                &[],
                RetryPolicy::Idempotent,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "authorize_ssh_key",
                NotFoundKind::Sandbox(&id.0),
            ));
        }
        serde_json::from_str(&body)
            .map_err(|err| ProviderError::Transport(format!("invalid Boat /sshkey JSON: {err}")))
    }

    async fn spawn_ssh_worker_bootstrap(
        &self,
        cfg_guard: TempBoatSshGuard,
        remote_cmd: &str,
    ) -> Result<BoatBootstrapAttempt, ProviderError> {
        let ssh_bin = self.effective_ssh_bin();
        let mut child = Command::new(&ssh_bin)
            .arg("-F")
            .arg(&cfg_guard.config_path)
            .args(["-T", "-e", "none", "--", "boat-vm", remote_cmd])
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                ProviderError::Transport(format!("failed spawning `{ssh_bin}` for Boat: {err}"))
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ProviderError::Transport("Boat ssh stdin unavailable".to_string()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProviderError::Transport("Boat ssh stdout unavailable".to_string()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProviderError::Transport("Boat ssh stderr unavailable".to_string()))?;

        let stderr_ring = Arc::new(Mutex::new(Vec::<u8>::new()));
        let ring_clone = Arc::clone(&stderr_ring);
        let stderr_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = ring_clone.lock() {
                            guard.extend_from_slice(&buf[..n]);
                            if guard.len() > SSH_STDERR_RING_LIMIT {
                                let drain = guard.len() - SSH_STDERR_RING_LIMIT;
                                guard.drain(..drain);
                            }
                        }
                    }
                }
            }
        });

        let mut line_buf = Vec::<u8>::new();
        let mut chunk = [0u8; 512];
        let deadline = tokio::time::Instant::now() + self.timeouts.ssh;

        let newline_pos = loop {
            if let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                break pos;
            }
            if line_buf.len() > 8192 {
                let _ = child.start_kill();
                stderr_task.abort();
                return Err(ProviderError::Transport(
                    "Boat SSH bootstrap emitted >8 KiB before sentinel newline".to_string(),
                ));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let _ = child.start_kill();
                stderr_task.abort();
                return Err(ProviderError::Timeout {
                    limit: "boat_ssh_timeout",
                    timeout_secs: self.timeouts.ssh.as_secs(),
                    env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
                });
            }
            match tokio::time::timeout(remaining, stdout.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    let _ = tokio::time::timeout(Duration::from_millis(200), stderr_task).await;
                    let stderr_text = {
                        let guard = stderr_ring.lock().unwrap();
                        self.redact(&String::from_utf8_lossy(&guard), &[])
                    };
                    return Err(ProviderError::Transport(format!(
                        "Boat SSH Worker bootstrap closed before ready sentinel (stderr: {})",
                        stderr_text.trim()
                    )));
                }
                Ok(Ok(n)) => line_buf.extend_from_slice(&chunk[..n]),
                Ok(Err(err)) => {
                    let _ = child.start_kill();
                    stderr_task.abort();
                    return Err(ProviderError::Transport(format!(
                        "Boat SSH Worker bootstrap read error: {err}"
                    )));
                }
                Err(_) => {
                    let _ = child.start_kill();
                    stderr_task.abort();
                    return Err(ProviderError::Timeout {
                        limit: "boat_ssh_timeout",
                        timeout_secs: self.timeouts.ssh.as_secs(),
                        env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
                    });
                }
            }
        };

        let first_line = String::from_utf8_lossy(&line_buf[..newline_pos])
            .trim_end_matches('\r')
            .to_string();
        let leftover = line_buf[newline_pos + 1..].to_vec();

        if first_line == STREAM_GO_SENTINEL {
            return Ok(BoatBootstrapAttempt::Ready(Box::pin(BoatSshStream {
                child,
                stdin,
                stdout,
                leftover,
                leftover_pos: 0,
                _cfg_guard: cfg_guard,
                _stderr_task: stderr_task,
            })));
        }

        if let Some(rest) = first_line.strip_prefix(NEED_SETUP_PREFIX) {
            let mut parts = rest.split(':');
            let need_upload = parts.next() == Some("1");
            let need_sup = parts.next() == Some("1");
            let need_docker = parts.next() == Some("1");
            let _ = child.wait().await;
            stderr_task.abort();
            return Ok(BoatBootstrapAttempt::NeedSetup {
                cfg_guard,
                need_upload,
                need_supervisor: need_sup,
                need_docker,
            });
        }

        let _ = child.start_kill();
        stderr_task.abort();
        let stderr_text = {
            let guard = stderr_ring.lock().unwrap();
            self.redact(&String::from_utf8_lossy(&guard), &[])
        };
        let sanitized_line = self.redact(&first_line, &[]);
        Err(ProviderError::Transport(format!(
            "unexpected Boat SSH bootstrap output `{sanitized_line}` (stderr: {})",
            stderr_text.trim()
        )))
    }

    async fn upload_worker_over_ssh(
        &self,
        ssh_config: &Path,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        let ssh_bin = self.effective_ssh_bin();
        let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
        let cmd = build_boat_upload_worker_cmd(nonce);
        let mut child = Command::new(&ssh_bin)
            .arg("-F")
            .arg(ssh_config)
            .args(["-T", "-e", "none", "--", "boat-vm", &cmd])
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed spawning `{ssh_bin}` to upload offrigd to Boat VM: {err}"
                ))
            })?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| ProviderError::WorkerSidecar("upload stdin unavailable".to_string()))?;
        let bytes = sidecar.bytes.clone();
        let write_timeout = self.timeouts.ssh.max(Duration::from_secs(60));
        let write_res = tokio::time::timeout(write_timeout, async {
            stdin.write_all(&bytes).await?;
            stdin.shutdown().await
        })
        .await;
        drop(stdin);

        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err(ProviderError::WorkerSidecar(format!(
                    "failed streaming offrigd binary to Boat VM: {err}"
                )));
            }
            Err(_) => {
                let _ = child.start_kill();
                return Err(ProviderError::Timeout {
                    limit: "boat_ssh_timeout",
                    timeout_secs: write_timeout.as_secs(),
                    env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
                });
            }
        }

        let output = tokio::time::timeout(write_timeout, child.wait_with_output())
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "boat_ssh_timeout",
                timeout_secs: write_timeout.as_secs(),
                env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
            })?
            .map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed waiting for Boat offrigd upload: {err}"
                ))
            })?;

        if !output.status.success() {
            let stderr = self.redact(&String::from_utf8_lossy(&output.stderr), &[]);
            return Err(ProviderError::WorkerSidecar(format!(
                "Boat offrigd upload failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }
        let remote_fp = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if remote_fp != sidecar.fingerprint {
            return Err(ProviderError::WorkerSidecar(format!(
                "uploaded Boat offrigd fingerprint mismatch: expected `{}`, got `{remote_fp}`",
                sidecar.fingerprint
            )));
        }
        Ok(())
    }

    async fn run_ssh_setup_step(
        &self,
        ssh_config: &Path,
        cmd: &str,
        budget: TimeoutBudget,
        context: &str,
    ) -> Result<(), ProviderError> {
        let ssh_bin = self.effective_ssh_bin();
        let out = tokio::time::timeout(
            budget.duration,
            Command::new(&ssh_bin)
                .arg("-F")
                .arg(ssh_config)
                .args(["-T", "-e", "none", "--", "boat-vm", cmd])
                .env("OFFRIG_SHIM", "off")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| budget.to_error())?
        .map_err(|err| {
            ProviderError::Transport(format!("failed running Boat {context} over SSH: {err}"))
        })?;

        if !out.status.success() {
            let stderr = self.redact(&String::from_utf8_lossy(&out.stderr), &[]);
            let stdout = self.redact(&String::from_utf8_lossy(&out.stdout), &[]);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(ProviderError::Transport(format!(
                "Boat {context} failed ({}): {detail}",
                out.status
            )));
        }
        Ok(())
    }
    fn validate_base_snapshot_spec(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<(BoatMachineType, String), ProviderError> {
        if spec.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "boat",
                operation: "non-x86_64 Base Snapshots (boat.dev VMs are x86_64 only)".into(),
            });
        }

        match &spec.build {
            BaseSnapshotBuild::CustomImage { .. } => {
                return Err(ProviderError::Unsupported {
                    provider: "boat",
                    operation: "custom `env.image` Base Snapshots (boat.dev provisions full KVM VMs without OCI image builds; use `env.packages`, `mise`, and `env.setup`)".into(),
                });
            }
            BaseSnapshotBuild::CustomDockerfile { .. } => {
                return Err(ProviderError::Unsupported {
                    provider: "boat",
                    operation: "custom `env.dockerfile` Base Snapshots (boat.dev provisions full KVM VMs without Dockerfile builds; use `env.packages`, `mise`, and `env.setup`)".into(),
                });
            }
            BaseSnapshotBuild::CuratedDerived {
                docker_mode: DockerMode::Host,
                ..
            } => {
                return Err(ProviderError::InvalidResource(
                    "`run.docker = \"host\"` is not supported on BoatProvider (hosted KVM VMs have no host Docker socket; use `docker = \"dind\"`)"
                        .to_string(),
                ));
            }
            BaseSnapshotBuild::CuratedDefault { .. } | BaseSnapshotBuild::CuratedDerived { .. } => {
            }
        }

        let builder_tier = select_boat_machine_type(&spec.resources, self.cfg.machine_type)?;
        let target_name = format_boat_base_snapshot_name(spec.arch, &spec.env_hash)?;
        Ok((builder_tier, target_name))
    }
}

enum BoatBootstrapAttempt {
    Ready(BoxedStream),
    NeedSetup {
        cfg_guard: TempBoatSshGuard,
        need_upload: bool,
        need_supervisor: bool,
        need_docker: bool,
    },
}

#[async_trait]
impl Provider for BoatProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        // 1-RTT probe via `GET /limits`; succeeds even when `canStart == false` so
        // read/cleanup commands (`status`, `snap ls|prune`, `sandbox ls|rm`) keep working.
        let limits = self.fetch_limits("probe").await?;
        let (caps, _) = Self::capabilities_from_limits(&limits);
        Ok(caps)
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let (_builder_tier, target_name) = self.validate_base_snapshot_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        if let Some(existing) = self.get_saved_snapshot(&target_name).await?
            && existing.status.eq_ignore_ascii_case("ready")
        {
            return Ok(Some(SnapshotRef {
                id: SnapshotId(existing.name.clone()),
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
        let (builder_tier, target_name) = self.validate_base_snapshot_spec(spec)?;

        if !spec.force_rebuild
            && let Some(existing) = self.get_saved_snapshot(&target_name).await?
        {
            match existing.status.to_ascii_lowercase().as_str() {
                "ready" => {
                    return Ok(SnapshotRef {
                        id: SnapshotId(existing.name.clone()),
                        tag: existing.name,
                        env_hash: spec.env_hash.clone(),
                        arch: spec.arch,
                    });
                }
                "saving" => {
                    let ready = self
                        .wait_saved_snapshot_ready(
                            &target_name,
                            TimeoutBudget {
                                duration: self.timeouts.build,
                                limit_name: "boat_build_timeout",
                                env_var: ENV_BOAT_BUILD_TIMEOUT_SECS,
                            },
                            true,
                        )
                        .await?;
                    return Ok(SnapshotRef {
                        id: SnapshotId(ready.name.clone()),
                        tag: ready.name,
                        env_hash: spec.env_hash.clone(),
                        arch: spec.arch,
                    });
                }
                _ => {}
            }
        }

        self.check_can_start_and_tier(Some(builder_tier), "ensure_base_snapshot")
            .await?;

        // For `CuratedDerived`, reuse an already-built `CuratedDefault` Base Snapshot
        // when present (unless `--no-cache`); otherwise run base + derived in one builder VM.
        let (from_parent, setup_script) = match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => (None, render_boat_curated_base_script()),
            BaseSnapshotBuild::CuratedDerived {
                base_env_hash,
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                let mut parent_snap: Option<String> = None;
                if !spec.no_cache
                    && let Ok(parent_name) =
                        format_boat_base_snapshot_name(spec.arch, base_env_hash)
                    && let Some(existing_parent) = self.get_saved_snapshot(&parent_name).await?
                {
                    match existing_parent.status.to_ascii_lowercase().as_str() {
                        "ready" => parent_snap = Some(existing_parent.name),
                        "saving" => {
                            if let Ok(ready_parent) = self
                                .wait_saved_snapshot_ready(
                                    &parent_name,
                                    TimeoutBudget {
                                        duration: self.timeouts.build,
                                        limit_name: "boat_build_timeout",
                                        env_var: ENV_BOAT_BUILD_TIMEOUT_SECS,
                                    },
                                    true,
                                )
                                .await
                            {
                                parent_snap = Some(ready_parent.name);
                            }
                        }
                        _ => {}
                    }
                }
                let derived = render_boat_derived_script(
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                if parent_snap.is_some() {
                    (parent_snap, derived)
                } else {
                    let mut combined = render_boat_curated_base_script();
                    combined.push('\n');
                    combined.push_str(&derived);
                    (None, combined)
                }
            }
            BaseSnapshotBuild::CustomImage { .. } | BaseSnapshotBuild::CustomDockerfile { .. } => {
                unreachable!("rejected above")
            }
        };

        // Provision ephemeral builder VM and unconditionally delete it on success or failure.
        let now_rfc3339 = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let mut labels = BTreeMap::new();
        labels.insert(LBL_MANAGED.to_string(), "true".to_string());
        labels.insert(
            LBL_KIND.to_string(),
            SandboxKind::Builder.as_label().to_string(),
        );
        labels.insert(LBL_ENV_HASH.to_string(), spec.env_hash.clone());
        labels.insert(LBL_ARCH.to_string(), spec.arch.as_str().to_string());
        labels.insert(LBL_CREATED_AT.to_string(), now_rfc3339);
        labels.insert(LBL_RESOURCES.to_string(), builder_tier.as_str().to_string());
        let builder_name = format!(
            "offrig-base-builder-{}-{}",
            &spec.env_hash[..spec.env_hash.len().min(12)],
            unique_ephemeral_tag()
        );
        labels.insert(LBL_NAME.to_string(), builder_name.clone());

        let create_payload = serde_json::to_value(CreateSandboxBody {
            machine_type: builder_tier.as_str(),
            from: from_parent,
            ttl_seconds: self.builder_ttl_seconds(),
            no_env: self.cfg.no_env,
            name: builder_name,
            labels,
        })
        .map_err(|err| {
            ProviderError::ImageBuild(format!("failed serializing builder VM: {err}"))
        })?;

        let (status, body) = self
            .send_request(
                Method::POST,
                "/sandboxes",
                Some(&create_payload),
                &[],
                RetryPolicy::IdempotencyKey,
            )
            .await?;
        if !status.is_success() {
            return Err(self.map_http_error(
                status,
                &body,
                "base_snapshot_builder_create",
                NotFoundKind::Generic,
            ));
        }
        let created_env: SandboxEnvelopeDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::ImageBuild(format!("invalid Boat builder create JSON: {err}"))
        })?;
        let builder_id = SandboxId(created_env.sandbox.id);

        let build_result: Result<SnapshotRef, ProviderError> = async {
            self.wait_sandbox_ready_and_hydrated(&builder_id).await?;
            self.run_detached_setup_command(&builder_id, &setup_script)
                .await?;
            let saved = self
                .trigger_saved_snapshot(&builder_id, &target_name, true)
                .await?;
            Ok(SnapshotRef {
                id: SnapshotId(saved.name.clone()),
                tag: saved.name,
                env_hash: spec.env_hash.clone(),
                arch: spec.arch,
            })
        }
        .await;

        // Unconditionally delete ephemeral builder VM on both success and failure.
        let _ = self.delete_sandbox(&builder_id).await;
        build_result
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let snap_name = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "BoatProvider::capture_snapshot(Deps) requires `meta.repo`".to_string(),
                    )
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "BoatProvider::capture_snapshot(Deps) requires `meta.lock_hash`"
                            .to_string(),
                    )
                })?;
                format_boat_deps_snapshot_name(meta.arch, &meta.env_hash, lock, repo)?
            }
            SnapshotKind::Saved => {
                let saved_name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "BoatProvider::capture_snapshot(Saved) requires `meta.name`".to_string(),
                    )
                })?;
                format_boat_saved_snapshot_name(
                    meta.arch,
                    &meta.env_hash,
                    meta.lock_hash.as_deref(),
                    meta.repo.as_deref(),
                    saved_name,
                )?
            }
            other => {
                return Err(ProviderError::Other(format!(
                    "BoatProvider::capture_snapshot does not support kind `{}`",
                    other.as_label()
                )));
            }
        };

        let saved = self
            .trigger_saved_snapshot(sandbox_id, &snap_name, false)
            .await?;

        // When `--force` overwrites a Saved Snapshot whose `env_hash`/`lock_hash`/`repo`
        // changed, the new Boat name has a different `<meta25>` prefix. Saved Snapshot
        // names are Rig-wide, so clean up any superseded Saved Snapshot carrying the
        // same logical user name across repos so `rollback` stays unambiguous.
        if meta.kind == SnapshotKind::Saved
            && let Some(logical_name) = meta.name.as_deref()
            && let Ok(existing) = self
                .list_snapshots(&SnapshotFilter {
                    kind: Some(SnapshotKind::Saved),
                    ..Default::default()
                })
                .await
        {
            for old in existing {
                if old.id.0 != saved.name && old.name.as_deref() == Some(logical_name) {
                    let _ = self.delete_snapshot(&old.id).await;
                }
            }
        }

        Ok(SnapshotRef {
            id: SnapshotId(saved.name.clone()),
            tag: saved.name,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        // Canonical `/saved-snapshots` endpoint is unpaginated (never pass `limit`/`cursor`).
        let (status, body) = self
            .send_request(
                Method::GET,
                "/saved-snapshots?namePrefix=offrig-",
                None,
                &[],
                RetryPolicy::Idempotent,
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
        let resp: ListSavedSnapshotsResponseDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Boat /saved-snapshots JSON: {err}"))
        })?;

        let mut out = Vec::new();
        for dto in resp.snapshots {
            if !dto.status.eq_ignore_ascii_case("ready") {
                continue;
            }
            let Some(parsed) = parse_boat_snapshot_name(&dto.name) else {
                continue;
            };
            if let Some(k) = filter.kind
                && parsed.kind != k
            {
                continue;
            }
            if let Some(a) = filter.arch
                && parsed.arch != a
            {
                continue;
            }
            if let Some(ref want_env) = filter.env_hash
                && !hash_prefix_matches(&parsed.env_hash, want_env)
            {
                continue;
            }
            if let Some(ref want_lock) = filter.lock_hash
                && !parsed
                    .lock_hash
                    .as_deref()
                    .is_some_and(|l| hash_prefix_matches(l, want_lock))
            {
                continue;
            }
            if let Some(ref want_repo) = filter.repo
                && !parsed
                    .repo
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, want_repo))
            {
                continue;
            }

            let mut labels = BTreeMap::new();
            labels.insert(LBL_MANAGED.to_string(), "true".to_string());
            labels.insert(LBL_KIND.to_string(), parsed.kind.as_label().to_string());
            if !parsed.env_hash.is_empty() {
                labels.insert(LBL_ENV_HASH.to_string(), parsed.env_hash.clone());
            }
            if let Some(ref lh) = parsed.lock_hash {
                labels.insert(LBL_LOCK_HASH.to_string(), lh.clone());
            }
            if let Some(ref r) = parsed.repo {
                labels.insert(LBL_REPO.to_string(), r.clone());
            }
            labels.insert(LBL_ARCH.to_string(), parsed.arch.as_str().to_string());

            out.push(SnapshotInfo {
                id: SnapshotId(dto.name.clone()),
                tag: dto.name,
                kind: parsed.kind,
                name: parsed.saved_name,
                env_hash: parsed.env_hash,
                parent_env_hash: None,
                repo: parsed.repo,
                lock_hash: parsed.lock_hash,
                arch: Some(parsed.arch),
                created_at: dto.created_at,
                size_bytes: dto.size_bytes,
                source_sandbox: dto.source_sandbox_id,
                labels,
            });
        }
        Ok(out)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/saved-snapshots/{encoded}");
        // NOTE: Boat `DELETE /saved-snapshots/{name}` does NOT take `X-Ascii-Confirm-Delete`.
        let (status, body) = self
            .send_request(Method::DELETE, &path, None, &[], RetryPolicy::Idempotent)
            .await?;
        if status == StatusCode::NOT_FOUND || status.is_success() {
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
            return Err(ProviderError::InvalidResource(
                "`run.docker = \"host\"` is not supported on BoatProvider (hosted KVM VMs have no host Docker socket; use `docker = \"dind\"`)"
                    .to_string(),
            ));
        }
        let tier = select_boat_machine_type(&req.resources, self.cfg.machine_type)?;
        self.check_can_start_and_tier(Some(tier), "create_sandbox")
            .await?;

        let now_rfc3339 = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let short_wt = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let base_name = match req.kind {
            SandboxKind::Sandbox => format!("offrig-{}-{short_wt}", req.repo_slug),
            SandboxKind::Isolated => {
                format!(
                    "offrig-iso-{}-{short_wt}-{}",
                    req.repo_slug,
                    unique_ephemeral_tag()
                )
            }
            SandboxKind::Builder => {
                format!(
                    "offrig-builder-{}-{short_wt}-{}",
                    req.repo_slug,
                    unique_ephemeral_tag()
                )
            }
        };
        let sandbox_name = truncate_utf8_bytes(&base_name, 120).to_string();

        let mut labels = BTreeMap::new();
        labels.insert(LBL_MANAGED.to_string(), "true".to_string());
        labels.insert(LBL_KIND.to_string(), req.kind.as_label().to_string());
        labels.insert(
            LBL_ENV_HASH.to_string(),
            truncate_utf8_bytes(&req.snapshot.env_hash, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(
            LBL_REPO.to_string(),
            truncate_utf8_bytes(&req.repo_id, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(
            LBL_LOCK_HASH.to_string(),
            truncate_utf8_bytes(&req.lock_hash, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(
            LBL_WORKTREE.to_string(),
            truncate_utf8_bytes(&req.worktree_hash, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(
            LBL_WORKTREE_PATH.to_string(),
            truncate_utf8_bytes(&req.worktree_path, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(LBL_ARCH.to_string(), req.snapshot.arch.as_str().to_string());
        labels.insert(LBL_CREATED_AT.to_string(), now_rfc3339);
        labels.insert(
            LBL_NAME.to_string(),
            truncate_utf8_bytes(&sandbox_name, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );
        labels.insert(
            LBL_DOCKER_MODE.to_string(),
            req.docker_mode.as_str().to_string(),
        );
        labels.insert(LBL_RESOURCES.to_string(), tier.as_str().to_string());
        labels.insert(
            LBL_SNAPSHOT.to_string(),
            truncate_utf8_bytes(&req.snapshot.tag, MAX_BOAT_LABEL_VALUE_BYTES).to_string(),
        );

        let effective_idle = req
            .runtime_policy
            .as_ref()
            .map(|p| p.idle_minutes)
            .or(self.cfg.idle_minutes);
        if let Some(idle) = effective_idle
            && idle > MAX_BOAT_IDLE_MINUTES
        {
            return Err(ProviderError::InvalidResource(format!(
                "`idle_minutes = {idle}` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes \
                 (30 days; adjust `[resources].idle_minutes` or `[rigs.{rig}].idle_minutes`, or set `0` to disable auto-stop)",
                rig = self.cfg.rig_name
            )));
        }
        let ttl_seconds = match effective_idle {
            Some(0) => None,
            Some(mins) => Some(mins.saturating_mul(60)),
            None => Some(DEFAULT_REMOTE_IDLE_MINUTES.saturating_mul(60)),
        };

        let payload = serde_json::to_value(CreateSandboxBody {
            machine_type: tier.as_str(),
            from: Some(req.snapshot.id.0.clone()),
            ttl_seconds,
            no_env: self.cfg.no_env,
            name: sandbox_name,
            labels,
        })
        .map_err(|err| {
            ProviderError::Other(format!("failed serializing CreateSandboxBody: {err}"))
        })?;

        let (status, body) = self
            .send_request(
                Method::POST,
                "/sandboxes",
                Some(&payload),
                &[],
                RetryPolicy::IdempotencyKey,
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
        let created_env: SandboxEnvelopeDto = serde_json::from_str(&body).map_err(|err| {
            ProviderError::Other(format!("invalid Boat create_sandbox JSON: {err}"))
        })?;
        let sandbox_id = SandboxId(created_env.sandbox.id);
        self.record_sandbox_ttl(&sandbox_id.0, ttl_seconds);
        let ready = self.wait_sandbox_ready_and_hydrated(&sandbox_id).await?;
        self.sandbox_dto_to_info(&ready).ok_or_else(|| {
            ProviderError::Other(format!(
                "newly created Boat Sandbox `{}` missing expected offrig labels",
                sandbox_id.0
            ))
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let dto = self.get_sandbox_dto(id).await?;
        let st = dto.state.to_ascii_lowercase();
        if st == "cancelled" {
            return Err(ProviderError::SandboxNotFound(id.0.clone()));
        }
        check_sandbox_not_expired(&dto)?;
        if matches!(st.as_str(), "ready" | "idle" | "running") {
            if dto.hydrated == Some(false) {
                self.wait_sandbox_ready_and_hydrated(id).await?;
            }
            return Ok(());
        }
        if matches!(
            st.as_str(),
            "init" | "provisioning" | "provisioned" | "cloning"
        ) {
            self.wait_sandbox_ready_and_hydrated(id).await?;
            return Ok(());
        }
        if st == "archiving" {
            let archived = self.wait_sandbox_archived(id).await?;
            check_sandbox_not_expired(&archived)?;
        }
        self.check_can_start_and_tier(None, "start_sandbox").await?;
        self.resume_sandbox_with_retry(id, None).await?;
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let dto = self.get_sandbox_dto(id).await?;
        let st = dto.state.to_ascii_lowercase();
        if st == "archived" {
            return Ok(());
        }
        if st == "cancelled" {
            return Err(ProviderError::SandboxNotFound(id.0.clone()));
        }
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}/stop");
        // Never send `force: true` automatically (`ADR-0016`).
        let empty = serde_json::json!({});
        let (status, body) = self
            .send_request(
                Method::POST,
                &path,
                Some(&empty),
                &[],
                RetryPolicy::Idempotent,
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
        self.wait_sandbox_archived(id).await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}");
        let headers = [(HDR_CONFIRM_DELETE, id.0.as_str())];
        let (status, body) = self
            .send_request(
                Method::DELETE,
                &path,
                None,
                &headers,
                RetryPolicy::Idempotent,
            )
            .await?;
        if status == StatusCode::NOT_FOUND || status.is_success() {
            self.forget_sandbox_ttl(&id.0);
            return Ok(());
        }
        Err(self.map_http_error(
            status,
            &body,
            "delete_sandbox",
            NotFoundKind::Sandbox(&id.0),
        ))
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        let target_tier = select_boat_machine_type(resources, self.cfg.machine_type)?;
        self.check_can_start_and_tier(Some(target_tier), "resize_sandbox")
            .await?;

        let dto = self.get_sandbox_dto(id).await?;
        let st = dto.state.to_ascii_lowercase();
        if st == "cancelled" {
            return Err(ProviderError::SandboxNotFound(id.0.clone()));
        }
        check_sandbox_not_expired(&dto)?;
        if matches!(
            st.as_str(),
            "ready" | "idle" | "running" | "init" | "provisioning" | "provisioned" | "cloning"
        ) {
            self.stop_sandbox(id).await?;
        } else if st == "archiving" {
            self.wait_sandbox_archived(id).await?;
        }

        let resized = self
            .resume_sandbox_with_retry(id, Some(target_tier))
            .await?;
        self.sandbox_dto_to_info(&resized).ok_or_else(|| {
            ProviderError::Other(format!(
                "resized Boat Sandbox `{}` missing expected offrig labels",
                id.0
            ))
        })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let mut cursor: Option<String> = None;
        let mut seen_ids = HashSet::new();
        let mut out = Vec::new();
        let max_pages = self.timeouts.max_pages;

        for _page in 0..max_pages {
            let mut path = format!(
                "/sandboxes?label={}%3Dtrue&limit=200",
                pct_encode_segment(LBL_MANAGED)
            );
            if let Some(ref c) = cursor {
                path.push_str("&cursor=");
                path.push_str(&pct_encode_segment(c));
            }
            let (status, body) = self
                .send_request(Method::GET, &path, None, &[], RetryPolicy::Idempotent)
                .await?;
            if !status.is_success() {
                return Err(self.map_http_error(
                    status,
                    &body,
                    "list_sandboxes",
                    NotFoundKind::Generic,
                ));
            }
            let resp: ListSandboxesResponseDto = serde_json::from_str(&body).map_err(|err| {
                ProviderError::Other(format!("invalid Boat /sandboxes JSON: {err}"))
            })?;

            for dto in &resp.sandboxes {
                if !seen_ids.insert(dto.id.clone()) {
                    continue;
                }
                let Some(info) = self.sandbox_dto_to_info(dto) else {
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
                self.record_observed_sandbox_ttl(&dto.id, dto.ttl_seconds);
                out.push(info);
            }

            let next = resp
                .page_info
                .and_then(|pi| pi.has_more.then_some(pi.next_cursor).flatten())
                .filter(|c| !c.is_empty());
            match next {
                Some(c) => cursor = Some(c),
                None => return Ok(out),
            }
        }

        Err(ProviderError::Other(format!(
            "boat_pagination_limit exceeded after {max_pages} pages while listing Sandboxes \
             (raise via {ENV_BOAT_MAX_PAGES} or remove unused Sandboxes with `offrig sandbox rm`)"
        )))
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let dto = self.get_sandbox_dto(id).await?;
        let st = dto.state.to_ascii_lowercase();
        if !matches!(st.as_str(), "ready" | "idle" | "running") {
            return Err(ProviderError::Transport(format!(
                "Boat Sandbox `{}` is in state `{}` (must be ready/running before opening Worker stream)",
                id.0, dto.state
            )));
        }
        if dto.hydrated == Some(false) {
            self.wait_sandbox_ready_and_hydrated(id).await?;
        }
        let info = self.sandbox_dto_to_info(&dto).ok_or_else(|| {
            ProviderError::SandboxNotFound(format!("{} (not managed by offrig)", id.0))
        })?;
        let arch = info.arch.unwrap_or(TargetArch::X86_64);
        let sidecar = match &self.cfg.worker_bin {
            Some(path) => crate::provider::sidecar::load_and_verify_linux_elf(path, arch)?,
            None => WorkerSidecarLocator.locate(arch)?,
        };

        let keygen_bin = self.effective_ssh_keygen_bin();
        let (priv_key_path, pub_key_line) =
            ensure_managed_boat_ssh_keypair(&keygen_bin, self.cfg.cache_dir.as_deref()).await?;

        let ssh_resp = self.authorize_ssh_key(id, &pub_key_line).await?;
        let (host, port) = resolve_boat_ssh_endpoint(&ssh_resp)?;
        let ssh_user = ssh_resp
            .ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ProviderError::Transport("Boat /sshkey response missing `sshUser`".to_string())
            })?;
        let host_key = ssh_resp
            .host_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ProviderError::Transport("Boat /sshkey response missing `hostKey`".to_string())
            })?;

        let cfg_guard = TempBoatSshGuard::create(
            &host,
            port,
            ssh_user,
            host_key,
            &priv_key_path,
            self.timeouts.ssh.as_secs(),
        )?;

        let enable_dind = info.docker_mode == DockerMode::Dind;
        let bootstrap_cmd = build_boat_bootstrap_cmd(&sidecar.fingerprint, enable_dind);

        match self
            .spawn_ssh_worker_bootstrap(cfg_guard, &bootstrap_cmd)
            .await?
        {
            BoatBootstrapAttempt::Ready(stream) => Ok(stream),
            BoatBootstrapAttempt::NeedSetup {
                cfg_guard,
                need_upload,
                need_supervisor,
                need_docker,
            } => {
                if need_upload {
                    self.upload_worker_over_ssh(&cfg_guard.config_path, &sidecar)
                        .await?;
                }
                if need_supervisor || (enable_dind && need_docker) {
                    let wait_for_docker = enable_dind && need_docker;
                    let ssh_timeout_secs = self.timeouts.ssh.as_secs();
                    let dind_timeout_secs = self.timeouts.dind.as_secs();
                    let sup_docker_cmd = build_boat_ensure_supervisor_and_docker_cmd(
                        wait_for_docker,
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
                            limit_name: "boat_dind_timeout",
                            env_var: ENV_BOAT_DIND_TIMEOUT_SECS,
                        }
                    } else {
                        TimeoutBudget {
                            duration: self.timeouts.ssh.max(Duration::from_secs(30)),
                            limit_name: "boat_ssh_timeout",
                            env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
                        }
                    };
                    self.run_ssh_setup_step(
                        &cfg_guard.config_path,
                        &sup_docker_cmd,
                        budget,
                        if wait_for_docker {
                            "supervisor + VM-native Docker startup"
                        } else {
                            "supervisor bootstrap"
                        },
                    )
                    .await
                    .map_err(|err| {
                        map_boat_readiness_error(
                            err,
                            wait_for_docker,
                            ssh_timeout_secs,
                            dind_timeout_secs,
                        )
                    })?;
                }
                let exec_cmd = build_boat_exec_worker_cmd();
                match self
                    .spawn_ssh_worker_bootstrap(cfg_guard, &exec_cmd)
                    .await?
                {
                    BoatBootstrapAttempt::Ready(stream) => Ok(stream),
                    BoatBootstrapAttempt::NeedSetup { .. } => Err(ProviderError::Transport(
                        "Boat Worker bootstrap unexpectedly requested setup twice".to_string(),
                    )),
                }
            }
        }
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        if spec.cpu.is_none() && spec.memory_mib.is_none() && spec.disk_mib.is_none() {
            return ResourceSpec::default();
        }
        match select_boat_machine_type(spec, self.cfg.machine_type) {
            Ok(tier) => tier.to_resource_spec(),
            Err(_) => spec.clone(),
        }
    }

    fn lease_refresh_interval(&self) -> Option<Duration> {
        if let Some(ov) = self.cfg.lease_refresh_override {
            return Some(ov);
        }
        let configured = self.ttl_seconds();
        let observed = self.min_active_ttl_secs.load(Ordering::Relaxed);
        let effective_ttl = match (configured, observed != u64::MAX) {
            (Some(c), true) => Some(c.min(observed)),
            (Some(c), false) => Some(c),
            (None, true) => Some(observed),
            (None, false) => None,
        };
        effective_ttl.map(|ttl| Duration::from_secs((ttl / 3).clamp(30, 300)))
    }

    async fn refresh_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let Some(ttl) = self.effective_ttl_for_sandbox(&id.0) else {
            return Ok(());
        };
        let encoded = pct_encode_segment(&id.0);
        let path = format!("/sandboxes/{encoded}");
        let payload = serde_json::to_value(PatchLeaseBody { ttl_seconds: ttl }).map_err(|err| {
            ProviderError::Other(format!("failed serializing lease patch: {err}"))
        })?;
        let (status, body) = self
            .send_request(
                Method::PATCH,
                &path,
                Some(&payload),
                &[],
                RetryPolicy::Idempotent,
            )
            .await?;
        if status.is_success() {
            return Ok(());
        }
        Err(self.map_http_error(status, &body, "refresh_lease", NotFoundKind::Sandbox(&id.0)))
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let limits = self.fetch_limits("probe").await?;
        let (_, available_tiers) = Self::capabilities_from_limits(&limits);
        let me = self.fetch_me().await.ok();
        let zero_data_retention = me.and_then(|m| m.user).and_then(|u| u.zero_data_retention);

        let start_blocked = if !limits.can_start {
            let reason = limits
                .start_blocked_reason
                .as_deref()
                .or(limits.blocked_reason.as_deref())
                .or(limits.billing_status.as_deref())
                .unwrap_or("sandbox starts blocked by account limits/billing");
            Some((
                format!("`canStart = false` ({reason})"),
                Some(
                    "Check your boat.dev billing/subscription status or organization wallet (`--org` / `BOAT_ORG`)."
                        .to_string(),
                ),
            ))
        } else {
            None
        };

        let compatibility_note = if zero_data_retention == Some(true) {
            Some((
                true,
                "boat.dev account has `zeroDataRetention = true` (stopped Sandboxes cannot be resumed; only active Runs and Saved Snapshots persist)".to_string(),
                Some(
                    "Use `--isolated` or disable zero data retention in boat.dev account settings if you want resumable persistent Worktree Sandboxes."
                        .to_string(),
                ),
            ))
        } else {
            let tiers = if available_tiers.is_empty() {
                "none".to_string()
            } else {
                available_tiers
                    .iter()
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            Some((
                false,
                format!(
                    "boat KVM VM runtime (live_snapshot=yes, resize=yes via stop+resume, available_tiers=[{tiers}])"
                ),
                None,
            ))
        };

        Ok(ProviderDiagnostics {
            start_blocked,
            compatibility_note,
            gateway_image_digest: None,
        })
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_boat_saved_user_name(name)
    }
}

// ---------------------------------------------------------------------------
// VM Base Snapshot shell script builders (Layer 0)
// ---------------------------------------------------------------------------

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

/// Render the curated Ubuntu 24.04 VM setup script run via detached `POST /commands`
/// (`stdin`, up to 5 MiB) for Layer-0 `CuratedDefault` **Base Snapshots**.
pub fn render_boat_curated_base_script() -> String {
    let mise_version = parse_curated_dockerfile_arg("MISE_VERSION", "v2026.11.15");
    let mise_sha_x64 = parse_curated_dockerfile_arg(
        "MISE_SHA256_X64",
        "9501e2f4379c876c11040f56d7d0d954230ae950795e6454d943b3748b063276",
    );
    let mise_sha_arm64 = parse_curated_dockerfile_arg(
        "MISE_SHA256_ARM64",
        "756df5651b8211eeb2038d15b5d1d320ac970e4bbb7f5e116cc27e55d6ed5440",
    );

    format!(
        r#"set -eu
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO="sudo -n"
TARGET_UID="$(id -u)"
TARGET_GID="$(id -g)"
TARGET_HOME="${{HOME:-/root}}"

export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update
$SUDO apt-get install -y --no-install-recommends \
    build-essential pkg-config libssl-dev zlib1g-dev libffi-dev \
    curl git ripgrep fd-find jq ca-certificates locales \
    procps iproute2 openssh-client sudo xz-utils
$SUDO locale-gen en_US.UTF-8 || true
$SUDO rm -rf /var/lib/apt/lists/*

dpkg_arch="$(dpkg --print-architecture)"
case "${{dpkg_arch}}" in
    amd64) mise_arch="x64"; expected_sha="{mise_sha_x64}" ;;
    arm64) mise_arch="arm64"; expected_sha="{mise_sha_arm64}" ;;
    *) echo "unsupported architecture: ${{dpkg_arch}}" >&2; exit 1 ;;
esac
tarball="mise-{mise_version}-linux-${{mise_arch}}.tar.xz"
curl -fsSL "https://github.com/jdx/mise/releases/download/{mise_version}/${{tarball}}" -o "/tmp/${{tarball}}"
echo "${{expected_sha}}  /tmp/${{tarball}}" | sha256sum -c -
tar -xJf "/tmp/${{tarball}}" -C /tmp
$SUDO install -m 0755 /tmp/mise/bin/mise /usr/local/bin/mise
rm -rf "/tmp/${{tarball}}" /tmp/mise

$SUDO install -d -m 0755 -o 0 -g 0 /usr/local/lib/offrig
$SUDO install -d -m 0755 -o "$TARGET_UID" -g "$TARGET_GID" \
    /workspace \
    /var/lib/offrig \
    /var/cache/offrig \
    /var/cache/offrig/pnpm-store \
    /var/cache/offrig/pnpm-home \
    /var/cache/offrig/cargo \
    /var/cache/offrig/uv \
    /var/cache/offrig/turbo \
    /var/cache/offrig/mise \
    /var/cache/offrig/mise-cache \
    "$TARGET_HOME/.config" \
    "$TARGET_HOME/.config/pnpm"
printf 'storeDir: /var/cache/offrig/pnpm-store\nconfirmModulesPurge: false\n' > "$TARGET_HOME/.config/pnpm/config.yaml"

cat <<'EOF' | $SUDO tee {WORKER_ENV_SCRIPT_PATH} >/dev/null
export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export OFFRIG_IN_SANDBOX=1
export PNPM_HOME=/var/cache/offrig/pnpm-home
export CARGO_HOME=/var/cache/offrig/cargo
export UV_CACHE_DIR=/var/cache/offrig/uv
export TURBO_CACHE_DIR=/var/cache/offrig/turbo
export MISE_DATA_DIR=/var/cache/offrig/mise
export MISE_CACHE_DIR=/var/cache/offrig/mise-cache
export MISE_TRUSTED_CONFIG_PATHS=/workspace
export PATH="/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:$PATH"
EOF
$SUDO chmod 0644 {WORKER_ENV_SCRIPT_PATH}
$SUDO cp {WORKER_ENV_SCRIPT_PATH} /etc/profile.d/offrig.sh
$SUDO chmod 0644 /etc/profile.d/offrig.sh
"#
    )
}

/// Render the derived VM setup script (`docker_mode`, `packages`, `mise`, `setup`) for
/// Layer-0 `CuratedDerived` **Base Snapshots**.
pub fn render_boat_derived_script(
    docker_mode: DockerMode,
    packages: &[String],
    mise_files: &[(String, Vec<u8>)],
    setup: Option<&str>,
) -> String {
    let mut out = String::from(
        "set -eu\n\
         SUDO=\"\"\n\
         [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"\n\
         [ -r /usr/local/lib/offrig/env.sh ] && . /usr/local/lib/offrig/env.sh\n",
    );

    if docker_mode == DockerMode::Dind {
        out.push_str(&format!(
            "if ! (command -v docker >/dev/null 2>&1 && command -v dockerd >/dev/null 2>&1); then\n\
               . /etc/os-release\n\
               $SUDO install -m 0755 -d /etc/apt/keyrings\n\
               $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update\n\
               $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg\n\
               $SUDO curl -fsSL \"https://download.docker.com/linux/${{ID}}/gpg\" -o /etc/apt/keyrings/docker.asc\n\
               $SUDO chmod a+r /etc/apt/keyrings/docker.asc\n\
               gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep -q '^fpr:.*:{DOCKER_APT_GPG_FINGERPRINT}:$'\n\
               arch=\"$(dpkg --print-architecture)\"\n\
               printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\\n' \"$arch\" \"$ID\" \"${{VERSION_CODENAME}}\" | $SUDO tee /etc/apt/sources.list.d/docker.list >/dev/null\n\
               $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update\n\
               $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin iptables fuse-overlayfs\n\
               $SUDO rm -rf /var/lib/apt/lists/*\n\
             fi\n"
        ));
    }

    if !packages.is_empty() {
        let quoted_pkgs = packages
            .iter()
            .map(|p| shell_single_quote(p))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!(
            "$SUDO env DEBIAN_FRONTEND=noninteractive apt-get update\n\
             $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {quoted_pkgs}\n\
             $SUDO rm -rf /var/lib/apt/lists/*\n"
        ));
    }

    if !mise_files.is_empty() {
        out.push_str("mkdir -p /tmp/offrig-mise-stage\n");
        for (rel, bytes) in mise_files {
            let b64 = base64_encode(bytes);
            let target = format!("/tmp/offrig-mise-stage/{rel}");
            let target_q = shell_single_quote(&target);
            out.push_str(&format!(
                "mkdir -p \"$(dirname {target_q})\"\n\
                 printf '%s' {b64_q} | base64 -d > {target_q}\n",
                b64_q = shell_single_quote(&b64)
            ));
        }
        out.push_str(
            "cd /tmp/offrig-mise-stage\n\
             mise trust --all\n\
             mise install --yes\n\
             cd /workspace\n\
             rm -rf /tmp/offrig-mise-stage\n",
        );
    }

    if let Some(script) = setup.filter(|s| !s.trim().is_empty()) {
        let b64 = base64_encode(script.as_bytes());
        out.push_str(&format!(
            "printf '%s' {b64_q} | base64 -d > /tmp/offrig-setup.sh\n\
             chmod 0755 /tmp/offrig-setup.sh\n\
             cd /workspace\n\
             /bin/sh -e /tmp/offrig-setup.sh\n\
             rm -f /tmp/offrig-setup.sh\n",
            b64_q = shell_single_quote(&b64)
        ));
    }

    out
}

// ---------------------------------------------------------------------------
// Managed ed25519 keypair, per-stream `known_hosts`, & SSH bootstrap helpers
// ---------------------------------------------------------------------------

fn ensure_boat_cache_dir(cache_dir_override: Option<&Path>) -> Result<PathBuf, ProviderError> {
    let uid = rustix::process::getuid().as_raw();
    let base = if let Some(explicit) = cache_dir_override {
        explicit.to_path_buf()
    } else if let Ok(explicit) = std::env::var(ENV_CACHE_DIR)
        && !explicit.trim().is_empty()
    {
        PathBuf::from(explicit)
    } else if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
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
            "failed creating cache dir `{}` for Boat SSH keypair: {err}",
            base.display()
        ))
    })?;
    let meta = fs::symlink_metadata(&base).map_err(|err| {
        ProviderError::Transport(format!("failed stat on `{}`: {err}", base.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
        return Err(ProviderError::Transport(format!(
            "refusing unsafe Boat cache directory `{}`",
            base.display()
        )));
    }
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).map_err(|err| {
        ProviderError::Transport(format!("failed chmod 0700 on `{}`: {err}", base.display()))
    })?;
    Ok(base)
}

/// Lazily generate or load `offrig`'s isolated `0600` ed25519 keypair at
/// `<cache_dir>/boat_id_ed25519` under an exclusive `flock` (`ADR-0016`).
async fn ensure_managed_boat_ssh_keypair(
    keygen_bin: &str,
    cache_dir_override: Option<&Path>,
) -> Result<(PathBuf, String), ProviderError> {
    let keygen = keygen_bin.to_string();
    let cache_dir = cache_dir_override.map(Path::to_path_buf);
    tokio::task::spawn_blocking(move || {
        ensure_managed_boat_ssh_keypair_blocking(&keygen, cache_dir.as_deref())
    })
    .await
    .map_err(|err| ProviderError::Transport(format!("SSH keygen task failed: {err}")))?
}

fn ensure_managed_boat_ssh_keypair_blocking(
    keygen_bin: &str,
    cache_dir_override: Option<&Path>,
) -> Result<(PathBuf, String), ProviderError> {
    let dir = ensure_boat_cache_dir(cache_dir_override)?;
    let uid = rustix::process::getuid().as_raw();
    let lock_path = dir.join("boat_id_ed25519.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|err| {
            ProviderError::Transport(format!(
                "failed opening Boat SSH key lock `{}`: {err}",
                lock_path.display()
            ))
        })?;
    flock(&lock_file, FlockOperation::LockExclusive).map_err(|err| {
        ProviderError::Transport(format!("failed locking `{}`: {err}", lock_path.display()))
    })?;
    let lock_guard = crate::flock::FlockGuard::from_locked_file(lock_file);

    let priv_path = dir.join("boat_id_ed25519");
    let pub_path = dir.join("boat_id_ed25519.pub");

    let mut need_gen = true;
    if let (Ok(pm), Ok(pubm)) = (
        fs::symlink_metadata(&priv_path),
        fs::symlink_metadata(&pub_path),
    ) && !pm.file_type().is_symlink()
        && pm.is_file()
        && pm.uid() == uid
        && !pubm.file_type().is_symlink()
        && pubm.is_file()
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
            .args(["-t", "ed25519", "-N", "", "-C", "offrig-boat", "-f"])
            .arg(&priv_path)
            .arg("-q")
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed executing `{keygen_bin}` to generate Boat ed25519 keypair: {err}"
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
                "failed reading Boat public key `{}`: {err}",
                pub_path.display()
            ))
        })?
        .trim()
        .to_string();
    if pub_key.is_empty() {
        return Err(ProviderError::Transport(format!(
            "Boat public key `{}` is empty",
            pub_path.display()
        )));
    }
    drop(lock_guard);
    Ok((priv_path, pub_key))
}

/// Resolve `(host, port)` from `POST /sandboxes/{id}/sshkey`, prioritizing
/// `sshEndpoint` (`host:port`) over `machineIp` (port 22) (`ADR-0016`).
///
/// Fails closed when a present non-empty `sshEndpoint` is malformed instead of
/// silently falling back to `machineIp`.
fn resolve_boat_ssh_endpoint(resp: &SshKeyResponseDto) -> Result<(String, u16), ProviderError> {
    if let Some(ep) = resp.ssh_endpoint.as_deref().filter(|s| !s.is_empty()) {
        let (host, port) = parse_host_port(ep).ok_or_else(|| {
            ProviderError::Transport(
                "Boat /sshkey response contained malformed `sshEndpoint`".to_string(),
            )
        })?;
        validate_ssh_hostname("host", &host)?;
        return Ok((host, port));
    }
    if let Some(ip) = resp.machine_ip.as_deref().filter(|s| !s.is_empty()) {
        let (host, port) = parse_host_port(ip).ok_or_else(|| {
            ProviderError::Transport(
                "Boat /sshkey response contained malformed `machineIp`".to_string(),
            )
        })?;
        validate_ssh_hostname("host", &host)?;
        return Ok((host, port));
    }
    Err(ProviderError::Transport(
        "Boat /sshkey response provided neither a valid `sshEndpoint` nor `machineIp`".to_string(),
    ))
}

fn parse_host_port(raw: &str) -> Option<(String, u16)> {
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
    let authority = if let Some(stripped) = trimmed.strip_prefix("ssh://") {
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
    // Distinguish IPv4/hostname:port from bare IPv6 (which has multiple colons).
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

struct TempBoatSshGuard {
    dir_path: PathBuf,
    config_path: PathBuf,
    known_hosts_path: PathBuf,
}

impl TempBoatSshGuard {
    fn create(
        host: &str,
        port: u16,
        ssh_user: &str,
        host_key: &str,
        identity_file: &Path,
        connect_timeout_secs: u64,
    ) -> Result<Self, ProviderError> {
        validate_ssh_hostname("host", host)?;
        validate_ssh_user("user", ssh_user)?;
        validate_ssh_known_hosts_key("hostKey", host_key)?;
        let identity_file_str = validate_ssh_config_path("identity file path", identity_file)?;
        if port == 0 {
            return Err(ProviderError::Transport(
                "invalid Boat SSH port: port must be in 1..=65535".to_string(),
            ));
        }

        let parent = ensure_ssh_socket_dir()?;
        let uid = rustix::process::getuid().as_raw();
        let nonce = UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir_path = parent.join(format!("boat-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir_path).map_err(|err| {
            ProviderError::Transport(format!(
                "failed creating private Boat SSH dir `{}`: {err}",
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
                "refusing unsafe Boat SSH directory `{}`",
                dir_path.display()
            )));
        }

        let known_hosts_path = dir_path.join("known_hosts");
        let known_hosts_str = match validate_ssh_config_path("known_hosts path", &known_hosts_path)
        {
            Ok(s) => s,
            Err(err) => {
                let _ = fs::remove_dir_all(&dir_path);
                return Err(err);
            }
        };
        let kh_entry = if port == 22 {
            format!("{host} {host_key}\n")
        } else {
            format!("[{host}]:{port} {host_key}\n")
        };
        write_private_file(&known_hosts_path, kh_entry.as_bytes()).inspect_err(|_| {
            let _ = fs::remove_dir_all(&dir_path);
        })?;

        let config_path = dir_path.join("ssh_config");
        let cfg_body = format!(
            "Host boat-vm\n\
             \x20\x20HostName {host}\n\
             \x20\x20Port {port}\n\
             \x20\x20User {ssh_user}\n\
             \x20\x20IdentityFile \"{identity_file_str}\"\n\
             \x20\x20IdentitiesOnly yes\n\
             \x20\x20IdentityAgent none\n\
             \x20\x20BatchMode yes\n\
             \x20\x20ClearAllForwardings yes\n\
             \x20\x20ControlMaster no\n\
             \x20\x20ControlPath none\n\
             \x20\x20StrictHostKeyChecking yes\n\
             \x20\x20UserKnownHostsFile \"{known_hosts_str}\"\n\
             \x20\x20GlobalKnownHostsFile /dev/null\n\
             \x20\x20ConnectTimeout {connect_timeout_secs}\n\
             \x20\x20ServerAliveInterval 15\n\
             \x20\x20ServerAliveCountMax 3\n"
        );
        write_private_file(&config_path, cfg_body.as_bytes()).inspect_err(|_| {
            let _ = fs::remove_dir_all(&dir_path);
        })?;

        Ok(Self {
            dir_path,
            config_path,
            known_hosts_path,
        })
    }
}

impl Drop for TempBoatSshGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config_path);
        let _ = fs::remove_file(&self.known_hosts_path);
        let _ = fs::remove_dir_all(&self.dir_path);
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), ProviderError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| {
            ProviderError::Transport(format!(
                "failed creating private Boat SSH file `{}`: {err}",
                path.display()
            ))
        })?;
    io::Write::write_all(&mut file, bytes).map_err(|err| {
        ProviderError::Transport(format!(
            "failed writing private Boat SSH file `{}`: {err}",
            path.display()
        ))
    })
}

fn resolve_worker_bin_snippet() -> String {
    format!(
        "WORKER_BIN={WORKER_REMOTE_PATH}; \
         if [ ! -x \"$WORKER_BIN\" ] && [ -x \"$HOME/.local/lib/offrig/offrigd\" ]; then \
           WORKER_BIN=\"$HOME/.local/lib/offrig/offrigd\"; \
         fi"
    )
}

fn build_boat_upload_worker_cmd(nonce: u64) -> String {
    let body = format!(
        "if [ \"$(id -u)\" -eq 0 ] || sudo -n true 2>/dev/null; then \
           SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
           TMP=\"/usr/local/lib/offrig/.offrigd.tmp.{nonce}.$$\"; \
           $SUDO mkdir -p /usr/local/lib/offrig; \
           if ! $SUDO sh -eu -c \"cat > \\\"$TMP\\\" && chown 0:0 \\\"$TMP\\\" && chmod 0755 \\\"$TMP\\\" && mv -f \\\"$TMP\\\" {WORKER_REMOTE_PATH}\"; then \
             $SUDO rm -f \"$TMP\" 2>/dev/null || true; exit 1; \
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

/// Ensure `offrigd supervisor --background` is running AND, when `ensure_docker` is true,
/// prefer Boat's VM-native Docker daemon (`systemctl`/`service`), falling back to
/// `offrigd supervisor --background --dind` ONLY when neither service manager owns Docker
/// (without launching a competing non-`--dind` supervisor first; `ADR-0016`).
fn build_boat_ensure_supervisor_and_docker_cmd(
    ensure_docker: bool,
    ssh_timeout_secs: u64,
    dind_timeout_secs: u64,
) -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let inner = if ensure_docker {
        format!(
            "mkdir -p /run/offrig /var/log; \
             start_sup_only() {{ \
               if \"$2\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} >/dev/null 2>&1; then \
                 return 0; \
               fi; \
               nohup \"$2\" supervisor --background --socket-user \"$1\" </dev/null >/var/log/offrig-supervisor.log 2>&1 9>&- & \
               \"$2\" wait-ready --socket {SUPERVISOR_REMOTE_SOCKET} --timeout-secs {ssh_timeout_secs}; \
             }}; \
             start_sup_dind() {{ \
               if \"$2\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} --require-dind >/dev/null 2>&1; then \
                 return 0; \
               fi; \
               rm -f /run/offrig/dind.ready /run/offrig/dind.failed; \
               nohup \"$2\" supervisor --background --dind --socket-user \"$1\" </dev/null >/var/log/offrig-supervisor.log 2>&1 9>&- & \
               \"$2\" wait-ready --socket {SUPERVISOR_REMOTE_SOCKET} --require-dind --timeout-secs {dind_timeout_secs}; \
             }}; \
             run_boot() {{ \
               MANAGED=0; \
               if docker info >/dev/null 2>&1; then \
                 MANAGED=1; \
               elif command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files docker.service 2>/dev/null | grep -q docker.service; then \
                 MANAGED=1; \
                 systemctl start docker || true; \
               elif command -v service >/dev/null 2>&1 && [ -x /etc/init.d/docker ]; then \
                 MANAGED=1; \
                 service docker start || true; \
               fi; \
               if [ \"$MANAGED\" = 1 ]; then \
                 i=0; max=$(( {dind_timeout_secs} * 2 )); \
                 ready=0; \
                 while [ $i -lt $max ]; do \
                   if [ -S /var/run/docker.sock ]; then \
                     chmod 0666 /var/run/docker.sock 2>/dev/null || true; \
                   fi; \
                   if docker info >/dev/null 2>&1; then ready=1; break; fi; \
                   i=$((i+1)); sleep 0.5; \
                 done; \
                 if [ \"$ready\" != 1 ]; then \
                   echo 'docker_ready_timeout: Boat VM-native Docker daemon did not become ready within {dind_timeout_secs}s (boat_dind_timeout; configure via OFFRIG_BOAT_DIND_TIMEOUT_SECS)' >&2; return 1; \
                 fi; \
                 start_sup_only \"$1\" \"$2\"; \
               else \
                 start_sup_dind \"$1\" \"$2\"; \
               fi; \
             }}; \
             if command -v flock >/dev/null 2>&1; then \
               exec 9>/run/offrig/supervisor-start.lock; flock -x 9; run_boot \"$1\" \"$2\"; \
             else \
               i=0; while ! mkdir /run/offrig/supervisor-start.lockdir 2>/dev/null; do \
                 i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.1; \
               done; \
               trap 'rmdir /run/offrig/supervisor-start.lockdir 2>/dev/null || true' EXIT INT TERM; \
               run_boot \"$1\" \"$2\"; \
             fi"
        )
    } else {
        format!(
            "mkdir -p /run/offrig /var/log; \
             start_sup_only() {{ \
               if \"$2\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} >/dev/null 2>&1; then \
                 return 0; \
               fi; \
               nohup \"$2\" supervisor --background --socket-user \"$1\" </dev/null >/var/log/offrig-supervisor.log 2>&1 9>&- & \
               \"$2\" wait-ready --socket {SUPERVISOR_REMOTE_SOCKET} --timeout-secs {ssh_timeout_secs}; \
             }}; \
             if command -v flock >/dev/null 2>&1; then \
               exec 9>/run/offrig/supervisor-start.lock; flock -x 9; start_sup_only \"$1\" \"$2\"; \
             else \
               i=0; while ! mkdir /run/offrig/supervisor-start.lockdir 2>/dev/null; do \
                 i=$((i+1)); [ $i -gt 200 ] && break; sleep 0.1; \
               done; \
               trap 'rmdir /run/offrig/supervisor-start.lockdir 2>/dev/null || true' EXIT INT TERM; \
               start_sup_only \"$1\" \"$2\"; \
             fi"
        )
    };
    let inner_q = shell_single_quote(&inner);
    let outer = format!(
        "{worker_snippet}; \
         SUDO=\"\"; [ \"$(id -u)\" -eq 0 ] || SUDO=\"sudo -n\"; \
         SOCKET_USER=\"$(id -u):$(id -g)\"; \
         $SUDO sh -eu -c {inner_q} _ \"$SOCKET_USER\" \"$WORKER_BIN\""
    );
    format!("sh -eu -c {}", shell_single_quote(&outer))
}

fn build_boat_exec_worker_cmd() -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let body = format!(
        "{worker_snippet}; \
         [ -r {WORKER_ENV_SCRIPT_PATH} ] && . {WORKER_ENV_SCRIPT_PATH}; \
         printf '{STREAM_GO_SENTINEL}\\n'; \
         exec \"$WORKER_BIN\" worker"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

fn build_boat_bootstrap_cmd(expected_fingerprint: &str, require_docker: bool) -> String {
    let worker_snippet = resolve_worker_bin_snippet();
    let docker_check = if require_docker {
        "if docker info >/dev/null 2>&1; then need_docker=0; else need_docker=1; fi;"
    } else {
        "need_docker=0;"
    };
    let body = format!(
        "{worker_snippet}; \
         if [ -x \"$WORKER_BIN\" ] && [ \"$(\"$WORKER_BIN\" --fingerprint 2>/dev/null || true)\" = \"{expected_fingerprint}\" ]; then \
           need_upload=0; \
         else \
           need_upload=1; \
         fi; \
         if [ \"$need_upload\" = 0 ] && \"$WORKER_BIN\" probe-supervisor --socket {SUPERVISOR_REMOTE_SOCKET} >/dev/null 2>&1; then \
           need_sup=0; \
         else \
           need_sup=1; \
         fi; \
         {docker_check} \
         if [ \"$need_upload\" = 0 ] && [ \"$need_sup\" = 0 ] && [ \"$need_docker\" = 0 ]; then \
           [ -r {WORKER_ENV_SCRIPT_PATH} ] && . {WORKER_ENV_SCRIPT_PATH}; \
           printf '{STREAM_GO_SENTINEL}\\n'; \
           exec \"$WORKER_BIN\" worker; \
         else \
           printf '{NEED_SETUP_PREFIX}%s:%s:%s\\n' \"$need_upload\" \"$need_sup\" \"$need_docker\"; \
         fi"
    );
    format!("sh -eu -c {}", shell_single_quote(&body))
}

struct BoatSshStream {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    leftover: Vec<u8>,
    leftover_pos: usize,
    _cfg_guard: TempBoatSshGuard,
    _stderr_task: tokio::task::JoinHandle<()>,
}

impl Drop for BoatSshStream {
    fn drop(&mut self) {
        self._stderr_task.abort();
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for BoatSshStream {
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

impl AsyncWrite for BoatSshStream {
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
// Pure helpers (redaction, UUID v4, polling, error parsing, UTF-8 truncation)
// ---------------------------------------------------------------------------

fn check_sandbox_not_expired(dto: &SandboxDto) -> Result<(), ProviderError> {
    if dto.data_expired_at.is_some() {
        return Err(ProviderError::Other(format!(
            "Boat Sandbox `{}` disk data expired after 14 days of archival (`dataExpiredAt` is set). \
             Recreate it with `offrig sandbox reset` or pass `--recreate`.",
            dto.id
        )));
    }
    Ok(())
}

fn map_boat_sandbox_state(state_lower: &str, data_expired: bool) -> SandboxState {
    if data_expired && matches!(state_lower, "archived" | "archiving") {
        return SandboxState::Other("expired".to_string());
    }
    match state_lower {
        "ready" | "idle" | "running" => SandboxState::Running,
        "archived" | "archiving" => SandboxState::Archived,
        "init" | "provisioning" | "provisioned" | "cloning" => SandboxState::Created,
        other => SandboxState::Other(other.to_string()),
    }
}

fn map_boat_readiness_error(
    err: ProviderError,
    wait_for_docker: bool,
    ssh_timeout_secs: u64,
    dind_timeout_secs: u64,
) -> ProviderError {
    let default_env_var = if wait_for_docker {
        ENV_BOAT_DIND_TIMEOUT_SECS
    } else {
        ENV_BOAT_SSH_TIMEOUT_SECS
    };
    match err {
        ProviderError::Timeout { .. } => err,
        ProviderError::Transport(msg) if msg.contains("supervisor_ready_timeout") => {
            ProviderError::Timeout {
                limit: "boat_ssh_timeout",
                timeout_secs: ssh_timeout_secs,
                env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
            }
        }
        ProviderError::Transport(msg)
            if msg.contains("docker_ready_timeout")
                || msg.contains("did not become ready in time") =>
        {
            ProviderError::Timeout {
                limit: "boat_dind_timeout",
                timeout_secs: dind_timeout_secs,
                env_var: ENV_BOAT_DIND_TIMEOUT_SECS,
            }
        }
        ProviderError::Transport(msg) if msg.contains("OFFRIG_DOCKER_TIMEOUT_SECS") => {
            ProviderError::Transport(msg.replace("OFFRIG_DOCKER_TIMEOUT_SECS", default_env_var))
        }
        other => other,
    }
}

fn parse_error_envelope(body: &str) -> Option<BoatErrorEnvelope> {
    serde_json::from_str::<BoatErrorEnvelope>(body).ok()
}

const MAX_RETRYABLE_RETRY_AFTER_SECS: u64 = 10;

fn is_retryable_status(
    status: StatusCode,
    err_code: Option<&str>,
    retry_after_secs: Option<u64>,
) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        // Never retry hard quota/concurrency caps or long-window `Retry-After` (> 10s,
        // e.g. 30s concurrency caps or 3600s trial compute caps).
        let hard_quota = matches!(
            err_code,
            Some(
                "limit_reached"
                    | "member_limit_reached"
                    | "active_sandbox_limit"
                    | "concurrency_limit"
                    | "daily_creation_limit"
                    | "quota_exceeded"
                    | "sandbox_limit_reached"
            )
        );
        if hard_quota {
            return false;
        }
        if retry_after_secs.is_some_and(|secs| secs > MAX_RETRYABLE_RETRY_AFTER_SECS) {
            return false;
        }
        return true;
    }
    matches!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

/// Redact `api_key`, any `boat_*` token, `desktopUrl` values, and `_token=` query parameters
/// from logs and error messages (`ADR-0016`).
pub fn redact_boat_text(text: &str, api_key: &str, extra: &[&str]) -> String {
    let mut secrets: Vec<&str> = Vec::with_capacity(extra.len() + 1);
    if !api_key.is_empty() {
        secrets.push(api_key);
    }
    secrets.extend_from_slice(extra);
    let mut out = redact_secrets(text, &secrets);
    out = redact_prefixed_tokens(&out, "boat_");
    out = redact_query_token(&out, "_token=");
    out = redact_json_field_value(&out, "desktopUrl");
    out = redact_kv_field_value(&out, "desktopUrl");
    out
}

fn redact_prefixed_tokens(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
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

fn redact_query_token(input: &str, key: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(key) {
        out.push_str(&rest[..idx]);
        out.push_str(key);
        let after = &rest[idx + key.len()..];
        let val_len = after
            .bytes()
            .take_while(|b| {
                !matches!(
                    b,
                    b'&' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'>' | b')'
                )
            })
            .count();
        if val_len > 0 {
            out.push_str("<redacted>");
            rest = &after[val_len..];
        } else {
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
    while let Some(idx) = rest.find(&needle) {
        out.push_str(&rest[..idx + needle.len()]);
        let after_key = &rest[idx + needle.len()..];
        // Match optional whitespace, ':', optional whitespace, then '"' ... '"'.
        let bytes = after_key.as_bytes();
        let mut i = 0;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                out.push_str(&after_key[..=i]);
                let val_start = i + 1;
                let mut j = val_start;
                while j < bytes.len() {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    out.push_str("<redacted>\"");
                    rest = &after_key[j + 1..];
                    continue;
                }
            }
        }
        rest = after_key;
    }
    out.push_str(rest);
    out
}

/// Redact non-JSON `field="value"`, `field='value'`, `field=value`, and `field: value`
/// occurrences (for example `desktopUrl="https://..."` in plain error text).
fn redact_kv_field_value(input: &str, field: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(field) {
        out.push_str(&rest[..idx + field.len()]);
        let after_key = &rest[idx + field.len()..];
        let bytes = after_key.as_bytes();
        let mut i = 0;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && (bytes[i] == b'=' || bytes[i] == b':') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                out.push_str(&after_key[..=i]);
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != quote {
                    if bytes[j] == b'\\' && j + 1 < bytes.len() {
                        j += 2;
                        continue;
                    }
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == quote {
                    out.push_str("<redacted>");
                    out.push(quote as char);
                    rest = &after_key[j + 1..];
                    continue;
                }
            } else if i < bytes.len() {
                let val_len = bytes[i..]
                    .iter()
                    .take_while(|b| {
                        !b.is_ascii_whitespace()
                            && !matches!(**b, b',' | b')' | b']' | b'}' | b'>' | b'"' | b'\'')
                    })
                    .count();
                if val_len > 0 {
                    out.push_str(&after_key[..i]);
                    out.push_str("<redacted>");
                    rest = &after_key[i + val_len..];
                    continue;
                }
            }
        }
        rest = after_key;
    }
    out.push_str(rest);
    out
}

fn truncate_and_redact<F>(raw: &str, max_chars: usize, redactor: F) -> String
where
    F: Fn(&str) -> String,
{
    let cleaned = redactor(raw);
    let compact: String = cleaned
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    if compact.chars().count() <= max_chars {
        compact
    } else {
        let head: String = compact.chars().take(max_chars).collect();
        format!("{head}...")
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

fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    let filled = fs::File::open("/dev/urandom")
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut bytes))
        .is_ok();
    if !filled {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"offrig-boat-uuid-v4\0");
        hasher.update(&std::process::id().to_le_bytes());
        hasher.update(&UNIQUE_NONCE.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let s1 = RandomState::new();
        let s2 = RandomState::new();
        hasher.update(&s1.build_hasher().finish().to_le_bytes());
        hasher.update(&s2.build_hasher().finish().to_le_bytes());
        if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
            hasher.update(&d.as_nanos().to_le_bytes());
        }
        bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    }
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
        bytes[15],
    )
}

fn poll_delay(step: usize) -> Duration {
    match step {
        0 => Duration::from_millis(50),
        1 => Duration::from_millis(150),
        2 => Duration::from_millis(350),
        3 => Duration::from_millis(750),
        _ => Duration::from_millis(1500),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boat_machine_type_ceiling_fit_and_bounds() {
        assert_eq!(
            select_boat_machine_type(&ResourceSpec::default(), BoatMachineType::Default).unwrap(),
            BoatMachineType::Default
        );
        assert_eq!(
            select_boat_machine_type(&ResourceSpec::default(), BoatMachineType::Large).unwrap(),
            BoatMachineType::Large
        );
        // 1 cpu / 2 GiB fits small.
        assert_eq!(
            select_boat_machine_type(
                &ResourceSpec {
                    cpu: Some(1),
                    memory_mib: Some(2048),
                    disk_mib: None,
                },
                BoatMachineType::Default
            )
            .unwrap(),
            BoatMachineType::Small
        );
        // 3 cpu rounds up to default (4c/8G/51G).
        assert_eq!(
            select_boat_machine_type(
                &ResourceSpec {
                    cpu: Some(3),
                    memory_mib: None,
                    disk_mib: None,
                },
                BoatMachineType::Small
            )
            .unwrap(),
            BoatMachineType::Default
        );
        // 60 GiB disk rounds up to large (111 GiB disk).
        assert_eq!(
            select_boat_machine_type(
                &ResourceSpec {
                    cpu: None,
                    memory_mib: None,
                    disk_mib: Some(60 * 1024),
                },
                BoatMachineType::Small
            )
            .unwrap(),
            BoatMachineType::Large
        );
        // 16c / 32G / 251G fits xlarge.
        assert_eq!(
            select_boat_machine_type(
                &ResourceSpec {
                    cpu: Some(16),
                    memory_mib: Some(32 * 1024),
                    disk_mib: Some(251 * 1024),
                },
                BoatMachineType::Default
            )
            .unwrap(),
            BoatMachineType::Xlarge
        );
        // Exceeding xlarge fails fast.
        let err = select_boat_machine_type(
            &ResourceSpec {
                cpu: Some(32),
                memory_mib: None,
                disk_mib: None,
            },
            BoatMachineType::Default,
        )
        .unwrap_err();
        assert!(matches!(err, ProviderError::InvalidResource(_)));
    }

    #[test]
    fn boat_63_char_snapshot_grammar_round_trips_losslessly() {
        let env = "a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123";
        let lock = "fedcba9876540123456789abcdef0123456789abcdef0123456789abcdef0123";
        let repo = "github-spiritledsoftware-offrig";

        let base = format_boat_base_snapshot_name(TargetArch::X86_64, env).unwrap();
        assert_eq!(base, "offrig-base-amd64-a1b2c3d4e5f6");
        assert_eq!(base.len(), 30);
        let pb = parse_boat_snapshot_name(&base).unwrap();
        assert_eq!(pb.kind, SnapshotKind::Base);
        assert_eq!(pb.arch, TargetArch::X86_64);
        assert_eq!(pb.env_hash, "a1b2c3d4e5f6");
        assert_eq!(pb.lock_hash, None);
        assert_eq!(pb.repo, None);

        let deps = format_boat_deps_snapshot_name(TargetArch::X86_64, env, lock, repo).unwrap();
        assert_eq!(deps.len(), 52);
        let pd = parse_boat_snapshot_name(&deps).unwrap();
        assert_eq!(pd.kind, SnapshotKind::Deps);
        assert_eq!(pd.env_hash, "a1b2c3d4e5f6");
        assert_eq!(pd.lock_hash.as_deref(), Some("fedcba987654"));
        assert!(repo_id_matches(pd.repo.as_deref().unwrap(), repo));

        // Saved snapshot at exact 27-char user name ceiling -> exactly 63 chars total.
        let max_user = "a123456789-bcdef-0123456789";
        assert_eq!(max_user.len(), 27);
        let saved = format_boat_saved_snapshot_name(
            TargetArch::X86_64,
            env,
            Some(lock),
            Some(repo),
            max_user,
        )
        .unwrap();
        assert_eq!(saved.len(), 63);
        let ps = parse_boat_snapshot_name(&saved).unwrap();
        assert_eq!(ps.kind, SnapshotKind::Saved);
        assert_eq!(ps.arch, TargetArch::X86_64);
        assert_eq!(ps.env_hash, "a1b2c3d4e5f6");
        assert_eq!(ps.lock_hash.as_deref(), Some("fedcba987654"));
        assert!(repo_id_matches(ps.repo.as_deref().unwrap(), repo));
        assert_eq!(ps.saved_name.as_deref(), Some(max_user));

        // Saved snapshot without lock_hash or repo.
        let saved_min =
            format_boat_saved_snapshot_name(TargetArch::Aarch64, env, None, None, "pre-upgrade")
                .unwrap();
        let ps2 = parse_boat_snapshot_name(&saved_min).unwrap();
        assert_eq!(ps2.arch, TargetArch::Aarch64);
        assert_eq!(ps2.env_hash, "a1b2c3d4e5f6");
        assert_eq!(ps2.lock_hash, None);
        assert_eq!(ps2.repo, None);
        assert_eq!(ps2.saved_name.as_deref(), Some("pre-upgrade"));

        // 28-char user name rejected upfront naming 63-char limit.
        let too_long = "a".repeat(28);
        let err = format_boat_saved_snapshot_name(TargetArch::X86_64, env, None, None, &too_long)
            .unwrap_err();
        assert!(err.to_string().contains("63"), "err={err}");

        // Non-offrig names ignored.
        assert!(parse_boat_snapshot_name("my-custom-vm").is_none());
        assert!(parse_boat_snapshot_name("offrig-other-name").is_none());
    }

    #[test]
    fn boat_redaction_scrubs_keys_desktop_url_and_query_tokens() {
        let raw = r#"err with boat_live_secret12345 and "desktopUrl": "https://d.boat.dev/v?_token=tok_abc999&x=1" and desktopUrl="https://plain.boat.dev/d" and desktopUrl=https://bare.boat.dev/x and ?_token=other_tok_888"#;
        let scrubbed = redact_boat_text(raw, "custom-api-key-999", &[]);
        assert!(!scrubbed.contains("boat_live_secret12345"), "{scrubbed}");
        assert!(!scrubbed.contains("tok_abc999"), "{scrubbed}");
        assert!(!scrubbed.contains("other_tok_888"), "{scrubbed}");
        assert!(!scrubbed.contains("https://d.boat.dev"), "{scrubbed}");
        assert!(!scrubbed.contains("https://plain.boat.dev"), "{scrubbed}");
        assert!(!scrubbed.contains("https://bare.boat.dev"), "{scrubbed}");
    }

    #[test]
    fn generated_boat_shell_commands_pass_posix_sh_syntax_check() {
        let scripts = [
            ("curated_base", render_boat_curated_base_script()),
            (
                "curated_derived",
                render_boat_derived_script(
                    DockerMode::Dind,
                    &["jq".to_string()],
                    &[(
                        "mise.toml".to_string(),
                        b"[tools]\nnode = \"22\"\n".to_vec(),
                    )],
                    Some("echo hi"),
                ),
            ),
            ("upload_worker", build_boat_upload_worker_cmd(1)),
            ("bootstrap_off", build_boat_bootstrap_cmd("1:abc", false)),
            ("bootstrap_dind", build_boat_bootstrap_cmd("1:abc", true)),
            (
                "sup_only",
                build_boat_ensure_supervisor_and_docker_cmd(false, 30, 60),
            ),
            (
                "sup_and_docker",
                build_boat_ensure_supervisor_and_docker_cmd(true, 30, 60),
            ),
            ("exec_worker", build_boat_exec_worker_cmd()),
        ];
        for (name, script) in scripts {
            let out = std::process::Command::new("sh")
                .args(["-n", "-c", &script])
                .output()
                .expect("run sh -n");
            assert!(
                out.status.success(),
                "script `{name}` failed `sh -n`: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn boat_ssh_endpoint_prioritizes_ssh_endpoint_over_machine_ip() {
        let dto = SshKeyResponseDto {
            ssh_user: Some("ubuntu".to_string()),
            machine_ip: Some("10.0.0.5".to_string()),
            ssh_endpoint: Some("ssh.boat.dev:22022".to_string()),
            host_key: Some("ssh-ed25519 AAAA".to_string()),
        };
        assert_eq!(
            resolve_boat_ssh_endpoint(&dto).unwrap(),
            ("ssh.boat.dev".to_string(), 22022)
        );
        let ip_only = SshKeyResponseDto {
            ssh_user: Some("ubuntu".to_string()),
            machine_ip: Some("203.0.113.10".to_string()),
            ssh_endpoint: None,
            host_key: Some("ssh-ed25519 AAAA".to_string()),
        };
        assert_eq!(
            resolve_boat_ssh_endpoint(&ip_only).unwrap(),
            ("203.0.113.10".to_string(), 22)
        );
    }

    #[test]
    fn utf8_truncation_preserves_multibyte_boundaries() {
        let s = "a".repeat(254) + "éé";
        let t = truncate_utf8_bytes(&s, 256);
        assert!(t.len() <= 256);
        assert_eq!(t.len(), 256);
        let s2 = "a".repeat(255) + "é";
        let t2 = truncate_utf8_bytes(&s2, 256);
        assert_eq!(t2.len(), 255);
    }

    #[test]
    fn uuid_v4_has_valid_rfc4122_format() {
        let u1 = generate_uuid_v4();
        let u2 = generate_uuid_v4();
        assert_eq!(u1.len(), 36);
        assert_ne!(u1, u2);
        assert_eq!(&u1[14..15], "4");
        assert!(matches!(&u1[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn boat_dto_parses_integer_process_id_and_three_state_ttl_seconds() {
        let started: CommandStartedDto =
            serde_json::from_str(r#"{"ok":true,"success":true,"processId":42,"pid":1001}"#)
                .unwrap();
        assert_eq!(
            started
                .process_id
                .and_then(ProcessIdDto::into_path_segment)
                .as_deref(),
            Some("42")
        );
        let zero_pid: CommandStartedDto =
            serde_json::from_str(r#"{"ok":true,"processId":0}"#).unwrap();
        assert!(
            zero_pid
                .process_id
                .and_then(ProcessIdDto::into_path_segment)
                .is_none()
        );

        let omitted: SandboxDto = serde_json::from_str(r#"{"id":"sb_1","state":"ready"}"#).unwrap();
        assert_eq!(omitted.ttl_seconds, None);

        let explicit_null: SandboxDto =
            serde_json::from_str(r#"{"id":"sb_2","state":"ready","ttlSeconds":null}"#).unwrap();
        assert_eq!(explicit_null.ttl_seconds, Some(None));

        let explicit_secs: SandboxDto =
            serde_json::from_str(r#"{"id":"sb_3","state":"ready","ttlSeconds":180}"#).unwrap();
        assert_eq!(explicit_secs.ttl_seconds, Some(Some(180)));
    }

    #[test]
    fn boat_retry_policy_rejects_hard_429_caps_and_long_retry_after() {
        assert!(!is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some("limit_reached"),
            Some(2)
        ));
        assert!(!is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some("member_limit_reached"),
            Some(2)
        ));
        assert!(!is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some("rate_limited"),
            Some(3600)
        ));
        assert!(!is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some("rate_limited"),
            Some(30)
        ));
        assert!(is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some("rate_limited"),
            Some(2)
        ));
        assert!(is_retryable_status(
            StatusCode::TOO_MANY_REQUESTS,
            None,
            None
        ));
    }

    #[test]
    fn boat_readiness_errors_map_to_named_boat_timeout_limits() {
        let dind_err = map_boat_readiness_error(
            ProviderError::Transport(
                "Boat supervisor + VM-native Docker startup failed: docker_ready_timeout"
                    .to_string(),
            ),
            true,
            30,
            120,
        );
        assert!(
            matches!(
                dind_err,
                ProviderError::Timeout {
                    limit: "boat_dind_timeout",
                    timeout_secs: 120,
                    env_var: ENV_BOAT_DIND_TIMEOUT_SECS,
                }
            ),
            "{dind_err}"
        );

        let real_sup_msg = "Boat supervisor bootstrap failed (exit status: 1): supervisor_ready_timeout exceeded after 30s waiting for /run/offrig/supervisor.sock (raise via '--timeout-secs' or provider timeout env var such as 'OFFRIG_DOCKER_TIMEOUT_SECS')";
        for wait_for_docker in [false, true] {
            let sup_err = map_boat_readiness_error(
                ProviderError::Transport(real_sup_msg.to_string()),
                wait_for_docker,
                30,
                120,
            );
            assert!(
                matches!(
                    sup_err,
                    ProviderError::Timeout {
                        limit: "boat_ssh_timeout",
                        timeout_secs: 30,
                        env_var: ENV_BOAT_SSH_TIMEOUT_SECS,
                    }
                ),
                "wait_for_docker={wait_for_docker}: {sup_err}"
            );
        }

        let rewritten = map_boat_readiness_error(
            ProviderError::Transport(
                "supervisor failed; increase OFFRIG_DOCKER_TIMEOUT_SECS".to_string(),
            ),
            true,
            30,
            120,
        );
        assert!(
            rewritten.to_string().contains(ENV_BOAT_DIND_TIMEOUT_SECS)
                && !rewritten.to_string().contains("OFFRIG_DOCKER_TIMEOUT_SECS"),
            "{rewritten}"
        );
    }

    #[test]
    fn boat_ssh_guard_and_endpoint_reject_malicious_corpus_and_port_zero() {
        use crate::provider::ssh::test_corpus;

        let valid_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBoatHostKey";
        let valid_id = Path::new("/tmp/offrig/boat id_ed25519");

        // Valid config guard writes expected HostName, Port, User, IdentityFile, UserKnownHostsFile,
        // and pinned known_hosts entry.
        let guard =
            TempBoatSshGuard::create("ssh.boat.dev", 22022, "ubuntu", valid_key, valid_id, 15)
                .unwrap();
        let cfg_text = fs::read_to_string(&guard.config_path).unwrap();
        assert!(cfg_text.contains("Host boat-vm\n"));
        assert!(cfg_text.contains("HostName ssh.boat.dev\n"));
        assert!(cfg_text.contains("Port 22022\n"));
        assert!(cfg_text.contains("User ubuntu\n"));
        assert!(cfg_text.contains("IdentityFile \"/tmp/offrig/boat id_ed25519\"\n"));
        let kh_text = fs::read_to_string(&guard.known_hosts_path).unwrap();
        assert_eq!(kh_text, format!("[ssh.boat.dev]:22022 {valid_key}\n"));
        drop(guard);

        // Reject port 0.
        assert!(
            TempBoatSshGuard::create("ssh.boat.dev", 0, "ubuntu", valid_key, valid_id, 15).is_err()
        );

        // Reject every malicious hostname, user, hostKey, and identity file path from the corpus.
        for &bad_host in test_corpus::MALICIOUS_SSH_HOSTNAMES {
            assert!(
                TempBoatSshGuard::create(bad_host, 22, "ubuntu", valid_key, valid_id, 15).is_err(),
                "TempBoatSshGuard must reject host `{bad_host:?}`"
            );
        }
        for &bad_user in test_corpus::MALICIOUS_SSH_USERS {
            assert!(
                TempBoatSshGuard::create("ssh.boat.dev", 22, bad_user, valid_key, valid_id, 15)
                    .is_err(),
                "TempBoatSshGuard must reject user `{bad_user:?}`"
            );
        }
        for &bad_key in test_corpus::MALICIOUS_SSH_KNOWN_HOSTS_KEYS {
            assert!(
                TempBoatSshGuard::create("ssh.boat.dev", 22, "ubuntu", bad_key, valid_id, 15)
                    .is_err(),
                "TempBoatSshGuard must reject hostKey `{bad_key:?}`"
            );
        }
        for &bad_path in test_corpus::MALICIOUS_SSH_CONFIG_PATHS {
            assert!(
                TempBoatSshGuard::create(
                    "ssh.boat.dev",
                    22,
                    "ubuntu",
                    valid_key,
                    Path::new(bad_path),
                    15,
                )
                .is_err(),
                "TempBoatSshGuard must reject identity path `{bad_path:?}`"
            );
        }

        // parse_host_port accepts bare and bracketed IPv6 and rejects port 0 & trailing garbage.
        assert_eq!(
            parse_host_port("[::1]:22022"),
            Some(("::1".to_string(), 22022))
        );
        assert_eq!(parse_host_port("[::1]"), Some(("::1".to_string(), 22)));
        assert_eq!(parse_host_port("::1"), Some(("::1".to_string(), 22)));
        for bad_ep in [
            "ssh.boat.dev:0",
            "ssh.boat.dev:notaport",
            "[::1]:0",
            "[::1]trailing",
            "[::1]:abc",
            "evil.test/path",
            "ssh.boat.dev\nProxyCommand id",
            "ssh.boat.dev\u{00A0}",
        ] {
            assert!(
                parse_host_port(bad_ep).is_none(),
                "parse_host_port must reject `{bad_ep:?}`"
            );
        }

        // resolve_boat_ssh_endpoint fails closed on malformed non-empty sshEndpoint instead of
        // silently falling back to a valid machineIp.
        for bad_ep in [
            "ssh.boat.dev:0",
            "[::1]garbage",
            "-oProxyCommand=id",
            "ssh.boat.dev\nProxyCommand id",
            "\n",
        ] {
            let dto = SshKeyResponseDto {
                ssh_user: Some("ubuntu".to_string()),
                machine_ip: Some("203.0.113.10".to_string()),
                ssh_endpoint: Some(bad_ep.to_string()),
                host_key: Some(valid_key.to_string()),
            };
            assert!(
                resolve_boat_ssh_endpoint(&dto).is_err(),
                "resolve_boat_ssh_endpoint must fail closed on malformed sshEndpoint `{bad_ep:?}`"
            );
        }
    }
}
