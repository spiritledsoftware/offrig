//! Strict 3-layer configuration loader (`~/.config/offrig/config.toml` ←
//! `<worktree>/offrig.toml` ← `<worktree>/offrig.local.toml`), ADR-0005 trust
//! boundary enforcement, and M4–M5 activation guards.

pub mod rig_store;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use offrig_protocol::{GlobRuleSet, RemoteOnlyRules};
use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::cli::resolve_env_flags;
use crate::error::OffrigError;
use crate::provider::{ProviderRuntimeEnv, ResourceSpec, TargetArch};
use crate::secrets::{
    effective_boat_api_key_source, effective_cloudflare_token_source,
    effective_daytona_api_key_source, effective_e2b_api_key_source,
    effective_instavm_api_key_source, effective_sprites_token_source,
    effective_vercel_token_source,
};

pub const ENV_OFFRIG_CONFIG: &str = "OFFRIG_CONFIG";
pub const DEFAULT_GIT_MAX_BYTES: u64 = 104_857_600;
pub const MIN_MEMORY_MIB: u64 = 64;
pub const DEFAULT_LOCAL_IDLE_MINUTES: u64 = 30;
pub const DEFAULT_REMOTE_IDLE_MINUTES: u64 = 15;
pub const DEFAULT_CLOUDFLARE_IDLE_MINUTES: u64 = 2;
pub const DEFAULT_CLOUDFLARE_DISK_MIB: u64 = 16_384;
pub const MIN_CLOUDFLARE_DISK_MIB: u64 = 2_048;
pub const MAX_CLOUDFLARE_DISK_MIB: u64 = 20_480;
pub const DEFAULT_HOLD_CAP_MINUTES: u64 = 60;
pub const DEFAULT_MEMORY_GUARD_SOFT_PCT: u8 = 90;
pub const DEFAULT_MEMORY_GUARD_HARD_PCT: u8 = 95;
pub const DEFAULT_MEMORY_GUARD_SOFT_MIN_MIB: u64 = 512;
pub const DEFAULT_MEMORY_GUARD_HARD_MIN_MIB: u64 = 256;
pub const DEFAULT_SSH_DOCKER_SOCKET: &str = "/var/run/docker.sock";
pub const DEFAULT_DAYTONA_API_URL: &str = "https://app.daytona.io/api";
pub const ENV_DAYTONA_API_URL: &str = "DAYTONA_API_URL";
pub const ENV_DAYTONA_TARGET: &str = "DAYTONA_TARGET";
pub const DEFAULT_BOAT_API_URL: &str = "https://boat.dev/api/v1";
pub const ENV_BOAT_API_URL: &str = "BOAT_API_URL";
pub const ENV_BOAT_ORG: &str = "BOAT_ORG";
pub const DEFAULT_SPRITES_API_URL: &str = "https://api.sprites.dev";
pub const ENV_SPRITES_API_URL: &str = "SPRITES_API_URL";
pub const DEFAULT_INSTAVM_API_URL: &str = "https://api.instavm.io";
pub const DEFAULT_INSTAVM_SSH_HOST: &str = "instavm.dev";
pub const ENV_INSTAVM_API_URL: &str = "INSTAVM_API_URL";
pub const ENV_INSTAVM_SSH_HOST: &str = "INSTAVM_SSH_HOST";
pub const DEFAULT_VERCEL_API_URL: &str = "https://api.vercel.com";
pub const DEFAULT_VERCEL_REGION: &str = "iad1";
pub const DEFAULT_VERCEL_BASE_IMAGE: &str = "vcr.vercel.com/vercel/sandbox/ubuntu:latest";
pub const DEFAULT_VERCEL_IDLE_MINUTES: u64 = 5;
pub const MAX_VERCEL_IDLE_MINUTES: u64 = 1_440;
pub const DEFAULT_VERCEL_SNAPSHOT_EXPIRATION_DAYS: u64 = 30;
pub const MAX_VERCEL_SNAPSHOT_EXPIRATION_DAYS: u64 = 3_650;
pub const ENV_VERCEL_API_URL: &str = "OFFRIG_VERCEL_API_URL";
pub const ENV_VERCEL_PROJECT_ID: &str = "OFFRIG_VERCEL_PROJECT_ID";
pub const ENV_VERCEL_PROJECT_ID_FALLBACK: &str = "VERCEL_PROJECT_ID";
pub const ENV_VERCEL_TEAM_ID: &str = "OFFRIG_VERCEL_TEAM_ID";
pub const ENV_VERCEL_TEAM_ID_FALLBACK: &str = "VERCEL_TEAM_ID";
/// Maximum `idle_minutes` accepted by `boat.dev` (`ttlSeconds <= 2_592_000`, 30 days).
pub const MAX_BOAT_IDLE_MINUTES: u64 = 43_200;
/// Default Modal App name when `[rigs.<name>].app` is omitted (`ADR-0018`).
pub const DEFAULT_MODAL_APP: &str = "offrig";
/// Maximum Modal App name length (`<= 51` so `offrig-state-<app>` fits Modal's 64-char Volume cap).
pub const MAX_MODAL_APP_LEN: usize = 51;
/// Default primary Modal gRPC control-plane URL.
pub const DEFAULT_MODAL_SERVER_URL: &str = "https://api.modal.com:443";
/// Default fallback Modal gRPC control-plane URL when primary DNS/TLS/connect fails.
pub const FALLBACK_MODAL_SERVER_URL: &str = "https://api.modal2.com:443";
/// Default Modal **Rig** idle timeout in minutes (`ADR-0018`).
pub const DEFAULT_MODAL_IDLE_MINUTES: u64 = 5;
/// Maximum `idle_minutes` accepted by Modal (`timeout <= 86_400` s / 24 hours).
pub const MAX_MODAL_IDLE_MINUTES: u64 = 1_440;
pub const ENV_MODAL_SERVER_URL: &str = "MODAL_SERVER_URL";
pub const ENV_MODAL_ENVIRONMENT: &str = "MODAL_ENVIRONMENT";
pub const ENV_MODAL_PROFILE: &str = "MODAL_PROFILE";
pub const ENV_MODAL_CONFIG_PATH: &str = "MODAL_CONFIG_PATH";
pub const DEFAULT_E2B_DOMAIN: &str = "e2b.app";
pub const DEFAULT_E2B_API_URL: &str = "https://api.e2b.app";
pub const ENV_E2B_DOMAIN: &str = "E2B_DOMAIN";
pub const ENV_E2B_API_URL: &str = "E2B_API_URL";
pub const ENV_E2B_SANDBOX_URL: &str = "E2B_SANDBOX_URL";
/// Maximum `idle_minutes` accepted by E2B (`24 h` on Pro; `1 h` on Hobby; `0` is unsupported).
pub const MAX_E2B_IDLE_MINUTES: u64 = 1_440;
/// Minimum `paused_retention_days` for E2B (`1` day = `86_400` s; omit for indefinite).
pub const MIN_E2B_PAUSED_RETENTION_DAYS: u64 = 1;
/// Maximum `paused_retention_days` for E2B (`36_500` days = 100 yr = `3_153_600_000` s).
pub const MAX_E2B_PAUSED_RETENTION_DAYS: u64 = 36_500;
pub const DEFAULT_SHIM_MAX_LOCAL_CONCURRENT: usize = 2;
pub const MAX_SHIM_LOCAL_CONCURRENT: usize = 256;
pub const DEFAULT_SHIM_MAX_LOAD_RATIO: f64 = 0.75;
pub const MAX_SHIM_LOAD_RATIO: f64 = 100.0;
pub const DEFAULT_SHIM_MIN_FREE_MEMORY_PERCENT: u8 = 20;
pub const MAX_SHIM_MIN_FREE_MEMORY_PERCENT: u8 = 99;
pub const FORBIDDEN_SHIM_COMMANDS: &[&str] = &["offrig", "offrigd", "sh", "ssh", "git"];

fn normalize_http_url(
    raw: &str,
    field_name: &str,
    cred_hint: &str,
    require_https_non_loopback: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("`{field_name}` must not be empty"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "`{field_name}` must not contain whitespace or control characters"
        ));
    }
    let (is_http, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (true, r)
    } else if require_https_non_loopback {
        return Err(format!(
            "`{field_name}` `{trimmed}` must start with `https://` (or `http://` for loopback test servers)"
        ));
    } else {
        return Err(format!(
            "`{field_name}` `{trimmed}` must start with `https://` or `http://`"
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("`{field_name}` `{trimmed}` must include a host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "`{field_name}` must not contain embedded `user:pass@` credentials (use `{cred_hint}` instead)"
        ));
    }
    let host_part = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_part.is_empty() {
        return Err(format!(
            "`{field_name}` `{trimmed}` must include a non-empty host"
        ));
    }
    if require_https_non_loopback && is_http && !is_loopback_host(host_part) {
        return Err(format!(
            "`{field_name}` `{trimmed}` must use `https://` for non-loopback host `{host_part}`"
        ));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "`{field_name}` must not contain query or fragment components"
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Validate and normalize a hosted **Provider** REST API base URL (`http://` or `https://`,
/// non-empty host, no whitespace/control chars, no embedded `user:pass@` userinfo,
/// trailing `/` trimmed).
pub fn normalize_api_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "api_url", "api_key", false)
}

/// Validate and normalize a Daytona REST API base URL.
pub fn normalize_daytona_api_url(raw: &str) -> Result<String, String> {
    normalize_api_url(raw)
}

/// Validate a Daytona region/target identifier or display name (non-empty, printable,
/// no control characters or newlines; internal spaces are allowed for region names such
/// as `"Europe West"`).
pub fn validate_daytona_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`target` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`target` must be at most 128 characters".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err("`target` must not contain control characters, tabs, or newlines".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate and normalize a Cloudflare **Gateway** base URL (`https://` required for
/// non-loopback hosts; `http://` allowed only for loopback `localhost`, `127.0.0.1`, `[::1]`;
/// no whitespace/control chars, no embedded `user:pass@`, no query or fragment, trailing `/` trimmed).
pub fn normalize_cloudflare_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "url", "token", true)
}

/// Validate and normalize a Modal gRPC control-plane `server_url` (`https://` required for
/// non-loopback hosts; `http://` allowed only for loopback test servers).
pub fn normalize_modal_server_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "server_url", "token_id/token_secret", true)
}

/// Validate a Modal workspace environment name (`[rigs.<name>].modal_environment` or `MODAL_ENVIRONMENT`).
pub fn validate_modal_environment(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`modal_environment` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`modal_environment` must be at most 128 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "`modal_environment` must not contain whitespace or control characters".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Modal Sandbox isolation runtime selected on `[rigs.<name>].runtime` (`ADR-0018`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ModalRuntime {
    /// Default gVisor container runtime (`supports_dind = false`, supports GPUs).
    #[default]
    Gvisor,
    /// KVM microVM runtime (`supports_dind = true` with stock `dockerd`, forbids `gpu`).
    Vm,
}

impl ModalRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gvisor => "gvisor",
            Self::Vm => "vm",
        }
    }

    pub fn parse_config_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gvisor" => Ok(Self::Gvisor),
            "vm" => Ok(Self::Vm),
            other => Err(format!(
                "invalid Modal `runtime` `{other}` (expected \"gvisor\" or \"vm\")"
            )),
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1"
}

/// Validate `[rigs.<name>].default_disk_mib` for Cloudflare **Rigs** (`2_048..=20_480` MiB).
pub fn validate_cloudflare_default_disk_mib(disk_mib: u64) -> Result<u64, String> {
    if !(MIN_CLOUDFLARE_DISK_MIB..=MAX_CLOUDFLARE_DISK_MIB).contains(&disk_mib) {
        return Err(format!(
            "`default_disk_mib` ({disk_mib}) must be between {MIN_CLOUDFLARE_DISK_MIB} and {MAX_CLOUDFLARE_DISK_MIB} MiB"
        ));
    }
    Ok(disk_mib)
}

/// Validate and normalize a `boat.dev` REST API base URL.
pub fn normalize_boat_api_url(raw: &str) -> Result<String, String> {
    normalize_api_url(raw)
}

/// Validate and normalize an E2B REST control-plane API base URL.
pub fn normalize_e2b_api_url(raw: &str) -> Result<String, String> {
    normalize_api_url(raw)
}

/// Validate and normalize an E2B `sandbox_url` data-plane base URL.
pub fn normalize_e2b_sandbox_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "sandbox_url", "api_key", false)
}

/// Validate and normalize an E2B deployment domain (e.g. `e2b.app` or BYOC `sandbox.corp.internal`).
pub fn validate_e2b_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`domain` must not be empty".to_string());
    }
    if trimmed.len() > 253 {
        return Err("`domain` must be at most 253 characters".to_string());
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(format!(
            "invalid E2B `domain` `{trimmed}`: specify a bare hostname (for example `e2b.app`), not a URL or path"
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("`domain` must not contain whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(format!(
            "invalid E2B `domain` `{trimmed}`: must not contain empty DNS labels"
        ));
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "invalid E2B `domain` `{trimmed}`: DNS labels must use ASCII letters, digits, and hyphens"
            ));
        }
    }
    Ok(lower)
}

/// Validate `idle_minutes` for an E2B **Rig** (`1..=1440`; `0` is unsupported because E2B
/// enforces hard continuous-runtime ceilings of 1 h on Hobby and 24 h on Pro).
pub fn validate_e2b_idle_minutes(idle_minutes: u64, rig_name: &str) -> Result<(), String> {
    if idle_minutes == 0 {
        return Err(format!(
            "`idle_minutes = 0` is not supported on E2B Rig `{rig_name}`: E2B enforces a hard \
             continuous-runtime ceiling (1 h on Hobby / 24 h on Pro); set `idle_minutes` in \
             `1..={MAX_E2B_IDLE_MINUTES}` under `[resources].idle_minutes` or `[rigs.{rig_name}].idle_minutes`"
        ));
    }
    if idle_minutes > MAX_E2B_IDLE_MINUTES {
        return Err(format!(
            "`idle_minutes = {idle_minutes}` exceeds E2B maximum of {MAX_E2B_IDLE_MINUTES} minutes \
             (24 h on Pro / 1 h on Hobby; adjust `[resources].idle_minutes` or `[rigs.{rig_name}].idle_minutes`)"
        ));
    }
    Ok(())
}

/// Validate `[rigs.<name>].paused_retention_days` for E2B **Rigs** (`1..=36500` days; omit for indefinite).
pub fn validate_e2b_paused_retention_days(days: u64) -> Result<u64, String> {
    if !(MIN_E2B_PAUSED_RETENTION_DAYS..=MAX_E2B_PAUSED_RETENTION_DAYS).contains(&days) {
        return Err(format!(
            "`paused_retention_days` ({days}) must be between {MIN_E2B_PAUSED_RETENTION_DAYS} \
             and {MAX_E2B_PAUSED_RETENTION_DAYS} days (omit for indefinite retention)"
        ));
    }
    Ok(days)
}

/// Validate and normalize a Fly Sprites REST API base URL (`https://` required for
/// non-loopback hosts; `http://` allowed only for loopback `localhost`, `127.0.0.1`, `[::1]`).
pub fn normalize_sprites_api_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "api_url", "token", true)
}

/// Validate and normalize an InstaVM REST API base URL (`https://` required for
/// non-loopback hosts; `http://` allowed only for loopback `localhost`, `127.0.0.1`, `[::1]`).
pub fn normalize_instavm_api_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "api_url", "api_key", true)
}

/// Validate and normalize an InstaVM SSH gateway host (`instavm.dev` or `host[:port]` for tests).
pub fn validate_instavm_ssh_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`ssh_host` must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid InstaVM `ssh_host` `{trimmed}`: must not start with `-`"
        ));
    }
    if trimmed.len() > 253 {
        return Err("`ssh_host` must be at most 253 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("`ssh_host` must not contain whitespace or control characters".to_string());
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(format!(
            "invalid InstaVM `ssh_host` `{trimmed}`: specify a bare gateway hostname (for example `instavm.dev`), not a URL or user@host"
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!(
                "invalid InstaVM `ssh_host` `{trimmed}`: unclosed IPv6 bracket"
            ));
        };
        if host.is_empty() {
            return Err(format!(
                "invalid InstaVM `ssh_host` `{trimmed}`: empty host"
            ));
        }
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return Err(format!(
                    "invalid InstaVM `ssh_host` `{trimmed}`: expected optional `:port` after `]`"
                ));
            };
            let port = port_s.parse::<u16>().map_err(|_| {
                format!("invalid InstaVM `ssh_host` `{trimmed}`: invalid port `{port_s}`")
            })?;
            if port == 0 {
                return Err(format!(
                    "invalid InstaVM `ssh_host` `{trimmed}`: port must be 1..=65535"
                ));
            }
        }
        return Ok(trimmed.to_ascii_lowercase());
    }
    if trimmed.matches(':').count() == 1 {
        let (host, port_s) = trimmed.rsplit_once(':').expect("single colon");
        if host.is_empty() {
            return Err(format!(
                "invalid InstaVM `ssh_host` `{trimmed}`: empty host"
            ));
        }
        let port = port_s.parse::<u16>().map_err(|_| {
            format!("invalid InstaVM `ssh_host` `{trimmed}`: invalid port `{port_s}`")
        })?;
        if port == 0 {
            return Err(format!(
                "invalid InstaVM `ssh_host` `{trimmed}`: port must be 1..=65535"
            ));
        }
        return Ok(format!("{}:{port}", host.to_ascii_lowercase()));
    }
    if trimmed.contains(':') {
        return Err(format!(
            "invalid InstaVM `ssh_host` `{trimmed}`: bracket IPv6 hosts as `[addr]` or `[addr]:port`"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validate `idle_minutes` for an InstaVM **Rig** (`>= 1`; `0` is unsupported because InstaVM
/// enforces a finite server-side `vm_lifetime_seconds: "max"` wall-clock auto-suspend ceiling; `ADR-0024`).
pub fn validate_instavm_idle_minutes(idle_minutes: u64, rig_name: &str) -> Result<(), String> {
    if idle_minutes == 0 {
        return Err(format!(
            "`idle_minutes = 0` is not supported on InstaVM Rig `{rig_name}`: InstaVM enforces an \
             immutable wall-clock `vm_lifetime_seconds` ceiling (1 h on Free tier) with client-side \
             idle auto-suspend; set `idle_minutes >= 1` under `[resources].idle_minutes` or \
             `[rigs.{rig_name}].idle_minutes`"
        ));
    }
    Ok(())
}

/// Validate and normalize a Vercel Sandbox REST API base URL (`https://` required for
/// non-loopback hosts; `http://` allowed only for loopback `localhost`, `127.0.0.1`, `[::1]`).
pub fn normalize_vercel_api_url(raw: &str) -> Result<String, String> {
    normalize_http_url(raw, "api_url", "token", true)
}

/// Validate a Vercel Sandbox project ID (`prj_...`) or project name.
pub fn validate_vercel_project(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`project` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`project` must be at most 128 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("`project` must not contain whitespace or control characters".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('#') {
        return Err(format!(
            "invalid Vercel `project` `{trimmed}`: must be a Vercel project ID (`prj_...`) or project name"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a Vercel Sandbox team ID (`team_...`) or team slug.
pub fn validate_vercel_team(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`team` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`team` must be at most 128 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("`team` must not contain whitespace or control characters".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('?') || trimmed.contains('#') {
        return Err(format!(
            "invalid Vercel `team` `{trimmed}`: must be a Vercel team ID (`team_...`) or team slug"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a Vercel Sandbox region identifier (e.g. `iad1`, `sfo1`, `fra1`).
pub fn validate_vercel_region(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 2 || trimmed.len() > 32 {
        return Err(format!(
            "invalid Vercel `region` `{raw}`: must be 2..=32 lowercase alphanumeric/`-` characters (e.g. `iad1`)"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "invalid Vercel `region` `{raw}`: only lowercase letters, digits, and `-` are allowed (e.g. `iad1`)"
        ));
    }
    Ok(trimmed)
}

/// Validate a Vercel Container Registry base image (`vcr.vercel.com/...`).
pub fn validate_vercel_base_image(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`base_image` must not be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("`base_image` must not contain whitespace or control characters".to_string());
    }
    if !trimmed.starts_with("vcr.vercel.com/") || trimmed.len() <= "vcr.vercel.com/".len() {
        return Err(format!(
            "invalid Vercel `base_image` `{trimmed}`: must reference Vercel Container Registry \
             (`vcr.vercel.com/<namespace>/<repo>[:tag|@sha256:...]`, default `{DEFAULT_VERCEL_BASE_IMAGE}`)"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate `idle_minutes` for a Vercel Sandbox **Rig** (`1..=1440`; `0` is unsupported because
/// Vercel Sandbox enforces finite session timeouts — 45 min on Hobby, 24 h on Pro/Enterprise).
pub fn validate_vercel_idle_minutes(idle_minutes: u64, rig_name: &str) -> Result<(), String> {
    if idle_minutes == 0 || idle_minutes > MAX_VERCEL_IDLE_MINUTES {
        return Err(format!(
            "`idle_minutes = {idle_minutes}` is invalid for Vercel Rig `{rig_name}`: must be in \
             1..={MAX_VERCEL_IDLE_MINUTES} minutes (`0` is not supported; Hobby caps sessions at \
             45 min and Pro/Enterprise at 24 h; adjust `[resources].idle_minutes` or \
             `[rigs.{rig_name}].idle_minutes`)"
        ));
    }
    Ok(())
}

/// Validate `snapshot_expiration_days` for a Vercel Sandbox **Rig** (`0` = no expiry, or `1..=3650`).
pub fn validate_vercel_snapshot_expiration_days(days: u64) -> Result<(), String> {
    if days > MAX_VERCEL_SNAPSHOT_EXPIRATION_DAYS {
        return Err(format!(
            "`snapshot_expiration_days = {days}` exceeds Vercel maximum of \
             {MAX_VERCEL_SNAPSHOT_EXPIRATION_DAYS} days (10 years; set `0` for no expiry or \
             `1..={MAX_VERCEL_SNAPSHOT_EXPIRATION_DAYS}`)"
        ));
    }
    Ok(())
}

/// Validate a `boat.dev` organization selector (`X-Boat-Org` header value: org id `team_...`,
/// org name, or `"personal"`).
pub fn validate_boat_org(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`org` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`org` must be at most 128 characters".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    {
        return Err("`org` must not contain control characters, tabs, or newlines".to_string());
    }
    Ok(trimmed.to_string())
}

/// Discrete KVM VM machine classes exposed by `boat.dev` Public API v1 (`ADR-0016`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BoatMachineType {
    Small,
    #[default]
    Default,
    Large,
    Xlarge,
}

impl BoatMachineType {
    pub const ALL: [Self; 4] = [Self::Small, Self::Default, Self::Large, Self::Xlarge];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Default => "default",
            Self::Large => "large",
            Self::Xlarge => "xlarge",
        }
    }

    pub fn parse_config_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "small" => Ok(Self::Small),
            "default" => Ok(Self::Default),
            "large" => Ok(Self::Large),
            "xlarge" => Ok(Self::Xlarge),
            other => Err(format!(
                "invalid Boat `machine_type` `{other}` (expected \"small\", \"default\", \"large\", or \"xlarge\")"
            )),
        }
    }

    pub fn vcpu(self) -> u32 {
        match self {
            Self::Small => 2,
            Self::Default => 4,
            Self::Large => 8,
            Self::Xlarge => 16,
        }
    }

    pub fn memory_mib(self) -> u64 {
        match self {
            Self::Small => 4 * 1024,
            Self::Default => 8 * 1024,
            Self::Large => 16 * 1024,
            Self::Xlarge => 32 * 1024,
        }
    }

    pub fn disk_mib(self) -> u64 {
        match self {
            Self::Small => 51 * 1024,
            Self::Default => 51 * 1024,
            Self::Large => 111 * 1024,
            Self::Xlarge => 251 * 1024,
        }
    }

    pub fn to_resource_spec(self) -> ResourceSpec {
        ResourceSpec {
            cpu: Some(self.vcpu()),
            memory_mib: Some(self.memory_mib()),
            disk_mib: Some(self.disk_mib()),
        }
    }
}

fn default_boat_no_env() -> bool {
    true
}

/// Which of the 3 configuration layers were discovered on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedConfigLayers {
    pub user_global: Option<PathBuf>,
    pub repo: Option<PathBuf>,
    pub local_override: Option<PathBuf>,
}

/// Source for the Layer-0 **Base Snapshot**.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaseImageSource {
    #[default]
    Curated,
    Image {
        image: String,
    },
    Dockerfile {
        dockerfile: String,
    },
}

/// Resolved `[env]` section after merging all layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedEnvConfig {
    pub source: BaseImageSource,
    pub packages: Vec<String>,
    pub setup: Option<String>,
}

/// Resolved `[deps]` section after merging all layers (before zero-config auto-detection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDepsConfig {
    pub enabled: bool,
    pub auto_update: bool,
    pub lockfiles: Option<Vec<String>>,
    pub command: Option<String>,
}

impl Default for ResolvedDepsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_update: false,
            lockfiles: None,
            command: None,
        }
    }
}

/// Resolved `[sync].git` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncGitMode {
    #[default]
    Auto,
    Full,
    Off,
}

/// Resolved `[sync].conflict` policy governing smart **Write-back** local-edit conflicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncConflictPolicy {
    #[default]
    Fail,
    Overwrite,
    KeepLocal,
}

impl SyncConflictPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Overwrite => "overwrite",
            Self::KeepLocal => "keep-local",
        }
    }
}

/// Resolved `[sync]` section after merging all layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSyncConfig {
    pub remote_only: Vec<String>,
    pub include: Vec<String>,
    pub git: SyncGitMode,
    pub git_max_bytes: u64,
    #[serde(default)]
    pub conflict: SyncConflictPolicy,
}

impl Default for ResolvedSyncConfig {
    fn default() -> Self {
        Self {
            remote_only: Vec::new(),
            include: Vec::new(),
            git: SyncGitMode::Auto,
            git_max_bytes: DEFAULT_GIT_MAX_BYTES,
            conflict: SyncConflictPolicy::Fail,
        }
    }
}

fn default_memory_guard_enabled() -> bool {
    true
}

fn default_memory_guard_soft_pct() -> u8 {
    DEFAULT_MEMORY_GUARD_SOFT_PCT
}

fn default_memory_guard_hard_pct() -> u8 {
    DEFAULT_MEMORY_GUARD_HARD_PCT
}

fn default_memory_guard_soft_min_mib() -> u64 {
    DEFAULT_MEMORY_GUARD_SOFT_MIN_MIB
}

fn default_memory_guard_hard_min_mib() -> u64 {
    DEFAULT_MEMORY_GUARD_HARD_MIN_MIB
}

/// Resolved `[resources]` section after merging all layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedResourcesConfig {
    pub cpu: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub idle_minutes: Option<u64>,
    #[serde(default)]
    pub hold_cap_minutes: Option<u64>,
    #[serde(default = "default_memory_guard_enabled")]
    pub memory_guard: bool,
    #[serde(default = "default_memory_guard_soft_pct")]
    pub memory_guard_soft_pct: u8,
    #[serde(default = "default_memory_guard_hard_pct")]
    pub memory_guard_hard_pct: u8,
    #[serde(default = "default_memory_guard_soft_min_mib")]
    pub memory_guard_soft_min_mib: u64,
    #[serde(default = "default_memory_guard_hard_min_mib")]
    pub memory_guard_hard_min_mib: u64,
}

impl Default for ResolvedResourcesConfig {
    fn default() -> Self {
        Self {
            cpu: None,
            memory_mib: None,
            disk_mib: None,
            idle_minutes: None,
            hold_cap_minutes: None,
            memory_guard: true,
            memory_guard_soft_pct: DEFAULT_MEMORY_GUARD_SOFT_PCT,
            memory_guard_hard_pct: DEFAULT_MEMORY_GUARD_HARD_PCT,
            memory_guard_soft_min_mib: DEFAULT_MEMORY_GUARD_SOFT_MIN_MIB,
            memory_guard_hard_min_mib: DEFAULT_MEMORY_GUARD_HARD_MIN_MIB,
        }
    }
}

impl ResolvedResourcesConfig {
    pub fn to_resource_spec(&self) -> ResourceSpec {
        ResourceSpec {
            cpu: self.cpu,
            memory_mib: self.memory_mib,
            disk_mib: self.disk_mib,
        }
    }

    pub fn to_memory_guard_config(&self) -> offrig_protocol::MemoryGuardConfig {
        offrig_protocol::MemoryGuardConfig {
            enabled: self.memory_guard,
            soft_pct: self.memory_guard_soft_pct,
            hard_pct: self.memory_guard_hard_pct,
            soft_min_mib: self.memory_guard_soft_min_mib,
            hard_min_mib: self.memory_guard_hard_min_mib,
        }
    }
}

/// Resolved `[run].docker` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerMode {
    #[default]
    Off,
    Dind,
    Host,
}

impl DockerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Dind => "dind",
            Self::Host => "host",
        }
    }

    pub fn from_label(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "dind" => Some(Self::Dind),
            "host" => Some(Self::Host),
            _ => None,
        }
    }
}

/// Non-secret source descriptor for a configured credential (never holds resolved secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretSource {
    Env { var: String },
    File { path: String },
    Cmd { argv: Vec<String> },
}

impl SecretSource {
    /// Human- and JSON-safe descriptor naming only the source (never any secret value).
    pub fn descriptor(&self) -> String {
        match self {
            Self::Env { var } => format!("env:{var}"),
            Self::File { path } => format!("file:{path}"),
            Self::Cmd { argv } => {
                let prog = argv.first().map(String::as_str).unwrap_or("");
                format!("cmd:{prog}")
            }
        }
    }
}

/// Provider-specific **Rig** configuration (non-flattened for `rmp_serde` compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RigProviderConfig {
    Local {
        socket: Option<String>,
    },
    Ssh {
        host: String,
        socket: Option<String>,
    },
    Daytona {
        api_key: Option<SecretSource>,
        #[serde(default)]
        api_url: Option<String>,
        #[serde(default)]
        target: Option<String>,
        auto_stop_minutes: Option<u64>,
        auto_archive_days: Option<u64>,
    },
    Boat {
        api_key: Option<SecretSource>,
        #[serde(default)]
        api_url: Option<String>,
        #[serde(default)]
        org: Option<String>,
        #[serde(default)]
        machine_type: Option<BoatMachineType>,
        #[serde(default = "default_boat_no_env")]
        no_env: bool,
    },
    Cloudflare {
        url: String,
        #[serde(default)]
        token: Option<SecretSource>,
        #[serde(default)]
        cf_access_client_id: Option<SecretSource>,
        #[serde(default)]
        cf_access_client_secret: Option<SecretSource>,
        #[serde(default)]
        default_disk_mib: Option<u64>,
    },
    Modal {
        #[serde(default)]
        app: Option<String>,
        #[serde(default)]
        modal_environment: Option<String>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        server_url: Option<String>,
        #[serde(default)]
        token_id: Option<SecretSource>,
        #[serde(default)]
        token_secret: Option<SecretSource>,
        #[serde(default)]
        runtime: ModalRuntime,
        #[serde(default)]
        gpu: Vec<String>,
        #[serde(default)]
        regions: Vec<String>,
        #[serde(default)]
        arch: Option<TargetArch>,
        #[serde(default)]
        snapshot_ttl_days: Option<u64>,
    },
    E2b {
        api_key: Option<SecretSource>,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
        #[serde(default)]
        sandbox_url: Option<String>,
        #[serde(default)]
        paused_retention_days: Option<u64>,
    },
    Sprites {
        #[serde(default)]
        token: Option<SecretSource>,
        #[serde(default)]
        api_url: Option<String>,
    },
    #[serde(rename = "instavm")]
    InstaVm {
        api_key: Option<SecretSource>,
        #[serde(default)]
        api_url: Option<String>,
        #[serde(default)]
        ssh_host: Option<String>,
    },
    Vercel {
        project: String,
        #[serde(default)]
        team: Option<String>,
        #[serde(default)]
        token: Option<SecretSource>,
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        arch: Option<TargetArch>,
        #[serde(default)]
        base_image: Option<String>,
        #[serde(default)]
        snapshot_expiration_days: Option<u64>,
        #[serde(default)]
        api_url: Option<String>,
    },
}

impl RigProviderConfig {
    /// Canonical lowercase **Provider** slug (`local`, `ssh`, `daytona`, `boat`,
    /// `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`, `vercel`).
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::Ssh { .. } => "ssh",
            Self::Daytona { .. } => "daytona",
            Self::Boat { .. } => "boat",
            Self::Cloudflare { .. } => "cloudflare",
            Self::Modal { .. } => "modal",
            Self::E2b { .. } => "e2b",
            Self::Sprites { .. } => "sprites",
            Self::InstaVm { .. } => "instavm",
            Self::Vercel { .. } => "vercel",
        }
    }
}

/// Resolved configuration for one **Rig** (`[rigs.<name>]` in `~/.config/offrig/config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RigConfig {
    pub name: String,
    pub provider: RigProviderConfig,
    pub allow_host_docker: bool,
    pub idle_minutes: Option<u64>,
    #[serde(default)]
    pub hold_cap_minutes: Option<u64>,
}

impl RigConfig {
    /// Implicit built-in `local` **Rig** used when `[rigs.local]` is not explicitly declared.
    pub fn implicit_local() -> Self {
        Self {
            name: "local".to_string(),
            provider: RigProviderConfig::Local { socket: None },
            allow_host_docker: false,
            idle_minutes: None,
            hold_cap_minutes: None,
        }
    }

    pub fn provider_kind(&self) -> &'static str {
        self.provider.kind_name()
    }

    /// Return `true` when this **Rig** runs on the local machine (`local` Provider).
    pub fn is_local(&self) -> bool {
        matches!(self.provider, RigProviderConfig::Local { .. })
    }

    /// Return `true` when this **Rig** targets a hosted cloud **Provider** with no host Docker socket.
    pub fn is_hosted_cloud(&self) -> bool {
        matches!(
            self.provider,
            RigProviderConfig::Daytona { .. }
                | RigProviderConfig::Boat { .. }
                | RigProviderConfig::Cloudflare { .. }
                | RigProviderConfig::Modal { .. }
                | RigProviderConfig::E2b { .. }
                | RigProviderConfig::Sprites { .. }
                | RigProviderConfig::InstaVm { .. }
                | RigProviderConfig::Vercel { .. }
        )
    }

    /// Return `true` when this **Rig** requires the local OpenSSH client binary (`ssh`).
    pub fn requires_ssh_client(&self) -> bool {
        matches!(
            self.provider,
            RigProviderConfig::Ssh { .. }
                | RigProviderConfig::Daytona { .. }
                | RigProviderConfig::Boat { .. }
                | RigProviderConfig::InstaVm { .. }
        )
    }

    /// Safe human/JSON summary of the Rig's endpoint (never leaks secret values).
    pub fn endpoint_summary(&self) -> String {
        match &self.provider {
            RigProviderConfig::Local { socket: Some(s) } => format!("unix://{s}"),
            RigProviderConfig::Local { socket: None } => "auto (local Docker/Podman)".to_string(),
            RigProviderConfig::Ssh { host, socket } => {
                let sock = socket.as_deref().unwrap_or(DEFAULT_SSH_DOCKER_SOCKET);
                format!("ssh://{host}{sock}")
            }
            RigProviderConfig::Daytona {
                api_key,
                api_url,
                target,
                ..
            } => {
                let url = api_url.as_deref().unwrap_or(DEFAULT_DAYTONA_API_URL);
                let key_desc = effective_daytona_api_key_source(api_key.as_ref()).descriptor();
                match target {
                    Some(t) => format!("{url} (target={t}, {key_desc})"),
                    None => format!("{url} ({key_desc})"),
                }
            }
            RigProviderConfig::Boat {
                api_key,
                api_url,
                org,
                machine_type,
                ..
            } => {
                let url = api_url.as_deref().unwrap_or(DEFAULT_BOAT_API_URL);
                let key_desc = effective_boat_api_key_source(api_key.as_ref()).descriptor();
                let mut parts = Vec::new();
                if let Some(o) = org {
                    parts.push(format!("org={o}"));
                }
                if let Some(mt) = machine_type {
                    parts.push(format!("type={}", mt.as_str()));
                }
                parts.push(key_desc);
                format!("{url} ({})", parts.join(", "))
            }
            RigProviderConfig::Cloudflare {
                url,
                token,
                cf_access_client_id,
                ..
            } => {
                let token_desc = effective_cloudflare_token_source(token.as_ref()).descriptor();
                if cf_access_client_id.is_some() {
                    format!("{url} ({token_desc}, cf-access)")
                } else {
                    format!("{url} ({token_desc})")
                }
            }
            RigProviderConfig::Modal {
                app,
                modal_environment,
                profile,
                server_url,
                token_id,
                token_secret,
                runtime,
                gpu,
                arch,
                ..
            } => {
                let url = server_url.as_deref().unwrap_or(DEFAULT_MODAL_SERVER_URL);
                let eff_app = app.as_deref().unwrap_or(DEFAULT_MODAL_APP);
                let mut parts = vec![format!("app={eff_app}")];
                if let Some(env_name) = modal_environment {
                    parts.push(format!("env={env_name}"));
                }
                if let Some(p) = profile {
                    parts.push(format!("profile={p}"));
                }
                if *runtime != ModalRuntime::Gvisor {
                    parts.push(format!("runtime={}", runtime.as_str()));
                }
                if !gpu.is_empty() {
                    parts.push(format!("gpu={}", gpu.join("|")));
                }
                if let Some(a) = arch {
                    parts.push(format!("arch={}", a.as_str()));
                }
                let (id_desc, sec_desc) =
                    crate::provider::modal::auth::describe_modal_credential_sources(
                        token_id.as_ref(),
                        token_secret.as_ref(),
                        profile.as_deref(),
                    );
                if id_desc == sec_desc {
                    parts.push(id_desc);
                } else {
                    parts.push(format!("{id_desc},{sec_desc}"));
                }
                format!("{url} ({})", parts.join(", "))
            }
            RigProviderConfig::E2b {
                api_key,
                domain,
                api_url,
                sandbox_url,
                paused_retention_days,
            } => {
                let dom = domain.as_deref().unwrap_or(DEFAULT_E2B_DOMAIN);
                let url = api_url
                    .clone()
                    .unwrap_or_else(|| format!("https://api.{dom}"));
                let key_desc = effective_e2b_api_key_source(api_key.as_ref()).descriptor();
                let mut parts = Vec::new();
                if domain.is_some() {
                    parts.push(format!("domain={dom}"));
                }
                if let Some(sb) = sandbox_url {
                    parts.push(format!("sandbox_url={sb}"));
                }
                if let Some(days) = paused_retention_days {
                    parts.push(format!("retention={days}d"));
                }
                parts.push(key_desc);
                format!("{url} ({})", parts.join(", "))
            }
            RigProviderConfig::Sprites { token, api_url } => {
                let url = api_url.as_deref().unwrap_or(DEFAULT_SPRITES_API_URL);
                let token_desc = effective_sprites_token_source(token.as_ref()).descriptor();
                format!("{url} ({token_desc})")
            }
            RigProviderConfig::InstaVm {
                api_key,
                api_url,
                ssh_host,
            } => {
                let url = api_url.as_deref().unwrap_or(DEFAULT_INSTAVM_API_URL);
                let key_desc = effective_instavm_api_key_source(api_key.as_ref()).descriptor();
                match ssh_host {
                    Some(host) => format!("{url} (ssh={host}, {key_desc})"),
                    None => format!("{url} ({key_desc})"),
                }
            }
            RigProviderConfig::Vercel {
                project,
                team,
                token,
                region,
                arch,
                api_url,
                ..
            } => {
                let url = api_url.as_deref().unwrap_or(DEFAULT_VERCEL_API_URL);
                let reg = region.as_deref().unwrap_or(DEFAULT_VERCEL_REGION);
                let tok_desc = effective_vercel_token_source(token.as_ref()).descriptor();
                let arch_suffix = arch
                    .map(|a| format!(", arch={}", a.as_str()))
                    .unwrap_or_default();
                match team {
                    Some(t) => {
                        format!(
                            "{url} (project={project}, team={t}, region={reg}{arch_suffix}, {tok_desc})"
                        )
                    }
                    None => {
                        format!("{url} (project={project}, region={reg}{arch_suffix}, {tok_desc})")
                    }
                }
            }
        }
    }

    /// Stable non-secret endpoint fingerprint used to key **Local daemon** provider caches
    /// and `DaemonPool` slots so config / `OFFRIG_CONFIG` / `DOCKER_HOST` /
    /// `DAYTONA_API_URL` / `DAYTONA_TARGET` / `BOAT_API_URL` / `BOAT_ORG` edits take effect
    /// immediately without restarting the daemon (never embeds resolved secret values).
    pub fn endpoint_fingerprint(&self, runtime_env: &ProviderRuntimeEnv) -> String {
        match &self.provider {
            RigProviderConfig::Local { socket: Some(s) } => format!("local:socket:{s}"),
            RigProviderConfig::Local { socket: None } => {
                if let Some(env_val) = runtime_env
                    .docker_host_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    format!("local:env:{env_val}")
                } else {
                    "local:auto".to_string()
                }
            }
            RigProviderConfig::Ssh { host, socket } => {
                let sock = socket.as_deref().unwrap_or(DEFAULT_SSH_DOCKER_SOCKET);
                format!("ssh:{host}:{sock}")
            }
            RigProviderConfig::Daytona {
                api_key,
                api_url,
                target,
                ..
            } => {
                let (eff_url, eff_target) =
                    resolve_daytona_endpoint(api_url.as_deref(), target.as_deref(), runtime_env)
                        .unwrap_or_else(|_| {
                            (
                                api_url
                                    .as_deref()
                                    .or(runtime_env.daytona_api_url_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(DEFAULT_DAYTONA_API_URL)
                                    .to_string(),
                                target
                                    .as_deref()
                                    .or(runtime_env.daytona_target_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string),
                            )
                        });
                let eff_target_str = eff_target.as_deref().unwrap_or("default");
                let key_desc = effective_daytona_api_key_source(api_key.as_ref()).descriptor();
                format!("daytona:{eff_url}:{eff_target_str}:{key_desc}")
            }
            RigProviderConfig::Boat {
                api_key,
                api_url,
                org,
                machine_type,
                no_env,
            } => {
                let (eff_url, eff_org) =
                    resolve_boat_endpoint(api_url.as_deref(), org.as_deref(), runtime_env)
                        .unwrap_or_else(|_| {
                            (
                                api_url
                                    .as_deref()
                                    .or(runtime_env.boat_api_url_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(DEFAULT_BOAT_API_URL)
                                    .to_string(),
                                org.as_deref()
                                    .or(runtime_env.boat_org_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string),
                            )
                        });
                let eff_org_str = eff_org.as_deref().unwrap_or("personal");
                let mt = machine_type.unwrap_or_default().as_str();
                let idle = self
                    .idle_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                let key_desc = effective_boat_api_key_source(api_key.as_ref()).descriptor();
                format!("boat:{eff_url}:{eff_org_str}:{mt}:noenv={no_env}:idle={idle}:{key_desc}")
            }
            RigProviderConfig::Cloudflare {
                url,
                token,
                cf_access_client_id,
                cf_access_client_secret,
                default_disk_mib,
            } => {
                let token_desc = effective_cloudflare_token_source(token.as_ref()).descriptor();
                let id_desc = cf_access_client_id
                    .as_ref()
                    .map(SecretSource::descriptor)
                    .unwrap_or_else(|| "none".to_string());
                let sec_desc = cf_access_client_secret
                    .as_ref()
                    .map(SecretSource::descriptor)
                    .unwrap_or_else(|| "none".to_string());
                let disk = default_disk_mib.unwrap_or(DEFAULT_CLOUDFLARE_DISK_MIB);
                format!("cloudflare:{url}:{token_desc}:{id_desc}:{sec_desc}:d{disk}")
            }
            RigProviderConfig::Modal {
                app,
                modal_environment,
                profile,
                server_url,
                token_id,
                token_secret,
                runtime,
                gpu,
                regions,
                arch,
                snapshot_ttl_days,
            } => {
                let eff_app = app.as_deref().unwrap_or(DEFAULT_MODAL_APP);
                let (eff_url, eff_env_opt, eff_profile_opt) =
                    crate::provider::modal::auth::resolve_modal_non_secret_endpoint(
                        server_url.as_deref(),
                        modal_environment.as_deref(),
                        profile.as_deref(),
                        runtime_env,
                    );
                let eff_env = eff_env_opt.as_deref().unwrap_or("default");
                let eff_profile = eff_profile_opt.as_deref();
                let eff_cfg_path = runtime_env
                    .modal_config_path_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default");
                let (id_desc, sec_desc) =
                    crate::provider::modal::auth::describe_modal_credential_sources(
                        token_id.as_ref(),
                        token_secret.as_ref(),
                        eff_profile,
                    );
                let gpus = gpu.join(",");
                let regs = regions.join(",");
                let arch_str = arch.map(TargetArch::as_str).unwrap_or("x86_64");
                let ttl_str = snapshot_ttl_days
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "none".to_string());
                let idle_str = self
                    .idle_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                let hold_str = self
                    .hold_cap_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                format!(
                    "modal:{eff_url}:app={eff_app}:env={eff_env}:prof={}:cfg={eff_cfg_path}:rt={}:gpu={gpus}:reg={regs}:arch={arch_str}:ttl={ttl_str}:idle={idle_str}:hold={hold_str}:{id_desc}:{sec_desc}",
                    eff_profile.unwrap_or("default"),
                    runtime.as_str(),
                )
            }
            RigProviderConfig::E2b {
                api_key,
                domain,
                api_url,
                sandbox_url,
                paused_retention_days,
            } => {
                let (eff_domain, eff_api_url, eff_sandbox_url) = resolve_e2b_endpoint(
                    domain.as_deref(),
                    api_url.as_deref(),
                    sandbox_url.as_deref(),
                    runtime_env,
                )
                .unwrap_or_else(|_| {
                    let d = domain
                        .as_deref()
                        .or(runtime_env.e2b_domain_env.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(DEFAULT_E2B_DOMAIN)
                        .to_string();
                    let a = api_url
                        .as_deref()
                        .or(runtime_env.e2b_api_url_env.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("https://api.{d}"));
                    let s = sandbox_url
                        .as_deref()
                        .or(runtime_env.e2b_sandbox_url_env.as_deref())
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string);
                    (d, a, s)
                });
                let sb = eff_sandbox_url.as_deref().unwrap_or("default");
                let ret = paused_retention_days
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "indefinite".to_string());
                let idle = self
                    .idle_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                let key_desc = effective_e2b_api_key_source(api_key.as_ref()).descriptor();
                format!("e2b:{eff_domain}:{eff_api_url}:{sb}:ret={ret}:idle={idle}:{key_desc}")
            }
            RigProviderConfig::Sprites { token, api_url } => {
                let eff_url = resolve_sprites_endpoint(api_url.as_deref(), runtime_env)
                    .unwrap_or_else(|_| {
                        api_url
                            .as_deref()
                            .or(runtime_env.sprites_api_url_env.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(DEFAULT_SPRITES_API_URL)
                            .to_string()
                    });
                let token_desc = effective_sprites_token_source(token.as_ref()).descriptor();
                format!("sprites:{eff_url}:{token_desc}")
            }
            RigProviderConfig::InstaVm {
                api_key,
                api_url,
                ssh_host,
            } => {
                let (eff_url, eff_ssh) =
                    resolve_instavm_endpoint(api_url.as_deref(), ssh_host.as_deref(), runtime_env)
                        .unwrap_or_else(|_| {
                            (
                                api_url
                                    .as_deref()
                                    .or(runtime_env.instavm_api_url_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(DEFAULT_INSTAVM_API_URL)
                                    .to_string(),
                                ssh_host
                                    .as_deref()
                                    .or(runtime_env.instavm_ssh_host_env.as_deref())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(DEFAULT_INSTAVM_SSH_HOST)
                                    .to_string(),
                            )
                        });
                let idle = self
                    .idle_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                let key_desc = effective_instavm_api_key_source(api_key.as_ref()).descriptor();
                format!("instavm:{eff_url}:{eff_ssh}:idle={idle}:{key_desc}")
            }
            RigProviderConfig::Vercel {
                project,
                team,
                token,
                region,
                arch,
                base_image,
                snapshot_expiration_days,
                api_url,
            } => {
                let (eff_url, eff_team, eff_region, eff_img) = resolve_vercel_endpoint(
                    api_url.as_deref(),
                    team.as_deref(),
                    region.as_deref(),
                    base_image.as_deref(),
                    runtime_env,
                )
                .unwrap_or_else(|_| {
                    (
                        api_url
                            .as_deref()
                            .or(runtime_env.vercel_api_url_env.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(DEFAULT_VERCEL_API_URL)
                            .to_string(),
                        team.as_deref()
                            .or(runtime_env.vercel_team_env.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        region
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(DEFAULT_VERCEL_REGION)
                            .to_string(),
                        base_image
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(DEFAULT_VERCEL_BASE_IMAGE)
                            .to_string(),
                    )
                });
                let idle = self
                    .idle_minutes
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "default".to_string());
                let exp =
                    snapshot_expiration_days.unwrap_or(DEFAULT_VERCEL_SNAPSHOT_EXPIRATION_DAYS);
                let team_str = eff_team.as_deref().unwrap_or("-");
                let arch_str = arch.map(|a| a.as_str()).unwrap_or("x86_64");
                let tok_desc = effective_vercel_token_source(token.as_ref()).descriptor();
                format!(
                    "vercel:{eff_url}:{project}:{team_str}:{eff_region}:arch={arch_str}:{eff_img}:exp={exp}:idle={idle}:{tok_desc}"
                )
            }
        }
    }
}

/// Resolve and validate effective Vercel `(api_url, team, region, base_image)` applying explicit
/// Rig fields, caller environment fallbacks (`OFFRIG_VERCEL_API_URL`, `OFFRIG_VERCEL_TEAM_ID` /
/// `VERCEL_TEAM_ID`), and defaults.
pub fn resolve_vercel_endpoint(
    api_url: Option<&str>,
    team: Option<&str>,
    region: Option<&str>,
    base_image: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<(String, Option<String>, String, String), OffrigError> {
    let eff_url = match api_url {
        Some(u) => normalize_vercel_api_url(u).map_err(OffrigError::Config)?,
        None => match runtime_env
            .vercel_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_vercel_api_url(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_VERCEL_API_URL}: {msg}"))
            })?,
            None => DEFAULT_VERCEL_API_URL.to_string(),
        },
    };
    let eff_team = match team {
        Some(t) => Some(validate_vercel_team(t).map_err(OffrigError::Config)?),
        None => match runtime_env
            .vercel_team_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_vercel_team(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_VERCEL_TEAM_ID}: {msg}"))
            })?),
            None => None,
        },
    };
    let eff_region = match region {
        Some(r) => validate_vercel_region(r).map_err(OffrigError::Config)?,
        None => DEFAULT_VERCEL_REGION.to_string(),
    };
    let eff_base_image = match base_image {
        Some(img) => validate_vercel_base_image(img).map_err(OffrigError::Config)?,
        None => DEFAULT_VERCEL_BASE_IMAGE.to_string(),
    };
    Ok((eff_url, eff_team, eff_region, eff_base_image))
}

/// Resolve and validate effective E2B `(domain, api_url, sandbox_url)` applying explicit Rig
/// fields, caller environment fallbacks (`E2B_DOMAIN` / `E2B_API_URL` / `E2B_SANDBOX_URL`),
/// and defaults.
pub fn resolve_e2b_endpoint(
    domain: Option<&str>,
    api_url: Option<&str>,
    sandbox_url: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<(String, String, Option<String>), OffrigError> {
    let eff_domain = match domain {
        Some(d) => validate_e2b_domain(d).map_err(OffrigError::Config)?,
        None => match runtime_env
            .e2b_domain_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => validate_e2b_domain(raw)
                .map_err(|msg| OffrigError::Config(format!("invalid {ENV_E2B_DOMAIN}: {msg}")))?,
            None => DEFAULT_E2B_DOMAIN.to_string(),
        },
    };
    let eff_api_url = match api_url {
        Some(u) => normalize_e2b_api_url(u).map_err(OffrigError::Config)?,
        None => match runtime_env
            .e2b_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_e2b_api_url(raw)
                .map_err(|msg| OffrigError::Config(format!("invalid {ENV_E2B_API_URL}: {msg}")))?,
            None => format!("https://api.{eff_domain}"),
        },
    };
    let eff_sandbox_url = match sandbox_url {
        Some(u) => Some(normalize_e2b_sandbox_url(u).map_err(OffrigError::Config)?),
        None => match runtime_env
            .e2b_sandbox_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(normalize_e2b_sandbox_url(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_E2B_SANDBOX_URL}: {msg}"))
            })?),
            None => None,
        },
    };
    Ok((eff_domain, eff_api_url, eff_sandbox_url))
}

/// Resolve and validate effective Fly Sprites `api_url` applying explicit Rig fields,
/// caller environment fallback (`SPRITES_API_URL`), and default (`https://api.sprites.dev`).
pub fn resolve_sprites_endpoint(
    api_url: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<String, OffrigError> {
    match api_url {
        Some(u) => normalize_sprites_api_url(u).map_err(OffrigError::Config),
        None => match runtime_env
            .sprites_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_sprites_api_url(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_SPRITES_API_URL}: {msg}"))
            }),
            None => Ok(DEFAULT_SPRITES_API_URL.to_string()),
        },
    }
}

/// Resolve and validate effective InstaVM `(api_url, ssh_host)` applying explicit Rig fields,
/// caller environment fallbacks (`INSTAVM_API_URL` / `INSTAVM_SSH_HOST`), and defaults.
pub fn resolve_instavm_endpoint(
    api_url: Option<&str>,
    ssh_host: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<(String, String), OffrigError> {
    let eff_url = match api_url {
        Some(u) => normalize_instavm_api_url(u).map_err(OffrigError::Config)?,
        None => match runtime_env
            .instavm_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_instavm_api_url(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_INSTAVM_API_URL}: {msg}"))
            })?,
            None => DEFAULT_INSTAVM_API_URL.to_string(),
        },
    };
    let eff_ssh = match ssh_host {
        Some(h) => validate_instavm_ssh_host(h).map_err(OffrigError::Config)?,
        None => match runtime_env
            .instavm_ssh_host_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => validate_instavm_ssh_host(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_INSTAVM_SSH_HOST}: {msg}"))
            })?,
            None => DEFAULT_INSTAVM_SSH_HOST.to_string(),
        },
    };
    Ok((eff_url, eff_ssh))
}

/// Resolve and validate effective `boat.dev` `(api_url, org)` applying explicit Rig fields,
/// caller environment fallbacks (`BOAT_API_URL` / `BOAT_ORG`), and defaults.
pub fn resolve_boat_endpoint(
    api_url: Option<&str>,
    org: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<(String, Option<String>), OffrigError> {
    let eff_url = match api_url {
        Some(u) => normalize_boat_api_url(u).map_err(OffrigError::Config)?,
        None => match runtime_env
            .boat_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_boat_api_url(raw)
                .map_err(|msg| OffrigError::Config(format!("invalid {ENV_BOAT_API_URL}: {msg}")))?,
            None => DEFAULT_BOAT_API_URL.to_string(),
        },
    };
    let eff_org = match org {
        Some(o) => Some(validate_boat_org(o).map_err(OffrigError::Config)?),
        None => match runtime_env
            .boat_org_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                validate_boat_org(raw)
                    .map_err(|msg| OffrigError::Config(format!("invalid {ENV_BOAT_ORG}: {msg}")))?,
            ),
            None => None,
        },
    };
    Ok((eff_url, eff_org))
}

/// Resolve and validate effective Daytona `(api_url, target)` applying explicit Rig fields,
/// caller environment fallbacks (`DAYTONA_API_URL` / `DAYTONA_TARGET`), and defaults.
pub fn resolve_daytona_endpoint(
    api_url: Option<&str>,
    target: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> Result<(String, Option<String>), OffrigError> {
    let eff_url = match api_url {
        Some(u) => normalize_daytona_api_url(u).map_err(OffrigError::Config)?,
        None => match runtime_env
            .daytona_api_url_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_daytona_api_url(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_DAYTONA_API_URL}: {msg}"))
            })?,
            None => DEFAULT_DAYTONA_API_URL.to_string(),
        },
    };
    let eff_target = match target {
        Some(t) => Some(validate_daytona_target(t).map_err(OffrigError::Config)?),
        None => match runtime_env
            .daytona_target_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_daytona_target(raw).map_err(|msg| {
                OffrigError::Config(format!("invalid {ENV_DAYTONA_TARGET}: {msg}"))
            })?),
            None => None,
        },
    };
    Ok((eff_url, eff_target))
}

/// One parsed `[run].ports` mapping (`local:remote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortMapping {
    pub local: u16,
    pub remote: u16,
}

/// One resolved `[run.env]` map directive after `false`-drop merging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvDirective {
    Passthrough,
    Literal { value: String },
}

/// Resolved `[run]` section after merging all layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRunConfig {
    pub docker: DockerMode,
    /// Whether `docker = "host"` was explicitly authorized in user-global config
    /// (`~/.config/offrig/config.toml`) or gitignored `offrig.local.toml`.
    #[serde(default)]
    pub docker_authorized_locally: bool,
    pub secrets: Vec<String>,
    pub ports: Vec<PortMapping>,
    pub env: BTreeMap<String, EnvDirective>,
}

/// Resolved local-only `[git]` section after merging `~/.config/offrig/config.toml` and
/// `offrig.local.toml` (`ADR-0005`, `ADR-0014`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedGitConfig {
    pub credential_hosts: Vec<String>,
}

/// Routing policy for opt-in **Shims** (`ADR-0015`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimMode {
    #[default]
    Auto,
    Always,
    Off,
}

impl ShimMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Off => "off",
        }
    }

    pub fn parse_config_str(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "off" => Ok(Self::Off),
            other => Err(format!(
                "invalid shim mode `{other}` (expected \"auto\", \"always\", or \"off\")"
            )),
        }
    }
}

/// Validated finite positive CPU load ratio (`(0.0, 100.0]`) supporting `Eq` for
/// `ResolvedConfig` comparisons and round-trip serialization.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LoadRatio(f64);

impl LoadRatio {
    pub fn new(raw: f64) -> Result<Self, String> {
        if !raw.is_finite() || raw <= 0.0 || raw > MAX_SHIM_LOAD_RATIO {
            return Err(format!(
                "`shim.routing.max_load_ratio` ({raw}) must be finite and in (0.0, {MAX_SHIM_LOAD_RATIO}]"
            ));
        }
        Ok(Self(raw))
    }

    pub fn value(self) -> f64 {
        self.0
    }
}

impl Default for LoadRatio {
    fn default() -> Self {
        Self(DEFAULT_SHIM_MAX_LOAD_RATIO)
    }
}

impl PartialEq for LoadRatio {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for LoadRatio {}

/// Load-aware spillover thresholds under `[shim.routing]` (`ADR-0015`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimRoutingConfig {
    pub max_local_concurrent: usize,
    pub max_load_ratio: LoadRatio,
    pub min_free_memory_percent: u8,
}

impl Default for ShimRoutingConfig {
    fn default() -> Self {
        Self {
            max_local_concurrent: DEFAULT_SHIM_MAX_LOCAL_CONCURRENT,
            max_load_ratio: LoadRatio::default(),
            min_free_memory_percent: DEFAULT_SHIM_MIN_FREE_MEMORY_PERCENT,
        }
    }
}

/// Per-command override under `[shim.commands.<cmd>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimCommandConfig {
    pub mode: ShimMode,
}

/// Origin of an effective **Shim** routing mode reported by `offrig shim ls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimModeSource {
    #[default]
    Default,
    UserConfig,
    LocalConfig,
    CommandConfig,
    EnvOverride,
    InSandbox,
}

impl ShimModeSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::UserConfig => "user_config",
            Self::LocalConfig => "local_config",
            Self::CommandConfig => "command_config",
            Self::EnvOverride => "env_override",
            Self::InSandbox => "in_sandbox",
        }
    }
}

/// Resolved local-only `[shim]` section after merging `~/.config/offrig/config.toml` and
/// `offrig.local.toml` (`ADR-0005`, `ADR-0015`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimConfig {
    pub mode: ShimMode,
    #[serde(default)]
    pub mode_source: ShimModeSource,
    pub quiet: bool,
    pub routing: ShimRoutingConfig,
    pub commands: BTreeMap<String, ShimCommandConfig>,
}

/// Validate a **Shim** command name (`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`) and reject
/// forbidden infrastructure commands (`offrig`, `offrigd`, `sh`, `ssh`, `git`).
pub fn validate_shim_command_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(format!(
            "invalid shim command name `{name}` (must be 1..=64 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9._+-]*`)"
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid shim command name `{name}` (must start with an ASCII letter or digit)"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(format!(
            "invalid shim command name `{name}` (only ASCII letters, digits, `.`, `_`, `+`, and `-` are allowed)"
        ));
    }
    if FORBIDDEN_SHIM_COMMANDS.contains(&name) {
        return Err(format!(
            "refusing to shim forbidden command `{name}` (protected commands: {})",
            FORBIDDEN_SHIM_COMMANDS.join(", ")
        ));
    }
    Ok(())
}

/// Normalize a `[git].credential_hosts` hostname (lowercase, strip default `:443` / `:80`).
pub fn normalize_credential_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`git.credential_hosts` entry must not be empty".to_string());
    }
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('@') {
        return Err(format!(
            "invalid `git.credential_hosts` entry `{trimmed}`: specify a hostname (optional `:port`), not a URL or path"
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid `git.credential_hosts` entry `{trimmed}`: must not contain whitespace or control characters"
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let normalized = if let Some(host) = lower.strip_suffix(":443") {
        host.to_string()
    } else if let Some(host) = lower.strip_suffix(":80") {
        host.to_string()
    } else {
        lower
    };
    if normalized.is_empty() || normalized.starts_with(':') {
        return Err(format!(
            "invalid `git.credential_hosts` entry `{trimmed}`: missing hostname"
        ));
    }
    Ok(normalized)
}

/// Resolved user-global `[update]` section from `~/.config/offrig/config.toml` (`ADR-0022`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedUpdateConfig {
    pub notify: bool,
}

impl Default for ResolvedUpdateConfig {
    fn default() -> Self {
        Self { notify: true }
    }
}

/// Resolved user-global `[telemetry]` section from `~/.config/offrig/config.toml` (`ADR-0023`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTelemetryConfig {
    pub enabled: bool,
    pub usage: bool,
    pub errors: bool,
}

impl Default for ResolvedTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            usage: true,
            errors: true,
        }
    }
}

impl ResolvedTelemetryConfig {
    /// Normalize raw optional `[telemetry]` fields into consistent effective channel flags.
    pub fn from_raw(enabled: Option<bool>, usage: Option<bool>, errors: Option<bool>) -> Self {
        let enabled_flag = enabled.unwrap_or(true);
        let usage_flag = if enabled_flag {
            usage.unwrap_or(true)
        } else {
            false
        };
        let errors_flag = if enabled_flag {
            errors.unwrap_or(true)
        } else {
            false
        };
        Self {
            enabled: enabled_flag && (usage_flag || errors_flag),
            usage: usage_flag,
            errors: errors_flag,
        }
    }
}

/// Fully merged and validated configuration for a **Worktree**.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedConfig {
    pub layers: LoadedConfigLayers,
    pub default_rig: Option<String>,
    pub repo_rig: Option<String>,
    pub local_rig: Option<String>,
    #[serde(default)]
    pub rigs: BTreeMap<String, RigConfig>,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSource>,
    #[serde(default)]
    pub git: ResolvedGitConfig,
    #[serde(default)]
    pub shim: ShimConfig,
    #[serde(default)]
    pub update: ResolvedUpdateConfig,
    #[serde(default)]
    pub telemetry: ResolvedTelemetryConfig,
    pub env: ResolvedEnvConfig,
    pub deps: ResolvedDepsConfig,
    pub sync: ResolvedSyncConfig,
    pub resources: ResolvedResourcesConfig,
    pub run: ResolvedRunConfig,
}

impl ResolvedConfig {
    /// Load and merge the 3 configuration layers using process environment variables.
    pub fn load(worktree_root: &Path) -> Result<Self, OffrigError> {
        Self::load_with_env(worktree_root, |k| std::env::var(k).ok())
    }

    /// Load only the user-global layer (`~/.config/offrig/config.toml` or `OFFRIG_CONFIG`),
    /// working with or without a **Worktree** (used by `offrig rig`).
    pub fn load_user_only() -> Result<Self, OffrigError> {
        Self::load_user_only_with_env(|k| std::env::var(k).ok())
    }

    /// Load only the user-global layer using a custom environment lookup.
    pub fn load_user_only_with_env<F>(mut env_lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let user_path = resolve_user_config_path(&mut env_lookup)?;
        let mut merger = ConfigLayerMerger::default();
        if let Some((path, required)) = user_path {
            let content = read_config_file(&path, required)?;
            if let Some(src) = content {
                let parsed: UserConfigFile = parse_toml_spanned(&path, &src)?;
                validate_user_config(&path, &src, &parsed)?;
                merger.layers.user_global = Some(path.clone());
                merger.apply_user(&path, &src, parsed)?;
            }
        }
        merger.finish()
    }

    /// Resolve the user-global `config.toml` path to write to (allows a non-existent
    /// target file even when `OFFRIG_CONFIG` is set).
    pub fn user_config_write_path() -> Result<PathBuf, OffrigError> {
        Self::user_config_write_path_with_env(|k| std::env::var(k).ok())
    }

    /// Resolve the user-global `config.toml` write path with a custom environment lookup.
    pub fn user_config_write_path_with_env<F>(mut env_lookup: F) -> Result<PathBuf, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if let Some(explicit) = env_lookup(ENV_OFFRIG_CONFIG) {
            let trimmed = explicit.trim();
            if trimmed.is_empty() {
                return Err(OffrigError::Config(format!(
                    "{ENV_OFFRIG_CONFIG} is set but empty; unset it or point it to a config file"
                )));
            }
            return Ok(PathBuf::from(trimmed));
        }
        if let Some(xdg) = env_lookup("XDG_CONFIG_HOME") {
            let p = PathBuf::from(&xdg);
            if p.is_absolute() {
                return Ok(p.join("offrig").join("config.toml"));
            }
        }
        if let Some(home) = env_lookup("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("offrig")
                .join("config.toml"));
        }
        Err(OffrigError::Config(
            "cannot determine user config path: neither `OFFRIG_CONFIG`, absolute \
             `XDG_CONFIG_HOME`, nor `HOME` is set"
                .to_string(),
        ))
    }

    /// Load and merge the 3 configuration layers with a custom environment lookup
    /// (enabling deterministic unit and integration tests without mutating process env).
    pub fn load_with_env<F>(worktree_root: &Path, mut env_lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let user_path = resolve_user_config_path(&mut env_lookup)?;
        let repo_path = worktree_root.join("offrig.toml");
        let local_path = worktree_root.join("offrig.local.toml");

        let mut merger = ConfigLayerMerger::default();

        if let Some((path, required)) = user_path {
            let content = read_config_file(&path, required)?;
            if let Some(src) = content {
                let parsed: UserConfigFile = parse_toml_spanned(&path, &src)?;
                validate_user_config(&path, &src, &parsed)?;
                merger.layers.user_global = Some(path.clone());
                merger.apply_user(&path, &src, parsed)?;
            }
        }

        if let Some(src) = read_config_file(&repo_path, false)? {
            let parsed: RepoConfigFile = parse_toml_spanned(&repo_path, &src)?;
            validate_repo_config(&repo_path, &src, &parsed)?;
            merger.layers.repo = Some(repo_path.clone());
            merger.apply_repo(&repo_path, &src, parsed)?;
        }

        if let Some(src) = read_config_file(&local_path, false)? {
            let parsed: LocalRepoConfigFile = parse_toml_spanned(&local_path, &src)?;
            validate_local_repo_config(&local_path, &src, &parsed)?;
            merger.layers.local_override = Some(local_path.clone());
            merger.apply_local_repo(&local_path, &src, parsed)?;
        }

        merger.finish()
    }

    /// Resolve effective **Rig** name in strict precedence order:
    /// CLI `--rig` → `offrig.local.toml` → `offrig.toml` → `config.toml default_rig` → `"local"`.
    pub fn effective_rig(&self, cli_rig: Option<&str>) -> String {
        cli_rig
            .map(str::to_owned)
            .or_else(|| self.local_rig.clone())
            .or_else(|| self.repo_rig.clone())
            .or_else(|| self.default_rig.clone())
            .unwrap_or_else(|| "local".to_string())
    }

    /// Resolve a **Rig** by name, falling back to the implicit built-in `local` **Rig**
    /// when `[rigs.local]` is absent.
    pub fn resolve_rig(&self, name: &str) -> Result<RigConfig, OffrigError> {
        if let Some(rig) = self.rigs.get(name) {
            return Ok(rig.clone());
        }
        if name == "local" {
            return Ok(RigConfig::implicit_local());
        }
        Err(OffrigError::Config(format!(
            "unknown Rig `{name}` (run `offrig rig ls` to list configured Rigs or \
             `offrig rig add {name} ...` to configure it)"
        )))
    }

    /// Resolve a **Rig** for active operations (status, snap, sandbox, sync pull).
    pub fn resolve_active_rig(&self, effective_rig: &str) -> Result<RigConfig, OffrigError> {
        self.resolve_rig(effective_rig)
    }

    /// Enforce activation and ADR-0005 trust-boundary guards for every
    /// build/create/run entrypoint (`run`, `shell`, `snap build`, `sandbox reset`,
    /// `snap rollback`, `sandbox forward`).
    pub fn validate_run_activation(&self, effective_rig: &str) -> Result<RigConfig, OffrigError> {
        self.validate_run_activation_with_cli(effective_rig, None)
    }

    /// Same as [`Self::validate_run_activation`], with an optional explicit CLI `--rig`
    /// override so local CLI selection can authorize a repo-selected `rig` + `docker = "host"`.
    pub fn validate_run_activation_with_cli(
        &self,
        effective_rig: &str,
        cli_rig: Option<&str>,
    ) -> Result<RigConfig, OffrigError> {
        let rig = self.resolve_active_rig(effective_rig)?;
        if self.run.docker == DockerMode::Host {
            if rig.is_hosted_cloud() {
                let provider_label = match rig.provider {
                    RigProviderConfig::Daytona { .. } => "Daytona",
                    RigProviderConfig::Boat { .. } => "Boat",
                    RigProviderConfig::Cloudflare { .. } => "Cloudflare",
                    RigProviderConfig::Modal { .. } => "Modal",
                    RigProviderConfig::E2b { .. } => "E2B",
                    RigProviderConfig::Sprites { .. } => "Sprites",
                    RigProviderConfig::InstaVm { .. } => "InstaVM",
                    RigProviderConfig::Vercel { .. } => "Vercel",
                    _ => rig.provider_kind(),
                };
                return Err(OffrigError::Config(format!(
                    "`run.docker = \"host\"` is not supported on {provider_label} Rig `{}` \
                     (hosted cloud Sandboxes have no host Docker socket; use `docker = \"dind\"` \
                     or target a `local`/`ssh` Rig)",
                    rig.name
                )));
            }
            if !rig.allow_host_docker {
                return Err(OffrigError::Config(format!(
                    "`run.docker = \"host\"` is blocked on Rig `{}` because `allow_host_docker` is \
                     not enabled (ADR-0005); opt in under `[rigs.{}]` with `allow_host_docker = true` \
                     in `~/.config/offrig/config.toml`",
                    rig.name, rig.name
                )));
            }
            let repo_selected_rig = self.repo_rig.as_deref() == Some(effective_rig);
            let rig_authorized_locally = cli_rig == Some(effective_rig)
                || self.local_rig.as_deref() == Some(effective_rig)
                || self.default_rig.as_deref() == Some(effective_rig);
            if repo_selected_rig && !rig_authorized_locally && !self.run.docker_authorized_locally {
                return Err(OffrigError::Config(format!(
                    "`run.docker = \"host\"` on Rig `{}` is blocked because checked-in `offrig.toml` \
                     selected both `rig = \"{}\"` and `run.docker = \"host\"` (ADR-0005); authorize \
                     locally by passing `--rig {}`, setting `rig = \"{}\"` or `[run] docker = \"host\"` \
                     in gitignored `offrig.local.toml`, or configuring `default_rig = \"{}\"` / \
                     `[defaults.run] docker = \"host\"` in `~/.config/offrig/config.toml`",
                    rig.name, rig.name, rig.name, rig.name, rig.name
                )));
            }
        }
        if matches!(rig.provider, RigProviderConfig::Boat { .. }) {
            let eff_idle = self.effective_idle_minutes(&rig);
            if eff_idle > MAX_BOAT_IDLE_MINUTES {
                return Err(OffrigError::Config(format!(
                    "`idle_minutes = {eff_idle}` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes \
                     (30 days; adjust `[resources].idle_minutes` or `[rigs.{}].idle_minutes`, or set `0` to disable auto-stop)",
                    rig.name
                )));
            }
        }
        if matches!(rig.provider, RigProviderConfig::Modal { .. }) {
            let eff_idle = self.effective_idle_minutes(&rig);
            if eff_idle > MAX_MODAL_IDLE_MINUTES {
                return Err(OffrigError::Config(format!(
                    "`idle_minutes = {eff_idle}` exceeds Modal maximum of {MAX_MODAL_IDLE_MINUTES} minutes \
                     (24 hours; adjust `[resources].idle_minutes` or `[rigs.{}].idle_minutes`, or set `0` to disable idle stop)",
                    rig.name
                )));
            }
        }
        if matches!(rig.provider, RigProviderConfig::E2b { .. }) {
            let eff_idle = self.effective_idle_minutes(&rig);
            validate_e2b_idle_minutes(eff_idle, &rig.name).map_err(OffrigError::Config)?;
        }
        if matches!(rig.provider, RigProviderConfig::InstaVm { .. }) {
            let eff_idle = self.effective_idle_minutes(&rig);
            validate_instavm_idle_minutes(eff_idle, &rig.name).map_err(OffrigError::Config)?;
        }
        if matches!(rig.provider, RigProviderConfig::Vercel { .. }) {
            let eff_idle = self.effective_idle_minutes(&rig);
            validate_vercel_idle_minutes(eff_idle, &rig.name).map_err(OffrigError::Config)?;
        }
        Ok(rig)
    }

    /// Compute effective `idle_minutes` following ADR-0014 / ADR-0017 / ADR-0018 / ADR-0025 precedence:
    /// `[resources].idle_minutes` → `[rigs.<name>].idle_minutes` → Rig default (`30` local / `15` remote / `5` modal & vercel / `2` cloudflare).
    pub fn effective_idle_minutes(&self, rig: &RigConfig) -> u64 {
        let default = match rig.provider {
            RigProviderConfig::Local { .. } => DEFAULT_LOCAL_IDLE_MINUTES,
            RigProviderConfig::Ssh { .. }
            | RigProviderConfig::Daytona { .. }
            | RigProviderConfig::Boat { .. }
            | RigProviderConfig::E2b { .. }
            | RigProviderConfig::Sprites { .. }
            | RigProviderConfig::InstaVm { .. } => DEFAULT_REMOTE_IDLE_MINUTES,
            RigProviderConfig::Cloudflare { .. } => DEFAULT_CLOUDFLARE_IDLE_MINUTES,
            RigProviderConfig::Modal { .. } => DEFAULT_MODAL_IDLE_MINUTES,
            RigProviderConfig::Vercel { .. } => DEFAULT_VERCEL_IDLE_MINUTES,
        };
        self.resources
            .idle_minutes
            .or(rig.idle_minutes)
            .unwrap_or(default)
    }

    /// Compute effective **Hold cap** minutes (`[resources].hold_cap_minutes` →
    /// `[rigs.<name>].hold_cap_minutes` → default `60`; `0` inherits `idle_minutes`).
    pub fn effective_hold_cap_minutes(&self, rig: &RigConfig) -> u64 {
        let raw = self
            .resources
            .hold_cap_minutes
            .or(rig.hold_cap_minutes)
            .unwrap_or(DEFAULT_HOLD_CAP_MINUTES);
        if raw == 0 {
            self.effective_idle_minutes(rig)
        } else {
            raw
        }
    }

    /// Compute the [`offrig_protocol::RuntimePolicy`] pushed to `offrigd supervisor`.
    pub fn effective_runtime_policy(&self, rig: &RigConfig) -> offrig_protocol::RuntimePolicy {
        offrig_protocol::RuntimePolicy {
            idle_minutes: self.effective_idle_minutes(rig),
            hold_cap_minutes: self.effective_hold_cap_minutes(rig),
            memory_guard: self.resources.to_memory_guard_config(),
        }
    }

    /// Merge `[run].secrets` with repeatable CLI `--secret <NAME>` flags, validating name-only syntax.
    pub fn effective_secret_names(
        &self,
        cli_secrets: &[String],
    ) -> Result<Vec<String>, OffrigError> {
        let mut names = self.run.secrets.clone();
        for raw in cli_secrets {
            validate_cli_secret_name(raw)?;
            if !names.iter().any(|n| n == raw) {
                names.push(raw.clone());
            }
        }
        Ok(names)
    }

    /// Resolve the final remote environment variables from `[run.env]` overlaid by CLI `-e` flags.
    pub fn resolve_run_env<F>(
        &self,
        cli_env_flags: &[String],
        mut lookup: F,
    ) -> Result<Vec<(String, String)>, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut ordered: Vec<(String, String)> = Vec::new();
        for (key, directive) in &self.run.env {
            let resolved = match directive {
                EnvDirective::Passthrough => lookup(key),
                EnvDirective::Literal { value } => Some(value.clone()),
            };
            if let Some(val) = resolved {
                ordered.push((key.clone(), val));
            }
        }

        let cli_pairs = resolve_env_flags(cli_env_flags, lookup)?;
        for (key, val) in cli_pairs {
            if let Some(existing) = ordered.iter_mut().find(|(k, _)| k == &key) {
                existing.1 = val;
            } else {
                ordered.push((key, val));
            }
        }
        Ok(ordered)
    }
}

/// Validate a CLI `--secret <NAME>` argument (strictly name-only, rejecting `NAME=VALUE`).
pub fn validate_cli_secret_name(name: &str) -> Result<(), OffrigError> {
    if name.is_empty() {
        return Err(OffrigError::Cli(
            "`--secret` requires a non-empty secret name".to_string(),
        ));
    }
    if name.contains('=') {
        return Err(OffrigError::Cli(
            "`--secret` accepts a secret name only (never `NAME=VALUE`, which would expose \
             secrets in process arguments and shell history); define `[secrets.<NAME>]` in \
             `~/.config/offrig/config.toml` or `offrig.local.toml` and pass `--secret <NAME>`"
                .to_string(),
        ));
    }
    if name.contains('\0')
        || name.contains('!')
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(OffrigError::Cli(format!(
            "invalid secret name `{name}` for `--secret` (must not contain whitespace, `!`, or control characters)"
        )));
    }
    Ok(())
}

/// Reject any environment variable key that collides with an injected secret name so a
/// plain `[run.env]` / `-e` value cannot silently shadow or be shadowed by a secret.
pub fn validate_env_secret_collisions(
    env: &[(String, String)],
    secret_names: &[String],
) -> Result<(), OffrigError> {
    for secret in secret_names {
        if env.iter().any(|(k, _)| k == secret) {
            return Err(OffrigError::Config(format!(
                "variable `{secret}` is configured as both an environment variable (`[run.env]` / `-e`) \
                 and a secret (`[run].secrets` / `--secret`); remove it from one of them"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw per-layer Serde structs (`#[serde(deny_unknown_fields)]` everywhere)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserConfigFile {
    default_rig: Option<Spanned<String>>,
    #[serde(default)]
    rigs: BTreeMap<String, Spanned<RigConfigFile>>,
    defaults: Option<DefaultsSection>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<SecretDefFile>>,
    git: Option<GitConfigFile>,
    shim: Option<ShimSection>,
    update: Option<UpdateSection>,
    telemetry: Option<TelemetrySection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSection {
    notify: Option<Spanned<bool>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySection {
    enabled: Option<Spanned<bool>>,
    usage: Option<Spanned<bool>>,
    errors: Option<Spanned<bool>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShimSection {
    mode: Option<Spanned<String>>,
    quiet: Option<Spanned<bool>>,
    routing: Option<ShimRoutingSection>,
    commands: Option<BTreeMap<String, Spanned<ShimCommandSection>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShimRoutingSection {
    max_local_concurrent: Option<Spanned<usize>>,
    max_load_ratio: Option<Spanned<f64>>,
    min_free_memory_percent: Option<Spanned<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShimCommandSection {
    mode: Spanned<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    Single(String),
    List(Vec<String>),
}

impl StringOrVec {
    fn as_vec(&self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s.clone()],
            Self::List(v) => v.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RigConfigFile {
    provider: Spanned<String>,
    allow_host_docker: Option<Spanned<bool>>,
    host: Option<Spanned<String>>,
    socket: Option<Spanned<String>>,
    idle_minutes: Option<Spanned<u64>>,
    hold_cap_minutes: Option<Spanned<u64>>,
    api_key: Option<Spanned<SecretDefFile>>,
    api_url: Option<Spanned<String>>,
    target: Option<Spanned<String>>,
    auto_stop_minutes: Option<Spanned<u64>>,
    auto_archive_days: Option<Spanned<u64>>,
    org: Option<Spanned<String>>,
    machine_type: Option<Spanned<String>>,
    no_env: Option<Spanned<bool>>,
    url: Option<Spanned<String>>,
    token: Option<Spanned<SecretDefFile>>,
    cf_access_client_id: Option<Spanned<SecretDefFile>>,
    cf_access_client_secret: Option<Spanned<SecretDefFile>>,
    default_disk_mib: Option<Spanned<u64>>,
    app: Option<Spanned<String>>,
    modal_environment: Option<Spanned<String>>,
    profile: Option<Spanned<String>>,
    server_url: Option<Spanned<String>>,
    token_id: Option<Spanned<SecretDefFile>>,
    token_secret: Option<Spanned<SecretDefFile>>,
    runtime: Option<Spanned<String>>,
    gpu: Option<Spanned<StringOrVec>>,
    regions: Option<Spanned<Vec<Spanned<String>>>>,
    arch: Option<Spanned<String>>,
    snapshot_ttl_days: Option<Spanned<u64>>,
    domain: Option<Spanned<String>>,
    sandbox_url: Option<Spanned<String>>,
    paused_retention_days: Option<Spanned<u64>>,
    ssh_host: Option<Spanned<String>>,
    project: Option<Spanned<String>>,
    team: Option<Spanned<String>>,
    region: Option<Spanned<String>>,
    base_image: Option<Spanned<String>>,
    snapshot_expiration_days: Option<Spanned<u64>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretDefFile {
    env: Option<Spanned<String>>,
    file: Option<Spanned<String>>,
    cmd: Option<Spanned<Vec<String>>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitConfigFile {
    #[serde(default)]
    credential_hosts: Vec<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultsSection {
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RunSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoConfigFile {
    rig: Option<Spanned<String>>,
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RepoRunSection>,
    // ADR-0005 trust-boundary sentinels (rejected with pinpoint file:line:col diagnostics)
    secrets: Option<Spanned<toml::Value>>,
    rigs: Option<Spanned<toml::Value>>,
    git: Option<Spanned<toml::Value>>,
    shim: Option<Spanned<toml::Value>>,
    update: Option<Spanned<toml::Value>>,
    telemetry: Option<Spanned<toml::Value>>,
    allow_host_docker: Option<Spanned<toml::Value>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRepoConfigFile {
    rig: Option<Spanned<String>>,
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RunSection>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<SecretDefFile>>,
    git: Option<GitConfigFile>,
    shim: Option<ShimSection>,
    // Sentinels: `[rigs.*]`, `[update]`, and `[telemetry]` belong only in user-global config.toml
    rigs: Option<Spanned<toml::Value>>,
    update: Option<Spanned<toml::Value>>,
    telemetry: Option<Spanned<toml::Value>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvSection {
    image: Option<Spanned<String>>,
    dockerfile: Option<Spanned<String>>,
    packages: Option<Vec<Spanned<String>>>,
    setup: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DepsSection {
    enabled: Option<Spanned<bool>>,
    auto_update: Option<Spanned<bool>>,
    lockfiles: Option<Spanned<Vec<Spanned<String>>>>,
    command: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncSection {
    remote_only: Option<Vec<Spanned<String>>>,
    include: Option<Vec<Spanned<String>>>,
    git: Option<Spanned<String>>,
    git_max_bytes: Option<Spanned<u64>>,
    conflict: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcesSection {
    cpu: Option<Spanned<u32>>,
    memory_mib: Option<Spanned<u64>>,
    disk_mib: Option<Spanned<u64>>,
    idle_minutes: Option<Spanned<u64>>,
    hold_cap_minutes: Option<Spanned<u64>>,
    memory_guard: Option<Spanned<bool>>,
    memory_guard_soft_pct: Option<Spanned<u8>>,
    memory_guard_hard_pct: Option<Spanned<u8>>,
    memory_guard_soft_min_mib: Option<Spanned<u64>>,
    memory_guard_hard_min_mib: Option<Spanned<u64>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EnvEntryValue {
    Bool(bool),
    Literal(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PortSpecInput {
    Number(u16),
    Spec(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunSection {
    docker: Option<Spanned<String>>,
    secrets: Option<Vec<Spanned<String>>>,
    ports: Option<Vec<Spanned<PortSpecInput>>>,
    env: Option<BTreeMap<String, Spanned<EnvEntryValue>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoRunSection {
    docker: Option<Spanned<String>>,
    secrets: Option<Vec<Spanned<String>>>,
    ports: Option<Vec<Spanned<PortSpecInput>>>,
    env: Option<BTreeMap<String, Spanned<EnvEntryValue>>>,
    // ADR-0005 trust-boundary sentinel
    allow_host_docker: Option<Spanned<toml::Value>>,
}

impl From<RepoRunSection> for RunSection {
    fn from(r: RepoRunSection) -> Self {
        Self {
            docker: r.docker,
            secrets: r.secrets,
            ports: r.ports,
            env: r.env,
        }
    }
}

// ---------------------------------------------------------------------------
// Layer discovery & parsing helpers
// ---------------------------------------------------------------------------

fn resolve_user_config_path<F>(env_lookup: &mut F) -> Result<Option<(PathBuf, bool)>, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = env_lookup(ENV_OFFRIG_CONFIG) {
        let trimmed = explicit.trim();
        if trimmed.is_empty() {
            return Err(OffrigError::Config(format!(
                "{ENV_OFFRIG_CONFIG} is set but empty; unset it or point it to a config file"
            )));
        }
        let path = PathBuf::from(trimmed);
        if !path.exists() {
            return Err(OffrigError::Config(format!(
                "{ENV_OFFRIG_CONFIG} points to `{}` which does not exist",
                path.display()
            )));
        }
        return Ok(Some((path, true)));
    }

    if let Some(xdg) = env_lookup("XDG_CONFIG_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Ok(Some((p.join("offrig").join("config.toml"), false)));
        }
    }

    if let Some(home) = env_lookup("HOME")
        && !home.is_empty()
    {
        return Ok(Some((
            PathBuf::from(home)
                .join(".config")
                .join("offrig")
                .join("config.toml"),
            false,
        )));
    }

    Ok(None)
}

fn read_config_file(path: &Path, required: bool) -> Result<Option<String>, OffrigError> {
    match fs::metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(OffrigError::Config(format!(
                    "{}:1:1: expected a configuration file, found a directory",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if required {
                return Err(OffrigError::Config(format!(
                    "configuration file `{}` does not exist",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(OffrigError::Config(format!(
                "failed inspecting configuration file `{}`: {err}",
                path.display()
            )));
        }
    }

    let bytes = fs::read(path).map_err(|err| {
        OffrigError::Config(format!(
            "failed reading configuration file `{}`: {err}",
            path.display()
        ))
    })?;
    let text = String::from_utf8(bytes).map_err(|err| {
        OffrigError::Config(format!(
            "{}:1:1: configuration file is not valid UTF-8: {err}",
            path.display()
        ))
    })?;
    Ok(Some(text))
}

fn parse_toml_spanned<T: for<'de> Deserialize<'de>>(
    path: &Path,
    src: &str,
) -> Result<T, OffrigError> {
    toml::from_str::<T>(src).map_err(|err| {
        let (line, col) = err
            .span()
            .map(|span| byte_offset_to_line_col(src, span.start))
            .unwrap_or((1, 1));
        OffrigError::Config(format!(
            "{}:{line}:{col}: {}",
            path.display(),
            err.message()
        ))
    })
}

fn spanned_error(path: &Path, src: &str, offset: usize, message: impl AsRef<str>) -> OffrigError {
    let (line, col) = byte_offset_to_line_col(src, offset);
    OffrigError::Config(format!(
        "{}:{line}:{col}: {}",
        path.display(),
        message.as_ref()
    ))
}

/// Convert a 0-based byte offset into 1-based `(line, col)` coordinates.
pub fn byte_offset_to_line_col(src: &str, byte_idx: usize) -> (usize, usize) {
    let clamped = byte_idx.min(src.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in src.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

// ---------------------------------------------------------------------------
// Per-layer security & semantic validation
// ---------------------------------------------------------------------------

/// Validate a **Rig** name (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).
pub fn validate_rig_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(format!(
            "invalid Rig name `{name}` (must be 1..=64 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9_-]*`)"
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid Rig name `{name}` (must start with an ASCII letter or digit)"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(format!(
            "invalid Rig name `{name}` (only ASCII letters, digits, `_`, and `-` are allowed)"
        ));
    }
    Ok(())
}

/// Validate an SSH destination (`[user@]host` or `~/.ssh/config` alias), preventing
/// OpenSSH option injection (`-`-prefix on destination or host after `@`),
/// whitespace/control chars, malformed `@` forms, and `://` URIs.
pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.trim().is_empty() {
        return Err("`host` must not be empty".to_string());
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "invalid SSH host: must not contain whitespace or control characters".to_string(),
        );
    }
    if host.starts_with('-') {
        return Err(format!(
            "invalid SSH host `{host}`: must not start with `-` (prevents OpenSSH option injection)"
        ));
    }
    if host.contains("://") {
        return Err(format!(
            "invalid SSH host `{host}`: pass an SSH destination (`[user@]host` or `~/.ssh/config` alias), not a URI"
        ));
    }
    if let Some((user_part, host_part)) = host.split_once('@') {
        if user_part.is_empty() || host_part.is_empty() {
            return Err(format!(
                "invalid SSH host `{host}`: user and host around `@` must both be non-empty"
            ));
        }
        if host_part.contains('@') {
            return Err(format!(
                "invalid SSH host `{host}`: must not contain multiple `@` characters"
            ));
        }
        if host_part.starts_with('-') {
            return Err(format!(
                "invalid SSH host `{host}`: host after `@` must not start with `-` (prevents OpenSSH option injection)"
            ));
        }
    }
    Ok(())
}

/// Validate a Unix domain socket path for `local` or `ssh` **Rigs**.
pub fn validate_socket_path(socket: &str) -> Result<(), String> {
    if socket.is_empty() || socket.trim().is_empty() {
        return Err("`socket` must not be empty".to_string());
    }
    if socket.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "invalid `socket` path: must not contain whitespace or control characters".to_string(),
        );
    }
    if !socket.starts_with('/') {
        return Err(format!(
            "invalid `socket` path `{socket}`: must be an absolute POSIX path starting with `/`"
        ));
    }
    if socket == "/" || socket.ends_with('/') {
        return Err(format!(
            "invalid `socket` path `{socket}`: must not end with `/`"
        ));
    }
    if socket.contains(':') {
        return Err(format!(
            "invalid `socket` path `{socket}`: must not contain `:` (use an absolute Unix socket path)"
        ));
    }
    for seg in socket.split('/') {
        if seg == ".." {
            return Err(format!(
                "invalid `socket` path `{socket}`: must not contain `..` path traversal segments"
            ));
        }
    }
    Ok(())
}

/// Parse and strictly validate a rendered user-global `config.toml` document before persisting.
pub(crate) fn validate_user_config_text(path: &Path, src: &str) -> Result<(), OffrigError> {
    let parsed: UserConfigFile = parse_toml_spanned(path, src)?;
    validate_user_config(path, src, &parsed)?;
    let mut merger = ConfigLayerMerger::default();
    merger.apply_user(path, src, parsed)?;
    merger.finish().map(|_| ())
}

fn reject_hosted_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    if let Some(api_key) = &inner.api_key {
        return Err(spanned_error(
            path,
            src,
            api_key.span().start,
            format!(
                "`rigs.{name}.api_key` is only valid for providers `daytona`, `boat`, `e2b`, and `instavm`"
            ),
        ));
    }
    if let Some(api_url) = &inner.api_url {
        return Err(spanned_error(
            path,
            src,
            api_url.span().start,
            format!(
                "`rigs.{name}.api_url` is only valid for providers `daytona`, `boat`, `e2b`, `sprites`, `instavm`, and `vercel`"
            ),
        ));
    }
    reject_daytona_only_fields(path, src, name, inner)?;
    reject_boat_only_fields(path, src, name, inner)?;
    reject_e2b_only_fields(path, src, name, inner)?;
    reject_instavm_only_fields(path, src, name, inner)?;
    reject_vercel_only_fields(path, src, name, inner)?;
    Ok(())
}

fn reject_vercel_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 5] = [
        ("project", inner.project.as_ref().map(|v| v.span().start)),
        ("team", inner.team.as_ref().map(|v| v.span().start)),
        ("region", inner.region.as_ref().map(|v| v.span().start)),
        (
            "base_image",
            inner.base_image.as_ref().map(|v| v.span().start),
        ),
        (
            "snapshot_expiration_days",
            inner
                .snapshot_expiration_days
                .as_ref()
                .map(|v| v.span().start),
        ),
    ];
    for (field, pos) in checks {
        if let Some(start) = pos {
            return Err(spanned_error(
                path,
                src,
                start,
                format!("`rigs.{name}.{field}` is only valid for provider `vercel`"),
            ));
        }
    }
    Ok(())
}

fn reject_instavm_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    if let Some(ssh_host) = &inner.ssh_host {
        return Err(spanned_error(
            path,
            src,
            ssh_host.span().start,
            format!("`rigs.{name}.ssh_host` is only valid for provider `instavm`"),
        ));
    }
    Ok(())
}

fn reject_e2b_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 3] = [
        ("domain", inner.domain.as_ref().map(|v| v.span().start)),
        (
            "sandbox_url",
            inner.sandbox_url.as_ref().map(|v| v.span().start),
        ),
        (
            "paused_retention_days",
            inner.paused_retention_days.as_ref().map(|v| v.span().start),
        ),
    ];
    for (field, span_start) in checks {
        if let Some(pos) = span_start {
            return Err(spanned_error(
                path,
                src,
                pos,
                format!("`rigs.{name}.{field}` is only valid for provider `e2b`"),
            ));
        }
    }
    Ok(())
}

fn reject_daytona_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 3] = [
        ("target", inner.target.as_ref().map(|v| v.span().start)),
        (
            "auto_stop_minutes",
            inner.auto_stop_minutes.as_ref().map(|v| v.span().start),
        ),
        (
            "auto_archive_days",
            inner.auto_archive_days.as_ref().map(|v| v.span().start),
        ),
    ];
    for (field, span_start) in checks {
        if let Some(pos) = span_start {
            return Err(spanned_error(
                path,
                src,
                pos,
                format!("`rigs.{name}.{field}` is only valid for provider `daytona`"),
            ));
        }
    }
    Ok(())
}

fn reject_boat_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 3] = [
        ("org", inner.org.as_ref().map(|v| v.span().start)),
        (
            "machine_type",
            inner.machine_type.as_ref().map(|v| v.span().start),
        ),
        ("no_env", inner.no_env.as_ref().map(|v| v.span().start)),
    ];
    for (field, span_start) in checks {
        if let Some(pos) = span_start {
            return Err(spanned_error(
                path,
                src,
                pos,
                format!("`rigs.{name}.{field}` is only valid for provider `boat`"),
            ));
        }
    }
    Ok(())
}

fn reject_cloudflare_exclusive_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 4] = [
        ("url", inner.url.as_ref().map(|v| v.span().start)),
        (
            "cf_access_client_id",
            inner.cf_access_client_id.as_ref().map(|v| v.span().start),
        ),
        (
            "cf_access_client_secret",
            inner
                .cf_access_client_secret
                .as_ref()
                .map(|v| v.span().start),
        ),
        (
            "default_disk_mib",
            inner.default_disk_mib.as_ref().map(|v| v.span().start),
        ),
    ];
    for (field, span_start) in checks {
        if let Some(pos) = span_start {
            return Err(spanned_error(
                path,
                src,
                pos,
                format!("`rigs.{name}.{field}` is only valid for provider `cloudflare`"),
            ));
        }
    }
    Ok(())
}

fn reject_cloudflare_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    reject_cloudflare_exclusive_fields(path, src, name, inner)?;
    if let Some(tok) = &inner.token {
        return Err(spanned_error(
            path,
            src,
            tok.span().start,
            format!(
                "`rigs.{name}.token` is only valid for providers `cloudflare`, `sprites`, and `vercel`"
            ),
        ));
    }
    Ok(())
}

fn reject_modal_exclusive_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    let checks: [(&str, Option<usize>); 10] = [
        ("app", inner.app.as_ref().map(|v| v.span().start)),
        (
            "modal_environment",
            inner.modal_environment.as_ref().map(|v| v.span().start),
        ),
        ("profile", inner.profile.as_ref().map(|v| v.span().start)),
        (
            "server_url",
            inner.server_url.as_ref().map(|v| v.span().start),
        ),
        ("token_id", inner.token_id.as_ref().map(|v| v.span().start)),
        (
            "token_secret",
            inner.token_secret.as_ref().map(|v| v.span().start),
        ),
        ("runtime", inner.runtime.as_ref().map(|v| v.span().start)),
        ("gpu", inner.gpu.as_ref().map(|v| v.span().start)),
        ("regions", inner.regions.as_ref().map(|v| v.span().start)),
        (
            "snapshot_ttl_days",
            inner.snapshot_ttl_days.as_ref().map(|v| v.span().start),
        ),
    ];
    for (field, span_start) in checks {
        if let Some(pos) = span_start {
            return Err(spanned_error(
                path,
                src,
                pos,
                format!("`rigs.{name}.{field}` is only valid for provider `modal`"),
            ));
        }
    }
    Ok(())
}

fn reject_modal_only_fields(
    path: &Path,
    src: &str,
    name: &str,
    inner: &RigConfigFile,
) -> Result<(), OffrigError> {
    reject_modal_exclusive_fields(path, src, name, inner)?;
    if let Some(arch) = &inner.arch {
        return Err(spanned_error(
            path,
            src,
            arch.span().start,
            format!("`rigs.{name}.arch` is only valid for providers `modal` and `vercel`"),
        ));
    }
    Ok(())
}

fn validate_user_config(path: &Path, src: &str, cfg: &UserConfigFile) -> Result<(), OffrigError> {
    if let Some(rig) = &cfg.default_rig
        && rig.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            rig.span().start,
            "`default_rig` must not be empty",
        ));
    }
    for (name, rig) in &cfg.rigs {
        if let Err(msg) = validate_rig_name(name) {
            return Err(spanned_error(path, src, rig.span().start, msg));
        }
        let inner = rig.get_ref();
        let provider = inner.provider.get_ref().as_str();
        match provider {
            "local" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                reject_hosted_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                if let Some(socket) = &inner.socket
                    && let Err(msg) = validate_socket_path(socket.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "ssh" => {
                match &inner.host {
                    Some(host) => {
                        if let Err(msg) = validate_ssh_host(host.get_ref()) {
                            return Err(spanned_error(
                                path,
                                src,
                                host.span().start,
                                format!("`rigs.{name}`: {msg}"),
                            ));
                        }
                    }
                    None => {
                        return Err(spanned_error(
                            path,
                            src,
                            rig.span().start,
                            format!("Rig `{name}` with provider `ssh` requires `host`"),
                        ));
                    }
                }
                if let Some(socket) = &inner.socket
                    && let Err(msg) = validate_socket_path(socket.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                reject_hosted_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
            }
            "daytona" => {
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `daytona`"
                        ),
                    ));
                }
                reject_boat_only_fields(path, src, name, inner)?;
                reject_e2b_only_fields(path, src, name, inner)?;
                reject_instavm_only_fields(path, src, name, inner)?;
                reject_vercel_only_fields(path, src, name, inner)?;
                if let Some(api_key) = &inner.api_key {
                    validate_secret_def(path, src, &format!("rigs.{name}.api_key"), api_key)?;
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_daytona_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(target) = &inner.target
                    && let Err(msg) = validate_daytona_target(target.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        target.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "boat" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!("`rigs.{name}.allow_host_docker` is not valid for provider `boat`"),
                    ));
                }
                reject_daytona_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                reject_e2b_only_fields(path, src, name, inner)?;
                reject_instavm_only_fields(path, src, name, inner)?;
                reject_vercel_only_fields(path, src, name, inner)?;
                if let Some(api_key) = &inner.api_key {
                    validate_secret_def(path, src, &format!("rigs.{name}.api_key"), api_key)?;
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_boat_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(org) = &inner.org
                    && let Err(msg) = validate_boat_org(org.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        org.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(mt) = &inner.machine_type
                    && let Err(msg) = BoatMachineType::parse_config_str(mt.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        mt.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(idle) = &inner.idle_minutes
                    && *idle.get_ref() > MAX_BOAT_IDLE_MINUTES
                {
                    return Err(spanned_error(
                        path,
                        src,
                        idle.span().start,
                        format!(
                            "`rigs.{name}.idle_minutes` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes (30 days; set `0` to disable auto-stop)"
                        ),
                    ));
                }
            }
            "cloudflare" => {
                reject_hosted_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `cloudflare`"
                        ),
                    ));
                }
                match &inner.url {
                    Some(url) => {
                        if let Err(msg) = normalize_cloudflare_url(url.get_ref()) {
                            return Err(spanned_error(
                                path,
                                src,
                                url.span().start,
                                format!("`rigs.{name}`: {msg}"),
                            ));
                        }
                    }
                    None => {
                        return Err(spanned_error(
                            path,
                            src,
                            rig.span().start,
                            format!("Rig `{name}` with provider `cloudflare` requires `url`"),
                        ));
                    }
                }
                if let Some(tok) = &inner.token {
                    validate_secret_def(path, src, &format!("rigs.{name}.token"), tok)?;
                }
                match (&inner.cf_access_client_id, &inner.cf_access_client_secret) {
                    (Some(id), Some(sec)) => {
                        validate_secret_def(
                            path,
                            src,
                            &format!("rigs.{name}.cf_access_client_id"),
                            id,
                        )?;
                        validate_secret_def(
                            path,
                            src,
                            &format!("rigs.{name}.cf_access_client_secret"),
                            sec,
                        )?;
                    }
                    (Some(id), None) => {
                        return Err(spanned_error(
                            path,
                            src,
                            id.span().start,
                            format!(
                                "`rigs.{name}.cf_access_client_id` requires `rigs.{name}.cf_access_client_secret`"
                            ),
                        ));
                    }
                    (None, Some(sec)) => {
                        return Err(spanned_error(
                            path,
                            src,
                            sec.span().start,
                            format!(
                                "`rigs.{name}.cf_access_client_secret` requires `rigs.{name}.cf_access_client_id`"
                            ),
                        ));
                    }
                    (None, None) => {}
                }
                if let Some(disk) = &inner.default_disk_mib
                    && let Err(msg) = validate_cloudflare_default_disk_mib(*disk.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        disk.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "modal" => {
                reject_hosted_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `modal`"
                        ),
                    ));
                }
                if let Some(app) = &inner.app
                    && let Err(msg) =
                        crate::provider::modal::auth::validate_modal_app_name(app.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        app.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(env_name) = &inner.modal_environment
                    && let Err(msg) = validate_modal_environment(env_name.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        env_name.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(prof) = &inner.profile
                    && let Err(msg) =
                        crate::provider::modal::auth::validate_modal_profile(prof.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        prof.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(url) = &inner.server_url
                    && let Err(msg) = normalize_modal_server_url(url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                match (&inner.token_id, &inner.token_secret) {
                    (Some(id), Some(sec)) => {
                        validate_secret_def(path, src, &format!("rigs.{name}.token_id"), id)?;
                        validate_secret_def(path, src, &format!("rigs.{name}.token_secret"), sec)?;
                    }
                    (Some(id), None) => {
                        return Err(spanned_error(
                            path,
                            src,
                            id.span().start,
                            format!("`rigs.{name}.token_id` requires `rigs.{name}.token_secret`"),
                        ));
                    }
                    (None, Some(sec)) => {
                        return Err(spanned_error(
                            path,
                            src,
                            sec.span().start,
                            format!("`rigs.{name}.token_secret` requires `rigs.{name}.token_id`"),
                        ));
                    }
                    (None, None) => {}
                }
                let parsed_runtime = match &inner.runtime {
                    Some(rt) => match ModalRuntime::parse_config_str(rt.get_ref()) {
                        Ok(r) => r,
                        Err(msg) => {
                            return Err(spanned_error(
                                path,
                                src,
                                rt.span().start,
                                format!("`rigs.{name}`: {msg}"),
                            ));
                        }
                    },
                    None => ModalRuntime::Gvisor,
                };
                if let Some(gpu) = &inner.gpu {
                    let entries = gpu.get_ref().as_vec();
                    if entries.is_empty() {
                        return Err(spanned_error(
                            path,
                            src,
                            gpu.span().start,
                            format!("`rigs.{name}.gpu` must not be empty"),
                        ));
                    }
                    if parsed_runtime == ModalRuntime::Vm {
                        return Err(spanned_error(
                            path,
                            src,
                            gpu.span().start,
                            format!(
                                "`rigs.{name}.gpu` cannot be combined with `runtime = \"vm\"` \
                                 (Modal GPUs require `runtime = \"gvisor\"`)"
                            ),
                        ));
                    }
                    for spec in &entries {
                        if let Err(msg) = crate::provider::modal::auth::parse_modal_gpu_config(spec)
                        {
                            return Err(spanned_error(
                                path,
                                src,
                                gpu.span().start,
                                format!("`rigs.{name}.gpu`: {msg}"),
                            ));
                        }
                    }
                }
                if let Some(regions) = &inner.regions {
                    for reg in regions.get_ref() {
                        if let Err(msg) =
                            crate::provider::modal::auth::validate_modal_region(reg.get_ref())
                        {
                            return Err(spanned_error(
                                path,
                                src,
                                reg.span().start,
                                format!("`rigs.{name}.regions`: {msg}"),
                            ));
                        }
                    }
                }
                if let Some(arch) = &inner.arch
                    && TargetArch::parse(arch.get_ref()).is_none()
                {
                    return Err(spanned_error(
                        path,
                        src,
                        arch.span().start,
                        format!(
                            "`rigs.{name}.arch`: invalid target architecture `{}` (expected \"x86_64\" or \"aarch64\")",
                            arch.get_ref()
                        ),
                    ));
                }
                if let Some(idle) = &inner.idle_minutes
                    && *idle.get_ref() > MAX_MODAL_IDLE_MINUTES
                {
                    return Err(spanned_error(
                        path,
                        src,
                        idle.span().start,
                        format!(
                            "`rigs.{name}.idle_minutes` exceeds Modal maximum of {MAX_MODAL_IDLE_MINUTES} minutes (24 hours; set `0` to disable idle stop)"
                        ),
                    ));
                }
            }
            "e2b" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!("`rigs.{name}.allow_host_docker` is not valid for provider `e2b`"),
                    ));
                }
                reject_daytona_only_fields(path, src, name, inner)?;
                reject_boat_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                reject_instavm_only_fields(path, src, name, inner)?;
                reject_vercel_only_fields(path, src, name, inner)?;
                if let Some(api_key) = &inner.api_key {
                    validate_secret_def(path, src, &format!("rigs.{name}.api_key"), api_key)?;
                }
                if let Some(domain) = &inner.domain
                    && let Err(msg) = validate_e2b_domain(domain.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        domain.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_e2b_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(sb_url) = &inner.sandbox_url
                    && let Err(msg) = normalize_e2b_sandbox_url(sb_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        sb_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(days) = &inner.paused_retention_days
                    && let Err(msg) = validate_e2b_paused_retention_days(*days.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        days.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(idle) = &inner.idle_minutes
                    && let Err(msg) = validate_e2b_idle_minutes(*idle.get_ref(), name)
                {
                    return Err(spanned_error(
                        path,
                        src,
                        idle.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "sprites" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `sprites`"
                        ),
                    ));
                }
                if let Some(api_key) = &inner.api_key {
                    return Err(spanned_error(
                        path,
                        src,
                        api_key.span().start,
                        format!(
                            "`rigs.{name}.api_key` is only valid for providers `daytona`, `boat`, `e2b`, and `instavm` (use `token` for `sprites`)"
                        ),
                    ));
                }
                reject_daytona_only_fields(path, src, name, inner)?;
                reject_boat_only_fields(path, src, name, inner)?;
                reject_cloudflare_exclusive_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                reject_e2b_only_fields(path, src, name, inner)?;
                reject_instavm_only_fields(path, src, name, inner)?;
                reject_vercel_only_fields(path, src, name, inner)?;
                if let Some(tok) = &inner.token {
                    validate_secret_def(path, src, &format!("rigs.{name}.token"), tok)?;
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_sprites_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "instavm" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `instavm`"
                        ),
                    ));
                }
                reject_daytona_only_fields(path, src, name, inner)?;
                reject_boat_only_fields(path, src, name, inner)?;
                reject_cloudflare_only_fields(path, src, name, inner)?;
                reject_modal_only_fields(path, src, name, inner)?;
                reject_e2b_only_fields(path, src, name, inner)?;
                reject_vercel_only_fields(path, src, name, inner)?;
                if let Some(api_key) = &inner.api_key {
                    validate_secret_def(path, src, &format!("rigs.{name}.api_key"), api_key)?;
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_instavm_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(ssh_host) = &inner.ssh_host
                    && let Err(msg) = validate_instavm_ssh_host(ssh_host.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        ssh_host.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(idle) = &inner.idle_minutes
                    && let Err(msg) = validate_instavm_idle_minutes(*idle.get_ref(), name)
                {
                    return Err(spanned_error(
                        path,
                        src,
                        idle.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            "vercel" => {
                if let Some(host) = &inner.host {
                    return Err(spanned_error(
                        path,
                        src,
                        host.span().start,
                        format!("`rigs.{name}.host` is only valid for provider `ssh`"),
                    ));
                }
                if let Some(socket) = &inner.socket {
                    return Err(spanned_error(
                        path,
                        src,
                        socket.span().start,
                        format!(
                            "`rigs.{name}.socket` is only valid for providers `local` and `ssh`"
                        ),
                    ));
                }
                if let Some(allow_hd) = &inner.allow_host_docker {
                    return Err(spanned_error(
                        path,
                        src,
                        allow_hd.span().start,
                        format!(
                            "`rigs.{name}.allow_host_docker` is not valid for provider `vercel`"
                        ),
                    ));
                }
                if let Some(api_key) = &inner.api_key {
                    return Err(spanned_error(
                        path,
                        src,
                        api_key.span().start,
                        format!(
                            "`rigs.{name}.api_key` is only valid for providers `daytona`, `boat`, `e2b`, and `instavm` (use `token` for `vercel`)"
                        ),
                    ));
                }
                reject_daytona_only_fields(path, src, name, inner)?;
                reject_boat_only_fields(path, src, name, inner)?;
                reject_cloudflare_exclusive_fields(path, src, name, inner)?;
                reject_modal_exclusive_fields(path, src, name, inner)?;
                reject_e2b_only_fields(path, src, name, inner)?;
                reject_instavm_only_fields(path, src, name, inner)?;
                let Some(project) = &inner.project else {
                    return Err(spanned_error(
                        path,
                        src,
                        inner.provider.span().start,
                        format!(
                            "`rigs.{name}.project` is required for provider `vercel` \
                             (set a Vercel project ID `prj_...` or project name)"
                        ),
                    ));
                };
                if let Err(msg) = validate_vercel_project(project.get_ref()) {
                    return Err(spanned_error(
                        path,
                        src,
                        project.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(team) = &inner.team
                    && let Err(msg) = validate_vercel_team(team.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        team.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(tok) = &inner.token {
                    validate_secret_def(path, src, &format!("rigs.{name}.token"), tok)?;
                }
                if let Some(region) = &inner.region
                    && let Err(msg) = validate_vercel_region(region.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        region.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(arch) = &inner.arch
                    && TargetArch::parse(arch.get_ref()).is_none()
                {
                    return Err(spanned_error(
                        path,
                        src,
                        arch.span().start,
                        format!(
                            "`rigs.{name}.arch`: invalid target architecture `{}` (expected \"x86_64\" or \"aarch64\")",
                            arch.get_ref()
                        ),
                    ));
                }
                if let Some(base_image) = &inner.base_image
                    && let Err(msg) = validate_vercel_base_image(base_image.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        base_image.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(days) = &inner.snapshot_expiration_days
                    && let Err(msg) = validate_vercel_snapshot_expiration_days(*days.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        days.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(api_url) = &inner.api_url
                    && let Err(msg) = normalize_vercel_api_url(api_url.get_ref())
                {
                    return Err(spanned_error(
                        path,
                        src,
                        api_url.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
                if let Some(idle) = &inner.idle_minutes
                    && let Err(msg) = validate_vercel_idle_minutes(*idle.get_ref(), name)
                {
                    return Err(spanned_error(
                        path,
                        src,
                        idle.span().start,
                        format!("`rigs.{name}`: {msg}"),
                    ));
                }
            }
            other => {
                return Err(spanned_error(
                    path,
                    src,
                    inner.provider.span().start,
                    format!(
                        "unknown provider `{other}` for Rig `{name}` (expected \"local\", \"ssh\", \"daytona\", \"boat\", \"cloudflare\", \"modal\", \"e2b\", \"sprites\", \"instavm\", or \"vercel\")"
                    ),
                ));
            }
        }
    }
    for (name, def) in &cfg.secrets {
        validate_secret_name(path, src, def.span().start, name)?;
        validate_secret_def(path, src, &format!("secrets.{name}"), def)?;
    }
    if let Some(git) = &cfg.git {
        for host in &git.credential_hosts {
            let raw = host.get_ref().as_str();
            let body = raw.strip_prefix('!').unwrap_or(raw);
            if let Err(msg) = normalize_credential_host(body) {
                return Err(spanned_error(path, src, host.span().start, msg));
            }
        }
    }
    if let Some(tel) = &cfg.telemetry
        && tel.enabled.as_ref().is_some_and(|e| !*e.get_ref())
    {
        if let Some(usage) = &tel.usage
            && *usage.get_ref()
        {
            return Err(spanned_error(
                path,
                src,
                usage.span().start,
                "`[telemetry]` cannot set `usage = true` when `enabled = false` \
                 (set `enabled = true` with `errors = false`, or run `offrig telemetry enable --usage-only`)",
            ));
        }
        if let Some(errors) = &tel.errors
            && *errors.get_ref()
        {
            return Err(spanned_error(
                path,
                src,
                errors.span().start,
                "`[telemetry]` cannot set `errors = true` when `enabled = false` \
                 (set `enabled = true` with `usage = false`, or run `offrig telemetry enable --errors-only`)",
            ));
        }
    }
    Ok(())
}

fn validate_repo_config(path: &Path, src: &str, cfg: &RepoConfigFile) -> Result<(), OffrigError> {
    if let Some(s) = &cfg.secrets {
        return Err(spanned_error(
            path,
            src,
            s.span().start,
            "`[secrets.*]` definitions are forbidden in checked-in `offrig.toml` (ADR-0005); \
             define secret resolvers in `~/.config/offrig/config.toml` or gitignored `offrig.local.toml` \
             and reference names via `[run] secrets = [...]`",
        ));
    }
    if let Some(r) = &cfg.rigs {
        return Err(spanned_error(
            path,
            src,
            r.span().start,
            "`[rigs.*]` definitions are forbidden in checked-in `offrig.toml` (ADR-0005); \
             define Rigs in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(g) = &cfg.git {
        return Err(spanned_error(
            path,
            src,
            g.span().start,
            "`[git]` credential host opt-ins are forbidden in checked-in `offrig.toml` (ADR-0005); \
             configure `[git] credential_hosts` in `~/.config/offrig/config.toml` or `offrig.local.toml`",
        ));
    }
    if let Some(sh) = &cfg.shim {
        return Err(spanned_error(
            path,
            src,
            sh.span().start,
            "`[shim]` configuration is forbidden in checked-in `offrig.toml` (ADR-0005); \
             configure `[shim]` in `~/.config/offrig/config.toml` or gitignored `offrig.local.toml`",
        ));
    }
    if let Some(u) = &cfg.update {
        return Err(spanned_error(
            path,
            src,
            u.span().start,
            "`[update]` configuration is forbidden in checked-in `offrig.toml` (ADR-0005); \
             configure `[update] notify = false` in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(t) = &cfg.telemetry {
        return Err(spanned_error(
            path,
            src,
            t.span().start,
            "`[telemetry]` configuration is forbidden in checked-in `offrig.toml` (ADR-0005); \
             configure `[telemetry]` in `~/.config/offrig/config.toml` or run `offrig telemetry disable`",
        ));
    }
    if let Some(a) = &cfg.allow_host_docker {
        return Err(spanned_error(
            path,
            src,
            a.span().start,
            "`allow_host_docker` is forbidden in checked-in `offrig.toml` (ADR-0005); \
             enable it under `[rigs.<name>]` in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(run) = &cfg.run {
        if let Some(a) = &run.allow_host_docker {
            return Err(spanned_error(
                path,
                src,
                a.span().start,
                "`allow_host_docker` is forbidden in checked-in `offrig.toml` (ADR-0005); \
                 enable it under `[rigs.<name>]` in `~/.config/offrig/config.toml`",
            ));
        }
        if let Some(env_map) = &run.env {
            for (key, val) in env_map {
                if matches!(val.get_ref(), EnvEntryValue::Bool(true)) {
                    return Err(spanned_error(
                        path,
                        src,
                        val.span().start,
                        format!(
                            "`[run.env] {key} = true` host-environment passthrough is forbidden in \
                             checked-in `offrig.toml` (ADR-0005); checked-in repo config may only \
                             declare static non-secret string values (configure host-env passthrough \
                             in `~/.config/offrig/config.toml` or gitignored `offrig.local.toml`, or \
                             pass `-e {key}` on the CLI)"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_local_repo_config(
    path: &Path,
    src: &str,
    cfg: &LocalRepoConfigFile,
) -> Result<(), OffrigError> {
    if let Some(r) = &cfg.rigs {
        return Err(spanned_error(
            path,
            src,
            r.span().start,
            "`[rigs.*]` definitions are not allowed in `offrig.local.toml`; \
             define Rigs in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(u) = &cfg.update {
        return Err(spanned_error(
            path,
            src,
            u.span().start,
            "`[update]` configuration is not allowed in `offrig.local.toml`; \
             configure `[update] notify = false` in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(t) = &cfg.telemetry {
        return Err(spanned_error(
            path,
            src,
            t.span().start,
            "`[telemetry]` configuration is not allowed in `offrig.local.toml`; \
             configure `[telemetry]` in `~/.config/offrig/config.toml` or run `offrig telemetry disable`",
        ));
    }
    for (name, def) in &cfg.secrets {
        validate_secret_name(path, src, def.span().start, name)?;
        validate_secret_def(path, src, &format!("secrets.{name}"), def)?;
    }
    if let Some(git) = &cfg.git {
        for host in &git.credential_hosts {
            let raw = host.get_ref().as_str();
            let body = raw.strip_prefix('!').unwrap_or(raw);
            if let Err(msg) = normalize_credential_host(body) {
                return Err(spanned_error(path, src, host.span().start, msg));
            }
        }
    }
    Ok(())
}

fn validate_secret_name(
    path: &Path,
    src: &str,
    offset: usize,
    name: &str,
) -> Result<(), OffrigError> {
    if name.is_empty() || name.contains('=') || name.contains('\0') || name.contains('!') {
        return Err(spanned_error(
            path,
            src,
            offset,
            format!("invalid secret name `{name}`"),
        ));
    }
    Ok(())
}

fn validate_secret_def(
    path: &Path,
    src: &str,
    label: &str,
    def: &Spanned<SecretDefFile>,
) -> Result<(), OffrigError> {
    let inner = def.get_ref();
    let count = usize::from(inner.env.is_some())
        + usize::from(inner.file.is_some())
        + usize::from(inner.cmd.is_some());
    if count != 1 {
        return Err(spanned_error(
            path,
            src,
            def.span().start,
            format!("`{label}` must specify exactly one of `env`, `file`, or `cmd`"),
        ));
    }
    if let Some(env_var) = &inner.env
        && env_var.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            env_var.span().start,
            format!("`{label}.env` must not be empty"),
        ));
    }
    if let Some(file) = &inner.file
        && file.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            file.span().start,
            format!("`{label}.file` must not be empty"),
        ));
    }
    if let Some(cmd) = &inner.cmd
        && cmd.get_ref().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            cmd.span().start,
            format!("`{label}.cmd` must contain at least one executable argument"),
        ));
    }
    Ok(())
}

/// Validate a single system package name (`^[a-z0-9][a-z0-9+.\-]+(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~-]+)?$`),
/// preventing shell/Dockerfile injection.
pub fn is_valid_package_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }

    let (before_ver, version) = match token.split_once('=') {
        Some((l, r)) => (l, Some(r)),
        None => (token, None),
    };
    let (pkg_name, arch_qual) = match before_ver.split_once(':') {
        Some((l, r)) => (l, Some(r)),
        None => (before_ver, None),
    };

    if pkg_name.len() < 2 {
        return false;
    }
    if !pkg_name.as_bytes()[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-'))
    {
        return false;
    }

    if let Some(arch) = arch_qual
        && (arch.is_empty()
            || !arch
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')))
    {
        return false;
    }

    if let Some(ver) = version
        && (ver.is_empty()
            || !ver
                .bytes()
                .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b':' | b'~' | b'-')))
    {
        return false;
    }

    true
}

fn validate_worktree_relative_path(raw: &str, field_name: &str) -> Result<(), String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(format!("`{field_name}` entry must not be empty"));
    }
    if raw.contains('\0') {
        return Err(format!("`{field_name}` entry must not contain NUL bytes"));
    }
    if raw.starts_with('/') {
        return Err(format!(
            "`{field_name}` entry `{raw}` must be relative to the Worktree root (no leading `/`)"
        ));
    }
    if raw.contains('\\') {
        return Err(format!(
            "`{field_name}` entry `{raw}` must use POSIX `/` separators"
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("`{field_name}` entry `{raw}` has an empty path"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "`{field_name}` entry `{raw}` escapes or contains invalid segment `{seg}`"
            ));
        }
        if seg == ".git" {
            return Err(format!(
                "`{field_name}` entry `{raw}` must not target `.git`"
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Layer merger
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ConfigLayerMerger {
    layers: LoadedConfigLayers,
    default_rig: Option<String>,
    repo_rig: Option<String>,
    local_rig: Option<String>,
    rigs: BTreeMap<String, RigConfig>,
    secrets: BTreeMap<String, SecretSource>,
    git_credential_hosts: Vec<String>,
    shim: ShimConfig,
    update: ResolvedUpdateConfig,
    telemetry: ResolvedTelemetryConfig,
    env_source: BaseImageSource,
    packages: Vec<String>,
    setup: Option<String>,
    deps_enabled: bool,
    deps_enabled_set: bool,
    deps_auto_update: bool,
    deps_lockfiles: Option<(PathBuf, usize, usize, Vec<String>)>,
    deps_command: Option<(PathBuf, usize, usize, String)>,
    sync_remote_only: Vec<String>,
    sync_include: Vec<String>,
    sync_git: SyncGitMode,
    sync_git_max_bytes: Option<u64>,
    sync_conflict: SyncConflictPolicy,
    resources: ResolvedResourcesConfig,
    run_docker: DockerMode,
    run_docker_authorized_locally: bool,
    run_secrets: Vec<String>,
    run_ports: Vec<PortMapping>,
    run_env: BTreeMap<String, EnvDirective>,
}

impl ConfigLayerMerger {
    fn apply_user(
        &mut self,
        path: &Path,
        src: &str,
        cfg: UserConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.default_rig {
            self.default_rig = Some(rig.into_inner());
        }
        for (name, spanned_rig) in cfg.rigs {
            let rig = spanned_rig.into_inner();
            let provider = match rig.provider.get_ref().as_str() {
                "local" => RigProviderConfig::Local {
                    socket: rig.socket.map(Spanned::into_inner),
                },
                "ssh" => RigProviderConfig::Ssh {
                    host: rig
                        .host
                        .map(Spanned::into_inner)
                        .expect("validated ssh rig has host"),
                    socket: rig.socket.map(Spanned::into_inner),
                },
                "daytona" => RigProviderConfig::Daytona {
                    api_key: rig.api_key.map(|s| secret_def_to_source(s.into_inner())),
                    api_url: rig.api_url.map(|s| {
                        normalize_daytona_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    target: rig.target.map(|s| {
                        validate_daytona_target(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    auto_stop_minutes: rig.auto_stop_minutes.map(Spanned::into_inner),
                    auto_archive_days: rig.auto_archive_days.map(Spanned::into_inner),
                },
                "boat" => RigProviderConfig::Boat {
                    api_key: rig.api_key.map(|s| secret_def_to_source(s.into_inner())),
                    api_url: rig.api_url.map(|s| {
                        normalize_boat_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    org: rig
                        .org
                        .map(|s| validate_boat_org(s.get_ref()).unwrap_or_else(|_| s.into_inner())),
                    machine_type: rig.machine_type.map(|s| {
                        BoatMachineType::parse_config_str(s.get_ref()).unwrap_or_default()
                    }),
                    no_env: rig.no_env.map(Spanned::into_inner).unwrap_or(true),
                },
                "cloudflare" => {
                    let raw_url = rig
                        .url
                        .map(Spanned::into_inner)
                        .expect("validated cloudflare rig has url");
                    let url = normalize_cloudflare_url(&raw_url).unwrap_or(raw_url);
                    RigProviderConfig::Cloudflare {
                        url,
                        token: rig.token.map(|s| secret_def_to_source(s.into_inner())),
                        cf_access_client_id: rig
                            .cf_access_client_id
                            .map(|s| secret_def_to_source(s.into_inner())),
                        cf_access_client_secret: rig
                            .cf_access_client_secret
                            .map(|s| secret_def_to_source(s.into_inner())),
                        default_disk_mib: rig.default_disk_mib.map(Spanned::into_inner),
                    }
                }
                "modal" => RigProviderConfig::Modal {
                    app: rig.app.map(|s| {
                        crate::provider::modal::auth::validate_modal_app_name(s.get_ref())
                            .unwrap_or_else(|_| s.into_inner())
                    }),
                    modal_environment: rig.modal_environment.map(|s| {
                        validate_modal_environment(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    profile: rig.profile.map(|s| {
                        crate::provider::modal::auth::validate_modal_profile(s.get_ref())
                            .unwrap_or_else(|_| s.into_inner())
                    }),
                    server_url: rig.server_url.map(|s| {
                        normalize_modal_server_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    token_id: rig.token_id.map(|s| secret_def_to_source(s.into_inner())),
                    token_secret: rig
                        .token_secret
                        .map(|s| secret_def_to_source(s.into_inner())),
                    runtime: rig
                        .runtime
                        .map(|s| ModalRuntime::parse_config_str(s.get_ref()).unwrap_or_default())
                        .unwrap_or_default(),
                    gpu: rig
                        .gpu
                        .map(|s| {
                            s.get_ref()
                                .as_vec()
                                .into_iter()
                                .map(|g| g.trim().to_string())
                                .collect()
                        })
                        .unwrap_or_default(),
                    regions: rig
                        .regions
                        .map(|r| {
                            r.into_inner()
                                .into_iter()
                                .map(|s| {
                                    crate::provider::modal::auth::validate_modal_region(s.get_ref())
                                        .unwrap_or_else(|_| s.into_inner())
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    arch: rig.arch.and_then(|s| TargetArch::parse(s.get_ref())),
                    snapshot_ttl_days: rig.snapshot_ttl_days.map(Spanned::into_inner),
                },
                "e2b" => RigProviderConfig::E2b {
                    api_key: rig.api_key.map(|s| secret_def_to_source(s.into_inner())),
                    domain: rig.domain.map(|s| {
                        validate_e2b_domain(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    api_url: rig.api_url.map(|s| {
                        normalize_e2b_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    sandbox_url: rig.sandbox_url.map(|s| {
                        normalize_e2b_sandbox_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    paused_retention_days: rig.paused_retention_days.map(Spanned::into_inner),
                },
                "sprites" => RigProviderConfig::Sprites {
                    token: rig.token.map(|s| secret_def_to_source(s.into_inner())),
                    api_url: rig.api_url.map(|s| {
                        normalize_sprites_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                },
                "instavm" => RigProviderConfig::InstaVm {
                    api_key: rig.api_key.map(|s| secret_def_to_source(s.into_inner())),
                    api_url: rig.api_url.map(|s| {
                        normalize_instavm_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    ssh_host: rig.ssh_host.map(|s| {
                        validate_instavm_ssh_host(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                },
                "vercel" => RigProviderConfig::Vercel {
                    project: rig
                        .project
                        .map(|s| {
                            validate_vercel_project(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                        })
                        .unwrap_or_default(),
                    team: rig.team.map(|s| {
                        validate_vercel_team(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    token: rig.token.map(|s| secret_def_to_source(s.into_inner())),
                    region: rig.region.map(|s| {
                        validate_vercel_region(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    arch: rig.arch.and_then(|s| TargetArch::parse(s.get_ref())),
                    base_image: rig.base_image.map(|s| {
                        validate_vercel_base_image(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                    snapshot_expiration_days: rig.snapshot_expiration_days.map(Spanned::into_inner),
                    api_url: rig.api_url.map(|s| {
                        normalize_vercel_api_url(s.get_ref()).unwrap_or_else(|_| s.into_inner())
                    }),
                },
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        rig.provider.span().start,
                        format!("unknown provider `{other}` for Rig `{name}`"),
                    ));
                }
            };
            self.rigs.insert(
                name.clone(),
                RigConfig {
                    name,
                    provider,
                    allow_host_docker: rig
                        .allow_host_docker
                        .map(Spanned::into_inner)
                        .unwrap_or(false),
                    idle_minutes: rig.idle_minutes.map(Spanned::into_inner),
                    hold_cap_minutes: rig.hold_cap_minutes.map(Spanned::into_inner),
                },
            );
        }
        for (name, def) in cfg.secrets {
            self.secrets
                .insert(name, secret_def_to_source(def.into_inner()));
        }
        if let Some(git) = cfg.git {
            self.apply_git(path, src, git)?;
        }
        if let Some(shim) = cfg.shim {
            self.apply_shim(path, src, shim, ShimModeSource::UserConfig)?;
        }
        if let Some(update) = cfg.update
            && let Some(notify) = update.notify
        {
            self.update.notify = notify.into_inner();
        }
        if let Some(tel) = cfg.telemetry {
            self.telemetry = ResolvedTelemetryConfig::from_raw(
                tel.enabled.map(Spanned::into_inner),
                tel.usage.map(Spanned::into_inner),
                tel.errors.map(Spanned::into_inner),
            );
        }
        if let Some(defaults) = cfg.defaults {
            self.apply_sections(
                path,
                src,
                defaults.env,
                defaults.deps,
                defaults.sync,
                defaults.resources,
                defaults.run,
                false,
            )?;
        }
        Ok(())
    }

    fn apply_repo(
        &mut self,
        path: &Path,
        src: &str,
        cfg: RepoConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.rig {
            let val = rig.get_ref().trim();
            if val.is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    rig.span().start,
                    "`rig` must not be empty",
                ));
            }
            self.repo_rig = Some(val.to_string());
        }
        self.apply_sections(
            path,
            src,
            cfg.env,
            cfg.deps,
            cfg.sync,
            cfg.resources,
            cfg.run.map(Into::into),
            true,
        )
    }

    fn apply_local_repo(
        &mut self,
        path: &Path,
        src: &str,
        cfg: LocalRepoConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.rig {
            let val = rig.get_ref().trim();
            if val.is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    rig.span().start,
                    "`rig` must not be empty",
                ));
            }
            self.local_rig = Some(val.to_string());
        }
        for (name, def) in cfg.secrets {
            self.secrets
                .insert(name, secret_def_to_source(def.into_inner()));
        }
        if let Some(git) = cfg.git {
            self.apply_git(path, src, git)?;
        }
        if let Some(shim) = cfg.shim {
            self.apply_shim(path, src, shim, ShimModeSource::LocalConfig)?;
        }
        self.apply_sections(
            path,
            src,
            cfg.env,
            cfg.deps,
            cfg.sync,
            cfg.resources,
            cfg.run,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_sections(
        &mut self,
        path: &Path,
        src: &str,
        env: Option<EnvSection>,
        deps: Option<DepsSection>,
        sync: Option<SyncSection>,
        resources: Option<ResourcesSection>,
        run: Option<RunSection>,
        from_repo: bool,
    ) -> Result<(), OffrigError> {
        if let Some(env) = env {
            self.apply_env(path, src, env)?;
        }
        if let Some(deps) = deps {
            self.apply_deps(path, src, deps)?;
        }
        if let Some(sync) = sync {
            self.apply_sync(path, src, sync)?;
        }
        if let Some(resources) = resources {
            self.apply_resources(path, src, resources)?;
        }
        if let Some(run) = run {
            self.apply_run(path, src, run, from_repo)?;
        }
        Ok(())
    }

    fn apply_env(&mut self, path: &Path, src: &str, env: EnvSection) -> Result<(), OffrigError> {
        if let (Some(_img), Some(df)) = (&env.image, &env.dockerfile) {
            return Err(spanned_error(
                path,
                src,
                df.span().start,
                "`env.image` and `env.dockerfile` are mutually exclusive",
            ));
        }
        if let Some(img) = env.image {
            let trimmed = img.get_ref().trim();
            if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
                return Err(spanned_error(
                    path,
                    src,
                    img.span().start,
                    "`env.image` must be a non-empty single-line OCI image reference",
                ));
            }
            self.env_source = BaseImageSource::Image {
                image: trimmed.to_string(),
            };
        }
        if let Some(df) = env.dockerfile {
            let raw = df.get_ref().trim();
            validate_worktree_relative_path(raw, "env.dockerfile")
                .map_err(|msg| spanned_error(path, src, df.span().start, msg))?;
            self.env_source = BaseImageSource::Dockerfile {
                dockerfile: raw.to_string(),
            };
        }
        if let Some(pkgs) = env.packages {
            for item in pkgs {
                let raw = item.get_ref().as_str();
                let (negated, token) = match raw.strip_prefix('!') {
                    Some(t) => (true, t),
                    None => (false, raw),
                };
                if !is_valid_package_token(token) {
                    return Err(spanned_error(
                        path,
                        src,
                        item.span().start,
                        format!(
                            "invalid package token `{raw}` in `env.packages` \
                             (expected Debian/Alpine/RPM package name `[a-z0-9][a-z0-9+.-]+`)"
                        ),
                    ));
                }
                if negated {
                    self.packages.retain(|p| p != token);
                } else if !self.packages.iter().any(|p| p == token) {
                    self.packages.push(token.to_string());
                }
            }
        }
        if let Some(setup) = env.setup {
            let val = setup.get_ref().trim();
            if val.is_empty() {
                self.setup = None;
            } else {
                self.setup = Some(setup.into_inner());
            }
        }
        Ok(())
    }

    fn apply_deps(&mut self, path: &Path, src: &str, deps: DepsSection) -> Result<(), OffrigError> {
        if let Some(enabled) = deps.enabled {
            self.deps_enabled = *enabled.get_ref();
            self.deps_enabled_set = true;
        }
        if let Some(auto_update) = deps.auto_update {
            self.deps_auto_update = *auto_update.get_ref();
        }
        if let Some(lockfiles) = deps.lockfiles {
            let (line, col) = byte_offset_to_line_col(src, lockfiles.span().start);
            let mut validated = Vec::new();
            for entry in lockfiles.into_inner() {
                let raw = entry.get_ref().as_str();
                validate_worktree_relative_path(raw, "deps.lockfiles")
                    .map_err(|msg| spanned_error(path, src, entry.span().start, msg))?;
                if !validated.iter().any(|p| p == raw) {
                    validated.push(raw.to_string());
                }
            }
            self.deps_lockfiles = Some((path.to_path_buf(), line, col, validated));
        }
        if let Some(command) = deps.command {
            let (line, col) = byte_offset_to_line_col(src, command.span().start);
            self.deps_command = Some((path.to_path_buf(), line, col, command.into_inner()));
        }
        Ok(())
    }

    fn apply_sync(&mut self, path: &Path, src: &str, sync: SyncSection) -> Result<(), OffrigError> {
        if let Some(remote_only) = sync.remote_only {
            for item in remote_only {
                let raw = item.get_ref().as_str();
                RemoteOnlyRules::validate_pattern(raw)
                    .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
                // Concatenate in layer order without string cancellation so `!` negation
                // evaluates against both built-ins and prior layers cleanly.
                self.sync_remote_only.push(raw.to_string());
            }
        }
        if let Some(include) = sync.include {
            for item in include {
                let raw = item.get_ref().as_str();
                let body = raw.strip_prefix('!').unwrap_or(raw);
                // Validate BEFORE storing so checked-in `offrig.toml` can never
                // reference escaping or `.git` paths even if later negated.
                validate_worktree_relative_path(body, "sync.include")
                    .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
                GlobRuleSet::validate_pattern(raw)
                    .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
                // Preserve layer order so `!` glob negation evaluates across layers.
                self.sync_include.push(raw.to_string());
            }
        }
        if let Some(git) = sync.git {
            self.sync_git = match git.get_ref().as_str() {
                "auto" => SyncGitMode::Auto,
                "full" => SyncGitMode::Full,
                "off" => SyncGitMode::Off,
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        git.span().start,
                        format!(
                            "invalid `sync.git` value `{other}` (expected \"auto\", \"full\", or \"off\")"
                        ),
                    ));
                }
            };
        }
        if let Some(max_bytes) = sync.git_max_bytes {
            self.sync_git_max_bytes = Some(*max_bytes.get_ref());
        }
        if let Some(conflict) = sync.conflict {
            self.sync_conflict = match conflict.get_ref().as_str() {
                "fail" => SyncConflictPolicy::Fail,
                "overwrite" => SyncConflictPolicy::Overwrite,
                "keep-local" => SyncConflictPolicy::KeepLocal,
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        conflict.span().start,
                        format!(
                            "invalid `sync.conflict` value `{other}` \
                             (expected \"fail\", \"overwrite\", or \"keep-local\")"
                        ),
                    ));
                }
            };
        }
        Ok(())
    }

    fn apply_git(&mut self, path: &Path, src: &str, git: GitConfigFile) -> Result<(), OffrigError> {
        for item in git.credential_hosts {
            let raw = item.get_ref().as_str();
            let (negated, body) = match raw.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, raw),
            };
            let normalized = normalize_credential_host(body)
                .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
            if negated {
                self.git_credential_hosts.retain(|h| h != &normalized);
            } else if !self.git_credential_hosts.iter().any(|h| h == &normalized) {
                self.git_credential_hosts.push(normalized);
            }
        }
        Ok(())
    }

    fn apply_shim(
        &mut self,
        path: &Path,
        src: &str,
        shim: ShimSection,
        layer_source: ShimModeSource,
    ) -> Result<(), OffrigError> {
        if let Some(mode) = shim.mode {
            let parsed = ShimMode::parse_config_str(mode.get_ref())
                .map_err(|msg| spanned_error(path, src, mode.span().start, msg))?;
            self.shim.mode = parsed;
            self.shim.mode_source = layer_source;
        }
        if let Some(quiet) = shim.quiet {
            self.shim.quiet = *quiet.get_ref();
        }
        if let Some(routing) = shim.routing {
            if let Some(max_conc) = routing.max_local_concurrent {
                let v = *max_conc.get_ref();
                if !(1..=MAX_SHIM_LOCAL_CONCURRENT).contains(&v) {
                    return Err(spanned_error(
                        path,
                        src,
                        max_conc.span().start,
                        format!(
                            "`shim.routing.max_local_concurrent` ({v}) must be in 1..={MAX_SHIM_LOCAL_CONCURRENT}"
                        ),
                    ));
                }
                self.shim.routing.max_local_concurrent = v;
            }
            if let Some(ratio) = routing.max_load_ratio {
                let validated = LoadRatio::new(*ratio.get_ref())
                    .map_err(|msg| spanned_error(path, src, ratio.span().start, msg))?;
                self.shim.routing.max_load_ratio = validated;
            }
            if let Some(min_mem) = routing.min_free_memory_percent {
                let v = *min_mem.get_ref();
                if v > MAX_SHIM_MIN_FREE_MEMORY_PERCENT {
                    return Err(spanned_error(
                        path,
                        src,
                        min_mem.span().start,
                        format!(
                            "`shim.routing.min_free_memory_percent` ({v}) must be in 0..={MAX_SHIM_MIN_FREE_MEMORY_PERCENT}"
                        ),
                    ));
                }
                self.shim.routing.min_free_memory_percent = v;
            }
        }
        if let Some(commands) = shim.commands {
            for (cmd_name, entry) in commands {
                if let Err(msg) = validate_shim_command_name(&cmd_name) {
                    return Err(spanned_error(path, src, entry.span().start, msg));
                }
                let inner = entry.into_inner();
                let parsed = ShimMode::parse_config_str(inner.mode.get_ref())
                    .map_err(|msg| spanned_error(path, src, inner.mode.span().start, msg))?;
                self.shim
                    .commands
                    .insert(cmd_name, ShimCommandConfig { mode: parsed });
            }
        }
        Ok(())
    }

    fn apply_resources(
        &mut self,
        path: &Path,
        src: &str,
        resources: ResourcesSection,
    ) -> Result<(), OffrigError> {
        if let Some(cpu) = resources.cpu {
            if *cpu.get_ref() < 1 {
                return Err(spanned_error(
                    path,
                    src,
                    cpu.span().start,
                    "`resources.cpu` must be at least 1",
                ));
            }
            self.resources.cpu = Some(*cpu.get_ref());
        }
        if let Some(mem) = resources.memory_mib {
            if *mem.get_ref() < MIN_MEMORY_MIB {
                return Err(spanned_error(
                    path,
                    src,
                    mem.span().start,
                    format!("`resources.memory_mib` must be at least {MIN_MEMORY_MIB} MiB"),
                ));
            }
            self.resources.memory_mib = Some(*mem.get_ref());
        }
        if let Some(disk) = resources.disk_mib {
            if *disk.get_ref() == 0 {
                return Err(spanned_error(
                    path,
                    src,
                    disk.span().start,
                    "`resources.disk_mib` must be greater than zero",
                ));
            }
            self.resources.disk_mib = Some(*disk.get_ref());
        }
        if let Some(idle) = resources.idle_minutes {
            self.resources.idle_minutes = Some(*idle.get_ref());
        }
        if let Some(hold_cap) = resources.hold_cap_minutes {
            self.resources.hold_cap_minutes = Some(*hold_cap.get_ref());
        }
        if let Some(mg) = resources.memory_guard {
            self.resources.memory_guard = *mg.get_ref();
        }
        if let Some(soft_pct) = resources.memory_guard_soft_pct {
            let v = *soft_pct.get_ref();
            if !(1..=100).contains(&v) {
                return Err(spanned_error(
                    path,
                    src,
                    soft_pct.span().start,
                    "`resources.memory_guard_soft_pct` must be in 1..=100",
                ));
            }
            self.resources.memory_guard_soft_pct = v;
        }
        if let Some(hard_pct) = resources.memory_guard_hard_pct {
            let v = *hard_pct.get_ref();
            if !(1..=100).contains(&v) {
                return Err(spanned_error(
                    path,
                    src,
                    hard_pct.span().start,
                    "`resources.memory_guard_hard_pct` must be in 1..=100",
                ));
            }
            self.resources.memory_guard_hard_pct = v;
        }
        if let Some(soft_min) = resources.memory_guard_soft_min_mib {
            self.resources.memory_guard_soft_min_mib = *soft_min.get_ref();
        }
        if let Some(hard_min) = resources.memory_guard_hard_min_mib {
            self.resources.memory_guard_hard_min_mib = *hard_min.get_ref();
        }
        Ok(())
    }

    fn apply_run(
        &mut self,
        path: &Path,
        src: &str,
        run: RunSection,
        from_repo: bool,
    ) -> Result<(), OffrigError> {
        if let Some(docker) = run.docker {
            self.run_docker = match docker.get_ref().as_str() {
                "off" => {
                    if !from_repo {
                        self.run_docker_authorized_locally = false;
                    }
                    DockerMode::Off
                }
                "dind" => {
                    if !from_repo {
                        self.run_docker_authorized_locally = false;
                    }
                    DockerMode::Dind
                }
                "host" => {
                    if !from_repo {
                        self.run_docker_authorized_locally = true;
                    }
                    DockerMode::Host
                }
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        docker.span().start,
                        format!(
                            "invalid `run.docker` value `{other}` (expected \"off\", \"dind\", or \"host\")"
                        ),
                    ));
                }
            };
        }
        if let Some(secrets) = run.secrets {
            for item in secrets {
                let raw = item.get_ref().as_str();
                let (negated, name) = match raw.strip_prefix('!') {
                    Some(t) => (true, t),
                    None => (false, raw),
                };
                validate_secret_name(path, src, item.span().start, name)?;
                if negated {
                    self.run_secrets.retain(|s| s != name);
                } else if !self.run_secrets.iter().any(|s| s == name) {
                    self.run_secrets.push(name.to_string());
                }
            }
        }
        if let Some(ports) = run.ports {
            for item in ports {
                let offset = item.span().start;
                match item.into_inner() {
                    PortSpecInput::Number(p) => {
                        if p == 0 {
                            return Err(spanned_error(
                                path,
                                src,
                                offset,
                                "`run.ports` port number must be in 1..=65535",
                            ));
                        }
                        let mapping = PortMapping {
                            local: p,
                            remote: p,
                        };
                        if !self.run_ports.contains(&mapping) {
                            self.run_ports.push(mapping);
                        }
                    }
                    PortSpecInput::Spec(spec) => {
                        apply_port_spec_str(&mut self.run_ports, &spec)
                            .map_err(|msg| spanned_error(path, src, offset, msg))?;
                    }
                }
            }
        }
        if let Some(env_map) = run.env {
            for (key, val) in env_map {
                if key.is_empty() || key.contains('=') || key.contains('\0') {
                    return Err(spanned_error(
                        path,
                        src,
                        val.span().start,
                        format!("invalid environment variable name `{key}` in `[run.env]`"),
                    ));
                }
                let offset = val.span().start;
                match val.into_inner() {
                    EnvEntryValue::Bool(true) => {
                        self.run_env.insert(key, EnvDirective::Passthrough);
                    }
                    EnvEntryValue::Bool(false) => {
                        self.run_env.remove(&key);
                    }
                    EnvEntryValue::Literal(lit) => {
                        if lit.contains('\0') {
                            return Err(spanned_error(
                                path,
                                src,
                                offset,
                                format!("`run.env.{key}` must not contain NUL bytes"),
                            ));
                        }
                        self.run_env
                            .insert(key, EnvDirective::Literal { value: lit });
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<ResolvedConfig, OffrigError> {
        self.packages.sort();
        self.packages.dedup();

        let deps_enabled = if self.deps_enabled_set {
            self.deps_enabled
        } else {
            true
        };

        let deps_lockfiles = match self.deps_lockfiles {
            Some((path, line, col, list)) => {
                if deps_enabled && list.is_empty() {
                    return Err(OffrigError::Config(format!(
                        "{}:{line}:{col}: `deps.lockfiles` cannot be empty when `[deps]` is enabled \
                         (use `[deps] enabled = false` to disable dependency Snapshots)",
                        path.display()
                    )));
                }
                Some(list)
            }
            None => None,
        };

        let deps_command = match self.deps_command {
            Some((path, line, col, cmd)) => {
                if deps_enabled && cmd.trim().is_empty() {
                    return Err(OffrigError::Config(format!(
                        "{}:{line}:{col}: `deps.command` cannot be empty when `[deps]` is enabled \
                         (use `[deps] enabled = false` to disable dependency Snapshots)",
                        path.display()
                    )));
                }
                Some(cmd)
            }
            None => None,
        };

        if self.resources.memory_guard_soft_pct == 0
            || self.resources.memory_guard_hard_pct > 100
            || self.resources.memory_guard_soft_pct >= self.resources.memory_guard_hard_pct
        {
            return Err(OffrigError::Config(format!(
                "invalid memory guard thresholds: `resources.memory_guard_soft_pct` ({}) must be strictly less than `resources.memory_guard_hard_pct` ({}) within 1..=100",
                self.resources.memory_guard_soft_pct, self.resources.memory_guard_hard_pct
            )));
        }
        if self.resources.memory_guard_hard_min_mib > self.resources.memory_guard_soft_min_mib {
            return Err(OffrigError::Config(format!(
                "invalid memory guard thresholds: `resources.memory_guard_hard_min_mib` ({}) must be <= `resources.memory_guard_soft_min_mib` ({})",
                self.resources.memory_guard_hard_min_mib, self.resources.memory_guard_soft_min_mib
            )));
        }

        Ok(ResolvedConfig {
            layers: self.layers,
            default_rig: self.default_rig,
            repo_rig: self.repo_rig,
            local_rig: self.local_rig,
            rigs: self.rigs,
            secrets: self.secrets,
            git: ResolvedGitConfig {
                credential_hosts: self.git_credential_hosts,
            },
            shim: self.shim,
            update: self.update,
            telemetry: self.telemetry,
            env: ResolvedEnvConfig {
                source: self.env_source,
                packages: self.packages,
                setup: self.setup,
            },
            deps: ResolvedDepsConfig {
                enabled: deps_enabled,
                auto_update: self.deps_auto_update,
                lockfiles: deps_lockfiles,
                command: deps_command,
            },
            sync: ResolvedSyncConfig {
                remote_only: self.sync_remote_only,
                include: self.sync_include,
                git: self.sync_git,
                git_max_bytes: self.sync_git_max_bytes.unwrap_or(DEFAULT_GIT_MAX_BYTES),
                conflict: self.sync_conflict,
            },
            resources: self.resources,
            run: ResolvedRunConfig {
                docker: self.run_docker,
                docker_authorized_locally: self.run_docker_authorized_locally,
                secrets: self.run_secrets,
                ports: self.run_ports,
                env: self.run_env,
            },
        })
    }
}

fn secret_def_to_source(def: SecretDefFile) -> SecretSource {
    if let Some(var) = def.env {
        SecretSource::Env {
            var: var.into_inner(),
        }
    } else if let Some(path) = def.file {
        SecretSource::File {
            path: path.into_inner(),
        }
    } else if let Some(argv) = def.cmd {
        SecretSource::Cmd {
            argv: argv.into_inner(),
        }
    } else {
        unreachable!("validate_secret_def ensures exactly one source is set")
    }
}

fn parse_port_u16(raw: &str) -> Result<u16, String> {
    let p: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port `{raw}` in `run.ports` (expected 1..=65535)"))?;
    if p == 0 {
        return Err("`run.ports` port number must be in 1..=65535".to_string());
    }
    Ok(p)
}

fn apply_port_spec_str(ports: &mut Vec<PortMapping>, raw: &str) -> Result<(), String> {
    let (negated, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if body.is_empty() {
        return Err(format!("invalid port specification `{raw}` in `run.ports`"));
    }

    if let Some((left, right)) = body.split_once(':') {
        let local = parse_port_u16(left)?;
        let remote = parse_port_u16(right)?;
        let mapping = PortMapping { local, remote };
        if negated {
            ports.retain(|m| *m != mapping);
        } else if !ports.contains(&mapping) {
            ports.push(mapping);
        }
    } else {
        let p = parse_port_u16(body)?;
        if negated {
            ports.retain(|m| m.remote != p);
        } else {
            let mapping = PortMapping {
                local: p,
                remote: p,
            };
            if !ports.contains(&mapping) {
                ports.push(mapping);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-cfg-unit-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn enforces_unknown_keys_and_adr_0005_trust_boundary_with_file_line_col() {
        let tmp = TempDir::new("adr0005");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, "/dev/null".to_string())]);

        // Unknown key reports exact line:col.
        fs::write(repo.join("offrig.toml"), "[env]\nunknown_key = 1\n").unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("offrig.toml:2:1:"), "msg={msg}");

        // Checked-in [secrets.*] rejected.
        fs::write(
            repo.join("offrig.toml"),
            "\n[secrets.NPM_TOKEN]\ncmd = [\"op\", \"read\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");
        assert!(err.to_string().contains("ADR-0005"), "err={err}");

        // Checked-in [rigs.*] rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[rigs.local]\nprovider = \"local\"\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:1:"), "err={err}");

        // Checked-in [run] allow_host_docker rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[run]\nallow_host_docker = true\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // Checked-in [git] rejected (prevents untrusted repos from authorizing host git creds).
        fs::write(
            repo.join("offrig.toml"),
            "[git]\ncredential_hosts = [\"github.com\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:1:"), "err={err}");

        // CLI `--secret` accepts names only and never echoes inline secret values.
        let secret_err = validate_cli_secret_name("NPM_TOKEN=ghp_super_secret_999").unwrap_err();
        assert!(
            !secret_err.to_string().contains("ghp_super_secret_999"),
            "secret_err={secret_err}"
        );
        assert!(validate_cli_secret_name("NPM_TOKEN").is_ok());

        // [update] and [telemetry] are user-global only (rejected in both repo and local TOML).
        for (filename, reset_repo) in [("offrig.toml", false), ("offrig.local.toml", true)] {
            if reset_repo {
                fs::write(repo.join("offrig.toml"), "").unwrap();
            }
            for snippet in [
                "[update]\nnotify = false\n",
                "[telemetry]\nenabled = false\n",
            ] {
                fs::write(repo.join(filename), snippet).unwrap();
                let err =
                    ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
                assert!(
                    err.to_string().contains(&format!("{filename}:1:")),
                    "err={err}"
                );
            }
        }
        let _ = fs::remove_file(repo.join("offrig.local.toml"));

        // Escaping sync.include rejected BEFORE `!` cancellation.
        fs::write(
            repo.join("offrig.toml"),
            "[sync]\ninclude = [\"../secret\", \"!../secret\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // Shell injection in env.packages rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[env]\npackages = [\"curl; rm -rf /\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // offrig.local.toml rejects [rigs.*] while allowing [secrets.*].
        fs::write(repo.join("offrig.toml"), "").unwrap();
        fs::write(
            repo.join("offrig.local.toml"),
            "[rigs.box]\nprovider = \"ssh\"\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(
            err.to_string().contains("offrig.local.toml:1:"),
            "err={err}"
        );
    }

    #[test]
    fn validates_rig_fields_with_spans_and_enforces_host_docker_and_rmp_roundtrip() {
        let tmp = TempDir::new("rig-validation");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let cfg_path = tmp.path.join("config.toml");

        let check_err = |toml_body: &str, needle: &str| {
            fs::write(&cfg_path, toml_body).unwrap();
            let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
            let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(needle), "expected `{needle}` in `{msg}`");
            assert!(msg.contains("config.toml:"), "expected span in `{msg}`");
        };

        // Missing host on ssh rejected.
        check_err("[rigs.bad]\nprovider = \"ssh\"\n", "requires `host`");
        // Invalid socket paths rejected.
        check_err(
            "[rigs.bad]\nprovider = \"ssh\"\nhost = \"box\"\nsocket = \"relative.sock\"\n",
            "absolute POSIX",
        );
        check_err(
            "[rigs.bad]\nprovider = \"ssh\"\nhost = \"box\"\nsocket = \"/run/../docker.sock\"\n",
            "`..`",
        );
        check_err(
            "[rigs.bad]\nprovider = \"ssh\"\nhost = \"box\"\nsocket = \"/var/run/docker.sock/\"\n",
            "must not end with `/`",
        );
        check_err(
            "[rigs.bad]\nprovider = \"local\"\nsocket = \"/var/run/docker:bad.sock\"\n",
            "must not contain `:`",
        );
        // Cross-provider field and numeric bounds rejected.
        check_err(
            "[rigs.daytona]\nprovider = \"daytona\"\nallow_host_docker = true\n",
            "not valid for provider `daytona`",
        );
        check_err(
            "[rigs.e2b]\nprovider = \"e2b\"\nidle_minutes = 0\n",
            "1..=1440",
        );
        check_err(
            "[rigs.daytona]\nprovider = \"daytona\"\napi_url = \"https://user:pass@daytona.example/api\"\n",
            "embedded",
        );
        check_err(
            "[rigs.daytona]\nprovider = \"daytona\"\ntarget = \"us\\teast\"\n",
            "control characters",
        );
        assert_eq!(
            validate_daytona_target("Europe West").unwrap(),
            "Europe West"
        );

        // Valid multi-rig config + dangling default_rig stays parseable so recovery works.
        fs::write(
            &cfg_path,
            r#"
default_rig = "dangling"

[rigs.box]
provider = "ssh"
host = "dev@homelab.ts.net"
allow_host_docker = true

[rigs.pod]
provider = "ssh"
host = "podhost"
socket = "/run/user/1000/podman/podman.sock"

[rigs.cloud]
provider = "daytona"
api_key = { env = "DAYTONA_API_KEY" }
api_url = "https://daytona.example/api/"
target = "eu"
auto_stop_minutes = 15
"#,
        )
        .unwrap();
        fs::write(repo.join("offrig.toml"), "[run]\ndocker = \"host\"\n").unwrap();

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
        let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();

        // Implicit local has allow_host_docker = false, so host docker is blocked on run
        // while resolve_active_rig still succeeds for recovery commands like `sync pull`.
        let local_rig = cfg.resolve_active_rig("local").unwrap();
        assert!(!local_rig.allow_host_docker);
        assert_eq!(
            local_rig.endpoint_fingerprint(&ProviderRuntimeEnv::default()),
            "local:auto"
        );
        assert_eq!(
            local_rig.endpoint_fingerprint(&ProviderRuntimeEnv::with_docker_host(Some(
                "unix:///tmp/d.sock".to_string()
            ))),
            "local:env:unix:///tmp/d.sock"
        );
        let hd_err = cfg.validate_run_activation("local").unwrap_err();
        assert!(hd_err.to_string().contains("allow_host_docker = true"));

        // `box` has allow_host_docker = true -> passes run activation.
        let box_rig = cfg.validate_run_activation("box").unwrap();
        assert_eq!(
            box_rig.endpoint_fingerprint(&ProviderRuntimeEnv::default()),
            "ssh:dev@homelab.ts.net:/var/run/docker.sock"
        );

        // `pod` has custom socket and allow_host_docker = false -> blocked for host docker.
        let pod_rig = cfg.resolve_active_rig("pod").unwrap();
        assert_eq!(
            pod_rig.endpoint_fingerprint(&ProviderRuntimeEnv::default()),
            "ssh:podhost:/run/user/1000/podman/podman.sock"
        );
        assert!(cfg.validate_run_activation("pod").is_err());

        // `cloud` resolves actively, normalizes trailing `/` on `api_url`, exposes safe
        // non-secret summary/fingerprint, and refuses `docker = "host"`.
        let cloud = cfg.resolve_active_rig("cloud").unwrap();
        assert_eq!(
            cloud.endpoint_summary(),
            "https://daytona.example/api (target=eu, env:DAYTONA_API_KEY)"
        );
        assert_eq!(
            cloud.endpoint_fingerprint(&ProviderRuntimeEnv::default()),
            "daytona:https://daytona.example/api:eu:env:DAYTONA_API_KEY"
        );
        let cloud_hd_err = cfg.validate_run_activation("cloud").unwrap_err();
        assert!(
            cloud_hd_err
                .to_string()
                .contains("not supported on Daytona"),
            "err={cloud_hd_err}"
        );

        // Dangling default fails on resolve_rig.
        assert!(cfg.resolve_rig("dangling").is_err());

        // rmp_serde round-trip succeeds (non-flattened enums).
        let encoded = rmp_serde::to_vec_named(&cfg).unwrap();
        let decoded: ResolvedConfig = rmp_serde::from_slice(&encoded).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn shim_config_merges_user_and_local_and_rejects_checked_in_repo_file() {
        let tmp = TempDir::new("shim-config");
        let user_cfg = tmp.path.join("config.toml");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();

        fs::write(
            &user_cfg,
            r#"
[shim]
mode = "auto"
quiet = false

[shim.routing]
max_local_concurrent = 3
max_load_ratio = 0.85
min_free_memory_percent = 15

[shim.commands.cargo]
mode = "always"

[shim.commands.pnpm]
mode = "auto"
"#,
        )
        .unwrap();
        fs::write(
            repo.join("offrig.local.toml"),
            r#"
[shim]
quiet = true

[shim.routing]
max_local_concurrent = 1

[shim.commands.pnpm]
mode = "off"
"#,
        )
        .unwrap();

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
        let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert_eq!(cfg.shim.mode, ShimMode::Auto);
        assert!(cfg.shim.quiet);
        assert_eq!(cfg.shim.routing.max_local_concurrent, 1);
        assert_eq!(cfg.shim.routing.max_load_ratio.value(), 0.85);
        assert_eq!(cfg.shim.routing.min_free_memory_percent, 15);
        assert_eq!(cfg.shim.commands["cargo"].mode, ShimMode::Always);
        assert_eq!(cfg.shim.commands["pnpm"].mode, ShimMode::Off);

        // Checked-in `offrig.toml` containing `[shim]` must fail with file:line:col + ADR-0005.
        fs::write(
            repo.join("offrig.toml"),
            "[env]\npackages = []\n\n[shim]\nmode = \"always\"\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ADR-0005"), "expected ADR-0005: {msg}");
        assert!(msg.contains("offrig.toml:4:"), "expected line 4: {msg}");

        // Out-of-range thresholds and forbidden command names fail validation.
        fs::remove_file(repo.join("offrig.toml")).unwrap();
        fs::write(
            repo.join("offrig.local.toml"),
            "[shim.routing]\nmax_local_concurrent = 0\n",
        )
        .unwrap();
        assert!(ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).is_err());

        fs::write(
            repo.join("offrig.local.toml"),
            "[shim.commands.git]\nmode = \"always\"\n",
        )
        .unwrap();
        let git_err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(git_err.to_string().contains("forbidden command `git`"));
    }

    #[test]
    fn validate_ssh_host_enforces_unicode_at_and_dash_guards_without_echoing_control_bytes() {
        // Valid hosts: [user@]host, ~/.ssh/config alias, and IPv6 zone IDs (%en0).
        for valid in [
            "my-box",
            "dev@box.example.com",
            "fe80::1%en0",
            "alice@fe80::1%en0",
        ] {
            assert!(
                validate_ssh_host(valid).is_ok(),
                "expected `{valid}` to be accepted"
            );
        }

        // Rejected hosts: empty, leading `-`, `://`, Unicode whitespace, control chars,
        // multiple `@`, empty user/host around `@`, leading `-` after `@`.
        for invalid in [
            "",
            "   ",
            "-oProxyCommand=id",
            "alice@-oProxyCommand=id",
            "@box",
            "alice@",
            "a@b@c",
            "ssh://alice@box",
            "alice@box foo",
            "alice@box\u{00A0}foo",
            "alice@box\nProxyCommand id",
        ] {
            assert!(
                validate_ssh_host(invalid).is_err(),
                "expected `{invalid:?}` to be rejected"
            );
        }

        // Control-character rejections must not echo raw control bytes back into error text.
        let esc_host = "alice@box\x1b[31mred";
        let err = validate_ssh_host(esc_host).unwrap_err();
        assert!(
            !err.contains('\x1b') && !err.contains("red"),
            "control-char rejection echoed raw input: {err:?}"
        );
        let lf_host = "alice@box\nProxyCommand=id";
        let err = validate_ssh_host(lf_host).unwrap_err();
        assert!(
            !err.contains('\n') && !err.contains("ProxyCommand"),
            "newline rejection echoed raw input: {err:?}"
        );
    }

    #[test]
    fn validate_socket_path_rejects_unicode_whitespace_and_control_chars() {
        assert!(validate_socket_path("/var/run/docker.sock").is_ok());
        assert!(validate_socket_path("/run/user/1000/podman/podman.sock").is_ok());

        assert!(validate_socket_path("/var/run/docker\u{00A0}.sock").is_err());
        let err = validate_socket_path("/var/run/docker\x1b.sock").unwrap_err();
        assert!(
            !err.contains('\x1b'),
            "socket path error echoed raw control byte: {err:?}"
        );
    }

    #[test]
    fn rejects_repo_run_env_passthrough_while_allowing_user_and_local_passthrough() {
        let tmp = TempDir::new("p0-01-run-env");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let user_cfg = tmp.path.join("config.toml");
        fs::write(
            &user_cfg,
            "[defaults.run.env]\nUSER_PASS = true\nDROPPED_BY_REPO = true\n",
        )
        .unwrap();
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);

        // Checked-in `offrig.toml` with `[run.env] KEY = true` must be rejected with span + ADR-0005.
        fs::write(
            repo.join("offrig.toml"),
            "[run.env]\nAWS_SECRET_ACCESS_KEY = true\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("offrig.toml:2:"), "msg={msg}");
        assert!(msg.contains("ADR-0005"), "msg={msg}");
        assert!(
            msg.contains("offrig.local.toml") && msg.contains("config.toml"),
            "msg={msg}"
        );

        // Checked-in static literals + `false` opt-outs succeed, while user & local passthrough work.
        fs::write(
            repo.join("offrig.toml"),
            "[run.env]\nSTATIC_VAL = \"ok\"\nDROPPED_BY_REPO = false\n",
        )
        .unwrap();
        fs::write(
            repo.join("offrig.local.toml"),
            "[run.env]\nLOCAL_PASS = true\n",
        )
        .unwrap();

        let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        let resolved = cfg
            .resolve_run_env(&[], |k| match k {
                "USER_PASS" => Some("u".to_string()),
                "LOCAL_PASS" => Some("l".to_string()),
                "DROPPED_BY_REPO" => Some("should-not-appear".to_string()),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            resolved,
            vec![
                ("LOCAL_PASS".to_string(), "l".to_string()),
                ("STATIC_VAL".to_string(), "ok".to_string()),
                ("USER_PASS".to_string(), "u".to_string()),
            ]
        );
    }

    #[test]
    fn blocks_repo_rig_with_host_docker_unless_authorized_locally_or_via_cli() {
        let tmp = TempDir::new("p1-06-rig-host-docker");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let user_cfg = tmp.path.join("config.toml");

        fs::write(
            &user_cfg,
            r#"
default_rig = "cloud"

[rigs.homelab]
provider = "ssh"
host = "dev@homelab.ts.net"
allow_host_docker = true

[rigs.cloud]
provider = "daytona"
"#,
        )
        .unwrap();
        fs::write(
            repo.join("offrig.toml"),
            "rig = \"homelab\"\n\n[run]\ndocker = \"host\"\n",
        )
        .unwrap();

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
        let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert_eq!(cfg.effective_rig(None), "homelab");

        // Without local/CLI authorization, checked-in `rig` + `docker = "host"` is blocked.
        let err = cfg.validate_run_activation("homelab").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ADR-0005"), "msg={msg}");
        assert!(msg.contains("offrig.local.toml"), "msg={msg}");

        // Explicit CLI `--rig homelab` authorizes it.
        assert!(
            cfg.validate_run_activation_with_cli("homelab", Some("homelab"))
                .is_ok()
        );

        // Local opt-in via `offrig.local.toml` `rig = "homelab"` authorizes it.
        fs::write(repo.join("offrig.local.toml"), "rig = \"homelab\"\n").unwrap();
        let cfg_local_rig = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert!(cfg_local_rig.validate_run_activation("homelab").is_ok());

        // Local opt-in via `offrig.local.toml` `[run] docker = "host"` authorizes it.
        fs::write(repo.join("offrig.local.toml"), "[run]\ndocker = \"host\"\n").unwrap();
        let cfg_local_docker =
            ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert!(cfg_local_docker.validate_run_activation("homelab").is_ok());
        fs::remove_file(repo.join("offrig.local.toml")).unwrap();

        // User-global `default_rig = "homelab"` authorizes it.
        fs::write(
            &user_cfg,
            r#"
default_rig = "homelab"

[rigs.homelab]
provider = "ssh"
host = "dev@homelab.ts.net"
allow_host_docker = true
"#,
        )
        .unwrap();
        let cfg_user_default =
            ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert!(cfg_user_default.validate_run_activation("homelab").is_ok());
    }
}
