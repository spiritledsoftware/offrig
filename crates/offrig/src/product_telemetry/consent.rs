//! Compile-time key inclusion, runtime env override validation, strict fail-closed consent
//! precedence, and shared `DO_NOT_TRACK` / `CI` / `sudo` boundary helpers (`ADR-0023`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::cli::{ParsedCommand, ShimCommand, TelemetryCommand};
use crate::config::{ResolvedConfig, ResolvedTelemetryConfig};
use crate::update::origin::{InstallOrigin, detect_install_origin_with_env};

include!(concat!(env!("OUT_DIR"), "/product_telemetry_config.rs"));

pub const ENV_DO_NOT_TRACK: &str = "DO_NOT_TRACK";
pub const ENV_OFFRIG_TELEMETRY: &str = "OFFRIG_TELEMETRY";
pub const ENV_OFFRIG_NO_TELEMETRY: &str = "OFFRIG_NO_TELEMETRY";
pub const ENV_TELEMETRY_POSTHOG_HOST: &str = "OFFRIG_TELEMETRY_POSTHOG_HOST";
pub const ENV_TELEMETRY_POSTHOG_API_KEY: &str = "OFFRIG_TELEMETRY_POSTHOG_API_KEY";
pub const ENV_TELEMETRY_SENTRY_DSN: &str = "OFFRIG_TELEMETRY_SENTRY_DSN";
pub const ENV_TELEMETRY_FLUSH_TIMEOUT_SECS: &str = "OFFRIG_TELEMETRY_FLUSH_TIMEOUT_SECS";
pub const ENV_NO_TELEMETRY_FLUSH: &str = "OFFRIG_NO_TELEMETRY_FLUSH";

pub const DEFAULT_POSTHOG_HOST: &str = "https://us.i.posthog.com";
pub const DEFAULT_FLUSH_TIMEOUT_SECS: u64 = 3;
pub const MAX_FLUSH_TIMEOUT_SECS: u64 = 30;

const CI_ENV_VARS: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
    "TRAVIS",
    "JENKINS_URL",
    "TF_BUILD",
    "CODEBUILD_BUILD_ID",
];

/// Validated PostHog ingestion endpoint and write-only project API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostHogEndpoint {
    pub host: String,
    pub api_key: String,
}

/// Validated Sentry DSN split into envelope URL, public key, and canonical DSN string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentryEndpoint {
    pub dsn: String,
    pub envelope_url: String,
    pub public_key: String,
    pub project_id: String,
}

/// Whether official compile-time keys were baked into this binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CompileTimeConfigured {
    pub posthog: bool,
    pub sentry: bool,
}

/// Resolved endpoint configuration + any env override validation warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEndpoints {
    pub posthog: Option<PostHogEndpoint>,
    pub sentry: Option<SentryEndpoint>,
    pub flush_timeout_secs: u64,
    pub runtime_override_active: bool,
    pub compile_time_configured: CompileTimeConfigured,
    pub warnings: Vec<String>,
}

/// Full fail-closed consent evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentDecision {
    pub enabled: bool,
    pub usage_enabled: bool,
    pub errors_enabled: bool,
    pub reason: &'static str,
    pub endpoints: ResolvedEndpoints,
    pub install_origin: InstallOrigin,
    pub warnings: Vec<String>,
}

/// Inputs to [`evaluate_consent`].
#[derive(Debug, Clone, Copy)]
pub struct ConsentContext<'a> {
    pub raw_exe: &'a Path,
    pub euid_is_root: bool,
    pub state_dir: Option<&'a Path>,
    pub cache_dir: Option<&'a Path>,
    pub offline: bool,
    pub internal_helper: bool,
}

/// Shared `DO_NOT_TRACK` parser following `https://donottrack.sh`:
/// any non-empty trimmed value **except** `"0"`, `"false"`, `"no"`, `"off"` (ASCII
/// case-insensitive) disables tracking.
pub fn is_do_not_track(raw: Option<&str>) -> bool {
    let Some(v) = raw else {
        return false;
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return false;
    }
    !(trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off"))
}

/// Returns `true` when any standard CI environment variable is set to a non-empty value
/// other than `"0"` or `"false"` (ASCII case-insensitive).
pub fn is_ci_env<F>(env_lookup: &mut F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    for var in CI_ENV_VARS {
        if let Some(raw) = env_lookup(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false") {
                return true;
            }
        }
    }
    false
}

/// Generalized `sudo` ownership boundary guard for both state and cache directories.
/// Returns `true` when running as root (`euid == 0`) with a non-empty `SUDO_USER` or
/// when `dir` already exists and is not owned by uid `0`.
pub(crate) fn violates_sudo_dir_boundary<F>(
    dir: &Path,
    euid_is_root: bool,
    env_lookup: &mut F,
) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if !euid_is_root {
        return false;
    }
    if env_lookup("SUDO_USER").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    fs::metadata(dir).ok().is_some_and(|m| m.uid() != 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvToggle {
    Unset,
    True,
    False,
    Invalid,
}

fn parse_env_toggle(raw: Option<&str>) -> EnvToggle {
    let Some(v) = raw else {
        return EnvToggle::Unset;
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return EnvToggle::Unset;
    }
    if trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
    {
        EnvToggle::True
    } else if trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
    {
        EnvToggle::False
    } else {
        EnvToggle::Invalid
    }
}

/// Resolve compile-time telemetry endpoints overlaid with optional runtime env overrides.
pub fn resolve_endpoints_with_env<F>(
    compiled_posthog_key: Option<&str>,
    compiled_posthog_host: Option<&str>,
    compiled_sentry_dsn: Option<&str>,
    env_lookup: &mut F,
) -> ResolvedEndpoints
where
    F: FnMut(&str) -> Option<String>,
{
    let mut warnings = Vec::new();
    let mut runtime_override_active = false;

    let compile_time_configured = CompileTimeConfigured {
        posthog: compiled_posthog_key.is_some(),
        sentry: compiled_sentry_dsn.is_some(),
    };

    // PostHog API key
    let env_ph_key = non_empty_trimmed(env_lookup(ENV_TELEMETRY_POSTHOG_API_KEY));
    let mut posthog_key_invalid = false;
    let effective_ph_key = match env_ph_key {
        Some(raw) => {
            runtime_override_active = true;
            if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
                posthog_key_invalid = true;
                warnings.push(format!(
                    "invalid `{ENV_TELEMETRY_POSTHOG_API_KEY}` value (must not contain whitespace or control characters); usage telemetry disabled"
                ));
                None
            } else {
                Some(raw)
            }
        }
        None => compiled_posthog_key.map(str::to_string),
    };

    // PostHog host
    let env_ph_host = non_empty_trimmed(env_lookup(ENV_TELEMETRY_POSTHOG_HOST));
    let mut posthog_host_invalid = false;
    let effective_ph_host = match env_ph_host {
        Some(raw) => {
            runtime_override_active = true;
            match validate_runtime_posthog_host(&raw) {
                Ok(norm) => Some(norm),
                Err(msg) => {
                    posthog_host_invalid = true;
                    warnings.push(format!(
                        "invalid `{ENV_TELEMETRY_POSTHOG_HOST}`: {msg}; usage telemetry disabled"
                    ));
                    None
                }
            }
        }
        None => compiled_posthog_host.map(str::to_string).or_else(|| {
            effective_ph_key
                .as_ref()
                .map(|_| DEFAULT_POSTHOG_HOST.to_string())
        }),
    };

    let posthog = if posthog_key_invalid || posthog_host_invalid {
        None
    } else {
        match (effective_ph_host, effective_ph_key) {
            (Some(host), Some(api_key)) => Some(PostHogEndpoint { host, api_key }),
            _ => None,
        }
    };

    // Sentry DSN
    let env_sentry_dsn = non_empty_trimmed(env_lookup(ENV_TELEMETRY_SENTRY_DSN));
    let sentry = match env_sentry_dsn {
        Some(raw) => {
            runtime_override_active = true;
            match parse_sentry_dsn(&raw, true) {
                Ok(ep) => Some(ep),
                Err(msg) => {
                    warnings.push(format!(
                        "invalid `{ENV_TELEMETRY_SENTRY_DSN}`: {msg}; error reporting disabled"
                    ));
                    None
                }
            }
        }
        None => compiled_sentry_dsn.and_then(|raw| parse_sentry_dsn(raw, false).ok()),
    };

    // Flush timeout
    let flush_timeout_secs = match non_empty_trimmed(env_lookup(ENV_TELEMETRY_FLUSH_TIMEOUT_SECS)) {
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) if (1..=MAX_FLUSH_TIMEOUT_SECS).contains(&secs) => secs,
            _ => {
                warnings.push(format!(
                    "invalid `{ENV_TELEMETRY_FLUSH_TIMEOUT_SECS}` value `{raw}` (expected integer 1..={MAX_FLUSH_TIMEOUT_SECS}); using default {DEFAULT_FLUSH_TIMEOUT_SECS}s"
                ));
                DEFAULT_FLUSH_TIMEOUT_SECS
            }
        },
        None => DEFAULT_FLUSH_TIMEOUT_SECS,
    };

    ResolvedEndpoints {
        posthog,
        sentry,
        flush_timeout_secs,
        runtime_override_active,
        compile_time_configured,
        warnings,
    }
}

/// Evaluate strict 8-step fail-closed telemetry consent using compiled defaults.
pub fn evaluate_consent<F>(ctx: &ConsentContext<'_>, env_lookup: F) -> ConsentDecision
where
    F: FnMut(&str) -> Option<String>,
{
    evaluate_consent_with_compiled(
        ctx,
        COMPILED_POSTHOG_API_KEY,
        COMPILED_POSTHOG_HOST,
        COMPILED_SENTRY_DSN,
        env_lookup,
    )
}

/// Fully injectable consent evaluator allowing deterministic tests for compiled keys vs. None.
pub fn evaluate_consent_with_compiled<F>(
    ctx: &ConsentContext<'_>,
    compiled_posthog_key: Option<&str>,
    compiled_posthog_host: Option<&str>,
    compiled_sentry_dsn: Option<&str>,
    mut env_lookup: F,
) -> ConsentDecision
where
    F: FnMut(&str) -> Option<String>,
{
    let endpoints = resolve_endpoints_with_env(
        compiled_posthog_key,
        compiled_posthog_host,
        compiled_sentry_dsn,
        &mut env_lookup,
    );
    let mut warnings = endpoints.warnings.clone();
    let detected = detect_install_origin_with_env(ctx.raw_exe, &mut env_lookup);
    let install_origin = detected.origin;

    let disabled = |reason: &'static str, warnings: Vec<String>, endpoints: ResolvedEndpoints| {
        ConsentDecision {
            enabled: false,
            usage_enabled: false,
            errors_enabled: false,
            reason,
            endpoints,
            install_origin,
            warnings,
        }
    };

    // Always inspect env toggle validity so `telemetry status` and `doctor` surface warnings even
    // if an earlier gate also disables telemetry.
    let no_tel_toggle = parse_env_toggle(env_lookup(ENV_OFFRIG_NO_TELEMETRY).as_deref());
    let tel_toggle = parse_env_toggle(env_lookup(ENV_OFFRIG_TELEMETRY).as_deref());
    if no_tel_toggle == EnvToggle::Invalid {
        warnings.push(format!(
            "unrecognized `{ENV_OFFRIG_NO_TELEMETRY}` value (expected 1/0/true/false/yes/no/on/off); failing closed"
        ));
    }
    if tel_toggle == EnvToggle::Invalid {
        warnings.push(format!(
            "unrecognized `{ENV_OFFRIG_TELEMETRY}` value (expected 1/0/true/false/yes/no/on/off); failing closed"
        ));
    }

    // Step 1: Hard operational gates (offline/internal helper, sudo ownership boundary).
    if ctx.offline {
        return disabled("offline_command", warnings, endpoints);
    }
    if ctx.internal_helper {
        return disabled("internal_helper", warnings, endpoints);
    }
    if let Some(state_dir) = ctx.state_dir
        && violates_sudo_dir_boundary(state_dir, ctx.euid_is_root, &mut env_lookup)
    {
        return disabled("sudo_boundary", warnings, endpoints);
    }
    if let Some(cache_dir) = ctx.cache_dir
        && violates_sudo_dir_boundary(cache_dir, ctx.euid_is_root, &mut env_lookup)
    {
        return disabled("sudo_boundary", warnings, endpoints);
    }

    // Step 2: DO_NOT_TRACK hard veto (cannot be overridden by OFFRIG_TELEMETRY=1).
    if is_do_not_track(env_lookup(ENV_DO_NOT_TRACK).as_deref()) {
        return disabled("do_not_track", warnings, endpoints);
    }

    // Step 3: Explicit opt-out or invalid env values (fail-closed).
    if no_tel_toggle == EnvToggle::Invalid || tel_toggle == EnvToggle::Invalid {
        return disabled("invalid_env", warnings, endpoints);
    }
    if no_tel_toggle == EnvToggle::True {
        return disabled("env_opt_out", warnings, endpoints);
    }
    if tel_toggle == EnvToggle::False {
        return disabled("env_opt_out", warnings, endpoints);
    }

    // Check channel key availability (hard gate 1 for keys, checked after env vetos so `status`
    // accurately reports `do_not_track` / `env_opt_out` / `invalid_env` precedence).
    let has_posthog = endpoints.posthog.is_some();
    let has_sentry = endpoints.sentry.is_some();

    // Step 4: Explicit OFFRIG_TELEMETRY=1 override (overrides CI, CargoTarget, config — never DNT or missing keys).
    if tel_toggle == EnvToggle::True {
        if !has_posthog && !has_sentry {
            return disabled("not_configured", warnings, endpoints);
        }
        return ConsentDecision {
            enabled: true,
            usage_enabled: has_posthog,
            errors_enabled: has_sentry,
            reason: "env_opt_in",
            endpoints,
            install_origin,
            warnings,
        };
    }

    // Step 5: CI environment or CargoTarget dev build -> OFF.
    if is_ci_env(&mut env_lookup) {
        return disabled("ci_environment", warnings, endpoints);
    }
    if install_origin == InstallOrigin::CargoTarget {
        return disabled("dev_build", warnings, endpoints);
    }

    // Step 6: User-global `[telemetry]` in `~/.config/offrig/config.toml` ONLY (ADR-0005).
    let user_tel: ResolvedTelemetryConfig =
        match ResolvedConfig::load_user_only_with_env(&mut env_lookup) {
            Ok(cfg) => cfg.telemetry,
            Err(_) => return disabled("invalid_config", warnings, endpoints),
        };
    if !user_tel.enabled || (!user_tel.usage && !user_tel.errors) {
        return disabled("config_disabled", warnings, endpoints);
    }

    // Step 8 (keys gate): Official release default ON for configured & enabled channels.
    let usage_enabled = has_posthog && user_tel.usage;
    let errors_enabled = has_sentry && user_tel.errors;
    if !usage_enabled && !errors_enabled {
        return disabled("not_configured", warnings, endpoints);
    }

    let reason = if usage_enabled && errors_enabled {
        "enabled"
    } else if usage_enabled {
        "usage_only"
    } else {
        "errors_only"
    };

    ConsentDecision {
        enabled: true,
        usage_enabled,
        errors_enabled,
        reason,
        endpoints,
        install_origin,
        warnings,
    }
}

/// Returns `true` when `cmd` must never emit or transmit telemetry.
pub fn is_hard_excluded_command(cmd: &ParsedCommand) -> bool {
    match cmd {
        ParsedCommand::Doctor(args) => args.offline,
        ParsedCommand::Loopback { .. } => true,
        ParsedCommand::Update(args) => args.refresh_cache,
        ParsedCommand::Telemetry(TelemetryCommand::Flush) => true,
        _ => false,
    }
}

/// Returns `true` when `cmd` is eligible to print the one-time interactive TTY first-run notice
/// (which applies the first-run grace period).
pub fn is_tty_notice_eligible(cmd: &ParsedCommand) -> bool {
    if cmd.wants_json() {
        return false;
    }
    match cmd {
        ParsedCommand::Version
        | ParsedCommand::Help(_)
        | ParsedCommand::Loopback { .. }
        | ParsedCommand::Mcp(_)
        | ParsedCommand::Daemon(_)
        | ParsedCommand::Update(_) => false,
        ParsedCommand::Shim(ShimCommand::Exec { .. } | ShimCommand::Env { .. }) => false,
        ParsedCommand::Doctor(args) => !args.offline,
        ParsedCommand::Telemetry(TelemetryCommand::Flush | TelemetryCommand::Disable { .. }) => {
            false
        }
        _ => true,
    }
}

/// Returns `true` when `cmd` should emit a `cli_command_completed` usage event.
pub fn is_cli_usage_event_eligible(cmd: &ParsedCommand) -> bool {
    match cmd {
        ParsedCommand::Version
        | ParsedCommand::Help(_)
        | ParsedCommand::Loopback { .. }
        | ParsedCommand::Mcp(_)
        | ParsedCommand::Daemon(crate::cli::DaemonCommand::Run)
        | ParsedCommand::Shim(ShimCommand::Exec { .. }) => false,
        ParsedCommand::Update(args) => !args.refresh_cache,
        ParsedCommand::Doctor(args) => !args.offline,
        ParsedCommand::Telemetry(TelemetryCommand::Flush | TelemetryCommand::Disable { .. }) => {
            false
        }
        _ => true,
    }
}

/// Validate a runtime PostHog host override (`https://...` or loopback `http://...`).
pub fn validate_runtime_posthog_host(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("host must not be empty");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("must not contain whitespace or control characters");
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("must not contain query or fragment components");
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else {
        return Err("must use `https://` (or loopback `http://` for tests)");
    };
    let rest_trimmed = rest.trim_end_matches('/');
    if rest_trimmed.is_empty() {
        return Err("missing host");
    }
    let authority = rest_trimmed.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return Err("must not contain userinfo");
    }
    let (host, _port) = parse_host_port(authority)?;
    if scheme == "http://" && !is_loopback_host(host) {
        return Err(
            "plain `http://` is allowed only for loopback hosts (`127.0.0.1`, `localhost`, `[::1]`)",
        );
    }
    Ok(format!("{scheme}{rest_trimmed}"))
}

/// Parse and validate a Sentry DSN (`https://<key>@<host>[:<port>]/<digits>` or loopback `http://...`).
pub fn parse_sentry_dsn(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<SentryEndpoint, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DSN must not be empty");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("must not contain whitespace or control characters");
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("must not contain query or fragment components");
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else if allow_loopback_http && let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else {
        return Err("must use `https://` (or loopback `http://` for tests)");
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return Err("missing `/<project_id>`");
    };
    let Some((public_key, host_port)) = authority.split_once('@') else {
        return Err("missing `<public_key>@<host>`");
    };
    if public_key.is_empty() || public_key.contains(':') {
        return Err("public key must be non-empty and contain no `:`");
    }
    let (host, _port) = parse_host_port(host_port)?;
    if scheme == "http://" && !is_loopback_host(host) {
        return Err("plain `http://` DSN is allowed only for loopback hosts");
    }
    let project_id = path.trim_end_matches('/');
    if project_id.is_empty() || !project_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("project ID must be a non-empty numeric path segment");
    }
    let envelope_url = format!("{scheme}{host_port}/api/{project_id}/envelope/");
    let canonical_dsn = format!("{scheme}{public_key}@{host_port}/{project_id}");
    Ok(SentryEndpoint {
        dsn: canonical_dsn,
        envelope_url,
        public_key: public_key.to_string(),
        project_id: project_id.to_string(),
    })
}

fn parse_host_port(authority: &str) -> Result<(&str, Option<u16>), &'static str> {
    if authority.is_empty() {
        return Err("missing host");
    }
    let (host, port_str) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = stripped.split_once(']') else {
            return Err("malformed bracketed IPv6 host");
        };
        if tail.is_empty() {
            (ipv6, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (ipv6, Some(p))
        } else {
            return Err("invalid characters after IPv6 host");
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err("missing host");
    }
    let port = match port_str {
        Some(p) => {
            let num = p.parse::<u16>().map_err(|_| "invalid port")?;
            if num == 0 {
                return Err("port must be >= 1");
            }
            Some(num)
        }
        None => None,
    };
    Ok((host, port))
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    })
}
