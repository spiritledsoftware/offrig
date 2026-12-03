//! Closed 4-event PostHog product analytics catalog (`Serialize`-only, zero free-form maps)
//! and Sentry Envelope/Event payload builders with deterministic `fingerprint` grouping (`ADR-0023`).

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::cli::{
    DaemonCommand, JsonMode, ParsedCommand, RigCommand, SandboxCommand, ShimCommand, SkillCommand,
    SnapCommand, SyncCommand, TelemetryCommand,
};
use crate::config::RigProviderConfig;
use crate::error::OffrigError;
use crate::product_telemetry::consent::SentryEndpoint;
use crate::update::origin::InstallOrigin;

pub const POSTHOG_LIB_NAME: &str = "offrig-cli";

/// Common enum/metadata properties attached to every PostHog CLI event.
#[derive(Debug, Clone, Serialize)]
pub struct CommonEventProperties {
    #[serde(rename = "$lib")]
    pub lib: &'static str,
    #[serde(rename = "$lib_version")]
    pub lib_version: &'static str,
    #[serde(rename = "$process_person_profile")]
    pub process_person_profile: bool,
    #[serde(rename = "$geoip_disable")]
    pub geoip_disable: bool,
    pub cli_version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub install_origin: &'static str,
    pub is_tty: bool,
}

impl CommonEventProperties {
    pub fn current(install_origin: InstallOrigin, is_tty: bool) -> Self {
        Self {
            lib: POSTHOG_LIB_NAME,
            lib_version: env!("CARGO_PKG_VERSION"),
            process_person_profile: false,
            geoip_disable: true,
            cli_version: env!("CARGO_PKG_VERSION"),
            os: normalized_os(),
            arch: normalized_arch(),
            install_origin: install_origin.as_str(),
            is_tty,
        }
    }
}

/// Event 1: `cli_command_completed`
#[derive(Debug, Clone, Serialize)]
pub struct CliCommandCompletedProperties {
    #[serde(flatten)]
    pub common: CommonEventProperties,
    pub command: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<&'static str>,
    pub json_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ro: Option<bool>,
    pub duration_ms: u64,
    pub exit_category: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    pub oom_killed: bool,
}

/// Event 2: `mcp_tool_completed`
#[derive(Debug, Clone, Serialize)]
pub struct McpToolCompletedProperties {
    #[serde(flatten)]
    pub common: CommonEventProperties,
    pub tool_name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_kind: Option<&'static str>,
    pub duration_ms: u64,
    pub is_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    pub read_only_server: bool,
}

/// Event 3: `mcp_session_completed`
#[derive(Debug, Clone, Serialize)]
pub struct McpSessionCompletedProperties {
    #[serde(flatten)]
    pub common: CommonEventProperties,
    pub duration_ms: u64,
    pub tool_calls_total: u64,
    pub tool_calls_error: u64,
    pub read_only_server: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<&'static str>,
}

/// Event 4: `shim_decision`
#[derive(Debug, Clone, Serialize)]
pub struct ShimDecisionProperties {
    #[serde(flatten)]
    pub common: CommonEventProperties,
    pub shim_mode: &'static str,
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spillover_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_kind: Option<&'static str>,
    pub duration_ms: u64,
    pub exit_category: &'static str,
}

/// Typed PostHog single event record ready for `/batch/`.
#[derive(Debug, Clone, Serialize)]
pub struct PostHogEvent<P: Serialize> {
    pub event: &'static str,
    pub distinct_id: String,
    pub timestamp: String,
    pub properties: P,
}

/// PostHog `POST /batch/` request payload built from pre-serialized spooled event JSON values.
#[derive(Debug, Clone, Serialize)]
pub struct PostHogBatchPayload {
    pub api_key: String,
    pub historical_migration: bool,
    pub batch: Vec<serde_json::Value>,
}

/// Ready-to-send Sentry Envelope payload bytes (`3` UNIX-`\n`-delimited lines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentryEnvelopeBytes {
    pub event_id: String,
    pub bytes: Vec<u8>,
}

/// Structured inputs for building a scrubbed Sentry Event JSON payload.
#[derive(Debug, Clone)]
pub struct SentryEventInput<'a> {
    pub event_id: String,
    pub timestamp_unix: i64,
    pub anonymous_id: &'a str,
    pub level: &'static str,
    pub mechanism: &'static str,
    pub handled: bool,
    pub exception_type: &'a str,
    pub scrubbed_message: &'a str,
    pub panic_location: Option<(&'a str, u32, u32)>,
    pub os: &'static str,
    pub arch: &'static str,
    pub install_origin: &'static str,
    pub command: Option<&'static str>,
    pub provider_kind: Option<&'static str>,
    pub execution_mode: Option<&'static str>,
    pub component: &'static str,
    pub error_code: Option<&'static str>,
    pub fingerprint: Vec<String>,
}

#[derive(Serialize)]
struct SentryUser<'a> {
    id: &'a str,
}

#[derive(Serialize)]
struct SentryMechanism {
    #[serde(rename = "type")]
    kind: &'static str,
    handled: bool,
}

#[derive(Serialize)]
struct SentryStackFrame<'a> {
    filename: &'a str,
    lineno: u32,
    colno: u32,
    in_app: bool,
}

#[derive(Serialize)]
struct SentryStacktrace<'a> {
    frames: Vec<SentryStackFrame<'a>>,
}

#[derive(Serialize)]
struct SentryExceptionValue<'a> {
    #[serde(rename = "type")]
    ty: &'a str,
    value: &'a str,
    mechanism: SentryMechanism,
    #[serde(skip_serializing_if = "Option::is_none")]
    stacktrace: Option<SentryStacktrace<'a>>,
}

#[derive(Serialize)]
struct SentryExceptionContainer<'a> {
    values: Vec<SentryExceptionValue<'a>>,
}

#[derive(Serialize)]
struct SentryTags {
    os: &'static str,
    arch: &'static str,
    install_origin: &'static str,
    component: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
}

#[derive(Serialize)]
struct SentryEventPayload<'a> {
    event_id: &'a str,
    timestamp: String,
    platform: &'static str,
    release: String,
    environment: &'static str,
    level: &'static str,
    user: SentryUser<'a>,
    tags: SentryTags,
    fingerprint: &'a [String],
    exception: SentryExceptionContainer<'a>,
}

/// Build compact Sentry Event JSON (strictly omitting `server_name`, `ip_address`, `username`, `email`).
pub fn build_sentry_event_json(
    input: &SentryEventInput<'_>,
) -> Result<serde_json::Value, serde_json::Error> {
    let stacktrace = input
        .panic_location
        .map(|(filename, lineno, colno)| SentryStacktrace {
            frames: vec![SentryStackFrame {
                filename,
                lineno,
                colno,
                in_app: true,
            }],
        });
    let payload = SentryEventPayload {
        event_id: &input.event_id,
        timestamp: format_rfc3339_utc(input.timestamp_unix),
        platform: "rust",
        release: format!("offrig@{}", env!("CARGO_PKG_VERSION")),
        environment: sentry_environment(),
        level: input.level,
        user: SentryUser {
            id: input.anonymous_id,
        },
        tags: SentryTags {
            os: input.os,
            arch: input.arch,
            install_origin: input.install_origin,
            component: input.component,
            command: input.command,
            provider_kind: input.provider_kind,
            execution_mode: input.execution_mode,
            error_code: input.error_code,
        },
        fingerprint: &input.fingerprint,
        exception: SentryExceptionContainer {
            values: vec![SentryExceptionValue {
                ty: input.exception_type,
                value: input.scrubbed_message,
                mechanism: SentryMechanism {
                    kind: input.mechanism,
                    handled: input.handled,
                },
                stacktrace,
            }],
        },
    };
    serde_json::to_value(payload)
}

/// Format a 3-line UNIX-`\n`-delimited Sentry Envelope for an event payload.
pub fn format_sentry_envelope(
    endpoint: &SentryEndpoint,
    event_id: &str,
    event_json: &serde_json::Value,
    sent_at_unix: i64,
) -> Result<SentryEnvelopeBytes, serde_json::Error> {
    let body_bytes = serde_json::to_vec(event_json)?;
    let env_header = serde_json::json!({
        "event_id": event_id,
        "sent_at": format_rfc3339_utc(sent_at_unix),
        "dsn": endpoint.dsn,
    });
    let item_header = serde_json::json!({
        "type": "event",
        "length": body_bytes.len(),
    });
    let env_header_bytes = serde_json::to_vec(&env_header)?;
    let item_header_bytes = serde_json::to_vec(&item_header)?;

    let mut out =
        Vec::with_capacity(env_header_bytes.len() + item_header_bytes.len() + body_bytes.len() + 3);
    out.extend_from_slice(&env_header_bytes);
    out.push(b'\n');
    out.extend_from_slice(&item_header_bytes);
    out.push(b'\n');
    out.extend_from_slice(&body_bytes);
    out.push(b'\n');

    Ok(SentryEnvelopeBytes {
        event_id: event_id.to_string(),
        bytes: out,
    })
}

/// Deterministic Sentry `fingerprint` for a local `offrig` panic.
pub fn panic_fingerprint(component: &str, remapped_file: &str, line: u32) -> Vec<String> {
    vec![
        "panic".to_string(),
        component.to_string(),
        format!("{remapped_file}:{line}"),
    ]
}

/// Deterministic Sentry `fingerprint` for an `offrigd` Worker panic.
pub fn worker_panic_fingerprint(remapped_file: &str, line: u32) -> Vec<String> {
    vec![
        "worker_panic".to_string(),
        format!("{remapped_file}:{line}"),
    ]
}

/// Deterministic Sentry `fingerprint` for a reportable internal error.
pub fn error_fingerprint(
    component: &str,
    provider_kind: Option<&str>,
    error_code: &str,
) -> Vec<String> {
    if component == "provider"
        && let Some(pk) = provider_kind
    {
        return vec![
            "error".to_string(),
            "provider".to_string(),
            pk.to_string(),
            error_code.to_string(),
        ];
    }
    vec![
        "error".to_string(),
        component.to_string(),
        error_code.to_string(),
    ]
}

pub fn normalized_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        _ => "other",
    }
}

pub fn normalized_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        _ => "other",
    }
}

pub fn sentry_environment() -> &'static str {
    if env!("CARGO_PKG_VERSION").contains('-') {
        "prerelease"
    } else {
        "production"
    }
}

pub fn format_rfc3339_utc(unix_secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

/// Static dot-delimited command identifier from `ParsedCommand` (zero user input).
pub fn static_command_name(cmd: &ParsedCommand) -> &'static str {
    match cmd {
        ParsedCommand::Run { .. } => "run",
        ParsedCommand::Shell(_) => "shell",
        ParsedCommand::Init(_) => "init",
        ParsedCommand::Status(_) => "status",
        ParsedCommand::Doctor(_) => "doctor",
        ParsedCommand::Mcp(_) => "mcp",
        ParsedCommand::Version => "version",
        ParsedCommand::Help(_) => "help",
        ParsedCommand::Loopback { .. } => "loopback",
        ParsedCommand::Update(args) => {
            if args.refresh_cache {
                "update.refresh_cache"
            } else if args.check {
                "update.check"
            } else {
                "update"
            }
        }
        ParsedCommand::Snap(sub) => match sub {
            SnapCommand::Ls { .. } => "snap.ls",
            SnapCommand::Build { .. } => "snap.build",
            SnapCommand::Save { .. } => "snap.save",
            SnapCommand::Inspect { .. } => "snap.inspect",
            SnapCommand::Rollback { .. } => "snap.rollback",
            SnapCommand::Rm { .. } => "snap.rm",
            SnapCommand::Prune { .. } => "snap.prune",
        },
        ParsedCommand::Sandbox(sub) => match sub {
            SandboxCommand::Ls { .. } => "sandbox.ls",
            SandboxCommand::Status { .. } => "sandbox.status",
            SandboxCommand::Resize { .. } => "sandbox.resize",
            SandboxCommand::Reset { .. } => "sandbox.reset",
            SandboxCommand::Stop { .. } => "sandbox.stop",
            SandboxCommand::Rm { .. } => "sandbox.rm",
            SandboxCommand::Forward { .. } => "sandbox.forward",
        },
        ParsedCommand::Sync(sub) => match sub {
            SyncCommand::Pull { .. } => "sync.pull",
        },
        ParsedCommand::Rig(sub) => match sub {
            RigCommand::Ls { .. } => "rig.ls",
            RigCommand::Add { .. } => "rig.add",
            RigCommand::Rm { .. } => "rig.rm",
            RigCommand::Default { .. } => "rig.default",
            RigCommand::Status { .. } => "rig.status",
            RigCommand::Doctor { .. } => "rig.doctor",
            RigCommand::Deploy { .. } => "rig.deploy",
            RigCommand::Upgrade { .. } => "rig.upgrade",
            RigCommand::RotateToken { .. } => "rig.rotate_token",
            RigCommand::Destroy { .. } => "rig.destroy",
        },
        ParsedCommand::Daemon(sub) => match sub {
            DaemonCommand::Start => "daemon.start",
            DaemonCommand::Stop => "daemon.stop",
            DaemonCommand::Status { .. } => "daemon.status",
            DaemonCommand::Run => "daemon.run",
        },
        ParsedCommand::Shim(sub) => match sub {
            ShimCommand::Install { .. } => "shim.install",
            ShimCommand::Remove { .. } => "shim.remove",
            ShimCommand::Ls { .. } => "shim.ls",
            ShimCommand::Env { .. } => "shim.env",
            ShimCommand::Exec { .. } => "shim.exec",
        },
        ParsedCommand::Skill(sub) => match sub {
            SkillCommand::Install { .. } => "skill.install",
            SkillCommand::Remove { .. } => "skill.remove",
            SkillCommand::Status { .. } => "skill.status",
            SkillCommand::Show { .. } => "skill.show",
        },
        ParsedCommand::Telemetry(sub) => match sub {
            TelemetryCommand::Status { .. } => "telemetry.status",
            TelemetryCommand::Enable { .. } => "telemetry.enable",
            TelemetryCommand::Disable { .. } => "telemetry.disable",
            TelemetryCommand::ResetId { .. } => "telemetry.reset_id",
            TelemetryCommand::Preview { .. } => "telemetry.preview",
            TelemetryCommand::Flush => "telemetry.flush",
        },
    }
}

pub fn json_mode_str(cmd: &ParsedCommand) -> &'static str {
    match cmd {
        ParsedCommand::Run { args, .. } => match args.json {
            Some(JsonMode::Summary) => "summary",
            Some(JsonMode::Stream) => "stream",
            None => "none",
        },
        other if other.wants_json() => "summary",
        _ => "none",
    }
}

pub fn provider_kind_str(cfg: &RigProviderConfig) -> &'static str {
    match cfg {
        RigProviderConfig::Local { .. } => "local",
        RigProviderConfig::Ssh { .. } => "ssh",
        RigProviderConfig::Daytona { .. } => "daytona",
        RigProviderConfig::Boat { .. } => "boat",
        RigProviderConfig::Cloudflare { .. } => "cloudflare",
        RigProviderConfig::Modal { .. } => "modal",
        RigProviderConfig::E2b { .. } => "e2b",
        RigProviderConfig::Sprites { .. } => "sprites",
    }
}

pub fn exit_category_from_code(code: u8, interrupted: bool) -> &'static str {
    if interrupted {
        return "interrupted";
    }
    match code {
        0 => "ok",
        124 => "writeback_conflict",
        125 => "offrig_error",
        126 => "not_executable",
        127 => "not_found",
        _ => "remote_nonzero",
    }
}

pub fn exit_category_from_error(err: &OffrigError) -> &'static str {
    match err {
        OffrigError::Interrupted { .. } => "interrupted",
        OffrigError::WritebackConflict { .. } => "writeback_conflict",
        other => match other.exit_code() {
            126 => "not_executable",
            127 => "not_found",
            _ => "offrig_error",
        },
    }
}

/// Map MCP tool name to a closed static enum (`None` for unknown/invalid tool names).
pub fn closed_mcp_tool_name(name: &str) -> Option<&'static str> {
    match name {
        "offrig_run" => Some("offrig_run"),
        "offrig_sync_pull" => Some("offrig_sync_pull"),
        "offrig_status" => Some("offrig_status"),
        "offrig_doctor" => Some("offrig_doctor"),
        "offrig_rig_list" => Some("offrig_rig_list"),
        "offrig_rig_status" => Some("offrig_rig_status"),
        "offrig_sandbox_list" => Some("offrig_sandbox_list"),
        "offrig_sandbox_status" => Some("offrig_sandbox_status"),
        "offrig_sandbox_resize" => Some("offrig_sandbox_resize"),
        "offrig_sandbox_reset" => Some("offrig_sandbox_reset"),
        "offrig_sandbox_stop" => Some("offrig_sandbox_stop"),
        "offrig_sandbox_rm" => Some("offrig_sandbox_rm"),
        "offrig_snap_list" => Some("offrig_snap_list"),
        "offrig_snap_inspect" => Some("offrig_snap_inspect"),
        "offrig_snap_build" => Some("offrig_snap_build"),
        "offrig_snap_save" => Some("offrig_snap_save"),
        "offrig_snap_rollback" => Some("offrig_snap_rollback"),
        "offrig_snap_prune" => Some("offrig_snap_prune"),
        "offrig_snap_rm" => Some("offrig_snap_rm"),
        _ => None,
    }
}

/// Normalize negotiated MCP protocol version into a closed enum.
pub fn closed_mcp_protocol_version(version: &str) -> &'static str {
    match version {
        "2025-11-25" => "2025-11-25",
        "2025-06-18" => "2025-06-18",
        "2025-03-26" => "2025-03-26",
        _ => "other",
    }
}
