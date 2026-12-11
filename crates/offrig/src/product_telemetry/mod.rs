//! Privacy-respecting CLI & Local daemon telemetry (**PostHog** anonymous usage + **Sentry**
//! crash/internal-error reporting) per `ADR-0023`.
//!
//! Kept strictly separate from `crate::telemetry` (local **Run** JSON reports).

pub mod consent;
pub mod events;
pub mod scrub;
pub mod sink;
pub mod spool;
pub mod state;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::io::IsTerminal;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::cli::{ParsedCommand, TelemetryCommand};
use crate::commands::rig::{DoctorCheck, DoctorCheckStatus};
use crate::config::ResolvedConfig;
use crate::config::rig_store::{TelemetryChannelScope, set_telemetry_config};
use crate::error::OffrigError;
use crate::product_telemetry::consent::{
    CompileTimeConfigured, ConsentContext, ConsentDecision, ENV_NO_TELEMETRY_FLUSH,
    evaluate_consent, is_cli_usage_event_eligible, is_hard_excluded_command,
    is_tty_notice_eligible,
};
use crate::product_telemetry::events::{
    CliCommandCompletedProperties, CommonEventProperties, McpSessionCompletedProperties,
    McpToolCompletedProperties, PostHogBatchPayload, PostHogEvent, SentryEventInput,
    ShimDecisionProperties, build_sentry_event_json, closed_mcp_protocol_version,
    closed_mcp_tool_name, error_fingerprint, format_rfc3339_utc, format_sentry_envelope,
    normalized_arch, normalized_os, panic_fingerprint, worker_panic_fingerprint,
};
use crate::product_telemetry::scrub::{
    parse_offrigd_panic_marker, scrub_message, scrub_panic_filename,
};
use crate::product_telemetry::sink::{HttpTelemetrySink, SinkOutcome, TelemetrySink};
use crate::product_telemetry::spool::{
    FlushState, PurgeScope, SpoolRecord, append_spool_record, claim_spool_batch, compact_records,
    draining_queue_path, lock_path, purge_spool_under_lock, queue_path, read_flush_state,
    read_spool_pending_count_readonly, reconcile_draining_batch, should_spawn_detached_flush,
    write_flush_state_atomic,
};
use crate::product_telemetry::state::{
    TELEMETRY_STATE_FILENAME, generate_sentry_event_id, load_or_init_state, mark_notice_shown,
    read_state_file_readonly, resolve_state_dir_from_lookup, rotate_anonymous_id,
};
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;
use crate::update::install::{resolve_cache_root_from_lookup, try_acquire_nonblocking_lock};
use crate::update::notify::ENV_NO_UPDATE_NOTIFIER;

pub const FIRST_RUN_TTY_NOTICE: &str = "\
offrig collects anonymous usage and crash telemetry to improve reliability (no commands, file paths, or secrets).\n\
Disable anytime: `offrig telemetry disable`, `DO_NOT_TRACK=1`, or inspect with `offrig telemetry preview` (https://offrig.dev/docs/reference/telemetry/).";

static PANIC_HOOK_INSTALLED: Once = Once::new();
static ACTIVE_COMMAND_IS_FLUSH: AtomicBool = AtomicBool::new(false);
static ACTIVE_COMMAND_HARD_EXCLUDED: AtomicBool = AtomicBool::new(false);

/// Mark whether the currently running CLI command is hard-excluded from all telemetry
/// (e.g. `doctor --offline`, `--version`, `--help`, `offrig telemetry *`, internal helpers)
/// so even an unexpected panic during that command cannot write to disk or spawn a flush.
pub fn set_hard_excluded_command(excluded: bool) {
    ACTIVE_COMMAND_HARD_EXCLUDED.store(excluded, Ordering::Release);
}

/// Output of a `offrig telemetry <subcommand>` invocation.
#[derive(Debug, Clone)]
pub struct TelemetryCommandOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: u8,
}

/// Metadata captured during a CLI command execution for `cli_command_completed` and error reports.
#[derive(Debug, Clone)]
pub struct CliTelemetryContext {
    pub command: &'static str,
    pub json_mode: &'static str,
    pub isolated: Option<bool>,
    pub ro: Option<bool>,
    pub usage_eligible: bool,
    pub notice_eligible: bool,
    pub hard_excluded: bool,
    pub is_tty: bool,
}

impl CliTelemetryContext {
    pub fn from_parsed(cmd: &ParsedCommand) -> Self {
        let (isolated, ro) = match cmd {
            ParsedCommand::Run { args, .. } => (Some(args.isolated), Some(args.ro)),
            ParsedCommand::Shell(args) => (Some(args.isolated), Some(args.ro)),
            _ => (None, None),
        };
        Self {
            command: events::static_command_name(cmd),
            json_mode: events::json_mode_str(cmd),
            isolated,
            ro,
            usage_eligible: is_cli_usage_event_eligible(cmd),
            notice_eligible: is_tty_notice_eligible(cmd),
            hard_excluded: is_hard_excluded_command(cmd),
            is_tty: std::io::stderr().is_terminal(),
        }
    }
}

/// Optional runtime outcome metadata collected from a CLI command dispatch.
#[derive(Debug, Clone, Default)]
pub struct CliExecutionMetadata {
    pub provider_kind: Option<&'static str>,
    pub execution_mode: Option<&'static str>,
    pub oom_killed: bool,
    pub error_code: Option<&'static str>,
    pub reportable_error: Option<ReportableErrorCapture>,
    pub worker_stderr_tail: Option<String>,
}

/// Scrubbed snapshot of an internal error eligible for Sentry reporting.
#[derive(Debug, Clone)]
pub struct ReportableErrorCapture {
    pub component: &'static str,
    pub error_code: &'static str,
    pub exception_type: &'static str,
    pub scrubbed_message: String,
}

impl ReportableErrorCapture {
    pub fn from_error(
        err: &OffrigError,
        secret_values: &[&str],
        home_dir: Option<&str>,
    ) -> Option<Self> {
        let (component, error_code) = err.reportable_bug_kind()?;
        let exception_type = match err {
            OffrigError::Protocol(_) => "ProtocolError",
            OffrigError::Provider(_) => "ProviderError",
            OffrigError::Internal { .. } => "InternalError",
            _ => "OffrigError",
        };
        let scrubbed_message = scrub_message(&err.to_string(), secret_values, home_dir);
        Some(Self {
            component,
            error_code,
            exception_type,
            scrubbed_message,
        })
    }
}

/// Install the process-wide `std::panic::set_hook` once. Runs before abort under
/// `panic = "abort"`, synchronously spools one bounded scrubbed Sentry crash record,
/// best-effort spawns detached `offrig telemetry --flush` (unless already in `--flush`),
/// and chains to the default Rust panic hook.
pub fn install_panic_hook() {
    PANIC_HOOK_INSTALLED.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle_panic_telemetry(info);
            }));
            default_hook(info);
        }));
    });
}

struct LiveTelemetryContext {
    exe: PathBuf,
    state_dir: PathBuf,
    cache_dir: PathBuf,
    decision: ConsentDecision,
}

fn resolve_live_context_with_env<F>(
    raw_exe: &Path,
    euid_is_root: bool,
    mut env_lookup: F,
) -> Option<LiveTelemetryContext>
where
    F: FnMut(&str) -> Option<String>,
{
    let state_dir = resolve_state_dir_from_lookup(&mut env_lookup)?;
    let cache_dir = resolve_cache_root_from_lookup(&mut env_lookup)?;
    let ctx = ConsentContext {
        raw_exe,
        euid_is_root,
        state_dir: Some(&state_dir),
        cache_dir: Some(&cache_dir),
        offline: false,
        internal_helper: false,
    };
    let decision = evaluate_consent(&ctx, env_lookup);
    Some(LiveTelemetryContext {
        exe: raw_exe.to_path_buf(),
        state_dir,
        cache_dir,
        decision,
    })
}

fn resolve_live_context() -> Option<LiveTelemetryContext> {
    let exe = std::env::current_exe().ok()?;
    let euid_is_root = rustix::process::geteuid().is_root();
    resolve_live_context_with_env(&exe, euid_is_root, |k| std::env::var(k).ok())
}

struct SentryRecordContext<'a> {
    now_unix: i64,
    anonymous_id: &'a str,
    install_origin: &'static str,
    command: Option<&'static str>,
    provider_kind: Option<&'static str>,
    execution_mode: Option<&'static str>,
    home_dir: Option<&'a str>,
}

fn build_worker_or_reportable_sentry_record(
    ctx: &SentryRecordContext<'_>,
    worker_stderr_tail: Option<&str>,
    reportable_error: Option<&ReportableErrorCapture>,
) -> Option<SpoolRecord> {
    // Best-effort parsed `offrigd` Worker panic marker takes precedence if present.
    // Callers pre-redact runtime secrets (raw + base64) via `capture_worker_stderr_tail`;
    // `scrub_message` runs here as defense-in-depth for tokens, URLs, emails, IPs, and paths.
    if let Some(tail) = worker_stderr_tail
        && let Some(marker) = parse_offrigd_panic_marker(tail)
        && let Ok(event_id) = generate_sentry_event_id()
    {
        let scrubbed_msg = scrub_message(&marker.message, &[], ctx.home_dir);
        let input = SentryEventInput {
            event_id: event_id.clone(),
            timestamp_unix: ctx.now_unix,
            anonymous_id: ctx.anonymous_id,
            level: "fatal",
            mechanism: "worker_panic",
            handled: false,
            exception_type: "WorkerPanic",
            scrubbed_message: &scrubbed_msg,
            panic_location: Some((&marker.file, marker.line, marker.col)),
            os: normalized_os(),
            arch: normalized_arch(),
            install_origin: ctx.install_origin,
            command: ctx.command,
            provider_kind: ctx.provider_kind,
            execution_mode: ctx.execution_mode,
            component: "worker",
            error_code: Some("worker_panic"),
            fingerprint: worker_panic_fingerprint(&marker.file, marker.line),
        };
        if let Ok(event_json) = build_sentry_event_json(&input) {
            return Some(SpoolRecord::Sentry {
                queued_at_unix: ctx.now_unix,
                event_id,
                event: event_json,
            });
        }
    }

    if let Some(err_cap) = reportable_error
        && let Ok(event_id) = generate_sentry_event_id()
    {
        let input = SentryEventInput {
            event_id: event_id.clone(),
            timestamp_unix: ctx.now_unix,
            anonymous_id: ctx.anonymous_id,
            level: "error",
            mechanism: "offrig_error",
            handled: true,
            exception_type: err_cap.exception_type,
            scrubbed_message: &err_cap.scrubbed_message,
            panic_location: None,
            os: normalized_os(),
            arch: normalized_arch(),
            install_origin: ctx.install_origin,
            command: ctx.command,
            provider_kind: ctx.provider_kind,
            execution_mode: ctx.execution_mode,
            component: err_cap.component,
            error_code: Some(err_cap.error_code),
            fingerprint: error_fingerprint(
                err_cap.component,
                ctx.provider_kind,
                err_cap.error_code,
            ),
        };
        if let Ok(event_json) = build_sentry_event_json(&input) {
            return Some(SpoolRecord::Sentry {
                queued_at_unix: ctx.now_unix,
                event_id,
                event: event_json,
            });
        }
    }

    None
}

fn handle_panic_telemetry(info: &std::panic::PanicHookInfo<'_>) {
    if ACTIVE_COMMAND_IS_FLUSH.load(Ordering::Acquire)
        || ACTIVE_COMMAND_HARD_EXCLUDED.load(Ordering::Acquire)
        || spool::is_spool_lock_held_on_current_thread()
        || state::is_state_lock_held_on_current_thread()
    {
        return;
    }
    if std::env::var(ENV_NO_TELEMETRY_FLUSH)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    {
        return;
    }

    let Some(live) = resolve_live_context() else {
        return;
    };
    if !live.decision.errors_enabled {
        return;
    }

    let now = now_unix_secs();
    let Ok(state) = load_or_init_state(&live.state_dir, now) else {
        return;
    };
    let Ok(event_id) = generate_sentry_event_id() else {
        return;
    };

    let home = std::env::var("HOME").ok();
    let raw_msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
        *s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "<non-string panic payload>"
    };
    let scrubbed = scrub_message(raw_msg, &[], home.as_deref());
    let (file, line, col) = info.location().map_or_else(
        || ("unknown".to_string(), 0, 0),
        |loc| {
            (
                scrub_panic_filename(loc.file(), home.as_deref()),
                loc.line(),
                loc.column(),
            )
        },
    );

    let event_input = SentryEventInput {
        event_id: event_id.clone(),
        timestamp_unix: now,
        anonymous_id: &state.anonymous_id,
        level: "fatal",
        mechanism: "panic",
        handled: false,
        exception_type: "Panic",
        scrubbed_message: &scrubbed,
        panic_location: Some((&file, line, col)),
        os: normalized_os(),
        arch: normalized_arch(),
        install_origin: live.decision.install_origin.as_str(),
        command: None,
        provider_kind: None,
        execution_mode: None,
        component: "cli",
        error_code: Some("panic"),
        fingerprint: panic_fingerprint("cli", &file, line),
    };

    let Ok(event_json) = build_sentry_event_json(&event_input) else {
        return;
    };
    let record = SpoolRecord::Sentry {
        queued_at_unix: now,
        event_id,
        event: event_json,
    };
    if let Ok(appended) = append_spool_record(&live.cache_dir, &record, now)
        && appended.appended
    {
        let flush_state = read_flush_state(&live.cache_dir);
        if should_spawn_detached_flush(
            true,
            appended.approx_events,
            appended.approx_bytes,
            &flush_state,
            now,
        ) {
            let _ = spawn_detached_flush(&live.exe);
        }
    }
}

/// Complete telemetry handling at the end of a foreground CLI command:
/// - Evaluates consent fail-closed.
/// - On first eligible interactive TTY run, prints the 2-line notice, persists
///   `notice_shown_at_unix`, and applies the grace period (transmitting zero events).
/// - Otherwise spools `cli_command_completed` (if usage enabled & eligible) and any reportable
///   internal error or parsed `offrigd` Worker panic (if errors enabled), then spawns detached
///   `offrig telemetry --flush` only when throttled flush criteria trigger.
///
/// Never alters exit code and stays silent on all internal failures.
pub fn finish_cli_telemetry(
    cmd_ctx: &CliTelemetryContext,
    exit_code: u8,
    interrupted: bool,
    duration_ms: u64,
    meta: &CliExecutionMetadata,
) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let euid_is_root = rustix::process::geteuid().is_root();
    if let Some(notice) = finish_cli_telemetry_with_env(
        cmd_ctx,
        exit_code,
        interrupted,
        duration_ms,
        meta,
        &exe,
        euid_is_root,
        now_unix_secs(),
        true,
        |k| std::env::var(k).ok(),
    ) {
        eprintln!("{notice}");
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_cli_telemetry_with_env<F>(
    cmd_ctx: &CliTelemetryContext,
    exit_code: u8,
    interrupted: bool,
    duration_ms: u64,
    meta: &CliExecutionMetadata,
    raw_exe: &Path,
    euid_is_root: bool,
    now_unix: i64,
    allow_spawn_flush: bool,
    mut env_lookup: F,
) -> Option<&'static str>
where
    F: FnMut(&str) -> Option<String>,
{
    if cmd_ctx.hard_excluded {
        return None;
    }
    let home = env_lookup("HOME");
    let live = resolve_live_context_with_env(raw_exe, euid_is_root, &mut env_lookup)?;
    if !live.decision.enabled {
        return None;
    }

    // First-run interactive TTY notice & grace period (zero events sent on that invocation).
    if cmd_ctx.notice_eligible && cmd_ctx.is_tty && !interrupted {
        let existing = read_state_file_readonly(&live.state_dir.join(TELEMETRY_STATE_FILENAME))
            .ok()
            .flatten();
        let notice_already_shown = existing
            .as_ref()
            .is_some_and(|s| s.notice_shown_at_unix.is_some());
        if !notice_already_shown {
            if mark_notice_shown(&live.state_dir, now_unix).is_ok() {
                return Some(FIRST_RUN_TTY_NOTICE);
            }
            return None;
        }
    }

    let will_emit_usage = live.decision.usage_enabled && cmd_ctx.usage_eligible;
    let will_emit_error = live.decision.errors_enabled
        && (meta
            .worker_stderr_tail
            .as_deref()
            .and_then(parse_offrigd_panic_marker)
            .is_some()
            || meta.reportable_error.is_some());
    if !will_emit_usage && !will_emit_error {
        return None;
    }

    let Ok(state) = load_or_init_state(&live.state_dir, now_unix) else {
        return None;
    };

    let mut last_append: Option<(bool, spool::AppendResult)> = None;

    if will_emit_usage {
        let exit_category = events::exit_category_from_code(exit_code, interrupted);
        let event = PostHogEvent {
            event: "cli_command_completed",
            distinct_id: state.anonymous_id.clone(),
            timestamp: format_rfc3339_utc(now_unix),
            properties: CliCommandCompletedProperties {
                common: CommonEventProperties::current(
                    live.decision.install_origin,
                    cmd_ctx.is_tty,
                ),
                command: cmd_ctx.command,
                provider_kind: meta.provider_kind,
                execution_mode: meta.execution_mode,
                json_mode: cmd_ctx.json_mode,
                isolated: cmd_ctx.isolated,
                ro: cmd_ctx.ro,
                duration_ms,
                exit_category,
                error_code: meta.error_code,
                oom_killed: meta.oom_killed,
            },
        };
        if let Ok(event_json) = serde_json::to_value(event) {
            let rec = SpoolRecord::Posthog {
                queued_at_unix: now_unix,
                event: event_json,
            };
            if let Ok(res) = append_spool_record(&live.cache_dir, &rec, now_unix)
                && res.appended
            {
                last_append = Some((false, res));
            }
        }
    }

    if live.decision.errors_enabled
        && let Some(rec) = build_worker_or_reportable_sentry_record(
            &SentryRecordContext {
                now_unix,
                anonymous_id: &state.anonymous_id,
                install_origin: live.decision.install_origin.as_str(),
                command: Some(cmd_ctx.command),
                provider_kind: meta.provider_kind,
                execution_mode: meta.execution_mode,
                home_dir: home.as_deref(),
            },
            meta.worker_stderr_tail.as_deref(),
            meta.reportable_error.as_ref(),
        )
        && let Ok(res) = append_spool_record(&live.cache_dir, &rec, now_unix)
        && res.appended
    {
        last_append = Some((true, res));
    }

    if allow_spawn_flush && let Some((is_sentry, res)) = last_append {
        maybe_spawn_detached_flush(
            &live.exe,
            &live.cache_dir,
            is_sentry,
            res.approx_events,
            res.approx_bytes,
            now_unix,
        );
    }
    None
}

/// Record a `shim_decision` event (emitted by `offrig shim exec` instead of `cli_command_completed`).
pub fn record_shim_decision(
    shim_mode: &'static str,
    decision_label: &'static str,
    spillover_reason: Option<&'static str>,
    provider_kind: Option<&'static str>,
    duration_ms: u64,
    exit_code: u8,
    interrupted: bool,
) {
    let Some(live) = resolve_live_context() else {
        return;
    };
    if !live.decision.usage_enabled {
        return;
    }

    let now = now_unix_secs();
    let Ok(state) = load_or_init_state(&live.state_dir, now) else {
        return;
    };

    let event = PostHogEvent {
        event: "shim_decision",
        distinct_id: state.anonymous_id,
        timestamp: format_rfc3339_utc(now),
        properties: ShimDecisionProperties {
            common: CommonEventProperties::current(
                live.decision.install_origin,
                std::io::stderr().is_terminal(),
            ),
            shim_mode,
            decision: decision_label,
            spillover_reason,
            provider_kind,
            duration_ms,
            exit_category: events::exit_category_from_code(exit_code, interrupted),
        },
    };
    if let Ok(event_json) = serde_json::to_value(event) {
        let rec = SpoolRecord::Posthog {
            queued_at_unix: now,
            event: event_json,
        };
        if let Ok(res) = append_spool_record(&live.cache_dir, &rec, now)
            && res.appended
        {
            maybe_spawn_detached_flush(
                &live.exe,
                &live.cache_dir,
                false,
                res.approx_events,
                res.approx_bytes,
                now,
            );
        }
    }
}

/// Record a single `mcp_tool_completed` event (and optional Sentry error/worker panic).
/// Does not spawn detached flush processes because `offrig mcp` drains in-process every 60s and on shutdown.
#[allow(clippy::too_many_arguments)]
pub fn record_mcp_tool(
    raw_tool_name: &str,
    provider_kind: Option<&'static str>,
    duration_ms: u64,
    is_error: bool,
    error_code: Option<&'static str>,
    read_only_server: bool,
    reportable_error: Option<&ReportableErrorCapture>,
    worker_stderr_tail: Option<&str>,
) {
    let Some(tool_name) = closed_mcp_tool_name(raw_tool_name) else {
        return;
    };
    let Some(live) = resolve_live_context() else {
        return;
    };
    if !live.decision.enabled {
        return;
    }
    let will_emit_usage = live.decision.usage_enabled;
    let will_emit_error = live.decision.errors_enabled
        && (worker_stderr_tail
            .and_then(parse_offrigd_panic_marker)
            .is_some()
            || reportable_error.is_some());
    if !will_emit_usage && !will_emit_error {
        return;
    }
    let now = now_unix_secs();
    let Ok(state) = load_or_init_state(&live.state_dir, now) else {
        return;
    };

    if will_emit_usage {
        let event = PostHogEvent {
            event: "mcp_tool_completed",
            distinct_id: state.anonymous_id.clone(),
            timestamp: format_rfc3339_utc(now),
            properties: McpToolCompletedProperties {
                common: CommonEventProperties::current(live.decision.install_origin, false),
                tool_name,
                provider_kind,
                duration_ms,
                is_error,
                error_code,
                read_only_server,
            },
        };
        if let Ok(event_json) = serde_json::to_value(event) {
            let _ = append_spool_record(
                &live.cache_dir,
                &SpoolRecord::Posthog {
                    queued_at_unix: now,
                    event: event_json,
                },
                now,
            );
        }
    }

    if live.decision.errors_enabled {
        let home = std::env::var("HOME").ok();
        if let Some(rec) = build_worker_or_reportable_sentry_record(
            &SentryRecordContext {
                now_unix: now,
                anonymous_id: &state.anonymous_id,
                install_origin: live.decision.install_origin.as_str(),
                command: Some("mcp"),
                provider_kind,
                execution_mode: None,
                home_dir: home.as_deref(),
            },
            worker_stderr_tail,
            reportable_error,
        ) {
            let _ = append_spool_record(&live.cache_dir, &rec, now);
        }
    }
}

/// Record one `mcp_session_completed` summary event when `offrig mcp` exits.
pub fn record_mcp_session(
    duration_ms: u64,
    tool_calls_total: u64,
    tool_calls_error: u64,
    read_only_server: bool,
    protocol_version: Option<&str>,
) {
    let Some(live) = resolve_live_context() else {
        return;
    };
    if !live.decision.usage_enabled {
        return;
    }
    let now = now_unix_secs();
    let Ok(state) = load_or_init_state(&live.state_dir, now) else {
        return;
    };

    let event = PostHogEvent {
        event: "mcp_session_completed",
        distinct_id: state.anonymous_id,
        timestamp: format_rfc3339_utc(now),
        properties: McpSessionCompletedProperties {
            common: CommonEventProperties::current(live.decision.install_origin, false),
            duration_ms,
            tool_calls_total,
            tool_calls_error,
            read_only_server,
            protocol_version: protocol_version.map(closed_mcp_protocol_version),
        },
    };
    if let Ok(event_json) = serde_json::to_value(event) {
        let _ = append_spool_record(
            &live.cache_dir,
            &SpoolRecord::Posthog {
                queued_at_unix: now,
                event: event_json,
            },
            now,
        );
    }
}

fn maybe_spawn_detached_flush(
    exe: &Path,
    cache_dir: &Path,
    is_sentry: bool,
    approx_events: usize,
    approx_bytes: usize,
    now_unix: i64,
) {
    if std::env::var(ENV_NO_TELEMETRY_FLUSH)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    {
        return;
    }
    let flush_state = read_flush_state(cache_dir);
    if should_spawn_detached_flush(
        is_sentry,
        approx_events,
        approx_bytes,
        &flush_state,
        now_unix,
    ) {
        let _ = spawn_detached_flush(exe);
    }
}

/// Spawn detached `offrig telemetry --flush` with `process_group(0)`, null stdio, and
/// both `OFFRIG_NO_TELEMETRY_FLUSH=1` and `OFFRIG_NO_UPDATE_NOTIFIER=1` recursion guards.
pub fn spawn_detached_flush(exe: &Path) -> std::io::Result<()> {
    Command::new(exe)
        .args(["telemetry", "--flush"])
        .env(ENV_NO_TELEMETRY_FLUSH, "1")
        .env(ENV_NO_UPDATE_NOTIFIER, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok(())
}

/// Drain the local spool from process environment under `flock` with an optional cap on
/// wall-clock duration (used by `offrig telemetry --flush`, `daemon`, and `mcp`).
pub async fn drain_spool_from_env(max_timeout_override: Option<Duration>) {
    let Some(live) = resolve_live_context() else {
        return;
    };
    if live.decision.reason == "sudo_boundary" {
        return;
    }
    if read_spool_pending_count_readonly(&live.cache_dir) == 0 {
        return;
    }

    let timeout = {
        let configured = Duration::from_secs(live.decision.endpoints.flush_timeout_secs);
        match max_timeout_override {
            Some(cap) => configured.min(cap),
            None => configured,
        }
    };

    let Ok(sink) = HttpTelemetrySink::new(
        live.decision.endpoints.posthog.clone(),
        live.decision.endpoints.sentry.clone(),
        timeout,
    ) else {
        return;
    };

    let _ = tokio::time::timeout(
        timeout,
        drain_spool_with_sink(&live.cache_dir, &live.decision, &sink, now_unix_secs()),
    )
    .await;
}

/// Cancellation-safe RAII guard for a claimed draining batch.
///
/// Declared after `_flush_lock` inside [`drain_spool_with_sink`] so even if the drain future
/// is cancelled mid-HTTP request (e.g. via `tokio::time::timeout`), any unsent records are
/// reconciled back into `telemetry-queue.jsonl` (preserving concurrent foreground appends)
/// and `telemetry-flush-state.json` is persisted before `telemetry-flush.lock` is released.
struct DrainingBatchGuard<'a> {
    cache_dir: &'a Path,
    now_unix: i64,
    flush_state: FlushState,
    posthog_remaining: Vec<SpoolRecord>,
    sentry_remaining: VecDeque<SpoolRecord>,
    committed: bool,
}

impl DrainingBatchGuard<'_> {
    fn finalize(&mut self) {
        if self.committed {
            return;
        }
        self.committed = true;
        let mut remaining =
            Vec::with_capacity(self.posthog_remaining.len() + self.sentry_remaining.len());
        remaining.append(&mut self.posthog_remaining);
        remaining.extend(self.sentry_remaining.drain(..));
        let _ = write_flush_state_atomic(self.cache_dir, &self.flush_state);
        let _ = reconcile_draining_batch(self.cache_dir, &remaining, self.now_unix);
    }
}

impl Drop for DrainingBatchGuard<'_> {
    fn drop(&mut self) {
        self.finalize();
    }
}

/// Core `flock`-serialized spool drain tested directly against `FakeTelemetrySink` and loopback HTTP.
///
/// Re-checks consent before transmitting: queued records for now-disabled channels are dropped
/// immediately without touching the network. Claims pending records into a separate draining
/// segment under the short-held `telemetry-spool.lock` before network I/O so foreground appends
/// never block on HTTP and are never overwritten when the drain finishes or times out.
pub async fn drain_spool_with_sink(
    cache_dir: &Path,
    decision: &ConsentDecision,
    sink: &dyn TelemetrySink,
    now_unix: i64,
) {
    let qpath = queue_path(cache_dir);
    let dpath = draining_queue_path(cache_dir);
    if !qpath.exists() && !dpath.exists() {
        return;
    }
    if crate::update::install::ensure_private_dir_euid(cache_dir).is_err() {
        return;
    }
    let Ok(Some(_flush_lock)) = try_acquire_nonblocking_lock(&lock_path(cache_dir)) else {
        return;
    };

    let Ok(raw_records) = claim_spool_batch(cache_dir) else {
        return;
    };
    if raw_records.is_empty() {
        return;
    }

    // Compact expired / oversized items first.
    let records = compact_records(raw_records, now_unix);
    let mut flush_state = read_flush_state(cache_dir);
    flush_state.last_flush_attempt_unix = Some(now_unix);

    let mut posthog_items: Vec<SpoolRecord> = Vec::new();
    let mut sentry_items: VecDeque<SpoolRecord> = VecDeque::new();
    for rec in records {
        match rec {
            SpoolRecord::Posthog { .. } => {
                if decision.usage_enabled && decision.endpoints.posthog.is_some() {
                    posthog_items.push(rec);
                }
                // Otherwise silently drop (consent disabled for usage).
            }
            SpoolRecord::Sentry { .. } => {
                if decision.errors_enabled && decision.endpoints.sentry.is_some() {
                    sentry_items.push_back(rec);
                }
                // Otherwise silently drop (consent disabled for errors).
            }
        }
    }

    let mut guard = DrainingBatchGuard {
        cache_dir,
        now_unix,
        flush_state,
        posthog_remaining: posthog_items,
        sentry_remaining: sentry_items,
        committed: false,
    };

    // 1. Drain PostHog batch unless backed off.
    if !guard.posthog_remaining.is_empty()
        && !guard.flush_state.is_posthog_backed_off(now_unix)
        && let Some(ref ph_ep) = decision.endpoints.posthog
    {
        let batch: Vec<serde_json::Value> = guard
            .posthog_remaining
            .iter()
            .filter_map(|r| match r {
                SpoolRecord::Posthog { event, .. } => Some(event.clone()),
                SpoolRecord::Sentry { .. } => None,
            })
            .collect();
        let payload = PostHogBatchPayload {
            api_key: ph_ep.api_key.clone(),
            historical_migration: false,
            batch,
        };
        match sink.send_posthog_batch(&payload).await {
            SinkOutcome::Sent => {
                guard.flush_state.record_posthog_success();
                guard.posthog_remaining.clear();
            }
            SinkOutcome::Retryable { retry_after_secs } => {
                guard
                    .flush_state
                    .record_posthog_retryable(now_unix, retry_after_secs);
            }
            SinkOutcome::PermanentFailure => {
                // Drop permanently invalid/4xx batch without backoff poisoning.
                guard.flush_state.record_posthog_permanent_failure();
                guard.posthog_remaining.clear();
            }
        }
    }

    // 2. Drain Sentry envelopes individually unless backed off.
    if !guard.sentry_remaining.is_empty()
        && !guard.flush_state.is_sentry_backed_off(now_unix)
        && let Some(ref sentry_ep) = decision.endpoints.sentry
    {
        while let Some(rec) = guard.sentry_remaining.front() {
            let SpoolRecord::Sentry {
                event_id, event, ..
            } = rec
            else {
                guard.sentry_remaining.pop_front();
                continue;
            };
            let Ok(envelope) = format_sentry_envelope(sentry_ep, event_id, event, now_unix) else {
                guard.sentry_remaining.pop_front();
                continue;
            };
            match sink.send_sentry_envelope(&envelope).await {
                SinkOutcome::Sent => {
                    guard.flush_state.record_sentry_success();
                    guard.sentry_remaining.pop_front();
                }
                SinkOutcome::Retryable { retry_after_secs } => {
                    guard
                        .flush_state
                        .record_sentry_retryable(now_unix, retry_after_secs);
                    break;
                }
                SinkOutcome::PermanentFailure => {
                    // Drop 4xx envelope permanently without backoff poisoning.
                    guard.flush_state.record_sentry_permanent_failure();
                    guard.sentry_remaining.pop_front();
                }
            }
        }
    }

    guard.finalize();
}

// ---------------------------------------------------------------------------
// `offrig telemetry <status|enable|disable|reset-id|preview>` & hidden `--flush`
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct TelemetryStatusEnvelope {
    schema_version: u32,
    enabled: bool,
    usage_enabled: bool,
    errors_enabled: bool,
    reason: &'static str,
    anonymous_id: Option<String>,
    notice_shown_at_unix: Option<i64>,
    state_path: Option<String>,
    spool_path: Option<String>,
    spool_pending_events: usize,
    compile_time_configured: CompileTimeConfigured,
    runtime_override_active: bool,
    warnings: Vec<String>,
}

/// Execute `offrig telemetry <subcommand>` or hidden `offrig telemetry --flush`.
pub async fn run_telemetry_command(
    cmd: &TelemetryCommand,
) -> Result<TelemetryCommandOutcome, OffrigError> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("offrig"));
    let euid_is_root = rustix::process::geteuid().is_root();
    run_telemetry_command_with_env(cmd, &exe, euid_is_root, now_unix_secs(), |k| {
        std::env::var(k).ok()
    })
    .await
}

pub async fn run_telemetry_command_with_env<F>(
    cmd: &TelemetryCommand,
    raw_exe: &Path,
    euid_is_root: bool,
    now_unix: i64,
    mut env_lookup: F,
) -> Result<TelemetryCommandOutcome, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    match cmd {
        TelemetryCommand::Flush => {
            ACTIVE_COMMAND_IS_FLUSH.store(true, Ordering::Release);
            drain_spool_from_env(None).await;
            ACTIVE_COMMAND_IS_FLUSH.store(false, Ordering::Release);
            Ok(TelemetryCommandOutcome {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            })
        }
        TelemetryCommand::Status { json } => {
            let env_out = build_status_envelope_readonly(raw_exe, euid_is_root, &mut env_lookup);
            if *json {
                let text = serde_json::to_string_pretty(&env_out)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!("{text}\n"),
                    stderr: String::new(),
                    exit_code: 0,
                })
            } else {
                Ok(TelemetryCommandOutcome {
                    stdout: format_status_human(&env_out),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }
        TelemetryCommand::Enable {
            usage_only,
            errors_only,
            json,
        } => {
            let scope = if *usage_only {
                TelemetryChannelScope::UsageOnly
            } else if *errors_only {
                TelemetryChannelScope::ErrorsOnly
            } else {
                TelemetryChannelScope::All
            };
            let cfg_path = ResolvedConfig::user_config_write_path_with_env(&mut env_lookup)?;
            let updated = set_telemetry_config(&cfg_path, true, scope)?;
            let purge_scope = match scope {
                TelemetryChannelScope::UsageOnly => Some(PurgeScope::ErrorsOnly),
                TelemetryChannelScope::ErrorsOnly => Some(PurgeScope::UsageOnly),
                TelemetryChannelScope::All => None,
            };
            if let Some(ps) = purge_scope
                && let Some(cache_dir) =
                    resolve_cache_root_from_lookup(&mut env_lookup).filter(|d| {
                        !consent::violates_sudo_dir_boundary(d, euid_is_root, &mut env_lookup)
                    })
            {
                let _ = purge_spool_under_lock(&cache_dir, ps);
            }
            let status = build_status_envelope_readonly(raw_exe, euid_is_root, &mut env_lookup);
            let mut stderr = String::new();
            if !status.enabled {
                stderr.push_str(&format!(
                    "offrig: warning: telemetry config updated in `{}`, but telemetry remains inactive (`{}`)\n",
                    cfg_path.display(),
                    status.reason
                ));
            }
            if *json {
                let payload = serde_json::json!({
                    "schema_version": TELEMETRY_SCHEMA_VERSION,
                    "action": "enable",
                    "config_path": cfg_path.display().to_string(),
                    "config": updated,
                    "status": status,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!("{text}\n"),
                    stderr,
                    exit_code: 0,
                })
            } else {
                Ok(TelemetryCommandOutcome {
                    stdout: format!(
                        "Updated `[telemetry]` in `{}` (enabled={}, usage={}, errors={}).\n",
                        cfg_path.display(),
                        updated.enabled,
                        updated.usage,
                        updated.errors
                    ),
                    stderr,
                    exit_code: 0,
                })
            }
        }
        TelemetryCommand::Disable {
            usage_only,
            errors_only,
            json,
        } => {
            let (cfg_scope, purge_scope) = if *usage_only {
                (TelemetryChannelScope::UsageOnly, PurgeScope::UsageOnly)
            } else if *errors_only {
                (TelemetryChannelScope::ErrorsOnly, PurgeScope::ErrorsOnly)
            } else {
                (TelemetryChannelScope::All, PurgeScope::All)
            };
            let cfg_path = ResolvedConfig::user_config_write_path_with_env(&mut env_lookup)?;
            let updated = set_telemetry_config(&cfg_path, false, cfg_scope)?;
            let effective_purge = if !updated.enabled {
                PurgeScope::All
            } else {
                purge_scope
            };
            let purged = resolve_cache_root_from_lookup(&mut env_lookup)
                .filter(|d| !consent::violates_sudo_dir_boundary(d, euid_is_root, &mut env_lookup))
                .and_then(|cache_dir| purge_spool_under_lock(&cache_dir, effective_purge).ok())
                .unwrap_or(0);
            let status = build_status_envelope_readonly(raw_exe, euid_is_root, &mut env_lookup);
            if *json {
                let payload = serde_json::json!({
                    "schema_version": TELEMETRY_SCHEMA_VERSION,
                    "action": "disable",
                    "config_path": cfg_path.display().to_string(),
                    "config": updated,
                    "purged_events": purged,
                    "status": status,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!("{text}\n"),
                    stderr: String::new(),
                    exit_code: 0,
                })
            } else {
                Ok(TelemetryCommandOutcome {
                    stdout: format!(
                        "Updated `[telemetry]` in `{}` (enabled={}, usage={}, errors={}); purged {purged} queued event(s).\n",
                        cfg_path.display(),
                        updated.enabled,
                        updated.usage,
                        updated.errors
                    ),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }
        TelemetryCommand::ResetId { json } => {
            let state_dir = resolve_state_dir_from_lookup(&mut env_lookup).ok_or_else(|| {
                OffrigError::Config(
                    "cannot determine telemetry state directory (set `OFFRIG_STATE_DIR`, `XDG_STATE_HOME`, or `HOME`)"
                        .to_string(),
                )
            })?;
            if consent::violates_sudo_dir_boundary(&state_dir, euid_is_root, &mut env_lookup) {
                return Err(OffrigError::Config(
                    "refusing to write telemetry state across `sudo` ownership boundary"
                        .to_string(),
                ));
            }
            let rotated = rotate_anonymous_id(&state_dir, now_unix)?;
            let purged = resolve_cache_root_from_lookup(&mut env_lookup)
                .filter(|d| !consent::violates_sudo_dir_boundary(d, euid_is_root, &mut env_lookup))
                .and_then(|cache_dir| purge_spool_under_lock(&cache_dir, PurgeScope::All).ok())
                .unwrap_or(0);

            if *json {
                let payload = serde_json::json!({
                    "schema_version": TELEMETRY_SCHEMA_VERSION,
                    "action": "reset_id",
                    "anonymous_id": rotated.anonymous_id,
                    "notice_shown_at_unix": rotated.notice_shown_at_unix,
                    "state_path": state_dir.join(TELEMETRY_STATE_FILENAME).display().to_string(),
                    "purged_events": purged,
                });
                let text = serde_json::to_string_pretty(&payload)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!("{text}\n"),
                    stderr: String::new(),
                    exit_code: 0,
                })
            } else {
                Ok(TelemetryCommandOutcome {
                    stdout: format!(
                        "Rotated anonymous telemetry ID to `{}` and purged {purged} queued event(s).\n",
                        rotated.anonymous_id
                    ),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }
        TelemetryCommand::Preview { json } => {
            let preview = build_preview_payload(raw_exe, now_unix, &mut env_lookup)?;
            if *json {
                let text = serde_json::to_string_pretty(&preview)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!("{text}\n"),
                    stderr: String::new(),
                    exit_code: 0,
                })
            } else {
                let pretty = serde_json::to_string_pretty(&preview)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                Ok(TelemetryCommandOutcome {
                    stdout: format!(
                        "Sample telemetry payloads (preview only — nothing was spooled or transmitted):\n{pretty}\n"
                    ),
                    stderr: String::new(),
                    exit_code: 0,
                })
            }
        }
    }
}

fn build_status_envelope_readonly<F>(
    raw_exe: &Path,
    euid_is_root: bool,
    env_lookup: &mut F,
) -> TelemetryStatusEnvelope
where
    F: FnMut(&str) -> Option<String>,
{
    let state_dir = resolve_state_dir_from_lookup(env_lookup);
    let cache_dir = resolve_cache_root_from_lookup(env_lookup);
    let ctx = ConsentContext {
        raw_exe,
        euid_is_root,
        state_dir: state_dir.as_deref(),
        cache_dir: cache_dir.as_deref(),
        offline: false,
        internal_helper: false,
    };
    let decision = evaluate_consent(&ctx, |k| env_lookup(k));
    let mut warnings = decision.warnings.clone();

    let state_path = state_dir.as_ref().map(|d| d.join(TELEMETRY_STATE_FILENAME));
    let (anonymous_id, notice_shown_at_unix) = match state_path.as_deref() {
        Some(path) => match read_state_file_readonly(path) {
            Ok(Some(st)) => (Some(st.anonymous_id), st.notice_shown_at_unix),
            Ok(None) => (None, None),
            Err(err) => {
                warnings.push(err);
                (None, None)
            }
        },
        None => (None, None),
    };

    let spool_file = cache_dir.as_ref().map(|d| queue_path(d));
    let spool_pending_events = cache_dir
        .as_deref()
        .map(read_spool_pending_count_readonly)
        .unwrap_or(0);

    TelemetryStatusEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        enabled: decision.enabled,
        usage_enabled: decision.usage_enabled,
        errors_enabled: decision.errors_enabled,
        reason: decision.reason,
        anonymous_id,
        notice_shown_at_unix,
        state_path: state_path.map(|p| p.display().to_string()),
        spool_path: spool_file.map(|p| p.display().to_string()),
        spool_pending_events,
        compile_time_configured: decision.endpoints.compile_time_configured,
        runtime_override_active: decision.endpoints.runtime_override_active,
        warnings,
    }
}

fn format_status_human(st: &TelemetryStatusEnvelope) -> String {
    let mut out = String::new();
    let overall = if st.enabled { "enabled" } else { "disabled" };
    out.push_str(&format!("Telemetry: {overall} ({})\n", st.reason));
    out.push_str(&format!(
        "  Usage analytics (PostHog): {}\n",
        if st.usage_enabled {
            "enabled"
        } else {
            "disabled"
        }
    ));
    out.push_str(&format!(
        "  Error reporting (Sentry):  {}\n",
        if st.errors_enabled {
            "enabled"
        } else {
            "disabled"
        }
    ));
    out.push_str(&format!(
        "  Anonymous ID:              {}\n",
        st.anonymous_id.as_deref().unwrap_or("(not initialized)")
    ));
    if let Some(ref p) = st.state_path {
        out.push_str(&format!("  State file:                {p}\n"));
    }
    if let Some(ref p) = st.spool_path {
        out.push_str(&format!(
            "  Spool file:                {p} ({} pending)\n",
            st.spool_pending_events
        ));
    }
    out.push_str(&format!(
        "  Compile-time keys:         posthog={}, sentry={}\n",
        st.compile_time_configured.posthog, st.compile_time_configured.sentry
    ));
    if st.runtime_override_active {
        out.push_str("  Runtime env override:      active\n");
    }
    for warn in &st.warnings {
        out.push_str(&format!("  Warning:                   {warn}\n"));
    }
    out
}

fn build_preview_payload<F>(
    raw_exe: &Path,
    now_unix: i64,
    env_lookup: &mut F,
) -> Result<serde_json::Value, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let detected = crate::update::origin::detect_install_origin_with_env(raw_exe, &mut *env_lookup);
    let state_dir = resolve_state_dir_from_lookup(env_lookup);
    let sample_id = state_dir
        .as_deref()
        .and_then(|d| {
            read_state_file_readonly(&d.join(TELEMETRY_STATE_FILENAME))
                .ok()
                .flatten()
        })
        .map(|s| s.anonymous_id)
        .unwrap_or_else(|| "00000000-0000-4000-8000-000000000000".to_string());

    let posthog_sample = PostHogEvent {
        event: "cli_command_completed",
        distinct_id: sample_id.clone(),
        timestamp: format_rfc3339_utc(now_unix),
        properties: CliCommandCompletedProperties {
            common: CommonEventProperties::current(
                detected.origin,
                std::io::stderr().is_terminal(),
            ),
            command: "run",
            provider_kind: Some("local"),
            execution_mode: Some("daemon"),
            json_mode: "none",
            isolated: Some(false),
            ro: Some(false),
            duration_ms: 420,
            exit_category: "ok",
            error_code: None,
            oom_killed: false,
        },
    };

    let sample_sentry_msg = scrub_message(
        "unexpected frame header while decoding stream for /Users/alice/repo https://example.com",
        &[],
        Some("/Users/alice"),
    );
    let sentry_sample = build_sentry_event_json(&SentryEventInput {
        event_id: "00000000000040008000000000000000".to_string(),
        timestamp_unix: now_unix,
        anonymous_id: &sample_id,
        level: "error",
        mechanism: "offrig_error",
        handled: true,
        exception_type: "ProtocolError",
        scrubbed_message: &sample_sentry_msg,
        panic_location: None,
        os: normalized_os(),
        arch: normalized_arch(),
        install_origin: detected.origin.as_str(),
        command: Some("run"),
        provider_kind: Some("local"),
        execution_mode: Some("daemon"),
        component: "protocol",
        error_code: Some("protocol_error"),
        fingerprint: error_fingerprint("protocol", Some("local"), "protocol_error"),
    })
    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;

    Ok(serde_json::json!({
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "posthog_event": posthog_sample,
        "sentry_event": sentry_sample,
    }))
}

/// Strictly read-only 7th workstation check (`id: "telemetry"`) for `offrig doctor`.
/// Returns `pass` when cleanly enabled/disabled/uninitialized, `warn` only on invalid telemetry
/// env vars or corrupt `telemetry.json`, and **never** `fail`.
pub fn build_doctor_telemetry_check<F>(
    current_exe: Option<&Path>,
    euid_is_root: bool,
    env_lookup: &mut F,
) -> DoctorCheck
where
    F: FnMut(&str) -> Option<String>,
{
    let exe = current_exe.unwrap_or_else(|| Path::new("offrig"));
    let st = build_status_envelope_readonly(exe, euid_is_root, env_lookup);

    if !st.warnings.is_empty() {
        return DoctorCheck {
            id: "telemetry".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "{} ({}; {})",
                if st.enabled { "enabled" } else { "disabled" },
                st.reason,
                st.warnings.join("; ")
            ),
            hint: Some(
                "Run `offrig telemetry status` to inspect telemetry environment variables and state."
                    .to_string(),
            ),
        };
    }

    let detail = if st.enabled {
        format!(
            "enabled ({}, usage={}, errors={}, {} pending)",
            st.reason, st.usage_enabled, st.errors_enabled, st.spool_pending_events
        )
    } else {
        format!("disabled ({})", st.reason)
    };
    DoctorCheck {
        id: "telemetry".to_string(),
        status: DoctorCheckStatus::Pass,
        detail,
        hint: None,
    }
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Helper to build a [`ReportableErrorCapture`] from any `OffrigError` using current `HOME`.
pub fn capture_reportable_error(
    err: &OffrigError,
    secret_values: &[&str],
) -> Option<ReportableErrorCapture> {
    let home = std::env::var("HOME").ok();
    ReportableErrorCapture::from_error(err, secret_values, home.as_deref())
}

/// Extract a pre-redacted `OFFRIGD_PANIC` tail from Worker-capable `OffrigError` variants
/// (raw + base64 runtime secrets removed) when an `offrigd` Worker panic marker is present.
pub fn capture_worker_stderr_tail(err: &OffrigError, secret_values: &[&str]) -> Option<String> {
    if !matches!(
        err,
        OffrigError::Provider(_)
            | OffrigError::Protocol(_)
            | OffrigError::Sync(_)
            | OffrigError::Io(_)
            | OffrigError::Internal { .. }
    ) {
        return None;
    }
    let raw = err.to_string();
    if raw.contains("OFFRIGD_PANIC location=") {
        Some(crate::secrets::redact_secrets_with_base64(
            &raw,
            secret_values,
        ))
    } else {
        None
    }
}
