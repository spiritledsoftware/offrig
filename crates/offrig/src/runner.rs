use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use offrig_protocol::{
    GlobRuleSet, HoldCapOutcome, OomEvent, ProtocolError, ProtocolLimits, PtySpec, RunComplete,
    RunEvent, RunOutput, RunSignalKind, RunStart, RunStdin, SyncEntryKind, WorkerSession,
};
use rustix::stdio::stdin as raw_stdin;
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, mpsc};

use crate::cli::{JsonMode, RunArgs, ShellArgs};
use crate::config::{
    ResolvedConfig, RigConfig, SyncConflictPolicy, validate_env_secret_collisions,
};
use crate::daemon::ipc::{
    DaemonClientControl, DaemonErrorKind, DaemonEvent, DaemonForwardRequest, DaemonRequest,
    DaemonRunRequest, DaemonSyncPullRequest, IPC_KIND_CONTROL, IPC_KIND_STDERR, IPC_KIND_STDIN,
    IPC_KIND_STDOUT, read_ipc_envelope, write_ipc_chunked, write_ipc_control,
};
use crate::daemon::pool::{
    ActiveRunGuard, DaemonPool, PooledSlot, connect_worker_session,
    connect_worker_session_with_handler,
};
use crate::error::OffrigError;
use crate::git_cred::{
    ChannelGitCredentialProvider, DynamicSecretCollector, GitCredCallbackSender,
    GitCredentialProvider, LocalGitCredentialProvider, RecordingGitCredentialProvider,
    wrap_git_credential_provider_with_tainter,
};
use crate::progress::{
    ProgressEvent, ProgressPhase, ProgressSink, ProgressTiming, render_progress_event,
    run_phase_with_heartbeat, run_phase_with_heartbeat_and_events,
};
use crate::provider::{
    CreateSandboxReq, Provider, ProviderError, ProviderRuntimeEnv, ResourceSpec, RigCapabilities,
    SandboxFilter, SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotRef,
    hash_prefix_matches,
};
use crate::secrets::{
    LocalSecretResolver, SecretResolver, SecretValue, StreamingSecretRedactor,
    redact_secrets_with_base64, resolve_named_secrets,
};
use crate::snapshot::{
    DepsPlan, SnapshotStore, plan_base_snapshot, resolve_deps_plan,
    run_deps_command_on_session_with_dynamic_secrets,
};
use crate::sync::writeback::{WritebackOptions, WritebackOutcome, skipped_writeback_stats};
use crate::sync::{LocalManifest, SyncEngine, SyncStats, WorktreeLayout};
use crate::telemetry::{
    ErrorEnvelopeContext, ReportError, RunReport, RunTelemetry, StreamEvent,
    TELEMETRY_SCHEMA_VERSION, Utf8StreamCarry, WritebackStats, format_oom_diagnostic,
    validate_report_file_path, write_report_file_atomic,
};
use crate::tunnels::{
    ForwardPortSpec, ForwardStreamEvent, ReversePortSpec, SessionClientInboundHandler,
    TunnelLeaseSet, TunnelManager, format_tunnel_summary_lines, resolve_tunnel_specs,
};

const STDIN_BUF_BYTES: usize = 16 * 1024;
const STDIN_CHANNEL_CAPACITY: usize = 8;
const FORCE_KILL_TIMEOUT: Duration = Duration::from_millis(250);
const ISOLATED_CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Non-login interactive shell trampoline preserving Sandbox `ENV PATH` / `mise` shims.
pub fn shell_trampoline_argv() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "if [ -n \"${SHELL:-}\" ] && [ -x \"$SHELL\" ]; then exec \"$SHELL\" -i; \
         elif [ -x /bin/bash ]; then exec /bin/bash -i; \
         else exec /bin/sh -i; fi"
            .to_string(),
    ]
}

/// RAII guard restoring local terminal settings on exit or error.
struct RawTerminalGuard {
    original: Termios,
}

impl RawTerminalGuard {
    fn enter() -> Option<Self> {
        let fd = raw_stdin();
        let original = tcgetattr(fd).ok()?;
        let mut raw = original.clone();
        raw.make_raw();
        tcsetattr(fd, OptionalActions::Now, &raw).ok()?;
        Some(Self { original })
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        let fd = raw_stdin();
        let _ = tcsetattr(fd, OptionalActions::Now, &self.original);
    }
}

/// Terminal / I/O configuration passed into `run_with_provider` (allowing tests to
/// override TTY detection cleanly).
#[derive(Debug, Clone, Copy)]
pub struct RunIoConfig {
    pub stdin_is_tty: bool,
    pub stdout_is_tty: bool,
    pub forward_local_stdin: bool,
}

impl RunIoConfig {
    pub fn detect() -> Self {
        Self {
            stdin_is_tty: io::stdin().is_terminal(),
            stdout_is_tty: io::stdout().is_terminal(),
            forward_local_stdin: true,
        }
    }
}

/// Result of executing a **Run** through `run_with_provider` or the **Local daemon**.
#[derive(Debug)]
pub struct RunExecutionResult {
    pub exit_code: u8,
    pub report: RunReport,
}

/// Failure returned by tracked remote **Run** entrypoints so `offrig shim exec` in `auto`
/// mode can decide cleanly whether to fall back locally before `RunStarted`.
#[derive(Debug)]
pub struct TrackedRunFailure {
    pub error: OffrigError,
    pub remote_command_started: bool,
    pub daemon_disconnected: bool,
}

/// `schema_version: 1` JSON envelope emitted by `offrig sync pull --json`.
#[derive(Debug, Clone, Serialize)]
pub struct SyncPullEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandbox: String,
    pub writeback: WritebackStats,
}

/// Control messages fed from either local terminal/signals or daemon IPC into `execute_run_core`.
#[derive(Debug)]
pub enum RunInputControl {
    Stdin(Vec<u8>),
    StdinEof,
    Signal {
        signal: RunSignalKind,
        forced_abort: bool,
    },
    ResizePty {
        cols: u16,
        rows: u16,
    },
    ClientDisconnected,
}

/// Shared execution sink streaming progress, warnings, sync/write-back events, and raw stdio
/// identically for direct `--no-daemon` mode and **Local daemon** IPC mode.
#[async_trait]
pub trait ExecutionSink: Send {
    async fn progress(&mut self, _event: ProgressEvent) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn sandbox_acquired(
        &mut self,
        _sandbox: &SandboxInfo,
        _is_ephemeral: bool,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn warning(&mut self, message: String) -> Result<(), OffrigError>;
    async fn sync_complete(&mut self, sandbox: &str, stats: &SyncStats) -> Result<(), OffrigError>;
    async fn run_started(&mut self, run_id: u64, sandbox: &str) -> Result<(), OffrigError>;
    async fn oom_event(&mut self, _sandbox: &str, _event: &OomEvent) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError>;
    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError>;
    async fn writeback_complete(
        &mut self,
        sandbox: &str,
        stats: &WritebackStats,
    ) -> Result<(), OffrigError>;
}

/// Bridge adapting any `&mut dyn ExecutionSink` to the narrow [`ProgressSink`] seam.
struct ExecutionProgressSink<'a>(&'a mut dyn ExecutionSink);

#[async_trait]
impl ProgressSink for ExecutionProgressSink<'_> {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.0.progress(event).await
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.0.warning(message).await
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.0.oom_event(sandbox, event).await
    }
}

/// Structured error returned by [`execute_run_core`] preserving telemetry context.
#[derive(Debug)]
pub struct CoreRunError {
    pub error: OffrigError,
    pub sandbox: Option<String>,
    pub sync: Option<SyncStats>,
    pub writeback: Option<WritebackStats>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub remote_exit_code: Option<i32>,
}

/// Structured error returned by [`execute_sync_pull_core`].
#[derive(Debug)]
pub struct CoreSyncPullError {
    pub error: OffrigError,
    pub sandbox: Option<String>,
    pub writeback: Option<WritebackStats>,
}

// ---------------------------------------------------------------------------
// High-level request builder & direct Provider entrypoints (`--no-daemon` / tests)
// ---------------------------------------------------------------------------

/// Build a [`DaemonRunRequest`] locally in the CLI process so caller env vars,
/// `WorktreeLayout`, `ResolvedConfig`, tunnel specs, secret-name validation, and TTY
/// settings never skew against the daemon.
///
/// Call [`populate_run_request_secrets`] once in the CLI process before sending the
/// request to the **Local daemon** or executing in-process.
pub fn build_daemon_run_request(
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    args: &RunArgs,
    cmd: &[String],
    io_cfg: RunIoConfig,
    skip_sync: bool,
) -> Result<DaemonRunRequest, OffrigError> {
    build_daemon_run_request_with_env(cfg, layout, args, cmd, io_cfg, skip_sync, |k| {
        std::env::var(k).ok()
    })
}

/// Injectable-env variant of [`build_daemon_run_request`] avoiding ambient `std::env` reads.
pub fn build_daemon_run_request_with_env<F>(
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    args: &RunArgs,
    cmd: &[String],
    io_cfg: RunIoConfig,
    skip_sync: bool,
    mut env_lookup: F,
) -> Result<DaemonRunRequest, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let effective_rig = cfg.effective_rig(args.rig.as_deref());
    cfg.validate_run_activation_with_cli(&effective_rig, args.rig.as_deref())?;

    if let Some(ref report_path) = args.report_file {
        validate_report_file_path(report_path)?;
    }

    let mut remote_env = cfg.resolve_run_env(&args.env, &mut env_lookup)?;
    let deps_env = cfg.resolve_run_env(&[], &mut env_lookup)?;

    let requested_secrets = cfg.effective_secret_names(&args.secret)?;
    for name in &requested_secrets {
        if !cfg.secrets.contains_key(name) {
            return Err(OffrigError::Config(format!(
                "secret `{name}` is requested but has no local resolver definition; \
                 define `[secrets.{name}]` (with `env`, `file`, or `cmd`) in \
                 `~/.config/offrig/config.toml` or gitignored `offrig.local.toml`"
            )));
        }
        if cfg.run.env.contains_key(name) {
            return Err(OffrigError::Config(format!(
                "variable `{name}` is configured as both an environment variable (`[run.env]` / `-e`) \
                 and a secret (`[run].secrets` / `--secret`); remove it from one of them"
            )));
        }
    }
    validate_env_secret_collisions(&remote_env, &requested_secrets)?;
    validate_env_secret_collisions(&deps_env, &cfg.run.secrets)?;

    let (forward_ports, reverse_ports) = resolve_tunnel_specs(
        &cfg.run.ports,
        &args.port,
        &args.reverse_port,
        args.no_ports,
    )?;

    let use_pty = should_allocate_pty(args, io_cfg);
    if use_pty {
        apply_pty_term_defaults(&mut remote_env);
    }

    let pty = use_pty.then(|| query_terminal_size(io_cfg.stdin_is_tty));
    let stdin_closed = !use_pty && !io_cfg.forward_local_stdin;
    let conflict_policy = args
        .conflict
        .map(|c| c.to_policy())
        .unwrap_or(cfg.sync.conflict);

    Ok(DaemonRunRequest {
        layout: layout.clone(),
        config: cfg.clone(),
        rig: effective_rig,
        cli_rig_override: args.rig.is_some(),
        provider_env: ProviderRuntimeEnv::from_process_env(),
        cmd: cmd.to_vec(),
        remote_env,
        deps_env,
        secrets: Vec::new(),
        deps_secrets: Vec::new(),
        forward_ports,
        reverse_ports,
        pty,
        stdin_closed,
        isolated: args.isolated,
        recreate: args.recreate,
        skip_sync,
        ro: args.ro,
        pull_globs: args.pull.clone(),
        conflict_policy,
        quiet: args.json.is_some(),
        suppress_progress: args.json.is_some(),
        capture_streams: args.json == Some(JsonMode::Summary),
        emit_stream_events: args.json == Some(JsonMode::Stream),
    })
}

/// Resolve every distinct requested secret (`[run].secrets` ∪ `--secret`) strictly **once**
/// in the CLI process via `resolver`, populating `req.secrets` and `req.deps_secrets` (`ADR-0014`).
pub async fn populate_run_request_secrets(
    req: &mut DaemonRunRequest,
    cli_secrets: &[String],
    resolver: &dyn SecretResolver,
) -> Result<(), OffrigError> {
    let all_names = req.config.effective_secret_names(cli_secrets)?;
    if all_names.is_empty() {
        req.secrets.clear();
        req.deps_secrets.clear();
        return Ok(());
    }
    let resolved = resolve_named_secrets(resolver, &req.config.secrets, &all_names).await?;
    let deps_set: BTreeSet<&str> = req.config.run.secrets.iter().map(String::as_str).collect();
    req.deps_secrets = resolved
        .iter()
        .filter(|(k, _)| deps_set.contains(k.as_str()))
        .cloned()
        .collect();
    req.secrets = resolved;
    Ok(())
}

/// Execute an end-to-end **Run** directly against any `Provider` (`DockerProvider` or `FakeProvider`),
/// loading layered config from the Worktree automatically.
pub async fn run_with_provider(
    provider: &dyn Provider,
    args: &RunArgs,
    cmd: &[String],
    cwd: &Path,
    io_cfg: RunIoConfig,
) -> Result<RunExecutionResult, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    run_with_provider_and_config(provider, &cfg, &layout, args, cmd, io_cfg, false).await
}

/// Execute an interactive `offrig shell` session directly against any `Provider`.
pub async fn shell_with_provider(
    provider: &dyn Provider,
    args: &ShellArgs,
    cwd: &Path,
    io_cfg: RunIoConfig,
) -> Result<u8, OffrigError> {
    if !io_cfg.stdin_is_tty && !args.tty {
        return Err(OffrigError::Cli(
            "`offrig shell` requires an interactive TTY (pass `-t` to force PTY allocation)"
                .to_string(),
        ));
    }
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    let run_args = shell_args_to_run_args(args);
    let res = run_with_provider_and_config(
        provider,
        &cfg,
        &layout,
        &run_args,
        &shell_trampoline_argv(),
        io_cfg,
        args.no_sync,
    )
    .await?;
    Ok(res.exit_code)
}

pub fn shell_args_to_run_args(args: &ShellArgs) -> RunArgs {
    RunArgs {
        rig: args.rig.clone(),
        env: args.env.clone(),
        secret: args.secret.clone(),
        port: args.port.clone(),
        reverse_port: args.reverse_port.clone(),
        no_ports: args.no_ports,
        json: None,
        report_file: None,
        tty: true,
        no_tty: false,
        isolated: args.isolated,
        recreate: args.recreate,
        ro: args.ro,
        pull: args.pull.clone(),
        conflict: args.conflict,
        no_daemon: args.no_daemon,
    }
}

/// Execute `offrig sync pull` directly against any `Provider` (`--no-daemon` or tests),
/// routing progress and warnings through a caller-supplied [`ExecutionSink`].
#[allow(clippy::too_many_arguments)]
pub async fn sync_pull_with_provider_and_sink(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    rig: &str,
    provider_env: ProviderRuntimeEnv,
    pull_globs: Vec<String>,
    conflict_policy: SyncConflictPolicy,
    quiet: bool,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    let req = DaemonSyncPullRequest {
        layout: layout.clone(),
        config: cfg.clone(),
        rig: rig.to_string(),
        provider_env,
        pull_globs,
        conflict_policy,
        quiet,
    };
    execute_sync_pull_core(provider, None, req, sink).await
}

/// Execute `offrig sync pull` directly against any `Provider` (`--no-daemon` or tests).
pub async fn sync_pull_with_provider(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    rig: &str,
    pull_globs: Vec<String>,
    conflict_policy: SyncConflictPolicy,
    quiet: bool,
) -> Result<(String, WritebackStats), OffrigError> {
    let mut sink = LocalTerminalSink::new(None, rig, &[], quiet, quiet, None);
    sync_pull_with_provider_and_sink(
        provider,
        cfg,
        layout,
        rig,
        ProviderRuntimeEnv::from_process_env(),
        pull_globs,
        conflict_policy,
        quiet,
        &mut sink,
    )
    .await
    .map_err(|e| e.error)
}

/// Core direct (`--no-daemon`) **Run** engine accepting an already-loaded `ResolvedConfig`
/// and `WorktreeLayout`.
pub async fn run_with_provider_and_config(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    args: &RunArgs,
    cmd: &[String],
    io_cfg: RunIoConfig,
    skip_sync: bool,
) -> Result<RunExecutionResult, OffrigError> {
    let mut req = build_daemon_run_request(cfg, layout, args, cmd, io_cfg, skip_sync)?;
    let resolver = LocalSecretResolver::new();
    populate_run_request_secrets(&mut req, &args.secret, &resolver).await?;
    run_prepared_with_provider(provider, args, req, io_cfg, None).await
}

struct InnerRunOutcome {
    result: Result<Result<RunExecutionResult, Box<CoreRunError>>, OffrigError>,
    remote_command_started: bool,
    daemon_disconnected: bool,
}

fn extract_secret_values(req: &DaemonRunRequest) -> Vec<String> {
    let mut vals: Vec<String> = req
        .secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect();
    for s in req.provider_env.secret_values() {
        vals.push(s.to_string());
    }
    vals
}

fn merge_secret_values(static_values: &[String], dynamic: &DynamicSecretCollector) -> Vec<String> {
    let mut merged = static_values.to_vec();
    dynamic.extend_into(&mut merged);
    merged
}

fn finalize_tracked_run(
    inner: InnerRunOutcome,
    secret_values: &[String],
) -> Result<RunExecutionResult, TrackedRunFailure> {
    let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
    match inner.result {
        Ok(Ok(mut exec)) => {
            exec.report.redact_with(&secret_refs);
            Ok(exec)
        }
        Ok(Err(core_err)) => Err(TrackedRunFailure {
            error: core_err.error.redact_with(&secret_refs),
            remote_command_started: inner.remote_command_started,
            daemon_disconnected: inner.daemon_disconnected,
        }),
        Err(error) => Err(TrackedRunFailure {
            error: error.redact_with(&secret_refs),
            remote_command_started: inner.remote_command_started,
            daemon_disconnected: inner.daemon_disconnected,
        }),
    }
}

#[derive(Clone)]
enum ProviderRef<'a> {
    Borrowed(&'a dyn Provider),
    Owned(Arc<dyn Provider>),
}

impl ProviderRef<'_> {
    fn as_provider(&self) -> &dyn Provider {
        match self {
            Self::Borrowed(p) => *p,
            Self::Owned(p) => p.as_ref(),
        }
    }

    fn cloned_arc(&self) -> Option<Arc<dyn Provider>> {
        match self {
            Self::Borrowed(_) => None,
            Self::Owned(p) => Some(Arc::clone(p)),
        }
    }
}

/// Direct (`--no-daemon`) **Run** engine accepting an already-built & secret-populated
/// [`DaemonRunRequest`] (preventing double secret resolution on daemon fallback and
/// allowing custom `GitCredentialProvider` injection in tests).
pub async fn run_prepared_with_provider(
    provider: &dyn Provider,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> Result<RunExecutionResult, OffrigError> {
    let dyn_secrets = DynamicSecretCollector::new();
    run_prepared_with_provider_with_collector(
        provider,
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

/// Same as [`run_prepared_with_provider`], sharing a caller-supplied [`DynamicSecretCollector`]
/// so outer error/telemetry handlers can redact dynamically minted `0x04` git credentials.
pub async fn run_prepared_with_provider_with_collector(
    provider: &dyn Provider,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> Result<RunExecutionResult, OffrigError> {
    run_prepared_with_provider_ref_with_collector(
        ProviderRef::Borrowed(provider),
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

/// Owned-provider variant of [`run_prepared_with_provider`] enabling RAII `--isolated`
/// Sandbox drop cleanup across cancellation and task aborts.
pub async fn run_prepared_with_owned_provider(
    provider: Arc<dyn Provider>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> Result<RunExecutionResult, OffrigError> {
    let dyn_secrets = DynamicSecretCollector::new();
    run_prepared_with_owned_provider_with_collector(
        provider,
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

/// Owned-provider variant of [`run_prepared_with_provider_with_collector`] preserving dynamic
/// git-credential redaction while enabling RAII `--isolated` drop cleanup.
pub async fn run_prepared_with_owned_provider_with_collector(
    provider: Arc<dyn Provider>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> Result<RunExecutionResult, OffrigError> {
    run_prepared_with_provider_ref_with_collector(
        ProviderRef::Owned(provider),
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

async fn run_prepared_with_provider_ref_with_collector(
    provider: ProviderRef<'_>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> Result<RunExecutionResult, OffrigError> {
    let effective_rig = req.rig.clone();
    let static_secrets = extract_secret_values(&req);
    let inner = execute_prepared_with_provider_inner(
        provider,
        args,
        req,
        io_cfg,
        git_provider,
        Arc::clone(&dyn_secrets),
    )
    .await;
    let all_secrets = merge_secret_values(&static_secrets, &dyn_secrets);
    let secret_refs: Vec<&str> = all_secrets.iter().map(String::as_str).collect();
    let res = inner.result.map_err(|e| e.redact_with(&secret_refs))?;
    finalize_run_output(args, &effective_rig, res, &secret_refs)
}

/// Same as [`run_prepared_with_provider`], returning [`TrackedRunFailure`] with
/// `remote_command_started` before printing any error report (used by `offrig shim exec`
/// to enforce the pre-`RunStarted` fallback boundary in `auto` mode).
pub async fn run_prepared_with_provider_tracked(
    provider: &dyn Provider,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> Result<RunExecutionResult, TrackedRunFailure> {
    run_prepared_with_provider_ref_tracked(
        ProviderRef::Borrowed(provider),
        args,
        req,
        io_cfg,
        git_provider,
    )
    .await
}

/// Owned-provider variant of [`run_prepared_with_provider_tracked`].
pub async fn run_prepared_with_owned_provider_tracked(
    provider: Arc<dyn Provider>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> Result<RunExecutionResult, TrackedRunFailure> {
    run_prepared_with_provider_ref_tracked(
        ProviderRef::Owned(provider),
        args,
        req,
        io_cfg,
        git_provider,
    )
    .await
}

async fn run_prepared_with_provider_ref_tracked(
    provider: ProviderRef<'_>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> Result<RunExecutionResult, TrackedRunFailure> {
    let static_secrets = extract_secret_values(&req);
    let dyn_secrets = DynamicSecretCollector::new();
    let inner = execute_prepared_with_provider_inner(
        provider,
        args,
        req,
        io_cfg,
        git_provider,
        Arc::clone(&dyn_secrets),
    )
    .await;
    let all_secrets = merge_secret_values(&static_secrets, &dyn_secrets);
    finalize_tracked_run(inner, &all_secrets)
}

async fn execute_prepared_with_provider_inner(
    provider: ProviderRef<'_>,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> InnerRunOutcome {
    let use_pty = req.pty.is_some();
    let effective_rig = req.rig.clone();
    let cmd = req.cmd.clone();
    let quiet = req.quiet;
    let suppress_progress = req.suppress_progress;
    let stdin_closed = req.stdin_closed;
    let static_secrets = extract_secret_values(&req);

    let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(32);
    let run_started_flag = Arc::new(AtomicBool::new(false));
    let _signal_pump = AbortTaskGuard(spawn_lifecycle_signal_pump(
        Arc::clone(&run_started_flag),
        use_pty,
        !quiet,
        input_tx.clone(),
    ));
    let deferred_input = DeferredLocalInput::new(LocalInputActivationConfig {
        io_cfg,
        stdin_closed,
        use_pty,
        input_tx,
    });

    let mut sink = LocalTerminalSink::new(
        args.json,
        &effective_rig,
        &cmd,
        quiet,
        suppress_progress,
        Some(deferred_input),
    )
    .with_run_started_flag(run_started_flag)
    .with_redaction(static_secrets, Some(Arc::clone(&dyn_secrets)), use_pty);
    let res = execute_run_core_inner(
        provider,
        None,
        req,
        input_rx,
        None,
        git_provider,
        Some(dyn_secrets),
        ProgressTiming::default(),
        &mut sink,
    )
    .await;

    sink.deactivate_input();
    let remote_command_started = sink.remote_command_started;
    let result = match sink.finish_streams().await {
        Ok(()) => Ok(res),
        Err(err) => Err(err),
    };
    InnerRunOutcome {
        result,
        remote_command_started,
        daemon_disconnected: false,
    }
}

// ---------------------------------------------------------------------------
// Thin-client daemon proxy entrypoints (`Run`, `shell`, `sync pull`, `forward`)
// ---------------------------------------------------------------------------

/// Proxy a **Run** or `offrig shell` over an already-connected `daemon.sock` stream.
pub async fn run_via_daemon_stream(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
) -> Result<RunExecutionResult, OffrigError> {
    let dyn_secrets = DynamicSecretCollector::new();
    run_via_daemon_stream_with_collector(stream, args, req, io_cfg, dyn_secrets).await
}

/// Same as [`run_via_daemon_stream`], sharing a caller-supplied [`DynamicSecretCollector`]
/// so outer error/telemetry handlers can redact dynamically minted `0x04` git credentials.
pub async fn run_via_daemon_stream_with_collector(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> Result<RunExecutionResult, OffrigError> {
    let non_interactive = req.quiet || req.pty.is_none();
    let git_provider: Arc<dyn GitCredentialProvider> = Arc::new(LocalGitCredentialProvider::new(
        &req.config.git.credential_hosts,
        non_interactive,
    ));
    run_via_daemon_stream_with_git_provider_and_collector(
        stream,
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

/// Same as [`run_via_daemon_stream`], accepting a custom [`GitCredentialProvider`] for
/// deterministic daemon-proxied `0x04` git credential tests.
pub async fn run_via_daemon_stream_with_git_provider(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Arc<dyn GitCredentialProvider>,
) -> Result<RunExecutionResult, OffrigError> {
    let dyn_secrets = DynamicSecretCollector::new();
    run_via_daemon_stream_with_git_provider_and_collector(
        stream,
        args,
        req,
        io_cfg,
        git_provider,
        dyn_secrets,
    )
    .await
}

async fn run_via_daemon_stream_with_git_provider_and_collector(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Arc<dyn GitCredentialProvider>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> Result<RunExecutionResult, OffrigError> {
    let effective_rig = req.rig.clone();
    let static_secrets = extract_secret_values(&req);
    let inner = execute_daemon_stream_inner(
        stream,
        args,
        req,
        io_cfg,
        git_provider,
        Arc::clone(&dyn_secrets),
    )
    .await;
    let all_secrets = merge_secret_values(&static_secrets, &dyn_secrets);
    let secret_refs: Vec<&str> = all_secrets.iter().map(String::as_str).collect();
    let final_res = inner.result.map_err(|e| e.redact_with(&secret_refs))?;
    finalize_run_output(args, &effective_rig, final_res, &secret_refs)
}

/// Same as [`run_via_daemon_stream`], returning [`TrackedRunFailure`] with
/// `remote_command_started` before emitting any error report (used by `offrig shim exec`).
pub async fn run_via_daemon_stream_tracked(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
) -> Result<RunExecutionResult, TrackedRunFailure> {
    let non_interactive = req.quiet || req.pty.is_none();
    let git_provider: Arc<dyn GitCredentialProvider> = Arc::new(LocalGitCredentialProvider::new(
        &req.config.git.credential_hosts,
        non_interactive,
    ));
    let static_secrets = extract_secret_values(&req);
    let dyn_secrets = DynamicSecretCollector::new();
    let inner = execute_daemon_stream_inner(
        stream,
        args,
        req,
        io_cfg,
        git_provider,
        Arc::clone(&dyn_secrets),
    )
    .await;
    let all_secrets = merge_secret_values(&static_secrets, &dyn_secrets);
    finalize_tracked_run(inner, &all_secrets)
}

/// Proxy a **Run** over an already-connected `daemon.sock` stream using a caller-supplied
/// [`ExecutionSink`] and [`RunInputControl`] channel (shared between CLI `LocalTerminalSink`
/// and `offrig mcp`).
pub async fn run_via_daemon_stream_with_sink(
    stream: UnixStream,
    req: DaemonRunRequest,
    mut input_rx: mpsc::Receiver<RunInputControl>,
    git_provider: Arc<dyn GitCredentialProvider>,
    sink: &mut dyn ExecutionSink,
) -> (
    Result<Result<RunExecutionResult, Box<CoreRunError>>, OffrigError>,
    bool,
) {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));

    {
        let mut w = writer.lock().await;
        if let Err(err) =
            write_ipc_control(&mut *w, &DaemonRequest::Run(Box::new(req)), &limits).await
        {
            return (Err(err), true);
        }
    }

    let writer_for_ctl = Arc::clone(&writer);
    let ctl_limits = limits.clone();
    let forward_task = AbortTaskGuard(tokio::spawn(async move {
        while let Some(ctl) = input_rx.recv().await {
            let mut w = writer_for_ctl.lock().await;
            let res = match ctl {
                RunInputControl::Stdin(bytes) => {
                    write_ipc_chunked(&mut *w, IPC_KIND_STDIN, &bytes, &ctl_limits).await
                }
                RunInputControl::StdinEof => {
                    write_ipc_control(&mut *w, &DaemonClientControl::StdinEof, &ctl_limits).await
                }
                RunInputControl::Signal {
                    signal,
                    forced_abort,
                } => {
                    write_ipc_control(
                        &mut *w,
                        &DaemonClientControl::Signal {
                            signal,
                            forced_abort,
                        },
                        &ctl_limits,
                    )
                    .await
                }
                RunInputControl::ResizePty { cols, rows } => {
                    write_ipc_control(
                        &mut *w,
                        &DaemonClientControl::ResizePty { cols, rows },
                        &ctl_limits,
                    )
                    .await
                }
                RunInputControl::ClientDisconnected => {
                    let _ = w.shutdown().await;
                    break;
                }
            };
            if res.is_err() {
                break;
            }
        }
    }));

    let mut outcome: Option<Result<RunExecutionResult, Box<CoreRunError>>> = None;
    let mut git_tasks = tokio::task::JoinSet::new();

    let loop_res: Result<(), OffrigError> = async {
        while let Some((kind, payload)) = read_ipc_envelope(&mut reader, &limits).await? {
            while git_tasks.try_join_next().is_some() {}
            match kind {
                IPC_KIND_STDOUT => {
                    sink.stdout(&payload).await?;
                }
                IPC_KIND_STDERR => {
                    sink.stderr(&payload).await?;
                }
                IPC_KIND_CONTROL => {
                    let ev: DaemonEvent = rmp_serde::from_slice(&payload).map_err(|err| {
                        OffrigError::Sync(format!("malformed DaemonEvent frame: {err}"))
                    })?;
                    match ev {
                        DaemonEvent::Progress { event } => {
                            sink.progress(event).await?;
                        }
                        DaemonEvent::Warning { message } => {
                            sink.warning(message).await?;
                        }
                        DaemonEvent::SyncComplete { sandbox, sync } => {
                            sink.sync_complete(&sandbox, &sync).await?;
                        }
                        DaemonEvent::RunStarted { run_id, sandbox } => {
                            sink.run_started(run_id, &sandbox).await?;
                        }
                        DaemonEvent::OomEvent { sandbox, oom } => {
                            sink.oom_event(&sandbox, &oom).await?;
                        }
                        DaemonEvent::GitCredentialRequest {
                            callback_id,
                            request,
                        } => {
                            let prov = Arc::clone(&git_provider);
                            let writer_clone = Arc::clone(&writer);
                            let reply_limits = limits.clone();
                            git_tasks.spawn(async move {
                                let response = prov.fill(request).await;
                                let mut w = writer_clone.lock().await;
                                let _ = write_ipc_control(
                                    &mut *w,
                                    &DaemonClientControl::GitCredentialReply {
                                        callback_id,
                                        response,
                                    },
                                    &reply_limits,
                                )
                                .await;
                            });
                        }
                        DaemonEvent::WritebackComplete { sandbox, writeback } => {
                            sink.writeback_complete(&sandbox, &writeback).await?;
                        }
                        DaemonEvent::RunFinished { exit_code, report } => {
                            outcome = Some(Ok(RunExecutionResult {
                                exit_code,
                                report: *report,
                            }));
                            break;
                        }
                        DaemonEvent::Error {
                            kind,
                            exit_code,
                            code,
                            message,
                            sandbox,
                            sync,
                            writeback,
                            remote_exit_code,
                        } => {
                            let err = reconstruct_ipc_error(
                                kind,
                                &code,
                                exit_code,
                                message,
                                writeback
                                    .as_ref()
                                    .map(|w| w.conflicts.clone())
                                    .unwrap_or_default(),
                                remote_exit_code,
                            );
                            outcome = Some(Err(Box::new(CoreRunError {
                                error: err,
                                sandbox,
                                sync,
                                writeback,
                                duration_ms: 0,
                                stdout: String::new(),
                                stderr: String::new(),
                                remote_exit_code,
                            })));
                            break;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    .await;

    drop(forward_task);
    git_tasks.abort_all();

    if let Err(err) = loop_res {
        return (Err(err), false);
    }

    match outcome {
        Some(final_res) => (Ok(final_res), false),
        None => (
            Ok(Err(Box::new(CoreRunError {
                error: OffrigError::Sync(
                    "Local daemon disconnected before RunFinished was received".to_string(),
                ),
                sandbox: None,
                sync: None,
                writeback: None,
                duration_ms: 0,
                stdout: String::new(),
                stderr: String::new(),
                remote_exit_code: None,
            }))),
            true,
        ),
    }
}

async fn execute_daemon_stream_inner(
    stream: UnixStream,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Arc<dyn GitCredentialProvider>,
    dyn_secrets: Arc<DynamicSecretCollector>,
) -> InnerRunOutcome {
    let use_pty = req.pty.is_some();
    let effective_rig = req.rig.clone();
    let cmd = req.cmd.clone();
    let quiet = req.quiet;
    let suppress_progress = req.suppress_progress;
    let stdin_closed = req.stdin_closed;
    let static_secrets = extract_secret_values(&req);

    let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(32);
    let run_started_flag = Arc::new(AtomicBool::new(false));
    let _signal_pump = AbortTaskGuard(spawn_lifecycle_signal_pump(
        Arc::clone(&run_started_flag),
        use_pty,
        !quiet,
        input_tx.clone(),
    ));
    let deferred_input = DeferredLocalInput::new(LocalInputActivationConfig {
        io_cfg,
        stdin_closed,
        use_pty,
        input_tx,
    });

    let recording_git_provider: Arc<dyn GitCredentialProvider> =
        RecordingGitCredentialProvider::new(git_provider, Arc::clone(&dyn_secrets));

    let mut sink = LocalTerminalSink::new(
        args.json,
        &effective_rig,
        &cmd,
        quiet,
        suppress_progress,
        Some(deferred_input),
    )
    .with_run_started_flag(run_started_flag)
    .with_redaction(static_secrets, Some(dyn_secrets), use_pty);
    let (res, daemon_disconnected) =
        run_via_daemon_stream_with_sink(stream, req, input_rx, recording_git_provider, &mut sink)
            .await;

    sink.deactivate_input();
    let remote_command_started = sink.remote_command_started;
    let finish_res = sink.finish_streams().await;

    if let Err(err) = res {
        return InnerRunOutcome {
            result: Err(err),
            remote_command_started,
            daemon_disconnected,
        };
    }
    if let Err(err) = finish_res {
        return InnerRunOutcome {
            result: Err(err),
            remote_command_started,
            daemon_disconnected,
        };
    }

    InnerRunOutcome {
        result: res,
        remote_command_started,
        daemon_disconnected,
    }
}

/// Proxy `offrig sync pull` over an already-connected `daemon.sock` stream, routing progress
/// and warnings through a caller-supplied [`ExecutionSink`].
pub async fn sync_pull_via_daemon_stream_with_sink(
    mut stream: UnixStream,
    req: DaemonSyncPullRequest,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let early_err = |error: OffrigError| {
        Box::new(CoreSyncPullError {
            error,
            sandbox: None,
            writeback: None,
        })
    };
    write_ipc_control(
        &mut stream,
        &DaemonRequest::SyncPull(Box::new(req)),
        &limits,
    )
    .await
    .map_err(early_err)?;

    while let Some((kind, payload)) = read_ipc_envelope(&mut stream, &limits)
        .await
        .map_err(early_err)?
    {
        if kind != IPC_KIND_CONTROL {
            continue;
        }
        let ev: DaemonEvent = rmp_serde::from_slice(&payload).map_err(|err| {
            early_err(OffrigError::Sync(format!(
                "malformed DaemonEvent frame: {err}"
            )))
        })?;
        match ev {
            DaemonEvent::Progress { event } => {
                sink.progress(event).await.map_err(early_err)?;
            }
            DaemonEvent::Warning { message } => {
                sink.warning(message).await.map_err(early_err)?;
            }
            DaemonEvent::SyncPullFinished { sandbox, writeback } => {
                return Ok((sandbox, writeback));
            }
            DaemonEvent::Error {
                kind,
                exit_code,
                code,
                message,
                sandbox,
                writeback,
                remote_exit_code,
                ..
            } => {
                let err = reconstruct_ipc_error(
                    kind,
                    &code,
                    exit_code,
                    message,
                    writeback
                        .as_ref()
                        .map(|w| w.conflicts.clone())
                        .unwrap_or_default(),
                    remote_exit_code,
                );
                return Err(Box::new(CoreSyncPullError {
                    error: err,
                    sandbox,
                    writeback,
                }));
            }
            _ => {}
        }
    }

    Err(early_err(OffrigError::Sync(
        "Local daemon disconnected before SyncPullFinished was received".to_string(),
    )))
}

/// Proxy `offrig sync pull` over an already-connected `daemon.sock` stream.
pub async fn sync_pull_via_daemon_stream(
    stream: UnixStream,
    req: DaemonSyncPullRequest,
) -> Result<(String, WritebackStats), OffrigError> {
    let quiet = req.quiet;
    let rig = req.rig.clone();
    let mut sink = LocalTerminalSink::new(None, &rig, &[], quiet, quiet, None);
    sync_pull_via_daemon_stream_with_sink(stream, req, &mut sink)
        .await
        .map_err(|e| e.error)
}

fn reconstruct_ipc_error(
    kind: DaemonErrorKind,
    code: &str,
    exit_code: u8,
    message: String,
    conflicts: Vec<String>,
    remote_exit_code: Option<i32>,
) -> OffrigError {
    if code == "interrupted" {
        let signal = if exit_code == 143 || message.contains("SIGTERM") {
            "SIGTERM"
        } else {
            "SIGINT"
        };
        return OffrigError::Interrupted { signal, exit_code };
    }
    match kind {
        DaemonErrorKind::WritebackConflict => OffrigError::WritebackConflict {
            paths: conflicts,
            remote_exit_code,
        },
        DaemonErrorKind::CommandNotFound => OffrigError::Protocol(ProtocolError::Remote {
            code: offrig_protocol::ErrorCode::CommandNotFound,
            message,
        }),
        DaemonErrorKind::CommandNotExecutable => OffrigError::Protocol(ProtocolError::Remote {
            code: offrig_protocol::ErrorCode::CommandNotExecutable,
            message,
        }),
        DaemonErrorKind::Cli => OffrigError::Cli(message),
        DaemonErrorKind::Config => OffrigError::Config(message),
        DaemonErrorKind::SandboxNotFound => {
            OffrigError::Provider(ProviderError::SandboxNotFound(message))
        }
        DaemonErrorKind::ProviderUnavailable => {
            OffrigError::Provider(ProviderError::Transport(message))
        }
        DaemonErrorKind::Other => OffrigError::Sync(message),
    }
}

fn finalize_run_output(
    args: &RunArgs,
    effective_rig: &str,
    res: Result<RunExecutionResult, Box<CoreRunError>>,
    secret_values: &[&str],
) -> Result<RunExecutionResult, OffrigError> {
    match res {
        Ok(mut exec) => {
            exec.report.redact_with(secret_values);
            if let Some(ref report_path) = args.report_file {
                write_report_file_atomic(report_path, &exec.report)?;
            }
            match args.json {
                Some(JsonMode::Summary) => {
                    let line = serde_json::to_string_pretty(&exec.report)
                        .map_err(|err| OffrigError::ReportFile(err.to_string()))?;
                    let mut stdout = io::stdout().lock();
                    writeln!(stdout, "{line}")?;
                    stdout.flush()?;
                }
                Some(JsonMode::Stream) => {
                    emit_ndjson(&StreamEvent::RunComplete {
                        report: Box::new(exec.report.without_streams()),
                    })?;
                }
                None => {}
            }
            Ok(exec)
        }
        Err(core_err) => emit_failure_and_return(
            effective_rig,
            args,
            core_err.sandbox,
            core_err.sync,
            core_err.writeback,
            core_err.duration_ms,
            redact_secrets_with_base64(&core_err.stdout, secret_values),
            redact_secrets_with_base64(&core_err.stderr, secret_values),
            core_err.error.redact_with(secret_values),
        ),
    }
}

// ---------------------------------------------------------------------------
// Shared Core Execution Engine (used identically by DaemonServer & --no-daemon)
// ---------------------------------------------------------------------------

/// Shared **Run** core executed by both the **Local daemon** (with `pool: Some(...)`)
/// and `--no-daemon` (with `pool: None`).
pub async fn execute_run_core(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    input_rx: mpsc::Receiver<RunInputControl>,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    execute_run_core_with_git_callbacks(provider, pool, req, input_rx, None, None, sink).await
}

/// Extended **Run** core accepting an optional daemon-to-CLI git credential callback channel
/// (`DaemonServer`) or a direct [`GitCredentialProvider`] override (`--no-daemon`/tests).
pub async fn execute_run_core_with_git_callbacks(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    execute_run_core_with_timing(
        provider,
        pool,
        req,
        input_rx,
        git_cred_tx,
        git_provider_override,
        ProgressTiming::default(),
        sink,
    )
    .await
}

/// Extended **Run** core with injectable [`ProgressTiming`] for deterministic progress tests.
#[allow(clippy::too_many_arguments)]
pub async fn execute_run_core_with_timing(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    execute_run_core_with_dynamic_secrets(
        provider,
        pool,
        req,
        input_rx,
        git_cred_tx,
        git_provider_override,
        None,
        timing,
        sink,
    )
    .await
}

async fn wait_for_pre_run_cancel(
    input_rx: &mut mpsc::Receiver<RunInputControl>,
    pending: &mut Vec<RunInputControl>,
) -> OffrigError {
    loop {
        match input_rx.recv().await {
            Some(RunInputControl::ClientDisconnected) => {
                return OffrigError::Sync("client disconnected before RunStarted".to_string());
            }
            Some(RunInputControl::Signal {
                signal,
                forced_abort,
            }) if forced_abort || matches!(signal, RunSignalKind::Int | RunSignalKind::Term) => {
                return match signal {
                    RunSignalKind::Term => OffrigError::Interrupted {
                        signal: "SIGTERM",
                        exit_code: 143,
                    },
                    _ => OffrigError::Interrupted {
                        signal: "SIGINT",
                        exit_code: 130,
                    },
                };
            }
            Some(other) => {
                pending.push(other);
            }
            None => {
                // Sender dropped (e.g. unit tests passing dummy channels): never spuriously cancel.
                return std::future::pending::<OffrigError>().await;
            }
        }
    }
}

/// Extended **Run** core accepting an optional [`DynamicSecretCollector`] so every
/// dynamically minted `0x04` git password is redacted from reports, deps tails, and errors.
#[allow(clippy::too_many_arguments)]
pub async fn execute_run_core_with_dynamic_secrets(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    dynamic_secrets: Option<Arc<DynamicSecretCollector>>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    execute_run_core_inner(
        ProviderRef::Borrowed(provider),
        pool,
        req,
        input_rx,
        git_cred_tx,
        git_provider_override,
        dynamic_secrets,
        timing,
        sink,
    )
    .await
}

/// Owned-provider variant of [`execute_run_core_with_dynamic_secrets`] enabling RAII
/// `--isolated` Sandbox drop cleanup and per-slot `Provider` binding in [`DaemonPool`].
#[allow(clippy::too_many_arguments)]
pub async fn execute_run_core_with_owned_provider(
    provider: Arc<dyn Provider>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    dynamic_secrets: Option<Arc<DynamicSecretCollector>>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    execute_run_core_inner(
        ProviderRef::Owned(provider),
        pool,
        req,
        input_rx,
        git_cred_tx,
        git_provider_override,
        dynamic_secrets,
        timing,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_run_core_inner(
    provider_ref: ProviderRef<'_>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonRunRequest,
    mut input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    dynamic_secrets: Option<Arc<DynamicSecretCollector>>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    let provider = provider_ref.as_provider();
    let started = Instant::now();
    let dyn_secrets = dynamic_secrets.unwrap_or_default();
    let static_secret_values = extract_secret_values(&req);
    let redact_err = |err: OffrigError| -> OffrigError {
        let all = merge_secret_values(&static_secret_values, &dyn_secrets);
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        err.redact_with(&refs)
    };
    let early_err = |err: OffrigError| {
        Box::new(CoreRunError {
            error: redact_err(err),
            sandbox: None,
            sync: None,
            writeback: None,
            duration_ms: elapsed_ms(started),
            stdout: String::new(),
            stderr: String::new(),
            remote_exit_code: None,
        })
    };

    let rig_cfg = req
        .config
        .validate_run_activation_with_cli(
            &req.rig,
            req.cli_rig_override.then_some(req.rig.as_str()),
        )
        .map_err(early_err)?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(&req.provider_env);
    GlobRuleSet::new(&req.pull_globs)
        .map_err(|msg| early_err(OffrigError::Cli(format!("invalid --pull glob: {msg}"))))?;

    let mut pending_inputs: Vec<RunInputControl> = Vec::new();
    let (deps_plan, acquired) = {
        let setup_phase1 = async {
            let caps = provider.probe().await.map_err(OffrigError::from)?;
            let base_spec =
                plan_base_snapshot(&req.layout.root, &req.config, caps.arch, false, false)?;
            let store = SnapshotStore::with_timing(provider, timing);
            let base_ref = store
                .ensure_base_with_progress(&base_spec, &mut ExecutionProgressSink(sink))
                .await?;
            let deps_plan = resolve_deps_plan(
                &req.layout.root,
                &req.config.deps,
                caps.arch,
                &base_ref.env_hash,
            )?;

            for warn in deps_plan.warnings() {
                sink.warning(warn.to_string()).await?;
            }

            let non_interactive = req.quiet || req.pty.is_none();
            let builder_git_provider: Option<Arc<dyn GitCredentialProvider>> =
                if req.config.git.credential_hosts.is_empty() {
                    None
                } else {
                    let base: Arc<dyn GitCredentialProvider> = if let Some(ref tx) = git_cred_tx {
                        ChannelGitCredentialProvider::new(tx.clone())
                    } else if let Some(ref prov) = git_provider_override {
                        Arc::clone(prov)
                    } else {
                        Arc::new(LocalGitCredentialProvider::new(
                            &req.config.git.credential_hosts,
                            non_interactive,
                        ))
                    };
                    Some(RecordingGitCredentialProvider::new(
                        base,
                        Arc::clone(&dyn_secrets),
                    ))
                };

            let acquired = acquire_sandbox_for_run(
                &provider_ref,
                pool.as_ref(),
                &store,
                &rig_cfg,
                &caps,
                &endpoint_fp,
                pool.as_ref()
                    .and_then(|p| p.credential_tag(&req.provider_env)),
                &req.layout,
                &req.config,
                &req.deps_env,
                &req.deps_secrets,
                builder_git_provider,
                &base_ref,
                &deps_plan,
                req.isolated,
                req.recreate,
                req.quiet,
                timing,
                sink,
            )
            .await?;
            Ok::<_, OffrigError>((deps_plan, acquired))
        };
        tokio::select! {
            biased;
            cancel_err = wait_for_pre_run_cancel(&mut input_rx, &mut pending_inputs) => {
                return Err(early_err(cancel_err));
            }
            res = setup_phase1 => res.map_err(early_err)?,
        }
    };

    // Ephemeral `--isolated` Sandboxes notify `sandbox_acquired` before `start_sandbox`
    // inside `acquire_sandbox_for_run`; persistent Sandboxes notify here once acquired.
    if !acquired.is_ephemeral() {
        let _ = sink.sandbox_acquired(acquired.sandbox(), false).await;
    }
    let use_local_lease_refresh = pool.is_none() || acquired.is_ephemeral();
    let res = {
        let run_fut = execute_on_acquired_sandbox_core(
            &provider_ref,
            pool,
            &rig_cfg,
            &req,
            &endpoint_fp,
            &deps_plan,
            &acquired,
            started,
            git_cred_tx,
            git_provider_override,
            &static_secret_values,
            Arc::clone(&dyn_secrets),
            &mut input_rx,
            pending_inputs,
            timing,
            sink,
        );
        if use_local_lease_refresh {
            crate::provider::run_with_lease_refresh(
                provider,
                acquired.sandbox_id(),
                req.quiet,
                run_fut,
            )
            .await
        } else {
            run_fut.await
        }
    };

    acquired.cleanup_ephemeral(provider).await;

    res.map_err(|mut core_err| {
        core_err.error = redact_err(core_err.error);
        core_err
    })
}

/// Shared `offrig sync pull` core executed by both the **Local daemon** and `--no-daemon`.
pub async fn execute_sync_pull_core(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonSyncPullRequest,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    execute_sync_pull_core_inner(
        ProviderRef::Borrowed(provider),
        pool,
        req,
        ProgressTiming::default(),
        sink,
    )
    .await
}

/// Owned-provider variant of [`execute_sync_pull_core`] binding the owning `Provider` onto
/// any acquired [`PooledSlot`].
pub async fn execute_sync_pull_core_with_owned_provider(
    provider: Arc<dyn Provider>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonSyncPullRequest,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    execute_sync_pull_core_inner(
        ProviderRef::Owned(provider),
        pool,
        req,
        ProgressTiming::default(),
        sink,
    )
    .await
}

/// Same as [`execute_sync_pull_core`] with injectable [`ProgressTiming`].
pub async fn execute_sync_pull_core_with_timing(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonSyncPullRequest,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    execute_sync_pull_core_inner(ProviderRef::Borrowed(provider), pool, req, timing, sink).await
}

async fn execute_sync_pull_core_inner(
    provider_ref: ProviderRef<'_>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonSyncPullRequest,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
    let provider = provider_ref.as_provider();
    let early_err = |err: OffrigError| {
        Box::new(CoreSyncPullError {
            error: err,
            sandbox: None,
            writeback: None,
        })
    };

    let rig_cfg = req.config.resolve_active_rig(&req.rig).map_err(early_err)?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(&req.provider_env);
    GlobRuleSet::new(&req.pull_globs)
        .map_err(|msg| early_err(OffrigError::Cli(format!("invalid --pull glob: {msg}"))))?;

    if let Some(ref p) = pool
        && provider.uses_client_idle_stop()
    {
        p.wait_idle_stops_for_worktree_with_credential(
            &req.rig,
            &endpoint_fp,
            p.credential_tag(&req.provider_env),
            &req.layout.worktree_hash,
        )
        .await;
    }

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(req.layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await
        .map_err(OffrigError::from)
        .map_err(early_err)?;

    let Some(sandbox) = existing.into_iter().next() else {
        return Err(early_err(OffrigError::Provider(
            ProviderError::SandboxNotFound(format!(
                "no persistent Sandbox exists for Worktree `{}` (run a command first to create one)",
                req.layout.root.display()
            )),
        )));
    };

    if sandbox.state != SandboxState::Running {
        let phase = if sandbox.state == SandboxState::Archived {
            ProgressPhase::UnarchiveSandbox
        } else {
            ProgressPhase::StartSandbox
        };
        run_phase_with_heartbeat(
            &mut ExecutionProgressSink(sink),
            phase,
            Some(sandbox.name.clone()),
            Duration::ZERO,
            timing.heartbeat,
            async {
                provider
                    .start_sandbox(&sandbox.id)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await
        .map_err(early_err)?;
    }

    let sandbox_name = sandbox.name.clone();
    let sync_engine = build_sync_engine(
        &req.config.sync.remote_only,
        &req.config.sync.include,
        pool.as_ref(),
        &req.layout,
    )
    .await
    .map_err(early_err)?;

    let wb_opts = WritebackOptions {
        ro: false,
        pull_globs: req.pull_globs.clone(),
        conflict_policy: req.conflict_policy,
        remote_only: req.config.sync.remote_only.clone(),
        sync_include: req.config.sync.include.clone(),
        remote_exit_code: None,
    };

    let outcome = if let Some(ref p) = pool {
        let (slot, _run_guard) = p
            .get_or_create_slot_for_run_with_credential(
                &req.rig,
                &endpoint_fp,
                p.credential_tag(&req.provider_env),
                &sandbox.id.0,
                &req.layout.worktree_hash,
            )
            .await;
        if let Some(arc) = provider_ref.cloned_arc() {
            slot.set_provider(arc);
        }
        if provider.uses_client_idle_stop() {
            let eff_idle = req.config.effective_idle_minutes(&rig_cfg);
            slot.configure_client_idle_stop(p.client_idle_duration(eff_idle))
                .await;
        } else {
            slot.configure_client_idle_stop(None).await;
        }
        let _sync_gate = slot.lock_sync_gate().await;

        let (mut session, was_reused) = if let Some(warm) = slot.try_get_warm_session().await {
            (warm, true)
        } else {
            run_phase_with_heartbeat(
                &mut ExecutionProgressSink(sink),
                ProgressPhase::BootstrapWorker,
                None,
                timing.grace,
                timing.heartbeat,
                slot.get_or_connect(provider, &sandbox.id),
            )
            .await
            .map_err(|error| {
                Box::new(CoreSyncPullError {
                    error,
                    sandbox: Some(sandbox_name.clone()),
                    writeback: None,
                })
            })?
        };

        let first = sync_engine
            .apply_writeback(&session, &req.layout.root, &wb_opts, None)
            .await;

        let outcome = match first {
            Err(err) if was_reused && is_reconnectable_transport_error(&err) => {
                session = run_phase_with_heartbeat(
                    &mut ExecutionProgressSink(sink),
                    ProgressPhase::BootstrapWorker,
                    None,
                    timing.grace,
                    timing.heartbeat,
                    slot.reconnect_after_transport_error(provider, &sandbox.id, &session),
                )
                .await
                .map_err(|error| {
                    Box::new(CoreSyncPullError {
                        error,
                        sandbox: Some(sandbox_name.clone()),
                        writeback: None,
                    })
                })?;
                sync_engine
                    .apply_writeback(&session, &req.layout.root, &wb_opts, None)
                    .await
            }
            other => other,
        }
        .map_err(|error| {
            Box::new(CoreSyncPullError {
                error,
                sandbox: Some(sandbox_name.clone()),
                writeback: None,
            })
        })?;

        if let WritebackOutcome::Completed {
            new_remote_digest: Some(d),
            ..
        } = &outcome
        {
            slot.set_remote_manifest_digest(Some(*d)).await;
        }
        outcome
    } else {
        let session = run_phase_with_heartbeat(
            &mut ExecutionProgressSink(sink),
            ProgressPhase::BootstrapWorker,
            None,
            timing.grace,
            timing.heartbeat,
            connect_worker_session(provider, &sandbox.id),
        )
        .await
        .map_err(|error| {
            Box::new(CoreSyncPullError {
                error,
                sandbox: Some(sandbox_name.clone()),
                writeback: None,
            })
        })?;
        let res = sync_engine
            .apply_writeback(&session, &req.layout.root, &wb_opts, None)
            .await;
        let _ = session.shutdown().await;
        res.map_err(|error| {
            Box::new(CoreSyncPullError {
                error,
                sandbox: Some(sandbox_name.clone()),
                writeback: None,
            })
        })?
    };

    match outcome {
        WritebackOutcome::Completed { stats, .. } => {
            let _ = sink.writeback_complete(&sandbox_name, &stats).await;
            Ok((sandbox_name, stats))
        }
        WritebackOutcome::Conflict { stats, error } => Err(Box::new(CoreSyncPullError {
            error,
            sandbox: Some(sandbox_name),
            writeback: Some(stats),
        })),
    }
}

struct EphemeralSandboxGuard {
    sandbox_id: Option<SandboxId>,
    cleanup_provider: Option<Arc<dyn Provider>>,
}

impl std::fmt::Debug for EphemeralSandboxGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralSandboxGuard")
            .field("sandbox_id", &self.sandbox_id)
            .field(
                "armed",
                &(self.sandbox_id.is_some() && self.cleanup_provider.is_some()),
            )
            .finish()
    }
}

impl EphemeralSandboxGuard {
    fn new(sandbox_id: SandboxId, cleanup_provider: Option<Arc<dyn Provider>>) -> Self {
        Self {
            sandbox_id: Some(sandbox_id),
            cleanup_provider,
        }
    }

    fn disarm(&mut self) {
        self.sandbox_id = None;
        self.cleanup_provider = None;
    }
}

impl Drop for EphemeralSandboxGuard {
    fn drop(&mut self) {
        if let (Some(id), Some(provider)) = (self.sandbox_id.take(), self.cleanup_provider.take())
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ =
                    tokio::time::timeout(ISOLATED_CLEANUP_TIMEOUT, provider.delete_sandbox(&id))
                        .await;
            });
        }
    }
}

/// Discriminated acquisition result for a **Run**'s **Sandbox**, making invalid flag
/// combinations (such as a reused persistent Sandbox carrying an ephemeral cleanup ID or
/// requiring initial incremental deps) unrepresentable and giving ephemeral `--isolated`
/// Sandboxes one unambiguous cleanup owner.
#[derive(Debug)]
enum AcquiredSandbox {
    ReusedPersistent {
        sandbox: SandboxInfo,
    },
    NewPersistent {
        sandbox: SandboxInfo,
        needs_incremental_deps: bool,
    },
    IsolatedEphemeral {
        sandbox: SandboxInfo,
        needs_incremental_deps: bool,
        cleanup_guard: EphemeralSandboxGuard,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncrementalDepsDecision {
    Run,
    Skip,
    WarnLockfileDrift,
}

impl AcquiredSandbox {
    fn isolated(
        sandbox: SandboxInfo,
        needs_incremental_deps: bool,
        cleanup_provider: Option<Arc<dyn Provider>>,
    ) -> Self {
        let cleanup_guard = EphemeralSandboxGuard::new(sandbox.id.clone(), cleanup_provider);
        Self::IsolatedEphemeral {
            sandbox,
            needs_incremental_deps,
            cleanup_guard,
        }
    }

    fn sandbox(&self) -> &SandboxInfo {
        match self {
            Self::ReusedPersistent { sandbox }
            | Self::NewPersistent { sandbox, .. }
            | Self::IsolatedEphemeral { sandbox, .. } => sandbox,
        }
    }

    fn sandbox_id(&self) -> &SandboxId {
        &self.sandbox().id
    }

    fn is_ephemeral(&self) -> bool {
        matches!(self, Self::IsolatedEphemeral { .. })
    }

    fn incremental_deps_decision(
        &self,
        session_applied_lock_hash: Option<&str>,
        target_lock_hash: &str,
        auto_update: bool,
    ) -> IncrementalDepsDecision {
        match self {
            Self::NewPersistent {
                needs_incremental_deps,
                ..
            }
            | Self::IsolatedEphemeral {
                needs_incremental_deps,
                ..
            } => {
                if *needs_incremental_deps {
                    IncrementalDepsDecision::Run
                } else {
                    IncrementalDepsDecision::Skip
                }
            }
            Self::ReusedPersistent { sandbox } => {
                let effective_applied =
                    session_applied_lock_hash.or_else(|| sandbox.effective_lock_hash());
                if effective_applied.is_some_and(|h| hash_prefix_matches(h, target_lock_hash)) {
                    IncrementalDepsDecision::Skip
                } else if auto_update {
                    IncrementalDepsDecision::Run
                } else {
                    IncrementalDepsDecision::WarnLockfileDrift
                }
            }
        }
    }

    /// Consume the acquired Sandbox handle and delete any owned ephemeral `--isolated`
    /// Sandbox through the single cleanup path (disarming the RAII drop guard first to
    /// prevent double-deletion).
    async fn cleanup_ephemeral(mut self, provider: &dyn Provider) {
        match &mut self {
            Self::ReusedPersistent { .. } | Self::NewPersistent { .. } => {}
            Self::IsolatedEphemeral {
                sandbox,
                cleanup_guard,
                ..
            } => {
                cleanup_guard.disarm();
                let _ = tokio::time::timeout(
                    ISOLATED_CLEANUP_TIMEOUT,
                    provider.delete_sandbox(&sandbox.id),
                )
                .await;
            }
        }
    }
}

/// Compute the [`offrig_protocol::RuntimePolicy`] pushed to `offrigd supervisor`.
///
/// For daemon-proxied runs on Providers with client-orchestrated idle stop (`ADR-0018`,
/// `ModalProvider`), adds a 1-minute head start (`idle_minutes + 1`) so the awake
/// **Local daemon** can run `SecretScan` + snapshot before the in-Sandbox supervisor's
/// unattended safety-net shutdown fires. Under `--no-daemon` or `idle_minutes == 0`,
/// pushes exact `idle_minutes`.
fn effective_supervisor_runtime_policy(
    cfg: &ResolvedConfig,
    rig_cfg: &RigConfig,
    provider: &dyn Provider,
    is_daemon_proxied: bool,
) -> offrig_protocol::RuntimePolicy {
    let mut policy = cfg.effective_runtime_policy(rig_cfg);
    if is_daemon_proxied && provider.uses_client_idle_stop() && policy.idle_minutes > 0 {
        policy.idle_minutes = policy.idle_minutes.saturating_add(1);
    }
    policy
}

async fn drive_with_phase_heartbeat<T, F>(
    sink: &mut dyn ExecutionSink,
    phase: ProgressPhase,
    phase_start: tokio::time::Instant,
    heartbeat: Duration,
    next_hb_mult: &mut u64,
    fut: F,
) -> Result<T, OffrigError>
where
    F: std::future::Future<Output = Result<T, OffrigError>>,
{
    tokio::pin!(fut);
    let hb_ns = heartbeat.as_nanos().max(1);
    loop {
        let offset = Duration::from_nanos(
            u64::try_from(hb_ns.saturating_mul(u128::from(*next_hb_mult))).unwrap_or(u64::MAX),
        );
        let sleep = async {
            if let Some(deadline) = phase_start.checked_add(offset) {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            res = &mut fut => return res,
            _ = &mut sleep => {
                let elapsed = phase_start.elapsed();
                sink.progress(ProgressEvent::PhaseHeartbeat {
                    phase,
                    detail: None,
                    elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                })
                .await?;
                let after = phase_start.elapsed();
                *next_hb_mult = u64::try_from((after.as_nanos() / hb_ns).saturating_add(1))
                    .unwrap_or(u64::MAX);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn acquire_sandbox_for_run(
    provider_ref: &ProviderRef<'_>,
    pool: Option<&Arc<DaemonPool>>,
    store: &SnapshotStore<'_>,
    rig_cfg: &RigConfig,
    caps: &RigCapabilities,
    endpoint_fp: &str,
    credential_tag: Option<[u8; 32]>,
    layout: &WorktreeLayout,
    cfg: &ResolvedConfig,
    deps_env: &[(String, String)],
    deps_secrets: &[(String, SecretValue)],
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    base_ref: &SnapshotRef,
    deps_plan: &DepsPlan,
    isolated: bool,
    recreate: bool,
    quiet: bool,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<AcquiredSandbox, OffrigError> {
    let provider = provider_ref.as_provider();
    let rig = rig_cfg.name.as_str();
    let runtime_policy = Some(effective_supervisor_runtime_policy(
        cfg,
        rig_cfg,
        provider,
        pool.is_some() && !isolated,
    ));
    if isolated {
        if !quiet
            && !provider.supports_shared_snapshots()
            && matches!(deps_plan, DepsPlan::Active { .. })
        {
            sink.warning(
                "Provider does not share Deps Snapshots across Sandboxes; `--isolated` will install dependencies inside the ephemeral Sandbox"
                    .to_string(),
            )
            .await?;
        }
        let parent = store
            .resolve_parent_for_new_sandbox_with_progress(
                layout,
                cfg,
                base_ref,
                deps_plan,
                Some(deps_env),
                Some(deps_secrets),
                git_provider,
                quiet,
                &mut ExecutionProgressSink(sink),
            )
            .await?;
        let create_req = CreateSandboxReq {
            kind: SandboxKind::Isolated,
            snapshot: parent.snapshot,
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: parent.initial_lock_hash,
            resources: cfg.resources.to_resource_spec(),
            docker_mode: cfg.run.docker,
            allow_host_docker: rig_cfg.allow_host_docker,
            quiet_warnings: quiet,
            runtime_policy,
        };
        let phase_start = tokio::time::Instant::now();
        let heartbeat = timing.heartbeat.max(Duration::from_millis(1));
        sink.progress(ProgressEvent::PhaseStarted {
            phase: ProgressPhase::CreateSandbox,
            detail: None,
        })
        .await?;
        let mut next_hb_mult: u64 = 1;
        let created = drive_with_phase_heartbeat(
            sink,
            ProgressPhase::CreateSandbox,
            phase_start,
            heartbeat,
            &mut next_hb_mult,
            async {
                provider
                    .create_sandbox(&create_req)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await?;
        let acquired = AcquiredSandbox::isolated(
            created,
            parent.needs_incremental_deps,
            provider_ref.cloned_arc(),
        );
        // Record the ephemeral Sandbox BEFORE `start_sandbox` so cancelling or timing out
        // while the Sandbox is starting can still clean it up cleanly, while preserving
        // the single `CreateSandbox` progress phase.
        let _ = sink.sandbox_acquired(acquired.sandbox(), true).await;
        let start_and_complete: Result<(), OffrigError> = async {
            drive_with_phase_heartbeat(
                sink,
                ProgressPhase::CreateSandbox,
                phase_start,
                heartbeat,
                &mut next_hb_mult,
                async {
                    provider
                        .start_sandbox(acquired.sandbox_id())
                        .await
                        .map_err(OffrigError::from)
                },
            )
            .await?;
            sink.progress(ProgressEvent::PhaseCompleted {
                phase: ProgressPhase::CreateSandbox,
                detail: None,
                elapsed_ms: u64::try_from(phase_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            })
            .await
        }
        .await;
        if let Err(err) = start_and_complete {
            acquired.cleanup_ephemeral(provider).await;
            return Err(err);
        }
        return Ok(acquired);
    }

    if let Some(p) = pool
        && provider.uses_client_idle_stop()
    {
        p.wait_idle_stops_for_worktree_with_credential(
            rig,
            endpoint_fp,
            credential_tag,
            &layout.worktree_hash,
        )
        .await;
    }

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?;

    if recreate {
        // Guard `--recreate` against active Runs on the specific persistent Sandbox(es)
        // being replaced (never blocking on concurrent `--isolated` Sandboxes).
        if let Some(p) = pool {
            for old in &existing {
                let active = p
                    .active_runs_for_sandbox_with_credential(
                        rig,
                        endpoint_fp,
                        credential_tag,
                        &old.id.0,
                    )
                    .await;
                if active > 0 {
                    return Err(OffrigError::Cli(format!(
                        "cannot `--recreate` Sandbox `{}` while {active} active Run(s) are in flight on it",
                        old.name
                    )));
                }
            }
        }
        let parent = store
            .resolve_parent_for_new_sandbox_with_progress(
                layout,
                cfg,
                base_ref,
                deps_plan,
                Some(deps_env),
                Some(deps_secrets),
                git_provider,
                quiet,
                &mut ExecutionProgressSink(sink),
            )
            .await?;
        for old in existing {
            if !quiet && let Some(warn) = provider.delete_sandbox_warning(&old) {
                sink.warning(warn).await?;
            }
            if let Some(p) = pool {
                p.invalidate_sandbox_with_credential(rig, endpoint_fp, credential_tag, &old.id.0)
                    .await;
            }
            provider.delete_sandbox(&old.id).await?;
        }
        let create_req = CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: parent.snapshot,
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: parent.initial_lock_hash,
            resources: cfg.resources.to_resource_spec(),
            docker_mode: cfg.run.docker,
            allow_host_docker: rig_cfg.allow_host_docker,
            quiet_warnings: quiet,
            runtime_policy,
        };
        let created = run_phase_with_heartbeat(
            &mut ExecutionProgressSink(sink),
            ProgressPhase::CreateSandbox,
            None,
            Duration::ZERO,
            timing.heartbeat,
            async {
                let created = provider.create_sandbox(&create_req).await?;
                provider.start_sandbox(&created.id).await?;
                Ok(created)
            },
        )
        .await?;
        return Ok(AcquiredSandbox::NewPersistent {
            sandbox: created,
            needs_incremental_deps: parent.needs_incremental_deps,
        });
    }

    if let Some(sb) = existing.into_iter().next() {
        // Fail fast on persistent Sandbox `docker`-mode drift (ADR-0012).
        if sb.docker_mode != cfg.run.docker {
            return Err(OffrigError::Config(format!(
                "Sandbox `{}` was created with `run.docker = \"{}\"` but configuration now \
                 requests `run.docker = \"{}\"`; run `offrig sandbox reset` or pass `--recreate` \
                 to rebuild it (run `offrig sync pull` first to recover any uncommitted remote edits)",
                sb.name,
                sb.docker_mode.as_str(),
                cfg.run.docker.as_str()
            )));
        }
        if !sb.env_hash.is_empty() && !hash_prefix_matches(&sb.env_hash, &base_ref.env_hash) {
            let msg = match provider.recreate_hint(&sb) {
                Some(hint) => format!(
                    "Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact (run `{hint}` or pass `--recreate` to rebuild).",
                    sb.name
                ),
                None => format!(
                    "Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact (pass `--recreate` to rebuild).",
                    sb.name
                ),
            };
            sink.warning(msg).await?;
        }
        if let Some(msg) =
            detect_resource_drift_warning(provider, &sb, &cfg.resources.to_resource_spec(), caps)
        {
            sink.warning(msg).await?;
        }
        if let Some(stop_warn) = sb
            .labels
            .get(crate::provider::LBL_LAST_STOP_WARNING)
            .filter(|w| !w.trim().is_empty())
        {
            sink.warning(format!(
                "Sandbox `{}` reported a warning from its previous stop: {stop_warn}",
                sb.name
            ))
            .await?;
        }
        if sb.state != SandboxState::Running {
            let phase = if sb.state == SandboxState::Archived {
                ProgressPhase::UnarchiveSandbox
            } else {
                ProgressPhase::StartSandbox
            };
            run_phase_with_heartbeat(
                &mut ExecutionProgressSink(sink),
                phase,
                Some(sb.name.clone()),
                Duration::ZERO,
                timing.heartbeat,
                async {
                    provider
                        .start_sandbox(&sb.id)
                        .await
                        .map_err(OffrigError::from)
                },
            )
            .await?;
        }
        return Ok(AcquiredSandbox::ReusedPersistent { sandbox: sb });
    }

    let parent = store
        .resolve_parent_for_new_sandbox_with_progress(
            layout,
            cfg,
            base_ref,
            deps_plan,
            Some(deps_env),
            Some(deps_secrets),
            git_provider,
            quiet,
            &mut ExecutionProgressSink(sink),
        )
        .await?;
    let create_req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: parent.snapshot,
        worktree_hash: layout.worktree_hash.clone(),
        worktree_path: layout.root.to_string_lossy().into_owned(),
        repo_id: layout.repo_id.clone(),
        repo_slug: layout.repo_slug.clone(),
        lock_hash: parent.initial_lock_hash,
        resources: cfg.resources.to_resource_spec(),
        docker_mode: cfg.run.docker,
        allow_host_docker: rig_cfg.allow_host_docker,
        quiet_warnings: quiet,
        runtime_policy,
    };
    let created = run_phase_with_heartbeat(
        &mut ExecutionProgressSink(sink),
        ProgressPhase::CreateSandbox,
        None,
        Duration::ZERO,
        timing.heartbeat,
        async {
            let created = provider.create_sandbox(&create_req).await?;
            provider.start_sandbox(&created.id).await?;
            Ok(created)
        },
    )
    .await?;
    Ok(AcquiredSandbox::NewPersistent {
        sandbox: created,
        needs_incremental_deps: parent.needs_incremental_deps,
    })
}

/// Terminal outcome of an active **Run** loop, replacing independent mutable exit flags.
#[derive(Debug)]
enum RunTermination {
    Completed {
        complete: RunComplete,
        live_oom_events: Vec<OomEvent>,
        forwarded_interrupt: bool,
    },
    ForcedAbort {
        exit_code: i32,
        signal: i32,
        live_oom_events: Vec<OomEvent>,
    },
    ClientDisconnected,
    StreamError(OffrigError),
    MissingCompleteFrame,
}

/// Wire skip reason recorded in [`WritebackStats::skipped_reason`] when Write-back is gated off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WritebackSkipReason {
    SignalAbort,
    OomKilled,
    RemoteSignal,
    SignalInterrupt,
    ReadOnly,
}

impl WritebackSkipReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::SignalAbort => "signal_abort",
            Self::OomKilled => "oom_killed",
            Self::RemoteSignal => "remote_signal",
            Self::SignalInterrupt => "signal_interrupt",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Non-termination inputs needed to evaluate post-Run **Write-back** gating (`ADR-0004`, `ADR-0014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WritebackGateContext {
    has_pty: bool,
    ro: bool,
    has_pull_globs: bool,
}

/// Exhaustive Write-back action for a completed or force-aborted **Run**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WritebackDecision {
    Execute,
    Skip(WritebackSkipReason),
}

/// Resolved post-loop disposition produced by the single exhaustive match on [`RunTermination`].
#[derive(Debug)]
enum PostRunOutcome {
    Abort(OffrigError),
    Complete {
        exit_code: i32,
        signal: Option<i32>,
        peak_memory_bytes: Option<u64>,
        cpu_ms: Option<u64>,
        oom_events: Vec<OomEvent>,
        newly_discovered_oom_events: Vec<OomEvent>,
        writeback: WritebackDecision,
    },
}

/// Owns active-Run tunnel leases and unpooled `WorkerSession` lifecycle so every exit
/// path executes cleanup in strict order (tunnels released before any unpooled shutdown).
struct RunSessionCleanup {
    session: Arc<WorkerSession>,
    pooled_slot: Option<Arc<PooledSlot>>,
    tunnel_leases: Option<TunnelLeaseSet>,
}

impl RunSessionCleanup {
    fn new(session: Arc<WorkerSession>, pooled_slot: Option<Arc<PooledSlot>>) -> Self {
        Self {
            session,
            pooled_slot,
            tunnel_leases: None,
        }
    }

    fn set_tunnel_leases(&mut self, leases: TunnelLeaseSet) {
        self.tunnel_leases = Some(leases);
    }

    async fn release_tunnels(&mut self) {
        if let Some(leases) = self.tunnel_leases.take() {
            leases.release().await;
        }
    }

    async fn finish(mut self) {
        self.release_tunnels().await;
        if self.pooled_slot.is_none() {
            let _ = self.session.shutdown().await;
        }
    }
}

fn forced_abort_exit(signal: RunSignalKind) -> (i32, i32) {
    match signal {
        RunSignalKind::Int => (130, 2),
        RunSignalKind::Term => (143, 15),
        _ => (137, 9),
    }
}

/// Merge live-streamed OOM events with final events reported in `RunComplete`, returning
/// `(deduplicated_all, newly_discovered_to_emit)`.
fn merge_oom_events(
    live_oom_events: Vec<OomEvent>,
    complete_oom_events: Vec<OomEvent>,
) -> (Vec<OomEvent>, Vec<OomEvent>) {
    let mut merged = live_oom_events;
    let mut newly_discovered = Vec::new();
    for ev in complete_oom_events {
        let already_seen = merged.iter().any(|seen| {
            seen.pid == ev.pid && seen.signal == ev.signal && seen.timestamp == ev.timestamp
        });
        if !already_seen {
            newly_discovered.push(ev.clone());
            merged.push(ev);
        }
    }
    (merged, newly_discovered)
}

/// Resolve OOM event deduplication, error mapping, and exhaustive **Write-back** gating
/// from a single [`RunTermination`] outcome (`ADR-0004`, `ADR-0014`).
fn evaluate_run_termination(
    termination: RunTermination,
    ctx: WritebackGateContext,
) -> PostRunOutcome {
    match termination {
        RunTermination::StreamError(err) => PostRunOutcome::Abort(err),
        RunTermination::ClientDisconnected => PostRunOutcome::Abort(OffrigError::Sync(
            "client disconnected during active Run".to_string(),
        )),
        RunTermination::MissingCompleteFrame => {
            PostRunOutcome::Abort(OffrigError::Protocol(ProtocolError::InvalidFrame(
                "Worker closed Run substream without RunComplete".to_string(),
            )))
        }
        RunTermination::ForcedAbort {
            exit_code,
            signal,
            live_oom_events,
        } => PostRunOutcome::Complete {
            exit_code,
            signal: Some(signal),
            peak_memory_bytes: None,
            cpu_ms: None,
            oom_events: live_oom_events,
            newly_discovered_oom_events: Vec::new(),
            writeback: WritebackDecision::Skip(WritebackSkipReason::SignalAbort),
        },
        RunTermination::Completed {
            complete,
            live_oom_events,
            forwarded_interrupt,
        } => {
            let (oom_events, newly_discovered_oom_events) =
                merge_oom_events(live_oom_events, complete.oom_events);
            // Post-Run smart Write-back evaluation: OOM interventions MUST take precedence over
            // generic `remote_signal` so callers see `skipped_reason = "oom_killed"` (`ADR-0014`).
            let writeback = if !oom_events.is_empty() {
                WritebackDecision::Skip(WritebackSkipReason::OomKilled)
            } else if complete.signal.is_some() {
                WritebackDecision::Skip(WritebackSkipReason::RemoteSignal)
            } else if !ctx.has_pty && forwarded_interrupt && complete.exit_code != 0 {
                WritebackDecision::Skip(WritebackSkipReason::SignalInterrupt)
            } else if ctx.ro && !ctx.has_pull_globs {
                WritebackDecision::Skip(WritebackSkipReason::ReadOnly)
            } else {
                WritebackDecision::Execute
            };
            PostRunOutcome::Complete {
                exit_code: complete.exit_code,
                signal: complete.signal,
                peak_memory_bytes: complete.peak_memory_bytes,
                cpu_ms: complete.cpu_ms,
                oom_events,
                newly_discovered_oom_events,
                writeback,
            }
        }
    }
}

async fn apply_run_input_control(
    session: &WorkerSession,
    run_id: u64,
    run_stdin: &mut RunStdin,
    has_pty: bool,
    ctl: RunInputControl,
    forwarded_interrupt: &mut bool,
    live_oom_events: &mut Vec<OomEvent>,
) -> Option<RunTermination> {
    match ctl {
        RunInputControl::Stdin(chunk) => {
            let _ = run_stdin.write(&chunk).await;
            None
        }
        RunInputControl::StdinEof => {
            if !has_pty {
                let _ = run_stdin.close().await;
            }
            None
        }
        RunInputControl::ResizePty { cols, rows } => {
            let _ = session.resize_pty(run_id, cols, rows).await;
            None
        }
        RunInputControl::Signal {
            signal,
            forced_abort,
        } => {
            if forced_abort {
                let _ = tokio::time::timeout(
                    FORCE_KILL_TIMEOUT,
                    session.send_signal(run_id, RunSignalKind::Kill),
                )
                .await;
                let (exit_code, sig_num) = forced_abort_exit(signal);
                Some(RunTermination::ForcedAbort {
                    exit_code,
                    signal: sig_num,
                    live_oom_events: std::mem::take(live_oom_events),
                })
            } else {
                if matches!(signal, RunSignalKind::Int | RunSignalKind::Term) {
                    *forwarded_interrupt = true;
                }
                let _ = session.send_signal(run_id, signal).await;
                None
            }
        }
        RunInputControl::ClientDisconnected => {
            let _ = tokio::time::timeout(
                FORCE_KILL_TIMEOUT,
                session.send_signal(run_id, RunSignalKind::Kill),
            )
            .await;
            Some(RunTermination::ClientDisconnected)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_active_run_loop(
    session: &WorkerSession,
    run_id: u64,
    mut run_stdin: RunStdin,
    mut run_output: RunOutput,
    input_rx: &mut mpsc::Receiver<RunInputControl>,
    pending_inputs: Vec<RunInputControl>,
    has_pty: bool,
    capture_streams: bool,
    sandbox_name: &str,
    captured_stdout: &mut Vec<u8>,
    captured_stderr: &mut Vec<u8>,
    sink: &mut dyn ExecutionSink,
) -> RunTermination {
    let mut live_oom_events: Vec<OomEvent> = Vec::new();
    let mut forwarded_interrupt = false;
    let mut input_closed = false;

    for ctl in pending_inputs {
        if let Some(term) = apply_run_input_control(
            session,
            run_id,
            &mut run_stdin,
            has_pty,
            ctl,
            &mut forwarded_interrupt,
            &mut live_oom_events,
        )
        .await
        {
            return term;
        }
    }

    loop {
        tokio::select! {
            ev = run_output.next_event() => {
                match ev {
                    Ok(Some(RunEvent::Stdout(bytes))) => {
                        if capture_streams {
                            captured_stdout.extend_from_slice(&bytes);
                        }
                        if let Err(err) = sink.stdout(&bytes).await {
                            break RunTermination::StreamError(err);
                        }
                    }
                    Ok(Some(RunEvent::Stderr(bytes))) => {
                        if capture_streams {
                            captured_stderr.extend_from_slice(&bytes);
                        }
                        if let Err(err) = sink.stderr(&bytes).await {
                            break RunTermination::StreamError(err);
                        }
                    }
                    Ok(Some(RunEvent::OomEvent(oom))) => {
                        if let Err(err) = sink.oom_event(sandbox_name, &oom).await {
                            break RunTermination::StreamError(err);
                        }
                        live_oom_events.push(oom);
                    }
                    Ok(Some(RunEvent::Complete(complete))) => {
                        break RunTermination::Completed {
                            complete,
                            live_oom_events,
                            forwarded_interrupt,
                        };
                    }
                    Ok(None) => break RunTermination::MissingCompleteFrame,
                    Err(err) => break RunTermination::StreamError(err.into()),
                }
            }
            maybe_ctl = input_rx.recv(), if !input_closed => {
                match maybe_ctl {
                    Some(ctl) => {
                        if let Some(term) = apply_run_input_control(
                            session,
                            run_id,
                            &mut run_stdin,
                            has_pty,
                            ctl,
                            &mut forwarded_interrupt,
                            &mut live_oom_events,
                        )
                        .await
                        {
                            break term;
                        }
                    }
                    None => {
                        input_closed = true;
                    }
                }
            }
        }
    }
}

struct PreRunSetup {
    session: Arc<WorkerSession>,
    slot: Option<Arc<PooledSlot>>,
    tunnels: Arc<TunnelManager>,
    sandbox_key: String,
    sync_stats: Option<SyncStats>,
    pre_run_manifest: Option<BTreeMap<String, SyncEntryKind>>,
}

/// Detect whether any explicitly configured `[resources]` field differs from a persistent
/// **Sandbox**'s effective resources (`ADR-0013`), delegating granularity normalization to
/// `provider.normalize_resource_spec` so `runner` stays provider-agnostic.
fn detect_resource_drift_warning(
    provider: &dyn Provider,
    sb: &SandboxInfo,
    configured: &ResourceSpec,
    caps: &RigCapabilities,
) -> Option<String> {
    let normalized = provider.normalize_resource_spec(configured);
    let mut actual_parts = Vec::new();
    let mut wanted_parts = Vec::new();

    if let Some(want_cpu) = normalized.cpu
        && sb.resources.cpu != Some(want_cpu)
    {
        actual_parts.push(format!(
            "cpu={}",
            sb.resources
                .cpu
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unset".to_string())
        ));
        wanted_parts.push(format!("cpu={want_cpu}"));
    }
    if let Some(want_mem) = normalized.memory_mib
        && sb.resources.memory_mib != Some(want_mem)
    {
        actual_parts.push(format!(
            "memory_mib={}",
            sb.resources
                .memory_mib
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unset".to_string())
        ));
        wanted_parts.push(format!("memory_mib={want_mem}"));
    }
    let tracks_disk = caps.max_disk_mib.is_some()
        || sb.resources.disk_mib.is_some()
        || provider.tracks_disk_resources();
    if tracks_disk
        && let Some(want_disk) = normalized.disk_mib
        && sb.resources.disk_mib != Some(want_disk)
    {
        actual_parts.push(format!(
            "disk_mib={}",
            sb.resources
                .disk_mib
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unset".to_string())
        ));
        wanted_parts.push(format!("disk_mib={want_disk}"));
    }

    if wanted_parts.is_empty() {
        return None;
    }

    let reset_cmd = provider
        .recreate_hint(sb)
        .unwrap_or_else(|| "offrig sandbox reset".to_string());
    let hint = if caps.supports_resize {
        format!("run `offrig sandbox resize ...` or `{reset_cmd}` to apply")
    } else {
        format!("run `{reset_cmd}` or pass `--recreate` to apply")
    };
    Some(format!(
        "Sandbox `{}` has resources ({}) differing from configured `[resources]` ({}); \
         reusing it intact ({hint}).",
        sb.name,
        actual_parts.join(", "),
        wanted_parts.join(", ")
    ))
}

async fn build_sync_engine(
    remote_only: &[String],
    sync_include: &[String],
    pool: Option<&Arc<DaemonPool>>,
    layout: &WorktreeLayout,
) -> Result<SyncEngine, OffrigError> {
    let mut engine = SyncEngine::from_sync_config(remote_only.to_vec(), sync_include.to_vec())?;
    if let Some(p) = pool {
        let watched = p.get_or_create_watch(layout).await;
        let git_cache = p.get_or_create_git_cache(&layout.worktree_hash).await;
        engine = engine
            .with_watched_index(Some(watched))
            .with_git_cache(Some(git_cache));
    }
    Ok(engine)
}

#[allow(clippy::too_many_arguments)]
async fn execute_on_acquired_sandbox_core(
    provider_ref: &ProviderRef<'_>,
    pool: Option<Arc<DaemonPool>>,
    rig_cfg: &RigConfig,
    req: &DaemonRunRequest,
    endpoint_fp: &str,
    deps_plan: &DepsPlan,
    acquired: &AcquiredSandbox,
    started: Instant,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    static_secret_values: &[String],
    dyn_secrets: Arc<DynamicSecretCollector>,
    input_rx: &mut mpsc::Receiver<RunInputControl>,
    mut pending_inputs: Vec<RunInputControl>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    let provider = provider_ref.as_provider();
    let sandbox = acquired.sandbox();
    let sandbox_name = sandbox.name.clone();

    let wrap_pre_run_err = |error: OffrigError| {
        let all = merge_secret_values(static_secret_values, &dyn_secrets);
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        Box::new(CoreRunError {
            error: error.redact_with(&refs),
            sandbox: Some(sandbox_name.clone()),
            sync: None,
            writeback: None,
            duration_ms: elapsed_ms(started),
            stdout: String::new(),
            stderr: String::new(),
            remote_exit_code: None,
        })
    };

    let (sync_engine, _active_run_guard, setup) = {
        let setup_phase2 = async {
            let sync_engine = build_sync_engine(
                &req.config.sync.remote_only,
                &req.config.sync.include,
                pool.as_ref(),
                &req.layout,
            )
            .await?;

            let (slot, active_run_guard): (Option<Arc<PooledSlot>>, Option<ActiveRunGuard>) =
                match (&pool, acquired.is_ephemeral()) {
                    (Some(p), false) => {
                        let (slot, run_guard) = p
                            .get_or_create_slot_for_run_with_credential(
                                &req.rig,
                                endpoint_fp,
                                p.credential_tag(&req.provider_env),
                                &sandbox.id.0,
                                &req.layout.worktree_hash,
                            )
                            .await;
                        if let Some(arc) = provider_ref.cloned_arc() {
                            slot.set_provider(arc);
                        }
                        if provider.uses_client_idle_stop() {
                            let eff_idle = req.config.effective_idle_minutes(rig_cfg);
                            slot.configure_client_idle_stop(p.client_idle_duration(eff_idle))
                                .await;
                        } else {
                            slot.configure_client_idle_stop(None).await;
                        }
                        (Some(slot), Some(run_guard))
                    }
                    (Some(p), true) => (None, Some(p.begin_run(None))),
                    (None, _) => (None, None),
                };

            let setup = perform_pre_run_setup(
                provider,
                pool.as_ref(),
                slot,
                rig_cfg,
                endpoint_fp,
                &sync_engine,
                req,
                deps_plan,
                acquired,
                git_cred_tx.as_ref(),
                git_provider_override,
                Arc::clone(&dyn_secrets),
                timing,
                sink,
            )
            .await?;
            Ok::<_, OffrigError>((sync_engine, active_run_guard, setup))
        };
        tokio::select! {
            biased;
            cancel_err = wait_for_pre_run_cancel(input_rx, &mut pending_inputs) => {
                return Err(wrap_pre_run_err(cancel_err));
            }
            res = setup_phase2 => res.map_err(wrap_pre_run_err)?,
        }
    };

    let PreRunSetup {
        session,
        slot,
        tunnels,
        sandbox_key,
        sync_stats,
        pre_run_manifest,
    } = setup;

    let fail_with = |error: OffrigError,
                     captured_stdout: &[u8],
                     captured_stderr: &[u8],
                     writeback: Option<WritebackStats>,
                     remote_exit_code: Option<i32>| {
        let all = merge_secret_values(static_secret_values, &dyn_secrets);
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let stdout_raw = String::from_utf8_lossy(captured_stdout);
        let stderr_raw = String::from_utf8_lossy(captured_stderr);
        Box::new(CoreRunError {
            error: error.redact_with(&refs),
            sandbox: Some(sandbox_name.clone()),
            sync: sync_stats.clone(),
            writeback,
            duration_ms: elapsed_ms(started),
            stdout: redact_secrets_with_base64(&stdout_raw, &refs),
            stderr: redact_secrets_with_base64(&stderr_raw, &refs),
            remote_exit_code,
        })
    };

    let mut run_env = req.remote_env.clone();
    // For `docker = "host"`, inject default `COMPOSE_PROJECT_NAME=offrig-<wt12>`
    // (or `-<iso8>` for `--isolated`) below `[run.env]` and CLI `-e` overrides so
    // it never gets baked into container config or leaked by `docker commit` (ADR-0012).
    if req.config.run.docker == crate::config::DockerMode::Host
        && !run_env.iter().any(|(k, _)| k == "COMPOSE_PROJECT_NAME")
    {
        let short_wt = &req.layout.worktree_hash[..req.layout.worktree_hash.len().min(12)];
        let compose_project = if acquired.is_ephemeral() {
            let iso_hash = blake3::hash(sandbox.id.0.as_bytes()).to_hex();
            format!("offrig-{short_wt}-{}", &iso_hash[..8])
        } else {
            format!("offrig-{short_wt}")
        };
        run_env.push(("COMPOSE_PROJECT_NAME".to_string(), compose_project));
    }

    let mut cleanup = RunSessionCleanup::new(Arc::clone(&session), slot.clone());

    let run_result: Result<RunExecutionResult, Box<CoreRunError>> = async {
        if !req.forward_ports.is_empty() || !req.reverse_ports.is_empty() {
            let leases = tokio::select! {
                biased;
                cancel_err = wait_for_pre_run_cancel(input_rx, &mut pending_inputs) => {
                    return Err(fail_with(cancel_err, &[], &[], None, None));
                }
                res = tunnels.acquire_leases(
                    sandbox_key.clone(),
                    Arc::clone(&session),
                    &req.forward_ports,
                    &req.reverse_ports,
                ) => res.map_err(|err| fail_with(err, &[], &[], None, None))?,
            };
            cleanup.set_tunnel_leases(leases);
        }

        // Allocate a unique `run_id` and register the daemon git-credential route BEFORE
        // starting the remote command so early `git credential fill` callbacks never race.
        let allocated_run_id = pool.as_ref().map(|p| p.allocate_run_id()).unwrap_or(0);
        let _git_route_guard = match (&pool, &slot, &git_cred_tx) {
            (Some(p), Some(_), Some(tx)) if allocated_run_id != 0 => {
                Some(p.git_bridge().register_run(allocated_run_id, tx.clone()))
            }
            _ => None,
        };

        let secrets_wire: Vec<(String, String)> = req
            .secrets
            .iter()
            .map(|(k, v)| (k.clone(), v.expose().to_string()))
            .collect();
        let git_credentials_enabled = !req.config.git.credential_hosts.is_empty();

        if !secrets_wire.is_empty()
            && let Some(tainter) = provider.secret_session_tainter()
        {
            tokio::select! {
                biased;
                cancel_err = wait_for_pre_run_cancel(input_rx, &mut pending_inputs) => {
                    return Err(fail_with(cancel_err, &[], &[], None, None));
                }
                res = tainter.taint_session(acquired.sandbox_id()) => {
                    res.map_err(|err| fail_with(err.into(), &[], &[], None, None))?;
                }
            }
        }

        let run = tokio::select! {
            biased;
            cancel_err = wait_for_pre_run_cancel(input_rx, &mut pending_inputs) => {
                return Err(fail_with(cancel_err, &[], &[], None, None));
            }
            res = session.start_run(RunStart {
                run_id: allocated_run_id,
                argv: req.cmd.clone(),
                cwd: req.layout.relative_cwd.clone(),
                env: run_env,
                secrets: secrets_wire,
                git_credentials_enabled,
                stdin_closed: req.stdin_closed,
                pty: req.pty,
            }) => res.map_err(|err| fail_with(err.into(), &[], &[], None, None))?,
        };
        let run_id = run.run_id();
        sink.run_started(run_id, &sandbox_name)
            .await
            .map_err(|err| fail_with(err, &[], &[], None, None))?;

        let (run_stdin, run_output) = run.split();
        let mut captured_stdout = Vec::new();
        let mut captured_stderr = Vec::new();

        let termination = drive_active_run_loop(
            &session,
            run_id,
            run_stdin,
            run_output,
            input_rx,
            pending_inputs,
            req.pty.is_some(),
            req.capture_streams,
            &sandbox_name,
            &mut captured_stdout,
            &mut captured_stderr,
            sink,
        )
        .await;

        // Release tunnel leases as soon as the active Run finishes (before Write-back or
        // unpooled session shutdown).
        cleanup.release_tunnels().await;

        let gate_ctx = WritebackGateContext {
            has_pty: req.pty.is_some(),
            ro: req.ro,
            has_pull_globs: !req.pull_globs.is_empty(),
        };

        match evaluate_run_termination(termination, gate_ctx) {
            PostRunOutcome::Abort(err) => Err(fail_with(
                err,
                &captured_stdout,
                &captured_stderr,
                None,
                None,
            )),
            PostRunOutcome::Complete {
                exit_code,
                signal: sig_num,
                peak_memory_bytes,
                cpu_ms,
                oom_events,
                newly_discovered_oom_events,
                writeback,
            } => {
                for ev in &newly_discovered_oom_events {
                    let _ = sink.oom_event(&sandbox_name, ev).await;
                }

                let writeback_stats = match writeback {
                    WritebackDecision::Skip(reason) => {
                        let stats = skipped_writeback_stats(
                            req.conflict_policy,
                            reason.as_str(),
                            Some(exit_code),
                        );
                        sink.writeback_complete(&sandbox_name, &stats)
                            .await
                            .map_err(|e| {
                                fail_with(
                                    e,
                                    &captured_stdout,
                                    &captured_stderr,
                                    Some(stats.clone()),
                                    Some(exit_code),
                                )
                            })?;
                        Some(stats)
                    }
                    WritebackDecision::Execute => {
                        let wb_opts = WritebackOptions {
                            ro: req.ro,
                            pull_globs: req.pull_globs.clone(),
                            conflict_policy: req.conflict_policy,
                            remote_only: req.config.sync.remote_only.clone(),
                            sync_include: req.config.sync.include.clone(),
                            remote_exit_code: Some(exit_code),
                        };
                        let _sync_gate = match &slot {
                            Some(s) => Some(s.lock_sync_gate().await),
                            None => None,
                        };
                        let wb_res = sync_engine
                            .apply_writeback(
                                &session,
                                &req.layout.root,
                                &wb_opts,
                                pre_run_manifest.as_ref(),
                            )
                            .await
                            .map_err(|err| {
                                fail_with(
                                    err,
                                    &captured_stdout,
                                    &captured_stderr,
                                    None,
                                    Some(exit_code),
                                )
                            })?;
                        match wb_res {
                            WritebackOutcome::Completed {
                                stats,
                                new_remote_digest,
                            } => {
                                if let (Some(s), Some(d)) = (&slot, new_remote_digest) {
                                    s.set_remote_manifest_digest(Some(d)).await;
                                }
                                sink.writeback_complete(&sandbox_name, &stats)
                                    .await
                                    .map_err(|e| {
                                        fail_with(
                                            e,
                                            &captured_stdout,
                                            &captured_stderr,
                                            Some(stats.clone()),
                                            Some(exit_code),
                                        )
                                    })?;
                                Some(stats)
                            }
                            WritebackOutcome::Conflict { stats, error } => {
                                let _ = sink.writeback_complete(&sandbox_name, &stats).await;
                                Err(fail_with(
                                    error,
                                    &captured_stdout,
                                    &captured_stderr,
                                    Some(stats),
                                    Some(exit_code),
                                ))?
                            }
                        }
                    }
                };

                let duration_ms = elapsed_ms(started);
                let mut report = RunReport {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    exit_code,
                    signal: sig_num,
                    duration_ms,
                    rig: req.rig.clone(),
                    sandbox: Some(sandbox_name.clone()),
                    sync: sync_stats.clone(),
                    writeback: writeback_stats,
                    stdout: req
                        .capture_streams
                        .then(|| String::from_utf8_lossy(&captured_stdout).into_owned()),
                    stderr: req
                        .capture_streams
                        .then(|| String::from_utf8_lossy(&captured_stderr).into_owned()),
                    telemetry: RunTelemetry {
                        peak_memory_bytes,
                        cpu_ms,
                        oom_events,
                        estimated_cost_usd: None,
                    },
                    error: None,
                };
                let all_secrets = merge_secret_values(static_secret_values, &dyn_secrets);
                let secret_refs: Vec<&str> = all_secrets.iter().map(String::as_str).collect();
                report.redact_with(&secret_refs);

                let exit_u8 = u8::try_from(exit_code).unwrap_or(1);
                Ok(RunExecutionResult {
                    exit_code: exit_u8,
                    report,
                })
            }
        }
    }
    .await;

    cleanup.finish().await;
    run_result
}

#[allow(clippy::too_many_arguments)]
async fn perform_pre_run_setup(
    provider: &dyn Provider,
    pool: Option<&Arc<DaemonPool>>,
    slot: Option<Arc<PooledSlot>>,
    rig_cfg: &RigConfig,
    endpoint_fp: &str,
    sync_engine: &SyncEngine,
    req: &DaemonRunRequest,
    deps_plan: &DepsPlan,
    acquired: &AcquiredSandbox,
    git_cred_tx: Option<&GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    dyn_secrets: Arc<DynamicSecretCollector>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<PreRunSetup, OffrigError> {
    let _sync_gate = match &slot {
        Some(s) => Some(s.lock_sync_gate().await),
        None => None,
    };

    // Build local manifest once via `SyncEngine` (watched index fast path when in daemon,
    // or parallel walk in `--no-daemon` mode).
    let (local_manifest, watch_warnings) = if req.skip_sync {
        (None, Vec::new())
    } else {
        let (m, w) = sync_engine.scan_worktree(&req.layout.root).await?;
        (Some(m), w)
    };

    for w in watch_warnings {
        sink.warning(w).await?;
    }

    // Acquire or connect WorkerSession (with 1-shot pre-Run reconnect on reused warm session).
    let (mut session, was_reused, tunnels, sandbox_key) = if let Some(ref s) = slot {
        let (sess, reused) = if let Some(warm) = s.try_get_warm_session().await {
            (warm, true)
        } else {
            run_phase_with_heartbeat(
                &mut ExecutionProgressSink(sink),
                ProgressPhase::BootstrapWorker,
                None,
                timing.grace,
                timing.heartbeat,
                s.get_or_connect(provider, acquired.sandbox_id()),
            )
            .await?
        };
        let mgr = pool.map(|p| p.tunnels()).unwrap_or_else(TunnelManager::new);
        (sess, reused, mgr, s.sandbox_key())
    } else {
        let local_tunnels = TunnelManager::new();
        let sb_key = format!("{}:{}:{}", req.rig, endpoint_fp, acquired.sandbox_id().0);
        let non_interactive = req.quiet || req.pty.is_none();
        let base_git_prov: Arc<dyn GitCredentialProvider> = if let Some(tx) = git_cred_tx {
            ChannelGitCredentialProvider::new(tx.clone())
        } else if let Some(prov) = git_provider_override {
            prov
        } else {
            Arc::new(LocalGitCredentialProvider::new(
                &req.config.git.credential_hosts,
                non_interactive,
            ))
        };
        let git_prov: Arc<dyn GitCredentialProvider> = wrap_git_credential_provider_with_tainter(
            RecordingGitCredentialProvider::new(base_git_prov, Arc::clone(&dyn_secrets)),
            provider,
            acquired.sandbox_id(),
        );
        let handler =
            SessionClientInboundHandler::new(sb_key.clone(), git_prov, Arc::clone(&local_tunnels));
        let sess = run_phase_with_heartbeat(
            &mut ExecutionProgressSink(sink),
            ProgressPhase::BootstrapWorker,
            None,
            timing.grace,
            timing.heartbeat,
            connect_worker_session_with_handler(provider, acquired.sandbox_id(), handler),
        )
        .await?;
        (sess, false, local_tunnels, sb_key)
    };

    let runtime_policy = effective_supervisor_runtime_policy(
        &req.config,
        rig_cfg,
        provider,
        pool.is_some() && !acquired.is_ephemeral(),
    );

    let first_attempt = run_pre_command_sync_and_deps(
        provider,
        &session,
        pool,
        slot.as_deref(),
        &runtime_policy,
        sync_engine,
        req,
        deps_plan,
        acquired,
        local_manifest.as_deref(),
        git_cred_tx,
        &dyn_secrets,
        timing,
        sink,
    )
    .await;

    let sync_stats = match first_attempt {
        Ok(stats) => stats,
        Err(err) => {
            if was_reused
                && is_reconnectable_transport_error(&err)
                && let Some(ref s) = slot
            {
                session = run_phase_with_heartbeat(
                    &mut ExecutionProgressSink(sink),
                    ProgressPhase::BootstrapWorker,
                    None,
                    timing.grace,
                    timing.heartbeat,
                    s.reconnect_after_transport_error(provider, acquired.sandbox_id(), &session),
                )
                .await?;
                run_pre_command_sync_and_deps(
                    provider,
                    &session,
                    pool,
                    Some(s.as_ref()),
                    &runtime_policy,
                    sync_engine,
                    req,
                    deps_plan,
                    acquired,
                    local_manifest.as_deref(),
                    git_cred_tx,
                    &dyn_secrets,
                    timing,
                    sink,
                )
                .await?
            } else {
                if slot.is_none() {
                    let _ = session.shutdown().await;
                }
                return Err(err);
            }
        }
    };

    let pre_run_manifest = local_manifest.as_ref().map(|m| m.to_entry_map());
    drop(_sync_gate);
    Ok(PreRunSetup {
        session,
        slot,
        tunnels,
        sandbox_key,
        sync_stats,
        pre_run_manifest,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_pre_command_sync_and_deps(
    provider: &dyn Provider,
    session: &WorkerSession,
    pool: Option<&Arc<DaemonPool>>,
    slot: Option<&PooledSlot>,
    runtime_policy: &offrig_protocol::RuntimePolicy,
    sync_engine: &SyncEngine,
    req: &DaemonRunRequest,
    deps_plan: &DepsPlan,
    acquired: &AcquiredSandbox,
    local_manifest: Option<&LocalManifest>,
    git_cred_tx: Option<&GitCredCallbackSender>,
    dyn_secrets: &DynamicSecretCollector,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<Option<SyncStats>, OffrigError> {
    // Push current dynamic lifecycle + memory-guard policy onto existing/reused Sandboxes (`ADR-0014`).
    session.configure_runtime(runtime_policy.clone()).await?;

    let sandbox_name = &acquired.sandbox().name;
    let (known_ws_digest, known_git_digest) = match slot {
        Some(s) => s.known_remote_digests().await,
        None => (None, None),
    };

    let sync_stats = if let Some(manifest) = local_manifest {
        let sync_started = Instant::now();
        let (stats, skipped_symlinks, committed_digest, new_git_digest, git_warnings) =
            run_phase_with_heartbeat(
                &mut ExecutionProgressSink(sink),
                ProgressPhase::SyncWorktree,
                None,
                timing.grace,
                timing.heartbeat,
                async {
                    let (stats, skipped_symlinks, committed_digest) = sync_engine
                        .push_manifest(
                            session,
                            &req.layout.root,
                            manifest,
                            known_ws_digest,
                            sync_started,
                        )
                        .await?;
                    // Synthesize and push isolated read-only `.git/` view via `SyncEngine`.
                    let (new_git_digest, git_warnings) = sync_engine
                        .sync_git_view(
                            session,
                            &req.layout.root,
                            &req.layout.worktree_hash,
                            req.config.sync.git,
                            req.config.sync.git_max_bytes,
                            known_git_digest,
                        )
                        .await?;
                    Ok((
                        stats,
                        skipped_symlinks,
                        committed_digest,
                        new_git_digest,
                        git_warnings,
                    ))
                },
            )
            .await?;

        if let Some(s) = slot {
            s.set_remote_manifest_digest(Some(committed_digest)).await;
            s.set_remote_git_digest(new_git_digest).await;
        }
        if !skipped_symlinks.is_empty() {
            sink.warning(format!(
                "skipped {} escaping/absolute symlink(s): {}",
                skipped_symlinks.len(),
                skipped_symlinks.join(", ")
            ))
            .await?;
        }
        for w in git_warnings {
            sink.warning(w).await?;
        }

        sink.sync_complete(sandbox_name, &stats).await?;
        Some(stats)
    } else {
        None
    };

    // Handle incremental dependency update inside Sandbox using CLI-resolved `req.deps_env` and `req.deps_secrets`.
    if let DepsPlan::Active {
        command: deps_cmd,
        lock_hash: target_lock_hash,
        ..
    } = deps_plan
    {
        let should_run_incremental = match acquired.incremental_deps_decision(
            session.server_hello().applied_lock_hash.as_deref(),
            target_lock_hash.as_str(),
            req.config.deps.auto_update,
        ) {
            IncrementalDepsDecision::Run => true,
            IncrementalDepsDecision::Skip => false,
            IncrementalDepsDecision::WarnLockfileDrift => {
                sink.warning(format!(
                    "lockfile changed since Sandbox `{sandbox_name}` was prepared; \
                     reusing it intact (set `[deps] auto_update = true`, run `offrig snap build deps`, \
                     or run `offrig sandbox reset`)."
                ))
                .await?;
                false
            }
        };

        if should_run_incremental {
            let deps_secrets_wire: Vec<(String, String)> = req
                .deps_secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.expose().to_string()))
                .collect();
            if !deps_secrets_wire.is_empty()
                && let Some(tainter) = provider.secret_session_tainter()
            {
                tainter.taint_session(acquired.sandbox_id()).await?;
            }
            let git_enabled = !req.config.git.credential_hosts.is_empty();
            let deps_run_id = pool.map(|p| p.allocate_run_id()).unwrap_or(0);
            let _route_guard = match (pool, slot, git_cred_tx) {
                (Some(p), Some(_), Some(tx)) if deps_run_id != 0 => {
                    Some(p.git_bridge().register_run(deps_run_id, tx.clone()))
                }
                _ => None,
            };
            let sb_name_owned = sandbox_name.clone();
            let deps_env = req.deps_env.clone();
            run_phase_with_heartbeat_and_events(
                &mut ExecutionProgressSink(sink),
                ProgressPhase::UpdateDepsIncremental,
                Some(sb_name_owned.clone()),
                Duration::ZERO,
                timing.heartbeat,
                |side_tx| async move {
                    run_deps_command_on_session_with_dynamic_secrets(
                        session,
                        deps_run_id,
                        deps_cmd,
                        deps_env,
                        deps_secrets_wire,
                        git_enabled,
                        &sb_name_owned,
                        Some(&side_tx),
                        Some(dyn_secrets),
                    )
                    .await?;
                    session.record_lock_hash(target_lock_hash.clone()).await?;
                    Ok(())
                },
            )
            .await?;
        }
    }

    Ok(sync_stats)
}

fn is_reconnectable_transport_error(err: &OffrigError) -> bool {
    matches!(
        err,
        OffrigError::Protocol(
            ProtocolError::SessionClosed | ProtocolError::Transport(_) | ProtocolError::Io(_)
        ) | OffrigError::Io(_)
    )
}

// ---------------------------------------------------------------------------
// Local terminal sink + deferred TTY/stdin/signal activation
// ---------------------------------------------------------------------------

struct LocalInputActivationConfig {
    io_cfg: RunIoConfig,
    stdin_closed: bool,
    use_pty: bool,
    input_tx: mpsc::Sender<RunInputControl>,
}

struct ActiveLocalInput {
    _raw_guard: Option<RawTerminalGuard>,
    stdin_pump: Option<tokio::task::JoinHandle<()>>,
    sigwinch_pump: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ActiveLocalInput {
    fn drop(&mut self) {
        if let Some(h) = self.stdin_pump.take() {
            h.abort();
        }
        if let Some(h) = self.sigwinch_pump.take() {
            h.abort();
        }
    }
}

/// RAII guard aborting a spawned background task on exit, error, or future drop.
struct AbortTaskGuard(tokio::task::JoinHandle<()>);

impl Drop for AbortTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Defers entering raw terminal mode, stdin pumping, and `SIGWINCH` handling until
/// `RunStarted` fires so pre-run stderr progress never staircases.
struct DeferredLocalInput {
    config: Option<LocalInputActivationConfig>,
    active: Option<ActiveLocalInput>,
}

impl DeferredLocalInput {
    fn new(config: LocalInputActivationConfig) -> Self {
        Self {
            config: Some(config),
            active: None,
        }
    }

    fn activate(&mut self) {
        let Some(cfg) = self.config.take() else {
            return;
        };
        let raw_guard = if cfg.use_pty && cfg.io_cfg.stdin_is_tty {
            RawTerminalGuard::enter()
        } else {
            None
        };
        if cfg.use_pty && cfg.io_cfg.stdin_is_tty {
            let sz = query_terminal_size(true);
            let _ = cfg.input_tx.try_send(RunInputControl::ResizePty {
                cols: sz.cols,
                rows: sz.rows,
            });
        }
        let stdin_pump = spawn_local_stdin_pump(
            cfg.io_cfg,
            cfg.stdin_closed,
            cfg.use_pty,
            cfg.input_tx.clone(),
        );
        let sigwinch_pump = cfg
            .use_pty
            .then(|| spawn_local_sigwinch_pump(cfg.io_cfg.stdin_is_tty, cfg.input_tx));
        self.active = Some(ActiveLocalInput {
            _raw_guard: raw_guard,
            stdin_pump,
            sigwinch_pump,
        });
    }

    fn deactivate(&mut self) {
        self.config = None;
        self.active = None;
    }

    #[cfg(test)]
    fn is_active(&self) -> bool {
        self.active.is_some()
    }
}

struct LocalTerminalSink {
    json_mode: Option<JsonMode>,
    rig: String,
    cmd: Vec<String>,
    quiet: bool,
    suppress_progress: bool,
    deferred_input: Option<DeferredLocalInput>,
    run_started_flag: Option<Arc<AtomicBool>>,
    remote_command_started: bool,
    stdout: tokio::io::Stdout,
    stderr: tokio::io::Stderr,
    stdout_carry: Utf8StreamCarry,
    stderr_carry: Utf8StreamCarry,
    redact_streams: bool,
    stdout_redactor: StreamingSecretRedactor,
    stderr_redactor: StreamingSecretRedactor,
    static_secrets: Vec<String>,
    dynamic_secrets: Option<Arc<DynamicSecretCollector>>,
}

impl LocalTerminalSink {
    fn new(
        json_mode: Option<JsonMode>,
        rig: &str,
        cmd: &[String],
        quiet: bool,
        suppress_progress: bool,
        deferred_input: Option<DeferredLocalInput>,
    ) -> Self {
        Self {
            json_mode,
            rig: rig.to_string(),
            cmd: cmd.to_vec(),
            quiet,
            suppress_progress,
            deferred_input,
            run_started_flag: None,
            remote_command_started: false,
            stdout: tokio::io::stdout(),
            stderr: tokio::io::stderr(),
            stdout_carry: Utf8StreamCarry::default(),
            stderr_carry: Utf8StreamCarry::default(),
            redact_streams: false,
            stdout_redactor: StreamingSecretRedactor::new(&[], None),
            stderr_redactor: StreamingSecretRedactor::new(&[], None),
            static_secrets: Vec::new(),
            dynamic_secrets: None,
        }
    }

    fn with_run_started_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.run_started_flag = Some(flag);
        self
    }

    fn with_redaction(
        mut self,
        static_secrets: Vec<String>,
        dynamic_secrets: Option<Arc<DynamicSecretCollector>>,
        use_pty: bool,
    ) -> Self {
        let refs: Vec<&str> = static_secrets.iter().map(String::as_str).collect();
        self.stdout_redactor = StreamingSecretRedactor::new(&refs, dynamic_secrets.clone());
        self.stderr_redactor = StreamingSecretRedactor::new(&refs, dynamic_secrets.clone());
        self.static_secrets = static_secrets;
        self.dynamic_secrets = dynamic_secrets;
        // Bypass streaming redaction for interactive PTY raw terminal bytes so keystroke
        // echo never lags behind the redactor's lookahead window.
        self.redact_streams = !use_pty;
        self
    }

    fn should_emit_progress(&self) -> bool {
        !self.suppress_progress && self.json_mode.is_none()
    }

    fn deactivate_input(&mut self) {
        if let Some(ref mut input) = self.deferred_input {
            input.deactivate();
        }
    }

    async fn finish_streams(&mut self) -> Result<(), OffrigError> {
        match self.json_mode {
            None => {
                if self.redact_streams {
                    let mut out_tail = Vec::new();
                    self.stdout_redactor
                        .finish(|chunk| out_tail.extend_from_slice(chunk));
                    if !out_tail.is_empty() {
                        self.stdout.write_all(&out_tail).await?;
                        self.stdout.flush().await?;
                    }
                    let mut err_tail = Vec::new();
                    self.stderr_redactor
                        .finish(|chunk| err_tail.extend_from_slice(chunk));
                    if !err_tail.is_empty() {
                        self.stderr.write_all(&err_tail).await?;
                        self.stderr.flush().await?;
                    }
                }
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                let mut out_buf = String::new();
                {
                    let carry = &mut self.stdout_carry;
                    self.stdout_redactor.finish(|chunk| {
                        let s = carry.push(chunk);
                        if !s.is_empty() {
                            out_buf.push_str(&s);
                        }
                    });
                }
                let tail_out = self.stdout_carry.finish();
                if !tail_out.is_empty() {
                    out_buf.push_str(&tail_out);
                }
                if !out_buf.is_empty() {
                    emit_ndjson(&StreamEvent::Stdout { data: out_buf })?;
                }

                let mut err_buf = String::new();
                {
                    let carry = &mut self.stderr_carry;
                    self.stderr_redactor.finish(|chunk| {
                        let s = carry.push(chunk);
                        if !s.is_empty() {
                            err_buf.push_str(&s);
                        }
                    });
                }
                let tail_err = self.stderr_carry.finish();
                if !tail_err.is_empty() {
                    err_buf.push_str(&tail_err);
                }
                if !err_buf.is_empty() {
                    emit_ndjson(&StreamEvent::Stderr { data: err_buf })?;
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ExecutionSink for LocalTerminalSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        if self.should_emit_progress() {
            eprintln!("{}", render_progress_event(&event));
        }
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        if !self.quiet {
            let mut all = self.static_secrets.clone();
            if let Some(ref dyn_col) = self.dynamic_secrets {
                dyn_col.extend_into(&mut all);
            }
            let clean = if all.is_empty() {
                message
            } else {
                let refs: Vec<&str> = all.iter().map(String::as_str).collect();
                redact_secrets_with_base64(&message, &refs)
            };
            eprintln!("offrig: warning: {clean}");
        }
        Ok(())
    }

    async fn sync_complete(&mut self, sandbox: &str, stats: &SyncStats) -> Result<(), OffrigError> {
        if self.json_mode == Some(JsonMode::Stream) {
            emit_ndjson(&StreamEvent::SyncComplete {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                rig: self.rig.clone(),
                sandbox: sandbox.to_string(),
                sync: stats.clone(),
            })?;
        }
        Ok(())
    }

    async fn run_started(&mut self, run_id: u64, sandbox: &str) -> Result<(), OffrigError> {
        self.remote_command_started = true;
        if let Some(ref flag) = self.run_started_flag {
            flag.store(true, Ordering::Release);
        }
        if let Some(ref mut input) = self.deferred_input {
            input.activate();
        }
        if self.json_mode == Some(JsonMode::Stream) {
            emit_ndjson(&StreamEvent::RunStart {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                run_id,
                rig: self.rig.clone(),
                sandbox: sandbox.to_string(),
                argv: self.cmd.clone(),
            })?;
        }
        Ok(())
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        match self.json_mode {
            None => {
                if !self.quiet {
                    eprintln!("{}", format_oom_diagnostic(event));
                }
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                emit_ndjson(&StreamEvent::OomEvent {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    rig: self.rig.clone(),
                    sandbox: sandbox.to_string(),
                    event: event.clone(),
                })?;
            }
        }
        Ok(())
    }

    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        match self.json_mode {
            None => {
                if self.redact_streams {
                    let mut redacted = Vec::new();
                    self.stdout_redactor
                        .push(bytes, |chunk| redacted.extend_from_slice(chunk));
                    if !redacted.is_empty() {
                        self.stdout.write_all(&redacted).await?;
                        self.stdout.flush().await?;
                    }
                } else {
                    self.stdout.write_all(bytes).await?;
                    self.stdout.flush().await?;
                }
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                let mut text = String::new();
                {
                    let carry = &mut self.stdout_carry;
                    self.stdout_redactor.push(bytes, |chunk| {
                        let s = carry.push(chunk);
                        if !s.is_empty() {
                            text.push_str(&s);
                        }
                    });
                }
                if !text.is_empty() {
                    emit_ndjson(&StreamEvent::Stdout { data: text })?;
                }
            }
        }
        Ok(())
    }

    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        match self.json_mode {
            None => {
                if self.redact_streams {
                    let mut redacted = Vec::new();
                    self.stderr_redactor
                        .push(bytes, |chunk| redacted.extend_from_slice(chunk));
                    if !redacted.is_empty() {
                        self.stderr.write_all(&redacted).await?;
                        self.stderr.flush().await?;
                    }
                } else {
                    self.stderr.write_all(bytes).await?;
                    self.stderr.flush().await?;
                }
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                let mut text = String::new();
                {
                    let carry = &mut self.stderr_carry;
                    self.stderr_redactor.push(bytes, |chunk| {
                        let s = carry.push(chunk);
                        if !s.is_empty() {
                            text.push_str(&s);
                        }
                    });
                }
                if !text.is_empty() {
                    emit_ndjson(&StreamEvent::Stderr { data: text })?;
                }
            }
        }
        Ok(())
    }

    async fn writeback_complete(
        &mut self,
        sandbox: &str,
        stats: &WritebackStats,
    ) -> Result<(), OffrigError> {
        if self.json_mode == Some(JsonMode::Stream) {
            self.finish_streams().await?;
            emit_ndjson(&StreamEvent::WritebackComplete {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                rig: self.rig.clone(),
                sandbox: sandbox.to_string(),
                writeback: stats.clone(),
            })?;
        }
        Ok(())
    }
}

fn spawn_local_stdin_pump(
    io_cfg: RunIoConfig,
    stdin_closed: bool,
    use_pty: bool,
    tx: mpsc::Sender<RunInputControl>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !io_cfg.forward_local_stdin || stdin_closed {
        return None;
    }
    let (raw_tx, mut raw_rx) = mpsc::channel::<Vec<u8>>(STDIN_CHANNEL_CAPACITY);
    std::thread::spawn(move || {
        let mut local_stdin = io::stdin().lock();
        let mut buf = vec![0u8; STDIN_BUF_BYTES];
        loop {
            match local_stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Some(tokio::spawn(async move {
        while let Some(chunk) = raw_rx.recv().await {
            if tx.send(RunInputControl::Stdin(chunk)).await.is_err() {
                break;
            }
        }
        if !use_pty {
            let _ = tx.send(RunInputControl::StdinEof).await;
        }
    }))
}

fn spawn_local_sigwinch_pump(
    stdin_is_tty: bool,
    tx: mpsc::Sender<RunInputControl>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sigwinch) = signal(SignalKind::window_change()) else {
            return;
        };
        while sigwinch.recv().await.is_some() {
            let sz = query_terminal_size(stdin_is_tty);
            if tx
                .send(RunInputControl::ResizePty {
                    cols: sz.cols,
                    rows: sz.rows,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

fn spawn_lifecycle_signal_pump(
    run_started: Arc<AtomicBool>,
    use_pty: bool,
    print_notice: bool,
    tx: mpsc::Sender<RunInputControl>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            return;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            return;
        };
        let mut pre_start_signaled = false;
        let mut int_count: u8 = 0;
        let mut term_count: u8 = 0;

        loop {
            tokio::select! {
                _ = sigint.recv() => {
                    if !run_started.load(Ordering::Acquire) {
                        if pre_start_signaled {
                            break;
                        }
                        pre_start_signaled = true;
                        if tx
                            .send(RunInputControl::Signal {
                                signal: RunSignalKind::Int,
                                forced_abort: true,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    int_count = int_count.saturating_add(1);
                    let forced_abort = !use_pty && int_count >= 2;
                    if forced_abort && print_notice {
                        eprintln!("offrig: received second SIGINT; aborting Run");
                    }
                    if tx
                        .send(RunInputControl::Signal {
                            signal: RunSignalKind::Int,
                            forced_abort,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if forced_abort {
                        break;
                    }
                }
                _ = sigterm.recv() => {
                    if !run_started.load(Ordering::Acquire) {
                        if pre_start_signaled {
                            break;
                        }
                        pre_start_signaled = true;
                        if tx
                            .send(RunInputControl::Signal {
                                signal: RunSignalKind::Term,
                                forced_abort: true,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    term_count = term_count.saturating_add(1);
                    let forced_abort = term_count >= 2;
                    if forced_abort && print_notice {
                        eprintln!("offrig: received second SIGTERM; aborting Run");
                    }
                    if tx
                        .send(RunInputControl::Signal {
                            signal: RunSignalKind::Term,
                            forced_abort,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if forced_abort {
                        break;
                    }
                }
            }
        }
    })
}

/// Emit a JSON error envelope (and `--report-file` if requested) when a **Run**
/// fails before or during execution (`124`/`125`/`126`/`127`).
pub fn emit_error_report(
    json_mode: Option<JsonMode>,
    report_file: Option<&Path>,
    ctx: ErrorEnvelopeContext,
    err: &OffrigError,
) {
    let rig = ctx.rig.clone();
    let sandbox = ctx.sandbox.clone();
    let envelope = RunReport::error_envelope(ctx, err);

    if let Some(path) = report_file
        && let Err(write_err) = write_report_file_atomic(path, &envelope)
    {
        eprintln!("offrig: {write_err}");
    }

    match json_mode {
        Some(JsonMode::Summary) => {
            if let Ok(text) = serde_json::to_string_pretty(&envelope) {
                println!("{text}");
            }
        }
        Some(JsonMode::Stream) => {
            let _ = emit_ndjson(&StreamEvent::Error {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                exit_code: i32::from(err.exit_code()),
                rig,
                sandbox,
                error: ReportError {
                    code: err.error_code().to_string(),
                    message: err.to_string(),
                },
            });
        }
        None => {
            eprintln!("offrig: {err}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_failure_and_return(
    effective_rig: &str,
    args: &RunArgs,
    sandbox: Option<String>,
    sync: Option<SyncStats>,
    writeback: Option<WritebackStats>,
    duration_ms: u64,
    stdout: String,
    stderr: String,
    err: OffrigError,
) -> Result<RunExecutionResult, OffrigError> {
    let ctx = ErrorEnvelopeContext {
        rig: effective_rig.to_string(),
        sandbox,
        sync,
        writeback,
        duration_ms,
        include_streams: args.json == Some(JsonMode::Summary),
        stdout,
        stderr,
    };
    let report = RunReport::error_envelope(ctx.clone(), &err);
    emit_error_report(args.json, args.report_file.as_deref(), ctx, &err);
    Ok(RunExecutionResult {
        exit_code: err.exit_code(),
        report,
    })
}

fn should_allocate_pty(args: &RunArgs, io_cfg: RunIoConfig) -> bool {
    if args.no_tty || args.json.is_some() {
        return false;
    }
    if args.tty {
        return true;
    }
    io_cfg.stdin_is_tty && io_cfg.stdout_is_tty
}

fn apply_pty_term_defaults(env: &mut Vec<(String, String)>) {
    if !env.iter().any(|(k, _)| k == "TERM") {
        let term = std::env::var("TERM")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "xterm-256color".to_string());
        env.push(("TERM".to_string(), term));
    }
    if !env.iter().any(|(k, _)| k == "COLORTERM")
        && let Ok(ct) = std::env::var("COLORTERM")
        && !ct.is_empty()
    {
        env.push(("COLORTERM".to_string(), ct));
    }
}

fn query_terminal_size(stdin_is_tty: bool) -> PtySpec {
    if stdin_is_tty
        && let Ok(ws) = tcgetwinsize(raw_stdin())
        && ws.ws_col > 0
        && ws.ws_row > 0
    {
        return PtySpec {
            cols: ws.ws_col,
            rows: ws.ws_row,
        };
    }
    PtySpec { cols: 80, rows: 24 }
}

fn emit_ndjson(event: &StreamEvent) -> Result<(), OffrigError> {
    let line =
        serde_json::to_string(event).map_err(|err| OffrigError::ReportFile(err.to_string()))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------
// Foreground `offrig sandbox forward` (daemon + `--no-daemon`, ADR-0014)
// ---------------------------------------------------------------------------

/// Stop trigger for an active `offrig sandbox forward` hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardStopSignal {
    Interrupted,
    ClientDisconnected,
}

/// Sink receiving lifecycle events from [`execute_forward_core`].
#[async_trait]
pub trait ForwardSink: Send {
    async fn progress(&mut self, _event: ProgressEvent) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn warning(&mut self, message: String) -> Result<(), OffrigError>;
    async fn ready(
        &mut self,
        sandbox: &str,
        hold_cap_minutes: u64,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<(), OffrigError>;
    async fn closed(
        &mut self,
        sandbox: &str,
        reason: &str,
        hold_cap_minutes: Option<u64>,
    ) -> Result<(), OffrigError>;
}

/// Bridge adapting any `&mut dyn ForwardSink` to the narrow [`ProgressSink`] seam.
struct ForwardProgressSink<'a>(&'a mut dyn ForwardSink);

#[async_trait]
impl ProgressSink for ForwardProgressSink<'_> {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.0.progress(event).await
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.0.warning(message).await
    }

    async fn oom_event(&mut self, _sandbox: &str, _event: &OomEvent) -> Result<(), OffrigError> {
        Ok(())
    }
}

/// Local terminal / `--json` NDJSON sink for `offrig sandbox forward`.
pub struct LocalForwardSink {
    rig: String,
    json: bool,
}

impl LocalForwardSink {
    pub fn new(rig: impl Into<String>, json: bool) -> Self {
        Self {
            rig: rig.into(),
            json,
        }
    }

    pub fn should_emit_progress(&self) -> bool {
        !self.json
    }
}

#[async_trait]
impl ForwardSink for LocalForwardSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        if !self.json {
            eprintln!("{}", render_progress_event(&event));
        }
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        if !self.json {
            eprintln!("offrig: warning: {message}");
        }
        Ok(())
    }

    async fn ready(
        &mut self,
        sandbox: &str,
        hold_cap_minutes: u64,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<(), OffrigError> {
        if self.json {
            emit_forward_ndjson(&ForwardStreamEvent::ForwardReady {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                rig: self.rig.clone(),
                sandbox: sandbox.to_string(),
                hold_cap_minutes,
                forwards: forwards.to_vec(),
                reverses: reverses.to_vec(),
            })?;
        } else {
            let cap_desc = if hold_cap_minutes == 0 {
                "disabled".to_string()
            } else {
                format!("{hold_cap_minutes}m")
            };
            let mut stdout = io::stdout().lock();
            writeln!(
                stdout,
                "Forwarding ports for Sandbox `{sandbox}` (Hold cap: {cap_desc}):"
            )?;
            for line in format_tunnel_summary_lines(forwards, reverses) {
                writeln!(stdout, "{line}")?;
            }
            writeln!(stdout, "Press Ctrl-C to stop.")?;
            stdout.flush()?;
        }
        Ok(())
    }

    async fn closed(
        &mut self,
        sandbox: &str,
        reason: &str,
        hold_cap_minutes: Option<u64>,
    ) -> Result<(), OffrigError> {
        if self.json {
            emit_forward_ndjson(&ForwardStreamEvent::ForwardClosed {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                rig: self.rig.clone(),
                sandbox: sandbox.to_string(),
                reason: reason.to_string(),
                hold_cap_minutes,
            })?;
        } else if reason == "hold_cap_expired" {
            let mins = hold_cap_minutes.unwrap_or(0);
            eprintln!(
                "offrig: Hold cap expired ({mins}m) for Sandbox `{sandbox}`; closed tunnels \
                 (configure `[resources].hold_cap_minutes` or `idle_minutes`)."
            );
        } else {
            eprintln!("offrig: closed tunnels for Sandbox `{sandbox}` ({reason}).");
        }
        Ok(())
    }
}

fn emit_forward_ndjson(event: &ForwardStreamEvent) -> Result<(), OffrigError> {
    let line =
        serde_json::to_string(event).map_err(|err| OffrigError::ReportFile(err.to_string()))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

/// Build a [`DaemonForwardRequest`] after resolving `[run].ports` ∪ `-p` / `-R`.
pub fn build_daemon_forward_request(
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    rig: &str,
    cli_ports: &[String],
    cli_reverse_ports: &[String],
    no_ports: bool,
    json: bool,
) -> Result<DaemonForwardRequest, OffrigError> {
    build_daemon_forward_request_with_cli(
        cfg,
        layout,
        rig,
        None,
        cli_ports,
        cli_reverse_ports,
        no_ports,
        json,
    )
}

/// Same as [`build_daemon_forward_request`], carrying an optional CLI `--rig` override.
#[allow(clippy::too_many_arguments)]
pub fn build_daemon_forward_request_with_cli(
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    rig: &str,
    cli_rig: Option<&str>,
    cli_ports: &[String],
    cli_reverse_ports: &[String],
    no_ports: bool,
    json: bool,
) -> Result<DaemonForwardRequest, OffrigError> {
    let _rig_cfg = cfg.validate_run_activation_with_cli(rig, cli_rig)?;
    let (forward_ports, reverse_ports) =
        resolve_tunnel_specs(&cfg.run.ports, cli_ports, cli_reverse_ports, no_ports)?;
    if forward_ports.is_empty() && reverse_ports.is_empty() {
        return Err(OffrigError::Cli(
            "no ports configured to forward; pass `-p` / `-R` or configure `[run].ports` in `offrig.toml`"
                .to_string(),
        ));
    }
    Ok(DaemonForwardRequest {
        layout: layout.clone(),
        config: cfg.clone(),
        rig: rig.to_string(),
        cli_rig_override: cli_rig.is_some(),
        provider_env: ProviderRuntimeEnv::from_process_env(),
        forward_ports,
        reverse_ports,
        json,
    })
}

/// Execute `offrig sandbox forward` core (used identically by `DaemonServer` and `--no-daemon`).
pub async fn execute_forward_core(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonForwardRequest,
    stop_rx: mpsc::Receiver<ForwardStopSignal>,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    execute_forward_core_inner(
        ProviderRef::Borrowed(provider),
        pool,
        req,
        stop_rx,
        ProgressTiming::default(),
        sink,
    )
    .await
}

/// Owned-provider variant of [`execute_forward_core`] binding the owning `Provider` onto
/// any acquired [`PooledSlot`].
pub async fn execute_forward_core_with_owned_provider(
    provider: Arc<dyn Provider>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonForwardRequest,
    stop_rx: mpsc::Receiver<ForwardStopSignal>,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    execute_forward_core_inner(
        ProviderRef::Owned(provider),
        pool,
        req,
        stop_rx,
        ProgressTiming::default(),
        sink,
    )
    .await
}

/// Same as [`execute_forward_core`] with injectable [`ProgressTiming`].
pub async fn execute_forward_core_with_timing(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonForwardRequest,
    stop_rx: mpsc::Receiver<ForwardStopSignal>,
    timing: ProgressTiming,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    execute_forward_core_inner(
        ProviderRef::Borrowed(provider),
        pool,
        req,
        stop_rx,
        timing,
        sink,
    )
    .await
}

async fn execute_forward_core_inner(
    provider_ref: ProviderRef<'_>,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonForwardRequest,
    mut stop_rx: mpsc::Receiver<ForwardStopSignal>,
    timing: ProgressTiming,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    let provider = provider_ref.as_provider();
    if req.forward_ports.is_empty() && req.reverse_ports.is_empty() {
        return Err(OffrigError::Cli(
            "no ports configured to forward; pass `-p` / `-R` or configure `[run].ports` in `offrig.toml`"
                .to_string(),
        ));
    }

    let rig_cfg = req.config.validate_run_activation_with_cli(
        &req.rig,
        req.cli_rig_override.then_some(req.rig.as_str()),
    )?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(&req.provider_env);
    let policy =
        effective_supervisor_runtime_policy(&req.config, &rig_cfg, provider, pool.is_some());

    if let Some(ref p) = pool
        && provider.uses_client_idle_stop()
    {
        p.wait_idle_stops_for_worktree_with_credential(
            &req.rig,
            &endpoint_fp,
            p.credential_tag(&req.provider_env),
            &req.layout.worktree_hash,
        )
        .await;
    }

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(req.layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?;

    let Some(sandbox) = existing.into_iter().next() else {
        return Err(OffrigError::Provider(ProviderError::SandboxNotFound(
            format!(
                "no persistent Sandbox exists for Worktree `{}` (run a command first to create one)",
                req.layout.root.display()
            ),
        )));
    };

    if sandbox.state != SandboxState::Running {
        let phase = if sandbox.state == SandboxState::Archived {
            ProgressPhase::UnarchiveSandbox
        } else {
            ProgressPhase::StartSandbox
        };
        run_phase_with_heartbeat(
            &mut ForwardProgressSink(sink),
            phase,
            Some(sandbox.name.clone()),
            Duration::ZERO,
            timing.heartbeat,
            async {
                provider
                    .start_sandbox(&sandbox.id)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await?;
    }

    // Pin the slot against concurrent `evict_idle` during setup until `acquire_leases`
    // takes over via `active_tunnels() > 0`.
    let (slot, setup_run_guard, session, tunnels, sandbox_key) = if let Some(ref p) = pool {
        let (slot, setup_guard) = p
            .get_or_create_slot_for_run_with_credential(
                &req.rig,
                &endpoint_fp,
                p.credential_tag(&req.provider_env),
                &sandbox.id.0,
                &req.layout.worktree_hash,
            )
            .await;
        if let Some(arc) = provider_ref.cloned_arc() {
            slot.set_provider(arc);
        }
        if provider.uses_client_idle_stop() {
            let eff_idle = req.config.effective_idle_minutes(&rig_cfg);
            slot.configure_client_idle_stop(p.client_idle_duration(eff_idle))
                .await;
        } else {
            slot.configure_client_idle_stop(None).await;
        }
        let (mut sess, was_reused) = if let Some(warm) = slot.try_get_warm_session().await {
            (warm, true)
        } else {
            run_phase_with_heartbeat(
                &mut ForwardProgressSink(sink),
                ProgressPhase::BootstrapWorker,
                None,
                timing.grace,
                timing.heartbeat,
                slot.get_or_connect(provider, &sandbox.id),
            )
            .await?
        };
        if let Err(err) = sess.configure_runtime(policy.clone()).await {
            let err: OffrigError = err.into();
            if was_reused && is_reconnectable_transport_error(&err) {
                sess = run_phase_with_heartbeat(
                    &mut ForwardProgressSink(sink),
                    ProgressPhase::BootstrapWorker,
                    None,
                    timing.grace,
                    timing.heartbeat,
                    slot.reconnect_after_transport_error(provider, &sandbox.id, &sess),
                )
                .await?;
                sess.configure_runtime(policy.clone()).await?;
            } else {
                return Err(err);
            }
        }
        let key = slot.sandbox_key();
        (Some(slot), Some(setup_guard), sess, p.tunnels(), key)
    } else {
        let local_tunnels = TunnelManager::new();
        let key = format!("{}:{}:{}", req.rig, endpoint_fp, sandbox.id.0);
        let git_prov: Arc<dyn GitCredentialProvider> = wrap_git_credential_provider_with_tainter(
            Arc::new(LocalGitCredentialProvider::new(
                &req.config.git.credential_hosts,
                req.json,
            )),
            provider,
            &sandbox.id,
        );
        let handler =
            SessionClientInboundHandler::new(key.clone(), git_prov, Arc::clone(&local_tunnels));
        let sess = run_phase_with_heartbeat(
            &mut ForwardProgressSink(sink),
            ProgressPhase::BootstrapWorker,
            None,
            timing.grace,
            timing.heartbeat,
            connect_worker_session_with_handler(provider, &sandbox.id, handler),
        )
        .await?;
        if let Err(err) = sess.configure_runtime(policy.clone()).await {
            let _ = sess.shutdown().await;
            return Err(err.into());
        }
        (None, None, sess, local_tunnels, key)
    };

    let leases = match tunnels
        .acquire_leases(
            sandbox_key.clone(),
            Arc::clone(&session),
            &req.forward_ports,
            &req.reverse_ports,
        )
        .await
    {
        Ok(leases) => leases,
        Err(err) => {
            if slot.is_none() {
                let _ = session.shutdown().await;
            }
            return Err(err);
        }
    };
    drop(setup_run_guard);

    if let Err(err) = sink
        .ready(
            &sandbox.name,
            policy.hold_cap_minutes,
            leases.forwards(),
            leases.reverses(),
        )
        .await
    {
        leases.release().await;
        if slot.is_none() {
            let _ = session.shutdown().await;
        }
        return Err(err);
    }

    let wait_fut = async {
        tokio::select! {
            sig = stop_rx.recv() => {
                match sig {
                    Some(ForwardStopSignal::Interrupted) => ("interrupted", None),
                    Some(ForwardStopSignal::ClientDisconnected) | None => ("client_disconnected", None),
                }
            }
            res = session.await_hold_cap() => {
                match res {
                    Ok(HoldCapOutcome::Expired { hold_cap_minutes }) => {
                        ("hold_cap_expired", Some(hold_cap_minutes))
                    }
                    Ok(HoldCapOutcome::Released) => ("released", None),
                    Err(_) => ("session_closed", None),
                }
            }
        }
    };
    let (reason, hold_cap_opt) = if slot.is_none() {
        crate::provider::run_with_lease_refresh(provider, &sandbox.id, req.json, wait_fut).await
    } else {
        wait_fut.await
    };

    leases.release().await;
    if slot.is_none() {
        let _ = session.shutdown().await;
    }

    let _ = sink.closed(&sandbox.name, reason, hold_cap_opt).await;
    Ok(())
}

/// Execute `offrig sandbox forward` directly against a `Provider` (`--no-daemon`).
#[allow(clippy::too_many_arguments)]
pub async fn forward_with_provider(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    rig: &str,
    cli_rig: Option<&str>,
    cli_ports: &[String],
    cli_reverse_ports: &[String],
    no_ports: bool,
    json: bool,
) -> Result<bool, OffrigError> {
    let req = build_daemon_forward_request_with_cli(
        cfg,
        layout,
        rig,
        cli_rig,
        cli_ports,
        cli_reverse_ports,
        no_ports,
        json,
    )?;
    let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(4);
    let interrupted = Arc::new(AtomicBool::new(false));
    let _sig_task = AbortTaskGuard(spawn_forward_signal_pump(stop_tx, Arc::clone(&interrupted)));
    let mut sink = LocalForwardSink::new(rig, json);
    let res = execute_forward_core(provider, None, req, stop_rx, &mut sink).await;
    drop(_sig_task);
    res.map(|()| interrupted.load(Ordering::Acquire))
}

/// Proxy `offrig sandbox forward` over an already-connected `daemon.sock` stream.
pub async fn forward_via_daemon_stream(
    stream: UnixStream,
    req: DaemonForwardRequest,
) -> Result<bool, OffrigError> {
    let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(4);
    let interrupted = Arc::new(AtomicBool::new(false));
    let _sig_task = AbortTaskGuard(spawn_forward_signal_pump(stop_tx, Arc::clone(&interrupted)));
    let mut sink = LocalForwardSink::new(req.rig.clone(), req.json);
    let res = forward_via_daemon_stream_with_sink(stream, req, stop_rx, &mut sink).await;
    drop(_sig_task);
    res.map(|()| interrupted.load(Ordering::Acquire))
}

/// Deterministic test seam for `forward_via_daemon_stream` accepting a custom stop channel
/// and [`ForwardSink`].
pub async fn forward_via_daemon_stream_with_sink(
    stream: UnixStream,
    req: DaemonForwardRequest,
    mut stop_rx: mpsc::Receiver<ForwardStopSignal>,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));

    {
        let mut w = writer.lock().await;
        write_ipc_control(&mut *w, &DaemonRequest::Forward(Box::new(req)), &limits).await?;
    }

    let writer_for_stop = Arc::clone(&writer);
    let stop_limits = limits.clone();
    let stop_task = AbortTaskGuard(tokio::spawn(async move {
        if stop_rx.recv().await.is_some() {
            let mut w = writer_for_stop.lock().await;
            let _ =
                write_ipc_control(&mut *w, &DaemonClientControl::StopForward, &stop_limits).await;
        }
    }));

    let mut result = Ok(());
    while let Some((kind, payload)) = read_ipc_envelope(&mut reader, &limits).await? {
        if kind != IPC_KIND_CONTROL {
            continue;
        }
        let ev: DaemonEvent = rmp_serde::from_slice(&payload)
            .map_err(|err| OffrigError::Sync(format!("malformed DaemonEvent frame: {err}")))?;
        match ev {
            DaemonEvent::Progress { event } => {
                sink.progress(event).await?;
            }
            DaemonEvent::Warning { message } => {
                sink.warning(message).await?;
            }
            DaemonEvent::ForwardReady {
                sandbox,
                hold_cap_minutes,
                forwards,
                reverses,
            } => {
                sink.ready(&sandbox, hold_cap_minutes, &forwards, &reverses)
                    .await?;
            }
            DaemonEvent::ForwardClosed {
                sandbox,
                reason,
                hold_cap_minutes,
            } => {
                sink.closed(&sandbox, &reason, hold_cap_minutes).await?;
                break;
            }
            DaemonEvent::Error {
                kind,
                exit_code,
                code,
                message,
                writeback,
                remote_exit_code,
                ..
            } => {
                result = Err(reconstruct_ipc_error(
                    kind,
                    &code,
                    exit_code,
                    message,
                    writeback.map(|w| w.conflicts).unwrap_or_default(),
                    remote_exit_code,
                ));
                break;
            }
            _ => {}
        }
    }

    drop(stop_task);
    result
}

fn spawn_forward_signal_pump(
    tx: mpsc::Sender<ForwardStopSignal>,
    interrupted: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
            return;
        };
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            return;
        };
        tokio::select! {
            _ = sigint.recv() => {
                interrupted.store(true, Ordering::Release);
                let _ = tx.send(ForwardStopSignal::Interrupted).await;
            }
            _ = sigterm.recv() => {
                interrupted.store(true, Ordering::Release);
                let _ = tx.send(ForwardStopSignal::Interrupted).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deferred_local_input_activates_only_on_run_started_and_sends_resize_pty() {
        let (tx, mut rx) = mpsc::channel::<RunInputControl>(8);
        let io_cfg = RunIoConfig {
            stdin_is_tty: true,
            stdout_is_tty: true,
            forward_local_stdin: false,
        };
        let deferred = DeferredLocalInput::new(LocalInputActivationConfig {
            io_cfg,
            stdin_closed: true,
            use_pty: true,
            input_tx: tx,
        });
        let mut sink = LocalTerminalSink::new(
            None,
            "local",
            &["sh".to_string()],
            false,
            true, // suppress stderr output during unit test
            Some(deferred),
        );

        // Pre-run progress events must NOT activate raw terminal mode or input pumps.
        sink.progress(ProgressEvent::PhaseStarted {
            phase: ProgressPhase::BuildBaseSnapshot,
            detail: None,
        })
        .await
        .unwrap();
        assert!(!sink.deferred_input.as_ref().unwrap().is_active());
        assert!(!sink.remote_command_started);
        assert!(rx.try_recv().is_err());

        // `run_started` activates raw terminal / pumps and emits a fresh `ResizePty`.
        sink.run_started(1, "offrig-test-sb").await.unwrap();
        assert!(sink.remote_command_started);
        assert!(sink.deferred_input.as_ref().unwrap().is_active());
        let first_ctl = rx.try_recv().expect("expected ResizePty on RunStarted");
        assert!(matches!(
            first_ctl,
            RunInputControl::ResizePty { cols, rows } if cols > 0 && rows > 0
        ));

        // Deactivation tears down cleanly before finalize_run_output.
        sink.deactivate_input();
        assert!(!sink.deferred_input.as_ref().unwrap().is_active());
    }

    fn test_sandbox_info(id: &str, kind: SandboxKind, lock_hash: &str) -> SandboxInfo {
        SandboxInfo {
            id: SandboxId(id.to_string()),
            name: format!("offrig-{id}"),
            kind,
            state: SandboxState::Running,
            worktree_hash: "wt-hash-1234567890".to_string(),
            worktree_path: Some("/tmp/wt".to_string()),
            repo_id: Some("repo-1".to_string()),
            env_hash: "env-hash".to_string(),
            lock_hash: lock_hash.to_string(),
            applied_lock_hash: None,
            image: Some("offrig-base".to_string()),
            image_id: Some("snap-base".to_string()),
            arch: Some(crate::provider::TargetArch::X86_64),
            created_at: None,
            resources: ResourceSpec::default(),
            docker_mode: crate::config::DockerMode::Off,
            labels: BTreeMap::new(),
        }
    }

    fn test_oom_event(pid: u32, signal: i32, timestamp: &str) -> OomEvent {
        OomEvent {
            pid,
            comm: "worker-proc".to_string(),
            rss_bytes: 512 * 1024 * 1024,
            used_bytes: 900 * 1024 * 1024,
            limit_bytes: 1024 * 1024 * 1024,
            signal,
            trigger: offrig_protocol::OomTrigger::Hard,
            threshold_key: "resources.memory_guard_hard_pct".to_string(),
            timestamp: timestamp.to_string(),
            run_id: Some(7),
        }
    }

    #[test]
    fn evaluate_run_termination_covers_all_terminal_outcomes_and_writeback_gating() {
        let default_ctx = WritebackGateContext {
            has_pty: false,
            ro: false,
            has_pull_globs: false,
        };

        // 1. Normal completion (exit 0 and non-zero exit) executes Write-back (ADR-0004).
        for exit_code in [0, 7] {
            let out = evaluate_run_termination(
                RunTermination::Completed {
                    complete: offrig_protocol::RunComplete {
                        exit_code,
                        signal: None,
                        peak_memory_bytes: Some(1234),
                        cpu_ms: Some(55),
                        oom_events: Vec::new(),
                    },
                    live_oom_events: Vec::new(),
                    forwarded_interrupt: false,
                },
                default_ctx,
            );
            match out {
                PostRunOutcome::Complete {
                    exit_code: ec,
                    signal,
                    peak_memory_bytes,
                    cpu_ms,
                    oom_events,
                    newly_discovered_oom_events,
                    writeback,
                } => {
                    assert_eq!(ec, exit_code);
                    assert_eq!(signal, None);
                    assert_eq!(peak_memory_bytes, Some(1234));
                    assert_eq!(cpu_ms, Some(55));
                    assert!(oom_events.is_empty());
                    assert!(newly_discovered_oom_events.is_empty());
                    assert_eq!(writeback, WritebackDecision::Execute);
                }
                other => panic!("expected Complete, got {other:?}"),
            }
        }

        // 2. OOM takes precedence over fatal signal (`ADR-0014`) and deduplicates live + complete.
        let oom = test_oom_event(4242, 9, "2026-12-01T12:00:00Z");
        let out = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 137,
                    signal: Some(9),
                    peak_memory_bytes: Some(999),
                    cpu_ms: Some(10),
                    oom_events: vec![oom.clone()],
                },
                live_oom_events: vec![oom.clone()],
                forwarded_interrupt: true,
            },
            WritebackGateContext {
                has_pty: false,
                ro: true,
                has_pull_globs: false,
            },
        );
        match out {
            PostRunOutcome::Complete {
                exit_code,
                signal,
                oom_events,
                newly_discovered_oom_events,
                writeback,
                ..
            } => {
                assert_eq!(exit_code, 137);
                assert_eq!(signal, Some(9));
                assert_eq!(oom_events.len(), 1);
                assert!(newly_discovered_oom_events.is_empty());
                assert_eq!(
                    writeback,
                    WritebackDecision::Skip(WritebackSkipReason::OomKilled)
                );
            }
            other => panic!("expected Complete with OomKilled, got {other:?}"),
        }

        // 3. Fatal signal without OOM skips with RemoteSignal.
        let out = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 137,
                    signal: Some(9),
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: true,
            },
            default_ctx,
        );
        assert!(matches!(
            out,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Skip(WritebackSkipReason::RemoteSignal),
                ..
            }
        ));

        // 4. Non-PTY forwarded interrupt with non-zero exit skips with SignalInterrupt,
        //    while exit 0 or PTY mode still executes Write-back.
        let non_pty_nonzero = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 130,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: true,
            },
            default_ctx,
        );
        assert!(matches!(
            non_pty_nonzero,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Skip(WritebackSkipReason::SignalInterrupt),
                ..
            }
        ));

        let non_pty_zero = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: true,
            },
            default_ctx,
        );
        assert!(matches!(
            non_pty_zero,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Execute,
                ..
            }
        ));

        let pty_nonzero = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 130,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: true,
            },
            WritebackGateContext {
                has_pty: true,
                ro: false,
                has_pull_globs: false,
            },
        );
        assert!(matches!(
            pty_nonzero,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Execute,
                ..
            }
        ));

        // 5. Read-only without `--pull` skips with ReadOnly; `--ro --pull` executes.
        let ro_no_pull = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: false,
            },
            WritebackGateContext {
                has_pty: false,
                ro: true,
                has_pull_globs: false,
            },
        );
        assert!(matches!(
            ro_no_pull,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Skip(WritebackSkipReason::ReadOnly),
                ..
            }
        ));

        let ro_with_pull = evaluate_run_termination(
            RunTermination::Completed {
                complete: offrig_protocol::RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                forwarded_interrupt: false,
            },
            WritebackGateContext {
                has_pty: false,
                ro: true,
                has_pull_globs: true,
            },
        );
        assert!(matches!(
            ro_with_pull,
            PostRunOutcome::Complete {
                writeback: WritebackDecision::Execute,
                ..
            }
        ));
    }

    // -----------------------------------------------------------------------
    // End-to-end `execute_run_core` tests covering unified cleanup, `--isolated`,
    // OOM deduplication, signal abort, and Write-back gating for every outcome.
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    enum MockRunBehavior {
        Complete {
            complete: RunComplete,
            live_oom_events: Vec<OomEvent>,
            stdout_chunks: Vec<Vec<u8>>,
        },
        WaitForever {
            live_oom_events: Vec<OomEvent>,
        },
        DropWithoutComplete,
    }

    struct LifecycleRecorder {
        events: std::sync::Mutex<Vec<&'static str>>,
        signals: std::sync::Mutex<Vec<RunSignalKind>>,
        session_closed: tokio::sync::Notify,
        session_closed_flag: AtomicBool,
        run_entered: tokio::sync::Notify,
        run_entered_flag: AtomicBool,
    }

    impl LifecycleRecorder {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: std::sync::Mutex::new(Vec::new()),
                signals: std::sync::Mutex::new(Vec::new()),
                session_closed: tokio::sync::Notify::new(),
                session_closed_flag: AtomicBool::new(false),
                run_entered: tokio::sync::Notify::new(),
                run_entered_flag: AtomicBool::new(false),
            })
        }

        fn record(&self, event: &'static str) {
            self.events.lock().unwrap().push(event);
        }

        fn events(&self) -> Vec<&'static str> {
            self.events.lock().unwrap().clone()
        }

        fn signals(&self) -> Vec<RunSignalKind> {
            self.signals.lock().unwrap().clone()
        }

        async fn wait_run_entered(&self) {
            if self.run_entered_flag.load(Ordering::Acquire) {
                return;
            }
            self.run_entered.notified().await;
        }

        async fn wait_session_closed(&self) {
            if self.session_closed_flag.load(Ordering::Acquire) {
                return;
            }
            tokio::time::timeout(Duration::from_secs(2), self.session_closed.notified())
                .await
                .expect("expected unpooled WorkerSession to shut down promptly");
        }
    }

    struct LifecycleWorkerHandler {
        behavior: MockRunBehavior,
        recorder: Arc<LifecycleRecorder>,
    }

    impl offrig_protocol::WorkerHandler for LifecycleWorkerHandler {
        fn server_hello(&self) -> offrig_protocol::ServerHello {
            offrig_protocol::ServerHello {
                protocol_version: offrig_protocol::PROTOCOL_VERSION,
                worker_version: "0.1.0-test".to_string(),
                arch: "x86_64".to_string(),
                pid: 1,
                manifest_digest: None,
                git_manifest_digest: None,
                applied_lock_hash: None,
                started_marker_ns: 0,
            }
        }

        fn handle_configure_runtime(
            &self,
            _policy: offrig_protocol::RuntimePolicy,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), offrig_protocol::ErrorFrame>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async { Ok(()) })
        }

        fn handle_reverse_forward_bind(
            &self,
            _bind_id: u64,
            _remote_port: u16,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), offrig_protocol::ErrorFrame>>
                    + Send
                    + '_,
            >,
        > {
            self.recorder.record("tunnel_acquired");
            Box::pin(async { Ok(()) })
        }

        fn handle_reverse_forward_unbind(
            &self,
            _bind_id: u64,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), offrig_protocol::ErrorFrame>>
                    + Send
                    + '_,
            >,
        > {
            self.recorder.record("tunnel_released");
            Box::pin(async { Ok(()) })
        }

        fn handle_writeback_plan(
            &self,
            _req: offrig_protocol::WritebackPlanRequest,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            offrig_protocol::WritebackPlanResponse,
                            offrig_protocol::ErrorFrame,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            self.recorder.record("writeback_plan");
            Box::pin(async {
                Ok(offrig_protocol::WritebackPlanResponse {
                    changes: Vec::new(),
                })
            })
        }

        fn handle_run_signal(
            &self,
            _run_id: u64,
            signal: RunSignalKind,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), offrig_protocol::ErrorFrame>>
                    + Send
                    + '_,
            >,
        > {
            self.recorder.signals.lock().unwrap().push(signal);
            Box::pin(async { Ok(()) })
        }

        fn handle_run(
            &self,
            _req: RunStart,
            _stdin: offrig_protocol::RunStdinReader,
            mut responder: offrig_protocol::RunResponder,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            let behavior = self.behavior.clone();
            let recorder = Arc::clone(&self.recorder);
            Box::pin(async move {
                recorder.run_entered_flag.store(true, Ordering::Release);
                recorder.run_entered.notify_waiters();
                match behavior {
                    MockRunBehavior::Complete {
                        complete,
                        live_oom_events,
                        stdout_chunks,
                    } => {
                        for chunk in stdout_chunks {
                            let _ = responder.send_stdout(&chunk).await;
                        }
                        for ev in &live_oom_events {
                            let _ = responder.send_oom_event(ev).await;
                        }
                        let _ = responder.finish(complete).await;
                    }
                    MockRunBehavior::WaitForever { live_oom_events } => {
                        for ev in &live_oom_events {
                            let _ = responder.send_oom_event(ev).await;
                        }
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            recorder.session_closed.notified(),
                        )
                        .await;
                    }
                    MockRunBehavior::DropWithoutComplete => {
                        drop(responder);
                    }
                }
            })
        }

        fn on_session_close(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            let recorder = Arc::clone(&self.recorder);
            Box::pin(async move {
                recorder.record("session_closed");
                recorder.session_closed_flag.store(true, Ordering::Release);
                recorder.session_closed.notify_waiters();
            })
        }
    }

    struct LifecycleMockProvider {
        persistent_sandbox: SandboxInfo,
        isolated_sandbox: SandboxInfo,
        behavior: MockRunBehavior,
        recorder: Arc<LifecycleRecorder>,
        fail_start_sandbox: bool,
        start_sandbox_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
        deleted_notify: Option<Arc<tokio::sync::Notify>>,
        deleted_sandboxes: std::sync::Mutex<Vec<SandboxId>>,
    }

    impl LifecycleMockProvider {
        fn new(
            worktree_hash: &str,
            behavior: MockRunBehavior,
            recorder: Arc<LifecycleRecorder>,
        ) -> Self {
            let mut persistent = test_sandbox_info("sb-persist", SandboxKind::Sandbox, "");
            persistent.worktree_hash = worktree_hash.to_string();
            let mut isolated = test_sandbox_info("sb-isolated", SandboxKind::Isolated, "");
            isolated.worktree_hash = worktree_hash.to_string();
            Self {
                persistent_sandbox: persistent,
                isolated_sandbox: isolated,
                behavior,
                recorder,
                fail_start_sandbox: false,
                start_sandbox_gate: None,
                deleted_notify: None,
                deleted_sandboxes: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn deleted(&self) -> Vec<SandboxId> {
            self.deleted_sandboxes.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl Provider for LifecycleMockProvider {
        async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
            Ok(RigCapabilities {
                arch: crate::provider::TargetArch::X86_64,
                runtime_kind: crate::provider::ContainerRuntimeKind::Docker,
                runtime_version: Some("mock".to_string()),
                rootless: Some(false),
                max_cpu: None,
                max_memory_mib: None,
                max_disk_mib: None,
                supports_resize: true,
                supports_live_snapshot: true,
                supports_shared_snapshots: true,
                supports_dind: false,
                supports_host_docker: false,
            })
        }

        async fn lookup_base_snapshot(
            &self,
            _spec: &crate::provider::BaseSnapshotSpec,
        ) -> Result<Option<SnapshotRef>, ProviderError> {
            Ok(None)
        }

        async fn ensure_base_snapshot(
            &self,
            _spec: &crate::provider::BaseSnapshotSpec,
        ) -> Result<SnapshotRef, ProviderError> {
            Ok(SnapshotRef {
                id: crate::provider::SnapshotId("snap-base".to_string()),
                tag: "offrig-base".to_string(),
                env_hash: "env-hash".to_string(),
                arch: crate::provider::TargetArch::X86_64,
            })
        }

        async fn capture_snapshot(
            &self,
            _sandbox_id: &SandboxId,
            _meta: &crate::provider::SnapshotMeta,
        ) -> Result<SnapshotRef, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "capture_snapshot".into(),
            })
        }

        async fn list_snapshots(
            &self,
            _filter: &crate::provider::SnapshotFilter,
        ) -> Result<Vec<crate::provider::SnapshotInfo>, ProviderError> {
            Ok(Vec::new())
        }

        async fn delete_snapshot(
            &self,
            _id: &crate::provider::SnapshotId,
        ) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn create_sandbox(
            &self,
            req: &CreateSandboxReq,
        ) -> Result<SandboxInfo, ProviderError> {
            match req.kind {
                SandboxKind::Isolated => Ok(self.isolated_sandbox.clone()),
                _ => Ok(self.persistent_sandbox.clone()),
            }
        }

        async fn start_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            if let Some((ref entered, ref gate)) = self.start_sandbox_gate {
                let wait = gate.notified();
                tokio::pin!(wait);
                wait.as_mut().enable();
                entered.notify_waiters();
                wait.await;
            }
            if self.fail_start_sandbox {
                return Err(ProviderError::Transport("start_sandbox failed".to_string()));
            }
            Ok(())
        }

        async fn stop_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
            self.deleted_sandboxes.lock().unwrap().push(id.clone());
            if let Some(ref notify) = self.deleted_notify {
                notify.notify_waiters();
            }
            Ok(())
        }

        async fn resize_sandbox(
            &self,
            _id: &SandboxId,
            _resources: &ResourceSpec,
        ) -> Result<SandboxInfo, ProviderError> {
            Ok(self.persistent_sandbox.clone())
        }

        async fn list_sandboxes(
            &self,
            _filter: &SandboxFilter,
        ) -> Result<Vec<SandboxInfo>, ProviderError> {
            Ok(vec![self.persistent_sandbox.clone()])
        }

        async fn open_worker_stream(
            &self,
            _id: &SandboxId,
        ) -> Result<crate::provider::BoxedStream, ProviderError> {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let handler = Arc::new(LifecycleWorkerHandler {
                behavior: self.behavior.clone(),
                recorder: Arc::clone(&self.recorder),
            });
            tokio::spawn(async move {
                let _ = offrig_protocol::WorkerServer::serve(
                    server_io,
                    handler,
                    ProtocolLimits::default(),
                )
                .await;
            });
            Ok(Box::pin(client_io))
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        sandbox_acquired_calls: Vec<(SandboxId, bool)>,
        oom_seen_notify: Option<Arc<tokio::sync::Notify>>,
        writeback_stats: Vec<WritebackStats>,
        fail_on_run_started: bool,
        fail_on_stdout: bool,
        fail_on_writeback_complete: bool,
    }

    #[async_trait]
    impl ExecutionSink for RecordingSink {
        async fn sandbox_acquired(
            &mut self,
            sandbox: &SandboxInfo,
            is_ephemeral: bool,
        ) -> Result<(), OffrigError> {
            self.sandbox_acquired_calls
                .push((sandbox.id.clone(), is_ephemeral));
            Ok(())
        }

        async fn warning(&mut self, _message: String) -> Result<(), OffrigError> {
            Ok(())
        }

        async fn sync_complete(
            &mut self,
            _sandbox: &str,
            _stats: &SyncStats,
        ) -> Result<(), OffrigError> {
            Ok(())
        }

        async fn run_started(&mut self, _run_id: u64, _sandbox: &str) -> Result<(), OffrigError> {
            if self.fail_on_run_started {
                return Err(OffrigError::Sync("run_started sink failure".to_string()));
            }
            Ok(())
        }

        async fn oom_event(
            &mut self,
            _sandbox: &str,
            _event: &OomEvent,
        ) -> Result<(), OffrigError> {
            if let Some(ref notify) = self.oom_seen_notify {
                notify.notify_waiters();
            }
            Ok(())
        }

        async fn stdout(&mut self, _bytes: &[u8]) -> Result<(), OffrigError> {
            if self.fail_on_stdout {
                return Err(OffrigError::Sync("stdout sink failure".to_string()));
            }
            Ok(())
        }

        async fn stderr(&mut self, _bytes: &[u8]) -> Result<(), OffrigError> {
            Ok(())
        }

        async fn writeback_complete(
            &mut self,
            _sandbox: &str,
            stats: &WritebackStats,
        ) -> Result<(), OffrigError> {
            self.writeback_stats.push(stats.clone());
            if self.fail_on_writeback_complete {
                return Err(OffrigError::Sync(
                    "writeback_complete sink failure".to_string(),
                ));
            }
            Ok(())
        }
    }

    struct TestTempDir(std::path::PathBuf);

    impl TestTempDir {
        fn new() -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("offrig-runner-test-{}-{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn build_test_run_request(
        worktree: &Path,
        isolated: bool,
        ro: bool,
        with_reverse_tunnel: bool,
    ) -> (WorktreeLayout, DaemonRunRequest) {
        std::fs::write(worktree.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();
        let cfg = ResolvedConfig::load_with_env(worktree, |k| {
            (k == crate::config::ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
        })
        .unwrap();
        let layout = WorktreeLayout::discover(worktree).unwrap();
        let args = RunArgs {
            rig: None,
            env: Vec::new(),
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: if with_reverse_tunnel {
                vec!["18080:18080".to_string()]
            } else {
                Vec::new()
            },
            no_ports: false,
            json: None,
            report_file: None,
            tty: false,
            no_tty: true,
            isolated,
            recreate: false,
            ro,
            pull: Vec::new(),
            conflict: None,
            no_daemon: true,
        };
        let io_cfg = RunIoConfig {
            stdin_is_tty: false,
            stdout_is_tty: false,
            forward_local_stdin: false,
        };
        let req = build_daemon_run_request(
            &cfg,
            &layout,
            &args,
            &["true".to_string()],
            io_cfg,
            true, // skip pre-run sync; tests focus on active-Run termination, cleanup & Write-back gating
        )
        .unwrap();
        (layout, req)
    }

    #[tokio::test]
    async fn execute_run_core_normal_completion_releases_tunnels_runs_writeback_and_shuts_down() {
        let tmp = TestTempDir::new();
        let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
        let recorder = LifecycleRecorder::new();
        let provider = LifecycleMockProvider::new(
            &layout.worktree_hash,
            MockRunBehavior::Complete {
                complete: RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: Some(4096),
                    cpu_ms: Some(12),
                    oom_events: Vec::new(),
                },
                live_oom_events: Vec::new(),
                stdout_chunks: Vec::new(),
            },
            Arc::clone(&recorder),
        );
        let (_tx, rx) = mpsc::channel(4);
        let mut sink = RecordingSink::default();

        let res = execute_run_core(&provider, None, req, rx, &mut sink)
            .await
            .expect("normal completion should succeed");
        recorder.wait_session_closed().await;

        assert_eq!(res.exit_code, 0);
        assert_eq!(
            res.report
                .writeback
                .as_ref()
                .and_then(|w| w.skipped_reason.as_deref()),
            None
        );
        assert_eq!(
            recorder.events(),
            vec![
                "tunnel_acquired",
                "tunnel_released",
                "writeback_plan",
                "session_closed",
            ]
        );
        assert!(provider.deleted().is_empty());
        assert_eq!(
            sink.sandbox_acquired_calls,
            vec![(SandboxId("sb-persist".to_string()), false)]
        );
    }

    #[tokio::test]
    async fn execute_run_core_forced_abort_sends_kill_skips_writeback_and_cleans_up() {
        let tmp = TestTempDir::new();
        let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
        let recorder = LifecycleRecorder::new();
        let live_oom = test_oom_event(99, 9, "2026-12-01T12:00:00Z");
        let provider = LifecycleMockProvider::new(
            &layout.worktree_hash,
            MockRunBehavior::WaitForever {
                live_oom_events: vec![live_oom],
            },
            Arc::clone(&recorder),
        );
        let (tx, rx) = mpsc::channel(4);
        let oom_seen = Arc::new(tokio::sync::Notify::new());
        let oom_seen_for_sig = Arc::clone(&oom_seen);
        tokio::spawn(async move {
            oom_seen_for_sig.notified().await;
            let _ = tx
                .send(RunInputControl::Signal {
                    signal: RunSignalKind::Int,
                    forced_abort: true,
                })
                .await;
        });
        let mut sink = RecordingSink {
            oom_seen_notify: Some(oom_seen),
            ..Default::default()
        };

        let res = execute_run_core(&provider, None, req, rx, &mut sink)
            .await
            .expect("forced abort produces RunExecutionResult");
        recorder.wait_session_closed().await;

        assert_eq!(res.exit_code, 130);
        assert_eq!(res.report.signal, Some(2));
        assert_eq!(res.report.telemetry.oom_events.len(), 1);
        assert_eq!(
            res.report
                .writeback
                .as_ref()
                .and_then(|w| w.skipped_reason.as_deref()),
            Some("signal_abort")
        );
        assert_eq!(recorder.signals(), vec![RunSignalKind::Kill]);
        assert_eq!(
            recorder.events(),
            vec!["tunnel_acquired", "tunnel_released", "session_closed"]
        );
    }

    #[tokio::test]
    async fn execute_run_core_abort_outcomes_release_tunnels_and_shut_down_without_writeback() {
        // 1. ClientDisconnected
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::WaitForever {
                    live_oom_events: Vec::new(),
                },
                Arc::clone(&recorder),
            );
            let (tx, rx) = mpsc::channel(4);
            let rec_for_dc = Arc::clone(&recorder);
            tokio::spawn(async move {
                rec_for_dc.wait_run_entered().await;
                let _ = tx.send(RunInputControl::ClientDisconnected).await;
            });
            let mut sink = RecordingSink::default();
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(
                err.error.to_string().contains("client disconnected"),
                "err={}",
                err.error
            );
            assert!(sink.writeback_stats.is_empty());
            assert_eq!(recorder.signals(), vec![RunSignalKind::Kill]);
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }

        // 2. StreamError (stdout sink error)
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::Complete {
                    complete: RunComplete {
                        exit_code: 0,
                        signal: None,
                        peak_memory_bytes: None,
                        cpu_ms: None,
                        oom_events: Vec::new(),
                    },
                    live_oom_events: Vec::new(),
                    stdout_chunks: vec![b"boom".to_vec()],
                },
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink {
                fail_on_stdout: true,
                ..Default::default()
            };
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(err.error.to_string().contains("stdout sink failure"));
            assert!(sink.writeback_stats.is_empty());
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }

        // 3. MissingCompleteFrame
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::DropWithoutComplete,
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink::default();
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(matches!(
                err.error,
                OffrigError::Protocol(ProtocolError::InvalidFrame(_))
            ));
            assert!(sink.writeback_stats.is_empty());
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }

        // 4. Early failure in `sink.run_started` & late failure in `sink.writeback_complete`
        //    both still release tunnels and shut down the unpooled Worker session.
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::WaitForever {
                    live_oom_events: Vec::new(),
                },
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink {
                fail_on_run_started: true,
                ..Default::default()
            };
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(err.error.to_string().contains("run_started sink failure"));
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }

        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), false, true, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::Complete {
                    complete: RunComplete {
                        exit_code: 0,
                        signal: None,
                        peak_memory_bytes: None,
                        cpu_ms: None,
                        oom_events: Vec::new(),
                    },
                    live_oom_events: Vec::new(),
                    stdout_chunks: Vec::new(),
                },
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink {
                fail_on_writeback_complete: true,
                ..Default::default()
            };
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(
                err.error
                    .to_string()
                    .contains("writeback_complete sink failure")
            );
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }
    }

    #[tokio::test]
    async fn execute_run_core_isolated_ephemeral_cleans_up_once_on_success_start_error_and_abort() {
        // 1. Normal completion cleans up ephemeral Sandbox once and notifies `sandbox_acquired` once.
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), true, false, false);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::Complete {
                    complete: RunComplete {
                        exit_code: 0,
                        signal: None,
                        peak_memory_bytes: None,
                        cpu_ms: None,
                        oom_events: Vec::new(),
                    },
                    live_oom_events: Vec::new(),
                    stdout_chunks: Vec::new(),
                },
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink::default();
            let res = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap();
            recorder.wait_session_closed().await;
            assert_eq!(res.exit_code, 0);
            assert_eq!(
                provider.deleted(),
                vec![SandboxId("sb-isolated".to_string())]
            );
            assert_eq!(
                sink.sandbox_acquired_calls,
                vec![(SandboxId("sb-isolated".to_string()), true)]
            );
        }

        // 2. `start_sandbox` failure still cleans up ephemeral Sandbox once.
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), true, false, false);
            let recorder = LifecycleRecorder::new();
            let mut provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::DropWithoutComplete,
                Arc::clone(&recorder),
            );
            provider.fail_start_sandbox = true;
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink::default();
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            assert!(err.error.to_string().contains("start_sandbox failed"));
            assert_eq!(
                provider.deleted(),
                vec![SandboxId("sb-isolated".to_string())]
            );
            assert_eq!(
                sink.sandbox_acquired_calls,
                vec![(SandboxId("sb-isolated".to_string()), true)]
            );
        }

        // 3. Active-Run abort (`MissingCompleteFrame`) still cleans up ephemeral Sandbox once and shuts down session.
        {
            let tmp = TestTempDir::new();
            let (layout, req) = build_test_run_request(tmp.path(), true, false, true);
            let recorder = LifecycleRecorder::new();
            let provider = LifecycleMockProvider::new(
                &layout.worktree_hash,
                MockRunBehavior::DropWithoutComplete,
                Arc::clone(&recorder),
            );
            let (_tx, rx) = mpsc::channel(4);
            let mut sink = RecordingSink::default();
            let err = execute_run_core(&provider, None, req, rx, &mut sink)
                .await
                .unwrap_err();
            recorder.wait_session_closed().await;
            assert!(matches!(
                err.error,
                OffrigError::Protocol(ProtocolError::InvalidFrame(_))
            ));
            assert_eq!(
                provider.deleted(),
                vec![SandboxId("sb-isolated".to_string())]
            );
            assert_eq!(
                recorder.events(),
                vec!["tunnel_acquired", "tunnel_released", "session_closed"]
            );
        }
    }

    #[tokio::test]
    async fn execute_run_core_pooled_run_releases_tunnels_without_shutting_down_warm_session() {
        let tmp = TestTempDir::new();
        let (layout, req) = build_test_run_request(tmp.path(), false, false, true);
        let recorder = LifecycleRecorder::new();
        let provider = LifecycleMockProvider::new(
            &layout.worktree_hash,
            MockRunBehavior::DropWithoutComplete,
            Arc::clone(&recorder),
        );
        let pool = Arc::new(DaemonPool::new(4));
        let (_tx, rx) = mpsc::channel(4);
        let mut sink = RecordingSink::default();

        let err = execute_run_core(&provider, Some(Arc::clone(&pool)), req, rx, &mut sink)
            .await
            .unwrap_err();
        assert!(matches!(
            err.error,
            OffrigError::Protocol(ProtocolError::InvalidFrame(_))
        ));
        // Tunnel lease MUST be released on abort, while the pooled warm WorkerSession
        // stays open (`ADR-0011`) until the pool itself invalidates/shuts it down.
        assert_eq!(
            recorder.events(),
            vec!["tunnel_acquired", "tunnel_released"]
        );
        assert!(!recorder.session_closed_flag.load(Ordering::Acquire));
        assert_eq!(pool.tunnels().active_tunnels_total(), 0);
        pool.invalidate_sandbox("local", Some("sb-persist"), None)
            .await;
        recorder.wait_session_closed().await;
    }

    #[tokio::test]
    async fn execute_run_core_with_owned_provider_drops_isolated_sandbox_on_future_cancel() {
        let tmp = TestTempDir::new();
        let (layout, req) = build_test_run_request(tmp.path(), true, false, false);
        let recorder = LifecycleRecorder::new();
        let start_entered = Arc::new(tokio::sync::Notify::new());
        let start_gate = Arc::new(tokio::sync::Notify::new());
        let deleted_notify = Arc::new(tokio::sync::Notify::new());

        let mut mock = LifecycleMockProvider::new(
            &layout.worktree_hash,
            MockRunBehavior::DropWithoutComplete,
            Arc::clone(&recorder),
        );
        mock.start_sandbox_gate = Some((Arc::clone(&start_entered), Arc::clone(&start_gate)));
        mock.deleted_notify = Some(Arc::clone(&deleted_notify));
        let provider = Arc::new(mock);

        let (_tx, rx) = mpsc::channel(4);
        let entered_fut = start_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();
        let deleted_fut = deleted_notify.notified();
        tokio::pin!(deleted_fut);
        deleted_fut.as_mut().enable();

        let prov_for_task: Arc<dyn Provider> = Arc::clone(&provider) as Arc<dyn Provider>;
        let handle = tokio::spawn(async move {
            let mut sink = RecordingSink::default();
            let _ = execute_run_core_with_owned_provider(
                prov_for_task,
                None,
                req,
                rx,
                None,
                None,
                None,
                ProgressTiming::default(),
                &mut sink,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(2), entered_fut)
            .await
            .expect("should reach start_sandbox");
        handle.abort();
        let _ = handle.await;

        tokio::time::timeout(Duration::from_secs(2), deleted_fut)
            .await
            .expect("EphemeralSandboxGuard::drop must delete isolated Sandbox on task abort");
        assert_eq!(
            provider.deleted(),
            vec![SandboxId("sb-isolated".to_string())]
        );
    }

    #[tokio::test]
    async fn execute_run_core_pre_run_client_disconnect_aborts_setup_and_cleans_up_isolated() {
        let tmp = TestTempDir::new();
        let (layout, req) = build_test_run_request(tmp.path(), true, false, false);
        let recorder = LifecycleRecorder::new();
        let start_entered = Arc::new(tokio::sync::Notify::new());
        let start_gate = Arc::new(tokio::sync::Notify::new());
        let deleted_notify = Arc::new(tokio::sync::Notify::new());

        let mut mock = LifecycleMockProvider::new(
            &layout.worktree_hash,
            MockRunBehavior::WaitForever {
                live_oom_events: Vec::new(),
            },
            Arc::clone(&recorder),
        );
        mock.start_sandbox_gate = Some((Arc::clone(&start_entered), Arc::clone(&start_gate)));
        mock.deleted_notify = Some(Arc::clone(&deleted_notify));
        let provider = Arc::new(mock);

        let (tx, rx) = mpsc::channel(4);
        let entered_fut = start_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();
        let deleted_fut = deleted_notify.notified();
        tokio::pin!(deleted_fut);
        deleted_fut.as_mut().enable();

        let prov_for_run: Arc<dyn Provider> = Arc::clone(&provider) as Arc<dyn Provider>;
        let run_task = tokio::spawn(async move {
            let mut sink = RecordingSink::default();
            execute_run_core_with_owned_provider(
                prov_for_run,
                None,
                req,
                rx,
                None,
                None,
                None,
                ProgressTiming::default(),
                &mut sink,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), entered_fut)
            .await
            .expect("should reach start_sandbox");
        tx.send(RunInputControl::ClientDisconnected).await.unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), run_task)
            .await
            .expect("ClientDisconnected before RunStarted must cancel promptly")
            .unwrap()
            .unwrap_err();
        assert!(
            err.error
                .to_string()
                .contains("client disconnected before RunStarted"),
            "err={}",
            err.error
        );
        tokio::time::timeout(Duration::from_secs(2), deleted_fut)
            .await
            .expect("ephemeral Sandbox created before disconnect must be deleted");
        assert_eq!(
            provider.deleted(),
            vec![SandboxId("sb-isolated".to_string())]
        );
        assert!(recorder.events().is_empty());
    }
}
