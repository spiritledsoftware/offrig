use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use offrig_protocol::{
    GlobRuleSet, HoldCapOutcome, OomEvent, ProtocolError, ProtocolLimits, PtySpec, RunEvent,
    RunSignalKind, RunStart, SyncEntryKind, WorkerSession,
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
    DaemonPool, PooledSlot, connect_worker_session, connect_worker_session_with_handler,
};
use crate::error::OffrigError;
use crate::git_cred::{
    ChannelGitCredentialProvider, GitCredCallbackSender, GitCredentialProvider,
    LocalGitCredentialProvider,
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
use crate::secrets::{LocalSecretResolver, SecretResolver, SecretValue, resolve_named_secrets};
use crate::snapshot::{
    DepsPlan, SnapshotStore, plan_base_snapshot, resolve_deps_plan,
    run_deps_command_on_session_with_events,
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
    cfg.validate_run_activation(&effective_rig)?;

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
    req.secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect()
}

fn finalize_tracked_run(
    inner: InnerRunOutcome,
    secret_values: &[String],
) -> Result<RunExecutionResult, TrackedRunFailure> {
    let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
    match inner.result {
        Ok(Ok(exec)) => Ok(exec),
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
    let effective_rig = req.rig.clone();
    let secret_values = extract_secret_values(&req);
    let inner =
        execute_prepared_with_provider_inner(provider, args, req, io_cfg, git_provider).await;
    let res = inner.result?;
    let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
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
    let secret_values = extract_secret_values(&req);
    let inner =
        execute_prepared_with_provider_inner(provider, args, req, io_cfg, git_provider).await;
    finalize_tracked_run(inner, &secret_values)
}

async fn execute_prepared_with_provider_inner(
    provider: &dyn Provider,
    args: &RunArgs,
    req: DaemonRunRequest,
    io_cfg: RunIoConfig,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
) -> InnerRunOutcome {
    let use_pty = req.pty.is_some();
    let effective_rig = req.rig.clone();
    let cmd = req.cmd.clone();
    let quiet = req.quiet;
    let suppress_progress = req.suppress_progress;
    let stdin_closed = req.stdin_closed;

    let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(32);
    let deferred_input = DeferredLocalInput::new(LocalInputActivationConfig {
        io_cfg,
        stdin_closed,
        use_pty,
        print_signal_notice: !quiet,
        input_tx,
    });

    let mut sink = LocalTerminalSink::new(
        args.json,
        &effective_rig,
        &cmd,
        quiet,
        suppress_progress,
        Some(deferred_input),
    );
    let res = execute_run_core_with_git_callbacks(
        provider,
        None,
        req,
        input_rx,
        None,
        git_provider,
        &mut sink,
    )
    .await;

    sink.deactivate_input();
    let remote_command_started = sink.remote_command_started;
    let result = match sink.finish_streams() {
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
    let non_interactive = req.quiet || req.pty.is_none();
    let git_provider: Arc<dyn GitCredentialProvider> = Arc::new(LocalGitCredentialProvider::new(
        &req.config.git.credential_hosts,
        non_interactive,
    ));
    run_via_daemon_stream_with_git_provider(stream, args, req, io_cfg, git_provider).await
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
    let effective_rig = req.rig.clone();
    let secret_values = extract_secret_values(&req);
    let inner = execute_daemon_stream_inner(stream, args, req, io_cfg, git_provider).await;
    let final_res = inner.result?;
    let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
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
    let secret_values = extract_secret_values(&req);
    let inner = execute_daemon_stream_inner(stream, args, req, io_cfg, git_provider).await;
    finalize_tracked_run(inner, &secret_values)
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
    let forward_task = tokio::spawn(async move {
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
                RunInputControl::ClientDisconnected => break,
            };
            if res.is_err() {
                break;
            }
        }
    });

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
                            message,
                            sandbox,
                            sync,
                            writeback,
                            remote_exit_code,
                            ..
                        } => {
                            let err = reconstruct_ipc_error(
                                kind,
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

    forward_task.abort();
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
) -> InnerRunOutcome {
    let use_pty = req.pty.is_some();
    let effective_rig = req.rig.clone();
    let cmd = req.cmd.clone();
    let quiet = req.quiet;
    let suppress_progress = req.suppress_progress;
    let stdin_closed = req.stdin_closed;

    let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(32);
    let deferred_input = DeferredLocalInput::new(LocalInputActivationConfig {
        io_cfg,
        stdin_closed,
        use_pty,
        print_signal_notice: !quiet,
        input_tx,
    });

    let mut sink = LocalTerminalSink::new(
        args.json,
        &effective_rig,
        &cmd,
        quiet,
        suppress_progress,
        Some(deferred_input),
    );
    let (res, daemon_disconnected) =
        run_via_daemon_stream_with_sink(stream, req, input_rx, git_provider, &mut sink).await;

    sink.deactivate_input();
    let remote_command_started = sink.remote_command_started;
    let finish_res = sink.finish_streams();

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
                message,
                sandbox,
                writeback,
                remote_exit_code,
                ..
            } => {
                let err = reconstruct_ipc_error(
                    kind,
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
    message: String,
    conflicts: Vec<String>,
    remote_exit_code: Option<i32>,
) -> OffrigError {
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
        Ok(exec) => {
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
            core_err.stdout,
            core_err.stderr,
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
    mut input_rx: mpsc::Receiver<RunInputControl>,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    let started = Instant::now();
    let secret_values: Vec<String> = req
        .secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect();
    let redact_err = |err: OffrigError| -> OffrigError {
        let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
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
        .validate_run_activation(&req.rig)
        .map_err(early_err)?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(&req.provider_env);
    GlobRuleSet::new(&req.pull_globs)
        .map_err(|msg| early_err(OffrigError::Cli(format!("invalid --pull glob: {msg}"))))?;

    let caps = provider
        .probe()
        .await
        .map_err(OffrigError::from)
        .map_err(early_err)?;
    let base_spec = plan_base_snapshot(&req.layout.root, &req.config, caps.arch, false, false)
        .map_err(early_err)?;
    let store = SnapshotStore::with_timing(provider, timing);
    let base_ref = store
        .ensure_base_with_progress(&base_spec, &mut ExecutionProgressSink(sink))
        .await
        .map_err(early_err)?;
    let deps_plan = resolve_deps_plan(
        &req.layout.root,
        &req.config.deps,
        caps.arch,
        &base_ref.env_hash,
    )
    .map_err(early_err)?;

    for warn in deps_plan.warnings() {
        sink.warning(warn.to_string()).await.map_err(early_err)?;
    }

    let non_interactive = req.quiet || req.pty.is_none();
    let builder_git_provider: Option<Arc<dyn GitCredentialProvider>> =
        if req.config.git.credential_hosts.is_empty() {
            None
        } else if let Some(ref tx) = git_cred_tx {
            Some(ChannelGitCredentialProvider::new(tx.clone()))
        } else if let Some(ref prov) = git_provider_override {
            Some(Arc::clone(prov))
        } else {
            Some(Arc::new(LocalGitCredentialProvider::new(
                &req.config.git.credential_hosts,
                non_interactive,
            )))
        };

    let acquired = acquire_sandbox_for_run(
        provider,
        pool.as_ref(),
        &store,
        &rig_cfg,
        &caps,
        &endpoint_fp,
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
    .await
    .map_err(early_err)?;

    let cleanup_id = acquired.ephemeral_id.clone();
    let sandbox_id = acquired.sandbox.id.clone();
    let _ = sink
        .sandbox_acquired(&acquired.sandbox, cleanup_id.is_some())
        .await;
    let use_local_lease_refresh = pool.is_none() || req.isolated;
    let run_fut = execute_on_acquired_sandbox_core(
        provider,
        pool,
        &rig_cfg,
        &req,
        &endpoint_fp,
        &deps_plan,
        acquired,
        started,
        git_cred_tx,
        git_provider_override,
        &mut input_rx,
        timing,
        sink,
    );
    let res = if use_local_lease_refresh {
        crate::provider::run_with_lease_refresh(provider, &sandbox_id, req.quiet, run_fut).await
    } else {
        run_fut.await
    };

    if let Some(iso_id) = cleanup_id {
        let _ =
            tokio::time::timeout(ISOLATED_CLEANUP_TIMEOUT, provider.delete_sandbox(&iso_id)).await;
    }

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
    execute_sync_pull_core_with_timing(provider, pool, req, ProgressTiming::default(), sink).await
}

/// Same as [`execute_sync_pull_core`] with injectable [`ProgressTiming`].
pub async fn execute_sync_pull_core_with_timing(
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    req: DaemonSyncPullRequest,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<(String, WritebackStats), Box<CoreSyncPullError>> {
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
        p.wait_idle_stops_for_worktree(&req.rig, &req.layout.worktree_hash)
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
        let slot = p
            .get_or_create_slot(
                &req.rig,
                &endpoint_fp,
                &sandbox.id.0,
                &req.layout.worktree_hash,
            )
            .await;
        if provider.uses_client_idle_stop() {
            let eff_idle = req.config.effective_idle_minutes(&rig_cfg);
            slot.configure_client_idle_stop(p.client_idle_duration(eff_idle))
                .await;
        } else {
            slot.configure_client_idle_stop(None).await;
        }
        let _run_guard = p.begin_run(Some(Arc::clone(&slot)));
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

struct AcquiredSandbox {
    sandbox: SandboxInfo,
    ephemeral_id: Option<SandboxId>,
    needs_incremental_deps: bool,
    is_newly_created: bool,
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
    provider: &dyn Provider,
    pool: Option<&Arc<DaemonPool>>,
    store: &SnapshotStore<'_>,
    rig_cfg: &RigConfig,
    caps: &RigCapabilities,
    endpoint_fp: &str,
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
        let iso_id = created.id.clone();
        // Record the ephemeral Sandbox BEFORE `start_sandbox` so cancelling or timing out
        // while the Sandbox is starting can still clean it up cleanly, while preserving
        // the single `CreateSandbox` progress phase.
        let _ = sink.sandbox_acquired(&created, true).await;
        let start_and_complete: Result<(), OffrigError> = async {
            drive_with_phase_heartbeat(
                sink,
                ProgressPhase::CreateSandbox,
                phase_start,
                heartbeat,
                &mut next_hb_mult,
                async {
                    provider
                        .start_sandbox(&iso_id)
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
            let _ =
                tokio::time::timeout(ISOLATED_CLEANUP_TIMEOUT, provider.delete_sandbox(&iso_id))
                    .await;
            return Err(err);
        }
        return Ok(AcquiredSandbox {
            sandbox: created,
            ephemeral_id: Some(iso_id),
            needs_incremental_deps: parent.needs_incremental_deps,
            is_newly_created: true,
        });
    }

    if let Some(p) = pool
        && provider.uses_client_idle_stop()
    {
        p.wait_idle_stops_for_worktree(rig, &layout.worktree_hash)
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
                let active = p.active_runs_for_sandbox(rig, endpoint_fp, &old.id.0).await;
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
                p.invalidate_sandbox(rig, Some(&old.id.0), None).await;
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
        return Ok(AcquiredSandbox {
            sandbox: created,
            ephemeral_id: None,
            needs_incremental_deps: parent.needs_incremental_deps,
            is_newly_created: true,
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
        return Ok(AcquiredSandbox {
            sandbox: sb,
            ephemeral_id: None,
            needs_incremental_deps: false,
            is_newly_created: false,
        });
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
    Ok(AcquiredSandbox {
        sandbox: created,
        ephemeral_id: None,
        needs_incremental_deps: parent.needs_incremental_deps,
        is_newly_created: true,
    })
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
    provider: &dyn Provider,
    pool: Option<Arc<DaemonPool>>,
    rig_cfg: &RigConfig,
    req: &DaemonRunRequest,
    endpoint_fp: &str,
    deps_plan: &DepsPlan,
    acquired: AcquiredSandbox,
    started: Instant,
    git_cred_tx: Option<GitCredCallbackSender>,
    git_provider_override: Option<Arc<dyn GitCredentialProvider>>,
    input_rx: &mut mpsc::Receiver<RunInputControl>,
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<RunExecutionResult, Box<CoreRunError>> {
    let sandbox = acquired.sandbox.clone();
    let sandbox_name = sandbox.name.clone();

    let sync_engine = build_sync_engine(
        &req.config.sync.remote_only,
        &req.config.sync.include,
        pool.as_ref(),
        &req.layout,
    )
    .await
    .map_err(|error| {
        Box::new(CoreRunError {
            error,
            sandbox: Some(sandbox_name.clone()),
            sync: None,
            writeback: None,
            duration_ms: elapsed_ms(started),
            stdout: String::new(),
            stderr: String::new(),
            remote_exit_code: None,
        })
    })?;

    let slot: Option<Arc<PooledSlot>> = match (&pool, req.isolated) {
        (Some(p), false) => {
            let slot = p
                .get_or_create_slot(
                    &req.rig,
                    endpoint_fp,
                    &sandbox.id.0,
                    &req.layout.worktree_hash,
                )
                .await;
            if provider.uses_client_idle_stop() {
                let eff_idle = req.config.effective_idle_minutes(rig_cfg);
                slot.configure_client_idle_stop(p.client_idle_duration(eff_idle))
                    .await;
            } else {
                slot.configure_client_idle_stop(None).await;
            }
            Some(slot)
        }
        _ => None,
    };
    let _active_run_guard = pool.as_ref().map(|p| p.begin_run(slot.clone()));

    let setup = perform_pre_run_setup(
        provider,
        pool.as_ref(),
        slot.clone(),
        rig_cfg,
        endpoint_fp,
        &sync_engine,
        req,
        deps_plan,
        &acquired,
        git_cred_tx.as_ref(),
        git_provider_override,
        timing,
        sink,
    )
    .await
    .map_err(|error| {
        Box::new(CoreRunError {
            error,
            sandbox: Some(sandbox_name.clone()),
            sync: None,
            writeback: None,
            duration_ms: elapsed_ms(started),
            stdout: String::new(),
            stderr: String::new(),
            remote_exit_code: None,
        })
    })?;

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
        Box::new(CoreRunError {
            error,
            sandbox: Some(sandbox_name.clone()),
            sync: sync_stats.clone(),
            writeback,
            duration_ms: elapsed_ms(started),
            stdout: String::from_utf8_lossy(captured_stdout).into_owned(),
            stderr: String::from_utf8_lossy(captured_stderr).into_owned(),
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
        let compose_project = if req.isolated {
            let iso_hash = blake3::hash(sandbox.id.0.as_bytes()).to_hex();
            format!("offrig-{short_wt}-{}", &iso_hash[..8])
        } else {
            format!("offrig-{short_wt}")
        };
        run_env.push(("COMPOSE_PROJECT_NAME".to_string(), compose_project));
    }

    let mut tunnel_leases: Option<TunnelLeaseSet> =
        if !req.forward_ports.is_empty() || !req.reverse_ports.is_empty() {
            match tunnels
                .acquire_leases(
                    sandbox_key.clone(),
                    Arc::clone(&session),
                    &req.forward_ports,
                    &req.reverse_ports,
                )
                .await
            {
                Ok(leases) => Some(leases),
                Err(err) => {
                    if slot.is_none() {
                        let _ = session.shutdown().await;
                    }
                    return Err(fail_with(err, &[], &[], None, None));
                }
            }
        } else {
            None
        };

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

    let run = match session
        .start_run(RunStart {
            run_id: allocated_run_id,
            argv: req.cmd.clone(),
            cwd: req.layout.relative_cwd.clone(),
            env: run_env,
            secrets: secrets_wire,
            git_credentials_enabled,
            stdin_closed: req.stdin_closed,
            pty: req.pty,
        })
        .await
    {
        Ok(r) => r,
        Err(err) => {
            if let Some(leases) = tunnel_leases.take() {
                leases.release().await;
            }
            if slot.is_none() {
                let _ = session.shutdown().await;
            }
            return Err(fail_with(err.into(), &[], &[], None, None));
        }
    };
    let run_id = run.run_id();
    if let Err(err) = sink.run_started(run_id, &sandbox_name).await {
        if let Some(leases) = tunnel_leases.take() {
            leases.release().await;
        }
        if slot.is_none() {
            let _ = session.shutdown().await;
        }
        return Err(fail_with(err, &[], &[], None, None));
    }

    let (mut run_stdin, mut run_output) = run.split();
    let mut captured_stdout = Vec::new();
    let mut captured_stderr = Vec::new();
    let mut live_oom_events: Vec<OomEvent> = Vec::new();
    let mut forced_exit: Option<(i32, i32)> = None;
    let mut received_forwarded_interrupt = false;
    let mut client_disconnected = false;
    let mut complete_frame = None;
    let mut stream_err: Option<OffrigError> = None;

    loop {
        tokio::select! {
            ev = run_output.next_event() => {
                match ev {
                    Ok(Some(RunEvent::Stdout(bytes))) => {
                        if req.capture_streams {
                            captured_stdout.extend_from_slice(&bytes);
                        }
                        if let Err(err) = sink.stdout(&bytes).await {
                            stream_err = Some(err);
                            break;
                        }
                    }
                    Ok(Some(RunEvent::Stderr(bytes))) => {
                        if req.capture_streams {
                            captured_stderr.extend_from_slice(&bytes);
                        }
                        if let Err(err) = sink.stderr(&bytes).await {
                            stream_err = Some(err);
                            break;
                        }
                    }
                    Ok(Some(RunEvent::OomEvent(oom))) => {
                        if let Err(err) = sink.oom_event(&sandbox_name, &oom).await {
                            stream_err = Some(err);
                            break;
                        }
                        live_oom_events.push(oom);
                    }
                    Ok(Some(RunEvent::Complete(c))) => {
                        complete_frame = Some(c);
                        break;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        stream_err = Some(err.into());
                        break;
                    }
                }
            }
            maybe_ctl = input_rx.recv() => {
                match maybe_ctl {
                    Some(RunInputControl::Stdin(chunk)) => {
                        let _ = run_stdin.write(&chunk).await;
                    }
                    Some(RunInputControl::StdinEof) => {
                        if req.pty.is_none() {
                            let _ = run_stdin.close().await;
                        }
                    }
                    Some(RunInputControl::ResizePty { cols, rows }) => {
                        let _ = session.resize_pty(run_id, cols, rows).await;
                    }
                    Some(RunInputControl::Signal { signal, forced_abort }) => {
                        if forced_abort {
                            let _ = tokio::time::timeout(
                                FORCE_KILL_TIMEOUT,
                                session.send_signal(run_id, RunSignalKind::Kill),
                            )
                            .await;
                            let (code, sig_num) = match signal {
                                RunSignalKind::Int => (130, 2),
                                RunSignalKind::Term => (143, 15),
                                _ => (137, 9),
                            };
                            forced_exit = Some((code, sig_num));
                            break;
                        } else {
                            if req.pty.is_none()
                                && matches!(signal, RunSignalKind::Int | RunSignalKind::Term)
                            {
                                received_forwarded_interrupt = true;
                            }
                            let _ = session.send_signal(run_id, signal).await;
                        }
                    }
                    Some(RunInputControl::ClientDisconnected) => {
                        let _ = tokio::time::timeout(
                            FORCE_KILL_TIMEOUT,
                            session.send_signal(run_id, RunSignalKind::Kill),
                        )
                        .await;
                        client_disconnected = true;
                        break;
                    }
                    None => {}
                }
            }
        }
    }

    if let Some(leases) = tunnel_leases.take() {
        leases.release().await;
    }

    if let Some(err) = stream_err {
        if slot.is_none() {
            let _ = session.shutdown().await;
        }
        return Err(fail_with(
            err,
            &captured_stdout,
            &captured_stderr,
            None,
            None,
        ));
    }

    if client_disconnected {
        if slot.is_none() {
            let _ = session.shutdown().await;
        }
        return Err(fail_with(
            OffrigError::Sync("client disconnected during active Run".to_string()),
            &captured_stdout,
            &captured_stderr,
            None,
            None,
        ));
    }

    let (exit_code, sig_num, peak_memory_bytes, cpu_ms, complete_oom_events) =
        if let Some((code, sig)) = forced_exit {
            (code, Some(sig), None, None, Vec::new())
        } else if let Some(c) = complete_frame {
            (
                c.exit_code,
                c.signal,
                c.peak_memory_bytes,
                c.cpu_ms,
                c.oom_events,
            )
        } else {
            if slot.is_none() {
                let _ = session.shutdown().await;
            }
            return Err(fail_with(
                OffrigError::Protocol(ProtocolError::InvalidFrame(
                    "Worker closed Run substream without RunComplete".to_string(),
                )),
                &captured_stdout,
                &captured_stderr,
                None,
                None,
            ));
        };

    // Merge live-streamed OOM events with any final events reported in `RunComplete`.
    let mut oom_events = live_oom_events;
    for ev in complete_oom_events {
        let already_seen = oom_events.iter().any(|seen| {
            seen.pid == ev.pid && seen.signal == ev.signal && seen.timestamp == ev.timestamp
        });
        if !already_seen {
            let _ = sink.oom_event(&sandbox_name, &ev).await;
            oom_events.push(ev);
        }
    }

    // Post-Run smart Write-back evaluation: OOM interventions MUST take precedence over
    // generic `remote_signal` so callers see `skipped_reason = "oom_killed"` (`ADR-0014`).
    let skip_reason: Option<&'static str> = if forced_exit.is_some() {
        Some("signal_abort")
    } else if !oom_events.is_empty() {
        Some("oom_killed")
    } else if sig_num.is_some() {
        Some("remote_signal")
    } else if req.pty.is_none() && received_forwarded_interrupt && exit_code != 0 {
        Some("signal_interrupt")
    } else if req.ro && req.pull_globs.is_empty() {
        Some("read_only")
    } else {
        None
    };

    let writeback_stats = if let Some(reason) = skip_reason {
        let stats = skipped_writeback_stats(req.conflict_policy, reason, Some(exit_code));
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
    } else {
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
            .await;
        match wb_res {
            Ok(WritebackOutcome::Completed {
                stats,
                new_remote_digest,
            }) => {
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
            Ok(WritebackOutcome::Conflict { stats, error }) => {
                let _ = sink.writeback_complete(&sandbox_name, &stats).await;
                if slot.is_none() {
                    let _ = session.shutdown().await;
                }
                return Err(fail_with(
                    error,
                    &captured_stdout,
                    &captured_stderr,
                    Some(stats),
                    Some(exit_code),
                ));
            }
            Err(err) => {
                if slot.is_none() {
                    let _ = session.shutdown().await;
                }
                return Err(fail_with(
                    err,
                    &captured_stdout,
                    &captured_stderr,
                    None,
                    Some(exit_code),
                ));
            }
        }
    };

    if slot.is_none() {
        let _ = session.shutdown().await;
    }

    let duration_ms = elapsed_ms(started);
    let report = RunReport {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        exit_code,
        signal: sig_num,
        duration_ms,
        rig: req.rig.clone(),
        sandbox: Some(sandbox_name),
        sync: sync_stats,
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

    let exit_u8 = u8::try_from(exit_code).unwrap_or(1);
    Ok(RunExecutionResult {
        exit_code: exit_u8,
        report,
    })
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
                s.get_or_connect(provider, &acquired.sandbox.id),
            )
            .await?
        };
        let mgr = pool.map(|p| p.tunnels()).unwrap_or_else(TunnelManager::new);
        (sess, reused, mgr, s.sandbox_key())
    } else {
        let local_tunnels = TunnelManager::new();
        let sb_key = format!("{}:{}:{}", req.rig, endpoint_fp, acquired.sandbox.id.0);
        let non_interactive = req.quiet || req.pty.is_none();
        let git_prov: Arc<dyn GitCredentialProvider> = if let Some(tx) = git_cred_tx {
            ChannelGitCredentialProvider::new(tx.clone())
        } else if let Some(prov) = git_provider_override {
            prov
        } else {
            Arc::new(LocalGitCredentialProvider::new(
                &req.config.git.credential_hosts,
                non_interactive,
            ))
        };
        let handler =
            SessionClientInboundHandler::new(sb_key.clone(), git_prov, Arc::clone(&local_tunnels));
        let sess = run_phase_with_heartbeat(
            &mut ExecutionProgressSink(sink),
            ProgressPhase::BootstrapWorker,
            None,
            timing.grace,
            timing.heartbeat,
            connect_worker_session_with_handler(provider, &acquired.sandbox.id, handler),
        )
        .await?;
        (sess, false, local_tunnels, sb_key)
    };

    let runtime_policy = effective_supervisor_runtime_policy(
        &req.config,
        rig_cfg,
        provider,
        pool.is_some() && !req.isolated,
    );

    let first_attempt = run_pre_command_sync_and_deps(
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
        timing,
        sink,
    )
    .await;

    let sync_stats = match first_attempt {
        Ok(stats) => stats,
        Err(err) if was_reused && is_reconnectable_transport_error(&err) => {
            if let Some(ref s) = slot {
                session = run_phase_with_heartbeat(
                    &mut ExecutionProgressSink(sink),
                    ProgressPhase::BootstrapWorker,
                    None,
                    timing.grace,
                    timing.heartbeat,
                    s.reconnect_after_transport_error(provider, &acquired.sandbox.id, &session),
                )
                .await?;
                run_pre_command_sync_and_deps(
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
                    timing,
                    sink,
                )
                .await?
            } else {
                return Err(err);
            }
        }
        Err(err) => return Err(err),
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
    timing: ProgressTiming,
    sink: &mut dyn ExecutionSink,
) -> Result<Option<SyncStats>, OffrigError> {
    // Push current dynamic lifecycle + memory-guard policy onto existing/reused Sandboxes (`ADR-0014`).
    session.configure_runtime(runtime_policy.clone()).await?;

    let sandbox_name = &acquired.sandbox.name;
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
        let should_run_incremental = if acquired.needs_incremental_deps {
            true
        } else if !acquired.is_newly_created {
            let effective_applied = session
                .server_hello()
                .applied_lock_hash
                .as_deref()
                .or_else(|| acquired.sandbox.effective_lock_hash());
            if !effective_applied.is_some_and(|h| hash_prefix_matches(h, target_lock_hash.as_str()))
            {
                if req.config.deps.auto_update {
                    true
                } else {
                    sink.warning(format!(
                        "lockfile changed since Sandbox `{sandbox_name}` was prepared; \
                         reusing it intact (set `[deps] auto_update = true`, run `offrig snap build deps`, \
                         or run `offrig sandbox reset`)."
                    ))
                    .await?;
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if should_run_incremental {
            let deps_secrets_wire: Vec<(String, String)> = req
                .deps_secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.expose().to_string()))
                .collect();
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
                    run_deps_command_on_session_with_events(
                        session,
                        deps_run_id,
                        deps_cmd,
                        deps_env,
                        deps_secrets_wire,
                        git_enabled,
                        &sb_name_owned,
                        Some(&side_tx),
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
    print_signal_notice: bool,
    input_tx: mpsc::Sender<RunInputControl>,
}

struct ActiveLocalInput {
    _raw_guard: Option<RawTerminalGuard>,
    stdin_pump: Option<tokio::task::JoinHandle<()>>,
    signal_pump: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveLocalInput {
    fn drop(&mut self) {
        if let Some(h) = self.stdin_pump.take() {
            h.abort();
        }
        self.signal_pump.abort();
    }
}

/// Defers entering raw terminal mode, stdin pumping, and signal interception until
/// `RunStarted` fires so pre-run stderr progress never staircases and Ctrl-C isn't
/// swallowed during cold Snapshot builds or Sandbox startup.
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
        let signal_pump = spawn_local_signal_pump(
            cfg.use_pty,
            cfg.io_cfg.stdin_is_tty,
            cfg.print_signal_notice,
            cfg.input_tx,
        );
        self.active = Some(ActiveLocalInput {
            _raw_guard: raw_guard,
            stdin_pump,
            signal_pump,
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
    remote_command_started: bool,
    stdout: tokio::io::Stdout,
    stderr: tokio::io::Stderr,
    stdout_carry: Utf8StreamCarry,
    stderr_carry: Utf8StreamCarry,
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
            remote_command_started: false,
            stdout: tokio::io::stdout(),
            stderr: tokio::io::stderr(),
            stdout_carry: Utf8StreamCarry::default(),
            stderr_carry: Utf8StreamCarry::default(),
        }
    }

    fn should_emit_progress(&self) -> bool {
        !self.suppress_progress && self.json_mode.is_none()
    }

    fn deactivate_input(&mut self) {
        if let Some(ref mut input) = self.deferred_input {
            input.deactivate();
        }
    }

    fn finish_streams(&mut self) -> Result<(), OffrigError> {
        if self.json_mode == Some(JsonMode::Stream) {
            let tail_out = self.stdout_carry.finish();
            if !tail_out.is_empty() {
                emit_ndjson(&StreamEvent::Stdout { data: tail_out })?;
            }
            let tail_err = self.stderr_carry.finish();
            if !tail_err.is_empty() {
                emit_ndjson(&StreamEvent::Stderr { data: tail_err })?;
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
            eprintln!("offrig: warning: {message}");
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
                self.stdout.write_all(bytes).await?;
                self.stdout.flush().await?;
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                let text = self.stdout_carry.push(bytes);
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
                self.stderr.write_all(bytes).await?;
                self.stderr.flush().await?;
            }
            Some(JsonMode::Summary) => {}
            Some(JsonMode::Stream) => {
                let text = self.stderr_carry.push(bytes);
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

fn spawn_local_signal_pump(
    use_pty: bool,
    stdin_is_tty: bool,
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
        let mut sigwinch = if use_pty {
            signal(SignalKind::window_change()).ok()
        } else {
            None
        };
        let mut int_count: u8 = 0;
        let mut term_count: u8 = 0;

        loop {
            tokio::select! {
                _ = sigint.recv() => {
                    int_count = int_count.saturating_add(1);
                    let forced_abort = !use_pty && int_count >= 2;
                    if forced_abort && print_notice {
                        eprintln!("offrig: received second SIGINT; aborting Run");
                    }
                    if tx.send(RunInputControl::Signal { signal: RunSignalKind::Int, forced_abort }).await.is_err() {
                        break;
                    }
                    if forced_abort {
                        break;
                    }
                }
                _ = sigterm.recv() => {
                    term_count = term_count.saturating_add(1);
                    let forced_abort = term_count >= 2;
                    if forced_abort && print_notice {
                        eprintln!("offrig: received second SIGTERM; aborting Run");
                    }
                    if tx.send(RunInputControl::Signal { signal: RunSignalKind::Term, forced_abort }).await.is_err() {
                        break;
                    }
                    if forced_abort {
                        break;
                    }
                }
                _ = async {
                    if let Some(ref mut s) = sigwinch {
                        s.recv().await
                    } else {
                        std::future::pending::<Option<()>>().await
                    }
                } => {
                    let sz = query_terminal_size(stdin_is_tty);
                    if tx.send(RunInputControl::ResizePty { cols: sz.cols, rows: sz.rows }).await.is_err() {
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
    let _rig_cfg = cfg.validate_run_activation(rig)?;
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
    execute_forward_core_with_timing(
        provider,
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
    mut stop_rx: mpsc::Receiver<ForwardStopSignal>,
    timing: ProgressTiming,
    sink: &mut dyn ForwardSink,
) -> Result<(), OffrigError> {
    if req.forward_ports.is_empty() && req.reverse_ports.is_empty() {
        return Err(OffrigError::Cli(
            "no ports configured to forward; pass `-p` / `-R` or configure `[run].ports` in `offrig.toml`"
                .to_string(),
        ));
    }

    let rig_cfg = req.config.validate_run_activation(&req.rig)?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(&req.provider_env);
    let policy =
        effective_supervisor_runtime_policy(&req.config, &rig_cfg, provider, pool.is_some());

    if let Some(ref p) = pool
        && provider.uses_client_idle_stop()
    {
        p.wait_idle_stops_for_worktree(&req.rig, &req.layout.worktree_hash)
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

    let (slot, session, tunnels, sandbox_key) = if let Some(ref p) = pool {
        let slot = p
            .get_or_create_slot(
                &req.rig,
                &endpoint_fp,
                &sandbox.id.0,
                &req.layout.worktree_hash,
            )
            .await;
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
        (Some(slot), sess, p.tunnels(), key)
    } else {
        let local_tunnels = TunnelManager::new();
        let key = format!("{}:{}:{}", req.rig, endpoint_fp, sandbox.id.0);
        let git_prov: Arc<dyn GitCredentialProvider> = Arc::new(LocalGitCredentialProvider::new(
            &req.config.git.credential_hosts,
            req.json,
        ));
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
        (None, sess, local_tunnels, key)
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
    cli_ports: &[String],
    cli_reverse_ports: &[String],
    no_ports: bool,
    json: bool,
) -> Result<bool, OffrigError> {
    let req = build_daemon_forward_request(
        cfg,
        layout,
        rig,
        cli_ports,
        cli_reverse_ports,
        no_ports,
        json,
    )?;
    let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(4);
    let interrupted = Arc::new(AtomicBool::new(false));
    let sig_task = spawn_forward_signal_pump(stop_tx, Arc::clone(&interrupted));
    let mut sink = LocalForwardSink::new(rig, json);
    let res = execute_forward_core(provider, None, req, stop_rx, &mut sink).await;
    sig_task.abort();
    res.map(|()| interrupted.load(Ordering::Acquire))
}

/// Proxy `offrig sandbox forward` over an already-connected `daemon.sock` stream.
pub async fn forward_via_daemon_stream(
    stream: UnixStream,
    req: DaemonForwardRequest,
) -> Result<bool, OffrigError> {
    let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(4);
    let interrupted = Arc::new(AtomicBool::new(false));
    let sig_task = spawn_forward_signal_pump(stop_tx, Arc::clone(&interrupted));
    let mut sink = LocalForwardSink::new(req.rig.clone(), req.json);
    let res = forward_via_daemon_stream_with_sink(stream, req, stop_rx, &mut sink).await;
    sig_task.abort();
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
    let stop_task = tokio::spawn(async move {
        if stop_rx.recv().await.is_some() {
            let mut w = writer_for_stop.lock().await;
            let _ =
                write_ipc_control(&mut *w, &DaemonClientControl::StopForward, &stop_limits).await;
        }
    });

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
                message,
                writeback,
                remote_exit_code,
                ..
            } => {
                result = Err(reconstruct_ipc_error(
                    kind,
                    message,
                    writeback.map(|w| w.conflicts).unwrap_or_default(),
                    remote_exit_code,
                ));
                break;
            }
            _ => {}
        }
    }

    stop_task.abort();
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
            print_signal_notice: true,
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

    #[test]
    fn local_terminal_sink_progress_suppression_matrix() {
        let default_sink = LocalTerminalSink::new(None, "local", &[], false, false, None);
        assert!(default_sink.should_emit_progress());

        let quiet_shim_sink = LocalTerminalSink::new(None, "local", &[], false, true, None);
        assert!(!quiet_shim_sink.should_emit_progress());
        assert!(
            !quiet_shim_sink.quiet,
            "quiet shim must keep `quiet == false` for OOM warnings"
        );

        let json_summary =
            LocalTerminalSink::new(Some(JsonMode::Summary), "local", &[], true, true, None);
        assert!(!json_summary.should_emit_progress());

        let json_stream =
            LocalTerminalSink::new(Some(JsonMode::Stream), "local", &[], true, false, None);
        assert!(!json_stream.should_emit_progress());
    }
}
