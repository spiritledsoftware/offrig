use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use offrig_protocol::{
    ClientHello, PROTOCOL_VERSION, ProtocolLimits, PtySpec, RunEvent, RunSignalKind, RunStart,
    WorkerSession,
};
use rustix::stdio::stdin as raw_stdin;
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
use tokio::io::AsyncWriteExt;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::cli::{JsonMode, RunArgs, resolve_env_flags};
use crate::error::OffrigError;
use crate::provider::base_image::curated_base_snapshot_spec;
use crate::provider::{
    CreateSandboxReq, Provider, ResourceSpec, SandboxFilter, SandboxInfo, SandboxState,
};
use crate::sync::{SyncEngine, SyncStats, WorktreeLayout};
use crate::telemetry::{
    ErrorEnvelopeContext, ReportError, RunReport, RunTelemetry, StreamEvent,
    TELEMETRY_SCHEMA_VERSION, Utf8StreamCarry, validate_report_file_path, write_report_file_atomic,
};

const STDIN_BUF_BYTES: usize = 16 * 1024;
const STDIN_CHANNEL_CAPACITY: usize = 8;
const FORCE_KILL_TIMEOUT: Duration = Duration::from_millis(250);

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

/// Result of executing a **Run** through `run_with_provider`.
#[derive(Debug)]
pub struct RunExecutionResult {
    pub exit_code: u8,
    pub report: RunReport,
}

/// Validate the requested **Rig** name for M1 (single source of truth shared by `lib.rs` and `runner.rs`).
pub fn validate_rig_name(rig: &str) -> Result<(), OffrigError> {
    if rig != "local" {
        return Err(OffrigError::Config(format!(
            "unknown Rig `{rig}` (M1 supports `--rig local`; ssh and daytona Rigs land in M4)"
        )));
    }
    Ok(())
}

/// Execute an M1 end-to-end **Run** against any `Provider` (`DockerProvider` or `FakeProvider`).
pub async fn run_with_provider(
    provider: &dyn Provider,
    args: &RunArgs,
    cmd: &[String],
    cwd: &Path,
    io_cfg: RunIoConfig,
) -> Result<RunExecutionResult, OffrigError> {
    let started = Instant::now();

    validate_rig_name(&args.rig)?;

    if let Some(ref report_path) = args.report_file {
        validate_report_file_path(report_path)?;
    }

    let mut remote_env = resolve_env_flags(&args.env, |k| std::env::var(k).ok())?;
    let use_pty = should_allocate_pty(args, io_cfg);
    if use_pty {
        apply_pty_term_defaults(&mut remote_env);
    }

    let layout = WorktreeLayout::discover(cwd)?;
    let caps = provider.probe().await?;
    let base_spec = curated_base_snapshot_spec(caps.arch);
    let base_ref = provider.ensure_base_snapshot(&base_spec).await?;

    let sandbox =
        ensure_persistent_sandbox(provider, &layout, &base_ref, args.json.is_none()).await?;
    let sandbox_name = sandbox.name.clone();

    let stream = provider.open_worker_stream(&sandbox.id).await?;
    let limits = ProtocolLimits::from_env()?;
    let session = WorkerSession::connect(
        stream,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        },
        limits,
    )
    .await?;

    let sync_engine = SyncEngine::default();
    let (sync_stats, skipped_symlinks) = sync_engine.push(&session, &layout.root).await?;

    if !skipped_symlinks.is_empty() && args.json.is_none() {
        eprintln!(
            "offrig: skipped {} escaping/absolute symlink(s): {}",
            skipped_symlinks.len(),
            skipped_symlinks.join(", ")
        );
    }

    if args.json == Some(JsonMode::Stream) {
        emit_ndjson(&StreamEvent::SyncComplete {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            rig: args.rig.clone(),
            sandbox: sandbox_name.clone(),
            sync: sync_stats.clone(),
        })?;
    }

    let pty_spec = use_pty.then(|| query_terminal_size(io_cfg.stdin_is_tty));
    let stdin_closed = !use_pty && !io_cfg.forward_local_stdin;

    let run = session
        .start_run(RunStart {
            run_id: 0,
            argv: cmd.to_vec(),
            cwd: layout.relative_cwd.clone(),
            env: remote_env,
            stdin_closed,
            pty: pty_spec,
        })
        .await?;
    let run_id = run.run_id();

    if args.json == Some(JsonMode::Stream) {
        emit_ndjson(&StreamEvent::RunStart {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            run_id,
            rig: args.rig.clone(),
            sandbox: sandbox_name.clone(),
            argv: cmd.to_vec(),
        })?;
    }

    let _raw_guard = if use_pty && io_cfg.stdin_is_tty {
        RawTerminalGuard::enter()
    } else {
        None
    };

    let (mut run_stdin, mut run_output) = run.split();

    let stdin_task = if io_cfg.forward_local_stdin && !stdin_closed {
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(STDIN_CHANNEL_CAPACITY);
        std::thread::spawn(move || {
            let mut local_stdin = io::stdin().lock();
            let mut buf = vec![0u8; STDIN_BUF_BYTES];
            loop {
                match local_stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Some(tokio::spawn(async move {
            while let Some(chunk) = stdin_rx.recv().await {
                if run_stdin.write(&chunk).await.is_err() {
                    break;
                }
            }
            if !use_pty {
                let _ = run_stdin.close().await;
            }
        }))
    } else {
        None
    };

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigwinch = if use_pty {
        Some(signal(SignalKind::window_change())?)
    } else {
        None
    };

    let mut local_stdout = tokio::io::stdout();
    let mut local_stderr = tokio::io::stderr();
    let mut captured_stdout = Vec::new();
    let mut captured_stderr = Vec::new();
    let mut stdout_carry = Utf8StreamCarry::default();
    let mut stderr_carry = Utf8StreamCarry::default();

    let mut int_count: u8 = 0;
    let mut term_count: u8 = 0;
    let mut forced_exit: Option<(i32, i32)> = None;
    let mut complete_frame = None;
    let mut stream_err: Option<OffrigError> = None;

    loop {
        tokio::select! {
            ev = run_output.next_event() => {
                match ev {
                    Ok(Some(RunEvent::Stdout(bytes))) => {
                        match args.json {
                            None => {
                                local_stdout.write_all(&bytes).await?;
                                local_stdout.flush().await?;
                            }
                            Some(JsonMode::Summary) => {
                                captured_stdout.extend_from_slice(&bytes);
                            }
                            Some(JsonMode::Stream) => {
                                let text = stdout_carry.push(&bytes);
                                if !text.is_empty() {
                                    emit_ndjson(&StreamEvent::Stdout { data: text })?;
                                }
                            }
                        }
                    }
                    Ok(Some(RunEvent::Stderr(bytes))) => {
                        match args.json {
                            None => {
                                local_stderr.write_all(&bytes).await?;
                                local_stderr.flush().await?;
                            }
                            Some(JsonMode::Summary) => {
                                captured_stderr.extend_from_slice(&bytes);
                            }
                            Some(JsonMode::Stream) => {
                                let text = stderr_carry.push(&bytes);
                                if !text.is_empty() {
                                    emit_ndjson(&StreamEvent::Stderr { data: text })?;
                                }
                            }
                        }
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
            _ = sigint.recv() => {
                int_count = int_count.saturating_add(1);
                if let Some(forced) = handle_run_signal_escalation(
                    &session,
                    run_id,
                    RunSignalKind::Int,
                    int_count,
                    use_pty,
                    args.json.is_none(),
                )
                .await
                {
                    forced_exit = Some(forced);
                    break;
                }
            }
            _ = sigterm.recv() => {
                term_count = term_count.saturating_add(1);
                // Even in PTY mode, a second external SIGTERM escalates to SIGKILL.
                if let Some(forced) = handle_run_signal_escalation(
                    &session,
                    run_id,
                    RunSignalKind::Term,
                    term_count,
                    false,
                    args.json.is_none(),
                )
                .await
                {
                    forced_exit = Some(forced);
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
                let sz = query_terminal_size(io_cfg.stdin_is_tty);
                let _ = session.resize_pty(run_id, sz.cols, sz.rows).await;
            }
        }
    }

    if let Some(task) = stdin_task {
        task.abort();
    }
    drop(_raw_guard);
    let _ = session.close().await;

    if args.json == Some(JsonMode::Stream) {
        let tail_out = stdout_carry.finish();
        if !tail_out.is_empty() {
            emit_ndjson(&StreamEvent::Stdout { data: tail_out })?;
        }
        let tail_err = stderr_carry.finish();
        if !tail_err.is_empty() {
            emit_ndjson(&StreamEvent::Stderr { data: tail_err })?;
        }
    }

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if let Some(err) = stream_err {
        return emit_failure_and_return(
            args,
            Some(sandbox_name),
            Some(sync_stats),
            duration_ms,
            String::from_utf8_lossy(&captured_stdout).into_owned(),
            String::from_utf8_lossy(&captured_stderr).into_owned(),
            err,
        );
    }

    let (exit_code, sig_num, peak_memory_bytes, cpu_ms) = if let Some((code, sig)) = forced_exit {
        (code, Some(sig), None, None)
    } else if let Some(c) = complete_frame {
        (c.exit_code, c.signal, c.peak_memory_bytes, c.cpu_ms)
    } else {
        return emit_failure_and_return(
            args,
            Some(sandbox_name),
            Some(sync_stats),
            duration_ms,
            String::from_utf8_lossy(&captured_stdout).into_owned(),
            String::from_utf8_lossy(&captured_stderr).into_owned(),
            OffrigError::Protocol(offrig_protocol::ProtocolError::InvalidFrame(
                "Worker closed Run substream without RunComplete".to_string(),
            )),
        );
    };

    let report = RunReport {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        exit_code,
        signal: sig_num,
        duration_ms,
        rig: args.rig.clone(),
        sandbox: Some(sandbox_name),
        sync: Some(sync_stats),
        writeback: None,
        stdout: (args.json == Some(JsonMode::Summary))
            .then(|| String::from_utf8_lossy(&captured_stdout).into_owned()),
        stderr: (args.json == Some(JsonMode::Summary))
            .then(|| String::from_utf8_lossy(&captured_stderr).into_owned()),
        telemetry: RunTelemetry {
            peak_memory_bytes,
            cpu_ms,
            oom_events: Vec::new(),
            estimated_cost_usd: None,
        },
        error: None,
    };

    if let Some(ref report_path) = args.report_file {
        write_report_file_atomic(report_path, &report)?;
    }

    match args.json {
        Some(JsonMode::Summary) => {
            let line = serde_json::to_string_pretty(&report)
                .map_err(|err| OffrigError::ReportFile(err.to_string()))?;
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
        }
        Some(JsonMode::Stream) => {
            emit_ndjson(&StreamEvent::RunComplete {
                report: Box::new(report.without_streams()),
            })?;
        }
        None => {}
    }

    let exit_u8 = u8::try_from(exit_code).unwrap_or(1);
    Ok(RunExecutionResult {
        exit_code: exit_u8,
        report,
    })
}

/// Emit a JSON error envelope (and `--report-file` if requested) when a **Run**
/// fails before or during execution (`125`/`126`/`127`).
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

fn emit_failure_and_return(
    args: &RunArgs,
    sandbox: Option<String>,
    sync: Option<SyncStats>,
    duration_ms: u64,
    stdout: String,
    stderr: String,
    err: OffrigError,
) -> Result<RunExecutionResult, OffrigError> {
    let ctx = ErrorEnvelopeContext {
        rig: args.rig.clone(),
        sandbox,
        sync,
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

async fn ensure_persistent_sandbox(
    provider: &dyn Provider,
    layout: &WorktreeLayout,
    base_ref: &crate::provider::SnapshotRef,
    allow_stderr_notice: bool,
) -> Result<SandboxInfo, OffrigError> {
    let existing = provider
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_slug: None,
        })
        .await?;

    if let Some(sb) = existing.into_iter().next() {
        if !sb.env_hash.is_empty() && sb.env_hash != base_ref.env_hash && allow_stderr_notice {
            match provider.recreate_hint(&sb) {
                Some(hint) => eprintln!(
                    "offrig: Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact (run `{hint}` to recreate).",
                    sb.name
                ),
                None => eprintln!(
                    "offrig: Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact.",
                    sb.name
                ),
            }
        }
        if sb.state != SandboxState::Running {
            provider.start_sandbox(&sb.id).await?;
        }
        return Ok(sb);
    }

    let created = provider
        .create_sandbox(&CreateSandboxReq {
            snapshot: base_ref.clone(),
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
        })
        .await?;
    provider.start_sandbox(&created.id).await?;
    Ok(created)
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

async fn handle_run_signal_escalation(
    session: &WorkerSession,
    run_id: u64,
    kind: RunSignalKind,
    count: u8,
    forward_only: bool,
    print_notice: bool,
) -> Option<(i32, i32)> {
    if forward_only || count == 1 {
        let _ = session.send_signal(run_id, kind).await;
        return None;
    }
    let _ = tokio::time::timeout(
        FORCE_KILL_TIMEOUT,
        session.send_signal(run_id, RunSignalKind::Kill),
    )
    .await;
    let (label, exit_code, sig_num) = match kind {
        RunSignalKind::Int => ("SIGINT", 130, 2),
        RunSignalKind::Term => ("SIGTERM", 143, 15),
        _ => ("signal", 137, 9),
    };
    if print_notice {
        eprintln!("offrig: received second {label}; aborting Run");
    }
    Some((exit_code, sig_num))
}
