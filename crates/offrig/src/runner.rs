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

use crate::cli::{JsonMode, RunArgs, ShellArgs};
use crate::config::ResolvedConfig;
use crate::error::OffrigError;
use crate::provider::{
    CreateSandboxReq, Provider, SandboxFilter, SandboxId, SandboxInfo, SandboxKind, SandboxState,
    SnapshotRef,
};
use crate::snapshot::{
    DepsPlan, SnapshotStore, plan_base_snapshot, resolve_deps_plan, run_deps_command_on_session,
};
use crate::sync::{SyncEngine, SyncStats, WorktreeLayout};
use crate::telemetry::{
    ErrorEnvelopeContext, ReportError, RunReport, RunTelemetry, StreamEvent,
    TELEMETRY_SCHEMA_VERSION, Utf8StreamCarry, validate_report_file_path, write_report_file_atomic,
};

const STDIN_BUF_BYTES: usize = 16 * 1024;
const STDIN_CHANNEL_CAPACITY: usize = 8;
const FORCE_KILL_TIMEOUT: Duration = Duration::from_millis(250);
const ISOLATED_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Non-login interactive shell trampoline preserving container `ENV PATH` / `mise` shims.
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

/// Result of executing a **Run** through `run_with_provider`.
#[derive(Debug)]
pub struct RunExecutionResult {
    pub exit_code: u8,
    pub report: RunReport,
}

/// Execute an end-to-end **Run** against any `Provider` (`DockerProvider` or `FakeProvider`),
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

/// Execute an interactive `offrig shell` session against any `Provider`.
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
    let run_args = RunArgs {
        rig: args.rig.clone(),
        env: args.env.clone(),
        json: None,
        report_file: None,
        tty: true,
        no_tty: false,
        isolated: args.isolated,
        recreate: args.recreate,
        no_daemon: args.no_daemon,
    };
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

/// Core **Run** engine accepting an already-loaded `ResolvedConfig` and `WorktreeLayout`
/// (used directly by tests and `shell_with_provider`).
pub async fn run_with_provider_and_config(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    args: &RunArgs,
    cmd: &[String],
    io_cfg: RunIoConfig,
    skip_sync: bool,
) -> Result<RunExecutionResult, OffrigError> {
    let started = Instant::now();
    let effective_rig = cfg.effective_rig(args.rig.as_deref());
    cfg.validate_m2_activation(&effective_rig)?;

    if let Some(ref report_path) = args.report_file {
        validate_report_file_path(report_path)?;
    }

    let mut remote_env = cfg.resolve_run_env(&args.env, |k| std::env::var(k).ok())?;
    let use_pty = should_allocate_pty(args, io_cfg);
    if use_pty {
        apply_pty_term_defaults(&mut remote_env);
    }

    let quiet = args.json.is_some();
    let caps = provider.probe().await?;
    let base_spec = plan_base_snapshot(&layout.root, cfg, caps.arch, false, false)?;
    let store = SnapshotStore::new(provider);
    let base_ref = store.ensure_base(&base_spec).await?;
    let deps_plan = resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_ref.env_hash)?;

    if !quiet {
        for warn in deps_plan.warnings() {
            eprintln!("offrig: warning: {warn}");
        }
    }

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    let acquired = acquire_sandbox_for_run(
        provider,
        &store,
        layout,
        cfg,
        &base_ref,
        &deps_plan,
        args.isolated,
        args.recreate,
        quiet,
        &mut sigint,
        &mut sigterm,
    )
    .await?;

    let cleanup_id = acquired.ephemeral_id.clone();
    let exec_result = execute_on_acquired_sandbox(
        provider,
        cfg,
        layout,
        &effective_rig,
        args,
        cmd,
        remote_env,
        use_pty,
        io_cfg,
        skip_sync,
        &deps_plan,
        acquired,
        started,
        &mut sigint,
        &mut sigterm,
    )
    .await;

    if let Some(iso_id) = cleanup_id {
        let _ =
            tokio::time::timeout(ISOLATED_CLEANUP_TIMEOUT, provider.delete_sandbox(&iso_id)).await;
    }

    exec_result
}

struct AcquiredSandbox {
    sandbox: SandboxInfo,
    ephemeral_id: Option<SandboxId>,
    needs_incremental_deps: bool,
    is_newly_created: bool,
}

#[allow(clippy::too_many_arguments)]
async fn acquire_sandbox_for_run(
    provider: &dyn Provider,
    store: &SnapshotStore<'_>,
    layout: &WorktreeLayout,
    cfg: &ResolvedConfig,
    base_ref: &SnapshotRef,
    deps_plan: &DepsPlan,
    isolated: bool,
    recreate: bool,
    quiet: bool,
    sigint: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
) -> Result<AcquiredSandbox, OffrigError> {
    if isolated {
        let parent = store
            .resolve_parent_for_new_sandbox(layout, cfg, base_ref, deps_plan, quiet)
            .await?;
        let created = provider
            .create_sandbox(&CreateSandboxReq {
                kind: SandboxKind::Isolated,
                snapshot: parent.snapshot,
                worktree_hash: layout.worktree_hash.clone(),
                worktree_path: layout.root.to_string_lossy().into_owned(),
                repo_id: layout.repo_id.clone(),
                repo_slug: layout.repo_slug.clone(),
                lock_hash: parent.initial_lock_hash,
                resources: cfg.resources.to_resource_spec(),
                quiet_warnings: quiet,
            })
            .await?;
        let iso_id = created.id.clone();
        let start_res: Result<(), OffrigError> = tokio::select! {
            res = provider.start_sandbox(&iso_id) => res.map_err(OffrigError::from),
            _ = sigint.recv() => Err(OffrigError::Cli("isolated Run interrupted by SIGINT during Sandbox start".to_string())),
            _ = sigterm.recv() => Err(OffrigError::Cli("isolated Run interrupted by SIGTERM during Sandbox start".to_string())),
        };
        if let Err(err) = start_res {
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

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            id: None,
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?;

    if recreate {
        // Build/ensure target Snapshots BEFORE deleting the existing persistent Sandbox.
        let parent = store
            .resolve_parent_for_new_sandbox(layout, cfg, base_ref, deps_plan, quiet)
            .await?;
        for old in existing {
            provider.delete_sandbox(&old.id).await?;
        }
        let created = provider
            .create_sandbox(&CreateSandboxReq {
                kind: SandboxKind::Sandbox,
                snapshot: parent.snapshot,
                worktree_hash: layout.worktree_hash.clone(),
                worktree_path: layout.root.to_string_lossy().into_owned(),
                repo_id: layout.repo_id.clone(),
                repo_slug: layout.repo_slug.clone(),
                lock_hash: parent.initial_lock_hash,
                resources: cfg.resources.to_resource_spec(),
                quiet_warnings: quiet,
            })
            .await?;
        provider.start_sandbox(&created.id).await?;
        return Ok(AcquiredSandbox {
            sandbox: created,
            ephemeral_id: None,
            needs_incremental_deps: parent.needs_incremental_deps,
            is_newly_created: true,
        });
    }

    if let Some(sb) = existing.into_iter().next() {
        if !sb.env_hash.is_empty() && sb.env_hash != base_ref.env_hash && !quiet {
            match provider.recreate_hint(&sb) {
                Some(hint) => eprintln!(
                    "offrig: Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact (run `{hint}` or pass `--recreate` to rebuild).",
                    sb.name
                ),
                None => eprintln!(
                    "offrig: Sandbox `{}` was created from an older Base Snapshot; \
                     reusing it intact (pass `--recreate` to rebuild).",
                    sb.name
                ),
            }
        }
        if sb.state != SandboxState::Running {
            provider.start_sandbox(&sb.id).await?;
        }
        return Ok(AcquiredSandbox {
            sandbox: sb,
            ephemeral_id: None,
            needs_incremental_deps: false,
            is_newly_created: false,
        });
    }

    let parent = store
        .resolve_parent_for_new_sandbox(layout, cfg, base_ref, deps_plan, quiet)
        .await?;
    let created = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: parent.snapshot,
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: parent.initial_lock_hash,
            resources: cfg.resources.to_resource_spec(),
            quiet_warnings: quiet,
        })
        .await?;
    provider.start_sandbox(&created.id).await?;
    Ok(AcquiredSandbox {
        sandbox: created,
        ephemeral_id: None,
        needs_incremental_deps: parent.needs_incremental_deps,
        is_newly_created: true,
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_on_acquired_sandbox(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    effective_rig: &str,
    args: &RunArgs,
    cmd: &[String],
    remote_env: Vec<(String, String)>,
    use_pty: bool,
    io_cfg: RunIoConfig,
    skip_sync: bool,
    deps_plan: &DepsPlan,
    acquired: AcquiredSandbox,
    started: Instant,
    sigint: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
) -> Result<RunExecutionResult, OffrigError> {
    let sandbox = acquired.sandbox;
    let sandbox_name = sandbox.name.clone();
    let quiet = args.json.is_some();

    let setup_work = async {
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

        let sync_stats = if skip_sync {
            None
        } else {
            let sync_engine = SyncEngine::from_remote_only(cfg.sync.remote_only.clone())?;
            let (stats, skipped_symlinks) = sync_engine.push(&session, &layout.root).await?;
            if !skipped_symlinks.is_empty() && !quiet {
                eprintln!(
                    "offrig: skipped {} escaping/absolute symlink(s): {}",
                    skipped_symlinks.len(),
                    skipped_symlinks.join(", ")
                );
            }
            if args.json == Some(JsonMode::Stream) {
                emit_ndjson(&StreamEvent::SyncComplete {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    rig: effective_rig.to_string(),
                    sandbox: sandbox_name.clone(),
                    sync: stats.clone(),
                })?;
            }
            Some(stats)
        };

        // Handle Layer-2 incremental dependency update (closest-snapshot fallback on a new
        // Sandbox, or lockfile drift on an existing persistent Sandbox).
        if let DepsPlan::Active {
            command: deps_cmd,
            lock_hash: target_lock_hash,
            ..
        } = deps_plan
        {
            if acquired.needs_incremental_deps {
                if !quiet {
                    eprintln!("offrig: updating dependencies incrementally in `{sandbox_name}`...");
                }
                let deps_env = cfg.resolve_run_env(&[], |k| std::env::var(k).ok())?;
                run_deps_command_on_session(&session, deps_cmd, deps_env, quiet).await?;
                session.record_lock_hash(target_lock_hash.clone()).await?;
            } else if !acquired.is_newly_created {
                let effective_applied = session
                    .server_hello()
                    .applied_lock_hash
                    .as_deref()
                    .or_else(|| sandbox.effective_lock_hash());
                if effective_applied != Some(target_lock_hash.as_str()) {
                    if cfg.deps.auto_update {
                        if !quiet {
                            eprintln!(
                                "offrig: lockfile changed; running `[deps].command` incrementally in `{sandbox_name}`..."
                            );
                        }
                        let deps_env = cfg.resolve_run_env(&[], |k| std::env::var(k).ok())?;
                        run_deps_command_on_session(&session, deps_cmd, deps_env, quiet).await?;
                        session.record_lock_hash(target_lock_hash.clone()).await?;
                    } else if !quiet {
                        eprintln!(
                            "offrig: lockfile changed since Sandbox `{sandbox_name}` was prepared; \
                             reusing it intact (set `[deps] auto_update = true`, run `offrig snap build deps`, \
                             or run `offrig sandbox reset`)."
                        );
                    }
                }
            }
        }

        Ok::<(WorkerSession, Option<SyncStats>), OffrigError>((session, sync_stats))
    };

    let (session, sync_stats) = tokio::select! {
        res = setup_work => res?,
        _ = sigint.recv() => {
            return Err(OffrigError::Cli("Run interrupted by SIGINT before command start".to_string()));
        }
        _ = sigterm.recv() => {
            return Err(OffrigError::Cli("Run interrupted by SIGTERM before command start".to_string()));
        }
    };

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
            rig: effective_rig.to_string(),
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
                    !quiet,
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
                    !quiet,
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
            effective_rig,
            args,
            Some(sandbox_name),
            sync_stats,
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
            effective_rig,
            args,
            Some(sandbox_name),
            sync_stats,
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
        rig: effective_rig.to_string(),
        sandbox: Some(sandbox_name),
        sync: sync_stats,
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

#[allow(clippy::too_many_arguments)]
fn emit_failure_and_return(
    effective_rig: &str,
    args: &RunArgs,
    sandbox: Option<String>,
    sync: Option<SyncStats>,
    duration_ms: u64,
    stdout: String,
    stderr: String,
    err: OffrigError,
) -> Result<RunExecutionResult, OffrigError> {
    let ctx = ErrorEnvelopeContext {
        rig: effective_rig.to_string(),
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
