use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use offrig_protocol::{
    ErrorCode, ErrorFrame, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, PtySpec, RunComplete,
    RunResponder, RunSignalKind, RunStart, RunStdinReader, ServerHello, SnapshotPrepSummary,
    SyncBlobReader, SyncBlobResponder, SyncBlobStart, SyncPlanRequest, SyncPlanResponse,
    WorkerHandler, WorkerServer, WritebackCommitRequest, WritebackCommitResponse,
    WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse, validate_relative_cwd,
};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group};
use rustix::termios::{Winsize, tcsetwinsize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::sync::{SyncManager, resolve_state_dir};
use crate::telemetry::RunTelemetrySampler;

const OUTPUT_READ_BUF_BYTES: usize = 16 * 1024;
const OUTPUT_CHANNEL_CAPACITY: usize = 32;
const PTY_POST_EXIT_DRAIN_IDLE: Duration = Duration::from_millis(100);

struct ActiveRun {
    pgid: Pid,
    pty_master: Option<OwnedFd>,
}

struct ActiveRunRegistration {
    map: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    run_id: u64,
}

impl Drop for ActiveRunRegistration {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.run_id);
        }
    }
}

/// Ensures the child's entire process group is terminated if the **Run** task
/// drops before the child exits (Tokio's `kill_on_drop` only kills the leader PID).
struct ProcessGroupGuard {
    pgid: Option<Pid>,
    exited: bool,
}

impl ProcessGroupGuard {
    fn new(child_pid: Option<u32>) -> Self {
        let pgid = child_pid
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(Pid::from_raw);
        Self {
            pgid,
            exited: false,
        }
    }

    fn pgid(&self) -> Option<Pid> {
        self.pgid
    }

    fn mark_exited(&mut self) {
        self.exited = true;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if !self.exited
            && let Some(pgid) = self.pgid
        {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
    }
}

struct ProcessWorkerHandler {
    started_marker_ns: u64,
    explicit_workspace: bool,
    sync: Arc<SyncManager>,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    limits: ProtocolLimits,
}

impl ProcessWorkerHandler {
    fn new(workspace: Option<PathBuf>, state_dir: Option<PathBuf>, limits: ProtocolLimits) -> Self {
        let started_marker_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let explicit_workspace = workspace.is_some();
        let workspace_root = workspace.unwrap_or_else(|| {
            let default_ws = PathBuf::from("/workspace");
            if default_ws.is_dir() {
                default_ws
            } else {
                std::env::current_dir().unwrap_or(default_ws)
            }
        });
        let resolved_state_dir = resolve_state_dir(state_dir);
        Self {
            started_marker_ns,
            explicit_workspace,
            sync: Arc::new(SyncManager::new(workspace_root, resolved_state_dir)),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            limits,
        }
    }
}

enum RunLoopMessage {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdinError(ProtocolError),
}

impl WorkerHandler for ProcessWorkerHandler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: env!("CARGO_PKG_VERSION").to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pid: std::process::id(),
            manifest_digest: self.sync.current_manifest_digest(),
            started_marker_ns: self.started_marker_ns,
            applied_lock_hash: self.sync.current_applied_lock_hash(),
            git_manifest_digest: self.sync.current_git_manifest_digest(),
        }
    }

    fn supports_sync_blob(&self) -> bool {
        true
    }

    fn handle_sync_plan(
        &self,
        req: SyncPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_sync_plan(req))
                .await
                .map_err(|err| {
                    ErrorFrame::new(ErrorCode::Internal, format!("sync plan task failed: {err}"))
                })?
        })
    }

    fn handle_snapshot_prep(
        &self,
        remote_only: Vec<String>,
        sync_include: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<SnapshotPrepSummary, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                sync.handle_snapshot_prep(remote_only, sync_include)
            })
            .await
            .map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("snapshot prep task failed: {err}"),
                )
            })?
        })
    }

    fn handle_record_lock_hash(
        &self,
        lock_hash: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_record_lock_hash(lock_hash))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("record lock hash task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_plan(
        &self,
        req: WritebackPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackPlanResponse, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        let limits = self.limits.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_plan(req, &limits))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback plan task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_hash_paths(
        &self,
        paths: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WritebackHashEntry>, ErrorFrame>> + Send + '_>>
    {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_hash_paths(paths))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback hash task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_commit(
        &self,
        req: WritebackCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackCommitResponse, ErrorFrame>> + Send + '_>>
    {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_commit(req))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback commit task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_sync_blob(
        &self,
        start: SyncBlobStart,
        reader: SyncBlobReader,
        responder: SyncBlobResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        let limits = self.limits.clone();
        Box::pin(async move {
            sync.handle_sync_blob(start, reader, responder, limits)
                .await;
        })
    }

    fn handle_run_signal(
        &self,
        run_id: u64,
        signal: RunSignalKind,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let pgid = self
            .active_runs
            .lock()
            .ok()
            .and_then(|map| map.get(&run_id).map(|r| r.pgid));
        Box::pin(async move {
            if let Some(pgid) = pgid {
                let sig = map_signal(signal);
                if let Err(err) = kill_process_group(pgid, sig)
                    && err != Errno::SRCH
                {
                    return Err(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("failed to send {signal:?} to run {run_id}: {err}"),
                    ));
                }
            }
            Ok(())
        })
    }

    fn handle_run_resize_pty(
        &self,
        run_id: u64,
        cols: u16,
        rows: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let result = self.active_runs.lock().ok().and_then(|map| {
            map.get(&run_id).and_then(|run| {
                run.pty_master.as_ref().map(|fd| {
                    let ws = Winsize {
                        ws_row: rows,
                        ws_col: cols,
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    tcsetwinsize(fd, ws)
                })
            })
        });
        Box::pin(async move {
            if let Some(Err(err)) = result
                && err != Errno::BADF
                && err != Errno::IO
            {
                return Err(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to resize PTY for run {run_id}: {err}"),
                ));
            }
            Ok(())
        })
    }

    fn handle_run(
        &self,
        req: RunStart,
        stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let workspace_root = self.sync.workspace_root().to_path_buf();
        let explicit_workspace = self.explicit_workspace;
        let active_runs = Arc::clone(&self.active_runs);
        Box::pin(async move {
            execute_run(
                req,
                stdin,
                responder,
                &workspace_root,
                explicit_workspace,
                active_runs,
            )
            .await;
        })
    }
}

pub(crate) async fn run_stdio_worker(
    workspace: Option<PathBuf>,
    state_dir: Option<PathBuf>,
) -> Result<(), ProtocolError> {
    let limits = ProtocolLimits::from_env()?;
    let handler = Arc::new(ProcessWorkerHandler::new(
        workspace,
        state_dir,
        limits.clone(),
    ));
    let stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    WorkerServer::serve(stdio, handler, limits).await
}

fn map_signal(kind: RunSignalKind) -> Signal {
    match kind {
        RunSignalKind::Int => Signal::INT,
        RunSignalKind::Term => Signal::TERM,
        RunSignalKind::Kill => Signal::KILL,
        RunSignalKind::Hup => Signal::HUP,
        RunSignalKind::Quit => Signal::QUIT,
    }
}

fn resolve_run_cwd(
    workspace_root: &Path,
    explicit_workspace: bool,
    requested_cwd: Option<&str>,
) -> Result<Option<PathBuf>, ErrorFrame> {
    match requested_cwd {
        None => {
            if explicit_workspace || workspace_root.is_dir() {
                Ok(Some(workspace_root.to_path_buf()))
            } else {
                Ok(None)
            }
        }
        Some(raw) => {
            validate_relative_cwd(raw)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            let canonical_root = std::fs::canonicalize(workspace_root).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!(
                        "Worktree root `{}` is unavailable: {err}",
                        workspace_root.display()
                    ),
                )
            })?;
            let candidate = if raw.is_empty() || raw == "." {
                canonical_root.clone()
            } else {
                workspace_root.join(raw)
            };
            let canonical_cwd = std::fs::canonicalize(&candidate).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` is invalid or does not exist: {err}"),
                )
            })?;
            if !canonical_cwd.starts_with(&canonical_root) {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` escapes Worktree root"),
                ));
            }
            if !canonical_cwd.is_dir() {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` is not a directory"),
                ));
            }
            Ok(Some(canonical_cwd))
        }
    }
}

async fn execute_run(
    req: RunStart,
    stdin: RunStdinReader,
    responder: RunResponder,
    workspace_root: &Path,
    explicit_workspace: bool,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
) {
    if req.argv.is_empty() {
        let _ = responder
            .fail(ErrorFrame::new(
                ErrorCode::InvalidRequest,
                "RunStart.argv must not be empty",
            ))
            .await;
        return;
    }

    let resolved_cwd = match resolve_run_cwd(workspace_root, explicit_workspace, req.cwd.as_deref())
    {
        Ok(cwd) => cwd,
        Err(err) => {
            let _ = responder.fail(err).await;
            return;
        }
    };

    if let Some(pty_spec) = req.pty {
        execute_pty_run(req, pty_spec, resolved_cwd, stdin, responder, active_runs).await;
    } else {
        execute_pipe_run(req, resolved_cwd, stdin, responder, active_runs).await;
    }
}

async fn execute_pipe_run(
    req: RunStart,
    resolved_cwd: Option<PathBuf>,
    mut stdin: RunStdinReader,
    mut responder: RunResponder,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
) {
    let program = &req.argv[0];
    let args = &req.argv[1..];

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if req.stdin_closed {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);

    if let Some(cwd) = &resolved_cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }

    let telemetry = RunTelemetrySampler::start();

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder.fail(spawn_error_frame(program, &err)).await;
            return;
        }
    };

    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let _reg = pg_guard.pgid().map(|pgid| {
        if let Ok(mut guard) = active_runs.lock() {
            guard.insert(
                req.run_id,
                ActiveRun {
                    pgid,
                    pty_master: None,
                },
            );
        }
        ActiveRunRegistration {
            map: Arc::clone(&active_runs),
            run_id: req.run_id,
        }
    });

    let (tx, mut rx) = mpsc::channel::<RunLoopMessage>(OUTPUT_CHANNEL_CAPACITY);

    let stdin_task = child.stdin.take().map(|mut child_stdin| {
        let err_tx = tx.downgrade();
        tokio::spawn(async move {
            loop {
                match stdin.next_chunk().await {
                    Ok(Some(chunk)) => {
                        if child_stdin.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        if let Some(strong_tx) = err_tx.upgrade() {
                            let _ = strong_tx.send(RunLoopMessage::StdinError(err)).await;
                        }
                        break;
                    }
                }
            }
            let _ = child_stdin.shutdown().await;
        })
    });

    let stdout_task = child.stdout.take().map(|stdout| {
        let tx = tx.clone();
        tokio::spawn(pump_output(stdout, tx, RunLoopMessage::Stdout))
    });
    let stderr_task = child.stderr.take().map(|stderr| {
        let tx = tx.clone();
        tokio::spawn(pump_output(stderr, tx, RunLoopMessage::Stderr))
    });
    drop(tx);

    let mut stream_broken = false;
    let mut stdin_error: Option<ProtocolError> = None;

    while let Some(msg) = rx.recv().await {
        match msg {
            RunLoopMessage::Stdout(bytes) => {
                if responder.send_stdout(&bytes).await.is_err() {
                    stream_broken = true;
                    break;
                }
            }
            RunLoopMessage::Stderr(bytes) => {
                if responder.send_stderr(&bytes).await.is_err() {
                    stream_broken = true;
                    break;
                }
            }
            RunLoopMessage::StdinError(err) => {
                stdin_error = Some(err);
                break;
            }
        }
    }

    let aborted = stream_broken || stdin_error.is_some();
    if let Some(task) = stdout_task {
        if aborted {
            task.abort();
        } else {
            let _ = task.await;
        }
    }
    if let Some(task) = stderr_task {
        if aborted {
            task.abort();
        } else {
            let _ = task.await;
        }
    }
    if let Some(task) = stdin_task {
        task.abort();
    }

    if let Some(err) = stdin_error {
        let _ = telemetry.finish().await;
        let _ = responder.fail(err.to_error_frame()).await;
        return;
    }

    if stream_broken {
        let _ = telemetry.finish().await;
        return;
    }

    match child.wait().await {
        Ok(status) => {
            pg_guard.mark_exited();
            let (peak_memory_bytes, cpu_ms) = telemetry.finish().await;
            let complete = exit_status_to_run_complete(status, peak_memory_bytes, cpu_ms);
            let _ = responder.finish(complete).await;
        }
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed waiting on `{program}`: {err}"),
                ))
                .await;
        }
    }
}

async fn execute_pty_run(
    req: RunStart,
    pty_spec: PtySpec,
    resolved_cwd: Option<PathBuf>,
    mut stdin: RunStdinReader,
    mut responder: RunResponder,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
) {
    let program = &req.argv[0];
    let args = &req.argv[1..];

    let (pty, pts) = match pty_process::open() {
        Ok(pair) => pair,
        Err(err) => {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to allocate PTY: {err}"),
                ))
                .await;
            return;
        }
    };

    let rows = pty_spec.rows.max(1);
    let cols = pty_spec.cols.max(1);
    if let Err(err) = pty.resize(pty_process::Size::new(rows, cols)) {
        let _ = responder
            .fail(ErrorFrame::new(
                ErrorCode::Internal,
                format!("failed to set initial PTY size {cols}x{rows}: {err}"),
            ))
            .await;
        return;
    }

    let master_dup = match rustix::io::dup(&pty) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to duplicate PTY master fd: {err}"),
                ))
                .await;
            return;
        }
    };

    let mut cmd = pty_process::Command::new(program)
        .args(args)
        .kill_on_drop(true);
    if let Some(cwd) = &resolved_cwd {
        cmd = cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd = cmd.env(k, v);
    }

    let telemetry = RunTelemetrySampler::start();

    let mut child = match cmd.spawn(pts) {
        Ok(child) => child,
        Err(err) => {
            let _ = telemetry.finish().await;
            let io_err = pty_spawn_to_io_error(err);
            let _ = responder.fail(spawn_error_frame(program, &io_err)).await;
            return;
        }
    };

    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let _reg = pg_guard.pgid().map(|pgid| {
        if let Ok(mut guard) = active_runs.lock() {
            guard.insert(
                req.run_id,
                ActiveRun {
                    pgid,
                    pty_master: Some(master_dup),
                },
            );
        }
        ActiveRunRegistration {
            map: Arc::clone(&active_runs),
            run_id: req.run_id,
        }
    });

    let (pty_read, mut pty_write) = pty.into_split();
    let (tx, mut rx) = mpsc::channel::<RunLoopMessage>(OUTPUT_CHANNEL_CAPACITY);

    let stdin_task = tokio::spawn({
        let err_tx = tx.downgrade();
        async move {
            loop {
                match stdin.next_chunk().await {
                    Ok(Some(chunk)) => {
                        if pty_write.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    // Ignore StdinEof in PTY mode so the PTY master remains open.
                    Ok(None) => break,
                    Err(err) => {
                        if let Some(strong_tx) = err_tx.upgrade() {
                            let _ = strong_tx.send(RunLoopMessage::StdinError(err)).await;
                        }
                        break;
                    }
                }
            }
        }
    });

    let read_task = tokio::spawn(pump_pty_output(pty_read, tx));

    let mut stream_broken = false;
    let mut stdin_error: Option<ProtocolError> = None;
    let mut child_status: Option<io::Result<std::process::ExitStatus>> = None;

    // Pump PTY output concurrently while waiting for the child to exit.
    loop {
        if child_status.is_none() {
            tokio::select! {
                status = child.wait() => {
                    pg_guard.mark_exited();
                    child_status = Some(status);
                }
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(RunLoopMessage::Stdout(bytes)) => {
                            if responder.send_stdout(&bytes).await.is_err() {
                                stream_broken = true;
                                break;
                            }
                        }
                        Some(RunLoopMessage::Stderr(bytes)) => {
                            if responder.send_stderr(&bytes).await.is_err() {
                                stream_broken = true;
                                break;
                            }
                        }
                        Some(RunLoopMessage::StdinError(err)) => {
                            stdin_error = Some(err);
                            break;
                        }
                        None => {
                            // PTY master reached EOF/EIO before wait resolved; finish wait now.
                            let status = child.wait().await;
                            pg_guard.mark_exited();
                            child_status = Some(status);
                            break;
                        }
                    }
                }
            }
        } else {
            // Child exited: drain buffered PTY output until EOF/EIO or idle grace window.
            match tokio::time::timeout(PTY_POST_EXIT_DRAIN_IDLE, rx.recv()).await {
                Ok(Some(RunLoopMessage::Stdout(bytes))) => {
                    if responder.send_stdout(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                Ok(Some(RunLoopMessage::Stderr(bytes))) => {
                    if responder.send_stderr(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                Ok(Some(RunLoopMessage::StdinError(err))) => {
                    stdin_error = Some(err);
                    break;
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    stdin_task.abort();
    read_task.abort();

    if let Some(err) = stdin_error {
        let _ = telemetry.finish().await;
        let _ = responder.fail(err.to_error_frame()).await;
        return;
    }

    if stream_broken {
        let _ = telemetry.finish().await;
        return;
    }

    let status_res = match child_status {
        Some(res) => res,
        None => {
            let res = child.wait().await;
            pg_guard.mark_exited();
            res
        }
    };

    match status_res {
        Ok(status) => {
            let (peak_memory_bytes, cpu_ms) = telemetry.finish().await;
            let complete = exit_status_to_run_complete(status, peak_memory_bytes, cpu_ms);
            let _ = responder.finish(complete).await;
        }
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed waiting on `{program}`: {err}"),
                ))
                .await;
        }
    }
}

fn spawn_error_frame(program: &str, err: &io::Error) -> ErrorFrame {
    let code = match err.kind() {
        io::ErrorKind::NotFound => ErrorCode::CommandNotFound,
        io::ErrorKind::PermissionDenied => ErrorCode::CommandNotExecutable,
        _ => ErrorCode::Internal,
    };
    ErrorFrame::new(code, format!("failed to spawn `{program}`: {err}"))
}

fn pty_spawn_to_io_error(err: pty_process::Error) -> io::Error {
    match err {
        pty_process::Error::Io(io_err) => io_err,
        other => io::Error::other(other.to_string()),
    }
}

async fn pump_output<R, F>(mut reader: R, tx: mpsc::Sender<RunLoopMessage>, wrap: F)
where
    R: AsyncRead + Unpin,
    F: Fn(Vec<u8>) -> RunLoopMessage,
{
    let mut buf = vec![0u8; OUTPUT_READ_BUF_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(wrap(buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn pump_pty_output<R>(mut reader: R, tx: mpsc::Sender<RunLoopMessage>)
where
    R: AsyncRead + Unpin,
{
    let eio = Errno::IO.raw_os_error();
    let mut buf = vec![0u8; OUTPUT_READ_BUF_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if tx
                    .send(RunLoopMessage::Stdout(buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(err) if err.raw_os_error() == Some(eio) => break,
            Err(_) => break,
        }
    }
}

fn exit_status_to_run_complete(
    status: std::process::ExitStatus,
    peak_memory_bytes: Option<u64>,
    cpu_ms: Option<u64>,
) -> RunComplete {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return RunComplete {
                exit_code: 128 + sig,
                signal: Some(sig),
                peak_memory_bytes,
                cpu_ms,
            };
        }
    }
    RunComplete {
        exit_code: status.code().unwrap_or(1),
        signal: None,
        peak_memory_bytes,
        cpu_ms,
    }
}
