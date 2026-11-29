use std::future::Future;
use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use offrig_protocol::{
    ErrorCode, ErrorFrame, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunComplete,
    RunResponder, RunStart, RunStdinReader, ServerHello, WorkerHandler, WorkerServer,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

const OUTPUT_READ_BUF_BYTES: usize = 16 * 1024;
const OUTPUT_CHANNEL_CAPACITY: usize = 32;

struct ProcessWorkerHandler {
    started_marker_ns: u64,
}

impl ProcessWorkerHandler {
    fn new() -> Self {
        let started_marker_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self { started_marker_ns }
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
            manifest_digest: None,
            started_marker_ns: self.started_marker_ns,
        }
    }

    fn handle_run(
        &self,
        req: RunStart,
        stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            execute_run(req, stdin, responder).await;
        })
    }
}

pub(crate) async fn run_stdio_worker() -> Result<(), ProtocolError> {
    let limits = ProtocolLimits::from_env()?;
    let handler = Arc::new(ProcessWorkerHandler::new());
    let stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    WorkerServer::serve(stdio, handler, limits).await
}

async fn execute_run(req: RunStart, mut stdin: RunStdinReader, mut responder: RunResponder) {
    let Some((program, args)) = req.argv.split_first() else {
        let _ = responder
            .fail(ErrorFrame::new(
                ErrorCode::InvalidRequest,
                "RunStart.argv must not be empty",
            ))
            .await;
        return;
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if req.stdin_closed {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if let Some(cwd) = &req.cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let code = match err.kind() {
                io::ErrorKind::NotFound => ErrorCode::CommandNotFound,
                io::ErrorKind::PermissionDenied => ErrorCode::CommandNotExecutable,
                _ => ErrorCode::Internal,
            };
            let _ = responder
                .fail(ErrorFrame::new(
                    code,
                    format!("failed to spawn `{program}`: {err}"),
                ))
                .await;
            return;
        }
    };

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
        // Dropping `child` with `kill_on_drop(true)` terminates the child process.
        let _ = responder.fail(err.to_error_frame()).await;
        return;
    }

    if stream_broken {
        // Dropping `child` with `kill_on_drop(true)` terminates the child process.
        return;
    }

    match child.wait().await {
        Ok(status) => {
            let complete = exit_status_to_run_complete(status);
            let _ = responder.finish(complete).await;
        }
        Err(err) => {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed waiting on `{program}`: {err}"),
                ))
                .await;
        }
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

fn exit_status_to_run_complete(status: std::process::ExitStatus) -> RunComplete {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return RunComplete {
                exit_code: 128 + sig,
                signal: Some(sig),
            };
        }
    }
    RunComplete {
        exit_code: status.code().unwrap_or(1),
        signal: None,
    }
}
