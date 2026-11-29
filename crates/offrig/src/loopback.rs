use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use offrig_protocol::{
    ClientHello, ErrorCode, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunEvent, RunStart,
    WorkerSession,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::process::{ChildStdin, ChildStdout, Command};

const STDIN_BUF_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum LoopbackError {
    #[error("failed to spawn Worker `{worker}`: {source}")]
    SpawnWorker { worker: PathBuf, source: io::Error },

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl LoopbackError {
    /// Map CLI/protocol failures onto the exit-code contract in `docs/architecture/overview.md`.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Protocol(ProtocolError::Remote {
                code: ErrorCode::CommandNotFound,
                ..
            }) => 127,
            Self::Protocol(ProtocolError::Remote {
                code: ErrorCode::CommandNotExecutable,
                ..
            }) => 126,
            _ => 125,
        }
    }
}

struct ChildStdio {
    stdout: ChildStdout,
    stdin: ChildStdin,
}

impl AsyncRead for ChildStdio {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStdio {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

pub fn resolve_worker_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    let exe_name = format!("offrigd{}", std::env::consts::EXE_SUFFIX);
    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
    {
        let sibling = dir.join(&exe_name);
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from(exe_name)
}

pub async fn run_loopback(
    worker: Option<PathBuf>,
    cwd: Option<String>,
    cmd: Vec<String>,
) -> Result<u8, LoopbackError> {
    let worker_path = resolve_worker_path(worker);
    let limits = ProtocolLimits::from_env()?;

    let mut child = Command::new(&worker_path)
        .arg("worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|source| LoopbackError::SpawnWorker {
            worker: worker_path,
            source,
        })?;

    let io = ChildStdio {
        stdout: child.stdout.take().expect("worker stdout was piped"),
        stdin: child.stdin.take().expect("worker stdin was piped"),
    };

    let session = WorkerSession::connect(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        },
        limits,
    )
    .await?;

    session.ping().await?;

    let run = session
        .start_run(RunStart {
            run_id: 0,
            argv: cmd,
            cwd,
            env: Vec::new(),
            stdin_closed: false,
        })
        .await?;

    let (mut run_stdin, mut run_output) = run.split();
    let stdin_task = tokio::spawn(async move {
        let mut local_stdin = tokio::io::stdin();
        let mut buf = vec![0u8; STDIN_BUF_BYTES];
        loop {
            match local_stdin.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if run_stdin.write(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = run_stdin.close().await;
    });

    let mut local_stdout = tokio::io::stdout();
    let mut local_stderr = tokio::io::stderr();
    let mut exit_code: Option<i32> = None;

    let run_res: Result<(), LoopbackError> = async {
        while let Some(event) = run_output.next_event().await? {
            match event {
                RunEvent::Stdout(bytes) => {
                    local_stdout.write_all(&bytes).await?;
                    local_stdout.flush().await?;
                }
                RunEvent::Stderr(bytes) => {
                    local_stderr.write_all(&bytes).await?;
                    local_stderr.flush().await?;
                }
                RunEvent::Complete(complete) => {
                    exit_code = Some(complete.exit_code);
                }
            }
        }
        Ok(())
    }
    .await;

    stdin_task.abort();
    let _ = session.close().await;
    let _ = child.wait().await;

    run_res?;

    let code = exit_code.ok_or_else(|| {
        LoopbackError::Protocol(ProtocolError::InvalidFrame(
            "Worker closed Run substream without RunComplete".to_string(),
        ))
    })?;
    Ok(u8::try_from(code).unwrap_or(1))
}
