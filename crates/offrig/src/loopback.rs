use std::io::{self, Read};
use std::path::PathBuf;
use std::process::Stdio;

use offrig_protocol::{
    ClientHello, ErrorCode, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunEvent, RunStart,
    WorkerSession,
};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;

const STDIN_BUF_BYTES: usize = 16 * 1024;
const STDIN_CHANNEL_CAPACITY: usize = 8;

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

pub async fn run_loopback(worker: Option<PathBuf>, cmd: Vec<String>) -> Result<u8, LoopbackError> {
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

    let child_stdout = child.stdout.take().expect("worker stdout was piped");
    let child_stdin = child.stdin.take().expect("worker stdin was piped");
    let io = tokio::io::join(child_stdout, child_stdin);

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
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: false,
            pty: None,
        })
        .await?;

    let (mut run_stdin, mut run_output) = run.split();

    // Read local stdin on a detached OS thread rather than Tokio's blocking pool
    // so an open interactive/piped stdin never blocks Tokio runtime shutdown on exit.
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

    let stdin_task = tokio::spawn(async move {
        while let Some(chunk) = stdin_rx.recv().await {
            if run_stdin.write(&chunk).await.is_err() {
                break;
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
                RunEvent::OomEvent(oom) => {
                    let msg = format!("{}\n", crate::telemetry::format_oom_diagnostic(&oom));
                    local_stderr.write_all(msg.as_bytes()).await?;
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
