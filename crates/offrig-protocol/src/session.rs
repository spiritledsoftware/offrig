use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use yamux::Mode;

use crate::driver::{Substream, YamuxHandle, spawn_yamux_driver};
use crate::handshake::client_handshake;
use crate::wire::{
    ControlRequest, ControlResponse, RUN_CLIENT_STDIN, RUN_CLIENT_STDIN_EOF, RUN_WORKER_COMPLETE,
    RUN_WORKER_STDERR, RUN_WORKER_STDOUT, SUBSTREAM_ERROR_KIND, SYNC_WORKER_ACK, read_envelope,
    read_msgpack_frame, write_chunked_envelope, write_envelope, write_msgpack_frame,
};
use crate::{
    ClientHello, ErrorFrame, ProtocolError, ProtocolLimits, RunComplete, RunSignalKind, RunStart,
    ServerHello, SnapshotPrepSummary, StreamTag, SyncBlobAck, SyncBlobStart, SyncPlanRequest,
    SyncPlanResponse,
};

/// Client-side multiplexed session to an `offrigd` **Worker** over any byte stream.
pub struct WorkerSession {
    server_hello: ServerHello,
    limits: ProtocolLimits,
    handle: YamuxHandle,
    next_run_id: AtomicU64,
    driver: Option<tokio::task::JoinHandle<Result<(), ProtocolError>>>,
}

impl WorkerSession {
    /// Scan past preamble noise, complete the `OFFRIG\x00\x01` + `ServerHello`/`ClientHello`
    /// handshake, and upgrade the stream to a multiplexed `yamux` session.
    pub async fn connect<T>(
        io: T,
        client_hello: ClientHello,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (prefixed, server_hello) = client_handshake(io, &client_hello, &limits).await?;
        let (handle, driver) = spawn_yamux_driver(prefixed, Mode::Client, limits.clone(), None);
        Ok(Self {
            server_hello,
            limits,
            handle,
            next_run_id: AtomicU64::new(1),
            driver: Some(driver),
        })
    }

    pub fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    pub fn limits(&self) -> &ProtocolLimits {
        &self.limits
    }

    /// Open a tagged substream (used by higher-level operations and future milestones).
    pub async fn open_substream(&self, tag: StreamTag) -> Result<Substream, ProtocolError> {
        let mut stream = self.handle.open_stream().await?;
        stream.write_all(&[tag.as_byte()]).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Execute a unary `Ping` on a fresh `0x01` Control RPC substream.
    pub async fn ping(&self) -> Result<(), ProtocolError> {
        match self.control_rpc(&ControlRequest::Ping).await? {
            ControlResponse::Pong => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for Ping: {other:?}"
            ))),
        }
    }

    /// Execute a unary `SyncPlan` on a fresh `0x01` Control RPC substream.
    pub async fn sync_plan(&self, req: SyncPlanRequest) -> Result<SyncPlanResponse, ProtocolError> {
        match self.control_rpc(&ControlRequest::SyncPlan(req)).await? {
            ControlResponse::SyncPlan(resp) => Ok(resp),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SyncPlan: {other:?}"
            ))),
        }
    }

    /// Forward an out-of-band signal to an active **Run** on a fresh `0x01` Control RPC substream.
    pub async fn send_signal(
        &self,
        run_id: u64,
        signal: RunSignalKind,
    ) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RunSignal { run_id, signal })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RunSignal: {other:?}"
            ))),
        }
    }

    /// Forward an out-of-band PTY window resize to an active **Run** on a fresh `0x01` substream.
    pub async fn resize_pty(&self, run_id: u64, cols: u16, rows: u16) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RunResizePty { run_id, cols, rows })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RunResizePty: {other:?}"
            ))),
        }
    }

    /// Strip synced source files and sync state inside a Layer-1 builder **Sandbox**
    /// while preserving **Remote-only paths** prior to committing a **Deps Snapshot**.
    pub async fn snapshot_prep(
        &self,
        remote_only: Vec<String>,
    ) -> Result<SnapshotPrepSummary, ProtocolError> {
        match self
            .control_rpc(&ControlRequest::SnapshotPrep { remote_only })
            .await?
        {
            ControlResponse::SnapshotPrep {
                files_removed,
                dirs_pruned,
            } => Ok(SnapshotPrepSummary {
                files_removed,
                dirs_pruned,
            }),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SnapshotPrep: {other:?}"
            ))),
        }
    }

    /// Persist the applied `lock_hash` in `/var/lib/offrig/applied-lock-hash` after
    /// an incremental dependency update in Layer 2.
    pub async fn record_lock_hash(&self, lock_hash: String) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RecordLockHash { lock_hash })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RecordLockHash: {other:?}"
            ))),
        }
    }

    /// Open a `0x02` `SyncBlob` substream and write its initial `SyncBlobStart` header.
    pub async fn open_sync_blob(
        &self,
        start: SyncBlobStart,
    ) -> Result<SyncBlobWriter, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::SyncBlob).await?;
        write_msgpack_frame(&mut stream, &start, &self.limits).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(SyncBlobWriter {
            reader,
            writer,
            limits: self.limits.clone(),
        })
    }

    async fn control_rpc(&self, req: &ControlRequest) -> Result<ControlResponse, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::Control).await?;
        write_msgpack_frame(&mut stream, req, &self.limits).await?;
        let response: ControlResponse = read_msgpack_frame(&mut stream, &self.limits).await?;
        let _ = stream.shutdown().await;
        Ok(response)
    }

    /// Start a self-contained non-PTY **Run** on a fresh `0x03` substream.
    ///
    /// If `req.run_id == 0`, a unique monotonic `run_id` is assigned automatically.
    pub async fn start_run(&self, mut req: RunStart) -> Result<RunHandle, ProtocolError> {
        if req.run_id == 0 {
            req.run_id = self.next_run_id.fetch_add(1, Ordering::Relaxed);
        }
        let run_id = req.run_id;
        let mut stream = self.open_substream(StreamTag::RunStdio).await?;
        write_msgpack_frame(&mut stream, &req, &self.limits).await?;
        let (read_half, write_half) = tokio::io::split(stream);
        Ok(RunHandle {
            run_id,
            stdin: RunStdin {
                writer: write_half,
                limits: self.limits.clone(),
                closed: req.stdin_closed,
            },
            output: RunOutput {
                reader: read_half,
                limits: self.limits.clone(),
                finished: false,
            },
        })
    }

    /// Gracefully close the underlying `yamux` connection and await driver exit.
    pub async fn close(mut self) -> Result<(), ProtocolError> {
        self.handle.close().await?;
        if let Some(driver) = self.driver.take() {
            let _ = driver.await;
        }
        Ok(())
    }
}

/// Events produced by a running `0x03` **Run** substream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Complete(RunComplete),
}

/// Collected stdout, stderr, and completion status for a finished **Run**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutputSummary {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub complete: RunComplete,
}

/// Handle to an active `0x03` **Run** substream.
pub struct RunHandle {
    run_id: u64,
    stdin: RunStdin,
    output: RunOutput,
}

impl RunHandle {
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Split into independent stdin writer and output event reader so callers
    /// can pipe large inputs while concurrently draining output without deadlocking.
    pub fn split(self) -> (RunStdin, RunOutput) {
        (self.stdin, self.output)
    }

    /// Close stdin (if not already closed) and collect all stdout, stderr, and completion status.
    pub async fn wait_with_output(mut self) -> Result<RunOutputSummary, ProtocolError> {
        self.stdin.close().await?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Some(event) = self.output.next_event().await? {
            match event {
                RunEvent::Stdout(chunk) => stdout.extend_from_slice(&chunk),
                RunEvent::Stderr(chunk) => stderr.extend_from_slice(&chunk),
                RunEvent::Complete(complete) => {
                    return Ok(RunOutputSummary {
                        stdout,
                        stderr,
                        complete,
                    });
                }
            }
        }
        Err(ProtocolError::InvalidFrame(
            "Run substream closed before RunComplete was received".to_string(),
        ))
    }
}

/// Write half of a `0x03` **Run** substream for streaming child `stdin`.
pub struct RunStdin {
    writer: tokio::io::WriteHalf<Substream>,
    limits: ProtocolLimits,
    closed: bool,
}

impl RunStdin {
    pub async fn write(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        if self.closed {
            return Err(ProtocolError::InvalidFrame(
                "cannot write to closed Run stdin".to_string(),
            ));
        }
        write_chunked_envelope(&mut self.writer, RUN_CLIENT_STDIN, data, &self.limits).await
    }

    pub async fn close(&mut self) -> Result<(), ProtocolError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        write_envelope(&mut self.writer, RUN_CLIENT_STDIN_EOF, &[], &self.limits).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

/// Read half of a `0x03` **Run** substream for draining `stdout`, `stderr`, and `RunComplete`.
pub struct RunOutput {
    reader: tokio::io::ReadHalf<Substream>,
    limits: ProtocolLimits,
    finished: bool,
}

impl RunOutput {
    pub async fn next_event(&mut self) -> Result<Option<RunEvent>, ProtocolError> {
        if self.finished {
            return Ok(None);
        }
        let Some((kind, payload)) = read_envelope(&mut self.reader, &self.limits).await? else {
            return Ok(None);
        };
        match kind {
            RUN_WORKER_STDOUT => Ok(Some(RunEvent::Stdout(payload))),
            RUN_WORKER_STDERR => Ok(Some(RunEvent::Stderr(payload))),
            RUN_WORKER_COMPLETE => {
                self.finished = true;
                let complete: RunComplete = rmp_serde::from_slice(&payload)?;
                Ok(Some(RunEvent::Complete(complete)))
            }
            SUBSTREAM_ERROR_KIND => {
                self.finished = true;
                let err: ErrorFrame = rmp_serde::from_slice(&payload)?;
                Err(err.into())
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x03 Worker frame kind 0x{other:02x}"
            ))),
        }
    }
}

/// Client-side handle for streaming compressed `0x02` `SyncBlob` payload bytes
/// and awaiting the Worker's `SyncBlobAck`.
pub struct SyncBlobWriter {
    reader: tokio::io::ReadHalf<Substream>,
    writer: tokio::io::WriteHalf<Substream>,
    limits: ProtocolLimits,
}

impl SyncBlobWriter {
    /// Write compressed payload bytes onto the `0x02` substream.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.writer.write_all(data).await?;
        Ok(())
    }

    /// Flush and half-close the write side of the `0x02` substream, then read
    /// the terminal `SyncBlobAck` (or structured `ErrorFrame`).
    pub async fn finish(mut self) -> Result<SyncBlobAck, ProtocolError> {
        self.writer.flush().await?;
        self.writer.shutdown().await?;
        let Some((kind, payload)) = read_envelope(&mut self.reader, &self.limits).await? else {
            return Err(ProtocolError::InvalidFrame(
                "SyncBlob substream closed before SyncBlobAck was received".to_string(),
            ));
        };
        match kind {
            SYNC_WORKER_ACK => Ok(rmp_serde::from_slice(&payload)?),
            SUBSTREAM_ERROR_KIND => {
                let err: ErrorFrame = rmp_serde::from_slice(&payload)?;
                Err(err.into())
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x02 Worker frame kind 0x{other:02x}"
            ))),
        }
    }
}
