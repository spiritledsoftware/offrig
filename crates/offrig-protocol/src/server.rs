use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use yamux::Mode;

use crate::driver::{StreamPermit, Substream, YamuxHandle, YamuxStream, spawn_yamux_driver};
use crate::handshake::server_handshake;
use crate::wire::{
    ControlRequest, ControlResponse, RUN_CLIENT_STDIN, RUN_CLIENT_STDIN_EOF, RUN_WORKER_COMPLETE,
    RUN_WORKER_OOM, RUN_WORKER_STDERR, RUN_WORKER_STDOUT, SYNC_WORKER_ACK, SYNC_WORKER_PULL_DATA,
    TcpStreamAck, read_envelope, read_msgpack_frame, write_chunked_envelope, write_envelope,
    write_msgpack_frame, write_substream_error,
};
use crate::{
    ErrorCode, ErrorFrame, GitCredentialRequest, GitCredentialResponse, HoldCapOutcome, OomEvent,
    ProtocolError, ProtocolLimits, RunComplete, RunSignalKind, RunStart, RuntimePolicy,
    SecretScanRequest, SecretScanResponse, ServerHello, SnapshotPrepSummary, StreamTag,
    SyncBlobAck, SyncBlobStart, SyncPlanRequest, SyncPlanResponse, TcpForwardOpen, TcpReverseOpen,
    WritebackCommitRequest, WritebackCommitResponse, WritebackHashEntry, WritebackPlanRequest,
    WritebackPlanResponse,
};

/// Worker-side outbound `yamux` handle exposed to [`WorkerHandler`] via
/// [`WorkerHandler::on_session_start`] without leaking `yamux` types outside `offrig-protocol`.
#[derive(Clone)]
pub struct WorkerOutbound {
    handle: YamuxHandle,
    limits: ProtocolLimits,
}

impl WorkerOutbound {
    pub(crate) fn new(handle: YamuxHandle, limits: ProtocolLimits) -> Self {
        Self { handle, limits }
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Initiate a `0x04` `GitCredential` callback to the client.
    pub async fn request_git_credential(
        &self,
        req: GitCredentialRequest,
    ) -> Result<GitCredentialResponse, ProtocolError> {
        req.validate()?;
        let mut stream = self.handle.open_stream().await?;
        stream
            .write_all(&[StreamTag::GitCredential.as_byte()])
            .await?;
        write_msgpack_frame(&mut stream, &req, &self.limits).await?;
        let resp: GitCredentialResponse = read_msgpack_frame(&mut stream, &self.limits).await?;
        resp.validate()?;
        let _ = stream.shutdown().await;
        Ok(resp)
    }

    /// Open a Worker-initiated `0x06` `TcpReverse` substream for a previously registered `bind_id`.
    pub async fn open_tcp_reverse(
        &self,
        bind_id: u64,
        remote_port: u16,
    ) -> Result<Substream, ProtocolError> {
        let mut stream = self.handle.open_stream().await?;
        stream.write_all(&[StreamTag::TcpReverse.as_byte()]).await?;
        let open = TcpReverseOpen {
            bind_id,
            remote_port,
        };
        write_msgpack_frame(&mut stream, &open, &self.limits).await?;
        match read_msgpack_frame::<_, TcpStreamAck>(&mut stream, &self.limits).await? {
            TcpStreamAck::Ok => Ok(stream),
            TcpStreamAck::Error(err) => Err(err.into()),
        }
    }
}

/// Handshake responder for an inbound `0x05` `TcpForward` or `0x06` `TcpReverse` substream.
pub struct TcpTunnelResponder {
    stream: YamuxStream,
    limits: ProtocolLimits,
    permit: StreamPermit,
}

impl TcpTunnelResponder {
    pub(crate) fn new(stream: YamuxStream, limits: ProtocolLimits, permit: StreamPermit) -> Self {
        Self {
            stream,
            limits,
            permit,
        }
    }

    /// Accept the tunnel, sending `TcpStreamAck::Ok` and upgrading to a raw bidirectional [`Substream`].
    pub async fn accept(mut self) -> Result<Substream, ProtocolError> {
        write_msgpack_frame(&mut self.stream, &TcpStreamAck::Ok, &self.limits).await?;
        Ok(Substream::new(self.stream, self.limits, self.permit))
    }

    /// Reject the tunnel with a structured `ErrorFrame` and close the substream.
    pub async fn reject(mut self, err: ErrorFrame) -> Result<(), ProtocolError> {
        write_msgpack_frame(&mut self.stream, &TcpStreamAck::Error(err), &self.limits).await?;
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

/// Server-side handler trait implemented by `offrigd` (and test fakes) behind the
/// `WorkerServer` seam.
pub trait WorkerHandler: Send + Sync + 'static {
    fn server_hello(&self) -> ServerHello;

    fn handle_ping(&self) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_sync_plan(
        &self,
        _req: SyncPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "SyncPlan is not supported by this Worker",
            ))
        })
    }

    /// Return `true` if this handler accepts `0x02` `SyncBlob` substreams.
    fn supports_sync_blob(&self) -> bool {
        false
    }

    fn handle_sync_blob(
        &self,
        _start: SyncBlobStart,
        _reader: SyncBlobReader,
        responder: SyncBlobResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::UnsupportedSubstream,
                    "SyncBlob is not supported by this Worker",
                ))
                .await;
        })
    }

    fn handle_run_signal(
        &self,
        _run_id: u64,
        _signal: RunSignalKind,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_run_resize_pty(
        &self,
        _run_id: u64,
        _cols: u16,
        _rows: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_snapshot_prep(
        &self,
        _remote_only: Vec<String>,
        _sync_include: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<SnapshotPrepSummary, ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "SnapshotPrep is not supported by this Worker",
            ))
        })
    }

    fn handle_record_lock_hash(
        &self,
        _lock_hash: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "RecordLockHash is not supported by this Worker",
            ))
        })
    }

    fn handle_writeback_plan(
        &self,
        _req: WritebackPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackPlanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "WritebackPlan is not supported by this Worker",
            ))
        })
    }

    fn handle_writeback_hash_paths(
        &self,
        _paths: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WritebackHashEntry>, ErrorFrame>> + Send + '_>>
    {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "WritebackHashPaths is not supported by this Worker",
            ))
        })
    }

    fn handle_writeback_commit(
        &self,
        _req: WritebackCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackCommitResponse, ErrorFrame>> + Send + '_>>
    {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "WritebackCommit is not supported by this Worker",
            ))
        })
    }

    fn on_session_start(&self, _outbound: WorkerOutbound) {}

    fn on_session_close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn handle_configure_runtime(
        &self,
        _policy: RuntimePolicy,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "ConfigureRuntime is not supported by this Worker",
            ))
        })
    }

    fn handle_secret_scan(
        &self,
        _req: SecretScanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SecretScanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "SecretScan is not supported by this Worker",
            ))
        })
    }

    fn handle_reverse_forward_bind(
        &self,
        _bind_id: u64,
        _remote_port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "ReverseForwardBind is not supported by this Worker",
            ))
        })
    }

    fn handle_reverse_forward_unbind(
        &self,
        _bind_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "ReverseForwardUnbind is not supported by this Worker",
            ))
        })
    }

    fn handle_set_forward_tunnel_count(
        &self,
        _count: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "SetForwardTunnelCount is not supported by this Worker",
            ))
        })
    }

    fn handle_await_hold_cap(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<HoldCapOutcome, ErrorFrame>> + Send + '_>> {
        Box::pin(async {
            Err(ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                "AwaitHoldCap is not supported by this Worker",
            ))
        })
    }

    /// Return `true` if this handler accepts `0x05` `TcpForward` substreams.
    fn supports_tcp_forward(&self) -> bool {
        false
    }

    fn handle_tcp_forward(
        &self,
        _req: TcpForwardOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = responder
                .reject(ErrorFrame::new(
                    ErrorCode::UnsupportedSubstream,
                    "TcpForward is not supported by this Worker",
                ))
                .await;
        })
    }

    fn handle_run(
        &self,
        req: RunStart,
        stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Worker-side reader for the compressed byte payload of a `0x02` `SyncBlob` substream.
pub struct SyncBlobReader {
    reader: tokio::io::ReadHalf<YamuxStream>,
}

impl SyncBlobReader {
    /// Read the next chunk of compressed bytes (`Ok(0)` indicates clean client EOF).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ProtocolError> {
        Ok(self.reader.read(buf).await?)
    }
}

/// Worker-side responder for finishing a `0x02` `SyncBlob` substream.
pub struct SyncBlobResponder {
    writer: tokio::io::WriteHalf<YamuxStream>,
    limits: ProtocolLimits,
}

impl SyncBlobResponder {
    pub async fn send_pull_data(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        write_chunked_envelope(&mut self.writer, SYNC_WORKER_PULL_DATA, data, &self.limits).await
    }

    pub async fn finish(mut self, ack: SyncBlobAck) -> Result<(), ProtocolError> {
        let payload = rmp_serde::to_vec_named(&ack)?;
        write_envelope(&mut self.writer, SYNC_WORKER_ACK, &payload, &self.limits).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }

    pub async fn fail(mut self, err: ErrorFrame) -> Result<(), ProtocolError> {
        write_substream_error(&mut self.writer, &err, &self.limits).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

/// Worker-side `stdin` reader for an active `0x03` **Run** substream.
pub struct RunStdinReader {
    reader: tokio::io::ReadHalf<YamuxStream>,
    limits: ProtocolLimits,
    eof: bool,
}

impl RunStdinReader {
    /// Returns the next `stdin` chunk, or `Ok(None)` on `StdinEof` / clean close.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ProtocolError> {
        if self.eof {
            return Ok(None);
        }
        let Some((kind, payload)) = read_envelope(&mut self.reader, &self.limits).await? else {
            self.eof = true;
            return Ok(None);
        };
        match kind {
            RUN_CLIENT_STDIN => Ok(Some(payload)),
            RUN_CLIENT_STDIN_EOF => {
                self.eof = true;
                Ok(None)
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x03 client frame kind 0x{other:02x}"
            ))),
        }
    }
}

/// Worker-side output writer for an active `0x03` **Run** substream.
pub struct RunResponder {
    writer: tokio::io::WriteHalf<YamuxStream>,
    limits: ProtocolLimits,
}

impl RunResponder {
    pub async fn send_stdout(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        write_chunked_envelope(&mut self.writer, RUN_WORKER_STDOUT, data, &self.limits).await
    }

    pub async fn send_stderr(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        write_chunked_envelope(&mut self.writer, RUN_WORKER_STDERR, data, &self.limits).await
    }

    pub async fn send_oom_event(&mut self, event: &OomEvent) -> Result<(), ProtocolError> {
        let payload = rmp_serde::to_vec_named(event)?;
        write_envelope(&mut self.writer, RUN_WORKER_OOM, &payload, &self.limits).await
    }

    pub async fn finish(mut self, complete: RunComplete) -> Result<(), ProtocolError> {
        let payload = rmp_serde::to_vec_named(&complete)?;
        write_envelope(
            &mut self.writer,
            RUN_WORKER_COMPLETE,
            &payload,
            &self.limits,
        )
        .await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }

    pub async fn fail(mut self, err: ErrorFrame) -> Result<(), ProtocolError> {
        write_substream_error(&mut self.writer, &err, &self.limits).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

/// Worker-side multiplexed server speaking `offrig-protocol` over any byte stream.
pub struct WorkerServer;

impl WorkerServer {
    pub async fn serve<T, H>(
        io: T,
        handler: Arc<H>,
        limits: ProtocolLimits,
    ) -> Result<(), ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: WorkerHandler,
    {
        let hello = handler.server_hello();
        let (prefixed, _client_hello) = server_handshake(io, &hello, &limits).await?;

        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
        let (handle, driver) =
            spawn_yamux_driver(prefixed, Mode::Server, limits.clone(), Some(inbound_tx));

        handler.on_session_start(WorkerOutbound::new(handle.clone(), limits.clone()));

        let mut tasks = tokio::task::JoinSet::new();
        while let Some(stream) = inbound_rx.recv().await {
            while tasks.try_join_next().is_some() {}
            let permit = StreamPermit::try_acquire(handle.active_streams(), &limits);
            let handler = Arc::clone(&handler);
            let limits = limits.clone();
            tasks.spawn(async move {
                match permit {
                    Ok(permit) => dispatch_substream(stream, handler, limits, permit).await,
                    Err(limit_err) => reject_over_limit_substream(stream, limit_err, &limits).await,
                }
            });
        }

        // Session closed: abort in-flight substream tasks so any silent child
        // process held by a Run task is dropped (and killed via kill_on_drop).
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        handler.on_session_close().await;
        drop(handle);

        driver
            .await
            .map_err(|err| ProtocolError::InvalidFrame(format!("driver task failed: {err}")))?
    }
}

async fn reject_over_limit_substream(
    mut stream: YamuxStream,
    limit_err: ProtocolError,
    limits: &ProtocolLimits,
) {
    let mut tag_buf = [0u8; 1];
    if stream.read_exact(&mut tag_buf).await.is_err() {
        return;
    }
    let frame = limit_err.to_error_frame();
    match StreamTag::from_byte(tag_buf[0]) {
        Some(StreamTag::Control) => {
            let _ = write_msgpack_frame(&mut stream, &ControlResponse::Error(frame), limits).await;
        }
        Some(StreamTag::TcpForward) => {
            let _ = write_msgpack_frame(&mut stream, &TcpStreamAck::Error(frame), limits).await;
        }
        _ => {
            let _ = write_substream_error(&mut stream, &frame, limits).await;
        }
    }
    let _ = stream.shutdown().await;
}

async fn dispatch_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: ProtocolLimits,
    permit: StreamPermit,
) {
    let mut tag_buf = [0u8; 1];
    if stream.read_exact(&mut tag_buf).await.is_err() {
        return;
    }

    match StreamTag::from_byte(tag_buf[0]) {
        Some(StreamTag::Control) => {
            let _permit = permit;
            handle_control_substream(stream, handler, &limits).await;
        }
        Some(StreamTag::SyncBlob) if handler.supports_sync_blob() => {
            let _permit = permit;
            handle_sync_blob_substream(stream, handler, &limits).await;
        }
        Some(StreamTag::RunStdio) => {
            let _permit = permit;
            handle_run_substream(stream, handler, &limits).await;
        }
        Some(StreamTag::TcpForward) if handler.supports_tcp_forward() => {
            handle_tcp_forward_substream(stream, handler, limits, permit).await;
        }
        Some(other_tag) => {
            let _permit = permit;
            let err = ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                format!(
                    "substream tag 0x{:02x} ({other_tag:?}) is not supported by this Worker",
                    other_tag.as_byte()
                ),
            );
            let _ = write_substream_error(&mut stream, &err, &limits).await;
            let _ = stream.shutdown().await;
        }
        None => {
            let _permit = permit;
            let err = ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                format!("unknown substream tag 0x{:02x}", tag_buf[0]),
            );
            let _ = write_substream_error(&mut stream, &err, &limits).await;
            let _ = stream.shutdown().await;
        }
    }
}

async fn handle_tcp_forward_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: ProtocolLimits,
    permit: StreamPermit,
) {
    let req: TcpForwardOpen = match read_msgpack_frame(&mut stream, &limits).await {
        Ok(req) => req,
        Err(err) => {
            let _ = write_msgpack_frame(
                &mut stream,
                &TcpStreamAck::Error(err.to_error_frame()),
                &limits,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    };
    let responder = TcpTunnelResponder::new(stream, limits, permit);
    handler.handle_tcp_forward(req, responder).await;
}

async fn handle_control_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: &ProtocolLimits,
) {
    let response = match read_msgpack_frame::<_, ControlRequest>(&mut stream, limits).await {
        Ok(ControlRequest::Ping) => match handler.handle_ping().await {
            Ok(()) => ControlResponse::Pong,
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::SyncPlan(req)) => match handler.handle_sync_plan(req).await {
            Ok(resp) => ControlResponse::SyncPlan(resp),
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::RunSignal { run_id, signal }) => {
            match handler.handle_run_signal(run_id, signal).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::RunResizePty { run_id, cols, rows }) => {
            match handler.handle_run_resize_pty(run_id, cols, rows).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::SnapshotPrep {
            remote_only,
            sync_include,
        }) => match handler
            .handle_snapshot_prep(remote_only, sync_include)
            .await
        {
            Ok(summary) => ControlResponse::SnapshotPrep {
                files_removed: summary.files_removed,
                dirs_pruned: summary.dirs_pruned,
            },
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::RecordLockHash { lock_hash }) => {
            match handler.handle_record_lock_hash(lock_hash).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::WritebackPlan(req)) => match handler.handle_writeback_plan(req).await {
            Ok(resp) => ControlResponse::WritebackPlan(resp),
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::WritebackHashPaths { paths }) => {
            match handler.handle_writeback_hash_paths(paths).await {
                Ok(entries) => ControlResponse::WritebackHashPaths { entries },
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::WritebackCommit(req)) => {
            match handler.handle_writeback_commit(req).await {
                Ok(resp) => ControlResponse::WritebackCommit(resp),
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::ConfigureRuntime(policy)) => {
            match handler.handle_configure_runtime(policy).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::SecretScan(req)) => match handler.handle_secret_scan(req).await {
            Ok(resp) => ControlResponse::SecretScan(resp),
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::ReverseForwardBind {
            bind_id,
            remote_port,
        }) => match handler
            .handle_reverse_forward_bind(bind_id, remote_port)
            .await
        {
            Ok(()) => ControlResponse::Ok,
            Err(err) => ControlResponse::Error(err),
        },
        Ok(ControlRequest::ReverseForwardUnbind { bind_id }) => {
            match handler.handle_reverse_forward_unbind(bind_id).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::SetForwardTunnelCount { count }) => {
            match handler.handle_set_forward_tunnel_count(count).await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => ControlResponse::Error(err),
            }
        }
        Ok(ControlRequest::AwaitHoldCap) => {
            let mut cancel_buf = [0u8; 1];
            let fut = handler.handle_await_hold_cap();
            tokio::pin!(fut);
            tokio::select! {
                res = &mut fut => match res {
                    Ok(outcome) => ControlResponse::HoldCap(outcome),
                    Err(err) => ControlResponse::Error(err),
                },
                _ = stream.read(&mut cancel_buf) => {
                    return;
                }
            }
        }
        Err(err) => ControlResponse::Error(err.to_error_frame()),
    };
    let _ = write_msgpack_frame(&mut stream, &response, limits).await;
    let _ = stream.shutdown().await;
}

async fn handle_sync_blob_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: &ProtocolLimits,
) {
    let start: SyncBlobStart = match read_msgpack_frame(&mut stream, limits).await {
        Ok(start) => start,
        Err(err) => {
            let _ = write_substream_error(&mut stream, &err.to_error_frame(), limits).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let reader = SyncBlobReader { reader: read_half };
    let responder = SyncBlobResponder {
        writer: write_half,
        limits: limits.clone(),
    };
    handler.handle_sync_blob(start, reader, responder).await;
}

async fn handle_run_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: &ProtocolLimits,
) {
    let req: RunStart = match read_msgpack_frame(&mut stream, limits).await {
        Ok(req) => req,
        Err(err) => {
            let _ = write_substream_error(&mut stream, &err.to_error_frame(), limits).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let stdin = RunStdinReader {
        reader: read_half,
        limits: limits.clone(),
        eof: req.stdin_closed,
    };
    let responder = RunResponder {
        writer: write_half,
        limits: limits.clone(),
    };
    handler.handle_run(req, stdin, responder).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::spawn_yamux_driver;
    use crate::handshake::client_handshake;
    use crate::{ClientHello, PROTOCOL_VERSION};

    struct MinimalHandler;

    impl WorkerHandler for MinimalHandler {
        fn server_hello(&self) -> ServerHello {
            ServerHello {
                protocol_version: PROTOCOL_VERSION,
                worker_version: "0.1.0-test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                pid: 1,
                manifest_digest: None,
                started_marker_ns: 0,
                applied_lock_hash: None,
                git_manifest_digest: None,
            }
        }

        fn handle_run(
            &self,
            _req: RunStart,
            _stdin: RunStdinReader,
            responder: RunResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                let _ = responder
                    .finish(RunComplete {
                        exit_code: 0,
                        signal: None,
                        peak_memory_bytes: None,
                        cpu_ms: None,
                        oom_events: Vec::new(),
                    })
                    .await;
            })
        }
    }

    #[tokio::test]
    async fn unknown_raw_tag_byte_returns_unsupported_substream() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let limits = ProtocolLimits::default();
        let handler = Arc::new(MinimalHandler);

        let server_task = tokio::spawn({
            let limits = limits.clone();
            async move { WorkerServer::serve(server_io, handler, limits).await }
        });

        let client_hello = ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-test".to_string(),
        };
        let (prefixed, _) = client_handshake(client_io, &client_hello, &limits)
            .await
            .unwrap();
        let (handle, driver) = spawn_yamux_driver(prefixed, Mode::Client, limits, None);

        let mut sub = handle.open_stream().await.unwrap();
        sub.write_all(&[0x99]).await.unwrap();
        sub.flush().await.unwrap();
        let err = sub.read_error().await.unwrap();
        assert_eq!(err.code, ErrorCode::UnsupportedSubstream);

        handle.close().await.unwrap();
        let _ = driver.await;
        server_task.await.unwrap().unwrap();
    }
}
