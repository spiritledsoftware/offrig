use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use yamux::Mode;

use crate::driver::{YamuxStream, spawn_yamux_driver};
use crate::handshake::server_handshake;
use crate::wire::{
    ControlRequest, ControlResponse, MAX_STDIO_CHUNK_BYTES, RUN_CLIENT_STDIN, RUN_CLIENT_STDIN_EOF,
    RUN_WORKER_COMPLETE, RUN_WORKER_STDERR, RUN_WORKER_STDOUT, read_envelope, read_msgpack_frame,
    write_envelope, write_msgpack_frame, write_substream_error,
};
use crate::{
    ErrorCode, ErrorFrame, ProtocolError, ProtocolLimits, RunComplete, RunStart, ServerHello,
    StreamTag,
};

/// Server-side handler trait implemented by `offrigd` (and test fakes) behind the
/// `WorkerServer` seam.
pub trait WorkerHandler: Send + Sync + 'static {
    fn server_hello(&self) -> ServerHello;

    fn handle_ping(&self) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_run(
        &self,
        req: RunStart,
        stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Worker-side `stdin` reader for an active `0x03` **Run** substream.
pub struct RunStdinReader {
    reader: tokio::io::ReadHalf<YamuxStream>,
    limits: ProtocolLimits,
    eof: bool,
}

impl RunStdinReader {
    /// Returns the next `stdin` chunk, or `Ok(None)` on `StdinEof` / stream close.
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
        for chunk in data.chunks(MAX_STDIO_CHUNK_BYTES) {
            write_envelope(&mut self.writer, RUN_WORKER_STDOUT, chunk, &self.limits).await?;
        }
        Ok(())
    }

    pub async fn send_stderr(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        for chunk in data.chunks(MAX_STDIO_CHUNK_BYTES) {
            write_envelope(&mut self.writer, RUN_WORKER_STDERR, chunk, &self.limits).await?;
        }
        Ok(())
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
        let (_handle, driver) =
            spawn_yamux_driver(prefixed, Mode::Server, limits.clone(), Some(inbound_tx));

        let mut tasks = tokio::task::JoinSet::new();
        while let Some(stream) = inbound_rx.recv().await {
            while tasks.try_join_next().is_some() {}
            let handler = Arc::clone(&handler);
            let limits = limits.clone();
            tasks.spawn(async move {
                dispatch_substream(stream, handler, limits).await;
            });
        }

        while tasks.join_next().await.is_some() {}

        driver
            .await
            .map_err(|err| ProtocolError::InvalidFrame(format!("driver task failed: {err}")))?
    }
}

async fn dispatch_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: ProtocolLimits,
) {
    let mut tag_buf = [0u8; 1];
    if stream.read_exact(&mut tag_buf).await.is_err() {
        return;
    }

    match StreamTag::from_byte(tag_buf[0]) {
        Some(StreamTag::Control) => {
            handle_control_substream(stream, handler, &limits).await;
        }
        Some(StreamTag::RunStdio) => {
            handle_run_substream(stream, handler, &limits).await;
        }
        Some(other_tag) => {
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
            let err = ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                format!("unknown substream tag 0x{:02x}", tag_buf[0]),
            );
            let _ = write_substream_error(&mut stream, &err, &limits).await;
            let _ = stream.shutdown().await;
        }
    }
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
        Err(ProtocolError::LimitExceeded {
            limit,
            actual,
            max,
            env_var,
        }) => ControlResponse::Error(ErrorFrame::new(
            ErrorCode::LimitExceeded,
            format!("{limit} limit exceeded ({actual} > {max}); raise it via {env_var}"),
        )),
        Err(err) => {
            ControlResponse::Error(ErrorFrame::new(ErrorCode::InvalidRequest, err.to_string()))
        }
    };
    let _ = write_msgpack_frame(&mut stream, &response, limits).await;
    let _ = stream.shutdown().await;
}

async fn handle_run_substream<H: WorkerHandler>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: &ProtocolLimits,
) {
    let req: RunStart = match read_msgpack_frame(&mut stream, limits).await {
        Ok(req) => req,
        Err(err) => {
            let code = match err {
                ProtocolError::LimitExceeded { .. } => ErrorCode::LimitExceeded,
                _ => ErrorCode::InvalidRequest,
            };
            let _ =
                write_substream_error(&mut stream, &ErrorFrame::new(code, err.to_string()), limits)
                    .await;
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
