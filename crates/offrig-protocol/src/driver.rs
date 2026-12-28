use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, ConnectionError, Mode};

use crate::wire::{FrameBudget, SUBSTREAM_ERROR_KIND, decode_msgpack_bounded, read_envelope};
use crate::{ErrorFrame, ProtocolError, ProtocolLimits};

/// Extra yamux stream headroom above `ProtocolLimits::max_concurrent_streams` so
/// limit enforcement returns a typed `LimitExceeded` error without triggering a
/// fatal `yamux` `GoAway` that tears down active streams.
const YAMUX_HEADROOM_STREAMS: usize = 16;

pub(crate) type YamuxStream = Compat<yamux::Stream>;

/// RAII guard decrementing an active stream counter when a substream closes.
pub(crate) struct StreamPermit {
    counter: Arc<AtomicUsize>,
}

impl StreamPermit {
    pub(crate) fn try_acquire(
        counter: &Arc<AtomicUsize>,
        limits: &ProtocolLimits,
    ) -> Result<Self, ProtocolError> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limits.max_concurrent_streams {
                return Err(limits.streams_limit_exceeded(current + 1));
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Opaque bidirectional substream opened on a `WorkerSession`, hiding `yamux`
/// behind standard Tokio `AsyncRead` + `AsyncWrite`.
pub struct Substream {
    inner: YamuxStream,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    _permit: StreamPermit,
}

impl Substream {
    pub(crate) fn new(
        inner: YamuxStream,
        limits: ProtocolLimits,
        budget: Arc<FrameBudget>,
        permit: StreamPermit,
    ) -> Self {
        Self {
            inner,
            limits,
            budget,
            _permit: permit,
        }
    }

    /// Read a structured `ErrorFrame` returned by the **Worker** on a rejected substream.
    pub async fn read_error(&mut self) -> Result<ErrorFrame, ProtocolError> {
        let Some((kind, payload, _lease)) =
            read_envelope(&mut self.inner, &self.limits, &self.budget).await?
        else {
            return Err(ProtocolError::InvalidFrame(
                "substream closed without error frame".to_string(),
            ));
        };
        if kind != SUBSTREAM_ERROR_KIND {
            return Err(ProtocolError::InvalidFrame(format!(
                "expected substream error frame (0x{SUBSTREAM_ERROR_KIND:02x}), got 0x{kind:02x}"
            )));
        }
        let decoded = decode_msgpack_bounded(&payload, &self.limits)?;
        drop(payload);
        Ok(decoded)
    }
}

impl AsyncRead for Substream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Substream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ClosedGuard {
    closed: Arc<AtomicBool>,
}

impl Drop for ClosedGuard {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
pub(crate) struct YamuxHandle {
    open_tx: mpsc::Sender<oneshot::Sender<Result<YamuxStream, ProtocolError>>>,
    close_tx: mpsc::Sender<oneshot::Sender<Result<(), ProtocolError>>>,
    active_streams: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
}

impl YamuxHandle {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.open_tx.is_closed()
    }

    pub(crate) fn active_streams(&self) -> &Arc<AtomicUsize> {
        &self.active_streams
    }

    pub(crate) fn budget(&self) -> &Arc<FrameBudget> {
        &self.budget
    }

    pub(crate) async fn open_stream(&self) -> Result<Substream, ProtocolError> {
        let permit = StreamPermit::try_acquire(&self.active_streams, &self.limits)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.open_tx
            .send(reply_tx)
            .await
            .map_err(|_| ProtocolError::SessionClosed)?;
        let stream = reply_rx.await.map_err(|_| ProtocolError::SessionClosed)??;
        Ok(Substream::new(
            stream,
            self.limits.clone(),
            Arc::clone(&self.budget),
            permit,
        ))
    }

    pub(crate) async fn close(&self) -> Result<(), ProtocolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.close_tx.send(reply_tx).await.is_err() {
            return Ok(());
        }
        reply_rx.await.map_err(|_| ProtocolError::SessionClosed)?
    }
}

pub(crate) fn spawn_yamux_driver<T>(
    io: T,
    mode: Mode,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    inbound_tx: Option<mpsc::UnboundedSender<YamuxStream>>,
) -> (
    YamuxHandle,
    tokio::task::JoinHandle<Result<(), ProtocolError>>,
)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut cfg = Config::default();
    cfg.set_max_num_streams(
        limits
            .max_concurrent_streams
            .saturating_add(YAMUX_HEADROOM_STREAMS),
    );
    let mut connection = Connection::new(io.compat(), cfg, mode);
    let (open_tx, mut open_rx) =
        mpsc::channel::<oneshot::Sender<Result<YamuxStream, ProtocolError>>>(64);
    let (close_tx, mut close_rx) = mpsc::channel::<oneshot::Sender<Result<(), ProtocolError>>>(4);
    let active_streams = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicBool::new(false));

    let driver_limits = limits.clone();
    let driver_closed = Arc::clone(&closed);
    let join = tokio::spawn(async move {
        let _closed_guard = ClosedGuard {
            closed: Arc::clone(&driver_closed),
        };
        let mut pending_open: Option<oneshot::Sender<Result<YamuxStream, ProtocolError>>> = None;
        let mut close_waiter: Option<oneshot::Sender<Result<(), ProtocolError>>> = None;
        let mut closing = false;
        let mut open_closed = false;

        poll_fn(|cx| {
            loop {
                // Always check close requests first so Close can never deadlock behind pending_open.
                if !closing && let Poll::Ready(Some(tx)) = close_rx.poll_recv(cx) {
                    driver_closed.store(true, Ordering::Release);
                    if let Some(open_waiter) = pending_open.take() {
                        let _ = open_waiter.send(Err(ProtocolError::SessionClosed));
                    }
                    close_waiter = Some(tx);
                    closing = true;
                }

                if closing {
                    match connection.poll_close(cx) {
                        Poll::Ready(res) => {
                            let mapped = res.map_err(|e| map_yamux_error(e, &driver_limits));
                            driver_closed.store(true, Ordering::Release);
                            if let Some(tx) = close_waiter.take() {
                                let _ = tx.send(match &mapped {
                                    Ok(()) => Ok(()),
                                    Err(_) => Err(ProtocolError::SessionClosed),
                                });
                            }
                            return Poll::Ready(mapped);
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }

                // Drop any cancelled caller waiting on outbound open.
                if pending_open
                    .as_ref()
                    .is_some_and(oneshot::Sender::is_closed)
                {
                    pending_open = None;
                }

                let mut progressed = false;
                if pending_open.is_none() && !open_closed {
                    match open_rx.poll_recv(cx) {
                        Poll::Ready(Some(tx)) => {
                            if !tx.is_closed() {
                                pending_open = Some(tx);
                            }
                            progressed = true;
                        }
                        Poll::Ready(None) => {
                            open_closed = true;
                            if mode == Mode::Client || inbound_tx.is_none() {
                                closing = true;
                                continue;
                            }
                        }
                        Poll::Pending => {}
                    }
                }

                if let Some(reply_tx) = pending_open.take() {
                    match connection.poll_new_outbound(cx) {
                        Poll::Ready(Ok(stream)) => {
                            let _ = reply_tx.send(Ok(stream.compat()));
                            progressed = true;
                        }
                        Poll::Ready(Err(err)) => {
                            let mapped = map_yamux_error(err, &driver_limits);
                            let _ = reply_tx.send(Err(mapped));
                            progressed = true;
                        }
                        Poll::Pending => {
                            pending_open = Some(reply_tx);
                        }
                    }
                }

                // Always poll inbound so yamux continuously drains frames and window updates.
                match connection.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(stream))) => {
                        if let Some(tx) = &inbound_tx {
                            let _ = tx.send(stream.compat());
                        }
                        progressed = true;
                    }
                    Poll::Ready(Some(Err(err))) => {
                        driver_closed.store(true, Ordering::Release);
                        if let Some(tx) = pending_open.take() {
                            let _ = tx.send(Err(ProtocolError::SessionClosed));
                        }
                        if mode == Mode::Server && is_peer_disconnect(&err) {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(map_yamux_error(err, &driver_limits)));
                    }
                    Poll::Ready(None) => {
                        driver_closed.store(true, Ordering::Release);
                        if let Some(tx) = pending_open.take() {
                            let _ = tx.send(Err(ProtocolError::SessionClosed));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => {}
                }

                if !progressed {
                    return Poll::Pending;
                }
            }
        })
        .await
    });

    (
        YamuxHandle {
            open_tx,
            close_tx,
            active_streams,
            closed,
            limits,
            budget,
        },
        join,
    )
}

fn is_peer_disconnect(err: &ConnectionError) -> bool {
    match err {
        ConnectionError::Closed => true,
        ConnectionError::Io(io_err) => matches!(
            io_err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
        ),
        _ => false,
    }
}

fn map_yamux_error(err: ConnectionError, limits: &ProtocolLimits) -> ProtocolError {
    match err {
        ConnectionError::TooManyStreams => {
            limits.streams_limit_exceeded(limits.max_concurrent_streams + 1)
        }
        ConnectionError::Closed => ProtocolError::SessionClosed,
        other => ProtocolError::Transport(other.to_string()),
    }
}
