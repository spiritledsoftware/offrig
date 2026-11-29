use std::future::poll_fn;
use std::task::Poll;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, ConnectionError, Mode};

use crate::limits::ENV_MAX_STREAMS;
use crate::{ProtocolError, ProtocolLimits};

pub(crate) type YamuxStream = Compat<yamux::Stream>;

enum DriverCommand {
    OpenStream(oneshot::Sender<Result<YamuxStream, ProtocolError>>),
    Close(oneshot::Sender<Result<(), ProtocolError>>),
}

#[derive(Clone)]
pub(crate) struct YamuxHandle {
    cmd_tx: mpsc::Sender<DriverCommand>,
}

impl YamuxHandle {
    pub(crate) async fn open_stream(&self) -> Result<YamuxStream, ProtocolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(DriverCommand::OpenStream(reply_tx))
            .await
            .map_err(|_| ProtocolError::SessionClosed)?;
        reply_rx.await.map_err(|_| ProtocolError::SessionClosed)?
    }

    pub(crate) async fn close(&self) -> Result<(), ProtocolError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(DriverCommand::Close(reply_tx))
            .await
            .is_err()
        {
            return Ok(());
        }
        reply_rx.await.map_err(|_| ProtocolError::SessionClosed)?
    }
}

pub(crate) fn spawn_yamux_driver<T>(
    io: T,
    mode: Mode,
    limits: ProtocolLimits,
    inbound_tx: Option<mpsc::UnboundedSender<YamuxStream>>,
) -> (
    YamuxHandle,
    tokio::task::JoinHandle<Result<(), ProtocolError>>,
)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut cfg = Config::default();
    cfg.set_max_num_streams(limits.max_concurrent_streams);
    let mut connection = Connection::new(io.compat(), cfg, mode);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<DriverCommand>(64);

    let join = tokio::spawn(async move {
        let mut pending_open: Option<oneshot::Sender<Result<YamuxStream, ProtocolError>>> = None;
        let mut close_waiter: Option<oneshot::Sender<Result<(), ProtocolError>>> = None;
        let mut closing = false;
        let mut cmd_closed = false;

        poll_fn(|cx| {
            loop {
                if closing {
                    match connection.poll_close(cx) {
                        Poll::Ready(res) => {
                            let mapped = res.map_err(ProtocolError::from);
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

                // Accept driver commands whenever we are not already waiting on an outbound open.
                let mut progressed = false;
                if pending_open.is_none() && !cmd_closed {
                    match cmd_rx.poll_recv(cx) {
                        Poll::Ready(Some(DriverCommand::OpenStream(tx))) => {
                            pending_open = Some(tx);
                            progressed = true;
                        }
                        Poll::Ready(Some(DriverCommand::Close(tx))) => {
                            close_waiter = Some(tx);
                            closing = true;
                            continue;
                        }
                        Poll::Ready(None) => {
                            cmd_closed = true;
                            // For client sessions (no inbound consumer), dropping all handles closes cleanly.
                            if inbound_tx.is_none() {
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
                            let mapped = map_yamux_error(err, &limits);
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
                        if let Some(tx) = pending_open.take() {
                            let _ = tx.send(Err(ProtocolError::SessionClosed));
                        }
                        return Poll::Ready(Err(map_yamux_error(err, &limits)));
                    }
                    Poll::Ready(None) => {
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

    (YamuxHandle { cmd_tx }, join)
}

fn map_yamux_error(err: ConnectionError, limits: &ProtocolLimits) -> ProtocolError {
    match err {
        ConnectionError::TooManyStreams => ProtocolError::LimitExceeded {
            limit: "max_concurrent_streams",
            actual: limits.max_concurrent_streams + 1,
            max: limits.max_concurrent_streams,
            env_var: ENV_MAX_STREAMS,
        },
        ConnectionError::Closed => ProtocolError::SessionClosed,
        other => ProtocolError::Yamux(other),
    }
}
