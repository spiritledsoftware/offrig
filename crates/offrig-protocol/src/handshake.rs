use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::wire::{FrameBudget, MAGIC_BANNER, read_msgpack_frame, write_msgpack_frame};
use crate::{ClientHello, ProtocolError, ProtocolLimits, ServerHello};

/// Wraps an underlying async stream with any leftover bytes already read past
/// the handshake sentinel or hello payload.
pub(crate) struct PrefixedIo<T> {
    prefix: Vec<u8>,
    offset: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    pub(crate) fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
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

/// Client-side handshake: skip preamble noise up to `MAGIC_BANNER`, decode and
/// validate `ServerHello`, then send `ClientHello`.
pub(crate) async fn client_handshake<T>(
    mut io: T,
    client_hello: &ClientHello,
    limits: &ProtocolLimits,
    budget: &Arc<FrameBudget>,
) -> Result<(PrefixedIo<T>, ServerHello), ProtocolError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let leftover = scan_for_magic_banner(&mut io, limits).await?;
    let mut prefixed = PrefixedIo::new(leftover, io);
    let server_hello: ServerHello = read_msgpack_frame(&mut prefixed, limits, budget).await?;
    if server_hello.protocol_version != client_hello.protocol_version {
        let _ = prefixed.shutdown().await;
        return Err(ProtocolError::ProtocolMismatch {
            client: client_hello.protocol_version,
            server: server_hello.protocol_version,
        });
    }
    write_msgpack_frame(&mut prefixed, client_hello, limits).await?;
    Ok((prefixed, server_hello))
}

/// Worker-side handshake: write `MAGIC_BANNER` + `ServerHello`, read and
/// validate `ClientHello`.
pub(crate) async fn server_handshake<T>(
    mut io: T,
    server_hello: &ServerHello,
    limits: &ProtocolLimits,
    budget: &Arc<FrameBudget>,
) -> Result<(PrefixedIo<T>, ClientHello), ProtocolError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    io.write_all(&MAGIC_BANNER).await?;
    write_msgpack_frame(&mut io, server_hello, limits).await?;
    let client_hello: ClientHello = read_msgpack_frame(&mut io, limits, budget).await?;
    if client_hello.protocol_version != server_hello.protocol_version {
        let _ = io.shutdown().await;
        return Err(ProtocolError::ProtocolMismatch {
            client: client_hello.protocol_version,
            server: server_hello.protocol_version,
        });
    }
    Ok((PrefixedIo::new(Vec::new(), io), client_hello))
}

/// Streaming prefix matcher for the 8-byte `MAGIC_BANNER` (`OFFRIG\x00\x01`).
/// Since `b'O'` does not appear again in `MAGIC_BANNER`, no proper suffix of a
/// matched prefix is itself a prefix; the fallback state after a mismatch is
/// simply `1` if the byte equals `b'O'`, else `0`.
async fn scan_for_magic_banner<R>(
    reader: &mut R,
    limits: &ProtocolLimits,
) -> Result<Vec<u8>, ProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = [0u8; 512];
    let mut matched = 0usize;
    let mut discarded = 0usize;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Err(ProtocolError::UnexpectedHandshakeEof);
        }
        for (idx, &byte) in buf[..n].iter().enumerate() {
            if byte == MAGIC_BANNER[matched] {
                matched += 1;
                if matched == MAGIC_BANNER.len() {
                    return Ok(buf[idx + 1..n].to_vec());
                }
            } else {
                // Every previously matched prefix byte is now confirmed preamble noise.
                if byte == MAGIC_BANNER[0] {
                    discarded += matched;
                    matched = 1;
                } else {
                    discarded += matched + 1;
                    matched = 0;
                }
                limits.check_preamble_len(discarded)?;
            }
        }
        // Even an incomplete trailing partial match cannot push discarded past the cap,
        // so check total non-sentinel bytes read so far if nothing matched yet.
        limits.check_preamble_len(discarded)?;
    }
}
