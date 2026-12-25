//! JSON-RPC 2.0 wire types and bounded newline-delimited stdio framing for `offrig mcp`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::error::OffrigError;

/// Default maximum inbound JSON-RPC line/frame length (`16 MiB`).
pub const DEFAULT_MCP_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable overriding [`DEFAULT_MCP_MAX_FRAME_BYTES`].
pub const ENV_MCP_MAX_FRAME_BYTES: &str = "OFFRIG_MCP_MAX_FRAME_BYTES";

/// JSON-RPC 2.0 standard error codes.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// JSON-RPC 2.0 request/response identifier (string or integer per MCP schema `RequestId`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    String(String),
    Number(i64),
}

/// Outbound JSON-RPC 2.0 wire frame serialized as a single UTF-8 line (zero embedded `\n`).
#[derive(Debug, Clone)]
pub enum OutboundFrame {
    Response {
        id: JsonRpcId,
        result: Value,
    },
    Error {
        id: Option<JsonRpcId>,
        code: i64,
        message: String,
        data: Option<Value>,
    },
    Notification {
        method: &'static str,
        params: Value,
    },
    ServerRequest {
        id: JsonRpcId,
        method: &'static str,
        params: Value,
    },
}

impl OutboundFrame {
    /// Serialize to a single-line JSON string (guaranteed free of raw `\n` / `\r`).
    pub fn to_json_line(&self) -> Result<String, OffrigError> {
        let val = match self {
            Self::Response { id, result } => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            }),
            Self::Error {
                id,
                code,
                message,
                data,
            } => {
                let mut err_obj = serde_json::Map::new();
                err_obj.insert("code".into(), json!(code));
                err_obj.insert("message".into(), json!(message));
                if let Some(d) = data {
                    err_obj.insert("data".into(), d.clone());
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": Value::Object(err_obj),
                })
            }
            Self::Notification { method, params } => json!({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
            }),
            Self::ServerRequest { id, method, params } => json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }),
        };
        serde_json::to_string(&val)
            .map_err(|err| OffrigError::Sync(format!("failed serializing MCP frame: {err}")))
    }
}

/// Outcome of reading one newline-delimited inbound frame with a strict byte ceiling.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadLineOutcome {
    Eof,
    Line(Vec<u8>),
    Overflow { limit: usize },
}

/// Resolve `OFFRIG_MCP_MAX_FRAME_BYTES` (defaulting to `16 MiB`).
pub fn resolve_max_frame_bytes_from_lookup<F>(mut lookup: F) -> Result<usize, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    match lookup(ENV_MCP_MAX_FRAME_BYTES) {
        None => Ok(DEFAULT_MCP_MAX_FRAME_BYTES),
        Some(raw) if raw.trim().is_empty() => Ok(DEFAULT_MCP_MAX_FRAME_BYTES),
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(OffrigError::Config(format!(
                "invalid environment variable {ENV_MCP_MAX_FRAME_BYTES}={raw:?}: \
                 must be a positive integer byte count"
            ))),
        },
    }
}

/// Read one newline-delimited frame from `reader` without allocating more than `max_bytes`.
///
/// If a line exceeds `max_bytes` (excluding the trailing `\n` / `\r\n`), drains the
/// remainder of the line through `\n` (or EOF) so subsequent JSON-RPC frames remain
/// cleanly synchronized, returning [`ReadLineOutcome::Overflow`].
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<ReadLineOutcome> {
    let mut buf = Vec::new();
    let mut overflowed = false;
    let mut saw_any_byte = false;
    let mut pending_cr = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if !saw_any_byte {
                return Ok(ReadLineOutcome::Eof);
            }
            if pending_cr && !overflowed {
                if buf.len().saturating_add(1) > max_bytes {
                    overflowed = true;
                    buf.clear();
                } else {
                    buf.push(b'\r');
                }
            }
            break;
        }
        saw_any_byte = true;

        if pending_cr {
            pending_cr = false;
            if available[0] == b'\n' {
                reader.consume(1);
                break;
            }
            if !overflowed {
                if buf.len().saturating_add(1) > max_bytes {
                    overflowed = true;
                    buf.clear();
                } else {
                    buf.push(b'\r');
                }
            }
        }

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let chunk = match newline_pos {
            Some(pos) => &available[..pos],
            None => available,
        };

        if !overflowed {
            let effective_chunk = if chunk.ends_with(b"\r") {
                if newline_pos.is_none() {
                    pending_cr = true;
                }
                &chunk[..chunk.len() - 1]
            } else {
                chunk
            };
            let next_len = buf.len().saturating_add(effective_chunk.len());
            if next_len > max_bytes {
                overflowed = true;
                buf.clear();
            } else {
                buf.extend_from_slice(effective_chunk);
            }
        }

        let consume_len = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        reader.consume(consume_len);

        if newline_pos.is_some() {
            break;
        }
    }

    if overflowed {
        Ok(ReadLineOutcome::Overflow { limit: max_bytes })
    } else {
        Ok(ReadLineOutcome::Line(buf))
    }
}

/// Format the canonical `-32600` error message for an oversized inbound frame, naming both
/// the limit (`mcp_max_frame_bytes`) and its env override (`OFFRIG_MCP_MAX_FRAME_BYTES`).
pub fn format_frame_overflow_message(limit: usize) -> String {
    format!(
        "inbound MCP JSON-RPC frame exceeded mcp_max_frame_bytes ({limit} bytes); \
         raise it via {ENV_MCP_MAX_FRAME_BYTES}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn bounded_line_reader_drains_overflow_and_resyncs_next_frame() {
        let input = b"{\"ok\":1}\nxxxxxxxxxxxxxxxxxxxx\n{\"ok\":2}\r\n";
        let mut reader = BufReader::new(&input[..]);

        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            ReadLineOutcome::Line(b"{\"ok\":1}".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            ReadLineOutcome::Overflow { limit: 12 }
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            ReadLineOutcome::Line(b"{\"ok\":2}".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 12).await.unwrap(),
            ReadLineOutcome::Eof
        );
    }

    #[tokio::test]
    async fn bounded_line_reader_handles_split_crlf_at_exact_limit() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, ReadBuf};

        struct ChunkedReader<'a> {
            chunks: [&'a [u8]; 2],
            idx: usize,
            offset: usize,
        }

        impl AsyncRead for ChunkedReader<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.idx >= self.chunks.len() {
                    return Poll::Ready(Ok(()));
                }
                let chunk = &self.chunks[self.idx][self.offset..];
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                self.offset += n;
                if self.offset == self.chunks[self.idx].len() {
                    self.idx += 1;
                    self.offset = 0;
                }
                Poll::Ready(Ok(()))
            }
        }

        let stream = ChunkedReader {
            chunks: [b"12345\r", b"\nnext\n"],
            idx: 0,
            offset: 0,
        };
        let mut reader = BufReader::new(stream);
        assert_eq!(
            read_bounded_line(&mut reader, 5).await.unwrap(),
            ReadLineOutcome::Line(b"12345".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 5).await.unwrap(),
            ReadLineOutcome::Line(b"next".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 5).await.unwrap(),
            ReadLineOutcome::Eof
        );
    }
}
