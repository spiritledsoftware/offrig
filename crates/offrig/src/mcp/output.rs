//! Bounded `O(cap)` UTF-8-safe 25% head / 75% tail output capture and `McpRunEnvelope` (`ADR-0021`).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::OffrigError;
use crate::secrets::build_redaction_needles;
use crate::telemetry::RunReport;

/// Default maximum per-stream captured output size (`256 KiB`).
pub const DEFAULT_MCP_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Default per-call ceiling for `max_output_bytes` (`4 MiB`) unless raised via env.
pub const DEFAULT_MCP_MAX_OUTPUT_CEILING: usize = 4 * 1024 * 1024;
/// Environment variable overriding default `mcp_max_output_bytes` (and raising the ceiling).
pub const ENV_MCP_MAX_OUTPUT_BYTES: &str = "OFFRIG_MCP_MAX_OUTPUT_BYTES";

/// Resolved `(default_cap, active_ceiling)` pair for `offrig_run` stream capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputByteLimits {
    pub default_bytes: usize,
    pub ceiling_bytes: usize,
}

impl OutputByteLimits {
    pub fn from_env() -> Result<Self, OffrigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        match lookup(ENV_MCP_MAX_OUTPUT_BYTES) {
            None => Ok(Self {
                default_bytes: DEFAULT_MCP_MAX_OUTPUT_BYTES,
                ceiling_bytes: DEFAULT_MCP_MAX_OUTPUT_CEILING,
            }),
            Some(raw) if raw.trim().is_empty() => Ok(Self {
                default_bytes: DEFAULT_MCP_MAX_OUTPUT_BYTES,
                ceiling_bytes: DEFAULT_MCP_MAX_OUTPUT_CEILING,
            }),
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(n) if n > 0 => Ok(Self {
                    default_bytes: n,
                    ceiling_bytes: n.max(DEFAULT_MCP_MAX_OUTPUT_CEILING),
                }),
                _ => Err(OffrigError::Config(format!(
                    "invalid environment variable {ENV_MCP_MAX_OUTPUT_BYTES}={raw:?}: \
                     must be a positive integer byte count"
                ))),
            },
        }
    }
}

/// Result produced by [`BoundedOutputBuffer::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutputResult {
    pub text: String,
    pub truncated: bool,
    pub total_bytes: u64,
}

/// Captures a raw byte stream in `O(cap)` memory, preserving 25% head + 75% tail on valid
/// UTF-8 codepoint boundaries when total stream bytes exceed `cap`.
#[derive(Debug)]
pub struct BoundedOutputBuffer {
    cap: usize,
    head_cap: usize,
    tail_cap: usize,
    total_bytes: u64,
    truncated: bool,
    /// When `!truncated`, holds the complete raw stream (`len <= cap`).
    /// When `truncated`, holds the frozen head bytes (`len <= head_cap`).
    head: Vec<u8>,
    /// Populated once `total_bytes > cap`: sliding window of up to `tail_cap` newest bytes.
    tail: VecDeque<u8>,
}

impl BoundedOutputBuffer {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        let head_cap = cap / 4;
        let tail_cap = cap.saturating_sub(head_cap);
        Self {
            cap,
            head_cap,
            tail_cap,
            total_bytes: 0,
            truncated: false,
            head: Vec::with_capacity(cap.min(8192)),
            tail: VecDeque::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);

        if !self.truncated {
            if self.head.len().saturating_add(bytes.len()) <= self.cap {
                self.head.extend_from_slice(bytes);
                return;
            }

            // Transition into bounded head+tail mode.
            self.truncated = true;
            let mut combined = Vec::with_capacity(self.head.len() + bytes.len());
            combined.extend_from_slice(&self.head);
            combined.extend_from_slice(bytes);

            self.head.clear();
            let head_take = self.head_cap.min(combined.len());
            self.head.extend_from_slice(&combined[..head_take]);

            self.tail = VecDeque::with_capacity(self.tail_cap.min(8192));
            let tail_start = combined.len().saturating_sub(self.tail_cap);
            self.tail.extend(&combined[tail_start..]);
            return;
        }

        if self.tail_cap == 0 {
            return;
        }
        if bytes.len() >= self.tail_cap {
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - self.tail_cap..]);
        } else {
            let overflow = self
                .tail
                .len()
                .saturating_add(bytes.len())
                .saturating_sub(self.tail_cap);
            for _ in 0..overflow {
                self.tail.pop_front();
            }
            self.tail.extend(bytes);
        }
    }

    pub fn finish(self) -> BoundedOutputResult {
        if !self.truncated {
            return BoundedOutputResult {
                text: String::from_utf8_lossy(&self.head).into_owned(),
                truncated: false,
                total_bytes: self.total_bytes,
            };
        }

        let head_str = decode_head_utf8_safe(&self.head);
        let tail_bytes: Vec<u8> = self.tail.into_iter().collect();
        let tail_str = decode_tail_utf8_safe(&tail_bytes);
        let marker = format!(
            "\n... [offrig: output truncated ({total} bytes total, limit mcp_max_output_bytes={cap} bytes; \
             override via `max_output_bytes` or `{ENV_MCP_MAX_OUTPUT_BYTES}`)] ...\n",
            total = self.total_bytes,
            cap = self.cap
        );

        let mut text = String::with_capacity(head_str.len() + marker.len() + tail_str.len());
        text.push_str(&head_str);
        text.push_str(&marker);
        text.push_str(&tail_str);

        BoundedOutputResult {
            text,
            truncated: true,
            total_bytes: self.total_bytes,
        }
    }
}

/// Decode `head` bytes without emitting a spurious trailing `U+FFFD` caused solely by
/// cutting mid-codepoint at `head_cap`.
fn decode_head_utf8_safe(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(valid) => valid.to_string(),
        Err(err) => {
            let end = if err.error_len().is_none() {
                err.valid_up_to()
            } else {
                // Real invalid UTF-8 earlier in the buffer; trim any trailing incomplete sequence.
                let tail_start = bytes.len().saturating_sub(4);
                match std::str::from_utf8(&bytes[tail_start..]) {
                    Err(tail_err) if tail_err.error_len().is_none() => {
                        tail_start + tail_err.valid_up_to()
                    }
                    _ => bytes.len(),
                }
            };
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        }
    }
}

/// Decode `tail` bytes skipping any leading UTF-8 continuation bytes (`0x80..=0xBF`) created
/// by dropping earlier bytes mid-codepoint.
fn decode_tail_utf8_safe(bytes: &[u8]) -> String {
    let mut start = 0usize;
    let max_skip = bytes.len().min(3);
    while start < max_skip && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Streaming redacting wrapper around [`BoundedOutputBuffer`] that redacts secrets (raw
/// and RFC 4648 base64) BEFORE bytes enter head/tail truncation, preventing partial secret
/// leakage across either chunk boundaries or the 25%/75% truncation cut.
#[derive(Debug)]
pub struct RedactingOutputBuffer {
    inner: BoundedOutputBuffer,
    needles: Vec<Vec<u8>>,
    max_needle_len: usize,
    pending: Vec<u8>,
}

impl RedactingOutputBuffer {
    pub fn new(cap: usize, secrets: &[&str]) -> Self {
        let needles: Vec<Vec<u8>> = build_redaction_needles(secrets)
            .into_iter()
            .map(String::into_bytes)
            .collect();
        let max_needle_len = needles.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            inner: BoundedOutputBuffer::new(cap),
            needles,
            max_needle_len,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.needles.is_empty() {
            self.inner.push(bytes);
            return;
        }
        self.pending.extend_from_slice(bytes);
        self.drain_safe(false);
    }

    pub fn finish(mut self) -> BoundedOutputResult {
        if !self.pending.is_empty() {
            self.drain_safe(true);
            debug_assert!(self.pending.is_empty());
        }
        self.inner.finish()
    }

    fn drain_safe(&mut self, flush_all: bool) {
        const REPLACEMENT: &[u8] = b"<redacted>";
        let min_remaining = if flush_all { 1 } else { self.max_needle_len };
        let mut pos = 0usize;
        let mut plain_start = 0usize;

        while self.pending.len().saturating_sub(pos) >= min_remaining {
            let tail = &self.pending[pos..];
            // `self.needles` is sorted longest-first, and while `!flush_all` at least
            // `max_needle_len` bytes remain in `pending`, so the first matching needle is
            // guaranteed to be the longest match across chunk boundaries. Replacements are
            // emitted directly into `self.inner` so `<redacted>` is never re-scanned.
            if let Some(needle) = self
                .needles
                .iter()
                .find(|n| !n.is_empty() && tail.starts_with(n.as_slice()))
            {
                if pos > plain_start {
                    self.inner.push(&self.pending[plain_start..pos]);
                }
                self.inner.push(REPLACEMENT);
                pos += needle.len();
                plain_start = pos;
            } else {
                pos += 1;
            }
        }
        if pos > plain_start {
            self.inner.push(&self.pending[plain_start..pos]);
        }
        if pos > 0 {
            self.pending.drain(..pos);
        }
    }
}

/// Structured `schema_version: 1` envelope returned by `offrig_run` over MCP.
///
/// Flattens [`RunReport`] while adding MCP-specific truncation metadata and warnings
/// (leaving the CLI `RunReport` schema unchanged).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpRunEnvelope {
    #[serde(flatten)]
    pub report: RunReport,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub max_output_bytes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_output_is_not_truncated() {
        let mut buf = BoundedOutputBuffer::new(1024);
        buf.push(b"hello ");
        buf.push("world 🚀".as_bytes());
        let res = buf.finish();
        assert!(!res.truncated);
        assert_eq!(res.text, "hello world 🚀");
        assert_eq!(res.total_bytes, "hello world 🚀".len() as u64);
    }

    #[test]
    fn large_multibyte_output_preserves_head_tail_utf8_boundaries_and_names_limit() {
        // 4-byte emoji repeated 100 times = 400 bytes; cap = 100 (head=25 -> splits emoji at byte 25!).
        let mut buf = BoundedOutputBuffer::new(100);
        let payload = "🚀".repeat(100);
        for chunk in payload.as_bytes().chunks(13) {
            buf.push(chunk);
        }
        let res = buf.finish();
        assert!(res.truncated);
        assert_eq!(res.total_bytes, 400);
        assert!(
            !res.text.contains('\u{FFFD}'),
            "truncation must not produce replacement chars: {:?}",
            res.text
        );
        assert!(res.text.contains("mcp_max_output_bytes=100"));
        assert!(res.text.contains("max_output_bytes"));
        assert!(res.text.contains(ENV_MCP_MAX_OUTPUT_BYTES));
        assert!(res.text.starts_with("🚀🚀🚀🚀🚀🚀"));
        assert!(res.text.ends_with("🚀🚀🚀🚀🚀🚀"));
    }

    #[test]
    fn env_override_raises_default_and_ceiling() {
        let def = OutputByteLimits::from_lookup(|_| None).unwrap();
        assert_eq!(def.default_bytes, DEFAULT_MCP_MAX_OUTPUT_BYTES);
        assert_eq!(def.ceiling_bytes, DEFAULT_MCP_MAX_OUTPUT_CEILING);

        let raised =
            OutputByteLimits::from_lookup(|_| Some((8 * 1024 * 1024).to_string())).unwrap();
        assert_eq!(raised.default_bytes, 8 * 1024 * 1024);
        assert_eq!(raised.ceiling_bytes, 8 * 1024 * 1024);

        let lowered = OutputByteLimits::from_lookup(|_| Some("4096".to_string())).unwrap();
        assert_eq!(lowered.default_bytes, 4096);
        assert_eq!(lowered.ceiling_bytes, DEFAULT_MCP_MAX_OUTPUT_CEILING);

        assert!(OutputByteLimits::from_lookup(|_| Some("0".to_string())).is_err());
    }

    #[test]
    fn redacting_buffer_redacts_secrets_straddling_chunks_and_truncation_cut() {
        let secret = "sk_straddle_secret_987654321";
        let b64 = crate::secrets::encode_base64_standard(secret.as_bytes());
        // Place the secret right across byte 25 (the 25% head cut for cap = 100!) AND
        // stream it in tiny 7-byte chunks so it straddles chunk boundaries too.
        let payload = format!(
            "{prefix}{secret}{middle}{b64}{suffix}",
            prefix = "A".repeat(18),
            middle = "M".repeat(200),
            suffix = "Z".repeat(20)
        );
        let mut buf = RedactingOutputBuffer::new(100, &[secret]);
        for chunk in payload.as_bytes().chunks(7) {
            buf.push(chunk);
        }
        let res = buf.finish();
        assert!(res.truncated);
        assert!(
            !res.text.contains("straddle") && !res.text.contains(&b64[..8]),
            "straddling secret leaked past truncation cut: {}",
            res.text
        );
        assert!(res.text.contains("<redacted>"));
    }

    #[test]
    fn redacting_buffer_preserves_longest_first_across_chunks_and_never_re_redacts_marker() {
        // Shared-prefix secrets split across chunks must match the longer secret intact.
        let short_secret = "tok_prod_";
        let long_secret = "tok_prod_s3cr3t_9988";
        let mut buf = RedactingOutputBuffer::new(4096, &[short_secret, long_secret]);
        buf.push(b"hdr=tok_prod_");
        buf.push(b"s3cr3t_9988 end");
        let res = buf.finish();
        assert_eq!(res.text, "hdr=<redacted> end");

        // A secret that is a substring of `<redacted>` must not trigger recursive re-redaction.
        let mut buf2 = RedactingOutputBuffer::new(4096, &["redacted"]);
        for b in b"val=redacted tail_padding_here_1234567890".chunks(3) {
            buf2.push(b);
        }
        let res2 = buf2.finish();
        assert_eq!(res2.text, "val=<redacted> tail_padding_here_1234567890");
    }
}
