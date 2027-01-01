use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig_protocol::{OomEvent, OomTrigger};
use serde::{Deserialize, Serialize};

use crate::error::OffrigError;
use crate::sync::SyncStats;

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;

static REPORT_NONCE: AtomicU64 = AtomicU64::new(1);

/// Structured error section inside `--json`, `--json=stream`, and `--report-file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportError {
    pub code: String,
    pub message: String,
}

/// Resource & OOM telemetry block (`oom_events` populated by M5 memory guard; `estimated_cost_usd`
/// populated by priced cloud Providers).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunTelemetry {
    pub peak_memory_bytes: Option<u64>,
    pub cpu_ms: Option<u64>,
    pub oom_events: Vec<OomEvent>,
    pub estimated_cost_usd: Option<f64>,
}

/// Format an actionable single-line stderr diagnostic for an OOM intervention, naming the
/// killed process, RSS, limit, triggering `[resources]` threshold key, concurrency hint,
/// and `offrig sandbox resize`.
pub fn format_oom_diagnostic(ev: &OomEvent) -> String {
    let rss_mib = ev.rss_bytes / (1024 * 1024);
    let limit_mib = ev.limit_bytes / (1024 * 1024);
    let used_mib = ev.used_bytes / (1024 * 1024);
    let level = match ev.trigger {
        OomTrigger::Soft => "soft",
        OomTrigger::Hard => "hard",
    };
    let key = if ev.threshold_key.is_empty() {
        "resources.memory_guard"
    } else {
        ev.threshold_key.as_str()
    };
    let sig_name = match ev.signal {
        9 => "SIGKILL",
        15 => "SIGTERM",
        other => {
            return format!(
                "offrig: memory guard ({level} threshold `{key}`) sent signal {other} to `{}` (pid {}, rss {} MiB, working set {} / {} MiB); reduce concurrency (e.g. `-j`/`--max-workers`), run `offrig sandbox resize --memory <MiB>`, or raise `[resources] memory_mib` in `offrig.toml` (check `offrig.local.toml` overrides)",
                ev.comm, ev.pid, rss_mib, used_mib, limit_mib
            );
        }
    };
    format!(
        "offrig: memory guard ({level} threshold `{key}`) sent {sig_name} to `{}` (pid {}, rss {} MiB, working set {} / {} MiB); reduce concurrency (e.g. `-j`/`--max-workers`), run `offrig sandbox resize --memory <MiB>`, or raise `[resources] memory_mib` in `offrig.toml` (check `offrig.local.toml` overrides)",
        ev.comm, ev.pid, rss_mib, used_mib, limit_mib
    )
}

/// Smart **Write-back** telemetry block (`schema_version: 1`, additive in M3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackStats {
    pub files_written: u64,
    pub files_deleted: u64,
    #[serde(default)]
    pub bytes_transferred: u64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_exit_code: Option<i32>,
}

/// Versioned JSON summary envelope (`schema_version: 1`) emitted by `--json`
/// and written by `--report-file <path>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub duration_ms: u64,
    pub rig: String,
    pub sandbox: Option<String>,
    pub sync: Option<SyncStats>,
    pub writeback: Option<WritebackStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    pub telemetry: RunTelemetry,
    pub error: Option<ReportError>,
}

/// Context needed to construct a structured error `RunReport`.
#[derive(Debug, Clone)]
pub struct ErrorEnvelopeContext {
    pub rig: String,
    pub sandbox: Option<String>,
    pub sync: Option<SyncStats>,
    pub writeback: Option<WritebackStats>,
    pub duration_ms: u64,
    pub include_streams: bool,
    pub stdout: String,
    pub stderr: String,
}

impl ErrorEnvelopeContext {
    pub fn early(rig: impl Into<String>, include_streams: bool) -> Self {
        Self {
            rig: rig.into(),
            sandbox: None,
            sync: None,
            writeback: None,
            duration_ms: 0,
            include_streams,
            stdout: String::new(),
            stderr: String::new(),
        }
    }
}

impl RunReport {
    pub fn error_envelope(ctx: ErrorEnvelopeContext, err: &OffrigError) -> Self {
        Self {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            exit_code: i32::from(err.exit_code()),
            signal: None,
            duration_ms: ctx.duration_ms,
            rig: ctx.rig,
            sandbox: ctx.sandbox,
            sync: ctx.sync,
            writeback: ctx.writeback,
            stdout: ctx.include_streams.then_some(ctx.stdout),
            stderr: ctx.include_streams.then_some(ctx.stderr),
            telemetry: RunTelemetry::default(),
            error: Some(ReportError {
                code: err.error_code().to_string(),
                message: err.to_string(),
            }),
        }
    }

    /// Clone this report with `stdout`/`stderr` omitted (for `--report-file` and
    /// `--json=stream`'s final `run_complete` event).
    pub fn without_streams(&self) -> Self {
        let mut cloned = self.clone();
        cloned.stdout = None;
        cloned.stderr = None;
        cloned
    }

    /// Redact any secret values (raw + RFC 4648 base64) from `stdout`, `stderr`, and
    /// `error.message` in place.
    pub fn redact_with(&mut self, secret_values: &[&str]) {
        if secret_values.is_empty() {
            return;
        }
        if let Some(ref mut out) = self.stdout {
            *out = crate::secrets::redact_secrets_with_base64(out, secret_values);
        }
        if let Some(ref mut err) = self.stderr {
            *err = crate::secrets::redact_secrets_with_base64(err, secret_values);
        }
        if let Some(ref mut rep_err) = self.error {
            rep_err.message =
                crate::secrets::redact_secrets_with_base64(&rep_err.message, secret_values);
        }
    }
}

/// NDJSON event variants emitted under `--json=stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    SyncComplete {
        schema_version: u32,
        rig: String,
        sandbox: String,
        sync: SyncStats,
    },
    RunStart {
        schema_version: u32,
        run_id: u64,
        rig: String,
        sandbox: String,
        argv: Vec<String>,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    OomEvent {
        schema_version: u32,
        rig: String,
        sandbox: String,
        event: OomEvent,
    },
    WritebackComplete {
        schema_version: u32,
        rig: String,
        sandbox: String,
        writeback: WritebackStats,
    },
    RunComplete {
        #[serde(flatten)]
        report: Box<RunReport>,
    },
    Error {
        schema_version: u32,
        exit_code: i32,
        rig: String,
        sandbox: Option<String>,
        error: ReportError,
    },
}

/// Buffers up to 3 trailing incomplete UTF-8 bytes across `0x03` output chunks
/// so valid multi-byte codepoints are never split into spurious `U+FFFD`.
#[derive(Debug, Default)]
pub struct Utf8StreamCarry {
    pending: Vec<u8>,
}

impl Utf8StreamCarry {
    pub fn push(&mut self, chunk: &[u8]) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let mut combined = std::mem::take(&mut self.pending);
        combined.extend_from_slice(chunk);

        let mut out = String::new();
        let mut slice = combined.as_slice();
        while !slice.is_empty() {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    out.push_str(valid);
                    slice = &[];
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // Safety by construction: `from_utf8` verified `..valid_up_to`.
                        out.push_str(&String::from_utf8_lossy(&slice[..valid_up_to]));
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            slice = &slice[valid_up_to + invalid_len..];
                        }
                        None => {
                            // Incomplete trailing multi-byte sequence (1..=3 bytes).
                            self.pending.extend_from_slice(&slice[valid_up_to..]);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    pub fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let leftover = std::mem::take(&mut self.pending);
        String::from_utf8_lossy(&leftover).into_owned()
    }
}

/// Early validation of `--report-file <path>` before sync/exec starts.
pub fn validate_report_file_path(path: &Path) -> Result<(), OffrigError> {
    if path.as_os_str().is_empty() {
        return Err(OffrigError::ReportFile(
            "--report-file path must not be empty".to_string(),
        ));
    }
    if path.is_dir() {
        return Err(OffrigError::ReportFile(format!(
            "`{}` is a directory",
            path.display()
        )));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(OffrigError::ReportFile(format!(
            "parent directory `{}` does not exist",
            parent.display()
        )));
    }
    Ok(())
}

/// Write a `RunReport` JSON file atomically via sibling temp file + `rename`.
pub fn write_report_file_atomic(path: &Path, report: &RunReport) -> Result<(), OffrigError> {
    validate_report_file_path(path)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report.json");
    let nonce = REPORT_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.offrig-tmp.{}.{nonce}", std::process::id()));

    let json = serde_json::to_vec_pretty(&report.without_streams())
        .map_err(|err| OffrigError::ReportFile(format!("failed serializing report: {err}")))?;

    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&json)?;
        f.write_all(b"\n")?;
        f.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::ReportFile(format!(
            "failed writing `{}`: {err}",
            path.display()
        )));
    }

    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        OffrigError::ReportFile(format!(
            "failed committing report file `{}`: {err}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_carry_preserves_split_multibyte_codepoints() {
        let rocket = "hi 🚀!".as_bytes();
        // Split right inside the 4-byte emoji.
        let mut carry = Utf8StreamCarry::default();
        let part1 = carry.push(&rocket[..5]);
        let part2 = carry.push(&rocket[5..]);
        let tail = carry.finish();
        assert_eq!(format!("{part1}{part2}{tail}"), "hi 🚀!");
    }

    #[test]
    fn oom_diagnostic_names_memory_mib_config_and_overrides_for_all_signals() {
        for (signal, trigger, key) in [
            (9, OomTrigger::Hard, "resources.memory_guard_hard_pct"),
            (15, OomTrigger::Soft, "resources.memory_guard_soft_pct"),
            (11, OomTrigger::Hard, ""),
        ] {
            let ev = OomEvent {
                pid: 4242,
                comm: "node".to_string(),
                rss_bytes: 700 * 1024 * 1024,
                used_bytes: 980 * 1024 * 1024,
                limit_bytes: 1024 * 1024 * 1024,
                signal,
                trigger,
                threshold_key: key.to_string(),
                timestamp: "2026-12-01T12:00:00Z".to_string(),
                run_id: Some(7),
            };
            let diag = format_oom_diagnostic(&ev);
            for expected in [
                "[resources] memory_mib",
                "offrig.toml",
                "offrig.local.toml",
                "offrig sandbox resize --memory <MiB>",
            ] {
                assert!(
                    diag.contains(expected),
                    "signal {signal} diagnostic missing `{expected}`: {diag}"
                );
            }
        }
    }

    #[test]
    fn utf8_carry_replaces_invalid_bytes_and_trailing_truncated_sequence() {
        let mut carry = Utf8StreamCarry::default();
        let a = carry.push(&[b'a', 0xff, b'b', 0xf0, 0x9f]);
        let b = carry.finish();
        assert_eq!(a, "a\u{FFFD}b");
        assert_eq!(b, "\u{FFFD}");
    }
}
