//! Disposable local telemetry spool (`telemetry-queue.jsonl`), `flock` serialization,
//! cap enforcement (evicting oldest PostHog records first to preserve crashes), and
//! failure/rate-limit backoff state (`telemetry-flush-state.json`) under `<cache_root>` (`ADR-0023`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::update::install::{ensure_private_dir_euid, try_acquire_nonblocking_lock};

pub const TELEMETRY_QUEUE_FILENAME: &str = "telemetry-queue.jsonl";
pub const TELEMETRY_FLUSH_LOCK_FILENAME: &str = "telemetry-flush.lock";
pub const TELEMETRY_FLUSH_STATE_FILENAME: &str = "telemetry-flush-state.json";

pub const MAX_SPOOL_EVENTS: usize = 200;
pub const MAX_SPOOL_BYTES: usize = 256 * 1024;
pub const MAX_SINGLE_EVENT_BYTES: usize = 16 * 1024;
pub const MAX_EVENT_AGE_SECS: i64 = 7 * 86_400;

pub const FLUSH_BATCH_THRESHOLD_EVENTS: usize = 20;
pub const FLUSH_BATCH_THRESHOLD_BYTES: usize = 16 * 1024;
pub const FLUSH_COOLDOWN_SECS: i64 = 30;
pub const FUTURE_SKEW_TOLERANCE_SECS: i64 = 300;

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Pre-scrubbed telemetry record stored as one JSONL line in `telemetry-queue.jsonl`.
/// Never contains PostHog API keys or Sentry DSNs (attached at flush time).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "channel", rename_all = "snake_case")]
pub enum SpoolRecord {
    Posthog {
        queued_at_unix: i64,
        event: serde_json::Value,
    },
    Sentry {
        queued_at_unix: i64,
        event_id: String,
        event: serde_json::Value,
    },
}

impl SpoolRecord {
    pub fn queued_at_unix(&self) -> i64 {
        match self {
            Self::Posthog { queued_at_unix, .. } | Self::Sentry { queued_at_unix, .. } => {
                *queued_at_unix
            }
        }
    }

    pub fn is_sentry(&self) -> bool {
        matches!(self, Self::Sentry { .. })
    }
}

/// Scope for [`purge_spool_under_lock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeScope {
    All,
    UsageOnly,
    ErrorsOnly,
}

/// Persistent flush cooldown & exponential failure backoff state (`telemetry-flush-state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushState {
    pub last_flush_attempt_unix: Option<i64>,
    pub posthog_consecutive_failures: u32,
    pub posthog_backoff_until_unix: Option<i64>,
    pub sentry_consecutive_failures: u32,
    pub sentry_backoff_until_unix: Option<i64>,
}

impl FlushState {
    /// Compute backoff duration for a failure (`300s → 900s → 3600s` cap, or explicit `retry_after_secs`).
    pub fn next_backoff_secs(consecutive_failures: u32, retry_after_secs: Option<u64>) -> i64 {
        if let Some(secs) = retry_after_secs {
            return i64::try_from(secs.clamp(1, 3_600)).unwrap_or(3_600);
        }
        match consecutive_failures {
            0 | 1 => 300,
            2 => 900,
            _ => 3_600,
        }
    }

    pub fn record_posthog_success(&mut self) {
        self.posthog_consecutive_failures = 0;
        self.posthog_backoff_until_unix = None;
    }

    pub fn record_posthog_retryable(&mut self, now_unix: i64, retry_after_secs: Option<u64>) {
        self.posthog_consecutive_failures = self.posthog_consecutive_failures.saturating_add(1);
        let delay = Self::next_backoff_secs(self.posthog_consecutive_failures, retry_after_secs);
        self.posthog_backoff_until_unix = Some(now_unix.saturating_add(delay));
    }

    pub fn record_sentry_success(&mut self) {
        self.sentry_consecutive_failures = 0;
        self.sentry_backoff_until_unix = None;
    }

    pub fn record_sentry_retryable(&mut self, now_unix: i64, retry_after_secs: Option<u64>) {
        self.sentry_consecutive_failures = self.sentry_consecutive_failures.saturating_add(1);
        let delay = Self::next_backoff_secs(self.sentry_consecutive_failures, retry_after_secs);
        self.sentry_backoff_until_unix = Some(now_unix.saturating_add(delay));
    }

    pub fn is_posthog_backed_off(&self, now_unix: i64) -> bool {
        is_future_timestamp_active(self.posthog_backoff_until_unix, now_unix)
    }

    pub fn is_sentry_backed_off(&self, now_unix: i64) -> bool {
        is_future_timestamp_active(self.sentry_backoff_until_unix, now_unix)
    }
}

fn is_future_timestamp_active(until: Option<i64>, now_unix: i64) -> bool {
    let Some(t) = until else {
        return false;
    };
    // Guard against far-future clock skew (anything > 1h + tolerance ahead is treated as skewed).
    if t > now_unix.saturating_add(3_600 + FUTURE_SKEW_TOLERANCE_SECS) {
        return false;
    }
    now_unix < t
}

/// Summary returned after hot-appending a record to `telemetry-queue.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendResult {
    pub appended: bool,
    pub approx_events: usize,
    pub approx_bytes: usize,
}

pub fn queue_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_QUEUE_FILENAME)
}

pub fn lock_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_FLUSH_LOCK_FILENAME)
}

pub fn flush_state_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_FLUSH_STATE_FILENAME)
}

/// Strictly read-only inspection of pending queued events (never creates files or directories).
pub fn read_spool_pending_count_readonly(cache_dir: &Path) -> usize {
    let path = queue_path(cache_dir);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return 0;
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return 0;
    };
    raw.lines().filter(|line| !line.trim().is_empty()).count()
}

/// Hot-path `O_APPEND` of a pre-scrubbed [`SpoolRecord`] (dropping records > 16 KiB).
/// Triggers bounded compaction under `flock` only when the spool exceeds size/count caps.
pub fn append_spool_record(
    cache_dir: &Path,
    record: &SpoolRecord,
    now_unix: i64,
) -> std::io::Result<AppendResult> {
    let mut line = serde_json::to_vec(record)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    line.push(b'\n');
    if line.len() > MAX_SINGLE_EVENT_BYTES {
        return Ok(AppendResult {
            appended: false,
            approx_events: read_spool_pending_count_readonly(cache_dir),
            approx_bytes: fs::symlink_metadata(queue_path(cache_dir))
                .map(|m| usize::try_from(m.len()).unwrap_or(usize::MAX))
                .unwrap_or(0),
        });
    }

    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;

    let qpath = queue_path(cache_dir);
    if let Ok(meta) = fs::symlink_metadata(&qpath)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to append to symlinked `{}`", qpath.display()),
        ));
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&qpath)?;
    file.write_all(&line)?;
    drop(file);

    let size_bytes = fs::symlink_metadata(&qpath)
        .map(|m| usize::try_from(m.len()).unwrap_or(usize::MAX))
        .unwrap_or(line.len());

    // Fast path: count lines cheaply when file is small; compact only if cap exceeded.
    let mut approx_events = read_spool_pending_count_readonly(cache_dir);
    let mut approx_bytes = size_bytes;
    if (approx_events > MAX_SPOOL_EVENTS || approx_bytes > MAX_SPOOL_BYTES)
        && let Ok(Some(_lock)) = try_acquire_nonblocking_lock(&lock_path(cache_dir))
    {
        let records = read_spool_records(&qpath);
        let compacted = compact_records(records, now_unix);
        if write_spool_records_atomic(cache_dir, &compacted).is_ok() {
            approx_events = compacted.len();
            approx_bytes = fs::symlink_metadata(&qpath)
                .map(|m| usize::try_from(m.len()).unwrap_or(0))
                .unwrap_or(0);
        }
    }

    Ok(AppendResult {
        appended: true,
        approx_events,
        approx_bytes,
    })
}

/// Enforce `7d` max age, `200` max events, and `256 KiB` max total bytes,
/// evicting oldest PostHog events first to preserve Sentry crashes.
pub fn compact_records(records: Vec<SpoolRecord>, now_unix: i64) -> Vec<SpoolRecord> {
    let min_allowed_ts = now_unix.saturating_sub(MAX_EVENT_AGE_SECS);
    let mut kept: Vec<(SpoolRecord, usize)> = Vec::new();
    for rec in records {
        if rec.queued_at_unix() < min_allowed_ts {
            continue;
        }
        let Ok(bytes) = serde_json::to_vec(&rec) else {
            continue;
        };
        let line_len = bytes.len() + 1;
        if line_len > MAX_SINGLE_EVENT_BYTES {
            continue;
        }
        kept.push((rec, line_len));
    }

    let mut total_bytes: usize = kept.iter().map(|(_, len)| *len).sum();

    while kept.len() > MAX_SPOOL_EVENTS || total_bytes > MAX_SPOOL_BYTES {
        // Evict oldest PostHog record first; fall back to oldest Sentry only if none left.
        let remove_idx = kept
            .iter()
            .position(|(rec, _)| !rec.is_sentry())
            .unwrap_or(0);
        let (_, removed_len) = kept.remove(remove_idx);
        total_bytes = total_bytes.saturating_sub(removed_len);
    }

    kept.into_iter().map(|(rec, _)| rec).collect()
}

/// Read all valid JSONL records from `path`, ignoring corrupt/empty lines.
pub fn read_spool_records(path: &Path) -> Vec<SpoolRecord> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<SpoolRecord>(line).ok())
        .collect()
}

/// Atomically replace `telemetry-queue.jsonl` with `records` (or remove if empty).
pub fn write_spool_records_atomic(
    cache_dir: &Path,
    records: &[SpoolRecord],
) -> std::io::Result<()> {
    let qpath = queue_path(cache_dir);
    if records.is_empty() {
        if let Ok(meta) = fs::symlink_metadata(&qpath)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&qpath);
        }
        return Ok(());
    }

    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;

    if let Ok(meta) = fs::symlink_metadata(&qpath)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to overwrite symlinked `{}`", qpath.display()),
        ));
    }

    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = cache_dir.join(format!(
        ".telemetry-queue.jsonl.tmp.{}.{nonce}",
        std::process::id()
    ));

    let mut buf = Vec::new();
    for rec in records {
        if let Ok(bytes) = serde_json::to_vec(rec) {
            buf.extend_from_slice(&bytes);
            buf.push(b'\n');
        }
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&buf)?;
    file.sync_all()?;
    drop(file);

    if let Err(err) = fs::rename(&tmp, &qpath) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Purge all or channel-scoped records from `telemetry-queue.jsonl` under `flock`.
pub fn purge_spool_under_lock(cache_dir: &Path, scope: PurgeScope) -> std::io::Result<usize> {
    let qpath = queue_path(cache_dir);
    if !qpath.exists() {
        return Ok(0);
    }
    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;
    let _lock = acquire_blocking_lock_with_fallback(&lock_path(cache_dir))?;

    let records = read_spool_records(&qpath);
    let before = records.len();
    let remaining: Vec<SpoolRecord> = match scope {
        PurgeScope::All => Vec::new(),
        PurgeScope::UsageOnly => records.into_iter().filter(SpoolRecord::is_sentry).collect(),
        PurgeScope::ErrorsOnly => records.into_iter().filter(|r| !r.is_sentry()).collect(),
    };
    let purged = before.saturating_sub(remaining.len());
    write_spool_records_atomic(cache_dir, &remaining)?;
    Ok(purged)
}

fn acquire_blocking_lock_with_fallback(lock_file: &Path) -> std::io::Result<fs::File> {
    if let Ok(meta) = fs::symlink_metadata(lock_file)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to open symlinked lock file `{}`",
                lock_file.display()
            ),
        ));
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_file)?;
    let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive);
    Ok(file)
}

/// Read `telemetry-flush-state.json` (returning default on missing/corrupt).
pub fn read_flush_state(cache_dir: &Path) -> FlushState {
    let path = flush_state_path(cache_dir);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return FlushState::default();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return FlushState::default();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return FlushState::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Atomically write `telemetry-flush-state.json`.
pub fn write_flush_state_atomic(cache_dir: &Path, state: &FlushState) -> std::io::Result<()> {
    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;
    let path = flush_state_path(cache_dir);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to overwrite symlinked `{}`", path.display()),
        ));
    }
    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = cache_dir.join(format!(
        ".telemetry-flush-state.json.tmp.{}.{nonce}",
        std::process::id()
    ));
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&payload)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);

    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Decide whether a short-lived foreground CLI command should spawn detached
/// `offrig telemetry --flush` (`ADR-0023`):
/// - Never spawn if the target channel is currently in failure/rate-limit backoff.
/// - Otherwise spawn ONLY when:
///   (a) the newly appended record is a Sentry error/panic, OR
///   (b) spool reached `>= 20` events or `>= 16 KiB`, OR
///   (c) `>= 30s` elapsed since `last_flush_attempt_unix` (or never attempted / clock skewed).
pub fn should_spawn_detached_flush(
    is_sentry: bool,
    approx_events: usize,
    approx_bytes: usize,
    flush_state: &FlushState,
    now_unix: i64,
) -> bool {
    if is_sentry {
        if flush_state.is_sentry_backed_off(now_unix) {
            return false;
        }
        return true;
    }

    if flush_state.is_posthog_backed_off(now_unix) {
        return false;
    }

    if approx_events >= FLUSH_BATCH_THRESHOLD_EVENTS || approx_bytes >= FLUSH_BATCH_THRESHOLD_BYTES
    {
        return true;
    }

    match flush_state.last_flush_attempt_unix {
        None => true,
        Some(last) => {
            if last > now_unix.saturating_add(FUTURE_SKEW_TOLERANCE_SECS) {
                return true;
            }
            now_unix.saturating_sub(last) >= FLUSH_COOLDOWN_SECS
        }
    }
}
