//! Disposable local telemetry spool (`telemetry-queue.jsonl`), short-held spool `flock`
//! serialization (`telemetry-spool.lock`) separated from flush serialization
//! (`telemetry-flush.lock`), crash-recoverable draining segments
//! (`telemetry-queue.draining.jsonl`), cap enforcement (evicting oldest PostHog records first
//! to preserve crashes), and explicit per-sink failure/rate-limit backoff state
//! (`telemetry-flush-state.json`) under `<cache_root>` (`ADR-0023`).

use std::cell::Cell;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::flock::FlockGuard;
use crate::product_telemetry::state::write_private_file_atomic;
use crate::update::install::ensure_private_dir_euid;

pub const TELEMETRY_QUEUE_FILENAME: &str = "telemetry-queue.jsonl";
pub const TELEMETRY_DRAINING_QUEUE_FILENAME: &str = "telemetry-queue.draining.jsonl";
pub const TELEMETRY_FLUSH_LOCK_FILENAME: &str = "telemetry-flush.lock";
pub const TELEMETRY_SPOOL_LOCK_FILENAME: &str = "telemetry-spool.lock";
pub const TELEMETRY_FLUSH_STATE_FILENAME: &str = "telemetry-flush-state.json";

pub const MAX_SPOOL_EVENTS: usize = 200;
pub const MAX_SPOOL_BYTES: usize = 256 * 1024;
pub const MAX_SINGLE_EVENT_BYTES: usize = 16 * 1024;
pub const MAX_EVENT_AGE_SECS: i64 = 7 * 86_400;

pub const FLUSH_BATCH_THRESHOLD_EVENTS: usize = 20;
pub const FLUSH_BATCH_THRESHOLD_BYTES: usize = 16 * 1024;
pub const FLUSH_COOLDOWN_SECS: i64 = 30;
pub const FUTURE_SKEW_TOLERANCE_SECS: i64 = 300;

thread_local! {
    /// Tracks whether the current thread holds `telemetry-spool.lock` so a panic hook
    /// under `panic = "abort"` cannot self-deadlock by re-locking the same lockfile.
    static IN_SPOOL_LOCK: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn is_spool_lock_held_on_current_thread() -> bool {
    IN_SPOOL_LOCK.with(Cell::get)
}

/// Short-held exclusive `flock` guard for `telemetry-spool.lock` (local disk mutations only;
/// never held across network I/O).
struct SpoolLockGuard {
    _flock: FlockGuard,
}

impl Drop for SpoolLockGuard {
    fn drop(&mut self) {
        IN_SPOOL_LOCK.with(|flag| flag.set(false));
    }
}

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

/// Explicit per-sink retry/backoff state so failure counters and backoff expiry windows
/// cannot diverge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SinkBackoffState {
    #[default]
    Ready,
    BackedOff {
        consecutive_failures: u32,
        until_unix: i64,
    },
}

impl SinkBackoffState {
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

    pub fn consecutive_failures(&self) -> u32 {
        match *self {
            Self::Ready => 0,
            Self::BackedOff {
                consecutive_failures,
                ..
            } => consecutive_failures,
        }
    }

    pub fn until_unix(&self) -> Option<i64> {
        match *self {
            Self::Ready => None,
            Self::BackedOff { until_unix, .. } => Some(until_unix),
        }
    }

    pub fn is_backed_off(&self, now_unix: i64) -> bool {
        match *self {
            Self::Ready => false,
            Self::BackedOff { until_unix, .. } => is_future_timestamp_active(until_unix, now_unix),
        }
    }

    pub fn record_success(&mut self) {
        *self = Self::Ready;
    }

    pub fn record_retryable(&mut self, now_unix: i64, retry_after_secs: Option<u64>) {
        let consecutive_failures = self.consecutive_failures().saturating_add(1);
        let delay = Self::next_backoff_secs(consecutive_failures, retry_after_secs);
        *self = Self::BackedOff {
            consecutive_failures,
            until_unix: now_unix.saturating_add(delay),
        };
    }

    /// Permanent 4xx/3xx drops records without poisoning backoff and clears any expired backoff.
    pub fn record_permanent_failure(&mut self) {
        *self = Self::Ready;
    }
}

/// Persistent flush cooldown & per-sink failure backoff state (`telemetry-flush-state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FlushState {
    pub last_flush_attempt_unix: Option<i64>,
    pub posthog: SinkBackoffState,
    pub sentry: SinkBackoffState,
}

#[derive(Deserialize)]
struct RawFlushState {
    #[serde(default)]
    last_flush_attempt_unix: Option<i64>,
    #[serde(default)]
    posthog: Option<SinkBackoffState>,
    #[serde(default)]
    sentry: Option<SinkBackoffState>,
    // Legacy flat fields preserved for backward-compatible deserialization.
    #[serde(default)]
    posthog_consecutive_failures: Option<u32>,
    #[serde(default)]
    posthog_backoff_until_unix: Option<i64>,
    #[serde(default)]
    sentry_consecutive_failures: Option<u32>,
    #[serde(default)]
    sentry_backoff_until_unix: Option<i64>,
}

fn sink_state_from_legacy(
    consecutive_failures: Option<u32>,
    backoff_until_unix: Option<i64>,
) -> SinkBackoffState {
    match backoff_until_unix {
        Some(until_unix) => SinkBackoffState::BackedOff {
            consecutive_failures: consecutive_failures.unwrap_or(1).max(1),
            until_unix,
        },
        None => SinkBackoffState::Ready,
    }
}

fn normalize_sink_state(state: SinkBackoffState) -> SinkBackoffState {
    match state {
        SinkBackoffState::Ready => SinkBackoffState::Ready,
        SinkBackoffState::BackedOff {
            consecutive_failures,
            until_unix,
        } => SinkBackoffState::BackedOff {
            consecutive_failures: consecutive_failures.max(1),
            until_unix,
        },
    }
}

impl<'de> Deserialize<'de> for FlushState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawFlushState::deserialize(deserializer)?;
        Ok(Self {
            last_flush_attempt_unix: raw.last_flush_attempt_unix,
            posthog: raw.posthog.map(normalize_sink_state).unwrap_or_else(|| {
                sink_state_from_legacy(
                    raw.posthog_consecutive_failures,
                    raw.posthog_backoff_until_unix,
                )
            }),
            sentry: raw.sentry.map(normalize_sink_state).unwrap_or_else(|| {
                sink_state_from_legacy(
                    raw.sentry_consecutive_failures,
                    raw.sentry_backoff_until_unix,
                )
            }),
        })
    }
}

impl FlushState {
    /// Compute backoff duration for a failure (`300s → 900s → 3600s` cap, or explicit `retry_after_secs`).
    pub fn next_backoff_secs(consecutive_failures: u32, retry_after_secs: Option<u64>) -> i64 {
        SinkBackoffState::next_backoff_secs(consecutive_failures, retry_after_secs)
    }

    pub fn record_posthog_success(&mut self) {
        self.posthog.record_success();
    }

    pub fn record_posthog_retryable(&mut self, now_unix: i64, retry_after_secs: Option<u64>) {
        self.posthog.record_retryable(now_unix, retry_after_secs);
    }

    pub fn record_posthog_permanent_failure(&mut self) {
        self.posthog.record_permanent_failure();
    }

    pub fn record_sentry_success(&mut self) {
        self.sentry.record_success();
    }

    pub fn record_sentry_retryable(&mut self, now_unix: i64, retry_after_secs: Option<u64>) {
        self.sentry.record_retryable(now_unix, retry_after_secs);
    }

    pub fn record_sentry_permanent_failure(&mut self) {
        self.sentry.record_permanent_failure();
    }

    pub fn is_posthog_backed_off(&self, now_unix: i64) -> bool {
        self.posthog.is_backed_off(now_unix)
    }

    pub fn is_sentry_backed_off(&self, now_unix: i64) -> bool {
        self.sentry.is_backed_off(now_unix)
    }
}

fn is_future_timestamp_active(until_unix: i64, now_unix: i64) -> bool {
    // Guard against far-future clock skew (anything > 1h + tolerance ahead is treated as skewed).
    if until_unix > now_unix.saturating_add(3_600 + FUTURE_SKEW_TOLERANCE_SECS) {
        return false;
    }
    now_unix < until_unix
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

pub fn draining_queue_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_DRAINING_QUEUE_FILENAME)
}

pub fn lock_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_FLUSH_LOCK_FILENAME)
}

pub fn spool_lock_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_SPOOL_LOCK_FILENAME)
}

pub fn flush_state_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(TELEMETRY_FLUSH_STATE_FILENAME)
}

fn count_nonempty_lines_readonly(path: &Path) -> usize {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return 0;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return 0;
    };
    raw.lines().filter(|line| !line.trim().is_empty()).count()
}

/// Strictly read-only inspection of pending queued events across both `telemetry-queue.jsonl`
/// and any in-flight/recovered `telemetry-queue.draining.jsonl` (never creates files or dirs).
pub fn read_spool_pending_count_readonly(cache_dir: &Path) -> usize {
    count_nonempty_lines_readonly(&queue_path(cache_dir))
        + count_nonempty_lines_readonly(&draining_queue_path(cache_dir))
}

fn ensure_not_symlink(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to operate on symlinked `{}`", path.display()),
        ));
    }
    Ok(())
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn remove_regular_file_if_exists(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing to remove symlinked `{}`", path.display()),
                ));
            }
            if meta.file_type().is_file() {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn write_records_atomic_to(
    cache_dir: &Path,
    filename: &str,
    records: &[SpoolRecord],
) -> std::io::Result<()> {
    let target = cache_dir.join(filename);
    if records.is_empty() {
        return remove_regular_file_if_exists(&target);
    }

    let mut buf = Vec::new();
    for rec in records {
        if let Ok(bytes) = serde_json::to_vec(rec) {
            buf.extend_from_slice(&bytes);
            buf.push(b'\n');
        }
    }
    write_private_file_atomic(cache_dir, filename, &buf)
}

/// Hot-path `O_APPEND` of a pre-scrubbed [`SpoolRecord`] (dropping records > 16 KiB).
/// Serialized with a short-held local `telemetry-spool.lock` (never held across network I/O)
/// so concurrent appends, compaction, and background drains cannot overwrite each other.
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

    let _spool_lock = acquire_spool_lock(cache_dir)?;

    let qpath = queue_path(cache_dir);
    ensure_not_symlink(&qpath)?;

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

    // Fast path: count lines cheaply when file is small; compact under the same short spool lock
    // only when size or event caps are exceeded.
    let mut approx_events = count_nonempty_lines_readonly(&qpath);
    let mut approx_bytes = size_bytes;
    if approx_events > MAX_SPOOL_EVENTS || approx_bytes > MAX_SPOOL_BYTES {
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

/// Atomically claim pending records for an active flush by rotating `telemetry-queue.jsonl`
/// into `telemetry-queue.draining.jsonl` (merging any leftover draining segment left by a
/// previously crashed flusher) under the short-held `telemetry-spool.lock`.
///
/// Callers must hold `telemetry-flush.lock`. Releases `telemetry-spool.lock` before returning
/// so foreground appends land in a fresh `telemetry-queue.jsonl` without blocking on network I/O.
pub fn claim_spool_batch(cache_dir: &Path) -> std::io::Result<Vec<SpoolRecord>> {
    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;

    let _spool_lock = acquire_spool_lock(cache_dir)?;

    let qpath = queue_path(cache_dir);
    let dpath = draining_queue_path(cache_dir);
    ensure_not_symlink(&qpath)?;
    ensure_not_symlink(&dpath)?;

    let q_exists = is_regular_file(&qpath);
    let d_exists = is_regular_file(&dpath);

    if !d_exists && !q_exists {
        return Ok(Vec::new());
    }

    if !d_exists {
        match fs::rename(&qpath, &dpath) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        }
        let records = read_spool_records(&dpath);
        if records.is_empty() {
            let _ = remove_regular_file_if_exists(&dpath);
        }
        return Ok(records);
    }

    // Crash recovery path: a leftover `telemetry-queue.draining.jsonl` already exists.
    let mut records = read_spool_records(&dpath);
    if q_exists {
        let queued = read_spool_records(&qpath);
        if !queued.is_empty() {
            records.extend(queued);
            write_records_atomic_to(cache_dir, TELEMETRY_DRAINING_QUEUE_FILENAME, &records)?;
        }
        remove_regular_file_if_exists(&qpath)?;
    }

    if records.is_empty() {
        let _ = remove_regular_file_if_exists(&dpath);
    }
    Ok(records)
}

/// Complete or roll back a claimed draining batch under the short-held `telemetry-spool.lock`.
///
/// - When `remaining` is empty, removes `telemetry-queue.draining.jsonl` without touching
///   `telemetry-queue.jsonl`, leaving all concurrently appended foreground records intact.
/// - When `remaining` is non-empty, merges `remaining` ahead of any concurrently appended
///   records in `telemetry-queue.jsonl`, applies spool compaction caps, atomically updates
///   `telemetry-queue.jsonl`, and removes `telemetry-queue.draining.jsonl`.
///
/// Callers must hold `telemetry-flush.lock`.
pub fn reconcile_draining_batch(
    cache_dir: &Path,
    remaining: &[SpoolRecord],
    now_unix: i64,
) -> std::io::Result<()> {
    let _spool_lock = acquire_spool_lock(cache_dir)?;

    let qpath = queue_path(cache_dir);
    let dpath = draining_queue_path(cache_dir);
    ensure_not_symlink(&qpath)?;
    ensure_not_symlink(&dpath)?;

    if remaining.is_empty() {
        return remove_regular_file_if_exists(&dpath);
    }

    let newly_appended = read_spool_records(&qpath);
    let mut combined = Vec::with_capacity(remaining.len() + newly_appended.len());
    combined.extend_from_slice(remaining);
    combined.extend(newly_appended);
    let compacted = compact_records(combined, now_unix);
    write_spool_records_atomic(cache_dir, &compacted)?;
    remove_regular_file_if_exists(&dpath)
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
    write_records_atomic_to(cache_dir, TELEMETRY_QUEUE_FILENAME, records)
}

/// Purge all or channel-scoped records from `telemetry-queue.jsonl` (and any leftover
/// `telemetry-queue.draining.jsonl`) under `telemetry-flush.lock` → `telemetry-spool.lock`.
pub fn purge_spool_under_lock(cache_dir: &Path, scope: PurgeScope) -> std::io::Result<usize> {
    match fs::symlink_metadata(cache_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    }

    ensure_private_dir_euid(cache_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;
    let _flush_lock = acquire_blocking_lock(&lock_path(cache_dir))?;
    let _spool_lock = acquire_spool_lock(cache_dir)?;

    let qpath = queue_path(cache_dir);
    let dpath = draining_queue_path(cache_dir);
    ensure_not_symlink(&qpath)?;
    ensure_not_symlink(&dpath)?;
    if !is_regular_file(&qpath) && !is_regular_file(&dpath) {
        return Ok(0);
    }

    let mut records = read_spool_records(&dpath);
    records.extend(read_spool_records(&qpath));
    let before = records.len();
    let remaining: Vec<SpoolRecord> = match scope {
        PurgeScope::All => Vec::new(),
        PurgeScope::UsageOnly => records.into_iter().filter(SpoolRecord::is_sentry).collect(),
        PurgeScope::ErrorsOnly => records.into_iter().filter(|r| !r.is_sentry()).collect(),
    };
    let purged = before.saturating_sub(remaining.len());
    write_spool_records_atomic(cache_dir, &remaining)?;
    remove_regular_file_if_exists(&dpath)?;
    Ok(purged)
}

fn acquire_spool_lock(cache_dir: &Path) -> std::io::Result<SpoolLockGuard> {
    if is_spool_lock_held_on_current_thread() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "telemetry spool lock already held on current thread",
        ));
    }
    let flock = acquire_blocking_lock(&spool_lock_path(cache_dir))?;
    IN_SPOOL_LOCK.with(|flag| flag.set(true));
    Ok(SpoolLockGuard { _flock: flock })
}

fn acquire_blocking_lock(lock_file: &Path) -> std::io::Result<FlockGuard> {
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
    loop {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(std::io::Error::from(err)),
        }
    }
    Ok(FlockGuard::from_locked_file(file))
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
    let mut payload = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    payload.push(b'\n');
    write_private_file_atomic(cache_dir, TELEMETRY_FLUSH_STATE_FILENAME, &payload)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-spool-test-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn purge_spool_under_lock_rejects_dangling_symlinks_and_handles_absent_or_empty_dir() {
        let tmp = TestTempDir::new("purge-dangling-symlink");

        // 1. Absent cache_dir returns Ok(0) without creating the directory.
        let missing_dir = tmp.0.join("missing");
        assert_eq!(
            purge_spool_under_lock(&missing_dir, PurgeScope::All).unwrap(),
            0
        );
        assert!(fs::symlink_metadata(&missing_dir).is_err());

        // 2. Empty existing cache_dir returns Ok(0).
        let cache_dir = tmp.0.join("cache");
        fs::create_dir_all(&cache_dir).unwrap();
        assert_eq!(
            purge_spool_under_lock(&cache_dir, PurgeScope::All).unwrap(),
            0
        );

        // 3. Dangling symlink at telemetry-queue.jsonl is rejected.
        let qpath = queue_path(&cache_dir);
        symlink(cache_dir.join("nonexistent-target"), &qpath).unwrap();
        let err = purge_spool_under_lock(&cache_dir, PurgeScope::All)
            .expect_err("dangling queue symlink must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error message: {err}"
        );
        assert!(
            fs::symlink_metadata(&qpath)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_file(&qpath).unwrap();

        // 4. Dangling symlink at telemetry-queue.draining.jsonl is rejected.
        let dpath = draining_queue_path(&cache_dir);
        symlink(cache_dir.join("nonexistent-draining-target"), &dpath).unwrap();
        let err = purge_spool_under_lock(&cache_dir, PurgeScope::All)
            .expect_err("dangling draining symlink must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error message: {err}"
        );
        assert!(
            fs::symlink_metadata(&dpath)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
