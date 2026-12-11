//! Persistent anonymous identity and first-run notice state stored in XDG state
//! (`$OFFRIG_STATE_DIR` → `$XDG_STATE_HOME/offrig/telemetry.json` → `~/.local/state/offrig/telemetry.json`)
//! so cache purges never churn `anonymous_id` or re-trigger the one-time TTY notice (`ADR-0023`).

use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::flock::FlockGuard;
use crate::update::install::ensure_private_dir_euid;

pub const ENV_STATE_DIR: &str = "OFFRIG_STATE_DIR";
pub const TELEMETRY_STATE_FILENAME: &str = "telemetry.json";
pub const TELEMETRY_STATE_LOCK_FILENAME: &str = "telemetry-state.lock";
pub const TELEMETRY_STATE_SCHEMA_VERSION: u32 = 1;

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Tracks whether the current thread holds `telemetry-state.lock` so a panic hook
    /// under `panic = "abort"` cannot self-deadlock by re-locking the same lockfile.
    static IN_STATE_LOCK: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn is_state_lock_held_on_current_thread() -> bool {
    IN_STATE_LOCK.with(Cell::get)
}

struct StateLockGuard {
    _flock: FlockGuard,
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        IN_STATE_LOCK.with(|flag| flag.set(false));
    }
}

pub fn state_lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join(TELEMETRY_STATE_LOCK_FILENAME)
}

/// Persistent anonymous identity & first-run notice state (`telemetry.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryState {
    pub schema_version: u32,
    pub anonymous_id: String,
    pub created_at_unix: i64,
    pub notice_shown_at_unix: Option<i64>,
}

/// Resolve the XDG state directory for `offrig`:
/// `OFFRIG_STATE_DIR` → absolute `$XDG_STATE_HOME/offrig` → `$HOME/.local/state/offrig`.
pub fn resolve_state_dir_from_lookup<F>(env_lookup: &mut F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = env_lookup(ENV_STATE_DIR) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Some(xdg) = env_lookup("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        let p = PathBuf::from(trimmed);
        if p.is_absolute() {
            return Some(p.join("offrig"));
        }
    }
    if let Some(home) = env_lookup("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(
                PathBuf::from(trimmed)
                    .join(".local")
                    .join("state")
                    .join("offrig"),
            );
        }
    }
    None
}

/// Generate a random RFC 4122 UUIDv4 string (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`)
/// by reading 16 bytes from `/dev/urandom` (100% safe under `unsafe_code = "forbid"`).
pub fn generate_uuid_v4() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    Ok(format_uuid_v4(bytes))
}

/// Generate a 32-char lowercase hex UUIDv4 suitable for Sentry `event_id`.
pub fn generate_sentry_event_id() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub(crate) fn format_uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Strictly read-only inspection of `telemetry.json`:
/// - `Ok(None)` if the file does not exist
/// - `Ok(Some(state))` if valid
/// - `Err(reason)` if symlinked, unreadable, wrong schema, or corrupt JSON
pub fn read_state_file_readonly(path: &Path) -> Result<Option<TelemetryState>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot stat `{}`: {err}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked `{}`", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("expected regular file at `{}`", path.display()));
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("cannot read `{}`: {err}", path.display()))?;
    let parsed: TelemetryState = serde_json::from_str(&text)
        .map_err(|err| format!("corrupt telemetry state `{}`: {err}", path.display()))?;
    if parsed.schema_version != TELEMETRY_STATE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported telemetry state schema_version {} in `{}`",
            parsed.schema_version,
            path.display()
        ));
    }
    if !is_valid_uuid_v4(&parsed.anonymous_id) {
        return Err(format!("invalid `anonymous_id` in `{}`", path.display()));
    }
    Ok(Some(parsed))
}

/// Atomically write `payload` to `<dir>/<filename>` (`0700` dir, `0600` file, symlink-rejected,
/// temp + `fsync` + `rename`).
pub(crate) fn write_private_file_atomic(
    dir: &Path,
    filename: &str,
    payload: &[u8],
) -> std::io::Result<()> {
    ensure_private_dir_euid(dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;

    let target = dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to overwrite symlinked `{}`", target.display()),
        ));
    }

    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{filename}.tmp.{}.{nonce}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Err(err) = file.write_all(payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Atomically persist `state` to `<state_dir>/telemetry.json` (`0700` dir, `0600` file,
/// symlink-rejected, temp + `fsync` + `rename`).
pub fn write_state_file_atomic(state_dir: &Path, state: &TelemetryState) -> std::io::Result<()> {
    let mut payload = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    payload.push(b'\n');
    write_private_file_atomic(state_dir, TELEMETRY_STATE_FILENAME, &payload)
}

fn acquire_state_lock(state_dir: &Path) -> std::io::Result<StateLockGuard> {
    if is_state_lock_held_on_current_thread() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "telemetry state lock already held on current thread",
        ));
    }

    ensure_private_dir_euid(state_dir).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
    })?;

    let lock_path = state_lock_path(state_dir);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to open symlinked lock file `{}`",
                lock_path.display()
            ),
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&lock_path)?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));

    loop {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(std::io::Error::from(err)),
        }
    }

    IN_STATE_LOCK.with(|flag| flag.set(true));
    Ok(StateLockGuard {
        _flock: FlockGuard::from_locked_file(file),
    })
}

/// Serialize a read-modify-write cycle on `telemetry.json` behind an exclusive advisory
/// `flock` on `<state_dir>/telemetry-state.lock` (persistent inode, never unlinked on drop).
fn with_state_lock<T, F>(state_dir: &Path, f: F) -> std::io::Result<T>
where
    F: FnOnce() -> std::io::Result<T>,
{
    let _lock = acquire_state_lock(state_dir)?;
    f()
}

/// Load existing `telemetry.json` or mint and atomically persist a new UUIDv4 state.
pub fn load_or_init_state(state_dir: &Path, now_unix: i64) -> std::io::Result<TelemetryState> {
    with_state_lock(state_dir, || {
        let path = state_dir.join(TELEMETRY_STATE_FILENAME);
        if let Ok(Some(existing)) = read_state_file_readonly(&path) {
            return Ok(existing);
        }
        let state = TelemetryState {
            schema_version: TELEMETRY_STATE_SCHEMA_VERSION,
            anonymous_id: generate_uuid_v4()?,
            created_at_unix: now_unix,
            notice_shown_at_unix: None,
        };
        write_state_file_atomic(state_dir, &state)?;
        Ok(state)
    })
}

/// Persist `notice_shown_at_unix = Some(now_unix)`, initializing `telemetry.json` if needed.
pub fn mark_notice_shown(state_dir: &Path, now_unix: i64) -> std::io::Result<TelemetryState> {
    with_state_lock(state_dir, || {
        let path = state_dir.join(TELEMETRY_STATE_FILENAME);
        let mut state = match read_state_file_readonly(&path) {
            Ok(Some(existing)) => existing,
            _ => TelemetryState {
                schema_version: TELEMETRY_STATE_SCHEMA_VERSION,
                anonymous_id: generate_uuid_v4()?,
                created_at_unix: now_unix,
                notice_shown_at_unix: None,
            },
        };
        state.notice_shown_at_unix = Some(now_unix);
        write_state_file_atomic(state_dir, &state)?;
        Ok(state)
    })
}

/// Rotate `anonymous_id` to a fresh UUIDv4 while preserving `notice_shown_at_unix`.
pub fn rotate_anonymous_id(state_dir: &Path, now_unix: i64) -> std::io::Result<TelemetryState> {
    with_state_lock(state_dir, || {
        let path = state_dir.join(TELEMETRY_STATE_FILENAME);
        let prior_notice = read_state_file_readonly(&path)
            .ok()
            .flatten()
            .and_then(|s| s.notice_shown_at_unix);
        let state = TelemetryState {
            schema_version: TELEMETRY_STATE_SCHEMA_VERSION,
            anonymous_id: generate_uuid_v4()?,
            created_at_unix: now_unix,
            notice_shown_at_unix: prior_notice,
        };
        write_state_file_atomic(state_dir, &state)?;
        Ok(state)
    })
}

fn is_valid_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            _ => {
                if !ch.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}
