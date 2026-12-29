//! **Local daemon** (`offrig daemon`) lifecycle, paths, two-file `rustix::fs::flock`
//! atomic startup & self-heal, warm `yamux` connection pool, and thin-client IPC (`ADR-0011`).

pub mod client;
pub mod ipc;
pub mod pool;
pub mod server;
mod slot_state;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

use crate::daemon::ipc::DAEMON_IPC_VERSION;
use crate::error::OffrigError;
use crate::flock::FlockGuard;
use crate::sync::index::ensure_private_dir;

pub const ENV_DAEMON_SOCK: &str = "OFFRIG_DAEMON_SOCK";
pub const ENV_DAEMON_IDLE_SECS: &str = "OFFRIG_DAEMON_IDLE_SECS";
pub const ENV_DAEMON_START_TIMEOUT_MS: &str = "OFFRIG_DAEMON_START_TIMEOUT_MS";
pub const ENV_DAEMON_MAX_WATCHES: &str = "OFFRIG_DAEMON_MAX_WATCHES";

pub const DEFAULT_DAEMON_IDLE_SECS: u64 = 1800;
pub const DEFAULT_DAEMON_START_TIMEOUT_MS: u64 = 5000;
pub const DEFAULT_DAEMON_MAX_WATCHES: usize = 32;

const BUILD_DIGEST_PREFIX: &[u8] = b"offrig-daemon-bin-v1\0";
static CACHED_BUILD_DIGEST: OnceLock<String> = OnceLock::new();

/// Resolved Unix socket, startup lock, and liveness PID-lock file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub pid_path: PathBuf,
}

impl DaemonPaths {
    /// Resolve daemon socket/lock/pid paths from environment variables.
    pub fn resolve() -> Result<Self, OffrigError> {
        Self::resolve_with_env(|k| std::env::var(k).ok())
    }

    pub fn resolve_with_env<F>(mut lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if let Some(explicit) = lookup(ENV_DAEMON_SOCK)
            && !explicit.trim().is_empty()
        {
            let sock = PathBuf::from(explicit.trim());
            return Ok(Self::from_socket_path(sock));
        }

        let dir = default_daemon_runtime_dir(&mut lookup)?;
        Ok(Self::from_socket_path(dir.join("daemon.sock")))
    }

    /// Derive sibling `<sock>.lock` and `<sock>.pid` paths from a socket path.
    pub fn from_socket_path(socket_path: PathBuf) -> Self {
        let sock_os = socket_path.as_os_str().to_os_string();
        let mut lock_os = sock_os.clone();
        lock_os.push(".lock");
        let mut pid_os = sock_os;
        pid_os.push(".pid");
        Self {
            socket_path,
            lock_path: PathBuf::from(lock_os),
            pid_path: PathBuf::from(pid_os),
        }
    }

    /// Ensure the parent directory exists as a user-owned, non-symlink `0700` directory.
    pub fn ensure_parent_dir(&self) -> Result<(), OffrigError> {
        if let Some(parent) = self.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        Ok(())
    }
}

fn default_daemon_runtime_dir<F>(lookup: &mut F) -> Result<PathBuf, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    #[cfg(target_os = "linux")]
    if let Some(runtime_dir) = lookup("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(&runtime_dir);
        if p.is_absolute() {
            return Ok(p.join("offrig"));
        }
    }

    if let Some(xdg_cache) = lookup("XDG_CACHE_HOME") {
        let p = PathBuf::from(&xdg_cache);
        if p.is_absolute() {
            return Ok(p.join("offrig"));
        }
    }

    if let Some(home) = lookup("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".cache").join("offrig"));
    }

    Err(OffrigError::Config(format!(
        "unable to resolve Local daemon socket directory (set {ENV_DAEMON_SOCK} or HOME)"
    )))
}

/// Runtime settings controlling the **Local daemon** server and client.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub paths: DaemonPaths,
    pub idle_timeout: Duration,
    pub start_timeout: Duration,
    pub max_watches: usize,
    pub build_digest: String,
}

impl DaemonConfig {
    pub fn from_env() -> Result<Self, OffrigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let paths = DaemonPaths::resolve_with_env(&mut lookup)?;
        let idle_secs =
            parse_positive_u64(ENV_DAEMON_IDLE_SECS, DEFAULT_DAEMON_IDLE_SECS, &mut lookup)?;
        let start_timeout_ms = parse_positive_u64(
            ENV_DAEMON_START_TIMEOUT_MS,
            DEFAULT_DAEMON_START_TIMEOUT_MS,
            &mut lookup,
        )?;
        let max_watches = usize::try_from(parse_positive_u64(
            ENV_DAEMON_MAX_WATCHES,
            DEFAULT_DAEMON_MAX_WATCHES as u64,
            &mut lookup,
        )?)
        .unwrap_or(DEFAULT_DAEMON_MAX_WATCHES);

        let build_digest = compute_current_exe_build_digest()?;
        Ok(Self {
            paths,
            idle_timeout: Duration::from_secs(idle_secs),
            start_timeout: Duration::from_millis(start_timeout_ms),
            max_watches,
            build_digest,
        })
    }

    /// Override the computed binary build digest (test hook for self-heal verification).
    pub fn with_build_digest(mut self, digest: impl Into<String>) -> Self {
        self.build_digest = digest.into();
        self
    }

    /// Watch & idle-session TTL: `min(idle_timeout / 2, 900s).max(1s)`.
    pub fn watch_ttl(&self) -> Duration {
        let half = self.idle_timeout / 2;
        half.min(Duration::from_secs(900))
            .max(Duration::from_secs(1))
    }
}

fn parse_positive_u64<F>(
    var: &'static str,
    default: u64,
    lookup: &mut F,
) -> Result<u64, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let Some(raw) = lookup(var) else {
        return Ok(default);
    };
    let parsed: u64 = raw.trim().parse().map_err(|err| {
        OffrigError::Config(format!("invalid environment variable {var}={raw:?}: {err}"))
    })?;
    if parsed == 0 {
        return Err(OffrigError::Config(format!(
            "invalid environment variable {var}={raw:?}: value must be greater than zero"
        )));
    }
    Ok(parsed)
}

/// Compute `BLAKE3("offrig-daemon-bin-v1\0" || DAEMON_IPC_VERSION || file_bytes)` for any
/// `offrig` binary on disk (shared by **Local daemon** self-heal and `offrig update`).
pub fn compute_binary_build_digest(path: &Path) -> Result<String, OffrigError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(BUILD_DIGEST_PREFIX);
    hasher.update(&DAEMON_IPC_VERSION.to_be_bytes());
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Compute `BLAKE3("offrig-daemon-bin-v1\0" || DAEMON_IPC_VERSION || current_exe_bytes)` once
/// per process for automatic binary-version self-heal.
pub fn compute_current_exe_build_digest() -> Result<String, OffrigError> {
    compute_current_exe_build_digest_with_override(None)
}

/// Compute the binary build digest or return `override_digest` when supplied by a test hook.
pub fn compute_current_exe_build_digest_with_override(
    override_digest: Option<&str>,
) -> Result<String, OffrigError> {
    if let Some(explicit) = override_digest {
        return Ok(explicit.to_string());
    }
    if let Some(cached) = CACHED_BUILD_DIGEST.get() {
        return Ok(cached.clone());
    }
    let exe = std::env::current_exe()?;
    let hex = compute_binary_build_digest(&exe)?;
    let _ = CACHED_BUILD_DIGEST.set(hex.clone());
    Ok(hex)
}

#[inline]
fn is_would_block(err: Errno) -> bool {
    err == Errno::WOULDBLOCK || err == Errno::AGAIN
}

// ---------------------------------------------------------------------------
// Two-file `rustix::fs::flock` helpers (100% safe Rust under `unsafe_code = "forbid"`)
// ---------------------------------------------------------------------------

/// Exclusive blocking lock on `daemon.lock` serializing cold startup and stale-socket cleanup.
pub(crate) struct StartupLockGuard {
    _file: FlockGuard,
}

impl StartupLockGuard {
    pub(crate) fn acquire(paths: &DaemonPaths) -> Result<Self, OffrigError> {
        paths.ensure_parent_dir()?;
        let file = open_private_lock_file(&paths.lock_path)?;
        flock(&file, FlockOperation::LockExclusive).map_err(|err| {
            OffrigError::Sync(format!(
                "failed acquiring daemon startup lock `{}`: {err}",
                paths.lock_path.display()
            ))
        })?;
        Ok(Self {
            _file: FlockGuard::from_locked_file(file),
        })
    }
}

/// Long-lived non-blocking exclusive lock on `daemon.pid` representing daemon liveness.
pub(crate) struct PidLockGuard {
    file: FlockGuard,
}

const PID_LOCK_RETRY_BACKOFF_MS: &[u64] = &[1, 2, 5, 10, 15, 20, 25];

impl PidLockGuard {
    /// Attempt to acquire the daemon liveness lock with short bounded retry across
    /// transient shared-lock probes from [`is_pid_lock_held`].
    /// Returns `Ok(None)` when another live daemon already holds `daemon.pid`.
    pub(crate) fn try_acquire(paths: &DaemonPaths) -> Result<Option<Self>, OffrigError> {
        paths.ensure_parent_dir()?;
        let file = open_private_lock_file(&paths.pid_path)?;
        for attempt in 0..=PID_LOCK_RETRY_BACKOFF_MS.len() {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    return Ok(Some(Self {
                        file: FlockGuard::from_locked_file(file),
                    }));
                }
                Err(err) if is_would_block(err) => {
                    if let Some(&delay_ms) = PID_LOCK_RETRY_BACKOFF_MS.get(attempt) {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                        continue;
                    }
                    return Ok(None);
                }
                Err(err) => {
                    return Err(OffrigError::Sync(format!(
                        "failed acquiring daemon pid lock `{}`: {err}",
                        paths.pid_path.display()
                    )));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn write_pid(&mut self, pid: u32) -> Result<(), OffrigError> {
        let file = self.file.file_mut();
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        writeln!(file, "{pid}")?;
        file.flush()?;
        Ok(())
    }
}

/// Check without blocking whether a live daemon currently holds `daemon.pid`.
///
/// Uses a non-blocking **shared** lock so concurrent probes (`stop_daemon`,
/// `stop_idle_daemon_for_update`, `doctor`) never mutually exclude each other, and
/// propagates unexpected filesystem/lock errors instead of treating them as "not held".
pub(crate) fn is_pid_lock_held(paths: &DaemonPaths) -> Result<bool, OffrigError> {
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.pid_path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(OffrigError::Sync(format!(
                "failed inspecting daemon pid lock `{}`: {err}",
                paths.pid_path.display()
            )));
        }
    };
    match flock(&file, FlockOperation::NonBlockingLockShared) {
        Ok(()) => {
            let _ = flock(&file, FlockOperation::Unlock);
            Ok(false)
        }
        Err(err) if is_would_block(err) => Ok(true),
        Err(err) => Err(OffrigError::Sync(format!(
            "failed probing daemon pid lock `{}`: {err}",
            paths.pid_path.display()
        ))),
    }
}

/// Remove `socket_path` only if its `(dev, ino)` still matches `expected_dev_ino`
/// (preventing an exiting daemon from unlinking a freshly-spawned replacement socket).
pub(crate) fn unlink_socket_if_same_inode(socket_path: &Path, expected_dev_ino: (u64, u64)) {
    if let Ok(meta) = fs::symlink_metadata(socket_path)
        && (meta.dev(), meta.ino()) == expected_dev_ino
    {
        let _ = fs::remove_file(socket_path);
    }
}

fn open_private_lock_file(path: &Path) -> Result<File, OffrigError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(OffrigError::Sync(format!(
            "refusing to open symlinked lock file `{}`",
            path.display()
        )));
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    Ok(file)
}
