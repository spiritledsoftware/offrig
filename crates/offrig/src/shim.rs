//! Opt-in load-aware command **Shims** (`offrig shim <install|remove|ls|env>` and hidden
//! `offrig shim exec`), elastic spillover routing (`HostLoadSampler` + `flock` concurrency
//! slots), and pre-`RunStarted` local fallback (`ADR-0015`).

use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};
use serde::Serialize;
use sysinfo::{MemoryRefreshKind, RefreshKind, System};
use tokio::process::Command as TokioCommand;
use tokio::signal::unix::{SignalKind, signal};

use crate::cli::{RunArgs, ShimCommand, ShimShellArg};
pub use crate::config::ShimModeSource;
use crate::config::{
    ResolvedConfig, ShimConfig, ShimMode, ShimRoutingConfig, validate_shim_command_name,
};
use crate::daemon::DaemonConfig;
use crate::daemon::client::{DaemonConnectOutcome, connect_or_start};
use crate::error::OffrigError;
use crate::provider::sidecar::{ENV_CACHE_DIR, resolve_cache_root};
use crate::provider::{ProviderRuntimeEnv, build_provider_for_rig};
use crate::runner::{
    RunIoConfig, TrackedRunFailure, build_daemon_run_request, populate_run_request_secrets,
    run_prepared_with_provider_tracked, run_via_daemon_stream_tracked,
};
use crate::secrets::LocalSecretResolver;
use crate::sync::WorktreeLayout;
use crate::sync::index::ensure_private_dir;
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

pub const ENV_OFFRIG_SHIM: &str = "OFFRIG_SHIM";
pub const ENV_OFFRIG_SHIM_DIR: &str = "OFFRIG_SHIM_DIR";
pub const ENV_OFFRIG_SHIM_QUIET: &str = "OFFRIG_SHIM_QUIET";
pub const ENV_OFFRIG_IN_SANDBOX: &str = "OFFRIG_IN_SANDBOX";
pub const SHIM_MARKER_PREFIX: &str = "# offrig-shim";
pub const SHIM_MARKER_LINE: &str = "# offrig-shim v1";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Environment parsing & directory resolution
// ---------------------------------------------------------------------------

/// Parse `OFFRIG_SHIM` environment override (`auto`, `always`/`1`, `off`/`0`).
pub fn parse_shim_mode_env(raw: &str) -> Result<ShimMode, OffrigError> {
    match raw.trim() {
        "auto" => Ok(ShimMode::Auto),
        "always" | "1" => Ok(ShimMode::Always),
        "off" | "0" => Ok(ShimMode::Off),
        other => Err(OffrigError::Config(format!(
            "invalid `{ENV_OFFRIG_SHIM}` value `{other}` (expected \"auto\", \"always\", \"1\", \"off\", or \"0\")"
        ))),
    }
}

/// Parse `OFFRIG_SHIM_QUIET` environment override (`1`/`true`, `0`/`false`).
pub fn parse_shim_quiet_env(raw: &str) -> Result<bool, OffrigError> {
    match raw.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(OffrigError::Config(format!(
            "invalid `{ENV_OFFRIG_SHIM_QUIET}` value `{other}` (expected \"1\", \"true\", \"0\", or \"false\")"
        ))),
    }
}

/// Resolve the **Shim** directory:
/// `OFFRIG_SHIM_DIR` → absolute `$XDG_DATA_HOME/offrig/shims` → `$HOME/.local/share/offrig/shims`.
pub fn resolve_shim_dir() -> Result<PathBuf, OffrigError> {
    resolve_shim_dir_with_env(|k| env::var(k).ok())
}

pub fn resolve_shim_dir_with_env<F>(mut lookup: F) -> Result<PathBuf, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = lookup(ENV_OFFRIG_SHIM_DIR) {
        let trimmed = explicit.trim();
        if trimmed.is_empty() {
            return Err(OffrigError::Config(format!(
                "{ENV_OFFRIG_SHIM_DIR} is set but empty; unset it or point it to a directory"
            )));
        }
        return Ok(PathBuf::from(trimmed));
    }
    if let Some(xdg) = lookup("XDG_DATA_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Ok(p.join("offrig").join("shims"));
        }
    }
    if let Some(home) = lookup("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("offrig")
            .join("shims"));
    }
    Err(OffrigError::Config(format!(
        "cannot determine shim directory: neither `{ENV_OFFRIG_SHIM_DIR}`, absolute \
         `XDG_DATA_HOME`, nor `HOME` is set"
    )))
}

/// Resolve the private `0700` `shim-slots` directory used for `flock` local concurrency slots.
pub fn resolve_shim_slots_dir_with_env<F>(mut lookup: F) -> Result<PathBuf, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let cache_dir = lookup(ENV_CACHE_DIR).and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });
    let xdg_cache = lookup("XDG_CACHE_HOME").map(PathBuf::from);
    let home = lookup("HOME").map(PathBuf::from);
    resolve_cache_root(cache_dir.as_deref(), xdg_cache.as_deref(), home.as_deref())
        .map(|root| root.join("shim-slots"))
        .ok_or_else(|| {
            OffrigError::Config(
                "cannot determine shim-slots cache directory (set `OFFRIG_CACHE_DIR`, `XDG_CACHE_HOME`, or `HOME`)"
                    .to_string(),
            )
        })
}

// ---------------------------------------------------------------------------
// PATH stripping & local fallback binary lookup
// ---------------------------------------------------------------------------

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Return `true` when `shim_dir` (raw or canonical) appears on `path_env`.
pub fn is_shim_dir_on_path(shim_dir: &Path, path_env: Option<&str>) -> bool {
    let Some(raw) = path_env else {
        return false;
    };
    let canon_shim = canonical_or_raw(shim_dir);
    for entry in env::split_paths(raw) {
        if entry.as_os_str().is_empty() {
            continue;
        }
        if entry == shim_dir || entry == canon_shim || canonical_or_raw(&entry) == canon_shim {
            return true;
        }
    }
    false
}

/// Strip `shim_dir` (raw and canonical) from `PATH` entries, returning the remaining `PATH` string.
pub fn strip_shim_dir_from_path(shim_dir: &Path, path_env: Option<&str>) -> OsString {
    let Some(raw) = path_env else {
        return OsString::new();
    };
    let canon_shim = canonical_or_raw(shim_dir);
    let kept: Vec<PathBuf> = env::split_paths(raw)
        .filter(|entry| {
            if entry.as_os_str().is_empty() {
                return false;
            }
            entry != shim_dir && entry != &canon_shim && canonical_or_raw(entry) != canon_shim
        })
        .collect();
    env::join_paths(kept).unwrap_or_default()
}

/// Result of resolving the next real local executable for `<cmd>` after stripping `<shim_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalBinaryLookup {
    Found(PathBuf),
    PermissionDenied(PathBuf),
    NotFound,
}

/// Locate the next non-shim executable for `cmd` on `PATH` with `shim_dir` stripped.
pub fn resolve_local_command_binary(
    cmd: &str,
    shim_dir: &Path,
    path_env: Option<&str>,
) -> LocalBinaryLookup {
    let stripped = strip_shim_dir_from_path(shim_dir, path_env);
    let mut first_denied: Option<PathBuf> = None;

    for dir in env::split_paths(&stripped) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(cmd);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        // Skip any secondary managed offrig shim directory if present elsewhere on PATH.
        if matches!(
            inspect_shim_entry(&candidate),
            Ok(ShimEntryKind::Managed { .. })
        ) {
            continue;
        }
        if meta.permissions().mode() & 0o111 != 0 {
            return LocalBinaryLookup::Found(candidate);
        }
        if first_denied.is_none() {
            first_denied = Some(candidate);
        }
    }

    match first_denied {
        Some(p) => LocalBinaryLookup::PermissionDenied(p),
        None => LocalBinaryLookup::NotFound,
    }
}

// ---------------------------------------------------------------------------
// Managed shim inspection & POSIX wrapper rendering
// ---------------------------------------------------------------------------

/// Classification of one filesystem entry inside `<shim_dir>` via `symlink_metadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimEntryKind {
    Absent,
    Managed { executable: bool },
    ForeignFile,
    Symlink,
    Directory,
    Other,
}

/// Inspect `path` without following symlinks (`symlink_metadata`).
pub fn inspect_shim_entry(path: &Path) -> Result<ShimEntryKind, OffrigError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ShimEntryKind::Absent),
        Err(err) => return Err(OffrigError::Io(err)),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Ok(ShimEntryKind::Symlink);
    }
    if ft.is_dir() {
        return Ok(ShimEntryKind::Directory);
    }
    if !ft.is_file() {
        return Ok(ShimEntryKind::Other);
    }

    let mut file = File::open(path)?;
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf)?;
    let header = &buf[..n];
    // Split on raw `\n` bytes so binary (non-UTF-8) foreign files cleanly classify as ForeignFile.
    let line2 = header
        .split(|&b| b == b'\n')
        .nth(1)
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    if line2.is_some_and(|line| line.starts_with(SHIM_MARKER_PREFIX.as_bytes())) {
        let executable = meta.permissions().mode() & 0o111 != 0;
        Ok(ShimEntryKind::Managed { executable })
    } else {
        Ok(ShimEntryKind::ForeignFile)
    }
}

/// One managed `# offrig-shim` wrapper discovered in `<shim_dir>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedShimEntry {
    pub command: String,
    pub path: PathBuf,
    pub executable: bool,
}

/// Summary of `<shim_dir>` contents used by `offrig shim ls` and `offrig doctor`.
#[derive(Debug, Clone)]
pub struct ShimDirInspection {
    pub shim_dir: PathBuf,
    pub exists: bool,
    pub managed: Vec<ManagedShimEntry>,
    pub foreign: Vec<String>,
}

/// Strictly read-only scan of `<shim_dir>` (never creates directories or modifies files).
pub fn inspect_shims_dir(shim_dir: &Path) -> Result<ShimDirInspection, OffrigError> {
    if !shim_dir.exists() {
        return Ok(ShimDirInspection {
            shim_dir: shim_dir.to_path_buf(),
            exists: false,
            managed: Vec::new(),
            foreign: Vec::new(),
        });
    }
    let mut managed = Vec::new();
    let mut foreign = Vec::new();
    for entry in fs::read_dir(shim_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        match inspect_shim_entry(&path)? {
            ShimEntryKind::Managed { executable } => managed.push(ManagedShimEntry {
                command: name,
                path,
                executable,
            }),
            ShimEntryKind::Absent => {}
            _ => foreign.push(name),
        }
    }
    managed.sort_by(|a, b| a.command.cmp(&b.command));
    foreign.sort();
    Ok(ShimDirInspection {
        shim_dir: shim_dir.to_path_buf(),
        exists: true,
        managed,
        foreign,
    })
}

/// Render the POSIX `#!/bin/sh` wrapper script (`# offrig-shim v1` on line 2).
///
/// The caller must have validated `cmd` with [`validate_shim_command_name`], guaranteeing
/// `cmd` contains only `[A-Za-z0-9._+-]` and zero shell metacharacters.
pub fn render_shim_wrapper(cmd: &str) -> String {
    format!(
        r#"#!/bin/sh
{SHIM_MARKER_LINE}
set -eu

_cmd='{cmd}'
_self_dir="$(dirname "$0")"
_canon_dir="$(cd "$_self_dir" 2>/dev/null && pwd -P || printf '%s' "$_self_dir")"

_strip_path() {{
  set -f
  _old_ifs="$IFS"
  IFS=':'
  _new_path=""
  for _dir in ${{PATH:-}}; do
    if [ -z "$_dir" ]; then
      continue
    fi
    _d_canon="$(cd "$_dir" 2>/dev/null && pwd -P || printf '%s' "$_dir")"
    if [ "$_dir" = "$_self_dir" ] || [ "$_dir" = "$_canon_dir" ] || [ "$_d_canon" = "$_canon_dir" ]; then
      continue
    fi
    if [ -z "$_new_path" ]; then
      _new_path="$_dir"
    else
      _new_path="${{_new_path}}:$_dir"
    fi
  done
  IFS="$_old_ifs"
  printf '%s' "$_new_path"
}}

if [ "${{OFFRIG_IN_SANDBOX:-}}" = "1" ] || [ "${{OFFRIG_SHIM:-}}" = "off" ] || [ "${{OFFRIG_SHIM:-}}" = "0" ]; then
  PATH="$(_strip_path)"
  export PATH
  _real="$(command -v "$_cmd" 2>/dev/null || true)"
  if [ -z "$_real" ]; then
    printf 'offrig shim: command not found on PATH: %s\n' "$_cmd" >&2
    exit 127
  fi
  exec "$_real" "$@"
fi

_offrig=""
if [ -n "${{OFFRIG_BIN:-}}" ]; then
  if [ -x "${{OFFRIG_BIN}}" ]; then
    _offrig="${{OFFRIG_BIN}}"
  else
    printf 'offrig shim: OFFRIG_BIN=%s is not executable\n' "${{OFFRIG_BIN}}" >&2
    exit 125
  fi
elif command -v offrig >/dev/null 2>&1; then
  _offrig="$(command -v offrig)"
else
  for _cand in /opt/homebrew/bin/offrig /usr/local/bin/offrig "${{HOME:-}}/.cargo/bin/offrig" "${{HOME:-}}/.local/bin/offrig"; do
    if [ -x "$_cand" ]; then
      _offrig="$_cand"
      break
    fi
  done
fi

if [ -z "$_offrig" ]; then
  printf 'offrig shim: could not locate `offrig` binary (set OFFRIG_BIN, add offrig to PATH, or run `offrig shim remove --all`)\n' >&2
  exit 125
fi

exec "$_offrig" shim exec "$_cmd" -- "$@"
"#
    )
}

// ---------------------------------------------------------------------------
// Shell activation snippet rendering (`offrig shim env`)
// ---------------------------------------------------------------------------

/// Detect the shell from `$SHELL` when `--shell` is omitted.
pub fn detect_shell(shell_env: Option<&str>) -> ShimShellArg {
    let Some(raw) = shell_env else {
        return ShimShellArg::Sh;
    };
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match base.as_str() {
        "fish" => ShimShellArg::Fish,
        "zsh" => ShimShellArg::Zsh,
        "bash" => ShimShellArg::Bash,
        _ => ShimShellArg::Sh,
    }
}

fn posix_single_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

fn fish_single_quote(raw: &str) -> String {
    let escaped = raw.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

/// Render an idempotent, single-quote-escaped `PATH`-prepend snippet for `shell`.
pub fn render_shim_env_snippet(shim_dir: &Path, shell: ShimShellArg) -> String {
    let dir_str = shim_dir.to_string_lossy();
    match shell {
        ShimShellArg::Sh | ShimShellArg::Bash | ShimShellArg::Zsh => {
            let quoted = posix_single_quote(&dir_str);
            format!(
                "case \":${{PATH:-}}:\" in\n  *:{quoted}:*) ;;\n  *) export PATH={quoted}\"${{PATH:+:$PATH}}\" ;;\nesac\n"
            )
        }
        ShimShellArg::Fish => {
            let quoted = fish_single_quote(&dir_str);
            format!("if not contains -- {quoted} $PATH\n    set -gx PATH {quoted} $PATH\nend\n")
        }
    }
}

// ---------------------------------------------------------------------------
// Host load sampling & `flock` local concurrency slots (ADR-0015)
// ---------------------------------------------------------------------------

/// Instantaneous host CPU load and RAM snapshot used by `auto` spillover routing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostLoadSample {
    pub load_avg_1m: f64,
    pub cpu_count: usize,
    pub available_memory_bytes: u64,
    pub total_memory_bytes: u64,
}

impl HostLoadSample {
    pub fn normalized_load_ratio(self) -> f64 {
        self.load_avg_1m / (self.cpu_count.max(1) as f64)
    }

    pub fn free_memory_percent(self) -> Option<f64> {
        if self.total_memory_bytes == 0 {
            return None;
        }
        Some((self.available_memory_bytes as f64 / self.total_memory_bytes as f64) * 100.0)
    }
}

/// Seam for sampling host load (real `sysinfo` implementation + deterministic fake in tests).
pub trait HostLoadSampler: Send + Sync {
    fn sample(&self) -> HostLoadSample;
}

/// Production [`HostLoadSampler`] backed by `sysinfo` (`0.38`, minimal `system` feature)
/// and `std::thread::available_parallelism()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SysinfoHostLoadSampler;

impl HostLoadSampler for SysinfoHostLoadSampler {
    fn sample(&self) -> HostLoadSample {
        let load = System::load_average();
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let mut sys = System::new_with_specifics(
            RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
        );
        sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        HostLoadSample {
            load_avg_1m: load.one,
            cpu_count,
            available_memory_bytes: sys.available_memory(),
            total_memory_bytes: sys.total_memory(),
        }
    }
}

#[inline]
fn is_would_block(err: Errno) -> bool {
    err == Errno::WOULDBLOCK || err == Errno::AGAIN
}

/// Kernel-released `flock` slot guard (`O_CLOEXEC` preserved by Rust's `OpenOptions`) that
/// explicitly calls `LOCK_UN` on drop via [`FlockGuard`].
#[derive(Debug)]
pub struct ShimSlotGuard {
    _file: crate::update::install::FlockGuard,
    pub slot_index: usize,
}

/// Outcome of attempting to claim one of `0..max_local_concurrent` local Shim slots.
#[derive(Debug)]
pub enum SlotAcquireOutcome {
    Acquired(ShimSlotGuard),
    Full,
    Unavailable(String),
}

impl ShimSlotGuard {
    /// Attempt a non-blocking `flock` scan over `slot-0.lock .. slot-{max-1}.lock` inside a
    /// private `0700` `slots_dir`.
    pub fn try_acquire(slots_dir: &Path, max_local_concurrent: usize) -> SlotAcquireOutcome {
        if let Err(err) = ensure_private_dir(slots_dir) {
            return SlotAcquireOutcome::Unavailable(err.to_string());
        }
        for idx in 0..max_local_concurrent.max(1) {
            let slot_path = slots_dir.join(format!("slot-{idx}.lock"));
            if let Ok(meta) = fs::symlink_metadata(&slot_path)
                && meta.file_type().is_symlink()
            {
                return SlotAcquireOutcome::Unavailable(format!(
                    "refusing to open symlinked slot file `{}`",
                    slot_path.display()
                ));
            }
            let file = match OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&slot_path)
            {
                Ok(f) => f,
                Err(err) => {
                    return SlotAcquireOutcome::Unavailable(format!(
                        "failed opening `{}`: {err}",
                        slot_path.display()
                    ));
                }
            };
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    return SlotAcquireOutcome::Acquired(Self {
                        _file: crate::update::install::FlockGuard::from_locked_file(file),
                        slot_index: idx,
                    });
                }
                Err(err) if is_would_block(err) => continue,
                Err(err) => {
                    return SlotAcquireOutcome::Unavailable(format!(
                        "flock failed on `{}`: {err}",
                        slot_path.display()
                    ));
                }
            }
        }
        SlotAcquireOutcome::Full
    }
}

/// Reason why `auto` mode chose to spill a shimmed command onto a remote **Rig**.
#[derive(Debug, Clone, PartialEq)]
pub enum SpilloverReason {
    CpuLoad { ratio: f64, threshold: f64 },
    LowMemory { free_percent: f64, min_percent: u8 },
    LocalSlotsFull { max_local_concurrent: usize },
}

impl SpilloverReason {
    pub fn describe(&self) -> String {
        match self {
            Self::CpuLoad { ratio, threshold } => format!(
                "host load ratio {ratio:.2} >= {threshold:.2}; configure `[shim.routing].max_load_ratio`"
            ),
            Self::LowMemory {
                free_percent,
                min_percent,
            } => format!(
                "available host RAM {free_percent:.1}% < {min_percent}%; configure `[shim.routing].min_free_memory_percent`"
            ),
            Self::LocalSlotsFull {
                max_local_concurrent,
            } => format!(
                "local concurrency slots full ({max_local_concurrent}/{max_local_concurrent}); configure `[shim.routing].max_local_concurrent`"
            ),
        }
    }
}

/// Decision produced by `evaluate_auto_routing`.
#[derive(Debug)]
pub enum AutoRoutingDecision {
    RunLocalSlotted(ShimSlotGuard),
    RunLocalUnslotted { warning: Option<String> },
    SpillRemote(SpilloverReason),
}

/// Evaluate `auto` spillover thresholds (CPU load → available RAM → `flock` local slots).
pub fn evaluate_auto_routing(
    routing: &ShimRoutingConfig,
    sampler: &dyn HostLoadSampler,
    slots_dir: Option<&Path>,
) -> AutoRoutingDecision {
    let sample = sampler.sample();
    let ratio = sample.normalized_load_ratio();
    if ratio >= routing.max_load_ratio.value() {
        return AutoRoutingDecision::SpillRemote(SpilloverReason::CpuLoad {
            ratio,
            threshold: routing.max_load_ratio.value(),
        });
    }

    if routing.min_free_memory_percent > 0
        && let Some(free_pct) = sample.free_memory_percent()
        && free_pct < f64::from(routing.min_free_memory_percent)
    {
        return AutoRoutingDecision::SpillRemote(SpilloverReason::LowMemory {
            free_percent: free_pct,
            min_percent: routing.min_free_memory_percent,
        });
    }

    let Some(dir) = slots_dir else {
        return AutoRoutingDecision::RunLocalUnslotted {
            warning: Some(
                "shim slot directory could not be resolved; failing open and running locally"
                    .to_string(),
            ),
        };
    };

    match ShimSlotGuard::try_acquire(dir, routing.max_local_concurrent) {
        SlotAcquireOutcome::Acquired(guard) => AutoRoutingDecision::RunLocalSlotted(guard),
        SlotAcquireOutcome::Full => {
            AutoRoutingDecision::SpillRemote(SpilloverReason::LocalSlotsFull {
                max_local_concurrent: routing.max_local_concurrent,
            })
        }
        SlotAcquireOutcome::Unavailable(reason) => AutoRoutingDecision::RunLocalUnslotted {
            warning: Some(format!(
                "shim concurrency slot directory `{}` unavailable ({reason}); failing open and running locally",
                dir.display()
            )),
        },
    }
}

// ---------------------------------------------------------------------------
// Pre-`RunStarted` fallback boundary (ADR-0015)
// ---------------------------------------------------------------------------

/// Return `true` iff a failed remote **Run** in `auto` mode is eligible to fall back
/// locally (strictly pre-`RunStarted` and strictly a Rig/Provider/transport/sidecar/
/// Local-daemon availability error — never config/ADR-0005/secret/`124`/`126`/`127`
/// or post-start failures).
pub fn is_fallback_eligible_error(
    err: &OffrigError,
    remote_command_started: bool,
    daemon_disconnected: bool,
) -> bool {
    if remote_command_started {
        return false;
    }
    if err.is_provider_unavailable() {
        return true;
    }
    matches!(err, OffrigError::Sync(_)) && daemon_disconnected
}

// ---------------------------------------------------------------------------
// Worktree activation discovery & effective Shim mode resolution
// ---------------------------------------------------------------------------

/// Discover whether `cwd` sits inside an activated **Worktree** (`offrig.toml` or
/// `offrig.local.toml` present):
/// - Inside a git **Worktree** (stopping at `.git`): returns `Some(git_root)` iff
///   `<git_root>/offrig.toml` or `<git_root>/offrig.local.toml` exists.
/// - Outside git: walks ancestors of `cwd` returning the nearest ancestor containing
///   `offrig.toml` or `offrig.local.toml`.
pub fn discover_shim_worktree_root(cwd: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(cwd).ok()?;
    for anc in canonical.ancestors() {
        if anc.join(".git").exists() {
            if has_offrig_config_file(anc) {
                return Some(anc.to_path_buf());
            }
            return None;
        }
    }
    for anc in canonical.ancestors() {
        if has_offrig_config_file(anc) {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn has_offrig_config_file(dir: &Path) -> bool {
    dir.join("offrig.toml").is_file() || dir.join("offrig.local.toml").is_file()
}

/// Resolve the effective `(ShimMode, ShimModeSource)` for one command.
pub fn effective_shim_mode_for_command(
    cfg: &ShimConfig,
    cmd: &str,
    env_override: Option<ShimMode>,
    in_sandbox: bool,
) -> (ShimMode, ShimModeSource) {
    if in_sandbox {
        return (ShimMode::Off, ShimModeSource::InSandbox);
    }
    if let Some(mode) = env_override {
        return (mode, ShimModeSource::EnvOverride);
    }
    if let Some(cmd_cfg) = cfg.commands.get(cmd) {
        return (cmd_cfg.mode, ShimModeSource::CommandConfig);
    }
    (cfg.mode, cfg.mode_source)
}

// ---------------------------------------------------------------------------
// JSON envelope for `offrig shim ls --json` (`schema_version: 1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ShimListEntry {
    pub command: String,
    pub path: String,
    pub executable: bool,
    pub effective_mode: ShimMode,
    pub mode_source: ShimModeSource,
    pub local_bin: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShimListEnvelope {
    pub schema_version: u32,
    pub shim_dir: String,
    pub shim_dir_on_path: bool,
    pub in_sandbox: bool,
    pub default_mode: ShimMode,
    pub default_mode_source: ShimModeSource,
    pub quiet: bool,
    pub routing: ShimRoutingConfig,
    pub shims: Vec<ShimListEntry>,
}

// ---------------------------------------------------------------------------
// Command handlers: install, remove, ls, env, exec
// ---------------------------------------------------------------------------

/// Dispatch `offrig shim <install|remove|ls|env|exec>`.
pub async fn run_shim(cmd: &ShimCommand) -> Result<(String, u8), OffrigError> {
    let cwd = env::current_dir()?;
    match cmd {
        ShimCommand::Install { commands, force } => {
            let shim_dir = resolve_shim_dir()?;
            let path_env = env::var("PATH").ok();
            let shell_env = env::var("SHELL").ok();
            let out = run_shim_install(
                &shim_dir,
                commands,
                *force,
                path_env.as_deref(),
                shell_env.as_deref(),
            )?;
            Ok((out, 0))
        }
        ShimCommand::Remove { commands, all } => {
            let shim_dir = resolve_shim_dir()?;
            let out = run_shim_remove(&shim_dir, commands, *all)?;
            Ok((out, 0))
        }
        ShimCommand::Ls { json } => {
            let shim_dir = resolve_shim_dir()?;
            let out = run_shim_ls(&shim_dir, &cwd, *json, |k| env::var(k).ok())?;
            Ok((out, 0))
        }
        ShimCommand::Env { shell } => {
            let shim_dir = resolve_shim_dir()?;
            let chosen = shell.unwrap_or_else(|| detect_shell(env::var("SHELL").ok().as_deref()));
            Ok((render_shim_env_snippet(&shim_dir, chosen), 0))
        }
        ShimCommand::Exec { command, args } => {
            let code = run_shim_exec(command, args, &cwd).await;
            Ok((String::new(), code))
        }
    }
}

/// Atomically install or refresh `# offrig-shim v1` wrappers for every command in `commands`,
/// validating the entire batch before touching disk.
pub fn run_shim_install(
    shim_dir: &Path,
    commands: &[String],
    force: bool,
    path_env: Option<&str>,
    shell_env: Option<&str>,
) -> Result<String, OffrigError> {
    if commands.is_empty() {
        return Err(OffrigError::Cli(
            "`offrig shim install` requires at least one command name".to_string(),
        ));
    }

    let mut unique: Vec<&str> = Vec::with_capacity(commands.len());
    for raw in commands {
        validate_shim_command_name(raw).map_err(OffrigError::Cli)?;
        if !unique.contains(&raw.as_str()) {
            unique.push(raw.as_str());
        }
    }

    // Pre-validate every target entry before creating directories or writing any file.
    let mut actions: Vec<(&str, PathBuf, &'static str)> = Vec::with_capacity(unique.len());
    for &cmd in &unique {
        let dest = shim_dir.join(cmd);
        match inspect_shim_entry(&dest)? {
            ShimEntryKind::Directory => {
                return Err(OffrigError::Cli(format!(
                    "refusing to overwrite directory `{}` (even with `--force`)",
                    dest.display()
                )));
            }
            ShimEntryKind::ForeignFile | ShimEntryKind::Symlink | ShimEntryKind::Other
                if !force =>
            {
                return Err(OffrigError::Cli(format!(
                    "refusing to overwrite non-offrig entry `{}` (pass `--force` to replace)",
                    dest.display()
                )));
            }
            ShimEntryKind::Managed { .. } => actions.push((cmd, dest, "Refreshed")),
            _ => actions.push((cmd, dest, "Installed")),
        }
    }

    if !shim_dir.exists() {
        fs::create_dir_all(shim_dir)?;
        let _ = fs::set_permissions(shim_dir, fs::Permissions::from_mode(0o755));
    }

    let mut out = String::new();
    for (cmd, dest, verb) in actions {
        let script = render_shim_wrapper(cmd);
        atomic_write_executable(&dest, script.as_bytes())?;
        out.push_str(&format!("{verb} shim `{cmd}` -> `{}`\n", dest.display()));
    }

    if !is_shim_dir_on_path(shim_dir, path_env) {
        let hint = match detect_shell(shell_env) {
            ShimShellArg::Fish => "offrig shim env --shell fish | source",
            _ => "eval \"$(offrig shim env)\"",
        };
        out.push_str(&format!(
            "Hint: `{}` is not on PATH; activate shims with:\n  {hint}\n",
            shim_dir.display()
        ));
    }
    Ok(out)
}

fn atomic_write_executable(dest: &Path, content: &[u8]) -> Result<(), OffrigError> {
    let parent = dest.parent().ok_or_else(|| {
        OffrigError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shim destination has no parent directory",
        ))
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".offrig-shim-{}-{seq}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o755)
        .open(&tmp_path)?;
    if let Err(err) = file
        .write_all(content)
        .and_then(|()| file.sync_all())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o755)))
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::Io(err));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::Io(err));
    }
    Ok(())
}

/// Remove named managed `# offrig-shim` regular files or `--all` managed shims without
/// ever following symlinks or deleting foreign files.
pub fn run_shim_remove(
    shim_dir: &Path,
    commands: &[String],
    all: bool,
) -> Result<String, OffrigError> {
    if all && !commands.is_empty() {
        return Err(OffrigError::Cli(
            "`--all` cannot be combined with explicit command names".to_string(),
        ));
    }
    if !all && commands.is_empty() {
        return Err(OffrigError::Cli(
            "`offrig shim remove` requires `--all` or at least one command name".to_string(),
        ));
    }

    if all {
        if !shim_dir.exists() {
            return Ok(format!(
                "No shims installed (directory `{}` does not exist).\n",
                shim_dir.display()
            ));
        }
        let mut removed = Vec::new();
        for entry in fs::read_dir(shim_dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            match inspect_shim_entry(&path)? {
                ShimEntryKind::Managed { .. } => {
                    fs::remove_file(&path)?;
                    removed.push(name);
                }
                ShimEntryKind::Absent => {}
                _ => {
                    eprintln!(
                        "offrig shim: warning: skipping non-offrig entry `{}`",
                        path.display()
                    );
                }
            }
        }
        removed.sort();
        if removed.is_empty() {
            return Ok(format!(
                "No managed shims found in `{}`.\n",
                shim_dir.display()
            ));
        }
        let mut out = String::new();
        for name in removed {
            out.push_str(&format!("Removed shim `{name}`\n"));
        }
        return Ok(out);
    }

    let mut unique: Vec<&str> = Vec::with_capacity(commands.len());
    for raw in commands {
        validate_shim_command_name(raw).map_err(OffrigError::Cli)?;
        if !unique.contains(&raw.as_str()) {
            unique.push(raw.as_str());
        }
    }

    // Pre-validate every target before deleting any file.
    let mut targets: Vec<(&str, PathBuf)> = Vec::with_capacity(unique.len());
    for &cmd in &unique {
        let dest = shim_dir.join(cmd);
        match inspect_shim_entry(&dest)? {
            ShimEntryKind::Managed { .. } => targets.push((cmd, dest)),
            ShimEntryKind::Absent => {
                return Err(OffrigError::Cli(format!(
                    "shim `{cmd}` is not installed in `{}`",
                    shim_dir.display()
                )));
            }
            _ => {
                return Err(OffrigError::Cli(format!(
                    "refusing to remove `{}`: not a managed `{SHIM_MARKER_PREFIX}` regular file",
                    dest.display()
                )));
            }
        }
    }

    let mut out = String::new();
    for (cmd, dest) in targets {
        fs::remove_file(&dest)?;
        out.push_str(&format!("Removed shim `{cmd}`\n"));
    }
    Ok(out)
}

/// Strictly read-only `offrig shim ls [--json]`.
pub fn run_shim_ls<F>(
    shim_dir: &Path,
    cwd: &Path,
    json: bool,
    mut env_lookup: F,
) -> Result<String, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let in_sandbox = env_lookup(ENV_OFFRIG_IN_SANDBOX).as_deref() == Some("1");
    let env_mode = match env_lookup(ENV_OFFRIG_SHIM) {
        Some(raw) if !raw.trim().is_empty() => Some(parse_shim_mode_env(&raw)?),
        _ => None,
    };
    let env_quiet = match env_lookup(ENV_OFFRIG_SHIM_QUIET) {
        Some(raw) if !raw.trim().is_empty() => Some(parse_shim_quiet_env(&raw)?),
        _ => None,
    };
    let path_env = env_lookup("PATH");

    let cfg = if let Some(root) = discover_shim_worktree_root(cwd) {
        ResolvedConfig::load_with_env(&root, &mut env_lookup)?
    } else {
        ResolvedConfig::load_user_only_with_env(&mut env_lookup)?
    };
    let (default_mode, default_mode_source) = if in_sandbox {
        (ShimMode::Off, ShimModeSource::InSandbox)
    } else if let Some(m) = env_mode {
        (m, ShimModeSource::EnvOverride)
    } else {
        (cfg.shim.mode, cfg.shim.mode_source)
    };
    let quiet = env_quiet.unwrap_or(cfg.shim.quiet);

    let inspection = inspect_shims_dir(shim_dir)?;
    let on_path = is_shim_dir_on_path(shim_dir, path_env.as_deref());

    let entries: Vec<ShimListEntry> = inspection
        .managed
        .into_iter()
        .map(|entry| {
            let (effective_mode, mode_source) =
                effective_shim_mode_for_command(&cfg.shim, &entry.command, env_mode, in_sandbox);
            let local_bin =
                match resolve_local_command_binary(&entry.command, shim_dir, path_env.as_deref()) {
                    LocalBinaryLookup::Found(p) => Some(p.display().to_string()),
                    _ => None,
                };
            ShimListEntry {
                command: entry.command,
                path: entry.path.display().to_string(),
                executable: entry.executable,
                effective_mode,
                mode_source,
                local_bin,
            }
        })
        .collect();

    let env_payload = ShimListEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        shim_dir: shim_dir.display().to_string(),
        shim_dir_on_path: on_path,
        in_sandbox,
        default_mode,
        default_mode_source,
        quiet,
        routing: cfg.shim.routing.clone(),
        shims: entries,
    };

    if json {
        let text = serde_json::to_string_pretty(&env_payload)
            .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
        return Ok(format!("{text}\n"));
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Shim dir: {} ({})\n",
        env_payload.shim_dir,
        if env_payload.shim_dir_on_path {
            "on PATH"
        } else {
            "NOT on PATH"
        }
    ));
    out.push_str(&format!(
        "Routing:  mode={} ({}) quiet={} max_local_concurrent={} max_load_ratio={:.2} min_free_memory_percent={}%\n",
        env_payload.default_mode.as_str(),
        env_payload.default_mode_source.as_str(),
        env_payload.quiet,
        env_payload.routing.max_local_concurrent,
        env_payload.routing.max_load_ratio.value(),
        env_payload.routing.min_free_memory_percent,
    ));
    if env_payload.shims.is_empty() {
        out.push_str("No shims installed.\n");
        return Ok(out);
    }
    out.push_str(&format!(
        "{:<18} {:<10} {:<16} {}\n",
        "COMMAND", "MODE", "SOURCE", "LOCAL BIN"
    ));
    for s in &env_payload.shims {
        out.push_str(&format!(
            "{:<18} {:<10} {:<16} {}\n",
            s.command,
            s.effective_mode.as_str(),
            s.mode_source.as_str(),
            s.local_bin.as_deref().unwrap_or("(not found)")
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Local command execution (unslotted `exec` + slotted `spawn` with `O_CLOEXEC`)
// ---------------------------------------------------------------------------

struct LocalExecTarget {
    binary: PathBuf,
    stripped_path: OsString,
}

fn prepare_local_exec(cmd: &str, shim_dir: &Path) -> Result<LocalExecTarget, u8> {
    let path_env = env::var("PATH").ok();
    let stripped_path = strip_shim_dir_from_path(shim_dir, path_env.as_deref());
    match resolve_local_command_binary(cmd, shim_dir, path_env.as_deref()) {
        LocalBinaryLookup::Found(binary) => Ok(LocalExecTarget {
            binary,
            stripped_path,
        }),
        LocalBinaryLookup::PermissionDenied(p) => {
            eprintln!("offrig shim: permission denied executing `{}`", p.display());
            Err(126)
        }
        LocalBinaryLookup::NotFound => {
            eprintln!("offrig shim: command not found on PATH: `{cmd}`");
            Err(127)
        }
    }
}

fn map_local_exec_io_error(target: &Path, verb: &str, err: io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            eprintln!(
                "offrig shim: permission denied executing `{}`: {err}",
                target.display()
            );
            126
        }
        io::ErrorKind::NotFound => {
            eprintln!(
                "offrig shim: command not found `{}`: {err}",
                target.display()
            );
            127
        }
        _ => {
            eprintln!("offrig shim: failed {verb} `{}`: {err}", target.display());
            125
        }
    }
}

fn exec_local_command(cmd: &str, args: &[String], shim_dir: &Path) -> u8 {
    let target = match prepare_local_exec(cmd, shim_dir) {
        Ok(t) => t,
        Err(code) => return code,
    };

    let err = StdCommand::new(&target.binary)
        .args(args)
        .env("PATH", &target.stripped_path)
        .exec();
    map_local_exec_io_error(&target.binary, "executing", err)
}

fn exit_status_to_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return u8::try_from(code).unwrap_or(1);
    }
    if let Some(sig) = status.signal() {
        return u8::try_from(128 + sig).unwrap_or(1);
    }
    1
}

/// Run the local fallback binary while holding a `ShimSlotGuard` (`O_CLOEXEC` intact on the
/// lock file descriptor so any background daemon spawned by the child cannot inherit or leak
/// the concurrency slot).
async fn run_local_command_slotted(
    cmd: &str,
    args: &[String],
    shim_dir: &Path,
    slot_guard: ShimSlotGuard,
) -> u8 {
    let target = match prepare_local_exec(cmd, shim_dir) {
        Ok(t) => t,
        Err(code) => {
            drop(slot_guard);
            return code;
        }
    };

    let mut child = match TokioCommand::new(&target.binary)
        .args(args)
        .env("PATH", &target.stripped_path)
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            drop(slot_guard);
            return map_local_exec_io_error(&target.binary, "spawning", err);
        }
    };

    let child_pid = child
        .id()
        .and_then(|raw| i32::try_from(raw).ok())
        .and_then(Pid::from_raw);
    let stdin_is_tty = io::stdin().is_terminal();

    // Always install a SIGINT handler so Ctrl-C on a TTY does not terminate `offrig` (and drop
    // the flock slot) before a SIGINT-trapping child finishes cleanup; only forward SIGINT
    // explicitly when stdin is NOT a TTY (on a TTY the kernel delivers SIGINT to the process group).
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();
    let mut sigint = signal(SignalKind::interrupt()).ok();

    let status = loop {
        tokio::select! {
            res = child.wait() => {
                break match res {
                    Ok(s) => exit_status_to_code(s),
                    Err(err) => {
                        eprintln!("offrig shim: failed waiting on `{}`: {err}", target.binary.display());
                        125
                    }
                };
            }
            Some(()) = async {
                match sigterm.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(pid) = child_pid {
                    let _ = kill_process(pid, Signal::TERM);
                }
            }
            Some(()) = async {
                match sighup.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(pid) = child_pid {
                    let _ = kill_process(pid, Signal::HUP);
                }
            }
            Some(()) = async {
                match sigint.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if !stdin_is_tty
                    && let Some(pid) = child_pid
                {
                    let _ = kill_process(pid, Signal::INT);
                }
            }
        }
    };

    drop(slot_guard);
    status
}

// ---------------------------------------------------------------------------
// Hidden `offrig shim exec <CMD> [--] [ARGS...]`
// ---------------------------------------------------------------------------

fn default_shim_run_args() -> RunArgs {
    RunArgs {
        rig: None,
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: false,
        json: None,
        report_file: None,
        tty: false,
        no_tty: false,
        isolated: false,
        recreate: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
        no_daemon: false,
    }
}

fn build_shim_daemon_run_request(
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    run_args: &RunArgs,
    full_cmd: &[String],
    io_cfg: RunIoConfig,
    quiet: bool,
) -> Result<crate::daemon::ipc::DaemonRunRequest, OffrigError> {
    let mut daemon_req = build_daemon_run_request(cfg, layout, run_args, full_cmd, io_cfg, false)?;
    // Respect `[shim].quiet` / `OFFRIG_SHIM_QUIET` for stderr phase progress without setting
    // `daemon_req.quiet` (so interactive git credentials and OOM warnings stay intact).
    daemon_req.suppress_progress = quiet;
    Ok(daemon_req)
}

/// Execute a shimmed command (`offrig shim exec <CMD> [--] [ARGS...]`).
pub async fn run_shim_exec(command: &str, args: &[String], cwd: &Path) -> u8 {
    let started = std::time::Instant::now();
    if let Err(msg) = validate_shim_command_name(command) {
        eprintln!("offrig shim: {msg}");
        return 125;
    }

    let shim_dir = match resolve_shim_dir() {
        Ok(d) => d,
        Err(err) => {
            eprintln!("offrig shim: {err}");
            return err.exit_code();
        }
    };

    // Recursion guard: inside a Sandbox, ALWAYS bypass locally.
    if env::var(ENV_OFFRIG_IN_SANDBOX).ok().as_deref() == Some("1") {
        return exec_local_command(command, args, &shim_dir);
    }

    let env_mode = match env::var(ENV_OFFRIG_SHIM) {
        Ok(raw) if !raw.trim().is_empty() => match parse_shim_mode_env(&raw) {
            Ok(m) => Some(m),
            Err(err) => {
                eprintln!("offrig shim: {err}");
                return err.exit_code();
            }
        },
        _ => None,
    };
    let env_quiet = match env::var(ENV_OFFRIG_SHIM_QUIET) {
        Ok(raw) if !raw.trim().is_empty() => match parse_shim_quiet_env(&raw) {
            Ok(q) => Some(q),
            Err(err) => {
                eprintln!("offrig shim: {err}");
                return err.exit_code();
            }
        },
        _ => None,
    };

    if env_mode == Some(ShimMode::Off) {
        crate::product_telemetry::record_shim_decision(
            "off",
            "local_passthrough",
            None,
            None,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            0,
            false,
        );
        return exec_local_command(command, args, &shim_dir);
    }

    // Activation boundary: outside explicit OFFRIG_SHIM=auto|always|1, activate only inside
    // an offrig.toml / offrig.local.toml Worktree.
    let activated_root = discover_shim_worktree_root(cwd);
    let layout = match activated_root {
        Some(root) => match WorktreeLayout::discover_with_root(cwd, &root) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("offrig shim: {err}");
                return err.exit_code();
            }
        },
        None => {
            if env_mode.is_none() {
                crate::product_telemetry::record_shim_decision(
                    "auto",
                    "local_passthrough",
                    None,
                    None,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    0,
                    false,
                );
                return exec_local_command(command, args, &shim_dir);
            }
            match WorktreeLayout::discover(cwd) {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("offrig shim: {err}");
                    return err.exit_code();
                }
            }
        }
    };

    // Load config strictly: config / ADR-0005 errors NEVER silently fall back locally.
    let cfg = match ResolvedConfig::load(&layout.root) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("offrig: {err}");
            return err.exit_code();
        }
    };

    let (effective_mode, _) = effective_shim_mode_for_command(&cfg.shim, command, env_mode, false);
    let mode_label = match effective_mode {
        ShimMode::Auto => "auto",
        ShimMode::Always => "always",
        ShimMode::Off => "off",
    };
    let quiet = env_quiet.unwrap_or(cfg.shim.quiet);

    if effective_mode == ShimMode::Off {
        crate::product_telemetry::record_shim_decision(
            mode_label,
            "local_passthrough",
            None,
            None,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            0,
            false,
        );
        return exec_local_command(command, args, &shim_dir);
    }

    let effective_rig = cfg.effective_rig(None);
    let rig_cfg = match cfg.validate_run_activation(&effective_rig) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("offrig: {err}");
            return err.exit_code();
        }
    };
    let provider_kind = Some(crate::product_telemetry::events::provider_kind_str(
        &rig_cfg.provider,
    ));

    let mut spillover_reason_label: Option<&'static str> = None;
    if effective_mode == ShimMode::Auto {
        // Under `auto`, never spill load onto a `local` Docker Rig on the same machine.
        if rig_cfg.is_local() {
            crate::product_telemetry::record_shim_decision(
                mode_label,
                "local_passthrough",
                None,
                provider_kind,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                0,
                false,
            );
            return exec_local_command(command, args, &shim_dir);
        }

        let slots_dir = resolve_shim_slots_dir_with_env(|k| env::var(k).ok()).ok();
        let sampler = SysinfoHostLoadSampler;
        match evaluate_auto_routing(&cfg.shim.routing, &sampler, slots_dir.as_deref()) {
            AutoRoutingDecision::RunLocalSlotted(guard) => {
                let code = run_local_command_slotted(command, args, &shim_dir, guard).await;
                crate::product_telemetry::record_shim_decision(
                    mode_label,
                    "local_slotted",
                    None,
                    provider_kind,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    code,
                    code == 130,
                );
                return code;
            }
            AutoRoutingDecision::RunLocalUnslotted { warning } => {
                if !quiet && let Some(msg) = warning {
                    eprintln!("offrig shim: warning: {msg}");
                }
                crate::product_telemetry::record_shim_decision(
                    mode_label,
                    "local_unslotted",
                    None,
                    provider_kind,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    0,
                    false,
                );
                return exec_local_command(command, args, &shim_dir);
            }
            AutoRoutingDecision::SpillRemote(reason) => {
                spillover_reason_label = Some(match reason {
                    SpilloverReason::CpuLoad { .. } => "cpu_load",
                    SpilloverReason::LowMemory { .. } => "low_memory",
                    SpilloverReason::LocalSlotsFull { .. } => "local_slots_full",
                });
                if !quiet {
                    eprintln!(
                        "offrig shim: routing `{command}` to Rig `{effective_rig}` ({})",
                        reason.describe()
                    );
                }
            }
        }
    }

    // Remote execution (`always`, or `auto` spillover).
    let mut full_cmd = Vec::with_capacity(args.len() + 1);
    full_cmd.push(command.to_string());
    full_cmd.extend(args.iter().cloned());

    let run_args = default_shim_run_args();
    let io_cfg = RunIoConfig::detect();

    // Config/secret resolution happens strictly before remote dispatch and NEVER triggers fallback.
    let provider_env = match ProviderRuntimeEnv::resolve_for_rig(&rig_cfg).await {
        Ok(env) => env,
        Err(err) => {
            eprintln!("offrig: {err}");
            return err.exit_code();
        }
    };
    let mut daemon_req =
        match build_shim_daemon_run_request(&cfg, &layout, &run_args, &full_cmd, io_cfg, quiet) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("offrig: {err}");
                return err.exit_code();
            }
        };
    let secret_resolver = LocalSecretResolver::new();
    if let Err(err) =
        populate_run_request_secrets(&mut daemon_req, &run_args.secret, &secret_resolver).await
    {
        eprintln!("offrig: {err}");
        return err.exit_code();
    }
    let secret_values: Vec<String> = daemon_req
        .secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect();
    let secret_refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
    daemon_req.provider_env = provider_env.clone();

    let remote_result = execute_shim_remote(
        &rig_cfg,
        &provider_env,
        &run_args,
        daemon_req,
        io_cfg,
        quiet,
    )
    .await;

    let remote_decision = if effective_mode == ShimMode::Always {
        "remote_always"
    } else {
        "remote_spillover"
    };

    match remote_result {
        Ok(exec) => {
            crate::product_telemetry::record_shim_decision(
                mode_label,
                remote_decision,
                spillover_reason_label,
                provider_kind,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                exec.exit_code,
                exec.exit_code == 130,
            );
            exec.exit_code
        }
        Err(TrackedRunFailure {
            error,
            remote_command_started,
            daemon_disconnected,
        }) => {
            let error = error.redact_with(&secret_refs);
            if effective_mode == ShimMode::Auto
                && is_fallback_eligible_error(&error, remote_command_started, daemon_disconnected)
            {
                if !quiet {
                    eprintln!(
                        "offrig shim: warning: remote Rig `{effective_rig}` unavailable before command start ({error}); falling back locally"
                    );
                }
                crate::product_telemetry::record_shim_decision(
                    mode_label,
                    "fallback_local",
                    spillover_reason_label,
                    provider_kind,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    0,
                    false,
                );
                return exec_local_command(command, args, &shim_dir);
            }
            eprintln!("offrig: {error}");
            let code = error.exit_code();
            crate::product_telemetry::record_shim_decision(
                mode_label,
                remote_decision,
                spillover_reason_label,
                provider_kind,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                code,
                matches!(error, OffrigError::Interrupted { .. }),
            );
            code
        }
    }
}

async fn execute_shim_remote(
    rig_cfg: &crate::config::RigConfig,
    provider_env: &ProviderRuntimeEnv,
    run_args: &RunArgs,
    daemon_req: crate::daemon::ipc::DaemonRunRequest,
    io_cfg: RunIoConfig,
    quiet: bool,
) -> Result<crate::runner::RunExecutionResult, TrackedRunFailure> {
    match DaemonConfig::from_env() {
        Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
            Ok(DaemonConnectOutcome::Connected { stream, .. }) => {
                return run_via_daemon_stream_tracked(stream, run_args, daemon_req, io_cfg).await;
            }
            Ok(DaemonConnectOutcome::FallbackBusy { active_runs }) => {
                if !quiet {
                    eprintln!(
                        "offrig: warning: older Local daemon is serving {active_runs} active Run(s); \
                         falling back to in-process execution (`--no-daemon`) for this Run"
                    );
                }
            }
            Err(err) => {
                return Err(TrackedRunFailure {
                    error: err,
                    remote_command_started: false,
                    daemon_disconnected: true,
                });
            }
        },
        Err(err) => {
            return Err(TrackedRunFailure {
                error: err,
                remote_command_started: false,
                daemon_disconnected: false,
            });
        }
    }

    let provider = match build_provider_for_rig(rig_cfg, provider_env).await {
        Ok(p) => p,
        Err(err) => {
            return Err(TrackedRunFailure {
                error: err,
                remote_command_started: false,
                daemon_disconnected: false,
            });
        }
    };
    run_prepared_with_provider_tracked(provider.as_ref(), run_args, daemon_req, io_cfg, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;

    use offrig_protocol::ProtocolError;

    use crate::config::ENV_OFFRIG_CONFIG;
    use crate::provider::ProviderError;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = env::temp_dir().join(format!("offrig-shim-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct FakeSampler(HostLoadSample);

    impl HostLoadSampler for FakeSampler {
        fn sample(&self) -> HostLoadSample {
            self.0
        }
    }

    #[test]
    fn install_refresh_force_remove_and_symlink_safety() {
        let tmp = TempDir::new("install-remove");
        let shim_dir = tmp.0.join("shims");

        // Batch validation rejects forbidden commands without creating directory or files.
        let err = run_shim_install(
            &shim_dir,
            &["pnpm".to_string(), "git".to_string()],
            false,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("forbidden command `git`"));
        assert!(
            !shim_dir.exists(),
            "batch validation must fail before writing"
        );

        // Install valid shims.
        let out = run_shim_install(
            &shim_dir,
            &["pnpm".to_string(), "cargo".to_string()],
            false,
            Some("/usr/bin"),
            Some("/bin/zsh"),
        )
        .unwrap();
        assert!(out.contains("Installed shim `pnpm`"));
        assert!(out.contains("eval \"$(offrig shim env)\""));
        let pnpm_path = shim_dir.join("pnpm");
        assert!(matches!(
            inspect_shim_entry(&pnpm_path).unwrap(),
            ShimEntryKind::Managed { executable: true }
        ));
        let content = fs::read_to_string(&pnpm_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines[0], "#!/bin/sh");
        assert_eq!(lines[1], SHIM_MARKER_LINE);

        // Re-installing managed shim refreshes cleanly without `--force`.
        let out2 = run_shim_install(
            &shim_dir,
            &["pnpm".to_string()],
            false,
            Some(&shim_dir.display().to_string()),
            Some("/bin/zsh"),
        )
        .unwrap();
        assert!(out2.contains("Refreshed shim `pnpm`"));
        assert!(
            !out2.contains("Hint:"),
            "should not print PATH hint when on PATH"
        );

        // Foreign file refused without `--force`, replaced with `--force`.
        let foreign = shim_dir.join("node");
        fs::write(&foreign, "#!/bin/sh\necho custom\n").unwrap();
        assert!(run_shim_install(&shim_dir, &["node".to_string()], false, None, None).is_err());
        run_shim_install(&shim_dir, &["node".to_string()], true, None, None).unwrap();
        assert!(matches!(
            inspect_shim_entry(&foreign).unwrap(),
            ShimEntryKind::Managed { executable: true }
        ));

        // Symlink refused without `--force`, replaced without modifying target with `--force`.
        let outside_target = tmp.0.join("outside.txt");
        fs::write(&outside_target, "keep-me").unwrap();
        let link_shim = shim_dir.join("npm");
        symlink(&outside_target, &link_shim).unwrap();
        assert!(run_shim_install(&shim_dir, &["npm".to_string()], false, None, None).is_err());
        run_shim_install(&shim_dir, &["npm".to_string()], true, None, None).unwrap();
        assert_eq!(fs::read_to_string(&outside_target).unwrap(), "keep-me");

        // Directory refused even with `--force`.
        fs::create_dir_all(shim_dir.join("yarn")).unwrap();
        assert!(run_shim_install(&shim_dir, &["yarn".to_string()], true, None, None).is_err());

        // `remove` refuses symlink and foreign file.
        let foreign2 = shim_dir.join("bun");
        fs::write(&foreign2, "not a shim\n").unwrap();
        assert!(run_shim_remove(&shim_dir, &["bun".to_string()], false).is_err());
        assert!(foreign2.exists());

        // `remove pnpm` removes managed shim.
        run_shim_remove(&shim_dir, &["pnpm".to_string()], false).unwrap();
        assert!(!pnpm_path.exists());

        // `remove --all` removes remaining managed shims, leaves foreign file and directory intact.
        let rem_all = run_shim_remove(&shim_dir, &[], true).unwrap();
        assert!(rem_all.contains("Removed shim `cargo`"));
        assert!(rem_all.contains("Removed shim `node`"));
        assert!(rem_all.contains("Removed shim `npm`"));
        assert!(foreign2.exists());
        assert!(shim_dir.join("yarn").is_dir());

        // `remove --all` on missing directory is idempotent.
        let missing_dir = tmp.0.join("does-not-exist");
        assert!(run_shim_remove(&missing_dir, &[], true).is_ok());
    }

    #[test]
    fn env_snippets_quote_spaces_and_single_quotes_for_posix_and_fish() {
        let dir = Path::new("/tmp/ian's dir/offrig shims");
        let posix = render_shim_env_snippet(dir, ShimShellArg::Zsh);
        assert!(posix.contains("'/tmp/ian'\\''s dir/offrig shims'"));
        assert!(posix.contains("case \":${PATH:-}:\" in"));

        let fish = render_shim_env_snippet(dir, ShimShellArg::Fish);
        assert!(fish.contains("'/tmp/ian\\'s dir/offrig shims'"));
        assert!(fish.contains("if not contains --"));
        assert!(fish.contains("set -gx PATH"));
    }

    #[test]
    fn auto_routing_evaluates_cpu_ram_and_flock_concurrency_slots() {
        let tmp = TempDir::new("routing");
        let slots = tmp.0.join("slots");
        let cfg = ShimRoutingConfig::default();

        // Low load + ample RAM -> claims slot 0, then slot 1, then 3rd spills remotely.
        let idle = FakeSampler(HostLoadSample {
            load_avg_1m: 1.0,
            cpu_count: 8,
            available_memory_bytes: 8 * 1024 * 1024 * 1024,
            total_memory_bytes: 16 * 1024 * 1024 * 1024,
        });
        let g0 = match evaluate_auto_routing(&cfg, &idle, Some(&slots)) {
            AutoRoutingDecision::RunLocalSlotted(g) => g,
            other => panic!("expected slot 0, got {other:?}"),
        };
        assert_eq!(g0.slot_index, 0);
        let g1 = match evaluate_auto_routing(&cfg, &idle, Some(&slots)) {
            AutoRoutingDecision::RunLocalSlotted(g) => g,
            other => panic!("expected slot 1, got {other:?}"),
        };
        assert_eq!(g1.slot_index, 1);
        match evaluate_auto_routing(&cfg, &idle, Some(&slots)) {
            AutoRoutingDecision::SpillRemote(SpilloverReason::LocalSlotsFull {
                max_local_concurrent: 2,
            }) => {}
            other => panic!("expected LocalSlotsFull, got {other:?}"),
        }
        drop(g0);
        // Releasing slot 0 makes it immediately claimable again.
        match evaluate_auto_routing(&cfg, &idle, Some(&slots)) {
            AutoRoutingDecision::RunLocalSlotted(g) => assert_eq!(g.slot_index, 0),
            other => panic!("expected slot 0 reuse, got {other:?}"),
        }
        drop(g1);

        // High CPU load ratio triggers CpuLoad spillover before claiming slots.
        let busy_cpu = FakeSampler(HostLoadSample {
            load_avg_1m: 6.0,
            cpu_count: 8,
            available_memory_bytes: 8 * 1024 * 1024 * 1024,
            total_memory_bytes: 16 * 1024 * 1024 * 1024,
        });
        match evaluate_auto_routing(&cfg, &busy_cpu, Some(&slots)) {
            AutoRoutingDecision::SpillRemote(SpilloverReason::CpuLoad { ratio, threshold }) => {
                assert!((ratio - 0.75).abs() < 1e-9);
                assert!((threshold - 0.75).abs() < 1e-9);
            }
            other => panic!("expected CpuLoad, got {other:?}"),
        }

        // Low available RAM triggers LowMemory spillover unless min_free_memory_percent == 0.
        let low_ram = FakeSampler(HostLoadSample {
            load_avg_1m: 0.5,
            cpu_count: 8,
            available_memory_bytes: 100,
            total_memory_bytes: 1000,
        });
        match evaluate_auto_routing(&cfg, &low_ram, Some(&slots)) {
            AutoRoutingDecision::SpillRemote(SpilloverReason::LowMemory {
                min_percent: 20,
                ..
            }) => {}
            other => panic!("expected LowMemory, got {other:?}"),
        }
        let disabled_ram_cfg = ShimRoutingConfig {
            min_free_memory_percent: 0,
            ..cfg
        };
        assert!(matches!(
            evaluate_auto_routing(&disabled_ram_cfg, &low_ram, Some(&slots)),
            AutoRoutingDecision::RunLocalSlotted(_)
        ));
    }

    #[test]
    fn fallback_eligibility_enforces_pre_run_started_and_error_classification() {
        let unreachable = OffrigError::Provider(ProviderError::DaemonUnreachable("down".into()));
        assert!(is_fallback_eligible_error(&unreachable, false, false));
        assert!(!is_fallback_eligible_error(&unreachable, true, false));

        let sidecar = OffrigError::Provider(ProviderError::WorkerSidecar("missing".into()));
        assert!(is_fallback_eligible_error(&sidecar, false, false));

        let cfg_err = OffrigError::Config("ADR-0005".into());
        assert!(!is_fallback_eligible_error(&cfg_err, false, false));
        assert!(!is_fallback_eligible_error(&cfg_err, false, true));

        let not_found = OffrigError::Protocol(ProtocolError::Remote {
            code: offrig_protocol::ErrorCode::CommandNotFound,
            message: "pnpm not found".into(),
        });
        assert!(!is_fallback_eligible_error(&not_found, false, false));

        let conflict = OffrigError::WritebackConflict {
            paths: vec!["a.rs".into()],
            remote_exit_code: Some(0),
        };
        assert!(!is_fallback_eligible_error(&conflict, false, false));

        let daemon_sync_err = OffrigError::Sync("daemon start timeout".into());
        assert!(is_fallback_eligible_error(&daemon_sync_err, false, true));
        assert!(!is_fallback_eligible_error(&daemon_sync_err, false, false));
    }

    #[test]
    fn worktree_activation_stops_at_git_root_and_ls_emits_schema_v1_json() {
        let tmp = TempDir::new("activation");
        // Parent has offrig.toml, but nested git repo does NOT -> must NOT cross .git boundary.
        fs::write(tmp.0.join("offrig.toml"), "[env]\n").unwrap();
        let nested_git = tmp.0.join("nested-git");
        fs::create_dir_all(nested_git.join(".git")).unwrap();
        fs::create_dir_all(nested_git.join("sub")).unwrap();
        assert_eq!(discover_shim_worktree_root(&nested_git.join("sub")), None);

        // Non-git subdirectory finds ancestor offrig.toml.
        let non_git = tmp.0.join("plain/deep");
        fs::create_dir_all(&non_git).unwrap();
        assert_eq!(
            discover_shim_worktree_root(&non_git).unwrap(),
            fs::canonicalize(&tmp.0).unwrap()
        );

        // `shim ls --json` emits schema_version 1 with local_bin & routing policy.
        let shim_dir = tmp.0.join("shims");
        let real_bin_dir = tmp.0.join("realbin");
        fs::create_dir_all(&real_bin_dir).unwrap();
        let fake_tool = real_bin_dir.join("mytool");
        fs::write(&fake_tool, "#!/bin/sh\necho local\n").unwrap();
        fs::set_permissions(&fake_tool, fs::Permissions::from_mode(0o755)).unwrap();

        run_shim_install(&shim_dir, &["mytool".to_string()], false, None, None).unwrap();
        let combined_path = format!("{}:{}", shim_dir.display(), real_bin_dir.display());
        let env_map = HashMap::from([
            ("PATH", combined_path),
            ("HOME", tmp.0.display().to_string()),
        ]);
        let json_out =
            run_shim_ls(&shim_dir, &nested_git, true, |k| env_map.get(k).cloned()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["shim_dir_on_path"], true);
        assert_eq!(v["default_mode"], "auto");
        assert_eq!(v["shims"][0]["command"], "mytool");
        assert_eq!(v["shims"][0]["local_bin"], fake_tool.display().to_string());
    }

    #[test]
    fn binary_foreign_file_in_shim_dir_is_classified_as_foreign_and_skipped() {
        let tmp = TempDir::new("binary-foreign");
        let shim_dir = tmp.0.join("shims");
        fs::create_dir_all(&shim_dir).unwrap();
        let bin_file = shim_dir.join("custombin");
        fs::write(&bin_file, [0x7f, b'E', b'L', b'F', 0xff, 0xfe, 0x00, 0x80]).unwrap();

        assert_eq!(
            inspect_shim_entry(&bin_file).unwrap(),
            ShimEntryKind::ForeignFile
        );
        let inspected = inspect_shims_dir(&shim_dir).unwrap();
        assert!(inspected.managed.is_empty());
        assert_eq!(inspected.foreign, vec!["custombin"]);

        // Refused without --force; skipped by remove --all.
        assert!(
            run_shim_install(&shim_dir, &["custombin".to_string()], false, None, None).is_err()
        );
        run_shim_remove(&shim_dir, &[], true).unwrap();
        assert!(bin_file.exists());
    }

    #[test]
    fn shim_mode_source_tracks_actual_layer_and_non_git_ancestor_layout_uses_root() {
        let tmp = TempDir::new("mode-source-and-root");
        let user_cfg = tmp.0.join("config.toml");
        // User config exists without `[shim].mode` -> mode_source must remain `default`!
        fs::write(&user_cfg, "default_rig = \"local\"\n").unwrap();
        let root = tmp.0.join("project");
        let sub = root.join("nested/sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("offrig.toml"), "[env]\n").unwrap();
        fs::write(root.join("offrig.local.toml"), "[shim]\nquiet = true\n").unwrap();

        let shim_dir = tmp.0.join("shims");
        let env_map = HashMap::from([
            (ENV_OFFRIG_CONFIG, user_cfg.display().to_string()),
            ("HOME", tmp.0.display().to_string()),
        ]);
        let ls_json = run_shim_ls(&shim_dir, &sub, true, |k| env_map.get(k).cloned()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&ls_json).unwrap();
        assert_eq!(v["default_mode"], "auto");
        assert_eq!(v["default_mode_source"], "default");

        // Setting `[shim].mode` in `offrig.local.toml` reports `local_config`.
        fs::write(
            root.join("offrig.local.toml"),
            "[shim]\nmode = \"always\"\n",
        )
        .unwrap();
        let ls_json2 = run_shim_ls(&shim_dir, &sub, true, |k| env_map.get(k).cloned()).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&ls_json2).unwrap();
        assert_eq!(v2["default_mode"], "always");
        assert_eq!(v2["default_mode_source"], "local_config");

        // Non-git ancestor WorktreeLayout::discover_with_root matches root identity, not sub.
        let root_layout = WorktreeLayout::discover(&root).unwrap();
        let anchored = WorktreeLayout::discover_with_root(&sub, &root).unwrap();
        assert_eq!(anchored.root, root_layout.root);
        assert_eq!(anchored.worktree_hash, root_layout.worktree_hash);
        assert_eq!(anchored.repo_slug, root_layout.repo_slug);
        assert_eq!(anchored.repo_id, root_layout.repo_id);
        assert_eq!(anchored.relative_cwd.as_deref(), Some("nested/sub"));
    }

    #[test]
    fn shim_quiet_sets_suppress_progress_without_mutating_request_quiet() {
        let tmp = TempDir::new("shim-quiet-progress");
        let root = tmp.0.join("repo");
        fs::create_dir_all(&root).unwrap();
        let layout = WorktreeLayout::discover(&root).unwrap();
        let cfg = ResolvedConfig::load(&layout.root).unwrap();
        let run_args = default_shim_run_args();
        let cmd = vec!["cargo".to_string(), "test".to_string()];
        let io_cfg = RunIoConfig {
            stdin_is_tty: true,
            stdout_is_tty: true,
            forward_local_stdin: true,
        };

        let quiet_req =
            build_shim_daemon_run_request(&cfg, &layout, &run_args, &cmd, io_cfg, true).unwrap();
        assert!(quiet_req.suppress_progress);
        assert!(
            !quiet_req.quiet,
            "`[shim].quiet` must keep `daemon_req.quiet == false` so TTY git credential prompts and OOM warnings stay intact"
        );

        let verbose_req =
            build_shim_daemon_run_request(&cfg, &layout, &run_args, &cmd, io_cfg, false).unwrap();
        assert!(!verbose_req.suppress_progress);
        assert!(!verbose_req.quiet);
    }

    #[test]
    fn dropping_slot_guard_unlocks_even_with_duplicated_fd() {
        let tmp = TempDir::new("flock-dup-fd");
        let slots = tmp.0.join("slots");

        let g0 = match ShimSlotGuard::try_acquire(&slots, 1) {
            SlotAcquireOutcome::Acquired(g) => g,
            other => panic!("expected slot 0, got {other:?}"),
        };
        // Simulate a sibling thread's `fork()` transiently duplicating the open file description
        // before `execve()` closes `O_CLOEXEC` descriptors.
        let inherited_dup = g0._file.file().try_clone().expect("duplicate slot lock fd");
        drop(g0);

        match ShimSlotGuard::try_acquire(&slots, 1) {
            SlotAcquireOutcome::Acquired(reacquired) => assert_eq!(reacquired.slot_index, 0),
            other => panic!("expected slot 0 reuse after Drop with duplicated fd, got {other:?}"),
        }
        drop(inherited_dup);
    }
}
