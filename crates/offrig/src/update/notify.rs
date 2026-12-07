//! Zero-latency, interactive-TTY-only passive `stderr` update notifier and detached
//! `<cache_root>/update-check.json` background refresher (`ADR-0022`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::cli::{ParsedCommand, ShimCommand};
use crate::config::ResolvedConfig;
use crate::product_telemetry::consent::is_do_not_track;
use crate::update::install::{
    ensure_private_dir_euid, resolve_cache_root_from_lookup, try_acquire_nonblocking_lock,
    violates_sudo_dir_boundary,
};
use crate::update::origin::{DetectedInstall, InstallOrigin, detect_install_origin_with_env};
use crate::update::source::{HttpReleaseSource, ReleaseSource, UpdateLimits};

pub const ENV_NO_UPDATE_NOTIFIER: &str = "OFFRIG_NO_UPDATE_NOTIFIER";
pub const UPDATE_CHECK_CACHE_FILENAME: &str = "update-check.json";
pub const UPDATE_CHECK_LOCK_FILENAME: &str = "update-check.lock";
pub const UPDATE_CHECK_CACHE_SCHEMA_VERSION: u32 = 1;
pub const FAILURE_BACKOFF_SECS: i64 = 3_600;
pub const FUTURE_SKEW_TOLERANCE_SECS: i64 = 300;
pub const BACKGROUND_REFRESH_TIMEOUT_SECS: u64 = 5;

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Atomic cache file written to `<cache_root>/update-check.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    pub schema_version: u32,
    pub base_url: String,
    pub latest_version: Option<String>,
    pub checked_at_unix: Option<i64>,
    pub last_attempt_at_unix: i64,
}

/// Evaluation outcome of the post-command passive update check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveCheckPlan {
    pub notice: Option<String>,
    pub should_spawn_refresh: bool,
}

/// Inputs to [`evaluate_passive_check`] bundled into a named context struct.
#[derive(Debug, Clone, Copy)]
pub struct PassiveCheckContext<'a> {
    pub raw_exe: &'a Path,
    pub current_version: &'a Version,
    pub stderr_is_terminal: bool,
    pub command_eligible: bool,
    pub interrupted: bool,
    pub euid_is_root: bool,
    pub now_unix: i64,
}

/// Returns `true` iff `cmd` is eligible for post-command passive TTY update notices and
/// background cache refreshes per ADR-0022's suppression matrix.
pub fn is_command_notifier_eligible(cmd: &ParsedCommand) -> bool {
    if cmd.wants_json() {
        return false;
    }
    match cmd {
        ParsedCommand::Version
        | ParsedCommand::Help(_)
        | ParsedCommand::Loopback { .. }
        | ParsedCommand::Mcp(_)
        | ParsedCommand::Daemon(_)
        | ParsedCommand::Update(_) => false,
        ParsedCommand::Shim(ShimCommand::Exec { .. } | ShimCommand::Env { .. }) => false,
        ParsedCommand::Telemetry(_) => false,
        ParsedCommand::Doctor(args) => !args.offline,
        _ => true,
    }
}

/// Entrypoint called strictly after a foreground CLI command completes (never altering exit code
/// and silent on all errors) when command eligibility was pre-evaluated before consuming
/// [`ParsedCommand`].
pub fn maybe_emit_passive_update_notice(command_eligible: bool, interrupted: bool) {
    use std::io::IsTerminal;

    if interrupted || !command_eligible || !std::io::stderr().is_terminal() {
        return;
    }

    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Ok(current_ver) = Version::parse(env!("CARGO_PKG_VERSION")) else {
        return;
    };

    let ctx = PassiveCheckContext {
        raw_exe: &exe,
        current_version: &current_ver,
        stderr_is_terminal: true,
        command_eligible: true,
        interrupted: false,
        euid_is_root: rustix::process::geteuid().is_root(),
        now_unix: now_unix_secs(),
    };
    let plan = evaluate_passive_check(&ctx, |k| std::env::var(k).ok());

    if let Some(line) = plan.notice {
        eprintln!("{line}");
    }
    if plan.should_spawn_refresh {
        let _ = spawn_detached_cache_refresh(&exe);
    }
}

/// Pure/injectable evaluator for the passive notifier suppression matrix, cache freshness, and
/// notice formatting.
pub fn evaluate_passive_check<F>(
    ctx: &PassiveCheckContext<'_>,
    mut env_lookup: F,
) -> PassiveCheckPlan
where
    F: FnMut(&str) -> Option<String>,
{
    let suppressed = PassiveCheckPlan {
        notice: None,
        should_spawn_refresh: false,
    };

    if ctx.interrupted || !ctx.command_eligible || !ctx.stderr_is_terminal {
        return suppressed;
    }

    if is_notifier_env_disabled(&mut env_lookup) {
        return suppressed;
    }

    let Ok(limits) = UpdateLimits::from_lookup(&mut env_lookup) else {
        return suppressed;
    };
    if limits.check_interval_secs == 0 {
        return suppressed;
    }

    let detected: DetectedInstall = detect_install_origin_with_env(ctx.raw_exe, &mut env_lookup);
    if detected.origin == InstallOrigin::CargoTarget {
        return suppressed;
    }

    let Some(cache_root) = resolve_cache_root_from_lookup(&mut env_lookup) else {
        return suppressed;
    };
    if violates_sudo_dir_boundary(&cache_root, ctx.euid_is_root, &mut env_lookup) {
        return suppressed;
    }

    // Check user-global `[update].notify = false` in `~/.config/offrig/config.toml` ONLY.
    match ResolvedConfig::load_user_only_with_env(&mut env_lookup) {
        Ok(cfg) if !cfg.update.notify => return suppressed,
        Ok(_) => {}
        Err(_) => return suppressed,
    }

    let cache_path = cache_root.join(UPDATE_CHECK_CACHE_FILENAME);
    let cache = read_cache_file(&cache_path);

    let notice = cache
        .as_ref()
        .filter(|c| {
            c.schema_version == UPDATE_CHECK_CACHE_SCHEMA_VERSION && c.base_url == limits.base_url
        })
        .and_then(|c| c.latest_version.as_deref())
        .and_then(|v| Version::parse(v.strip_prefix('v').unwrap_or(v)).ok())
        .and_then(|latest| format_passive_notice(ctx.current_version, &latest, detected.origin));

    let should_spawn_refresh = cache_needs_refresh(
        cache.as_ref(),
        &limits.base_url,
        limits.check_interval_secs,
        ctx.now_unix,
    );

    PassiveCheckPlan {
        notice,
        should_spawn_refresh,
    }
}

pub fn format_passive_notice(
    current: &Version,
    latest: &Version,
    origin: InstallOrigin,
) -> Option<String> {
    if latest <= current {
        return None;
    }
    Some(format!(
        "offrig: update available {current} -> {latest} ({})",
        origin.update_instruction()
    ))
}

/// Returns `true` when `<cache_root>/update-check.json` is missing, stale, from a different
/// `base_url`, or future-skewed past tolerance, and outside the failure retry backoff window.
pub fn cache_needs_refresh(
    cache: Option<&UpdateCheckCache>,
    base_url: &str,
    ttl_secs: u64,
    now_unix: i64,
) -> bool {
    if ttl_secs == 0 {
        return false;
    }
    let Some(entry) = cache else {
        return true;
    };
    if entry.schema_version != UPDATE_CHECK_CACHE_SCHEMA_VERSION || entry.base_url != base_url {
        return true;
    }

    let ttl = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
    let backoff = FAILURE_BACKOFF_SECS.min(ttl);

    // Check if the last successful check is still fresh and not future-skewed.
    if let Some(checked_at) = entry.checked_at_unix {
        let future_skewed = checked_at > now_unix.saturating_add(FUTURE_SKEW_TOLERANCE_SECS);
        let expired = now_unix.saturating_sub(checked_at) >= ttl;
        if !future_skewed && !expired {
            return false;
        }
    }

    // Stale or never succeeded: respect 1h failure backoff unless `last_attempt_at_unix` is skewed.
    let attempt_skewed =
        entry.last_attempt_at_unix > now_unix.saturating_add(FUTURE_SKEW_TOLERANCE_SECS);
    if attempt_skewed {
        return true;
    }
    now_unix.saturating_sub(entry.last_attempt_at_unix) >= backoff
}

/// Spawn detached `offrig update --refresh-cache` with `process_group(0)`, null stdio, and
/// `OFFRIG_NO_UPDATE_NOTIFIER=1` recursion guard.
pub fn spawn_detached_cache_refresh(exe: &Path) -> std::io::Result<()> {
    Command::new(exe)
        .args(["update", "--refresh-cache"])
        .env(ENV_NO_UPDATE_NOTIFIER, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok(())
}

/// Detached hidden helper `offrig update --refresh-cache`: takes non-blocking `flock` on
/// `<cache_root>/update-check.lock`, re-checks staleness under lock, runs `/releases/latest`
/// discovery under a hard `5s` timeout (clamped by `OFFRIG_UPDATE_TIMEOUT_SECS` if lower),
/// atomically updates `<cache_root>/update-check.json`, and always exits `0`.
pub async fn run_refresh_cache_from_env() {
    let euid_is_root = rustix::process::geteuid().is_root();
    let Ok(limits) = UpdateLimits::from_env() else {
        return;
    };
    if limits.check_interval_secs == 0 {
        return;
    }
    let mut refresh_limits = limits.clone();
    refresh_limits.timeout = refresh_limits
        .timeout
        .min(Duration::from_secs(BACKGROUND_REFRESH_TIMEOUT_SECS));
    let Ok(source) = HttpReleaseSource::new(refresh_limits) else {
        return;
    };
    run_refresh_cache_with_source(&source, &limits, euid_is_root, now_unix_secs(), |k| {
        std::env::var(k).ok()
    })
    .await;
}

pub async fn run_refresh_cache_with_source<F>(
    source: &dyn ReleaseSource,
    limits: &UpdateLimits,
    euid_is_root: bool,
    now_unix: i64,
    mut env_lookup: F,
) where
    F: FnMut(&str) -> Option<String>,
{
    if limits.check_interval_secs == 0 {
        return;
    }
    let Some(cache_root) = resolve_cache_root_from_lookup(&mut env_lookup) else {
        return;
    };
    if violates_sudo_dir_boundary(&cache_root, euid_is_root, &mut env_lookup) {
        return;
    }
    if ensure_private_dir_euid(&cache_root).is_err() {
        return;
    }

    let lock_path = cache_root.join(UPDATE_CHECK_LOCK_FILENAME);
    let Ok(Some(_lock_file)) = try_acquire_nonblocking_lock(&lock_path) else {
        return;
    };

    let cache_path = cache_root.join(UPDATE_CHECK_CACHE_FILENAME);
    let prior = read_cache_file(&cache_path);
    if !cache_needs_refresh(
        prior.as_ref(),
        &limits.base_url,
        limits.check_interval_secs,
        now_unix,
    ) {
        return;
    }

    let timeout = limits
        .timeout
        .min(Duration::from_secs(BACKGROUND_REFRESH_TIMEOUT_SECS));
    let discovery = tokio::time::timeout(timeout, source.resolve_latest_tag()).await;

    let next_entry = match discovery {
        Ok(Ok(tag)) => {
            let ver = tag.strip_prefix('v').unwrap_or(&tag).to_string();
            UpdateCheckCache {
                schema_version: UPDATE_CHECK_CACHE_SCHEMA_VERSION,
                base_url: limits.base_url.clone(),
                latest_version: Some(ver),
                checked_at_unix: Some(now_unix),
                last_attempt_at_unix: now_unix,
            }
        }
        _ => {
            let matching_prior = prior.filter(|p| {
                p.schema_version == UPDATE_CHECK_CACHE_SCHEMA_VERSION
                    && p.base_url == limits.base_url
            });
            UpdateCheckCache {
                schema_version: UPDATE_CHECK_CACHE_SCHEMA_VERSION,
                base_url: limits.base_url.clone(),
                latest_version: matching_prior
                    .as_ref()
                    .and_then(|p| p.latest_version.clone()),
                checked_at_unix: matching_prior.and_then(|p| p.checked_at_unix),
                last_attempt_at_unix: now_unix,
            }
        }
    };

    let _ = write_cache_file_atomic(&cache_path, &next_entry);
}

/// Best-effort, non-fatal cache refresh after an explicit `offrig update` or `offrig update --check`
/// (strictly when `--version` was omitted so `/releases/latest` was actually queried).
///
/// When `create_dir` is `false` (used by `--check`), never creates missing cache directories so
/// `--check` remains read-only on cold or unwritable environments while still clearing stale
/// notices when the cache directory already exists and is writable.
pub fn best_effort_record_explicit_latest<F>(
    base_url: &str,
    latest_version: &str,
    euid_is_root: bool,
    create_dir: bool,
    mut env_lookup: F,
) where
    F: FnMut(&str) -> Option<String>,
{
    let Some(cache_root) = resolve_cache_root_from_lookup(&mut env_lookup) else {
        return;
    };
    if violates_sudo_dir_boundary(&cache_root, euid_is_root, &mut env_lookup) {
        return;
    }
    if !create_dir && !cache_root.is_dir() {
        return;
    }
    if ensure_private_dir_euid(&cache_root).is_err() {
        return;
    }
    let now = now_unix_secs();
    let entry = UpdateCheckCache {
        schema_version: UPDATE_CHECK_CACHE_SCHEMA_VERSION,
        base_url: base_url.to_string(),
        latest_version: Some(
            latest_version
                .strip_prefix('v')
                .unwrap_or(latest_version)
                .to_string(),
        ),
        checked_at_unix: Some(now),
        last_attempt_at_unix: now,
    };
    let _ = write_cache_file_atomic(&cache_root.join(UPDATE_CHECK_CACHE_FILENAME), &entry);
}

fn is_notifier_env_disabled<F>(env_lookup: &mut F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if is_truthy_opt_out(env_lookup(ENV_NO_UPDATE_NOTIFIER).as_deref()) {
        return true;
    }
    if is_do_not_track(env_lookup("DO_NOT_TRACK").as_deref()) {
        return true;
    }
    if let Some(ci) = env_lookup("CI") {
        let trimmed = ci.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
        {
            return true;
        }
    }
    false
}

fn is_truthy_opt_out(raw: Option<&str>) -> bool {
    let Some(v) = raw else {
        return false;
    };
    let trimmed = v.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

pub fn read_cache_file(path: &Path) -> Option<UpdateCheckCache> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<UpdateCheckCache>(&text).ok()
}

pub fn write_cache_file_atomic(path: &Path, entry: &UpdateCheckCache) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "cache path has no parent")
    })?;
    let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".update-check.json.tmp.{}.{nonce}",
        std::process::id()
    ));
    let payload = serde_json::to_vec_pretty(entry)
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

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
