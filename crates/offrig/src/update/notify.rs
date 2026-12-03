//! Zero-latency, interactive-TTY-only passive `stderr` update notifier and detached
//! `<cache_root>/update-check.json` background refresher (`ADR-0022`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::cli::{
    ParsedCommand, RigCommand, SandboxCommand, ShimCommand, SkillCommand, SnapCommand, SyncCommand,
};
use crate::config::ResolvedConfig;
use crate::provider::sidecar::resolve_cache_root;
use crate::update::install::ensure_private_dir_euid;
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

/// Returns `true` iff `cmd` is eligible for post-command passive TTY update notices and
/// background cache refreshes per ADR-0022's suppression matrix.
pub fn is_command_notifier_eligible(cmd: &ParsedCommand) -> bool {
    match cmd {
        ParsedCommand::Version
        | ParsedCommand::Help(_)
        | ParsedCommand::Loopback { .. }
        | ParsedCommand::Mcp(_)
        | ParsedCommand::Daemon(_)
        | ParsedCommand::Update(_) => false,
        ParsedCommand::Shim(ShimCommand::Exec { .. } | ShimCommand::Env { .. }) => false,
        ParsedCommand::Shim(ShimCommand::Ls { json: true }) => false,
        ParsedCommand::Shim(_) => true,
        ParsedCommand::Doctor(args) => !args.offline && !args.json,
        ParsedCommand::Run { args, .. } => args.json.is_none(),
        ParsedCommand::Shell(_) => true,
        ParsedCommand::Init(_) => true,
        ParsedCommand::Status(args) => !args.json,
        ParsedCommand::Sync(SyncCommand::Pull { json, .. }) => !json,
        ParsedCommand::Rig(r) => !matches!(
            r,
            RigCommand::Ls { json: true }
                | RigCommand::Status { json: true, .. }
                | RigCommand::Doctor { json: true, .. }
                | RigCommand::Deploy { json: true, .. }
                | RigCommand::Upgrade { json: true, .. }
                | RigCommand::RotateToken { json: true, .. }
                | RigCommand::Destroy { json: true, .. }
        ),
        ParsedCommand::Snap(s) => !matches!(
            s,
            SnapCommand::Ls { json: true, .. }
                | SnapCommand::Inspect { json: true, .. }
                | SnapCommand::Prune { json: true, .. }
        ),
        ParsedCommand::Sandbox(s) => !matches!(
            s,
            SandboxCommand::Ls { json: true, .. }
                | SandboxCommand::Status { json: true, .. }
                | SandboxCommand::Forward { json: true, .. }
        ),
        ParsedCommand::Skill(s) => !matches!(
            s,
            SkillCommand::Install { json: true, .. }
                | SkillCommand::Remove { json: true, .. }
                | SkillCommand::Show { json: true, .. }
                | SkillCommand::Status { json: true, .. }
        ),
    }
}

/// Entrypoint called strictly after a foreground CLI command completes (never altering exit code
/// and silent on all errors).
pub fn maybe_emit_passive_update_notice(cmd: &ParsedCommand, interrupted: bool) {
    maybe_emit_passive_update_notice_checked(is_command_notifier_eligible(cmd), interrupted);
}

/// Same as [`maybe_emit_passive_update_notice`] when command eligibility was pre-evaluated
/// before consuming [`ParsedCommand`].
pub fn maybe_emit_passive_update_notice_checked(command_eligible: bool, interrupted: bool) {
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
    let euid_is_root = rustix::process::geteuid().is_root();
    let now_unix = now_unix_secs();

    let plan = evaluate_passive_check(
        &exe,
        &current_ver,
        true,
        true,
        false,
        euid_is_root,
        now_unix,
        |k| std::env::var(k).ok(),
    );

    if let Some(line) = plan.notice {
        eprintln!("{line}");
    }
    if plan.should_spawn_refresh {
        let _ = spawn_detached_cache_refresh(&exe);
    }
}

/// Pure/injectable evaluator for the passive notifier suppression matrix, cache freshness, and
/// notice formatting.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_passive_check<F>(
    raw_exe: &Path,
    current_version: &Version,
    stderr_is_terminal: bool,
    command_eligible: bool,
    interrupted: bool,
    euid_is_root: bool,
    now_unix: i64,
    mut env_lookup: F,
) -> PassiveCheckPlan
where
    F: FnMut(&str) -> Option<String>,
{
    let suppressed = PassiveCheckPlan {
        notice: None,
        should_spawn_refresh: false,
    };

    if interrupted || !command_eligible || !stderr_is_terminal {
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

    let detected: DetectedInstall = detect_install_origin_with_env(raw_exe, &mut env_lookup);
    if detected.origin == InstallOrigin::CargoTarget {
        return suppressed;
    }

    let Some(cache_root) = resolve_cache_root_from_lookup(&mut env_lookup) else {
        return suppressed;
    };
    if violates_sudo_cache_boundary(&cache_root, euid_is_root, &mut env_lookup) {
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
        .and_then(|latest| format_passive_notice(current_version, &latest, detected.origin));

    let should_spawn_refresh = cache_needs_refresh(
        cache.as_ref(),
        &limits.base_url,
        limits.check_interval_secs,
        now_unix,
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
    if violates_sudo_cache_boundary(&cache_root, euid_is_root, &mut env_lookup) {
        return;
    }
    if ensure_private_dir_euid(&cache_root).is_err() {
        return;
    }

    let lock_path = cache_root.join(UPDATE_CHECK_LOCK_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && meta.file_type().is_symlink()
    {
        return;
    }
    let Ok(lock_file) = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
    else {
        return;
    };
    let _ = lock_file.set_permissions(fs::Permissions::from_mode(0o600));

    match flock(&lock_file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(err) if err == Errno::WOULDBLOCK || err == Errno::AGAIN => return,
        Err(_) => return,
    }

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
    if violates_sudo_cache_boundary(&cache_root, euid_is_root, &mut env_lookup) {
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
    if is_truthy_opt_out(env_lookup("DO_NOT_TRACK").as_deref()) {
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

fn resolve_cache_root_from_lookup<F>(env_lookup: &mut F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    let cache_override = env_lookup("OFFRIG_CACHE_DIR").map(PathBuf::from);
    let xdg_cache = env_lookup("XDG_CACHE_HOME").map(PathBuf::from);
    let home = env_lookup("HOME").map(PathBuf::from);
    resolve_cache_root(
        cache_override.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
    )
}

fn violates_sudo_cache_boundary<F>(
    cache_root: &Path,
    euid_is_root: bool,
    env_lookup: &mut F,
) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if !euid_is_root {
        return false;
    }
    if env_lookup("SUDO_USER").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    fs::metadata(cache_root).ok().is_some_and(|m| m.uid() != 0)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use async_trait::async_trait;

    use crate::cli::{DoctorArgs, JsonMode, McpArgs, RunArgs, UpdateArgs};
    use crate::config::ENV_OFFRIG_CONFIG;
    use crate::error::OffrigError;
    use crate::update::source::{
        DEFAULT_UPDATE_BASE_URL, ENV_UPDATE_BASE_URL, ENV_UPDATE_CHECK_INTERVAL_SECS,
    };

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "offrig-notify-test-{label}-{}-{n}",
                std::process::id()
            ));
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

    struct StubSource {
        result: Result<String, String>,
    }

    #[async_trait]
    impl ReleaseSource for StubSource {
        async fn resolve_latest_tag(&self) -> Result<String, OffrigError> {
            self.result.clone().map_err(OffrigError::Sync)
        }
        async fn fetch_checksum_manifest(
            &self,
            _: &str,
            _: &str,
        ) -> Result<(String, String), OffrigError> {
            unreachable!()
        }
        async fn download_archive_to(
            &self,
            _: &str,
            _: &str,
            _: &Path,
        ) -> Result<u64, OffrigError> {
            unreachable!()
        }
    }

    #[test]
    fn suppression_matrix_covers_tty_json_commands_env_config_and_origin() {
        let tmp = TempDir::new("matrix");
        let exe = tmp.0.join("local/bin/offrig");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"bin").unwrap();
        let cache = tmp.0.join("cache");
        fs::create_dir_all(&cache).unwrap();
        let cfg_path = tmp.0.join("config.toml");
        fs::write(&cfg_path, "").unwrap();

        let now = 1_750_000_000i64;
        write_cache_file_atomic(
            &cache.join(UPDATE_CHECK_CACHE_FILENAME),
            &UpdateCheckCache {
                schema_version: 1,
                base_url: DEFAULT_UPDATE_BASE_URL.to_string(),
                latest_version: Some("0.5.0".to_string()),
                checked_at_unix: Some(now - 60),
                last_attempt_at_unix: now - 60,
            },
        )
        .unwrap();

        let base_env = || {
            let mut m = BTreeMap::new();
            m.insert("OFFRIG_CACHE_DIR".to_string(), cache.display().to_string());
            m.insert(
                ENV_OFFRIG_CONFIG.to_string(),
                cfg_path.display().to_string(),
            );
            m
        };

        let cur = Version::new(0, 4, 0);

        // Happy path: fresh cache, interactive TTY, standalone -> emits notice, no refresh spawn.
        let env = base_env();
        let plan = evaluate_passive_check(&exe, &cur, true, true, false, false, now, |k| {
            env.get(k).cloned()
        });
        assert_eq!(
            plan.notice.as_deref(),
            Some("offrig: update available 0.4.0 -> 0.5.0 (run 'offrig update')")
        );
        assert!(!plan.should_spawn_refresh);

        // !is_terminal -> suppressed.
        let plan = evaluate_passive_check(&exe, &cur, false, true, false, false, now, |k| {
            env.get(k).cloned()
        });
        assert_eq!(plan.notice, None);
        assert!(!plan.should_spawn_refresh);

        // Interrupted -> suppressed.
        let plan = evaluate_passive_check(&exe, &cur, true, true, true, false, now, |k| {
            env.get(k).cloned()
        });
        assert_eq!(plan.notice, None);
        assert!(!plan.should_spawn_refresh);

        // Env opt-outs: OFFRIG_NO_UPDATE_NOTIFIER, DO_NOT_TRACK, CI=true, INTERVAL=0.
        for (k, v) in [
            (ENV_NO_UPDATE_NOTIFIER, "1"),
            (ENV_NO_UPDATE_NOTIFIER, "true"),
            ("DO_NOT_TRACK", "yes"),
            ("CI", "true"),
            ("CI", "1"),
            (ENV_UPDATE_CHECK_INTERVAL_SECS, "0"),
        ] {
            let mut e = base_env();
            e.insert(k.to_string(), v.to_string());
            let p = evaluate_passive_check(&exe, &cur, true, true, false, false, now, |key| {
                e.get(key).cloned()
            });
            assert_eq!(p.notice, None, "expected suppression for {k}={v}");
            assert!(!p.should_spawn_refresh, "expected no refresh for {k}={v}");
        }

        // CI=false does NOT suppress.
        let mut ci_false = base_env();
        ci_false.insert("CI".to_string(), "false".to_string());
        let p = evaluate_passive_check(&exe, &cur, true, true, false, false, now, |key| {
            ci_false.get(key).cloned()
        });
        assert!(p.notice.is_some());

        // User-global `[update] notify = false` suppresses both notice and refresh.
        fs::write(&cfg_path, "[update]\nnotify = false\n").unwrap();
        let p = evaluate_passive_check(&exe, &cur, true, true, false, false, now, |key| {
            env.get(key).cloned()
        });
        assert_eq!(p.notice, None);
        assert!(!p.should_spawn_refresh);
        fs::write(&cfg_path, "").unwrap();

        // cargo_target dev build is suppressed.
        let dev_exe = tmp.0.join("repo/target/debug/offrig");
        fs::create_dir_all(dev_exe.parent().unwrap()).unwrap();
        fs::write(&dev_exe, b"bin").unwrap();
        fs::write(tmp.0.join("repo/target/CACHEDIR.TAG"), b"Signature").unwrap();
        let p = evaluate_passive_check(&dev_exe, &cur, true, true, false, false, now, |key| {
            env.get(key).cloned()
        });
        assert_eq!(p.notice, None);
        assert!(!p.should_spawn_refresh);

        // Different `base_url` ignores default cache and triggers refresh.
        let mut custom_url = base_env();
        custom_url.insert(
            ENV_UPDATE_BASE_URL.to_string(),
            "http://127.0.0.1:9999/releases".to_string(),
        );
        let p = evaluate_passive_check(&exe, &cur, true, true, false, false, now, |key| {
            custom_url.get(key).cloned()
        });
        assert_eq!(p.notice, None);
        assert!(p.should_spawn_refresh);

        // Homebrew install gets Homebrew-specific notice wording.
        let brew_exe = tmp.0.join("opt/homebrew/Cellar/offrig/0.4.0/bin/offrig");
        fs::create_dir_all(brew_exe.parent().unwrap()).unwrap();
        fs::write(&brew_exe, b"bin").unwrap();
        let p = evaluate_passive_check(&brew_exe, &cur, true, true, false, false, now, |key| {
            env.get(key).cloned()
        });
        assert_eq!(
            p.notice.as_deref(),
            Some("offrig: update available 0.4.0 -> 0.5.0 (run 'brew upgrade offrig')")
        );

        // Command eligibility matrix checks.
        assert!(!is_command_notifier_eligible(&ParsedCommand::Version));
        assert!(!is_command_notifier_eligible(&ParsedCommand::Mcp(
            McpArgs {
                cwd: None,
                rig: None,
                no_daemon: false,
                read_only: false,
            }
        )));
        assert!(!is_command_notifier_eligible(&ParsedCommand::Update(
            UpdateArgs {
                check: false,
                version: None,
                force: false,
                json: false,
                refresh_cache: false,
            }
        )));
        assert!(!is_command_notifier_eligible(&ParsedCommand::Doctor(
            DoctorArgs {
                rig: None,
                all: false,
                offline: true,
                json: false,
            }
        )));
        assert!(is_command_notifier_eligible(&ParsedCommand::Doctor(
            DoctorArgs {
                rig: None,
                all: false,
                offline: false,
                json: false,
            }
        )));
        assert!(!is_command_notifier_eligible(&ParsedCommand::Shim(
            ShimCommand::Env { shell: None }
        )));
        assert!(!is_command_notifier_eligible(&ParsedCommand::Run {
            args: RunArgs {
                rig: None,
                env: vec![],
                secret: vec![],
                port: vec![],
                reverse_port: vec![],
                no_ports: false,
                json: Some(JsonMode::Summary),
                report_file: None,
                tty: false,
                no_tty: false,
                isolated: false,
                recreate: false,
                ro: false,
                pull: vec![],
                conflict: None,
                no_daemon: false,
            },
            cmd: vec!["true".to_string()],
        }));
        // `--report-file` without `--json` remains eligible.
        assert!(is_command_notifier_eligible(&ParsedCommand::Run {
            args: RunArgs {
                rig: None,
                env: vec![],
                secret: vec![],
                port: vec![],
                reverse_port: vec![],
                no_ports: false,
                json: None,
                report_file: Some(PathBuf::from("/tmp/report.json")),
                tty: false,
                no_tty: false,
                isolated: false,
                recreate: false,
                ro: false,
                pull: vec![],
                conflict: None,
                no_daemon: false,
            },
            cmd: vec!["true".to_string()],
        }));
    }

    #[tokio::test]
    async fn refresh_cache_honors_ttl_failure_backoff_and_future_skew() {
        let tmp = TempDir::new("refresh");
        let cache = tmp.0.join("cache");
        let limits = UpdateLimits::default();
        let now = 1_750_000_000i64;

        // 1. Success populates cache.
        let ok_src = StubSource {
            result: Ok("v0.6.0".to_string()),
        };
        run_refresh_cache_with_source(&ok_src, &limits, false, now, |k| match k {
            "OFFRIG_CACHE_DIR" => Some(cache.display().to_string()),
            _ => None,
        })
        .await;
        let saved = read_cache_file(&cache.join(UPDATE_CHECK_CACHE_FILENAME)).unwrap();
        assert_eq!(saved.latest_version.as_deref(), Some("0.6.0"));
        assert_eq!(saved.checked_at_unix, Some(now));
        assert!(!cache_needs_refresh(
            Some(&saved),
            &limits.base_url,
            limits.check_interval_secs,
            now + 100
        ));

        // 2. Failure after TTL expiry preserves prior `latest_version` and activates 1h backoff.
        let fail_src = StubSource {
            result: Err("offline".to_string()),
        };
        let later = now + 90_000;
        run_refresh_cache_with_source(&fail_src, &limits, false, later, |k| match k {
            "OFFRIG_CACHE_DIR" => Some(cache.display().to_string()),
            _ => None,
        })
        .await;
        let after_fail = read_cache_file(&cache.join(UPDATE_CHECK_CACHE_FILENAME)).unwrap();
        assert_eq!(after_fail.latest_version.as_deref(), Some("0.6.0"));
        assert_eq!(after_fail.checked_at_unix, Some(now));
        assert_eq!(after_fail.last_attempt_at_unix, later);
        // Within 1h backoff -> do not refresh again.
        assert!(!cache_needs_refresh(
            Some(&after_fail),
            &limits.base_url,
            limits.check_interval_secs,
            later + 1800
        ));
        // After 1h backoff -> refresh again.
        assert!(cache_needs_refresh(
            Some(&after_fail),
            &limits.base_url,
            limits.check_interval_secs,
            later + 3600
        ));

        // 3. Future-skewed timestamp (> now + 300s) treated as stale.
        let skewed = UpdateCheckCache {
            schema_version: 1,
            base_url: limits.base_url.clone(),
            latest_version: Some("0.6.0".to_string()),
            checked_at_unix: Some(now + 600),
            last_attempt_at_unix: now + 600,
        };
        assert!(cache_needs_refresh(
            Some(&skewed),
            &limits.base_url,
            limits.check_interval_secs,
            now
        ));
    }
}
