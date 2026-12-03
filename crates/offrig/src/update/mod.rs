//! Native `offrig update` self-updater and zero-latency passive TTY update notifier (`ADR-0022`).
//!
//! Deep module layout:
//! - [`origin`]: install-origin classification & prefix ownership/writability guardrails
//! - [`source`]: `ReleaseSource` seam (`HttpReleaseSource` + limits + redirect/tag validation)
//! - [`install`]: verified extraction, `flock`, sidecar-first atomic swap, rollback, daemon & skill hooks
//! - [`notify`]: `<cache_root>/update-check.json`, suppression matrix, detached `--refresh-cache`

pub mod install;
pub mod notify;
pub mod origin;
pub mod source;

use std::path::{Path, PathBuf};

use semver::Version;
use serde::Serialize;

use crate::cli::UpdateArgs;
use crate::daemon::client::{DaemonUpdateAction, DaemonUpdateOutcome};
use crate::error::OffrigError;
use crate::telemetry::{ReportError, TELEMETRY_SCHEMA_VERSION};
use crate::update::install::{
    PrivateTempDir, UpdateLockGuard, check_outdated_skills, extract_and_verify_release,
    notify_local_daemon_after_update, stage_and_swap_release, verify_archive_sha256,
};
use crate::update::notify::{best_effort_record_explicit_latest, run_refresh_cache_from_env};
use crate::update::origin::{
    DetectedInstall, InstallOrigin, detect_install_origin_with_env, precheck_standalone_prefix,
};
use crate::update::source::{
    HttpReleaseSource, ReleaseSource, UpdateLimits, current_target_triple, normalize_release_tag,
    release_archive_name,
};

/// Rendered CLI output and exit status for `offrig update`.
#[derive(Debug, Clone)]
pub struct UpdateOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: u8,
}

/// Machine-readable status values for [`UpdateEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable,
    AheadOfLatest,
    Updated,
    Reinstalled,
    RefusedManagedInstall,
}

/// Structured `schema_version: 1` JSON envelope emitted by `offrig update --json`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateEnvelope {
    pub schema_version: u32,
    pub status: UpdateStatus,
    pub current_version: String,
    pub target_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub install_origin: InstallOrigin,
    pub executable_path: String,
    pub target_triple: Option<String>,
    pub prefix: Option<String>,
    pub daemon_action: Option<DaemonUpdateAction>,
    pub outdated_skills: Vec<String>,
    pub remediation_command: Option<String>,
    pub warnings: Vec<String>,
    pub error: Option<ReportError>,
}

/// Runtime inputs for [`run_update_with_env`] (allowing deterministic tests with fake sources,
/// custom executables, and isolated env vars).
pub struct UpdateRuntime<'a> {
    pub current_version: &'a str,
    pub raw_exe: &'a Path,
    pub target_triple: Result<&'static str, OffrigError>,
    pub euid_is_root: bool,
    pub limits: UpdateLimits,
    pub source: &'a dyn ReleaseSource,
}

/// Top-level `offrig update` CLI entrypoint.
pub async fn run_update(args: &UpdateArgs) -> Result<UpdateOutcome, OffrigError> {
    if args.refresh_cache {
        run_refresh_cache_from_env().await;
        return Ok(UpdateOutcome {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        });
    }

    let limits = UpdateLimits::from_env()?;
    let source = HttpReleaseSource::new(limits.clone())?;
    let exe = std::env::current_exe().map_err(|err| {
        OffrigError::Cli(format!("failed determining current executable path: {err}"))
    })?;
    let runtime = UpdateRuntime {
        current_version: env!("CARGO_PKG_VERSION"),
        raw_exe: &exe,
        target_triple: current_target_triple(),
        euid_is_root: rustix::process::geteuid().is_root(),
        limits,
        source: &source,
    };

    run_update_with_env(args, &runtime, |k| std::env::var(k).ok()).await
}

/// Fully injectable `offrig update` orchestration entrypoint for unit and loopback E2E tests.
pub async fn run_update_with_env<F>(
    args: &UpdateArgs,
    runtime: &UpdateRuntime<'_>,
    mut env_lookup: F,
) -> Result<UpdateOutcome, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let current_ver = Version::parse(runtime.current_version).map_err(|err| {
        OffrigError::Cli(format!(
            "invalid current binary version `{}`: {err}",
            runtime.current_version
        ))
    })?;
    let detected: DetectedInstall =
        detect_install_origin_with_env(runtime.raw_exe, &mut env_lookup);
    let exe_str = detected.canonical_exe.display().to_string();
    let base_envelope = |status: UpdateStatus| UpdateEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        status,
        current_version: current_ver.to_string(),
        target_version: None,
        latest_version: None,
        update_available: false,
        install_origin: detected.origin,
        executable_path: exe_str.clone(),
        target_triple: runtime
            .target_triple
            .as_ref()
            .ok()
            .map(|s| (*s).to_string()),
        prefix: detected.prefix.as_ref().map(|p| p.display().to_string()),
        daemon_action: None,
        outdated_skills: Vec::new(),
        remediation_command: detected.origin.remediation_command().map(str::to_string),
        warnings: Vec::new(),
        error: None,
    };

    // Validate explicit `--version` early before any refusal or network call.
    let explicit_target = match args.version.as_deref() {
        Some(raw) => Some(normalize_release_tag(raw)?),
        None => None,
    };

    // Apply mode (non-`--check`): refuse non-standalone installs offline before touching network.
    if !args.check && !detected.origin.is_standalone() {
        let guidance = detected.origin.update_instruction();
        let message = format!(
            "cannot run in-place `offrig update` for `{}` installation at `{}` ({guidance})",
            detected.origin.as_str(),
            exe_str
        );
        let mut env = base_envelope(UpdateStatus::RefusedManagedInstall);
        env.target_version = explicit_target.as_ref().map(|(_, v)| v.to_string());
        env.error = Some(ReportError {
            code: "managed_installation".to_string(),
            message: message.clone(),
        });
        return render_outcome(args.json, env, 125, "", &format!("offrig: {message}\n"));
    }

    // Resolve target tag/version (explicit `--version` vs `/releases/latest`).
    let (target_tag, target_ver, latest_ver) = if let Some((tag, ver)) = explicit_target {
        (tag, ver, None)
    } else {
        let raw_latest = runtime.source.resolve_latest_tag().await?;
        let (tag, ver) = normalize_release_tag(&raw_latest)?;
        // Best-effort cache refresh when `/releases/latest` was queried (never for pinned `--version`).
        // `--check` passes `create_dir = false` so it never creates cache directories.
        best_effort_record_explicit_latest(
            &runtime.limits.base_url,
            &ver.to_string(),
            runtime.euid_is_root,
            !args.check,
            &mut env_lookup,
        );
        (tag, ver.clone(), Some(ver))
    };

    let target_ver_str = target_ver.to_string();
    let latest_ver_str = latest_ver.as_ref().map(ToString::to_string);
    let is_explicit = args.version.is_some();

    // SemVer precedence evaluation.
    if !is_explicit && current_ver > target_ver {
        // Bare `offrig update` / `--check` refuses implicit downgrade even with `--force`.
        let hint = format!(
            "installed offrig {current_ver} is ahead of latest stable {target_ver_str}; \
             refusing implicit downgrade (pass `offrig update --version v{target_ver_str}` to downgrade explicitly)"
        );
        let mut env = base_envelope(UpdateStatus::AheadOfLatest);
        env.target_version = Some(target_ver_str);
        env.latest_version = latest_ver_str;
        env.warnings = vec![hint.clone()];
        return render_outcome(args.json, env, 0, &format!("{hint}\n"), "");
    }

    let update_available = if is_explicit {
        target_ver != current_ver
    } else {
        target_ver > current_ver
    };

    // `--check` is strictly read-only and lock-free, exiting 0 on all origins.
    if args.check {
        let status = if update_available {
            UpdateStatus::UpdateAvailable
        } else {
            UpdateStatus::UpToDate
        };
        let human = if update_available {
            format!(
                "Update available: offrig {current_ver} -> {target_ver_str} ({})\n",
                detected.origin.update_instruction()
            )
        } else {
            format!("offrig {current_ver} is already up to date.\n")
        };
        let mut env = base_envelope(status);
        env.target_version = Some(target_ver_str);
        env.latest_version = latest_ver_str;
        env.update_available = update_available;
        return render_outcome(args.json, env, 0, &human, "");
    }

    // Apply mode: same version without `--force` is a clean no-op.
    let reinstalling_same = target_ver == current_ver;
    if reinstalling_same && !args.force {
        let mut env = base_envelope(UpdateStatus::UpToDate);
        env.target_version = Some(target_ver_str);
        env.latest_version = latest_ver_str;
        return render_outcome(
            args.json,
            env,
            0,
            &format!("offrig {current_ver} is already up to date.\n"),
            "",
        );
    }

    // Check target platform support before locking or downloading.
    let target_triple = match &runtime.target_triple {
        Ok(t) => *t,
        Err(err) => return Err(OffrigError::Cli(err.to_string())),
    };
    let prefix = detected.prefix.as_deref().ok_or_else(|| {
        OffrigError::Cli(format!("cannot determine install prefix for `{exe_str}`"))
    })?;

    // Ownership & writability pre-check before taking locks or downloading.
    precheck_standalone_prefix(prefix, &detected.canonical_exe, runtime.euid_is_root)?;

    // Acquire non-blocking per-prefix update lock (`<lock_dir>/update-<hash16>.lock`).
    let _lock = UpdateLockGuard::try_acquire(prefix, runtime.euid_is_root, &mut env_lookup)?;

    let archive_name = release_archive_name(&target_tag, target_triple);
    let expected_root_dir = format!("offrig-{target_tag}-{target_triple}");

    // Download checksum manifest + archive into an atomically created private `0o700` dir.
    let (manifest_name, manifest_content) = runtime
        .source
        .fetch_checksum_manifest(&target_tag, &archive_name)
        .await?;

    let tmp_archive = TempDownloadFile::new(&archive_name)?;
    runtime
        .source
        .download_archive_to(&target_tag, &archive_name, &tmp_archive.path)
        .await?;

    // Verify archive SHA-256 BEFORE decompressing.
    verify_archive_sha256(
        &tmp_archive.path,
        &archive_name,
        &manifest_name,
        &manifest_content,
    )?;

    // Bounded extraction + sidecar SHA-256 + Linux ELF validation.
    let extracted = extract_and_verify_release(
        &tmp_archive.path,
        &expected_root_dir,
        runtime.limits.max_extracted_bytes,
    )?;

    // Sidecar-first atomic swap with pre/post `--version` smoke test and reverse-order rollback.
    stage_and_swap_release(prefix, &extracted, &target_ver_str).await?;

    let final_bin = prefix.join("bin").join("offrig");

    // Post-swap idle-only Local daemon handshake (never fails a completed update).
    let daemon_outcome =
        notify_local_daemon_after_update(&final_bin, runtime.euid_is_root, &mut env_lookup).await;
    let mut warnings = Vec::new();
    match &daemon_outcome {
        DaemonUpdateOutcome::BusyDeferred { active_runs } => {
            warnings.push(format!(
                "Local daemon is currently serving {active_runs} active Run(s)/tunnel(s) and was left running; \
                 run `offrig daemon stop` once finished to pick up offrig {target_ver_str}"
            ));
        }
        DaemonUpdateOutcome::RestartRequired { detail } => {
            warnings.push(format!(
                "Local daemon restart required ({detail}); run `offrig daemon stop` to restart with offrig {target_ver_str}"
            ));
        }
        DaemonUpdateOutcome::NotRunning
        | DaemonUpdateOutcome::Stopped
        | DaemonUpdateOutcome::AlreadyCurrent => {}
    }

    // Best-effort bundled skill drift check using the newly installed binary.
    let home_override = env_lookup("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let outdated_skills = check_outdated_skills(&final_bin, home_override.as_deref()).await;
    if !outdated_skills.is_empty() {
        warnings.push(format!(
            "installed offrig coding-agent skill(s) are outdated ({}); run `offrig skill install --force` to refresh",
            outdated_skills.join(", ")
        ));
    }

    let status = if reinstalling_same {
        UpdateStatus::Reinstalled
    } else {
        UpdateStatus::Updated
    };

    let mut human = if reinstalling_same {
        format!(
            "Reinstalled offrig {target_ver_str} (with Linux offrigd sidecars) at `{}`.\n",
            prefix.display()
        )
    } else {
        format!(
            "Updated offrig {current_ver} -> {target_ver_str} (with Linux offrigd sidecars) at `{}`.\n",
            prefix.display()
        )
    };
    if daemon_outcome == DaemonUpdateOutcome::Stopped {
        human.push_str("Stopped idle Local daemon (it will auto-start on the next Run).\n");
    }
    for w in &warnings {
        human.push_str(&format!("Note: {w}\n"));
    }

    let mut env = base_envelope(status);
    env.target_version = Some(target_ver_str);
    env.latest_version = latest_ver_str;
    env.target_triple = Some(target_triple.to_string());
    env.daemon_action = Some(daemon_outcome.action());
    env.outdated_skills = outdated_skills;
    env.warnings = warnings;

    render_outcome(args.json, env, 0, &human, "")
}

fn render_outcome(
    json: bool,
    envelope: UpdateEnvelope,
    exit_code: u8,
    human_stdout: &str,
    human_stderr: &str,
) -> Result<UpdateOutcome, OffrigError> {
    if json {
        let text = serde_json::to_string_pretty(&envelope)
            .map_err(|err| OffrigError::ReportFile(err.to_string()))?;
        return Ok(UpdateOutcome {
            stdout: format!("{text}\n"),
            stderr: String::new(),
            exit_code,
        });
    }
    Ok(UpdateOutcome {
        stdout: human_stdout.to_string(),
        stderr: human_stderr.to_string(),
        exit_code,
    })
}

struct TempDownloadFile {
    _dir: PrivateTempDir,
    path: PathBuf,
}

impl TempDownloadFile {
    fn new(archive_name: &str) -> Result<Self, OffrigError> {
        let dir = PrivateTempDir::new("update-dl")?;
        let safe_name: String = archive_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = dir.0.join(safe_name);
        Ok(Self { _dir: dir, path })
    }
}
