//! Top-level read-only `offrig doctor [--rig <NAME> | --all] [--offline] [--json]`
//! diagnostics combining 7 workstation checks with reused per-**Rig** diagnostics (`ADR-0015`, `ADR-0023`).

use std::env;
use std::path::{Path, PathBuf};

use offrig_protocol::PROTOCOL_VERSION;
use serde::Serialize;

use crate::cli::DoctorArgs;
use crate::commands::rig::{
    DoctorCheck, DoctorCheckStatus, RigDoctorReport, collect_all_rigs,
    diagnose_dangling_default_rig, diagnose_rig_with_state_dir,
    diagnose_unconfigured_managed_gateway_rig, format_rig_doctor_section,
};
use crate::config::{ResolvedConfig, RigConfig};
use crate::daemon::client::query_daemon_status;
use crate::daemon::{DaemonConfig, is_pid_lock_held};
use crate::deploy::{
    diagnose_unconfigured_managed_gateway, discover_managed_gateway_rigs,
    resolve_state_dir_with_env,
};
use crate::error::OffrigError;
use crate::provider::sidecar::{
    ENV_CACHE_DIR, ENV_WORKER_BIN, SidecarChecksumStatus, SidecarLocateError, SidecarOrigin,
    SidecarSearchEnv, WorkerSidecarLocator,
};
use crate::provider::{ProviderRuntimeEnv, TargetArch, check_ssh_binary, resolve_ssh_bin};
use crate::shim::{
    ENV_OFFRIG_SHIM, ENV_OFFRIG_SHIM_QUIET, discover_shim_worktree_root, inspect_shims_dir,
    is_shim_dir_on_path, parse_shim_mode_env, parse_shim_quiet_env, resolve_shim_dir_with_env,
};
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

/// `schema_version: 1` JSON envelope emitted by `offrig doctor --json`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorEnvelope {
    pub schema_version: u32,
    pub ok: bool,
    pub offline: bool,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub workstation: Vec<DoctorCheck>,
    pub rigs: Vec<RigDoctorReport>,
}

/// Output and exit code (`0` or `125`) from `offrig doctor`.
#[derive(Debug, Clone)]
pub struct DoctorOutcome {
    pub output: String,
    pub exit_code: u8,
}

/// Top-level `offrig doctor` entrypoint using process environment.
pub async fn run_doctor(args: &DoctorArgs) -> Result<DoctorOutcome, OffrigError> {
    let cwd = env::current_dir()?;
    let current_exe = env::current_exe().ok();
    let runtime_env = ProviderRuntimeEnv::from_process_env();
    let ssh_bin = resolve_ssh_bin();
    run_doctor_with_env(
        args,
        &cwd,
        current_exe.as_deref(),
        &runtime_env,
        &ssh_bin,
        |k| env::var(k).ok(),
    )
    .await
}

/// Fully injectable, strictly read-only `offrig doctor` entrypoint returning the structured
/// [`DoctorEnvelope`] directly (shared between CLI formatting and `offrig mcp`).
pub async fn run_doctor_envelope_with_env<F>(
    args: &DoctorArgs,
    cwd: &Path,
    current_exe: Option<&Path>,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    mut env_lookup: F,
) -> Result<(DoctorEnvelope, u8), OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    // Load config first (without aborting on syntax/ADR-0005 errors so the report still renders),
    // EXCEPT `--rig <NAME>` must fail fast on unknown Rig even under `--offline`.
    let (config_result, config_check) = check_user_config(cwd, &mut env_lookup);

    let state_dir = resolve_state_dir_with_env(|k| env_lookup(k)).ok();

    if let Some(ref target_rig) = args.rig
        && let Ok(ref cfg) = config_result
        && let Err(err) = cfg.resolve_rig(target_rig)
    {
        let has_managed_wal = state_dir
            .as_deref()
            .and_then(|dir| diagnose_unconfigured_managed_gateway(dir, target_rig))
            .is_some();
        if !has_managed_wal {
            return Err(err);
        }
    }

    let mut workstation: Vec<DoctorCheck> = Vec::with_capacity(7);

    // 1. cli_version
    workstation.push(DoctorCheck {
        id: "cli_version".to_string(),
        status: DoctorCheckStatus::Pass,
        detail: format!(
            "offrig {} (protocol v{}, {}/{})",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION,
            env::consts::OS,
            env::consts::ARCH
        ),
        hint: None,
    });

    // 2. user_config
    workstation.push(config_check);

    // 3. local_daemon (strictly read-only; never auto-starts or mutates sockets)
    workstation.push(check_local_daemon(&mut env_lookup).await);

    // 4. worker_sidecars (both x86_64 and aarch64)
    workstation.push(check_worker_sidecars(cwd, current_exe, &mut env_lookup));

    // 5. ssh_client
    let has_remote_rig = config_result
        .as_ref()
        .is_ok_and(|cfg| cfg.rigs.values().any(RigConfig::requires_ssh_client));
    workstation.push(check_ssh_client(ssh_bin, has_remote_rig).await);

    // 6. shims
    workstation.push(check_shims(&mut env_lookup));

    // 7. telemetry (strictly read-only; never fails)
    workstation.push(crate::product_telemetry::build_doctor_telemetry_check(
        current_exe,
        rustix::process::geteuid().is_root(),
        &mut env_lookup,
    ));

    // Live Rig diagnostics (skipped entirely under `--offline` or when config failed to load).
    let mut rigs: Vec<RigDoctorReport> = Vec::new();
    if !args.offline
        && let Ok(ref cfg) = config_result
    {
        if let Some(ref target_rig) = args.rig
            && cfg.resolve_rig(target_rig).is_err()
        {
            if let Some(dir) = state_dir.as_deref()
                && let Some(check) = diagnose_unconfigured_managed_gateway(dir, target_rig)
            {
                rigs.push(diagnose_unconfigured_managed_gateway_rig(
                    target_rig, dir, check,
                ));
            }
        } else {
            let (selected, dangling_default) = select_rigs_for_doctor(cfg, args)?;
            let configured_names: std::collections::HashSet<String> =
                selected.iter().map(|r| r.name.clone()).collect();
            if let Some(dangling) = dangling_default {
                if let Some(dir) = state_dir.as_deref()
                    && let Some(check) = diagnose_unconfigured_managed_gateway(dir, &dangling)
                {
                    rigs.push(diagnose_unconfigured_managed_gateway_rig(
                        &dangling, dir, check,
                    ));
                } else {
                    rigs.push(diagnose_dangling_default_rig(&dangling));
                }
            }
            for rig in selected {
                rigs.push(
                    diagnose_rig_with_state_dir(
                        cfg,
                        &rig,
                        runtime_env,
                        ssh_bin,
                        state_dir.as_deref(),
                    )
                    .await?,
                );
            }
            if args.rig.is_none()
                && let Some(dir) = state_dir.as_deref()
            {
                for rig_name in discover_managed_gateway_rigs(dir) {
                    if !configured_names.contains(&rig_name)
                        && let Some(check) = diagnose_unconfigured_managed_gateway(dir, &rig_name)
                    {
                        rigs.push(diagnose_unconfigured_managed_gateway_rig(
                            &rig_name, dir, check,
                        ));
                    }
                }
            }
        }
    }

    let ws_pass = count_status(&workstation, DoctorCheckStatus::Pass);
    let ws_warn = count_status(&workstation, DoctorCheckStatus::Warn);
    let ws_fail = count_status(&workstation, DoctorCheckStatus::Fail);

    let pass = ws_pass + rigs.iter().map(|r| r.pass).sum::<usize>();
    let warn = ws_warn + rigs.iter().map(|r| r.warn).sum::<usize>();
    let fail = ws_fail + rigs.iter().map(|r| r.fail).sum::<usize>();
    let ok = fail == 0;
    let exit_code = if ok { 0 } else { 125 };

    let envelope = DoctorEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        ok,
        offline: args.offline,
        pass,
        warn,
        fail,
        workstation,
        rigs,
    };

    Ok((envelope, exit_code))
}

/// Fully injectable, strictly read-only `offrig doctor` entrypoint for deterministic tests.
pub async fn run_doctor_with_env<F>(
    args: &DoctorArgs,
    cwd: &Path,
    current_exe: Option<&Path>,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    env_lookup: F,
) -> Result<DoctorOutcome, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let (envelope, exit_code) =
        run_doctor_envelope_with_env(args, cwd, current_exe, runtime_env, ssh_bin, env_lookup)
            .await?;

    if args.json {
        let text = serde_json::to_string_pretty(&envelope)
            .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
        return Ok(DoctorOutcome {
            output: format!("{text}\n"),
            exit_code,
        });
    }

    Ok(DoctorOutcome {
        output: format_doctor_human(&envelope),
        exit_code,
    })
}

fn count_status(checks: &[DoctorCheck], status: DoctorCheckStatus) -> usize {
    checks.iter().filter(|c| c.status == status).count()
}

fn check_user_config<F>(
    cwd: &Path,
    env_lookup: &mut F,
) -> (Result<ResolvedConfig, OffrigError>, DoctorCheck)
where
    F: FnMut(&str) -> Option<String>,
{
    let loaded = if let Some(worktree_root) = discover_shim_worktree_root(cwd) {
        ResolvedConfig::load_with_env(&worktree_root, |k| env_lookup(k))
    } else {
        ResolvedConfig::load_user_only_with_env(|k| env_lookup(k))
    };

    match loaded {
        Ok(cfg) => {
            if let Some(ref def) = cfg.default_rig
                && def != "local"
                && !cfg.rigs.contains_key(def)
            {
                let check = DoctorCheck {
                    id: "user_config".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!("`default_rig = \"{def}\"` points to an unconfigured Rig"),
                    hint: Some(format!(
                        "Run `offrig rig default local` or `offrig rig add {def} ...`."
                    )),
                };
                return (Ok(cfg), check);
            }

            let mut layers = Vec::new();
            if let Some(ref p) = cfg.layers.user_global {
                layers.push(p.display().to_string());
            }
            if let Some(ref p) = cfg.layers.repo {
                layers.push(p.display().to_string());
            }
            if let Some(ref p) = cfg.layers.local_override {
                layers.push(p.display().to_string());
            }
            let detail = if layers.is_empty() {
                "valid (using built-in defaults; no config file found)".to_string()
            } else {
                format!("valid ({})", layers.join(", "))
            };
            (
                Ok(cfg),
                DoctorCheck {
                    id: "user_config".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail,
                    hint: None,
                },
            )
        }
        Err(err) => {
            let check = DoctorCheck {
                id: "user_config".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: Some(
                    "Fix the configuration file syntax/schema error and re-run `offrig doctor`."
                        .to_string(),
                ),
            };
            (Err(err), check)
        }
    }
}

async fn check_local_daemon<F>(env_lookup: &mut F) -> DoctorCheck
where
    F: FnMut(&str) -> Option<String>,
{
    let daemon_cfg = match DaemonConfig::from_lookup(|k| env_lookup(k)) {
        Ok(c) => c,
        Err(err) => {
            return DoctorCheck {
                id: "local_daemon".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: Some(
                    "Check `OFFRIG_DAEMON_*` environment variables and re-run `offrig doctor`."
                        .to_string(),
                ),
            };
        }
    };

    match query_daemon_status(&daemon_cfg).await {
        Ok(report) if report.running => {
            let pid = report.pid.unwrap_or(0);
            let digest_matches =
                report.build_digest.as_deref() == Some(daemon_cfg.build_digest.as_str());
            if digest_matches {
                DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: format!(
                        "running (pid {pid}, {} active Run(s), {} pooled session(s), {} watched Worktree(s))",
                        report.active_runs,
                        report.pooled_sessions.len(),
                        report.watched_worktrees.len()
                    ),
                    hint: None,
                }
            } else {
                DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: format!(
                        "running (pid {pid}) with different binary build digest (stale daemon)"
                    ),
                    hint: Some(
                        "Run `offrig daemon stop` (or let the next Run self-heal when idle)."
                            .to_string(),
                    ),
                }
            }
        }
        Ok(_) => {
            let pid_held = is_pid_lock_held(&daemon_cfg.paths);
            let sock_exists = daemon_cfg.paths.socket_path.exists();
            match pid_held {
                Ok(true) => DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: format!(
                        "pid lock `{}` is held but socket `{}` did not respond",
                        daemon_cfg.paths.pid_path.display(),
                        daemon_cfg.paths.socket_path.display()
                    ),
                    hint: Some("Run `offrig daemon stop` to restart the Local daemon.".to_string()),
                },
                Ok(false) if sock_exists => DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: format!(
                        "stale socket `{}` exists with no live daemon process",
                        daemon_cfg.paths.socket_path.display()
                    ),
                    hint: Some(
                        "Run `offrig daemon start` (or the next Run will clean up the stale socket automatically)."
                            .to_string(),
                    ),
                },
                Ok(false) => DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: format!(
                        "stopped cleanly (socket `{}`; auto-starts on first Run)",
                        daemon_cfg.paths.socket_path.display()
                    ),
                    hint: None,
                },
                Err(err) => DoctorCheck {
                    id: "local_daemon".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: format!("could not inspect daemon pid lock: {err}"),
                    hint: None,
                },
            }
        }
        Err(err) => DoctorCheck {
            id: "local_daemon".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!("Local daemon query returned an error: {err}"),
            hint: Some("Run `offrig daemon stop` to reset the Local daemon.".to_string()),
        },
    }
}

fn check_worker_sidecars<F>(
    cwd: &Path,
    current_exe: Option<&Path>,
    env_lookup: &mut F,
) -> DoctorCheck
where
    F: FnMut(&str) -> Option<String>,
{
    let env_override = env_lookup(ENV_WORKER_BIN).map(PathBuf::from);
    let cache_dir = env_lookup(ENV_CACHE_DIR).map(PathBuf::from);
    let xdg_cache = env_lookup("XDG_CACHE_HOME").map(PathBuf::from);
    let home = env_lookup("HOME").map(PathBuf::from);
    let search_env = SidecarSearchEnv {
        env_override: env_override.clone(),
        current_exe,
        current_dir: Some(cwd),
        cache_dir_override: cache_dir.as_deref(),
        xdg_cache_home: xdg_cache.as_deref(),
        home_dir: home.as_deref(),
    };
    let locator = WorkerSidecarLocator;

    if let Some(ref explicit) = env_override {
        let r_x86 = locator.locate_detailed_in(TargetArch::X86_64, &search_env);
        let r_arm = locator.locate_detailed_in(TargetArch::Aarch64, &search_env);
        for res in [&r_x86, &r_arm] {
            if let Err(SidecarLocateError::ChecksumFailure(msg)) = res {
                return DoctorCheck {
                    id: "worker_sidecars".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: msg.clone(),
                    hint: Some(
                        "Verify `OFFRIG_WORKER_BIN` and any sibling `offrigd.sha256` manifest."
                            .to_string(),
                    ),
                };
            }
        }
        let matched = r_x86.ok().or_else(|| r_arm.ok());
        return match matched {
            Some(sc) => {
                let status_str = match sc.checksum_status {
                    SidecarChecksumStatus::Verified => "sha256 verified",
                    SidecarChecksumStatus::Unverified => "unverified",
                };
                DoctorCheck {
                    id: "worker_sidecars".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: format!(
                        "{ENV_WORKER_BIN} pins single-arch {} ({}, {status_str}); other arch not checked",
                        sc.arch.as_str(),
                        sc.path.display()
                    ),
                    hint: Some(format!(
                        "Unset `{ENV_WORKER_BIN}` to use bundled dual-arch `libexec/` sidecars."
                    )),
                }
            }
            None => DoctorCheck {
                id: "worker_sidecars".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "{ENV_WORKER_BIN}={} is not a valid Linux x86_64 or aarch64 ELF binary",
                    explicit.display()
                ),
                hint: Some(format!(
                    "Point `{ENV_WORKER_BIN}` to a static Linux `offrigd` ELF binary or unset it."
                )),
            },
        };
    }

    let arches = [TargetArch::X86_64, TargetArch::Aarch64];
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut unverified_libexec = Vec::new();

    for arch in arches {
        match locator.locate_detailed_in(arch, &search_env) {
            Ok(sc) => {
                let cs = match sc.checksum_status {
                    SidecarChecksumStatus::Verified => "verified",
                    SidecarChecksumStatus::Unverified => "unverified",
                };
                if sc.origin == SidecarOrigin::Libexec
                    && sc.checksum_status == SidecarChecksumStatus::Unverified
                {
                    unverified_libexec.push(arch.as_str());
                }
                found.push(format!("{} ({}, {cs})", arch.as_str(), sc.origin.as_str()));
            }
            Err(SidecarLocateError::ChecksumFailure(msg)) => {
                return DoctorCheck {
                    id: "worker_sidecars".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: msg,
                    hint: Some(
                        "Reinstall `offrig` or regenerate `libexec/offrigd.sha256`.".to_string(),
                    ),
                };
            }
            Err(SidecarLocateError::InvalidBinary(msg)) => {
                return DoctorCheck {
                    id: "worker_sidecars".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: msg,
                    hint: Some(
                        "Replace the invalid `offrigd` sidecar with a static Linux ELF build."
                            .to_string(),
                    ),
                };
            }
            Err(SidecarLocateError::Missing(_)) => {
                missing.push(arch);
            }
        }
    }

    if !missing.is_empty() {
        let missing_names: Vec<&str> = missing.iter().map(|a| a.as_str()).collect();
        let build_cmds: Vec<String> = missing
            .iter()
            .map(|a| {
                format!(
                    "cargo zigbuild --release -p offrigd --target {}",
                    a.musl_triple()
                )
            })
            .collect();
        let detail = if found.is_empty() {
            format!(
                "no Linux `offrigd` sidecars found (missing: {})",
                missing_names.join(", ")
            )
        } else {
            format!(
                "found {}; missing: {}",
                found.join(", "),
                missing_names.join(", ")
            )
        };
        return DoctorCheck {
            id: "worker_sidecars".to_string(),
            status: DoctorCheckStatus::Warn,
            detail,
            hint: Some(format!(
                "Build with `{}` or install a packaged release.",
                build_cmds.join(" && ")
            )),
        };
    }

    if !unverified_libexec.is_empty() {
        return DoctorCheck {
            id: "worker_sidecars".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "found {} (missing `offrigd.sha256` manifest in `libexec/` for {})",
                found.join(", "),
                unverified_libexec.join(", ")
            ),
            hint: Some(
                "Reinstall `offrig` from an official release archive with `libexec/offrigd.sha256`."
                    .to_string(),
            ),
        };
    }

    DoctorCheck {
        id: "worker_sidecars".to_string(),
        status: DoctorCheckStatus::Pass,
        detail: format!("found {}", found.join(", ")),
        hint: None,
    }
}

async fn check_ssh_client(ssh_bin: &str, has_remote_rig: bool) -> DoctorCheck {
    match check_ssh_binary(ssh_bin).await {
        Ok(ver) => DoctorCheck {
            id: "ssh_client".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: ver,
            hint: None,
        },
        Err(err) => {
            let status = if has_remote_rig {
                DoctorCheckStatus::Fail
            } else {
                DoctorCheckStatus::Warn
            };
            DoctorCheck {
                id: "ssh_client".to_string(),
                status,
                detail: err,
                hint: Some("Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN`.".to_string()),
            }
        }
    }
}

fn check_shims<F>(env_lookup: &mut F) -> DoctorCheck
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup(ENV_OFFRIG_SHIM)
        && !raw.trim().is_empty()
        && let Err(err) = parse_shim_mode_env(&raw)
    {
        return DoctorCheck {
            id: "shims".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: err.to_string(),
            hint: Some(format!(
                "Set `{ENV_OFFRIG_SHIM}` to `auto`, `always`, `1`, `off`, or `0` (or unset it)."
            )),
        };
    }
    if let Some(raw) = env_lookup(ENV_OFFRIG_SHIM_QUIET)
        && !raw.trim().is_empty()
        && let Err(err) = parse_shim_quiet_env(&raw)
    {
        return DoctorCheck {
            id: "shims".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: err.to_string(),
            hint: Some(format!(
                "Set `{ENV_OFFRIG_SHIM_QUIET}` to `1`, `true`, `0`, or `false` (or unset it)."
            )),
        };
    }

    let shim_dir = match resolve_shim_dir_with_env(|k| env_lookup(k)) {
        Ok(d) => d,
        Err(err) => {
            return DoctorCheck {
                id: "shims".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: None,
            };
        }
    };

    let inspection = match inspect_shims_dir(&shim_dir) {
        Ok(i) => i,
        Err(err) => {
            return DoctorCheck {
                id: "shims".to_string(),
                status: DoctorCheckStatus::Warn,
                detail: format!("could not inspect `{}`: {err}", shim_dir.display()),
                hint: None,
            };
        }
    };

    let path_env = env_lookup("PATH");
    let on_path = is_shim_dir_on_path(&shim_dir, path_env.as_deref());

    if inspection.managed.is_empty() && inspection.foreign.is_empty() {
        return DoctorCheck {
            id: "shims".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!("0 shims installed (`{}`)", shim_dir.display()),
            hint: None,
        };
    }

    let non_exec: Vec<&str> = inspection
        .managed
        .iter()
        .filter(|e| !e.executable)
        .map(|e| e.command.as_str())
        .collect();

    let mut issues = Vec::new();
    let mut hints = Vec::new();
    if !inspection.managed.is_empty() && !on_path {
        issues.push("shim dir is not on PATH".to_string());
        hints.push("Run `eval \"$(offrig shim env)\"` to activate shims on PATH.".to_string());
    }
    if !non_exec.is_empty() {
        issues.push(format!("non-executable shim(s): {}", non_exec.join(", ")));
        hints.push(format!(
            "Run `offrig shim install {}` to refresh permissions.",
            non_exec.join(" ")
        ));
    }
    if !inspection.foreign.is_empty() {
        issues.push(format!(
            "non-offrig entry/entries in shim dir: {}",
            inspection.foreign.join(", ")
        ));
        hints.push(format!(
            "Remove or relocate non-offrig files from `{}`.",
            shim_dir.display()
        ));
    }

    if issues.is_empty() {
        DoctorCheck {
            id: "shims".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!(
                "{} shim(s) active on PATH (`{}`)",
                inspection.managed.len(),
                shim_dir.display()
            ),
            hint: None,
        }
    } else {
        DoctorCheck {
            id: "shims".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "{} shim(s) in `{}` ({})",
                inspection.managed.len(),
                shim_dir.display(),
                issues.join("; ")
            ),
            hint: Some(hints.join(" ")),
        }
    }
}

fn select_rigs_for_doctor(
    cfg: &ResolvedConfig,
    args: &DoctorArgs,
) -> Result<(Vec<RigConfig>, Option<String>), OffrigError> {
    if let Some(ref name) = args.rig {
        return Ok((vec![cfg.resolve_rig(name)?], None));
    }
    if args.all {
        let rigs = collect_all_rigs(cfg).into_iter().map(|(r, _)| r).collect();
        return Ok((rigs, None));
    }

    let default_rig = cfg.default_rig.as_deref().unwrap_or("local");
    let mut dangling = None;
    let mut rigs: Vec<RigConfig> = Vec::new();

    if default_rig == "local" {
        rigs.push(
            cfg.rigs
                .get("local")
                .cloned()
                .unwrap_or_else(RigConfig::implicit_local),
        );
    } else if let Some(def_cfg) = cfg.rigs.get(default_rig) {
        rigs.push(def_cfg.clone());
    } else {
        dangling = Some(default_rig.to_string());
    }

    for (name, rig) in &cfg.rigs {
        if name != default_rig {
            rigs.push(rig.clone());
        }
    }

    Ok((rigs, dangling))
}

fn format_doctor_human(env: &DoctorEnvelope) -> String {
    let mut out = String::from("Workstation doctor:\n");
    for c in &env.workstation {
        let badge = match c.status {
            DoctorCheckStatus::Pass => "PASS",
            DoctorCheckStatus::Warn => "WARN",
            DoctorCheckStatus::Fail => "FAIL",
        };
        out.push_str(&format!("  [{badge}] {}: {}\n", c.id, c.detail));
        if let Some(ref hint) = c.hint {
            out.push_str(&format!("         hint: {hint}\n"));
        }
    }

    if env.offline {
        out.push_str("\nRigs: skipped (--offline)\n");
    } else {
        for r in &env.rigs {
            out.push('\n');
            out.push_str(&format_rig_doctor_section(r));
        }
    }

    out.push_str(&format!(
        "\nSummary: {} pass, {} warn, {} fail\n",
        env.pass, env.warn, env.fail
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::config::{ENV_OFFRIG_CONFIG, RigProviderConfig};
    use crate::provider::sidecar::{SIDECAR_MANIFEST_FILENAME, sha256_hex};
    use crate::shim::{ENV_OFFRIG_SHIM_DIR, run_shim_install};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p =
                env::temp_dir().join(format!("offrig-doctor-{label}-{}-{n}", std::process::id()));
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

    fn fake_elf(machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2;
        buf[5] = 1;
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    #[tokio::test]
    async fn offline_doctor_passes_with_verified_libexec_sidecars_and_never_starts_daemon() {
        let tmp = TempDir::new("offline-ok");
        let bin_dir = tmp.0.join("prefix/bin");
        let libexec = tmp.0.join("prefix/libexec");
        let shim_dir = tmp.0.join("shims");
        let daemon_sock = tmp.0.join("daemon/daemon.sock");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&libexec).unwrap();

        let fake_exe = bin_dir.join("offrig");
        fs::write(&fake_exe, b"cli").unwrap();
        let arm = fake_elf(183);
        let x86 = fake_elf(62);
        fs::write(libexec.join("offrigd-linux-aarch64"), &arm).unwrap();
        fs::write(libexec.join("offrigd-linux-x86_64"), &x86).unwrap();
        fs::write(
            libexec.join(SIDECAR_MANIFEST_FILENAME),
            format!(
                "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
                sha256_hex(&arm),
                sha256_hex(&x86)
            ),
        )
        .unwrap();

        let fake_ssh = tmp.0.join("fake-ssh.sh");
        fs::write(&fake_ssh, "#!/bin/sh\necho OpenSSH_9.9p1\n").unwrap();
        fs::set_permissions(&fake_ssh, fs::Permissions::from_mode(0o755)).unwrap();

        let env_map = HashMap::from([
            ("HOME", tmp.0.display().to_string()),
            (
                "XDG_CONFIG_HOME",
                tmp.0.join("empty-cfg").display().to_string(),
            ),
            (ENV_OFFRIG_SHIM_DIR, shim_dir.display().to_string()),
            (
                crate::daemon::ENV_DAEMON_SOCK,
                daemon_sock.display().to_string(),
            ),
            ("PATH", "/usr/bin:/bin".to_string()),
        ]);

        let outcome = run_doctor_with_env(
            &DoctorArgs {
                rig: None,
                all: false,
                offline: true,
                json: true,
            },
            &tmp.0,
            Some(&fake_exe),
            &ProviderRuntimeEnv::default(),
            fake_ssh.to_str().unwrap(),
            |k| env_map.get(k).cloned(),
        )
        .await
        .unwrap();

        assert_eq!(outcome.exit_code, 0, "output={}", outcome.output);
        let v: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["ok"], true);
        assert_eq!(v["offline"], true);
        assert_eq!(v["fail"], 0);
        assert_eq!(v["rigs"].as_array().unwrap().len(), 0);
        let ws = v["workstation"].as_array().unwrap();
        assert_eq!(ws.len(), 7);
        assert_eq!(ws[3]["id"], "worker_sidecars");
        assert_eq!(ws[3]["status"], "pass");
        assert_eq!(ws[6]["id"], "telemetry");
        assert_eq!(ws[6]["status"], "pass");
        // Strictly read-only: daemon dir, shim dir, and state dir were never created.
        assert!(!daemon_sock.parent().unwrap().exists());
        assert!(!shim_dir.exists());
        assert!(!tmp.0.join(".local/state/offrig").exists());
    }

    #[tokio::test]
    async fn doctor_detects_checksum_failure_bad_config_off_path_shims_and_unknown_rig() {
        let tmp = TempDir::new("failures");
        let bin_dir = tmp.0.join("prefix/bin");
        let libexec = tmp.0.join("prefix/libexec");
        let shim_dir = tmp.0.join("shims");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&libexec).unwrap();

        let fake_exe = bin_dir.join("offrig");
        fs::write(&fake_exe, b"cli").unwrap();
        let x86 = fake_elf(62);
        fs::write(libexec.join("offrigd-linux-x86_64"), &x86).unwrap();
        fs::write(
            libexec.join(SIDECAR_MANIFEST_FILENAME),
            format!("{}  offrigd-linux-x86_64\n", "f".repeat(64)),
        )
        .unwrap();

        run_shim_install(&shim_dir, &["pnpm".to_string()], false, None, None).unwrap();

        let bad_cfg = tmp.0.join("config.toml");
        fs::write(&bad_cfg, "default_rig = \"ghost\"\n").unwrap();

        let env_map = HashMap::from([
            ("HOME", tmp.0.display().to_string()),
            (ENV_OFFRIG_CONFIG, bad_cfg.display().to_string()),
            (ENV_OFFRIG_SHIM_DIR, shim_dir.display().to_string()),
            (
                crate::daemon::ENV_DAEMON_SOCK,
                tmp.0.join("d.sock").display().to_string(),
            ),
            ("PATH", "/usr/bin:/bin".to_string()),
        ]);

        // `--rig unknown` fails fast even with `--offline`.
        let unknown_err = run_doctor_with_env(
            &DoctorArgs {
                rig: Some("nope".to_string()),
                all: false,
                offline: true,
                json: true,
            },
            &tmp.0,
            Some(&fake_exe),
            &ProviderRuntimeEnv::default(),
            "ssh",
            |k| env_map.get(k).cloned(),
        )
        .await
        .unwrap_err();
        assert_eq!(unknown_err.exit_code(), 125);
        assert!(unknown_err.to_string().contains("unknown Rig `nope`"));

        // Offline run reports dangling default_rig (fail), checksum mismatch (fail), and off-PATH shim (warn).
        let outcome = run_doctor_with_env(
            &DoctorArgs {
                rig: None,
                all: false,
                offline: true,
                json: true,
            },
            &tmp.0,
            Some(&fake_exe),
            &ProviderRuntimeEnv::default(),
            "ssh",
            |k| env_map.get(k).cloned(),
        )
        .await
        .unwrap();
        assert_eq!(outcome.exit_code, 125);
        let v: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
        assert_eq!(v["ok"], false);
        let ws = v["workstation"].as_array().unwrap();
        assert_eq!(ws[1]["id"], "user_config");
        assert_eq!(ws[1]["status"], "fail");
        assert_eq!(ws[3]["id"], "worker_sidecars");
        assert_eq!(ws[3]["status"], "fail");
        assert_eq!(ws[5]["id"], "shims");
        assert_eq!(ws[5]["status"], "warn");
    }

    #[test]
    fn default_rig_selection_skips_implicit_local_when_remote_rig_is_default() {
        let mut cfg = ResolvedConfig {
            default_rig: Some("box".to_string()),
            ..Default::default()
        };
        cfg.rigs.insert(
            "box".to_string(),
            RigConfig {
                name: "box".to_string(),
                provider: RigProviderConfig::Ssh {
                    host: "dev@box".to_string(),
                    socket: None,
                },
                allow_host_docker: false,
                idle_minutes: None,
                hold_cap_minutes: None,
            },
        );

        let (default_rigs, dangling) = select_rigs_for_doctor(
            &cfg,
            &DoctorArgs {
                rig: None,
                all: false,
                offline: false,
                json: false,
            },
        )
        .unwrap();
        assert!(dangling.is_none());
        let names: Vec<&str> = default_rigs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["box"]);

        // `--all` includes implicit `local` as well as configured Rigs.
        let (all_rigs, _) = select_rigs_for_doctor(
            &cfg,
            &DoctorArgs {
                rig: None,
                all: true,
                offline: false,
                json: false,
            },
        )
        .unwrap();
        let all_names: Vec<&str> = all_rigs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(all_names, vec!["local", "box"]);
    }
}
