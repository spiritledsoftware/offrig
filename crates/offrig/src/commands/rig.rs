//! `offrig rig <ls|add|rm|default|status|doctor>` subcommands and their
//! `schema_version: 1` JSON envelopes.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;

use crate::cli::{RigAddArgs, RigCommand, RigProviderArg};
use crate::config::rig_store::{remove_rig, set_default_rig, upsert_rig};
use crate::config::{
    BoatMachineType, DEFAULT_SSH_DOCKER_SOCKET, MAX_BOAT_IDLE_MINUTES, MAX_MODAL_IDLE_MINUTES,
    ModalRuntime, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
    normalize_boat_api_url, normalize_cloudflare_url, normalize_daytona_api_url,
    normalize_e2b_api_url, normalize_e2b_sandbox_url, normalize_instavm_api_url,
    normalize_modal_server_url, normalize_sprites_api_url, normalize_vercel_api_url,
    validate_boat_org, validate_cloudflare_default_disk_mib, validate_daytona_target,
    validate_e2b_domain, validate_e2b_idle_minutes, validate_e2b_paused_retention_days,
    validate_instavm_idle_minutes, validate_instavm_ssh_host, validate_modal_environment,
    validate_rig_name, validate_socket_path, validate_ssh_host, validate_vercel_base_image,
    validate_vercel_idle_minutes, validate_vercel_project, validate_vercel_region,
    validate_vercel_snapshot_expiration_days, validate_vercel_team,
};
use crate::daemon::client::best_effort_invalidate_sandbox;
use crate::deploy::cloudflare::CloudflareGatewayDeployer;
use crate::deploy::wal::load_user_config_allowing_missing;
use crate::deploy::{
    DeployOutcome, DeployRequest, DestroyOutcome, DestroyRequest, GatewayDeployer,
    ManagedGatewayStatus, RotateTokenOutcome, RotateTokenRequest, UpgradeOutcome, UpgradeRequest,
    diagnose_managed_gateway, discover_managed_gateway_rigs, inspect_managed_gateway_status,
    inspect_unconfigured_managed_gateway, load_gateway_state, resolve_state_dir,
};
use crate::error::OffrigError;
use crate::progress::{ProgressSink, StderrProgressSink};
use crate::provider::sidecar::{SidecarLocateError, WorkerSidecarLocator};
use crate::provider::{
    ContainerRuntimeKind, Provider, ProviderDiagnostics, ProviderRuntimeEnv, SandboxFilter,
    SandboxKind, SnapshotFilter, TargetArch, build_provider_for_rig_with_ssh_bin, check_ssh_binary,
    check_ssh_connectivity, check_ssh_keygen_binary, probe_remote_ssh_socket_candidates,
    probe_ssh_socket_tunnel, resolve_ssh_bin, resolve_ssh_keygen_bin, ssh_probe_timeout,
};
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

/// Result of executing an `offrig rig` command (carries non-zero exit code `125`
/// while still emitting a valid `schema_version: 1` JSON envelope on `status`/`doctor`).
#[derive(Debug, Clone)]
pub struct RigCommandOutcome {
    pub output: String,
    pub exit_code: u8,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RigListEntry {
    pub name: String,
    pub provider: String,
    pub endpoint: String,
    pub is_default: bool,
    pub implicit: bool,
    pub allow_host_docker: bool,
    pub idle_minutes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_stop_minutes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_archive_days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_env: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_disk_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modal_environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_secret_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<TargetArch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_ttl_days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_retention_days: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_expiration_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigListEnvelope {
    pub schema_version: u32,
    pub default_rig: String,
    pub config_path: Option<String>,
    pub rigs: Vec<RigListEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigStatusEntry {
    pub name: String,
    pub provider: String,
    pub endpoint: String,
    pub is_default: bool,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub arch: Option<TargetArch>,
    pub runtime_kind: Option<ContainerRuntimeKind>,
    pub runtime_version: Option<String>,
    pub rootless: Option<bool>,
    pub supports_dind: Option<bool>,
    pub supports_host_docker: Option<bool>,
    pub supports_resize: Option<bool>,
    pub allow_host_docker: bool,
    pub max_cpu: Option<u32>,
    pub max_memory_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_disk_mib: Option<u64>,
    pub sandboxes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_sandboxes: Option<usize>,
    pub snapshots: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_gateway: Option<ManagedGatewayStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigDeployEnvelope {
    pub schema_version: u32,
    pub action: &'static str,
    #[serde(flatten)]
    pub outcome: DeployOutcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigUpgradeEnvelope {
    pub schema_version: u32,
    pub action: &'static str,
    #[serde(flatten)]
    pub outcome: UpgradeOutcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigRotateTokenEnvelope {
    pub schema_version: u32,
    pub action: &'static str,
    #[serde(flatten)]
    pub outcome: RotateTokenOutcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigDestroyEnvelope {
    pub schema_version: u32,
    pub action: &'static str,
    #[serde(flatten)]
    pub outcome: DestroyOutcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigStatusEnvelope {
    pub schema_version: u32,
    pub rigs: Vec<RigStatusEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorCheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Per-**Rig** diagnostic report shared between `offrig rig doctor` and top-level `offrig doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct RigDoctorReport {
    pub rig: String,
    pub provider: String,
    pub endpoint: String,
    pub ok: bool,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RigDoctorEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub provider: String,
    pub endpoint: String,
    pub ok: bool,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub checks: Vec<DoctorCheck>,
}

impl RigDoctorReport {
    pub fn from_checks(
        rig: String,
        provider: String,
        endpoint: String,
        checks: Vec<DoctorCheck>,
    ) -> Self {
        let pass = checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Pass)
            .count();
        let warn = checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Warn)
            .count();
        let fail = checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Fail)
            .count();
        Self {
            rig,
            provider,
            endpoint,
            ok: fail == 0,
            pass,
            warn,
            fail,
            checks,
        }
    }

    pub fn into_envelope(self) -> RigDoctorEnvelope {
        RigDoctorEnvelope {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            rig: self.rig,
            provider: self.provider,
            endpoint: self.endpoint,
            ok: self.ok,
            pass: self.pass,
            warn: self.warn,
            fail: self.fail,
            checks: self.checks,
        }
    }
}

pub async fn run_rig(cmd: &RigCommand) -> Result<RigCommandOutcome, OffrigError> {
    let config_path = ResolvedConfig::user_config_write_path()?;
    let runtime_env = ProviderRuntimeEnv::from_process_env();
    let ssh_bin = resolve_ssh_bin();
    run_rig_with_runtime_env(cmd, &config_path, &runtime_env, &ssh_bin, true).await
}

/// Testable `offrig rig` entrypoint accepting an explicit `config.toml` path,
/// `DOCKER_HOST`, and `ssh` binary without touching global daemon.
pub async fn run_rig_with_paths(
    cmd: &RigCommand,
    config_path: &Path,
    docker_host_env: Option<&str>,
    ssh_bin: &str,
    notify_daemon: bool,
) -> Result<RigCommandOutcome, OffrigError> {
    let runtime_env = ProviderRuntimeEnv::with_docker_host(docker_host_env.map(str::to_owned));
    run_rig_with_runtime_env(cmd, config_path, &runtime_env, ssh_bin, notify_daemon).await
}

/// Fully injectable `offrig rig` entrypoint accepting an explicit [`ProviderRuntimeEnv`].
pub async fn run_rig_with_runtime_env(
    cmd: &RigCommand,
    config_path: &Path,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    notify_daemon: bool,
) -> Result<RigCommandOutcome, OffrigError> {
    let state_dir = resolve_state_dir().ok();
    run_rig_with_state_dir(
        cmd,
        config_path,
        runtime_env,
        ssh_bin,
        notify_daemon,
        state_dir.as_deref(),
    )
    .await
}

/// Fully injectable `offrig rig` entrypoint accepting an explicit managed-Gateway `state_dir`
/// (insulating tests from host `~/.local/state/offrig/gateways/`).
pub async fn run_rig_with_state_dir(
    cmd: &RigCommand,
    config_path: &Path,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    notify_daemon: bool,
    state_dir: Option<&Path>,
) -> Result<RigCommandOutcome, OffrigError> {
    match cmd {
        RigCommand::Ls { json } => {
            let cfg = load_user_config_allowing_missing(config_path)?;
            run_rig_ls(&cfg, config_path, *json)
        }
        RigCommand::Add(args) => {
            run_rig_add(config_path, runtime_env, ssh_bin, notify_daemon, args).await
        }
        RigCommand::Rm { name, force } => {
            let outcome = remove_rig(config_path, name, *force)?;
            if notify_daemon {
                best_effort_invalidate_sandbox(name, None, None).await;
            }
            let mut out = if outcome.reverted_local_to_implicit {
                format!(
                    "Removed explicit `[rigs.local]` override from `{}` (reverted `local` to implicit defaults).\n",
                    outcome.path.display()
                )
            } else {
                format!("Removed Rig `{name}` from `{}`.\n", outcome.path.display())
            };
            if outcome.cleared_default {
                out.push_str("Cleared `default_rig` (effective default is now `local`).\n");
            }
            if let Some(dir) = state_dir
                && let Ok(Some(state)) = load_gateway_state(dir, name)
            {
                out.push_str(&state.format_rm_warning(name));
            }
            Ok(RigCommandOutcome {
                output: out,
                exit_code: 0,
            })
        }
        RigCommand::Default { name } => match name {
            None => {
                let cfg = load_user_config_allowing_missing(config_path)?;
                let effective = cfg.default_rig.as_deref().unwrap_or("local");
                Ok(RigCommandOutcome {
                    output: format!("{effective}\n"),
                    exit_code: 0,
                })
            }
            Some(rig_name) => {
                let outcome = set_default_rig(config_path, rig_name)?;
                Ok(RigCommandOutcome {
                    output: format!(
                        "Set default Rig to `{rig_name}` in `{}`.\n",
                        outcome.path.display()
                    ),
                    exit_code: 0,
                })
            }
        },
        RigCommand::Status { name, all, json } => {
            let cfg = load_user_config_allowing_missing(config_path)?;
            run_rig_status(
                &cfg,
                name.as_deref(),
                *all,
                *json,
                runtime_env,
                ssh_bin,
                state_dir,
            )
            .await
        }
        RigCommand::Doctor { name, json } => {
            let cfg = load_user_config_allowing_missing(config_path)?;
            run_rig_doctor(
                &cfg,
                name.as_deref(),
                *json,
                runtime_env,
                ssh_bin,
                state_dir,
            )
            .await
        }
        RigCommand::Deploy { .. }
        | RigCommand::Upgrade { .. }
        | RigCommand::RotateToken { .. }
        | RigCommand::Destroy { .. } => {
            let resolved_dir = match state_dir {
                Some(d) => d.to_path_buf(),
                None => resolve_state_dir()?,
            };
            let deployer = CloudflareGatewayDeployer::production()?;
            let wants_json = matches!(
                cmd,
                RigCommand::Deploy { json: true, .. }
                    | RigCommand::Upgrade { json: true, .. }
                    | RigCommand::RotateToken { json: true, .. }
                    | RigCommand::Destroy { json: true, .. }
            );
            let mut sink = StderrProgressSink::new(wants_json);
            run_rig_lifecycle_with_deployer(
                cmd,
                config_path,
                &resolved_dir,
                notify_daemon,
                &deployer,
                &mut sink,
            )
            .await
        }
    }
}

/// Injectable `offrig rig deploy|upgrade|rotate-token|destroy` entrypoint used by both
/// production CLI and offline contract tests.
pub async fn run_rig_lifecycle_with_deployer(
    cmd: &RigCommand,
    config_path: &Path,
    state_dir: &Path,
    notify_daemon: bool,
    deployer: &dyn GatewayDeployer,
    sink: &mut dyn ProgressSink,
) -> Result<RigCommandOutcome, OffrigError> {
    match cmd {
        RigCommand::Deploy {
            name,
            provider,
            default,
            worker_name,
            account_id,
            custom_domain,
            route,
            token_env,
            token_file,
            cf_access_client_id_env,
            cf_access_client_id_file,
            cf_access_client_secret_env,
            cf_access_client_secret_file,
            default_disk_mib,
            idle_minutes,
            base_image,
            build_local,
            force,
            non_interactive,
            json,
        } => {
            if *provider != RigProviderArg::Cloudflare {
                return Err(OffrigError::Cli(format!(
                    "`offrig rig deploy` currently supports `--provider cloudflare` only (got `{}`)",
                    provider.as_str()
                )));
            }
            let token_source = parse_optional_secret_flag(
                token_env.as_deref(),
                token_file.as_deref(),
                "--token-env",
                "--token-file",
            )?;
            let cf_access_client_id = parse_optional_secret_flag(
                cf_access_client_id_env.as_deref(),
                cf_access_client_id_file.as_deref(),
                "--cf-access-client-id-env",
                "--cf-access-client-id-file",
            )?;
            let cf_access_client_secret = parse_optional_secret_flag(
                cf_access_client_secret_env.as_deref(),
                cf_access_client_secret_file.as_deref(),
                "--cf-access-client-secret-env",
                "--cf-access-client-secret-file",
            )?;
            let req = DeployRequest {
                rig_name: name.clone(),
                worker_name: worker_name.clone(),
                account_id: account_id.clone(),
                custom_domain: custom_domain.clone(),
                route: route.clone(),
                token_source,
                cf_access_client_id,
                cf_access_client_secret,
                default_disk_mib: *default_disk_mib,
                idle_minutes: *idle_minutes,
                base_image: base_image.clone(),
                build_local: *build_local,
                set_default: *default,
                force: *force,
                non_interactive: *non_interactive || *json,
                config_path: config_path.to_path_buf(),
                state_dir: state_dir.to_path_buf(),
                notify_daemon,
            };
            let outcome = deployer.deploy(&req, sink).await?;
            if *json {
                let env = RigDeployEnvelope {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    action: "deploy",
                    outcome,
                };
                let text = serde_json::to_string_pretty(&env)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                return Ok(RigCommandOutcome {
                    output: format!("{text}\n"),
                    exit_code: 0,
                });
            }
            let mut out = format!(
                "Deployed Cloudflare Gateway `{}` (account `{}`) and registered Rig `{}`.\n",
                outcome.worker_name, outcome.account_id, outcome.rig
            );
            out.push_str(&format!("  URL:          {}\n", outcome.url));
            out.push_str(&format!("  Token source: {}\n", outcome.token_source));
            out.push_str(&format!("  Config:       {}\n", outcome.config_path));
            out.push_str(&format!("  State:        {}\n", outcome.state_path));
            if outcome.default_set {
                out.push_str(&format!("Set `default_rig = \"{}\"`.\n", outcome.rig));
            }
            Ok(RigCommandOutcome {
                output: out,
                exit_code: 0,
            })
        }
        RigCommand::Upgrade {
            name,
            base_image,
            build_local,
            force,
            non_interactive,
            json,
        } => {
            let req = UpgradeRequest {
                rig_name: name.clone(),
                base_image: base_image.clone(),
                build_local: *build_local,
                force: *force,
                non_interactive: *non_interactive || *json,
                config_path: config_path.to_path_buf(),
                state_dir: state_dir.to_path_buf(),
                notify_daemon,
            };
            let outcome = deployer.upgrade(&req, sink).await?;
            if *json {
                let env = RigUpgradeEnvelope {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    action: "upgrade",
                    outcome,
                };
                let text = serde_json::to_string_pretty(&env)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                return Ok(RigCommandOutcome {
                    output: format!("{text}\n"),
                    exit_code: 0,
                });
            }
            let out = if !outcome.changed {
                format!(
                    "Cloudflare Gateway `{}` for Rig `{}` is already up-to-date.\n",
                    outcome.worker_name, outcome.rig
                )
            } else {
                format!(
                    "Upgraded Cloudflare Gateway `{}` for Rig `{}` (worker_updated={}, image_updated={}, snapshots_invalidated={}).\n",
                    outcome.worker_name,
                    outcome.rig,
                    outcome.worker_updated,
                    outcome.image_updated,
                    outcome.snapshots_invalidated
                )
            };
            Ok(RigCommandOutcome {
                output: out,
                exit_code: 0,
            })
        }
        RigCommand::RotateToken {
            name,
            token_env,
            token_file,
            no_wait,
            non_interactive,
            json,
        } => {
            let token_source = parse_optional_secret_flag(
                token_env.as_deref(),
                token_file.as_deref(),
                "--token-env",
                "--token-file",
            )?;
            let req = RotateTokenRequest {
                rig_name: name.clone(),
                token_source,
                no_wait: *no_wait,
                non_interactive: *non_interactive || *json,
                config_path: config_path.to_path_buf(),
                state_dir: state_dir.to_path_buf(),
                notify_daemon,
            };
            let outcome = deployer.rotate_token(&req, sink).await?;
            if *json {
                let env = RigRotateTokenEnvelope {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    action: "rotate_token",
                    outcome,
                };
                let text = serde_json::to_string_pretty(&env)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                return Ok(RigCommandOutcome {
                    output: format!("{text}\n"),
                    exit_code: 0,
                });
            }
            let out = if !outcome.rotated {
                if outcome.warnings.is_empty() {
                    format!(
                        "No token rotation occurred for Rig `{}` ({}); previous token remains active.\n",
                        outcome.rig, outcome.token_source
                    )
                } else {
                    format!("{}\n", outcome.warnings.join("\n"))
                }
            } else {
                let action = if outcome.recovered_pending {
                    "Recovered interrupted token rotation on"
                } else {
                    "Rotated GATEWAY_TOKEN on"
                };
                format!(
                    "{action} Cloudflare Gateway `{}` for Rig `{}` ({}, converged={}, {} ms).\n",
                    outcome.worker_name,
                    outcome.rig,
                    outcome.token_source,
                    outcome.converged,
                    outcome.convergence_ms
                )
            };
            Ok(RigCommandOutcome {
                output: out,
                exit_code: 0,
            })
        }
        RigCommand::Destroy {
            name,
            container_app_id,
            yes,
            force,
            non_interactive,
            json,
        } => {
            let req = DestroyRequest {
                rig_name: name.clone(),
                container_app_id: container_app_id.clone(),
                yes: *yes,
                force: *force,
                non_interactive: *non_interactive || *json,
                config_path: config_path.to_path_buf(),
                state_dir: state_dir.to_path_buf(),
                notify_daemon,
            };
            let outcome = deployer.destroy(&req, sink).await?;
            if *json {
                let env = RigDestroyEnvelope {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    action: "destroy",
                    outcome,
                };
                let text = serde_json::to_string_pretty(&env)
                    .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
                return Ok(RigCommandOutcome {
                    output: format!("{text}\n"),
                    exit_code: 0,
                });
            }
            let out = format!(
                "Destroyed Cloudflare Gateway `{}` (Container app `{}`) and removed Rig `{}`.\n",
                outcome.worker_name, outcome.container_app_id, outcome.rig
            );
            Ok(RigCommandOutcome {
                output: out,
                exit_code: 0,
            })
        }
        _ => Err(OffrigError::Cli(
            "expected `deploy`, `upgrade`, `rotate-token`, or `destroy` subcommand".into(),
        )),
    }
}

pub(crate) fn collect_all_rigs(cfg: &ResolvedConfig) -> Vec<(RigConfig, bool)> {
    let mut out = Vec::new();
    let has_explicit_local = cfg.rigs.contains_key("local");
    if !has_explicit_local {
        out.push((RigConfig::implicit_local(), true));
    }
    for rig in cfg.rigs.values() {
        out.push((rig.clone(), false));
    }
    out.sort_by(|(a, _), (b, _)| {
        // Put `local` first, then alphabetical.
        let a_local = a.name == "local";
        let b_local = b.name == "local";
        b_local.cmp(&a_local).then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Execute `offrig rig ls` and return its structured `schema_version: 1` envelope.
pub fn execute_rig_list_envelope(config_path: &Path) -> Result<RigListEnvelope, OffrigError> {
    let cfg = load_user_config_allowing_missing(config_path)?;
    Ok(build_rig_list_envelope(&cfg, config_path))
}

fn build_rig_list_envelope(cfg: &ResolvedConfig, config_path: &Path) -> RigListEnvelope {
    let default_rig = cfg
        .default_rig
        .clone()
        .unwrap_or_else(|| "local".to_string());
    let entries: Vec<RigListEntry> = collect_all_rigs(cfg)
        .into_iter()
        .map(|(rig, implicit)| rig_list_entry_from_config(rig, implicit, &default_rig))
        .collect();
    RigListEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        default_rig,
        config_path: config_path
            .exists()
            .then(|| config_path.display().to_string()),
        rigs: entries,
    }
}

fn run_rig_ls(
    cfg: &ResolvedConfig,
    config_path: &Path,
    json: bool,
) -> Result<RigCommandOutcome, OffrigError> {
    let env = build_rig_list_envelope(cfg, config_path);

    if json {
        let text = serde_json::to_string_pretty(&env)
            .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
        return Ok(RigCommandOutcome {
            output: format!("{text}\n"),
            exit_code: 0,
        });
    }

    let entries = env.rigs;

    let mut out = format!(
        "{:<18} {:<10} {:<40} {:<12}\n",
        "NAME", "PROVIDER", "ENDPOINT", "HOST-DOCKER"
    );
    for e in entries {
        let name_col = if e.is_default {
            format!("* {}", e.name)
        } else {
            format!("  {}", e.name)
        };
        let is_hosted_cloud = cfg
            .rigs
            .get(&e.name)
            .is_some_and(RigConfig::is_hosted_cloud);
        let hd = if is_hosted_cloud {
            "n/a"
        } else if e.allow_host_docker {
            "allowed"
        } else {
            "off"
        };
        out.push_str(&format!(
            "{:<18} {:<10} {:<40} {:<12}\n",
            name_col, e.provider, e.endpoint, hd
        ));
    }
    Ok(RigCommandOutcome {
        output: out,
        exit_code: 0,
    })
}

fn rig_list_entry_from_config(rig: RigConfig, implicit: bool, default_rig: &str) -> RigListEntry {
    let mut entry = RigListEntry {
        is_default: rig.name == default_rig,
        provider: rig.provider_kind().to_string(),
        endpoint: rig.endpoint_summary(),
        name: rig.name,
        implicit,
        allow_host_docker: rig.allow_host_docker,
        idle_minutes: rig.idle_minutes,
        ..Default::default()
    };
    match rig.provider {
        RigProviderConfig::Daytona {
            api_key,
            api_url,
            target,
            auto_stop_minutes,
            auto_archive_days,
        } => {
            entry.api_key_source = api_key.as_ref().map(SecretSource::descriptor);
            entry.api_url = api_url;
            entry.target = target;
            entry.auto_stop_minutes = auto_stop_minutes;
            entry.auto_archive_days = auto_archive_days;
        }
        RigProviderConfig::Boat {
            api_key,
            api_url,
            org,
            machine_type,
            no_env,
        } => {
            entry.api_key_source = api_key.as_ref().map(SecretSource::descriptor);
            entry.api_url = api_url;
            entry.org = org;
            entry.machine_type = machine_type.map(|m| m.as_str().to_string());
            entry.no_env = Some(no_env);
        }
        RigProviderConfig::Cloudflare {
            url,
            token,
            default_disk_mib,
            ..
        } => {
            entry.url = Some(url);
            entry.token_source = token.as_ref().map(SecretSource::descriptor);
            entry.default_disk_mib = default_disk_mib;
        }
        RigProviderConfig::Modal {
            app,
            modal_environment,
            profile,
            server_url,
            token_id,
            token_secret,
            runtime,
            gpu,
            regions,
            arch,
            snapshot_ttl_days,
        } => {
            entry.app = app;
            entry.modal_environment = modal_environment;
            entry.profile = profile;
            entry.server_url = server_url;
            entry.token_id_source = token_id.as_ref().map(SecretSource::descriptor);
            entry.token_secret_source = token_secret.as_ref().map(SecretSource::descriptor);
            entry.runtime = Some(runtime.as_str().to_string());
            if !gpu.is_empty() {
                entry.gpu = Some(gpu);
            }
            if !regions.is_empty() {
                entry.regions = Some(regions);
            }
            entry.arch = arch;
            entry.snapshot_ttl_days = snapshot_ttl_days;
        }
        RigProviderConfig::E2b {
            api_key,
            domain,
            api_url,
            sandbox_url,
            paused_retention_days,
        } => {
            entry.api_key_source = api_key.as_ref().map(SecretSource::descriptor);
            entry.domain = domain;
            entry.api_url = api_url;
            entry.sandbox_url = sandbox_url;
            entry.paused_retention_days = paused_retention_days;
        }
        RigProviderConfig::Sprites { token, api_url } => {
            entry.token_source = token.as_ref().map(SecretSource::descriptor);
            entry.api_url = api_url;
        }
        RigProviderConfig::InstaVm {
            api_key,
            api_url,
            ssh_host,
        } => {
            entry.api_key_source = api_key.as_ref().map(SecretSource::descriptor);
            entry.api_url = api_url;
            entry.ssh_host = ssh_host;
        }
        RigProviderConfig::Vercel {
            project,
            team,
            token,
            region,
            arch,
            base_image,
            snapshot_expiration_days,
            api_url,
        } => {
            entry.project = Some(project);
            entry.team = team;
            entry.token_source = token.as_ref().map(SecretSource::descriptor);
            entry.region = region;
            entry.arch = arch;
            entry.base_image = base_image;
            entry.snapshot_expiration_days = snapshot_expiration_days;
            entry.api_url = api_url;
        }
        RigProviderConfig::Local { .. } | RigProviderConfig::Ssh { .. } => {}
    }
    entry
}

async fn run_rig_add(
    config_path: &Path,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    notify_daemon: bool,
    args: &RigAddArgs,
) -> Result<RigCommandOutcome, OffrigError> {
    validate_rig_name(&args.name).map_err(OffrigError::Config)?;

    // Fail fast on duplicate Rig before running any network/SSH probe unless `--force` was passed.
    if !args.force {
        let existing_cfg = load_user_config_allowing_missing(config_path)?;
        if existing_cfg.rigs.contains_key(&args.name) {
            return Err(OffrigError::Config(format!(
                "Rig `{}` already exists in `{}` (pass `--force` to overwrite)",
                args.name,
                config_path.display()
            )));
        }
    }

    let mut note: Option<String> = None;
    let rig = match args.provider {
        RigProviderArg::Local => {
            reject_host_flag(args)?;
            reject_only_flags(args, "local", FlagGroup::HostedOnly)?;
            reject_only_flags(args, "local", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "local", FlagGroup::ModalOnly)?;
            if let Some(sock) = args.socket.as_deref() {
                validate_socket_path(sock).map_err(OffrigError::Config)?;
            }
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Local {
                    socket: args.socket.clone(),
                },
                allow_host_docker: args.allow_host_docker,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Ssh => {
            reject_only_flags(args, "ssh", FlagGroup::HostedOnly)?;
            reject_only_flags(args, "ssh", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "ssh", FlagGroup::ModalOnly)?;
            let host = args.host.as_deref().ok_or_else(|| {
                OffrigError::Cli("`--host <HOST>` is required with `--provider ssh`".to_string())
            })?;
            validate_ssh_host(host).map_err(OffrigError::Config)?;
            if let Some(sock) = args.socket.as_deref() {
                validate_socket_path(sock).map_err(OffrigError::Config)?;
            }

            let probe_timeout = ssh_probe_timeout()?;
            let mut final_socket = args.socket.clone();
            if !args.no_probe {
                if let Some(ref explicit_sock) = final_socket {
                    let probe_rig = RigConfig {
                        name: args.name.clone(),
                        provider: RigProviderConfig::Ssh {
                            host: host.to_string(),
                            socket: Some(explicit_sock.clone()),
                        },
                        allow_host_docker: args.allow_host_docker,
                        idle_minutes: args.idle_minutes,
                        hold_cap_minutes: None,
                    };
                    let prov =
                        build_provider_for_rig_with_ssh_bin(&probe_rig, runtime_env, Some(ssh_bin))
                            .await?;
                    let caps = prov.probe().await?;
                    note = Some(format_probe_note(&caps, Some(explicit_sock)));
                } else {
                    let discovered =
                        probe_remote_ssh_socket_candidates(ssh_bin, host, probe_timeout).await?;
                    let mut chosen: Option<(String, crate::provider::RigCapabilities)> = None;
                    let mut last_err: Option<String> = None;
                    for cand in &discovered.accessible {
                        let probe_rig = RigConfig {
                            name: args.name.clone(),
                            provider: RigProviderConfig::Ssh {
                                host: host.to_string(),
                                socket: Some(cand.clone()),
                            },
                            allow_host_docker: args.allow_host_docker,
                            idle_minutes: args.idle_minutes,
                            hold_cap_minutes: None,
                        };
                        let prov = build_provider_for_rig_with_ssh_bin(
                            &probe_rig,
                            runtime_env,
                            Some(ssh_bin),
                        )
                        .await?;
                        match prov.probe().await {
                            Ok(caps) => {
                                chosen = Some((cand.clone(), caps));
                                break;
                            }
                            Err(err) => {
                                last_err = Some(format!("{cand}: {err}"));
                            }
                        }
                    }

                    let Some((sock, caps)) = chosen else {
                        if !discovered.noperm.is_empty() {
                            return Err(OffrigError::Provider(
                                crate::provider::ProviderError::DaemonUnreachable(format!(
                                    "found container socket(s) on `{host}` without read/write \
                                     permission: {} (add the SSH user to the `docker` group or \
                                     enable a rootless Podman/Docker socket, or pass `--socket`)",
                                    discovered.noperm.join(", ")
                                )),
                            ));
                        }
                        let detail = last_err.unwrap_or_else(|| {
                            "probed /var/run/docker.sock, $XDG_RUNTIME_DIR/docker.sock, \
                             $XDG_RUNTIME_DIR/podman/podman.sock, /run/podman/podman.sock"
                                .to_string()
                        });
                        return Err(OffrigError::Provider(
                            crate::provider::ProviderError::DaemonUnreachable(format!(
                                "no accessible Docker or Podman socket found on `{host}` ({detail}); \
                                 pass `--socket <PATH>` or `--no-probe`"
                            )),
                        ));
                    };

                    // Persist `socket` only when it differs from the runtime default `/var/run/docker.sock`.
                    if sock != DEFAULT_SSH_DOCKER_SOCKET {
                        final_socket = Some(sock.clone());
                    }
                    note = Some(format_probe_note(&caps, Some(&sock)));
                }
            }

            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Ssh {
                    host: host.to_string(),
                    socket: final_socket,
                },
                allow_host_docker: args.allow_host_docker,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Daytona => {
            reject_only_flags(args, "daytona", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "daytona", FlagGroup::ModalOnly)?;
            reject_non_ssh_flags(args, "daytona")?;
            reject_only_flags(args, "daytona", FlagGroup::BoatOnly)?;
            reject_only_flags(args, "daytona", FlagGroup::E2bOnly)?;
            reject_only_flags(args, "daytona", FlagGroup::InstaVmOnly)?;
            reject_only_flags(args, "daytona", FlagGroup::VercelOnly)?;
            let api_key = parse_optional_secret_flag(
                args.api_key_env.as_deref(),
                args.api_key_file.as_deref(),
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_daytona_api_url)?;
            let target = parse_optional_arg(args.target.as_deref(), validate_daytona_target)?;
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Daytona {
                    api_key,
                    api_url,
                    target,
                    auto_stop_minutes: args.auto_stop_minutes,
                    auto_archive_days: args.auto_archive_days,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Boat => {
            reject_non_ssh_flags(args, "boat")?;
            reject_only_flags(args, "boat", FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, "boat", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "boat", FlagGroup::ModalOnly)?;
            reject_only_flags(args, "boat", FlagGroup::E2bOnly)?;
            reject_only_flags(args, "boat", FlagGroup::InstaVmOnly)?;
            reject_only_flags(args, "boat", FlagGroup::VercelOnly)?;
            if let Some(idle) = args.idle_minutes
                && idle > MAX_BOAT_IDLE_MINUTES
            {
                return Err(OffrigError::Config(format!(
                    "`--idle-minutes {idle}` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes (30 days; pass `0` to disable auto-stop)"
                )));
            }
            let api_key = parse_optional_secret_flag(
                args.api_key_env.as_deref(),
                args.api_key_file.as_deref(),
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_boat_api_url)?;
            let org = parse_optional_arg(args.org.as_deref(), validate_boat_org)?;
            let machine_type = parse_optional_arg(
                args.machine_type.as_deref(),
                BoatMachineType::parse_config_str,
            )?;
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Boat {
                    api_key,
                    api_url,
                    org,
                    machine_type,
                    no_env: args.no_env.unwrap_or(true),
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Cloudflare => {
            reject_non_ssh_flags(args, "cloudflare")?;
            reject_only_flags(args, "cloudflare", FlagGroup::HostedOnly)?;
            reject_only_flags(args, "cloudflare", FlagGroup::ModalOnly)?;
            let raw_url = args.url.as_deref().ok_or_else(|| {
                OffrigError::Cli(format!(
                    "`--url <URL>` is required with `offrig rig add --provider cloudflare` \
                     (to deploy a new Cloudflare Gateway automatically, run `offrig rig deploy {} --provider cloudflare`)",
                    args.name
                ))
            })?;
            let url = normalize_cloudflare_url(raw_url).map_err(OffrigError::Config)?;
            let token = parse_optional_secret_flag(
                args.token_env.as_deref(),
                args.token_file.as_deref(),
                "--token-env",
                "--token-file",
            )?;
            let cf_access_client_id = parse_optional_secret_flag(
                args.cf_access_client_id_env.as_deref(),
                args.cf_access_client_id_file.as_deref(),
                "--cf-access-client-id-env",
                "--cf-access-client-id-file",
            )?;
            let cf_access_client_secret = parse_optional_secret_flag(
                args.cf_access_client_secret_env.as_deref(),
                args.cf_access_client_secret_file.as_deref(),
                "--cf-access-client-secret-env",
                "--cf-access-client-secret-file",
            )?;
            if cf_access_client_id.is_some() != cf_access_client_secret.is_some() {
                return Err(OffrigError::Config(
                    "Cloudflare Access requires both `--cf-access-client-id-{env|file}` and `--cf-access-client-secret-{env|file}`".to_string(),
                ));
            }
            if let Some(disk) = args.default_disk_mib {
                validate_cloudflare_default_disk_mib(disk).map_err(OffrigError::Config)?;
            }
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Cloudflare {
                    url,
                    token,
                    cf_access_client_id,
                    cf_access_client_secret,
                    default_disk_mib: args.default_disk_mib,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Modal => {
            reject_non_ssh_flags(args, "modal")?;
            reject_only_flags(args, "modal", FlagGroup::HostedOnly)?;
            reject_only_flags(args, "modal", FlagGroup::CloudflareOnly)?;
            if let Some(idle) = args.idle_minutes
                && idle > MAX_MODAL_IDLE_MINUTES
            {
                return Err(OffrigError::Config(format!(
                    "`--idle-minutes {idle}` exceeds Modal maximum of {MAX_MODAL_IDLE_MINUTES} minutes (24 hours; pass `0` to disable idle stop)"
                )));
            }
            let app = parse_optional_arg(
                args.app.as_deref(),
                crate::provider::modal::auth::validate_modal_app_name,
            )?;
            let modal_environment = parse_optional_arg(
                args.modal_environment.as_deref(),
                validate_modal_environment,
            )?;
            let profile = parse_optional_arg(
                args.profile.as_deref(),
                crate::provider::modal::auth::validate_modal_profile,
            )?;
            let server_url =
                parse_optional_arg(args.server_url.as_deref(), normalize_modal_server_url)?;
            let token_id = parse_optional_secret_flag(
                args.token_id_env.as_deref(),
                args.token_id_file.as_deref(),
                "--token-id-env",
                "--token-id-file",
            )?;
            let token_secret = parse_optional_secret_flag(
                args.token_secret_env.as_deref(),
                args.token_secret_file.as_deref(),
                "--token-secret-env",
                "--token-secret-file",
            )?;
            if token_id.is_some() != token_secret.is_some() {
                return Err(OffrigError::Config(
                    "Modal explicit token credentials require both `--token-id-{env|file}` and `--token-secret-{env|file}`".to_string(),
                ));
            }
            let runtime = match args.runtime.as_deref() {
                Some(raw) => ModalRuntime::parse_config_str(raw).map_err(OffrigError::Config)?,
                None => ModalRuntime::Gvisor,
            };
            let mut gpu = Vec::with_capacity(args.gpu.len());
            for raw in &args.gpu {
                crate::provider::modal::auth::parse_modal_gpu_config(raw)
                    .map_err(OffrigError::Config)?;
                gpu.push(raw.trim().to_string());
            }
            if !gpu.is_empty() && runtime == ModalRuntime::Vm {
                return Err(OffrigError::Config(
                    "`--gpu` cannot be combined with `--runtime vm` (Modal GPUs require `--runtime gvisor`)".to_string(),
                ));
            }
            let mut regions = Vec::with_capacity(args.region.len());
            for raw in &args.region {
                let valid = crate::provider::modal::auth::validate_modal_region(raw)
                    .map_err(OffrigError::Config)?;
                regions.push(valid);
            }
            let arch = match args.arch.as_deref() {
                Some(raw) => Some(TargetArch::parse(raw).ok_or_else(|| {
                    OffrigError::Config(format!(
                        "invalid `--arch` `{raw}` (expected \"x86_64\" or \"aarch64\")"
                    ))
                })?),
                None => None,
            };
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Modal {
                    app,
                    modal_environment,
                    profile,
                    server_url,
                    token_id,
                    token_secret,
                    runtime,
                    gpu,
                    regions,
                    arch,
                    snapshot_ttl_days: args.snapshot_ttl_days,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::E2b => {
            reject_non_ssh_flags(args, "e2b")?;
            reject_only_flags(args, "e2b", FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, "e2b", FlagGroup::BoatOnly)?;
            reject_only_flags(args, "e2b", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "e2b", FlagGroup::ModalOnly)?;
            reject_only_flags(args, "e2b", FlagGroup::InstaVmOnly)?;
            reject_only_flags(args, "e2b", FlagGroup::VercelOnly)?;
            if let Some(idle) = args.idle_minutes {
                validate_e2b_idle_minutes(idle, &args.name).map_err(OffrigError::Config)?;
            }
            let api_key = parse_optional_secret_flag(
                args.api_key_env.as_deref(),
                args.api_key_file.as_deref(),
                "--api-key-env",
                "--api-key-file",
            )?;
            let domain = parse_optional_arg(args.domain.as_deref(), validate_e2b_domain)?;
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_e2b_api_url)?;
            let sandbox_url =
                parse_optional_arg(args.sandbox_url.as_deref(), normalize_e2b_sandbox_url)?;
            if let Some(days) = args.paused_retention_days {
                validate_e2b_paused_retention_days(days).map_err(OffrigError::Config)?;
            }
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::E2b {
                    api_key,
                    domain,
                    api_url,
                    sandbox_url,
                    paused_retention_days: args.paused_retention_days,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Sprites => {
            reject_non_ssh_flags(args, "sprites")?;
            reject_api_key_flags_for_token_provider(args, "sprites")?;
            reject_only_flags(args, "sprites", FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, "sprites", FlagGroup::BoatOnly)?;
            reject_only_flags(args, "sprites", FlagGroup::CloudflareExclusive)?;
            reject_only_flags(args, "sprites", FlagGroup::ModalOnly)?;
            reject_only_flags(args, "sprites", FlagGroup::E2bOnly)?;
            reject_only_flags(args, "sprites", FlagGroup::InstaVmOnly)?;
            reject_only_flags(args, "sprites", FlagGroup::VercelOnly)?;
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_sprites_api_url)?;
            let token = parse_optional_secret_flag(
                args.token_env.as_deref(),
                args.token_file.as_deref(),
                "--token-env",
                "--token-file",
            )?;
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Sprites { token, api_url },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::InstaVm => {
            reject_non_ssh_flags(args, "instavm")?;
            reject_only_flags(args, "instavm", FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, "instavm", FlagGroup::BoatOnly)?;
            reject_only_flags(args, "instavm", FlagGroup::CloudflareOnly)?;
            reject_only_flags(args, "instavm", FlagGroup::ModalOnly)?;
            reject_only_flags(args, "instavm", FlagGroup::E2bOnly)?;
            reject_only_flags(args, "instavm", FlagGroup::VercelOnly)?;
            if let Some(idle) = args.idle_minutes {
                validate_instavm_idle_minutes(idle, &args.name).map_err(OffrigError::Config)?;
            }
            let api_key = parse_optional_secret_flag(
                args.api_key_env.as_deref(),
                args.api_key_file.as_deref(),
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_instavm_api_url)?;
            let ssh_host = parse_optional_arg(args.ssh_host.as_deref(), validate_instavm_ssh_host)?;
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::InstaVm {
                    api_key,
                    api_url,
                    ssh_host,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Vercel => {
            reject_non_ssh_flags(args, "vercel")?;
            reject_api_key_flags_for_token_provider(args, "vercel")?;
            reject_only_flags(args, "vercel", FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, "vercel", FlagGroup::BoatOnly)?;
            reject_only_flags(args, "vercel", FlagGroup::CloudflareExclusive)?;
            reject_only_flags(args, "vercel", FlagGroup::ModalOnly)?;
            reject_only_flags(args, "vercel", FlagGroup::E2bOnly)?;
            reject_only_flags(args, "vercel", FlagGroup::InstaVmOnly)?;
            if let Some(idle) = args.idle_minutes {
                validate_vercel_idle_minutes(idle, &args.name).map_err(OffrigError::Config)?;
            }
            let raw_project = args
                .project
                .as_deref()
                .or(runtime_env.vercel_project_env.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    OffrigError::Cli(
                        "`--project <prj_...|name>` is required for `--provider vercel` \
                         (or set `OFFRIG_VERCEL_PROJECT_ID` / `VERCEL_PROJECT_ID`)"
                            .to_string(),
                    )
                })?;
            let project = validate_vercel_project(raw_project).map_err(OffrigError::Config)?;
            let team = parse_optional_arg(args.team.as_deref(), validate_vercel_team)?;
            let region = match args.region.as_slice() {
                [] => None,
                [single] => Some(validate_vercel_region(single).map_err(OffrigError::Config)?),
                _ => {
                    return Err(OffrigError::Cli(
                        "`--region` accepts a single region identifier (e.g. `iad1`) for `--provider vercel`"
                            .to_string(),
                    ));
                }
            };
            let arch = match args.arch.as_deref() {
                Some(raw) => Some(TargetArch::parse(raw).ok_or_else(|| {
                    OffrigError::Config(format!(
                        "invalid `--arch` `{raw}` (expected \"x86_64\" or \"aarch64\")"
                    ))
                })?),
                None => None,
            };
            let base_image =
                parse_optional_arg(args.base_image.as_deref(), validate_vercel_base_image)?;
            if let Some(days) = args.snapshot_expiration_days {
                validate_vercel_snapshot_expiration_days(days).map_err(OffrigError::Config)?;
            }
            let api_url = parse_optional_arg(args.api_url.as_deref(), normalize_vercel_api_url)?;
            let token = parse_optional_secret_flag(
                args.token_env.as_deref(),
                args.token_file.as_deref(),
                "--token-env",
                "--token-file",
            )?;
            RigConfig {
                name: args.name.clone(),
                provider: RigProviderConfig::Vercel {
                    project,
                    team,
                    token,
                    region,
                    arch,
                    base_image,
                    snapshot_expiration_days: args.snapshot_expiration_days,
                    api_url,
                },
                allow_host_docker: false,
                idle_minutes: args.idle_minutes,
                hold_cap_minutes: None,
            }
        }
    };
    if !args.no_probe && note.is_none() {
        let prov = build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
        let caps = prov.probe().await?;
        note = Some(format_probe_note(&caps, None));
    }

    let outcome = upsert_rig(config_path, &rig, args.default, args.force)?;
    if outcome.replaced_existing && notify_daemon {
        best_effort_invalidate_sandbox(&rig.name, None, None).await;
    }

    let verb = if outcome.replaced_existing {
        "Updated"
    } else {
        "Added"
    };
    let mut out = format!(
        "{verb} Rig `{}` ({}, {}) in `{}`.\n",
        rig.name,
        rig.provider_kind(),
        rig.endpoint_summary(),
        outcome.path.display()
    );
    if outcome.default_set {
        out.push_str(&format!("Set `default_rig = \"{}\"`.\n", rig.name));
    }
    if let Some(n) = note {
        out.push_str(&format!("{n}\n"));
    }
    Ok(RigCommandOutcome {
        output: out,
        exit_code: 0,
    })
}

fn parse_optional_secret_flag(
    env_var: Option<&str>,
    file_path: Option<&str>,
    env_flag: &str,
    file_flag: &str,
) -> Result<Option<SecretSource>, OffrigError> {
    if let Some(var) = env_var {
        if var.trim().is_empty() {
            return Err(OffrigError::Cli(format!("`{env_flag}` must not be empty")));
        }
        Ok(Some(SecretSource::Env {
            var: var.to_string(),
        }))
    } else if let Some(path) = file_path {
        if path.trim().is_empty() {
            return Err(OffrigError::Cli(format!("`{file_flag}` must not be empty")));
        }
        Ok(Some(SecretSource::File {
            path: path.to_string(),
        }))
    } else {
        Ok(None)
    }
}

#[derive(Clone, Copy)]
enum FlagGroup {
    CloudflareExclusive,
    CloudflareOnly,
    ModalOnly,
    HostedOnly,
    VercelOnly,
    InstaVmOnly,
    E2bOnly,
    DaytonaOnly,
    BoatOnly,
}

fn reject_single_provider_flags(
    provider: &str,
    owner: &str,
    flags: &[(&str, bool)],
) -> Result<(), OffrigError> {
    for &(flag, present) in flags {
        if present {
            return Err(OffrigError::Cli(format!(
                "`--{flag}` is only valid with `--provider {owner}`, not `{provider}`"
            )));
        }
    }
    Ok(())
}

fn reject_only_flags(
    args: &RigAddArgs,
    provider: &str,
    group: FlagGroup,
) -> Result<(), OffrigError> {
    match group {
        FlagGroup::CloudflareExclusive => {
            reject_single_provider_flags(provider, "cloudflare", &[("url", args.url.is_some())])?;
            if args.cf_access_client_id_env.is_some()
                || args.cf_access_client_id_file.is_some()
                || args.cf_access_client_secret_env.is_some()
                || args.cf_access_client_secret_file.is_some()
            {
                return Err(OffrigError::Cli(format!(
                    "`--cf-access-client-*` flags are only valid with `--provider cloudflare`, not `{provider}`"
                )));
            }
            reject_single_provider_flags(
                provider,
                "cloudflare",
                &[("default-disk-mib", args.default_disk_mib.is_some())],
            )
        }
        FlagGroup::CloudflareOnly => {
            reject_only_flags(args, provider, FlagGroup::CloudflareExclusive)?;
            if args.token_env.is_some() || args.token_file.is_some() {
                return Err(OffrigError::Cli(format!(
                    "`--token-env` / `--token-file` are only valid with `--provider cloudflare`, `--provider sprites`, or `--provider vercel`, not `{provider}`"
                )));
            }
            Ok(())
        }
        FlagGroup::ModalOnly => {
            reject_single_provider_flags(
                provider,
                "modal",
                &[
                    ("app", args.app.is_some()),
                    ("modal-environment", args.modal_environment.is_some()),
                    ("profile", args.profile.is_some()),
                    ("server-url", args.server_url.is_some()),
                ],
            )?;
            if args.token_id_env.is_some()
                || args.token_id_file.is_some()
                || args.token_secret_env.is_some()
                || args.token_secret_file.is_some()
            {
                return Err(OffrigError::Cli(format!(
                    "`--token-id-*` / `--token-secret-*` flags are only valid with `--provider modal`, not `{provider}`"
                )));
            }
            reject_single_provider_flags(
                provider,
                "modal",
                &[
                    ("runtime", args.runtime.is_some()),
                    ("gpu", !args.gpu.is_empty()),
                ],
            )?;
            if !args.region.is_empty() && provider != "vercel" {
                return Err(OffrigError::Cli(format!(
                    "`--region` is only valid with `--provider modal` or `--provider vercel`, not `{provider}`"
                )));
            }
            if args.arch.is_some() && provider != "vercel" {
                return Err(OffrigError::Cli(format!(
                    "`--arch` is only valid with `--provider modal` or `--provider vercel`, not `{provider}`"
                )));
            }
            reject_single_provider_flags(
                provider,
                "modal",
                &[("snapshot-ttl-days", args.snapshot_ttl_days.is_some())],
            )
        }
        FlagGroup::HostedOnly => {
            if args.api_key_env.is_some() || args.api_key_file.is_some() {
                return Err(OffrigError::Cli(format!(
                    "`--api-key-env` / `--api-key-file` are only valid with `--provider daytona`, `boat`, `e2b`, or `instavm`, not `{provider}`"
                )));
            }
            if args.api_url.is_some() {
                return Err(OffrigError::Cli(format!(
                    "`--api-url` is only valid with `--provider daytona`, `boat`, `e2b`, `sprites`, `instavm`, or `vercel`, not `{provider}`"
                )));
            }
            reject_only_flags(args, provider, FlagGroup::DaytonaOnly)?;
            reject_only_flags(args, provider, FlagGroup::BoatOnly)?;
            reject_only_flags(args, provider, FlagGroup::E2bOnly)?;
            reject_only_flags(args, provider, FlagGroup::InstaVmOnly)?;
            reject_only_flags(args, provider, FlagGroup::VercelOnly)
        }
        FlagGroup::VercelOnly => reject_single_provider_flags(
            provider,
            "vercel",
            &[
                ("project", args.project.is_some()),
                ("team", args.team.is_some()),
                ("base-image", args.base_image.is_some()),
                (
                    "snapshot-expiration-days",
                    args.snapshot_expiration_days.is_some(),
                ),
            ],
        ),
        FlagGroup::InstaVmOnly => reject_single_provider_flags(
            provider,
            "instavm",
            &[("ssh-host", args.ssh_host.is_some())],
        ),
        FlagGroup::E2bOnly => reject_single_provider_flags(
            provider,
            "e2b",
            &[
                ("domain", args.domain.is_some()),
                ("sandbox-url", args.sandbox_url.is_some()),
                (
                    "paused-retention-days",
                    args.paused_retention_days.is_some(),
                ),
            ],
        ),
        FlagGroup::DaytonaOnly => reject_single_provider_flags(
            provider,
            "daytona",
            &[
                ("target", args.target.is_some()),
                ("auto-stop-minutes", args.auto_stop_minutes.is_some()),
                ("auto-archive-days", args.auto_archive_days.is_some()),
            ],
        ),
        FlagGroup::BoatOnly => reject_single_provider_flags(
            provider,
            "boat",
            &[
                ("org", args.org.is_some()),
                ("machine-type", args.machine_type.is_some()),
                ("no-env", args.no_env.is_some()),
            ],
        ),
    }
}

fn reject_host_flag(args: &RigAddArgs) -> Result<(), OffrigError> {
    if args.host.is_some() {
        return Err(OffrigError::Cli(
            "`--host` is only valid with `--provider ssh`".to_string(),
        ));
    }
    Ok(())
}

fn reject_non_ssh_flags(args: &RigAddArgs, provider: &str) -> Result<(), OffrigError> {
    reject_host_flag(args)?;
    if args.socket.is_some() {
        return Err(OffrigError::Cli(
            "`--socket` is only valid with `--provider local` or `--provider ssh`".to_string(),
        ));
    }
    if args.allow_host_docker {
        return Err(OffrigError::Cli(format!(
            "`--allow-host-docker` is not valid with `--provider {provider}`"
        )));
    }
    Ok(())
}

fn reject_api_key_flags_for_token_provider(
    args: &RigAddArgs,
    provider: &str,
) -> Result<(), OffrigError> {
    if args.api_key_env.is_some() || args.api_key_file.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--api-key-env` / `--api-key-file` are only valid with `--provider daytona`, `boat`, `e2b`, or `instavm` (use `--token-env` or `--token-file` for `--provider {provider}`)"
        )));
    }
    Ok(())
}

fn parse_optional_arg<T>(
    raw: Option<&str>,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Result<Option<T>, OffrigError> {
    match raw {
        Some(value) => parse(value).map(Some).map_err(OffrigError::Config),
        None => Ok(None),
    }
}

fn format_probe_note(caps: &crate::provider::RigCapabilities, via: Option<&str>) -> String {
    let base = format!(
        "Probed {} {} ({})",
        caps.runtime_kind.as_str(),
        caps.runtime_version.as_deref().unwrap_or("unknown"),
        caps.arch.as_str()
    );
    match via {
        Some(sock) => format!("{base} via {sock}"),
        None => base,
    }
}

/// Execute `offrig rig status` and return its structured `schema_version: 1` envelope
/// plus exit code (`0` if all probed Rigs are reachable, `125` otherwise).
pub async fn execute_rig_status_envelope(
    config_path: &Path,
    name: Option<&str>,
    all: bool,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> Result<(RigStatusEnvelope, u8), OffrigError> {
    let cfg = load_user_config_allowing_missing(config_path)?;
    build_rig_status_envelope(&cfg, name, all, runtime_env, ssh_bin, state_dir).await
}

async fn build_rig_status_envelope(
    cfg: &ResolvedConfig,
    name: Option<&str>,
    all: bool,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> Result<(RigStatusEnvelope, u8), OffrigError> {
    let default_rig = cfg
        .default_rig
        .clone()
        .unwrap_or_else(|| "local".to_string());
    let mut entries = Vec::new();
    let mut all_reachable = true;

    if all {
        let selected_rigs: Vec<RigConfig> =
            collect_all_rigs(cfg).into_iter().map(|(r, _)| r).collect();
        let configured_names: std::collections::HashSet<String> =
            selected_rigs.iter().map(|r| r.name.clone()).collect();
        for rig in selected_rigs {
            let is_default = rig.name == default_rig;
            let entry =
                probe_single_rig_status(&rig, is_default, runtime_env, ssh_bin, state_dir).await;
            if !entry.reachable {
                all_reachable = false;
            }
            entries.push(entry);
        }
        if let Some(dir) = state_dir {
            for rig_name in discover_managed_gateway_rigs(dir) {
                if !configured_names.contains(&rig_name)
                    && let Some(entry) = build_unconfigured_managed_gateway_status_entry(
                        dir,
                        &rig_name,
                        rig_name == default_rig,
                    )
                {
                    all_reachable = false;
                    entries.push(entry);
                }
            }
        }
    } else {
        let rig_name = name.unwrap_or(default_rig.as_str());
        match cfg.resolve_rig(rig_name) {
            Ok(rig) => {
                let is_default = rig.name == default_rig;
                let entry =
                    probe_single_rig_status(&rig, is_default, runtime_env, ssh_bin, state_dir)
                        .await;
                if !entry.reachable {
                    all_reachable = false;
                }
                entries.push(entry);
            }
            Err(err) => {
                if let Some(dir) = state_dir
                    && let Some(entry) = build_unconfigured_managed_gateway_status_entry(
                        dir,
                        rig_name,
                        rig_name == default_rig,
                    )
                {
                    all_reachable = false;
                    entries.push(entry);
                } else {
                    return Err(err);
                }
            }
        }
    }

    let exit_code = if all_reachable { 0 } else { 125 };
    Ok((
        RigStatusEnvelope {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            rigs: entries,
        },
        exit_code,
    ))
}

async fn run_rig_status(
    cfg: &ResolvedConfig,
    name: Option<&str>,
    all: bool,
    json: bool,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> Result<RigCommandOutcome, OffrigError> {
    let (env, exit_code) =
        build_rig_status_envelope(cfg, name, all, runtime_env, ssh_bin, state_dir).await?;
    if json {
        let text = serde_json::to_string_pretty(&env)
            .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
        return Ok(RigCommandOutcome {
            output: format!("{text}\n"),
            exit_code,
        });
    }

    let entries = env.rigs;

    let mut out = String::new();
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let default_tag = if e.is_default { " (default)" } else { "" };
        out.push_str(&format!("Rig:         {}{default_tag}\n", e.name));
        out.push_str(&format!("Provider:    {}\n", e.provider));
        out.push_str(&format!("Endpoint:    {}\n", e.endpoint));
        out.push_str(&format!(
            "Reachable:   {}{}\n",
            if e.reachable { "yes" } else { "no" },
            e.latency_ms
                .map(|ms| format!(" ({ms} ms)"))
                .unwrap_or_default()
        ));
        if let Some(arch) = e.arch {
            out.push_str(&format!("Arch:        {}\n", arch.as_str()));
        }
        if let Some(kind) = e.runtime_kind {
            let rootless_str = match e.rootless {
                Some(true) => " [rootless]",
                Some(false) => "",
                None => "",
            };
            out.push_str(&format!(
                "Runtime:     {} {}{rootless_str}\n",
                kind.as_str(),
                e.runtime_version.as_deref().unwrap_or("-")
            ));
        }
        if let (Some(dind), Some(hd)) = (e.supports_dind, e.supports_host_docker) {
            out.push_str(&format!(
                "Docker:      dind={} host={} (allow_host_docker={})\n",
                if dind { "supported" } else { "unsupported" },
                if hd { "supported" } else { "unsupported" },
                e.allow_host_docker
            ));
        }
        if let (Some(sb), Some(sn)) = (e.sandboxes, e.snapshots) {
            out.push_str(&format_managed_status_line(sb, e.ephemeral_sandboxes, sn));
        }
        if let Some(ref gw) = e.managed_gateway {
            out.push_str(&gw.format_status_line(&e.name));
        }
        if let Some(ref err) = e.error {
            out.push_str(&format!("Error:       {err}\n"));
        }
    }
    Ok(RigCommandOutcome {
        output: out,
        exit_code,
    })
}

async fn probe_single_rig_status(
    rig: &RigConfig,
    is_default: bool,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> RigStatusEntry {
    let managed_gateway = state_dir.and_then(|dir| inspect_managed_gateway_status(dir, &rig.name));
    let base_entry = |error: Option<String>| RigStatusEntry {
        name: rig.name.clone(),
        provider: rig.provider_kind().to_string(),
        endpoint: rig.endpoint_summary(),
        is_default,
        reachable: false,
        latency_ms: None,
        arch: None,
        runtime_kind: None,
        runtime_version: None,
        rootless: None,
        supports_dind: None,
        supports_host_docker: None,
        supports_resize: None,
        allow_host_docker: rig.allow_host_docker,
        max_cpu: None,
        max_memory_mib: None,
        max_disk_mib: None,
        sandboxes: None,
        ephemeral_sandboxes: None,
        snapshots: None,
        managed_gateway: managed_gateway.clone(),
        error,
    };

    let started = Instant::now();
    let provider: Arc<dyn Provider> =
        match build_provider_for_rig_with_ssh_bin(rig, runtime_env, Some(ssh_bin)).await {
            Ok(p) => p,
            Err(err) => return base_entry(Some(err.to_string())),
        };

    let caps = match provider.probe().await {
        Ok(c) => c,
        Err(err) => return base_entry(Some(err.to_string())),
    };
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (sandboxes, ephemeral_sandboxes) = match provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
    {
        Ok(list) => {
            let persistent = list
                .iter()
                .filter(|s| s.kind == SandboxKind::Sandbox)
                .count();
            let ephemeral = list.len().saturating_sub(persistent);
            (Some(persistent), Some(ephemeral))
        }
        Err(_) => (None, None),
    };
    let snapshots = provider
        .list_snapshots(&SnapshotFilter {
            include_intermediate: false,
            ..Default::default()
        })
        .await
        .ok()
        .map(|v| v.len());

    RigStatusEntry {
        name: rig.name.clone(),
        provider: rig.provider_kind().to_string(),
        endpoint: rig.endpoint_summary(),
        is_default,
        reachable: true,
        latency_ms: Some(latency_ms),
        arch: Some(caps.arch),
        runtime_kind: Some(caps.runtime_kind),
        runtime_version: caps.runtime_version,
        rootless: caps.rootless,
        supports_dind: Some(caps.supports_dind),
        supports_host_docker: Some(caps.supports_host_docker),
        supports_resize: Some(caps.supports_resize),
        allow_host_docker: rig.allow_host_docker,
        max_cpu: caps.max_cpu,
        max_memory_mib: caps.max_memory_mib,
        max_disk_mib: caps.max_disk_mib,
        sandboxes,
        ephemeral_sandboxes,
        snapshots,
        managed_gateway,
        error: None,
    }
}

fn build_unconfigured_managed_gateway_status_entry(
    state_dir: &Path,
    rig_name: &str,
    is_default: bool,
) -> Option<RigStatusEntry> {
    let diag = inspect_unconfigured_managed_gateway(state_dir, rig_name)?;
    Some(RigStatusEntry {
        name: rig_name.to_string(),
        provider: diag.provider,
        endpoint: diag.endpoint,
        is_default,
        reachable: false,
        latency_ms: None,
        arch: None,
        runtime_kind: None,
        runtime_version: None,
        rootless: None,
        supports_dind: None,
        supports_host_docker: None,
        supports_resize: None,
        allow_host_docker: false,
        max_cpu: None,
        max_memory_mib: None,
        max_disk_mib: None,
        sandboxes: None,
        ephemeral_sandboxes: None,
        snapshots: None,
        managed_gateway: diag.managed_gateway,
        error: Some(diag.status_error),
    })
}

fn push_skipped_unconfigured_rig_checks(checks: &mut Vec<DoctorCheck>, skip_detail: &str) {
    for id in [
        "provider_supported",
        "ssh_binary",
        "ssh_connectivity",
        "ssh_socket_tunnel",
        "daemon_reachable",
        "arch_supported",
        "worker_sidecar",
        "docker_modes",
        "runtime_compatibility",
    ] {
        checks.push(DoctorCheck {
            id: id.to_string(),
            status: DoctorCheckStatus::Warn,
            detail: skip_detail.to_string(),
            hint: None,
        });
    }
}

/// Build a diagnostic report for an unconfigured Rig that still has managed Gateway WAL
/// state on disk (for example `InterruptedDeploy`, `OrphanedPendingToken`, `MissingRigConfig`,
/// or `PartialDestroy` after `offrig rig rm`). Returns `None` when no managed WAL exists.
pub fn diagnose_unconfigured_managed_gateway_rig(
    rig_name: &str,
    state_dir: &Path,
) -> Option<RigDoctorReport> {
    let diag = inspect_unconfigured_managed_gateway(state_dir, rig_name)?;
    let mut checks = Vec::with_capacity(11);
    checks.push(DoctorCheck {
        id: "config_valid".to_string(),
        status: DoctorCheckStatus::Warn,
        detail: format!("`[rigs.{rig_name}]` is not registered in config.toml"),
        hint: diag.doctor_check.hint.clone(),
    });
    push_skipped_unconfigured_rig_checks(
        &mut checks,
        "skipped (Rig is not registered in config.toml)",
    );
    checks.push(diag.doctor_check);
    Some(RigDoctorReport::from_checks(
        rig_name.to_string(),
        diag.provider,
        diag.endpoint,
        checks,
    ))
}

/// Produce the 10-check failure report for a dangling `default_rig` reference.
pub fn diagnose_dangling_default_rig(rig_name: &str) -> RigDoctorReport {
    let mut checks = Vec::with_capacity(10);
    checks.push(DoctorCheck {
        id: "config_valid".to_string(),
        status: DoctorCheckStatus::Fail,
        detail: format!("`default_rig = \"{rig_name}\"` points to an unconfigured Rig"),
        hint: Some(format!(
            "Run `offrig rig default local` or `offrig rig add {rig_name} ...`."
        )),
    });
    push_skipped_unconfigured_rig_checks(&mut checks, "skipped (default Rig is not configured)");
    RigDoctorReport::from_checks(
        rig_name.to_string(),
        "unknown".to_string(),
        "-".to_string(),
        checks,
    )
}

async fn run_rig_doctor(
    cfg: &ResolvedConfig,
    name: Option<&str>,
    json: bool,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> Result<RigCommandOutcome, OffrigError> {
    let default_rig = cfg
        .default_rig
        .clone()
        .unwrap_or_else(|| "local".to_string());
    let rig_name = name.unwrap_or(default_rig.as_str());

    // Keep dangling `default_rig` and unconfigured managed Gateway WAL states diagnostic-friendly
    // in `rig doctor` instead of aborting with a bare unknown-Rig error.
    let report = match cfg.resolve_rig(rig_name) {
        Ok(rig) => diagnose_rig_with_state_dir(cfg, &rig, runtime_env, ssh_bin, state_dir).await?,
        Err(err) => {
            if let Some(dir) = state_dir
                && let Some(report) = diagnose_unconfigured_managed_gateway_rig(rig_name, dir)
            {
                report
            } else if name.is_none() {
                diagnose_dangling_default_rig(rig_name)
            } else {
                return Err(err);
            }
        }
    };
    finish_doctor_report(report, json)
}

async fn push_keygen_ssh_binary_check(
    checks: &mut Vec<DoctorCheck>,
    ssh_bin: &str,
    provider: &str,
) {
    let keygen_bin = resolve_ssh_keygen_bin();
    match (
        check_ssh_binary(ssh_bin).await,
        check_ssh_keygen_binary(&keygen_bin).await,
    ) {
        (Ok(ver), Ok(kg)) => checks.push(DoctorCheck {
            id: "ssh_binary".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!("{ver} (ssh-keygen: {kg})"),
            hint: None,
        }),
        (Err(err), _) => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err,
                hint: Some(format!(
                    "Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN` (required for {provider} Worker streams)."
                )),
            });
        }
        (Ok(_), Err(err)) => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err,
                hint: Some(format!(
                    "Install `ssh-keygen` or set `OFFRIG_SSH_KEYGEN_BIN` (required to generate {provider}'s isolated ed25519 keypair)."
                )),
            });
        }
    }
}

fn push_not_required_ssh_checks(
    checks: &mut Vec<DoctorCheck>,
    detail: &str,
    ssh_binary_detail: Option<&str>,
) {
    let binary_detail = ssh_binary_detail.unwrap_or(detail);
    for (id, detail) in [
        ("ssh_binary", binary_detail),
        ("ssh_connectivity", detail),
        ("ssh_socket_tunnel", detail),
    ] {
        checks.push(DoctorCheck {
            id: id.to_string(),
            status: DoctorCheckStatus::Pass,
            detail: detail.to_string(),
            hint: None,
        });
    }
}

/// Run the canonical 10-check diagnostic suite for a single **Rig** (shared between
/// `offrig rig doctor` and top-level `offrig doctor`).
pub async fn diagnose_rig(
    cfg: &ResolvedConfig,
    rig: &RigConfig,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
) -> Result<RigDoctorReport, OffrigError> {
    let state_dir = resolve_state_dir().ok();
    diagnose_rig_with_state_dir(cfg, rig, runtime_env, ssh_bin, state_dir.as_deref()).await
}

/// Injectable variant of [`diagnose_rig`] accepting an explicit managed-Gateway `state_dir`.
pub async fn diagnose_rig_with_state_dir(
    cfg: &ResolvedConfig,
    rig: &RigConfig,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    state_dir: Option<&Path>,
) -> Result<RigDoctorReport, OffrigError> {
    let probe_timeout = ssh_probe_timeout()?;
    let mut checks: Vec<DoctorCheck> = Vec::with_capacity(10);

    // 1. config_valid (flags dangling default_rig as a warning).
    if let Some(ref def) = cfg.default_rig
        && def != "local"
        && !cfg.rigs.contains_key(def)
    {
        checks.push(DoctorCheck {
            id: "config_valid".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!("`default_rig = \"{def}\"` points to an unconfigured Rig"),
            hint: Some("Run `offrig rig default local` or add the missing Rig.".to_string()),
        });
    } else {
        checks.push(DoctorCheck {
            id: "config_valid".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!("Rig `{}` configuration is valid", rig.name),
            hint: None,
        });
    }

    // 2. provider_supported
    checks.push(DoctorCheck {
        id: "provider_supported".to_string(),
        status: DoctorCheckStatus::Pass,
        detail: format!("provider `{}` is supported", rig.provider_kind()),
        hint: None,
    });

    // 3–5. SSH checks (`ssh_binary`, `ssh_connectivity`, `ssh_socket_tunnel`)
    let mut ssh_ready = true;
    match &rig.provider {
        RigProviderConfig::Ssh { host, socket } => {
            match check_ssh_binary(ssh_bin).await {
                Ok(ver) => checks.push(DoctorCheck {
                    id: "ssh_binary".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: ver,
                    hint: None,
                }),
                Err(err) => {
                    ssh_ready = false;
                    checks.push(DoctorCheck {
                        id: "ssh_binary".to_string(),
                        status: DoctorCheckStatus::Fail,
                        detail: err,
                        hint: Some(
                            "Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN`.".to_string(),
                        ),
                    });
                }
            }

            if ssh_ready {
                match check_ssh_connectivity(ssh_bin, host, probe_timeout).await {
                    Ok(()) => checks.push(DoctorCheck {
                        id: "ssh_connectivity".to_string(),
                        status: DoctorCheckStatus::Pass,
                        detail: format!("authenticated to `{host}` in BatchMode"),
                        hint: None,
                    }),
                    Err(err) => {
                        ssh_ready = false;
                        checks.push(DoctorCheck {
                            id: "ssh_connectivity".to_string(),
                            status: DoctorCheckStatus::Fail,
                            detail: err,
                            hint: Some(format!("Test interactively with `ssh {host} true`.")),
                        });
                    }
                }
            } else {
                checks.push(DoctorCheck {
                    id: "ssh_connectivity".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: "skipped because `ssh_binary` failed".to_string(),
                    hint: None,
                });
            }

            let eff_sock = socket.as_deref().unwrap_or(DEFAULT_SSH_DOCKER_SOCKET);
            if ssh_ready {
                match probe_ssh_socket_tunnel(ssh_bin, host, eff_sock, probe_timeout).await {
                    Ok(()) => checks.push(DoctorCheck {
                        id: "ssh_socket_tunnel".to_string(),
                        status: DoctorCheckStatus::Pass,
                        detail: format!("OpenSSH `-W {eff_sock}` tunnel responded to /_ping"),
                        hint: None,
                    }),
                    Err(err) => {
                        ssh_ready = false;
                        checks.push(DoctorCheck {
                            id: "ssh_socket_tunnel".to_string(),
                            status: DoctorCheckStatus::Fail,
                            detail: err,
                            hint: Some(format!(
                                "Verify `AllowStreamLocalForwarding yes` and `{eff_sock}` permissions on `{host}`."
                            )),
                        });
                    }
                }
            } else {
                checks.push(DoctorCheck {
                    id: "ssh_socket_tunnel".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!("skipped because SSH connectivity to `{host}` failed"),
                    hint: None,
                });
            }
        }
        RigProviderConfig::Daytona { .. } => {
            match check_ssh_binary(ssh_bin).await {
                Ok(ver) => checks.push(DoctorCheck {
                    id: "ssh_binary".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: ver,
                    hint: None,
                }),
                Err(err) => {
                    checks.push(DoctorCheck {
                        id: "ssh_binary".to_string(),
                        status: DoctorCheckStatus::Fail,
                        detail: err,
                        hint: Some(
                            "Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN` (required for Daytona Worker streams)."
                                .to_string(),
                        ),
                    });
                }
            }
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail:
                    "not pre-tested for daytona (uses ephemeral per-Sandbox SSH gateway tokens)"
                        .to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for daytona Rig (uses REST API + SSH gateway)".to_string(),
                hint: None,
            });
        }
        RigProviderConfig::Boat { .. } => {
            push_keygen_ssh_binary_check(&mut checks, ssh_bin, "Boat").await;
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not pre-tested for boat (authorizes offrig's managed ed25519 key per Sandbox via POST /sshkey)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail:
                    "not required for boat Rig (uses REST API v1 + per-Sandbox SSH Worker stream)"
                        .to_string(),
                hint: None,
            });
        }
        RigProviderConfig::Cloudflare { .. } => {
            push_not_required_ssh_checks(
                &mut checks,
                "not required for cloudflare Rig (uses HTTPS REST + WebSocket)",
                None,
            );
        }
        RigProviderConfig::Modal { .. } => {
            push_not_required_ssh_checks(
                &mut checks,
                "not required for modal Rig (uses gRPC + Task Command Router)",
                None,
            );
        }
        RigProviderConfig::E2b { .. } => {
            push_not_required_ssh_checks(
                &mut checks,
                "not required for e2b Rig (uses HTTPS REST + envd Connect-RPC)",
                None,
            );
        }
        RigProviderConfig::Sprites { .. } => {
            push_not_required_ssh_checks(
                &mut checks,
                "not required for sprites Rig (uses HTTPS REST + WebSocket)",
                None,
            );
        }
        RigProviderConfig::InstaVm { .. } => {
            push_keygen_ssh_binary_check(&mut checks, ssh_bin, "InstaVM").await;
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not pre-tested for instavm (registers offrig's managed ed25519 key via POST /v1/ssh-keys and connects over instavm.dev)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail:
                    "not required for instavm Rig (uses HTTPS REST + OpenSSH exec Worker stream)"
                        .to_string(),
                hint: None,
            });
        }
        RigProviderConfig::Vercel { .. } => {
            push_not_required_ssh_checks(
                &mut checks,
                "not required for vercel Rig",
                Some(
                    "not required for vercel Rig (uses HTTPS REST + interactive WebSocket Worker stream)",
                ),
            );
        }
        RigProviderConfig::Local { .. } => {
            push_not_required_ssh_checks(&mut checks, "not required for local Rig", None);
        }
    }

    // 6. daemon_reachable
    let mut provider_diag = ProviderDiagnostics::default();
    let caps_res = if ssh_ready {
        match build_provider_for_rig_with_ssh_bin(rig, runtime_env, Some(ssh_bin)).await {
            Ok(p) => {
                let t0 = Instant::now();
                match p.probe().await {
                    Ok(c) => {
                        let ms = t0.elapsed().as_millis();
                        if let Ok(diag) = p.diagnose_runtime().await {
                            provider_diag = diag;
                        }
                        Ok((c, ms))
                    }
                    Err(err) => Err(err.to_string()),
                }
            }
            Err(err) => Err(err.to_string()),
        }
    } else {
        Err("skipped because SSH tunnel checks failed".to_string())
    };

    let caps = match caps_res {
        Ok((c, ms)) => {
            if let Some((reason_detail, reason_hint)) = provider_diag.start_blocked.take() {
                checks.push(DoctorCheck {
                    id: "daemon_reachable".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!(
                        "{} reachable in {ms} ms, but {reason_detail}",
                        c.runtime_kind.as_str()
                    ),
                    hint: reason_hint,
                });
            } else {
                checks.push(DoctorCheck {
                    id: "daemon_reachable".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: format!(
                        "{} {} reachable in {ms} ms",
                        c.runtime_kind.as_str(),
                        c.runtime_version.as_deref().unwrap_or("unknown")
                    ),
                    hint: None,
                });
            }
            Some(c)
        }
        Err(err) => {
            let hint = match &rig.provider {
                RigProviderConfig::Daytona { .. } => {
                    "Verify your Daytona API key (`DAYTONA_API_KEY` or `[rigs.<name>].api_key`), `api_url`, and `target`."
                }
                RigProviderConfig::Boat { .. } => {
                    "Verify your Boat API key (`BOAT_API_KEY` or `[rigs.<name>].api_key`), `api_url`, and `org`."
                }
                RigProviderConfig::Cloudflare { .. } => {
                    "Verify your Cloudflare Gateway `url`, bearer token (`OFFRIG_CLOUDFLARE_TOKEN` or `[rigs.<name>].token`), and optional Cloudflare Access credentials."
                }
                RigProviderConfig::Modal { .. } => {
                    "Verify your Modal credentials (`MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET`, `[rigs.<name>].token_id`/`token_secret`, or `~/.modal.toml`), `modal_environment`, and `server_url`."
                }
                RigProviderConfig::E2b { .. } => {
                    "Verify your E2B API key (`E2B_API_KEY` or `[rigs.<name>].api_key`), `domain`, `api_url`, and `sandbox_url`."
                }
                RigProviderConfig::Sprites { .. } => {
                    "Verify your Fly Sprites API token (`SPRITES_TOKEN` or `[rigs.<name>].token`; create one at https://sprites.dev/account) and optional `api_url`."
                }
                RigProviderConfig::InstaVm { .. } => {
                    "Verify your InstaVM API key (`INSTAVM_API_KEY` or `[rigs.<name>].api_key`), optional `api_url`, and `ssh_host`."
                }
                RigProviderConfig::Vercel { .. } => {
                    "Verify your Vercel bearer token (`OFFRIG_VERCEL_TOKEN`, `VERCEL_TOKEN`, `VERCEL_OIDC_TOKEN`, or `[rigs.<name>].token`), `project`, `team`, `region`, and optional `api_url`."
                }
                RigProviderConfig::Local { .. } | RigProviderConfig::Ssh { .. } => {
                    "Ensure Docker/Podman is running and accessible at the configured endpoint."
                }
            };
            checks.push(DoctorCheck {
                id: "daemon_reachable".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err,
                hint: Some(hint.to_string()),
            });
            None
        }
    };

    // 7. arch_supported
    match &caps {
        Some(c) => checks.push(DoctorCheck {
            id: "arch_supported".to_string(),
            status: DoctorCheckStatus::Pass,
            detail: format!("supported Linux architecture `{}`", c.arch.as_str()),
            hint: None,
        }),
        None => checks.push(DoctorCheck {
            id: "arch_supported".to_string(),
            status: DoctorCheckStatus::Fail,
            detail: "cannot determine Rig architecture while daemon is unreachable".to_string(),
            hint: None,
        }),
    }

    // 8. worker_sidecar
    match &caps {
        Some(c) => match WorkerSidecarLocator.locate_detailed(c.arch) {
            Ok(sc) => checks.push(DoctorCheck {
                id: "worker_sidecar".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: format!(
                    "found offrigd for {} ({} bytes)",
                    c.arch.musl_triple(),
                    sc.bytes.len()
                ),
                hint: None,
            }),
            Err(err @ SidecarLocateError::ChecksumFailure(_)) => checks.push(DoctorCheck {
                id: "worker_sidecar".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: Some(
                    "Reinstall `offrig` or regenerate `offrigd.sha256` beside the sidecar binary."
                        .to_string(),
                ),
            }),
            Err(err @ SidecarLocateError::InvalidBinary(_)) => checks.push(DoctorCheck {
                id: "worker_sidecar".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: Some(format!(
                    "Ensure `OFFRIG_WORKER_BIN` points to a valid Linux {} `offrigd` binary.",
                    c.arch.as_str()
                )),
            }),
            Err(SidecarLocateError::Missing(msg)) => checks.push(DoctorCheck {
                id: "worker_sidecar".to_string(),
                status: DoctorCheckStatus::Warn,
                detail: msg,
                hint: Some(format!(
                    "Build `cargo build --release -p offrigd --target {}` or set `OFFRIG_WORKER_BIN`.",
                    c.arch.musl_triple()
                )),
            }),
        },
        None => checks.push(DoctorCheck {
            id: "worker_sidecar".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: "skipped while daemon architecture is unknown".to_string(),
            hint: None,
        }),
    }

    // 9. docker_modes
    match &caps {
        Some(c) => {
            let mut parts = Vec::new();
            parts.push(if c.supports_dind {
                "dind=supported".to_string()
            } else if c.runtime_kind == ContainerRuntimeKind::Modal {
                "dind=unsupported (gvisor)".to_string()
            } else {
                "dind=unsupported (rootless)".to_string()
            });
            parts.push(if !c.supports_host_docker {
                if matches!(
                    c.runtime_kind,
                    ContainerRuntimeKind::Daytona
                        | ContainerRuntimeKind::Cloudflare
                        | ContainerRuntimeKind::Modal
                        | ContainerRuntimeKind::Sprites
                ) {
                    "host=unsupported (hosted cloud Sandbox)".to_string()
                } else if c.runtime_kind == ContainerRuntimeKind::Boat {
                    "host=unsupported (hosted KVM VM; uses VM-native Docker for dind)".to_string()
                } else if matches!(
                    c.runtime_kind,
                    ContainerRuntimeKind::E2b
                        | ContainerRuntimeKind::InstaVm
                        | ContainerRuntimeKind::Vercel
                ) {
                    "host=unsupported (hosted Firecracker microVM; uses VM-native Docker for dind)"
                        .to_string()
                } else {
                    "host=unsupported (non-Unix transport)".to_string()
                }
            } else if rig.allow_host_docker {
                "host=enabled (allow_host_docker=true)".to_string()
            } else {
                "host=available (disabled until allow_host_docker=true)".to_string()
            });
            let status = if !c.supports_dind && !rig.allow_host_docker {
                DoctorCheckStatus::Warn
            } else {
                DoctorCheckStatus::Pass
            };
            let hint = if !c.supports_dind {
                if c.runtime_kind == ContainerRuntimeKind::Modal {
                    Some(
                        "Modal gVisor Sandboxes cannot run Docker-in-Docker; set `runtime = \"vm\"` on this Rig if you need `run.docker = \"dind\"`.".to_string(),
                    )
                } else {
                    Some(
                        "Rootless runtimes cannot run privileged DinD; opt into `allow_host_docker = true` if you need `run.docker = \"host\"`.".to_string(),
                    )
                }
            } else {
                None
            };
            checks.push(DoctorCheck {
                id: "docker_modes".to_string(),
                status,
                detail: parts.join(", "),
                hint,
            });
        }
        None => checks.push(DoctorCheck {
            id: "docker_modes".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: "skipped while daemon is unreachable".to_string(),
            hint: None,
        }),
    }

    // 10. runtime_compatibility
    match &caps {
        Some(c) => {
            if let Some((is_warn, detail, hint)) = provider_diag.compatibility_note.take() {
                checks.push(DoctorCheck {
                    id: "runtime_compatibility".to_string(),
                    status: if is_warn {
                        DoctorCheckStatus::Warn
                    } else {
                        DoctorCheckStatus::Pass
                    },
                    detail,
                    hint,
                });
            } else if matches!(
                c.runtime_kind,
                ContainerRuntimeKind::Daytona
                    | ContainerRuntimeKind::Cloudflare
                    | ContainerRuntimeKind::Modal
            ) {
                let live_snap = if c.supports_live_snapshot {
                    "yes"
                } else {
                    "no"
                };
                let resize = if c.supports_resize { "yes" } else { "no" };
                let resize_note = if c.supports_resize {
                    String::new()
                } else {
                    "; use `offrig sandbox reset` to change resources".to_string()
                };
                checks.push(DoctorCheck {
                    id: "runtime_compatibility".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: format!(
                        "{} hosted container runtime (live_snapshot={live_snap}, resize={resize}{resize_note})",
                        c.runtime_kind.as_str()
                    ),
                    hint: None,
                });
            } else if c.runtime_kind == ContainerRuntimeKind::Podman && c.rootless == Some(true) {
                checks.push(DoctorCheck {
                    id: "runtime_compatibility".to_string(),
                    status: DoctorCheckStatus::Warn,
                    detail: "rootless Podman detected (DinD unsupported; live resize requires cgroup v2 delegation)".to_string(),
                    hint: Some("Use `docker = \"off\"` or `docker = \"host\"` (with `allow_host_docker = true`).".to_string()),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "runtime_compatibility".to_string(),
                    status: DoctorCheckStatus::Pass,
                    detail: format!(
                        "{} {} ({})",
                        c.runtime_kind.as_str(),
                        c.runtime_version.as_deref().unwrap_or("unknown"),
                        if c.rootless == Some(true) {
                            "rootless"
                        } else {
                            "rootful"
                        }
                    ),
                    hint: None,
                });
            }
        }
        None => checks.push(DoctorCheck {
            id: "runtime_compatibility".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: "skipped while daemon is unreachable".to_string(),
            hint: None,
        }),
    }

    // 11. managed_gateway (read-only, emitted ONLY when managed Gateway state exists for this Rig).
    if let Some(dir) = state_dir
        && let Some(check) =
            diagnose_managed_gateway(dir, rig, provider_diag.gateway_image_digest.as_deref())
    {
        checks.push(check);
    }

    Ok(RigDoctorReport::from_checks(
        rig.name.clone(),
        rig.provider_kind().to_string(),
        rig.endpoint_summary(),
        checks,
    ))
}

/// Format a [`RigDoctorReport`] section identically for `offrig rig doctor` and `offrig doctor`.
pub fn format_rig_doctor_section(report: &RigDoctorReport) -> String {
    let mut out = format!(
        "Rig doctor: {} ({}, {})\n",
        report.rig, report.provider, report.endpoint
    );
    for c in &report.checks {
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
    out
}

fn finish_doctor_report(
    report: RigDoctorReport,
    json: bool,
) -> Result<RigCommandOutcome, OffrigError> {
    let exit_code = if report.ok { 0 } else { 125 };

    if json {
        let env = report.into_envelope();
        let text = serde_json::to_string_pretty(&env)
            .map_err(|e| OffrigError::ReportFile(e.to_string()))?;
        return Ok(RigCommandOutcome {
            output: format!("{text}\n"),
            exit_code,
        });
    }

    let mut out = format_rig_doctor_section(&report);
    out.push_str(&format!(
        "Summary: {} pass, {} warn, {} fail\n",
        report.pass, report.warn, report.fail
    ));
    Ok(RigCommandOutcome {
        output: out,
        exit_code,
    })
}

fn format_managed_status_line(
    sandboxes: usize,
    ephemeral_sandboxes: Option<usize>,
    snapshots: usize,
) -> String {
    let eph_note = match ephemeral_sandboxes {
        Some(ep) if ep > 0 => format!(" (+{ep} ephemeral/builder)"),
        _ => String::new(),
    };
    format!("Managed:     {sandboxes} Sandbox(es){eph_note}, {snapshots} Snapshot(s)\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rig_status_managed_line_surfaces_ephemeral_and_builder_sandboxes() {
        assert_eq!(
            format_managed_status_line(2, Some(0), 3),
            "Managed:     2 Sandbox(es), 3 Snapshot(s)\n"
        );
        assert_eq!(
            format_managed_status_line(0, Some(2), 5),
            "Managed:     0 Sandbox(es) (+2 ephemeral/builder), 5 Snapshot(s)\n"
        );
        assert_eq!(
            format_managed_status_line(1, None, 1),
            "Managed:     1 Sandbox(es), 1 Snapshot(s)\n"
        );
    }
}
