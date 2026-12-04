//! `offrig rig <ls|add|rm|default|status|doctor>` subcommands and their
//! `schema_version: 1` JSON envelopes.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;

use crate::cli::{RigCommand, RigProviderArg};
use crate::config::rig_store::{remove_rig, set_default_rig, upsert_rig};
use crate::config::{
    BoatMachineType, DEFAULT_SSH_DOCKER_SOCKET, MAX_BOAT_IDLE_MINUTES, MAX_MODAL_IDLE_MINUTES,
    ModalRuntime, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
    normalize_boat_api_url, normalize_cloudflare_url, normalize_daytona_api_url,
    normalize_e2b_api_url, normalize_e2b_sandbox_url, normalize_instavm_api_url,
    normalize_modal_server_url, normalize_sprites_api_url, validate_boat_org,
    validate_cloudflare_default_disk_mib, validate_daytona_target, validate_e2b_domain,
    validate_e2b_idle_minutes, validate_e2b_paused_retention_days, validate_instavm_idle_minutes,
    validate_instavm_ssh_host, validate_modal_environment, validate_rig_name, validate_socket_path,
    validate_ssh_host,
};
use crate::daemon::client::best_effort_invalidate_sandbox;
use crate::deploy::cloudflare::CloudflareGatewayDeployer;
use crate::deploy::{
    DeployOutcome, DeployRequest, DestroyOutcome, DestroyRequest, GatewayDeployer,
    ManagedGatewayStatus, RotateTokenOutcome, RotateTokenRequest, UpgradeOutcome, UpgradeRequest,
    diagnose_managed_gateway, inspect_managed_gateway_status, load_gateway_state,
    resolve_state_dir,
};
use crate::error::OffrigError;
use crate::progress::{ProgressSink, StderrProgressSink};
use crate::provider::sidecar::{SidecarLocateError, WorkerSidecarLocator};
use crate::provider::{
    ContainerRuntimeKind, Provider, ProviderDiagnostics, ProviderRuntimeEnv, SandboxFilter,
    SnapshotFilter, TargetArch, build_provider_for_rig_with_ssh_bin, check_ssh_binary,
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

// ---------------------------------------------------------------------------
// JSON envelopes (`schema_version: 1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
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

// ---------------------------------------------------------------------------
// Top-level entrypoint (works with or without a Worktree)
// ---------------------------------------------------------------------------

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
        RigCommand::Add {
            name,
            provider,
            host,
            socket,
            allow_host_docker,
            idle_minutes,
            api_key_env,
            api_key_file,
            api_url,
            ssh_host,
            domain,
            sandbox_url,
            paused_retention_days,
            target,
            auto_stop_minutes,
            auto_archive_days,
            org,
            machine_type,
            no_env,
            url,
            token_env,
            token_file,
            cf_access_client_id_env,
            cf_access_client_id_file,
            cf_access_client_secret_env,
            cf_access_client_secret_file,
            default_disk_mib,
            app,
            modal_environment,
            profile,
            server_url,
            token_id_env,
            token_id_file,
            token_secret_env,
            token_secret_file,
            runtime,
            gpu,
            region,
            arch,
            snapshot_ttl_days,
            default,
            no_probe,
            force,
        } => {
            run_rig_add(
                config_path,
                runtime_env,
                ssh_bin,
                notify_daemon,
                RigAddParams {
                    name,
                    provider: *provider,
                    host: host.as_deref(),
                    socket: socket.as_deref(),
                    allow_host_docker: *allow_host_docker,
                    idle_minutes: *idle_minutes,
                    api_key_env: api_key_env.as_deref(),
                    api_key_file: api_key_file.as_deref(),
                    api_url: api_url.as_deref(),
                    ssh_host: ssh_host.as_deref(),
                    domain: domain.as_deref(),
                    sandbox_url: sandbox_url.as_deref(),
                    paused_retention_days: *paused_retention_days,
                    target: target.as_deref(),
                    auto_stop_minutes: *auto_stop_minutes,
                    auto_archive_days: *auto_archive_days,
                    org: org.as_deref(),
                    machine_type: machine_type.as_deref(),
                    no_env: *no_env,
                    url: url.as_deref(),
                    token_env: token_env.as_deref(),
                    token_file: token_file.as_deref(),
                    cf_access_client_id_env: cf_access_client_id_env.as_deref(),
                    cf_access_client_id_file: cf_access_client_id_file.as_deref(),
                    cf_access_client_secret_env: cf_access_client_secret_env.as_deref(),
                    cf_access_client_secret_file: cf_access_client_secret_file.as_deref(),
                    default_disk_mib: *default_disk_mib,
                    app: app.as_deref(),
                    modal_environment: modal_environment.as_deref(),
                    profile: profile.as_deref(),
                    server_url: server_url.as_deref(),
                    token_id_env: token_id_env.as_deref(),
                    token_id_file: token_id_file.as_deref(),
                    token_secret_env: token_secret_env.as_deref(),
                    token_secret_file: token_secret_file.as_deref(),
                    runtime: runtime.as_deref(),
                    gpu: gpu.as_slice(),
                    regions: region.as_slice(),
                    arch: arch.as_deref(),
                    snapshot_ttl_days: *snapshot_ttl_days,
                    set_default: *default,
                    no_probe: *no_probe,
                    force: *force,
                },
            )
            .await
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
                out.push_str(&format!(
                    "Warning: managed Cloudflare Gateway `{}` is still deployed and billing on Cloudflare; \
                     run `offrig rig destroy {name}` to tear it down.\n",
                    state.worker_name
                ));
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
            let action = if outcome.recovered_pending {
                "Recovered interrupted token rotation on"
            } else {
                "Rotated GATEWAY_TOKEN on"
            };
            let out = format!(
                "{action} Cloudflare Gateway `{}` for Rig `{}` ({}, converged={}, {} ms).\n",
                outcome.worker_name,
                outcome.rig,
                outcome.token_source,
                outcome.converged,
                outcome.convergence_ms
            );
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

fn load_user_config_allowing_missing(config_path: &Path) -> Result<ResolvedConfig, OffrigError> {
    if !config_path.exists() {
        return Ok(ResolvedConfig::default());
    }
    let path_str = config_path.to_string_lossy().into_owned();
    ResolvedConfig::load_user_only_with_env(|k| {
        (k == crate::config::ENV_OFFRIG_CONFIG).then(|| path_str.clone())
    })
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
        api_key_source: None,
        api_url: None,
        target: None,
        auto_stop_minutes: None,
        auto_archive_days: None,
        org: None,
        machine_type: None,
        no_env: None,
        url: None,
        token_source: None,
        default_disk_mib: None,
        app: None,
        modal_environment: None,
        profile: None,
        server_url: None,
        token_id_source: None,
        token_secret_source: None,
        runtime: None,
        gpu: None,
        regions: None,
        arch: None,
        snapshot_ttl_days: None,
        domain: None,
        sandbox_url: None,
        paused_retention_days: None,
        ssh_host: None,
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
        RigProviderConfig::Local { .. } | RigProviderConfig::Ssh { .. } => {}
    }
    entry
}

struct RigAddParams<'a> {
    name: &'a str,
    provider: RigProviderArg,
    host: Option<&'a str>,
    socket: Option<&'a str>,
    allow_host_docker: bool,
    idle_minutes: Option<u64>,
    api_key_env: Option<&'a str>,
    api_key_file: Option<&'a str>,
    api_url: Option<&'a str>,
    ssh_host: Option<&'a str>,
    domain: Option<&'a str>,
    sandbox_url: Option<&'a str>,
    paused_retention_days: Option<u64>,
    target: Option<&'a str>,
    auto_stop_minutes: Option<u64>,
    auto_archive_days: Option<u64>,
    org: Option<&'a str>,
    machine_type: Option<&'a str>,
    no_env: Option<bool>,
    url: Option<&'a str>,
    token_env: Option<&'a str>,
    token_file: Option<&'a str>,
    cf_access_client_id_env: Option<&'a str>,
    cf_access_client_id_file: Option<&'a str>,
    cf_access_client_secret_env: Option<&'a str>,
    cf_access_client_secret_file: Option<&'a str>,
    default_disk_mib: Option<u64>,
    app: Option<&'a str>,
    modal_environment: Option<&'a str>,
    profile: Option<&'a str>,
    server_url: Option<&'a str>,
    token_id_env: Option<&'a str>,
    token_id_file: Option<&'a str>,
    token_secret_env: Option<&'a str>,
    token_secret_file: Option<&'a str>,
    runtime: Option<&'a str>,
    gpu: &'a [String],
    regions: &'a [String],
    arch: Option<&'a str>,
    snapshot_ttl_days: Option<u64>,
    set_default: bool,
    no_probe: bool,
    force: bool,
}

async fn run_rig_add(
    config_path: &Path,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: &str,
    notify_daemon: bool,
    p: RigAddParams<'_>,
) -> Result<RigCommandOutcome, OffrigError> {
    validate_rig_name(p.name).map_err(OffrigError::Config)?;

    // Fail fast on duplicate Rig before running any network/SSH probe unless `--force` was passed.
    if !p.force {
        let existing_cfg = load_user_config_allowing_missing(config_path)?;
        if existing_cfg.rigs.contains_key(p.name) {
            return Err(OffrigError::Config(format!(
                "Rig `{}` already exists in `{}` (pass `--force` to overwrite)",
                p.name,
                config_path.display()
            )));
        }
    }

    let mut note: Option<String> = None;
    let rig = match p.provider {
        RigProviderArg::Local => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            reject_hosted_only_flags(&p, "local")?;
            reject_cloudflare_only_flags(&p, "local")?;
            reject_modal_only_flags(&p, "local")?;
            if let Some(sock) = p.socket {
                validate_socket_path(sock).map_err(OffrigError::Config)?;
            }
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Local {
                    socket: p.socket.map(str::to_owned),
                },
                allow_host_docker: p.allow_host_docker,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::Ssh => {
            reject_hosted_only_flags(&p, "ssh")?;
            reject_cloudflare_only_flags(&p, "ssh")?;
            reject_modal_only_flags(&p, "ssh")?;
            let host = p.host.ok_or_else(|| {
                OffrigError::Cli("`--host <HOST>` is required with `--provider ssh`".to_string())
            })?;
            validate_ssh_host(host).map_err(OffrigError::Config)?;
            if let Some(sock) = p.socket {
                validate_socket_path(sock).map_err(OffrigError::Config)?;
            }

            let probe_timeout = ssh_probe_timeout()?;
            let mut final_socket = p.socket.map(str::to_owned);
            if !p.no_probe {
                if let Some(ref explicit_sock) = final_socket {
                    let probe_rig = RigConfig {
                        name: p.name.to_string(),
                        provider: RigProviderConfig::Ssh {
                            host: host.to_string(),
                            socket: Some(explicit_sock.clone()),
                        },
                        allow_host_docker: p.allow_host_docker,
                        idle_minutes: p.idle_minutes,
                        hold_cap_minutes: None,
                    };
                    let prov =
                        build_provider_for_rig_with_ssh_bin(&probe_rig, runtime_env, Some(ssh_bin))
                            .await?;
                    let caps = prov.probe().await?;
                    note = Some(format!(
                        "Probed {} {} ({}) via {explicit_sock}",
                        caps.runtime_kind.as_str(),
                        caps.runtime_version.as_deref().unwrap_or("unknown"),
                        caps.arch.as_str()
                    ));
                } else {
                    let discovered =
                        probe_remote_ssh_socket_candidates(ssh_bin, host, probe_timeout).await?;
                    let mut chosen: Option<(String, crate::provider::RigCapabilities)> = None;
                    let mut last_err: Option<String> = None;
                    for cand in &discovered.accessible {
                        let probe_rig = RigConfig {
                            name: p.name.to_string(),
                            provider: RigProviderConfig::Ssh {
                                host: host.to_string(),
                                socket: Some(cand.clone()),
                            },
                            allow_host_docker: p.allow_host_docker,
                            idle_minutes: p.idle_minutes,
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
                    note = Some(format!(
                        "Probed {} {} ({}) via {sock}",
                        caps.runtime_kind.as_str(),
                        caps.runtime_version.as_deref().unwrap_or("unknown"),
                        caps.arch.as_str()
                    ));
                }
            }

            RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Ssh {
                    host: host.to_string(),
                    socket: final_socket,
                },
                allow_host_docker: p.allow_host_docker,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            }
        }
        RigProviderArg::Daytona => {
            reject_cloudflare_only_flags(&p, "daytona")?;
            reject_modal_only_flags(&p, "daytona")?;
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider daytona`".to_string(),
                ));
            }
            reject_boat_only_flags(&p, "daytona")?;
            reject_e2b_only_flags(&p, "daytona")?;
            reject_instavm_only_flags(&p, "daytona")?;
            let api_key = parse_optional_secret_flag(
                p.api_key_env,
                p.api_key_file,
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = match p.api_url {
                Some(raw) => Some(normalize_daytona_api_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let target = match p.target {
                Some(raw) => Some(validate_daytona_target(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Daytona {
                    api_key,
                    api_url,
                    target,
                    auto_stop_minutes: p.auto_stop_minutes,
                    auto_archive_days: p.auto_archive_days,
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::Boat => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider boat`".to_string(),
                ));
            }
            reject_daytona_only_flags(&p, "boat")?;
            reject_cloudflare_only_flags(&p, "boat")?;
            reject_modal_only_flags(&p, "boat")?;
            reject_e2b_only_flags(&p, "boat")?;
            reject_instavm_only_flags(&p, "boat")?;
            if let Some(idle) = p.idle_minutes
                && idle > MAX_BOAT_IDLE_MINUTES
            {
                return Err(OffrigError::Config(format!(
                    "`--idle-minutes {idle}` exceeds Boat maximum of {MAX_BOAT_IDLE_MINUTES} minutes (30 days; pass `0` to disable auto-stop)"
                )));
            }
            let api_key = parse_optional_secret_flag(
                p.api_key_env,
                p.api_key_file,
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = match p.api_url {
                Some(raw) => Some(normalize_boat_api_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let org = match p.org {
                Some(raw) => Some(validate_boat_org(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let machine_type = match p.machine_type {
                Some(raw) => {
                    Some(BoatMachineType::parse_config_str(raw).map_err(OffrigError::Config)?)
                }
                None => None,
            };
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Boat {
                    api_key,
                    api_url,
                    org,
                    machine_type,
                    no_env: p.no_env.unwrap_or(true),
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::Cloudflare => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider cloudflare`".to_string(),
                ));
            }
            reject_hosted_only_flags(&p, "cloudflare")?;
            reject_modal_only_flags(&p, "cloudflare")?;
            let raw_url = p.url.ok_or_else(|| {
                OffrigError::Cli(format!(
                    "`--url <URL>` is required with `offrig rig add --provider cloudflare` \
                     (to deploy a new Cloudflare Gateway automatically, run `offrig rig deploy {} --provider cloudflare`)",
                    p.name
                ))
            })?;
            let url = normalize_cloudflare_url(raw_url).map_err(OffrigError::Config)?;
            let token = parse_optional_secret_flag(
                p.token_env,
                p.token_file,
                "--token-env",
                "--token-file",
            )?;
            let cf_access_client_id = parse_optional_secret_flag(
                p.cf_access_client_id_env,
                p.cf_access_client_id_file,
                "--cf-access-client-id-env",
                "--cf-access-client-id-file",
            )?;
            let cf_access_client_secret = parse_optional_secret_flag(
                p.cf_access_client_secret_env,
                p.cf_access_client_secret_file,
                "--cf-access-client-secret-env",
                "--cf-access-client-secret-file",
            )?;
            if cf_access_client_id.is_some() != cf_access_client_secret.is_some() {
                return Err(OffrigError::Config(
                    "Cloudflare Access requires both `--cf-access-client-id-{env|file}` and `--cf-access-client-secret-{env|file}`".to_string(),
                ));
            }
            if let Some(disk) = p.default_disk_mib {
                validate_cloudflare_default_disk_mib(disk).map_err(OffrigError::Config)?;
            }
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Cloudflare {
                    url,
                    token,
                    cf_access_client_id,
                    cf_access_client_secret,
                    default_disk_mib: p.default_disk_mib,
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::Modal => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider modal`".to_string(),
                ));
            }
            reject_hosted_only_flags(&p, "modal")?;
            reject_cloudflare_only_flags(&p, "modal")?;
            if let Some(idle) = p.idle_minutes
                && idle > MAX_MODAL_IDLE_MINUTES
            {
                return Err(OffrigError::Config(format!(
                    "`--idle-minutes {idle}` exceeds Modal maximum of {MAX_MODAL_IDLE_MINUTES} minutes (24 hours; pass `0` to disable idle stop)"
                )));
            }
            let app = match p.app {
                Some(raw) => Some(
                    crate::provider::modal::auth::validate_modal_app_name(raw)
                        .map_err(OffrigError::Config)?,
                ),
                None => None,
            };
            let modal_environment = match p.modal_environment {
                Some(raw) => Some(validate_modal_environment(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let profile = match p.profile {
                Some(raw) => Some(
                    crate::provider::modal::auth::validate_modal_profile(raw)
                        .map_err(OffrigError::Config)?,
                ),
                None => None,
            };
            let server_url = match p.server_url {
                Some(raw) => Some(normalize_modal_server_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let token_id = parse_optional_secret_flag(
                p.token_id_env,
                p.token_id_file,
                "--token-id-env",
                "--token-id-file",
            )?;
            let token_secret = parse_optional_secret_flag(
                p.token_secret_env,
                p.token_secret_file,
                "--token-secret-env",
                "--token-secret-file",
            )?;
            if token_id.is_some() != token_secret.is_some() {
                return Err(OffrigError::Config(
                    "Modal explicit token credentials require both `--token-id-{env|file}` and `--token-secret-{env|file}`".to_string(),
                ));
            }
            let runtime = match p.runtime {
                Some(raw) => ModalRuntime::parse_config_str(raw).map_err(OffrigError::Config)?,
                None => ModalRuntime::Gvisor,
            };
            let mut gpu = Vec::with_capacity(p.gpu.len());
            for raw in p.gpu {
                crate::provider::modal::auth::parse_modal_gpu_config(raw)
                    .map_err(OffrigError::Config)?;
                gpu.push(raw.trim().to_string());
            }
            if !gpu.is_empty() && runtime == ModalRuntime::Vm {
                return Err(OffrigError::Config(
                    "`--gpu` cannot be combined with `--runtime vm` (Modal GPUs require `--runtime gvisor`)".to_string(),
                ));
            }
            let mut regions = Vec::with_capacity(p.regions.len());
            for raw in p.regions {
                let valid = crate::provider::modal::auth::validate_modal_region(raw)
                    .map_err(OffrigError::Config)?;
                regions.push(valid);
            }
            let arch = match p.arch {
                Some(raw) => Some(TargetArch::parse(raw).ok_or_else(|| {
                    OffrigError::Config(format!(
                        "invalid `--arch` `{raw}` (expected \"x86_64\" or \"aarch64\")"
                    ))
                })?),
                None => None,
            };
            let rig = RigConfig {
                name: p.name.to_string(),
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
                    snapshot_ttl_days: p.snapshot_ttl_days,
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::E2b => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider e2b`".to_string(),
                ));
            }
            reject_daytona_only_flags(&p, "e2b")?;
            reject_boat_only_flags(&p, "e2b")?;
            reject_cloudflare_only_flags(&p, "e2b")?;
            reject_modal_only_flags(&p, "e2b")?;
            reject_instavm_only_flags(&p, "e2b")?;
            if let Some(idle) = p.idle_minutes {
                validate_e2b_idle_minutes(idle, p.name).map_err(OffrigError::Config)?;
            }
            let api_key = parse_optional_secret_flag(
                p.api_key_env,
                p.api_key_file,
                "--api-key-env",
                "--api-key-file",
            )?;
            let domain = match p.domain {
                Some(raw) => Some(validate_e2b_domain(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let api_url = match p.api_url {
                Some(raw) => Some(normalize_e2b_api_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let sandbox_url = match p.sandbox_url {
                Some(raw) => Some(normalize_e2b_sandbox_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            if let Some(days) = p.paused_retention_days {
                validate_e2b_paused_retention_days(days).map_err(OffrigError::Config)?;
            }
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::E2b {
                    api_key,
                    domain,
                    api_url,
                    sandbox_url,
                    paused_retention_days: p.paused_retention_days,
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::Sprites => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider sprites`".to_string(),
                ));
            }
            if p.api_key_env.is_some() || p.api_key_file.is_some() {
                return Err(OffrigError::Cli(
                    "`--api-key-env` / `--api-key-file` are only valid with `--provider daytona`, `boat`, `e2b`, or `instavm` (use `--token-env` or `--token-file` for `--provider sprites`)"
                        .to_string(),
                ));
            }
            reject_daytona_only_flags(&p, "sprites")?;
            reject_boat_only_flags(&p, "sprites")?;
            reject_cloudflare_exclusive_flags(&p, "sprites")?;
            reject_modal_only_flags(&p, "sprites")?;
            reject_e2b_only_flags(&p, "sprites")?;
            reject_instavm_only_flags(&p, "sprites")?;
            let api_url = match p.api_url {
                Some(raw) => Some(normalize_sprites_api_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let token = parse_optional_secret_flag(
                p.token_env,
                p.token_file,
                "--token-env",
                "--token-file",
            )?;
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::Sprites { token, api_url },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
        RigProviderArg::InstaVm => {
            if p.host.is_some() {
                return Err(OffrigError::Cli(
                    "`--host` is only valid with `--provider ssh`".to_string(),
                ));
            }
            if p.socket.is_some() {
                return Err(OffrigError::Cli(
                    "`--socket` is only valid with `--provider local` or `--provider ssh`"
                        .to_string(),
                ));
            }
            if p.allow_host_docker {
                return Err(OffrigError::Cli(
                    "`--allow-host-docker` is not valid with `--provider instavm`".to_string(),
                ));
            }
            reject_daytona_only_flags(&p, "instavm")?;
            reject_boat_only_flags(&p, "instavm")?;
            reject_cloudflare_only_flags(&p, "instavm")?;
            reject_modal_only_flags(&p, "instavm")?;
            reject_e2b_only_flags(&p, "instavm")?;
            if let Some(idle) = p.idle_minutes {
                validate_instavm_idle_minutes(idle, p.name).map_err(OffrigError::Config)?;
            }
            let api_key = parse_optional_secret_flag(
                p.api_key_env,
                p.api_key_file,
                "--api-key-env",
                "--api-key-file",
            )?;
            let api_url = match p.api_url {
                Some(raw) => Some(normalize_instavm_api_url(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let ssh_host = match p.ssh_host {
                Some(raw) => Some(validate_instavm_ssh_host(raw).map_err(OffrigError::Config)?),
                None => None,
            };
            let rig = RigConfig {
                name: p.name.to_string(),
                provider: RigProviderConfig::InstaVm {
                    api_key,
                    api_url,
                    ssh_host,
                },
                allow_host_docker: false,
                idle_minutes: p.idle_minutes,
                hold_cap_minutes: None,
            };
            if !p.no_probe {
                let prov =
                    build_provider_for_rig_with_ssh_bin(&rig, runtime_env, Some(ssh_bin)).await?;
                let caps = prov.probe().await?;
                note = Some(format!(
                    "Probed {} {} ({})",
                    caps.runtime_kind.as_str(),
                    caps.runtime_version.as_deref().unwrap_or("unknown"),
                    caps.arch.as_str()
                ));
            }
            rig
        }
    };

    let outcome = upsert_rig(config_path, &rig, p.set_default, p.force)?;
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

fn reject_cloudflare_exclusive_flags(
    p: &RigAddParams<'_>,
    provider: &str,
) -> Result<(), OffrigError> {
    if p.url.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--url` is only valid with `--provider cloudflare`, not `{provider}`"
        )));
    }
    if p.cf_access_client_id_env.is_some()
        || p.cf_access_client_id_file.is_some()
        || p.cf_access_client_secret_env.is_some()
        || p.cf_access_client_secret_file.is_some()
    {
        return Err(OffrigError::Cli(format!(
            "`--cf-access-client-*` flags are only valid with `--provider cloudflare`, not `{provider}`"
        )));
    }
    if p.default_disk_mib.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--default-disk-mib` is only valid with `--provider cloudflare`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_cloudflare_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    reject_cloudflare_exclusive_flags(p, provider)?;
    if p.token_env.is_some() || p.token_file.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--token-env` / `--token-file` are only valid with `--provider cloudflare` or `--provider sprites`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_modal_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.app.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--app` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.modal_environment.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--modal-environment` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.profile.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--profile` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.server_url.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--server-url` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.token_id_env.is_some()
        || p.token_id_file.is_some()
        || p.token_secret_env.is_some()
        || p.token_secret_file.is_some()
    {
        return Err(OffrigError::Cli(format!(
            "`--token-id-*` / `--token-secret-*` flags are only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.runtime.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--runtime` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if !p.gpu.is_empty() {
        return Err(OffrigError::Cli(format!(
            "`--gpu` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if !p.regions.is_empty() {
        return Err(OffrigError::Cli(format!(
            "`--region` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.arch.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--arch` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    if p.snapshot_ttl_days.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--snapshot-ttl-days` is only valid with `--provider modal`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_hosted_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.api_key_env.is_some() || p.api_key_file.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--api-key-env` / `--api-key-file` are only valid with `--provider daytona`, `boat`, `e2b`, or `instavm`, not `{provider}`"
        )));
    }
    if p.api_url.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--api-url` is only valid with `--provider daytona`, `boat`, `e2b`, `sprites`, or `instavm`, not `{provider}`"
        )));
    }
    reject_daytona_only_flags(p, provider)?;
    reject_boat_only_flags(p, provider)?;
    reject_e2b_only_flags(p, provider)?;
    reject_instavm_only_flags(p, provider)?;
    Ok(())
}

fn reject_instavm_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.ssh_host.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--ssh-host` is only valid with `--provider instavm`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_e2b_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.domain.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--domain` is only valid with `--provider e2b`, not `{provider}`"
        )));
    }
    if p.sandbox_url.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--sandbox-url` is only valid with `--provider e2b`, not `{provider}`"
        )));
    }
    if p.paused_retention_days.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--paused-retention-days` is only valid with `--provider e2b`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_daytona_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.target.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--target` is only valid with `--provider daytona`, not `{provider}`"
        )));
    }
    if p.auto_stop_minutes.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--auto-stop-minutes` is only valid with `--provider daytona`, not `{provider}`"
        )));
    }
    if p.auto_archive_days.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--auto-archive-days` is only valid with `--provider daytona`, not `{provider}`"
        )));
    }
    Ok(())
}

fn reject_boat_only_flags(p: &RigAddParams<'_>, provider: &str) -> Result<(), OffrigError> {
    if p.org.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--org` is only valid with `--provider boat`, not `{provider}`"
        )));
    }
    if p.machine_type.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--machine-type` is only valid with `--provider boat`, not `{provider}`"
        )));
    }
    if p.no_env.is_some() {
        return Err(OffrigError::Cli(format!(
            "`--no-env` is only valid with `--provider boat`, not `{provider}`"
        )));
    }
    Ok(())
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
    let selected_rigs: Vec<RigConfig> = if all {
        collect_all_rigs(cfg).into_iter().map(|(r, _)| r).collect()
    } else {
        let rig_name = name.unwrap_or(default_rig.as_str());
        vec![cfg.resolve_rig(rig_name)?]
    };

    let mut entries = Vec::with_capacity(selected_rigs.len());
    let mut all_reachable = true;

    for rig in selected_rigs {
        let is_default = rig.name == default_rig;
        let entry =
            probe_single_rig_status(&rig, is_default, runtime_env, ssh_bin, state_dir).await;
        if !entry.reachable {
            all_reachable = false;
        }
        entries.push(entry);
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
            out.push_str(&format!(
                "Managed:     {sb} Sandbox(es), {sn} Snapshot(s)\n"
            ));
        }
        if let Some(ref gw) = e.managed_gateway {
            if gw.worker_deleted {
                out.push_str(&format!(
                    "Gateway:     managed (cloudflare_worker={}, half-destroyed; run `offrig rig destroy {} --yes`)\n",
                    gw.worker_name, e.name
                ));
            } else {
                let mut flags = Vec::new();
                if gw.worker_drifted {
                    flags.push("Cloudflare Worker code outdated");
                }
                if gw.dockerfile_drifted {
                    flags.push("Container image outdated");
                }
                if gw.pending_token_rotation {
                    flags.push("interrupted token rotation pending");
                }
                if flags.is_empty() {
                    out.push_str(&format!(
                        "Gateway:     managed (cloudflare_worker={}, up-to-date)\n",
                        gw.worker_name
                    ));
                } else {
                    let hint = if gw.pending_token_rotation {
                        format!("run `offrig rig rotate-token {}`", e.name)
                    } else {
                        format!("run `offrig rig upgrade {}`", e.name)
                    };
                    out.push_str(&format!(
                        "Gateway:     managed (cloudflare_worker={}, {}; {hint})\n",
                        gw.worker_name,
                        flags.join(", ")
                    ));
                }
            }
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

    let sandboxes = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: false,
            ..Default::default()
        })
        .await
        .ok()
        .map(|v| v.len());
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
        snapshots,
        managed_gateway,
        error: None,
    }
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
            detail: "skipped (default Rig is not configured)".to_string(),
            hint: None,
        });
    }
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

    // Keep dangling `default_rig` diagnostic-friendly in `rig doctor` (flagging it in
    // `config_valid` instead of aborting before emitting `RigDoctorEnvelope`).
    let report = match cfg.resolve_rig(rig_name) {
        Ok(rig) => diagnose_rig_with_state_dir(cfg, &rig, runtime_env, ssh_bin, state_dir).await?,
        Err(_) if name.is_none() => diagnose_dangling_default_rig(rig_name),
        Err(err) => return Err(err),
    };
    finish_doctor_report(report, json)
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
                        hint: Some(
                            "Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN` (required for Boat Worker streams)."
                                .to_string(),
                        ),
                    });
                }
                (Ok(_), Err(err)) => {
                    checks.push(DoctorCheck {
                        id: "ssh_binary".to_string(),
                        status: DoctorCheckStatus::Fail,
                        detail: err,
                        hint: Some(
                            "Install `ssh-keygen` or set `OFFRIG_SSH_KEYGEN_BIN` (required to generate Boat's isolated ed25519 keypair)."
                                .to_string(),
                        ),
                    });
                }
            }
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
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for cloudflare Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for cloudflare Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for cloudflare Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
        }
        RigProviderConfig::Modal { .. } => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for modal Rig (uses gRPC + Task Command Router)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for modal Rig (uses gRPC + Task Command Router)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for modal Rig (uses gRPC + Task Command Router)".to_string(),
                hint: None,
            });
        }
        RigProviderConfig::E2b { .. } => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for e2b Rig (uses HTTPS REST + envd Connect-RPC)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for e2b Rig (uses HTTPS REST + envd Connect-RPC)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for e2b Rig (uses HTTPS REST + envd Connect-RPC)".to_string(),
                hint: None,
            });
        }
        RigProviderConfig::Sprites { .. } => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for sprites Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for sprites Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for sprites Rig (uses HTTPS REST + WebSocket)".to_string(),
                hint: None,
            });
        }
        RigProviderConfig::InstaVm { .. } => {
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
                        hint: Some(
                            "Install OpenSSH client (`ssh`) or set `OFFRIG_SSH_BIN` (required for InstaVM Worker streams)."
                                .to_string(),
                        ),
                    });
                }
                (Ok(_), Err(err)) => {
                    checks.push(DoctorCheck {
                        id: "ssh_binary".to_string(),
                        status: DoctorCheckStatus::Fail,
                        detail: err,
                        hint: Some(
                            "Install `ssh-keygen` or set `OFFRIG_SSH_KEYGEN_BIN` (required to generate InstaVM's isolated ed25519 keypair)."
                                .to_string(),
                        ),
                    });
                }
            }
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
        RigProviderConfig::Local { .. } => {
            checks.push(DoctorCheck {
                id: "ssh_binary".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for local Rig".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_connectivity".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for local Rig".to_string(),
                hint: None,
            });
            checks.push(DoctorCheck {
                id: "ssh_socket_tunnel".to_string(),
                status: DoctorCheckStatus::Pass,
                detail: "not required for local Rig".to_string(),
                hint: None,
            });
        }
    }

    // 6. daemon_reachable
    let is_daytona = matches!(rig.provider, RigProviderConfig::Daytona { .. });
    let is_boat = matches!(rig.provider, RigProviderConfig::Boat { .. });
    let is_cloudflare = matches!(rig.provider, RigProviderConfig::Cloudflare { .. });
    let is_modal = matches!(rig.provider, RigProviderConfig::Modal { .. });
    let is_e2b = matches!(rig.provider, RigProviderConfig::E2b { .. });
    let is_sprites = matches!(rig.provider, RigProviderConfig::Sprites { .. });
    let is_instavm = matches!(rig.provider, RigProviderConfig::InstaVm { .. });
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
            let hint = if is_daytona {
                "Verify your Daytona API key (`DAYTONA_API_KEY` or `[rigs.<name>].api_key`), `api_url`, and `target`."
            } else if is_boat {
                "Verify your Boat API key (`BOAT_API_KEY` or `[rigs.<name>].api_key`), `api_url`, and `org`."
            } else if is_cloudflare {
                "Verify your Cloudflare Gateway `url`, bearer token (`OFFRIG_CLOUDFLARE_TOKEN` or `[rigs.<name>].token`), and optional Cloudflare Access credentials."
            } else if is_modal {
                "Verify your Modal credentials (`MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET`, `[rigs.<name>].token_id`/`token_secret`, or `~/.modal.toml`), `modal_environment`, and `server_url`."
            } else if is_e2b {
                "Verify your E2B API key (`E2B_API_KEY` or `[rigs.<name>].api_key`), `domain`, `api_url`, and `sandbox_url`."
            } else if is_sprites {
                "Verify your Fly Sprites API token (`SPRITES_TOKEN` or `[rigs.<name>].token`; create one at https://sprites.dev/account) and optional `api_url`."
            } else if is_instavm {
                "Verify your InstaVM API key (`INSTAVM_API_KEY` or `[rigs.<name>].api_key`), optional `api_url`, and `ssh_host`."
            } else {
                "Ensure Docker/Podman is running and accessible at the configured endpoint."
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
                    ContainerRuntimeKind::E2b | ContainerRuntimeKind::InstaVm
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTemp {
        path: PathBuf,
    }

    impl ShortTemp {
        fn new(tag: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(format!(
                "/tmp/offrig-rig-cmd-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for ShortTemp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test]
    async fn rig_ls_add_rm_default_daytona_and_json_envelopes() {
        let tmp = ShortTemp::new("crud");
        let cfg_path = tmp.path.join("config.toml");

        // `rig ls --json` works with no config file and shows implicit `local`.
        let ls0 = run_rig_with_paths(
            &RigCommand::Ls { json: true },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(ls0.exit_code, 0);
        let parsed: serde_json::Value = serde_json::from_str(&ls0.output).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["default_rig"], "local");
        assert_eq!(parsed["rigs"][0]["name"], "local");
        assert_eq!(parsed["rigs"][0]["implicit"], true);

        // Add daytona Rig with `--no-probe` (no secret value ever stored or printed).
        let add_daytona = run_rig_with_paths(
            &RigCommand::Add {
                name: "cloud".to_string(),
                provider: RigProviderArg::Daytona,
                host: None,
                socket: None,
                allow_host_docker: false,
                idle_minutes: Some(20),
                api_key_env: Some("OFFRIG_UNSET_DAYTONA_TEST_KEY".to_string()),
                api_key_file: None,
                api_url: Some("https://daytona.example/api/".to_string()),
                ssh_host: None,
                domain: None,
                sandbox_url: None,
                paused_retention_days: None,
                target: Some("us".to_string()),
                auto_stop_minutes: Some(15),
                auto_archive_days: Some(7),
                org: None,
                machine_type: None,
                no_env: None,
                url: None,
                token_env: None,
                token_file: None,
                cf_access_client_id_env: None,
                cf_access_client_id_file: None,
                cf_access_client_secret_env: None,
                cf_access_client_secret_file: None,
                default_disk_mib: None,
                app: None,
                modal_environment: None,
                profile: None,
                server_url: None,
                token_id_env: None,
                token_id_file: None,
                token_secret_env: None,
                token_secret_file: None,
                runtime: None,
                gpu: Vec::new(),
                region: Vec::new(),
                arch: None,
                snapshot_ttl_days: None,
                default: false,
                no_probe: true,
                force: false,
            },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(add_daytona.exit_code, 0);
        assert!(add_daytona.output.contains("https://daytona.example/api"));

        // `rig ls --json` includes descriptor, normalized `api_url`, and `target`.
        let ls1 = run_rig_with_paths(
            &RigCommand::Ls { json: true },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        let v1: serde_json::Value = serde_json::from_str(&ls1.output).unwrap();
        let cloud = v1["rigs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "cloud")
            .unwrap();
        assert_eq!(cloud["api_key_source"], "env:OFFRIG_UNSET_DAYTONA_TEST_KEY");
        assert_eq!(cloud["api_url"], "https://daytona.example/api");
        assert_eq!(cloud["target"], "us");

        // `rig status cloud --json` emits valid JSON and exits 125 when key env var is unset.
        let st = run_rig_with_paths(
            &RigCommand::Status {
                name: Some("cloud".to_string()),
                all: false,
                json: true,
            },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(st.exit_code, 125);
        let st_v: serde_json::Value = serde_json::from_str(&st.output).unwrap();
        assert_eq!(st_v["schema_version"], 1);
        assert_eq!(st_v["rigs"][0]["reachable"], false);
        assert!(
            st_v["rigs"][0]["error"]
                .as_str()
                .unwrap()
                .contains("OFFRIG_UNSET_DAYTONA_TEST_KEY")
        );

        // `rig doctor cloud --json` emits 10 checks and exits 125.
        let doc = run_rig_with_paths(
            &RigCommand::Doctor {
                name: Some("cloud".to_string()),
                json: true,
            },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(doc.exit_code, 125);
        let doc_v: serde_json::Value = serde_json::from_str(&doc.output).unwrap();
        assert_eq!(doc_v["checks"].as_array().unwrap().len(), 10);
        assert_eq!(doc_v["ok"], false);

        // `rig default` set & read.
        run_rig_with_paths(
            &RigCommand::Default {
                name: Some("cloud".to_string()),
            },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        let def = run_rig_with_paths(
            &RigCommand::Default { name: None },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(def.output.trim(), "cloud");

        // `rig rm cloud --force` removes active default and clears `default_rig`.
        run_rig_with_paths(
            &RigCommand::Rm {
                name: "cloud".to_string(),
                force: true,
            },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        let def2 = run_rig_with_paths(
            &RigCommand::Default { name: None },
            &cfg_path,
            None,
            "ssh",
            false,
        )
        .await
        .unwrap();
        assert_eq!(def2.output.trim(), "local");
    }

    #[tokio::test]
    async fn rig_add_ssh_auto_discovers_rootless_podman_socket_and_doctor_passes() {
        let tmp = ShortTemp::new("ssh-discover");
        let cfg_path = tmp.path.join("config.toml");
        let mock_sock = tmp.path.join("podman.sock");
        let stub_ssh = tmp.path.join("stub-ssh.sh");

        let listener = UnixListener::bind(&mock_sock).unwrap();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (r, mut w) = conn.split();
                    let mut reader = BufReader::new(r);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut hdr = String::new();
                        match reader.read_line(&mut hdr).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                            Ok(_) => {}
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let body = if path.ends_with("/version") || path == "/version" {
                        r#"{"Version":"5.2.0","ApiVersion":"1.41","Platform":{"Name":"Podman Engine"}}"#
                    } else if path.ends_with("/info") {
                        r#"{"Architecture":"x86_64","NCPU":4,"MemTotal":8589934592,"SwapLimit":false,"SecurityOptions":["name=rootless"],"ServerVersion":"5.2.0"}"#
                    } else if path.contains("/containers/json") || path.contains("/images/json") {
                        "[]"
                    } else {
                        "{}"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = w.write_all(resp.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "-V" ]; then
  echo "OpenSSH_9.9p1" >&2
  exit 0
fi
prev=""
target_sock=""
for a in "$@"; do
  if [ "$prev" = "-W" ]; then
    target_sock="$a"
    break
  fi
  prev="$a"
done
if [ -n "$target_sock" ]; then
  exec python3 -c '
import os, socket, sys, threading
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
stdin_fd = sys.stdin.fileno()
stdout_fd = sys.stdout.fileno()
def in_to_sock():
    try:
        while True:
            data = os.read(stdin_fd, 65536)
            if not data:
                break
            sock.sendall(data)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
threading.Thread(target=in_to_sock, daemon=True).start()
try:
    while True:
        data = sock.recv(65536)
        if not data:
            break
        view = memoryview(data)
        while view:
            n = os.write(stdout_fd, view)
            if n <= 0:
                break
            view = view[n:]
except OSError:
    pass
finally:
    try:
        sock.close()
    except OSError:
        pass
' "$target_sock"
fi
last=""
for a in "$@"; do last="$a"; done
if [ "$last" = "true" ]; then
  exit 0
fi
echo "OK:{mock_sock}"
"#,
            mock_sock = mock_sock.display()
        );
        fs::write(&stub_ssh, script).unwrap();
        fs::set_permissions(&stub_ssh, fs::Permissions::from_mode(0o755)).unwrap();

        let add = run_rig_with_paths(
            &RigCommand::Add {
                name: "podbox".to_string(),
                provider: RigProviderArg::Ssh,
                host: Some("dev@podbox".to_string()),
                socket: None,
                allow_host_docker: false,
                idle_minutes: None,
                api_key_env: None,
                api_key_file: None,
                api_url: None,
                ssh_host: None,
                domain: None,
                sandbox_url: None,
                paused_retention_days: None,
                target: None,
                auto_stop_minutes: None,
                auto_archive_days: None,
                org: None,
                machine_type: None,
                no_env: None,
                url: None,
                token_env: None,
                token_file: None,
                cf_access_client_id_env: None,
                cf_access_client_id_file: None,
                cf_access_client_secret_env: None,
                cf_access_client_secret_file: None,
                default_disk_mib: None,
                app: None,
                modal_environment: None,
                profile: None,
                server_url: None,
                token_id_env: None,
                token_id_file: None,
                token_secret_env: None,
                token_secret_file: None,
                runtime: None,
                gpu: Vec::new(),
                region: Vec::new(),
                arch: None,
                snapshot_ttl_days: None,
                default: false,
                no_probe: false,
                force: false,
            },
            &cfg_path,
            None,
            stub_ssh.to_str().unwrap(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(add.exit_code, 0);
        let raw_cfg = fs::read_to_string(&cfg_path).unwrap();
        assert!(
            raw_cfg.contains(&format!("socket = \"{}\"", mock_sock.display())),
            "non-default discovered socket should be persisted: {raw_cfg}"
        );

        let st = run_rig_with_paths(
            &RigCommand::Status {
                name: Some("podbox".to_string()),
                all: false,
                json: true,
            },
            &cfg_path,
            None,
            stub_ssh.to_str().unwrap(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(st.exit_code, 0);
        let st_v: serde_json::Value = serde_json::from_str(&st.output).unwrap();
        assert_eq!(st_v["rigs"][0]["reachable"], true);
        assert_eq!(st_v["rigs"][0]["runtime_kind"], "podman");
        assert_eq!(st_v["rigs"][0]["rootless"], true);
        assert_eq!(st_v["rigs"][0]["supports_dind"], false);
        assert_eq!(st_v["rigs"][0]["supports_host_docker"], true);

        // `rig doctor podbox --json` passes with warnings (exit 0 when fail == 0).
        let doc = run_rig_with_paths(
            &RigCommand::Doctor {
                name: Some("podbox".to_string()),
                json: true,
            },
            &cfg_path,
            None,
            stub_ssh.to_str().unwrap(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(doc.exit_code, 0, "doctor output: {}", doc.output);
        let doc_v: serde_json::Value = serde_json::from_str(&doc.output).unwrap();
        assert_eq!(doc_v["ok"], true);
        assert_eq!(doc_v["fail"], 0);
        assert_eq!(doc_v["checks"].as_array().unwrap().len(), 10);

        // Dangling default_rig emits RigDoctorEnvelope with config_valid=fail instead of aborting.
        let dangling_cfg = tmp.path.join("dangling.toml");
        fs::write(&dangling_cfg, "default_rig = \"ghost\"\n").unwrap();
        let dangling_doc = run_rig_with_paths(
            &RigCommand::Doctor {
                name: None,
                json: true,
            },
            &dangling_cfg,
            None,
            stub_ssh.to_str().unwrap(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(dangling_doc.exit_code, 125);
        let dv: serde_json::Value = serde_json::from_str(&dangling_doc.output).unwrap();
        assert_eq!(dv["ok"], false);
        assert_eq!(dv["checks"][0]["id"], "config_valid");
        assert_eq!(dv["checks"][0]["status"], "fail");

        server_task.abort();
    }
}
