//! Provider-agnostic managed **Gateway** lifecycle seam (`offrig rig deploy|upgrade|rotate-token|destroy`),
//! `flock`-locked XDG state persistence, `0600` credential helpers, and stale staging-dir reaping.

pub mod cloudflare;
pub mod fake;
pub mod wal;

pub use wal::{
    ManagedGatewayLifecyclePhase, ManagedGatewayRecoveryState, ManagedGatewayWalSnapshot,
    PartialDeployReason, WalRigConfigState, discover_managed_gateway_rigs, inspect_gateway_wal,
    inspect_gateway_wal_with_config,
};

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};

use crate::config::{RigConfig, RigProviderConfig, SecretSource};
use crate::error::OffrigError;
use crate::flock::FlockGuard;
use crate::progress::ProgressSink;
use crate::secrets::SecretValue;

pub const ENV_OFFRIG_STATE_DIR: &str = "OFFRIG_STATE_DIR";
pub const MANAGED_GATEWAY_STATE_SCHEMA_VERSION: u32 = 1;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Provider-agnostic `GatewayDeployer` seam
// ---------------------------------------------------------------------------

/// How the base container image for a managed **Cloudflare Gateway** was supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageSourceKind {
    OciMirror,
    LocalBuild,
}

impl ImageSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OciMirror => "oci_mirror",
            Self::LocalBuild => "local_build",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeployRequest {
    pub rig_name: String,
    pub worker_name: Option<String>,
    pub account_id: Option<String>,
    pub custom_domain: Option<String>,
    pub route: Option<String>,
    pub token_source: Option<SecretSource>,
    pub cf_access_client_id: Option<SecretSource>,
    pub cf_access_client_secret: Option<SecretSource>,
    pub default_disk_mib: Option<u64>,
    pub idle_minutes: Option<u64>,
    pub base_image: Option<String>,
    pub build_local: bool,
    pub set_default: bool,
    pub force: bool,
    pub non_interactive: bool,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub notify_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeployOutcome {
    pub rig: String,
    pub provider: String,
    pub url: String,
    pub account_id: String,
    pub worker_name: String,
    pub container_app_id: Option<String>,
    pub container_app_name: String,
    pub worker_version_id: Option<String>,
    pub image_ref: Option<String>,
    pub image_source: ImageSourceKind,
    pub gateway_bundle_digest: String,
    pub gateway_dockerfile_digest: String,
    pub token_source: String,
    pub workers_dev: bool,
    pub custom_domain: Option<String>,
    pub route: Option<String>,
    pub default_set: bool,
    pub config_path: String,
    pub state_path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UpgradeRequest {
    pub rig_name: String,
    pub base_image: Option<String>,
    pub build_local: bool,
    pub force: bool,
    pub non_interactive: bool,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub notify_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeOutcome {
    pub rig: String,
    pub provider: String,
    pub url: String,
    pub worker_name: String,
    pub worker_version_id: Option<String>,
    pub changed: bool,
    pub worker_updated: bool,
    pub image_updated: bool,
    pub previous_bundle_digest: String,
    pub gateway_bundle_digest: String,
    pub image_ref: Option<String>,
    pub snapshots_invalidated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RotateTokenRequest {
    pub rig_name: String,
    pub token_source: Option<SecretSource>,
    pub no_wait: bool,
    pub non_interactive: bool,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub notify_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotateTokenOutcome {
    pub rig: String,
    pub provider: String,
    pub url: String,
    pub worker_name: String,
    pub token_source: String,
    pub rotated: bool,
    pub recovered_pending: bool,
    pub converged: bool,
    pub convergence_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DestroyRequest {
    pub rig_name: String,
    pub container_app_id: Option<String>,
    pub yes: bool,
    pub force: bool,
    pub non_interactive: bool,
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub notify_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestroyOutcome {
    pub rig: String,
    pub provider: String,
    pub worker_name: String,
    pub container_app_id: String,
    pub worker_deleted: bool,
    pub container_app_deleted: bool,
    pub config_removed: bool,
    pub credential_removed: bool,
    pub state_removed: bool,
    pub cleared_default: bool,
}

/// Provider-agnostic provisioning seam (`offrig rig deploy|upgrade|rotate-token|destroy`).
#[async_trait]
pub trait GatewayDeployer: Send + Sync {
    async fn deploy(
        &self,
        req: &DeployRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<DeployOutcome, OffrigError>;

    async fn upgrade(
        &self,
        req: &UpgradeRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<UpgradeOutcome, OffrigError>;

    async fn rotate_token(
        &self,
        req: &RotateTokenRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<RotateTokenOutcome, OffrigError>;

    async fn destroy(
        &self,
        req: &DestroyRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<DestroyOutcome, OffrigError>;
}

// ---------------------------------------------------------------------------
// Interactive TTY prompt seam
// ---------------------------------------------------------------------------

#[async_trait]
pub trait InteractivePrompt: Send + Sync {
    fn is_tty(&self) -> bool;

    /// Ask the user to select an index `0..options.len()` from `options`.
    async fn select_option(&self, prompt: &str, options: &[String]) -> Result<usize, OffrigError>;

    /// Ask the user to type an exact confirmation string (`expected`).
    async fn confirm_typed(&self, prompt: &str, expected: &str) -> Result<bool, OffrigError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StdioPrompt;

#[async_trait]
impl InteractivePrompt for StdioPrompt {
    fn is_tty(&self) -> bool {
        use std::io::IsTerminal;
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    async fn select_option(&self, prompt: &str, options: &[String]) -> Result<usize, OffrigError> {
        if options.is_empty() {
            return Err(OffrigError::Cli("no options available to select".into()));
        }
        let prompt = prompt.to_string();
        let options = options.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut stderr = io::stderr().lock();
            writeln!(stderr, "{prompt}")?;
            for (idx, opt) in options.iter().enumerate() {
                writeln!(stderr, "  [{}] {opt}", idx + 1)?;
            }
            write!(stderr, "Enter selection [1-{}]: ", options.len())?;
            stderr.flush()?;

            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
            let trimmed = line.trim();
            let parsed: usize = trimmed.parse().map_err(|_| {
                OffrigError::Cli(format!(
                    "invalid selection `{trimmed}` (expected 1-{})",
                    options.len()
                ))
            })?;
            if parsed == 0 || parsed > options.len() {
                return Err(OffrigError::Cli(format!(
                    "selection `{parsed}` out of range (expected 1-{})",
                    options.len()
                )));
            }
            Ok(parsed - 1)
        })
        .await
        .map_err(|err| OffrigError::Cli(format!("prompt task failed: {err}")))?
    }

    async fn confirm_typed(&self, prompt: &str, expected: &str) -> Result<bool, OffrigError> {
        let prompt = prompt.to_string();
        let expected = expected.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stderr = io::stderr().lock();
            write!(stderr, "{prompt}")?;
            stderr.flush()?;
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
            Ok(line.trim() == expected)
        })
        .await
        .map_err(|err| OffrigError::Cli(format!("prompt task failed: {err}")))?
    }
}

// ---------------------------------------------------------------------------
// Managed Gateway state (`$XDG_STATE_HOME/offrig/gateways/<rig>.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "ManagedGatewayStateWire")]
pub struct ManagedGatewayState {
    pub schema_version: u32,
    pub rig_name: String,
    pub provider: String,
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    pub worker_name: String,
    pub url: String,
    pub workers_dev: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub container_app_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_app_id: Option<String>,
    pub deployed_offrig_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_version_id: Option<String>,
    pub gateway_bundle_digest: String,
    pub gateway_worker_digest: String,
    pub gateway_dockerfile_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    pub image_source: ImageSourceKind,
    pub token_managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_token_path: Option<String>,
    pub lifecycle_phase: ManagedGatewayLifecyclePhase,
    pub created_at: String,
    pub updated_at: String,
}

/// Wire deserialization helper providing backwards compatibility with legacy v1
/// `gateways/<rig>.json` files that persisted `worker_deleted: bool` instead of
/// `lifecycle_phase`.
#[derive(Deserialize)]
struct ManagedGatewayStateWire {
    schema_version: u32,
    rig_name: String,
    provider: String,
    account_id: String,
    #[serde(default)]
    account_name: Option<String>,
    worker_name: String,
    url: String,
    workers_dev: bool,
    #[serde(default)]
    custom_domain: Option<String>,
    #[serde(default)]
    route: Option<String>,
    container_app_name: String,
    #[serde(default)]
    container_app_id: Option<String>,
    deployed_offrig_version: String,
    #[serde(default)]
    worker_version_id: Option<String>,
    gateway_bundle_digest: String,
    gateway_worker_digest: String,
    gateway_dockerfile_digest: String,
    #[serde(default)]
    image_ref: Option<String>,
    image_source: ImageSourceKind,
    token_managed: bool,
    #[serde(default)]
    managed_token_path: Option<String>,
    #[serde(default)]
    lifecycle_phase: Option<ManagedGatewayLifecyclePhase>,
    #[serde(default)]
    worker_deleted: bool,
    created_at: String,
    updated_at: String,
}

impl From<ManagedGatewayStateWire> for ManagedGatewayState {
    fn from(wire: ManagedGatewayStateWire) -> Self {
        let lifecycle_phase = match wire.lifecycle_phase {
            Some(phase) => phase,
            None if wire.worker_deleted => ManagedGatewayLifecyclePhase::DestroyPendingContainer,
            None => ManagedGatewayLifecyclePhase::Active,
        };
        Self {
            schema_version: wire.schema_version,
            rig_name: wire.rig_name,
            provider: wire.provider,
            account_id: wire.account_id,
            account_name: wire.account_name,
            worker_name: wire.worker_name,
            url: wire.url,
            workers_dev: wire.workers_dev,
            custom_domain: wire.custom_domain,
            route: wire.route,
            container_app_name: wire.container_app_name,
            container_app_id: wire.container_app_id,
            deployed_offrig_version: wire.deployed_offrig_version,
            worker_version_id: wire.worker_version_id,
            gateway_bundle_digest: wire.gateway_bundle_digest,
            gateway_worker_digest: wire.gateway_worker_digest,
            gateway_dockerfile_digest: wire.gateway_dockerfile_digest,
            image_ref: wire.image_ref,
            image_source: wire.image_source,
            token_managed: wire.token_managed,
            managed_token_path: wire.managed_token_path,
            lifecycle_phase,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        }
    }
}

impl ManagedGatewayState {
    /// Resolve the live managed credential file path for this Gateway.
    pub fn live_credential_path(&self, state_dir: &Path) -> PathBuf {
        self.managed_token_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| managed_credential_path(state_dir, &self.rig_name))
    }

    /// Format the local-removal warning emitted by `offrig rig rm <rig>` when managed
    /// Gateway state remains persisted on disk.
    pub fn format_rm_warning(&self, rig_name: &str) -> String {
        match self.lifecycle_phase {
            ManagedGatewayLifecyclePhase::DestroyPendingContainer => format!(
                "Warning: managed Cloudflare Gateway `{}` is partially destroyed \
                 (Cloudflare Worker deleted; Container cleanup pending); \
                 run `offrig rig destroy {rig_name} --yes` to finish cleanup.\n",
                self.worker_name
            ),
            ManagedGatewayLifecyclePhase::Active
            | ManagedGatewayLifecyclePhase::Deploying
            | ManagedGatewayLifecyclePhase::TlsPendingProvisioned
            | ManagedGatewayLifecyclePhase::RotatingToken => format!(
                "Warning: managed Cloudflare Gateway `{}` is still deployed and billing on Cloudflare; \
                 run `offrig rig destroy {rig_name}` to tear it down.\n",
                self.worker_name
            ),
        }
    }
}

/// Managed Gateway drift and WAL recovery summary surfaced by `offrig rig status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedGatewayStatus {
    #[serde(skip)]
    pub provider: String,
    pub worker_name: String,
    pub account_id: String,
    pub deployed_bundle_digest: String,
    pub expected_bundle_digest: String,
    pub worker_drifted: bool,
    pub dockerfile_drifted: bool,
    pub lifecycle_phase: ManagedGatewayLifecyclePhase,
    pub recovery_state: ManagedGatewayRecoveryState,
    /// Derived compatibility projection of `recovery_state` for `--json` consumers.
    pub pending_token_rotation: bool,
    /// Derived compatibility projection of `lifecycle_phase` for `--json` consumers.
    #[serde(default)]
    pub worker_deleted: bool,
}

impl ManagedGatewayStatus {
    /// Render the human-readable `Gateway:` status line for `offrig rig status`.
    pub fn format_status_line(&self, rig_name: &str) -> String {
        let mut drift_flags = Vec::new();
        if self.worker_drifted {
            drift_flags.push("Cloudflare Worker code outdated");
        }
        if self.dockerfile_drifted {
            drift_flags.push("Container image outdated");
        }
        let provider = if self.provider.is_empty() {
            "cloudflare"
        } else {
            self.provider.as_str()
        };

        match &self.recovery_state {
            ManagedGatewayRecoveryState::PartialDestroy { .. } => format!(
                "Gateway:     managed (cloudflare_worker={}, half-destroyed; run `offrig rig destroy {rig_name} --yes`)\n",
                self.worker_name
            ),
            ManagedGatewayRecoveryState::PartialDeploy { reason } => {
                let summary = match reason {
                    PartialDeployReason::InterruptedDeploy => {
                        "partial deploy (interrupted before readiness/registration)"
                    }
                    PartialDeployReason::MissingManagedToken => {
                        "partial deploy (managed token missing)"
                    }
                    PartialDeployReason::MissingRigConfig => {
                        "partial deploy (missing Rig config entry)"
                    }
                    PartialDeployReason::OrphanedPendingToken => {
                        "partial deploy (orphaned pending token)"
                    }
                };
                let hint = if matches!(reason, PartialDeployReason::OrphanedPendingToken)
                    && self.worker_name.is_empty()
                {
                    format!(
                        "re-run `offrig rig deploy {rig_name} --provider {provider}` (or `--force` if `{rig_name}` is already in config.toml)"
                    )
                } else {
                    self.recovery_state
                        .recovery_hint(rig_name, provider)
                        .unwrap_or_default()
                };
                if self.worker_name.is_empty() {
                    format!("Gateway:     managed ({summary}; {hint})\n")
                } else {
                    format!(
                        "Gateway:     managed (cloudflare_worker={}, {summary}; {hint})\n",
                        self.worker_name
                    )
                }
            }
            ManagedGatewayRecoveryState::TlsPendingProvisioned { .. } => {
                let mut flags = vec!["TLS provisioning pending"];
                flags.extend(drift_flags);
                let hint = self
                    .recovery_state
                    .recovery_hint(rig_name, provider)
                    .unwrap_or_default();
                format!(
                    "Gateway:     managed (cloudflare_worker={}, {}; {hint})\n",
                    self.worker_name,
                    flags.join(", ")
                )
            }
            ManagedGatewayRecoveryState::PendingTokenRotation { .. } => {
                let mut flags = drift_flags;
                flags.push("interrupted token rotation pending");
                format!(
                    "Gateway:     managed (cloudflare_worker={}, {}; run `offrig rig rotate-token {rig_name}`)\n",
                    self.worker_name,
                    flags.join(", ")
                )
            }
            ManagedGatewayRecoveryState::Clean | ManagedGatewayRecoveryState::Absent => {
                if drift_flags.is_empty() {
                    format!(
                        "Gateway:     managed (cloudflare_worker={}, up-to-date)\n",
                        self.worker_name
                    )
                } else {
                    format!(
                        "Gateway:     managed (cloudflare_worker={}, {}; run `offrig rig upgrade {rig_name}`)\n",
                        self.worker_name,
                        drift_flags.join(", ")
                    )
                }
            }
        }
    }
}

/// Consolidated diagnostic snapshot for an unconfigured Rig that still has managed
/// Gateway WAL files on disk, keeping provider identity and WAL reads behind `deploy`.
#[derive(Debug, Clone)]
pub struct UnconfiguredManagedGatewayDiagnostics {
    pub provider: String,
    pub endpoint: String,
    pub managed_gateway: Option<ManagedGatewayStatus>,
    pub doctor_check: crate::commands::rig::DoctorCheck,
    pub status_error: String,
}

/// Resolve the XDG state root for managed **Gateway** metadata, credentials, and temp dirs:
/// `OFFRIG_STATE_DIR` → `$XDG_STATE_HOME/offrig` → `$HOME/.local/state/offrig`.
pub fn resolve_state_dir() -> Result<PathBuf, OffrigError> {
    resolve_state_dir_with_env(|k| std::env::var(k).ok())
}

pub fn resolve_state_dir_with_env<F>(mut get_env: F) -> Result<PathBuf, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(raw) = get_env(ENV_OFFRIG_STATE_DIR) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(xdg) = get_env("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("offrig"));
        }
    }
    let home = get_env("HOME")
        .filter(|h| !h.trim().is_empty())
        .ok_or_else(|| {
            OffrigError::Config(
                "cannot resolve XDG state directory: set `OFFRIG_STATE_DIR`, `XDG_STATE_HOME`, or `HOME`"
                    .into(),
            )
        })?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("state")
        .join("offrig"))
}

pub fn gateways_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("gateways")
}

pub fn credentials_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("credentials")
}

pub fn deploy_tmp_root(state_dir: &Path) -> PathBuf {
    state_dir.join("tmp")
}

pub fn gateway_state_path(state_dir: &Path, rig_name: &str) -> PathBuf {
    gateways_dir(state_dir).join(format!("{rig_name}.json"))
}

pub fn gateway_lock_path(state_dir: &Path, rig_name: &str) -> PathBuf {
    gateways_dir(state_dir).join(format!("{rig_name}.lock"))
}

pub fn managed_credential_path(state_dir: &Path, rig_name: &str) -> PathBuf {
    credentials_dir(state_dir).join(format!("{rig_name}.cloudflare.token"))
}

pub fn pending_credential_path(state_dir: &Path, rig_name: &str) -> PathBuf {
    credentials_dir(state_dir).join(format!("{rig_name}.cloudflare.token.pending"))
}

/// Exclusive `flock` guard for per-Rig gateway lifecycle mutations (`unsafe_code = "forbid"`).
pub struct GatewayLockGuard {
    _file: FlockGuard,
}

impl GatewayLockGuard {
    pub fn acquire(state_dir: &Path, rig_name: &str) -> Result<Self, OffrigError> {
        let dir = gateways_dir(state_dir);
        ensure_private_dir(&dir)?;
        let lock_path = gateway_lock_path(state_dir, rig_name);
        let file = open_or_create_private_file(&lock_path)?;
        flock(&file, FlockOperation::LockExclusive).map_err(|err| {
            OffrigError::Config(format!(
                "failed acquiring lock on `{}`: {err}",
                lock_path.display()
            ))
        })?;
        Ok(Self {
            _file: FlockGuard::from_locked_file(file),
        })
    }
}

pub fn load_gateway_state(
    state_dir: &Path,
    rig_name: &str,
) -> Result<Option<ManagedGatewayState>, OffrigError> {
    let path = gateway_state_path(state_dir, rig_name);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let state: ManagedGatewayState = serde_json::from_str(&text).map_err(|err| {
                OffrigError::Config(format!(
                    "corrupt managed Gateway state `{}`: {err}",
                    path.display()
                ))
            })?;
            if state.schema_version != MANAGED_GATEWAY_STATE_SCHEMA_VERSION {
                return Err(OffrigError::Config(format!(
                    "unsupported managed Gateway state schema_version `{}` in `{}` (expected `{}`)",
                    state.schema_version,
                    path.display(),
                    MANAGED_GATEWAY_STATE_SCHEMA_VERSION
                )));
            }
            Ok(Some(state))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(OffrigError::Config(format!(
            "failed reading managed Gateway state `{}`: {err}",
            path.display()
        ))),
    }
}

pub fn save_gateway_state(
    state_dir: &Path,
    state: &ManagedGatewayState,
) -> Result<PathBuf, OffrigError> {
    let path = gateway_state_path(state_dir, &state.rig_name);
    let rendered = serde_json::to_string_pretty(state)
        .map_err(|err| OffrigError::Config(format!("failed serializing Gateway state: {err}")))?;
    write_private_file_atomically(&path, format!("{rendered}\n").as_bytes())?;
    Ok(path)
}

pub fn remove_gateway_state(state_dir: &Path, rig_name: &str) -> Result<bool, OffrigError> {
    let path = gateway_state_path(state_dir, rig_name);
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(OffrigError::Config(format!(
            "failed removing managed Gateway state `{}`: {err}",
            path.display()
        ))),
    }
}

// ---------------------------------------------------------------------------
// Private filesystem, CSPRNG, secret scrubbing, and stale-PID reaping helpers
// ---------------------------------------------------------------------------

pub fn ensure_private_dir(dir: &Path) -> Result<(), OffrigError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|err| {
            OffrigError::Config(format!(
                "failed creating private directory `{}`: {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            OffrigError::Config(format!(
                "failed setting 0700 permissions on `{}`: {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

pub fn open_or_create_private_file(path: &Path) -> Result<File, OffrigError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|err| OffrigError::Config(format!("failed opening `{}`: {err}", path.display())))
}

pub fn open_new_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Expand leading `~/` against `HOME` (rejecting `~user`, matching `LocalSecretResolver`).
pub fn expand_user_token_path(raw: &str) -> Result<PathBuf, OffrigError> {
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| {
                OffrigError::Config(format!(
                    "cannot expand `~` in `--token-file {raw}`: `HOME` is not set"
                ))
            })?;
        let rest = raw.strip_prefix("~/").unwrap_or("");
        return Ok(if rest.is_empty() {
            PathBuf::from(home)
        } else {
            PathBuf::from(home).join(rest)
        });
    }
    if raw.starts_with('~') {
        return Err(OffrigError::Config(format!(
            "unsupported `~user` expansion in `--token-file {raw}`; pass an explicit path or `~/...`"
        )));
    }
    Ok(PathBuf::from(raw))
}

/// Atomically write `bytes` with `0600` permissions + `sync_all` + parent directory `fsync`
/// into an `offrig`-owned state directory (enforcing `0700` on the parent directory).
pub fn write_private_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), OffrigError> {
    write_private_file_atomically_inner(path, bytes, true)
}

/// Atomically write `bytes` with `0600` permissions for a user-supplied `--token-file` path:
/// only sets `0700` on *newly created* parent directories (never chmodding existing `$HOME` or `/tmp`).
pub fn write_private_file_atomically_for_user_path(
    path: &Path,
    bytes: &[u8],
) -> Result<(), OffrigError> {
    write_private_file_atomically_inner(path, bytes, false)
}

fn write_private_file_atomically_inner(
    path: &Path,
    bytes: &[u8],
    enforce_existing_parent_0700: bool,
) -> Result<(), OffrigError> {
    let raw_parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    if enforce_existing_parent_0700 {
        ensure_private_dir(parent)?;
    } else if !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| {
            OffrigError::Config(format!(
                "failed creating parent directory `{}`: {err}",
                parent.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("offrig.tmp");

    let mut chosen: Option<(PathBuf, File)> = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        match open_new_private_file(&candidate) {
            Ok(f) => {
                chosen = Some((candidate, f));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(OffrigError::Config(format!(
                    "failed creating temp file `{}`: {err}",
                    candidate.display()
                )));
            }
        }
    }
    let (tmp_path, mut file) = chosen.ok_or_else(|| {
        OffrigError::Config(format!(
            "failed allocating unique temporary file in `{}`",
            parent.display()
        ))
    })?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        scrub_and_remove_file(&tmp_path);
        return Err(OffrigError::Config(format!(
            "failed writing `{}`: {err}",
            tmp_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        scrub_and_remove_file(&tmp_path);
        return Err(OffrigError::Config(format!(
            "failed replacing `{}`: {err}",
            path.display()
        )));
    }
    fsync_dir(parent);
    Ok(())
}

/// Atomically rename `src` -> `dst` and `fsync` the parent directory.
pub fn atomic_rename_with_fsync(src: &Path, dst: &Path) -> Result<(), OffrigError> {
    fs::rename(src, dst).map_err(|err| {
        OffrigError::Config(format!(
            "failed promoting `{}` to `{}`: {err}",
            src.display(),
            dst.display()
        ))
    })?;
    if let Some(parent) = dst.parent() {
        fsync_dir(parent);
    }
    Ok(())
}

pub fn fsync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Overwrite a regular secret file with zero bytes, flush, and remove it (best-effort).
/// Never follows symlinks before overwriting.
pub fn scrub_and_remove_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_file() {
        let mut opts = OpenOptions::new();
        opts.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        if let Ok(mut f) = opts.open(path)
            && f.metadata().is_ok_and(|m| m.is_file())
        {
            let len = usize::try_from(meta.len()).unwrap_or(0).min(1024 * 1024);
            if len > 0 {
                let zeros = vec![0u8; len];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
    }
    fs::remove_file(path).is_ok()
}

/// Generate `n` cryptographically secure random bytes from OS entropy (`/dev/urandom`).
pub fn random_bytes(n: usize) -> Result<Vec<u8>, OffrigError> {
    let mut buf = vec![0u8; n];
    let mut file = File::open("/dev/urandom")
        .map_err(|err| OffrigError::Config(format!("failed opening `/dev/urandom`: {err}")))?;
    file.read_exact(&mut buf)
        .map_err(|err| OffrigError::Config(format!("failed reading OS entropy: {err}")))?;
    Ok(buf)
}

/// Generate a 32-byte (64 lowercase hex char) bearer token wrapped in [`SecretValue`].
pub fn generate_gateway_token() -> Result<SecretValue, OffrigError> {
    let bytes = random_bytes(32)?;
    Ok(SecretValue::new(hex_lower(&bytes)))
}

pub fn random_hex(bytes: usize) -> Result<String, OffrigError> {
    Ok(hex_lower(&random_bytes(bytes)?))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Reap stale `$XDG_STATE_HOME/offrig/tmp/deploy-<pid>-*` staging directories whose owning
/// PID is no longer alive, scrubbing any leftover `secrets.json` first.
pub fn reap_stale_staging_dirs(state_dir: &Path) -> usize {
    let tmp_root = deploy_tmp_root(state_dir);
    let Ok(entries) = fs::read_dir(&tmp_root) else {
        return 0;
    };
    let mut reaped = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix("deploy-") else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        if pid <= 0 || pid as u32 == std::process::id() {
            continue;
        }
        if is_pid_alive(pid) {
            continue;
        }
        let dir_path = entry.path();
        scrub_and_remove_file(&dir_path.join("secrets.json"));
        if fs::remove_dir_all(&dir_path).is_ok() {
            reaped += 1;
        }
    }
    reaped
}

#[cfg(unix)]
fn is_pid_alive(pid: i32) -> bool {
    use rustix::process::{Pid, test_kill_process};
    let Some(pid) = Pid::from_raw(pid) else {
        return false;
    };
    match test_kill_process(pid) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => true,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: i32) -> bool {
    false
}

/// Inspect managed Gateway metadata and WAL recovery state (if present) for `offrig rig status`.
pub fn inspect_managed_gateway_status(
    state_dir: &Path,
    rig_name: &str,
) -> Option<ManagedGatewayStatus> {
    let wal = inspect_gateway_wal(state_dir, None, rig_name).ok()?;
    inspect_managed_gateway_status_for_wal(&wal)
}

/// Derive a [`ManagedGatewayStatus`] summary from an already-loaded [`ManagedGatewayWalSnapshot`].
pub fn inspect_managed_gateway_status_for_wal(
    wal: &ManagedGatewayWalSnapshot,
) -> Option<ManagedGatewayStatus> {
    let recovery_state = wal.recovery_state();
    let Some(state) = wal.state.as_ref() else {
        return match recovery_state {
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            } => Some(ManagedGatewayStatus {
                provider: wal.provider_name().to_string(),
                worker_name: String::new(),
                account_id: String::new(),
                deployed_bundle_digest: String::new(),
                expected_bundle_digest: cloudflare::bundle::GATEWAY_BUNDLE_DIGEST.to_string(),
                worker_drifted: false,
                dockerfile_drifted: false,
                lifecycle_phase: ManagedGatewayLifecyclePhase::Deploying,
                recovery_state,
                pending_token_rotation: false,
                worker_deleted: false,
            }),
            _ => None,
        };
    };
    let pending_token_rotation = matches!(
        recovery_state,
        ManagedGatewayRecoveryState::PendingTokenRotation { .. }
    );
    let worker_deleted = matches!(
        recovery_state,
        ManagedGatewayRecoveryState::PartialDestroy { .. }
    );
    Some(ManagedGatewayStatus {
        provider: state.provider.clone(),
        worker_name: state.worker_name.clone(),
        account_id: state.account_id.clone(),
        deployed_bundle_digest: state.gateway_bundle_digest.clone(),
        expected_bundle_digest: cloudflare::bundle::GATEWAY_BUNDLE_DIGEST.to_string(),
        worker_drifted: state.gateway_worker_digest != cloudflare::bundle::GATEWAY_WORKER_DIGEST,
        dockerfile_drifted: state.gateway_dockerfile_digest
            != cloudflare::bundle::GATEWAY_DOCKERFILE_DIGEST,
        lifecycle_phase: state.lifecycle_phase,
        recovery_state,
        pending_token_rotation,
        worker_deleted,
    })
}

/// Evaluate read-only check #11 (`managed_gateway`) for `offrig rig doctor` on a configured Rig.
/// Returns `None` when neither `gateways/<rig>.json` nor a pending credential exists
/// (preserving exact 10-check contracts on unmanaged Cloudflare and non-Cloudflare Rigs).
pub fn diagnose_managed_gateway(
    state_dir: &Path,
    rig: &RigConfig,
    live_image_digest: Option<&str>,
) -> Option<crate::commands::rig::DoctorCheck> {
    diagnose_managed_gateway_inner(
        state_dir,
        &rig.name,
        WalRigConfigState::Present(Box::new(rig.clone())),
        live_image_digest,
    )
}

/// Inspect an **unconfigured** Rig name once and return all diagnostic metadata needed by
/// `offrig rig status`, `offrig rig doctor`, and `offrig doctor`.
/// Returns `None` when no managed Gateway WAL artifacts exist (`Absent`).
pub fn inspect_unconfigured_managed_gateway(
    state_dir: &Path,
    rig_name: &str,
) -> Option<UnconfiguredManagedGatewayDiagnostics> {
    use crate::commands::rig::{DoctorCheck, DoctorCheckStatus};

    let state_path = gateway_state_path(state_dir, rig_name);
    let wal = match inspect_gateway_wal_with_config(state_dir, WalRigConfigState::Missing, rig_name)
    {
        Ok(w) => w,
        Err(err) => {
            let detail = err.to_string();
            let hint = format!(
                "Inspect `{}` or redeploy with `offrig rig deploy {rig_name} --provider cloudflare --force`.",
                state_path.display()
            );
            return Some(UnconfiguredManagedGatewayDiagnostics {
                provider: "cloudflare".to_string(),
                endpoint: "unconfigured".to_string(),
                managed_gateway: None,
                doctor_check: DoctorCheck {
                    id: "managed_gateway".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: detail.clone(),
                    hint: Some(hint),
                },
                status_error: detail,
            });
        }
    };

    let recovery = wal.recovery_state();
    if recovery == ManagedGatewayRecoveryState::Absent {
        return None;
    }
    let provider = wal.provider_name().to_string();
    let endpoint = wal
        .state
        .as_ref()
        .map(|s| s.url.clone())
        .unwrap_or_else(|| "unconfigured".to_string());
    let managed_gateway = inspect_managed_gateway_status_for_wal(&wal);
    let status_error = wal
        .recovery_hint()
        .unwrap_or_else(|| "managed Gateway is not registered in config.toml".to_string());
    let doctor_check = diagnose_wal_snapshot(&wal, None)?;

    Some(UnconfiguredManagedGatewayDiagnostics {
        provider,
        endpoint,
        managed_gateway,
        doctor_check,
        status_error,
    })
}

fn diagnose_managed_gateway_inner(
    state_dir: &Path,
    rig_name: &str,
    rig_config: WalRigConfigState,
    live_image_digest: Option<&str>,
) -> Option<crate::commands::rig::DoctorCheck> {
    use crate::commands::rig::{DoctorCheck, DoctorCheckStatus};

    let state_path = gateway_state_path(state_dir, rig_name);
    let wal = match inspect_gateway_wal_with_config(state_dir, rig_config, rig_name) {
        Ok(w) => w,
        Err(err) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: err.to_string(),
                hint: Some(format!(
                    "Inspect `{}` or redeploy with `offrig rig deploy {rig_name} --provider cloudflare --force`.",
                    state_path.display()
                )),
            });
        }
    };
    diagnose_wal_snapshot(&wal, live_image_digest)
}

fn diagnose_wal_snapshot(
    wal: &ManagedGatewayWalSnapshot,
    live_image_digest: Option<&str>,
) -> Option<crate::commands::rig::DoctorCheck> {
    use crate::commands::rig::{DoctorCheck, DoctorCheckStatus};

    let rig_name = &wal.rig_name;
    let recovery = wal.recovery_state();
    let provider = wal.provider_name();

    let mut warnings: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    let state = match (&recovery, wal.state.as_ref()) {
        (ManagedGatewayRecoveryState::Absent, _) => return None,
        (
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            },
            _,
        ) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "orphaned pending credential `{}` exists without managed Gateway metadata",
                    wal.pending_token_path.display()
                ),
                hint: wal.recovery_hint(),
            });
        }
        (ManagedGatewayRecoveryState::PartialDestroy { .. }, Some(state)) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "managed Cloudflare Gateway `{}` is half-destroyed (Cloudflare Worker deleted; Container application teardown incomplete)",
                    state.worker_name
                ),
                hint: wal.recovery_hint(),
            });
        }
        (
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::InterruptedDeploy,
            },
            Some(state),
        ) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "managed Cloudflare Gateway `{}` has an interrupted deploy (WAL phase `deploying`; readiness or local registration incomplete)",
                    state.worker_name
                ),
                hint: wal.recovery_hint(),
            });
        }
        (
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::MissingManagedToken,
            },
            Some(state),
        ) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "managed Cloudflare Gateway `{}` is missing its managed credential file `{}`",
                    state.worker_name,
                    wal.live_token_path.display()
                ),
                hint: wal.recovery_hint(),
            });
        }
        (
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::MissingRigConfig,
            },
            Some(state),
        ) => {
            return Some(DoctorCheck {
                id: "managed_gateway".to_string(),
                status: DoctorCheckStatus::Fail,
                detail: format!(
                    "managed Cloudflare Gateway `{}` metadata exists without a `[rigs.{rig_name}]` config entry",
                    state.worker_name
                ),
                hint: wal.recovery_hint(),
            });
        }
        (ManagedGatewayRecoveryState::PendingTokenRotation { has_pending_file }, Some(state)) => {
            if wal.rig_config.is_missing() {
                let pending_detail = if *has_pending_file {
                    "an interrupted token rotation pending (`.token.pending` present)"
                } else {
                    "an interrupted token rotation recorded in WAL (`rotating_token`) without `.token.pending`"
                };
                return Some(DoctorCheck {
                    id: "managed_gateway".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!(
                        "managed Cloudflare Gateway `{}` has {pending_detail}, and its `[rigs.{rig_name}]` config entry is missing from config.toml",
                        state.worker_name
                    ),
                    hint: wal.recovery_hint(),
                });
            }
            if *has_pending_file {
                warnings.push(
                    "interrupted token rotation pending (.token.pending present)".to_string(),
                );
            } else {
                warnings.push(
                    "interrupted token rotation recorded in WAL (`rotating_token`) without `.token.pending`"
                        .to_string(),
                );
            }
            if let Some(h) = wal.recovery_hint() {
                hints.push(h);
            }
            state
        }
        (ManagedGatewayRecoveryState::TlsPendingProvisioned { domain }, Some(state)) => {
            let target = domain.as_deref().unwrap_or(&state.url);
            if live_image_digest.is_some() {
                warnings.push(format!(
                    "custom-domain TLS for `{target}` is now reachable, but local state still records `tls_pending_provisioned`"
                ));
                hints.push(format!(
                    "Run `offrig rig deploy {rig_name} --provider {provider}` to finalize state as active."
                ));
            } else {
                warnings.push(format!(
                    "custom-domain TLS provisioning for `{target}` is still pending (`tls_pending_provisioned`)"
                ));
                if let Some(h) = recovery.recovery_hint(rig_name, provider) {
                    hints.push(h);
                }
            }
            state
        }
        (ManagedGatewayRecoveryState::Clean, Some(state)) => state,
        (_, None) => return None,
    };

    // Check managed credential permissions (0600) if managed token file exists.
    if state.token_managed {
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&wal.live_token_path) {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Some(DoctorCheck {
                    id: "managed_gateway".to_string(),
                    status: DoctorCheckStatus::Fail,
                    detail: format!(
                        "managed credential file `{}` has overly permissive mode {mode:04o} (expected 0600)",
                        wal.live_token_path.display()
                    ),
                    hint: Some(format!(
                        "Run `chmod 0600 {}`.",
                        wal.live_token_path.display()
                    )),
                });
            }
        }
    }

    let worker_drifted = state.gateway_worker_digest != cloudflare::bundle::GATEWAY_WORKER_DIGEST;
    let dockerfile_drifted =
        state.gateway_dockerfile_digest != cloudflare::bundle::GATEWAY_DOCKERFILE_DIGEST;
    if state.gateway_bundle_digest != cloudflare::bundle::GATEWAY_BUNDLE_DIGEST
        || worker_drifted
        || dockerfile_drifted
    {
        match (worker_drifted, dockerfile_drifted) {
            (true, true) => warnings.push(
                "Cloudflare Worker code and base Container image are outdated (upgrading invalidates cached Snapshots)"
                    .to_string(),
            ),
            (false, true) => warnings.push(
                "base Container image is outdated (upgrading invalidates cached Snapshots)"
                    .to_string(),
            ),
            _ => warnings.push(
                "Cloudflare Worker code is outdated (Docker-less upgrade, preserves Snapshots)"
                    .to_string(),
            ),
        }
        hints.push(format!("Run `offrig rig upgrade {rig_name}`."));
    }

    if let (Some(live), Some(saved)) = (live_image_digest, state.image_ref.as_deref())
        && live != saved
    {
        warnings.push(format!(
            "live Gateway base image `{live}` differs from recorded state `{saved}`"
        ));
        if !hints.iter().any(|h| h.contains("rig upgrade")) {
            hints.push(format!(
                "Run `offrig rig upgrade {rig_name} --force` to resync."
            ));
        }
    }

    if let Some(rig) = wal.rig_config.as_ref()
        && !matches!(rig.provider, RigProviderConfig::Cloudflare { .. })
    {
        warnings.push(format!(
            "managed Cloudflare state exists but Rig `{}` is configured with provider `{}`",
            rig.name,
            rig.provider_kind()
        ));
    }

    if !warnings.is_empty() {
        return Some(DoctorCheck {
            id: "managed_gateway".to_string(),
            status: DoctorCheckStatus::Warn,
            detail: format!(
                "managed Cloudflare Gateway `{}`: {}",
                state.worker_name,
                warnings.join("; ")
            ),
            hint: (!hints.is_empty()).then(|| hints.join(" ")),
        });
    }

    Some(DoctorCheck {
        id: "managed_gateway".to_string(),
        status: DoctorCheckStatus::Pass,
        detail: format!(
            "managed Cloudflare Gateway `{}` (account {}) is up-to-date",
            state.worker_name, state.account_id
        ),
        hint: None,
    })
}
