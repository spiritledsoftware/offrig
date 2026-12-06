//! Explicit write-ahead-log (WAL) lifecycle and recovery state machine for managed
//! **Cloudflare Gateways** (per ADR-0017).
//!
//! Consolidates the four persisted local files for a managed Gateway:
//! 1. Gateway metadata (`$XDG_STATE_HOME/offrig/gateways/<rig>.json`)
//! 2. Live managed Bearer token (`$XDG_STATE_HOME/offrig/credentials/<rig>.cloudflare.token`)
//! 3. Pending deploy/rotation token (`$XDG_STATE_HOME/offrig/credentials/<rig>.cloudflare.token.pending`)
//! 4. User Rig config (`[rigs.<rig>]` in `config.toml`)
//!
//! into explicit persisted ([`ManagedGatewayLifecyclePhase`]) and derived
//! ([`ManagedGatewayRecoveryState`]) enums, plus explicit readiness
//! ([`GatewayReadinessOutcome`]) and dual-token recovery ([`PendingTokenResolution`])
//! outcome enums.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{ResolvedConfig, RigConfig};
use crate::deploy::cloudflare::probe::GatewayProbeOutcome;
use crate::deploy::{
    ManagedGatewayState, gateway_state_path, load_gateway_state, managed_credential_path,
    pending_credential_path,
};
use crate::error::OffrigError;

/// Persisted WAL lifecycle phase recorded in `$XDG_STATE_HOME/offrig/gateways/<rig>.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedGatewayLifecyclePhase {
    /// Cleanly deployed, registered in `config.toml`, and verified ready via `/v1/probe`.
    #[default]
    Active,
    /// `wrangler deploy` completed and checkpointed metadata, but readiness verification
    /// and/or local registration (`config.toml` + live token promotion) has not finished.
    Deploying,
    /// Worker deployed, live token promoted, and Rig registered in `config.toml`,
    /// but custom-domain TLS provisioning timed out before `/v1/probe` succeeded.
    TlsPendingProvisioned,
    /// Token rotation is in progress (`.token.pending` persisted before `wrangler secret put`
    /// and awaiting multi-isolate convergence and atomic promotion).
    RotatingToken,
    /// Two-phase destroy checkpoint: Cloudflare Worker deleted (Phase 1 complete),
    /// Container application deletion (Phase 2) and local cleanup (Phase 3) still pending.
    DestroyPendingContainer,
}

impl ManagedGatewayLifecyclePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deploying => "deploying",
            Self::TlsPendingProvisioned => "tls_pending_provisioned",
            Self::RotatingToken => "rotating_token",
            Self::DestroyPendingContainer => "destroy_pending_container",
        }
    }
}

/// Specific cause of a [`ManagedGatewayRecoveryState::PartialDeploy`] classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialDeployReason {
    /// `wrangler deploy` checkpointed `deploying`, but readiness/registration was interrupted.
    InterruptedDeploy,
    /// `.token.pending` exists without `gateways/<rig>.json` (interrupted before state checkpoint).
    OrphanedPendingToken,
    /// `gateways/<rig>.json` exists without a matching `[rigs.<rig>]` entry in `config.toml`.
    MissingRigConfig,
    /// Managed live credential file referenced by `gateways/<rig>.json` is missing on disk.
    MissingManagedToken,
}

/// Derived four-file WAL recovery classification for a managed Cloudflare Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManagedGatewayRecoveryState {
    /// Neither Gateway metadata nor a pending credential file exists on disk.
    Absent,
    /// Clean, active managed Gateway with consistent metadata, credential, and Rig config.
    Clean,
    /// Gateway was provisioned and registered, but custom-domain TLS was still pending.
    TlsPendingProvisioned {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
    },
    /// Interrupted or incomplete deploy across the four persisted local files.
    PartialDeploy { reason: PartialDeployReason },
    /// Token rotation was interrupted (`rotating_token` WAL phase and/or `.token.pending` present).
    PendingTokenRotation { has_pending_file: bool },
    /// Two-phase destroy interrupted after Cloudflare Worker deletion; Container cleanup pending.
    PartialDestroy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container_app_id: Option<String>,
    },
}

impl ManagedGatewayRecoveryState {
    /// Short deterministic recovery command/guidance for lifecycle errors and diagnostics.
    pub fn recovery_hint(&self, rig_name: &str) -> Option<String> {
        match self {
            Self::Absent | Self::Clean => None,
            Self::TlsPendingProvisioned { .. } => Some(format!(
                "Check TLS readiness with `offrig rig doctor {rig_name}` or re-run \
                 `offrig rig deploy {rig_name} --provider cloudflare` to finalize state once ready."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::InterruptedDeploy,
            } => Some(format!(
                "Re-run `offrig rig deploy {rig_name} --provider cloudflare` to resume readiness \
                 and registration, or run `offrig rig destroy {rig_name} --yes` to tear it down."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            } => Some(format!(
                "Re-run `offrig rig deploy {rig_name} --provider cloudflare` to clean up the \
                 orphaned pending token and finish deploying."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::MissingRigConfig,
            } => Some(format!(
                "Run `offrig rig deploy {rig_name} --provider cloudflare --force` to re-register, \
                 or `offrig rig destroy {rig_name} --yes` to tear down the deployed Cloudflare Gateway."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::MissingManagedToken,
            } => Some(format!(
                "Managed token file is missing; re-run `offrig rig deploy {rig_name} --provider cloudflare --force` \
                 to provision a fresh token or `offrig rig destroy {rig_name} --yes --force` to tear down."
            )),
            Self::PendingTokenRotation { .. } => Some(format!(
                "Run `offrig rig rotate-token {rig_name}` to complete recovery."
            )),
            Self::PartialDestroy { .. } => Some(format!(
                "Run `offrig rig destroy {rig_name} --yes` to finish cleanup."
            )),
        }
    }
}

/// Consolidated four-file snapshot of a managed Cloudflare Gateway's persisted local state.
#[derive(Debug, Clone)]
pub struct ManagedGatewayWalSnapshot {
    pub rig_name: String,
    pub state_path: PathBuf,
    pub live_token_path: PathBuf,
    pub pending_token_path: PathBuf,
    pub state: Option<ManagedGatewayState>,
    pub rig_config: Option<RigConfig>,
    pub config_checked: bool,
    pub has_live_token: bool,
    pub has_pending_token: bool,
}

impl ManagedGatewayWalSnapshot {
    /// Derive the explicit [`ManagedGatewayRecoveryState`] from all four persisted files.
    pub fn recovery_state(&self) -> ManagedGatewayRecoveryState {
        let Some(ref state) = self.state else {
            return if self.has_pending_token {
                ManagedGatewayRecoveryState::PartialDeploy {
                    reason: PartialDeployReason::OrphanedPendingToken,
                }
            } else {
                ManagedGatewayRecoveryState::Absent
            };
        };

        match state.lifecycle_phase {
            ManagedGatewayLifecyclePhase::DestroyPendingContainer => {
                ManagedGatewayRecoveryState::PartialDestroy {
                    container_app_id: state.container_app_id.clone(),
                }
            }
            ManagedGatewayLifecyclePhase::Deploying => ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::InterruptedDeploy,
            },
            ManagedGatewayLifecyclePhase::RotatingToken => {
                ManagedGatewayRecoveryState::PendingTokenRotation {
                    has_pending_file: self.has_pending_token,
                }
            }
            ManagedGatewayLifecyclePhase::Active
            | ManagedGatewayLifecyclePhase::TlsPendingProvisioned => {
                // Backwards compatibility: an existing `.token.pending` file written alongside
                // an Active/TlsPendingProvisioned state file indicates an interrupted rotation.
                if self.has_pending_token {
                    return ManagedGatewayRecoveryState::PendingTokenRotation {
                        has_pending_file: true,
                    };
                }
                if self.config_checked && self.rig_config.is_none() {
                    return ManagedGatewayRecoveryState::PartialDeploy {
                        reason: PartialDeployReason::MissingRigConfig,
                    };
                }
                if state.token_managed && !self.has_live_token {
                    return ManagedGatewayRecoveryState::PartialDeploy {
                        reason: PartialDeployReason::MissingManagedToken,
                    };
                }
                match state.lifecycle_phase {
                    ManagedGatewayLifecyclePhase::TlsPendingProvisioned => {
                        ManagedGatewayRecoveryState::TlsPendingProvisioned {
                            domain: state.custom_domain.clone(),
                        }
                    }
                    ManagedGatewayLifecyclePhase::Active => ManagedGatewayRecoveryState::Clean,
                    _ => unreachable!(),
                }
            }
        }
    }
}

/// Inspect all four persisted files for `rig_name` and construct a [`ManagedGatewayWalSnapshot`].
///
/// Pass `config_path = Some(...)` in lifecycle commands (`deploy`, `upgrade`, `rotate-token`,
/// `destroy`) to inspect `[rigs.<rig>]` in `config.toml`. Pass `None` only when the caller
/// has already resolved the Rig from config (e.g. `inspect_managed_gateway_status`).
pub fn inspect_gateway_wal(
    state_dir: &Path,
    config_path: Option<&Path>,
    rig_name: &str,
) -> Result<ManagedGatewayWalSnapshot, OffrigError> {
    let (rig_config, config_checked) = match config_path {
        Some(path) => {
            let cfg = load_user_config_allowing_missing(path)?;
            (cfg.rigs.get(rig_name).cloned(), true)
        }
        None => (None, false),
    };
    inspect_gateway_wal_with_config(state_dir, rig_config, config_checked, rig_name)
}

/// Inspect the managed Gateway state and credential files alongside an already-loaded
/// optional [`RigConfig`].
pub fn inspect_gateway_wal_with_config(
    state_dir: &Path,
    rig_config: Option<RigConfig>,
    config_checked: bool,
    rig_name: &str,
) -> Result<ManagedGatewayWalSnapshot, OffrigError> {
    let state_path = gateway_state_path(state_dir, rig_name);
    let pending_token_path = pending_credential_path(state_dir, rig_name);
    let state = load_gateway_state(state_dir, rig_name)?;
    let live_token_path = state
        .as_ref()
        .and_then(|s| s.managed_token_path.as_deref().map(PathBuf::from))
        .unwrap_or_else(|| managed_credential_path(state_dir, rig_name));
    let has_live_token = live_token_path.exists();
    let has_pending_token = pending_token_path.exists();

    Ok(ManagedGatewayWalSnapshot {
        rig_name: rig_name.to_string(),
        state_path,
        live_token_path,
        pending_token_path,
        state,
        rig_config,
        config_checked,
        has_live_token,
        has_pending_token,
    })
}

/// Explicit outcome of polling a deployed **Cloudflare Gateway**'s `/v1/probe` endpoint,
/// replacing the legacy `(Option<String>, bool)` TLS-pending tuple sentinel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayReadinessOutcome {
    /// `/v1/probe` returned HTTP 200 with `x-offrig-gateway-version: 1`.
    Ready { image_digest: Option<String> },
    /// The Cloudflare Worker was deployed, but custom-domain TLS certificate provisioning
    /// did not complete within `OFFRIG_CLOUDFLARE_TLS_TIMEOUT_SECS`.
    TlsPendingProvisioned {
        domain: String,
        timeout_secs: u64,
        last_reason: String,
    },
    /// Readiness verification failed (non-custom-domain timeout, Cloudflare Access denial,
    /// or other non-recoverable probe failure).
    Failed { reason: String },
}

/// Classification of dual-token liveness probes (`pending` vs `live`) during
/// interrupted token-rotation recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingTokenResolution {
    /// Pending token succeeded (`200`) and live token was rejected (`401`):
    /// promote `.token.pending` after multi-isolate settlement.
    PromotePending,
    /// Live token succeeded (`200`) and pending token was rejected (`401`):
    /// Cloudflare never switched to `.token.pending`; discard it and proceed fresh.
    DiscardStalePending,
    /// Gateway state is ambiguous (network/TLS outage, both accepted or both rejected,
    /// Access denial, or transient HTTP error): keep `.token.pending` intact and fail closed.
    Ambiguous {
        pending_summary: String,
        live_summary: String,
    },
}

/// Classify a `(pending_probe, live_probe)` pair into a deterministic
/// [`PendingTokenResolution`] action.
pub fn classify_pending_token_probes(
    pending_probe: &GatewayProbeOutcome,
    live_probe: &GatewayProbeOutcome,
) -> PendingTokenResolution {
    match (pending_probe, live_probe) {
        (GatewayProbeOutcome::Ready { .. }, GatewayProbeOutcome::Unauthorized) => {
            PendingTokenResolution::PromotePending
        }
        (GatewayProbeOutcome::Unauthorized, GatewayProbeOutcome::Ready { .. }) => {
            PendingTokenResolution::DiscardStalePending
        }
        (pending, live) => PendingTokenResolution::Ambiguous {
            pending_summary: describe_probe_outcome(pending),
            live_summary: describe_probe_outcome(live),
        },
    }
}

/// Render a human-readable, secret-free summary of a [`GatewayProbeOutcome`].
pub fn describe_probe_outcome(outcome: &GatewayProbeOutcome) -> String {
    match outcome {
        GatewayProbeOutcome::Ready { .. } => "HTTP 200 Ready".to_string(),
        GatewayProbeOutcome::Unauthorized => "HTTP 401 Unauthorized".to_string(),
        GatewayProbeOutcome::NotConfigured => "HTTP 503 Gateway not configured".to_string(),
        GatewayProbeOutcome::AccessDenied(msg) => format!("Access denied ({msg})"),
        GatewayProbeOutcome::NotFound => "HTTP 404 Not Found".to_string(),
        GatewayProbeOutcome::TransientHttp(code, msg) => format!("HTTP {code}: {msg}"),
        GatewayProbeOutcome::NetworkOrTls(msg) => format!("network/TLS error: {msg}"),
    }
}

pub(crate) fn load_user_config_allowing_missing(
    config_path: &Path,
) -> Result<ResolvedConfig, OffrigError> {
    if !config_path.exists() {
        return Ok(ResolvedConfig::default());
    }
    let path_str = config_path.to_string_lossy().into_owned();
    ResolvedConfig::load_user_only_with_env(|k| {
        (k == crate::config::ENV_OFFRIG_CONFIG).then(|| path_str.clone())
    })
}
