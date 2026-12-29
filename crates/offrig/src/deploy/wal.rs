//! Explicit write-ahead-log (WAL) lifecycle and recovery state machine for managed
//! **Gateways** (per ADR-0017).
//!
//! Consolidates the four persisted local files for a managed Gateway:
//! 1. Gateway metadata (`$XDG_STATE_HOME/offrig/gateways/<rig>.json`)
//! 2. Live managed Bearer token (`$XDG_STATE_HOME/offrig/credentials/<rig>.cloudflare.token`)
//! 3. Pending deploy/rotation token (`$XDG_STATE_HOME/offrig/credentials/<rig>.cloudflare.token.pending`)
//! 4. User Rig config (`[rigs.<rig>]` in `config.toml`)
//!
//! into explicit persisted ([`ManagedGatewayLifecyclePhase`]) and derived
//! ([`ManagedGatewayRecoveryState`]) enums without leaking provider-specific transport types.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{ResolvedConfig, RigConfig};
use crate::deploy::{
    ManagedGatewayState, credentials_dir, gateway_state_path, gateways_dir, load_gateway_state,
    managed_credential_path, pending_credential_path,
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
    /// Cloudflare Worker deployed, live token promoted, and Rig registered in `config.toml`,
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

/// Explicit state of `[rigs.<rig>]` in `config.toml` within a [`ManagedGatewayWalSnapshot`].
#[derive(Debug, Clone)]
pub enum WalRigConfigState {
    /// Caller did not inspect `config.toml` (for example, `inspect_managed_gateway_status`
    /// called for a Rig already resolved from config).
    Unchecked,
    /// `config.toml` was inspected and has no `[rigs.<rig>]` entry.
    Missing,
    /// `config.toml` contains `[rigs.<rig>]`.
    Present(Box<RigConfig>),
}

impl WalRigConfigState {
    pub fn as_ref(&self) -> Option<&RigConfig> {
        match self {
            Self::Present(cfg) => Some(cfg),
            Self::Unchecked | Self::Missing => None,
        }
    }

    pub fn into_option(self) -> Option<RigConfig> {
        match self {
            Self::Present(cfg) => Some(*cfg),
            Self::Unchecked | Self::Missing => None,
        }
    }

    pub fn is_present(&self) -> bool {
        matches!(self, Self::Present(_))
    }

    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}

/// Derived four-file WAL recovery classification for a managed Gateway.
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
    pub fn recovery_hint(&self, rig_name: &str, provider: &str) -> Option<String> {
        match self {
            Self::Absent | Self::Clean => None,
            Self::TlsPendingProvisioned { .. } => Some(format!(
                "Check TLS readiness with `offrig rig doctor {rig_name}` or re-run \
                 `offrig rig deploy {rig_name} --provider {provider}` to finalize state once ready."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::InterruptedDeploy,
            } => Some(format!(
                "Re-run `offrig rig deploy {rig_name} --provider {provider}` to resume readiness \
                 and registration, or run `offrig rig destroy {rig_name} --yes` to tear it down."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            } => Some(format!(
                "Run `offrig rig deploy {rig_name} --provider {provider} --force` to adopt/reconcile \
                 reusing the pending token, or `offrig rig destroy {rig_name} --yes --force` to tear it down."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::MissingRigConfig,
            } => Some(format!(
                "Run `offrig rig deploy {rig_name} --provider {provider} --force` to re-register, \
                 or `offrig rig destroy {rig_name} --yes` to tear down the deployed Gateway."
            )),
            Self::PartialDeploy {
                reason: PartialDeployReason::MissingManagedToken,
            } => Some(format!(
                "Managed token file is missing; re-run `offrig rig deploy {rig_name} --provider {provider} --force` \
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

/// Consolidated four-file snapshot of a managed Gateway's persisted local state.
#[derive(Debug, Clone)]
pub struct ManagedGatewayWalSnapshot {
    pub rig_name: String,
    pub state_path: PathBuf,
    pub live_token_path: PathBuf,
    pub pending_token_path: PathBuf,
    pub state: Option<ManagedGatewayState>,
    pub rig_config: WalRigConfigState,
    pub has_live_token: bool,
    pub has_pending_token: bool,
}

impl ManagedGatewayWalSnapshot {
    /// Provider name for this WAL snapshot (`state.provider` when present, defaulting to `"cloudflare"`).
    pub fn provider_name(&self) -> &str {
        self.state
            .as_ref()
            .map(|s| s.provider.as_str())
            .unwrap_or("cloudflare")
    }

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
                if self.rig_config.is_missing() {
                    return ManagedGatewayRecoveryState::PartialDeploy {
                        reason: PartialDeployReason::MissingRigConfig,
                    };
                }
                if state.token_managed && !self.has_live_token {
                    return ManagedGatewayRecoveryState::PartialDeploy {
                        reason: PartialDeployReason::MissingManagedToken,
                    };
                }
                if state.lifecycle_phase == ManagedGatewayLifecyclePhase::TlsPendingProvisioned {
                    ManagedGatewayRecoveryState::TlsPendingProvisioned {
                        domain: state.custom_domain.clone(),
                    }
                } else {
                    ManagedGatewayRecoveryState::Clean
                }
            }
        }
    }

    /// Context-aware recovery guidance accounting for whether `[rigs.<name>]` exists in `config.toml`.
    pub fn recovery_hint(&self) -> Option<String> {
        let recovery = self.recovery_state();
        let provider = self.provider_name();
        if matches!(
            recovery,
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken
            }
        ) && self.rig_config.is_present()
        {
            return Some(format!(
                "Remove orphaned `{}` if `{}` is an unmanaged Rig, run \
                 `offrig rig deploy {} --provider {provider} --force` to adopt/reconcile reusing \
                 the pending token, or run `offrig rig destroy {} --yes --force` to tear it down.",
                self.pending_token_path.display(),
                self.rig_name,
                self.rig_name,
                self.rig_name
            ));
        }
        if let ManagedGatewayRecoveryState::PendingTokenRotation { has_pending_file } = recovery
            && self.rig_config.is_missing()
        {
            let pending_note = if has_pending_file {
                format!(
                    " (pending token `{}` exists on disk)",
                    self.pending_token_path.display()
                )
            } else {
                String::new()
            };
            return Some(format!(
                "`[rigs.{rig}]` is missing from config.toml while a token rotation is pending{pending_note}; \
                 restore `[rigs.{rig}]` and run `offrig rig rotate-token {rig}` to complete recovery, \
                 or run `offrig rig destroy {rig} --yes` to tear down the deployed Gateway.",
                rig = self.rig_name
            ));
        }
        recovery.recovery_hint(&self.rig_name, provider)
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
    let rig_config = match config_path {
        Some(path) => {
            let cfg = load_user_config_allowing_missing(path)?;
            match cfg.rigs.get(rig_name).cloned() {
                Some(rig) => WalRigConfigState::Present(Box::new(rig)),
                None => WalRigConfigState::Missing,
            }
        }
        None => WalRigConfigState::Unchecked,
    };
    inspect_gateway_wal_with_config(state_dir, rig_config, rig_name)
}

/// Inspect the managed Gateway state and credential files alongside an already-determined
/// [`WalRigConfigState`].
pub fn inspect_gateway_wal_with_config(
    state_dir: &Path,
    rig_config: WalRigConfigState,
    rig_name: &str,
) -> Result<ManagedGatewayWalSnapshot, OffrigError> {
    let state_path = gateway_state_path(state_dir, rig_name);
    let pending_token_path = pending_credential_path(state_dir, rig_name);
    let state = load_gateway_state(state_dir, rig_name)?;
    let live_token_path = state
        .as_ref()
        .map(|s| s.live_credential_path(state_dir))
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
        has_live_token,
        has_pending_token,
    })
}

/// Discover every Rig name that has persisted managed Gateway state (`gateways/<rig>.json`)
/// or an orphaned pending credential (`credentials/<rig>.cloudflare.token.pending`) on disk.
pub fn discover_managed_gateway_rigs(state_dir: &Path) -> Vec<String> {
    let mut names = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(gateways_dir(state_dir)) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            if let Some(name) = file_name.to_str()
                && let Some(rig) = name.strip_suffix(".json")
                && !rig.is_empty()
                && !rig.starts_with('.')
            {
                names.insert(rig.to_string());
            }
        }
    }
    if let Ok(entries) = fs::read_dir(credentials_dir(state_dir)) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            if let Some(name) = file_name.to_str()
                && let Some(rig) = name.strip_suffix(".cloudflare.token.pending")
                && !rig.is_empty()
                && !rig.starts_with('.')
            {
                names.insert(rig.to_string());
            }
        }
    }
    names.into_iter().collect()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy::{ImageSourceKind, MANAGED_GATEWAY_STATE_SCHEMA_VERSION};

    fn sample_snapshot(
        lifecycle_phase: ManagedGatewayLifecyclePhase,
        rig_config: WalRigConfigState,
        has_live_token: bool,
        has_pending_token: bool,
    ) -> ManagedGatewayWalSnapshot {
        let state = ManagedGatewayState {
            schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
            rig_name: "prod".to_string(),
            provider: "cloudflare".to_string(),
            account_id: "acct-1".to_string(),
            account_name: None,
            worker_name: "offrig-gw-prod".to_string(),
            url: "https://offrig-gw-prod.acct.workers.dev".to_string(),
            workers_dev: true,
            custom_domain: None,
            route: None,
            container_app_name: "offrig-gw-prod-sandboxdo".to_string(),
            container_app_id: None,
            deployed_offrig_version: "0.9.0".to_string(),
            worker_version_id: None,
            gateway_bundle_digest: "bundle".to_string(),
            gateway_worker_digest: "worker".to_string(),
            gateway_dockerfile_digest: "dockerfile".to_string(),
            image_ref: None,
            image_source: ImageSourceKind::OciMirror,
            token_managed: true,
            managed_token_path: Some("/state/credentials/prod.cloudflare.token".to_string()),
            lifecycle_phase,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        };
        ManagedGatewayWalSnapshot {
            rig_name: "prod".to_string(),
            state_path: PathBuf::from("/state/gateways/prod.json"),
            live_token_path: PathBuf::from("/state/credentials/prod.cloudflare.token"),
            pending_token_path: PathBuf::from("/state/credentials/prod.cloudflare.token.pending"),
            state: Some(state),
            rig_config,
            has_live_token,
            has_pending_token,
        }
    }

    #[test]
    fn pending_token_rotation_precedes_missing_rig_config() {
        // RotatingToken + .token.pending + Missing rig config -> PendingTokenRotation (not MissingRigConfig).
        let rotating_with_pending = sample_snapshot(
            ManagedGatewayLifecyclePhase::RotatingToken,
            WalRigConfigState::Missing,
            true,
            true,
        );
        assert_eq!(
            rotating_with_pending.recovery_state(),
            ManagedGatewayRecoveryState::PendingTokenRotation {
                has_pending_file: true,
            }
        );
        let hint = rotating_with_pending
            .recovery_hint()
            .expect("hint expected");
        assert!(hint.contains("[rigs.prod]"), "hint={hint}");
        assert!(hint.contains("rotate-token prod"), "hint={hint}");
        assert!(
            hint.contains("prod.cloudflare.token.pending"),
            "hint={hint}"
        );

        // RotatingToken without .token.pending + Missing rig config -> PendingTokenRotation { has_pending_file: false }.
        let rotating_without_pending = sample_snapshot(
            ManagedGatewayLifecyclePhase::RotatingToken,
            WalRigConfigState::Missing,
            true,
            false,
        );
        assert_eq!(
            rotating_without_pending.recovery_state(),
            ManagedGatewayRecoveryState::PendingTokenRotation {
                has_pending_file: false,
            }
        );
        let hint_no_file = rotating_without_pending
            .recovery_hint()
            .expect("hint expected");
        assert!(hint_no_file.contains("[rigs.prod]"), "hint={hint_no_file}");
        assert!(
            hint_no_file.contains("rotate-token prod"),
            "hint={hint_no_file}"
        );

        // Active / TlsPendingProvisioned + .token.pending + Missing rig config -> PendingTokenRotation { has_pending_file: true }.
        for phase in [
            ManagedGatewayLifecyclePhase::Active,
            ManagedGatewayLifecyclePhase::TlsPendingProvisioned,
        ] {
            let legacy_pending = sample_snapshot(phase, WalRigConfigState::Missing, true, true);
            assert_eq!(
                legacy_pending.recovery_state(),
                ManagedGatewayRecoveryState::PendingTokenRotation {
                    has_pending_file: true,
                },
                "phase={phase:?}"
            );
        }

        // Active / TlsPendingProvisioned WITHOUT .token.pending + Missing rig config -> MissingRigConfig unchanged.
        for phase in [
            ManagedGatewayLifecyclePhase::Active,
            ManagedGatewayLifecyclePhase::TlsPendingProvisioned,
        ] {
            let missing_cfg = sample_snapshot(phase, WalRigConfigState::Missing, true, false);
            assert_eq!(
                missing_cfg.recovery_state(),
                ManagedGatewayRecoveryState::PartialDeploy {
                    reason: PartialDeployReason::MissingRigConfig,
                },
                "phase={phase:?}"
            );
        }

        // RotatingToken + Unchecked rig config keeps the normal rotate-token hint without claiming config is missing.
        let unchecked = sample_snapshot(
            ManagedGatewayLifecyclePhase::RotatingToken,
            WalRigConfigState::Unchecked,
            true,
            true,
        );
        let unchecked_hint = unchecked.recovery_hint().expect("hint expected");
        assert!(
            !unchecked_hint.contains("missing from config.toml"),
            "hint={unchecked_hint}"
        );
        assert!(
            unchecked_hint.contains("rotate-token prod"),
            "hint={unchecked_hint}"
        );
    }
}
