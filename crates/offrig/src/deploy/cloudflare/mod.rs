//! **Cloudflare Gateway** lifecycle orchestrator (`CloudflareGatewayDeployer`),
//! keeping all Wrangler, OCI mirroring, and secret-rotation logic cleanly separated
//! from the runtime pure-Rust [`crate::provider::cloudflare::CloudflareProvider`].

pub mod bundle;
pub mod oci_mirror;
pub mod probe;
pub mod wrangler;

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::Instant;

use crate::config::rig_store::{remove_rig, upsert_rig};
use crate::config::{
    RigConfig, RigProviderConfig, SecretSource, normalize_cloudflare_url,
    validate_cloudflare_default_disk_mib, validate_rig_name,
};
use crate::daemon::client::best_effort_invalidate_sandbox;
use crate::deploy::cloudflare::bundle::{
    GATEWAY_BUNDLE_DIGEST, GATEWAY_DOCKERFILE_DIGEST, GATEWAY_PREBUILT_IMAGE_REF,
    GATEWAY_WORKER_DIGEST, StagedBaseImage, StagingDir, WranglerRenderSpec, default_worker_name,
    validate_worker_name,
};
use crate::deploy::cloudflare::oci_mirror::{
    OciMirror, ReqwestOciMirror, is_valid_cloudflare_managed_image_ref,
};
use crate::deploy::cloudflare::probe::{
    GatewayProbeOutcome, GatewayProber, GatewayReadinessOutcome, PendingTokenResolution,
    ReqwestGatewayProber, classify_pending_token_probes, describe_probe_outcome,
};
use crate::deploy::cloudflare::wrangler::{
    ProcessWranglerRunner, WorkerCollisionStatus, WranglerRunner, WranglerWhoami,
};
use crate::deploy::{
    DeployOutcome, DeployRequest, DestroyOutcome, DestroyRequest, GatewayDeployer,
    GatewayLockGuard, ImageSourceKind, InteractivePrompt, MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
    ManagedGatewayLifecyclePhase, ManagedGatewayRecoveryState, ManagedGatewayState,
    ManagedGatewayWalSnapshot, PartialDeployReason, RotateTokenOutcome, RotateTokenRequest,
    StdioPrompt, UpgradeOutcome, UpgradeRequest, atomic_rename_with_fsync, expand_user_token_path,
    generate_gateway_token, inspect_gateway_wal, now_rfc3339, pending_credential_path,
    reap_stale_staging_dirs, remove_gateway_state, save_gateway_state, scrub_and_remove_file,
    write_private_file_atomically, write_private_file_atomically_for_user_path,
};
use crate::error::OffrigError;
use crate::progress::{
    DEFAULT_PROGRESS_GRACE, DEFAULT_PROGRESS_HEARTBEAT, ProgressPhase, ProgressSink,
    run_phase_with_heartbeat,
};
use crate::secrets::{LocalSecretResolver, SecretResolver, SecretValue};

pub const ENV_DEPLOY_READY_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_DEPLOY_READY_TIMEOUT_SECS";
pub const ENV_TLS_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_TLS_TIMEOUT_SECS";
pub const ENV_ROTATE_SETTLE_SECS: &str = "OFFRIG_CLOUDFLARE_ROTATE_SETTLE_SECS";
pub const ENV_ROTATE_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_ROTATE_TIMEOUT_SECS";

pub const DEFAULT_DEPLOY_READY_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_TLS_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_ROTATE_SETTLE_SECS: u64 = 25;
pub const DEFAULT_ROTATE_TIMEOUT_SECS: u64 = 90;
pub const ROTATE_CONSECUTIVE_SUCCESSES: u32 = 5;
pub const MIN_GATEWAY_TOKEN_BYTES: usize = 16;

const MIN_API_TOKEN_SCOPES_HINT: &str = "Minimum Cloudflare API token scopes: Account -> Workers Scripts: Edit, \
     Account -> Workers Containers: Write (plus Zone -> Workers Routes: Edit / SSL for --custom-domain or --route).";

#[derive(Debug, Clone, Copy)]
pub struct CloudflareDeployTimings {
    pub deploy_ready_timeout: Duration,
    pub tls_timeout: Duration,
    pub rotate_settle: Duration,
    pub rotate_timeout: Duration,
    pub rotate_probe_interval: Duration,
    pub heartbeat: Duration,
}

impl CloudflareDeployTimings {
    pub fn from_env() -> Result<Self, OffrigError> {
        let deploy_ready_secs = parse_env_u64(
            ENV_DEPLOY_READY_TIMEOUT_SECS,
            DEFAULT_DEPLOY_READY_TIMEOUT_SECS,
            1,
            3600,
        )?;
        let tls_secs = parse_env_u64(ENV_TLS_TIMEOUT_SECS, DEFAULT_TLS_TIMEOUT_SECS, 1, 3600)?;
        let rotate_settle_secs =
            parse_env_u64(ENV_ROTATE_SETTLE_SECS, DEFAULT_ROTATE_SETTLE_SECS, 0, 600)?;
        let rotate_timeout_secs = parse_env_u64(
            ENV_ROTATE_TIMEOUT_SECS,
            DEFAULT_ROTATE_TIMEOUT_SECS,
            1,
            1800,
        )?;
        if rotate_timeout_secs <= rotate_settle_secs {
            return Err(OffrigError::Config(format!(
                "`{ENV_ROTATE_TIMEOUT_SECS}` ({rotate_timeout_secs}s) must be greater than \
                 `{ENV_ROTATE_SETTLE_SECS}` ({rotate_settle_secs}s)"
            )));
        }
        Ok(Self {
            deploy_ready_timeout: Duration::from_secs(deploy_ready_secs),
            tls_timeout: Duration::from_secs(tls_secs),
            rotate_settle: Duration::from_secs(rotate_settle_secs),
            rotate_timeout: Duration::from_secs(rotate_timeout_secs),
            rotate_probe_interval: Duration::from_secs(1),
            heartbeat: DEFAULT_PROGRESS_HEARTBEAT,
        })
    }
}

pub struct CloudflareGatewayDeployer<W, M, P, I> {
    wrangler: W,
    mirror: M,
    prober: P,
    prompt: I,
    timings: CloudflareDeployTimings,
    prebuilt_image_override: Option<Option<String>>,
    env_overrides: Option<std::collections::HashMap<String, String>>,
}

impl
    CloudflareGatewayDeployer<
        ProcessWranglerRunner,
        ReqwestOciMirror,
        ReqwestGatewayProber,
        StdioPrompt,
    >
{
    pub fn production() -> Result<Self, OffrigError> {
        Ok(Self {
            wrangler: ProcessWranglerRunner::new(),
            mirror: ReqwestOciMirror::new(),
            prober: ReqwestGatewayProber::new()?,
            prompt: StdioPrompt,
            timings: CloudflareDeployTimings::from_env()?,
            prebuilt_image_override: None,
            env_overrides: None,
        })
    }
}

impl<W, M, P, I> CloudflareGatewayDeployer<W, M, P, I>
where
    W: WranglerRunner,
    M: OciMirror,
    P: GatewayProber,
    I: InteractivePrompt,
{
    pub fn with_components(
        wrangler: W,
        mirror: M,
        prober: P,
        prompt: I,
        timings: CloudflareDeployTimings,
    ) -> Self {
        Self {
            wrangler,
            mirror,
            prober,
            prompt,
            timings,
            prebuilt_image_override: None,
            env_overrides: None,
        }
    }

    pub fn with_prebuilt_image_ref(mut self, image_ref: Option<String>) -> Self {
        self.prebuilt_image_override = Some(image_ref);
        self
    }

    /// Supply an explicit environment map (insulating tests from ambient `CLOUDFLARE_*` env vars).
    pub fn with_env_overrides(mut self, env: std::collections::HashMap<String, String>) -> Self {
        self.env_overrides = Some(env);
        self
    }

    fn lookup_env(&self, key: &str) -> Option<String> {
        match &self.env_overrides {
            Some(map) => map.get(key).cloned(),
            None => std::env::var(key).ok(),
        }
    }

    fn effective_prebuilt_image_ref(&self) -> Option<&str> {
        match &self.prebuilt_image_override {
            Some(opt) => opt.as_deref(),
            None => GATEWAY_PREBUILT_IMAGE_REF,
        }
    }

    async fn authenticate_and_resolve_account(
        &self,
        explicit_account_id: Option<&str>,
        saved_account_id: Option<&str>,
        non_interactive: bool,
        sink: &mut dyn ProgressSink,
    ) -> Result<(String, Option<String>), OffrigError> {
        let whoami: WranglerWhoami = run_phase_with_heartbeat(
            sink,
            ProgressPhase::AuthenticateCloudflare,
            None,
            DEFAULT_PROGRESS_GRACE,
            self.timings.heartbeat,
            async {
                self.wrangler.check_version().await?;
                self.wrangler.whoami().await
            },
        )
        .await?;

        let whoami = if whoami.logged_in {
            whoami
        } else {
            let api_token_set = self
                .lookup_env("CLOUDFLARE_API_TOKEN")
                .is_some_and(|v| !v.trim().is_empty());
            if api_token_set {
                return Err(OffrigError::Config(format!(
                    "`CLOUDFLARE_API_TOKEN` is set but `wrangler whoami` reported unauthenticated. \
                     Verify the token is valid and not expired. {MIN_API_TOKEN_SCOPES_HINT}"
                )));
            }
            if non_interactive || !self.prompt.is_tty() {
                return Err(OffrigError::Config(format!(
                    "Cloudflare authentication required in non-interactive mode: \
                     set `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` or run `wrangler login` interactively. \
                     {MIN_API_TOKEN_SCOPES_HINT}"
                )));
            }
            // Interactive `wrangler login` runs outside progress heartbeat ticking with inherited stdio.
            self.wrangler.login().await?;
            let after = self.wrangler.whoami().await?;
            if !after.logged_in {
                return Err(OffrigError::Config(
                    "`wrangler login` completed but `wrangler whoami` still reports unauthenticated"
                        .into(),
                ));
            }
            after
        };

        let env_account_id = self
            .lookup_env("CLOUDFLARE_ACCOUNT_ID")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Precedence: explicit `--account-id` > saved `state.account_id` (prevents cross-account
        // drift on upgrade/rotate-token/destroy) > `CLOUDFLARE_ACCOUNT_ID` > `wrangler whoami`.
        if let Some(id) = explicit_account_id.map(str::trim).filter(|s| !s.is_empty()) {
            let name = whoami
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.name.clone());
            return Ok((id.to_string(), name));
        }
        if let Some(id) = saved_account_id {
            let name = whoami
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.name.clone());
            return Ok((id.to_string(), name));
        }
        if let Some(id) = env_account_id {
            let name = whoami
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.name.clone());
            return Ok((id, name));
        }

        match whoami.accounts.as_slice() {
            [] => Err(OffrigError::Config(
                "no Cloudflare accounts returned by `wrangler whoami`: pass `--account-id <ID>` \
                 or set `CLOUDFLARE_ACCOUNT_ID`"
                    .into(),
            )),
            [only] => Ok((only.id.clone(), Some(only.name.clone()))),
            many => {
                let display: Vec<String> = many
                    .iter()
                    .map(|a| format!("{} ({})", a.name, a.id))
                    .collect();
                if non_interactive || !self.prompt.is_tty() {
                    return Err(OffrigError::Config(format!(
                        "multiple Cloudflare accounts available ({}); pass `--account-id <ID>` or \
                         set `CLOUDFLARE_ACCOUNT_ID`",
                        display.join(", ")
                    )));
                }
                let chosen = self
                    .prompt
                    .select_option("Select a Cloudflare account for this Gateway:", &display)
                    .await?;
                let acct = &many[chosen];
                Ok((acct.id.clone(), Some(acct.name.clone())))
            }
        }
    }

    async fn resolve_base_image(
        &self,
        account_id: &str,
        explicit_base_image: Option<&str>,
        build_local: bool,
        sink: &mut dyn ProgressSink,
    ) -> Result<(StagedBaseImage, ImageSourceKind, Option<String>), OffrigError> {
        if build_local {
            return Ok((
                StagedBaseImage::LocalDockerfile,
                ImageSourceKind::LocalBuild,
                None,
            ));
        }
        let source_ref = explicit_base_image.or_else(|| self.effective_prebuilt_image_ref());
        let Some(source_ref) = source_ref else {
            return Ok((
                StagedBaseImage::LocalDockerfile,
                ImageSourceKind::LocalBuild,
                None,
            ));
        };

        // Short-circuit if `--base-image` already points at a digest-pinned image in this account's
        // managed Cloudflare registry (no mirroring required).
        if is_valid_cloudflare_managed_image_ref(source_ref, account_id) {
            return Ok((
                StagedBaseImage::ManagedRegistryRef(source_ref.to_string()),
                ImageSourceKind::OciMirror,
                Some(source_ref.to_string()),
            ));
        }

        let mirrored = run_phase_with_heartbeat(
            sink,
            ProgressPhase::MirrorGatewayImage,
            None,
            Duration::ZERO,
            self.timings.heartbeat,
            async {
                self.mirror
                    .mirror_to_cloudflare(source_ref, account_id, &self.wrangler)
                    .await
            },
        )
        .await?;

        Ok((
            StagedBaseImage::ManagedRegistryRef(mirrored.managed_image_ref.clone()),
            ImageSourceKind::OciMirror,
            Some(mirrored.managed_image_ref),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_for_gateway_ready(
        &self,
        url: &str,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
        custom_domain: Option<&str>,
        worker_name: &str,
        sink: &mut dyn ProgressSink,
    ) -> Result<GatewayReadinessOutcome, OffrigError> {
        let (phase, detail, timeout, env_name, poll_interval) = match custom_domain {
            Some(domain) => (
                ProgressPhase::WaitCustomDomainTls,
                Some(domain.to_string()),
                self.timings.tls_timeout,
                ENV_TLS_TIMEOUT_SECS,
                Duration::from_secs(3),
            ),
            None => (
                ProgressPhase::WaitGatewayReady,
                Some(worker_name.to_string()),
                self.timings.deploy_ready_timeout,
                ENV_DEPLOY_READY_TIMEOUT_SECS,
                Duration::from_millis(500),
            ),
        };

        let deadline = Instant::now() + timeout;
        let mut non_ready_outcome: Option<GatewayReadinessOutcome> = None;
        let poll_fut = run_phase_with_heartbeat(
            sink,
            phase,
            detail,
            Duration::ZERO,
            self.timings.heartbeat,
            async {
                let mut backoff = poll_interval;
                let mut last_reason;
                let mut last_probe_was_tls_or_dns;
                loop {
                    match self
                        .prober
                        .probe(url, token, cf_access_id, cf_access_secret)
                        .await?
                    {
                        GatewayProbeOutcome::Ready {
                            gateway_version,
                            image_digest,
                        } => {
                            if gateway_version.as_deref() != Some("1") {
                                last_probe_was_tls_or_dns = false;
                                last_reason = format!(
                                    "unexpected `x-offrig-gateway-version` header: {:?}",
                                    gateway_version
                                );
                            } else {
                                return Ok(image_digest);
                            }
                        }
                        GatewayProbeOutcome::AccessDenied(msg) => {
                            let reason = format!(
                                "{msg} (configure `--cf-access-client-id-{{env|file}}` and `--cf-access-client-secret-{{env|file}}`)"
                            );
                            non_ready_outcome = Some(GatewayReadinessOutcome::Failed {
                                reason: reason.clone(),
                            });
                            return Err(OffrigError::Config(reason));
                        }
                        GatewayProbeOutcome::NotConfigured => {
                            last_probe_was_tls_or_dns = false;
                            last_reason = "HTTP 503 Gateway not configured".to_string();
                        }
                        GatewayProbeOutcome::Unauthorized => {
                            last_probe_was_tls_or_dns = false;
                            last_reason = "HTTP 401 Unauthorized (token propagating)".to_string();
                        }
                        GatewayProbeOutcome::NotFound => {
                            last_probe_was_tls_or_dns = true;
                            last_reason = "HTTP 404 Not Found (route/DNS propagating)".to_string();
                        }
                        GatewayProbeOutcome::TransientHttp(code, msg) => {
                            last_probe_was_tls_or_dns = false;
                            last_reason = format!("HTTP {code}: {msg}");
                        }
                        GatewayProbeOutcome::NetworkOrTls(msg) => {
                            last_probe_was_tls_or_dns = true;
                            last_reason = msg;
                        }
                    }

                    let now = Instant::now();
                    if now >= deadline {
                        if let Some(domain) = custom_domain
                            && last_probe_was_tls_or_dns
                        {
                            non_ready_outcome =
                                Some(GatewayReadinessOutcome::TlsPendingProvisioned {
                                    domain: domain.to_string(),
                                    timeout_secs: timeout.as_secs(),
                                    last_reason: last_reason.clone(),
                                });
                            return Err(OffrigError::Config(format!(
                                "custom-domain TLS provisioning timed out after {}s for `{domain}`",
                                timeout.as_secs()
                            )));
                        }
                        let reason = format!(
                            "timed out after {}s waiting for Cloudflare Gateway `{url}` \
                             (limit `{env_name}`): last probe error: {last_reason}",
                            timeout.as_secs()
                        );
                        non_ready_outcome = Some(GatewayReadinessOutcome::Failed {
                            reason: reason.clone(),
                        });
                        return Err(OffrigError::Config(reason));
                    }
                    let sleep_dur = backoff.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_dur).await;
                    if custom_domain.is_none() {
                        backoff = (backoff * 2).min(Duration::from_secs(2));
                    }
                }
            },
        );

        match await_with_signal_interrupt(poll_fut).await {
            Ok(image_digest) => Ok(GatewayReadinessOutcome::Ready { image_digest }),
            Err(err) => match non_ready_outcome {
                Some(outcome) => Ok(outcome),
                None => Err(err),
            },
        }
    }

    async fn settle_rotated_token_or_preserve_pending(
        &self,
        ctx: &TokenSettlementContext<'_>,
        sink: &mut dyn ProgressSink,
    ) -> Result<u64, OffrigError> {
        match self
            .settle_rotated_token(
                ctx.url,
                ctx.candidate_token,
                ctx.cf_access_id,
                ctx.cf_access_secret,
                sink,
            )
            .await
        {
            Ok(ms) => Ok(ms),
            Err(err @ OffrigError::Interrupted { .. }) => {
                let _ = sink
                    .warning(format!(
                        "interrupted during token settlement; kept `{}` on disk — re-run `offrig rig rotate-token {}` to finish promotion",
                        ctx.pending_path.display(),
                        ctx.rig_name
                    ))
                    .await;
                Err(err)
            }
            Err(err) => {
                let refs: Vec<&str> = ctx
                    .secrets_for_redaction
                    .iter()
                    .map(String::as_str)
                    .collect();
                let redacted = err.redact_with(&refs);
                Err(OffrigError::Config(format!(
                    "{redacted} (kept `{}` on disk — re-run `offrig rig rotate-token {}` to finish promotion)",
                    ctx.pending_path.display(),
                    ctx.rig_name
                )))
            }
        }
    }

    /// Complete readiness verification, optional token promotion, Rig config registration,
    /// and terminal WAL phase commit (`Active` or `TlsPendingProvisioned`) for both fresh
    /// deploys and resumed `Deploying` / `TlsPendingProvisioned` WAL states.
    async fn finalize_deployed_gateway(
        &self,
        req: &DeployRequest,
        state: &mut ManagedGatewayState,
        mut ctx: DeployFinalizeContext<'_>,
        sink: &mut dyn ProgressSink,
    ) -> Result<DeployOutcome, OffrigError> {
        let readiness = self
            .wait_for_gateway_ready(
                &state.url,
                ctx.gateway_token,
                ctx.cf_access_id,
                ctx.cf_access_secret,
                state.custom_domain.as_deref(),
                &state.worker_name,
                sink,
            )
            .await
            .map_err(|err| {
                let refs: Vec<&str> = ctx
                    .secrets_for_redaction
                    .iter()
                    .map(String::as_str)
                    .collect();
                err.redact_with(&refs)
            })?;

        match readiness {
            GatewayReadinessOutcome::Ready { image_digest } => {
                // Capture authoritative digest-pinned `state.image_ref` under `--build-local` (D3.1.1).
                if state.image_ref.is_none() {
                    if let Some(ref probed) = image_digest
                        && is_valid_cloudflare_managed_image_ref(probed, &state.account_id)
                    {
                        state.image_ref = Some(probed.clone());
                    } else if let Some(listed) = ctx.container_list_image
                        && is_valid_cloudflare_managed_image_ref(listed, &state.account_id)
                    {
                        state.image_ref = Some(listed.to_string());
                    } else {
                        let msg = format!(
                            "could not capture a digest-pinned `registry.cloudflare.com/{}/...@sha256:...` \
                             base image ref; future Cloudflare Worker-only `offrig rig upgrade {}` will self-heal via `/v1/probe`.",
                            state.account_id, req.rig_name
                        );
                        let _ = sink.warning(msg.clone()).await;
                        ctx.warnings.push(msg);
                    }
                }

                let (upsert_out, state_path) = commit_deployed_gateway_local_state(
                    req,
                    state,
                    &ctx,
                    ManagedGatewayLifecyclePhase::Active,
                )
                .await?;

                Ok(DeployOutcome {
                    rig: req.rig_name.clone(),
                    provider: "cloudflare".to_string(),
                    url: state.url.clone(),
                    account_id: state.account_id.clone(),
                    worker_name: state.worker_name.clone(),
                    container_app_id: state.container_app_id.clone(),
                    container_app_name: state.container_app_name.clone(),
                    worker_version_id: state.worker_version_id.clone(),
                    image_ref: state.image_ref.clone(),
                    image_source: state.image_source,
                    gateway_bundle_digest: state.gateway_bundle_digest.clone(),
                    gateway_dockerfile_digest: state.gateway_dockerfile_digest.clone(),
                    token_source: ctx.token_source.descriptor(),
                    workers_dev: state.workers_dev,
                    custom_domain: state.custom_domain.clone(),
                    route: state.route.clone(),
                    default_set: upsert_out.default_set,
                    config_path: upsert_out.path.to_string_lossy().into_owned(),
                    state_path: state_path.to_string_lossy().into_owned(),
                    warnings: ctx.warnings,
                })
            }
            GatewayReadinessOutcome::TlsPendingProvisioned {
                domain,
                timeout_secs,
                last_reason,
            } => {
                // On custom-domain TLS timeout AFTER Cloudflare Worker deploy succeeded, commit
                // credential, config.toml, and explicit `TlsPendingProvisioned` WAL state so the
                // live Gateway is never orphaned, then exit 125.
                let (_, state_path) = commit_deployed_gateway_local_state(
                    req,
                    state,
                    &ctx,
                    ManagedGatewayLifecyclePhase::TlsPendingProvisioned,
                )
                .await?;

                let refs: Vec<&str> = ctx
                    .secrets_for_redaction
                    .iter()
                    .map(String::as_str)
                    .collect();
                let err = OffrigError::Config(format!(
                    "Cloudflare Gateway `{}` was deployed and registered as Rig `{}` \
                     (state saved to `{}` as `tls_pending_provisioned`), but TLS certificate \
                     provisioning for `{domain}` did not complete within `{ENV_TLS_TIMEOUT_SECS}` \
                     ({timeout_secs}s; last probe: {last_reason}); check readiness with \
                     `offrig rig doctor {}` or re-run `offrig rig deploy {} --provider cloudflare`",
                    state.worker_name,
                    req.rig_name,
                    state_path.display(),
                    req.rig_name,
                    req.rig_name
                ));
                Err(err.redact_with(&refs))
            }
            GatewayReadinessOutcome::Failed { reason } => {
                let refs: Vec<&str> = ctx
                    .secrets_for_redaction
                    .iter()
                    .map(String::as_str)
                    .collect();
                let hint = ManagedGatewayRecoveryState::PartialDeploy {
                    reason: PartialDeployReason::InterruptedDeploy,
                }
                .recovery_hint(&req.rig_name, "cloudflare")
                .unwrap_or_default();
                let err = OffrigError::Config(format!(
                    "Cloudflare Gateway `{}` was deployed to `{}`, but readiness verification \
                     failed ({reason}); WAL checkpoint preserved (`{}`). {hint}",
                    state.worker_name,
                    state.url,
                    state.lifecycle_phase.as_str(),
                ));
                Err(err.redact_with(&refs))
            }
        }
    }

    async fn settle_rotated_token(
        &self,
        url: &str,
        new_token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
        sink: &mut dyn ProgressSink,
    ) -> Result<u64, OffrigError> {
        let start = Instant::now();
        let settle_floor = self.timings.rotate_settle;
        let timeout = self.timings.rotate_timeout;
        let probe_interval = self.timings.rotate_probe_interval;
        let deadline = start + timeout;

        let settlement_fut = run_phase_with_heartbeat(
            sink,
            ProgressPhase::RotateGatewayToken,
            None,
            Duration::ZERO,
            self.timings.heartbeat,
            async {
                let mut streak: u32 = 0;
                let mut last_reason = String::new();
                loop {
                    match self
                        .prober
                        .probe(url, new_token, cf_access_id, cf_access_secret)
                        .await?
                    {
                        GatewayProbeOutcome::Ready { .. } => {
                            if start.elapsed() >= settle_floor {
                                streak += 1;
                                if streak >= ROTATE_CONSECUTIVE_SUCCESSES {
                                    return Ok(u64::try_from(start.elapsed().as_millis())
                                        .unwrap_or(u64::MAX));
                                }
                            } else {
                                streak = 0;
                            }
                        }
                        GatewayProbeOutcome::NotConfigured => {
                            return Err(OffrigError::Config(
                                "Cloudflare Gateway returned HTTP 503 (GATEWAY_TOKEN missing or < 16 bytes)"
                                    .into(),
                            ));
                        }
                        GatewayProbeOutcome::NotFound => {
                            return Err(OffrigError::Config(format!(
                                "Cloudflare Gateway `{url}/v1/probe` returned HTTP 404 Not Found"
                            )));
                        }
                        GatewayProbeOutcome::AccessDenied(msg) => {
                            return Err(OffrigError::Config(msg));
                        }
                        GatewayProbeOutcome::Unauthorized => {
                            streak = 0;
                            last_reason =
                                "HTTP 401 (edge isolate still using previous token)".into();
                        }
                        GatewayProbeOutcome::TransientHttp(code, msg) => {
                            streak = 0;
                            last_reason = format!("HTTP {code}: {msg}");
                        }
                        GatewayProbeOutcome::NetworkOrTls(msg) => {
                            streak = 0;
                            last_reason = msg;
                        }
                    }

                    let now = Instant::now();
                    if now >= deadline {
                        return Err(OffrigError::Config(format!(
                            "timed out after {}s waiting for rotated GATEWAY_TOKEN edge propagation \
                             (limit `{ENV_ROTATE_TIMEOUT_SECS}`, settle floor `{ENV_ROTATE_SETTLE_SECS}`={}s): \
                             {last_reason}",
                            timeout.as_secs(),
                            settle_floor.as_secs()
                        )));
                    }
                    let wait = probe_interval.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(wait).await;
                }
            },
        );
        await_with_signal_interrupt(settlement_fut).await
    }

    async fn run_deploy_with_signal_cleanup(
        &self,
        account_id: &str,
        staging: &mut StagingDir,
    ) -> Result<wrangler::WranglerDeployOutput, OffrigError> {
        let cfg_path = staging.wrangler_config_path();
        let secrets_path = staging.secrets_file_path().map(Path::to_path_buf);
        let ndjson_path = staging.output_ndjson_path();

        let deploy_fut =
            self.wrangler
                .deploy(account_id, &cfg_path, secrets_path.as_deref(), &ndjson_path);

        let result = await_with_signal_interrupt(deploy_fut).await;
        // Immediately scrub and remove `secrets.json` regardless of success, failure, or signal.
        staging.scrub_secrets_file();
        if matches!(result, Err(OffrigError::Interrupted { .. })) {
            staging.cleanup();
        }
        result
    }

    /// Force-destroy an `OrphanedPendingToken` state (`.token.pending` without `gateways/<rig>.json`):
    /// enforces Guard 3 confirmation, resolves Cloudflare account & default worker name, deletes any
    /// remote Worker and Container app (failing closed if Container absence cannot be verified while
    /// Worker exists), and scrubs `.token.pending` / removes config only after remote cleanup succeeds.
    async fn destroy_orphaned_pending_token(
        &self,
        req: &DestroyRequest,
        wal: &ManagedGatewayWalSnapshot,
        sink: &mut dyn ProgressSink,
    ) -> Result<DestroyOutcome, OffrigError> {
        let worker_name = default_worker_name(&req.rig_name);
        let container_app_name = format!("{worker_name}-sandboxdo");

        // Guard 3: require `--yes` or interactive typed `<worker_name>` confirmation.
        if !req.yes {
            if req.non_interactive || !self.prompt.is_tty() {
                return Err(OffrigError::Cli(format!(
                    "`offrig rig destroy {}` is destructive and requires `--yes` in non-interactive mode",
                    req.rig_name
                )));
            }
            let confirmed = self
                .prompt
                .confirm_typed(
                    &format!(
                        "This will permanently delete Cloudflare Worker `{worker_name}` (if present), \
                         its Container application (if present), and the orphaned pending token for Rig `{}`.\n\
                         Type `{worker_name}` to confirm: ",
                        req.rig_name
                    ),
                    &worker_name,
                )
                .await?;
            if !confirmed {
                return Err(OffrigError::Cli(format!(
                    "aborted destroying Rig `{}`: confirmation did not match `{worker_name}`",
                    req.rig_name
                )));
            }
        }

        let (account_id, _) = self
            .authenticate_and_resolve_account(None, None, req.non_interactive, sink)
            .await?;

        let worker_exists = matches!(
            self.wrangler
                .check_worker_exists(&account_id, &worker_name)
                .await?,
            WorkerCollisionStatus::Exists
        );

        let container_app_id: Option<String> = if let Some(ref explicit) = req.container_app_id {
            Some(explicit.clone())
        } else {
            match self.wrangler.containers_list(&account_id).await {
                Ok(apps) => {
                    let matches: Vec<_> = apps
                        .into_iter()
                        .filter(|a| a.name.eq_ignore_ascii_case(&container_app_name))
                        .collect();
                    match matches.as_slice() {
                        [only] => Some(only.id.clone()),
                        [] => None,
                        _ => {
                            return Err(OffrigError::Config(format!(
                                "ambiguous Container applications matching `{container_app_name}` in account `{account_id}`; \
                                 retry with `--container-app-id <id>` (kept `{}` intact)",
                                wal.pending_token_path.display()
                            )));
                        }
                    }
                }
                Err(err) => {
                    if worker_exists {
                        return Err(OffrigError::Config(format!(
                            "could not verify Container application absence for `{container_app_name}` via \
                             `wrangler containers list --json` ({err}); refusing to delete Cloudflare Worker \
                             `{worker_name}` to avoid orphaning a billed Container application. Retry with \
                             `offrig rig destroy {} --container-app-id <id> --yes --force`",
                            req.rig_name
                        )));
                    }
                    None
                }
            }
        };

        let (worker_deleted, container_app_deleted) = if worker_exists || container_app_id.is_some()
        {
            run_phase_with_heartbeat(
                sink,
                ProgressPhase::DestroyGateway,
                Some(worker_name.clone()),
                Duration::ZERO,
                self.timings.heartbeat,
                async {
                    let w_del = if worker_exists {
                        self.wrangler
                            .delete_worker(&account_id, &worker_name)
                            .await?;
                        true
                    } else {
                        false
                    };
                    let c_del = if let Some(ref cid) = container_app_id {
                        self.wrangler.containers_delete(&account_id, cid).await?;
                        true
                    } else {
                        false
                    };
                    Ok((w_del, c_del))
                },
            )
            .await?
        } else {
            (false, false)
        };

        let cfg = crate::deploy::wal::load_user_config_allowing_missing(&req.config_path)?;
        let (config_removed, cleared_default) = if cfg.rigs.contains_key(&req.rig_name) {
            let rm_out = remove_rig(&req.config_path, &req.rig_name, true)?;
            (true, rm_out.cleared_default)
        } else {
            (false, false)
        };

        let credential_removed = scrub_and_remove_file(&wal.pending_token_path);

        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(DestroyOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            worker_name,
            container_app_id: container_app_id.unwrap_or_default(),
            worker_deleted,
            container_app_deleted,
            config_removed,
            credential_removed,
            state_removed: false,
            cleared_default,
        })
    }
}

#[async_trait]
impl<W, M, P, I> GatewayDeployer for CloudflareGatewayDeployer<W, M, P, I>
where
    W: WranglerRunner,
    M: OciMirror,
    P: GatewayProber,
    I: InteractivePrompt,
{
    async fn deploy(
        &self,
        req: &DeployRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<DeployOutcome, OffrigError> {
        validate_rig_name(&req.rig_name).map_err(OffrigError::Config)?;
        if req.custom_domain.is_some() && req.route.is_some() {
            return Err(OffrigError::Cli(
                "`--custom-domain` and `--route` are mutually exclusive".into(),
            ));
        }
        let custom_domain = match req.custom_domain.as_deref() {
            Some(raw) => Some(normalize_custom_domain(raw)?),
            None => None,
        };
        let route = match req.route.as_deref() {
            Some(raw) => Some(validate_route_pattern(raw)?),
            None => None,
        };
        if req.cf_access_client_id.is_some() != req.cf_access_client_secret.is_some() {
            return Err(OffrigError::Config(
                "Cloudflare Access requires both `--cf-access-client-id-{env|file}` and `--cf-access-client-secret-{env|file}`"
                    .into(),
            ));
        }
        if let Some(disk) = req.default_disk_mib {
            validate_cloudflare_default_disk_mib(disk).map_err(OffrigError::Config)?;
        }

        if let Some(ref w) = req.worker_name {
            validate_worker_name(w)?;
        }

        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;
        reap_stale_staging_dirs(&req.state_dir);

        // Inspect all four persisted files through the explicit WAL recovery classifier.
        let wal = inspect_gateway_wal(&req.state_dir, Some(&req.config_path), &req.rig_name)?;
        let recovery = wal.recovery_state();
        let mut had_orphaned_pending_token = false;
        let mut allow_existing_worker_for_resume = false;
        let mut custom_domain = custom_domain;
        let mut route = route;
        let mut resume_external_token_source: Option<SecretSource> = None;

        match &recovery {
            ManagedGatewayRecoveryState::PartialDestroy { .. } => {
                let hint = recovery
                    .recovery_hint(&req.rig_name, "cloudflare")
                    .unwrap_or_default();
                let fallback_worker = default_worker_name(&req.rig_name);
                let worker = wal
                    .state
                    .as_ref()
                    .map(|s| s.worker_name.as_str())
                    .unwrap_or(&fallback_worker);
                return Err(OffrigError::Config(format!(
                    "managed Cloudflare Gateway `{worker}` for Rig `{}` is half-destroyed \
                     (Cloudflare Worker deleted; Container application cleanup pending); {hint}",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PendingTokenRotation {
                has_pending_file: true,
            } => {
                let hint = wal.recovery_hint().unwrap_or_default();
                let suffix = if wal.rig_config.is_missing() {
                    String::new()
                } else {
                    format!(
                        " (or run `offrig rig destroy {} --yes --force` to tear it down)",
                        req.rig_name
                    )
                };
                return Err(OffrigError::Config(format!(
                    "Rig `{}` has an interrupted token rotation pending (`.token.pending` present); {hint}{suffix}",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PendingTokenRotation {
                has_pending_file: false,
            } if !req.force => {
                let hint = wal.recovery_hint().unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "Rig `{}` has an interrupted token rotation pending; {hint} \
                     (or pass `--force` to redeploy if the active token cannot be recovered)",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::Clean if !req.force => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` already exists in `{}` (run `offrig rig upgrade {}` or pass `--force`)",
                    req.rig_name,
                    req.config_path.display(),
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::InterruptedDeploy,
            }
            | ManagedGatewayRecoveryState::TlsPendingProvisioned { .. }
                if !req.force =>
            {
                let mut state = wal
                    .state
                    .clone()
                    .expect("Deploying/TlsPendingProvisioned always has state");
                validate_resume_request_matches_wal(
                    req,
                    custom_domain.as_deref(),
                    route.as_deref(),
                    &state,
                )?;
                if !state.url.is_empty() {
                    let resolver = LocalSecretResolver::new();
                    let (gateway_token, token_source) =
                        resolve_resume_gateway_token(req, &wal, &state, &resolver).await?;
                    let (cf_access_id_val, cf_access_secret_val) =
                        resolve_resume_cf_access(req, wal.rig_config.as_ref(), &resolver).await?;
                    let mut secrets_for_redaction = vec![gateway_token.expose().to_string()];
                    if let Some(ref v) = cf_access_id_val {
                        secrets_for_redaction.push(v.expose().to_string());
                    }
                    if let Some(ref v) = cf_access_secret_val {
                        secrets_for_redaction.push(v.expose().to_string());
                    }
                    let ctx = DeployFinalizeContext {
                        existing_rig_cfg: wal.rig_config.as_ref(),
                        gateway_token: &gateway_token,
                        token_source: &token_source,
                        cf_access_id: cf_access_id_val.as_ref(),
                        cf_access_secret: cf_access_secret_val.as_ref(),
                        container_list_image: None,
                        secrets_for_redaction: &secrets_for_redaction,
                        warnings: Vec::new(),
                        allow_overwrite_rig_config: true,
                    };
                    return self
                        .finalize_deployed_gateway(req, &mut state, ctx, sink)
                        .await;
                }
                // Pre-URL `Deploying` WAL (`wrangler deploy` was interrupted before targets/URL
                // were recorded): fall through to re-run `wrangler deploy` reusing saved
                // `account_id`, `worker_name`, and token without requiring `--force`.
                if custom_domain.is_none() && route.is_none() {
                    custom_domain = state.custom_domain.clone();
                    route = state.route.clone();
                }
                if !state.token_managed && req.token_source.is_none() {
                    resume_external_token_source =
                        wal.rig_config.as_ref().and_then(|cfg| match &cfg.provider {
                            RigProviderConfig::Cloudflare { token, .. } => token.clone(),
                            _ => None,
                        });
                    if resume_external_token_source.is_none() {
                        return Err(OffrigError::Config(format!(
                            "cannot resume deploy for Rig `{}`: Gateway uses an externally managed token; \
                             pass `--token-env <VAR>` or `--token-file <PATH>` to resume",
                            req.rig_name
                        )));
                    }
                }
                allow_existing_worker_for_resume = true;
            }
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::MissingRigConfig,
            } if !req.force => {
                let state = wal
                    .state
                    .as_ref()
                    .expect("MissingRigConfig always has state");
                let hint = recovery
                    .recovery_hint(&req.rig_name, "cloudflare")
                    .unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "managed Gateway state already exists for Rig `{}` (Cloudflare Worker `{}`) without a `[rigs.{}]` config entry; {hint}",
                    req.rig_name, state.worker_name, req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::MissingManagedToken,
            } if !req.force => {
                let state = wal
                    .state
                    .as_ref()
                    .expect("MissingManagedToken always has state");
                let hint = recovery
                    .recovery_hint(&req.rig_name, "cloudflare")
                    .unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "managed Gateway `{}` for Rig `{}` is missing its managed credential `{}`; {hint}",
                    state.worker_name,
                    req.rig_name,
                    wal.live_token_path.display()
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            } => {
                if wal.rig_config.is_present() && !req.force {
                    return Err(OffrigError::Config(format!(
                        "Rig `{}` already exists in `{}` alongside an orphaned pending credential `{}` \
                         (remove the orphaned file if this is an unmanaged Rig, or pass `--force` to replace it with a managed Gateway)",
                        req.rig_name,
                        req.config_path.display(),
                        wal.pending_token_path.display()
                    )));
                }
                had_orphaned_pending_token = true;
            }
            ManagedGatewayRecoveryState::Absent if wal.rig_config.is_present() && !req.force => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` already exists in `{}` (run `offrig rig upgrade {}` or pass `--force`)",
                    req.rig_name,
                    req.config_path.display(),
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::Absent
            | ManagedGatewayRecoveryState::Clean
            | ManagedGatewayRecoveryState::TlsPendingProvisioned { .. }
            | ManagedGatewayRecoveryState::PartialDeploy { .. }
            | ManagedGatewayRecoveryState::PendingTokenRotation {
                has_pending_file: false,
            } => {}
        }

        // P1-38: Preserve & guard `worker_name` when managed Gateway WAL already exists.
        let worker_name = if let Some(ref existing) = wal.state {
            if let Some(ref requested) = req.worker_name
                && requested != &existing.worker_name
            {
                return Err(OffrigError::Config(format!(
                    "managed Cloudflare Gateway for Rig `{}` already tracks Cloudflare Worker `{}` \
                     in account `{}`; refusing to silently abandon it by switching to `--worker-name {requested}` \
                     (even with `--force`). Run `offrig rig destroy {} --yes` first.",
                    req.rig_name, existing.worker_name, existing.account_id, req.rig_name
                )));
            }
            existing.worker_name.clone()
        } else {
            match &req.worker_name {
                Some(w) => w.clone(),
                None => default_worker_name(&req.rig_name),
            }
        };
        let container_app_name = format!("{worker_name}-sandboxdo");

        // Authenticate & resolve Cloudflare account ID, preserving saved `account_id` when WAL exists.
        let saved_account_id = wal.state.as_ref().map(|s| s.account_id.as_str());
        let (account_id, account_name) = self
            .authenticate_and_resolve_account(
                req.account_id.as_deref(),
                saved_account_id,
                req.non_interactive,
                sink,
            )
            .await?;

        if let Some(ref existing) = wal.state
            && account_id != existing.account_id
        {
            return Err(OffrigError::Config(format!(
                "managed Cloudflare Gateway `{}` for Rig `{}` is deployed in Cloudflare account `{}`, \
                 not `{account_id}`; refusing to silently abandon the live Worker by switching accounts \
                 (even with `--force`). Run `offrig rig destroy {} --yes` first.",
                existing.worker_name, req.rig_name, existing.account_id, req.rig_name
            )));
        }

        // Pre-deploy Cloudflare Worker collision check (R6.3): fail closed unless [code: 10007]
        // (allow `--force` or empty-URL `Deploying` resume to reconcile an existing Cloudflare Worker).
        match self
            .wrangler
            .check_worker_exists(&account_id, &worker_name)
            .await?
        {
            WorkerCollisionStatus::Absent => {}
            WorkerCollisionStatus::Exists if req.force || allow_existing_worker_for_resume => {}
            WorkerCollisionStatus::Exists if had_orphaned_pending_token => {
                return Err(OffrigError::Config(format!(
                    "Cloudflare Worker `{worker_name}` already exists in account `{account_id}` \
                     alongside an orphaned pending credential `{}`; run \
                     `offrig rig deploy {} --provider cloudflare --force` to adopt/reconcile reusing \
                     the pending token, or `offrig rig destroy {} --yes --force` to tear it down",
                    wal.pending_token_path.display(),
                    req.rig_name,
                    req.rig_name
                )));
            }
            WorkerCollisionStatus::Exists => {
                return Err(OffrigError::Config(format!(
                    "Cloudflare Worker `{worker_name}` already exists in account `{account_id}` \
                     (pass `--worker-name <other>` to avoid clobbering it, `--force` to overwrite it, \
                     or register it with `offrig rig add`)"
                )));
            }
        }

        // Resolve optional Cloudflare Access headers before deploying.
        let resolver = LocalSecretResolver::new();
        let cf_access_id_val = match &req.cf_access_client_id {
            Some(src) => Some(resolver.resolve("cf_access_client_id", src).await?),
            None => None,
        };
        let cf_access_secret_val = match &req.cf_access_client_secret {
            Some(src) => Some(resolver.resolve("cf_access_client_secret", src).await?),
            None => None,
        };

        // Prepare GATEWAY_TOKEN & persist 0600 `.token.pending` before upload when minting a new managed token.
        let mut token_managed = false;
        let mut wrote_pending_token = false;
        let mut managed_token_path_str: Option<String> = None;
        let pending_path = pending_credential_path(&req.state_dir, &req.rig_name);
        let live_cred_path = wal.live_token_path.clone();

        let effective_token_source = req
            .token_source
            .as_ref()
            .or(resume_external_token_source.as_ref());
        let (gateway_token, token_source) = match effective_token_source {
            Some(SecretSource::Env { var }) => {
                let val = resolver
                    .resolve("GATEWAY_TOKEN", &SecretSource::Env { var: var.clone() })
                    .await?;
                validate_token_length(&val)?;
                (val, SecretSource::Env { var: var.clone() })
            }
            Some(SecretSource::File { path }) => {
                let expanded = expand_user_token_path(path)?;
                let val = if expanded.exists() {
                    let v = resolver
                        .resolve("GATEWAY_TOKEN", &SecretSource::File { path: path.clone() })
                        .await?;
                    validate_token_length(&v)?;
                    v
                } else {
                    let generated = generate_gateway_token()?;
                    write_private_file_atomically_for_user_path(
                        &expanded,
                        format!("{}\n", generated.expose()).as_bytes(),
                    )?;
                    generated
                };
                (val, SecretSource::File { path: path.clone() })
            }
            Some(other) => {
                let val = resolver.resolve("GATEWAY_TOKEN", other).await?;
                validate_token_length(&val)?;
                (val, other.clone())
            }
            None => {
                token_managed = true;
                let token = if pending_path.exists() {
                    // Prefer an existing `.token.pending` over `live_cred_path` so `--force`
                    // redeploy (e.g. after `rig rm` during `RotatingToken`) never clobbers a
                    // pending token before `wrangler deploy` succeeds.
                    let existing = resolver
                        .resolve(
                            "GATEWAY_TOKEN",
                            &SecretSource::File {
                                path: pending_path.to_string_lossy().into_owned(),
                            },
                        )
                        .await?;
                    validate_token_length(&existing)?;
                    existing
                } else if live_cred_path.exists() {
                    // Reuse the durable live credential directly without writing a duplicate
                    // `.token.pending`, so a post-deploy error or crash before WAL checkpointing
                    // cannot strand `.token.pending` on an Active gateway and misclassify it as
                    // `PendingTokenRotation`.
                    let existing = resolver
                        .resolve(
                            "GATEWAY_TOKEN",
                            &SecretSource::File {
                                path: live_cred_path.to_string_lossy().into_owned(),
                            },
                        )
                        .await?;
                    validate_token_length(&existing)?;
                    existing
                } else {
                    let generated = generate_gateway_token()?;
                    write_private_file_atomically(
                        &pending_path,
                        format!("{}\n", generated.expose()).as_bytes(),
                    )?;
                    wrote_pending_token = true;
                    generated
                };
                let path_str = live_cred_path.to_string_lossy().into_owned();
                managed_token_path_str = Some(path_str.clone());
                (token, SecretSource::File { path: path_str })
            }
        };

        let mut secrets_for_redaction: Vec<String> = vec![gateway_token.expose().to_string()];
        if let Some(ref v) = cf_access_id_val {
            secrets_for_redaction.push(v.expose().to_string());
        }
        if let Some(ref v) = cf_access_secret_val {
            secrets_for_redaction.push(v.expose().to_string());
        }
        let fail_pre_deploy = |err: OffrigError| -> OffrigError {
            if wrote_pending_token {
                scrub_and_remove_file(&pending_path);
            }
            let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
            err.redact_with(&refs)
        };

        // Prepare base image (pure-Rust OciMirror or local Dockerfile).
        let (staged_base, image_source, resolved_image_ref) = self
            .resolve_base_image(
                &account_id,
                req.base_image.as_deref(),
                req.build_local,
                sink,
            )
            .await
            .map_err(fail_pre_deploy)?;

        // Stage 0700 bundle + 0600 secrets.json and deploy atomically with `--secrets-file`.
        let render_spec = WranglerRenderSpec {
            worker_name: &worker_name,
            base_image: &staged_base,
            custom_domain: custom_domain.as_deref(),
            route: route.as_deref(),
        };
        let mut staging = StagingDir::stage(&req.state_dir, &render_spec, Some(&gateway_token))
            .map_err(fail_pre_deploy)?;

        // P1-37: Persist a `Deploying` WAL checkpoint BEFORE invoking `wrangler deploy` whenever
        // no WAL state exists yet or a new `.token.pending` was minted, so an interrupted or failed
        // deploy never strands a live remote Worker without local recovery state.
        let need_pre_deploy_wal = wal.state.is_none() || wrote_pending_token;
        let workers_dev = custom_domain.is_none() && route.is_none();
        let pre_deploy_now = now_rfc3339();
        let created_at = wal
            .state
            .as_ref()
            .map(|s| s.created_at.clone())
            .unwrap_or_else(|| pre_deploy_now.clone());
        if need_pre_deploy_wal {
            let pre_deploy_url = if let Some(domain) = custom_domain.as_deref() {
                normalize_cloudflare_url(&format!("https://{domain}")).unwrap_or_default()
            } else if let Some(ref existing) = wal.state {
                existing.url.clone()
            } else {
                String::new()
            };
            let pre_deploy_state = ManagedGatewayState {
                schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
                rig_name: req.rig_name.clone(),
                provider: "cloudflare".to_string(),
                account_id: account_id.clone(),
                account_name: account_name.clone(),
                worker_name: worker_name.clone(),
                url: pre_deploy_url,
                workers_dev,
                custom_domain: custom_domain.clone(),
                route: route.clone(),
                container_app_name: container_app_name.clone(),
                container_app_id: wal.state.as_ref().and_then(|s| s.container_app_id.clone()),
                deployed_offrig_version: env!("CARGO_PKG_VERSION").to_string(),
                worker_version_id: wal.state.as_ref().and_then(|s| s.worker_version_id.clone()),
                gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
                gateway_worker_digest: GATEWAY_WORKER_DIGEST.to_string(),
                gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
                image_ref: resolved_image_ref.clone(),
                image_source,
                token_managed,
                managed_token_path: managed_token_path_str.clone(),
                lifecycle_phase: ManagedGatewayLifecyclePhase::Deploying,
                created_at: created_at.clone(),
                updated_at: pre_deploy_now,
            };
            save_gateway_state(&req.state_dir, &pre_deploy_state).map_err(fail_pre_deploy)?;
        }

        let deploy_detail = if image_source == ImageSourceKind::LocalBuild {
            format!("{worker_name} (building base image locally)")
        } else {
            worker_name.clone()
        };
        let deploy_out = run_phase_with_heartbeat(
            sink,
            ProgressPhase::DeployGateway,
            Some(deploy_detail),
            Duration::ZERO,
            self.timings.heartbeat,
            self.run_deploy_with_signal_cleanup(&account_id, &mut staging),
        )
        .await;
        staging.cleanup();

        let deploy_out = match deploy_out {
            Ok(out) => out,
            Err(err) => {
                if need_pre_deploy_wal {
                    // Only roll back the pre-deploy WAL (and newly minted `.token.pending`) when
                    // the command was not interrupted, no prior WAL existed, and remote absence
                    // is positively confirmed.
                    let confirmed_absent = !matches!(err, OffrigError::Interrupted { .. })
                        && wal.state.is_none()
                        && matches!(
                            self.wrangler
                                .check_worker_exists(&account_id, &worker_name)
                                .await,
                            Ok(WorkerCollisionStatus::Absent)
                        );
                    if confirmed_absent {
                        let _ = remove_gateway_state(&req.state_dir, &req.rig_name);
                        if wrote_pending_token {
                            scrub_and_remove_file(&pending_path);
                        }
                    }
                }
                let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
                return Err(err.redact_with(&refs));
            }
        };

        // Determine Gateway URL.
        let raw_url = resolve_deployed_url(
            custom_domain.as_deref(),
            route.as_deref(),
            &deploy_out.targets,
            &worker_name,
        )?;
        let url = normalize_cloudflare_url(&raw_url).map_err(OffrigError::Config)?;

        // Best-effort single-call `wrangler containers list --json` (R6.4: zero pagination flags).
        let mut warnings = Vec::new();
        let (container_app_id, container_list_image) = match self
            .wrangler
            .containers_list(&account_id)
            .await
        {
            Ok(apps) => {
                let matches: Vec<_> = apps
                    .into_iter()
                    .filter(|a| a.name.eq_ignore_ascii_case(&container_app_name))
                    .collect();
                match matches.as_slice() {
                    [only] => (Some(only.id.clone()), only.image.clone()),
                    [] => {
                        let msg = format!(
                            "Container application `{container_app_name}` was not returned by \
                                 `wrangler containers list --json`; `offrig rig destroy {}` may require \
                                 `--container-app-id <id>` (check Cloudflare dashboard or `wrangler containers list`).",
                            req.rig_name
                        );
                        let _ = sink.warning(msg.clone()).await;
                        warnings.push(msg);
                        (None, None)
                    }
                    _ => {
                        return Err(OffrigError::Config(format!(
                            "ambiguous Container applications matching `{container_app_name}` in account `{account_id}`"
                        )));
                    }
                }
            }
            Err(err) => {
                let msg = format!(
                    "could not capture Container application ID via `wrangler containers list --json` ({err}); \
                         `offrig rig destroy {}` may require `--container-app-id <id>`.",
                    req.rig_name
                );
                let _ = sink.warning(msg.clone()).await;
                warnings.push(msg);
                (None, None)
            }
        };

        // Checkpoint `Deploying` WAL state immediately after `wrangler deploy` succeeds
        // so any readiness failure, timeout, or signal interrupt never orphans a live Gateway.
        let now = now_rfc3339();
        let container_app_id = container_app_id
            .or_else(|| wal.state.as_ref().and_then(|s| s.container_app_id.clone()));
        let mut state = ManagedGatewayState {
            schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
            rig_name: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            account_id: account_id.clone(),
            account_name,
            worker_name: worker_name.clone(),
            url: url.clone(),
            workers_dev,
            custom_domain: custom_domain.clone(),
            route: route.clone(),
            container_app_name: container_app_name.clone(),
            container_app_id: container_app_id.clone(),
            deployed_offrig_version: env!("CARGO_PKG_VERSION").to_string(),
            worker_version_id: deploy_out.version_id.clone(),
            gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
            gateway_worker_digest: GATEWAY_WORKER_DIGEST.to_string(),
            gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
            image_ref: resolved_image_ref,
            image_source,
            token_managed,
            managed_token_path: managed_token_path_str,
            lifecycle_phase: ManagedGatewayLifecyclePhase::Deploying,
            created_at,
            updated_at: now,
        };
        save_gateway_state(&req.state_dir, &state)?;

        let ctx = DeployFinalizeContext {
            existing_rig_cfg: allow_existing_worker_for_resume
                .then_some(wal.rig_config.as_ref())
                .flatten(),
            gateway_token: &gateway_token,
            token_source: &token_source,
            cf_access_id: cf_access_id_val.as_ref(),
            cf_access_secret: cf_access_secret_val.as_ref(),
            container_list_image: container_list_image.as_deref(),
            secrets_for_redaction: &secrets_for_redaction,
            warnings,
            allow_overwrite_rig_config: req.force || allow_existing_worker_for_resume,
        };
        self.finalize_deployed_gateway(req, &mut state, ctx, sink)
            .await
    }

    async fn upgrade(
        &self,
        req: &UpgradeRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<UpgradeOutcome, OffrigError> {
        validate_rig_name(&req.rig_name).map_err(OffrigError::Config)?;
        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;
        reap_stale_staging_dirs(&req.state_dir);

        let wal = inspect_gateway_wal(&req.state_dir, Some(&req.config_path), &req.rig_name)?;
        let recovery = wal.recovery_state();
        let (mut state, rig_cfg) = match &recovery {
            ManagedGatewayRecoveryState::Absent => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is not a managed Cloudflare Gateway (no state file in `{}`); \
                     manually deployed Gateways cannot be upgraded via `offrig rig upgrade`",
                    req.rig_name,
                    req.state_dir.display()
                )));
            }
            ManagedGatewayRecoveryState::PartialDestroy { .. } => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is half-destroyed; run `offrig rig destroy {} --yes` to complete cleanup",
                    req.rig_name, req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy { .. } => {
                let hint = wal.recovery_hint().unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is in a partial deploy state and cannot be upgraded; {hint}",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PendingTokenRotation { .. } => {
                let hint = wal.recovery_hint().unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "Rig `{}` has an interrupted token rotation pending; {hint}",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::Clean
            | ManagedGatewayRecoveryState::TlsPendingProvisioned { .. } => {
                let state = wal
                    .state
                    .expect("Clean/TlsPendingProvisioned always carries state");
                let rig_cfg = wal
                    .rig_config
                    .into_option()
                    .expect("Clean/TlsPendingProvisioned always carries rig_config");
                (state, rig_cfg)
            }
        };
        let (token_val, cf_id_val, cf_sec_val) = resolve_rig_cloudflare_secrets(&rig_cfg).await?;

        let worker_changed = state.gateway_worker_digest != GATEWAY_WORKER_DIGEST;
        let dockerfile_changed = state.gateway_dockerfile_digest != GATEWAY_DOCKERFILE_DIGEST;
        let image_explicitly_requested = req.base_image.is_some() || req.build_local;
        let previous_bundle_digest = state.gateway_bundle_digest.clone();

        if !worker_changed && !dockerfile_changed && !image_explicitly_requested && !req.force {
            return Ok(UpgradeOutcome {
                rig: req.rig_name.clone(),
                provider: "cloudflare".to_string(),
                url: state.url,
                worker_name: state.worker_name,
                worker_version_id: state.worker_version_id,
                changed: false,
                worker_updated: false,
                image_updated: false,
                previous_bundle_digest,
                gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
                image_ref: state.image_ref,
                snapshots_invalidated: false,
                warnings: Vec::new(),
            });
        }

        let (account_id, _) = self
            .authenticate_and_resolve_account(
                None,
                Some(&state.account_id),
                req.non_interactive,
                sink,
            )
            .await?;

        let need_new_image = dockerfile_changed || image_explicitly_requested;
        let mut warnings = Vec::new();
        let old_image_ref = state.image_ref.clone();
        let (staged_base, image_source, mut new_image_ref) = if need_new_image {
            self.resolve_base_image(
                &account_id,
                req.base_image.as_deref(),
                req.build_local,
                sink,
            )
            .await?
        } else {
            // Cloudflare Worker-only upgrade: reuse saved `state.image_ref` (self-healing via `/v1/probe` if absent).
            let existing_ref = if let Some(ref saved) = state.image_ref
                && is_valid_cloudflare_managed_image_ref(saved, &account_id)
            {
                saved.clone()
            } else {
                let probed = self
                    .prober
                    .probe(
                        &state.url,
                        &token_val,
                        cf_id_val.as_ref(),
                        cf_sec_val.as_ref(),
                    )
                    .await?;
                match probed {
                    GatewayProbeOutcome::Ready {
                        image_digest: Some(d),
                        ..
                    } if is_valid_cloudflare_managed_image_ref(&d, &account_id) => d,
                    _ => {
                        return Err(OffrigError::Config(format!(
                            "cannot perform Docker-less Cloudflare Worker-only upgrade for `{}`: no valid \
                             `registry.cloudflare.com/{account_id}/...@sha256:...` ref recorded or returned by `/v1/probe` \
                             (re-run with `--build-local` or `--base-image <ref>`)",
                            req.rig_name
                        )));
                    }
                }
            };
            (
                StagedBaseImage::ManagedRegistryRef(existing_ref.clone()),
                state.image_source,
                Some(existing_ref),
            )
        };

        // Stage bundle WITHOUT `--secrets-file` (per R5.2: subsequent deploy preserves GATEWAY_TOKEN).
        let render_spec = WranglerRenderSpec {
            worker_name: &state.worker_name,
            base_image: &staged_base,
            custom_domain: state.custom_domain.as_deref(),
            route: state.route.as_deref(),
        };
        let mut staging = StagingDir::stage(&req.state_dir, &render_spec, None)?;
        let deploy_detail = if need_new_image && image_source == ImageSourceKind::LocalBuild {
            format!("{} (rebuilding base image locally)", state.worker_name)
        } else {
            state.worker_name.clone()
        };
        let deploy_out = run_phase_with_heartbeat(
            sink,
            ProgressPhase::DeployGateway,
            Some(deploy_detail),
            Duration::ZERO,
            self.timings.heartbeat,
            self.run_deploy_with_signal_cleanup(&account_id, &mut staging),
        )
        .await;
        staging.cleanup();
        let deploy_out = deploy_out?;

        // Probe readiness with existing token (never rotating GATEWAY_TOKEN on upgrade).
        let tls_domain = matches!(
            state.lifecycle_phase,
            ManagedGatewayLifecyclePhase::TlsPendingProvisioned
        )
        .then_some(state.custom_domain.as_deref())
        .flatten();
        let probed_digest = match self
            .wait_for_gateway_ready(
                &state.url,
                &token_val,
                cf_id_val.as_ref(),
                cf_sec_val.as_ref(),
                tls_domain,
                &state.worker_name,
                sink,
            )
            .await?
        {
            GatewayReadinessOutcome::Ready { image_digest } => image_digest,
            GatewayReadinessOutcome::TlsPendingProvisioned {
                domain,
                timeout_secs,
                last_reason,
            } => {
                save_upgraded_gateway_state(
                    &req.state_dir,
                    &mut state,
                    deploy_out.version_id.clone(),
                    new_image_ref,
                    image_source,
                    ManagedGatewayLifecyclePhase::TlsPendingProvisioned,
                )?;
                return Err(OffrigError::Config(format!(
                    "Cloudflare Gateway `{}` upgraded, but custom-domain TLS for `{domain}` \
                     is still pending after `{ENV_TLS_TIMEOUT_SECS}` ({timeout_secs}s; last probe: {last_reason}); \
                     check readiness with `offrig rig doctor {}` or re-run `offrig rig deploy {} --provider cloudflare`",
                    state.worker_name, req.rig_name, req.rig_name
                )));
            }
            GatewayReadinessOutcome::Failed { reason } => {
                return Err(OffrigError::Config(reason));
            }
        };

        if new_image_ref.is_none()
            && let Some(ref probed) = probed_digest
            && is_valid_cloudflare_managed_image_ref(probed, &account_id)
        {
            new_image_ref = Some(probed.clone());
        }

        let snapshots_invalidated = need_new_image
            && (image_source == ImageSourceKind::LocalBuild
                || new_image_ref.as_deref() != old_image_ref.as_deref());

        // Opportunistically backfill missing `container_app_id` on upgrade (D6.1.1; skip if ambiguous).
        if state.container_app_id.is_none()
            && let Ok(apps) = self.wrangler.containers_list(&account_id).await
        {
            let matches: Vec<_> = apps
                .into_iter()
                .filter(|a| a.name.eq_ignore_ascii_case(&state.container_app_name))
                .collect();
            if let [only] = matches.as_slice() {
                state.container_app_id = Some(only.id.clone());
            }
        }

        if snapshots_invalidated {
            let msg = format!(
                "base Container image changed on `{}`; cached Cloudflare Snapshots tied to the old image will rebuild on next Run.",
                req.rig_name
            );
            let _ = sink.warning(msg.clone()).await;
            warnings.push(msg);
        }

        save_upgraded_gateway_state(
            &req.state_dir,
            &mut state,
            deploy_out.version_id.clone(),
            new_image_ref.clone(),
            image_source,
            ManagedGatewayLifecyclePhase::Active,
        )?;

        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(UpgradeOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            url: state.url,
            worker_name: state.worker_name,
            worker_version_id: deploy_out.version_id,
            changed: true,
            worker_updated: worker_changed || req.force || need_new_image,
            image_updated: need_new_image,
            previous_bundle_digest,
            gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
            image_ref: new_image_ref,
            snapshots_invalidated,
            warnings,
        })
    }

    async fn rotate_token(
        &self,
        req: &RotateTokenRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<RotateTokenOutcome, OffrigError> {
        validate_rig_name(&req.rig_name).map_err(OffrigError::Config)?;
        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;

        let wal = inspect_gateway_wal(&req.state_dir, Some(&req.config_path), &req.rig_name)?;
        let recovery = wal.recovery_state();
        let (mut state, rig_cfg, pending_rotation) = match &recovery {
            ManagedGatewayRecoveryState::Absent => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is not a managed Cloudflare Gateway (cannot rotate token via `offrig rig rotate-token`)",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDestroy { .. } => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is half-destroyed; run `offrig rig destroy {} --yes` to finish cleanup",
                    req.rig_name, req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy { .. } => {
                let hint = wal.recovery_hint().unwrap_or_default();
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is in a partial deploy state and cannot rotate tokens; {hint}",
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PendingTokenRotation { has_pending_file } => {
                let hint = wal.recovery_hint().unwrap_or_default();
                let state = wal
                    .state
                    .expect("PendingTokenRotation always carries state");
                let rig_cfg = wal.rig_config.into_option().ok_or_else(|| {
                    OffrigError::Config(format!(
                        "Rig `{}` has an interrupted token rotation pending, but `[rigs.{}]` is missing from `{}`; {hint}",
                        req.rig_name,
                        req.rig_name,
                        req.config_path.display()
                    ))
                })?;
                (state, rig_cfg, Some(*has_pending_file))
            }
            ManagedGatewayRecoveryState::Clean
            | ManagedGatewayRecoveryState::TlsPendingProvisioned { .. } => {
                let state = wal
                    .state
                    .expect("Clean/TlsPendingProvisioned always carries state");
                let rig_cfg = wal
                    .rig_config
                    .into_option()
                    .expect("Clean/TlsPendingProvisioned always carries rig_config");
                (state, rig_cfg, None)
            }
        };
        let was_tls_pending =
            state.lifecycle_phase == ManagedGatewayLifecyclePhase::TlsPendingProvisioned;

        let (live_token, cf_id_val, cf_sec_val) = resolve_rig_cloudflare_secrets(&rig_cfg).await?;

        let resolver = LocalSecretResolver::new();
        let pending_path = wal.pending_token_path;
        let live_cred_path = wal.live_token_path;

        // Explicit crash recovery for interrupted token rotation via dual-token liveness probing.
        if let Some(has_pending_file) = pending_rotation {
            if has_pending_file {
                let pending_val = resolver
                    .resolve(
                        "GATEWAY_TOKEN",
                        &SecretSource::File {
                            path: pending_path.to_string_lossy().into_owned(),
                        },
                    )
                    .await?;
                let mut recovery_secrets = vec![
                    live_token.expose().to_string(),
                    pending_val.expose().to_string(),
                ];
                if let Some(ref v) = cf_id_val {
                    recovery_secrets.push(v.expose().to_string());
                }
                if let Some(ref v) = cf_sec_val {
                    recovery_secrets.push(v.expose().to_string());
                }
                // Pending and configured live tokens are identical (either crash after `upsert_rig`
                // updated config.toml before scrubbing `.token.pending`, or an in-place update of
                // an external `--token-file` / `--token-env`).
                let mut discard_and_proceed_fresh = false;
                if pending_val.expose() == live_token.expose() {
                    let probe = self
                        .prober
                        .probe(
                            &state.url,
                            &live_token,
                            cf_id_val.as_ref(),
                            cf_sec_val.as_ref(),
                        )
                        .await?;
                    match probe {
                        GatewayProbeOutcome::Ready { .. } => {
                            let convergence_ms = if req.no_wait {
                                0
                            } else {
                                let settle_ctx = TokenSettlementContext {
                                    rig_name: &req.rig_name,
                                    url: &state.url,
                                    candidate_token: &live_token,
                                    cf_access_id: cf_id_val.as_ref(),
                                    cf_access_secret: cf_sec_val.as_ref(),
                                    pending_path: &pending_path,
                                    secrets_for_redaction: &recovery_secrets,
                                };
                                self.settle_rotated_token_or_preserve_pending(&settle_ctx, sink)
                                    .await?
                            };
                            return finalize_already_committed_rotation(
                                req,
                                &mut state,
                                &rig_cfg,
                                Some(&pending_path),
                                &live_cred_path,
                                !req.no_wait,
                                convergence_ms,
                            )
                            .await;
                        }
                        GatewayProbeOutcome::Unauthorized => {
                            if req.token_source.is_some() {
                                // In-place external token rotation whose previous `secret_put` did
                                // not take effect: keep `.pending` and `RotatingToken` WAL intact
                                // until auth and token validation succeed, then overwrite cleanly.
                                discard_and_proceed_fresh = true;
                            } else {
                                return Err(OffrigError::Config(format!(
                                    "interrupted rotation file `{}` matches the configured live token, \
                                     which Cloudflare Gateway `{}` rejected with HTTP 401; re-run \
                                     `offrig rig rotate-token {} --token-env <VAR> | --token-file <PATH>` \
                                     to push the token (or wait for propagation and retry)",
                                    pending_path.display(),
                                    state.worker_name,
                                    req.rig_name
                                )));
                            }
                        }
                        other => {
                            return Err(OffrigError::Config(format!(
                                "interrupted rotation file `{}` matches the configured live token, \
                                 but Gateway probe returned {} (kept `.pending` intact; retry once \
                                 network connectivity is restored)",
                                pending_path.display(),
                                describe_probe_outcome(&other)
                            )));
                        }
                    }
                }

                if !discard_and_proceed_fresh {
                    let pending_probe = self
                        .prober
                        .probe(
                            &state.url,
                            &pending_val,
                            cf_id_val.as_ref(),
                            cf_sec_val.as_ref(),
                        )
                        .await?;
                    let live_probe = self
                        .prober
                        .probe(
                            &state.url,
                            &live_token,
                            cf_id_val.as_ref(),
                            cf_sec_val.as_ref(),
                        )
                        .await?;

                    match classify_pending_token_probes(&pending_probe, &live_probe) {
                        PendingTokenResolution::PromotePending => {
                            // Validate external token-source recovery BEFORE touching `.token.pending`!
                            let recovery_external_source = if let Some(ref explicit_src) =
                                req.token_source
                            {
                                let explicit_val =
                                    resolver.resolve("GATEWAY_TOKEN", explicit_src).await?;
                                if explicit_val.expose() != pending_val.expose() {
                                    return Err(OffrigError::Config(format!(
                                        "interrupted rotation file `{}` is active on Cloudflare Gateway `{}` \
                                         but does not match the token resolved from `{}`; keep `.pending` intact \
                                         and re-run with the matching token source",
                                        pending_path.display(),
                                        state.worker_name,
                                        explicit_src.descriptor()
                                    )));
                                }
                                Some(explicit_src.clone())
                            } else if !state.token_managed {
                                return Err(OffrigError::Config(format!(
                                    "interrupted external token rotation file `{}` is active on Cloudflare Gateway `{}`, \
                                     but no `--token-env` / `--token-file` was supplied to update `config.toml` \
                                     (kept `{}` intact; re-run `offrig rig rotate-token {} --token-env <VAR> | --token-file <PATH>`)",
                                    pending_path.display(),
                                    state.worker_name,
                                    pending_path.display(),
                                    req.rig_name
                                )));
                            } else {
                                None
                            };

                            let convergence_ms = if req.no_wait {
                                0
                            } else {
                                let settle_ctx = TokenSettlementContext {
                                    rig_name: &req.rig_name,
                                    url: &state.url,
                                    candidate_token: &pending_val,
                                    cf_access_id: cf_id_val.as_ref(),
                                    cf_access_secret: cf_sec_val.as_ref(),
                                    pending_path: &pending_path,
                                    secrets_for_redaction: &recovery_secrets,
                                };
                                self.settle_rotated_token_or_preserve_pending(&settle_ctx, sink)
                                    .await?
                            };

                            let token_source_desc = commit_rotated_token(
                                req,
                                &mut state,
                                &rig_cfg,
                                recovery_external_source,
                                &pending_path,
                                &live_cred_path,
                                ManagedGatewayLifecyclePhase::Active,
                            )?;
                            if req.notify_daemon {
                                best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
                            }
                            return Ok(RotateTokenOutcome {
                                rig: req.rig_name.clone(),
                                provider: "cloudflare".to_string(),
                                url: state.url,
                                worker_name: state.worker_name,
                                token_source: token_source_desc,
                                rotated: true,
                                recovered_pending: true,
                                converged: !req.no_wait,
                                convergence_ms,
                                warnings: Vec::new(),
                            });
                        }
                        PendingTokenResolution::DiscardStalePending => {
                            // Remote never switched to `.pending`; persist `Active` BEFORE
                            // scrubbing `.token.pending` so a crash or I/O error between the two
                            // still classifies as `PendingTokenRotation { has_pending_file: true }`
                            // rather than `(RotatingToken, has_pending_file: false)`.
                            if !state.token_managed && req.token_source.is_none() {
                                state.lifecycle_phase = ManagedGatewayLifecyclePhase::Active;
                                state.updated_at = now_rfc3339();
                                save_gateway_state(&req.state_dir, &state)?;
                                scrub_and_remove_file(&pending_path);
                                let token_source_desc = match &rig_cfg.provider {
                                    RigProviderConfig::Cloudflare { token, .. } => token.clone(),
                                    _ => None,
                                }
                                .map(|s| s.descriptor())
                                .unwrap_or_else(|| {
                                    SecretSource::File {
                                        path: live_cred_path.to_string_lossy().into_owned(),
                                    }
                                    .descriptor()
                                });
                                let msg = format!(
                                    "Discarded stale pending token on Cloudflare Gateway `{}` for Rig `{}` ({}): previous token remains active and no rotation occurred; re-run `offrig rig rotate-token {} --token-env <VAR> | --token-file <PATH>` to rotate.",
                                    state.worker_name,
                                    req.rig_name,
                                    token_source_desc,
                                    req.rig_name
                                );
                                return Ok(RotateTokenOutcome {
                                    rig: req.rig_name.clone(),
                                    provider: "cloudflare".to_string(),
                                    url: state.url,
                                    worker_name: state.worker_name,
                                    token_source: token_source_desc,
                                    rotated: false,
                                    recovered_pending: true,
                                    converged: false,
                                    convergence_ms: 0,
                                    warnings: vec![msg],
                                });
                            }
                            if state.lifecycle_phase == ManagedGatewayLifecyclePhase::RotatingToken
                            {
                                state.lifecycle_phase = ManagedGatewayLifecyclePhase::Active;
                                state.updated_at = now_rfc3339();
                                save_gateway_state(&req.state_dir, &state)?;
                            }
                            scrub_and_remove_file(&pending_path);
                        }
                        PendingTokenResolution::Ambiguous {
                            pending_summary,
                            live_summary,
                        } => {
                            return Err(OffrigError::Config(format!(
                                "interrupted rotation file `{}` exists and Gateway state is ambiguous \
                             (pending probe: {pending_summary}; live probe: {live_summary}; \
                             kept `.pending` intact; retry once network connectivity is restored)",
                                pending_path.display()
                            )));
                        }
                    }
                }
            } else {
                // WAL records `RotatingToken`, but `.token.pending` is absent (for example, crash
                // right after credential promotion/config update and before final WAL write):
                // verify live token liveness, reconcile managed/external metadata with config.toml,
                // commit `Active`, and return recovered without starting a second rotation.
                let live_probe = self
                    .prober
                    .probe(
                        &state.url,
                        &live_token,
                        cf_id_val.as_ref(),
                        cf_sec_val.as_ref(),
                    )
                    .await?;
                match live_probe {
                    GatewayProbeOutcome::Ready { .. } => {
                        return finalize_already_committed_rotation(
                            req,
                            &mut state,
                            &rig_cfg,
                            None,
                            &live_cred_path,
                            true,
                            0,
                        )
                        .await;
                    }
                    other => {
                        return Err(OffrigError::Config(format!(
                            "WAL records an interrupted token rotation (`rotating_token`) for Rig `{}`, \
                             `{}` is missing, and the configured live token probe returned {}; \
                             restore the active token or redeploy with `offrig rig deploy {} --provider cloudflare --force`",
                            req.rig_name,
                            pending_path.display(),
                            describe_probe_outcome(&other),
                            req.rig_name
                        )));
                    }
                }
            }
        }

        // Authenticate & resolve account.
        let (account_id, _) = self
            .authenticate_and_resolve_account(
                None,
                Some(&state.account_id),
                req.non_interactive,
                sink,
            )
            .await?;

        // Prepare new token (never overwrite an unmanaged user secret file).
        let (new_token, new_source_for_config) = if let Some(ref explicit_src) = req.token_source {
            let val = resolver.resolve("GATEWAY_TOKEN", explicit_src).await?;
            validate_token_length(&val)?;
            (val, Some(explicit_src.clone()))
        } else if state.token_managed {
            let generated = generate_gateway_token()?;
            (generated, None)
        } else {
            return Err(OffrigError::Cli(format!(
                "Rig `{}` uses an externally managed token source; pass `--token-env <VAR>` or \
                 `--token-file <PATH>` containing the new token to rotate it safely without overwriting your file",
                req.rig_name
            )));
        };

        let mut secrets_for_redaction = vec![
            live_token.expose().to_string(),
            new_token.expose().to_string(),
        ];
        if let Some(ref v) = cf_id_val {
            secrets_for_redaction.push(v.expose().to_string());
        }
        if let Some(ref v) = cf_sec_val {
            secrets_for_redaction.push(v.expose().to_string());
        }

        // Durably write `0600` `.token.pending` and checkpoint WAL `RotatingToken` before uploading.
        write_private_file_atomically(
            &pending_path,
            format!("{}\n", new_token.expose()).as_bytes(),
        )?;
        state.lifecycle_phase = ManagedGatewayLifecyclePhase::RotatingToken;
        state.updated_at = now_rfc3339();
        save_gateway_state(&req.state_dir, &state)?;

        // Upload via stdin-only `wrangler secret put`.
        // Keep `.token.pending` and `RotatingToken` WAL on disk even on transport/ambiguous errors
        // so a retry can safely adjudicate after edge propagation settles (never prematurely
        // discarding a freshly generated token at t=0s).
        if let Err(err) = self
            .wrangler
            .secret_put(&account_id, &state.worker_name, "GATEWAY_TOKEN", &new_token)
            .await
        {
            let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
            return Err(err.redact_with(&refs));
        }

        // Wait for multi-isolate convergence unless `--no-wait`.
        // CRITICAL: keep `.pending` and `RotatingToken` WAL on disk if settlement fails, times out, or is interrupted!
        let convergence_ms = if req.no_wait {
            0
        } else {
            let settle_ctx = TokenSettlementContext {
                rig_name: &req.rig_name,
                url: &state.url,
                candidate_token: &new_token,
                cf_access_id: cf_id_val.as_ref(),
                cf_access_secret: cf_sec_val.as_ref(),
                pending_path: &pending_path,
                secrets_for_redaction: &secrets_for_redaction,
            };
            self.settle_rotated_token_or_preserve_pending(&settle_ctx, sink)
                .await?
        };

        // Atomically commit new token locally; preserve `TlsPendingProvisioned` if `--no-wait`
        // skipped probing a TLS-pending Gateway.
        let target_phase = if was_tls_pending && req.no_wait {
            ManagedGatewayLifecyclePhase::TlsPendingProvisioned
        } else {
            ManagedGatewayLifecyclePhase::Active
        };
        let token_source_desc = commit_rotated_token(
            req,
            &mut state,
            &rig_cfg,
            new_source_for_config,
            &pending_path,
            &live_cred_path,
            target_phase,
        )?;
        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(RotateTokenOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            url: state.url,
            worker_name: state.worker_name,
            token_source: token_source_desc,
            rotated: true,
            recovered_pending: false,
            converged: !req.no_wait,
            convergence_ms,
            warnings: Vec::new(),
        })
    }

    async fn destroy(
        &self,
        req: &DestroyRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<DestroyOutcome, OffrigError> {
        validate_rig_name(&req.rig_name).map_err(OffrigError::Config)?;
        if let Some(ref cid) = req.container_app_id
            && (cid.trim().is_empty() || cid.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(OffrigError::Cli(format!(
                "invalid `--container-app-id` value `{cid}`: must be non-empty without whitespace or control characters"
            )));
        }

        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;
        reap_stale_staging_dirs(&req.state_dir);

        // Guard 1: inspect four-file WAL and require managed Gateway metadata.
        let wal = inspect_gateway_wal(&req.state_dir, Some(&req.config_path), &req.rig_name)?;
        let recovery = wal.recovery_state();
        let mut state = match &recovery {
            ManagedGatewayRecoveryState::Absent => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` is not a managed Cloudflare Gateway (no state file in `{}`); \
                     use `offrig rig rm {}` to remove an unmanaged Rig from local config.toml",
                    req.rig_name,
                    req.state_dir.display(),
                    req.rig_name
                )));
            }
            ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::OrphanedPendingToken,
            } => {
                if !req.force {
                    let hint = wal.recovery_hint().unwrap_or_default();
                    return Err(OffrigError::Config(format!(
                        "Rig `{}` has an orphaned pending token `{}` without managed Gateway metadata; {hint}",
                        req.rig_name,
                        wal.pending_token_path.display()
                    )));
                }
                return self.destroy_orphaned_pending_token(req, &wal, sink).await;
            }
            ManagedGatewayRecoveryState::Clean
            | ManagedGatewayRecoveryState::TlsPendingProvisioned { .. }
            | ManagedGatewayRecoveryState::PartialDeploy { .. }
            | ManagedGatewayRecoveryState::PendingTokenRotation { .. }
            | ManagedGatewayRecoveryState::PartialDestroy { .. } => {
                wal.state.expect("non-absent WAL always carries state")
            }
        };
        let worker_already_deleted =
            matches!(recovery, ManagedGatewayRecoveryState::PartialDestroy { .. });

        // Guard 2: refuse destroying the active `default_rig` unless `--force` or resuming
        // a partial destroy where the Cloudflare Worker was already deleted.
        let cfg = crate::deploy::wal::load_user_config_allowing_missing(&req.config_path)?;
        if cfg.default_rig.as_deref() == Some(req.rig_name.as_str())
            && !req.force
            && !worker_already_deleted
        {
            return Err(OffrigError::Config(format!(
                "Rig `{}` is currently the active `default_rig` (pass `--force` to destroy it \
                 and reset `default_rig` to `local`, or run `offrig rig default <other>` first)",
                req.rig_name
            )));
        }

        // Guard 3: require `--yes` or interactive typed `<worker_name>` confirmation.
        if !req.yes {
            if req.non_interactive || !self.prompt.is_tty() {
                return Err(OffrigError::Cli(format!(
                    "`offrig rig destroy {}` is destructive and requires `--yes` in non-interactive mode",
                    req.rig_name
                )));
            }
            let confirmed = self
                .prompt
                .confirm_typed(
                    &format!(
                        "This will permanently delete Cloudflare Worker `{}` and its Container application.\n\
                         Type `{}` to confirm: ",
                        state.worker_name, state.worker_name
                    ),
                    &state.worker_name,
                )
                .await?;
            if !confirmed {
                return Err(OffrigError::Cli(format!(
                    "aborted destroying Rig `{}`: confirmation did not match `{}`",
                    req.rig_name, state.worker_name
                )));
            }
        }

        let is_empty_url_deploying = state.lifecycle_phase
            == ManagedGatewayLifecyclePhase::Deploying
            && state.url.is_empty();
        let mut skip_worker_delete = worker_already_deleted;
        let mut resolved_account_id: Option<String> = None;

        // Guard 4: check for active Sandboxes unless `--force` or Phase 1 already deleted the Cloudflare Worker.
        // Fail CLOSED if credentials cannot be resolved (even after `offrig rig rm`), falling back
        // to the managed credential file (or `.token.pending` on interrupted deploy) when `state.token_managed`.
        if !req.force && !worker_already_deleted {
            if is_empty_url_deploying {
                let (acct_id, _) = self
                    .authenticate_and_resolve_account(
                        None,
                        Some(&state.account_id),
                        req.non_interactive,
                        sink,
                    )
                    .await?;
                match self
                    .wrangler
                    .check_worker_exists(&acct_id, &state.worker_name)
                    .await
                {
                    Ok(WorkerCollisionStatus::Absent) => {
                        skip_worker_delete = true;
                        resolved_account_id = Some(acct_id);
                    }
                    Ok(WorkerCollisionStatus::Exists) => {
                        return Err(OffrigError::Config(format!(
                            "Cloudflare Worker `{}` exists for interrupted pre-URL deploy of Rig `{}`, \
                             but its URL was never recorded so active Sandboxes cannot be probed; \
                             run `offrig rig destroy {} --yes --force` to tear it down",
                            state.worker_name, req.rig_name, req.rig_name
                        )));
                    }
                    Err(err) => {
                        return Err(OffrigError::Config(format!(
                            "could not verify whether Cloudflare Worker `{}` exists for interrupted \
                             pre-URL deploy of Rig `{}` ({err}); pass `--force` to destroy anyway",
                            state.worker_name, req.rig_name
                        )));
                    }
                }
            } else {
                let creds = match cfg.resolve_rig(&req.rig_name) {
                    Ok(rig_cfg) => resolve_rig_cloudflare_secrets(&rig_cfg).await,
                    Err(_) if state.token_managed => {
                        let token_path = if wal.has_live_token {
                            wal.live_token_path.clone()
                        } else if wal.has_pending_token {
                            wal.pending_token_path.clone()
                        } else {
                            wal.live_token_path.clone()
                        };
                        let resolver = LocalSecretResolver::new();
                        resolver
                            .resolve(
                                "GATEWAY_TOKEN",
                                &SecretSource::File {
                                    path: token_path.to_string_lossy().into_owned(),
                                },
                            )
                            .await
                            .map(|tok| (tok, None, None))
                    }
                    Err(err) => Err(err),
                };
                let (token_val, cf_id_val, cf_sec_val) = creds.map_err(|err| {
                    OffrigError::Config(format!(
                        "could not resolve credentials to verify whether Cloudflare Gateway `{}` has active Sandboxes ({err}); \
                         restore the token source or pass `--force` to destroy anyway",
                        state.worker_name
                    ))
                })?;
                match self
                    .prober
                    .list_sandboxes(
                        &state.url,
                        &token_val,
                        cf_id_val.as_ref(),
                        cf_sec_val.as_ref(),
                    )
                    .await
                {
                    Ok(sandboxes) => {
                        let active: Vec<_> = sandboxes
                            .into_iter()
                            .filter(|s| s.state.eq_ignore_ascii_case("running"))
                            .collect();
                        if !active.is_empty() {
                            return Err(OffrigError::Config(format!(
                                "Cloudflare Gateway `{}` has {} active Sandbox(es); stop/remove them first or pass `--force`",
                                state.worker_name,
                                active.len()
                            )));
                        }
                    }
                    Err(err) => {
                        return Err(OffrigError::Config(format!(
                            "could not verify whether Cloudflare Gateway `{}` has active Sandboxes ({err}); \
                             pass `--force` to destroy anyway",
                            state.worker_name
                        )));
                    }
                }
            }
        }

        // Authenticate & resolve account.
        let account_id = match resolved_account_id {
            Some(id) => id,
            None => {
                self.authenticate_and_resolve_account(
                    None,
                    Some(&state.account_id),
                    req.non_interactive,
                    sink,
                )
                .await?
                .0
            }
        };

        // Pre-flight Container app ID resolution BEFORE deleting anything (D6.1.1).
        // Precedence: 1. `--container-app-id`, 2. `state.container_app_id`, 3. single `containers list --json`.
        let container_app_id: Option<String> = if let Some(ref explicit) = req.container_app_id {
            Some(explicit.clone())
        } else if let Some(ref saved) = state.container_app_id {
            Some(saved.clone())
        } else {
            match self.wrangler.containers_list(&account_id).await {
                Ok(apps) => {
                    let matches: Vec<_> = apps
                        .into_iter()
                        .filter(|a| a.name.eq_ignore_ascii_case(&state.container_app_name))
                        .collect();
                    match matches.as_slice() {
                        [only] => Some(only.id.clone()),
                        [] if is_empty_url_deploying => None,
                        _ => {
                            return Err(OffrigError::Config(format!(
                                "could not resolve Container application ID for `{}` via `wrangler containers list --json`; \
                                 refusing to delete Cloudflare Worker `{}` to avoid orphaning a billed Container application.\n\
                                 Retry with:\n  offrig rig destroy {} --container-app-id <id> --yes\n\
                                 Or clean up manually:\n  wrangler delete {} --force\n  wrangler containers delete <id>\n  offrig rig rm {}",
                                state.container_app_name,
                                state.worker_name,
                                req.rig_name,
                                state.worker_name,
                                req.rig_name
                            )));
                        }
                    }
                }
                Err(_) => {
                    return Err(OffrigError::Config(format!(
                        "could not resolve Container application ID for `{}` via `wrangler containers list --json`; \
                         refusing to delete Cloudflare Worker `{}` to avoid orphaning a billed Container application.\n\
                         Retry with:\n  offrig rig destroy {} --container-app-id <id> --yes\n\
                         Or clean up manually:\n  wrangler delete {} --force\n  wrangler containers delete <id>\n  offrig rig rm {}",
                        state.container_app_name,
                        state.worker_name,
                        req.rig_name,
                        state.worker_name,
                        req.rig_name
                    )));
                }
            }
        };

        // Phase 1 + Phase 2 under DestroyGateway progress phase.
        let (worker_deleted, container_app_deleted) =
            if !skip_worker_delete || container_app_id.is_some() {
                run_phase_with_heartbeat(
                    sink,
                    ProgressPhase::DestroyGateway,
                    Some(state.worker_name.clone()),
                    Duration::ZERO,
                    self.timings.heartbeat,
                    async {
                        // Phase 1: delete Cloudflare Worker and checkpoint `DestroyPendingContainer` WAL.
                        let w_del = if !skip_worker_delete {
                            self.wrangler
                                .delete_worker(&account_id, &state.worker_name)
                                .await?;
                            if let Some(ref cid) = container_app_id {
                                state.lifecycle_phase =
                                    ManagedGatewayLifecyclePhase::DestroyPendingContainer;
                                state.container_app_id = Some(cid.clone());
                                state.updated_at = now_rfc3339();
                                save_gateway_state(&req.state_dir, &state)?;
                            }
                            true
                        } else {
                            worker_already_deleted
                        };

                        // Phase 2: delete Container application (CI=true, APPLICATION_NOT_FOUND idempotent).
                        let c_del = if let Some(ref cid) = container_app_id {
                            let _deleted_now =
                                self.wrangler.containers_delete(&account_id, cid).await?;
                            true
                        } else {
                            false
                        };
                        Ok((w_del, c_del))
                    },
                )
                .await?
            } else {
                (worker_already_deleted, false)
            };

        // Phase 3: Local cleanup (config.toml, managed credential ONLY, state file, daemon invalidation).
        let (config_removed, cleared_default) = if cfg.rigs.contains_key(&req.rig_name) {
            let rm_out = remove_rig(
                &req.config_path,
                &req.rig_name,
                req.force || worker_already_deleted,
            )?;
            (true, rm_out.cleared_default)
        } else {
            (false, false)
        };

        let mut credential_removed = false;
        if state.token_managed {
            let cred_path = state.live_credential_path(&req.state_dir);
            credential_removed = scrub_and_remove_file(&cred_path);
        }
        let pending_removed =
            scrub_and_remove_file(&pending_credential_path(&req.state_dir, &req.rig_name));
        credential_removed = credential_removed || pending_removed;
        let state_removed = remove_gateway_state(&req.state_dir, &req.rig_name)?;

        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(DestroyOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            worker_name: state.worker_name,
            container_app_id: container_app_id.unwrap_or_default(),
            worker_deleted,
            container_app_deleted,
            config_removed,
            credential_removed,
            state_removed,
            cleared_default,
        })
    }
}

fn secret_source_points_to_path(source: &SecretSource, target: &Path) -> bool {
    let SecretSource::File { path } = source else {
        return false;
    };
    let Ok(expanded) = expand_user_token_path(path) else {
        return false;
    };
    if expanded == target {
        return true;
    }
    matches!(
        (std::fs::canonicalize(&expanded), std::fs::canonicalize(target)),
        (Ok(a), Ok(b)) if a == b
    )
}

fn normalize_custom_domain(raw: &str) -> Result<String, OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OffrigError::Cli(format!(
            "invalid `--custom-domain` value `{raw}`: must be a bare hostname (e.g. `offrig.example.com`)"
        )));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(OffrigError::Cli(format!(
            "invalid `--custom-domain` value `{raw}`: pass a bare hostname without scheme or path (e.g. `offrig.example.com`)"
        )));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lowered.split('.').collect();
    let valid_labels = labels.len() >= 2
        && lowered.len() <= 253
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        });
    if !valid_labels {
        return Err(OffrigError::Cli(format!(
            "invalid `--custom-domain` value `{raw}`: expected a valid fully-qualified DNS hostname (e.g. `offrig.example.com`)"
        )));
    }
    Ok(lowered)
}

fn validate_route_pattern(raw: &str) -> Result<String, OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OffrigError::Cli(format!(
            "invalid `--route` value `{raw}`: must be a non-empty Workers route pattern"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_token_length(val: &SecretValue) -> Result<(), OffrigError> {
    if val.expose().len() < MIN_GATEWAY_TOKEN_BYTES {
        return Err(OffrigError::Config(format!(
            "Cloudflare GATEWAY_TOKEN must be at least {MIN_GATEWAY_TOKEN_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

fn resolve_deployed_url(
    custom_domain: Option<&str>,
    route: Option<&str>,
    targets: &[String],
    worker_name: &str,
) -> Result<String, OffrigError> {
    if let Some(domain) = custom_domain {
        let host = domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        return Ok(format!("https://{host}"));
    }
    if let Some(pattern) = route {
        let cleaned = pattern
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('*')
            .trim_end_matches('/');
        if !cleaned.is_empty() {
            return Ok(format!("https://{cleaned}"));
        }
    }
    for target in targets {
        let trimmed = target.trim();
        if trimmed.starts_with("https://") {
            return Ok(trimmed.to_string());
        }
        if trimmed.contains(".workers.dev") {
            return Ok(format!("https://{trimmed}"));
        }
    }
    Err(OffrigError::Config(format!(
        "`wrangler deploy` succeeded for `{worker_name}` but did not report a deployed URL in `WRANGLER_OUTPUT_FILE_PATH` targets"
    )))
}

async fn resolve_rig_cloudflare_secrets(
    rig: &RigConfig,
) -> Result<(SecretValue, Option<SecretValue>, Option<SecretValue>), OffrigError> {
    let RigProviderConfig::Cloudflare {
        token,
        cf_access_client_id,
        cf_access_client_secret,
        ..
    } = &rig.provider
    else {
        return Err(OffrigError::Config(format!(
            "Rig `{}` is configured with provider `{}`, expected `cloudflare`",
            rig.name,
            rig.provider_kind()
        )));
    };
    let resolver = LocalSecretResolver::new();
    let tok_src = token.as_ref().ok_or_else(|| {
        OffrigError::Config(format!(
            "Rig `{}` has no configured `token` source in config.toml",
            rig.name
        ))
    })?;
    let tok_val = resolver.resolve("GATEWAY_TOKEN", tok_src).await?;
    let id_val = match cf_access_client_id {
        Some(s) => Some(resolver.resolve("cf_access_client_id", s).await?),
        None => None,
    };
    let sec_val = match cf_access_client_secret {
        Some(s) => Some(resolver.resolve("cf_access_client_secret", s).await?),
        None => None,
    };
    Ok((tok_val, id_val, sec_val))
}

#[cfg(unix)]
async fn await_with_signal_interrupt<T, F>(fut: F) -> Result<T, OffrigError>
where
    F: std::future::Future<Output = Result<T, OffrigError>>,
{
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::pin!(fut);

    tokio::select! {
        res = &mut fut => res,
        _ = tokio::signal::ctrl_c() => Err(OffrigError::Interrupted {
            signal: "SIGINT",
            exit_code: 130,
        }),
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => Err(OffrigError::Interrupted {
            signal: "SIGTERM",
            exit_code: 143,
        }),
    }
}

#[cfg(not(unix))]
async fn await_with_signal_interrupt<T, F>(fut: F) -> Result<T, OffrigError>
where
    F: std::future::Future<Output = Result<T, OffrigError>>,
{
    tokio::select! {
        res = fut => res,
        _ = tokio::signal::ctrl_c() => Err(OffrigError::Interrupted {
            signal: "SIGINT",
            exit_code: 130,
        }),
    }
}

fn validate_resume_request_matches_wal(
    req: &DeployRequest,
    custom_domain: Option<&str>,
    route: Option<&str>,
    state: &ManagedGatewayState,
) -> Result<(), OffrigError> {
    if let Some(ref w) = req.worker_name
        && w != &state.worker_name
    {
        return Err(OffrigError::Config(format!(
            "cannot resume `{}` deploy with `--worker-name {w}` (WAL records Cloudflare Worker `{}`); \
             omit `--worker-name` to resume or run `offrig rig destroy {} --yes` first",
            req.rig_name, state.worker_name, req.rig_name
        )));
    }
    if let Some(ref acct) = req.account_id
        && acct.trim() != state.account_id
    {
        return Err(OffrigError::Config(format!(
            "cannot resume `{}` deploy with `--account-id {}` (WAL records account `{}`); \
             omit `--account-id` to resume or run `offrig rig destroy {} --yes` first",
            req.rig_name,
            acct.trim(),
            state.account_id,
            req.rig_name
        )));
    }
    if let Some(domain) = custom_domain
        && state.custom_domain.as_deref() != Some(domain)
    {
        return Err(OffrigError::Config(format!(
            "cannot resume `{}` deploy with `--custom-domain {domain}` (WAL records {:?}); \
             omit `--custom-domain` to resume or pass `--force` to redeploy",
            req.rig_name, state.custom_domain
        )));
    }
    if let Some(r) = route
        && state.route.as_deref() != Some(r)
    {
        return Err(OffrigError::Config(format!(
            "cannot resume `{}` deploy with `--route {r}` (WAL records {:?}); \
             omit `--route` to resume or pass `--force` to redeploy",
            req.rig_name, state.route
        )));
    }
    Ok(())
}

struct TokenSettlementContext<'a> {
    rig_name: &'a str,
    url: &'a str,
    candidate_token: &'a SecretValue,
    cf_access_id: Option<&'a SecretValue>,
    cf_access_secret: Option<&'a SecretValue>,
    pending_path: &'a Path,
    secrets_for_redaction: &'a [String],
}

struct DeployFinalizeContext<'a> {
    existing_rig_cfg: Option<&'a RigConfig>,
    gateway_token: &'a SecretValue,
    token_source: &'a SecretSource,
    cf_access_id: Option<&'a SecretValue>,
    cf_access_secret: Option<&'a SecretValue>,
    container_list_image: Option<&'a str>,
    secrets_for_redaction: &'a [String],
    warnings: Vec<String>,
    allow_overwrite_rig_config: bool,
}

async fn commit_deployed_gateway_local_state(
    req: &DeployRequest,
    state: &mut ManagedGatewayState,
    ctx: &DeployFinalizeContext<'_>,
    target_phase: ManagedGatewayLifecyclePhase,
) -> Result<(crate::config::rig_store::UpsertRigOutcome, PathBuf), OffrigError> {
    let pending_path = pending_credential_path(&req.state_dir, &req.rig_name);
    let live_cred_path = state.live_credential_path(&req.state_dir);

    if state.token_managed {
        if pending_path.exists() {
            atomic_rename_with_fsync(&pending_path, &live_cred_path)?;
        }
    } else if pending_path.exists() {
        // Switching to or force-redeploying with an external token must clear any stale `.pending`.
        scrub_and_remove_file(&pending_path);
    }

    let (existing_cf_id, existing_cf_sec, existing_disk, existing_idle, existing_hold_cap) =
        match ctx.existing_rig_cfg {
            Some(cfg) => match &cfg.provider {
                RigProviderConfig::Cloudflare {
                    cf_access_client_id,
                    cf_access_client_secret,
                    default_disk_mib,
                    ..
                } => (
                    cf_access_client_id.clone(),
                    cf_access_client_secret.clone(),
                    *default_disk_mib,
                    cfg.idle_minutes,
                    cfg.hold_cap_minutes,
                ),
                _ => (None, None, None, cfg.idle_minutes, cfg.hold_cap_minutes),
            },
            None => (None, None, None, None, None),
        };

    let rig_cfg = RigConfig {
        name: req.rig_name.clone(),
        provider: RigProviderConfig::Cloudflare {
            url: state.url.clone(),
            token: Some(ctx.token_source.clone()),
            cf_access_client_id: req.cf_access_client_id.clone().or(existing_cf_id),
            cf_access_client_secret: req.cf_access_client_secret.clone().or(existing_cf_sec),
            default_disk_mib: req.default_disk_mib.or(existing_disk),
        },
        allow_host_docker: false,
        idle_minutes: req.idle_minutes.or(existing_idle),
        hold_cap_minutes: existing_hold_cap,
    };

    let upsert_out = upsert_rig(
        &req.config_path,
        &rig_cfg,
        req.set_default,
        ctx.allow_overwrite_rig_config,
    )?;

    state.lifecycle_phase = target_phase;
    state.updated_at = now_rfc3339();
    let state_path = save_gateway_state(&req.state_dir, state)?;

    if req.notify_daemon {
        best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
    }

    Ok((upsert_out, state_path))
}

async fn resolve_resume_gateway_token(
    req: &DeployRequest,
    wal: &ManagedGatewayWalSnapshot,
    state: &ManagedGatewayState,
    resolver: &LocalSecretResolver,
) -> Result<(SecretValue, SecretSource), OffrigError> {
    if state.token_managed {
        let token_read_path = if wal.has_pending_token {
            &wal.pending_token_path
        } else if wal.has_live_token {
            &wal.live_token_path
        } else {
            let hint = ManagedGatewayRecoveryState::PartialDeploy {
                reason: PartialDeployReason::MissingManagedToken,
            }
            .recovery_hint(&req.rig_name, "cloudflare")
            .unwrap_or_default();
            return Err(OffrigError::Config(format!(
                "cannot resume deploy for Rig `{}`: neither `{}` nor `{}` exists; {hint}",
                req.rig_name,
                wal.pending_token_path.display(),
                wal.live_token_path.display()
            )));
        };
        let val = resolver
            .resolve(
                "GATEWAY_TOKEN",
                &SecretSource::File {
                    path: token_read_path.to_string_lossy().into_owned(),
                },
            )
            .await?;
        validate_token_length(&val)?;
        let final_source = SecretSource::File {
            path: wal.live_token_path.to_string_lossy().into_owned(),
        };
        return Ok((val, final_source));
    }

    let source = req
        .token_source
        .clone()
        .or_else(|| {
            wal.rig_config.as_ref().and_then(|cfg| match &cfg.provider {
                RigProviderConfig::Cloudflare { token, .. } => token.clone(),
                _ => None,
            })
        })
        .ok_or_else(|| {
            OffrigError::Config(format!(
                "cannot resume deploy for Rig `{}`: Gateway uses an externally managed token; \
                 pass `--token-env <VAR>` or `--token-file <PATH>` to resume",
                req.rig_name
            ))
        })?;
    let val = resolver.resolve("GATEWAY_TOKEN", &source).await?;
    validate_token_length(&val)?;
    Ok((val, source))
}

async fn resolve_resume_cf_access(
    req: &DeployRequest,
    existing_rig_cfg: Option<&RigConfig>,
    resolver: &LocalSecretResolver,
) -> Result<(Option<SecretValue>, Option<SecretValue>), OffrigError> {
    let (id_src, sec_src) = match (&req.cf_access_client_id, &req.cf_access_client_secret) {
        (Some(id), Some(sec)) => (Some(id.clone()), Some(sec.clone())),
        _ => match existing_rig_cfg {
            Some(RigConfig {
                provider:
                    RigProviderConfig::Cloudflare {
                        cf_access_client_id,
                        cf_access_client_secret,
                        ..
                    },
                ..
            }) => (cf_access_client_id.clone(), cf_access_client_secret.clone()),
            _ => (None, None),
        },
    };
    let id_val = match id_src {
        Some(ref s) => Some(resolver.resolve("cf_access_client_id", s).await?),
        None => None,
    };
    let sec_val = match sec_src {
        Some(ref s) => Some(resolver.resolve("cf_access_client_secret", s).await?),
        None => None,
    };
    Ok((id_val, sec_val))
}

fn commit_rotated_token(
    req: &RotateTokenRequest,
    state: &mut ManagedGatewayState,
    rig_cfg: &RigConfig,
    explicit_source: Option<SecretSource>,
    pending_path: &Path,
    live_cred_path: &Path,
    target_phase: ManagedGatewayLifecyclePhase,
) -> Result<String, OffrigError> {
    let token_source_desc = if let Some(explicit) = explicit_source {
        let was_managed = state.token_managed;
        let mut updated_rig = rig_cfg.clone();
        if let RigProviderConfig::Cloudflare { ref mut token, .. } = updated_rig.provider {
            *token = Some(explicit.clone());
        }
        upsert_rig(&req.config_path, &updated_rig, false, true)?;
        scrub_and_remove_file(pending_path);
        if was_managed && !secret_source_points_to_path(&explicit, live_cred_path) {
            scrub_and_remove_file(live_cred_path);
        }
        state.token_managed = false;
        state.managed_token_path = None;
        explicit.descriptor()
    } else {
        atomic_rename_with_fsync(pending_path, live_cred_path)?;
        SecretSource::File {
            path: live_cred_path.to_string_lossy().into_owned(),
        }
        .descriptor()
    };

    state.lifecycle_phase = target_phase;
    state.updated_at = now_rfc3339();
    save_gateway_state(&req.state_dir, state)?;
    Ok(token_source_desc)
}

fn save_upgraded_gateway_state(
    state_dir: &Path,
    state: &mut ManagedGatewayState,
    worker_version_id: Option<String>,
    image_ref: Option<String>,
    image_source: ImageSourceKind,
    lifecycle_phase: ManagedGatewayLifecyclePhase,
) -> Result<(), OffrigError> {
    state.deployed_offrig_version = env!("CARGO_PKG_VERSION").to_string();
    state.worker_version_id = worker_version_id;
    state.gateway_bundle_digest = GATEWAY_BUNDLE_DIGEST.to_string();
    state.gateway_worker_digest = GATEWAY_WORKER_DIGEST.to_string();
    state.gateway_dockerfile_digest = GATEWAY_DOCKERFILE_DIGEST.to_string();
    state.image_ref = image_ref;
    state.image_source = image_source;
    state.lifecycle_phase = lifecycle_phase;
    state.updated_at = now_rfc3339();
    save_gateway_state(state_dir, state)?;
    Ok(())
}

async fn finalize_already_committed_rotation(
    req: &RotateTokenRequest,
    state: &mut ManagedGatewayState,
    rig_cfg: &RigConfig,
    pending_path: Option<&Path>,
    live_cred_path: &Path,
    converged: bool,
    convergence_ms: u64,
) -> Result<RotateTokenOutcome, OffrigError> {
    let configured_source = match &rig_cfg.provider {
        RigProviderConfig::Cloudflare { token, .. } => token.clone(),
        _ => None,
    };
    let points_to_managed = configured_source
        .as_ref()
        .is_some_and(|src| secret_source_points_to_path(src, live_cred_path));
    if let Some(pending) = pending_path {
        scrub_and_remove_file(pending);
    }
    if state.token_managed && !points_to_managed {
        scrub_and_remove_file(live_cred_path);
        state.token_managed = false;
        state.managed_token_path = None;
    }
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::Active;
    state.updated_at = now_rfc3339();
    save_gateway_state(&req.state_dir, state)?;
    if req.notify_daemon {
        best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
    }
    let token_source_desc = configured_source
        .map(|s| s.descriptor())
        .unwrap_or_else(|| {
            SecretSource::File {
                path: live_cred_path.to_string_lossy().into_owned(),
            }
            .descriptor()
        });
    Ok(RotateTokenOutcome {
        rig: req.rig_name.clone(),
        provider: "cloudflare".to_string(),
        url: state.url.clone(),
        worker_name: state.worker_name.clone(),
        token_source: token_source_desc,
        rotated: true,
        recovered_pending: true,
        converged,
        convergence_ms,
        warnings: Vec::new(),
    })
}

fn parse_env_u64(var: &str, default: u64, min: u64, max: u64) -> Result<u64, OffrigError> {
    let Ok(raw) = std::env::var(var) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let parsed: u64 = trimmed.parse().map_err(|_| {
        OffrigError::Config(format!(
            "invalid `{var}={raw}`: expected integer seconds in {min}..={max}"
        ))
    })?;
    if !(min..=max).contains(&parsed) {
        return Err(OffrigError::Config(format!(
            "`{var}={parsed}` out of allowed range {min}..={max} seconds"
        )));
    }
    Ok(parsed)
}
