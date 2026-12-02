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
    ResolvedConfig, RigConfig, RigProviderConfig, SecretSource, normalize_cloudflare_url,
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
use crate::deploy::cloudflare::probe::{GatewayProbeOutcome, GatewayProber, ReqwestGatewayProber};
use crate::deploy::cloudflare::wrangler::{
    ProcessWranglerRunner, WorkerCollisionStatus, WranglerRunner, WranglerWhoami,
};
use crate::deploy::{
    DeployOutcome, DeployRequest, DestroyOutcome, DestroyRequest, GatewayDeployer,
    GatewayLockGuard, ImageSourceKind, InteractivePrompt, MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
    ManagedGatewayState, RotateTokenOutcome, RotateTokenRequest, StdioPrompt, UpgradeOutcome,
    UpgradeRequest, atomic_rename_with_fsync, expand_user_token_path, generate_gateway_token,
    load_gateway_state, managed_credential_path, now_rfc3339, pending_credential_path,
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
    ) -> Result<(Option<String>, bool), OffrigError> {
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
        let res = run_phase_with_heartbeat(
            sink,
            phase,
            detail,
            Duration::ZERO,
            self.timings.heartbeat,
            async {
                let mut backoff = poll_interval;
                let mut last_reason;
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
                                last_reason = format!(
                                    "unexpected `x-offrig-gateway-version` header: {:?}",
                                    gateway_version
                                );
                            } else {
                                return Ok(image_digest);
                            }
                        }
                        GatewayProbeOutcome::AccessDenied(msg) => {
                            return Err(OffrigError::Config(format!(
                                "{msg} (configure `--cf-access-client-id-{{env|file}}` and `--cf-access-client-secret-{{env|file}}`)"
                            )));
                        }
                        GatewayProbeOutcome::NotConfigured => {
                            last_reason = "HTTP 503 Gateway not configured".to_string();
                        }
                        GatewayProbeOutcome::Unauthorized => {
                            last_reason = "HTTP 401 Unauthorized (token propagating)".to_string();
                        }
                        GatewayProbeOutcome::NotFound => {
                            last_reason = "HTTP 404 Not Found (route/DNS propagating)".to_string();
                        }
                        GatewayProbeOutcome::TransientHttp(code, msg) => {
                            last_reason = format!("HTTP {code}: {msg}");
                        }
                        GatewayProbeOutcome::NetworkOrTls(msg) => {
                            last_reason = msg;
                        }
                    }

                    let now = Instant::now();
                    if now >= deadline {
                        return Err(OffrigError::Config(format!(
                            "timed out after {}s waiting for Cloudflare Gateway `{url}` \
                             (limit `{env_name}`): last probe error: {last_reason}",
                            timeout.as_secs()
                        )));
                    }
                    let sleep_dur = backoff.min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(sleep_dur).await;
                    if custom_domain.is_none() {
                        backoff = (backoff * 2).min(Duration::from_secs(2));
                    }
                }
            },
        )
        .await;

        match res {
            Ok(img_digest) => Ok((img_digest, false)),
            Err(err)
                if custom_domain.is_some() && err.to_string().contains(ENV_TLS_TIMEOUT_SECS) =>
            {
                // D5.1: On custom-domain TLS timeout AFTER Worker deploy succeeded, caller MUST
                // still commit state/config so the live Gateway is never orphaned, then exit 125.
                Ok((None, true))
            }
            Err(err) => Err(err),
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

        let worker_name = match &req.worker_name {
            Some(w) => {
                validate_worker_name(w)?;
                w.clone()
            }
            None => default_worker_name(&req.rig_name),
        };
        let container_app_name = format!("{worker_name}-sandboxdo");

        // Fail fast before any network calls if Rig or active state already exists (unless --force).
        let existing_cfg = load_user_config_allowing_missing(&req.config_path)?;
        if existing_cfg.rigs.contains_key(&req.rig_name) && !req.force {
            return Err(OffrigError::Config(format!(
                "Rig `{}` already exists in `{}` (run `offrig rig upgrade {}` or pass `--force`)",
                req.rig_name,
                req.config_path.display(),
                req.rig_name
            )));
        }
        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;
        reap_stale_staging_dirs(&req.state_dir);

        if let Some(existing_state) = load_gateway_state(&req.state_dir, &req.rig_name)?
            && !req.force
        {
            return Err(OffrigError::Config(format!(
                "managed Gateway state already exists for Rig `{}` (Cloudflare Worker `{}`; run `offrig rig upgrade {}` or `offrig rig destroy {}` first)",
                req.rig_name, existing_state.worker_name, req.rig_name, req.rig_name
            )));
        }

        // Authenticate & resolve Cloudflare account ID.
        let (account_id, account_name) = self
            .authenticate_and_resolve_account(
                req.account_id.as_deref(),
                None,
                req.non_interactive,
                sink,
            )
            .await?;

        // Pre-deploy Cloudflare Worker collision check (R6.3): fail closed unless [code: 10007]
        // (allow `--force` to redeploy/recover an existing Worker per `rig doctor` hint).
        match self
            .wrangler
            .check_worker_exists(&account_id, &worker_name)
            .await?
        {
            WorkerCollisionStatus::Absent => {}
            WorkerCollisionStatus::Exists if req.force => {}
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

        // Prepare GATEWAY_TOKEN & persist 0600 `.token.pending` before upload when managed.
        let mut token_managed = false;
        let mut managed_token_path_str: Option<String> = None;
        let pending_path = pending_credential_path(&req.state_dir, &req.rig_name);
        let live_cred_path = managed_credential_path(&req.state_dir, &req.rig_name);

        let (gateway_token, token_source) = match &req.token_source {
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
                let generated = if live_cred_path.exists() {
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
                    generate_gateway_token()?
                };
                write_private_file_atomically(
                    &pending_path,
                    format!("{}\n", generated.expose()).as_bytes(),
                )?;
                let path_str = live_cred_path.to_string_lossy().into_owned();
                managed_token_path_str = Some(path_str.clone());
                (generated, SecretSource::File { path: path_str })
            }
        };

        let mut secrets_for_redaction: Vec<String> = vec![gateway_token.expose().to_string()];
        if let Some(ref v) = cf_access_id_val {
            secrets_for_redaction.push(v.expose().to_string());
        }
        if let Some(ref v) = cf_access_secret_val {
            secrets_for_redaction.push(v.expose().to_string());
        }

        // Prepare base image (pure-Rust OciMirror or local Dockerfile).
        let (staged_base, image_source, mut resolved_image_ref) = match self
            .resolve_base_image(
                &account_id,
                req.base_image.as_deref(),
                req.build_local,
                sink,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                if token_managed {
                    scrub_and_remove_file(&pending_path);
                }
                let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
                return Err(err.redact_with(&refs));
            }
        };

        // Stage 0700 bundle + 0600 secrets.json and deploy atomically with `--secrets-file`.
        let render_spec = WranglerRenderSpec {
            worker_name: &worker_name,
            base_image: &staged_base,
            custom_domain: custom_domain.as_deref(),
            route: route.as_deref(),
        };
        let mut staging =
            match StagingDir::stage(&req.state_dir, &render_spec, Some(&gateway_token)) {
                Ok(s) => s,
                Err(err) => {
                    if token_managed {
                        scrub_and_remove_file(&pending_path);
                    }
                    let refs: Vec<&str> =
                        secrets_for_redaction.iter().map(String::as_str).collect();
                    return Err(err.redact_with(&refs));
                }
            };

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
            Ok(o) => o,
            Err(err) => {
                if token_managed {
                    scrub_and_remove_file(&pending_path);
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

        // Wait for `/v1/probe` readiness (or custom-domain TLS).
        let (probed_image_digest, tls_timed_out) = self
            .wait_for_gateway_ready(
                &url,
                &gateway_token,
                cf_access_id_val.as_ref(),
                cf_access_secret_val.as_ref(),
                custom_domain.as_deref(),
                &worker_name,
                sink,
            )
            .await
            .map_err(|err| {
                let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
                err.redact_with(&refs)
            })?;

        // Capture authoritative digest-pinned `state.image_ref` under `--build-local` (D3.1.1).
        if resolved_image_ref.is_none() {
            if let Some(ref probed) = probed_image_digest
                && is_valid_cloudflare_managed_image_ref(probed, &account_id)
            {
                resolved_image_ref = Some(probed.clone());
            } else if let Some(ref listed) = container_list_image
                && is_valid_cloudflare_managed_image_ref(listed, &account_id)
            {
                resolved_image_ref = Some(listed.clone());
            } else {
                let msg = format!(
                    "could not capture a digest-pinned `registry.cloudflare.com/{account_id}/...@sha256:...` \
                     base image ref; future Cloudflare Worker-only `offrig rig upgrade {}` will self-heal via `/v1/probe`.",
                    req.rig_name
                );
                let _ = sink.warning(msg.clone()).await;
                warnings.push(msg);
            }
        }

        // Commit managed credential, state file, and `[rigs.<name>]` in config.toml.
        if token_managed {
            atomic_rename_with_fsync(&pending_path, &live_cred_path)?;
        }

        let now = now_rfc3339();
        let workers_dev = custom_domain.is_none() && route.is_none();
        let state = ManagedGatewayState {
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
            image_ref: resolved_image_ref.clone(),
            image_source,
            token_managed,
            managed_token_path: managed_token_path_str,
            worker_deleted: false,
            created_at: now.clone(),
            updated_at: now,
        };
        let state_path = save_gateway_state(&req.state_dir, &state)?;

        let rig_cfg = RigConfig {
            name: req.rig_name.clone(),
            provider: RigProviderConfig::Cloudflare {
                url: url.clone(),
                token: Some(token_source.clone()),
                cf_access_client_id: req.cf_access_client_id.clone(),
                cf_access_client_secret: req.cf_access_client_secret.clone(),
                default_disk_mib: req.default_disk_mib,
            },
            allow_host_docker: false,
            idle_minutes: req.idle_minutes,
            hold_cap_minutes: None,
        };
        let upsert_out = upsert_rig(&req.config_path, &rig_cfg, req.set_default, req.force)?;
        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        if tls_timed_out {
            return Err(OffrigError::Config(format!(
                "Cloudflare Gateway `{worker_name}` was deployed and registered as Rig `{}` \
                 (state saved to `{}`), but TLS certificate provisioning for `{}` did not complete \
                 within `{ENV_TLS_TIMEOUT_SECS}` ({}s); check readiness with `offrig rig doctor {}`",
                req.rig_name,
                state_path.display(),
                custom_domain.as_deref().unwrap_or(&url),
                self.timings.tls_timeout.as_secs(),
                req.rig_name
            )));
        }

        Ok(DeployOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            url,
            account_id,
            worker_name,
            container_app_id,
            container_app_name,
            worker_version_id: deploy_out.version_id,
            image_ref: resolved_image_ref,
            image_source,
            gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
            gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
            token_source: token_source.descriptor(),
            workers_dev,
            custom_domain,
            route,
            default_set: upsert_out.default_set,
            config_path: upsert_out.path.to_string_lossy().into_owned(),
            state_path: state_path.to_string_lossy().into_owned(),
            warnings,
        })
    }

    async fn upgrade(
        &self,
        req: &UpgradeRequest,
        sink: &mut dyn ProgressSink,
    ) -> Result<UpgradeOutcome, OffrigError> {
        validate_rig_name(&req.rig_name).map_err(OffrigError::Config)?;
        let _lock = GatewayLockGuard::acquire(&req.state_dir, &req.rig_name)?;
        reap_stale_staging_dirs(&req.state_dir);

        let mut state = load_gateway_state(&req.state_dir, &req.rig_name)?.ok_or_else(|| {
            OffrigError::Config(format!(
                "Rig `{}` is not a managed Cloudflare Gateway (no state file in `{}`); \
                 manually deployed Gateways cannot be upgraded via `offrig rig upgrade`",
                req.rig_name,
                req.state_dir.display()
            ))
        })?;
        if state.worker_deleted {
            return Err(OffrigError::Config(format!(
                "Rig `{}` is half-destroyed; run `offrig rig destroy {} --yes` to complete cleanup",
                req.rig_name, req.rig_name
            )));
        }

        let cfg = load_user_config_allowing_missing(&req.config_path)?;
        let rig_cfg = cfg.resolve_rig(&req.rig_name)?;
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
        let (probed_digest, _) = self
            .wait_for_gateway_ready(
                &state.url,
                &token_val,
                cf_id_val.as_ref(),
                cf_sec_val.as_ref(),
                None,
                &state.worker_name,
                sink,
            )
            .await?;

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

        state.deployed_offrig_version = env!("CARGO_PKG_VERSION").to_string();
        state.worker_version_id = deploy_out.version_id.clone();
        state.gateway_bundle_digest = GATEWAY_BUNDLE_DIGEST.to_string();
        state.gateway_worker_digest = GATEWAY_WORKER_DIGEST.to_string();
        state.gateway_dockerfile_digest = GATEWAY_DOCKERFILE_DIGEST.to_string();
        state.image_ref = new_image_ref.clone();
        state.image_source = image_source;
        state.updated_at = now_rfc3339();
        save_gateway_state(&req.state_dir, &state)?;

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

        let mut state = load_gateway_state(&req.state_dir, &req.rig_name)?.ok_or_else(|| {
            OffrigError::Config(format!(
                "Rig `{}` is not a managed Cloudflare Gateway (cannot rotate token via `offrig rig rotate-token`)",
                req.rig_name
            ))
        })?;
        if state.worker_deleted {
            return Err(OffrigError::Config(format!(
                "Rig `{}` is half-destroyed; run `offrig rig destroy {} --yes` to finish cleanup",
                req.rig_name, req.rig_name
            )));
        }

        let cfg = load_user_config_allowing_missing(&req.config_path)?;
        let rig_cfg = cfg.resolve_rig(&req.rig_name)?;
        let (live_token, cf_id_val, cf_sec_val) = resolve_rig_cloudflare_secrets(&rig_cfg).await?;

        let resolver = LocalSecretResolver::new();
        let pending_path = pending_credential_path(&req.state_dir, &req.rig_name);
        let live_cred_path = state
            .managed_token_path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| managed_credential_path(&req.state_dir, &req.rig_name));

        // Crash recovery pre-check for interrupted rotation (`.token.pending`).
        if pending_path.exists() {
            let pending_val = resolver
                .resolve(
                    "GATEWAY_TOKEN",
                    &SecretSource::File {
                        path: pending_path.to_string_lossy().into_owned(),
                    },
                )
                .await?;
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

            match (pending_probe, live_probe) {
                (GatewayProbeOutcome::Ready { .. }, GatewayProbeOutcome::Unauthorized) => {
                    // Validate external token-source recovery BEFORE touching `.token.pending`!
                    let recovery_external_source = if let Some(ref explicit_src) = req.token_source
                    {
                        let explicit_val = resolver.resolve("GATEWAY_TOKEN", explicit_src).await?;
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
                        match self
                            .settle_rotated_token(
                                &state.url,
                                &pending_val,
                                cf_id_val.as_ref(),
                                cf_sec_val.as_ref(),
                                sink,
                            )
                            .await
                        {
                            Ok(ms) => ms,
                            Err(err @ OffrigError::Interrupted { .. }) => {
                                let _ = sink
                                    .warning(format!(
                                        "interrupted during token settlement; kept `{}` on disk — re-run `offrig rig rotate-token {}` to finish promotion",
                                        pending_path.display(),
                                        req.rig_name
                                    ))
                                    .await;
                                return Err(err);
                            }
                            Err(err) => return Err(err),
                        }
                    };

                    let token_source_desc = if let Some(explicit) = recovery_external_source {
                        let was_managed = state.token_managed;
                        let mut updated_rig = rig_cfg.clone();
                        if let RigProviderConfig::Cloudflare { ref mut token, .. } =
                            updated_rig.provider
                        {
                            *token = Some(explicit.clone());
                        }
                        upsert_rig(&req.config_path, &updated_rig, false, true)?;
                        scrub_and_remove_file(&pending_path);
                        if was_managed && !secret_source_points_to_path(&explicit, &live_cred_path)
                        {
                            scrub_and_remove_file(&live_cred_path);
                        }
                        state.token_managed = false;
                        state.managed_token_path = None;
                        explicit.descriptor()
                    } else {
                        atomic_rename_with_fsync(&pending_path, &live_cred_path)?;
                        SecretSource::File {
                            path: live_cred_path.to_string_lossy().into_owned(),
                        }
                        .descriptor()
                    };

                    state.updated_at = now_rfc3339();
                    save_gateway_state(&req.state_dir, &state)?;
                    if req.notify_daemon {
                        best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
                    }
                    return Ok(RotateTokenOutcome {
                        rig: req.rig_name.clone(),
                        provider: "cloudflare".to_string(),
                        url: state.url,
                        worker_name: state.worker_name,
                        token_source: token_source_desc,
                        recovered_pending: true,
                        converged: !req.no_wait,
                        convergence_ms,
                    });
                }
                (GatewayProbeOutcome::Unauthorized, GatewayProbeOutcome::Ready { .. }) => {
                    // Remote never switched to `.pending`; discard stale file and proceed fresh.
                    scrub_and_remove_file(&pending_path);
                }
                _ => {
                    return Err(OffrigError::Config(format!(
                        "interrupted rotation file `{}` exists and Gateway state is ambiguous \
                         (kept `.pending` intact; retry once network connectivity is restored)",
                        pending_path.display()
                    )));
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

        // Durably write `0600` `.token.pending` before uploading.
        write_private_file_atomically(
            &pending_path,
            format!("{}\n", new_token.expose()).as_bytes(),
        )?;

        // Upload via stdin-only `wrangler secret put`.
        // Keep `.token.pending` on disk even on transport/ambiguous errors so a retry can
        // safely adjudicate after edge propagation settles (never prematurely discarding a
        // freshly generated token at t=0s).
        if let Err(err) = self
            .wrangler
            .secret_put(&account_id, &state.worker_name, "GATEWAY_TOKEN", &new_token)
            .await
        {
            let refs: Vec<&str> = secrets_for_redaction.iter().map(String::as_str).collect();
            return Err(err.redact_with(&refs));
        }

        // Wait for multi-isolate convergence unless `--no-wait`.
        // CRITICAL: keep `.pending` on disk if settlement fails, times out, or is interrupted!
        let convergence_ms = if req.no_wait {
            0
        } else {
            match self
                .settle_rotated_token(
                    &state.url,
                    &new_token,
                    cf_id_val.as_ref(),
                    cf_sec_val.as_ref(),
                    sink,
                )
                .await
            {
                Ok(ms) => ms,
                Err(err @ OffrigError::Interrupted { .. }) => {
                    let _ = sink
                        .warning(format!(
                            "interrupted during token settlement; kept `{}` on disk — re-run `offrig rig rotate-token {}` to finish promotion",
                            pending_path.display(),
                            req.rig_name
                        ))
                        .await;
                    return Err(err);
                }
                Err(err) => {
                    let refs: Vec<&str> =
                        secrets_for_redaction.iter().map(String::as_str).collect();
                    let redacted = err.redact_with(&refs);
                    return Err(OffrigError::Config(format!(
                        "{redacted} (kept `{}` on disk — re-run `offrig rig rotate-token {}` to finish promotion)",
                        pending_path.display(),
                        req.rig_name
                    )));
                }
            }
        };

        // Atomically commit new token locally.
        let final_source = if let Some(explicit) = new_source_for_config {
            let was_managed = state.token_managed;
            let mut updated_rig = rig_cfg.clone();
            if let RigProviderConfig::Cloudflare { ref mut token, .. } = updated_rig.provider {
                *token = Some(explicit.clone());
            }
            upsert_rig(&req.config_path, &updated_rig, false, true)?;
            scrub_and_remove_file(&pending_path);
            if was_managed && !secret_source_points_to_path(&explicit, &live_cred_path) {
                scrub_and_remove_file(&live_cred_path);
            }
            state.token_managed = false;
            state.managed_token_path = None;
            explicit
        } else {
            atomic_rename_with_fsync(&pending_path, &live_cred_path)?;
            SecretSource::File {
                path: live_cred_path.to_string_lossy().into_owned(),
            }
        };

        state.updated_at = now_rfc3339();
        save_gateway_state(&req.state_dir, &state)?;
        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(RotateTokenOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            url: state.url,
            worker_name: state.worker_name,
            token_source: final_source.descriptor(),
            recovered_pending: false,
            converged: !req.no_wait,
            convergence_ms,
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

        // Guard 1: require managed Gateway state file.
        let mut state = load_gateway_state(&req.state_dir, &req.rig_name)?.ok_or_else(|| {
            OffrigError::Config(format!(
                "Rig `{}` is not a managed Cloudflare Gateway (no state file in `{}`); \
                 use `offrig rig rm {}` to remove an unmanaged Rig from local config.toml",
                req.rig_name,
                req.state_dir.display(),
                req.rig_name
            ))
        })?;

        // Guard 2: refuse destroying the active `default_rig` unless `--force`.
        let cfg = load_user_config_allowing_missing(&req.config_path)?;
        if cfg.default_rig.as_deref() == Some(req.rig_name.as_str()) && !req.force {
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

        // Guard 4: check for active Sandboxes unless `--force` or Cloudflare Worker already deleted.
        // Fail CLOSED if credentials cannot be resolved (even after `offrig rig rm`), falling back
        // to the managed credential file when `state.token_managed == true`.
        if !req.force && !state.worker_deleted {
            let creds = match cfg.resolve_rig(&req.rig_name) {
                Ok(rig_cfg) => resolve_rig_cloudflare_secrets(&rig_cfg).await,
                Err(_) if state.token_managed => {
                    let cred_path = state
                        .managed_token_path
                        .as_deref()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| managed_credential_path(&req.state_dir, &req.rig_name));
                    let resolver = LocalSecretResolver::new();
                    resolver
                        .resolve(
                            "GATEWAY_TOKEN",
                            &SecretSource::File {
                                path: cred_path.to_string_lossy().into_owned(),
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

        // Authenticate & resolve account.
        let (account_id, _) = self
            .authenticate_and_resolve_account(
                None,
                Some(&state.account_id),
                req.non_interactive,
                sink,
            )
            .await?;

        // Pre-flight Container app ID resolution BEFORE deleting anything (D6.1.1).
        // Precedence: 1. `--container-app-id`, 2. `state.container_app_id`, 3. single `containers list --json`.
        let container_app_id = if let Some(ref explicit) = req.container_app_id {
            explicit.clone()
        } else if let Some(ref saved) = state.container_app_id {
            saved.clone()
        } else {
            let list_res = self.wrangler.containers_list(&account_id).await;
            let matched = list_res.ok().and_then(|apps| {
                let mut found = apps
                    .into_iter()
                    .filter(|a| a.name.eq_ignore_ascii_case(&state.container_app_name));
                let first = found.next()?;
                if found.next().is_some() {
                    None
                } else {
                    Some(first.id)
                }
            });
            match matched {
                Some(id) => id,
                None => {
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
        let (worker_deleted, container_app_deleted) = run_phase_with_heartbeat(
            sink,
            ProgressPhase::DestroyGateway,
            Some(state.worker_name.clone()),
            Duration::ZERO,
            self.timings.heartbeat,
            async {
                // Phase 1: delete Cloudflare Worker and checkpoint `worker_deleted = true`.
                if !state.worker_deleted {
                    self.wrangler
                        .delete_worker(&account_id, &state.worker_name)
                        .await?;
                    state.worker_deleted = true;
                    state.container_app_id = Some(container_app_id.clone());
                    state.updated_at = now_rfc3339();
                    save_gateway_state(&req.state_dir, &state)?;
                }

                // Phase 2: delete Container application (CI=true, APPLICATION_NOT_FOUND idempotent).
                let _deleted_now = self
                    .wrangler
                    .containers_delete(&account_id, &container_app_id)
                    .await?;
                Ok((true, true))
            },
        )
        .await?;

        // Phase 3: Local cleanup (config.toml, managed credential ONLY, state file, daemon invalidation).
        let (config_removed, cleared_default) = if cfg.rigs.contains_key(&req.rig_name) {
            let rm_out = remove_rig(&req.config_path, &req.rig_name, req.force)?;
            (true, rm_out.cleared_default)
        } else {
            (false, false)
        };

        let mut credential_removed = false;
        if state.token_managed {
            let cred_path = state
                .managed_token_path
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| managed_credential_path(&req.state_dir, &req.rig_name));
            credential_removed = scrub_and_remove_file(&cred_path);
        }
        scrub_and_remove_file(&pending_credential_path(&req.state_dir, &req.rig_name));
        let state_removed = remove_gateway_state(&req.state_dir, &req.rig_name)?;

        if req.notify_daemon {
            best_effort_invalidate_sandbox(&req.rig_name, None, None).await;
        }

        Ok(DestroyOutcome {
            rig: req.rig_name.clone(),
            provider: "cloudflare".to_string(),
            worker_name: state.worker_name,
            container_app_id,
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

fn load_user_config_allowing_missing(config_path: &Path) -> Result<ResolvedConfig, OffrigError> {
    if !config_path.exists() {
        return Ok(ResolvedConfig::default());
    }
    let path_str = config_path.to_string_lossy().into_owned();
    ResolvedConfig::load_user_only_with_env(|k| {
        (k == crate::config::ENV_OFFRIG_CONFIG).then(|| path_str.clone())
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
