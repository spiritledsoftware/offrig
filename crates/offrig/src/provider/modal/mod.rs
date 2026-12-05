//! Hosted-sandbox `ModalProvider` implementing [`Provider`] directly against Modal's
//! gRPC control plane (`api.modal.com:443`) and per-task Task Command Router (`ADR-0018`).
//!
//! Zero user-deployed cloud code and zero changes to `crates/offrigd` or `crates/offrig-protocol`
//! (`ADR-0001`, `ADR-0002`).

pub mod auth;
pub mod catalog;
pub mod client;
pub mod image;
pub mod proto;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use tokio::sync::Mutex;
use tonic::Code;

use crate::config::{
    DEFAULT_HOLD_CAP_MINUTES, DEFAULT_MODAL_IDLE_MINUTES, DockerMode, MIN_MEMORY_MIB, ModalRuntime,
};
use crate::provider::base_image::DAYTONA_RUNTIME_USER_FILE;
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::modal::auth::parse_modal_gpu_config;
use crate::provider::modal::catalog::{
    CATALOG_SCHEMA_VERSION, CacheReconcileAction, CachedLiveObservation, CatalogResources,
    LiveModalObservation, MODAL_TAG_PREFIX, PersistedSandboxState, PostSnapshotProbeDecision,
    ReconciledSandbox, ReconciledSandboxState, SandboxCatalogRecord, SecretScanDecision,
    SecretScanOutcome, SnapshotErrorDecision, StopMode, StopProbeDecision, StopProbeOutcome,
    SupervisorProbeJson, WorkerBootstrapState, build_live_sandbox_tags, decide_post_snapshot_probe,
    decide_stop_from_probe, decide_stop_from_secret_scan, decide_stop_from_snapshot_error,
    ephemeral_sandbox_id, is_managed_live_sandbox, live_modal_sandbox_to_info, modal_arch_token,
    modal_base_snapshot_tag, modal_deps_snapshot_tag, modal_saved_snapshot_tag,
    modal_state_volume_name, now_rfc3339, parse_modal_arch_token, parse_modal_snapshot_tag_with_ts,
    persistent_sandbox_id, qualify_image_delete_tag, reconcile_sandbox_state, sandbox_catalog_path,
    tags_to_map, validate_modal_saved_snapshot_name,
};
use crate::provider::modal::client::{
    BuildImageReq, ModalControlClient, TcrClient, TcrStdinMode, WorkerDuplexOutcome, rand_hex,
};
use crate::provider::modal::image::{
    ModalBaseBuildPlan, build_modal_base_plan, derived_modal_image,
    render_modal_privilege_drop_snippet, validate_modal_base_spec, validate_modal_docker_mode,
};
use crate::provider::modal::proto::*;
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator};
use crate::provider::{
    BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderDiagnostics, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId,
    SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches, parse_optional_timeout_env,
    repo_id_matches,
};
use crate::secrets::SecretValue;

pub const MODAL_MAX_CPU: u32 = 64;
pub const MODAL_MAX_MEMORY_MIB: u64 = 344_064;
pub const MODAL_FIXED_DISK_MIB: u64 = 524_288;
pub const MODAL_MAX_TIMEOUT_SECS: u32 = 86_400;

pub const ENV_MODAL_RPC_TIMEOUT_SECS: &str = "OFFRIG_MODAL_RPC_TIMEOUT_SECS";
pub const ENV_MODAL_BUILD_TIMEOUT_SECS: &str = "OFFRIG_MODAL_BUILD_TIMEOUT_SECS";
pub const ENV_MODAL_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_MODAL_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_MODAL_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_MODAL_SANDBOX_TIMEOUT_SECS";
pub const ENV_MODAL_DIND_TIMEOUT_SECS: &str = "OFFRIG_MODAL_DIND_TIMEOUT_SECS";
pub const ENV_MODAL_SECRET_SCAN_TIMEOUT_SECS: &str = "OFFRIG_MODAL_SECRET_SCAN_TIMEOUT_SECS";
pub const ENV_MODAL_TCR_STDIN_MODE: &str = "OFFRIG_MODAL_TCR_STDIN_MODE";

const DEFAULT_RPC_TIMEOUT_SECS: u64 = 60;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 180;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;
const DEFAULT_SECRET_SCAN_TIMEOUT_SECS: u64 = 30;

const WORKER_READY_MARKER: &[u8] = b"OFFRIG_STREAM_GO\n";
const MODAL_SANDBOX_ENTRYPOINT: &str = "mkdir -p /run/offrig && chmod 0755 /run/offrig && \
    rm -f /run/offrig/exec-supervisor.sh /run/offrig/supervisor.sock \
    /run/offrig/dind.ready /run/offrig/dind.failed; \
    trap 'exit 0' TERM INT; \
    while [ ! -x /run/offrig/exec-supervisor.sh ]; do sleep 0.1 2>/dev/null || sleep 1; done; \
    exec /run/offrig/exec-supervisor.sh";

// ---------------------------------------------------------------------------
// Config, runtime limits, and resource validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ModalProviderConfig {
    pub rig_name: String,
    pub app: String,
    pub modal_environment: Option<String>,
    pub server_url: String,
    pub token_id: SecretValue,
    pub token_secret: SecretValue,
    pub token_id_descriptor: String,
    pub token_secret_descriptor: String,
    pub runtime: ModalRuntime,
    pub gpu: Vec<String>,
    pub regions: Vec<String>,
    pub arch: TargetArch,
    pub snapshot_ttl_days: Option<u64>,
    pub idle_minutes: Option<u64>,
    pub hold_cap_minutes: Option<u64>,
    pub worker_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct ModalRuntimeLimits {
    rpc: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    dind: Duration,
    secret_scan: Duration,
    stdin_mode: TcrStdinMode,
}

impl ModalRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let rpc_secs = parse_optional_timeout_env(ENV_MODAL_RPC_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_RPC_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_MODAL_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_MODAL_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_MODAL_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_MODAL_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let secret_scan_secs = parse_optional_timeout_env(ENV_MODAL_SECRET_SCAN_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SECRET_SCAN_TIMEOUT_SECS);
        let stdin_mode = TcrStdinMode::from_env(ENV_MODAL_TCR_STDIN_MODE)?;
        Ok(Self {
            rpc: Duration::from_secs(rpc_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            dind: Duration::from_secs(dind_secs),
            secret_scan: Duration::from_secs(secret_scan_secs),
            stdin_mode,
        })
    }
}

/// Validate `[resources]` for Modal Sandboxes (`ADR-0018`, Phase 1 Gates 6 & 8):
/// - Rejects explicit `disk_mib` upfront (Modal fixes Sandbox disk at 512 GiB).
/// - Validates `cpu` in `1..=64` (mapped 1:1 to `cpu * 1000` millicores matching live `nproc`).
/// - Validates `memory_mib` in `64..=344_064` (pinned `memory_mb = memory_mb_max`).
pub fn validate_modal_resources(spec: &ResourceSpec) -> Result<(), ProviderError> {
    if let Some(disk) = spec.disk_mib {
        return Err(ProviderError::InvalidResource(format!(
            "ModalProvider does not support configuring `disk_mib = {disk}` \
             (Modal Sandboxes have a fixed 512 GiB rootfs; omit `[resources].disk_mib`)"
        )));
    }
    if let Some(cpu) = spec.cpu
        && !(1..=MODAL_MAX_CPU).contains(&cpu)
    {
        return Err(ProviderError::InvalidResource(format!(
            "requested `cpu = {cpu}` is out of Modal Sandbox bounds (1..={MODAL_MAX_CPU} CPUs)"
        )));
    }
    if let Some(mem) = spec.memory_mib
        && !(MIN_MEMORY_MIB..=MODAL_MAX_MEMORY_MIB).contains(&mem)
    {
        return Err(ProviderError::InvalidResource(format!(
            "requested `memory_mib = {mem}` is out of Modal Sandbox bounds \
             ({MIN_MEMORY_MIB}..={MODAL_MAX_MEMORY_MIB} MiB)"
        )));
    }
    Ok(())
}

fn build_modal_proto_resources(
    spec: &ResourceSpec,
    gpu_configs: &[GpuConfig],
) -> Option<Resources> {
    let (milli_cpu, milli_cpu_max) = match spec.cpu {
        Some(c) => {
            let mc = c.saturating_mul(1000);
            (mc, mc)
        }
        None => (0, 0),
    };
    let (memory_mb, memory_mb_max) = match spec.memory_mib {
        Some(m) => {
            let mb = u32::try_from(m).unwrap_or(u32::MAX);
            (mb, mb)
        }
        None => (0, 0),
    };
    let gpu_config = gpu_configs.first().cloned();
    if milli_cpu == 0 && memory_mb == 0 && gpu_config.is_none() {
        return None;
    }
    Some(Resources {
        memory_mb,
        milli_cpu,
        gpu_config,
        memory_mb_max,
        milli_cpu_max,
    })
}

// ---------------------------------------------------------------------------
// Secret-scan JSON wire models (`crates/offrigd/src/supervisor.rs`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct SecretScanMatchJson {
    path: String,
    secret_name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SecretScanJson {
    #[serde(default)]
    clean: bool,
    #[serde(default)]
    matches: Vec<SecretScanMatchJson>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

enum StopOutcome {
    /// Actively stopped a running persistent Sandbox (including optional Layer-2 snapshot
    /// capture and Modal `SandboxTerminate`).
    StoppedActivePersistent(Box<SandboxCatalogRecord>),
    /// Persistent Sandbox was already stopped or reconciled from an unattended exit without
    /// actively stopping a live Modal Sandbox.
    ReconciledStoppedPersistent(Box<SandboxCatalogRecord>),
    StoppedEphemeral,
    AbortedKeepRunning,
}

// ---------------------------------------------------------------------------
// Live session cache & ModalProvider struct
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CachedLiveSandbox {
    modal_sandbox_id: String,
    tcr: TcrClient,
    docker_mode: DockerMode,
    idle_minutes: u64,
    hold_cap_minutes: u64,
    bootstrap_state: WorkerBootstrapState,
}

pub struct ModalProvider {
    config: ModalProviderConfig,
    control: Arc<ModalControlClient>,
    limits: ModalRuntimeLimits,
    gpu_configs: Vec<GpuConfig>,
    app_id: Mutex<Option<String>>,
    volume_id: Mutex<Option<String>>,
    builder_version: Mutex<Option<String>>,
    live_cache: Mutex<HashMap<String, CachedLiveSandbox>>,
    bootstrap_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    worker_cache: StdMutex<Option<Arc<WorkerSidecar>>>,
}

impl ModalProvider {
    pub fn new(config: ModalProviderConfig) -> Result<Self, ProviderError> {
        let limits = ModalRuntimeLimits::from_env()?;
        if config.runtime == ModalRuntime::Vm && !config.gpu.is_empty() {
            return Err(ProviderError::InvalidResource(
                "Modal `runtime = \"vm\"` cannot be combined with `gpu` \
                 (GPU Sandboxes are only supported on `runtime = \"gvisor\"`)"
                    .to_string(),
            ));
        }
        let mut gpu_configs = Vec::with_capacity(config.gpu.len());
        for g in &config.gpu {
            gpu_configs.push(parse_modal_gpu_config(g).map_err(ProviderError::InvalidResource)?);
        }
        let control = Arc::new(ModalControlClient::new(
            config.server_url.clone(),
            config.token_id.clone(),
            config.token_secret.clone(),
            limits.rpc,
        )?);
        Ok(Self {
            config,
            control,
            limits,
            gpu_configs,
            app_id: Mutex::new(None),
            volume_id: Mutex::new(None),
            builder_version: Mutex::new(None),
            live_cache: Mutex::new(HashMap::new()),
            bootstrap_locks: Mutex::new(HashMap::new()),
            worker_cache: StdMutex::new(None),
        })
    }

    /// Override TCR stdin transport mode (for deterministic offline tests without mutating env).
    pub fn with_stdin_mode(mut self, mode: TcrStdinMode) -> Self {
        self.limits.stdin_mode = mode;
        self
    }

    fn env_name(&self) -> &str {
        self.config.modal_environment.as_deref().unwrap_or("")
    }

    fn snapshot_ttl_seconds(&self) -> i64 {
        match self.config.snapshot_ttl_days {
            None | Some(0) => -1, // NoExpiryTTL
            Some(days) => i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX),
        }
    }

    fn default_idle_minutes(&self) -> u64 {
        self.config
            .idle_minutes
            .unwrap_or(DEFAULT_MODAL_IDLE_MINUTES)
    }

    fn default_hold_cap_minutes(&self) -> u64 {
        self.config
            .hold_cap_minutes
            .unwrap_or(DEFAULT_HOLD_CAP_MINUTES)
    }

    fn compute_modal_idle_timeout_secs(idle_minutes: u64) -> Option<u32> {
        if idle_minutes == 0 {
            None
        } else {
            let secs = idle_minutes
                .saturating_add(2)
                .saturating_mul(60)
                .min(u64::from(MODAL_MAX_TIMEOUT_SECS));
            Some(secs as u32)
        }
    }

    fn capabilities(&self, builder_version: Option<&str>) -> RigCapabilities {
        let rt_ver = match builder_version {
            Some(bv) if !bv.is_empty() => {
                format!("modal ({}, builder {bv})", self.config.runtime.as_str())
            }
            _ => format!("modal ({})", self.config.runtime.as_str()),
        };
        RigCapabilities {
            arch: self.config.arch,
            runtime_kind: ContainerRuntimeKind::Modal,
            runtime_version: Some(rt_ver),
            rootless: Some(false),
            supports_dind: self.config.runtime == ModalRuntime::Vm,
            supports_host_docker: false,
            supports_resize: true,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            max_cpu: Some(MODAL_MAX_CPU),
            max_memory_mib: Some(MODAL_MAX_MEMORY_MIB),
            max_disk_mib: Some(MODAL_FIXED_DISK_MIB),
        }
    }

    fn map_grpc_err(&self, context: &str, st: tonic::Status) -> ProviderError {
        let msg = self.control.redact(st.message());
        match st.code() {
            Code::Unauthenticated | Code::PermissionDenied => {
                ProviderError::DaemonUnreachable(format!(
                    "Modal authentication failed ({context}, via `{}` / `{}`): {msg}",
                    self.config.token_id_descriptor, self.config.token_secret_descriptor
                ))
            }
            Code::InvalidArgument => ProviderError::InvalidResource(format!("{context}: {msg}")),
            Code::DeadlineExceeded => ProviderError::Timeout {
                limit: "modal_rpc",
                timeout_secs: self.limits.rpc.as_secs().max(1),
                env_var: ENV_MODAL_RPC_TIMEOUT_SECS,
            },
            Code::Unavailable => {
                ProviderError::DaemonUnreachable(format!("Modal unreachable ({context}): {msg}"))
            }
            _ => ProviderError::Transport(format!("Modal {context} ({:?}): {msg}", st.code())),
        }
    }

    async fn resolve_builder_version(&self) -> Result<String, ProviderError> {
        if let Some(bv) = self.builder_version.lock().await.clone() {
            return Ok(bv);
        }
        let env_resp: EnvironmentGetOrCreateResponse = self
            .control
            .unary(
                "/modal.client.ModalClient/EnvironmentGetOrCreate",
                EnvironmentGetOrCreateRequest {
                    deployment_name: self.env_name().to_string(),
                    object_creation_type: OBJECT_CREATION_TYPE_UNSPECIFIED,
                },
                None,
            )
            .await
            .map_err(|st| self.map_grpc_err("EnvironmentGetOrCreate", st))?;
        let env_bv = env_resp
            .metadata
            .and_then(|m| m.settings)
            .map(|s| s.image_builder_version)
            .filter(|s| !s.is_empty());
        let hello: ClientHelloResponse = self
            .control
            .unary("/modal.client.ModalClient/ClientHello", Empty {}, None)
            .await
            .map_err(|st| self.map_grpc_err("ClientHello", st))?;
        let bv = env_bv
            .or_else(|| {
                (!hello.image_builder_version.is_empty()).then_some(hello.image_builder_version)
            })
            .unwrap_or_else(|| "2024.10".to_string());
        *self.builder_version.lock().await = Some(bv.clone());
        Ok(bv)
    }

    async fn lookup_app_id(&self) -> Result<Option<String>, ProviderError> {
        if let Some(id) = self.app_id.lock().await.clone() {
            return Ok(Some(id));
        }
        match self
            .control
            .unary::<_, AppGetOrCreateResponse>(
                "/modal.client.ModalClient/AppGetOrCreate",
                AppGetOrCreateRequest {
                    app_name: self.config.app.clone(),
                    environment_name: self.env_name().to_string(),
                    object_creation_type: OBJECT_CREATION_TYPE_UNSPECIFIED,
                },
                None,
            )
            .await
        {
            Ok(resp) => {
                *self.app_id.lock().await = Some(resp.app_id.clone());
                Ok(Some(resp.app_id))
            }
            Err(st) if st.code() == Code::NotFound => Ok(None),
            Err(st) => Err(self.map_grpc_err("AppGetOrCreate", st)),
        }
    }

    async fn ensure_app_id(&self) -> Result<String, ProviderError> {
        if let Some(id) = self.app_id.lock().await.clone() {
            return Ok(id);
        }
        let resp: AppGetOrCreateResponse = self
            .control
            .unary(
                "/modal.client.ModalClient/AppGetOrCreate",
                AppGetOrCreateRequest {
                    app_name: self.config.app.clone(),
                    environment_name: self.env_name().to_string(),
                    object_creation_type: OBJECT_CREATION_TYPE_CREATE_IF_MISSING,
                },
                None,
            )
            .await
            .map_err(|st| self.map_grpc_err("AppGetOrCreate", st))?;
        *self.app_id.lock().await = Some(resp.app_id.clone());
        Ok(resp.app_id)
    }

    async fn lookup_state_volume_id(&self) -> Result<Option<String>, ProviderError> {
        if let Some(id) = self.volume_id.lock().await.clone() {
            return Ok(Some(id));
        }
        let vol_name = modal_state_volume_name(&self.config.app);
        match self
            .control
            .unary::<_, VolumeGetOrCreateResponse>(
                "/modal.client.ModalClient/VolumeGetOrCreate",
                VolumeGetOrCreateRequest {
                    deployment_name: vol_name,
                    environment_name: self.env_name().to_string(),
                    object_creation_type: OBJECT_CREATION_TYPE_UNSPECIFIED,
                    version: VOLUME_FS_VERSION_V2,
                },
                None,
            )
            .await
        {
            Ok(resp) => {
                *self.volume_id.lock().await = Some(resp.volume_id.clone());
                Ok(Some(resp.volume_id))
            }
            Err(st) if st.code() == Code::NotFound => Ok(None),
            Err(st) => Err(self.map_grpc_err("VolumeGetOrCreate", st)),
        }
    }

    async fn ensure_state_volume_id(&self) -> Result<String, ProviderError> {
        if let Some(id) = self.volume_id.lock().await.clone() {
            return Ok(id);
        }
        let vol_name = modal_state_volume_name(&self.config.app);
        let resp: VolumeGetOrCreateResponse = self
            .control
            .unary(
                "/modal.client.ModalClient/VolumeGetOrCreate",
                VolumeGetOrCreateRequest {
                    deployment_name: vol_name,
                    environment_name: self.env_name().to_string(),
                    object_creation_type: OBJECT_CREATION_TYPE_CREATE_IF_MISSING,
                    version: VOLUME_FS_VERSION_V2,
                },
                None,
            )
            .await
            .map_err(|st| self.map_grpc_err("VolumeGetOrCreate", st))?;
        *self.volume_id.lock().await = Some(resp.volume_id.clone());
        Ok(resp.volume_id)
    }

    async fn read_catalog_record(
        &self,
        logical_id: &str,
    ) -> Result<Option<SandboxCatalogRecord>, ProviderError> {
        let Some(vol_id) = self.lookup_state_volume_id().await? else {
            return Ok(None);
        };
        let path = sandbox_catalog_path(logical_id);
        match self.control.volume_get_file(&vol_id, &path).await {
            Ok(bytes) => {
                let rec: SandboxCatalogRecord = serde_json::from_slice(&bytes).map_err(|err| {
                    ProviderError::Transport(format!(
                        "corrupt Modal catalog record `{path}`: {err}"
                    ))
                })?;
                Ok(Some(rec))
            }
            Err(ProviderError::SandboxNotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn write_catalog_record(
        &self,
        record: &SandboxCatalogRecord,
    ) -> Result<(), ProviderError> {
        let vol_id = self.ensure_state_volume_id().await?;
        let path = sandbox_catalog_path(&record.id);
        let bytes = serde_json::to_vec(record).map_err(|err| {
            ProviderError::Other(format!("failed serializing Modal catalog record: {err}"))
        })?;
        self.control.volume_put_file(&vol_id, &path, &bytes).await
    }

    async fn remove_catalog_record(&self, logical_id: &str) -> Result<bool, ProviderError> {
        let Some(vol_id) = self.lookup_state_volume_id().await? else {
            return Ok(false);
        };
        let path = sandbox_catalog_path(logical_id);
        match self.control.volume_remove_file(&vol_id, &path).await {
            Ok(()) => Ok(true),
            Err(st) if st.code() == Code::NotFound => Ok(false),
            Err(st) => Err(self.map_grpc_err("VolumeRemoveFile2", st)),
        }
    }

    async fn list_all_catalog_records(&self) -> Result<Vec<SandboxCatalogRecord>, ProviderError> {
        let Some(vol_id) = self.lookup_state_volume_id().await? else {
            return Ok(Vec::new());
        };
        let entries = match self.control.volume_list_files(&vol_id, "sandboxes").await {
            Ok(e) => e,
            Err(st) if st.code() == Code::NotFound => return Ok(Vec::new()),
            Err(st) => return Err(self.map_grpc_err("VolumeListFiles2", st)),
        };
        let paths: Vec<String> = entries
            .into_iter()
            .filter(|e| e.path.ends_with(".json"))
            .map(|e| e.path)
            .collect();
        if paths.is_empty() {
            return Ok(Vec::new());
        }

        // Bounded concurrency (`buffer_unordered(8)`) per ADR-0018.
        let control = Arc::clone(&self.control);
        let results: Vec<Result<Option<SandboxCatalogRecord>, ProviderError>> = stream::iter(paths)
            .map(|path| {
                let ctrl = Arc::clone(&control);
                let vid = vol_id.clone();
                async move {
                    match ctrl.volume_get_file(&vid, &path).await {
                        Ok(bytes) => {
                            let rec: SandboxCatalogRecord = serde_json::from_slice(&bytes)
                                .map_err(|err| {
                                    ProviderError::Transport(format!(
                                        "corrupt Modal catalog record `{path}`: {err}"
                                    ))
                                })?;
                            Ok(Some(rec))
                        }
                        Err(ProviderError::SandboxNotFound(_)) => Ok(None),
                        Err(err) => Err(err),
                    }
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

        let mut records = Vec::new();
        for res in results {
            if let Some(rec) = res? {
                records.push(rec);
            }
        }
        Ok(records)
    }

    async fn list_live_modal_sandboxes_rpc(
        &self,
        app_id: &str,
        rpc_path: &'static str,
        rpc_name: &'static str,
        ignore_unimplemented: bool,
    ) -> Result<Vec<ModalSandboxInfo>, ProviderError> {
        const MAX_PAGES: usize = 50;
        let mut all = Vec::new();
        let mut before_timestamp = 0.0f64;

        for _ in 0..MAX_PAGES {
            let req = SandboxListRequest {
                app_id: app_id.to_string(),
                before_timestamp,
                environment_name: self.env_name().to_string(),
                include_finished: false,
                tags: vec![SandboxTag {
                    tag_name: catalog::TAG_MANAGED.into(),
                    tag_value: "1".into(),
                }],
            };
            let resp: SandboxListResponse = match self.control.unary(rpc_path, req, None).await {
                Ok(r) => r,
                Err(st) if st.code() == Code::NotFound => break,
                Err(st) if ignore_unimplemented && st.code() == Code::Unimplemented => break,
                Err(st) => return Err(self.map_grpc_err(rpc_name, st)),
            };
            if resp.sandboxes.is_empty() {
                break;
            }
            let min_ts = resp
                .sandboxes
                .iter()
                .map(|s| s.created_at)
                .filter(|t| t.is_finite() && *t > 0.0)
                .fold(f64::INFINITY, f64::min);
            all.extend(resp.sandboxes);
            if !min_ts.is_finite() || (before_timestamp > 0.0 && min_ts >= before_timestamp) {
                break;
            }
            before_timestamp = min_ts;
        }
        Ok(all)
    }

    /// Query live Modal Sandboxes across BOTH V2 (CPU) and V1 (GPU) concurrently (with
    /// `before_timestamp` pagination) so editing a Rig's `gpu` field never hides running billed
    /// Sandboxes (`ADR-0018`).
    async fn list_live_modal_sandboxes(&self) -> Result<Vec<ModalSandboxInfo>, ProviderError> {
        let Some(app_id) = self.lookup_app_id().await? else {
            return Ok(Vec::new());
        };

        let (v2_res, v1_res) = tokio::join!(
            self.list_live_modal_sandboxes_rpc(
                &app_id,
                "/modal.client.ModalClient/SandboxListV2",
                "SandboxListV2",
                false,
            ),
            self.list_live_modal_sandboxes_rpc(
                &app_id,
                "/modal.client.ModalClient/SandboxList",
                "SandboxList",
                true,
            ),
        );

        let mut by_id: HashMap<String, ModalSandboxInfo> = HashMap::new();
        for sb in v2_res? {
            by_id.insert(sb.id.clone(), sb);
        }
        for sb in v1_res? {
            by_id.entry(sb.id.clone()).or_insert(sb);
        }
        Ok(by_id.into_values().collect())
    }

    async fn lookup_live_sandbox_by_name(
        &self,
        logical_name: &str,
    ) -> Result<Option<String>, ProviderError> {
        let req = SandboxGetFromNameRequest {
            sandbox_name: logical_name.to_string(),
            environment_name: self.env_name().to_string(),
            app_name: self.config.app.clone(),
            include_terminated: false,
        };
        match self
            .control
            .unary::<_, SandboxGetFromNameResponse>(
                "/modal.client.ModalClient/SandboxGetFromNameV2",
                req.clone(),
                None,
            )
            .await
        {
            Ok(resp) if !resp.sandbox_id.is_empty() => return Ok(Some(resp.sandbox_id)),
            Ok(_) => {}
            Err(st) if st.code() == Code::NotFound => {}
            Err(st) => return Err(self.map_grpc_err("SandboxGetFromNameV2", st)),
        }
        match self
            .control
            .unary::<_, SandboxGetFromNameResponse>(
                "/modal.client.ModalClient/SandboxGetFromName",
                req,
                None,
            )
            .await
        {
            Ok(resp) if !resp.sandbox_id.is_empty() => Ok(Some(resp.sandbox_id)),
            Ok(_) => Ok(None),
            Err(st) if matches!(st.code(), Code::NotFound | Code::Unimplemented) => Ok(None),
            Err(st) => Err(self.map_grpc_err("SandboxGetFromName", st)),
        }
    }

    async fn fetch_modal_sandbox_status(&self, modal_sandbox_id: &str) -> Option<SandboxStatus> {
        self.control
            .unary::<_, SandboxGetStatusResponse>(
                "/modal.client.ModalClient/SandboxGetStatus",
                SandboxGetStatusRequest {
                    sandbox_id: modal_sandbox_id.to_string(),
                },
                None,
            )
            .await
            .ok()
            .and_then(|r| r.status)
    }

    /// Launch a Modal Sandbox (V1 when GPU configured, V2 for CPU) with short retry on
    /// `ALREADY_EXISTS` to absorb Modal's ~1 s name-release delay after termination (Gate 4).
    #[allow(clippy::too_many_arguments)]
    async fn launch_modal_sandbox(
        &self,
        app_id: &str,
        logical_id: &str,
        image_id: &str,
        resources: &ResourceSpec,
        idle_minutes: u64,
        tags: Vec<SandboxTag>,
    ) -> Result<(String, String, TcrClient), ProviderError> {
        let proto_resources = build_modal_proto_resources(resources, &self.gpu_configs);
        let ranked_gpus = if self.gpu_configs.len() > 1 {
            self.gpu_configs.clone()
        } else {
            Vec::new()
        };
        let scheduler_placement = if self.config.regions.is_empty() {
            None
        } else {
            Some(SchedulerPlacement {
                regions: self.config.regions.clone(),
            })
        };
        let def = Sandbox {
            entrypoint_args: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                MODAL_SANDBOX_ENTRYPOINT.to_string(),
            ],
            image_id: image_id.to_string(),
            resources: proto_resources,
            timeout_secs: MODAL_MAX_TIMEOUT_SECS,
            workdir: Some("/workspace".to_string()),
            scheduler_placement,
            runtime: Some(self.config.runtime.as_str().to_string()),
            name: Some(logical_id.to_string()),
            idle_timeout_secs: Self::compute_modal_idle_timeout_secs(idle_minutes),
            ranked_gpus,
        };

        let backoffs_ms: [u64; 5] = [250, 500, 1000, 1500, 2000];
        let use_v1 = !self.gpu_configs.is_empty();

        for attempt in 0..=backoffs_ms.len() {
            if use_v1 {
                match self
                    .control
                    .unary::<_, SandboxCreateResponse>(
                        "/modal.client.ModalClient/SandboxCreate",
                        SandboxCreateRequest {
                            app_id: app_id.to_string(),
                            definition: Some(def.clone()),
                            environment_name: self.env_name().to_string(),
                            tags: tags.clone(),
                        },
                        Some(self.limits.sandbox),
                    )
                    .await
                {
                    Ok(resp) => {
                        let modal_sb_id = resp.sandbox_id;
                        let attach_res: Result<(String, TcrClient), ProviderError> = async {
                            let (url, jwt, task_id) = self
                                .control
                                .get_command_router_access(&modal_sb_id, None)
                                .await
                                .map_err(|st| {
                                    self.map_grpc_err("TaskGetCommandRouterAccess", st)
                                })?;
                            let tcr = TcrClient::connect(
                                &url,
                                jwt,
                                modal_sb_id.clone(),
                                task_id.clone(),
                                Arc::clone(&self.control),
                            )
                            .await?;
                            Ok((task_id, tcr))
                        }
                        .await;
                        match attach_res {
                            Ok((task_id, tcr)) => return Ok((modal_sb_id, task_id, tcr)),
                            Err(err) => {
                                return Err(self
                                    .rollback_created_sandbox(logical_id, &modal_sb_id, err)
                                    .await);
                            }
                        }
                    }
                    Err(st) if st.code() == Code::AlreadyExists && attempt < backoffs_ms.len() => {
                        tokio::time::sleep(Duration::from_millis(backoffs_ms[attempt])).await;
                        continue;
                    }
                    Err(st) if st.code() == Code::NotFound => {
                        return Err(ProviderError::Other(format!(
                            "Modal image `{image_id}` not found or expired while creating Sandbox `{logical_id}` \
                             (run `offrig sandbox reset` to re-fork from current Snapshots): {}",
                            self.control.redact(st.message())
                        )));
                    }
                    Err(st) => return Err(self.map_grpc_err("SandboxCreate", st)),
                }
            } else {
                match self
                    .control
                    .unary::<_, SandboxCreateV2Response>(
                        "/modal.client.ModalClient/SandboxCreateV2",
                        SandboxCreateV2Request {
                            app_id: app_id.to_string(),
                            definition: Some(def.clone()),
                            tags: tags.clone(),
                        },
                        Some(self.limits.sandbox),
                    )
                    .await
                {
                    Ok(resp) => {
                        let modal_sb_id = resp.sandbox_id;
                        let attach_res: Result<(String, TcrClient), ProviderError> = async {
                            let (url, jwt, task_id) = match resp.command_router_access {
                                Some(access)
                                    if !access.url.is_empty() && !access.jwt.is_empty() =>
                                {
                                    (access.url, access.jwt, resp.task_id)
                                }
                                _ => self
                                    .control
                                    .get_command_router_access(
                                        &modal_sb_id,
                                        (!resp.task_id.is_empty()).then_some(resp.task_id.as_str()),
                                    )
                                    .await
                                    .map_err(|st| {
                                        self.map_grpc_err("SandboxGetCommandRouterAccess", st)
                                    })?,
                            };
                            let tcr = TcrClient::connect(
                                &url,
                                jwt,
                                modal_sb_id.clone(),
                                task_id.clone(),
                                Arc::clone(&self.control),
                            )
                            .await?;
                            tcr.wait_until_ready(self.limits.sandbox).await?;
                            Ok((task_id, tcr))
                        }
                        .await;
                        match attach_res {
                            Ok((task_id, tcr)) => return Ok((modal_sb_id, task_id, tcr)),
                            Err(err) => {
                                return Err(self
                                    .rollback_created_sandbox(logical_id, &modal_sb_id, err)
                                    .await);
                            }
                        }
                    }
                    Err(st) if st.code() == Code::AlreadyExists && attempt < backoffs_ms.len() => {
                        tokio::time::sleep(Duration::from_millis(backoffs_ms[attempt])).await;
                        continue;
                    }
                    Err(st) if st.code() == Code::NotFound => {
                        return Err(ProviderError::Other(format!(
                            "Modal image `{image_id}` not found or expired while creating Sandbox `{logical_id}` \
                             (run `offrig sandbox reset` to re-fork from current Snapshots): {}",
                            self.control.redact(st.message())
                        )));
                    }
                    Err(st) => return Err(self.map_grpc_err("SandboxCreateV2", st)),
                }
            }
        }
        Err(ProviderError::Transport(format!(
            "Modal Sandbox name `{logical_id}` remained locked (`ALREADY_EXISTS`) after retries"
        )))
    }

    /// Resolve a live Sandbox's TCR handle and runtime metadata (`ADR-0018`).
    ///
    /// Returns `Ok(None)` when Modal reports no live Sandbox under `id` (and evicts any stale
    /// `live_cache` entry). When `force_refresh` is `true`, bypasses `live_cache` and re-queries
    /// Modal directly.
    async fn resolve_live_sandbox_opt(
        &self,
        id: &SandboxId,
        force_refresh: bool,
    ) -> Result<Option<CachedLiveSandbox>, ProviderError> {
        if !force_refresh && let Some(cached) = self.live_cache.lock().await.get(&id.0).cloned() {
            return Ok(Some(cached));
        }

        let Some(modal_sb_id) = self.lookup_live_sandbox_by_name(&id.0).await? else {
            self.live_cache.lock().await.remove(&id.0);
            return Ok(None);
        };

        let (url, jwt, task_id) = self
            .control
            .get_command_router_access(&modal_sb_id, None)
            .await
            .map_err(|st| self.map_grpc_err("get_command_router_access", st))?;
        let tcr = TcrClient::connect(
            &url,
            jwt,
            modal_sb_id.clone(),
            task_id.clone(),
            Arc::clone(&self.control),
        )
        .await?;

        let tags_vec = self
            .control
            .sandbox_tags_get(&modal_sb_id)
            .await
            .unwrap_or_default();
        let tag_map = tags_to_map(&tags_vec);
        let is_persistent = tag_map.get(catalog::TAG_KIND).map(String::as_str) == Some("sandbox")
            || id.0.starts_with("offrig-sb-");

        let (docker_mode, idle_minutes, hold_cap_minutes) = if is_persistent {
            if let Some(rec) = self.read_catalog_record(&id.0).await? {
                (
                    DockerMode::from_label(&rec.docker_mode).unwrap_or(DockerMode::Off),
                    rec.idle_minutes,
                    rec.hold_cap_minutes,
                )
            } else {
                (
                    tag_map
                        .get(catalog::TAG_DOCKER)
                        .and_then(|s| DockerMode::from_label(s))
                        .unwrap_or(DockerMode::Off),
                    self.default_idle_minutes(),
                    self.default_hold_cap_minutes(),
                )
            }
        } else {
            (
                tag_map
                    .get(catalog::TAG_DOCKER)
                    .and_then(|s| DockerMode::from_label(s))
                    .unwrap_or(DockerMode::Off),
                self.default_idle_minutes(),
                self.default_hold_cap_minutes(),
            )
        };

        let live = CachedLiveSandbox {
            modal_sandbox_id: modal_sb_id,
            tcr,
            docker_mode,
            idle_minutes,
            hold_cap_minutes,
            bootstrap_state: WorkerBootstrapState::Unknown,
        };
        self.live_cache
            .lock()
            .await
            .insert(id.0.clone(), live.clone());
        Ok(Some(live))
    }

    async fn cached_live_observation(&self, logical_id: &str) -> Option<CachedLiveObservation> {
        self.live_cache
            .lock()
            .await
            .get(logical_id)
            .map(|c| CachedLiveObservation {
                modal_sandbox_id: c.modal_sandbox_id.clone(),
                bootstrap_state: c.bootstrap_state,
            })
    }

    async fn apply_cache_reconcile(
        &self,
        logical_id: &str,
        action: CacheReconcileAction,
        expected_evicted_id: Option<&str>,
    ) {
        if action == CacheReconcileAction::Evict {
            let mut cache = self.live_cache.lock().await;
            if let Some(evict_id) = expected_evicted_id {
                if cache
                    .get(logical_id)
                    .is_some_and(|c| c.modal_sandbox_id == evict_id)
                {
                    cache.remove(logical_id);
                }
            } else {
                cache.remove(logical_id);
            }
        }
    }

    async fn mark_cached_bootstrapped(&self, logical_id: &str, modal_sandbox_id: &str) {
        let mut cache = self.live_cache.lock().await;
        if let Some(entry) = cache.get_mut(logical_id)
            && entry.modal_sandbox_id == modal_sandbox_id
        {
            entry.bootstrap_state = WorkerBootstrapState::Bootstrapped;
        }
    }

    /// Reconcile a Sandbox from an already-fetched Volume v2 catalog record and live Modal
    /// observation, applying any cache eviction emitted by [`reconcile_sandbox_state`].
    async fn reconcile_sandbox_with_observation(
        &self,
        logical_id: &str,
        catalog: Option<SandboxCatalogRecord>,
        live: LiveModalObservation,
    ) -> ReconciledSandbox {
        let cached = self.cached_live_observation(logical_id).await;
        let reconciled = reconcile_sandbox_state(catalog, live, cached.as_ref());
        self.apply_cache_reconcile(
            logical_id,
            reconciled.cache_action,
            reconciled.evicted_modal_id.as_deref(),
        )
        .await;
        reconciled
    }

    /// Reconcile one Sandbox authoritatively across Volume v2 catalog, live Modal V2/V1
    /// control-plane state, and local `live_cache` (`ADR-0018`).
    async fn reconcile_sandbox(&self, id: &SandboxId) -> Result<ReconciledSandbox, ProviderError> {
        let catalog = self.read_catalog_record(&id.0).await?;
        let live_id = self.lookup_live_sandbox_by_name(&id.0).await?;
        Ok(self
            .reconcile_sandbox_with_observation(
                &id.0,
                catalog,
                LiveModalObservation::from_live_id(live_id),
            )
            .await)
    }

    /// Reconcile an [`ReconciledSandboxState::UnattendedExit`] catalog record to `Stopped`
    /// with an actionable sticky `dev.offrig.last_stop_warning`.
    async fn reconcile_unattended_exit_record(
        &self,
        mut record: SandboxCatalogRecord,
        exited_modal_id: Option<&str>,
        observed_status: Option<&SandboxStatus>,
        propagate_write_err: bool,
    ) -> Result<SandboxCatalogRecord, ProviderError> {
        let fetched_status = if observed_status.is_none() {
            match exited_modal_id {
                Some(mid) if !mid.is_empty() => self.fetch_modal_sandbox_status(mid).await,
                _ => None,
            }
        } else {
            None
        };
        let effective_status = observed_status.or(fetched_status.as_ref());
        record.mark_unattended_exit(effective_status);
        match self.write_catalog_record(&record).await {
            Ok(()) => Ok(record),
            Err(err) if propagate_write_err => Err(err),
            Err(_) => Ok(record),
        }
    }

    /// Reuse or connect a TCR session for an already-verified live persistent Modal Sandbox.
    async fn ensure_live_session_for_record(
        &self,
        id: &SandboxId,
        live_modal_id: &str,
        record: &SandboxCatalogRecord,
    ) -> Result<CachedLiveSandbox, ProviderError> {
        if let Some(cached) = self.live_cache.lock().await.get(&id.0).cloned()
            && cached.modal_sandbox_id == live_modal_id
        {
            return Ok(cached);
        }

        let (url, jwt, task_id) = self
            .control
            .get_command_router_access(live_modal_id, None)
            .await
            .map_err(|st| self.map_grpc_err("get_command_router_access", st))?;
        let tcr = TcrClient::connect(
            &url,
            jwt,
            live_modal_id.to_string(),
            task_id,
            Arc::clone(&self.control),
        )
        .await?;
        let live = CachedLiveSandbox {
            modal_sandbox_id: live_modal_id.to_string(),
            tcr,
            docker_mode: DockerMode::from_label(&record.docker_mode).unwrap_or(DockerMode::Off),
            idle_minutes: record.idle_minutes,
            hold_cap_minutes: record.hold_cap_minutes,
            bootstrap_state: WorkerBootstrapState::Unknown,
        };
        self.live_cache
            .lock()
            .await
            .insert(id.0.clone(), live.clone());
        Ok(live)
    }

    /// Launch a persistent Sandbox from a catalog record using `resources` (used by
    /// `start_sandbox`, `resize_sandbox`, and `rollback_failed_live_resize`).
    async fn launch_persistent_modal_sandbox(
        &self,
        record: &SandboxCatalogRecord,
        resources: &CatalogResources,
    ) -> Result<(String, TcrClient, DockerMode), ProviderError> {
        let app_id = self.ensure_app_id().await?;
        let arch = parse_modal_arch_token(&record.arch).unwrap_or(self.config.arch);
        let docker_mode = DockerMode::from_label(&record.docker_mode).unwrap_or(DockerMode::Off);
        let tags = build_live_sandbox_tags(
            SandboxKind::Sandbox,
            &record.worktree_hash,
            &record.env_hash,
            &record.lock_hash,
            record.repo_id.as_deref().unwrap_or(""),
            arch,
            docker_mode,
            self.config.runtime,
        );
        let (modal_sb_id, _task_id, tcr) = self
            .launch_modal_sandbox(
                &app_id,
                &record.id,
                &record.latest_image_id,
                &resources.to_resource_spec(),
                record.idle_minutes,
                tags,
            )
            .await?;
        Ok((modal_sb_id, tcr, docker_mode))
    }

    /// Deterministic rollback for a newly created Modal Sandbox when post-create attach,
    /// readiness wait, or Volume catalog write fails: terminates the orphaned Sandbox and
    /// clears any matching `live_cache` entry.
    async fn rollback_created_sandbox(
        &self,
        logical_id: &str,
        modal_sb_id: &str,
        cause: ProviderError,
    ) -> ProviderError {
        {
            let mut cache = self.live_cache.lock().await;
            if cache
                .get(logical_id)
                .is_some_and(|c| c.modal_sandbox_id == modal_sb_id)
            {
                cache.remove(logical_id);
            }
        }
        match self.control.sandbox_terminate(modal_sb_id).await {
            Ok(()) => cause,
            Err(st) if st.code() == Code::NotFound => cause,
            Err(st) => {
                let term_err = self.map_grpc_err("SandboxTerminate (rollback)", st);
                ProviderError::Transport(format!(
                    "{cause}; rollback termination of Modal Sandbox `{modal_sb_id}` also failed: {term_err}"
                ))
            }
        }
    }

    /// Deterministic rollback when `SandboxTerminate` fails after a stop catalog record was
    /// already written: restores the `Running` catalog record pointing to the still-live
    /// Sandbox, restores `live_cache`, and best-effort deletes any uncommitted Layer-2 image.
    async fn rollback_failed_stop(
        &self,
        logical_id: &str,
        prev_record: &SandboxCatalogRecord,
        prev_modal_id: &str,
        prev_live: Option<CachedLiveSandbox>,
        uncommitted_layer2_image: Option<&str>,
        cause: ProviderError,
    ) -> ProviderError {
        let mut restored = prev_record.clone();
        restored.state = PersistedSandboxState::Running;
        restored.modal_sandbox_id = Some(prev_modal_id.to_string());
        let restore_res = self.write_catalog_record(&restored).await;
        if let Some(live) = prev_live {
            self.live_cache
                .lock()
                .await
                .insert(logical_id.to_string(), live);
        }
        if let Some(img) = uncommitted_layer2_image {
            self.best_effort_delete_unreferenced_image(img).await;
        }
        match restore_res {
            Ok(()) => cause,
            Err(restore_err) => ProviderError::Transport(format!(
                "{cause}; additionally failed restoring catalog record for `{logical_id}` during stop rollback: {restore_err}"
            )),
        }
    }

    /// Deterministic live-resize rollback after the old Sandbox was cleanly stopped into
    /// `stopped_record` (preserving previous resources and any captured Layer-2 image) and
    /// launching with the new resources failed: relaunches with previous resources so live
    /// compute and catalog remain consistent.
    async fn rollback_failed_live_resize(
        &self,
        stopped_record: &SandboxCatalogRecord,
        resize_err: ProviderError,
    ) -> ProviderError {
        match self
            .launch_persistent_modal_sandbox(stopped_record, &stopped_record.resources)
            .await
        {
            Ok((restored_mid, restored_tcr, docker_mode)) => {
                let mut restored_rec = stopped_record.clone();
                restored_rec.mark_running(restored_mid.clone());
                match self.write_catalog_record(&restored_rec).await {
                    Ok(()) => {
                        self.live_cache.lock().await.insert(
                            restored_rec.id.clone(),
                            CachedLiveSandbox {
                                modal_sandbox_id: restored_mid,
                                tcr: restored_tcr,
                                docker_mode,
                                idle_minutes: restored_rec.idle_minutes,
                                hold_cap_minutes: restored_rec.hold_cap_minutes,
                                bootstrap_state: WorkerBootstrapState::ColdUnbootstrapped,
                            },
                        );
                        ProviderError::Other(format!(
                            "live resize of Sandbox `{}` failed ({resize_err}); rolled back to previous resources",
                            stopped_record.name
                        ))
                    }
                    Err(cat_err) => {
                        let rb_err = self
                            .rollback_created_sandbox(&restored_rec.id, &restored_mid, cat_err)
                            .await;
                        ProviderError::Other(format!(
                            "live resize of Sandbox `{}` failed ({resize_err}); rollback catalog commit also failed ({rb_err}); Sandbox remains stopped with previous resources",
                            stopped_record.name
                        ))
                    }
                }
            }
            Err(relaunch_err) => ProviderError::Other(format!(
                "live resize of Sandbox `{}` failed ({resize_err}); rollback restart with previous resources also failed ({relaunch_err}); Sandbox remains stopped with previous resources",
                stopped_record.name
            )),
        }
    }

    async fn stopped_or_not_found_error(&self, id: &SandboxId) -> ProviderError {
        let catalog = match self.read_catalog_record(&id.0).await {
            Ok(cat) => cat,
            Err(err) => return err,
        };
        let reconciled = self
            .reconcile_sandbox_with_observation(&id.0, catalog, LiveModalObservation::Absent)
            .await;
        match reconciled.state {
            ReconciledSandboxState::UnattendedExit {
                record,
                exited_modal_id,
                observed_status,
            } => {
                let name = record.name.clone();
                if let Err(err) = self
                    .reconcile_unattended_exit_record(
                        record,
                        exited_modal_id.as_deref(),
                        observed_status.as_ref(),
                        true,
                    )
                    .await
                {
                    return err;
                }
                ProviderError::Other(format!(
                    "Sandbox `{name}` terminated unattended (now `stopped`); start it first"
                ))
            }
            ReconciledSandboxState::Stopped { record }
            | ReconciledSandboxState::ColdUnbootstrapped { record, .. }
            | ReconciledSandboxState::Running { record, .. } => ProviderError::Other(format!(
                "Sandbox `{}` is currently `{}`; start it first",
                record.name, record.state
            )),
            ReconciledSandboxState::NotFound | ReconciledSandboxState::LiveEphemeral { .. } => {
                ProviderError::SandboxNotFound(id.0.clone())
            }
        }
    }

    fn should_retry_stale_live(err: &ProviderError) -> bool {
        matches!(
            err,
            ProviderError::Transport(_)
                | ProviderError::Timeout { .. }
                | ProviderError::SandboxNotFound(_)
        )
    }

    async fn bootstrap_lock_for(&self, logical_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.bootstrap_locks.lock().await;
        Arc::clone(
            map.entry(logical_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn locate_worker_sidecar(&self) -> Result<Arc<WorkerSidecar>, ProviderError> {
        {
            let guard = self.worker_cache.lock().expect("worker_cache mutex");
            if let Some(ref cached) = *guard {
                return Ok(Arc::clone(cached));
            }
        }
        let located = if let Some(ref explicit) = self.config.worker_bin {
            let bytes = std::fs::read(explicit).map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed reading worker binary `{}`: {err}",
                    explicit.display()
                ))
            })?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let sha256 = crate::provider::sidecar::sha256_hex(&bytes);
            WorkerSidecar {
                path: explicit.clone(),
                bytes,
                fingerprint: format!("{}:{hash}", offrig_protocol::PROTOCOL_VERSION),
                sha256,
                arch: self.config.arch,
                origin: crate::provider::sidecar::SidecarOrigin::EnvOverride,
                checksum_status: crate::provider::sidecar::SidecarChecksumStatus::Unverified,
            }
        } else {
            WorkerSidecarLocator.locate(self.config.arch)?
        };
        let arc = Arc::new(located);
        *self.worker_cache.lock().expect("worker_cache mutex") = Some(Arc::clone(&arc));
        Ok(arc)
    }

    fn build_warm_worker_cmd(fingerprint: &str, docker_mode: DockerMode) -> Vec<String> {
        let dind_flag = if docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        let drop_exec = render_modal_privilege_drop_snippet(
            "/usr/local/lib/offrig/offrigd worker",
            "'/usr/local/lib/offrig/offrigd worker'",
            true,
        );
        let script = format!(
            "if [ ! -x /usr/local/lib/offrig/offrigd ] || \
                [ \"$(/usr/local/lib/offrig/offrigd --fingerprint 2>/dev/null)\" != '{fingerprint}' ] || \
                ! /usr/local/lib/offrig/offrigd probe-supervisor --socket /run/offrig/supervisor.sock{dind_flag} >/dev/null 2>&1; then \
               exit 42; \
             fi; \
             printf 'OFFRIG_STREAM_GO\\n'; \
             {drop_exec}"
        );
        vec!["/bin/sh".to_string(), "-c".to_string(), script]
    }

    async fn cold_bootstrap_worker(
        &self,
        live: &CachedLiveSandbox,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        let dind_flag = if live.docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        // 1. Check whether binary needs upload/replace.
        let check_fp = format!(
            "[ -x /usr/local/lib/offrig/offrigd ] && [ \"$(/usr/local/lib/offrig/offrigd --fingerprint 2>/dev/null)\" = '{}' ]",
            sidecar.fingerprint
        );
        let (fp_code, _, _) = live
            .tcr
            .exec_capture(
                vec!["/bin/sh".into(), "-c".into(), check_fp],
                None,
                Duration::from_secs(15),
            )
            .await?;

        if fp_code != 0 {
            let nonce = rand_hex(6);
            // Place temp binary in `/usr/local/lib/offrig` (same filesystem as destination so
            // `offrigd --replace`'s `fs::rename` never fails with EXDEV).
            let upload_script = format!(
                "set -eu; mkdir -p /usr/local/lib/offrig && chown 0:0 /usr/local/lib/offrig && chmod 0755 /usr/local/lib/offrig; \
                 tmp=/usr/local/lib/offrig/.offrigd.upload.{nonce}; \
                 cat > \"$tmp\"; chmod 0755 \"$tmp\"; \
                 \"$tmp\" --replace /usr/local/lib/offrig/offrigd || {{ rm -f \"$tmp\"; exit 1; }}"
            );
            let (code, _, stderr) = live
                .tcr
                .exec_capture(
                    vec!["/bin/sh".into(), "-c".into(), upload_script],
                    Some(&sidecar.bytes),
                    self.limits.sandbox,
                )
                .await?;
            if code != 0 {
                return Err(ProviderError::WorkerSidecar(format!(
                    "failed uploading static offrigd into Modal Sandbox (exit {code}): {}",
                    self.control.redact(String::from_utf8_lossy(&stderr).trim())
                )));
            }
        }

        // 2. Check whether supervisor is already ready; if not, atomically write
        //    `/run/offrig/exec-supervisor.sh` (omitting `--runtime-dir` so root creates
        //    `/run/offrig` at mode `0o755` for non-root `ubuntu` traversal; ADR-0018).
        let probe_cmd = format!(
            "/usr/local/lib/offrig/offrigd probe-supervisor --socket /run/offrig/supervisor.sock{dind_flag} >/dev/null 2>&1"
        );
        let (probe_code, _, _) = live
            .tcr
            .exec_capture(
                vec!["/bin/sh".into(), "-c".into(), probe_cmd],
                None,
                Duration::from_secs(15),
            )
            .await?;

        if probe_code != 0 {
            let sup_dind = if live.docker_mode == DockerMode::Dind {
                " --dind"
            } else {
                ""
            };
            let wait_secs = if live.docker_mode == DockerMode::Dind {
                self.limits.dind.as_secs().max(10)
            } else {
                30
            };
            let nonce = rand_hex(6);
            let launch_script = format!(
                "set -eu; \
                 _uid=0; _gid=0; \
                 if [ -r {DAYTONA_RUNTIME_USER_FILE} ]; then \
                   IFS=: read -r _ru _rg _rest < {DAYTONA_RUNTIME_USER_FILE}; \
                   if [ -n \"$_ru\" ]; then _uid=\"$_ru\"; _gid=\"${{_rg:-0}}\"; fi; \
                 fi; \
                 mkdir -p /run/offrig && chmod 0755 /run/offrig; \
                 if [ ! -x /run/offrig/exec-supervisor.sh ]; then \
                   tmp=\"/run/offrig/.exec-supervisor.sh.tmp.{nonce}.$$\"; \
                   printf '#!/bin/sh\\nexec /usr/local/lib/offrig/offrigd supervisor --socket-user %s:%s --idle-minutes {} --hold-cap-minutes {}{sup_dind}\\n' \"$_uid\" \"$_gid\" > \"$tmp\"; \
                   chmod 0755 \"$tmp\"; \
                   mv -f \"$tmp\" /run/offrig/exec-supervisor.sh; \
                 fi; \
                 /usr/local/lib/offrig/offrigd wait-ready --socket /run/offrig/supervisor.sock{dind_flag} --timeout-secs {wait_secs}",
                live.idle_minutes, live.hold_cap_minutes
            );
            let (code, _, stderr) = live
                .tcr
                .exec_capture(
                    vec!["/bin/sh".into(), "-c".into(), launch_script],
                    None,
                    Duration::from_secs(wait_secs.saturating_add(15)),
                )
                .await?;
            if code != 0 {
                let dind_hint = if live.docker_mode == DockerMode::Dind {
                    format!(" (raise DinD readiness wait via {ENV_MODAL_DIND_TIMEOUT_SECS})")
                } else {
                    String::new()
                };
                return Err(ProviderError::WorkerSidecar(format!(
                    "Modal offrigd supervisor failed to become ready (exit {code}){dind_hint}: {}",
                    self.control.redact(String::from_utf8_lossy(&stderr).trim())
                )));
            }
        }

        Ok(())
    }

    async fn probe_supervisor_for_stop(
        &self,
        tcr: &TcrClient,
    ) -> Result<StopProbeOutcome, ProviderError> {
        // Absence of `/run/offrig/exec-supervisor.sh` proves a cold, never-bootstrapped Sandbox
        // (`had_run_since_boot = false`; ADR-0018 Gate 4).
        let script = "if [ ! -e /run/offrig/exec-supervisor.sh ]; then exit 43; fi; \
                      /usr/local/lib/offrig/offrigd probe-supervisor --socket /run/offrig/supervisor.sock --json --timeout-secs 5";
        let (code, stdout, stderr) = tcr
            .exec_capture(
                vec!["/bin/sh".into(), "-c".into(), script.into()],
                None,
                Duration::from_secs(15),
            )
            .await?;
        if code == 43 {
            return Ok(StopProbeOutcome::ColdNeverBootstrapped);
        }
        if code != 0 {
            let err_tail = self.control.redact(String::from_utf8_lossy(&stderr).trim());
            return Ok(StopProbeOutcome::SupervisorUnreachable(
                if err_tail.is_empty() {
                    format!("offrigd probe-supervisor exited with status {code}")
                } else {
                    format!("offrigd probe-supervisor exited with status {code}: {err_tail}")
                },
            ));
        }
        let parsed: SupervisorProbeJson = serde_json::from_slice(&stdout).map_err(|err| {
            ProviderError::Transport(format!("invalid JSON from offrigd probe-supervisor: {err}"))
        })?;
        Ok(StopProbeOutcome::Probed(parsed))
    }

    async fn run_pre_snapshot_secret_scan(
        &self,
        tcr: &TcrClient,
    ) -> Result<SecretScanOutcome, ProviderError> {
        let secs = self.limits.secret_scan.as_secs().max(5);
        let cmd = format!(
            "/usr/local/lib/offrig/offrigd secret-scan --socket /run/offrig/supervisor.sock --json --timeout-secs {secs}"
        );
        let (code, stdout, stderr) = tcr
            .exec_capture(
                vec!["/bin/sh".into(), "-c".into(), cmd],
                None,
                Duration::from_secs(secs.saturating_add(15)),
            )
            .await?;
        if code == 0 {
            return match serde_json::from_slice::<SecretScanJson>(&stdout) {
                Ok(parsed) if parsed.clean && parsed.matches.is_empty() => {
                    Ok(SecretScanOutcome::Clean)
                }
                Ok(parsed) if !parsed.matches.is_empty() => {
                    let items: Vec<String> = parsed
                        .matches
                        .iter()
                        .take(5)
                        .map(|m| format!("`{}` ({})", m.path, m.secret_name))
                        .collect();
                    Ok(SecretScanOutcome::Blocked(format!(
                        "pre-snapshot SecretScan detected secret material in {}: remove leaked files before snapshotting",
                        items.join(", ")
                    )))
                }
                Ok(parsed) => Ok(SecretScanOutcome::Blocked(format!(
                    "pre-snapshot SecretScan returned non-clean report on exit 0{}",
                    parsed
                        .message
                        .as_deref()
                        .map(|m| format!(": {}", self.control.redact(m)))
                        .unwrap_or_default()
                ))),
                Err(err) => Ok(SecretScanOutcome::Blocked(format!(
                    "pre-snapshot SecretScan returned unparseable JSON on exit 0: {err}"
                ))),
            };
        }
        if let Ok(parsed) = serde_json::from_slice::<SecretScanJson>(&stdout) {
            if code == 10 && !parsed.matches.is_empty() {
                let items: Vec<String> = parsed
                    .matches
                    .iter()
                    .take(5)
                    .map(|m| format!("`{}` ({})", m.path, m.secret_name))
                    .collect();
                return Ok(SecretScanOutcome::Blocked(format!(
                    "pre-snapshot SecretScan detected secret material in {}: remove leaked files before snapshotting",
                    items.join(", ")
                )));
            }
            if code == 11 || parsed.error.as_deref() == Some("timeout") {
                let detail = parsed
                    .message
                    .unwrap_or_else(|| format!("timed out after {secs}s"));
                return Ok(SecretScanOutcome::Blocked(format!(
                    "pre-snapshot SecretScan timed out ({detail}; raise via {ENV_MODAL_SECRET_SCAN_TIMEOUT_SECS})"
                )));
            }
            if let Some(msg) = parsed.message {
                return Ok(SecretScanOutcome::Blocked(format!(
                    "pre-snapshot SecretScan failed: {}",
                    self.control.redact(&msg)
                )));
            }
        }
        let err_tail = self.control.redact(String::from_utf8_lossy(&stderr).trim());
        Ok(SecretScanOutcome::Blocked(format!(
            "pre-snapshot SecretScan failed (exit {code}){}",
            if err_tail.is_empty() {
                String::new()
            } else {
                format!(": {err_tail}")
            }
        )))
    }

    async fn is_image_referenced_anywhere(
        &self,
        image_id: &str,
        ignore_catalog_id: Option<&str>,
    ) -> Result<bool, ProviderError> {
        let records = self.list_all_catalog_records().await?;
        if records.iter().any(|r| {
            ignore_catalog_id != Some(r.id.as_str())
                && (r.source_snapshot_id == image_id || r.latest_image_id == image_id)
        }) {
            return Ok(true);
        }
        let live = self.list_live_modal_sandboxes().await?;
        if live
            .iter()
            .filter(|sb| is_managed_live_sandbox(&tags_to_map(&sb.tags)))
            .any(|sb| sb.image_id == image_id)
        {
            return Ok(true);
        }
        let tags = self
            .control
            .image_list_tags_all(self.env_name(), "", image_id)
            .await
            .map_err(|st| self.map_grpc_err("ImageListTags", st))?;
        Ok(!tags.is_empty())
    }

    async fn best_effort_delete_unreferenced_image(&self, image_id: &str) {
        if image_id.is_empty() {
            return;
        }
        if let Ok(false) = self.is_image_referenced_anywhere(image_id, None).await {
            let _: Result<Empty, _> = self
                .control
                .unary(
                    "/modal.client.ModalClient/ImageDelete",
                    ImageDeleteRequest {
                        image_id: image_id.to_string(),
                    },
                    None,
                )
                .await;
        }
    }

    async fn stop_sandbox_inner(
        &self,
        id: &SandboxId,
        mode: StopMode,
    ) -> Result<StopOutcome, ProviderError> {
        let reconciled = self.reconcile_sandbox(id).await?;

        let (mut record, live_modal_id) = match reconciled.state {
            ReconciledSandboxState::NotFound => {
                return Err(ProviderError::SandboxNotFound(id.0.clone()));
            }
            ReconciledSandboxState::LiveEphemeral { live_modal_id, .. } => {
                self.live_cache.lock().await.remove(&id.0);
                match self.control.sandbox_terminate(&live_modal_id).await {
                    Ok(()) => return Ok(StopOutcome::StoppedEphemeral),
                    Err(st) if st.code() == Code::NotFound => {
                        return Ok(StopOutcome::StoppedEphemeral);
                    }
                    Err(st) => return Err(self.map_grpc_err("SandboxTerminate", st)),
                }
            }
            ReconciledSandboxState::Stopped { record } => {
                return Ok(StopOutcome::ReconciledStoppedPersistent(Box::new(record)));
            }
            ReconciledSandboxState::UnattendedExit {
                record,
                exited_modal_id,
                observed_status,
            } => {
                let healed = self
                    .reconcile_unattended_exit_record(
                        record,
                        exited_modal_id.as_deref(),
                        observed_status.as_ref(),
                        true,
                    )
                    .await?;
                return Ok(StopOutcome::ReconciledStoppedPersistent(Box::new(healed)));
            }
            ReconciledSandboxState::ColdUnbootstrapped {
                record,
                live_modal_id,
                ..
            }
            | ReconciledSandboxState::Running {
                record,
                live_modal_id,
                ..
            } => (record, live_modal_id),
        };

        let mut active_modal_id = live_modal_id;
        let mut live: Option<CachedLiveSandbox> = None;

        // Attach TCR and probe supervisor authoritatively, re-reconciling once if a warm TCR
        // handle went stale (e.g. unattended termination or concurrent restart). On
        // `StopMode::AutomatedIdle`, any attach or probe error falls through as
        // `SupervisorUnreachable` so we still persist a sticky warning and terminate compute to
        // bound billing; on `StopMode::Explicit`, we fail closed and leave the Sandbox running.
        let probe = match self
            .ensure_live_session_for_record(id, &active_modal_id, &record)
            .await
        {
            Ok(session) => {
                live = Some(session);
                match self
                    .probe_supervisor_for_stop(&live.as_ref().expect("live session set").tcr)
                    .await
                {
                    Ok(p) => p,
                    Err(err) if Self::should_retry_stale_live(&err) => {
                        self.live_cache.lock().await.remove(&id.0);
                        live = None;
                        match self.reconcile_sandbox(id).await?.state {
                            ReconciledSandboxState::UnattendedExit {
                                record: rec,
                                exited_modal_id,
                                observed_status,
                            } => {
                                let healed = self
                                    .reconcile_unattended_exit_record(
                                        rec,
                                        exited_modal_id.as_deref(),
                                        observed_status.as_ref(),
                                        true,
                                    )
                                    .await?;
                                return Ok(StopOutcome::ReconciledStoppedPersistent(Box::new(
                                    healed,
                                )));
                            }
                            ReconciledSandboxState::Stopped { record: rec } => {
                                return Ok(StopOutcome::ReconciledStoppedPersistent(Box::new(rec)));
                            }
                            ReconciledSandboxState::NotFound => {
                                return Err(ProviderError::SandboxNotFound(id.0.clone()));
                            }
                            ReconciledSandboxState::LiveEphemeral {
                                live_modal_id: eph_id,
                                ..
                            } => match self.control.sandbox_terminate(&eph_id).await {
                                Ok(()) => return Ok(StopOutcome::StoppedEphemeral),
                                Err(st) if st.code() == Code::NotFound => {
                                    return Ok(StopOutcome::StoppedEphemeral);
                                }
                                Err(st) => return Err(self.map_grpc_err("SandboxTerminate", st)),
                            },
                            ReconciledSandboxState::ColdUnbootstrapped {
                                record: rec,
                                live_modal_id: refreshed_id,
                                ..
                            }
                            | ReconciledSandboxState::Running {
                                record: rec,
                                live_modal_id: refreshed_id,
                                ..
                            } => {
                                record = rec;
                                active_modal_id = refreshed_id;
                                match self
                                    .ensure_live_session_for_record(id, &active_modal_id, &record)
                                    .await
                                {
                                    Ok(refreshed_session) => {
                                        live = Some(refreshed_session);
                                        match self
                                            .probe_supervisor_for_stop(
                                                &live.as_ref().expect("live session set").tcr,
                                            )
                                            .await
                                        {
                                            Ok(p) => p,
                                            Err(retry_err) => match mode {
                                                StopMode::Explicit => return Err(retry_err),
                                                StopMode::AutomatedIdle => {
                                                    StopProbeOutcome::SupervisorUnreachable(
                                                        self.control.redact(&retry_err.to_string()),
                                                    )
                                                }
                                            },
                                        }
                                    }
                                    Err(attach_err) => match mode {
                                        StopMode::Explicit => return Err(attach_err),
                                        StopMode::AutomatedIdle => {
                                            StopProbeOutcome::SupervisorUnreachable(
                                                self.control.redact(&attach_err.to_string()),
                                            )
                                        }
                                    },
                                }
                            }
                        }
                    }
                    Err(err) => match mode {
                        StopMode::Explicit => return Err(err),
                        StopMode::AutomatedIdle => StopProbeOutcome::SupervisorUnreachable(
                            self.control.redact(&err.to_string()),
                        ),
                    },
                }
            }
            Err(attach_err) => match mode {
                StopMode::Explicit => return Err(attach_err),
                StopMode::AutomatedIdle => StopProbeOutcome::SupervisorUnreachable(
                    self.control.redact(&attach_err.to_string()),
                ),
            },
        };

        if matches!(probe, StopProbeOutcome::Probed(_))
            && let Some(ref mut live_session) = live
        {
            self.mark_cached_bootstrapped(&id.0, &live_session.modal_sandbox_id)
                .await;
            live_session.bootstrap_state = WorkerBootstrapState::Bootstrapped;
        }

        let mut new_layer2_image: Option<String> = None;
        let mut warning_to_persist: Option<String> = None;

        match decide_stop_from_probe(mode, &record.name, probe) {
            StopProbeDecision::TerminateWithoutSnapshot => {
                // Never bootstrapped or no Run since boot: no Layer-2 writes possible.
            }
            StopProbeDecision::AbortKeepRunning => {
                // Another client holds an active Run or tunnel: abort automated idle stop.
                return Ok(StopOutcome::AbortedKeepRunning);
            }
            StopProbeDecision::FailClosedKeepRunning(msg) => {
                return Err(ProviderError::Other(msg));
            }
            StopProbeDecision::TerminateWithWarning(warn) => {
                warning_to_persist = Some(warn);
            }
            StopProbeDecision::ScanAndSnapshot { pre_probe } => {
                let live_session = live
                    .as_ref()
                    .expect("ScanAndSnapshot requires an attached live TCR session");
                let scan_outcome = match self.run_pre_snapshot_secret_scan(&live_session.tcr).await
                {
                    Ok(outcome) => outcome,
                    Err(err) => match mode {
                        StopMode::Explicit => return Err(err),
                        StopMode::AutomatedIdle => {
                            SecretScanOutcome::Blocked(self.control.redact(&err.to_string()))
                        }
                    },
                };

                match decide_stop_from_secret_scan(mode, &record.name, scan_outcome) {
                    SecretScanDecision::FailClosedKeepRunning(msg) => {
                        return Err(ProviderError::Other(msg));
                    }
                    SecretScanDecision::SkipSnapshotTerminateWithWarning(warn) => {
                        warning_to_persist = Some(warn);
                    }
                    SecretScanDecision::CaptureSnapshot => {
                        match live_session
                            .tcr
                            .snapshot_filesystem(
                                self.snapshot_ttl_seconds(),
                                self.limits.snapshot,
                                ENV_MODAL_SNAPSHOT_TIMEOUT_SECS,
                            )
                            .await
                        {
                            Ok(snap_img) => {
                                // Mid-snapshot activity re-check on automated idle stop (`ADR-0018`):
                                // fail closed — only commit `snap_img` if the post-snapshot probe
                                // affirmatively confirms no concurrent activity. On detected
                                // activity, discard `snap_img` and keep running; on probe failure
                                // or unreachable/cold supervisor, discard `snap_img` (preserving
                                // the prior restore handle), record a sticky warning, and still
                                // terminate compute to bound billing.
                                if mode == StopMode::AutomatedIdle {
                                    let post_probe = self
                                        .probe_supervisor_for_stop(&live_session.tcr)
                                        .await
                                        .map_err(|err| self.control.redact(&err.to_string()));
                                    match decide_post_snapshot_probe(&pre_probe, post_probe) {
                                        PostSnapshotProbeDecision::CommitSnapshotAndTerminate => {
                                            new_layer2_image = Some(snap_img);
                                        }
                                        PostSnapshotProbeDecision::DiscardSnapshotKeepRunning => {
                                            let _: Result<Empty, _> = self
                                                .control
                                                .unary(
                                                    "/modal.client.ModalClient/ImageDelete",
                                                    ImageDeleteRequest { image_id: snap_img },
                                                    None,
                                                )
                                                .await;
                                            return Ok(StopOutcome::AbortedKeepRunning);
                                        }
                                        PostSnapshotProbeDecision::DiscardSnapshotTerminateWithWarning(
                                            warn,
                                        ) => {
                                            let _: Result<Empty, _> = self
                                                .control
                                                .unary(
                                                    "/modal.client.ModalClient/ImageDelete",
                                                    ImageDeleteRequest { image_id: snap_img },
                                                    None,
                                                )
                                                .await;
                                            warning_to_persist = Some(warn);
                                        }
                                    }
                                } else {
                                    new_layer2_image = Some(snap_img);
                                }
                            }
                            Err(snap_err) => {
                                let redacted_detail = self.control.redact(&snap_err.to_string());
                                match decide_stop_from_snapshot_error(mode, &redacted_detail) {
                                    SnapshotErrorDecision::FailClosedKeepRunning => {
                                        return Err(snap_err);
                                    }
                                    SnapshotErrorDecision::SkipSnapshotTerminateWithWarning(
                                        warn,
                                    ) => {
                                        warning_to_persist = Some(warn);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let prev_record = record.clone();
        let old_private_image = if new_layer2_image.is_some() {
            record.superseded_private_layer2_image(new_layer2_image.as_deref())
        } else {
            None
        };

        if let Some(warn) = warning_to_persist {
            record.mark_stopped_with_warning(self.control.redact(&warn));
        } else {
            record.mark_stopped_clean(new_layer2_image.clone());
        }

        if let Err(err) = self.write_catalog_record(&record).await {
            if let Some(ref uncommitted_img) = new_layer2_image {
                self.best_effort_delete_unreferenced_image(uncommitted_img)
                    .await;
            }
            return Err(err);
        }

        self.live_cache.lock().await.remove(&id.0);
        match self.control.sandbox_terminate(&active_modal_id).await {
            Ok(()) => {}
            Err(st) if st.code() == Code::NotFound => {}
            Err(st) => {
                let cause = self.map_grpc_err("SandboxTerminate", st);
                return Err(self
                    .rollback_failed_stop(
                        &id.0,
                        &prev_record,
                        &active_modal_id,
                        live,
                        new_layer2_image.as_deref(),
                        cause,
                    )
                    .await);
            }
        }

        if let Some(old_img) = old_private_image {
            self.best_effort_delete_unreferenced_image(&old_img).await;
        }

        Ok(StopOutcome::StoppedActivePersistent(Box::new(record)))
    }
}

#[async_trait]
impl Provider for ModalProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        // Strictly read-only (`offrig doctor` safe): AuthTokenGet + EnvironmentGetOrCreate(UNSPECIFIED)
        // + ClientHello. Never creates the App or catalog Volume (`ADR-0018`).
        self.control
            .fetch_auth_token()
            .await
            .map_err(|st| self.map_grpc_err("AuthTokenGet", st))?;
        let bv = self.resolve_builder_version().await?;
        Ok(self.capabilities(Some(&bv)))
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let bv = self.builder_version.lock().await.clone();
        let mut notes = Vec::new();
        let mut is_warn = false;

        match self.config.runtime {
            ModalRuntime::Gvisor => {
                notes.push(
                    "Modal gvisor runtime (elastic CPU/RAM bursting, 512 GiB fixed disk, live snapshot/resize supported; DinD requires `runtime = \"vm\"`)".to_string(),
                );
            }
            ModalRuntime::Vm => {
                notes.push(
                    "Modal KVM vm runtime (full cgroup v2, stock `dockerd` DinD supported, 512 GiB fixed disk, CPU-only)".to_string(),
                );
            }
        }
        if !self.config.gpu.is_empty() {
            is_warn = true;
            notes.push(format!(
                "GPU Rig (`{}`) routes to Modal V1 + gvisor (GPUs require a payment method on Modal and may run on preemptible capacity)",
                self.config.gpu.join(", ")
            ));
        }
        if !self.config.regions.is_empty() {
            notes.push(format!(
                "pinned regions `{}` (Modal applies regional compute price multipliers when pinning regions)",
                self.config.regions.join(", ")
            ));
        }
        if let Some(ref b) = bv {
            notes.push(format!("image builder {b}"));
        }

        let hint = if !self.config.gpu.is_empty() {
            Some("GPU Sandboxes can be preempted before an idle snapshot runs; commit or `offrig sync pull` important artifacts.".to_string())
        } else if self.config.runtime == ModalRuntime::Gvisor {
            Some("Set `runtime = \"vm\"` in `[rigs.<name>]` if a repo requires `run.docker = \"dind\"`.".to_string())
        } else {
            None
        };

        Ok(ProviderDiagnostics {
            start_blocked: None,
            compatibility_note: Some((is_warn, notes.join("; "), hint)),
            gateway_image_digest: None,
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        if spec.arch != self.config.arch {
            return Err(ProviderError::InvalidResource(format!(
                "Modal Rig `{}` is configured for arch `{}` (requested `{}`)",
                self.config.rig_name,
                self.config.arch.as_str(),
                spec.arch.as_str()
            )));
        }
        validate_modal_base_spec(spec, self.config.runtime)?;
        validate_modal_resources(&spec.resources)?;

        if spec.force_rebuild {
            return Ok(None);
        }

        let tag = modal_base_snapshot_tag(spec.arch, &spec.env_hash);
        match self
            .control
            .unary::<_, ImageGetByTagResponse>(
                "/modal.client.ModalClient/ImageGetByTag",
                ImageGetByTagRequest {
                    tag: tag.clone(),
                    environment_name: self.env_name().to_string(),
                },
                None,
            )
            .await
        {
            Ok(resp) if !resp.image_id.is_empty() => Ok(Some(SnapshotRef {
                id: SnapshotId(resp.image_id),
                tag,
                env_hash: spec.env_hash.clone(),
                arch: spec.arch,
            })),
            Ok(_) => Ok(None),
            Err(st) if st.code() == Code::NotFound => Ok(None),
            Err(st) => Err(self.map_grpc_err("ImageGetByTag", st)),
        }
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        if let Some(existing) = self.lookup_base_snapshot(spec).await? {
            return Ok(existing);
        }

        let plan = build_modal_base_plan(spec, self.config.runtime)?;
        let app_id = self.ensure_app_id().await?;
        let bv = self.resolve_builder_version().await?;
        let tag = modal_base_snapshot_tag(spec.arch, &spec.env_hash);

        let image_id = match plan {
            ModalBaseBuildPlan::Single { image } => {
                self.control
                    .build_image(BuildImageReq {
                        app_id: &app_id,
                        builder_version: &bv,
                        image,
                        force_build: spec.force_rebuild,
                        ignore_cache: spec.no_cache,
                        build_timeout: self.limits.build,
                        build_timeout_env: ENV_MODAL_BUILD_TIMEOUT_SECS,
                    })
                    .await?
            }
            ModalBaseBuildPlan::CuratedDerived {
                base_env_hash,
                base_image,
                derived_commands,
            } => {
                let parent_tag = modal_base_snapshot_tag(spec.arch, &base_env_hash);
                let parent_id = if !spec.force_rebuild {
                    match self
                        .control
                        .unary::<_, ImageGetByTagResponse>(
                            "/modal.client.ModalClient/ImageGetByTag",
                            ImageGetByTagRequest {
                                tag: parent_tag.clone(),
                                environment_name: self.env_name().to_string(),
                            },
                            None,
                        )
                        .await
                    {
                        Ok(r) if !r.image_id.is_empty() => Some(r.image_id),
                        _ => None,
                    }
                } else {
                    None
                };

                let parent_id = match parent_id {
                    Some(id) => id,
                    None => {
                        let built_parent = self
                            .control
                            .build_image(BuildImageReq {
                                app_id: &app_id,
                                builder_version: &bv,
                                image: base_image,
                                force_build: spec.force_rebuild,
                                ignore_cache: spec.no_cache,
                                build_timeout: self.limits.build,
                                build_timeout_env: ENV_MODAL_BUILD_TIMEOUT_SECS,
                            })
                            .await?;
                        let _: ImagePublishResponse = self
                            .control
                            .unary(
                                "/modal.client.ModalClient/ImagePublish",
                                ImagePublishRequest {
                                    image_id: built_parent.clone(),
                                    tag: parent_tag,
                                    environment_name: self.env_name().to_string(),
                                    allow_public: false,
                                },
                                None,
                            )
                            .await
                            .map_err(|st| self.map_grpc_err("ImagePublish", st))?;
                        built_parent
                    }
                };

                let derived_img = derived_modal_image(&parent_id, derived_commands);
                self.control
                    .build_image(BuildImageReq {
                        app_id: &app_id,
                        builder_version: &bv,
                        image: derived_img,
                        force_build: spec.force_rebuild,
                        ignore_cache: spec.no_cache,
                        build_timeout: self.limits.build,
                        build_timeout_env: ENV_MODAL_BUILD_TIMEOUT_SECS,
                    })
                    .await?
            }
        };

        let _: ImagePublishResponse = self
            .control
            .unary(
                "/modal.client.ModalClient/ImagePublish",
                ImagePublishRequest {
                    image_id: image_id.clone(),
                    tag: tag.clone(),
                    environment_name: self.env_name().to_string(),
                    allow_public: false,
                },
                None,
            )
            .await
            .map_err(|st| self.map_grpc_err("ImagePublish", st))?;

        Ok(SnapshotRef {
            id: SnapshotId(image_id),
            tag,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let tag = match meta.kind {
            SnapshotKind::Saved => {
                let name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot requires a non-empty name".to_string())
                })?;
                validate_modal_saved_snapshot_name(name)?;
                modal_saved_snapshot_tag(
                    name,
                    meta.arch,
                    &meta.env_hash,
                    meta.lock_hash.as_deref(),
                    meta.repo.as_deref(),
                )
            }
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `repo`".to_string())
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `lock_hash`".to_string())
                })?;
                modal_deps_snapshot_tag(repo, meta.arch, &meta.env_hash, lock)
            }
            SnapshotKind::Base | SnapshotKind::BaseIntermediate => {
                modal_base_snapshot_tag(meta.arch, &meta.env_hash)
            }
        };

        let was_cached = self.live_cache.lock().await.contains_key(&sandbox_id.0);
        let live = match self.resolve_live_sandbox_opt(sandbox_id, false).await? {
            Some(l) => l,
            None => return Err(self.stopped_or_not_found_error(sandbox_id).await),
        };

        // Capture-first overwrite ordering: snapshot BEFORE re-pointing Named Image tag.
        let prev_saved_tags: Vec<ImageListTagsItem> = if meta.kind == SnapshotKind::Saved {
            let prefix = format!("offrig-saved-{}:", meta.name.as_deref().unwrap_or(""));
            self.control
                .image_list_tags_all(self.env_name(), &prefix, "")
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let new_image_id = match live
            .tcr
            .snapshot_filesystem(
                self.snapshot_ttl_seconds(),
                self.limits.snapshot,
                ENV_MODAL_SNAPSHOT_TIMEOUT_SECS,
            )
            .await
        {
            Ok(img) => img,
            Err(err) if was_cached && Self::should_retry_stale_live(&err) => {
                self.live_cache.lock().await.remove(&sandbox_id.0);
                let Some(refreshed) = self.resolve_live_sandbox_opt(sandbox_id, true).await? else {
                    return Err(self.stopped_or_not_found_error(sandbox_id).await);
                };
                refreshed
                    .tcr
                    .snapshot_filesystem(
                        self.snapshot_ttl_seconds(),
                        self.limits.snapshot,
                        ENV_MODAL_SNAPSHOT_TIMEOUT_SECS,
                    )
                    .await?
            }
            Err(err) => return Err(err),
        };

        let _: ImagePublishResponse = self
            .control
            .unary(
                "/modal.client.ModalClient/ImagePublish",
                ImagePublishRequest {
                    image_id: new_image_id.clone(),
                    tag: tag.clone(),
                    environment_name: self.env_name().to_string(),
                    allow_public: false,
                },
                None,
            )
            .await
            .map_err(|st| self.map_grpc_err("ImagePublish", st))?;

        // Clean up any stale Saved Snapshot tags/images replaced by this capture.
        for prev in prev_saved_tags {
            if prev.tag != tag {
                let _: Result<Empty, _> = self
                    .control
                    .unary(
                        "/modal.client.ModalClient/ImageNameDelete",
                        ImageNameDeleteRequest {
                            tag: qualify_image_delete_tag(self.env_name(), &prev.tag),
                        },
                        None,
                    )
                    .await;
            }
            if prev.image_id != new_image_id {
                self.best_effort_delete_unreferenced_image(&prev.image_id)
                    .await;
            }
        }

        Ok(SnapshotRef {
            id: SnapshotId(new_image_id),
            tag,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let items = self
            .control
            .image_list_tags_all(self.env_name(), MODAL_TAG_PREFIX, "")
            .await
            .map_err(|st| self.map_grpc_err("ImageListTags", st))?;

        let mut out = Vec::new();
        for item in items {
            let ts = if item.updated_at > 0.0 {
                item.updated_at
            } else {
                item.created_at
            };
            let Some(info) = parse_modal_snapshot_tag_with_ts(&item.tag, &item.image_id, ts) else {
                continue;
            };
            if let Some(kind) = filter.kind
                && info.kind != kind
            {
                continue;
            }
            if !filter.include_intermediate && info.kind == SnapshotKind::BaseIntermediate {
                continue;
            }
            if let Some(ref want_env) = filter.env_hash
                && !hash_prefix_matches(&info.env_hash, want_env)
            {
                continue;
            }
            if let Some(ref want_repo) = filter.repo {
                match info.repo.as_deref() {
                    Some(r) if repo_id_matches(r, want_repo) => {}
                    _ => continue,
                }
            }
            if let Some(ref want_lock) = filter.lock_hash {
                match info.lock_hash.as_deref() {
                    Some(l) if hash_prefix_matches(l, want_lock) => {}
                    _ => continue,
                }
            }
            if let Some(want_arch) = filter.arch
                && info.arch != Some(want_arch)
            {
                continue;
            }
            // Note: filter.resources is intentionally ignored (Modal snapshots are resource-agnostic).
            out.push(info);
        }
        Ok(out)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let records = self.list_all_catalog_records().await?;
        if records
            .iter()
            .any(|r| r.source_snapshot_id == id.0 || r.latest_image_id == id.0)
        {
            return Err(ProviderError::SnapshotInUse(id.0.clone()));
        }
        let live = self.list_live_modal_sandboxes().await?;
        if live
            .iter()
            .filter(|sb| is_managed_live_sandbox(&tags_to_map(&sb.tags)))
            .any(|sb| sb.image_id == id.0)
        {
            return Err(ProviderError::SnapshotInUse(id.0.clone()));
        }

        let tags = self
            .control
            .image_list_tags_all(self.env_name(), MODAL_TAG_PREFIX, &id.0)
            .await
            .map_err(|st| self.map_grpc_err("ImageListTags", st))?;

        for item in &tags {
            match self
                .control
                .unary::<_, Empty>(
                    "/modal.client.ModalClient/ImageNameDelete",
                    ImageNameDeleteRequest {
                        tag: qualify_image_delete_tag(self.env_name(), &item.tag),
                    },
                    None,
                )
                .await
            {
                Ok(_) => {}
                Err(st) if st.code() == Code::NotFound => {}
                Err(st) => return Err(self.map_grpc_err("ImageNameDelete", st)),
            }
        }

        match self
            .control
            .unary::<_, Empty>(
                "/modal.client.ModalClient/ImageDelete",
                ImageDeleteRequest {
                    image_id: id.0.clone(),
                },
                None,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(st) if st.code() == Code::NotFound => {
                if tags.is_empty() {
                    Err(ProviderError::SnapshotNotFound(id.0.clone()))
                } else {
                    Ok(())
                }
            }
            Err(st) => Err(self.map_grpc_err("ImageDelete", st)),
        }
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        let effective_docker_mode = if req.kind == SandboxKind::Builder {
            DockerMode::Off
        } else {
            req.docker_mode
        };
        validate_modal_docker_mode(effective_docker_mode, self.config.runtime)?;
        validate_modal_resources(&req.resources)?;

        let app_id = self.ensure_app_id().await?;
        let logical_id = match req.kind {
            SandboxKind::Sandbox => persistent_sandbox_id(&req.worktree_hash),
            SandboxKind::Isolated | SandboxKind::Builder => {
                ephemeral_sandbox_id(req.kind, &req.worktree_hash, &rand_hex(8))
            }
        };

        let idle_minutes = req
            .runtime_policy
            .as_ref()
            .map(|p| p.idle_minutes)
            .unwrap_or_else(|| self.default_idle_minutes());
        let hold_cap_minutes = req
            .runtime_policy
            .as_ref()
            .map(|p| p.hold_cap_minutes)
            .unwrap_or_else(|| self.default_hold_cap_minutes());

        let tags = build_live_sandbox_tags(
            req.kind,
            &req.worktree_hash,
            &req.snapshot.env_hash,
            &req.lock_hash,
            &req.repo_id,
            req.snapshot.arch,
            effective_docker_mode,
            self.config.runtime,
        );

        let (modal_sb_id, _task_id, tcr) = self
            .launch_modal_sandbox(
                &app_id,
                &logical_id.0,
                &req.snapshot.id.0,
                &req.resources,
                idle_minutes,
                tags,
            )
            .await?;

        let created_at = now_rfc3339();
        let cached_entry = CachedLiveSandbox {
            modal_sandbox_id: modal_sb_id.clone(),
            tcr,
            docker_mode: effective_docker_mode,
            idle_minutes,
            hold_cap_minutes,
            bootstrap_state: WorkerBootstrapState::ColdUnbootstrapped,
        };

        if req.kind == SandboxKind::Sandbox {
            let record = SandboxCatalogRecord {
                schema_version: CATALOG_SCHEMA_VERSION,
                id: logical_id.0.clone(),
                name: logical_id.0.clone(),
                state: PersistedSandboxState::Running,
                modal_sandbox_id: Some(modal_sb_id.clone()),
                env_hash: req.snapshot.env_hash.clone(),
                lock_hash: req.lock_hash.clone(),
                applied_lock_hash: None,
                worktree_hash: req.worktree_hash.clone(),
                worktree_path: Some(req.worktree_path.clone()),
                repo_id: Some(req.repo_id.clone()),
                repo_slug: Some(req.repo_slug.clone()),
                source_snapshot_id: req.snapshot.id.0.clone(),
                source_snapshot_tag: req.snapshot.tag.clone(),
                latest_image_id: req.snapshot.id.0.clone(),
                is_private_layer2_image: false,
                arch: modal_arch_token(req.snapshot.arch).to_string(),
                runtime: self.config.runtime.as_str().to_string(),
                docker_mode: effective_docker_mode.as_str().to_string(),
                resources: CatalogResources::from(&req.resources),
                idle_minutes,
                hold_cap_minutes,
                created_at: Some(created_at),
                last_stop_warning: None,
            };
            if let Err(err) = self.write_catalog_record(&record).await {
                return Err(self
                    .rollback_created_sandbox(&logical_id.0, &modal_sb_id, err)
                    .await);
            }
            self.live_cache
                .lock()
                .await
                .insert(logical_id.0.clone(), cached_entry);
            return Ok(record.to_sandbox_info(true));
        }

        // Ephemeral Isolated/Builder Sandbox: zero Volume writes (`ADR-0018`).
        self.live_cache
            .lock()
            .await
            .insert(logical_id.0.clone(), cached_entry);
        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".into(), "true".into());
        labels.insert("dev.offrig.kind".into(), req.kind.as_label().into());
        labels.insert("dev.offrig.modal.sandbox_id".into(), modal_sb_id);
        labels.insert(
            "dev.offrig.modal.runtime".into(),
            self.config.runtime.as_str().into(),
        );
        Ok(SandboxInfo {
            id: logical_id.clone(),
            name: logical_id.0,
            kind: req.kind,
            state: SandboxState::Running,
            env_hash: req.snapshot.env_hash.clone(),
            lock_hash: req.lock_hash.clone(),
            applied_lock_hash: None,
            worktree_hash: req.worktree_hash.clone(),
            worktree_path: Some(req.worktree_path.clone()),
            repo_id: Some(req.repo_id.clone()),
            image: Some(req.snapshot.tag.clone()),
            image_id: Some(req.snapshot.id.0.clone()),
            arch: Some(req.snapshot.arch),
            created_at: Some(created_at),
            resources: req.resources.clone(),
            docker_mode: effective_docker_mode,
            labels,
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let reconciled = self.reconcile_sandbox(id).await?;
        let (record, unattended_ctx) = match reconciled.state {
            ReconciledSandboxState::NotFound => {
                return Err(ProviderError::SandboxNotFound(id.0.clone()));
            }
            ReconciledSandboxState::LiveEphemeral { .. } => return Ok(()),
            ReconciledSandboxState::ColdUnbootstrapped {
                mut record,
                live_modal_id,
                catalog_drift,
            }
            | ReconciledSandboxState::Running {
                mut record,
                live_modal_id,
                catalog_drift,
                ..
            } => {
                if catalog_drift {
                    record.mark_running(live_modal_id);
                    self.write_catalog_record(&record).await?;
                }
                return Ok(());
            }
            ReconciledSandboxState::Stopped { record } => (record, None),
            ReconciledSandboxState::UnattendedExit {
                record,
                exited_modal_id,
                observed_status,
            } => (record, Some((exited_modal_id, observed_status))),
        };

        let (modal_sb_id, tcr, docker_mode) = match self
            .launch_persistent_modal_sandbox(&record, &record.resources)
            .await
        {
            Ok(launched) => launched,
            Err(launch_err) => {
                // If we entered from UnattendedExit and launch failed (e.g. expired image),
                // heal the stale `running` catalog record to `stopped` + sticky warning so
                // catalog does not contradict Modal.
                if let Some((exited_modal_id, observed_status)) = unattended_ctx {
                    let _ = self
                        .reconcile_unattended_exit_record(
                            record,
                            exited_modal_id.as_deref(),
                            observed_status.as_ref(),
                            false,
                        )
                        .await;
                }
                return Err(launch_err);
            }
        };

        let mut running = record;
        running.mark_running(modal_sb_id.clone());
        if let Err(err) = self.write_catalog_record(&running).await {
            return Err(self
                .rollback_created_sandbox(&running.id, &modal_sb_id, err)
                .await);
        }

        self.live_cache.lock().await.insert(
            running.id.clone(),
            CachedLiveSandbox {
                modal_sandbox_id: modal_sb_id,
                tcr,
                docker_mode,
                idle_minutes: running.idle_minutes,
                hold_cap_minutes: running.hold_cap_minutes,
                bootstrap_state: WorkerBootstrapState::ColdUnbootstrapped,
            },
        );
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let _ = self.stop_sandbox_inner(id, StopMode::Explicit).await?;
        Ok(())
    }

    fn uses_client_idle_stop(&self) -> bool {
        true
    }

    async fn stop_sandbox_on_idle(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let _ = self.stop_sandbox_inner(id, StopMode::AutomatedIdle).await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let reconciled = self.reconcile_sandbox(id).await?;
        let mut existed = false;
        let mut to_terminate: Vec<String> = Vec::new();
        let mut push_unique = |mid: String| {
            if !mid.is_empty() && !to_terminate.iter().any(|existing| existing == &mid) {
                to_terminate.push(mid);
            }
        };

        if let Some(evicted) = reconciled.evicted_modal_id {
            existed = true;
            push_unique(evicted);
        }
        if let Some(cached) = self.live_cache.lock().await.remove(&id.0) {
            existed = true;
            push_unique(cached.modal_sandbox_id);
        }

        let catalog_record = match reconciled.state {
            ReconciledSandboxState::NotFound => None,
            ReconciledSandboxState::LiveEphemeral { live_modal_id, .. } => {
                existed = true;
                push_unique(live_modal_id);
                None
            }
            ReconciledSandboxState::ColdUnbootstrapped {
                record,
                live_modal_id,
                ..
            }
            | ReconciledSandboxState::Running {
                record,
                live_modal_id,
                ..
            } => {
                existed = true;
                push_unique(live_modal_id);
                if let Some(ref mid) = record.modal_sandbox_id {
                    push_unique(mid.clone());
                }
                Some(record)
            }
            ReconciledSandboxState::Stopped { record } => {
                existed = true;
                Some(record)
            }
            ReconciledSandboxState::UnattendedExit {
                record,
                exited_modal_id,
                ..
            } => {
                existed = true;
                if let Some(mid) = exited_modal_id {
                    push_unique(mid);
                }
                if let Some(ref mid) = record.modal_sandbox_id {
                    push_unique(mid.clone());
                }
                Some(record)
            }
        };

        // Terminate every live/recorded Modal Sandbox ID first; propagate non-NotFound errors
        // before removing the catalog record so we never orphan a running billed Sandbox.
        for mid in to_terminate {
            match self.control.sandbox_terminate(&mid).await {
                Ok(()) => {}
                Err(st) if st.code() == Code::NotFound => {}
                Err(st) => return Err(self.map_grpc_err("SandboxTerminate", st)),
            }
        }

        self.bootstrap_locks.lock().await.remove(&id.0);

        if let Some(rec) = catalog_record {
            self.remove_catalog_record(&id.0).await?;
            if let Some(old_img) = rec.superseded_private_layer2_image(None) {
                self.best_effort_delete_unreferenced_image(&old_img).await;
            }
        }

        if !existed {
            return Err(ProviderError::SandboxNotFound(id.0.clone()));
        }
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        validate_modal_resources(resources)?;

        let reconciled = self.reconcile_sandbox(id).await?;
        match reconciled.state {
            ReconciledSandboxState::NotFound | ReconciledSandboxState::LiveEphemeral { .. } => {
                Err(ProviderError::SandboxNotFound(id.0.clone()))
            }
            ReconciledSandboxState::Stopped { mut record } => {
                record.resources = record.resources.merged_with(resources);
                self.write_catalog_record(&record).await?;
                Ok(record.to_sandbox_info(false))
            }
            ReconciledSandboxState::UnattendedExit {
                mut record,
                exited_modal_id,
                observed_status,
            } => {
                let fetched_status = if observed_status.is_none() {
                    match exited_modal_id.as_deref() {
                        Some(mid) if !mid.is_empty() => self.fetch_modal_sandbox_status(mid).await,
                        _ => None,
                    }
                } else {
                    None
                };
                record.mark_unattended_exit(observed_status.as_ref().or(fetched_status.as_ref()));
                record.resources = record.resources.merged_with(resources);
                self.write_catalog_record(&record).await?;
                Ok(record.to_sandbox_info(false))
            }
            ReconciledSandboxState::ColdUnbootstrapped { record, .. }
            | ReconciledSandboxState::Running { record, .. } => {
                let updated = record.resources.merged_with(resources);

                // Step 1: explicit fail-closed secret-scan + Layer-2 snapshot + terminate.
                // Keeps original running Sandbox intact on any probe, secret-scan, snapshot,
                // catalog, or terminate failure. Previous `record.resources` remain persisted
                // in `stopped_record` until the resized Sandbox is launched and committed.
                let stopped_record = match self.stop_sandbox_inner(id, StopMode::Explicit).await? {
                    StopOutcome::StoppedActivePersistent(rec) => *rec,
                    StopOutcome::ReconciledStoppedPersistent(mut rec) => {
                        // The Sandbox was already stopped or exited unattended between the initial
                        // reconcile and `stop_sandbox_inner`: update resources on the stopped
                        // catalog record without launching a resized Sandbox and without wiping
                        // any sticky unattended-exit warning.
                        rec.resources = rec.resources.merged_with(resources);
                        self.write_catalog_record(&rec).await?;
                        return Ok(rec.to_sandbox_info(false));
                    }
                    StopOutcome::StoppedEphemeral | StopOutcome::AbortedKeepRunning => {
                        return Err(ProviderError::SandboxNotFound(id.0.clone()));
                    }
                };

                // Step 2: launch resized Sandbox with `updated` resources from `stopped_record`'s
                // latest image; on launch failure, deterministically roll back to previous resources.
                let (new_mid, new_tcr, docker_mode) = match self
                    .launch_persistent_modal_sandbox(&stopped_record, &updated)
                    .await
                {
                    Ok(launched) => launched,
                    Err(resize_err) => {
                        return Err(self
                            .rollback_failed_live_resize(&stopped_record, resize_err)
                            .await);
                    }
                };

                // Step 3: commit updated catalog record; on failure, terminate newly created
                // resized Sandbox so zero orphaned compute remains and catalog stays cleanly
                // Stopped with previous resources and preserved Layer-2 snapshot.
                let mut resized_rec = stopped_record;
                resized_rec.resources = updated;
                resized_rec.mark_running(new_mid.clone());
                if let Err(cat_err) = self.write_catalog_record(&resized_rec).await {
                    return Err(self
                        .rollback_created_sandbox(&resized_rec.id, &new_mid, cat_err)
                        .await);
                }

                self.live_cache.lock().await.insert(
                    resized_rec.id.clone(),
                    CachedLiveSandbox {
                        modal_sandbox_id: new_mid,
                        tcr: new_tcr,
                        docker_mode,
                        idle_minutes: resized_rec.idle_minutes,
                        hold_cap_minutes: resized_rec.hold_cap_minutes,
                        bootstrap_state: WorkerBootstrapState::ColdUnbootstrapped,
                    },
                );
                Ok(resized_rec.to_sandbox_info(true))
            }
        }
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let wants_persistent = filter.kind.is_none() || filter.kind == Some(SandboxKind::Sandbox);
        let wants_ephemeral = match filter.kind {
            Some(SandboxKind::Isolated | SandboxKind::Builder) => true,
            Some(SandboxKind::Sandbox) => false,
            None => filter.include_ephemeral,
        };

        let live_list = self.list_live_modal_sandboxes().await?;
        let mut live_by_name: HashMap<String, ModalSandboxInfo> = HashMap::new();
        for sb in live_list {
            if is_managed_live_sandbox(&tags_to_map(&sb.tags)) {
                let key = if sb.name.is_empty() {
                    sb.id.clone()
                } else {
                    sb.name.clone()
                };
                let is_non_terminal = sb.status.as_ref().is_none_or(|st| !st.is_terminal);
                match live_by_name.get(&key) {
                    Some(existing)
                        if existing.status.as_ref().is_none_or(|st| !st.is_terminal)
                            && !is_non_terminal => {}
                    _ => {
                        live_by_name.insert(key, sb);
                    }
                }
            }
        }

        let mut out: Vec<SandboxInfo> = Vec::new();
        let mut seen_ids = std::collections::HashSet::<String>::new();

        if wants_persistent {
            // O(1) single-file fast path when `filter.worktree_hash` is a full >=12-char hash (`ADR-0018`).
            let records = if let Some(ref wt) = filter.worktree_hash
                && wt.len() >= 12
            {
                let id = persistent_sandbox_id(wt);
                match self.read_catalog_record(&id.0).await? {
                    Some(rec) => vec![rec],
                    None => Vec::new(),
                }
            } else {
                self.list_all_catalog_records().await?
            };

            for rec in records {
                let logical_id = rec.id.clone();
                let live_obs =
                    LiveModalObservation::from_modal_info(live_by_name.get(&logical_id).cloned());
                let reconciled = self
                    .reconcile_sandbox_with_observation(&logical_id, Some(rec), live_obs)
                    .await;
                seen_ids.insert(logical_id);

                match reconciled.state {
                    ReconciledSandboxState::ColdUnbootstrapped {
                        mut record,
                        live_modal_id,
                        catalog_drift,
                    }
                    | ReconciledSandboxState::Running {
                        mut record,
                        live_modal_id,
                        catalog_drift,
                        ..
                    } => {
                        if catalog_drift {
                            record.mark_running(live_modal_id);
                            let _ = self.write_catalog_record(&record).await;
                        }
                        out.push(record.to_sandbox_info(true));
                    }
                    ReconciledSandboxState::Stopped { record } => {
                        out.push(record.to_sandbox_info(false));
                    }
                    ReconciledSandboxState::UnattendedExit {
                        record,
                        exited_modal_id,
                        observed_status,
                    } => {
                        let healed = self
                            .reconcile_unattended_exit_record(
                                record,
                                exited_modal_id.as_deref(),
                                observed_status.as_ref(),
                                false,
                            )
                            .await?;
                        out.push(healed.to_sandbox_info(false));
                    }
                    ReconciledSandboxState::NotFound
                    | ReconciledSandboxState::LiveEphemeral { .. } => {}
                }
            }
        }

        if wants_ephemeral {
            for (name, live) in live_by_name {
                if seen_ids.contains(&name) {
                    continue;
                }
                let reconciled = self
                    .reconcile_sandbox_with_observation(
                        &name,
                        None,
                        LiveModalObservation::from_modal_info(Some(live)),
                    )
                    .await;
                if let ReconciledSandboxState::LiveEphemeral { info: Some(sb), .. } =
                    reconciled.state
                    && let Some(info) = live_modal_sandbox_to_info(&sb)
                {
                    out.push(info);
                }
            }
        }

        // Apply `#39` filter invariants uniformly.
        out.retain(|sb| {
            let kind_ok = if let Some(want_kind) = filter.kind {
                sb.kind == want_kind
            } else if filter.include_ephemeral {
                true
            } else {
                sb.kind == SandboxKind::Sandbox
            };
            if !kind_ok {
                return false;
            }
            if let Some(ref want_wt) = filter.worktree_hash
                && !hash_prefix_matches(&sb.worktree_hash, want_wt)
            {
                return false;
            }
            if let Some(ref want_repo) = filter.repo_id {
                match sb.repo_id.as_deref() {
                    Some(r) if repo_id_matches(r, want_repo) => {}
                    _ => return false,
                }
            }
            true
        });

        out.sort_by(|a, b| a.id.0.cmp(&b.id.0));
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let sidecar = self.locate_worker_sidecar()?;
        let was_cached = self.live_cache.lock().await.contains_key(&id.0);
        let mut live = match self.resolve_live_sandbox_opt(id, false).await? {
            Some(l) => l,
            None => return Err(self.stopped_or_not_found_error(id).await),
        };
        let mut warm_cmd = Self::build_warm_worker_cmd(&sidecar.fingerprint, live.docker_mode);

        // 1-RTT warm path (refreshing live_cache once if a cached TCR handle went stale).
        let first_attempt = match live
            .tcr
            .open_worker_duplex(
                warm_cmd.clone(),
                WORKER_READY_MARKER,
                self.limits.stdin_mode,
                self.limits.sandbox,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(err) if was_cached && Self::should_retry_stale_live(&err) => {
                self.live_cache.lock().await.remove(&id.0);
                let Some(refreshed) = self.resolve_live_sandbox_opt(id, true).await? else {
                    return Err(self.stopped_or_not_found_error(id).await);
                };
                live = refreshed;
                warm_cmd = Self::build_warm_worker_cmd(&sidecar.fingerprint, live.docker_mode);
                live.tcr
                    .open_worker_duplex(
                        warm_cmd.clone(),
                        WORKER_READY_MARKER,
                        self.limits.stdin_mode,
                        self.limits.sandbox,
                    )
                    .await?
            }
            Err(err) => return Err(err),
        };

        match first_attempt {
            WorkerDuplexOutcome::Ready(stream) => {
                self.mark_cached_bootstrapped(&id.0, &live.modal_sandbox_id)
                    .await;
                return Ok(Box::pin(stream));
            }
            WorkerDuplexOutcome::ExitedBeforeReady { exit_code: 42, .. } => {
                // Cold or version-mismatched worker: serialize bootstrap per Sandbox.
                let lock = self.bootstrap_lock_for(&id.0).await;
                let _guard = lock.lock().await;
                self.cold_bootstrap_worker(&live, &sidecar).await?;
                self.mark_cached_bootstrapped(&id.0, &live.modal_sandbox_id)
                    .await;
            }
            WorkerDuplexOutcome::ExitedBeforeReady { exit_code, stderr } => {
                return Err(ProviderError::WorkerSidecar(format!(
                    "Modal worker failed to start (exit {exit_code}){}",
                    if stderr.is_empty() {
                        String::new()
                    } else {
                        format!(": {stderr}")
                    }
                )));
            }
        }

        // Retry warm path once after cold bootstrap.
        match live
            .tcr
            .open_worker_duplex(
                warm_cmd,
                WORKER_READY_MARKER,
                self.limits.stdin_mode,
                self.limits.sandbox,
            )
            .await?
        {
            WorkerDuplexOutcome::Ready(stream) => {
                self.mark_cached_bootstrapped(&id.0, &live.modal_sandbox_id)
                    .await;
                Ok(Box::pin(stream))
            }
            WorkerDuplexOutcome::ExitedBeforeReady { exit_code, stderr } => {
                Err(ProviderError::WorkerSidecar(format!(
                    "Modal worker failed after bootstrap (exit {exit_code}){}",
                    if stderr.is_empty() {
                        String::new()
                    } else {
                        format!(": {stderr}")
                    }
                )))
            }
        }
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_modal_saved_snapshot_name(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_validation_rejects_disk_mib_and_enforces_starter_bounds() {
        assert!(validate_modal_resources(&ResourceSpec::default()).is_ok());
        assert!(
            validate_modal_resources(&ResourceSpec {
                cpu: Some(64),
                memory_mib: Some(344_064),
                disk_mib: None,
            })
            .is_ok()
        );

        let disk_err = validate_modal_resources(&ResourceSpec {
            disk_mib: Some(10_240),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(disk_err, ProviderError::InvalidResource(_)));
        assert!(disk_err.to_string().contains("512 GiB"));

        let cpu_err = validate_modal_resources(&ResourceSpec {
            cpu: Some(65),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(cpu_err, ProviderError::InvalidResource(_)));

        let mem_err = validate_modal_resources(&ResourceSpec {
            memory_mib: Some(344_065),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(mem_err, ProviderError::InvalidResource(_)));
    }

    #[test]
    fn cpu_maps_1_to_1_and_omitted_resources_enable_elastic_bursting() {
        // Omitted cpu + memory + no gpu -> None (Modal elastic bursting).
        assert!(build_modal_proto_resources(&ResourceSpec::default(), &[]).is_none());

        // Explicit cpu=2, memory_mib=4096 -> 2000 mCPU (1:1 live-verified nproc) and 4096 MiB pinned.
        let r = build_modal_proto_resources(
            &ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(4096),
                disk_mib: None,
            },
            &[],
        )
        .unwrap();
        assert_eq!(r.milli_cpu, 2000);
        assert_eq!(r.milli_cpu_max, 2000);
        assert_eq!(r.memory_mb, 4096);
        assert_eq!(r.memory_mb_max, 4096);
        assert!(r.gpu_config.is_none());
    }

    #[test]
    fn idle_timeout_backstop_adds_two_minutes_and_zero_disables() {
        assert_eq!(ModalProvider::compute_modal_idle_timeout_secs(0), None);
        assert_eq!(ModalProvider::compute_modal_idle_timeout_secs(5), Some(420));
        assert_eq!(
            ModalProvider::compute_modal_idle_timeout_secs(1440),
            Some(86_400)
        );
    }
}
