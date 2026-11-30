pub mod base_image;
pub mod docker;
pub mod fake;
pub mod sidecar;
pub mod ssh;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{DockerMode, RigConfig, RigProviderConfig};
use crate::error::OffrigError;
use crate::provider::docker::{DockerProvider, LocalDockerTransport};
use crate::provider::ssh::SshDockerTransport;
pub use crate::provider::ssh::{
    RemoteSocketProbeResult, check_ssh_binary, check_ssh_connectivity,
    probe_remote_ssh_socket_candidates, probe_ssh_socket_tunnel, resolve_ssh_bin,
    ssh_probe_timeout,
};

/// Type-erased bidirectional byte stream returned by `Provider::open_worker_stream`.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Pin<Box<dyn AsyncStream>>;

/// Errors emitted across the `Provider` and `DockerTransport` seams.
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("unsupported operation on Provider `{provider}`: {operation}")]
    Unsupported {
        provider: &'static str,
        operation: &'static str,
    },

    #[error("Provider daemon unreachable: {0}")]
    DaemonUnreachable(String),

    #[error("Provider transport error: {0}")]
    Transport(String),

    #[error("{limit} timeout exceeded after {timeout_secs}s; raise it via {env_var}")]
    Timeout {
        limit: &'static str,
        timeout_secs: u64,
        env_var: &'static str,
    },

    #[error("invalid environment variable {env_var}={value:?}: {reason}")]
    InvalidEnv {
        env_var: &'static str,
        value: String,
        reason: String,
    },

    #[error("invalid resource specification: {0}")]
    InvalidResource(String),

    #[error("Base Snapshot build failed: {0}")]
    ImageBuild(String),

    #[error("Worker sidecar error: {0}")]
    WorkerSidecar(String),

    #[error("Sandbox `{0}` not found")]
    SandboxNotFound(String),

    #[error("Snapshot `{0}` not found")]
    SnapshotNotFound(String),

    #[error("Snapshot `{0}` is currently in use by a Sandbox")]
    SnapshotInUse(String),

    #[error("Provider error: {0}")]
    Other(String),
}

impl ProviderError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Unsupported { .. } => "provider_unsupported",
            Self::DaemonUnreachable(_) => "daemon_unreachable",
            Self::Transport(_) => "transport_error",
            Self::Timeout { .. } => "timeout",
            Self::InvalidEnv { .. } => "invalid_env",
            Self::InvalidResource(_) => "invalid_resource",
            Self::ImageBuild(_) => "image_build_failed",
            Self::WorkerSidecar(_) => "worker_sidecar_error",
            Self::SandboxNotFound(_) => "sandbox_not_found",
            Self::SnapshotNotFound(_) => "snapshot_not_found",
            Self::SnapshotInUse(_) => "snapshot_in_use",
            Self::Other(_) => "provider_error",
        }
    }
}

/// Target Linux CPU architecture reported by a **Rig**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub fn musl_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-musl",
            Self::Aarch64 => "aarch64-unknown-linux-musl",
        }
    }
}

/// Container daemon implementation reported by a Docker-compatible **Rig**.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntimeKind {
    Docker,
    Podman,
    #[default]
    Unknown,
}

impl ContainerRuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RigCapabilities {
    pub arch: TargetArch,
    pub runtime_kind: ContainerRuntimeKind,
    pub runtime_version: Option<String>,
    pub rootless: Option<bool>,
    pub supports_dind: bool,
    pub supports_host_docker: bool,
    pub supports_resize: bool,
    pub supports_live_snapshot: bool,
    pub max_cpu: Option<u32>,
    pub max_memory_mib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SnapshotId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SandboxId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    Base,
    BaseIntermediate,
    Deps,
    Saved,
}

impl SnapshotKind {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::BaseIntermediate => "base_intermediate",
            Self::Deps => "deps",
            Self::Saved => "saved",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "base" => Some(Self::Base),
            "base_intermediate" => Some(Self::BaseIntermediate),
            "deps" => Some(Self::Deps),
            "saved" => Some(Self::Saved),
            _ => None,
        }
    }
}

/// Strategy describing how a Layer-0 **Base Snapshot** should be built (`ADR-0010`, `ADR-0012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseSnapshotBuild {
    /// Zero-customization curated Ubuntu 24.04 glibc base image (`docker = "off"` only).
    CuratedDefault { dockerfile: String },
    /// Curated Ubuntu 24.04 base image + optional Docker layer + repo customizations layered `FROM` it.
    CuratedDerived {
        base_dockerfile: String,
        base_env_hash: String,
        docker_mode: DockerMode,
        packages: Vec<String>,
        mise_files: Vec<(String, Vec<u8>)>,
        setup: Option<String>,
    },
    /// Custom `env.image` wrapped with offrig paths, cache env, optional Docker/packages/mise/setup,
    /// preserving the base image's declared `USER`.
    CustomImage {
        image: String,
        docker_mode: DockerMode,
        packages: Vec<String>,
        mise_files: Vec<(String, Vec<u8>)>,
        setup: Option<String>,
    },
    /// Custom `env.dockerfile` built with the **Worktree** root as context (honoring
    /// `.dockerignore`) into cached `offrig/base-raw:<arch>-<raw12>`, then wrapped
    /// preserving the built image's declared `USER`.
    CustomDockerfile {
        worktree_root: PathBuf,
        dockerfile_rel_path: String,
        raw_hash: String,
        docker_mode: DockerMode,
        packages: Vec<String>,
        mise_files: Vec<(String, Vec<u8>)>,
        setup: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseSnapshotSpec {
    pub arch: TargetArch,
    pub env_hash: String,
    pub build: BaseSnapshotBuild,
    pub force_rebuild: bool,
    pub no_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    pub id: SnapshotId,
    pub tag: String,
    pub env_hash: String,
    pub arch: TargetArch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub kind: SnapshotKind,
    pub name: Option<String>,
    pub env_hash: String,
    pub repo: Option<String>,
    pub lock_hash: Option<String>,
    pub arch: TargetArch,
    pub source_sandbox: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotFilter {
    pub kind: Option<SnapshotKind>,
    pub env_hash: Option<String>,
    pub repo: Option<String>,
    pub lock_hash: Option<String>,
    pub arch: Option<TargetArch>,
    pub include_intermediate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotInfo {
    pub id: SnapshotId,
    pub tag: String,
    pub kind: SnapshotKind,
    pub name: Option<String>,
    pub env_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_env_hash: Option<String>,
    pub repo: Option<String>,
    pub lock_hash: Option<String>,
    pub arch: Option<TargetArch>,
    pub created_at: Option<String>,
    pub size_bytes: Option<u64>,
    pub source_sandbox: Option<String>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResourceSpec {
    pub cpu: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxKind {
    #[default]
    Sandbox,
    Isolated,
    Builder,
}

impl SandboxKind {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Isolated => "isolated",
            Self::Builder => "builder",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "sandbox" => Some(Self::Sandbox),
            "isolated" => Some(Self::Isolated),
            "builder" => Some(Self::Builder),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSandboxReq {
    pub kind: SandboxKind,
    pub snapshot: SnapshotRef,
    pub worktree_hash: String,
    pub worktree_path: String,
    pub repo_id: String,
    pub repo_slug: String,
    pub lock_hash: String,
    pub resources: ResourceSpec,
    pub docker_mode: DockerMode,
    pub allow_host_docker: bool,
    pub quiet_warnings: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxFilter {
    pub kind: Option<SandboxKind>,
    pub worktree_hash: Option<String>,
    pub repo_id: Option<String>,
    pub include_ephemeral: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Created,
    Running,
    Stopped,
    Other(String),
}

impl SandboxState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Other(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxInfo {
    pub id: SandboxId,
    pub name: String,
    pub kind: SandboxKind,
    pub state: SandboxState,
    pub env_hash: String,
    pub lock_hash: String,
    pub applied_lock_hash: Option<String>,
    pub worktree_hash: String,
    pub worktree_path: Option<String>,
    pub repo_id: Option<String>,
    pub image: Option<String>,
    pub image_id: Option<String>,
    pub arch: Option<TargetArch>,
    pub created_at: Option<String>,
    pub resources: ResourceSpec,
    pub docker_mode: DockerMode,
    pub labels: BTreeMap<String, String>,
}

impl SandboxInfo {
    /// Returns the effective applied `lock_hash` (`applied_lock_hash` if recorded,
    /// otherwise the Sandbox's `lock_hash` if non-empty).
    pub fn effective_lock_hash(&self) -> Option<&str> {
        if let Some(ref applied) = self.applied_lock_hash
            && !applied.is_empty()
        {
            return Some(applied.as_str());
        }
        (!self.lock_hash.is_empty()).then_some(self.lock_hash.as_str())
    }
}

/// Narrow Provider seam hiding host-pool (`local`/`ssh`) vs. hosted-sandbox (`daytona`)
/// implementations (`docs/architecture/providers-and-snapshots.md`).
#[async_trait]
pub trait Provider: Send + Sync {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError>;

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError>;
    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError>;
    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError>;
    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError>;

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError>;
    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError>;
    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError>;
    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError>;
    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError>;
    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError>;

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError>;

    /// Optional provider-specific command hint shown when a persistent **Sandbox**
    /// drifted from the current **Base Snapshot**.
    fn recreate_hint(&self, _sandbox: &SandboxInfo) -> Option<String> {
        Some("offrig sandbox reset".to_string())
    }
}

/// Shared resource bounds validator used by both `DockerProvider` and `FakeProvider`.
pub fn validate_resource_spec(
    provider_name: &str,
    caps: &RigCapabilities,
    resources: &ResourceSpec,
    reject_disk: bool,
) -> Result<(), ProviderError> {
    if reject_disk && resources.disk_mib.is_some() {
        return Err(ProviderError::InvalidResource(format!(
            "{provider_name} does not support resizing `disk_mib` (no portable live rootfs quota resize)"
        )));
    }
    if let Some(cpu) = resources.cpu {
        if cpu < 1 {
            return Err(ProviderError::InvalidResource(
                "`cpu` must be at least 1".to_string(),
            ));
        }
        if let Some(max_cpu) = caps.max_cpu
            && cpu > max_cpu
        {
            return Err(ProviderError::InvalidResource(format!(
                "requested `cpu = {cpu}` exceeds host capacity (`max_cpu = {max_cpu}`)"
            )));
        }
    }
    if let Some(mem) = resources.memory_mib {
        if mem < crate::config::MIN_MEMORY_MIB {
            return Err(ProviderError::InvalidResource(format!(
                "`memory_mib` must be at least {} MiB",
                crate::config::MIN_MEMORY_MIB
            )));
        }
        if let Some(max_mem) = caps.max_memory_mib
            && mem > max_mem
        {
            return Err(ProviderError::InvalidResource(format!(
                "requested `memory_mib = {mem}` exceeds host capacity (`max_memory_mib = {max_mem}` MiB)"
            )));
        }
    }
    Ok(())
}

/// Transport seam behind `DockerProvider` (`local` Unix/HTTP socket in M1/M2;
/// OpenSSH `-W` socket tunnel in M4a).
#[async_trait]
pub trait DockerTransport: Send + Sync {
    async fn connect(&self, timeout: Duration) -> Result<bollard::Docker, ProviderError>;
    fn endpoint_description(&self) -> String;
    fn is_local(&self) -> bool;

    /// Path of the container-daemon Unix socket on the host (used when bind-mounting
    /// `<host_sock>:/run/offrig/host-docker.sock` for `docker = "host"`). Returns `None`
    /// for HTTP/TCP `DOCKER_HOST` transports.
    fn host_docker_socket_path(&self) -> Option<String> {
        None
    }

    /// Most recent transport-level diagnostic (such as captured SSH stderr + hint).
    fn last_transport_diagnostic(&self) -> Option<String> {
        None
    }
}

/// Shared factory helper constructing the appropriate `Provider` for a resolved **Rig**,
/// used by CLI management commands, `--no-daemon`, `offrig rig status|doctor`, and the
/// **Local daemon**'s `DefaultProviderFactory`.
pub async fn build_provider_for_rig(
    rig: &RigConfig,
    docker_host_env: Option<&str>,
) -> Result<Arc<dyn Provider>, OffrigError> {
    build_provider_for_rig_with_ssh_bin(rig, docker_host_env, None).await
}

/// Variant of [`build_provider_for_rig`] accepting an explicit `ssh` binary override
/// (keeping `DockerProvider`/`LocalDockerTransport`/`SshDockerTransport` encapsulated
/// behind the `provider` seam).
pub async fn build_provider_for_rig_with_ssh_bin(
    rig: &RigConfig,
    docker_host_env: Option<&str>,
    ssh_bin: Option<&str>,
) -> Result<Arc<dyn Provider>, OffrigError> {
    match &rig.provider {
        RigProviderConfig::Local { socket } => {
            let transport = Arc::new(
                LocalDockerTransport::discover_for_rig(socket.as_deref(), docker_host_env).await?,
            );
            let provider = DockerProvider::new(transport)?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::Ssh { host, socket } => {
            let transport = match ssh_bin {
                Some(bin) => Arc::new(SshDockerTransport::with_ssh_bin(
                    host.clone(),
                    socket.clone(),
                    bin.to_string(),
                    None,
                )),
                None => Arc::new(SshDockerTransport::new(host.clone(), socket.clone())),
            };
            let provider = DockerProvider::new(transport)?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::Daytona { .. } => Err(OffrigError::Config(format!(
            "Rig `{}` uses provider `daytona`, which is not implemented yet \
             (DaytonaProvider lands in M4b)",
            rig.name
        ))),
    }
}
