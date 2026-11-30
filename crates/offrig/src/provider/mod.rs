pub mod base_image;
pub mod docker;
pub mod fake;
pub mod sidecar;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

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

    #[error("Docker daemon unreachable: {0}")]
    DaemonUnreachable(String),

    #[error("Docker/Provider transport error: {0}")]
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

    #[error("Base Snapshot build failed: {0}")]
    ImageBuild(String),

    #[error("Worker sidecar error: {0}")]
    WorkerSidecar(String),

    #[error("Sandbox `{0}` not found")]
    SandboxNotFound(String),

    #[error("Snapshot `{0}` not found")]
    SnapshotNotFound(String),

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
            Self::ImageBuild(_) => "image_build_failed",
            Self::WorkerSidecar(_) => "worker_sidecar_error",
            Self::SandboxNotFound(_) => "sandbox_not_found",
            Self::SnapshotNotFound(_) => "snapshot_not_found",
            Self::Other(_) => "provider_error",
        }
    }
}

/// Target Linux CPU architecture reported by a **Rig**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RigCapabilities {
    pub arch: TargetArch,
    pub supports_dind: bool,
    pub supports_host_docker: bool,
    pub supports_resize: bool,
    pub supports_live_snapshot: bool,
    pub max_cpu: Option<u32>,
    pub max_memory_mib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SandboxId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Base,
    Deps,
    Saved,
}

impl SnapshotKind {
    pub fn as_label(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Deps => "deps",
            Self::Saved => "saved",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "base" => Some(Self::Base),
            "deps" => Some(Self::Deps),
            "saved" => Some(Self::Saved),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseSnapshotSpec {
    pub arch: TargetArch,
    pub env_hash: String,
    pub dockerfile: String,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotFilter {
    pub kind: Option<SnapshotKind>,
    pub env_hash: Option<String>,
    pub arch: Option<TargetArch>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub id: SnapshotId,
    pub tag: String,
    pub kind: SnapshotKind,
    pub env_hash: String,
    pub arch: Option<TargetArch>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceSpec {
    pub cpu: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSandboxReq {
    pub snapshot: SnapshotRef,
    pub worktree_hash: String,
    pub worktree_path: String,
    pub repo_slug: String,
    pub lock_hash: String,
    pub resources: ResourceSpec,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxFilter {
    pub worktree_hash: Option<String>,
    pub repo_slug: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxState {
    Created,
    Running,
    Stopped,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxInfo {
    pub id: SandboxId,
    pub name: String,
    pub state: SandboxState,
    pub env_hash: String,
    pub worktree_hash: String,
    pub arch: Option<TargetArch>,
    pub labels: BTreeMap<String, String>,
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
    /// drifted from the current **Base Snapshot** (replaced by `offrig sandbox reset` in M2).
    fn recreate_hint(&self, _sandbox: &SandboxInfo) -> Option<String> {
        None
    }
}

/// Transport seam behind `DockerProvider` (`local` Unix/HTTP socket in M1;
/// OpenSSH `-W` socket tunnel in M4a).
#[async_trait]
pub trait DockerTransport: Send + Sync {
    async fn connect(&self, timeout: Duration) -> Result<bollard::Docker, ProviderError>;
    fn endpoint_description(&self) -> String;
    fn is_local(&self) -> bool;
}
