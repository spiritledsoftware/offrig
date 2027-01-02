pub mod base_image;
pub mod boat;
pub mod cloudflare;
pub mod daytona;
pub mod docker;
pub mod e2b;
pub mod e2b_connect;
pub mod fake;
pub mod instavm;
pub mod modal;
pub mod sidecar;
pub mod sprites;
pub mod ssh;
pub mod vercel;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{
    DEFAULT_CLOUDFLARE_DISK_MIB, DEFAULT_MODAL_APP, DEFAULT_VERCEL_SNAPSHOT_EXPIRATION_DAYS,
    DockerMode, ENV_BOAT_API_URL, ENV_BOAT_ORG, ENV_DAYTONA_API_URL, ENV_DAYTONA_TARGET,
    ENV_E2B_API_URL, ENV_E2B_DOMAIN, ENV_E2B_SANDBOX_URL, ENV_INSTAVM_API_URL,
    ENV_INSTAVM_SSH_HOST, ENV_MODAL_CONFIG_PATH, ENV_MODAL_ENVIRONMENT, ENV_MODAL_PROFILE,
    ENV_MODAL_SERVER_URL, ENV_SPRITES_API_URL, ENV_VERCEL_API_URL, ENV_VERCEL_PROJECT_ID,
    ENV_VERCEL_PROJECT_ID_FALLBACK, ENV_VERCEL_TEAM_ID, ENV_VERCEL_TEAM_ID_FALLBACK, RigConfig,
    RigProviderConfig,
};
use crate::error::OffrigError;
use crate::provider::boat::{BoatProvider, BoatProviderConfig};
use crate::provider::cloudflare::{CloudflareProvider, CloudflareProviderConfig};
use crate::provider::daytona::{DaytonaProvider, DaytonaProviderConfig};
use crate::provider::docker::{DockerProvider, LocalDockerTransport};
use crate::provider::e2b::{E2bProvider, E2bProviderConfig};
use crate::provider::instavm::{InstaVmProvider, InstaVmProviderConfig};
use crate::provider::modal::auth::{
    ModalAuthInput, resolve_modal_auth, resolve_modal_auth_with_env,
};
use crate::provider::modal::{ModalProvider, ModalProviderConfig};
use crate::provider::sprites::{SpritesProvider, SpritesProviderConfig};
use crate::provider::ssh::SshDockerTransport;
pub use crate::provider::ssh::{
    RemoteSocketProbeResult, check_ssh_binary, check_ssh_connectivity, check_ssh_keygen_binary,
    probe_remote_ssh_socket_candidates, probe_ssh_socket_tunnel, resolve_ssh_bin,
    resolve_ssh_keygen_bin, ssh_probe_timeout,
};
use crate::provider::vercel::{VercelProvider, VercelProviderConfig};
use crate::secrets::{
    LocalSecretResolver, SecretResolver, SecretValue, effective_boat_api_key_source,
    effective_cloudflare_token_source, effective_daytona_api_key_source,
    effective_e2b_api_key_source, effective_instavm_api_key_source, effective_sprites_token_source,
    resolve_effective_vercel_token_source,
};

static RUSTLS_PROVIDER_INIT: Once = Once::new();

/// Install `ring` as the process-wide `rustls` crypto provider once.
///
/// Required because `reqwest` is built with `rustls-no-provider` so we avoid
/// compiling a duplicate `aws-lc-sys` stack alongside `ring`.
pub fn ensure_rustls_crypto_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        // `rustls` 0.23.48 deprecated `ring::default_provider` for lacking PQ algorithms;
        // we intentionally keep `ring` to stay consistent with `tonic`'s `tls-ring` and avoid
        // pulling in `aws-lc-sys`.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Return a `reqwest::ClientBuilder` after ensuring the `ring` TLS crypto
/// provider is installed once for this process, with automatic HTTP redirects
/// disabled by default so custom auth headers are never forwarded cross-origin.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    ensure_rustls_crypto_provider();
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
}

/// Sticky Sandbox label populated when an auto-snapshot on idle stop was skipped
/// (for example due to a pre-snapshot secret leak or scan timeout; `ADR-0017`).
pub const LBL_LAST_STOP_WARNING: &str = "dev.offrig.last_stop_warning";

/// Optional fail-closed hook invoked before secret values or `0x04` git credentials
/// enter a live **Sandbox** session (`ADR-0026`).
///
/// Providers whose persistent **Sandboxes** auto-snapshot on stop/timeout (`VercelProvider`)
/// implement this to disable live-session auto-snapshotting (`PATCH { persistent: false }`)
/// before any secret reaches guest RAM or disk.
#[async_trait]
pub trait SecretSessionTainter: Send + Sync {
    async fn taint_session(&self, id: &SandboxId) -> Result<(), ProviderError>;

    /// Stop a live **Sandbox** session without capturing a snapshot, preserving
    /// its prior clean snapshot (used when a pre-save `SecretScan` aborts or
    /// detects leaked secrets on a sandbox woken solely for scanning).
    async fn discard_stop_session(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }
}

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
        operation: Cow<'static, str>,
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

    /// Redact any secret values (raw + RFC 4648 base64) in place while preserving the
    /// exact `ProviderError` variant and classification.
    pub fn redact_with(self, secret_values: &[&str]) -> Self {
        if secret_values.is_empty() {
            return self;
        }
        let redact = |s: String| crate::secrets::redact_secrets_with_base64(&s, secret_values);
        match self {
            Self::Unsupported {
                provider,
                operation,
            } => {
                let cleaned =
                    crate::secrets::redact_secrets_with_base64(operation.as_ref(), secret_values);
                let operation = if cleaned == operation.as_ref() {
                    operation
                } else {
                    Cow::Owned(cleaned)
                };
                Self::Unsupported {
                    provider,
                    operation,
                }
            }
            Self::DaemonUnreachable(msg) => Self::DaemonUnreachable(redact(msg)),
            Self::Transport(msg) => Self::Transport(redact(msg)),
            Self::Timeout {
                limit,
                timeout_secs,
                env_var,
            } => Self::Timeout {
                limit,
                timeout_secs,
                env_var,
            },
            Self::InvalidEnv {
                env_var,
                value,
                reason,
            } => Self::InvalidEnv {
                env_var,
                value: redact(value),
                reason: redact(reason),
            },
            Self::InvalidResource(msg) => Self::InvalidResource(redact(msg)),
            Self::ImageBuild(msg) => Self::ImageBuild(redact(msg)),
            Self::WorkerSidecar(msg) => Self::WorkerSidecar(redact(msg)),
            Self::SandboxNotFound(msg) => Self::SandboxNotFound(redact(msg)),
            Self::SnapshotNotFound(msg) => Self::SnapshotNotFound(redact(msg)),
            Self::SnapshotInUse(msg) => Self::SnapshotInUse(redact(msg)),
            Self::Other(msg) => Self::Other(redact(msg)),
        }
    }
}

/// Target Linux CPU architecture reported by a **Rig**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Container daemon or hosted runtime implementation reported by a **Rig**.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntimeKind {
    Docker,
    Podman,
    Daytona,
    Boat,
    Cloudflare,
    Modal,
    E2b,
    Sprites,
    #[serde(rename = "instavm")]
    InstaVm,
    Vercel,
    #[default]
    Unknown,
}

impl ContainerRuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Daytona => "daytona",
            Self::Boat => "boat",
            Self::Cloudflare => "cloudflare",
            Self::Modal => "modal",
            Self::E2b => "e2b",
            Self::Sprites => "sprites",
            Self::InstaVm => "instavm",
            Self::Vercel => "vercel",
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
    /// Whether this **Provider** supports forking shared Layer-0/Layer-1 **Snapshots**
    /// one-to-many across **Sandboxes** (`true` on `local`, `ssh`, `daytona`, `boat`,
    /// `cloudflare`, `modal`; `false` on `sprites` where checkpoints are per-Sandbox, `ADR-0020`).
    pub supports_shared_snapshots: bool,
    pub max_cpu: Option<u32>,
    pub max_memory_mib: Option<u64>,
    pub max_disk_mib: Option<u64>,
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
    /// Optional Sandbox resource profile baked into Layer-0 **Base Snapshots** on
    /// hosted-sandbox **Providers** (ignored by `DockerProvider`, which applies
    /// resources at `create_sandbox`; `ADR-0013`).
    pub resources: ResourceSpec,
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
    /// Optional resource profile filter used by hosted-sandbox **Providers** whose
    /// **Snapshots** bake compute/disk sizing (`ADR-0013`). Ignored by `DockerProvider`.
    pub resources: Option<ResourceSpec>,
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
    pub runtime_policy: Option<offrig_protocol::RuntimePolicy>,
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
    Archived,
    Other(String),
}

impl SandboxState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Archived => "archived",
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

/// Narrow **Provider** seam hiding host-pool (`local`/`ssh`) and hosted-sandbox
/// (`daytona`/`boat`/`cloudflare`/`modal`/`e2b`/`sprites`/`instavm`) implementations.
///
/// # Shared Contract Expectations
///
/// Hosted `*Provider` implementations are verified against the shared conformance
/// suite (`crates/offrig/tests/common/provider_conformance.rs`) and must uphold these invariants:
///
/// - **`probe`**: `RigCapabilities::supports_shared_snapshots` must equal
///   [`Provider::supports_shared_snapshots`], `runtime_kind` must not be
///   [`ContainerRuntimeKind::Unknown`], and any `Some` resource ceiling must be valid
///   (`max_cpu >= 1`, `max_memory_mib >= MIN_MEMORY_MIB`, `max_disk_mib >= 1`).
/// - **`normalize_resource_spec`**: Must be idempotent
///   (`normalize(normalize(x)) == normalize(x)`).
/// - **`lookup_base_snapshot`**: Must validate `spec` upfront (including invalid resource
///   bounds and unsupported build/arch/Docker modes) even when `spec.force_rebuild` is `true`,
///   return `Ok(None)` for valid `force_rebuild = true` specs, return `Ok(None)` on cache miss
///   or non-ready builds when `supports_shared_snapshots()` is `true`, and return
///   `Ok(Some(ref))` matching `env_hash`/`arch` once ready (or a virtual `SnapshotRef` when
///   `supports_shared_snapshots()` is `false`).
/// - **`list_sandboxes`**: When `!include_ephemeral && kind.is_none()`, return only
///   [`SandboxKind::Sandbox`] entries (hiding [`SandboxKind::Isolated`] and
///   [`SandboxKind::Builder`]); when `include_ephemeral` is `true` and `kind.is_none()`,
///   include ephemerals; when `kind` explicitly names an ephemeral kind, return matching
///   ephemerals even if `include_ephemeral` is `false`; match full-value `worktree_hash` and
///   `repo_id` query inputs against stored metadata via [`hash_prefix_matches`] /
///   [`repo_id_matches`].
/// - **`validate_saved_snapshot_name` / `capture_snapshot` / `rollback_sandbox`**: Any name
///   rejected by `validate_saved_snapshot_name` must also be rejected by
///   `capture_snapshot(Saved)`; overwriting a **Saved Snapshot** with the same name must leave
///   a single active `Saved` entry for that name in `list_snapshots`; `rollback_sandbox`
///   replaces or creates a Sandbox on shared-snapshot Providers and restores in place (or
///   returns [`ProviderError::Unsupported`] for cross-Sandbox / `None` targets) on
///   per-Sandbox in-place Snapshot Providers (`!supports_shared_snapshots()`).
#[async_trait]
pub trait Provider: Send + Sync {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError>;

    /// Check whether a ready **Base Snapshot** matching `spec` already exists on this **Rig**
    /// without triggering a build. Implementations must validate `spec` upfront before cache
    /// checks and return `Ok(None)` when `spec.force_rebuild` is set or no ready snapshot is
    /// cached.
    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError>;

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

    /// Normalize a configured [`ResourceSpec`] into the effective resource granularity
    /// enforced by this **Provider** (for example, GiB ceiling rounding on hosted-sandbox
    /// Providers) so drift detection stays provider-agnostic in callers.
    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        spec.clone()
    }

    /// Return `true` when this **Provider** tracks configured `[resources].disk_mib`
    /// even without reporting a fixed tier-independent `RigCapabilities.max_disk_mib`
    /// (`E2bProvider`, `ADR-0019`), ensuring `unset -> Some(disk_mib)` drift is detected.
    fn tracks_disk_resources(&self) -> bool {
        false
    }

    /// Whether this **Provider** supports shared Layer-0/Layer-1 **Snapshots** forked
    /// across **Sandboxes** (`ADR-0020`). Must match [`RigCapabilities::supports_shared_snapshots`].
    fn supports_shared_snapshots(&self) -> bool {
        true
    }

    /// Return `true` when this **Provider**'s `capture_snapshot` persists full VM memory + disk
    /// with no filesystem-only option (`InstaVmProvider`, `ADR-0024`).
    ///
    /// Callers hard-refuse shared Layer-1 **Deps Snapshot** builds when secrets or git credentials
    /// are configured, and unconditionally require explicit `--allow-secrets` on `offrig snap save`
    /// upfront before waking a stopped **Sandbox** or running `SecretScan` (`ADR-0005`, `ADR-0014`).
    fn snapshots_capture_memory(&self) -> bool {
        false
    }

    /// Optional provider-specific warning emitted before deleting a **Sandbox**
    /// (for example on `SpritesProvider` when owned **Saved Snapshots** will be
    /// removed alongside the Sprite; `ADR-0020`).
    fn delete_sandbox_warning(&self, _sandbox: &SandboxInfo) -> Option<String> {
        None
    }

    /// Roll back the current **Worktree**'s persistent **Sandbox** to a **Saved Snapshot**.
    ///
    /// Default implementation deletes `existing_sandbox` (when present), creates a fresh
    /// **Sandbox** from `req`, and starts it. **Providers** with strictly per-Sandbox
    /// in-place snapshots (`SpritesProvider`, `ADR-0020`) override this to restore in place
    /// without deleting the **Sandbox** first.
    async fn rollback_sandbox(
        &self,
        existing_sandbox: Option<&SandboxId>,
        _snapshot: &SnapshotInfo,
        req: &CreateSandboxReq,
    ) -> Result<SandboxInfo, ProviderError> {
        if let Some(old_id) = existing_sandbox {
            self.delete_sandbox(old_id).await?;
        }
        let created = self.create_sandbox(req).await?;
        self.start_sandbox(&created.id).await?;
        Ok(created)
    }

    /// Optional shorter idle TTL for pooled **Local daemon** `WorkerSession` streams on
    /// **Providers** where an open exec WebSocket keeps a **Sandbox** billed as `running`
    /// (`SpritesProvider`, `ADR-0020`). Local **Worktree** watchers remain governed by
    /// the daemon's `watch_ttl`.
    fn idle_session_ttl(&self) -> Option<Duration> {
        None
    }

    /// Optional periodic interval at which active-hold owners (**Local daemon** active
    /// `Run`/tunnel slots, `--no-daemon`/`--isolated` **Runs**, `offrig shell`,
    /// `offrig sandbox forward`, and Layer-1 **Deps Snapshot** builders) should call
    /// [`Provider::refresh_lease`] to keep fixed-deadline cloud VMs alive (`ADR-0016`, `ADR-0020`).
    ///
    /// Returns `None` by default (`local`, `ssh`, `daytona`, `cloudflare`) for zero runtime overhead.
    fn lease_refresh_interval(&self) -> Option<Duration> {
        None
    }

    /// Optional initial delay before the first [`Provider::refresh_lease`] call on an active
    /// **Run** or tunnel (`ADR-0020`). Defaults to `None` (uses [`Self::lease_refresh_interval`]).
    fn initial_lease_delay(&self) -> Option<Duration> {
        None
    }

    /// Extend an active **Sandbox**'s fixed archival/auto-stop deadline while a **Run**,
    /// tunnel, or builder is actively using it (`ADR-0016`, `ADR-0020`). Never called on warm idle
    /// **Local daemon** pooled connections.
    async fn refresh_lease(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Release an active-hold lease previously acquired by [`Self::refresh_lease`] once
    /// no **Runs** or tunnels remain active (`ADR-0020`). Best-effort; default is a no-op.
    async fn release_lease(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Optional provider-specific account/runtime diagnostics surfaced by `offrig rig doctor`
    /// and `offrig doctor` without leaking concrete provider types into callers (`AGENTS.md`).
    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        Ok(ProviderDiagnostics::default())
    }

    /// Optional provider-specific validation for user-chosen `offrig snap save <name>` names,
    /// run upfront before waking a stopped **Sandbox** for `SecretScan` (`ADR-0016`).
    fn validate_saved_snapshot_name(&self, _name: &str) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Return `true` when this **Provider** relies on the **Local daemon** to orchestrate
    /// client-side idle stop (`SecretScan` + Layer-2 snapshot + terminate) while the laptop
    /// is awake (`ADR-0018`, `ModalProvider`).
    fn uses_client_idle_stop(&self) -> bool {
        false
    }

    /// Stop an idle **Sandbox** via the automated idle-stop policy (`ADR-0017`, `ADR-0018`).
    ///
    /// Defaults to [`Provider::stop_sandbox`]. Providers whose cloud compute bills continuously
    /// (`ModalProvider`) skip the snapshot on pre-snapshot `SecretScan` failure/timeout, record
    /// sticky `dev.offrig.last_stop_warning`, and still terminate the **Sandbox**.
    async fn stop_sandbox_on_idle(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.stop_sandbox(id).await
    }

    /// Optional fail-closed session tainter invoked before any secret value or `0x04` git
    /// credential enters a live **Sandbox** session (`ADR-0026`).
    fn secret_session_tainter(&self) -> Option<Arc<dyn SecretSessionTainter>> {
        None
    }
}

/// Optional provider-specific diagnostic findings returned by [`Provider::diagnose_runtime`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderDiagnostics {
    /// When set, marks `daemon_reachable` as `Fail` even though `probe()` succeeded
    /// (for example, `boat.dev` `canStart == false` billing/plan blocks): `(detail, hint)`.
    pub start_blocked: Option<(String, Option<String>)>,
    /// Optional provider-specific `runtime_compatibility` entry: `(is_warn, detail, hint)`.
    pub compatibility_note: Option<(bool, String, Option<String>)>,
    /// Optional base image digest reported by a **Cloudflare Gateway** on `/v1/probe`
    /// so `offrig rig doctor` can compare live vs. recorded image without a second probe.
    pub gateway_image_digest: Option<String>,
}

/// Run `fut` while periodically calling [`Provider::refresh_lease`] on `sandbox_id`
/// whenever `provider.lease_refresh_interval()` returns `Some(interval)`.
///
/// The refresh HTTP call runs concurrently with `fut` so interactive PTY/streaming I/O
/// never stalls, and drops immediately when `fut` completes. Transient refresh failures
/// emit a rate-limited warning (unless `quiet`) and never abort `fut`.
pub async fn run_with_lease_refresh<F, T>(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
    quiet: bool,
    fut: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    let Some(interval) = provider.lease_refresh_interval() else {
        return fut.await;
    };
    let mut fut = Box::pin(fut);
    drive_lease_refresh_loop(provider, sandbox_id, interval, quiet, &mut fut).await
}

/// Like [`run_with_lease_refresh`], but waits for `sandbox_id_rx` to deliver the target
/// [`SandboxId`] before reading [`Provider::lease_refresh_interval`] and starting one
/// continuous refresh ticker for the remainder of `fut` (used when `fut` creates an
/// ephemeral builder Sandbox across multiple progress phases).
pub async fn run_with_deferred_lease_refresh<F, T>(
    provider: &dyn Provider,
    sandbox_id_rx: tokio::sync::oneshot::Receiver<SandboxId>,
    quiet: bool,
    fut: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    let mut fut = Box::pin(fut);
    let sandbox_id = tokio::select! {
        biased;
        res = &mut fut => return res,
        id_res = sandbox_id_rx => match id_res {
            Ok(id) => id,
            Err(_) => return fut.await,
        },
    };
    let Some(interval) = provider.lease_refresh_interval() else {
        return fut.await;
    };
    drive_lease_refresh_loop(provider, &sandbox_id, interval, quiet, &mut fut).await
}

const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

async fn drive_lease_refresh_loop<F, T>(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
    interval: Duration,
    quiet: bool,
    fut: &mut Pin<Box<F>>,
) -> T
where
    F: std::future::Future<Output = T>,
{
    let initial_delay = provider.initial_lease_delay().unwrap_or(interval);
    let mut ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + initial_delay, interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    type LeaseRefreshFut<'a> =
        Pin<Box<dyn std::future::Future<Output = Result<(), ProviderError>> + Send + 'a>>;
    let mut in_flight: Option<LeaseRefreshFut<'_>> = None;
    let mut last_warn: Option<std::time::Instant> = None;
    let mut lease_acquired = false;

    let result = loop {
        if let Some(ref mut refresh_fut) = in_flight {
            tokio::select! {
                biased;
                res = fut.as_mut() => break res,
                refresh_res = refresh_fut.as_mut() => {
                    in_flight = None;
                    match refresh_res {
                        Ok(()) => {
                            lease_acquired = true;
                        }
                        Err(err) => {
                            if !quiet
                                && last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
                            {
                                eprintln!(
                                    "offrig: warning: failed refreshing Sandbox `{}` lease: {err}",
                                    sandbox_id.0
                                );
                                last_warn = Some(std::time::Instant::now());
                            }
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                res = fut.as_mut() => break res,
                _ = ticker.tick() => {
                    in_flight = Some(provider.refresh_lease(sandbox_id));
                }
            }
        }
    };

    let interrupted_in_flight = in_flight.is_some();
    drop(in_flight);
    if lease_acquired || interrupted_in_flight {
        let _ =
            tokio::time::timeout(LEASE_RELEASE_TIMEOUT, provider.release_lease(sandbox_id)).await;
    }
    result
}

/// Domain-separated 8-hex-char hash of a canonical `repo_id` used by **Providers** with
/// tight **Snapshot** name length caps (`BoatProvider`, `ADR-0016`).
pub fn repo_id_hash8(repo_id: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"offrig-repo-hash-v1\0");
    hasher.update(repo_id.as_bytes());
    let hex = hasher.finalize().to_hex();
    hex[..8].to_string()
}

/// Compare two `repo_id` values with `"hash:<8hex>"` token support (`ADR-0016`).
///
/// - Empty strings never match.
/// - Exact equality always matches.
/// - If either side is `"hash:<8hex>"` (8 lowercase ASCII hex chars), matches when the
///   other side's [`repo_id_hash8`] equals `<8hex>` (or both are equal `"hash:<8hex>"`).
pub fn repo_id_matches(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let is_lower_hex8 = |s: &str| {
        s.len() == 8
            && s.bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    };
    if let Some(h) = a.strip_prefix("hash:") {
        if !is_lower_hex8(h) || b.starts_with("hash:") {
            return false;
        }
        return repo_id_hash8(b) == h;
    }
    if let Some(h) = b.strip_prefix("hash:") {
        if !is_lower_hex8(h) {
            return false;
        }
        return repo_id_hash8(a) == h;
    }
    false
}

/// Minimum lowercase ASCII hex length required for prefix-based hash matching (`ADR-0013`).
pub const MIN_HASH_PREFIX_LEN: usize = 12;

/// Compare two `env_hash` or `lock_hash` values with prefix support for hosted-sandbox
/// **Providers** whose **Snapshot** names carry 12-char hex prefixes (`ADR-0013`).
///
/// - Empty strings never match.
/// - Exact equality always matches (preserving arbitrary test fixtures).
/// - Otherwise, both strings must be at least 12 lowercase ASCII hex characters and one
///   must be a prefix of the other.
pub fn hash_prefix_matches(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let is_lower_hex = |s: &str| {
        s.len() >= MIN_HASH_PREFIX_LEN
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    is_lower_hex(a) && is_lower_hex(b) && (a.starts_with(b) || b.starts_with(a))
}

/// Shared positive-integer timeout env parser used across `DockerProvider`,
/// `SshDockerTransport`, and `DaytonaProvider`.
pub(crate) fn parse_optional_timeout_env(var: &'static str) -> Result<Option<u64>, ProviderError> {
    match std::env::var(var) {
        Ok(raw) => {
            let parsed = raw
                .parse::<u64>()
                .map_err(|err| ProviderError::InvalidEnv {
                    env_var: var,
                    value: raw.clone(),
                    reason: err.to_string(),
                })?;
            if parsed == 0 {
                return Err(ProviderError::InvalidEnv {
                    env_var: var,
                    value: raw,
                    reason: "must be greater than zero".to_string(),
                });
            }
            Ok(Some(parsed))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProviderError::InvalidEnv {
            env_var: var,
            value: "<non-unicode>".to_string(),
            reason: "environment variable is not valid UTF-8".to_string(),
        }),
    }
}

/// Caller-scoped runtime environment and memory-only credentials passed from the CLI
/// process into `build_provider_for_rig` and across the `0600` **Local daemon** IPC
/// socket (`ADR-0011`, `ADR-0013`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRuntimeEnv {
    #[serde(default)]
    pub docker_host_env: Option<String>,
    #[serde(default)]
    pub daytona_api_url_env: Option<String>,
    #[serde(default)]
    pub daytona_target_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub daytona_api_key: Option<SecretValue>,
    #[serde(default)]
    pub boat_api_url_env: Option<String>,
    #[serde(default)]
    pub boat_org_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub boat_api_key: Option<SecretValue>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub cloudflare_token: Option<SecretValue>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub cloudflare_cf_access_client_id: Option<SecretValue>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub cloudflare_cf_access_client_secret: Option<SecretValue>,
    #[serde(default)]
    pub modal_server_url_env: Option<String>,
    #[serde(default)]
    pub modal_environment_env: Option<String>,
    #[serde(default)]
    pub modal_profile_env: Option<String>,
    #[serde(default)]
    pub modal_config_path_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub modal_token_id: Option<SecretValue>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub modal_token_secret: Option<SecretValue>,
    #[serde(default)]
    pub e2b_domain_env: Option<String>,
    #[serde(default)]
    pub e2b_api_url_env: Option<String>,
    #[serde(default)]
    pub e2b_sandbox_url_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub e2b_api_key: Option<SecretValue>,
    #[serde(default)]
    pub sprites_api_url_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub sprites_token: Option<SecretValue>,
    #[serde(default)]
    pub instavm_api_url_env: Option<String>,
    #[serde(default)]
    pub instavm_ssh_host_env: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub instavm_api_key: Option<SecretValue>,
    #[serde(default)]
    pub vercel_api_url_env: Option<String>,
    #[serde(default)]
    pub vercel_project_env: Option<String>,
    #[serde(default)]
    pub vercel_team_env: Option<String>,
    #[serde(default)]
    pub vercel_token_descriptor: Option<String>,
    #[serde(default, with = "crate::secrets::ipc_option_serde")]
    pub vercel_token: Option<SecretValue>,
}

impl ProviderRuntimeEnv {
    /// Snapshot non-secret provider env fallbacks from the current process environment.
    pub fn from_process_env() -> Self {
        Self::from_env_lookup(|k| std::env::var(k).ok())
    }

    /// Snapshot non-secret provider env fallbacks using an injectable lookup closure.
    pub fn from_env_lookup<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let vercel_project_env = lookup(ENV_VERCEL_PROJECT_ID)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| lookup(ENV_VERCEL_PROJECT_ID_FALLBACK));
        let vercel_team_env = lookup(ENV_VERCEL_TEAM_ID)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| lookup(ENV_VERCEL_TEAM_ID_FALLBACK));
        Self {
            docker_host_env: lookup("DOCKER_HOST"),
            daytona_api_url_env: lookup(ENV_DAYTONA_API_URL),
            daytona_target_env: lookup(ENV_DAYTONA_TARGET),
            daytona_api_key: None,
            boat_api_url_env: lookup(ENV_BOAT_API_URL),
            boat_org_env: lookup(ENV_BOAT_ORG),
            boat_api_key: None,
            cloudflare_token: None,
            cloudflare_cf_access_client_id: None,
            cloudflare_cf_access_client_secret: None,
            modal_server_url_env: lookup(ENV_MODAL_SERVER_URL),
            modal_environment_env: lookup(ENV_MODAL_ENVIRONMENT),
            modal_profile_env: lookup(ENV_MODAL_PROFILE),
            modal_config_path_env: lookup(ENV_MODAL_CONFIG_PATH),
            modal_token_id: None,
            modal_token_secret: None,
            e2b_domain_env: lookup(ENV_E2B_DOMAIN),
            e2b_api_url_env: lookup(ENV_E2B_API_URL),
            e2b_sandbox_url_env: lookup(ENV_E2B_SANDBOX_URL),
            e2b_api_key: None,
            sprites_api_url_env: lookup(ENV_SPRITES_API_URL),
            sprites_token: None,
            instavm_api_url_env: lookup(ENV_INSTAVM_API_URL),
            instavm_ssh_host_env: lookup(ENV_INSTAVM_SSH_HOST),
            instavm_api_key: None,
            vercel_api_url_env: lookup(ENV_VERCEL_API_URL),
            vercel_project_env,
            vercel_team_env,
            vercel_token_descriptor: None,
            vercel_token: None,
        }
    }

    /// Construct a `ProviderRuntimeEnv` with only `DOCKER_HOST` set (convenience for tests).
    pub fn with_docker_host(docker_host_env: Option<String>) -> Self {
        Self {
            docker_host_env,
            ..Self::default()
        }
    }

    /// Return all resolved memory-only **Provider** credential values for output/error redaction.
    pub fn secret_values(&self) -> Vec<&str> {
        [
            self.daytona_api_key.as_ref(),
            self.boat_api_key.as_ref(),
            self.cloudflare_token.as_ref(),
            self.cloudflare_cf_access_client_id.as_ref(),
            self.cloudflare_cf_access_client_secret.as_ref(),
            self.modal_token_id.as_ref(),
            self.modal_token_secret.as_ref(),
            self.e2b_api_key.as_ref(),
            self.sprites_token.as_ref(),
            self.instavm_api_key.as_ref(),
            self.vercel_token.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(SecretValue::expose)
        .collect()
    }

    /// Collect non-empty ambient Provider credential env values — plus any custom `env` or `file`
    /// credential sources configured on `[rigs.*]` — for best-effort redaction on multi-Rig
    /// diagnostic operations (`offrig_doctor`, `offrig_rig_status`) without spawning interactive
    /// `cmd` resolvers.
    pub fn collect_ambient_credential_values<F>(
        &self,
        rigs: Option<&BTreeMap<String, RigConfig>>,
        mut lookup: F,
    ) -> Vec<String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut vals: Vec<String> = self
            .secret_values()
            .into_iter()
            .map(str::to_owned)
            .collect();
        for env_key in [
            crate::secrets::DEFAULT_DAYTONA_API_KEY_ENV,
            crate::secrets::DEFAULT_BOAT_API_KEY_ENV,
            crate::secrets::DEFAULT_CLOUDFLARE_TOKEN_ENV,
            crate::secrets::DEFAULT_MODAL_TOKEN_ID_ENV,
            crate::secrets::DEFAULT_MODAL_TOKEN_SECRET_ENV,
            crate::secrets::DEFAULT_E2B_API_KEY_ENV,
            crate::secrets::DEFAULT_SPRITES_TOKEN_ENV,
            crate::secrets::DEFAULT_INSTAVM_API_KEY_ENV,
            crate::secrets::DEFAULT_VERCEL_TOKEN_ENV,
            crate::secrets::FALLBACK_VERCEL_TOKEN_ENV,
            crate::secrets::FALLBACK_VERCEL_OIDC_TOKEN_ENV,
        ] {
            if let Some(v) = lookup(env_key).filter(|s| !s.trim().is_empty()) {
                vals.push(v);
            }
        }
        if let Some(rigs_map) = rigs {
            let home_dir = lookup("HOME")
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from);
            let mut collect_source = |src: &crate::config::SecretSource| match src {
                crate::config::SecretSource::Env { var } => {
                    if let Some(v) = lookup(var).filter(|s| !s.trim().is_empty()) {
                        vals.push(v);
                    }
                }
                crate::config::SecretSource::File { path } => {
                    use std::io::Read;
                    let expanded = if let Some(rest) = path.strip_prefix("~/")
                        && let Some(ref home) = home_dir
                    {
                        home.join(rest)
                    } else {
                        std::path::PathBuf::from(path)
                    };
                    if let Ok(file) = std::fs::File::open(&expanded) {
                        let max_bytes = crate::secrets::DEFAULT_MAX_SECRET_BYTES;
                        let mut buf = Vec::new();
                        if file
                            .take((max_bytes + 1) as u64)
                            .read_to_end(&mut buf)
                            .is_ok()
                            && buf.len() <= max_bytes
                            && let Ok(raw) = String::from_utf8(buf)
                        {
                            let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
                            if !trimmed.is_empty() {
                                vals.push(trimmed.to_string());
                            }
                        }
                    }
                }
                crate::config::SecretSource::Cmd { .. } => {}
            };
            for rig in rigs_map.values() {
                match &rig.provider {
                    RigProviderConfig::Daytona { api_key, .. }
                    | RigProviderConfig::Boat { api_key, .. }
                    | RigProviderConfig::E2b { api_key, .. }
                    | RigProviderConfig::InstaVm { api_key, .. } => {
                        if let Some(src) = api_key {
                            collect_source(src);
                        }
                    }
                    RigProviderConfig::Cloudflare {
                        token,
                        cf_access_client_id,
                        cf_access_client_secret,
                        ..
                    } => {
                        if let Some(src) = token {
                            collect_source(src);
                        }
                        if let Some(src) = cf_access_client_id {
                            collect_source(src);
                        }
                        if let Some(src) = cf_access_client_secret {
                            collect_source(src);
                        }
                    }
                    RigProviderConfig::Modal {
                        token_id,
                        token_secret,
                        ..
                    } => {
                        if let Some(src) = token_id {
                            collect_source(src);
                        }
                        if let Some(src) = token_secret {
                            collect_source(src);
                        }
                    }
                    RigProviderConfig::Sprites { token, .. }
                    | RigProviderConfig::Vercel { token, .. } => {
                        if let Some(src) = token {
                            collect_source(src);
                        }
                    }
                    RigProviderConfig::Local { .. } | RigProviderConfig::Ssh { .. } => {}
                }
            }
        }
        vals
    }

    /// Snapshot caller env fallbacks and, when `rig` uses a cloud **Provider**,
    /// resolve its local credentials via [`LocalSecretResolver`] so the detached **Local daemon**
    /// never depends on ambient env vars or interactive `cmd` resolvers (`ADR-0011`, `ADR-0013`,
    /// `ADR-0016`, `ADR-0017`).
    pub async fn resolve_for_rig(rig: &RigConfig) -> Result<Self, OffrigError> {
        let resolver = LocalSecretResolver::new();
        Self::resolve_for_rig_with_env_and_resolver(rig, |k| std::env::var(k).ok(), &resolver).await
    }

    /// Injectable variant of [`Self::resolve_for_rig`] keeping all **Provider**-specific
    /// credential resolution behind the `ProviderRuntimeEnv` seam (`AGENTS.md`).
    pub async fn resolve_for_rig_with_env_and_resolver<F>(
        rig: &RigConfig,
        mut env_lookup: F,
        resolver: &LocalSecretResolver,
    ) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut env = Self::from_env_lookup(&mut env_lookup);
        match &rig.provider {
            RigProviderConfig::Daytona { api_key, .. } => {
                let source = effective_daytona_api_key_source(api_key.as_ref());
                env.daytona_api_key =
                    Some(resolve_rig_secret(&rig.name, "api_key", &source, resolver).await?);
            }
            RigProviderConfig::Boat { api_key, .. } => {
                let source = effective_boat_api_key_source(api_key.as_ref());
                env.boat_api_key =
                    Some(resolve_rig_secret(&rig.name, "api_key", &source, resolver).await?);
            }
            RigProviderConfig::Cloudflare {
                token,
                cf_access_client_id,
                cf_access_client_secret,
                ..
            } => {
                let tok_source = effective_cloudflare_token_source(token.as_ref());
                let resolved_tok = resolver
                    .resolve(&format!("rigs.{}.token", rig.name), &tok_source)
                    .await?;
                env.cloudflare_token = Some(resolved_tok);
                if let (Some(id_src), Some(sec_src)) =
                    (cf_access_client_id, cf_access_client_secret)
                {
                    let resolved_id = resolver
                        .resolve(&format!("rigs.{}.cf_access_client_id", rig.name), id_src)
                        .await?;
                    let resolved_sec = resolver
                        .resolve(
                            &format!("rigs.{}.cf_access_client_secret", rig.name),
                            sec_src,
                        )
                        .await?;
                    env.cloudflare_cf_access_client_id = Some(resolved_id);
                    env.cloudflare_cf_access_client_secret = Some(resolved_sec);
                }
            }
            RigProviderConfig::Modal {
                server_url,
                modal_environment,
                profile,
                token_id,
                token_secret,
                ..
            } => {
                let auth = resolve_modal_auth_with_env(
                    &ModalAuthInput {
                        rig_name: &rig.name,
                        server_url: server_url.as_deref(),
                        modal_environment: modal_environment.as_deref(),
                        profile: profile.as_deref(),
                        token_id_source: token_id.as_ref(),
                        token_secret_source: token_secret.as_ref(),
                    },
                    &env,
                    resolver,
                    &mut env_lookup,
                )
                .await?;
                env.modal_token_id = Some(auth.token_id);
                env.modal_token_secret = Some(auth.token_secret);
                env.modal_server_url_env = Some(auth.server_url);
                env.modal_environment_env = auth.modal_environment;
            }
            RigProviderConfig::E2b { api_key, .. } => {
                let source = effective_e2b_api_key_source(api_key.as_ref());
                env.e2b_api_key =
                    Some(resolve_rig_secret(&rig.name, "api_key", &source, resolver).await?);
            }
            RigProviderConfig::Sprites { token, .. } => {
                let tok_source = effective_sprites_token_source(token.as_ref());
                env.sprites_token =
                    Some(resolve_rig_secret(&rig.name, "token", &tok_source, resolver).await?);
            }
            RigProviderConfig::InstaVm { api_key, .. } => {
                let source = effective_instavm_api_key_source(api_key.as_ref());
                env.instavm_api_key =
                    Some(resolve_rig_secret(&rig.name, "api_key", &source, resolver).await?);
            }
            RigProviderConfig::Vercel { token, .. } => {
                let tok_source =
                    resolve_effective_vercel_token_source(token.as_ref(), &mut env_lookup);
                let resolved_tok = resolver
                    .resolve(&format!("rigs.{}.token", rig.name), &tok_source)
                    .await?;
                env.vercel_token_descriptor = Some(tok_source.descriptor());
                env.vercel_token = Some(resolved_tok);
            }
            RigProviderConfig::Local { .. } | RigProviderConfig::Ssh { .. } => {}
        }
        Ok(env)
    }
}

async fn resolve_rig_secret(
    rig_name: &str,
    field: &str,
    source: &crate::config::SecretSource,
    resolver: &LocalSecretResolver,
) -> Result<SecretValue, OffrigError> {
    resolver
        .resolve(&format!("rigs.{rig_name}.{field}"), source)
        .await
}

async fn resolve_rig_secret_cached(
    rig_name: &str,
    field: &str,
    source: &crate::config::SecretSource,
    cached: Option<&SecretValue>,
    resolver: &LocalSecretResolver,
) -> Result<SecretValue, OffrigError> {
    match cached {
        Some(value) => Ok(value.clone()),
        None => resolve_rig_secret(rig_name, field, source, resolver).await,
    }
}

async fn resolve_optional_rig_secret_cached(
    rig_name: &str,
    field: &str,
    source: Option<&crate::config::SecretSource>,
    cached: Option<&SecretValue>,
    resolver: &LocalSecretResolver,
) -> Result<Option<SecretValue>, OffrigError> {
    match (cached, source) {
        (Some(value), _) => Ok(Some(value.clone())),
        (None, Some(source)) => Ok(Some(
            resolve_rig_secret(rig_name, field, source, resolver).await?,
        )),
        (None, None) => Ok(None),
    }
}

/// Shared resource bounds validator used by `DockerProvider`, `DaytonaProvider`, and `FakeProvider`.
pub fn validate_resource_spec(
    provider_name: &str,
    caps: &RigCapabilities,
    resources: &ResourceSpec,
    reject_disk: bool,
) -> Result<(), ProviderError> {
    if let Some(disk) = resources.disk_mib {
        if reject_disk {
            return Err(ProviderError::InvalidResource(format!(
                "{provider_name} does not support resizing `disk_mib` (no portable live rootfs quota resize)"
            )));
        }
        if disk == 0 {
            return Err(ProviderError::InvalidResource(
                "`disk_mib` must be at least 1 MiB".to_string(),
            ));
        }
        if let Some(max_disk) = caps.max_disk_mib
            && disk > max_disk
        {
            return Err(ProviderError::InvalidResource(format!(
                "requested `disk_mib = {disk}` exceeds Rig capacity (`max_disk_mib = {max_disk}` MiB)"
            )));
        }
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
    runtime_env: &ProviderRuntimeEnv,
) -> Result<Arc<dyn Provider>, OffrigError> {
    build_provider_for_rig_with_ssh_bin(rig, runtime_env, None).await
}

/// Variant of [`build_provider_for_rig`] accepting an explicit `ssh` binary override
/// (keeping `DockerProvider`/`DaytonaProvider` encapsulated behind the `provider` seam).
pub async fn build_provider_for_rig_with_ssh_bin(
    rig: &RigConfig,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: Option<&str>,
) -> Result<Arc<dyn Provider>, OffrigError> {
    build_provider_for_rig_with_overrides(rig, runtime_env, ssh_bin, None).await
}

/// Variant of [`build_provider_for_rig`] accepting explicit `ssh` and `offrigd` worker
/// overrides (for deterministic offline tests without mutating process env).
pub async fn build_provider_for_rig_with_overrides(
    rig: &RigConfig,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: Option<&str>,
    worker_bin: Option<&std::path::Path>,
) -> Result<Arc<dyn Provider>, OffrigError> {
    build_provider_for_rig_with_test_overrides(rig, runtime_env, ssh_bin, None, worker_bin, None)
        .await
}

/// Extended test-override variant accepting `ssh`, `ssh-keygen`, `offrigd` worker, and
/// isolated cache-directory overrides so offline tests never touch host `~/.cache/offrig`.
pub async fn build_provider_for_rig_with_test_overrides(
    rig: &RigConfig,
    runtime_env: &ProviderRuntimeEnv,
    ssh_bin: Option<&str>,
    ssh_keygen_bin: Option<&str>,
    worker_bin: Option<&std::path::Path>,
    cache_dir: Option<&std::path::Path>,
) -> Result<Arc<dyn Provider>, OffrigError> {
    match &rig.provider {
        RigProviderConfig::Local { socket } => {
            let transport = Arc::new(
                LocalDockerTransport::discover_for_rig(
                    socket.as_deref(),
                    runtime_env.docker_host_env.as_deref(),
                )
                .await?,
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
        RigProviderConfig::Daytona {
            api_key,
            api_url,
            target,
            auto_stop_minutes,
            auto_archive_days,
        } => {
            let (eff_url, eff_target) = crate::config::resolve_daytona_endpoint(
                api_url.as_deref(),
                target.as_deref(),
                runtime_env,
            )?;
            let key_source = effective_daytona_api_key_source(api_key.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_key = resolve_rig_secret_cached(
                &rig.name,
                "api_key",
                &key_source,
                runtime_env.daytona_api_key.as_ref(),
                &resolver,
            )
            .await?;
            let provider = DaytonaProvider::new(DaytonaProviderConfig {
                rig_name: rig.name.clone(),
                api_url: eff_url,
                api_key: resolved_key,
                api_key_descriptor: key_source.descriptor(),
                target: eff_target,
                auto_stop_minutes: auto_stop_minutes.or(rig.idle_minutes),
                auto_archive_days: *auto_archive_days,
                ssh_bin: ssh_bin.map(str::to_string),
                worker_bin: worker_bin.map(PathBuf::from),
            })?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::Boat {
            api_key,
            api_url,
            org,
            machine_type,
            no_env,
        } => {
            let (eff_url, eff_org) = crate::config::resolve_boat_endpoint(
                api_url.as_deref(),
                org.as_deref(),
                runtime_env,
            )?;
            let key_source = effective_boat_api_key_source(api_key.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_key = resolve_rig_secret_cached(
                &rig.name,
                "api_key",
                &key_source,
                runtime_env.boat_api_key.as_ref(),
                &resolver,
            )
            .await?;
            let provider = BoatProvider::new(BoatProviderConfig {
                rig_name: rig.name.clone(),
                api_url: eff_url,
                api_key: resolved_key,
                api_key_descriptor: key_source.descriptor(),
                org: eff_org,
                machine_type: machine_type.unwrap_or_default(),
                idle_minutes: rig.idle_minutes,
                no_env: *no_env,
                ssh_bin: ssh_bin.map(str::to_string),
                ssh_keygen_bin: ssh_keygen_bin.map(str::to_string),
                worker_bin: worker_bin.map(PathBuf::from),
                cache_dir: cache_dir.map(PathBuf::from),
                lease_refresh_override: None,
            })?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::Cloudflare {
            url,
            token,
            cf_access_client_id,
            cf_access_client_secret,
            default_disk_mib,
        } => {
            let tok_source = effective_cloudflare_token_source(token.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_tok = resolve_rig_secret_cached(
                &rig.name,
                "token",
                &tok_source,
                runtime_env.cloudflare_token.as_ref(),
                &resolver,
            )
            .await?;
            let resolved_cf_id = resolve_optional_rig_secret_cached(
                &rig.name,
                "cf_access_client_id",
                cf_access_client_id.as_ref(),
                runtime_env.cloudflare_cf_access_client_id.as_ref(),
                &resolver,
            )
            .await?;
            let resolved_cf_sec = resolve_optional_rig_secret_cached(
                &rig.name,
                "cf_access_client_secret",
                cf_access_client_secret.as_ref(),
                runtime_env.cloudflare_cf_access_client_secret.as_ref(),
                &resolver,
            )
            .await?;
            let provider = CloudflareProvider::new(CloudflareProviderConfig {
                rig_name: rig.name.clone(),
                url: url.clone(),
                token: resolved_tok,
                token_descriptor: tok_source.descriptor(),
                cf_access_client_id: resolved_cf_id,
                cf_access_client_secret: resolved_cf_sec,
                default_disk_mib: default_disk_mib.unwrap_or(DEFAULT_CLOUDFLARE_DISK_MIB),
                idle_minutes: rig.idle_minutes,
                hold_cap_minutes: rig.hold_cap_minutes,
                worker_bin: worker_bin.map(PathBuf::from),
            })?;
            Ok(Arc::new(provider))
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
            let resolver = LocalSecretResolver::new();
            let auth = resolve_modal_auth(
                &ModalAuthInput {
                    rig_name: &rig.name,
                    server_url: server_url.as_deref(),
                    modal_environment: modal_environment.as_deref(),
                    profile: profile.as_deref(),
                    token_id_source: token_id.as_ref(),
                    token_secret_source: token_secret.as_ref(),
                },
                runtime_env,
                &resolver,
            )
            .await?;
            let provider = ModalProvider::new(ModalProviderConfig {
                rig_name: rig.name.clone(),
                app: app.clone().unwrap_or_else(|| DEFAULT_MODAL_APP.to_string()),
                modal_environment: auth.modal_environment,
                server_url: auth.server_url,
                token_id: auth.token_id,
                token_secret: auth.token_secret,
                token_id_descriptor: auth.token_id_descriptor,
                token_secret_descriptor: auth.token_secret_descriptor,
                runtime: *runtime,
                gpu: gpu.clone(),
                regions: regions.clone(),
                arch: arch.unwrap_or(TargetArch::X86_64),
                snapshot_ttl_days: *snapshot_ttl_days,
                idle_minutes: rig.idle_minutes,
                hold_cap_minutes: rig.hold_cap_minutes,
                worker_bin: worker_bin.map(PathBuf::from),
            })?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::E2b {
            api_key,
            domain,
            api_url,
            sandbox_url,
            paused_retention_days,
        } => {
            let (eff_domain, eff_api_url, eff_sandbox_url) = crate::config::resolve_e2b_endpoint(
                domain.as_deref(),
                api_url.as_deref(),
                sandbox_url.as_deref(),
                runtime_env,
            )?;
            let key_source = effective_e2b_api_key_source(api_key.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_key = resolve_rig_secret_cached(
                &rig.name,
                "api_key",
                &key_source,
                runtime_env.e2b_api_key.as_ref(),
                &resolver,
            )
            .await?;
            let provider = E2bProvider::new(E2bProviderConfig {
                rig_name: rig.name.clone(),
                domain: eff_domain,
                api_url: eff_api_url,
                sandbox_url: eff_sandbox_url,
                api_key: resolved_key,
                api_key_descriptor: key_source.descriptor(),
                idle_minutes: rig.idle_minutes,
                paused_retention_days: *paused_retention_days,
                worker_bin: worker_bin.map(PathBuf::from),
                lease_refresh_override: None,
            })?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::Sprites { token, api_url } => {
            let eff_url = crate::config::resolve_sprites_endpoint(api_url.as_deref(), runtime_env)?;
            let tok_source = effective_sprites_token_source(token.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_tok = resolve_rig_secret_cached(
                &rig.name,
                "token",
                &tok_source,
                runtime_env.sprites_token.as_ref(),
                &resolver,
            )
            .await?;
            let provider = SpritesProvider::new(SpritesProviderConfig {
                rig_name: rig.name.clone(),
                api_url: eff_url,
                token: resolved_tok,
                token_descriptor: tok_source.descriptor(),
                worker_bin: worker_bin.map(PathBuf::from),
                lease_initial_delay_override: None,
                lease_refresh_override: None,
                idle_session_ttl_override: None,
            })?;
            Ok(Arc::new(provider))
        }
        RigProviderConfig::InstaVm {
            api_key,
            api_url,
            ssh_host,
        } => {
            let (eff_url, eff_ssh_host) = crate::config::resolve_instavm_endpoint(
                api_url.as_deref(),
                ssh_host.as_deref(),
                runtime_env,
            )?;
            let key_source = effective_instavm_api_key_source(api_key.as_ref());
            let resolver = LocalSecretResolver::new();
            let resolved_key = resolve_rig_secret_cached(
                &rig.name,
                "api_key",
                &key_source,
                runtime_env.instavm_api_key.as_ref(),
                &resolver,
            )
            .await?;
            let provider = InstaVmProvider::new(InstaVmProviderConfig {
                rig_name: rig.name.clone(),
                api_url: eff_url,
                ssh_host: eff_ssh_host,
                api_key: resolved_key,
                api_key_descriptor: key_source.descriptor(),
                idle_minutes: rig.idle_minutes,
                hold_cap_minutes: rig.hold_cap_minutes,
                ssh_bin: ssh_bin.map(str::to_string),
                ssh_keygen_bin: ssh_keygen_bin.map(str::to_string),
                worker_bin: worker_bin.map(PathBuf::from),
                cache_dir: cache_dir.map(PathBuf::from),
            })?;
            Ok(Arc::new(provider))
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
            let (eff_url, eff_team, eff_region, eff_base_image) =
                crate::config::resolve_vercel_endpoint(
                    api_url.as_deref(),
                    team.as_deref(),
                    region.as_deref(),
                    base_image.as_deref(),
                    runtime_env,
                )?;
            let (resolved_tok, tok_desc) = match &runtime_env.vercel_token {
                Some(t) => {
                    let desc = runtime_env
                        .vercel_token_descriptor
                        .clone()
                        .unwrap_or_else(|| {
                            crate::secrets::effective_vercel_token_source(token.as_ref())
                                .descriptor()
                        });
                    (t.clone(), desc)
                }
                None => {
                    let tok_source = resolve_effective_vercel_token_source(token.as_ref(), |k| {
                        std::env::var(k).ok()
                    });
                    let resolver = LocalSecretResolver::new();
                    let resolved =
                        resolve_rig_secret(&rig.name, "token", &tok_source, &resolver).await?;
                    (resolved, tok_source.descriptor())
                }
            };
            let provider = VercelProvider::new(VercelProviderConfig {
                rig_name: rig.name.clone(),
                project: project.clone(),
                team: eff_team,
                token: resolved_tok,
                token_descriptor: tok_desc,
                region: eff_region,
                arch: *arch,
                base_image: eff_base_image,
                snapshot_expiration_days: snapshot_expiration_days
                    .unwrap_or(DEFAULT_VERCEL_SNAPSHOT_EXPIRATION_DAYS),
                api_url: eff_url,
                idle_minutes: rig.idle_minutes,
                worker_bin: worker_bin.map(PathBuf::from),
                lease_refresh_override: None,
                ws_ping_interval_override: None,
            })?;
            Ok(Arc::new(provider))
        }
    }
}
