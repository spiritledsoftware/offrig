use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::models::{ContainerConfig, ContainerCreateBody, ContainerUpdateBody, HostConfig};
use bollard::query_parameters::{
    BuildImageOptionsBuilder, CommitContainerOptionsBuilder, CreateContainerOptionsBuilder,
    CreateImageOptionsBuilder, DownloadFromContainerOptionsBuilder, ListContainersOptionsBuilder,
    ListImagesOptionsBuilder, RemoveContainerOptionsBuilder, RemoveImageOptionsBuilder,
    StopContainerOptionsBuilder, UploadToContainerOptionsBuilder,
};
use bollard::{API_DEFAULT_VERSION, Docker, body_full, body_try_stream};
use bytes::Bytes;
use futures_util::StreamExt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::OnceCell;

use crate::config::MIN_MEMORY_MIB;
use crate::provider::base_image::{
    base_intermediate_tag, base_snapshot_tag, build_dockerfile_tar_context,
    build_wrapper_tar_context, render_curated_derived_dockerfile, render_custom_wrapper_dockerfile,
    stream_worktree_tar_context,
};
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator, pack_worker_archive};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, CreateSandboxReq, DockerTransport, Provider,
    ProviderError, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch,
};

pub const ENV_DOCKER_TIMEOUT_SECS: &str = "OFFRIG_DOCKER_TIMEOUT_SECS";
pub const ENV_BUILD_TIMEOUT_SECS: &str = "OFFRIG_BUILD_TIMEOUT_SECS";

pub const DEFAULT_CONTROL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAMING_CLIENT_TIMEOUT: Duration = Duration::from_secs(365 * 86_400);
const WORKER_REMOTE_DIR: &str = "/usr/local/lib/offrig";
const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const APPLIED_LOCK_HASH_REMOTE_PATH: &str = "/var/lib/offrig/applied-lock-hash";
const STDERR_RING_LIMIT: usize = 8 * 1024;
const NANO_CPUS_PER_CORE: i64 = 1_000_000_000;
const BYTES_PER_MIB: i64 = 1024 * 1024;

static UPLOAD_NONCE: AtomicU64 = AtomicU64::new(1);
static CONTAINER_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalDockerEndpoint {
    Unix(PathBuf),
    Http(String),
}

impl LocalDockerEndpoint {
    pub fn description(&self) -> String {
        match self {
            Self::Unix(p) => format!("unix://{}", p.display()),
            Self::Http(url) => url.clone(),
        }
    }
}

/// Local `DockerTransport` discovering `DOCKER_HOST` or live local Docker/OrbStack/Podman sockets.
#[derive(Debug, Clone)]
pub struct LocalDockerTransport {
    endpoint: LocalDockerEndpoint,
}

impl LocalDockerTransport {
    pub async fn discover() -> Result<Self, ProviderError> {
        let docker_host = std::env::var("DOCKER_HOST").ok();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        Self::discover_with(docker_host.as_deref(), home.as_deref(), xdg.as_deref()).await
    }

    pub async fn discover_with(
        docker_host: Option<&str>,
        home: Option<&Path>,
        xdg_runtime_dir: Option<&Path>,
    ) -> Result<Self, ProviderError> {
        if let Some(raw) = docker_host.map(str::trim).filter(|s| !s.is_empty()) {
            let endpoint = parse_docker_host(raw)?;
            if let LocalDockerEndpoint::Unix(ref sock) = endpoint {
                UnixStream::connect(sock).await.map_err(|err| {
                    ProviderError::DaemonUnreachable(format!(
                        "DOCKER_HOST={raw} is unreachable ({err})"
                    ))
                })?;
            }
            return Ok(Self { endpoint });
        }

        let candidates = default_unix_socket_candidates(home, xdg_runtime_dir);
        let mut tried = Vec::new();
        for sock in candidates {
            if sock.exists() && UnixStream::connect(&sock).await.is_ok() {
                return Ok(Self {
                    endpoint: LocalDockerEndpoint::Unix(sock),
                });
            }
            tried.push(sock.display().to_string());
        }

        Err(ProviderError::DaemonUnreachable(format!(
            "no live Docker/OrbStack/Podman socket found (probed: {}). \
             Start OrbStack/Docker or set DOCKER_HOST.",
            tried.join(", ")
        )))
    }

    pub fn from_endpoint(endpoint: LocalDockerEndpoint) -> Self {
        Self { endpoint }
    }
}

pub fn parse_docker_host(raw: &str) -> Result<LocalDockerEndpoint, ProviderError> {
    if let Some(path) = raw.strip_prefix("unix://") {
        if path.is_empty() {
            return Err(ProviderError::InvalidEnv {
                env_var: "DOCKER_HOST",
                value: raw.to_string(),
                reason: "unix:// socket path must not be empty".to_string(),
            });
        }
        return Ok(LocalDockerEndpoint::Unix(PathBuf::from(path)));
    }
    if raw.starts_with("http://") {
        return Ok(LocalDockerEndpoint::Http(raw.to_string()));
    }
    if let Some(addr) = raw.strip_prefix("tcp://") {
        return Ok(LocalDockerEndpoint::Http(format!("http://{addr}")));
    }
    if raw.starts_with("ssh://") || raw.starts_with("https://") {
        return Err(ProviderError::InvalidEnv {
            env_var: "DOCKER_HOST",
            value: raw.to_string(),
            reason: "scheme is not supported by the `local` Rig (use unix://, http://, or tcp://)"
                .to_string(),
        });
    }
    Err(ProviderError::InvalidEnv {
        env_var: "DOCKER_HOST",
        value: raw.to_string(),
        reason: "unsupported DOCKER_HOST scheme (expected unix://, http://, or tcp://)".to_string(),
    })
}

pub fn default_unix_socket_candidates(
    home: Option<&Path>,
    xdg_runtime_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(h) = home {
        out.push(h.join(".orbstack/run/docker.sock"));
        out.push(h.join(".docker/run/docker.sock"));
    }
    out.push(PathBuf::from("/var/run/docker.sock"));
    if let Some(xdg) = xdg_runtime_dir {
        out.push(xdg.join("docker.sock"));
        out.push(xdg.join("podman/podman.sock"));
    }
    out
}

#[async_trait]
impl DockerTransport for LocalDockerTransport {
    async fn connect(&self, timeout: Duration) -> Result<Docker, ProviderError> {
        let secs = timeout.as_secs().max(1);
        match &self.endpoint {
            LocalDockerEndpoint::Unix(path) => {
                let path_str = path.to_str().ok_or_else(|| {
                    ProviderError::Transport(format!(
                        "socket path `{}` is not valid UTF-8",
                        path.display()
                    ))
                })?;
                Docker::connect_with_unix(path_str, secs, API_DEFAULT_VERSION)
                    .map_err(|err| ProviderError::Transport(err.to_string()))
            }
            LocalDockerEndpoint::Http(url) => {
                Docker::connect_with_http(url, secs, API_DEFAULT_VERSION)
                    .map_err(|err| ProviderError::Transport(err.to_string()))
            }
        }
    }

    fn endpoint_description(&self) -> String {
        self.endpoint.description()
    }

    fn is_local(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone)]
struct ProbedDaemon {
    caps: RigCapabilities,
    swap_limit: bool,
}

/// Deep `Provider` adapter backed by `bollard` over any `DockerTransport` (`local` in M1/M2, `ssh` in M4a).
pub struct DockerProvider {
    transport: Arc<dyn DockerTransport>,
    sidecar_locator: WorkerSidecarLocator,
    control_timeout: Duration,
    probe_timeout: Duration,
    build_timeout: Duration,
    control_client: OnceCell<Docker>,
    streaming_client: OnceCell<Docker>,
    probed: OnceCell<ProbedDaemon>,
}

impl DockerProvider {
    pub fn new(transport: Arc<dyn DockerTransport>) -> Result<Self, ProviderError> {
        let explicit_control = parse_optional_timeout_env(ENV_DOCKER_TIMEOUT_SECS)?;
        let control_timeout =
            Duration::from_secs(explicit_control.unwrap_or(DEFAULT_CONTROL_TIMEOUT_SECS));
        let probe_timeout = explicit_control
            .map(Duration::from_secs)
            .unwrap_or(PROBE_TIMEOUT);
        let build_secs = parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS);
        Ok(Self {
            transport,
            sidecar_locator: WorkerSidecarLocator,
            control_timeout,
            probe_timeout,
            build_timeout: Duration::from_secs(build_secs),
            control_client: OnceCell::new(),
            streaming_client: OnceCell::new(),
            probed: OnceCell::new(),
        })
    }

    fn map_control_err(&self, context: &str, err: bollard::errors::Error) -> ProviderError {
        if matches!(err, bollard::errors::Error::RequestTimeoutError) {
            return ProviderError::Timeout {
                limit: "docker_control_timeout",
                timeout_secs: self.control_timeout.as_secs(),
                env_var: ENV_DOCKER_TIMEOUT_SECS,
            };
        }
        ProviderError::Transport(format!("{context}: {err}"))
    }

    async fn control(&self) -> Result<&Docker, ProviderError> {
        self.control_client
            .get_or_try_init(|| self.transport.connect(self.control_timeout))
            .await
    }

    async fn streaming(&self) -> Result<&Docker, ProviderError> {
        self.streaming_client
            .get_or_try_init(|| self.transport.connect(STREAMING_CLIENT_TIMEOUT))
            .await
    }

    async fn probed_daemon(&self) -> Result<&ProbedDaemon, ProviderError> {
        self.probed
            .get_or_try_init(|| async {
                let control = self.control().await?;
                let info = tokio::time::timeout(self.probe_timeout, control.info())
                    .await
                    .map_err(|_| ProviderError::Timeout {
                        limit: "docker_probe_timeout",
                        timeout_secs: self.probe_timeout.as_secs(),
                        env_var: ENV_DOCKER_TIMEOUT_SECS,
                    })?
                    .map_err(|err| {
                        if matches!(err, bollard::errors::Error::RequestTimeoutError) {
                            ProviderError::Timeout {
                                limit: "docker_probe_timeout",
                                timeout_secs: self.probe_timeout.as_secs(),
                                env_var: ENV_DOCKER_TIMEOUT_SECS,
                            }
                        } else {
                            ProviderError::DaemonUnreachable(format!(
                                "failed probing Docker at {}: {err}",
                                self.transport.endpoint_description()
                            ))
                        }
                    })?;

                let raw_arch = info.architecture.as_deref().unwrap_or("");
                let arch = TargetArch::parse(raw_arch).ok_or_else(|| {
                    ProviderError::Other(format!(
                        "unsupported Docker daemon architecture `{raw_arch}` at {}",
                        self.transport.endpoint_description()
                    ))
                })?;

                let max_cpu = info.ncpu.and_then(|n| u32::try_from(n).ok());
                let max_memory_mib = info
                    .mem_total
                    .and_then(|bytes| u64::try_from(bytes).ok())
                    .map(|b| b / (1024 * 1024));
                let swap_limit = info.swap_limit.unwrap_or(false);

                Ok(ProbedDaemon {
                    caps: RigCapabilities {
                        arch,
                        supports_dind: true,
                        supports_host_docker: self.transport.is_local(),
                        supports_resize: true,
                        supports_live_snapshot: false,
                        max_cpu,
                        max_memory_mib,
                    },
                    swap_limit,
                })
            })
            .await
    }

    async fn target_arch(&self) -> Result<TargetArch, ProviderError> {
        Ok(self.probed_daemon().await?.caps.arch)
    }

    async fn build_image_from_tar_bytes(
        &self,
        tag: &str,
        tar_bytes: Vec<u8>,
        labels: HashMap<String, String>,
        no_cache: bool,
    ) -> Result<(), ProviderError> {
        let mut label_refs: HashMap<&str, &str> = HashMap::with_capacity(labels.len());
        for (k, v) in &labels {
            label_refs.insert(k.as_str(), v.as_str());
        }
        let options = BuildImageOptionsBuilder::default()
            .dockerfile("Dockerfile")
            .t(tag)
            .rm(true)
            .nocache(no_cache)
            .labels(&label_refs)
            .build();

        let streaming = self.streaming().await?;
        let build_fut = async {
            let mut stream =
                streaming.build_image(options, None, Some(body_full(Bytes::from(tar_bytes))));
            while let Some(item) = stream.next().await {
                let info = item.map_err(|err| ProviderError::ImageBuild(err.to_string()))?;
                if let Some(detail) = info.error_detail
                    && let Some(msg) = detail.message
                {
                    return Err(ProviderError::ImageBuild(msg));
                }
            }
            Ok::<(), ProviderError>(())
        };

        tokio::time::timeout(self.build_timeout, build_fut)
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "base_snapshot_build_timeout",
                timeout_secs: self.build_timeout.as_secs(),
                env_var: ENV_BUILD_TIMEOUT_SECS,
            })??;
        Ok(())
    }

    async fn ensure_image_present_and_inspect_user(
        &self,
        image: &str,
    ) -> Result<Option<String>, ProviderError> {
        let control = self.control().await?;
        match control.inspect_image(image).await {
            Ok(inspected) => return Ok(inspected.config.and_then(|c| c.user)),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(err) => {
                return Err(self.map_control_err("failed inspecting base image", err));
            }
        }

        let streaming = self.streaming().await?;
        let pull_opts = CreateImageOptionsBuilder::default()
            .from_image(image)
            .build();
        let pull_fut = async {
            let mut stream = streaming.create_image(Some(pull_opts), None, None);
            while let Some(item) = stream.next().await {
                let info = item.map_err(|err| {
                    ProviderError::ImageBuild(format!("failed pulling image `{image}`: {err}"))
                })?;
                if let Some(detail) = info.error_detail
                    && let Some(msg) = detail.message
                {
                    return Err(ProviderError::ImageBuild(format!(
                        "failed pulling image `{image}`: {msg}"
                    )));
                }
            }
            Ok::<(), ProviderError>(())
        };
        tokio::time::timeout(self.build_timeout, pull_fut)
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "base_snapshot_build_timeout",
                timeout_secs: self.build_timeout.as_secs(),
                env_var: ENV_BUILD_TIMEOUT_SECS,
            })??;

        let inspected = control
            .inspect_image(image)
            .await
            .map_err(|err| self.map_control_err("failed inspecting pulled base image", err))?;
        Ok(inspected.config.and_then(|c| c.user))
    }

    async fn ensure_custom_dockerfile_raw(
        &self,
        arch: TargetArch,
        worktree_root: &Path,
        dockerfile_rel_path: &str,
        raw_hash: &str,
        force_rebuild: bool,
        no_cache: bool,
    ) -> Result<(String, Option<String>), ProviderError> {
        let control = self.control().await?;
        let raw_tag = base_intermediate_tag(arch, raw_hash);

        if !force_rebuild {
            match control.inspect_image(&raw_tag).await {
                Ok(existing) => {
                    let user = existing.config.and_then(|c| c.user);
                    return Ok((raw_tag, user));
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(err) => {
                    return Err(self.map_control_err("failed inspecting intermediate image", err));
                }
            }
        }

        let created_at = now_rfc3339();
        let mut labels: HashMap<&str, &str> = HashMap::new();
        labels.insert("dev.offrig.managed", "true");
        labels.insert("dev.offrig.kind", SnapshotKind::BaseIntermediate.as_label());
        labels.insert("dev.offrig.env_hash", raw_hash);
        labels.insert("dev.offrig.arch", arch.as_str());
        labels.insert("dev.offrig.created_at", &created_at);
        labels.insert("dev.offrig.schema", "1");

        let options = BuildImageOptionsBuilder::default()
            .dockerfile(dockerfile_rel_path)
            .t(&raw_tag)
            .rm(true)
            .nocache(no_cache)
            .labels(&labels)
            .build();

        let tar_stream = stream_worktree_tar_context(
            worktree_root.to_path_buf(),
            dockerfile_rel_path.to_string(),
        )?;
        let streaming = self.streaming().await?;
        let build_fut = async {
            let mut stream =
                streaming.build_image(options, None, Some(body_try_stream(tar_stream)));
            while let Some(item) = stream.next().await {
                let info = item.map_err(|err| ProviderError::ImageBuild(err.to_string()))?;
                if let Some(detail) = info.error_detail
                    && let Some(msg) = detail.message
                {
                    return Err(ProviderError::ImageBuild(msg));
                }
            }
            Ok::<(), ProviderError>(())
        };

        tokio::time::timeout(self.build_timeout, build_fut)
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "base_snapshot_build_timeout",
                timeout_secs: self.build_timeout.as_secs(),
                env_var: ENV_BUILD_TIMEOUT_SECS,
            })??;

        let inspected = control.inspect_image(&raw_tag).await.map_err(|err| {
            self.map_control_err("failed inspecting built intermediate image", err)
        })?;
        Ok((raw_tag, inspected.config.and_then(|c| c.user)))
    }

    fn base_snapshot_labels(&self, arch: TargetArch, env_hash: &str) -> HashMap<String, String> {
        let mut labels = HashMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            SnapshotKind::Base.as_label().to_string(),
        );
        labels.insert("dev.offrig.env_hash".to_string(), env_hash.to_string());
        labels.insert("dev.offrig.arch".to_string(), arch.as_str().to_string());
        labels.insert("dev.offrig.created_at".to_string(), now_rfc3339());
        labels.insert("dev.offrig.schema".to_string(), "1".to_string());
        labels
    }

    fn validate_resources(
        &self,
        caps: &RigCapabilities,
        resources: &ResourceSpec,
        reject_disk: bool,
    ) -> Result<(), ProviderError> {
        if reject_disk && resources.disk_mib.is_some() {
            return Err(ProviderError::InvalidResource(
                "DockerProvider does not support resizing `disk_mib` (Docker Engine has no portable live rootfs quota resize)".to_string(),
            ));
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
                    "requested `cpu = {cpu}` exceeds Docker host capacity (`max_cpu = {max_cpu}`)"
                )));
            }
        }
        if let Some(mem) = resources.memory_mib {
            if mem < MIN_MEMORY_MIB {
                return Err(ProviderError::InvalidResource(format!(
                    "`memory_mib` must be at least {MIN_MEMORY_MIB} MiB"
                )));
            }
            if let Some(max_mem) = caps.max_memory_mib
                && mem > max_mem
            {
                return Err(ProviderError::InvalidResource(format!(
                    "requested `memory_mib = {mem}` exceeds Docker host capacity (`max_memory_mib = {max_mem}` MiB)"
                )));
            }
        }
        Ok(())
    }

    fn compute_docker_limits(
        resources: &ResourceSpec,
        swap_limit: bool,
    ) -> (Option<i64>, Option<i64>, Option<i64>) {
        let nano_cpus = resources
            .cpu
            .map(|c| i64::from(c).saturating_mul(NANO_CPUS_PER_CORE));
        let memory = resources
            .memory_mib
            .and_then(|m| i64::try_from(m).ok())
            .map(|m| m.saturating_mul(BYTES_PER_MIB));
        // Per Moby `UpdateContainer` (`docs/research/m2-runtime-and-crates.md`),
        // update MemorySwap alongside Memory whenever the host enables swap limits
        // so live scale-up and scale-down both succeed in one update call.
        let memory_swap = if swap_limit {
            memory.map(|bytes| bytes.saturating_mul(2))
        } else {
            None
        };
        (nano_cpus, memory, memory_swap)
    }

    /// Read `/var/lib/offrig/applied-lock-hash` from a container (running or stopped)
    /// without starting it via `download_from_container`.
    async fn read_applied_lock_hash(&self, container_id: &str) -> Option<String> {
        let control = self.control().await.ok()?;
        let opts = DownloadFromContainerOptionsBuilder::default()
            .path(APPLIED_LOCK_HASH_REMOTE_PATH)
            .build();
        let mut stream = control.download_from_container(container_id, Some(opts));
        let mut tar_bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let Ok(bytes) = chunk else {
                return None;
            };
            tar_bytes.extend_from_slice(&bytes);
            if tar_bytes.len() > 64 * 1024 {
                return None;
            }
        }
        if tar_bytes.is_empty() {
            return None;
        }
        let mut archive = tar::Archive::new(io::Cursor::new(tar_bytes));
        let mut entries = archive.entries().ok()?;
        let mut first = entries.next()?.ok()?;
        let mut text = String::new();
        first.read_to_string(&mut text).ok()?;
        let trimmed = text.trim();
        (trimmed.len() == 64
            && trimmed
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| trimmed.to_string())
    }

    async fn inspect_sandbox_info(&self, container_id: &str) -> Result<SandboxInfo, ProviderError> {
        let control = self.control().await?;
        let inspected = control
            .inspect_container(container_id, None)
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SandboxNotFound(container_id.to_string()),
                other => self.map_control_err("failed inspecting Sandbox", other),
            })?;

        let id = inspected.id.unwrap_or_else(|| container_id.to_string());
        let name = inspected
            .name
            .map(|n| n.trim_start_matches('/').to_string())
            .unwrap_or_else(|| id.clone());
        let labels: BTreeMap<String, String> = inspected
            .config
            .as_ref()
            .and_then(|c| c.labels.clone())
            .unwrap_or_default()
            .into_iter()
            .collect();
        let image = inspected.config.and_then(|c| c.image);
        let image_id = inspected.image;
        let state = match inspected
            .state
            .and_then(|s| s.status)
            .map(|st| st.to_string().to_ascii_lowercase())
            .as_deref()
        {
            Some("running") => SandboxState::Running,
            Some("created") => SandboxState::Created,
            Some("exited") | Some("stopped") => SandboxState::Stopped,
            Some(other) => SandboxState::Other(other.to_string()),
            None => SandboxState::Other("unknown".to_string()),
        };
        let resources = host_config_to_resources(inspected.host_config.as_ref());
        let applied_lock_hash = self.read_applied_lock_hash(&id).await;
        let kind = labels
            .get("dev.offrig.kind")
            .and_then(|k| SandboxKind::from_label(k))
            .unwrap_or(SandboxKind::Sandbox);

        Ok(SandboxInfo {
            id: SandboxId(id),
            name,
            kind,
            state,
            env_hash: non_empty_label(&labels, "dev.offrig.env_hash").unwrap_or_default(),
            lock_hash: non_empty_label(&labels, "dev.offrig.lock_hash").unwrap_or_default(),
            applied_lock_hash,
            worktree_hash: non_empty_label(&labels, "dev.offrig.worktree").unwrap_or_default(),
            worktree_path: non_empty_label(&labels, "dev.offrig.worktree_path"),
            repo_id: non_empty_label(&labels, "dev.offrig.repo"),
            image,
            image_id,
            arch: non_empty_label(&labels, "dev.offrig.arch").and_then(|a| TargetArch::parse(&a)),
            created_at: non_empty_label(&labels, "dev.offrig.created_at"),
            resources,
            labels,
        })
    }

    /// Inject `offrigd` directly into a stopped container before `start_sandbox` (`ADR-0008`).
    async fn inject_worker_stopped(
        &self,
        container_id: &str,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let tar_bytes = pack_worker_archive("offrigd", &sidecar.bytes)?;
        let opts = UploadToContainerOptionsBuilder::default()
            .path(WORKER_REMOTE_DIR)
            .build();
        control
            .upload_to_container(container_id, Some(opts), body_full(Bytes::from(tar_bytes)))
            .await
            .map_err(|err| {
                if matches!(err, bollard::errors::Error::RequestTimeoutError) {
                    ProviderError::Timeout {
                        limit: "docker_control_timeout",
                        timeout_secs: self.control_timeout.as_secs(),
                        env_var: ENV_DOCKER_TIMEOUT_SECS,
                    }
                } else {
                    ProviderError::WorkerSidecar(format!(
                        "failed injecting offrigd into stopped Sandbox `{container_id}`: {err}"
                    ))
                }
            })
    }

    /// Verify the installed `/usr/local/lib/offrig/offrigd --fingerprint` inside a
    /// running **Sandbox**, performing an atomic `offrigd --replace` hot-upgrade if
    /// missing or mismatched (avoids `ETXTBSY` while PID 1 runs).
    async fn ensure_worker_running(
        &self,
        container_id: &str,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        if let Ok(Some(fp)) = self.probe_remote_fingerprint(container_id).await
            && fp == sidecar.fingerprint
        {
            return Ok(());
        }

        let control = self.control().await?;
        let nonce = UPLOAD_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("offrigd.tmp.{}.{nonce}", std::process::id());
        let tmp_path = format!("{WORKER_REMOTE_DIR}/{tmp_name}");
        let tar_bytes = pack_worker_archive(&tmp_name, &sidecar.bytes)?;
        let opts = UploadToContainerOptionsBuilder::default()
            .path(WORKER_REMOTE_DIR)
            .build();
        control
            .upload_to_container(container_id, Some(opts), body_full(Bytes::from(tar_bytes)))
            .await
            .map_err(|err| {
                if matches!(err, bollard::errors::Error::RequestTimeoutError) {
                    ProviderError::Timeout {
                        limit: "docker_control_timeout",
                        timeout_secs: self.control_timeout.as_secs(),
                        env_var: ENV_DOCKER_TIMEOUT_SECS,
                    }
                } else {
                    ProviderError::WorkerSidecar(format!(
                        "failed uploading replacement offrigd to Sandbox `{container_id}`: {err}"
                    ))
                }
            })?;

        let (exit_code, _stdout, stderr) = self
            .exec_collect_output(
                container_id,
                vec![
                    tmp_path.clone(),
                    "--replace".to_string(),
                    WORKER_REMOTE_PATH.to_string(),
                ],
                Some("0"),
            )
            .await?;
        if exit_code != 0 {
            return Err(ProviderError::WorkerSidecar(format!(
                "atomic `offrigd --replace` failed with exit {exit_code}: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    async fn probe_remote_fingerprint(
        &self,
        container_id: &str,
    ) -> Result<Option<String>, ProviderError> {
        let (exit_code, stdout, _stderr) = self
            .exec_collect_output(
                container_id,
                vec![WORKER_REMOTE_PATH.to_string(), "--fingerprint".to_string()],
                None,
            )
            .await?;
        if exit_code == 0 {
            let fp = stdout.trim().to_string();
            if !fp.is_empty() {
                return Ok(Some(fp));
            }
        }
        Ok(None)
    }

    async fn exec_collect_output(
        &self,
        container_id: &str,
        cmd: Vec<String>,
        user: Option<&str>,
    ) -> Result<(i64, String, String), ProviderError> {
        let control = self.control().await?;
        let exec = control
            .create_exec(
                container_id,
                CreateExecOptions {
                    cmd: Some(cmd),
                    user: user.map(str::to_owned),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    tty: Some(false),
                    ..Default::default()
                },
            )
            .await
            .map_err(|err| self.map_control_err("failed creating Worker control command", err))?;

        let started = control
            .start_exec(
                &exec.id,
                Some(StartExecOptions {
                    detach: false,
                    tty: false,
                    output_capacity: None,
                }),
            )
            .await
            .map_err(|err| self.map_control_err("failed starting Worker control command", err))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let StartExecResults::Attached { mut output, .. } = started {
            while let Some(chunk) = output.next().await {
                match chunk {
                    Ok(LogOutput::StdOut { message }) | Ok(LogOutput::Console { message }) => {
                        stdout.extend_from_slice(&message);
                    }
                    Ok(LogOutput::StdErr { message }) => {
                        stderr.extend_from_slice(&message);
                    }
                    _ => {}
                }
            }
        }

        let inspected = control
            .inspect_exec(&exec.id)
            .await
            .map_err(|err| self.map_control_err("failed inspecting Worker control command", err))?;
        Ok((
            inspected.exit_code.unwrap_or(1),
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    }
}

#[async_trait]
impl Provider for DockerProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        Ok(self.probed_daemon().await?.caps.clone())
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let control = self.control().await?;
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);

        if !spec.force_rebuild {
            match control.inspect_image(&tag).await {
                Ok(existing) => {
                    let id = existing.id.unwrap_or_else(|| tag.clone());
                    return Ok(SnapshotRef {
                        id: SnapshotId(id),
                        tag,
                        env_hash: spec.env_hash.clone(),
                        arch: spec.arch,
                    });
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(err) => {
                    return Err(self.map_control_err("failed inspecting Base Snapshot", err));
                }
            }
        }

        let labels = self.base_snapshot_labels(spec.arch, &spec.env_hash);
        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { dockerfile } => {
                let tar_bytes = build_dockerfile_tar_context(dockerfile)?;
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CuratedDerived {
                base_dockerfile,
                base_env_hash,
                packages,
                mise_files,
                setup,
            } => {
                let parent_spec = BaseSnapshotSpec {
                    arch: spec.arch,
                    env_hash: base_env_hash.clone(),
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: base_dockerfile.clone(),
                    },
                    force_rebuild: false,
                    no_cache: false,
                };
                let parent_ref = self.ensure_base_snapshot(&parent_spec).await?;
                let derived_df = render_curated_derived_dockerfile(
                    &parent_ref.tag,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes = build_wrapper_tar_context(&derived_df, mise_files)?;
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CustomImage {
                image,
                packages,
                mise_files,
                setup,
            } => {
                let declared_user = self.ensure_image_present_and_inspect_user(image).await?;
                let wrapper_df = render_custom_wrapper_dockerfile(
                    image,
                    declared_user.as_deref(),
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes = build_wrapper_tar_context(&wrapper_df, mise_files)?;
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CustomDockerfile {
                worktree_root,
                dockerfile_rel_path,
                raw_hash,
                packages,
                mise_files,
                setup,
            } => {
                let (raw_tag, declared_user) = self
                    .ensure_custom_dockerfile_raw(
                        spec.arch,
                        worktree_root,
                        dockerfile_rel_path,
                        raw_hash,
                        spec.force_rebuild,
                        spec.no_cache,
                    )
                    .await?;
                let wrapper_df = render_custom_wrapper_dockerfile(
                    &raw_tag,
                    declared_user.as_deref(),
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes = build_wrapper_tar_context(&wrapper_df, mise_files)?;
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
        }

        let inspected = control
            .inspect_image(&tag)
            .await
            .map_err(|err| self.map_control_err("failed inspecting built Base Snapshot", err))?;

        Ok(SnapshotRef {
            id: SnapshotId(inspected.id.unwrap_or_else(|| tag.clone())),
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
        let control = self.control().await?;
        let container = control
            .inspect_container(&sandbox_id.0, None)
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SandboxNotFound(sandbox_id.0.clone()),
                other => self.map_control_err("failed inspecting Sandbox for Snapshot", other),
            })?;

        let c_cfg = container.config.unwrap_or_default();
        let parent_image_ref = container.image.as_deref().or(c_cfg.image.as_deref());

        let (parent_entrypoint, parent_cmd) = if let Some(img_ref) = parent_image_ref {
            match control.inspect_image(img_ref).await {
                Ok(img) => {
                    let ic = img.config.unwrap_or_default();
                    (ic.entrypoint, ic.cmd)
                }
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };

        // Per Moby `daemon/commit.go` (`docs/research/m2-runtime-and-crates.md`),
        // if both `Entrypoint` and `Cmd` are empty on the commit config, Docker copies
        // the container's `Cmd` (`["/usr/local/lib/offrig/offrigd", "supervisor"]`).
        // Restore parent image's Entrypoint/Cmd or fall back to `["/bin/sh"]`.
        let has_entrypoint = parent_entrypoint.as_ref().is_some_and(|ep| !ep.is_empty());
        let has_cmd = parent_cmd.as_ref().is_some_and(|c| !c.is_empty());
        let commit_cmd = if has_entrypoint || has_cmd {
            parent_cmd
        } else {
            Some(vec!["/bin/sh".to_string()])
        };

        let (repo_name, tag_name) = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `repo` metadata".to_string())
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `lock_hash` metadata".to_string())
                })?;
                let short = &lock[..lock.len().min(12)];
                (
                    "offrig/deps",
                    format!("{repo}-{}-{short}", meta.arch.as_str()),
                )
            }
            SnapshotKind::Saved => {
                let name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot requires `name` metadata".to_string())
                })?;
                ("offrig/saved", name.to_string())
            }
            other => {
                return Err(ProviderError::Other(format!(
                    "capture_snapshot only supports deps and saved kinds, got {other:?}"
                )));
            }
        };
        let full_tag = format!("{repo_name}:{tag_name}");

        let mut labels: HashMap<String, String> = HashMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            meta.kind.as_label().to_string(),
        );
        labels.insert("dev.offrig.env_hash".to_string(), meta.env_hash.clone());
        labels.insert(
            "dev.offrig.arch".to_string(),
            meta.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), now_rfc3339());
        labels.insert("dev.offrig.schema".to_string(), "1".to_string());
        labels.insert(
            "dev.offrig.repo".to_string(),
            meta.repo.clone().unwrap_or_default(),
        );
        labels.insert(
            "dev.offrig.lock_hash".to_string(),
            meta.lock_hash.clone().unwrap_or_default(),
        );
        labels.insert(
            "dev.offrig.name".to_string(),
            meta.name.clone().unwrap_or_default(),
        );
        labels.insert(
            "dev.offrig.source_sandbox".to_string(),
            meta.source_sandbox.clone().unwrap_or_default(),
        );
        // Explicitly overwrite container-only worktree labels to `""` so Moby's
        // `merge(newConfig, container.Config)` never leaks them onto committed Snapshots.
        labels.insert("dev.offrig.worktree".to_string(), String::new());
        labels.insert("dev.offrig.worktree_path".to_string(), String::new());

        let opts = CommitContainerOptionsBuilder::default()
            .container(&sandbox_id.0)
            .repo(repo_name)
            .tag(&tag_name)
            .pause(true)
            .build();

        let commit_cfg = ContainerConfig {
            user: c_cfg.user,
            env: c_cfg.env,
            stop_signal: c_cfg.stop_signal,
            working_dir: Some("/workspace".to_string()),
            entrypoint: parent_entrypoint,
            cmd: commit_cmd,
            labels: Some(labels),
            ..Default::default()
        };

        let resp = control
            .commit_container(opts, commit_cfg)
            .await
            .map_err(|err| self.map_control_err("failed committing Snapshot", err))?;

        Ok(SnapshotRef {
            id: SnapshotId(resp.id),
            tag: full_tag,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let control = self.control().await?;
        let mut label_filters = vec!["dev.offrig.managed=true".to_string()];
        if let Some(kind) = filter.kind {
            label_filters.push(format!("dev.offrig.kind={}", kind.as_label()));
        }
        if let Some(ref hash) = filter.env_hash {
            label_filters.push(format!("dev.offrig.env_hash={hash}"));
        }
        if let Some(ref repo) = filter.repo {
            label_filters.push(format!("dev.offrig.repo={repo}"));
        }
        if let Some(ref lock) = filter.lock_hash {
            label_filters.push(format!("dev.offrig.lock_hash={lock}"));
        }
        if let Some(arch) = filter.arch {
            label_filters.push(format!("dev.offrig.arch={}", arch.as_str()));
        }
        let mut filters: HashMap<&str, Vec<String>> = HashMap::new();
        filters.insert("label", label_filters);
        let opts = ListImagesOptionsBuilder::default()
            .filters(&filters)
            .build();
        let images = control
            .list_images(Some(opts))
            .await
            .map_err(|err| self.map_control_err("failed listing Snapshots", err))?;

        let mut out = Vec::new();
        for img in images {
            let labels: BTreeMap<String, String> = img
                .labels
                .into_iter()
                .filter(|(_, v)| !v.is_empty())
                .collect();
            let Some(kind) = labels
                .get("dev.offrig.kind")
                .and_then(|s| SnapshotKind::from_label(s))
            else {
                continue;
            };
            if kind == SnapshotKind::BaseIntermediate
                && !filter.include_intermediate
                && filter.kind != Some(SnapshotKind::BaseIntermediate)
            {
                continue;
            }
            let tag = img
                .repo_tags
                .into_iter()
                .find(|t| t != "<none>:<none>")
                .unwrap_or_else(|| img.id.clone());
            out.push(SnapshotInfo {
                id: SnapshotId(img.id),
                tag,
                kind,
                name: non_empty_label(&labels, "dev.offrig.name"),
                env_hash: non_empty_label(&labels, "dev.offrig.env_hash").unwrap_or_default(),
                repo: non_empty_label(&labels, "dev.offrig.repo"),
                lock_hash: non_empty_label(&labels, "dev.offrig.lock_hash"),
                arch: non_empty_label(&labels, "dev.offrig.arch")
                    .and_then(|a| TargetArch::parse(&a)),
                created_at: non_empty_label(&labels, "dev.offrig.created_at"),
                size_bytes: u64::try_from(img.size).ok(),
                source_sandbox: non_empty_label(&labels, "dev.offrig.source_sandbox"),
                labels,
            });
        }
        Ok(out)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let opts = RemoveImageOptionsBuilder::default().force(false).build();
        control
            .remove_image(&id.0, Some(opts), None)
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SnapshotNotFound(id.0.clone()),
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 409, ..
                } => ProviderError::SnapshotInUse(id.0.clone()),
                other => self.map_control_err("failed deleting Snapshot", other),
            })?;
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        let probed = self.probed_daemon().await?;
        self.validate_resources(&probed.caps, &req.resources, false)?;
        if req.resources.disk_mib.is_some() && !req.quiet_warnings {
            eprintln!(
                "offrig: warning: `[resources].disk_mib` is not enforced by DockerProvider and will be ignored"
            );
        }

        let control = self.control().await?;
        let sidecar = self.sidecar_locator.locate(req.snapshot.arch)?;
        let short_wt = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let name = match req.kind {
            SandboxKind::Sandbox => format!("offrig-{}-{short_wt}", req.repo_slug),
            SandboxKind::Isolated => {
                format!("offrig-iso-{}-{}", req.repo_slug, short_random_nonce8())
            }
            SandboxKind::Builder => {
                format!("offrig-builder-{}-{}", req.repo_slug, short_random_nonce8())
            }
        };
        let created_at = now_rfc3339();

        let mut labels = HashMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            req.kind.as_label().to_string(),
        );
        if req.kind != SandboxKind::Builder {
            labels.insert("dev.offrig.worktree".to_string(), req.worktree_hash.clone());
            labels.insert(
                "dev.offrig.worktree_path".to_string(),
                req.worktree_path.clone(),
            );
        }
        labels.insert("dev.offrig.repo".to_string(), req.repo_id.clone());
        labels.insert(
            "dev.offrig.env_hash".to_string(),
            req.snapshot.env_hash.clone(),
        );
        if !req.lock_hash.is_empty() {
            labels.insert("dev.offrig.lock_hash".to_string(), req.lock_hash.clone());
        }
        labels.insert(
            "dev.offrig.arch".to_string(),
            req.snapshot.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), created_at.clone());

        let (nano_cpus, memory, memory_swap) =
            Self::compute_docker_limits(&req.resources, probed.swap_limit);
        let host_config = if nano_cpus.is_some() || memory.is_some() {
            Some(HostConfig {
                nano_cpus,
                memory,
                memory_swap,
                ..Default::default()
            })
        } else {
            None
        };

        let create_opts = CreateContainerOptionsBuilder::default().name(&name).build();
        let body = ContainerCreateBody {
            image: Some(req.snapshot.tag.clone()),
            cmd: Some(vec![
                WORKER_REMOTE_PATH.to_string(),
                "supervisor".to_string(),
            ]),
            working_dir: Some("/workspace".to_string()),
            labels: Some(labels.clone()),
            host_config,
            ..Default::default()
        };

        let created = control
            .create_container(Some(create_opts), body)
            .await
            .map_err(|err| self.map_control_err("failed creating Sandbox", err))?;

        // Pre-start injection of static `offrigd` into `/usr/local/lib/offrig/offrigd` (ADR-0008).
        if let Err(err) = self.inject_worker_stopped(&created.id, &sidecar).await {
            let rm_opts = RemoveContainerOptionsBuilder::default().force(true).build();
            let _ = control.remove_container(&created.id, Some(rm_opts)).await;
            return Err(err);
        }

        let btree_labels: BTreeMap<String, String> = labels.into_iter().collect();
        Ok(SandboxInfo {
            id: SandboxId(created.id),
            name,
            kind: req.kind,
            state: SandboxState::Created,
            env_hash: req.snapshot.env_hash.clone(),
            lock_hash: req.lock_hash.clone(),
            applied_lock_hash: None,
            worktree_hash: if req.kind == SandboxKind::Builder {
                String::new()
            } else {
                req.worktree_hash.clone()
            },
            worktree_path: (req.kind != SandboxKind::Builder).then(|| req.worktree_path.clone()),
            repo_id: Some(req.repo_id.clone()),
            image: Some(req.snapshot.tag.clone()),
            image_id: Some(req.snapshot.id.0.clone()),
            arch: Some(req.snapshot.arch),
            created_at: Some(created_at),
            resources: ResourceSpec {
                cpu: req.resources.cpu,
                memory_mib: req.resources.memory_mib,
                disk_mib: None,
            },
            labels: btree_labels,
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let arch = self.target_arch().await?;
        let sidecar = self.sidecar_locator.locate(arch)?;
        // Ensure latest `offrigd` is in place before starting PID 1 `offrigd supervisor`.
        self.inject_worker_stopped(&id.0, &sidecar).await?;
        let control = self.control().await?;
        match control.start_container(&id.0, None).await {
            Ok(()) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => Ok(()),
            Err(err) => Err(self.map_control_err("failed starting Sandbox", err)),
        }
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let opts = StopContainerOptionsBuilder::default().t(5).build();
        match control.stop_container(&id.0, Some(opts)).await {
            Ok(()) => Ok(()),
            // Docker returns 304 Not Modified when container is already stopped; keep idempotent.
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Err(ProviderError::SandboxNotFound(id.0.clone())),
            Err(err) => Err(self.map_control_err("failed stopping Sandbox", err)),
        }
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let opts = RemoveContainerOptionsBuilder::default().force(true).build();
        control
            .remove_container(&id.0, Some(opts))
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SandboxNotFound(id.0.clone()),
                other => self.map_control_err("failed deleting Sandbox", other),
            })
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        let probed = self.probed_daemon().await?;
        self.validate_resources(&probed.caps, resources, true)?;
        if resources.cpu.is_none() && resources.memory_mib.is_none() {
            return Err(ProviderError::InvalidResource(
                "specify at least one of `--cpu` or `--memory` to resize a Sandbox".to_string(),
            ));
        }

        let (nano_cpus, memory, memory_swap) =
            Self::compute_docker_limits(resources, probed.swap_limit);
        let control = self.control().await?;
        let body = ContainerUpdateBody {
            nano_cpus,
            memory,
            memory_swap,
            ..Default::default()
        };
        control
            .update_container(&id.0, body)
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SandboxNotFound(id.0.clone()),
                other => self.map_control_err("failed resizing Sandbox", other),
            })?;

        self.inspect_sandbox_info(&id.0).await
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let control = self.control().await?;
        let mut label_filters = vec!["dev.offrig.managed=true".to_string()];
        if let Some(kind) = filter.kind {
            label_filters.push(format!("dev.offrig.kind={}", kind.as_label()));
        } else if !filter.include_ephemeral {
            label_filters.push(format!(
                "dev.offrig.kind={}",
                SandboxKind::Sandbox.as_label()
            ));
        }
        if let Some(ref wt) = filter.worktree_hash {
            label_filters.push(format!("dev.offrig.worktree={wt}"));
        }
        if let Some(ref repo) = filter.repo_id {
            label_filters.push(format!("dev.offrig.repo={repo}"));
        }
        let mut filters: HashMap<&str, Vec<String>> = HashMap::new();
        filters.insert("label", label_filters);
        let opts = ListContainersOptionsBuilder::default()
            .all(true)
            .filters(&filters)
            .build();
        let containers = control
            .list_containers(Some(opts))
            .await
            .map_err(|err| self.map_control_err("failed listing Sandboxes", err))?;

        let detailed_single = filter.worktree_hash.is_some();
        let mut out = Vec::new();
        for c in containers {
            let Some(id) = c.id else {
                continue;
            };
            if detailed_single && let Ok(info) = self.inspect_sandbox_info(&id).await {
                out.push(info);
                continue;
            }
            let name = c
                .names
                .and_then(|mut names| names.drain(..).next())
                .map(|n| n.trim_start_matches('/').to_string())
                .unwrap_or_else(|| id.clone());
            let labels: BTreeMap<String, String> =
                c.labels.unwrap_or_default().into_iter().collect();
            let kind = labels
                .get("dev.offrig.kind")
                .and_then(|k| SandboxKind::from_label(k))
                .unwrap_or(SandboxKind::Sandbox);
            let state = match c
                .state
                .map(|s| s.to_string().to_ascii_lowercase())
                .as_deref()
            {
                Some("running") => SandboxState::Running,
                Some("created") => SandboxState::Created,
                Some("exited") | Some("stopped") => SandboxState::Stopped,
                Some(other) => SandboxState::Other(other.to_string()),
                None => SandboxState::Other("unknown".to_string()),
            };
            out.push(SandboxInfo {
                id: SandboxId(id),
                name,
                kind,
                state,
                env_hash: non_empty_label(&labels, "dev.offrig.env_hash").unwrap_or_default(),
                lock_hash: non_empty_label(&labels, "dev.offrig.lock_hash").unwrap_or_default(),
                applied_lock_hash: None,
                worktree_hash: non_empty_label(&labels, "dev.offrig.worktree").unwrap_or_default(),
                worktree_path: non_empty_label(&labels, "dev.offrig.worktree_path"),
                repo_id: non_empty_label(&labels, "dev.offrig.repo"),
                image: c.image,
                image_id: c.image_id,
                arch: non_empty_label(&labels, "dev.offrig.arch")
                    .and_then(|a| TargetArch::parse(&a)),
                created_at: non_empty_label(&labels, "dev.offrig.created_at"),
                resources: ResourceSpec::default(),
                labels,
            });
        }
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let arch = self.target_arch().await?;
        let sidecar = self.sidecar_locator.locate(arch)?;
        self.ensure_worker_running(&id.0, &sidecar).await?;

        let control = self.control().await?;
        let exec = control
            .create_exec(
                &id.0,
                CreateExecOptions {
                    cmd: Some(vec![WORKER_REMOTE_PATH.to_string(), "worker".to_string()]),
                    working_dir: Some("/workspace".to_string()),
                    attach_stdin: Some(true),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    tty: Some(false),
                    ..Default::default()
                },
            )
            .await
            .map_err(|err| self.map_control_err("failed creating Worker exec", err))?;

        let streaming = self.streaming().await?;
        let started = streaming
            .start_exec(
                &exec.id,
                Some(StartExecOptions {
                    detach: false,
                    tty: false,
                    output_capacity: None,
                }),
            )
            .await
            .map_err(|err| {
                ProviderError::Transport(format!("failed attaching Worker exec: {err}"))
            })?;

        match started {
            StartExecResults::Attached { output, input } => {
                Ok(Box::pin(DockerExecStream::new(output, input)))
            }
            StartExecResults::Detached => Err(ProviderError::Transport(
                "Docker start_exec returned Detached for attached Worker stream".to_string(),
            )),
        }
    }

    fn recreate_hint(&self, _sandbox: &SandboxInfo) -> Option<String> {
        Some("offrig sandbox reset".to_string())
    }
}

fn non_empty_label(labels: &BTreeMap<String, String>, key: &str) -> Option<String> {
    labels.get(key).filter(|v| !v.is_empty()).cloned()
}

fn host_config_to_resources(hc: Option<&HostConfig>) -> ResourceSpec {
    let Some(hc) = hc else {
        return ResourceSpec::default();
    };
    let cpu = hc
        .nano_cpus
        .filter(|&n| n > 0)
        .and_then(|n| u32::try_from(n / NANO_CPUS_PER_CORE).ok())
        .filter(|&c| c > 0);
    let memory_mib = hc
        .memory
        .filter(|&m| m > 0)
        .and_then(|m| u64::try_from(m / BYTES_PER_MIB).ok())
        .filter(|&m| m > 0);
    ResourceSpec {
        cpu,
        memory_mib,
        disk_mib: None,
    }
}

fn short_random_nonce8() -> String {
    let seq = CONTAINER_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}:{seq}:{nanos}", std::process::id());
    blake3::hash(seed.as_bytes()).to_hex()[..8].to_string()
}

type ExecOutputStream =
    Pin<Box<dyn futures_util::Stream<Item = Result<LogOutput, bollard::errors::Error>> + Send>>;
type ExecInputSink = Pin<Box<dyn AsyncWrite + Send>>;

/// Adapts `bollard`'s `StartExecResults::Attached` into a clean `AsyncRead + AsyncWrite`
/// stream for `WorkerSession`, isolating `LogOutput::StdErr` from binary `yamux` bytes.
pub struct DockerExecStream {
    output: ExecOutputStream,
    input: ExecInputSink,
    leftover: Bytes,
    saw_stdout: bool,
    stderr_ring: VecDeque<u8>,
}

impl DockerExecStream {
    fn new(output: ExecOutputStream, input: ExecInputSink) -> Self {
        Self {
            output,
            input,
            leftover: Bytes::new(),
            saw_stdout: false,
            stderr_ring: VecDeque::new(),
        }
    }

    fn push_stderr(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.stderr_ring.len() >= STDERR_RING_LIMIT {
                self.stderr_ring.pop_front();
            }
            self.stderr_ring.push_back(b);
        }
    }

    fn stderr_tail(&self) -> String {
        let bytes: Vec<u8> = self.stderr_ring.iter().copied().collect();
        String::from_utf8_lossy(&bytes).trim().to_string()
    }
}

impl AsyncRead for DockerExecStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.leftover.is_empty() {
            let n = self.leftover.len().min(buf.remaining());
            let chunk = self.leftover.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.output.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    if !self.saw_stdout && !self.stderr_ring.is_empty() {
                        let tail = self.stderr_tail();
                        return Poll::Ready(Err(io::Error::other(format!(
                            "offrigd worker exited before handshake (stderr: {tail})"
                        ))));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(Some(Ok(LogOutput::StdOut { message })))
                | Poll::Ready(Some(Ok(LogOutput::Console { message }))) => {
                    if message.is_empty() {
                        continue;
                    }
                    self.saw_stdout = true;
                    let mut bytes = message;
                    let n = bytes.len().min(buf.remaining());
                    let head = bytes.split_to(n);
                    buf.put_slice(&head);
                    if !bytes.is_empty() {
                        self.leftover = bytes;
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(LogOutput::StdErr { message }))) => {
                    self.push_stderr(&message);
                    continue;
                }
                Poll::Ready(Some(Ok(LogOutput::StdIn { .. }))) => continue,
            }
        }
    }
}

impl AsyncWrite for DockerExecStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.input.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.input.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.input.as_mut().poll_shutdown(cx)
    }
}

fn parse_optional_timeout_env(var: &'static str) -> Result<Option<u64>, ProviderError> {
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
                    reason: "timeout must be greater than zero".to_string(),
                });
            }
            Ok(Some(parsed))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ProviderError::InvalidEnv {
            env_var: var,
            value: "<non-unicode>".to_string(),
            reason: "value must be valid UTF-8".to_string(),
        }),
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_host_schemes_strictly() {
        assert_eq!(
            parse_docker_host("unix:///var/run/docker.sock").unwrap(),
            LocalDockerEndpoint::Unix(PathBuf::from("/var/run/docker.sock"))
        );
        assert_eq!(
            parse_docker_host("tcp://127.0.0.1:2375").unwrap(),
            LocalDockerEndpoint::Http("http://127.0.0.1:2375".to_string())
        );
        assert_eq!(
            parse_docker_host("http://127.0.0.1:2375").unwrap(),
            LocalDockerEndpoint::Http("http://127.0.0.1:2375".to_string())
        );
        assert!(parse_docker_host("ssh://devbox").is_err());
        assert!(parse_docker_host("https://example.com:2376").is_err());
    }

    #[test]
    fn socket_candidates_follow_priority_order() {
        let list = default_unix_socket_candidates(
            Some(Path::new("/Users/dev")),
            Some(Path::new("/run/user/1000")),
        );
        assert_eq!(
            list,
            vec![
                PathBuf::from("/Users/dev/.orbstack/run/docker.sock"),
                PathBuf::from("/Users/dev/.docker/run/docker.sock"),
                PathBuf::from("/var/run/docker.sock"),
                PathBuf::from("/run/user/1000/docker.sock"),
                PathBuf::from("/run/user/1000/podman/podman.sock"),
            ]
        );
    }

    #[test]
    fn docker_limits_pair_memory_and_swap_when_swap_limit_enabled() {
        let res = ResourceSpec {
            cpu: Some(4),
            memory_mib: Some(2048),
            disk_mib: None,
        };
        let (ncpu, mem, swap) = DockerProvider::compute_docker_limits(&res, true);
        assert_eq!(ncpu, Some(4_000_000_000));
        assert_eq!(mem, Some(2048 * 1024 * 1024));
        assert_eq!(swap, Some(4096 * 1024 * 1024));

        let (_, mem2, swap2) = DockerProvider::compute_docker_limits(&res, false);
        assert_eq!(mem2, Some(2048 * 1024 * 1024));
        assert_eq!(swap2, None);
    }
}
