use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bollard::container::{LogOutput, StartContainerResult, StopContainerResult};
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::models::{ContainerConfig, ContainerCreateBody, ContainerUpdateBody, HostConfig};
use bollard::query_parameters::{
    BuildImageOptionsBuilder, CommitContainerOptionsBuilder, CreateContainerOptionsBuilder,
    CreateImageOptionsBuilder, DownloadFromContainerOptionsBuilder, InspectImageOptions,
    ListContainersOptionsBuilder, ListImagesOptionsBuilder, RemoveContainerOptionsBuilder,
    RemoveImageOptionsBuilder, StopContainerOptionsBuilder, UploadToContainerOptionsBuilder,
};
use bollard::{API_DEFAULT_VERSION, Docker, body_full, body_try_stream};
use bytes::Bytes;
use futures_util::StreamExt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::OnceCell;

use crate::config::DockerMode;
use crate::provider::base_image::{
    base_intermediate_tag, base_snapshot_tag, build_dockerfile_tar_context,
    build_wrapper_tar_context, deps_snapshot_tag, render_curated_derived_dockerfile,
    render_custom_wrapper_dockerfile, saved_snapshot_tag, stream_worktree_tar_context,
};
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator, pack_worker_archive};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    DockerTransport, Provider, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter,
    SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo,
    SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch, validate_resource_spec,
};

pub const ENV_DOCKER_TIMEOUT_SECS: &str = "OFFRIG_DOCKER_TIMEOUT_SECS";
pub const ENV_BUILD_TIMEOUT_SECS: &str = "OFFRIG_BUILD_TIMEOUT_SECS";

pub const DEFAULT_CONTROL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const LOCAL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const REMOTE_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const STREAMING_CLIENT_TIMEOUT: Duration = Duration::from_secs(365 * 86_400);
const WORKER_REMOTE_DIR: &str = "/usr/local/lib/offrig";
const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const APPLIED_LOCK_HASH_REMOTE_PATH: &str = "/var/lib/offrig/applied-lock-hash";
const SUPERVISOR_REMOTE_SOCKET: &str = "/run/offrig/supervisor.sock";
const HOST_DOCKER_UPSTREAM_MOUNT: &str = "/run/offrig/host-docker.sock";
const DIND_READY_PATH: &str = "/run/offrig/dind.ready";
const DIND_FAILED_PATH: &str = "/run/offrig/dind.failed";
const HOST_DOCKER_READY_PATH: &str = "/run/offrig/host-docker.ready";
const HOST_DOCKER_FAILED_PATH: &str = "/run/offrig/host-docker.failed";
const DIND_READY_TIMEOUT_SECS: u64 = 30;
const HOST_DOCKER_READY_TIMEOUT_SECS: u64 = 15;
const SUPERVISOR_READY_TIMEOUT_SECS: u64 = 10;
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
        Self::discover_for_rig(None, docker_host.as_deref()).await
    }

    /// Discover a local Docker/Podman transport honoring explicit `[rigs.local].socket`
    /// ahead of `DOCKER_HOST` and default local socket discovery.
    pub async fn discover_for_rig(
        rig_socket: Option<&str>,
        docker_host: Option<&str>,
    ) -> Result<Self, ProviderError> {
        if let Some(sock) = rig_socket.map(str::trim).filter(|s| !s.is_empty()) {
            let path = PathBuf::from(sock);
            UnixStream::connect(&path).await.map_err(|err| {
                ProviderError::DaemonUnreachable(format!(
                    "configured local Rig socket `{sock}` is unreachable ({err})"
                ))
            })?;
            return Ok(Self {
                endpoint: LocalDockerEndpoint::Unix(path),
            });
        }
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        Self::discover_with(docker_host, home.as_deref(), xdg.as_deref()).await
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

    fn host_docker_socket_path(&self) -> Option<String> {
        match &self.endpoint {
            LocalDockerEndpoint::Unix(path) => {
                // On macOS, Docker Desktop / OrbStack run containers inside a Linux VM whose
                // in-VM daemon socket is `/var/run/docker.sock`, not the macOS host socket path.
                if cfg!(target_os = "macos") {
                    Some("/var/run/docker.sock".to_string())
                } else {
                    Some(path.to_string_lossy().into_owned())
                }
            }
            LocalDockerEndpoint::Http(_) => None,
        }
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
        let default_probe = if transport.is_local() {
            LOCAL_PROBE_TIMEOUT
        } else {
            REMOTE_PROBE_TIMEOUT
        };
        let probe_timeout = explicit_control
            .map(Duration::from_secs)
            .unwrap_or(default_probe);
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

    fn append_transport_diag(&self, msg: String) -> String {
        match self.transport.last_transport_diagnostic() {
            Some(diag) => format!("{msg} ({diag})"),
            None => msg,
        }
    }

    fn map_control_err(&self, context: &str, err: bollard::errors::Error) -> ProviderError {
        if matches!(err, bollard::errors::Error::RequestTimeoutError) {
            return ProviderError::Timeout {
                limit: "docker_control_timeout",
                timeout_secs: self.control_timeout.as_secs(),
                env_var: ENV_DOCKER_TIMEOUT_SECS,
            };
        }
        ProviderError::Transport(self.append_transport_diag(format!("{context}: {err}")))
    }

    async fn connect_and_negotiate(&self, timeout: Duration) -> Result<Docker, ProviderError> {
        let raw = self.transport.connect(timeout).await?;
        // Propagate negotiation errors so `OnceCell<Docker>` never caches an unnegotiated
        // `API_DEFAULT_VERSION` client that older daemons would permanently reject with HTTP 400.
        tokio::time::timeout(self.probe_timeout, raw.negotiate_version())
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
                    ProviderError::DaemonUnreachable(self.append_transport_diag(format!(
                        "failed negotiating Docker API version at {}: {err}",
                        self.transport.endpoint_description()
                    )))
                }
            })
    }

    async fn control(&self) -> Result<&Docker, ProviderError> {
        self.control_client
            .get_or_try_init(|| self.connect_and_negotiate(self.control_timeout))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn negotiated_client_version(
        &self,
    ) -> Result<bollard::ClientVersion, ProviderError> {
        Ok(self.control().await?.client_version())
    }

    async fn streaming(&self) -> Result<&Docker, ProviderError> {
        self.streaming_client
            .get_or_try_init(|| self.connect_and_negotiate(STREAMING_CLIENT_TIMEOUT))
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
                            ProviderError::DaemonUnreachable(self.append_transport_diag(format!(
                                "failed probing Docker at {}: {err}",
                                self.transport.endpoint_description()
                            )))
                        }
                    })?;

                let version = tokio::time::timeout(self.probe_timeout, control.version())
                    .await
                    .ok()
                    .and_then(Result::ok);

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

                let rootless = info.security_options.as_deref().map(|opts| {
                    opts.iter().any(|o| {
                        o.eq_ignore_ascii_case("name=rootless")
                            || o.to_ascii_lowercase().contains("rootless")
                    })
                });
                let runtime_kind = detect_runtime_kind(&info, version.as_ref());
                let runtime_version = version
                    .as_ref()
                    .and_then(|v| v.version.clone())
                    .or_else(|| info.server_version.clone());

                Ok(ProbedDaemon {
                    caps: RigCapabilities {
                        arch,
                        runtime_kind,
                        runtime_version,
                        rootless,
                        supports_dind: !rootless.unwrap_or(false),
                        supports_host_docker: self.transport.host_docker_socket_path().is_some(),
                        supports_resize: true,
                        supports_live_snapshot: false,
                        supports_shared_snapshots: true,
                        max_cpu,
                        max_memory_mib,
                        max_disk_mib: None,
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
                if let Some(detail) = info.error_detail {
                    let msg = detail
                        .message
                        .unwrap_or_else(|| format!("image build error (code {:?})", detail.code));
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
        match control
            .inspect_image(image, None::<InspectImageOptions>)
            .await
        {
            Ok(inspected) => return Ok(inspected.config.and_then(|c| c.user)),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(err) => {
                return Err(self.map_control_err("failed inspecting parent Base Snapshot", err));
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
                if let Some(detail) = info.error_detail {
                    let msg = detail
                        .message
                        .unwrap_or_else(|| format!("image pull error (code {:?})", detail.code));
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
            .inspect_image(image, None::<InspectImageOptions>)
            .await
            .map_err(|err| self.map_control_err("failed inspecting pulled Base Snapshot", err))?;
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
            match control
                .inspect_image(&raw_tag, None::<InspectImageOptions>)
                .await
            {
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
                if let Some(detail) = info.error_detail {
                    let msg = detail
                        .message
                        .unwrap_or_else(|| format!("image build error (code {:?})", detail.code));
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

        let inspected = control
            .inspect_image(&raw_tag, None::<InspectImageOptions>)
            .await
            .map_err(|err| {
                self.map_control_err("failed inspecting built intermediate image", err)
            })?;
        Ok((raw_tag, inspected.config.and_then(|c| c.user)))
    }

    fn base_snapshot_labels(
        &self,
        arch: TargetArch,
        env_hash: &str,
        parent_env_hash: Option<&str>,
    ) -> HashMap<String, String> {
        let mut labels = HashMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            SnapshotKind::Base.as_label().to_string(),
        );
        labels.insert("dev.offrig.env_hash".to_string(), env_hash.to_string());
        if let Some(parent) = parent_env_hash {
            labels.insert("dev.offrig.parent_env_hash".to_string(), parent.to_string());
        }
        labels.insert("dev.offrig.arch".to_string(), arch.as_str().to_string());
        labels.insert("dev.offrig.created_at".to_string(), now_rfc3339());
        labels.insert("dev.offrig.schema".to_string(), "1".to_string());
        labels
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
        let docker_mode = non_empty_label(&labels, "dev.offrig.docker_mode")
            .and_then(|m| DockerMode::from_label(&m))
            .unwrap_or(DockerMode::Off);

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
            docker_mode,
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

    /// Read `(docker_mode, runtime_user)` labels from an existing container without
    /// silently swallowing transport/daemon errors (prevents failing open to UID 0).
    async fn inspect_container_docker_meta(
        &self,
        container_id: &str,
    ) -> Result<(DockerMode, Option<String>), ProviderError> {
        let control = self.control().await?;
        let inspected = control
            .inspect_container(container_id, None)
            .await
            .map_err(|err| match err {
                bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                } => ProviderError::SandboxNotFound(container_id.to_string()),
                other => self.map_control_err("failed inspecting Sandbox metadata", other),
            })?;
        let labels = inspected.config.and_then(|c| c.labels).unwrap_or_default();
        let docker_mode = labels
            .get("dev.offrig.docker_mode")
            .and_then(|m| DockerMode::from_label(m))
            .unwrap_or(DockerMode::Off);
        let runtime_user = labels
            .get("dev.offrig.runtime_user")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok((docker_mode, runtime_user))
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

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let probed = self.probed_daemon().await?;
        validate_resource_spec("DockerProvider", &probed.caps, &spec.resources, false)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let control = self.control().await?;
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);
        match control
            .inspect_image(&tag, None::<InspectImageOptions>)
            .await
        {
            Ok(existing) => {
                let id = existing.id.unwrap_or_else(|| tag.clone());
                Ok(Some(SnapshotRef {
                    id: SnapshotId(id),
                    tag,
                    env_hash: spec.env_hash.clone(),
                    arch: spec.arch,
                }))
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(None),
            Err(err) => Err(self.map_control_err("failed inspecting Base Snapshot", err)),
        }
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        if let Some(existing) = self.lookup_base_snapshot(spec).await? {
            return Ok(existing);
        }
        let control = self.control().await?;
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);

        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { dockerfile } => {
                let labels = self.base_snapshot_labels(spec.arch, &spec.env_hash, None);
                let tar_bytes = build_dockerfile_tar_context(dockerfile)?;
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CuratedDerived {
                base_dockerfile,
                base_env_hash,
                docker_mode,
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
                    resources: ResourceSpec::default(),
                };
                let parent_ref = self.ensure_base_snapshot(&parent_spec).await?;
                let derived_df = render_curated_derived_dockerfile(
                    &parent_ref.tag,
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes =
                    build_wrapper_tar_context(&derived_df, mise_files, setup.as_deref())?;
                let labels =
                    self.base_snapshot_labels(spec.arch, &spec.env_hash, Some(base_env_hash));
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CustomImage {
                image,
                docker_mode,
                packages,
                mise_files,
                setup,
            } => {
                let declared_user = self.ensure_image_present_and_inspect_user(image).await?;
                let wrapper_df = render_custom_wrapper_dockerfile(
                    image,
                    declared_user.as_deref(),
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes =
                    build_wrapper_tar_context(&wrapper_df, mise_files, setup.as_deref())?;
                let labels = self.base_snapshot_labels(spec.arch, &spec.env_hash, None);
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
            BaseSnapshotBuild::CustomDockerfile {
                worktree_root,
                dockerfile_rel_path,
                raw_hash,
                docker_mode,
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
                    *docker_mode,
                    packages,
                    mise_files,
                    setup.as_deref(),
                );
                let tar_bytes =
                    build_wrapper_tar_context(&wrapper_df, mise_files, setup.as_deref())?;
                let labels = self.base_snapshot_labels(spec.arch, &spec.env_hash, Some(raw_hash));
                self.build_image_from_tar_bytes(&tag, tar_bytes, labels, spec.no_cache)
                    .await?;
            }
        }

        let inspected = control
            .inspect_image(&tag, None::<InspectImageOptions>)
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
        let container_labels = c_cfg.labels.unwrap_or_default();
        let parent_image_ref = container.image.as_deref().or(c_cfg.image.as_deref());

        let (parent_entrypoint, parent_cmd, parent_user) = if let Some(img_ref) = parent_image_ref {
            match control
                .inspect_image(img_ref, None::<InspectImageOptions>)
                .await
            {
                Ok(img) => {
                    let ic = img.config.unwrap_or_default();
                    (ic.entrypoint, ic.cmd, ic.user)
                }
                Err(_) => (None, None, None),
            }
        } else {
            (None, None, None)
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

        // Restore non-root `User` from `dev.offrig.runtime_user` or parent image when
        // PID 1 ran as root for `docker = "dind" | "host"` (ADR-0012).
        let container_docker_mode = container_labels
            .get("dev.offrig.docker_mode")
            .and_then(|s| DockerMode::from_label(s))
            .unwrap_or(DockerMode::Off);
        let commit_user = if container_docker_mode != DockerMode::Off {
            container_labels
                .get("dev.offrig.runtime_user")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    parent_user
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        } else {
            c_cfg.user
        };

        // Strip auto-injected `COMPOSE_PROJECT_NAME=offrig-...` so Saved/Deps Snapshots
        // never leak Worktree-specific environment variables.
        let commit_env = c_cfg.env.map(|entries| {
            entries
                .into_iter()
                .filter(|e| !e.starts_with("COMPOSE_PROJECT_NAME=offrig-"))
                .collect()
        });

        let full_tag = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `repo` metadata".to_string())
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires `lock_hash` metadata".to_string())
                })?;
                deps_snapshot_tag(repo, meta.arch, lock)
            }
            SnapshotKind::Saved => {
                let name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot requires `name` metadata".to_string())
                })?;
                saved_snapshot_tag(name)
            }
            other => {
                return Err(ProviderError::Other(format!(
                    "capture_snapshot only supports deps and saved kinds, got {other:?}"
                )));
            }
        };
        let (repo_name, tag_name) = full_tag
            .split_once(':')
            .expect("snapshot tag always contains ':'");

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
        // Explicitly overwrite container-only labels to `""` so Moby's
        // `merge(newConfig, container.Config)` never leaks them onto committed Snapshots.
        labels.insert("dev.offrig.worktree".to_string(), String::new());
        labels.insert("dev.offrig.worktree_path".to_string(), String::new());
        labels.insert("dev.offrig.docker_mode".to_string(), String::new());
        labels.insert("dev.offrig.runtime_user".to_string(), String::new());

        let previous_saved_id = if meta.kind == SnapshotKind::Saved {
            control
                .inspect_image(&full_tag, None::<InspectImageOptions>)
                .await
                .ok()
                .and_then(|img| img.id)
        } else {
            None
        };

        let is_podman = self
            .probed_daemon()
            .await
            .ok()
            .is_some_and(|p| p.caps.runtime_kind == ContainerRuntimeKind::Podman);
        let opts = CommitContainerOptionsBuilder::default()
            .container(&sandbox_id.0)
            .repo(repo_name)
            .tag(tag_name)
            .pause(!is_podman)
            .build();

        let commit_cfg = ContainerConfig {
            user: commit_user,
            env: commit_env,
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

        // When `snap save --force` overwrites an existing Saved tag, clean up the superseded
        // untagged image (best-effort: if an active Sandbox still references it, `force=false`
        // leaves it in place until `snap prune`).
        if let Some(old_id) = previous_saved_id
            && old_id != resp.id
        {
            let rm_opts = RemoveImageOptionsBuilder::default().force(false).build();
            let _ = control.remove_image(&old_id, Some(rm_opts), None).await;
        }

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
            let repo_tag = img
                .repo_tags
                .into_iter()
                .find(|t| t != "<none>:<none>")
                .map(|t| {
                    t.strip_prefix("localhost/")
                        .filter(|rest| rest.starts_with("offrig/"))
                        .map(str::to_owned)
                        .unwrap_or(t)
                });
            // A Saved image whose `offrig/saved:<name>` tag was moved by `--force` is
            // untagged (`<none>:<none>`); clear `name` so it is never selected by `<name>`
            // and can be reclaimed by `snap prune` once no Sandbox references it.
            let is_untagged_saved = kind == SnapshotKind::Saved && repo_tag.is_none();
            let tag = repo_tag.unwrap_or_else(|| img.id.clone());
            let name = if is_untagged_saved {
                None
            } else {
                non_empty_label(&labels, "dev.offrig.name")
            };
            out.push(SnapshotInfo {
                id: SnapshotId(img.id),
                tag,
                kind,
                name,
                env_hash: non_empty_label(&labels, "dev.offrig.env_hash").unwrap_or_default(),
                parent_env_hash: non_empty_label(&labels, "dev.offrig.parent_env_hash"),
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
        validate_resource_spec("DockerProvider", &probed.caps, &req.resources, false)?;
        if req.resources.disk_mib.is_some() && !req.quiet_warnings {
            eprintln!(
                "offrig: warning: `[resources].disk_mib` is not enforced by DockerProvider and will be ignored"
            );
        }

        let control = self.control().await?;
        let sidecar = self.sidecar_locator.locate(req.snapshot.arch)?;
        let effective_docker_mode = if req.kind == SandboxKind::Builder {
            DockerMode::Off
        } else {
            req.docker_mode
        };

        // Validate nested Docker runtime capabilities & ADR-0005 defense-in-depth.
        let host_docker_sock = match effective_docker_mode {
            DockerMode::Off => None,
            DockerMode::Dind => {
                if !probed.caps.supports_dind {
                    return Err(ProviderError::Other(format!(
                        "`run.docker = \"dind\"` is not supported on {} (rootless container \
                         runtime cannot run privileged nested `dockerd`; use `docker = \"host\"` \
                         or a rootful Rig)",
                        self.transport.endpoint_description()
                    )));
                }
                None
            }
            DockerMode::Host => {
                if !req.allow_host_docker {
                    return Err(ProviderError::Other(
                        "`run.docker = \"host\"` requires `allow_host_docker = true` under \
                         `[rigs.<name>]` in `~/.config/offrig/config.toml` (ADR-0005)"
                            .to_string(),
                    ));
                }
                let sock = self.transport.host_docker_socket_path().ok_or_else(|| {
                    ProviderError::Other(format!(
                        "`run.docker = \"host\"` is not supported on {} (requires a Unix \
                         Docker/Podman socket, not HTTP/TCP `DOCKER_HOST`)",
                        self.transport.endpoint_description()
                    ))
                })?;
                Some(sock)
            }
        };

        // When PID 1 runs as root for `dind`/`host`, inspect the Snapshot image's declared
        // `USER` so `offrigd supervisor` chowns `/var/run/docker.sock` to it and
        // `open_worker_stream` execs `offrigd worker` as that non-root user (ADR-0012).
        // Fail closed on inspect errors so we never leave `dev.offrig.runtime_user` unset
        // on a `user = "0"` container.
        let runtime_user = if effective_docker_mode != DockerMode::Off {
            let img_ref = if !req.snapshot.tag.is_empty() {
                req.snapshot.tag.as_str()
            } else {
                req.snapshot.id.0.as_str()
            };
            let inspected = control
                .inspect_image(img_ref, None::<InspectImageOptions>)
                .await
                .map_err(|err| {
                    self.map_control_err("failed inspecting Snapshot image user", err)
                })?;
            inspected
                .config
                .and_then(|c| c.user)
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
        } else {
            None
        };

        let short_wt = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let iso_nonce = if req.kind == SandboxKind::Isolated {
            Some(short_random_nonce8())
        } else {
            None
        };
        let name = match req.kind {
            SandboxKind::Sandbox => format!("offrig-{}-{short_wt}", req.repo_slug),
            SandboxKind::Isolated => {
                format!(
                    "offrig-iso-{}-{}",
                    req.repo_slug,
                    iso_nonce.as_deref().unwrap_or("00000000")
                )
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
        labels.insert(
            "dev.offrig.docker_mode".to_string(),
            effective_docker_mode.as_str().to_string(),
        );
        if let Some(ref ru) = runtime_user {
            labels.insert("dev.offrig.runtime_user".to_string(), ru.clone());
        }

        let (nano_cpus, memory, memory_swap) =
            Self::compute_docker_limits(&req.resources, probed.swap_limit);
        let mut hc = HostConfig {
            nano_cpus,
            memory,
            memory_swap,
            ..Default::default()
        };
        let mut has_host_config = nano_cpus.is_some() || memory.is_some();

        let mut supervisor_cmd = vec![WORKER_REMOTE_PATH.to_string(), "supervisor".to_string()];
        if let Some(ref policy) = req.runtime_policy {
            supervisor_cmd.push("--idle-minutes".to_string());
            supervisor_cmd.push(policy.idle_minutes.to_string());
            supervisor_cmd.push("--hold-cap-minutes".to_string());
            supervisor_cmd.push(policy.hold_cap_minutes.to_string());
        }
        let mut container_volumes: Option<Vec<String>> = None;
        let mut container_user: Option<String> = None;

        match effective_docker_mode {
            DockerMode::Off => {}
            DockerMode::Dind => {
                container_user = Some("0".to_string());
                hc.privileged = Some(true);
                has_host_config = true;
                container_volumes = Some(vec!["/var/lib/docker".to_string()]);
                supervisor_cmd.push("--dind".to_string());
                if let Some(ref ru) = runtime_user {
                    supervisor_cmd.push("--socket-user".to_string());
                    supervisor_cmd.push(ru.clone());
                }
            }
            DockerMode::Host => {
                container_user = Some("0".to_string());
                let host_sock = host_docker_sock.expect("validated above");
                hc.binds = Some(vec![format!("{host_sock}:{HOST_DOCKER_UPSTREAM_MOUNT}")]);
                if probed.caps.runtime_kind == ContainerRuntimeKind::Podman {
                    hc.security_opt = Some(vec!["label=disable".to_string()]);
                }
                has_host_config = true;
                supervisor_cmd.push("--host-docker".to_string());
                supervisor_cmd.push("--upstream-socket".to_string());
                supervisor_cmd.push(HOST_DOCKER_UPSTREAM_MOUNT.to_string());
                if let Some(ref ru) = runtime_user {
                    supervisor_cmd.push("--socket-user".to_string());
                    supervisor_cmd.push(ru.clone());
                }
            }
        }
        let host_config = has_host_config.then_some(hc);

        let create_opts = CreateContainerOptionsBuilder::default().name(&name).build();
        // Passing `entrypoint: Some(vec![""])` mirrors `docker create --entrypoint=""`: Moby
        // ignores any custom image `ENTRYPOINT`, normalizes the container's `Entrypoint` to
        // `null`, and launches `offrigd supervisor` directly as PID 1 without leaking a
        // supervisor `Entrypoint` onto future `docker commit` Snapshots.
        // Note: `COMPOSE_PROJECT_NAME=offrig-<wt12>` is injected per-Run by `runner.rs`
        // (below `[run.env]` and `-e`) rather than baked into `ContainerCreateBody.env`, so
        // Moby's `commit` `merge()` can never leak it into Saved or Deps Snapshots (ADR-0012).
        let body = ContainerCreateBody {
            image: Some(req.snapshot.tag.clone()),
            user: container_user,
            volumes: container_volumes,
            entrypoint: Some(vec![String::new()]),
            cmd: Some(supervisor_cmd),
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
            let rm_opts = RemoveContainerOptionsBuilder::default()
                .force(true)
                .v(true)
                .build();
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
            docker_mode: effective_docker_mode,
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
            Ok(StartContainerResult::Started | StartContainerResult::AlreadyStarted) => {}
            Err(err) => return Err(self.map_control_err("failed starting Sandbox", err)),
        }

        // Wait 1 RTT for PID 1 `offrigd supervisor` readiness (and nested Docker when
        // `docker_mode != Off`, ADR-0012 / ADR-0014) so subsequent `offrigd worker` sessions
        // never race `supervisor.sock` binding after the 20 ms ctime marker sleep.
        let (docker_mode, _) = self.inspect_container_docker_meta(&id.0).await?;

        match docker_mode {
            DockerMode::Off => {
                let timeout_secs = parse_optional_timeout_env(ENV_DOCKER_TIMEOUT_SECS)?
                    .unwrap_or(SUPERVISOR_READY_TIMEOUT_SECS);
                let (exit_code, _stdout, stderr) = self
                    .exec_collect_output(
                        &id.0,
                        vec![
                            WORKER_REMOTE_PATH.to_string(),
                            "wait-ready".to_string(),
                            "--socket".to_string(),
                            "auto".to_string(),
                            "--timeout-secs".to_string(),
                            timeout_secs.to_string(),
                        ],
                        None,
                    )
                    .await?;
                if exit_code != 0 {
                    return Err(ProviderError::Other(format!(
                        "resident supervisor failed to become ready in Sandbox `{}` \
                         (raise timeout via {ENV_DOCKER_TIMEOUT_SECS}): {}",
                        id.0,
                        stderr.trim()
                    )));
                }
            }
            DockerMode::Dind | DockerMode::Host => {
                let (ready_path, failed_path, default_timeout_secs) = match docker_mode {
                    DockerMode::Dind => {
                        (DIND_READY_PATH, DIND_FAILED_PATH, DIND_READY_TIMEOUT_SECS)
                    }
                    DockerMode::Host => (
                        HOST_DOCKER_READY_PATH,
                        HOST_DOCKER_FAILED_PATH,
                        HOST_DOCKER_READY_TIMEOUT_SECS,
                    ),
                    DockerMode::Off => unreachable!(),
                };
                let timeout_secs = parse_optional_timeout_env(ENV_DOCKER_TIMEOUT_SECS)?
                    .unwrap_or(default_timeout_secs);
                let (exit_code, _stdout, stderr) = self
                    .exec_collect_output(
                        &id.0,
                        vec![
                            WORKER_REMOTE_PATH.to_string(),
                            "wait-ready".to_string(),
                            "--socket".to_string(),
                            SUPERVISOR_REMOTE_SOCKET.to_string(),
                            "--require-dind".to_string(),
                            "--ready".to_string(),
                            ready_path.to_string(),
                            "--failed".to_string(),
                            failed_path.to_string(),
                            "--timeout-secs".to_string(),
                            timeout_secs.to_string(),
                        ],
                        Some("0"),
                    )
                    .await?;
                if exit_code != 0 {
                    return Err(ProviderError::Other(format!(
                        "nested Docker (`docker = \"{}\"`) failed to become ready in Sandbox `{}` \
                         (raise timeout via {ENV_DOCKER_TIMEOUT_SECS}): {}",
                        docker_mode.as_str(),
                        id.0,
                        stderr.trim()
                    )));
                }
            }
        }
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let is_dind = matches!(
            self.inspect_container_docker_meta(&id.0).await,
            Ok((DockerMode::Dind, _))
        );
        let grace = if is_dind { 10 } else { 5 };
        let opts = StopContainerOptionsBuilder::default().t(grace).build();
        match control.stop_container(&id.0, Some(opts)).await {
            // Docker returns 304 Not Modified (`AlreadyStopped`) when already stopped; keep idempotent.
            Ok(StopContainerResult::Stopped | StopContainerResult::AlreadyStopped) => Ok(()),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Err(ProviderError::SandboxNotFound(id.0.clone())),
            Err(err) => Err(self.map_control_err("failed stopping Sandbox", err)),
        }
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        // Pass `.v(true)` so anonymous `/var/lib/docker` volumes for DinD Sandboxes never leak.
        let opts = RemoveContainerOptionsBuilder::default()
            .force(true)
            .v(true)
            .build();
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
        validate_resource_spec("DockerProvider", &probed.caps, resources, true)?;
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
                other => {
                    let msg = other.to_string();
                    let lower = msg.to_ascii_lowercase();
                    if probed.caps.rootless == Some(true)
                        || lower.contains("cgroup")
                        || lower.contains("delegat")
                    {
                        ProviderError::Other(format!(
                            "failed resizing Sandbox `{}`: {msg} (hint: rootless Docker/Podman \
                             requires cgroup v2 CPU/memory delegation enabled via systemd user slice)",
                            id.0
                        ))
                    } else {
                        self.map_control_err("failed resizing Sandbox", other)
                    }
                }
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

        let mut out = Vec::new();
        for c in containers {
            let Some(id) = c.id else {
                continue;
            };
            match self.inspect_sandbox_info(&id).await {
                Ok(info) => out.push(info),
                // Skip Sandboxes removed concurrently between list and inspect.
                Err(ProviderError::SandboxNotFound(_)) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let arch = self.target_arch().await?;
        let sidecar = self.sidecar_locator.locate(arch)?;
        self.ensure_worker_running(&id.0, &sidecar).await?;

        let control = self.control().await?;
        // When PID 1 ran as root for `dind`/`host`, exec `offrigd worker` as the image's
        // declared non-root `runtime_user` so user Runs never execute as UID 0 (ADR-0012).
        // Propagate inspect errors so transient failures never silently fail open to root.
        let (docker_mode, runtime_user) = self.inspect_container_docker_meta(&id.0).await?;
        let worker_user = if docker_mode != DockerMode::Off {
            runtime_user
        } else {
            None
        };

        let exec = control
            .create_exec(
                &id.0,
                CreateExecOptions {
                    cmd: Some(vec![WORKER_REMOTE_PATH.to_string(), "worker".to_string()]),
                    user: worker_user,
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
                ProviderError::Transport(
                    self.append_transport_diag(format!("failed attaching Worker exec: {err}")),
                )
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

fn detect_runtime_kind(
    info: &bollard::models::SystemInfo,
    version: Option<&bollard::models::SystemVersion>,
) -> ContainerRuntimeKind {
    let mut haystacks: Vec<&str> = Vec::new();
    if let Some(v) = version {
        if let Some(p) = v.platform.as_ref() {
            haystacks.push(p.name.as_str());
        }
        if let Some(comps) = v.components.as_ref() {
            for c in comps {
                haystacks.push(c.name.as_str());
            }
        }
    }
    if let Some(s) = info.operating_system.as_deref() {
        haystacks.push(s);
    }
    if let Some(s) = info.server_version.as_deref() {
        haystacks.push(s);
    }
    if let Some(s) = info.init_binary.as_deref() {
        haystacks.push(s);
    }
    if haystacks
        .iter()
        .any(|s| s.to_ascii_lowercase().contains("podman"))
    {
        return ContainerRuntimeKind::Podman;
    }
    if version.is_some() || info.server_version.is_some() {
        ContainerRuntimeKind::Docker
    } else {
        ContainerRuntimeKind::Unknown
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

pub(crate) use crate::provider::parse_optional_timeout_env;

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

    #[tokio::test]
    async fn negotiation_failure_does_not_poison_cached_control_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..2u8 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let resp = if attempt == 0 {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    let body = r#"{"ApiVersion":"1.41"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        let transport = Arc::new(LocalDockerTransport::from_endpoint(
            LocalDockerEndpoint::Http(format!("http://{addr}")),
        ));
        let provider = DockerProvider::new(transport).unwrap();

        let err = provider.negotiated_client_version().await.unwrap_err();
        assert!(
            matches!(err, ProviderError::DaemonUnreachable(_)),
            "expected DaemonUnreachable on transient negotiation failure, got {err:?}"
        );

        let version = provider.negotiated_client_version().await.unwrap();
        assert_eq!(
            version,
            bollard::ClientVersion {
                major_version: 1,
                minor_version: 41,
            }
        );

        server.await.unwrap();
    }
}
