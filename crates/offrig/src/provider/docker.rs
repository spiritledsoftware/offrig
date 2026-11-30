use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::models::ContainerCreateBody;
use bollard::query_parameters::{
    BuildImageOptionsBuilder, CreateContainerOptionsBuilder, ListContainersOptionsBuilder,
    ListImagesOptionsBuilder, RemoveContainerOptionsBuilder, RemoveImageOptionsBuilder,
    StopContainerOptionsBuilder, UploadToContainerOptionsBuilder,
};
use bollard::{API_DEFAULT_VERSION, Docker, body_full};
use bytes::Bytes;
use futures_util::StreamExt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::OnceCell;

use crate::provider::base_image::{base_snapshot_tag, build_dockerfile_tar_context};
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator, pack_worker_archive};
use crate::provider::{
    BaseSnapshotSpec, BoxedStream, CreateSandboxReq, DockerTransport, Provider, ProviderError,
    ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo, SandboxState,
    SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
};

pub const ENV_DOCKER_TIMEOUT_SECS: &str = "OFFRIG_DOCKER_TIMEOUT_SECS";
pub const ENV_BUILD_TIMEOUT_SECS: &str = "OFFRIG_BUILD_TIMEOUT_SECS";

pub const DEFAULT_CONTROL_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAMING_CLIENT_TIMEOUT: Duration = Duration::from_secs(365 * 86_400);
const WORKER_REMOTE_DIR: &str = "/usr/local/lib/offrig";
const WORKER_REMOTE_PATH: &str = "/usr/local/lib/offrig/offrigd";
const STDERR_RING_LIMIT: usize = 8 * 1024;

static UPLOAD_NONCE: AtomicU64 = AtomicU64::new(1);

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
            reason:
                "scheme is not supported by the `local` Rig in M1 (use unix://, http://, or tcp://)"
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

/// Deep `Provider` adapter backed by `bollard` over any `DockerTransport` (`local` in M1, `ssh` in M4a).
pub struct DockerProvider {
    transport: Arc<dyn DockerTransport>,
    sidecar_locator: WorkerSidecarLocator,
    control_timeout: Duration,
    probe_timeout: Duration,
    build_timeout: Duration,
    control_client: OnceCell<Docker>,
    streaming_client: OnceCell<Docker>,
    cached_arch: OnceCell<TargetArch>,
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
            cached_arch: OnceCell::new(),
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

    async fn target_arch(&self) -> Result<TargetArch, ProviderError> {
        if let Some(&arch) = self.cached_arch.get() {
            return Ok(arch);
        }
        let caps = self.probe().await?;
        let _ = self.cached_arch.set(caps.arch);
        Ok(caps.arch)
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
        let _ = self.cached_arch.set(arch);

        let max_cpu = info.ncpu.and_then(|n| u32::try_from(n).ok());
        let max_memory_mib = info
            .mem_total
            .and_then(|bytes| u64::try_from(bytes).ok())
            .map(|b| b / (1024 * 1024));

        Ok(RigCapabilities {
            arch,
            supports_dind: true,
            supports_host_docker: self.transport.is_local(),
            supports_resize: false,
            supports_live_snapshot: false,
            max_cpu,
            max_memory_mib,
        })
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let control = self.control().await?;
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);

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

        let tar_bytes = build_dockerfile_tar_context(&spec.dockerfile)?;
        let created_at = now_rfc3339();
        let mut labels: HashMap<&str, &str> = HashMap::new();
        labels.insert("dev.offrig.managed", "true");
        labels.insert("dev.offrig.kind", "base");
        labels.insert("dev.offrig.env_hash", &spec.env_hash);
        labels.insert("dev.offrig.arch", spec.arch.as_str());
        labels.insert("dev.offrig.created_at", &created_at);
        labels.insert("dev.offrig.schema", "1");

        let options = BuildImageOptionsBuilder::default()
            .dockerfile("Dockerfile")
            .t(&tag)
            .rm(true)
            .labels(&labels)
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
        _sandbox_id: &SandboxId,
        _meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        Err(ProviderError::Unsupported {
            provider: "docker",
            operation: "capture_snapshot (planned in M2)",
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
            let labels = img.labels;
            let Some(kind) = labels
                .get("dev.offrig.kind")
                .and_then(|s| SnapshotKind::from_label(s))
            else {
                continue;
            };
            let tag = img
                .repo_tags
                .into_iter()
                .next()
                .unwrap_or_else(|| img.id.clone());
            out.push(SnapshotInfo {
                id: SnapshotId(img.id),
                tag,
                kind,
                env_hash: labels
                    .get("dev.offrig.env_hash")
                    .cloned()
                    .unwrap_or_default(),
                arch: labels
                    .get("dev.offrig.arch")
                    .and_then(|a| TargetArch::parse(a)),
                created_at: labels.get("dev.offrig.created_at").cloned(),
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
            .map_err(|err| self.map_control_err("failed deleting Snapshot", err))?;
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        let control = self.control().await?;
        let sidecar = self.sidecar_locator.locate(req.snapshot.arch)?;
        let short_wt = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let name = format!("offrig-{}-{short_wt}", req.repo_slug);
        let created_at = now_rfc3339();

        let mut labels = HashMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert("dev.offrig.kind".to_string(), "sandbox".to_string());
        labels.insert("dev.offrig.worktree".to_string(), req.worktree_hash.clone());
        labels.insert(
            "dev.offrig.worktree_path".to_string(),
            req.worktree_path.clone(),
        );
        labels.insert("dev.offrig.repo".to_string(), req.repo_slug.clone());
        labels.insert(
            "dev.offrig.env_hash".to_string(),
            req.snapshot.env_hash.clone(),
        );
        labels.insert("dev.offrig.lock_hash".to_string(), req.lock_hash.clone());
        labels.insert(
            "dev.offrig.arch".to_string(),
            req.snapshot.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), created_at);

        let create_opts = CreateContainerOptionsBuilder::default().name(&name).build();
        let body = ContainerCreateBody {
            image: Some(req.snapshot.tag.clone()),
            cmd: Some(vec![
                WORKER_REMOTE_PATH.to_string(),
                "supervisor".to_string(),
            ]),
            working_dir: Some("/workspace".to_string()),
            labels: Some(labels.clone()),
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

        Ok(SandboxInfo {
            id: SandboxId(created.id),
            name,
            state: SandboxState::Created,
            env_hash: req.snapshot.env_hash.clone(),
            worktree_hash: req.worktree_hash.clone(),
            arch: Some(req.snapshot.arch),
            labels: labels.into_iter().collect(),
        })
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let arch = self.target_arch().await?;
        let sidecar = self.sidecar_locator.locate(arch)?;
        // Ensure latest `offrigd` is in place before starting PID 1 `offrigd supervisor`.
        self.inject_worker_stopped(&id.0, &sidecar).await?;
        let control = self.control().await?;
        control
            .start_container(&id.0, None)
            .await
            .map_err(|err| self.map_control_err("failed starting Sandbox", err))
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let opts = StopContainerOptionsBuilder::default().t(5).build();
        control
            .stop_container(&id.0, Some(opts))
            .await
            .map_err(|err| self.map_control_err("failed stopping Sandbox", err))
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let control = self.control().await?;
        let opts = RemoveContainerOptionsBuilder::default().force(true).build();
        control
            .remove_container(&id.0, Some(opts))
            .await
            .map_err(|err| self.map_control_err("failed deleting Sandbox", err))
    }

    async fn resize_sandbox(
        &self,
        _id: &SandboxId,
        _resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        Err(ProviderError::Unsupported {
            provider: "docker",
            operation: "resize_sandbox (planned in M2)",
        })
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let control = self.control().await?;
        let mut label_filters = vec![
            "dev.offrig.managed=true".to_string(),
            "dev.offrig.kind=sandbox".to_string(),
        ];
        if let Some(ref wt) = filter.worktree_hash {
            label_filters.push(format!("dev.offrig.worktree={wt}"));
        }
        if let Some(ref repo) = filter.repo_slug {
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
            let name = c
                .names
                .and_then(|mut names| names.drain(..).next())
                .map(|n| n.trim_start_matches('/').to_string())
                .unwrap_or_else(|| id.clone());
            let labels: std::collections::BTreeMap<String, String> =
                c.labels.unwrap_or_default().into_iter().collect();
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
                state,
                env_hash: labels
                    .get("dev.offrig.env_hash")
                    .cloned()
                    .unwrap_or_default(),
                worktree_hash: labels
                    .get("dev.offrig.worktree")
                    .cloned()
                    .unwrap_or_default(),
                arch: labels
                    .get("dev.offrig.arch")
                    .and_then(|a| TargetArch::parse(a)),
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

    fn recreate_hint(&self, sandbox: &SandboxInfo) -> Option<String> {
        Some(format!("docker rm -f {}", sandbox.name))
    }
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
}
