//! Hosted-sandbox `CloudflareProvider` implementing [`Provider`] against a self-hosted
//! **Cloudflare Gateway** (`providers/cloudflare-gateway/`, `ADR-0017`).
//!
//! Connects exclusively over HTTPS REST (`/v1/*`) and authenticated WebSocket
//! (`GET /v1/sandboxes/:id/stream` via `tokio-tungstenite` + `rustls`), wrapping binary
//! WebSocket frames in a `DuplexStream`-backed [`BoxedStream`] so the entire `yamux` +
//! MessagePack protocol (`ADR-0002`), delta sync, **Write-back**, `-p`/`-R` port
//! forwarding, ephemeral git auth, and `SecretScan` remain uniform across all **Providers**.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::config::{
    DEFAULT_CLOUDFLARE_IDLE_MINUTES, DEFAULT_HOLD_CAP_MINUTES, DockerMode, MAX_CLOUDFLARE_DISK_MIB,
    MIN_CLOUDFLARE_DISK_MIB,
};
use crate::provider::docker::ENV_BUILD_TIMEOUT_SECS;
use crate::provider::sidecar::{WorkerSidecar, WorkerSidecarLocator};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches, parse_optional_timeout_env,
    repo_id_matches,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const DEFAULT_CLOUDFLARE_CPU: u32 = 2;
pub const DEFAULT_CLOUDFLARE_MEMORY_MIB: u64 = 8_192;

pub const CLOUDFLARE_MIN_CPU: u32 = 1;
pub const CLOUDFLARE_MAX_CPU: u32 = 4;
pub const CLOUDFLARE_MIN_MEMORY_MIB: u64 = 256;
pub const CLOUDFLARE_MAX_MEMORY_MIB: u64 = 12_288;
pub const CLOUDFLARE_MIN_DISK_MIB: u64 = MIN_CLOUDFLARE_DISK_MIB;
pub const CLOUDFLARE_MAX_DISK_MIB: u64 = MAX_CLOUDFLARE_DISK_MIB;

pub const ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_HTTP_TIMEOUT_SECS";
pub const ENV_CLOUDFLARE_BUILD_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_BUILD_TIMEOUT_SECS";
pub const ENV_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_SANDBOX_TIMEOUT_SECS";
pub const ENV_CLOUDFLARE_WS_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_WS_TIMEOUT_SECS";
pub const ENV_CLOUDFLARE_DIND_TIMEOUT_SECS: &str = "OFFRIG_CLOUDFLARE_DIND_TIMEOUT_SECS";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 900;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SANDBOX_TIMEOUT_SECS: u64 = 180;
const DEFAULT_WS_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;

const GATEWAY_VERSION_HEADER: &str = "x-offrig-gateway-version";
const EXPECTED_GATEWAY_VERSION: &str = "1";
const HEADER_CF_ACCESS_CLIENT_ID: &str = "CF-Access-Client-Id";
const HEADER_CF_ACCESS_CLIENT_SECRET: &str = "CF-Access-Client-Secret";
const HEADER_WORKER_FINGERPRINT: &str = "x-offrig-worker-fingerprint";
const HEADER_DOCKER_MODE: &str = "x-offrig-docker-mode";

const WS_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const WS_DUPLEX_BUF_BYTES: usize = 256 * 1024;
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const WS_PONG_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ERROR_BODY_CHARS: usize = 512;

// ---------------------------------------------------------------------------
// Configuration, resource validation, and timeout limits
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CloudflareProviderConfig {
    pub rig_name: String,
    pub url: String,
    pub token: SecretValue,
    pub token_descriptor: String,
    pub cf_access_client_id: Option<SecretValue>,
    pub cf_access_client_secret: Option<SecretValue>,
    pub default_disk_mib: u64,
    pub idle_minutes: Option<u64>,
    pub hold_cap_minutes: Option<u64>,
    pub worker_bin: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
struct CloudflareRuntimeLimits {
    http: Duration,
    build: Duration,
    snapshot: Duration,
    sandbox: Duration,
    ws: Duration,
    dind: Duration,
    ws_keepalive: Duration,
    ws_pong_timeout: Duration,
}

impl CloudflareRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http_secs = parse_optional_timeout_env(ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let build_secs = match parse_optional_timeout_env(ENV_CLOUDFLARE_BUILD_TIMEOUT_SECS)? {
            Some(v) => v,
            None => parse_optional_timeout_env(ENV_BUILD_TIMEOUT_SECS)?
                .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS),
        };
        let snapshot_secs = parse_optional_timeout_env(ENV_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let sandbox_secs = parse_optional_timeout_env(ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SANDBOX_TIMEOUT_SECS);
        let ws_secs = parse_optional_timeout_env(ENV_CLOUDFLARE_WS_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_WS_TIMEOUT_SECS);
        let dind_secs = parse_optional_timeout_env(ENV_CLOUDFLARE_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        Ok(Self {
            http: Duration::from_secs(http_secs),
            build: Duration::from_secs(build_secs),
            snapshot: Duration::from_secs(snapshot_secs),
            sandbox: Duration::from_secs(sandbox_secs),
            ws: Duration::from_secs(ws_secs),
            dind: Duration::from_secs(dind_secs),
            ws_keepalive: WS_KEEPALIVE_INTERVAL,
            ws_pong_timeout: WS_PONG_TIMEOUT,
        })
    }
}

/// Convert `disk_mib` (`2_048..=20_480`) to Cloudflare Containers decimal `diskMb` (`2_000..=20_000`).
pub fn disk_mib_to_disk_mb(disk_mib: u64) -> u64 {
    ((disk_mib.saturating_mul(1000)) / 1024).clamp(2_000, 20_000)
}

/// Validate any explicitly specified resource fields against Cloudflare Containers'
/// independent platform bounds (`docs/research/cloudflare-containers.md`).
fn validate_cloudflare_bounds(spec: &ResourceSpec) -> Result<(), ProviderError> {
    if let Some(cpu) = spec.cpu
        && !(CLOUDFLARE_MIN_CPU..=CLOUDFLARE_MAX_CPU).contains(&cpu)
    {
        return Err(ProviderError::InvalidResource(format!(
            "requested `cpu = {cpu}` is out of Cloudflare Containers bounds \
             ({CLOUDFLARE_MIN_CPU}..={CLOUDFLARE_MAX_CPU} vCPU)"
        )));
    }
    if let Some(memory_mib) = spec.memory_mib
        && !(CLOUDFLARE_MIN_MEMORY_MIB..=CLOUDFLARE_MAX_MEMORY_MIB).contains(&memory_mib)
    {
        return Err(ProviderError::InvalidResource(format!(
            "requested `memory_mib = {memory_mib}` is out of Cloudflare Containers bounds \
             ({CLOUDFLARE_MIN_MEMORY_MIB}..={CLOUDFLARE_MAX_MEMORY_MIB} MiB)"
        )));
    }
    if let Some(disk_mib) = spec.disk_mib
        && !(CLOUDFLARE_MIN_DISK_MIB..=CLOUDFLARE_MAX_DISK_MIB).contains(&disk_mib)
    {
        return Err(ProviderError::InvalidResource(format!(
            "requested `disk_mib = {disk_mib}` is out of Cloudflare Containers bounds \
             ({CLOUDFLARE_MIN_DISK_MIB}..={CLOUDFLARE_MAX_DISK_MIB} MiB)"
        )));
    }
    Ok(())
}

/// Validate requested resources against live-verified Cloudflare Containers independent
/// platform bounds (`ADR-0017`, `docs/research/cloudflare-containers.md`) and fill in
/// unspecified fields with Cloudflare's `standard-3` default (`2 vCPU / 8192 MiB / default_disk_mib`).
pub fn resolve_cloudflare_resources(
    spec: &ResourceSpec,
    default_disk_mib: u64,
) -> Result<ResourceSpec, ProviderError> {
    if !(CLOUDFLARE_MIN_DISK_MIB..=CLOUDFLARE_MAX_DISK_MIB).contains(&default_disk_mib) {
        return Err(ProviderError::InvalidResource(format!(
            "`default_disk_mib = {default_disk_mib}` is out of Cloudflare Containers bounds \
             ({CLOUDFLARE_MIN_DISK_MIB}..={CLOUDFLARE_MAX_DISK_MIB} MiB)"
        )));
    }
    let resolved = ResourceSpec {
        cpu: Some(spec.cpu.unwrap_or(DEFAULT_CLOUDFLARE_CPU)),
        memory_mib: Some(spec.memory_mib.unwrap_or(DEFAULT_CLOUDFLARE_MEMORY_MIB)),
        disk_mib: Some(spec.disk_mib.unwrap_or(default_disk_mib)),
    };
    validate_cloudflare_bounds(&resolved)?;
    Ok(resolved)
}

fn http_url_to_ws_url(base_url: &str, path: &str) -> Result<String, ProviderError> {
    let ws_base = if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(ProviderError::Transport(format!(
            "unsupported Cloudflare Gateway URL scheme in `{base_url}`"
        )));
    };
    Ok(format!("{}{path}", ws_base.trim_end_matches('/')))
}

// ---------------------------------------------------------------------------
// Gateway JSON wire DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct GatewayProbeResponse {
    #[serde(default)]
    runtime_version: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    supports_dind: Option<bool>,
    #[serde(default)]
    supports_host_docker: Option<bool>,
    #[serde(default)]
    supports_resize: Option<bool>,
    #[serde(default)]
    supports_live_snapshot: Option<bool>,
    #[serde(default)]
    max_cpu: Option<u32>,
    #[serde(default)]
    max_memory_mib: Option<u64>,
    #[serde(default)]
    max_disk_mib: Option<u64>,
    #[serde(default)]
    image_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GatewayErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GatewayWorkerNotReadyBody {
    #[serde(default)]
    need_upload: bool,
    #[serde(default)]
    need_supervisor: bool,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Serialize)]
struct EnsureBaseSnapshotPayload {
    arch: String,
    env_hash: String,
    mode: &'static str,
    docker_mode: String,
    packages: Vec<String>,
    mise_files: Vec<MiseFilePayload>,
    setup: Option<String>,
    force_rebuild: bool,
    default_disk_mib: u64,
}

#[derive(Debug, Serialize)]
struct MiseFilePayload {
    path: String,
    content_base64: String,
}

#[derive(Debug, Deserialize)]
struct GatewaySnapshotDto {
    id: String,
    tag: String,
    kind: String,
    #[serde(default)]
    name: Option<String>,
    env_hash: String,
    #[serde(default)]
    parent_env_hash: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    lock_hash: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    source_sandbox: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    error_message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GatewaySnapshotsListDto {
    snapshots: Vec<GatewaySnapshotDto>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GatewayResourcesDto {
    #[serde(default)]
    cpu: Option<u32>,
    #[serde(default)]
    memory_mib: Option<u64>,
    #[serde(default)]
    disk_mib: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GatewaySandboxDto {
    id: String,
    name: String,
    kind: String,
    state: String,
    #[serde(default)]
    env_hash: String,
    #[serde(default)]
    lock_hash: String,
    #[serde(default)]
    applied_lock_hash: Option<String>,
    #[serde(default)]
    worktree_hash: String,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    repo_id: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    image_id: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    resources: GatewayResourcesDto,
    #[serde(default)]
    docker_mode: Option<String>,
    #[serde(default)]
    idle_minutes: Option<u64>,
    #[serde(default)]
    hold_cap_minutes: Option<u64>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct GatewaySandboxesListDto {
    sandboxes: Vec<GatewaySandboxDto>,
}

#[derive(Debug, Serialize)]
struct CreateSandboxPayload {
    kind: String,
    snapshot_id: String,
    snapshot_tag: String,
    env_hash: String,
    worktree_hash: String,
    worktree_path: String,
    repo_id: String,
    repo_slug: String,
    lock_hash: String,
    resources: GatewayResourcesDto,
    default_disk_mib: u64,
    docker_mode: String,
    idle_minutes: u64,
    hold_cap_minutes: u64,
}

#[derive(Debug, Serialize)]
struct CaptureSnapshotPayload {
    kind: String,
    name: Option<String>,
    env_hash: String,
    repo: Option<String>,
    lock_hash: Option<String>,
    arch: String,
    source_sandbox: Option<String>,
}

#[derive(Debug, Serialize)]
struct StartSupervisorPayload {
    docker_mode: String,
    idle_minutes: u64,
    hold_cap_minutes: u64,
    timeout_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct CachedSandboxMeta {
    docker_mode: DockerMode,
    idle_minutes: u64,
    hold_cap_minutes: u64,
}

// ---------------------------------------------------------------------------
// CloudflareProvider
// ---------------------------------------------------------------------------

pub struct CloudflareProvider {
    config: CloudflareProviderConfig,
    http: Client,
    limits: CloudflareRuntimeLimits,
    sandbox_meta_cache: Mutex<HashMap<String, CachedSandboxMeta>>,
    worker_cache: Mutex<Option<Arc<WorkerSidecar>>>,
    last_probe_image_digest: Mutex<Option<String>>,
}

impl CloudflareProvider {
    pub fn new(config: CloudflareProviderConfig) -> Result<Self, ProviderError> {
        let limits = CloudflareRuntimeLimits::from_env()?;
        let http = super::http_client_builder()
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed building HTTP client: {err}"))
            })?;
        Ok(Self {
            config,
            http,
            limits,
            sandbox_meta_cache: Mutex::new(HashMap::new()),
            worker_cache: Mutex::new(None),
            last_probe_image_digest: Mutex::new(None),
        })
    }

    /// Override WebSocket Ping keepalive and Pong timeout intervals (for deterministic tests).
    pub fn with_ws_keepalive(mut self, interval: Duration, pong_timeout: Duration) -> Self {
        self.limits.ws_keepalive = interval;
        self.limits.ws_pong_timeout = pong_timeout;
        self
    }

    fn secrets_for_redaction(&self) -> Vec<&str> {
        let mut list = vec![self.config.token.expose()];
        if let Some(ref id) = self.config.cf_access_client_id {
            list.push(id.expose());
        }
        if let Some(ref sec) = self.config.cf_access_client_secret {
            list.push(sec.expose());
        }
        list
    }

    fn redact(&self, text: &str) -> String {
        let secrets = self.secrets_for_redaction();
        redact_secrets(text, &secrets)
    }

    fn build_url(&self, path: &str) -> String {
        format!("{}{path}", self.config.url.trim_end_matches('/'))
    }

    fn apply_auth_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.bearer_auth(self.config.token.expose());
        if let (Some(id), Some(sec)) = (
            &self.config.cf_access_client_id,
            &self.config.cf_access_client_secret,
        ) {
            req = req
                .header(HEADER_CF_ACCESS_CLIENT_ID, id.expose())
                .header(HEADER_CF_ACCESS_CLIENT_SECRET, sec.expose());
        }
        req
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
        timeout: Duration,
        timeout_limit_name: &'static str,
        timeout_env_var: &'static str,
    ) -> Result<(StatusCode, T), ProviderError> {
        let url = self.build_url(path);
        let mut req = self.http.request(method.clone(), &url).timeout(timeout);
        req = self.apply_auth_headers(req);
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }

        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                return ProviderError::Timeout {
                    limit: timeout_limit_name,
                    timeout_secs: timeout.as_secs().max(1),
                    env_var: timeout_env_var,
                };
            }
            let msg = self.redact(&err.to_string());
            if err.is_connect() {
                ProviderError::DaemonUnreachable(format!(
                    "Cloudflare Gateway `{}` unreachable: {msg}",
                    self.config.url
                ))
            } else {
                ProviderError::Transport(format!("Cloudflare Gateway request failed: {msg}"))
            }
        })?;

        let status = resp.status();
        let gw_ver = resp
            .headers()
            .get(GATEWAY_VERSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let raw_bytes = resp.bytes().await.map_err(|err| {
            ProviderError::Transport(format!(
                "failed reading Cloudflare Gateway response body: {}",
                self.redact(&err.to_string())
            ))
        })?;

        if !status.is_success() {
            return Err(self.map_http_error(status, &raw_bytes, path));
        }

        if let Some(ver) = gw_ver
            && ver != EXPECTED_GATEWAY_VERSION
        {
            return Err(ProviderError::Transport(format!(
                "incompatible Cloudflare Gateway API version `{ver}` (expected `{EXPECTED_GATEWAY_VERSION}`)"
            )));
        }

        let parsed: T = serde_json::from_slice(&raw_bytes).map_err(|err| {
            let snippet = truncate_body(&self.redact(&String::from_utf8_lossy(&raw_bytes)));
            ProviderError::Transport(format!(
                "invalid JSON from Cloudflare Gateway {method} {path}: {err} (body: {snippet})"
            ))
        })?;
        Ok((status, parsed))
    }

    fn map_http_error(&self, status: StatusCode, body: &[u8], path: &str) -> ProviderError {
        let parsed = serde_json::from_slice::<GatewayErrorBody>(body).ok();
        let code = parsed
            .as_ref()
            .and_then(|e| e.error.as_deref())
            .unwrap_or("");
        let msg = parsed
            .as_ref()
            .and_then(|e| e.message.as_deref())
            .map(|m| self.redact(m))
            .unwrap_or_else(|| truncate_body(&self.redact(&String::from_utf8_lossy(body))));

        match (status, code) {
            (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, _) => {
                ProviderError::DaemonUnreachable(format!(
                    "Cloudflare Gateway authentication failed (HTTP {} via `{}`): {msg}",
                    status.as_u16(),
                    self.config.token_descriptor
                ))
            }
            (StatusCode::SERVICE_UNAVAILABLE, "gateway_misconfigured") => {
                ProviderError::DaemonUnreachable(format!(
                    "Cloudflare Gateway not configured (HTTP 503): {msg}"
                ))
            }
            (StatusCode::NOT_FOUND, "sandbox_not_found") => ProviderError::SandboxNotFound(msg),
            (StatusCode::NOT_FOUND, "snapshot_not_found") => ProviderError::SnapshotNotFound(msg),
            (StatusCode::CONFLICT, "snapshot_in_use") => ProviderError::SnapshotInUse(msg),
            (StatusCode::BAD_REQUEST, "invalid_resource") => ProviderError::InvalidResource(msg),
            (StatusCode::BAD_REQUEST, "unsupported") => ProviderError::Unsupported {
                provider: "cloudflare",
                operation: "requested Cloudflare Gateway operation is unsupported".into(),
            },
            (StatusCode::GONE, "snapshot_expired") => ProviderError::Other(msg),
            (StatusCode::UNPROCESSABLE_ENTITY, _) => ProviderError::Other(msg),
            _ => ProviderError::Transport(format!(
                "Cloudflare Gateway {path} returned HTTP {}: {msg}",
                status.as_u16()
            )),
        }
    }

    fn locate_worker_sidecar(&self) -> Result<Arc<WorkerSidecar>, ProviderError> {
        {
            let guard = self.worker_cache.lock().unwrap();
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
                arch: TargetArch::X86_64,
                origin: crate::provider::sidecar::SidecarOrigin::EnvOverride,
                checksum_status: crate::provider::sidecar::SidecarChecksumStatus::Unverified,
            }
        } else {
            WorkerSidecarLocator.locate(TargetArch::X86_64)?
        };
        let arc = Arc::new(located);
        *self.worker_cache.lock().unwrap() = Some(Arc::clone(&arc));
        Ok(arc)
    }

    fn cache_sandbox_meta(&self, dto: &GatewaySandboxDto) {
        let meta = CachedSandboxMeta {
            docker_mode: dto
                .docker_mode
                .as_deref()
                .and_then(DockerMode::from_label)
                .unwrap_or(DockerMode::Off),
            idle_minutes: dto
                .idle_minutes
                .or(self.config.idle_minutes)
                .unwrap_or(DEFAULT_CLOUDFLARE_IDLE_MINUTES),
            hold_cap_minutes: dto
                .hold_cap_minutes
                .or(self.config.hold_cap_minutes)
                .unwrap_or(DEFAULT_HOLD_CAP_MINUTES),
        };
        self.sandbox_meta_cache
            .lock()
            .unwrap()
            .insert(dto.id.clone(), meta);
    }

    async fn resolve_sandbox_meta(
        &self,
        id: &SandboxId,
    ) -> Result<CachedSandboxMeta, ProviderError> {
        if let Some(meta) = self.sandbox_meta_cache.lock().unwrap().get(&id.0).copied() {
            return Ok(meta);
        }
        let path = format!("/v1/sandboxes/{}", url_encode_segment(&id.0));
        let (_, dto): (_, GatewaySandboxDto) = self
            .send_json(
                Method::GET,
                &path,
                None,
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;
        self.cache_sandbox_meta(&dto);
        Ok(self
            .sandbox_meta_cache
            .lock()
            .unwrap()
            .get(&id.0)
            .copied()
            .unwrap_or(CachedSandboxMeta {
                docker_mode: DockerMode::Off,
                idle_minutes: self
                    .config
                    .idle_minutes
                    .unwrap_or(DEFAULT_CLOUDFLARE_IDLE_MINUTES),
                hold_cap_minutes: self
                    .config
                    .hold_cap_minutes
                    .unwrap_or(DEFAULT_HOLD_CAP_MINUTES),
            }))
    }

    async fn upload_worker_binary(
        &self,
        id: &SandboxId,
        sidecar: &WorkerSidecar,
    ) -> Result<(), ProviderError> {
        let path = format!("/v1/sandboxes/{}/worker", url_encode_segment(&id.0));
        let url = self.build_url(&path);
        let mut req = self
            .http
            .put(&url)
            .timeout(self.limits.sandbox)
            .header("content-type", "application/octet-stream")
            .header(HEADER_WORKER_FINGERPRINT, &sidecar.fingerprint)
            .body(sidecar.bytes.clone());
        req = self.apply_auth_headers(req);

        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                return ProviderError::Timeout {
                    limit: "cloudflare_sandbox",
                    timeout_secs: self.limits.sandbox.as_secs().max(1),
                    env_var: ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS,
                };
            }
            ProviderError::Transport(format!(
                "failed uploading offrigd worker binary: {}",
                self.redact(&err.to_string())
            ))
        })?;
        let status = resp.status();
        let body = resp.bytes().await.unwrap_or_default();
        if !status.is_success() {
            return Err(self.map_http_error(status, &body, &path));
        }
        Ok(())
    }

    async fn start_remote_supervisor(
        &self,
        id: &SandboxId,
        meta: CachedSandboxMeta,
    ) -> Result<(), ProviderError> {
        let path = format!("/v1/sandboxes/{}/supervisor", url_encode_segment(&id.0));
        let (timeout, limit_name, env_var) = if meta.docker_mode == DockerMode::Dind {
            (
                self.limits.dind,
                "cloudflare_dind",
                ENV_CLOUDFLARE_DIND_TIMEOUT_SECS,
            )
        } else {
            (
                self.limits.sandbox,
                "cloudflare_sandbox",
                ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS,
            )
        };
        let payload = StartSupervisorPayload {
            docker_mode: meta.docker_mode.as_str().to_string(),
            idle_minutes: meta.idle_minutes,
            hold_cap_minutes: meta.hold_cap_minutes,
            timeout_secs: timeout.as_secs().max(5),
        };
        let _: (_, serde_json::Value) = self
            .send_json(
                Method::POST,
                &path,
                Some(serde_json::to_value(payload).expect("serialize supervisor payload")),
                timeout,
                limit_name,
                env_var,
            )
            .await?;
        Ok(())
    }

    async fn try_connect_ws(
        &self,
        id: &SandboxId,
        fingerprint: &str,
        docker_mode: DockerMode,
    ) -> Result<Result<BoxedStream, GatewayWorkerNotReadyBody>, ProviderError> {
        let path = format!("/v1/sandboxes/{}/stream", url_encode_segment(&id.0));
        let ws_url = http_url_to_ws_url(&self.config.url, &path)?;
        let mut req = ws_url.into_client_request().map_err(|err| {
            ProviderError::Transport(format!(
                "invalid Cloudflare Gateway WebSocket URL: {}",
                self.redact(&err.to_string())
            ))
        })?;
        let headers = req.headers_mut();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.config.token.expose())).map_err(
                |_| {
                    ProviderError::Transport(
                        "Cloudflare Gateway token contains invalid HTTP header bytes".to_string(),
                    )
                },
            )?,
        );
        if let (Some(cf_id), Some(cf_sec)) = (
            &self.config.cf_access_client_id,
            &self.config.cf_access_client_secret,
        ) {
            headers.insert(
                HEADER_CF_ACCESS_CLIENT_ID,
                HeaderValue::from_str(cf_id.expose()).map_err(|_| {
                    ProviderError::Transport(
                        "CF-Access-Client-Id contains invalid HTTP header bytes".to_string(),
                    )
                })?,
            );
            headers.insert(
                HEADER_CF_ACCESS_CLIENT_SECRET,
                HeaderValue::from_str(cf_sec.expose()).map_err(|_| {
                    ProviderError::Transport(
                        "CF-Access-Client-Secret contains invalid HTTP header bytes".to_string(),
                    )
                })?,
            );
        }
        headers.insert(
            HEADER_WORKER_FINGERPRINT,
            HeaderValue::from_str(fingerprint).map_err(|err| {
                ProviderError::Transport(format!("invalid worker fingerprint header: {err}"))
            })?,
        );
        headers.insert(
            HEADER_DOCKER_MODE,
            HeaderValue::from_static(match docker_mode {
                DockerMode::Dind => "dind",
                DockerMode::Off | DockerMode::Host => "off",
            }),
        );

        let connect_fut = tokio_tungstenite::connect_async(req);
        let outcome = tokio::time::timeout(self.limits.ws, connect_fut)
            .await
            .map_err(|_| ProviderError::Timeout {
                limit: "cloudflare_ws",
                timeout_secs: self.limits.ws.as_secs().max(1),
                env_var: ENV_CLOUDFLARE_WS_TIMEOUT_SECS,
            })?;

        match outcome {
            Ok((ws_stream, _resp)) => Ok(Ok(wrap_ws_as_boxed_stream(
                ws_stream,
                self.limits.ws_keepalive,
                self.limits.ws_pong_timeout,
            ))),
            Err(WsError::Http(resp)) => {
                let status = StatusCode::from_u16(resp.status().as_u16())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                let body = resp.body().as_deref().unwrap_or(&[]);
                if status == StatusCode::PRECONDITION_REQUIRED {
                    let parsed = serde_json::from_slice::<GatewayWorkerNotReadyBody>(body)
                        .unwrap_or(GatewayWorkerNotReadyBody {
                            need_upload: true,
                            need_supervisor: true,
                            message: None,
                        });
                    return Ok(Err(parsed));
                }
                Err(self.map_http_error(status, body, &path))
            }
            Err(err) => Err(ProviderError::Transport(format!(
                "Cloudflare Gateway WebSocket connect failed: {}",
                self.redact(&err.to_string())
            ))),
        }
    }
    fn validate_base_snapshot_spec(&self, spec: &BaseSnapshotSpec) -> Result<(), ProviderError> {
        if spec.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "cloudflare",
                operation:
                    "non-x86_64 architecture (Cloudflare Containers supports linux/amd64 only)"
                        .into(),
            });
        }
        let _ = resolve_cloudflare_resources(&spec.resources, self.config.default_disk_mib)?;
        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => Ok(()),
            BaseSnapshotBuild::CuratedDerived { docker_mode, .. } => {
                if *docker_mode == DockerMode::Host {
                    return Err(ProviderError::Unsupported {
                        provider: "cloudflare",
                        operation: "run.docker = \"host\" (hosted cloud Sandboxes have no host Docker socket; use docker = \"dind\")".into(),
                    });
                }
                Ok(())
            }
            BaseSnapshotBuild::CustomImage { .. } => Err(ProviderError::Unsupported {
                provider: "cloudflare",
                operation: "env.image (Cloudflare Containers ties a deployed Gateway to one curated image; use env.packages, mise.toml, or env.setup, or target a local/ssh/daytona Rig)".into(),
            }),
            BaseSnapshotBuild::CustomDockerfile { .. } => Err(ProviderError::Unsupported {
                provider: "cloudflare",
                operation: "env.dockerfile (Cloudflare Containers ties a deployed Gateway to one curated image; use env.packages, mise.toml, or env.setup, or target a local/ssh/daytona Rig)".into(),
            }),
        }
    }

    fn build_ensure_base_payload(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<EnsureBaseSnapshotPayload, ProviderError> {
        self.validate_base_snapshot_spec(spec)?;
        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => Ok(EnsureBaseSnapshotPayload {
                arch: spec.arch.as_str().to_string(),
                env_hash: spec.env_hash.clone(),
                mode: "curated_default",
                docker_mode: "off".to_string(),
                packages: Vec::new(),
                mise_files: Vec::new(),
                setup: None,
                force_rebuild: spec.force_rebuild,
                default_disk_mib: self.config.default_disk_mib,
            }),
            BaseSnapshotBuild::CuratedDerived {
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                let has_custom = !packages.is_empty()
                    || !mise_files.is_empty()
                    || setup.as_deref().is_some_and(|s| !s.trim().is_empty());
                Ok(EnsureBaseSnapshotPayload {
                    arch: spec.arch.as_str().to_string(),
                    env_hash: spec.env_hash.clone(),
                    mode: if has_custom {
                        "curated_derived"
                    } else {
                        "curated_default"
                    },
                    docker_mode: docker_mode.as_str().to_string(),
                    packages: packages.clone(),
                    mise_files: mise_files
                        .iter()
                        .map(|(p, bytes)| MiseFilePayload {
                            path: p.clone(),
                            content_base64: crate::provider::base_image::base64_encode(bytes),
                        })
                        .collect(),
                    setup: setup.clone(),
                    force_rebuild: spec.force_rebuild,
                    default_disk_mib: self.config.default_disk_mib,
                })
            }
            BaseSnapshotBuild::CustomImage { .. } | BaseSnapshotBuild::CustomDockerfile { .. } => {
                unreachable!("validated upfront in validate_base_snapshot_spec")
            }
        }
    }
}

/// Bridge a `tokio-tungstenite` WebSocket into a `DuplexStream`-backed [`BoxedStream`]
/// with 64 KiB binary frame chunking and 25 s Ping / 20 s Pong keepalive (`ADR-0017`).
fn wrap_ws_as_boxed_stream<S>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    keepalive_interval: Duration,
    pong_timeout: Duration,
) -> BoxedStream
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (client_io, mut bridge_io) = tokio::io::duplex(WS_DUPLEX_BUF_BYTES);
    tokio::spawn(async move {
        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (mut bridge_reader, mut bridge_writer) = tokio::io::split(&mut bridge_io);
        let mut read_buf = vec![0u8; WS_WRITE_CHUNK_BYTES];
        let mut ping_tick = tokio::time::interval(keepalive_interval);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so the first Ping fires after `keepalive_interval`.
        ping_tick.tick().await;
        let mut pending_pong_since: Option<Instant> = None;
        let mut ping_seq: u64 = 0;

        loop {
            tokio::select! {
                read_res = bridge_reader.read(&mut read_buf) => {
                    match read_res {
                        Ok(0) => {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            let _ = ws_sink.flush().await;
                            break;
                        }
                        Ok(n) => {
                            let payload = Bytes::copy_from_slice(&read_buf[..n]);
                            if ws_sink.send(Message::Binary(payload)).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            break;
                        }
                    }
                }
                ws_msg = ws_source.next() => {
                    match ws_msg {
                        Some(Ok(Message::Binary(data))) => {
                            if bridge_writer.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if ws_sink.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {
                            pending_pong_since = None;
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            let _ = bridge_writer.shutdown().await;
                            break;
                        }
                        Some(Ok(Message::Text(_))) => {
                            // Binary-only protocol stream; close on unexpected text frame.
                            let _ = ws_sink.send(Message::Close(None)).await;
                            break;
                        }
                        Some(Ok(Message::Frame(_))) => {}
                        Some(Err(_)) => {
                            let _ = bridge_writer.shutdown().await;
                            break;
                        }
                    }
                }
                _ = ping_tick.tick() => {
                    if let Some(sent_at) = pending_pong_since
                        && sent_at.elapsed() >= pong_timeout
                    {
                        let _ = ws_sink.send(Message::Close(None)).await;
                        let _ = bridge_writer.shutdown().await;
                        break;
                    }
                    ping_seq = ping_seq.wrapping_add(1);
                    if ws_sink
                        .send(Message::Ping(Bytes::copy_from_slice(&ping_seq.to_be_bytes())))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if pending_pong_since.is_none() {
                        pending_pong_since = Some(Instant::now());
                    }
                }
            }
        }
    });

    Box::pin(client_io)
}

#[async_trait]
impl Provider for CloudflareProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let (_, resp): (_, GatewayProbeResponse) = self
            .send_json(
                Method::GET,
                "/v1/probe",
                None,
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;
        let arch = resp
            .arch
            .as_deref()
            .and_then(TargetArch::parse)
            .unwrap_or(TargetArch::X86_64);
        *self.last_probe_image_digest.lock().unwrap() = resp.image_digest.clone();
        Ok(RigCapabilities {
            arch,
            runtime_kind: ContainerRuntimeKind::Cloudflare,
            runtime_version: resp
                .runtime_version
                .or_else(|| Some("cloudflare-gateway/1".to_string())),
            rootless: Some(false),
            supports_dind: resp.supports_dind.unwrap_or(true),
            supports_host_docker: resp.supports_host_docker.unwrap_or(false),
            supports_resize: resp.supports_resize.unwrap_or(true),
            supports_live_snapshot: resp.supports_live_snapshot.unwrap_or(true),
            supports_shared_snapshots: true,
            max_cpu: resp.max_cpu.or(Some(CLOUDFLARE_MAX_CPU)),
            max_memory_mib: resp.max_memory_mib.or(Some(CLOUDFLARE_MAX_MEMORY_MIB)),
            max_disk_mib: resp.max_disk_mib.or(Some(CLOUDFLARE_MAX_DISK_MIB)),
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        self.validate_base_snapshot_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let snaps = self
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Base),
                env_hash: Some(spec.env_hash.clone()),
                arch: Some(spec.arch),
                ..Default::default()
            })
            .await?;
        Ok(snaps
            .into_iter()
            .find(|hit| {
                hit.kind == SnapshotKind::Base
                    && hit.env_hash == spec.env_hash
                    && hit.arch.unwrap_or(spec.arch) == spec.arch
            })
            .map(|hit| SnapshotRef {
                id: hit.id,
                tag: hit.tag,
                env_hash: hit.env_hash,
                arch: spec.arch,
            }))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let payload = self.build_ensure_base_payload(spec)?;

        let (status, mut dto): (StatusCode, GatewaySnapshotDto) = self
            .send_json(
                Method::POST,
                "/v1/snapshots/base",
                Some(serde_json::to_value(payload).expect("serialize base snapshot payload")),
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;

        if status == StatusCode::ACCEPTED || dto.status.as_deref() == Some("building") {
            let deadline = Instant::now() + self.limits.build;
            let poll_path = format!("/v1/snapshots/{}", url_encode_segment(&dto.id));
            let mut delay = Duration::from_millis(100);
            loop {
                if Instant::now() >= deadline {
                    return Err(ProviderError::Timeout {
                        limit: "cloudflare_build",
                        timeout_secs: self.limits.build.as_secs().max(1),
                        env_var: ENV_CLOUDFLARE_BUILD_TIMEOUT_SECS,
                    });
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
                let (_, polled): (_, GatewaySnapshotDto) = self
                    .send_json(
                        Method::GET,
                        &poll_path,
                        None,
                        self.limits.http,
                        "cloudflare_http",
                        ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
                    )
                    .await?;
                dto = polled;
                match dto.status.as_deref() {
                    Some("ready") | None => break,
                    Some("failed") => {
                        let detail = dto
                            .error_message
                            .unwrap_or_else(|| "unknown Gateway build error".to_string());
                        return Err(ProviderError::ImageBuild(self.redact(&detail)));
                    }
                    Some(_) => continue,
                }
            }
        } else if dto.status.as_deref() == Some("failed") {
            let detail = dto
                .error_message
                .unwrap_or_else(|| "unknown Gateway build error".to_string());
            return Err(ProviderError::ImageBuild(self.redact(&detail)));
        }

        Ok(SnapshotRef {
            id: SnapshotId(dto.id),
            tag: dto.tag,
            env_hash: dto.env_hash,
            arch: dto
                .arch
                .as_deref()
                .and_then(TargetArch::parse)
                .unwrap_or(spec.arch),
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let path = format!(
            "/v1/sandboxes/{}/snapshot",
            url_encode_segment(&sandbox_id.0)
        );
        let payload = CaptureSnapshotPayload {
            kind: meta.kind.as_label().to_string(),
            name: meta.name.clone(),
            env_hash: meta.env_hash.clone(),
            repo: meta.repo.clone(),
            lock_hash: meta.lock_hash.clone(),
            arch: meta.arch.as_str().to_string(),
            source_sandbox: meta.source_sandbox.clone(),
        };
        let (_, dto): (_, GatewaySnapshotDto) = self
            .send_json(
                Method::POST,
                &path,
                Some(serde_json::to_value(payload).expect("serialize capture payload")),
                self.limits.snapshot,
                "cloudflare_snapshot",
                ENV_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS,
            )
            .await?;
        Ok(SnapshotRef {
            id: SnapshotId(dto.id),
            tag: dto.tag,
            env_hash: dto.env_hash,
            arch: dto
                .arch
                .as_deref()
                .and_then(TargetArch::parse)
                .unwrap_or(meta.arch),
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let mut qs: Vec<String> = Vec::new();
        if let Some(kind) = filter.kind {
            qs.push(format!("kind={}", kind.as_label()));
        }
        if let Some(ref env_hash) = filter.env_hash {
            qs.push(format!("env_hash={}", url_encode_segment(env_hash)));
        }
        if let Some(ref repo) = filter.repo {
            qs.push(format!("repo={}", url_encode_segment(repo)));
        }
        if let Some(ref lock_hash) = filter.lock_hash {
            qs.push(format!("lock_hash={}", url_encode_segment(lock_hash)));
        }
        if let Some(arch) = filter.arch {
            qs.push(format!("arch={}", arch.as_str()));
        }
        if filter.include_intermediate {
            qs.push("include_intermediate=true".to_string());
        }
        let path = if qs.is_empty() {
            "/v1/snapshots".to_string()
        } else {
            format!("/v1/snapshots?{}", qs.join("&"))
        };
        let (_, list): (_, GatewaySnapshotsListDto) = self
            .send_json(
                Method::GET,
                &path,
                None,
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;
        Ok(list
            .snapshots
            .into_iter()
            .filter_map(|dto| {
                if !matches!(dto.status.as_deref(), None | Some("ready")) {
                    return None;
                }
                let kind = SnapshotKind::from_label(&dto.kind)?;
                Some(SnapshotInfo {
                    id: SnapshotId(dto.id),
                    tag: dto.tag,
                    kind,
                    name: dto.name,
                    env_hash: dto.env_hash,
                    parent_env_hash: dto.parent_env_hash,
                    repo: dto.repo,
                    lock_hash: dto.lock_hash,
                    arch: dto.arch.as_deref().and_then(TargetArch::parse),
                    created_at: dto.created_at,
                    size_bytes: dto.size_bytes,
                    source_sandbox: dto.source_sandbox,
                    labels: dto.labels,
                })
            })
            .collect())
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let path = format!("/v1/snapshots/{}", url_encode_segment(&id.0));
        let _: (_, serde_json::Value) = self
            .send_json(
                Method::DELETE,
                &path,
                None,
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "cloudflare",
                operation: "run.docker = \"host\" (hosted cloud Sandboxes have no host Docker socket; use docker = \"dind\")".into(),
            });
        }
        let resolved = resolve_cloudflare_resources(&req.resources, self.config.default_disk_mib)?;
        let idle_minutes = req
            .runtime_policy
            .as_ref()
            .map(|p| p.idle_minutes)
            .or(self.config.idle_minutes)
            .unwrap_or(DEFAULT_CLOUDFLARE_IDLE_MINUTES);
        let hold_cap_minutes = req
            .runtime_policy
            .as_ref()
            .map(|p| p.hold_cap_minutes)
            .or(self.config.hold_cap_minutes)
            .unwrap_or(DEFAULT_HOLD_CAP_MINUTES);

        let payload = CreateSandboxPayload {
            kind: req.kind.as_label().to_string(),
            snapshot_id: req.snapshot.id.0.clone(),
            snapshot_tag: req.snapshot.tag.clone(),
            env_hash: req.snapshot.env_hash.clone(),
            worktree_hash: req.worktree_hash.clone(),
            worktree_path: req.worktree_path.clone(),
            repo_id: req.repo_id.clone(),
            repo_slug: req.repo_slug.clone(),
            lock_hash: req.lock_hash.clone(),
            resources: GatewayResourcesDto {
                cpu: resolved.cpu,
                memory_mib: resolved.memory_mib,
                disk_mib: resolved.disk_mib,
            },
            default_disk_mib: self.config.default_disk_mib,
            docker_mode: req.docker_mode.as_str().to_string(),
            idle_minutes,
            hold_cap_minutes,
        };
        let (_, dto): (_, GatewaySandboxDto) = self
            .send_json(
                Method::POST,
                "/v1/sandboxes",
                Some(serde_json::to_value(payload).expect("serialize create sandbox payload")),
                self.limits.sandbox,
                "cloudflare_sandbox",
                ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS,
            )
            .await?;
        self.cache_sandbox_meta(&dto);
        Ok(dto_to_sandbox_info(dto))
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/v1/sandboxes/{}/start", url_encode_segment(&id.0));
        let (_, dto): (_, GatewaySandboxDto) = self
            .send_json(
                Method::POST,
                &path,
                None,
                self.limits.sandbox,
                "cloudflare_sandbox",
                ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS,
            )
            .await?;
        self.cache_sandbox_meta(&dto);
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/v1/sandboxes/{}/stop", url_encode_segment(&id.0));
        let _: (_, serde_json::Value) = self
            .send_json(
                Method::POST,
                &path,
                None,
                self.limits.snapshot,
                "cloudflare_snapshot",
                ENV_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS,
            )
            .await?;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/v1/sandboxes/{}", url_encode_segment(&id.0));
        let _: (_, serde_json::Value) = self
            .send_json(
                Method::DELETE,
                &path,
                None,
                self.limits.sandbox,
                "cloudflare_sandbox",
                ENV_CLOUDFLARE_SANDBOX_TIMEOUT_SECS,
            )
            .await?;
        self.sandbox_meta_cache.lock().unwrap().remove(&id.0);
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        // Validate any explicitly provided fields client-side before round-tripping.
        validate_cloudflare_bounds(resources)?;

        let path = format!("/v1/sandboxes/{}/resize", url_encode_segment(&id.0));
        let payload = GatewayResourcesDto {
            cpu: resources.cpu,
            memory_mib: resources.memory_mib,
            disk_mib: resources.disk_mib,
        };
        let (_, dto): (_, GatewaySandboxDto) = self
            .send_json(
                Method::POST,
                &path,
                Some(serde_json::to_value(payload).expect("serialize resize payload")),
                self.limits.snapshot,
                "cloudflare_snapshot",
                ENV_CLOUDFLARE_SNAPSHOT_TIMEOUT_SECS,
            )
            .await?;
        self.cache_sandbox_meta(&dto);
        Ok(dto_to_sandbox_info(dto))
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let mut qs: Vec<String> = Vec::new();
        if let Some(kind) = filter.kind {
            qs.push(format!("kind={}", kind.as_label()));
        }
        if let Some(ref wt) = filter.worktree_hash {
            qs.push(format!("worktree_hash={}", url_encode_segment(wt)));
        }
        if let Some(ref repo_id) = filter.repo_id {
            qs.push(format!("repo_id={}", url_encode_segment(repo_id)));
        }
        if filter.include_ephemeral || filter.kind.is_some() {
            qs.push("include_ephemeral=true".to_string());
        }
        let path = if qs.is_empty() {
            "/v1/sandboxes".to_string()
        } else {
            format!("/v1/sandboxes?{}", qs.join("&"))
        };
        let (_, list): (_, GatewaySandboxesListDto) = self
            .send_json(
                Method::GET,
                &path,
                None,
                self.limits.http,
                "cloudflare_http",
                ENV_CLOUDFLARE_HTTP_TIMEOUT_SECS,
            )
            .await?;
        let mut out = Vec::with_capacity(list.sandboxes.len());
        for dto in list.sandboxes {
            self.cache_sandbox_meta(&dto);
            let info = dto_to_sandbox_info(dto);
            if !filter.include_ephemeral
                && filter.kind.is_none()
                && info.kind != SandboxKind::Sandbox
            {
                continue;
            }
            if let Some(want_kind) = filter.kind
                && info.kind != want_kind
            {
                continue;
            }
            if let Some(ref want_wt) = filter.worktree_hash
                && !hash_prefix_matches(&info.worktree_hash, want_wt)
            {
                continue;
            }
            if let Some(ref want_repo) = filter.repo_id
                && !info
                    .repo_id
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, want_repo))
            {
                continue;
            }
            out.push(info);
        }
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let sidecar = self.locate_worker_sidecar()?;
        let meta = self.resolve_sandbox_meta(id).await?;

        // 1-RTT fast path on warm Sandboxes.
        match self
            .try_connect_ws(id, &sidecar.fingerprint, meta.docker_mode)
            .await?
        {
            Ok(stream) => Ok(stream),
            Err(not_ready) => {
                if not_ready.need_upload {
                    self.upload_worker_binary(id, &sidecar).await?;
                }
                if not_ready.need_supervisor || not_ready.need_upload {
                    self.start_remote_supervisor(id, meta).await?;
                }
                match self
                    .try_connect_ws(id, &sidecar.fingerprint, meta.docker_mode)
                    .await?
                {
                    Ok(stream) => Ok(stream),
                    Err(still_not_ready) => Err(ProviderError::Transport(format!(
                        "Cloudflare Gateway still returned 428 after worker/supervisor setup: {}",
                        still_not_ready
                            .message
                            .as_deref()
                            .unwrap_or("worker not ready")
                    ))),
                }
            }
        }
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        // Preserve `None` on unspecified fields so `detect_resource_drift` only warns when
        // `[resources]` explicitly specifies a value that diverges from the Sandbox's actual
        // allocation (preventing spurious drift warnings after `offrig sandbox resize`).
        spec.clone()
    }

    async fn diagnose_runtime(
        &self,
    ) -> Result<crate::provider::ProviderDiagnostics, ProviderError> {
        let digest = self.last_probe_image_digest.lock().unwrap().clone();
        Ok(crate::provider::ProviderDiagnostics {
            gateway_image_digest: digest,
            ..Default::default()
        })
    }
}

fn dto_to_sandbox_info(dto: GatewaySandboxDto) -> SandboxInfo {
    let kind = SandboxKind::from_label(&dto.kind).unwrap_or(SandboxKind::Sandbox);
    let state = match dto.state.as_str() {
        "created" => SandboxState::Created,
        "running" => SandboxState::Running,
        "stopped" => SandboxState::Stopped,
        "archived" => SandboxState::Archived,
        other => SandboxState::Other(other.to_string()),
    };
    let docker_mode = dto
        .docker_mode
        .as_deref()
        .and_then(DockerMode::from_label)
        .unwrap_or(DockerMode::Off);
    SandboxInfo {
        id: SandboxId(dto.id),
        name: dto.name,
        kind,
        state,
        env_hash: dto.env_hash,
        lock_hash: dto.lock_hash,
        applied_lock_hash: dto.applied_lock_hash,
        worktree_hash: dto.worktree_hash,
        worktree_path: dto.worktree_path,
        repo_id: dto.repo_id,
        image: dto.image,
        image_id: dto.image_id,
        arch: dto.arch.as_deref().and_then(TargetArch::parse),
        created_at: dto.created_at,
        resources: ResourceSpec {
            cpu: dto.resources.cpu,
            memory_mib: dto.resources.memory_mib,
            disk_mib: dto.resources.disk_mib,
        },
        docker_mode,
        labels: dto.labels,
    }
}

fn truncate_body(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_ERROR_BODY_CHARS {
        return trimmed.to_string();
    }
    let truncated: String = trimmed.chars().take(MAX_ERROR_BODY_CHARS).collect();
    format!("{truncated}...")
}

fn url_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_CLOUDFLARE_DISK_MIB;
    use crate::provider::base_image::{CURATED_UBUNTU_2404_DOCKERFILE, DOCKER_APT_GPG_FINGERPRINT};

    #[test]
    fn resolves_standard_3_defaults_and_independent_platform_bounds() {
        let def =
            resolve_cloudflare_resources(&ResourceSpec::default(), DEFAULT_CLOUDFLARE_DISK_MIB)
                .unwrap();
        assert_eq!(def.cpu, Some(2));
        assert_eq!(def.memory_mib, Some(8_192));
        assert_eq!(def.disk_mib, Some(16_384));

        // Independent bounds allow e.g. 2 vCPU / 4096 MiB and 4 vCPU / 256 MiB (no ratio check).
        let custom = resolve_cloudflare_resources(
            &ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(4_096),
                disk_mib: Some(8_192),
            },
            DEFAULT_CLOUDFLARE_DISK_MIB,
        )
        .unwrap();
        assert_eq!(custom.cpu, Some(2));
        assert_eq!(custom.memory_mib, Some(4_096));
        assert_eq!(custom.disk_mib, Some(8_192));

        assert_eq!(disk_mib_to_disk_mb(2_048), 2_000);
        assert_eq!(disk_mib_to_disk_mb(16_384), 16_000);
        assert_eq!(disk_mib_to_disk_mb(20_480), 20_000);

        assert!(
            resolve_cloudflare_resources(
                &ResourceSpec {
                    cpu: Some(5),
                    ..Default::default()
                },
                DEFAULT_CLOUDFLARE_DISK_MIB
            )
            .is_err()
        );
        assert!(
            resolve_cloudflare_resources(
                &ResourceSpec {
                    memory_mib: Some(128),
                    ..Default::default()
                },
                DEFAULT_CLOUDFLARE_DISK_MIB
            )
            .is_err()
        );
        assert!(
            resolve_cloudflare_resources(
                &ResourceSpec {
                    memory_mib: Some(16_384),
                    ..Default::default()
                },
                DEFAULT_CLOUDFLARE_DISK_MIB
            )
            .is_err()
        );
        assert!(
            resolve_cloudflare_resources(
                &ResourceSpec {
                    disk_mib: Some(1_024),
                    ..Default::default()
                },
                DEFAULT_CLOUDFLARE_DISK_MIB
            )
            .is_err()
        );
        assert!(
            resolve_cloudflare_resources(
                &ResourceSpec {
                    disk_mib: Some(24_576),
                    ..Default::default()
                },
                DEFAULT_CLOUDFLARE_DISK_MIB
            )
            .is_err()
        );
    }

    #[test]
    fn cloudflare_gateway_dockerfile_matches_curated_ubuntu_2404_pins() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let gateway_df_path = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("providers/cloudflare-gateway/Dockerfile");
        let gateway_df = std::fs::read_to_string(&gateway_df_path).unwrap_or_else(|e| {
            panic!("failed reading `{}`: {e}", gateway_df_path.display());
        });

        let extract_line_value = |doc: &str, prefix: &str| -> String {
            doc.lines()
                .find_map(|line| line.trim().strip_prefix(prefix).map(str::to_string))
                .unwrap_or_else(|| panic!("missing `{prefix}` in Dockerfile"))
        };

        assert_eq!(
            extract_line_value(&gateway_df, "FROM "),
            extract_line_value(CURATED_UBUNTU_2404_DOCKERFILE, "FROM ")
        );
        assert_eq!(
            extract_line_value(&gateway_df, "ARG MISE_VERSION="),
            extract_line_value(CURATED_UBUNTU_2404_DOCKERFILE, "ARG MISE_VERSION=")
        );
        assert_eq!(
            extract_line_value(&gateway_df, "ARG MISE_SHA256_X64="),
            extract_line_value(CURATED_UBUNTU_2404_DOCKERFILE, "ARG MISE_SHA256_X64=")
        );
        assert_eq!(
            extract_line_value(&gateway_df, "ARG DOCKER_APT_GPG_FINGERPRINT="),
            DOCKER_APT_GPG_FINGERPRINT
        );

        for env_pin in [
            "LANG=en_US.UTF-8",
            "LC_ALL=en_US.UTF-8",
            "OFFRIG_IN_SANDBOX=1",
            "PNPM_HOME=/var/cache/offrig/pnpm-home",
            "CARGO_HOME=/var/cache/offrig/cargo",
            "UV_CACHE_DIR=/var/cache/offrig/uv",
            "TURBO_CACHE_DIR=/var/cache/offrig/turbo",
            "MISE_DATA_DIR=/var/cache/offrig/mise",
            "MISE_CACHE_DIR=/var/cache/offrig/mise-cache",
            "MISE_TRUSTED_CONFIG_PATHS=/workspace",
            "PATH=\"/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"",
        ] {
            assert!(
                gateway_df.contains(env_pin),
                "Gateway Dockerfile missing canonical ENV pin `{env_pin}`"
            );
        }
        assert!(
            !gateway_df.contains("COPY offrigd"),
            "Gateway Dockerfile must never bake `offrigd`"
        );
    }
}
