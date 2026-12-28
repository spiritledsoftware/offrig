//! Hosted-sandbox `SpritesProvider` implementing [`Provider`] against Fly Sprites
//! (`https://api.sprites.dev`, Firecracker Ubuntu 26.04 LTS `linux/amd64` microVMs,
//! `ADR-0020`, `docs/research/fly-sprites.md`).
//!
//! Connects exclusively over HTTPS REST (`/v1/sprites/*`), native binary upload
//! (`PUT /v1/sprites/{name}/fs/write`), and direct non-TTY WebSocket exec
//! (`WSS /v1/sprites/{name}/exec` via `tokio-tungstenite` + `rustls`), wrapping
//! Fly's 1-byte stream multiplexer (`0x00`–`0x04`) in a `DuplexStream`-backed
//! [`BoxedStream`] so `offrigd` `yamux` + MessagePack (`ADR-0002`), delta sync,
//! **Write-back**, `-p`/`-R` tunnels, ephemeral git auth, and `SecretScan` work
//! without changes to `offrigd` or `offrig-protocol` (`ADR-0001`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::config::{DockerMode, MIN_MEMORY_MIB};
use crate::provider::base_image::DOCKER_APT_GPG_FINGERPRINT;
use crate::provider::sidecar::{
    SidecarChecksumStatus, SidecarOrigin, WorkerSidecar, WorkerSidecarLocator, sha256_hex,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderDiagnostics, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter,
    SandboxId, SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo,
    SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch, ensure_rustls_crypto_provider,
    hash_prefix_matches, http_client_builder, parse_optional_timeout_env, repo_id_hash8,
    repo_id_matches, validate_resource_spec,
};
use crate::secrets::{SecretValue, redact_secrets};

pub const SPRITES_MAX_CPU: u32 = 8;
pub const SPRITES_DEFAULT_MEMORY_MIB: u64 = 8_192;
pub const SPRITES_MAX_MEMORY_MIB: u64 = 16_384;
pub const SPRITES_MAX_DISK_MIB: u64 = 102_400;
pub const SPRITES_MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024;

pub const ENV_SPRITES_HTTP_TIMEOUT_SECS: &str = "OFFRIG_SPRITES_HTTP_TIMEOUT_SECS";
pub const ENV_SPRITES_EXEC_TIMEOUT_SECS: &str = "OFFRIG_SPRITES_EXEC_TIMEOUT_SECS";
pub const ENV_SPRITES_SNAPSHOT_TIMEOUT_SECS: &str = "OFFRIG_SPRITES_SNAPSHOT_TIMEOUT_SECS";
pub const ENV_SPRITES_WS_TIMEOUT_SECS: &str = "OFFRIG_SPRITES_WS_TIMEOUT_SECS";
pub const ENV_SPRITES_DIND_TIMEOUT_SECS: &str = "OFFRIG_SPRITES_DIND_TIMEOUT_SECS";
pub const ENV_SPRITES_MAX_PAGES: &str = "OFFRIG_SPRITES_MAX_PAGES";

/// Presence-only Sprite label attached on first **Saved Snapshot** capture so
/// `list_snapshots` avoids waking sleeping Sprites that have no Saved Snapshots
/// (`ADR-0020`), and `delete_sandbox_warning` warns before removing owned snapshots.
pub const LBL_SPRITES_HAS_SAVED: &str = "offrig:has_saved";

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 30;
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SNAPSHOT_TIMEOUT_SECS: u64 = 300;
const DEFAULT_WS_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DIND_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MAX_PAGES: u64 = 20;

const DEFAULT_IDLE_SESSION_TTL: Duration = Duration::from_secs(15);
const DEFAULT_LEASE_INITIAL_DELAY: Duration = Duration::from_secs(15);
const DEFAULT_LEASE_REFRESH_INTERVAL: Duration = Duration::from_secs(180);

const STREAM_STDIN: u8 = 0x00;
const STREAM_STDOUT: u8 = 0x01;
const STREAM_STDERR: u8 = 0x02;
const STREAM_EXIT: u8 = 0x03;
const STREAM_STDIN_EOF: u8 = 0x04;

const WS_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const WS_DUPLEX_BUF_BYTES: usize = 256 * 1024;
const STDERR_RING_CAP: usize = 8 * 1024;
const MAX_ERROR_BODY_CHARS: usize = 512;
const MAX_SPRITE_LABEL_BYTES: usize = 128;
const STREAM_GO_MARKER: &[u8] = b"OFFRIG_STREAM_GO";
const STREAM_COLD_MARKER: &[u8] = b"OFFRIG_STREAM_COLD";
const SPRITE_SUPERVISOR_SOCKET: &str = "/run/offrig/supervisor.sock";
const SPRITE_WORKER_PATH: &str = "/usr/local/bin/offrigd";
const SPRITE_WORKER_STAGING_PREFIX: &str = "/usr/local/bin/.offrigd.new.";
const SPRITE_UPLOAD_TMP_PREFIX: &str = "/tmp/offrigd.upload.";
const SPRITE_ENV_SH_PATH: &str = "/usr/local/lib/offrig/env.sh";
const SPRITE_ENV_SH_MARKER: &str = "# offrig-sprite-env-v2";
const SPRITE_UID_GID: &str = "1001:1001";
const SPRITE_TASK_NAME: &str = "offrig-active";

/// Persisted Sprite runtime environment sourced by login shells (`/etc/profile.d/offrig.sh`)
/// and non-interactive worker streams (`try_open_warm_stream`).
///
/// Fly Sprites preinstalls Rust under `/.sprite/languages/rust/{cargo/bin,rustup}` and exposes
/// wrappers in `/.sprite/bin/{cargo,rustc,rustdoc,rustfmt,rustup}` that execute
/// `"$CARGO_HOME/bin/$(basename "$0")"`. Setting `CARGO_HOME=/var/cache/offrig/cargo` without
/// putting `/.sprite/languages/rust/cargo/bin` ahead of `/.sprite/bin` (and defaulting
/// `RUSTUP_HOME` to `/.sprite/languages/rust/rustup`) breaks those wrappers with exit 127.
const SPRITE_ENV_SH: &str = "\
# offrig-sprite-env-v2
export OFFRIG_IN_SANDBOX=1
export CARGO_HOME=/var/cache/offrig/cargo
export NPM_CONFIG_CACHE=/var/cache/offrig/npm
export PNPM_HOME=/var/cache/offrig/pnpm
export UV_CACHE_DIR=/var/cache/offrig/uv
export PIP_CACHE_DIR=/var/cache/offrig/pip
export GOMODCACHE=/var/cache/offrig/go/pkg/mod
export MISE_DATA_DIR=/var/cache/offrig/mise
export MISE_TRUSTED_CONFIG_PATHS=/workspace
if [ -z \"${RUSTUP_HOME:-}\" ] && [ -d /.sprite/languages/rust/rustup ]; then
  export RUSTUP_HOME=/.sprite/languages/rust/rustup
fi
if [ -d /.sprite/languages/rust/cargo/bin ]; then
  case \":${PATH:-}:\" in
    *\":/.sprite/languages/rust/cargo/bin:\"*\":/.sprite/bin:\"*) ;;
    *\":/.sprite/bin:\"*) PATH=\"/.sprite/languages/rust/cargo/bin${PATH:+:$PATH}\" ;;
    *\":/.sprite/languages/rust/cargo/bin:\"*) ;;
    *) PATH=\"/.sprite/languages/rust/cargo/bin${PATH:+:$PATH}\" ;;
  esac
fi
case \":${PATH:-}:\" in
  *\":/var/cache/offrig/cargo/bin:\"*) ;;
  *) PATH=\"/var/cache/offrig/cargo/bin${PATH:+:$PATH}\" ;;
esac
export PATH=\"/var/cache/offrig/mise/shims:${HOME:-/home/sprite}/.local/bin${PATH:+:$PATH}\"
";

fn sprite_base_bootstrap_preamble() -> String {
    format!(
        "set -eu\n\
         sudo mkdir -p /workspace /var/cache/offrig /var/lib/offrig /run/offrig /usr/local/lib/offrig\n\
         sudo chown {SPRITE_UID_GID} /workspace /var/cache/offrig /var/lib/offrig\n\
         cat <<'OFFRIG_ENV_EOF' | sudo tee {SPRITE_ENV_SH_PATH} >/dev/null\n\
         {SPRITE_ENV_SH}\
         OFFRIG_ENV_EOF\n\
         sudo chmod 0644 {SPRITE_ENV_SH_PATH}\n\
         sudo ln -sf {SPRITE_ENV_SH_PATH} /etc/profile.d/offrig.sh\n"
    )
}

const LBL_MANAGED: &str = "offrig:managed";
const LBL_KIND: &str = "offrig:kind";
const LBL_WT: &str = "offrig:wt";
const LBL_ENV: &str = "offrig:env";
const LBL_REPO: &str = "offrig:repo";
const LBL_DOCKER: &str = "offrig:docker";
const LBL_MEM: &str = "offrig:mem";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Configuration, timeout budgets, and domain reference types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SpritesProviderConfig {
    pub rig_name: String,
    pub api_url: String,
    pub token: SecretValue,
    pub token_descriptor: String,
    pub worker_bin: Option<PathBuf>,
    pub lease_initial_delay_override: Option<Duration>,
    pub lease_refresh_override: Option<Duration>,
    pub idle_session_ttl_override: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
struct TimeoutBudget {
    limit: &'static str,
    env_var: &'static str,
    duration: Duration,
}

impl TimeoutBudget {
    fn to_error(self) -> ProviderError {
        ProviderError::Timeout {
            limit: self.limit,
            timeout_secs: self.duration.as_secs(),
            env_var: self.env_var,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SpritesRuntimeLimits {
    http: Duration,
    exec: Duration,
    snapshot: Duration,
    ws: Duration,
    dind: Duration,
    max_pages: usize,
}

impl SpritesRuntimeLimits {
    fn from_env() -> Result<Self, ProviderError> {
        let http = parse_optional_timeout_env(ENV_SPRITES_HTTP_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS);
        let exec = parse_optional_timeout_env(ENV_SPRITES_EXEC_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS);
        let snapshot = parse_optional_timeout_env(ENV_SPRITES_SNAPSHOT_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_SNAPSHOT_TIMEOUT_SECS);
        let ws = parse_optional_timeout_env(ENV_SPRITES_WS_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_WS_TIMEOUT_SECS);
        let dind = parse_optional_timeout_env(ENV_SPRITES_DIND_TIMEOUT_SECS)?
            .unwrap_or(DEFAULT_DIND_TIMEOUT_SECS);
        let max_pages =
            parse_optional_timeout_env(ENV_SPRITES_MAX_PAGES)?.unwrap_or(DEFAULT_MAX_PAGES);
        Ok(Self {
            http: Duration::from_secs(http),
            exec: Duration::from_secs(exec),
            snapshot: Duration::from_secs(snapshot),
            ws: Duration::from_secs(ws),
            dind: Duration::from_secs(dind),
            max_pages: usize::try_from(max_pages).unwrap_or(usize::MAX),
        })
    }

    fn http_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Fly Sprites HTTP",
            env_var: ENV_SPRITES_HTTP_TIMEOUT_SECS,
            duration: self.http,
        }
    }

    fn exec_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Fly Sprites exec",
            env_var: ENV_SPRITES_EXEC_TIMEOUT_SECS,
            duration: self.exec,
        }
    }

    fn snapshot_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Fly Sprites snapshot",
            env_var: ENV_SPRITES_SNAPSHOT_TIMEOUT_SECS,
            duration: self.snapshot,
        }
    }

    fn ws_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Fly Sprites WebSocket",
            env_var: ENV_SPRITES_WS_TIMEOUT_SECS,
            duration: self.ws,
        }
    }

    fn dind_budget(&self) -> TimeoutBudget {
        TimeoutBudget {
            limit: "Fly Sprites supervisor/DinD readiness",
            env_var: ENV_SPRITES_DIND_TIMEOUT_SECS,
            duration: self.dind,
        }
    }
}

/// Composite per-Sprite upstream checkpoint reference (`<sprite_name>/<checkpoint_id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SpriteCheckpointRef {
    sprite_name: String,
    checkpoint_id: String,
}

impl SpriteCheckpointRef {
    fn new(sprite_name: impl Into<String>, checkpoint_id: impl Into<String>) -> Self {
        Self {
            sprite_name: sprite_name.into(),
            checkpoint_id: checkpoint_id.into(),
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        let (sprite_name, checkpoint_id) = raw.split_once('/')?;
        if sprite_name.is_empty() || checkpoint_id.is_empty() || checkpoint_id.contains('/') {
            return None;
        }
        Some(Self {
            sprite_name: sprite_name.to_string(),
            checkpoint_id: checkpoint_id.to_string(),
        })
    }

    fn to_snapshot_id(&self) -> SnapshotId {
        SnapshotId(format!("{}/{}", self.sprite_name, self.checkpoint_id))
    }
}

#[derive(Debug, Clone)]
struct DerivedRecipe {
    docker_mode: DockerMode,
    packages: Vec<String>,
    mise_files: Vec<(String, Vec<u8>)>,
    setup: Option<String>,
}

/// Thin `AsyncRead + AsyncWrite` wrapper around the duplex bridge that notifies both
/// background WebSocket tasks immediately when the caller drops the stream — even while
/// the remote `offrigd` is idle and sending no frames — so the underlying TCP socket closes
/// immediately instead of pinning the Sprite `running`.
struct SpritesWorkerStream {
    io: tokio::io::DuplexStream,
    close_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for SpritesWorkerStream {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
    }
}

impl AsyncRead for SpritesWorkerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for SpritesWorkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Upstream Fly Sprites REST & NDJSON wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SpriteListResponse {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    sprites: Vec<SpriteResponse>,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    next_continuation_token: Option<String>,
    #[serde(default)]
    running: Option<u64>,
    #[serde(default)]
    warm: Option<u64>,
    #[serde(default)]
    cold: Option<u64>,
    #[serde(default)]
    running_limit: Option<u64>,
    #[serde(default)]
    warm_limit: Option<u64>,
    #[serde(default)]
    org: Option<SpriteOrgSummary>,
}

#[derive(Debug, Deserialize)]
struct SpriteOrgSummary {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    running: Option<u64>,
    #[serde(default)]
    warm: Option<u64>,
    #[serde(default)]
    cold: Option<u64>,
    #[serde(default)]
    running_limit: Option<u64>,
    #[serde(default)]
    warm_limit: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct SpriteResponse {
    #[serde(default)]
    #[allow(dead_code)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    labels: Option<Vec<String>>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct CreateSpriteRequest {
    name: String,
    url_settings: SpriteUrlSettings,
    wait_for_capacity: bool,
    labels: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SpriteUrlSettings {
    auth: &'static str,
}

#[derive(Debug, Serialize)]
struct UpdateSpriteLabelsRequest {
    labels: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ResourcesPolicyRequest {
    memory: MemoryPolicyRequest,
}

#[derive(Debug, Serialize)]
struct MemoryPolicyRequest {
    limit_mb: u64,
    autoscale: bool,
}

#[derive(Debug, Serialize)]
struct CreateCheckpointRequest {
    comment: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CheckpointInfoResponse {
    id: String,
    #[serde(default)]
    create_time: Option<String>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    health: Option<String>,
    #[serde(default)]
    is_auto: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct NdjsonStreamEvent {
    #[serde(rename = "type", default)]
    event_type: String,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecSessionsResponse {
    #[serde(default)]
    sessions: Vec<ExecSessionEntry>,
}

#[derive(Debug, Deserialize)]
struct ExecSessionEntry {
    id: String,
    #[serde(default)]
    is_active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedCheckpointComment {
    offrig: u8,
    kind: String,
    name: String,
    env: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    arch: String,
}

// ---------------------------------------------------------------------------
// SpritesProvider
// ---------------------------------------------------------------------------

pub struct SpritesProvider {
    config: SpritesProviderConfig,
    http: Client,
    limits: SpritesRuntimeLimits,
    derived_recipes: Mutex<HashMap<String, DerivedRecipe>>,
    docker_mode_cache: Mutex<HashMap<String, DockerMode>>,
}

impl SpritesProvider {
    pub fn new(config: SpritesProviderConfig) -> Result<Self, ProviderError> {
        ensure_rustls_crypto_provider();
        let limits = SpritesRuntimeLimits::from_env()?;
        let http = http_client_builder()
            .connect_timeout(limits.http)
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!(
                    "failed constructing Fly Sprites HTTP client: {err}"
                ))
            })?;
        Ok(Self {
            config,
            http,
            limits,
            derived_recipes: Mutex::new(HashMap::new()),
            docker_mode_cache: Mutex::new(HashMap::new()),
        })
    }

    fn redact(&self, text: &str) -> String {
        redact_secrets(text, &[self.config.token.expose()])
    }

    fn base_capabilities(&self, version: Option<String>) -> RigCapabilities {
        RigCapabilities {
            arch: TargetArch::X86_64,
            runtime_kind: ContainerRuntimeKind::Sprites,
            runtime_version: version,
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: false,
            supports_resize: true,
            supports_live_snapshot: true,
            supports_shared_snapshots: false,
            max_cpu: Some(SPRITES_MAX_CPU),
            max_memory_mib: Some(SPRITES_MAX_MEMORY_MIB),
            max_disk_mib: Some(SPRITES_MAX_DISK_MIB),
        }
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{path}", self.config.api_url.trim_end_matches('/'))
    }

    fn ws_url(&self, path_and_query: &str) -> Result<String, ProviderError> {
        let base = self.config.api_url.trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(ProviderError::Transport(format!(
                "invalid Fly Sprites API URL scheme: `{base}`"
            )));
        };
        Ok(format!("{ws_base}{path_and_query}"))
    }

    fn auth_header_value(&self) -> String {
        format!("Bearer {}", self.config.token.expose())
    }

    fn format_http_error(
        &self,
        op: &str,
        status: StatusCode,
        fly_req_id: Option<&str>,
        retry_after: Option<&str>,
        body: &str,
    ) -> ProviderError {
        let parsed = parse_sprites_error_body(body);
        let redacted_msg = self.redact(&parsed);
        let req_suffix = fly_req_id
            .map(|id| format!(" [Fly-Request-Id: {id}]"))
            .unwrap_or_default();

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            let flyv1_hint = sprites_flyv1_hint(self.config.token.expose());
            return ProviderError::DaemonUnreachable(format!(
                "Fly Sprites authentication failed on {op} (HTTP {}): {redacted_msg}{flyv1_hint}; \
                 check `{}` (`SPRITES_TOKEN` or `[rigs.{}].token`){req_suffix}",
                status.as_u16(),
                self.config.token_descriptor,
                self.config.rig_name,
            ));
        }

        if status == StatusCode::PAYMENT_REQUIRED {
            return ProviderError::Transport(format!(
                "Fly Sprites billing/account rejection on {op} (HTTP 402): {redacted_msg}{req_suffix}"
            ));
        }

        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_note = retry_after
                .map(|r| format!(" (retry after {r}s)"))
                .unwrap_or_default();
            return ProviderError::Transport(format!(
                "Fly Sprites rate/capacity limit on {op} (HTTP 429){retry_note}: {redacted_msg}{req_suffix}"
            ));
        }

        ProviderError::Other(format!(
            "Fly Sprites {op} failed (HTTP {}): {redacted_msg}{req_suffix}",
            status.as_u16()
        ))
    }

    async fn send_json_request<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
        budget: TimeoutBudget,
        op: &str,
    ) -> Result<(StatusCode, Option<String>, Option<String>, String), ProviderError> {
        let mut url = self.api_url(path);
        if !query.is_empty() {
            url.push('?');
            for (idx, (k, v)) in query.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&percent_encode(k));
                url.push('=');
                url.push_str(&percent_encode(v));
            }
        }
        let mut req = self
            .http
            .request(method, &url)
            .header("Authorization", self.auth_header_value())
            .timeout(budget.duration);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(self.redact(&format!("Fly Sprites {op} failed: {err}")))
            }
        })?;
        let status = resp.status();
        let (req_id, retry_after) = extract_response_meta(resp.headers());
        let text = resp.text().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(
                    self.redact(&format!("Fly Sprites {op} response read failed: {err}")),
                )
            }
        })?;
        Ok((status, req_id, retry_after, text))
    }

    async fn probe_list_page(&self) -> Result<SpriteListResponse, ProviderError> {
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::GET,
                "/v1/sprites",
                &[("max_results", "1".to_string())],
                None,
                self.limits.http_budget(),
                "GET /v1/sprites?max_results=1",
            )
            .await?;
        if !status.is_success() {
            return Err(self.format_http_error(
                "GET /v1/sprites",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        serde_json::from_str(&text).map_err(|err| {
            ProviderError::Transport(format!("invalid Fly Sprites list response JSON: {err}"))
        })
    }

    async fn get_sprite(&self, name: &str) -> Result<SpriteResponse, ProviderError> {
        let path = format!("/v1/sprites/{}", percent_encode(name));
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::GET,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "GET /v1/sprites/{name}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(name.to_string()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "GET /v1/sprites/{name}",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        serde_json::from_str(&text).map_err(|err| {
            ProviderError::Transport(format!(
                "invalid Fly Sprites sprite detail JSON for `{name}`: {err}"
            ))
        })
    }

    async fn list_all_managed_sprites(&self) -> Result<Vec<SpriteResponse>, ProviderError> {
        let mut all = Vec::new();
        let mut continuation: Option<String> = None;
        for page in 0..self.limits.max_pages {
            let mut query = vec![
                ("prefix", "offrig-".to_string()),
                ("max_results", "500".to_string()),
            ];
            if let Some(ref tok) = continuation {
                query.push(("continuation_token", tok.clone()));
            }
            let (status, req_id, retry_after, text) = self
                .send_json_request::<()>(
                    Method::GET,
                    "/v1/sprites",
                    &query,
                    None,
                    self.limits.http_budget(),
                    "GET /v1/sprites",
                )
                .await?;
            if !status.is_success() {
                return Err(self.format_http_error(
                    "GET /v1/sprites",
                    status,
                    req_id.as_deref(),
                    retry_after.as_deref(),
                    &text,
                ));
            }
            let parsed: SpriteListResponse = serde_json::from_str(&text).map_err(|err| {
                ProviderError::Transport(format!("invalid Fly Sprites list JSON: {err}"))
            })?;
            all.extend(parsed.sprites);
            if !parsed.has_more {
                return Ok(all);
            }
            let Some(next) = parsed.next_continuation_token.filter(|s| !s.is_empty()) else {
                return Ok(all);
            };
            if page + 1 >= self.limits.max_pages {
                return Err(ProviderError::Other(format!(
                    "Fly Sprites pagination limit ({} pages) exceeded while listing Sandboxes; \
                     raise it via {ENV_SPRITES_MAX_PAGES}",
                    self.limits.max_pages
                )));
            }
            continuation = Some(next);
        }
        Ok(all)
    }

    /// Read-modify-write Sprite labels (`PUT /v1/sprites/{name}` replaces the entire
    /// `labels` array rather than appending; live-verified in Phase 1 Exp 1).
    async fn upsert_sprite_label(
        &self,
        sprite_name: &str,
        key: &str,
        val: &str,
    ) -> Result<SpriteResponse, ProviderError> {
        let entry = format!("{key}={val}");
        if entry.len() > MAX_SPRITE_LABEL_BYTES {
            return Err(ProviderError::Other(format!(
                "Fly Sprites label `{key}` exceeds {MAX_SPRITE_LABEL_BYTES}-byte platform limit"
            )));
        }
        let current = self.get_sprite(sprite_name).await?;
        let mut labels = current.labels.unwrap_or_default();
        let prefix = format!("{key}=");
        let mut updated = false;
        for item in &mut labels {
            if item.starts_with(&prefix) {
                *item = entry.clone();
                updated = true;
                break;
            }
        }
        if !updated {
            labels.push(entry);
        }
        let path = format!("/v1/sprites/{}", percent_encode(sprite_name));
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::PUT,
                &path,
                &[],
                Some(&UpdateSpriteLabelsRequest { labels }),
                self.limits.http_budget(),
                "PUT /v1/sprites/{name}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(sprite_name.to_string()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "PUT /v1/sprites/{name}",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        serde_json::from_str(&text).map_err(|err| {
            ProviderError::Transport(format!(
                "invalid Fly Sprites update response JSON for `{sprite_name}`: {err}"
            ))
        })
    }

    fn parse_ndjson_event(
        &self,
        line: &str,
        op: &str,
    ) -> Result<(NdjsonStreamEvent, bool), ProviderError> {
        let ev: NdjsonStreamEvent = serde_json::from_str(line).map_err(|err| {
            ProviderError::Transport(format!(
                "malformed NDJSON event during Fly Sprites {op}: {err}"
            ))
        })?;
        if ev.event_type == "error" {
            let msg = ev
                .error
                .or(ev.data)
                .unwrap_or_else(|| "unknown stream error".to_string());
            return Err(ProviderError::Other(
                self.redact(&format!("Fly Sprites {op} reported error: {msg}")),
            ));
        }
        let is_complete = ev.event_type == "complete";
        Ok((ev, is_complete))
    }

    async fn stream_ndjson_action<B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: Option<&B>,
        budget: TimeoutBudget,
        not_found_err: ProviderError,
        op: &str,
    ) -> Result<Vec<NdjsonStreamEvent>, ProviderError> {
        let url = self.api_url(path);
        let mut req = self
            .http
            .post(&url)
            .header("Authorization", self.auth_header_value())
            .timeout(budget.duration);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                budget.to_error()
            } else {
                ProviderError::Transport(self.redact(&format!("Fly Sprites {op} failed: {err}")))
            }
        })?;
        let status = resp.status();
        let (req_id, retry_after) = extract_response_meta(resp.headers());
        if status == StatusCode::NOT_FOUND {
            return Err(not_found_err);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(self.format_http_error(
                op,
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }

        let mut events = Vec::new();
        let mut complete_seen = false;
        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();

        tokio::time::timeout(budget.duration, async {
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|err| {
                    if err.is_timeout() {
                        budget.to_error()
                    } else {
                        ProviderError::Transport(
                            self.redact(&format!("Fly Sprites {op} stream read failed: {err}")),
                        )
                    }
                })?;
                buf.extend_from_slice(&chunk);
                while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = buf.drain(..=nl).collect();
                    let line = String::from_utf8_lossy(&line_bytes).trim().to_string();
                    if line.is_empty() {
                        continue;
                    }
                    let (ev, is_complete) = self.parse_ndjson_event(&line, op)?;
                    complete_seen |= is_complete;
                    events.push(ev);
                }
            }
            let trailing = String::from_utf8_lossy(&buf).trim().to_string();
            if !trailing.is_empty() {
                let (ev, is_complete) = self.parse_ndjson_event(&trailing, op)?;
                complete_seen |= is_complete;
                events.push(ev);
            }
            Ok::<(), ProviderError>(())
        })
        .await
        .map_err(|_| budget.to_error())??;

        if !complete_seen {
            return Err(ProviderError::Transport(format!(
                "Fly Sprites {op} NDJSON stream truncated before terminal `complete` event"
            )));
        }
        Ok(events)
    }

    async fn upload_bytes_fs_write(
        &self,
        sprite_name: &str,
        remote_path: &str,
        mode: &str,
        bytes: &[u8],
    ) -> Result<(), ProviderError> {
        if bytes.len() > SPRITES_MAX_UPLOAD_BYTES {
            return Err(ProviderError::WorkerSidecar(format!(
                "upload `{remote_path}` ({} bytes) exceeds Fly Sprites `/fs/write` 16 MiB ({SPRITES_MAX_UPLOAD_BYTES} bytes) limit",
                bytes.len()
            )));
        }
        let budget = self.limits.exec_budget();
        let path = format!(
            "/v1/sprites/{}/fs/write?path={}&mkdir=true&mode={}",
            percent_encode(sprite_name),
            percent_encode(remote_path),
            percent_encode(mode),
        );
        let url = self.api_url(&path);
        let resp = self
            .http
            .put(&url)
            .header("Authorization", self.auth_header_value())
            .header("Content-Type", "application/octet-stream")
            .body(bytes.to_vec())
            .timeout(budget.duration)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    budget.to_error()
                } else {
                    ProviderError::Transport(
                        self.redact(&format!("Fly Sprites PUT /fs/write failed: {err}")),
                    )
                }
            })?;
        let status = resp.status();
        let (req_id, retry_after) = extract_response_meta(resp.headers());
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(sprite_name.to_string()));
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(self.format_http_error(
                "PUT /fs/write",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        Ok(())
    }

    async fn dial_exec_ws(
        &self,
        sprite_name: &str,
        argv: &[&str],
        dir: Option<&str>,
        stdin: bool,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        ProviderError,
    > {
        let mut qs = String::new();
        for arg in argv {
            if !qs.is_empty() {
                qs.push('&');
            }
            qs.push_str("cmd=");
            qs.push_str(&percent_encode(arg));
        }
        if let Some(first) = argv.first() {
            qs.push_str("&path=");
            qs.push_str(&percent_encode(first));
        }
        if stdin {
            qs.push_str("&stdin=true");
        }
        if let Some(d) = dir {
            qs.push_str("&dir=");
            qs.push_str(&percent_encode(d));
        }
        qs.push_str("&max_run_after_disconnect=0s");

        let ws_url = self.ws_url(&format!(
            "/v1/sprites/{}/exec?{qs}",
            percent_encode(sprite_name)
        ))?;
        let mut req = ws_url.into_client_request().map_err(|err| {
            ProviderError::Transport(self.redact(&format!(
                "failed building Fly Sprites WebSocket request: {err}"
            )))
        })?;
        let auth_val = HeaderValue::from_str(&self.auth_header_value()).map_err(|err| {
            ProviderError::Transport(format!("invalid Fly Sprites Authorization header: {err}"))
        })?;
        req.headers_mut().insert("Authorization", auth_val);

        let ws_budget = self.limits.ws_budget();
        let (ws, _) =
            tokio::time::timeout(ws_budget.duration, tokio_tungstenite::connect_async(req))
                .await
                .map_err(|_| ws_budget.to_error())?
                .map_err(|err| map_ws_connect_error(&self.config, sprite_name, err))?;
        Ok(ws)
    }

    /// Execute a command over `WSS /v1/sprites/{name}/exec`, immediately dropping the
    /// WebSocket on `0x03` (`StreamExit`) to avoid Fly Sprites' 5-second Close linger
    /// (`ADR-0020`, Phase 1 Exp 3).
    async fn exec_command_ws(
        &self,
        sprite_name: &str,
        argv: &[&str],
        dir: Option<&str>,
        budget: TimeoutBudget,
    ) -> Result<(u8, Vec<u8>, Vec<u8>), ProviderError> {
        let mut ws = self.dial_exec_ws(sprite_name, argv, dir, false).await?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<u8> = None;

        let read_res = tokio::time::timeout(budget.duration, async {
            while let Some(msg_res) = ws.next().await {
                let msg = msg_res.map_err(|err| {
                    ProviderError::Transport(self.redact(&format!(
                        "Fly Sprites exec WebSocket error on `{sprite_name}`: {err}"
                    )))
                })?;
                match msg {
                    Message::Binary(data) if !data.is_empty() => match data[0] {
                        STREAM_STDOUT => stdout.extend_from_slice(&data[1..]),
                        STREAM_STDERR => append_ring(&mut stderr, &data[1..], STDERR_RING_CAP),
                        STREAM_EXIT => {
                            exit_code = Some(data.get(1).copied().unwrap_or(1));
                            // Drop `ws` immediately instead of awaiting peer Close frame
                            // to eliminate the 5.0 s server close-handshake linger.
                            break;
                        }
                        _ => {}
                    },
                    Message::Text(txt) => {
                        if let Some(err_msg) = parse_ws_text_error(&txt) {
                            return Err(ProviderError::Other(self.redact(&format!(
                                "Fly Sprites exec error on `{sprite_name}`: {err_msg}"
                            ))));
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<(), ProviderError>(())
        })
        .await;

        drop(ws);
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(budget.to_error()),
        }
        let code = exit_code.ok_or_else(|| {
            ProviderError::Transport(format!(
                "Fly Sprites exec WebSocket on `{sprite_name}` closed before emitting exit status (stderr: {})",
                self.redact(String::from_utf8_lossy(&stderr).trim())
            ))
        })?;
        Ok((code, stdout, stderr))
    }

    async fn ensure_sprite_docker_mode(
        &self,
        sprite_name: &str,
    ) -> Result<DockerMode, ProviderError> {
        if let Ok(guard) = self.docker_mode_cache.lock()
            && let Some(mode) = guard.get(sprite_name).copied()
        {
            return Ok(mode);
        }
        let sprite = self.get_sprite(sprite_name).await?;
        let parsed = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
        let mode = match parsed.get(LBL_DOCKER).map(String::as_str) {
            Some("dind") => DockerMode::Dind,
            _ => DockerMode::Off,
        };
        if let Ok(mut guard) = self.docker_mode_cache.lock() {
            guard.insert(sprite_name.to_string(), mode);
        }
        Ok(mode)
    }

    async fn list_sprite_checkpoints(
        &self,
        sprite_name: &str,
    ) -> Result<Vec<CheckpointInfoResponse>, ProviderError> {
        let path = format!("/v1/sprites/{}/checkpoints", percent_encode(sprite_name));
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::GET,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "GET /v1/sprites/{name}/checkpoints",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "GET /v1/sprites/{name}/checkpoints",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        serde_json::from_str(&text).map_err(|err| {
            ProviderError::Transport(format!(
                "invalid Fly Sprites checkpoints JSON for `{sprite_name}`: {err}"
            ))
        })
    }

    async fn delete_sprite_checkpoint(
        &self,
        cp_ref: &SpriteCheckpointRef,
    ) -> Result<(), ProviderError> {
        let path = format!(
            "/v1/sprites/{}/checkpoints/{}",
            percent_encode(&cp_ref.sprite_name),
            percent_encode(&cp_ref.checkpoint_id)
        );
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::DELETE,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "DELETE /v1/sprites/{name}/checkpoints/{id}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SnapshotNotFound(cp_ref.to_snapshot_id().0));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "DELETE /v1/sprites/{name}/checkpoints/{id}",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        Ok(())
    }

    async fn set_memory_policy(
        &self,
        sprite_name: &str,
        memory_mib: u64,
    ) -> Result<(), ProviderError> {
        let path = format!(
            "/v1/sprites/{}/policy/resources",
            percent_encode(sprite_name)
        );
        let body = ResourcesPolicyRequest {
            memory: MemoryPolicyRequest {
                limit_mb: memory_mib,
                autoscale: false,
            },
        };
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::POST,
                &path,
                &[],
                Some(&body),
                self.limits.http_budget(),
                "POST /v1/sprites/{name}/policy/resources",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(sprite_name.to_string()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "POST /v1/sprites/{name}/policy/resources",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        Ok(())
    }

    async fn restart_sprite_and_wait_ready(&self, sprite_name: &str) -> Result<(), ProviderError> {
        let path = format!("/v1/sprites/{}/restart", percent_encode(sprite_name));
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::POST,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "POST /v1/sprites/{name}/restart",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(sprite_name.to_string()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "POST /v1/sprites/{name}/restart",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }

        // Wait for the rebooted Sprite to answer a lightweight exec probe within `limits.ws`.
        let budget = self.limits.ws_budget();
        let deadline = Instant::now() + budget.duration;
        let mut backoff = Duration::from_millis(250);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(budget.to_error());
            }
            let probe_budget = TimeoutBudget {
                limit: budget.limit,
                env_var: budget.env_var,
                duration: remaining.min(Duration::from_secs(10)),
            };
            match self
                .exec_command_ws(sprite_name, &["true"], None, probe_budget)
                .await
            {
                Ok((0, _, _)) => return Ok(()),
                Ok(_) | Err(_) => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(budget.to_error());
                    }
                    tokio::time::sleep(backoff.min(rem)).await;
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
            }
        }
    }

    async fn best_effort_delete_sprite(&self, sprite_name: &str) {
        let path = format!("/v1/sprites/{}", percent_encode(sprite_name));
        let _ = self
            .send_json_request::<()>(
                Method::DELETE,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "DELETE /v1/sprites/{name}",
            )
            .await;
    }

    fn validate_base_spec(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<DerivedRecipe>, ProviderError> {
        if spec.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "non-x86_64 architectures (Fly Sprites runs strictly linux/amd64)"
                    .into(),
            });
        }
        let caps = self.base_capabilities(None);
        validate_resource_spec("SpritesProvider", &caps, &spec.resources, false)?;

        match &spec.build {
            BaseSnapshotBuild::CuratedDefault { .. } => Ok(None),
            BaseSnapshotBuild::CuratedDerived {
                docker_mode,
                packages,
                mise_files,
                setup,
                ..
            } => {
                if *docker_mode == DockerMode::Host {
                    return Err(ProviderError::Unsupported {
                        provider: "sprites",
                        operation: "`run.docker = \"host\"` (hosted Fly Sprites microVMs have no host Docker socket; use `docker = \"dind\"`)".into(),
                    });
                }
                Ok(Some(DerivedRecipe {
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                }))
            }
            BaseSnapshotBuild::CustomImage { .. } => Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "custom `[env].image` (Fly Sprites boots a fixed Ubuntu 26.04 microVM; use `[env].packages` and `[env].setup` instead)".into(),
            }),
            BaseSnapshotBuild::CustomDockerfile { .. } => Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "custom `[env].dockerfile` (Fly Sprites does not expose a Dockerfile build API; use `[env].packages` and `[env].setup` instead)".into(),
            }),
        }
    }

    fn make_virtual_base_ref(spec: &BaseSnapshotSpec, is_derived: bool) -> SnapshotRef {
        let env12 = short_prefix(&spec.env_hash, 12);
        let suffix = if is_derived { "derived" } else { "default" };
        let tag = format!("sprites:base:amd64:{env12}:{suffix}");
        SnapshotRef {
            id: SnapshotId(tag.clone()),
            tag,
            env_hash: spec.env_hash.clone(),
            arch: TargetArch::X86_64,
        }
    }

    async fn try_open_warm_stream(
        &self,
        sprite_name: &str,
        fingerprint: &str,
        docker_mode: DockerMode,
    ) -> Result<Option<BoxedStream>, ProviderError> {
        let require_dind = if docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        let bootstrap = format!(
            "if [ -x {SPRITE_WORKER_PATH} ] && \
             [ \"$({SPRITE_WORKER_PATH} --fingerprint 2>/dev/null)\" = {} ] && \
             [ -f {SPRITE_ENV_SH_PATH} ] && \
             grep -qxF {} {SPRITE_ENV_SH_PATH} 2>/dev/null && \
             {SPRITE_WORKER_PATH} probe-supervisor --socket {SPRITE_SUPERVISOR_SOCKET}{require_dind} --match-self >/dev/null 2>&1; then \
               printf 'OFFRIG_STREAM_GO\\n' >&2; \
               exec sudo -n sh -c 'export PATH=\"$1\" HOME=\"$2\"; . {SPRITE_ENV_SH_PATH}; exec {SPRITE_WORKER_PATH} worker --workspace /workspace --state-dir /var/lib/offrig --runtime-dir /run/offrig --drop-user {SPRITE_UID_GID}' _ \"$PATH\" \"$HOME\"; \
             else \
               printf 'OFFRIG_STREAM_COLD\\n' >&2; \
               exit 42; \
             fi",
            shell_quote(fingerprint),
            shell_quote(SPRITE_ENV_SH_MARKER),
        );

        let ws = self
            .dial_exec_ws(
                sprite_name,
                &["sh", "-c", &bootstrap],
                Some("/workspace"),
                true,
            )
            .await?;
        let (mut ws_tx, mut ws_rx) = ws.split();

        let mut stderr_buf = Vec::new();
        let mut early_stdout = Vec::new();
        let mut go_seen = false;
        let mut cold_seen = false;
        let mut exit_code: Option<u8> = None;

        let ws_budget = self.limits.ws_budget();
        let handshake_res = tokio::time::timeout(ws_budget.duration, async {
            while let Some(msg_res) = ws_rx.next().await {
                let msg = msg_res.map_err(|err| {
                    ProviderError::Transport(self.redact(&format!(
                        "Fly Sprites worker stream handshake error on `{sprite_name}`: {err}"
                    )))
                })?;
                match msg {
                    Message::Binary(data) if !data.is_empty() => match data[0] {
                        STREAM_STDOUT => early_stdout.extend_from_slice(&data[1..]),
                        STREAM_STDERR => {
                            append_ring(&mut stderr_buf, &data[1..], STDERR_RING_CAP);
                            if contains_subslice(&stderr_buf, STREAM_GO_MARKER) {
                                go_seen = true;
                                break;
                            }
                            if contains_subslice(&stderr_buf, STREAM_COLD_MARKER) {
                                cold_seen = true;
                            }
                        }
                        STREAM_EXIT => {
                            exit_code = Some(data.get(1).copied().unwrap_or(1));
                            break;
                        }
                        _ => {}
                    },
                    Message::Text(txt) => {
                        if let Some(err_msg) = parse_ws_text_error(&txt) {
                            return Err(ProviderError::Other(self.redact(&format!(
                                "Fly Sprites exec error on `{sprite_name}`: {err_msg}"
                            ))));
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<(), ProviderError>(())
        })
        .await;

        match handshake_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                drop(ws_tx);
                drop(ws_rx);
                return Err(e);
            }
            Err(_) => {
                drop(ws_tx);
                drop(ws_rx);
                return Err(ws_budget.to_error());
            }
        }

        if !go_seen {
            // Drop both halves immediately without awaiting the 5 s server Close linger.
            drop(ws_tx);
            drop(ws_rx);
            if cold_seen || exit_code == Some(42) {
                return Ok(None);
            }
            return Err(ProviderError::Transport(format!(
                "Fly Sprites worker stream on `{sprite_name}` exited before `OFFRIG_STREAM_GO` \
                 (exit={exit_code:?}, stderr={})",
                self.redact(String::from_utf8_lossy(&stderr_buf).trim())
            )));
        }

        let (client_io, bridge_io) = tokio::io::duplex(WS_DUPLEX_BUF_BYTES);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        // Symmetric cancellation channels so BOTH halves (`ws_tx` and `ws_rx`) drop
        // immediately on server `0x03` exit OR client stream drop (even while idle) —
        // never leaking the underlying TCP socket (which would pin the Sprite `running`).
        let (close_tx, mut rx_close) = tokio::sync::watch::channel(false);
        let mut tx_close = close_tx.subscribe();
        let (tx_abort_tx, mut tx_abort_rx) = tokio::sync::oneshot::channel::<()>();
        let (rx_abort_tx, mut rx_abort_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            if !early_stdout.is_empty() && bridge_wr.write_all(&early_stdout).await.is_err() {
                let _ = tx_abort_tx.send(());
                drop(ws_rx);
                return;
            }
            loop {
                tokio::select! {
                    biased;
                    _ = rx_close.changed() => break,
                    _ = &mut rx_abort_rx => break,
                    maybe_msg = ws_rx.next() => {
                        let Some(Ok(msg)) = maybe_msg else {
                            break;
                        };
                        match msg {
                            Message::Binary(data) if !data.is_empty() => match data[0] {
                                STREAM_STDOUT => {
                                    if bridge_wr.write_all(&data[1..]).await.is_err() {
                                        break;
                                    }
                                }
                                STREAM_STDERR => {}
                                STREAM_EXIT => {
                                    // Immediate teardown on `0x03`: drop both WS halves without
                                    // awaiting the server's 5-second Close handshake.
                                    break;
                                }
                                _ => {}
                            },
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
            let _ = tx_abort_tx.send(());
            let _ = bridge_wr.shutdown().await;
            drop(ws_rx);
        });

        tokio::spawn(async move {
            let mut buf = vec![0u8; WS_WRITE_CHUNK_BYTES];
            loop {
                tokio::select! {
                    biased;
                    _ = tx_close.changed() => break,
                    _ = &mut tx_abort_rx => break,
                    read_res = bridge_rd.read(&mut buf) => {
                        match read_res {
                            Ok(0) => {
                                let _ = ws_tx
                                    .send(Message::Binary(Bytes::from_static(&[STREAM_STDIN_EOF])))
                                    .await;
                                // Allow `ws_rx` to finish draining stdout until `0x03` if the
                                // caller only half-closed stdin, or abort immediately if the
                                // entire `SpritesWorkerStream` was dropped.
                                tokio::select! {
                                    biased;
                                    _ = tx_close.changed() => {}
                                    _ = &mut tx_abort_rx => {}
                                }
                                break;
                            }
                            Ok(n) => {
                                let mut frame = Vec::with_capacity(n + 1);
                                frame.push(STREAM_STDIN);
                                frame.extend_from_slice(&buf[..n]);
                                if ws_tx.send(Message::Binary(Bytes::from(frame))).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = rx_abort_tx.send(());
            drop(ws_tx);
        });

        Ok(Some(Box::pin(SpritesWorkerStream {
            io: client_io,
            close_tx,
        })))
    }

    async fn provision_worker_and_supervisor(
        &self,
        sprite_name: &str,
        sidecar_bytes: &[u8],
        fingerprint: &str,
        docker_mode: DockerMode,
    ) -> Result<(), ProviderError> {
        let nonce = next_hex_nonce(12);
        let upload_tmp = format!("{SPRITE_UPLOAD_TMP_PREFIX}{nonce}");
        let staging_prefix = format!("{SPRITE_WORKER_STAGING_PREFIX}{nonce}");
        self.upload_bytes_fs_write(sprite_name, &upload_tmp, "0755", sidecar_bytes)
            .await?;

        let dind_flag = if docker_mode == DockerMode::Dind {
            " --dind"
        } else {
            ""
        };
        let require_dind = if docker_mode == DockerMode::Dind {
            " --require-dind"
        } else {
            ""
        };
        let dind_timeout = self.limits.dind.as_secs();
        // Serialize atomic binary installation + supervisor check/restart inside a single root
        // `flock` critical section (with `mkdir` lockdir fallback), unique per-call temp paths,
        // `EXIT` cleanup, and `9>&-` on `setsid ... supervisor` so the daemon never inherits fd 9.
        let preamble = sprite_base_bootstrap_preamble();
        let inner_script = format!(
            "UPLOAD_TMP=\"$1\"\n\
             STAGING=\"$2.$$\"\n\
             EXPECTED_FP=\"$3\"\n\
             LOCK_FILE=\"/run/offrig/worker-provision.lock\"\n\
             LOCK_DIR=\"/run/offrig/worker-provision.lockdir\"\n\
             LOCKED_DIR=0\n\
             cleanup() {{\n\
               rm -f \"$UPLOAD_TMP\" \"$STAGING\" 2>/dev/null || true\n\
               if [ \"$LOCKED_DIR\" = \"1\" ]; then\n\
                 rmdir \"$LOCK_DIR\" 2>/dev/null || true\n\
               fi\n\
             }}\n\
             trap cleanup EXIT\n\
             if command -v flock >/dev/null 2>&1; then\n\
               exec 9>\"$LOCK_FILE\"\n\
               flock -x 9\n\
             else\n\
               i=0\n\
               while ! mkdir \"$LOCK_DIR\" 2>/dev/null; do\n\
                 i=$((i + 1))\n\
                 if [ \"$i\" -ge 300 ]; then\n\
                   echo \"timed out waiting for $LOCK_DIR\" >&2\n\
                   exit 1\n\
                 fi\n\
                 sleep 0.1\n\
               done\n\
               LOCKED_DIR=1\n\
             fi\n\
             UPGRADED=0\n\
             if [ ! -x {SPRITE_WORKER_PATH} ] || [ \"$({SPRITE_WORKER_PATH} --fingerprint 2>/dev/null || true)\" != \"$EXPECTED_FP\" ]; then\n\
               install -m 0755 \"$UPLOAD_TMP\" \"$STAGING\"\n\
               mv -f \"$STAGING\" {SPRITE_WORKER_PATH}\n\
               UPGRADED=1\n\
             fi\n\
             rm -f \"$UPLOAD_TMP\"\n\
             if [ \"$UPGRADED\" = \"1\" ] || ! {SPRITE_WORKER_PATH} probe-supervisor --socket {SPRITE_SUPERVISOR_SOCKET}{require_dind} --match-self >/dev/null 2>&1; then\n\
               {SPRITE_WORKER_PATH} stop-supervisor --socket {SPRITE_SUPERVISOR_SOCKET} --if-stale --timeout-secs 10 || true\n\
               setsid {SPRITE_WORKER_PATH} supervisor --background{dind_flag} --socket-user {SPRITE_UID_GID} </dev/null >/tmp/offrig-supervisor.log 2>&1 9>&- &\n\
               {SPRITE_WORKER_PATH} wait-ready --socket {SPRITE_SUPERVISOR_SOCKET}{require_dind} --match-self --timeout-secs {dind_timeout}\n\
             fi"
        );
        let upload_tmp_q = shell_quote(&upload_tmp);
        let setup_cmd = format!(
            "{preamble}\
             UPLOAD_TMP={upload_tmp_q}\n\
             trap 'rm -f \"$UPLOAD_TMP\" 2>/dev/null || true' EXIT\n\
             sudo sh -eu -c {} _ \"$UPLOAD_TMP\" {} {}",
            shell_quote(&inner_script),
            shell_quote(&staging_prefix),
            shell_quote(fingerprint),
        );
        let (code, _out, err) = self
            .exec_command_ws(
                sprite_name,
                &["sh", "-c", &setup_cmd],
                None,
                self.limits.exec_budget(),
            )
            .await?;
        if code != 0 {
            let stderr_text = String::from_utf8_lossy(&err);
            if stderr_text.contains("docker_ready_timeout")
                || stderr_text.contains("supervisor_ready_timeout")
            {
                return Err(self.limits.dind_budget().to_error());
            }
            let rewritten =
                stderr_text.replace("OFFRIG_DOCKER_TIMEOUT_SECS", ENV_SPRITES_DIND_TIMEOUT_SECS);
            return Err(ProviderError::WorkerSidecar(format!(
                "failed installing `offrigd` / starting supervisor on Sprite `{sprite_name}` (exit={code}): {}",
                self.redact(rewritten.trim())
            )));
        }
        Ok(())
    }

    async fn provision_new_sprite(
        &self,
        sprite_name: &str,
        req: &CreateSandboxReq,
        recipe: Option<&DerivedRecipe>,
    ) -> Result<(), ProviderError> {
        if let Some(mem) = req.resources.memory_mib
            && mem != SPRITES_DEFAULT_MEMORY_MIB
        {
            self.set_memory_policy(sprite_name, mem).await?;
        }

        // Stage any mise config files under `/tmp/offrig-mise-stage` rather than `/workspace`
        // so we never write into `/workspace` before it exists / is owned by `1001:1001`.
        let mut staged_mise_paths = Vec::new();
        if let Some(r) = recipe {
            for (rel_path, content) in &r.mise_files {
                let remote = format!(
                    "/tmp/offrig-mise-stage/{}",
                    rel_path.trim_start_matches('/')
                );
                self.upload_bytes_fs_write(sprite_name, &remote, "0644", content)
                    .await?;
                staged_mise_paths.push(remote);
            }
        }

        let mut script = sprite_base_bootstrap_preamble();

        let effective_docker = recipe.map(|r| r.docker_mode).unwrap_or(req.docker_mode);
        if effective_docker == DockerMode::Dind {
            script.push_str(&format!(
                "export DEBIAN_FRONTEND=noninteractive\n\
                 sudo apt-get update -qq\n\
                 sudo apt-get install -y -qq ca-certificates curl gnupg\n\
                 sudo install -m 0755 -d /etc/apt/keyrings\n\
                 curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg\n\
                 sudo chmod a+r /etc/apt/keyrings/docker.gpg\n\
                 gpg --show-keys --with-colons /etc/apt/keyrings/docker.gpg 2>/dev/null | grep -q '^fpr:.*:{DOCKER_APT_GPG_FINGERPRINT}:$'\n\
                 CODENAME=$(. /etc/os-release && echo \"$VERSION_CODENAME\")\n\
                 echo \"deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${{CODENAME}} stable\" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null\n\
                 sudo apt-get update -qq\n\
                 sudo apt-get install -y -qq docker-ce docker-ce-cli containerd.io\n"
            ));
        }

        if let Some(r) = recipe {
            if !r.packages.is_empty() {
                let quoted_pkgs = r
                    .packages
                    .iter()
                    .map(|p| shell_quote(p))
                    .collect::<Vec<_>>()
                    .join(" ");
                script.push_str(&format!(
                    "export DEBIAN_FRONTEND=noninteractive\n\
                     sudo apt-get update -qq\n\
                     sudo apt-get install -y -qq {quoted_pkgs}\n"
                ));
            }
            if !staged_mise_paths.is_empty() {
                script.push_str(&format!(
                    "if ! command -v mise >/dev/null 2>&1; then \
                       curl -fsSL https://mise.run | sh; \
                     fi\n\
                     . {SPRITE_ENV_SH_PATH}\n"
                ));
                // Trust each staged config file explicitly (including hidden directories like
                // `.config/mise.toml` that `mise trust --all` skips), install + reshim, then
                // remove the staging tree so `/workspace` starts clean and `1001:1001`-owned.
                for staged in &staged_mise_paths {
                    script.push_str(&format!("mise trust {}\n", shell_quote(staged)));
                }
                script.push_str(
                    "(cd /tmp/offrig-mise-stage && mise install --yes && mise reshim)\n\
                     rm -rf /tmp/offrig-mise-stage\n",
                );
            }
            if let Some(ref setup) = r.setup {
                script.push_str(&format!(". {SPRITE_ENV_SH_PATH}\ncd /workspace\n"));
                script.push_str(setup);
                script.push('\n');
            }
        }

        let (code, _out, err) = self
            .exec_command_ws(
                sprite_name,
                &["sh", "-c", &script],
                None,
                self.limits.exec_budget(),
            )
            .await?;
        if code != 0 {
            return Err(ProviderError::ImageBuild(format!(
                "Fly Sprites Sandbox `{sprite_name}` provisioning failed (exit={code}): {}",
                self.redact(String::from_utf8_lossy(&err).trim())
            )));
        }
        Ok(())
    }

    fn locate_worker_sidecar(&self) -> Result<WorkerSidecar, ProviderError> {
        if let Some(ref explicit) = self.config.worker_bin {
            let bytes = std::fs::read(explicit).map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed reading worker binary `{}`: {err}",
                    explicit.display()
                ))
            })?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let sha256 = sha256_hex(&bytes);
            Ok(WorkerSidecar {
                path: explicit.clone(),
                bytes,
                fingerprint: format!("{}:{hash}", offrig_protocol::PROTOCOL_VERSION),
                sha256,
                arch: TargetArch::X86_64,
                origin: SidecarOrigin::EnvOverride,
                checksum_status: SidecarChecksumStatus::Unverified,
            })
        } else {
            WorkerSidecarLocator.locate(TargetArch::X86_64)
        }
    }
}

#[async_trait]
impl Provider for SpritesProvider {
    fn supports_shared_snapshots(&self) -> bool {
        false
    }

    fn delete_sandbox_warning(&self, sandbox: &SandboxInfo) -> Option<String> {
        if sandbox
            .labels
            .get(LBL_SPRITES_HAS_SAVED)
            .map(String::as_str)
            == Some("1")
        {
            Some(format!(
                "removing Sandbox `{}` will also delete its owned Saved Snapshot(s)",
                sandbox.name
            ))
        } else {
            None
        }
    }

    fn idle_session_ttl(&self) -> Option<Duration> {
        Some(
            self.config
                .idle_session_ttl_override
                .unwrap_or(DEFAULT_IDLE_SESSION_TTL),
        )
    }

    fn lease_refresh_interval(&self) -> Option<Duration> {
        Some(
            self.config
                .lease_refresh_override
                .unwrap_or(DEFAULT_LEASE_REFRESH_INTERVAL),
        )
    }

    fn initial_lease_delay(&self) -> Option<Duration> {
        Some(
            self.config
                .lease_initial_delay_override
                .unwrap_or(DEFAULT_LEASE_INITIAL_DELAY),
        )
    }

    fn normalize_resource_spec(&self, spec: &ResourceSpec) -> ResourceSpec {
        ResourceSpec {
            cpu: Some(SPRITES_MAX_CPU),
            memory_mib: Some(spec.memory_mib.unwrap_or(SPRITES_DEFAULT_MEMORY_MIB)),
            disk_mib: Some(SPRITES_MAX_DISK_MIB),
        }
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_sprites_snapshot_name(name)
    }

    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let _resp = self.probe_list_page().await?;
        Ok(self.base_capabilities(Some("v1".to_string())))
    }

    async fn diagnose_runtime(&self) -> Result<ProviderDiagnostics, ProviderError> {
        let resp = self.probe_list_page().await?;
        let org_name = resp
            .name
            .or_else(|| resp.org.as_ref().and_then(|o| o.name.clone()))
            .unwrap_or_else(|| "unknown".to_string());
        let running = resp
            .running
            .or_else(|| resp.org.as_ref().and_then(|o| o.running))
            .unwrap_or(0);
        let warm = resp
            .warm
            .or_else(|| resp.org.as_ref().and_then(|o| o.warm))
            .unwrap_or(0);
        let cold = resp
            .cold
            .or_else(|| resp.org.as_ref().and_then(|o| o.cold))
            .unwrap_or(0);
        let running_limit = resp
            .running_limit
            .or_else(|| resp.org.as_ref().and_then(|o| o.running_limit));
        let warm_limit = resp
            .warm_limit
            .or_else(|| resp.org.as_ref().and_then(|o| o.warm_limit));

        let start_blocked = if running_limit == Some(0) {
            Some((
                format!("Fly Sprites org `{org_name}` reports running_limit=0"),
                Some(
                    "Check your Fly Sprites plan/billing status at https://sprites.dev/account"
                        .to_string(),
                ),
            ))
        } else {
            None
        };

        let limits_desc = match (running_limit, warm_limit) {
            (Some(rl), Some(wl)) => format!("limits: running={rl}, warm={wl}"),
            (Some(rl), None) => format!("running_limit={rl}"),
            _ => "limits: unlimited".to_string(),
        };
        let detail = format!(
            "Fly Sprites org `{org_name}` (running={running}, warm={warm}, cold={cold}; {limits_desc}); \
             Saved Snapshots are scoped per-Sandbox (ADR-0020)"
        );

        Ok(ProviderDiagnostics {
            start_blocked,
            compatibility_note: Some((false, detail, None)),
            gateway_image_digest: None,
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let recipe = self.validate_base_spec(spec)?;
        if let Some(r) = recipe
            && let Ok(mut guard) = self.derived_recipes.lock()
        {
            guard.insert(spec.env_hash.clone(), r);
        }
        if spec.force_rebuild {
            return Ok(None);
        }
        let is_derived = matches!(spec.build, BaseSnapshotBuild::CuratedDerived { .. });
        Ok(Some(Self::make_virtual_base_ref(spec, is_derived)))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let recipe = self.validate_base_spec(spec)?;
        let is_derived = recipe.is_some();
        if let Some(r) = recipe
            && let Ok(mut guard) = self.derived_recipes.lock()
        {
            guard.insert(spec.env_hash.clone(), r);
        }
        Ok(Self::make_virtual_base_ref(spec, is_derived))
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        if meta.kind != SnapshotKind::Saved {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "shared Base/Deps Snapshots (Fly Sprites Saved Snapshots are scoped per-Sandbox; ADR-0020)".into(),
            });
        }
        let snap_name = meta.name.as_deref().ok_or_else(|| {
            ProviderError::Other("Saved Snapshot capture requires a snapshot name".to_string())
        })?;
        validate_sprites_snapshot_name(snap_name)?;

        // Enforce Rig-wide Saved Snapshot name uniqueness; reject cross-Sandbox collisions even on --force.
        let existing_saved = self
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Saved),
                ..Default::default()
            })
            .await?;
        let mut superseded_on_same_sandbox = Vec::new();
        for existing in existing_saved {
            if existing.name.as_deref() == Some(snap_name) {
                if existing.source_sandbox.as_deref() != Some(sandbox_id.0.as_str()) {
                    let owner = existing.source_sandbox.as_deref().unwrap_or("unknown");
                    return Err(ProviderError::Other(format!(
                        "Saved Snapshot `{snap_name}` already exists on Sandbox `{owner}`; \
                         Fly Sprites Saved Snapshots are scoped per-Sandbox and cannot be overwritten across Sandboxes"
                    )));
                }
                superseded_on_same_sandbox.push(existing.id);
            }
        }

        let comment_obj = SavedCheckpointComment {
            offrig: 1,
            kind: "saved".to_string(),
            name: snap_name.to_string(),
            env: short_prefix(&meta.env_hash, 12).to_string(),
            lock: meta
                .lock_hash
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| short_prefix(s, 12).to_string()),
            repo: meta.repo.as_deref().filter(|s| !s.is_empty()).map(|r| {
                if let Some(h) = r.strip_prefix("hash:") {
                    h.to_string()
                } else {
                    repo_id_hash8(r)
                }
            }),
            arch: "amd64".to_string(),
        };
        let comment = serde_json::to_string(&comment_obj).map_err(|err| {
            ProviderError::Other(format!("failed serializing Saved Snapshot metadata: {err}"))
        })?;

        // Attach presence-only `offrig:has_saved=1` BEFORE `POST /checkpoint` so a label
        // write failure never orphans an invisible billable checkpoint (`ADR-0020`).
        self.upsert_sprite_label(&sandbox_id.0, LBL_SPRITES_HAS_SAVED, "1")
            .await?;

        let path = format!("/v1/sprites/{}/checkpoint", percent_encode(&sandbox_id.0));
        let events = self
            .stream_ndjson_action(
                &path,
                Some(&CreateCheckpointRequest { comment }),
                self.limits.snapshot_budget(),
                ProviderError::SandboxNotFound(sandbox_id.0.clone()),
                "POST /checkpoint",
            )
            .await?;

        let mut cp_id = extract_checkpoint_id_from_events(&events);
        if cp_id.is_none() {
            let cps = self.list_sprite_checkpoints(&sandbox_id.0).await?;
            cp_id = cps
                .into_iter()
                .filter(|c| c.id != "Current" && !c.is_auto.unwrap_or(false))
                .filter(|c| {
                    c.comment
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<SavedCheckpointComment>(raw).ok())
                        .is_some_and(|p| p.offrig == 1 && p.name == snap_name)
                })
                .max_by(|a, b| {
                    a.create_time
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.create_time.as_deref().unwrap_or(""))
                        .then_with(|| a.id.cmp(&b.id))
                })
                .map(|c| c.id);
        }
        let cp_id = cp_id.ok_or_else(|| {
            ProviderError::Transport(format!(
                "Fly Sprites checkpoint on `{}` completed without reporting an ID",
                sandbox_id.0
            ))
        })?;

        // Best-effort cleanup of superseded checkpoint(s) on same-Sandbox `--force` overwrite.
        let new_id = SpriteCheckpointRef::new(&sandbox_id.0, &cp_id).to_snapshot_id();
        for old_id in superseded_on_same_sandbox {
            if old_id != new_id {
                let _ = self.delete_snapshot(&old_id).await;
            }
        }

        Ok(SnapshotRef {
            id: new_id,
            tag: format!("sprites:saved:{snap_name}"),
            env_hash: meta.env_hash.clone(),
            arch: TargetArch::X86_64,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        if matches!(
            filter.kind,
            Some(SnapshotKind::Base | SnapshotKind::BaseIntermediate | SnapshotKind::Deps)
        ) {
            return Ok(Vec::new());
        }
        if let Some(arch) = filter.arch
            && arch != TargetArch::X86_64
        {
            return Ok(Vec::new());
        }

        let sprites = self.list_all_managed_sprites().await?;
        let mut results = Vec::new();

        for sprite in sprites {
            let labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
            if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
                continue;
            }
            if labels.get(LBL_SPRITES_HAS_SAVED).map(String::as_str) != Some("1") {
                continue;
            }
            let checkpoints = self.list_sprite_checkpoints(&sprite.name).await?;

            // Deduplicate ALL valid `offrig` Saved Snapshots per Sprite FIRST keeping newest
            // `(create_time, id)`, and apply metadata filters AFTER deduplication so superseded
            // older checkpoints with different `env_hash`/`lock_hash` can never resurrect.
            let mut newest_by_name: BTreeMap<String, (String, String, SnapshotInfo)> =
                BTreeMap::new();
            for cp in checkpoints {
                if cp.id == "Current" || cp.is_auto.unwrap_or(false) {
                    continue;
                }
                if cp.health.as_deref().is_some_and(|h| !h.is_empty()) {
                    continue;
                }
                let Some(raw_comment) = cp.comment.as_deref() else {
                    continue;
                };
                let Ok(meta) = serde_json::from_str::<SavedCheckpointComment>(raw_comment) else {
                    continue;
                };
                if meta.offrig != 1 || meta.kind != "saved" {
                    continue;
                }
                let repo_token = meta.repo.map(|h| format!("hash:{h}"));
                let mut snap_labels = BTreeMap::new();
                snap_labels.insert("sprites.checkpoint_id".to_string(), cp.id.clone());
                snap_labels.insert("sprites.sprite_name".to_string(), sprite.name.clone());

                let cp_ref = SpriteCheckpointRef::new(&sprite.name, &cp.id);
                let info = SnapshotInfo {
                    id: cp_ref.to_snapshot_id(),
                    tag: format!("sprites:saved:{}", meta.name),
                    kind: SnapshotKind::Saved,
                    name: Some(meta.name.clone()),
                    env_hash: meta.env,
                    parent_env_hash: None,
                    repo: repo_token,
                    lock_hash: meta.lock,
                    arch: TargetArch::parse(&meta.arch).or(Some(TargetArch::X86_64)),
                    created_at: cp.create_time.clone(),
                    size_bytes: None,
                    source_sandbox: Some(sprite.name.clone()),
                    labels: snap_labels,
                };
                let sort_time = cp.create_time.unwrap_or_default();
                let replace = match newest_by_name.get(&meta.name) {
                    None => true,
                    Some((prev_t, prev_id, _)) => (&sort_time, &cp.id) > (prev_t, prev_id),
                };
                if replace {
                    newest_by_name.insert(meta.name, (sort_time, cp.id, info));
                }
            }

            for (_, _, info) in newest_by_name.into_values() {
                if let Some(ref f_env) = filter.env_hash
                    && !hash_prefix_matches(&info.env_hash, f_env)
                {
                    continue;
                }
                if let Some(ref f_lock) = filter.lock_hash
                    && !info
                        .lock_hash
                        .as_deref()
                        .is_some_and(|l| hash_prefix_matches(l, f_lock))
                {
                    continue;
                }
                if let Some(ref f_repo) = filter.repo
                    && !info
                        .repo
                        .as_deref()
                        .is_some_and(|r| repo_id_matches(r, f_repo))
                {
                    continue;
                }
                results.push(info);
            }
        }

        Ok(results)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let cp_ref = SpriteCheckpointRef::parse(&id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(id.0.clone()))?;
        self.delete_sprite_checkpoint(&cp_ref).await
    }

    async fn rollback_sandbox(
        &self,
        existing_sandbox: Option<&SandboxId>,
        snapshot: &SnapshotInfo,
        _req: &CreateSandboxReq,
    ) -> Result<SandboxInfo, ProviderError> {
        let cp_ref = SpriteCheckpointRef::parse(&snapshot.id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(snapshot.id.0.clone()))?;
        let owner = snapshot
            .source_sandbox
            .as_deref()
            .unwrap_or(&cp_ref.sprite_name);
        let snap_label = snapshot.name.as_deref().unwrap_or(&snapshot.tag);

        let Some(target_id) = existing_sandbox else {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: Cow::Owned(format!(
                    "cross-Sandbox rollback (Saved Snapshot `{snap_label}` belongs to Sandbox `{owner}` and can only be restored in place onto `{owner}`)"
                )),
            });
        };
        if owner != target_id.0 || cp_ref.sprite_name != target_id.0 {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: Cow::Owned(format!(
                    "cross-Sandbox rollback (Saved Snapshot `{snap_label}` belongs to Sandbox `{owner}`, not `{}`)",
                    target_id.0
                )),
            });
        }

        let path = format!(
            "/v1/sprites/{}/checkpoints/{}/restore",
            percent_encode(&cp_ref.sprite_name),
            percent_encode(&cp_ref.checkpoint_id)
        );
        self.stream_ndjson_action::<()>(
            &path,
            None,
            self.limits.snapshot_budget(),
            ProviderError::SnapshotNotFound(snapshot.id.0.clone()),
            "POST /checkpoints/{id}/restore",
        )
        .await?;

        let refreshed = self.get_sprite(&target_id.0).await?;
        Ok(sprite_to_sandbox_info(&refreshed))
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        if req.kind == SandboxKind::Builder {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "shared Builder Sandboxes (ADR-0020)".into(),
            });
        }
        if req.snapshot.arch != TargetArch::X86_64 {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "non-x86_64 Sandboxes (Fly Sprites runs strictly linux/amd64)".into(),
            });
        }
        if req.docker_mode == DockerMode::Host {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: "`run.docker = \"host\"` (hosted Fly Sprites microVMs have no host Docker socket; use `docker = \"dind\"`)".into(),
            });
        }
        let caps = self.base_capabilities(None);
        validate_resource_spec("SpritesProvider", &caps, &req.resources, false)?;

        let recipe: Option<DerivedRecipe> = if req.snapshot.tag.ends_with(":derived") {
            let cached = self
                .derived_recipes
                .lock()
                .ok()
                .and_then(|g| g.get(&req.snapshot.env_hash).cloned());
            match cached {
                Some(r) => Some(r),
                None => {
                    return Err(ProviderError::SnapshotNotFound(format!(
                        "uncached derived Base Snapshot `{}` (re-run `ensure_base_snapshot` before `create_sandbox`)",
                        req.snapshot.tag
                    )));
                }
            }
        } else {
            None
        };

        let sprite_name = make_sprite_name(req.kind, &req.worktree_hash, &req.repo_slug);
        let eff_mem = req
            .resources
            .memory_mib
            .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);
        let docker_label = match req.docker_mode {
            DockerMode::Dind => "dind",
            DockerMode::Off | DockerMode::Host => "off",
        };
        let labels = vec![
            format!("{LBL_MANAGED}=true"),
            format!("{LBL_KIND}={}", req.kind.as_label()),
            format!("{LBL_WT}={}", short_prefix(&req.worktree_hash, 12)),
            format!("{LBL_ENV}={}", short_prefix(&req.snapshot.env_hash, 12)),
            format!("{LBL_REPO}={}", repo_id_hash8(&req.repo_id)),
            format!("{LBL_DOCKER}={docker_label}"),
            format!("{LBL_MEM}={eff_mem}"),
        ];

        let create_body = CreateSpriteRequest {
            name: sprite_name.clone(),
            url_settings: SpriteUrlSettings { auth: "sprite" },
            wait_for_capacity: false,
            labels,
        };
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::POST,
                "/v1/sprites",
                &[],
                Some(&create_body),
                self.limits.http_budget(),
                "POST /v1/sprites",
            )
            .await?;
        if !status.is_success() {
            return Err(self.format_http_error(
                "POST /v1/sprites",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        let created: SpriteResponse = serde_json::from_str(&text).map_err(|err| {
            ProviderError::Transport(format!("invalid Fly Sprites create response JSON: {err}"))
        })?;

        if let Err(err) = self
            .provision_new_sprite(&created.name, req, recipe.as_ref())
            .await
        {
            self.best_effort_delete_sprite(&created.name).await;
            return Err(err);
        }

        if let Ok(mut guard) = self.docker_mode_cache.lock() {
            guard.insert(created.name.clone(), req.docker_mode);
        }
        let mut info = sprite_to_sandbox_info(&created);
        info.state = SandboxState::Running;
        Ok(info)
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let sprite = self.get_sprite(&id.0).await?;
        if sprite.status == "running" {
            return Ok(());
        }
        let (code, _out, err) = self
            .exec_command_ws(&id.0, &["true"], None, self.limits.ws_budget())
            .await?;
        if code != 0 {
            return Err(ProviderError::Transport(format!(
                "failed waking Fly Sprite `{}` (exit={code}): {}",
                id.0,
                self.redact(String::from_utf8_lossy(&err).trim())
            )));
        }
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let sprite = self.get_sprite(&id.0).await?;
        if sprite.status != "running" {
            return Ok(());
        }

        let exec_path = format!("/v1/sprites/{}/exec", percent_encode(&id.0));
        if let Ok((status, _, _, text)) = self
            .send_json_request::<()>(
                Method::GET,
                &exec_path,
                &[],
                None,
                self.limits.http_budget(),
                "GET /v1/sprites/{name}/exec",
            )
            .await
            && status.is_success()
            && let Ok(parsed) = serde_json::from_str::<ExecSessionsResponse>(&text)
        {
            for sess in parsed.sessions {
                if sess.is_active {
                    let kill_path = format!(
                        "/v1/sprites/{}/exec/{}/kill",
                        percent_encode(&id.0),
                        percent_encode(&sess.id)
                    );
                    let _ = self
                        .send_json_request::<()>(
                            Method::POST,
                            &kill_path,
                            &[],
                            None,
                            self.limits.http_budget(),
                            "POST /v1/sprites/{name}/exec/{sid}/kill",
                        )
                        .await;
                }
            }
        }

        let _ = self.release_lease(id).await;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let path = format!("/v1/sprites/{}", percent_encode(&id.0));
        let (status, req_id, retry_after, text) = self
            .send_json_request::<()>(
                Method::DELETE,
                &path,
                &[],
                None,
                self.limits.http_budget(),
                "DELETE /v1/sprites/{name}",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Err(ProviderError::SandboxNotFound(id.0.clone()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "DELETE /v1/sprites/{name}",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }
        if let Ok(mut guard) = self.docker_mode_cache.lock() {
            guard.remove(&id.0);
        }
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        if resources.cpu.is_some() {
            return Err(ProviderError::InvalidResource(format!(
                "Fly Sprites does not support resizing `cpu` (fixed at {SPRITES_MAX_CPU} vCPUs)"
            )));
        }
        if resources.disk_mib.is_some() {
            return Err(ProviderError::InvalidResource(format!(
                "Fly Sprites does not support resizing `disk_mib` (fixed at {SPRITES_MAX_DISK_MIB} MiB sparse volume)"
            )));
        }
        let Some(memory_mib) = resources.memory_mib else {
            return Err(ProviderError::InvalidResource(
                "Fly Sprites resize requires `--memory` (`memory_mib`)".to_string(),
            ));
        };
        if !(MIN_MEMORY_MIB..=SPRITES_MAX_MEMORY_MIB).contains(&memory_mib) {
            return Err(ProviderError::InvalidResource(format!(
                "requested `memory_mib = {memory_mib}` is out of Fly Sprites bounds \
                 ({MIN_MEMORY_MIB}..={SPRITES_MAX_MEMORY_MIB} MiB)"
            )));
        }

        let before = self.get_sprite(&id.0).await?;
        self.set_memory_policy(&id.0, memory_mib).await?;
        let updated = self
            .upsert_sprite_label(&id.0, LBL_MEM, &memory_mib.to_string())
            .await?;
        if before.status == "running" || before.status == "warm" {
            self.restart_sprite_and_wait_ready(&id.0).await?;
        }
        Ok(sprite_to_sandbox_info(&updated))
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let sprites = self.list_all_managed_sprites().await?;
        let mut out = Vec::new();
        for sprite in sprites {
            let labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
            if labels.get(LBL_MANAGED).map(String::as_str) != Some("true") {
                continue;
            }
            let info = sprite_to_sandbox_info(&sprite);
            if !filter.include_ephemeral
                && filter.kind.is_none()
                && info.kind != SandboxKind::Sandbox
            {
                continue;
            }
            if let Some(k) = filter.kind
                && info.kind != k
            {
                continue;
            }
            if let Some(ref wt) = filter.worktree_hash
                && !hash_prefix_matches(&info.worktree_hash, wt)
            {
                continue;
            }
            if let Some(ref repo) = filter.repo_id
                && !info
                    .repo_id
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, repo))
            {
                continue;
            }
            out.push(info);
        }
        Ok(out)
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let sidecar = self.locate_worker_sidecar()?;
        let docker_mode = self.ensure_sprite_docker_mode(&id.0).await?;

        if let Some(stream) = self
            .try_open_warm_stream(&id.0, &sidecar.fingerprint, docker_mode)
            .await?
        {
            return Ok(stream);
        }

        self.provision_worker_and_supervisor(
            &id.0,
            &sidecar.bytes,
            &sidecar.fingerprint,
            docker_mode,
        )
        .await?;

        self.try_open_warm_stream(&id.0, &sidecar.fingerprint, docker_mode)
            .await?
            .ok_or_else(|| {
                ProviderError::WorkerSidecar(format!(
                    "Fly Sprite `{}` still reported cold bootstrap after installing `offrigd` and starting supervisor",
                    id.0
                ))
            })
    }

    async fn refresh_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let cmd = format!(
            "curl -sf --unix-socket /.sprite/api.sock -X PUT \
             -H 'Content-Type: application/json' \
             -d '{{\"expire\":\"5m\"}}' \
             http://sprite/v1/tasks/{SPRITE_TASK_NAME} >/dev/null"
        );
        let (code, _out, err) = self
            .exec_command_ws(&id.0, &["sh", "-c", &cmd], None, self.limits.http_budget())
            .await?;
        if code != 0 {
            return Err(ProviderError::Other(format!(
                "Fly Sprites Tasks API lease refresh failed on `{}` (exit={code}): {}",
                id.0,
                self.redact(String::from_utf8_lossy(&err).trim())
            )));
        }
        Ok(())
    }

    async fn release_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        // Avoid waking an already-sleeping Sprite just to delete an expired task.
        match self.get_sprite(&id.0).await {
            Ok(sprite) if sprite.status != "running" => return Ok(()),
            Err(ProviderError::SandboxNotFound(_)) => return Ok(()),
            Ok(_) | Err(_) => {}
        }
        let cmd = format!(
            "curl -sf --unix-socket /.sprite/api.sock -X DELETE \
             http://sprite/v1/tasks/{SPRITE_TASK_NAME} >/dev/null || true"
        );
        let release_budget = TimeoutBudget {
            limit: "Fly Sprites lease release",
            env_var: ENV_SPRITES_HTTP_TIMEOUT_SECS,
            duration: Duration::from_secs(5),
        };
        let _ = self
            .exec_command_ws(&id.0, &["sh", "-c", &cmd], None, release_budget)
            .await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pure helpers (naming, labels, validation, error parsing, percent-encoding)
// ---------------------------------------------------------------------------

pub fn validate_sprites_snapshot_name(name: &str) -> Result<(), ProviderError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` must be 1–64 characters"
        )));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` must start with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProviderError::Other(format!(
            "Saved Snapshot name `{name}` may only contain ASCII letters, digits, `.`, `_`, or `-`"
        )));
    }
    Ok(())
}

fn extract_response_meta(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let req_id = headers
        .get("fly-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let retry_after = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (req_id, retry_after)
}

fn short_prefix(s: &str, max: usize) -> &str {
    if s.len() <= max { s } else { &s[..max] }
}

fn sanitize_dns_slug(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(max_len);
    let mut prev_dash = false;
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() {
            out.push(lc);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "repo".to_string()
    } else {
        out
    }
}

fn next_hex_nonce(len: usize) -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = blake3::Hasher::new();
    h.update(&std::process::id().to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&nanos.to_le_bytes());
    let hex = h.finalize().to_hex();
    hex[..len.min(hex.len())].to_string()
}

fn make_sprite_name(kind: SandboxKind, worktree_hash: &str, repo_slug: &str) -> String {
    let wt12 = sanitize_dns_slug(worktree_hash, 12);
    match kind {
        SandboxKind::Sandbox => {
            let slug12 = sanitize_dns_slug(repo_slug, 12);
            let nonce4 = next_hex_nonce(4);
            format!("offrig-sb-{wt12}-{slug12}-{nonce4}")
        }
        SandboxKind::Isolated | SandboxKind::Builder => {
            let nonce8 = next_hex_nonce(8);
            format!("offrig-iso-{wt12}-{nonce8}")
        }
    }
}

fn parse_sprite_labels(raw: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in raw {
        if let Some((k, v)) = item.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn sprite_to_sandbox_info(sprite: &SpriteResponse) -> SandboxInfo {
    let mut labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
    let kind = labels
        .get(LBL_KIND)
        .and_then(|s| SandboxKind::from_label(s))
        .unwrap_or_else(|| {
            if sprite.name.starts_with("offrig-iso-") {
                SandboxKind::Isolated
            } else {
                SandboxKind::Sandbox
            }
        });
    let state = match sprite.status.as_str() {
        "running" => SandboxState::Running,
        "warm" | "cold" => SandboxState::Stopped,
        "" => SandboxState::Created,
        other => SandboxState::Other(other.to_string()),
    };
    if !sprite.status.is_empty() {
        labels.insert("sprites.status".to_string(), sprite.status.clone());
    }
    let env_hash = labels.get(LBL_ENV).cloned().unwrap_or_default();
    let worktree_hash = labels.get(LBL_WT).cloned().unwrap_or_default();
    let repo_id = labels.get(LBL_REPO).map(|h| format!("hash:{h}"));
    let docker_mode = match labels.get(LBL_DOCKER).map(String::as_str) {
        Some("dind") => DockerMode::Dind,
        _ => DockerMode::Off,
    };
    let mem_mib = labels
        .get(LBL_MEM)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);

    SandboxInfo {
        id: SandboxId(sprite.name.clone()),
        name: sprite.name.clone(),
        kind,
        state,
        env_hash,
        lock_hash: String::new(),
        applied_lock_hash: None,
        worktree_hash,
        worktree_path: None,
        repo_id,
        image: sprite.version.clone(),
        image_id: None,
        arch: Some(TargetArch::X86_64),
        created_at: sprite.created_at.clone(),
        resources: ResourceSpec {
            cpu: Some(SPRITES_MAX_CPU),
            memory_mib: Some(mem_mib),
            disk_mib: Some(SPRITES_MAX_DISK_MIB),
        },
        docker_mode,
        labels,
    }
}

fn extract_checkpoint_id_from_events(events: &[NdjsonStreamEvent]) -> Option<String> {
    // Prefer explicit structured `ID: <id>` lines before falling back to prose messages.
    for ev in events.iter().rev() {
        let Some(ref data) = ev.data else {
            continue;
        };
        for line in data.lines() {
            if let Some(rest) = line.trim().strip_prefix("ID:") {
                let id = rest.trim();
                if !id.is_empty() && !id.contains(char::is_whitespace) {
                    return Some(id.to_string());
                }
            }
        }
    }
    for ev in events.iter().rev() {
        let Some(ref data) = ev.data else {
            continue;
        };
        for line in data.lines() {
            if let Some(rest) = line.trim().strip_prefix("Checkpoint ") {
                let id = rest.split_whitespace().next().unwrap_or("");
                if !id.is_empty() && id != "created" && id != "Details:" {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

fn parse_sprites_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return "empty response body".to_string();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = val.as_object()
    {
        let mut parts = Vec::new();
        if let Some(err_code) = obj.get("error").and_then(|v| v.as_str()) {
            parts.push(err_code.to_string());
        }
        if let Some(msg) = obj.get("message").and_then(|v| v.as_str())
            && !parts.iter().any(|p| p == msg)
        {
            parts.push(msg.to_string());
        }
        if let Some(errors) = obj.get("errors") {
            if let Some(arr) = errors.as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        parts.push(s.to_string());
                    }
                }
            } else if let Some(map) = errors.as_object() {
                for (field, errs) in map {
                    if let Some(arr) = errs.as_array() {
                        let joined = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        if !joined.is_empty() {
                            parts.push(format!("{field}: {joined}"));
                        }
                    } else if let Some(s) = errs.as_str() {
                        parts.push(format!("{field}: {s}"));
                    }
                }
            }
        }
        if !parts.is_empty() {
            return truncate_chars(&parts.join("; "), MAX_ERROR_BODY_CHARS);
        }
    }
    truncate_chars(trimmed, MAX_ERROR_BODY_CHARS)
}

fn parse_ws_text_error(txt: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(txt).ok()?;
    let obj = val.as_object()?;
    if obj.get("type").and_then(|v| v.as_str()) == Some("error") {
        let msg = obj
            .get("error")
            .or_else(|| obj.get("message"))
            .or_else(|| obj.get("data"))
            .and_then(|v| v.as_str())
            .unwrap_or(txt);
        return Some(truncate_chars(msg, MAX_ERROR_BODY_CHARS));
    }
    None
}

fn sprites_flyv1_hint(token: &str) -> &'static str {
    if token.trim_start().starts_with("FlyV1") {
        " (detected a Fly.io `FlyV1` macaroon; Fly Sprites requires a Sprites API token \
         (`fm2_...` without any `FlyV1 ` prefix, or legacy `<org>/<id>/<secret>`) from \
         https://sprites.dev/account or `sprite auth`)"
    } else {
        ""
    }
}

fn map_ws_connect_error(
    config: &SpritesProviderConfig,
    sprite_name: &str,
    err: tokio_tungstenite::tungstenite::Error,
) -> ProviderError {
    if let tokio_tungstenite::tungstenite::Error::Http(resp) = &err {
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return ProviderError::SandboxNotFound(sprite_name.to_string());
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            let flyv1_hint = sprites_flyv1_hint(config.token.expose());
            return ProviderError::DaemonUnreachable(format!(
                "Fly Sprites WebSocket authentication failed (HTTP {}){flyv1_hint}; check `{}` (`SPRITES_TOKEN` or `[rigs.{}].token`)",
                status.as_u16(),
                config.token_descriptor,
                config.rig_name
            ));
        }
    }
    let raw = format!("Fly Sprites WebSocket connect failed: {err}");
    ProviderError::Transport(redact_secrets(&raw, &[config.token.expose()]))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

fn append_ring(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) {
    if chunk.len() >= cap {
        buf.clear();
        buf.extend_from_slice(&chunk[chunk.len() - cap..]);
    } else {
        let total = buf.len() + chunk.len();
        if total > cap {
            buf.drain(..(total - cap));
        }
        buf.extend_from_slice(chunk);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
