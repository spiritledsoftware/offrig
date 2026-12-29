//! Hosted-sandbox `SpritesProvider` implementing [`Provider`] against Fly Sprites 2
//! (`https://api.sprites.dev`, `Sprites-Api-Version: 2026-12-01`, Firecracker Ubuntu 26.04 LTS
//! `linux/amd64` microVMs, `ADR-0020`, `ADR-0025`).
//!
//! Connects exclusively over HTTPS REST (`/v1/sprites/*`, `/fork`, `/keep-awake`),
//! native binary upload (`PUT /v1/sprites/{name}/fs/write`), and direct non-TTY
//! WebSocket exec (`WSS /v1/sprites/{name}/exec` via `tokio-tungstenite` + `rustls`),
//! wrapping Fly's 1-byte stream multiplexer (`0x00`–`0x04`) in a `DuplexStream`-backed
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

pub const SPRITES_API_VERSION: &str = "2026-12-01";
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

/// Presence-only Sprite label attached on legacy `sprites_1` **Saved Snapshot**
/// captures (`ADR-0020`), retained for read-only backward compatibility and
/// `delete_sandbox_warning` on un-migrated `sprites_1` Sandboxes (`ADR-0025`).
pub const LBL_SPRITES_HAS_SAVED: &str = "offrig:has_saved";

const HEADER_SPRITES_API_VERSION: &str = "Sprites-Api-Version";
const SPRITES_BACKEND_V1: &str = "sprites_1";
const SPRITES_BACKEND_V2: &str = "sprites_2";
const SPRITES_KEEP_AWAKE_DURATION_MS: u64 = 300_000;

const SNAP_SPRITE_PREFIX: &str = "offrig-snap-";
const SNAP_BASE_PREFIX: &str = "offrig-snap-base-";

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
const SPRITE_ENV_SH_MARKER: &str = "# offrig-sprite-env-v3";
const SPRITE_UID_GID: &str = "1001:1001";
const SPRITE_TASK_NAME: &str = "offrig-active";

/// Persisted Sprite runtime environment sourced by login shells (`/etc/profile.d/offrig.sh`)
/// and non-interactive worker streams (`try_open_warm_stream`).
///
/// On `sprites_2`, `rustc`/`cargo`/`mise` live in `/usr/local/bin` and
/// `/usr/local/share/mise/shims` (no `/.sprite/languages`). On legacy `sprites_1`,
/// Rust lives under `/.sprite/languages/rust/{cargo/bin,rustup}` behind wrappers in
/// `/.sprite/bin` that read `$CARGO_HOME`; placing `/.sprite/languages/rust/cargo/bin`
/// ahead of `/.sprite/bin` (and defaulting `RUSTUP_HOME`) only when those directories
/// exist keeps both `sprites_2` and legacy `sprites_1` working cleanly.
const SPRITE_ENV_SH: &str = "\
# offrig-sprite-env-v3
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
if [ -d /usr/local/share/mise/shims ]; then
  case \":${PATH:-}:\" in
    *\":/usr/local/share/mise/shims:\"*) ;;
    *) PATH=\"${PATH:+$PATH:}/usr/local/share/mise/shims\" ;;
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
const LBL_KIND_SNAPSHOT: &str = "snapshot";
const LBL_SNAP_KIND: &str = "offrig:snap_kind";
const LBL_SNAP_NAME: &str = "offrig:snap_name";
const LBL_SNAP_CP: &str = "offrig:snap_cp";
const LBL_SNAP_READY: &str = "offrig:snap_ready";
const LBL_SNAP: &str = "offrig:snap";
const LBL_WT: &str = "offrig:wt";
const LBL_ENV: &str = "offrig:env";
const LBL_LOCK: &str = "offrig:lock";
const LBL_REPO: &str = "offrig:repo";
const LBL_SRC: &str = "offrig:src";
const LBL_ARCH: &str = "offrig:arch";
const LBL_DOCKER: &str = "offrig:docker";
const LBL_MEM: &str = "offrig:mem";
const LBL_CPU: &str = "offrig:cpu";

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
struct BaseBuildPlan {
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct SpriteConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_ram_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_disk_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ephemeral_disk: Option<bool>,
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
    backend: Option<String>,
    #[serde(default)]
    config: Option<SpriteConfig>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<SpriteConfig>,
}

#[derive(Debug, Serialize)]
struct SpriteUrlSettings {
    auth: &'static str,
}

#[derive(Debug, Serialize)]
struct UpdateSpriteRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<SpriteConfig>,
}

#[derive(Debug, Serialize)]
struct ForkSpriteRequest {
    id: String,
    new_sprite_name: String,
    labels: Vec<String>,
    url_settings: SpriteUrlSettings,
    ephemeral_disk: bool,
}

#[derive(Debug, Serialize)]
struct KeepAwakeRequest {
    duration_ms: u64,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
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
            supports_shared_snapshots: true,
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
        self.send_json_request_with_version(method, path, query, body, budget, op, true)
            .await
    }

    async fn send_legacy_v1_json_request<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
        budget: TimeoutBudget,
        op: &str,
    ) -> Result<(StatusCode, Option<String>, Option<String>, String), ProviderError> {
        self.send_json_request_with_version(method, path, query, body, budget, op, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_json_request_with_version<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
        budget: TimeoutBudget,
        op: &str,
        include_api_version: bool,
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
        if include_api_version {
            req = req.header(HEADER_SPRITES_API_VERSION, SPRITES_API_VERSION);
        }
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

    async fn list_sprites_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<SpriteResponse>, ProviderError> {
        let mut all = Vec::new();
        let mut continuation: Option<String> = None;
        for page in 0..self.limits.max_pages {
            let mut query = vec![
                ("prefix", prefix.to_string()),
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
                    "Fly Sprites pagination limit ({} pages) exceeded while listing Sprites; \
                     raise it via {ENV_SPRITES_MAX_PAGES}",
                    self.limits.max_pages
                )));
            }
            continuation = Some(next);
        }
        Ok(all)
    }

    async fn list_all_managed_sprites(&self) -> Result<Vec<SpriteResponse>, ProviderError> {
        self.list_sprites_with_prefix("offrig-").await
    }

    async fn update_sprite(
        &self,
        sprite_name: &str,
        labels: Option<Vec<String>>,
        config: Option<SpriteConfig>,
    ) -> Result<SpriteResponse, ProviderError> {
        if let Some(ref lbls) = labels {
            validate_sprite_labels(lbls)?;
        }
        let path = format!("/v1/sprites/{}", percent_encode(sprite_name));
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::PUT,
                &path,
                &[],
                Some(&UpdateSpriteRequest { labels, config }),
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
        upsert_label_entry(&mut labels, key, val);
        self.update_sprite(sprite_name, Some(labels), None).await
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
            .header(HEADER_SPRITES_API_VERSION, SPRITES_API_VERSION)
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
            .header(HEADER_SPRITES_API_VERSION, SPRITES_API_VERSION)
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
        req.headers_mut().insert(
            HEADER_SPRITES_API_VERSION,
            HeaderValue::from_static(SPRITES_API_VERSION),
        );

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

    async fn create_checkpoint(
        &self,
        sprite_name: &str,
        comment: Option<String>,
    ) -> Result<String, ProviderError> {
        let path = format!("/v1/sprites/{}/checkpoint", percent_encode(sprite_name));
        let events = self
            .stream_ndjson_action(
                &path,
                Some(&CreateCheckpointRequest { comment }),
                self.limits.snapshot_budget(),
                ProviderError::SandboxNotFound(sprite_name.to_string()),
                "POST /checkpoint",
            )
            .await?;

        let mut cp_id = extract_checkpoint_id_from_events(&events);
        if cp_id.is_none() {
            let cps = self.list_sprite_checkpoints(sprite_name).await?;
            cp_id = cps
                .into_iter()
                .filter(|c| c.id != "Current" && !c.is_auto.unwrap_or(false))
                .max_by(|a, b| {
                    a.create_time
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.create_time.as_deref().unwrap_or(""))
                        .then_with(|| a.id.cmp(&b.id))
                })
                .map(|c| c.id);
        }
        cp_id.ok_or_else(|| {
            ProviderError::Transport(format!(
                "Fly Sprites checkpoint on `{sprite_name}` completed without reporting an ID"
            ))
        })
    }

    async fn fork_sprite(
        &self,
        source_sprite: &str,
        req: &ForkSpriteRequest,
        missing_is_snapshot: bool,
    ) -> Result<SpriteResponse, ProviderError> {
        validate_sprite_labels(&req.labels)?;
        let path = format!("/v1/sprites/{}/fork", percent_encode(source_sprite));
        let budget = self.limits.snapshot_budget();
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::POST,
                &path,
                &[],
                Some(req),
                budget,
                "POST /v1/sprites/{name}/fork",
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            if let Ok(src) = self.get_sprite(source_sprite).await
                && is_sprites_1(&src)
            {
                return Err(sprites_2_opt_in_error(Some(&src.name)));
            }
            if missing_is_snapshot {
                return Err(ProviderError::SnapshotNotFound(format!(
                    "{source_sprite}/{}",
                    req.id
                )));
            }
            return Err(ProviderError::SandboxNotFound(source_sprite.to_string()));
        }
        if !status.is_success() {
            return Err(self.format_http_error(
                "POST /v1/sprites/{name}/fork",
                status,
                req_id.as_deref(),
                retry_after.as_deref(),
                &text,
            ));
        }

        let mut forked: Option<SpriteResponse> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
                ProviderError::Transport(format!(
                    "malformed Fly Sprites POST /fork response JSON: {err}"
                ))
            })?;
            if val.get("type").and_then(|v| v.as_str()) == Some("error") {
                let msg = val
                    .get("error")
                    .and_then(|e| {
                        e.as_str().map(str::to_owned).or_else(|| {
                            let obj = e.as_object()?;
                            let code = obj.get("code").and_then(|v| v.as_str());
                            let message = obj.get("message").and_then(|v| v.as_str());
                            match (code, message) {
                                (Some(c), Some(m)) => Some(format!("{c}: {m}")),
                                (None, Some(m)) => Some(m.to_string()),
                                (Some(c), None) => Some(c.to_string()),
                                (None, None) => None,
                            }
                        })
                    })
                    .or_else(|| {
                        val.get("message")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    })
                    .or_else(|| val.get("data").and_then(|v| v.as_str()).map(str::to_owned))
                    .unwrap_or_else(|| "unknown fork error".to_string());
                return Err(ProviderError::Other(
                    self.redact(&format!("Fly Sprites POST /fork reported error: {msg}")),
                ));
            }
            if let Some(sp_val) = val.get("sprite").filter(|v| !v.is_null()) {
                let sp: SpriteResponse = serde_json::from_value(sp_val.clone()).map_err(|err| {
                    ProviderError::Transport(format!(
                        "invalid sprite object in Fly Sprites POST /fork response: {err}"
                    ))
                })?;
                forked = Some(sp);
            } else if val.get("name").is_some()
                && let Ok(sp) = serde_json::from_value::<SpriteResponse>(val)
            {
                forked = Some(sp);
            }
        }

        forked.ok_or_else(|| {
            ProviderError::Transport(format!(
                "Fly Sprites POST /fork from `{source_sprite}/{}` returned no forked sprite payload",
                req.id
            ))
        })
    }

    async fn best_effort_delete_checkpoint(&self, sprite_name: &str, cp_id: &str) {
        let cp_ref = SpriteCheckpointRef::new(sprite_name, cp_id);
        let _ = self.delete_sprite_checkpoint(&cp_ref).await;
    }

    async fn release_lease_for_sprite(&self, sprite: &SpriteResponse) -> Result<(), ProviderError> {
        let release_budget = TimeoutBudget {
            limit: "Fly Sprites lease release",
            env_var: ENV_SPRITES_HTTP_TIMEOUT_SECS,
            duration: Duration::from_secs(5),
        };
        if is_sprites_1(sprite) {
            let cmd = format!(
                "curl -sf --unix-socket /.sprite/api.sock -X DELETE \
                 http://sprite/v1/tasks/{SPRITE_TASK_NAME} >/dev/null || true"
            );
            let _ = self
                .exec_command_ws(&sprite.name, &["sh", "-c", &cmd], None, release_budget)
                .await;
            return Ok(());
        }
        let path = format!("/v1/sprites/{}/keep-awake", percent_encode(&sprite.name));
        let _ = self
            .send_json_request::<()>(
                Method::DELETE,
                &path,
                &[],
                None,
                release_budget,
                "DELETE /v1/sprites/{name}/keep-awake",
            )
            .await;
        Ok(())
    }

    async fn set_memory_policy_v1(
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
            .send_legacy_v1_json_request(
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

    fn validate_base_spec(&self, spec: &BaseSnapshotSpec) -> Result<BaseBuildPlan, ProviderError> {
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
            BaseSnapshotBuild::CuratedDefault { .. } => Ok(BaseBuildPlan {
                docker_mode: DockerMode::Off,
                packages: Vec::new(),
                mise_files: Vec::new(),
                setup: None,
            }),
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
                Ok(BaseBuildPlan {
                    docker_mode: *docker_mode,
                    packages: packages.clone(),
                    mise_files: mise_files.clone(),
                    setup: setup.clone(),
                })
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

    async fn provision_base_template(
        &self,
        sprite_name: &str,
        plan: &BaseBuildPlan,
    ) -> Result<(), ProviderError> {
        // Stage any mise config files under `/tmp/offrig-mise-stage` rather than `/workspace`
        // so we never write into `/workspace` before it exists / is owned by `1001:1001`.
        let mut staged_mise_paths = Vec::new();
        for (rel_path, content) in &plan.mise_files {
            let remote = format!(
                "/tmp/offrig-mise-stage/{}",
                rel_path.trim_start_matches('/')
            );
            self.upload_bytes_fs_write(sprite_name, &remote, "0644", content)
                .await?;
            staged_mise_paths.push(remote);
        }

        let mut script = sprite_base_bootstrap_preamble();

        if plan.docker_mode == DockerMode::Dind {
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

        if !plan.packages.is_empty() {
            let quoted_pkgs = plan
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
        if let Some(ref setup) = plan.setup {
            script.push_str(&format!(". {SPRITE_ENV_SH_PATH}\ncd /workspace\n"));
            script.push_str(setup);
            script.push('\n');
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
                "Fly Sprites Base Snapshot `{sprite_name}` provisioning failed (exit={code}): {}",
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
        true
    }

    fn delete_sandbox_warning(&self, sandbox: &SandboxInfo) -> Option<String> {
        if sandbox.labels.get("sprites.backend").map(String::as_str) == Some(SPRITES_BACKEND_V1)
            && sandbox
                .labels
                .get(LBL_SPRITES_HAS_SAVED)
                .map(String::as_str)
                == Some("1")
        {
            Some(format!(
                "removing legacy sprites_1 Sandbox `{}` will also delete its owned Saved Snapshot(s)",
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
            cpu: Some(spec.cpu.unwrap_or(SPRITES_MAX_CPU)),
            memory_mib: Some(spec.memory_mib.unwrap_or(SPRITES_DEFAULT_MEMORY_MIB)),
            disk_mib: Some(SPRITES_MAX_DISK_MIB),
        }
    }

    fn validate_saved_snapshot_name(&self, name: &str) -> Result<(), ProviderError> {
        validate_sprites_snapshot_name(name)
    }

    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        let _resp = self.probe_list_page().await?;
        Ok(self.base_capabilities(Some("v2".to_string())))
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

        // Surface any legacy `backend: "sprites_1"` managed Sandboxes so users know to migrate.
        let legacy_sandboxes: Vec<String> = self
            .list_all_managed_sprites()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|sp| {
                let labels = parse_sprite_labels(sp.labels.as_deref().unwrap_or(&[]));
                labels.get(LBL_MANAGED).map(String::as_str) == Some("true")
                    && !is_snapshot_sprite(sp, &labels)
                    && is_sprites_1(sp)
            })
            .map(|sp| sp.name)
            .collect();

        let compatibility_note = if legacy_sandboxes.is_empty() {
            let detail = format!(
                "Fly Sprites 2 org `{org_name}` (running={running}, warm={warm}, cold={cold}; \
                 {limits_desc}); shared snapshots enabled via /fork (ADR-0025)"
            );
            Some((false, detail, None))
        } else {
            let detail = format!(
                "Fly Sprites 2 org `{org_name}` (running={running}, warm={warm}, cold={cold}; \
                 {limits_desc}); found {} legacy `sprites_1` Sandbox(es): {}",
                legacy_sandboxes.len(),
                legacy_sandboxes.join(", ")
            );
            let hint = "Run `offrig sandbox reset` in each affected Worktree to migrate legacy `sprites_1` Sandboxes to Sprites 2".to_string();
            Some((true, detail, Some(hint)))
        };

        Ok(ProviderDiagnostics {
            start_blocked,
            compatibility_note,
            gateway_image_digest: None,
        })
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        let plan = self.validate_base_spec(spec)?;
        if spec.force_rebuild {
            return Ok(None);
        }

        let target_docker = docker_mode_label(plan.docker_mode);
        let sprites = self.list_sprites_with_prefix(SNAP_BASE_PREFIX).await?;
        let mut best: Option<(Option<i128>, String, String, SnapshotRef)> = None;
        for sprite in sprites {
            let labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
            if labels.get(LBL_MANAGED).map(String::as_str) != Some("true")
                || labels.get(LBL_KIND).map(String::as_str) != Some(LBL_KIND_SNAPSHOT)
                || labels.get(LBL_SNAP_KIND).map(String::as_str) != Some("base")
                || labels.get(LBL_SNAP_READY).map(String::as_str) != Some("1")
            {
                continue;
            }
            let Some(cp_id) = labels.get(LBL_SNAP_CP).filter(|s| !s.is_empty()).cloned() else {
                continue;
            };
            let Some(env_lbl) = labels.get(LBL_ENV) else {
                continue;
            };
            if !hash_prefix_matches(env_lbl, &spec.env_hash) {
                continue;
            }
            let sprite_docker = labels.get(LBL_DOCKER).map(String::as_str).unwrap_or("off");
            if sprite_docker != target_docker {
                continue;
            }
            let sprite_arch = labels
                .get(LBL_ARCH)
                .and_then(|s| TargetArch::parse(s))
                .unwrap_or(TargetArch::X86_64);
            if sprite_arch != TargetArch::X86_64 {
                continue;
            }
            let raw_time = sprite.created_at.clone().unwrap_or_default();
            let parsed_ns = parse_rfc3339_nanos(sprite.created_at.as_deref());
            let snap_ref = SnapshotRef {
                id: SpriteCheckpointRef::new(&sprite.name, cp_id).to_snapshot_id(),
                tag: format!("sprites:base:amd64:{}", short_prefix(&spec.env_hash, 12)),
                env_hash: spec.env_hash.clone(),
                arch: TargetArch::X86_64,
            };
            let replace = match &best {
                None => true,
                Some((prev_ns, prev_raw, prev_name, _)) => {
                    (parsed_ns, &raw_time, &sprite.name) > (*prev_ns, prev_raw, prev_name)
                }
            };
            if replace {
                best = Some((parsed_ns, raw_time, sprite.name, snap_ref));
            }
        }

        Ok(best.map(|(_, _, _, r)| r))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let plan = self.validate_base_spec(spec)?;
        if !spec.force_rebuild
            && let Some(existing) = self.lookup_base_snapshot(spec).await?
        {
            return Ok(existing);
        }

        // On `force_rebuild`, record matching prior Base Template Sprites so we can best-effort
        // clean up unreferenced ones after the replacement is committed.
        let target_docker = docker_mode_label(plan.docker_mode);
        let prior_base_ids: Vec<SnapshotId> = if spec.force_rebuild {
            self.list_sprites_with_prefix(SNAP_BASE_PREFIX)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter_map(|sp| {
                    let lbls = parse_sprite_labels(sp.labels.as_deref().unwrap_or(&[]));
                    if lbls.get(LBL_MANAGED).map(String::as_str) == Some("true")
                        && lbls.get(LBL_KIND).map(String::as_str) == Some(LBL_KIND_SNAPSHOT)
                        && lbls.get(LBL_SNAP_KIND).map(String::as_str) == Some("base")
                        && lbls.get(LBL_SNAP_READY).map(String::as_str) == Some("1")
                        && lbls
                            .get(LBL_ENV)
                            .is_some_and(|e| hash_prefix_matches(e, &spec.env_hash))
                        && lbls.get(LBL_DOCKER).map(String::as_str).unwrap_or("off")
                            == target_docker
                    {
                        let cp = lbls.get(LBL_SNAP_CP).filter(|s| !s.is_empty())?;
                        Some(SpriteCheckpointRef::new(&sp.name, cp).to_snapshot_id())
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        let env12 = short_prefix(&spec.env_hash, 12);
        let template_name = make_base_snapshot_name(&spec.env_hash);
        let mut labels = vec![
            format!("{LBL_MANAGED}=true"),
            format!("{LBL_KIND}={LBL_KIND_SNAPSHOT}"),
            format!("{LBL_SNAP_KIND}=base"),
            format!("{LBL_ENV}={env12}"),
            format!("{LBL_ARCH}=amd64"),
            format!("{LBL_DOCKER}={target_docker}"),
        ];
        validate_sprite_labels(&labels)?;

        let config = resource_spec_to_sprite_config(&spec.resources);
        let create_body = CreateSpriteRequest {
            name: template_name.clone(),
            url_settings: SpriteUrlSettings { auth: "sprite" },
            wait_for_capacity: false,
            labels: labels.clone(),
            config,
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
        let created: SpriteResponse = match serde_json::from_str(&text) {
            Ok(sp) => sp,
            Err(err) => {
                self.best_effort_delete_sprite(&template_name).await;
                return Err(ProviderError::Transport(format!(
                    "invalid Fly Sprites create response JSON: {err}"
                )));
            }
        };

        // Guard against un-opted-in orgs still defaulting to `backend: "sprites_1"`.
        if is_sprites_1(&created) {
            self.best_effort_delete_sprite(&created.name).await;
            return Err(sprites_2_opt_in_error(None));
        }

        if let Err(err) = self.provision_base_template(&created.name, &plan).await {
            self.best_effort_delete_sprite(&created.name).await;
            return Err(err);
        }

        let cp_id = match self.create_checkpoint(&created.name, None).await {
            Ok(id) => id,
            Err(err) => {
                self.best_effort_delete_sprite(&created.name).await;
                return Err(err);
            }
        };

        // Atomic commit marker: only mark ready AFTER checkpoint succeeds.
        upsert_label_entry(&mut labels, LBL_SNAP_CP, &cp_id);
        upsert_label_entry(&mut labels, LBL_SNAP_READY, "1");
        if let Err(err) = self.update_sprite(&created.name, Some(labels), None).await {
            self.best_effort_delete_sprite(&created.name).await;
            return Err(err);
        }

        let new_id = SpriteCheckpointRef::new(&created.name, &cp_id).to_snapshot_id();
        if !prior_base_ids.is_empty()
            && let Ok(active_sandboxes) = self
                .list_sandboxes(&SandboxFilter {
                    include_ephemeral: true,
                    ..Default::default()
                })
                .await
        {
            for old_id in prior_base_ids {
                if old_id != new_id
                    && !active_sandboxes
                        .iter()
                        .any(|sb| sb.image_id.as_deref() == Some(old_id.0.as_str()))
                {
                    let _ = self.delete_snapshot(&old_id).await;
                }
            }
        }

        Ok(SnapshotRef {
            id: new_id,
            tag: format!("sprites:base:amd64:{env12}"),
            env_hash: spec.env_hash.clone(),
            arch: TargetArch::X86_64,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let env12 = short_prefix(&meta.env_hash, 12);
        let repo8 = meta.repo.as_deref().filter(|s| !s.is_empty()).map(|r| {
            if let Some(h) = r.strip_prefix("hash:") {
                h.to_string()
            } else {
                repo_id_hash8(r)
            }
        });

        let (template_name, mut template_labels, snap_tag, superseded_ids) = match meta.kind {
            SnapshotKind::Deps => {
                let lock = meta
                    .lock_hash
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ProviderError::Other(
                            "Deps Snapshot capture requires `lock_hash`".to_string(),
                        )
                    })?;
                let repo_h = repo8.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot capture requires `repo`".to_string())
                })?;
                let lock12 = short_prefix(lock, 12);
                let name = make_deps_snapshot_name(&meta.env_hash, lock);
                let labels = vec![
                    format!("{LBL_MANAGED}=true"),
                    format!("{LBL_KIND}={LBL_KIND_SNAPSHOT}"),
                    format!("{LBL_SNAP_KIND}=deps"),
                    format!("{LBL_ENV}={env12}"),
                    format!("{LBL_LOCK}={lock12}"),
                    format!("{LBL_REPO}={repo_h}"),
                    format!("{LBL_ARCH}=amd64"),
                ];
                let tag = format!("sprites:deps:amd64:{env12}:{lock12}");
                (name, labels, tag, Vec::new())
            }
            SnapshotKind::Saved => {
                let snap_name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other(
                        "Saved Snapshot capture requires a snapshot name".to_string(),
                    )
                })?;
                validate_sprites_snapshot_name(snap_name)?;

                let existing_saved = self
                    .list_snapshots(&SnapshotFilter {
                        kind: Some(SnapshotKind::Saved),
                        ..Default::default()
                    })
                    .await?;
                let superseded: Vec<SnapshotId> = existing_saved
                    .into_iter()
                    .filter(|s| s.name.as_deref() == Some(snap_name))
                    .map(|s| s.id)
                    .collect();

                let name = make_saved_snapshot_name(snap_name);
                let mut labels = vec![
                    format!("{LBL_MANAGED}=true"),
                    format!("{LBL_KIND}={LBL_KIND_SNAPSHOT}"),
                    format!("{LBL_SNAP_KIND}=saved"),
                    format!("{LBL_SNAP_NAME}={snap_name}"),
                    format!("{LBL_ENV}={env12}"),
                    format!("{LBL_ARCH}=amd64"),
                ];
                if let Some(lock) = meta.lock_hash.as_deref().filter(|s| !s.is_empty()) {
                    labels.push(format!("{LBL_LOCK}={}", short_prefix(lock, 12)));
                }
                if let Some(ref repo_h) = repo8 {
                    labels.push(format!("{LBL_REPO}={repo_h}"));
                }
                let src_name = meta
                    .source_sandbox
                    .as_deref()
                    .unwrap_or(sandbox_id.0.as_str());
                if !src_name.is_empty() {
                    labels.push(format!("{LBL_SRC}={src_name}"));
                }
                let tag = format!("sprites:saved:{snap_name}");
                (name, labels, tag, superseded)
            }
            other => {
                return Err(ProviderError::Unsupported {
                    provider: "sprites",
                    operation: Cow::Owned(format!(
                        "capture_snapshot for kind `{}`",
                        other.as_label()
                    )),
                });
            }
        };

        // Guard legacy `sprites_1` source Sandboxes cleanly before taking a checkpoint / hitting 404 on `/fork`.
        let source_sprite = self.get_sprite(&sandbox_id.0).await?;
        if is_sprites_1(&source_sprite) {
            return Err(sprites_2_opt_in_error(Some(&source_sprite.name)));
        }
        let source_labels = parse_sprite_labels(source_sprite.labels.as_deref().unwrap_or(&[]));
        let docker_lbl = source_labels
            .get(LBL_DOCKER)
            .map(String::as_str)
            .unwrap_or("off");
        template_labels.push(format!("{LBL_DOCKER}={docker_lbl}"));
        validate_sprite_labels(&template_labels)?;

        // 1. Take temporary checkpoint on source Sandbox.
        let tmp_cp = self.create_checkpoint(&sandbox_id.0, None).await?;

        // 2. Fork source checkpoint into sleeping Template Sprite (ephemeral_disk: false).
        let fork_req = ForkSpriteRequest {
            id: tmp_cp.clone(),
            new_sprite_name: template_name.clone(),
            labels: template_labels.clone(),
            url_settings: SpriteUrlSettings { auth: "sprite" },
            ephemeral_disk: false,
        };
        let forked = match self.fork_sprite(&sandbox_id.0, &fork_req, false).await {
            Ok(sp) => sp,
            Err(err) => {
                self.best_effort_delete_checkpoint(&sandbox_id.0, &tmp_cp)
                    .await;
                return Err(err);
            }
        };

        // 3. Take canonical checkpoint (`v1`) on the new Template Sprite (fresh forks have 0 checkpoints).
        let snap_cp = match self.create_checkpoint(&forked.name, None).await {
            Ok(id) => id,
            Err(err) => {
                self.best_effort_delete_sprite(&forked.name).await;
                self.best_effort_delete_checkpoint(&sandbox_id.0, &tmp_cp)
                    .await;
                return Err(err);
            }
        };

        // 4. Atomically commit Template Sprite by adding `offrig:snap_cp` + `offrig:snap_ready=1`.
        upsert_label_entry(&mut template_labels, LBL_SNAP_CP, &snap_cp);
        upsert_label_entry(&mut template_labels, LBL_SNAP_READY, "1");
        if let Err(err) = self
            .update_sprite(&forked.name, Some(template_labels), None)
            .await
        {
            self.best_effort_delete_sprite(&forked.name).await;
            self.best_effort_delete_checkpoint(&sandbox_id.0, &tmp_cp)
                .await;
            return Err(err);
        }

        // 5. Best-effort cleanup of temporary checkpoint on source Sandbox.
        self.best_effort_delete_checkpoint(&sandbox_id.0, &tmp_cp)
            .await;

        // 6. Best-effort cleanup of superseded Saved Snapshot(s) after new one is committed.
        let new_id = SpriteCheckpointRef::new(&forked.name, &snap_cp).to_snapshot_id();
        for old_id in superseded_ids {
            if old_id != new_id {
                let _ = self.delete_snapshot(&old_id).await;
            }
        }

        Ok(SnapshotRef {
            id: new_id,
            tag: snap_tag,
            env_hash: meta.env_hash.clone(),
            arch: TargetArch::X86_64,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        if filter.kind == Some(SnapshotKind::BaseIntermediate) {
            return Ok(Vec::new());
        }
        if let Some(arch) = filter.arch
            && arch != TargetArch::X86_64
        {
            return Ok(Vec::new());
        }

        let mut results = Vec::new();

        // 1. Sprites 2 Template Snapshots: single paginated `GET /v1/sprites?prefix=offrig-snap-`
        //    (zero wake-on-list, zero `GET /checkpoints` calls).
        let template_sprites = self.list_sprites_with_prefix(SNAP_SPRITE_PREFIX).await?;
        for sprite in template_sprites {
            let labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
            if labels.get(LBL_MANAGED).map(String::as_str) != Some("true")
                || labels.get(LBL_KIND).map(String::as_str) != Some(LBL_KIND_SNAPSHOT)
                || labels.get(LBL_SNAP_READY).map(String::as_str) != Some("1")
            {
                continue;
            }
            let Some(cp_id) = labels.get(LBL_SNAP_CP).filter(|s| !s.is_empty()).cloned() else {
                continue;
            };
            let kind = match labels.get(LBL_SNAP_KIND).map(String::as_str) {
                Some("base") => SnapshotKind::Base,
                Some("deps") => SnapshotKind::Deps,
                Some("saved") => SnapshotKind::Saved,
                _ => continue,
            };
            if let Some(f_kind) = filter.kind
                && kind != f_kind
            {
                continue;
            }
            let env_hash = labels.get(LBL_ENV).cloned().unwrap_or_default();
            let lock_hash = labels.get(LBL_LOCK).cloned().filter(|s| !s.is_empty());
            let repo = labels
                .get(LBL_REPO)
                .filter(|s| !s.is_empty())
                .map(|h| format!("hash:{h}"));
            let name = labels.get(LBL_SNAP_NAME).cloned().filter(|s| !s.is_empty());
            let source_sandbox = labels.get(LBL_SRC).cloned().filter(|s| !s.is_empty());
            let arch = labels
                .get(LBL_ARCH)
                .and_then(|s| TargetArch::parse(s))
                .or(Some(TargetArch::X86_64));

            if let Some(ref f_env) = filter.env_hash
                && !hash_prefix_matches(&env_hash, f_env)
            {
                continue;
            }
            if let Some(ref f_lock) = filter.lock_hash
                && !lock_hash
                    .as_deref()
                    .is_some_and(|l| hash_prefix_matches(l, f_lock))
            {
                continue;
            }
            if let Some(ref f_repo) = filter.repo
                && !repo.as_deref().is_some_and(|r| repo_id_matches(r, f_repo))
            {
                continue;
            }

            let tag = match kind {
                SnapshotKind::Base => format!("sprites:base:amd64:{env_hash}"),
                SnapshotKind::Deps => format!(
                    "sprites:deps:amd64:{env_hash}:{}",
                    lock_hash.as_deref().unwrap_or("")
                ),
                SnapshotKind::Saved => {
                    format!("sprites:saved:{}", name.as_deref().unwrap_or(&sprite.name))
                }
                SnapshotKind::BaseIntermediate => continue,
            };
            let mut snap_labels = labels;
            snap_labels.insert("sprites.checkpoint_id".to_string(), cp_id.clone());
            snap_labels.insert("sprites.sprite_name".to_string(), sprite.name.clone());

            results.push(SnapshotInfo {
                id: SpriteCheckpointRef::new(&sprite.name, cp_id).to_snapshot_id(),
                tag,
                kind,
                name,
                env_hash,
                parent_env_hash: None,
                repo,
                lock_hash,
                arch,
                created_at: sprite.created_at.clone(),
                size_bytes: None,
                source_sandbox,
                labels: snap_labels,
            });
        }

        // 2. Read-only backward compatibility for pre-existing legacy `sprites_1` Sandboxes
        //    carrying `offrig:has_saved=1`.
        if filter.kind.is_none() || filter.kind == Some(SnapshotKind::Saved) {
            let legacy_sandboxes = self.list_sprites_with_prefix("offrig-sb-").await?;
            for sprite in legacy_sandboxes {
                if !is_sprites_1(&sprite) {
                    continue;
                }
                let labels = parse_sprite_labels(sprite.labels.as_deref().unwrap_or(&[]));
                if labels.get(LBL_MANAGED).map(String::as_str) != Some("true")
                    || labels.get(LBL_SPRITES_HAS_SAVED).map(String::as_str) != Some("1")
                {
                    continue;
                }
                let checkpoints = self.list_sprite_checkpoints(&sprite.name).await?;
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
                    let Ok(meta) = serde_json::from_str::<SavedCheckpointComment>(raw_comment)
                    else {
                        continue;
                    };
                    if meta.offrig != 1 || meta.kind != "saved" {
                        continue;
                    }
                    let repo_token = meta.repo.map(|h| format!("hash:{h}"));
                    let mut snap_labels = BTreeMap::new();
                    snap_labels.insert("sprites.checkpoint_id".to_string(), cp.id.clone());
                    snap_labels.insert("sprites.sprite_name".to_string(), sprite.name.clone());
                    snap_labels.insert(
                        "sprites.backend".to_string(),
                        SPRITES_BACKEND_V1.to_string(),
                    );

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
        }

        Ok(results)
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let cp_ref = SpriteCheckpointRef::parse(&id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(id.0.clone()))?;
        if cp_ref.sprite_name.starts_with(SNAP_SPRITE_PREFIX) {
            let path = format!("/v1/sprites/{}", percent_encode(&cp_ref.sprite_name));
            let (status, req_id, retry_after, text) = self
                .send_json_request::<()>(
                    Method::DELETE,
                    &path,
                    &[],
                    None,
                    self.limits.http_budget(),
                    "DELETE /v1/sprites/{template}",
                )
                .await?;
            if status == StatusCode::NOT_FOUND {
                return Err(ProviderError::SnapshotNotFound(id.0.clone()));
            }
            if !status.is_success() {
                return Err(self.format_http_error(
                    "DELETE /v1/sprites/{template}",
                    status,
                    req_id.as_deref(),
                    retry_after.as_deref(),
                    &text,
                ));
            }
            Ok(())
        } else {
            self.delete_sprite_checkpoint(&cp_ref).await
        }
    }

    async fn rollback_sandbox(
        &self,
        existing_sandbox: Option<&SandboxId>,
        snapshot: &SnapshotInfo,
        req: &CreateSandboxReq,
    ) -> Result<SandboxInfo, ProviderError> {
        let cp_ref = SpriteCheckpointRef::parse(&snapshot.id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(snapshot.id.0.clone()))?;

        // Sprites 2 Template Snapshots create and start the replacement BEFORE deleting
        // `existing_sandbox` (safe because Sprite names carry random nonces), preventing
        // data loss if fork/start fails and cleaning up `created` if `start_sandbox` fails.
        if cp_ref.sprite_name.starts_with(SNAP_SPRITE_PREFIX) {
            let mut created = self.create_sandbox(req).await?;
            if let Err(err) = self.start_sandbox(&created.id).await {
                self.best_effort_delete_sprite(&created.id.0).await;
                return Err(err);
            }
            if let Some(old_id) = existing_sandbox {
                self.delete_sandbox(old_id).await?;
            }
            created.state = SandboxState::Running;
            return Ok(created);
        }

        // Legacy `sprites_1` per-Sandbox checkpoint: preserve in-place restore behavior.
        let owner = snapshot
            .source_sandbox
            .as_deref()
            .unwrap_or(&cp_ref.sprite_name);
        let snap_label = snapshot.name.as_deref().unwrap_or(&snapshot.tag);

        let Some(target_id) = existing_sandbox else {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: Cow::Owned(format!(
                    "cross-Sandbox rollback (legacy sprites_1 Saved Snapshot `{snap_label}` belongs to Sandbox `{owner}` and can only be restored in place onto `{owner}`)"
                )),
            });
        };
        if owner != target_id.0 || cp_ref.sprite_name != target_id.0 {
            return Err(ProviderError::Unsupported {
                provider: "sprites",
                operation: Cow::Owned(format!(
                    "cross-Sandbox rollback (legacy sprites_1 Saved Snapshot `{snap_label}` belongs to Sandbox `{owner}`, not `{}`)",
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

        let cp_ref = SpriteCheckpointRef::parse(&req.snapshot.id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(req.snapshot.id.0.clone()))?;

        let sprite_name = make_sprite_name(req.kind, &req.worktree_hash, &req.repo_slug);
        let eff_mem = req
            .resources
            .memory_mib
            .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);
        let eff_cpu = req.resources.cpu.unwrap_or(SPRITES_MAX_CPU);
        let docker_label = docker_mode_label(req.docker_mode);
        let mut labels = vec![
            format!("{LBL_MANAGED}=true"),
            format!("{LBL_KIND}={}", req.kind.as_label()),
            format!("{LBL_WT}={}", short_prefix(&req.worktree_hash, 12)),
            format!("{LBL_ENV}={}", short_prefix(&req.snapshot.env_hash, 12)),
            format!("{LBL_REPO}={}", repo_id_hash8(&req.repo_id)),
            format!("{LBL_DOCKER}={docker_label}"),
            format!("{LBL_MEM}={eff_mem}"),
            format!("{LBL_CPU}={eff_cpu}"),
            format!("{LBL_SNAP}={}", req.snapshot.id.0),
        ];
        if !req.lock_hash.is_empty() {
            labels.push(format!("{LBL_LOCK}={}", short_prefix(&req.lock_hash, 12)));
        }
        validate_sprite_labels(&labels)?;

        // `ephemeral_disk: true` ONLY for `Isolated` (`false` for `Sandbox` and `Builder`,
        // since `Builder` must be checkpointed to produce a Deps Snapshot).
        let fork_req = ForkSpriteRequest {
            id: cp_ref.checkpoint_id.clone(),
            new_sprite_name: sprite_name,
            labels: labels.clone(),
            url_settings: SpriteUrlSettings { auth: "sprite" },
            ephemeral_disk: req.kind == SandboxKind::Isolated,
        };
        let mut created = self
            .fork_sprite(&cp_ref.sprite_name, &fork_req, true)
            .await?;

        // Compare `eff_mem`/`eff_cpu` against the forked Sprite's inherited `config`; if they
        // differ, update `config` (preserving `labels`) while still `cold` (zero extra restart).
        let inherited_mem = created
            .config
            .as_ref()
            .and_then(|c| c.max_ram_gb)
            .map(ram_gb_to_mib)
            .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);
        let inherited_cpu = created
            .config
            .as_ref()
            .and_then(|c| c.max_cpus)
            .unwrap_or(SPRITES_MAX_CPU);

        if eff_mem != inherited_mem || eff_cpu != inherited_cpu {
            let new_cfg = SpriteConfig {
                max_cpus: Some(eff_cpu),
                max_ram_gb: Some(mib_to_ram_gb(eff_mem)),
                ..Default::default()
            };
            match self
                .update_sprite(&created.name, Some(labels), Some(new_cfg))
                .await
            {
                Ok(updated) => created = updated,
                Err(err) => {
                    self.best_effort_delete_sprite(&created.name).await;
                    return Err(err);
                }
            }
        }

        if let Ok(mut guard) = self.docker_mode_cache.lock() {
            guard.insert(created.name.clone(), req.docker_mode);
        }
        Ok(sprite_to_sandbox_info(&created))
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

        // Release keep-awake / task hold BEFORE killing active exec sessions while the Sprite
        // is still `running` so `DELETE /keep-awake` is never skipped after status drops to `warm`
        // and legacy `sprites_1` task cleanup never re-wakes a just-stopped Sprite.
        let _ = self.release_lease_for_sprite(&sprite).await;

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
                    if let Ok((k_status, _, _, _)) = self
                        .send_json_request::<()>(
                            Method::POST,
                            &kill_path,
                            &[],
                            None,
                            self.limits.http_budget(),
                            "POST /v1/sprites/{name}/exec/{sid}/kill",
                        )
                        .await
                        && k_status != StatusCode::GONE
                        && k_status != StatusCode::NOT_FOUND
                    {
                        let _ = k_status;
                    }
                }
            }
        }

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
        if resources.disk_mib.is_some() {
            return Err(ProviderError::InvalidResource(format!(
                "Fly Sprites does not support resizing `disk_mib` (fixed at {SPRITES_MAX_DISK_MIB} MiB sparse volume)"
            )));
        }
        if resources.cpu.is_none() && resources.memory_mib.is_none() {
            return Err(ProviderError::InvalidResource(
                "Fly Sprites resize requires `--memory` (`memory_mib`) and/or `--cpu` (`cpu`)"
                    .to_string(),
            ));
        }
        if let Some(cpu) = resources.cpu
            && !(1..=SPRITES_MAX_CPU).contains(&cpu)
        {
            return Err(ProviderError::InvalidResource(format!(
                "requested `cpu = {cpu}` is out of Fly Sprites bounds (1..={SPRITES_MAX_CPU} vCPUs)"
            )));
        }
        if let Some(memory_mib) = resources.memory_mib
            && !(MIN_MEMORY_MIB..=SPRITES_MAX_MEMORY_MIB).contains(&memory_mib)
        {
            return Err(ProviderError::InvalidResource(format!(
                "requested `memory_mib = {memory_mib}` is out of Fly Sprites bounds \
                 ({MIN_MEMORY_MIB}..={SPRITES_MAX_MEMORY_MIB} MiB)"
            )));
        }

        let before = self.get_sprite(&id.0).await?;
        let updated = if is_sprites_1(&before) {
            if resources.cpu.is_some() {
                return Err(ProviderError::InvalidResource(format!(
                    "legacy Fly Sprites 1 Sandbox `{}` does not support resizing `cpu` (fixed at {SPRITES_MAX_CPU} vCPUs); \
                     run `offrig sandbox reset` to migrate to Sprites 2",
                    id.0
                )));
            }
            let memory_mib = resources.memory_mib.ok_or_else(|| {
                ProviderError::InvalidResource(
                    "Fly Sprites 1 resize requires `--memory` (`memory_mib`)".to_string(),
                )
            })?;
            self.set_memory_policy_v1(&id.0, memory_mib).await?;
            self.upsert_sprite_label(&id.0, LBL_MEM, &memory_mib.to_string())
                .await?
        } else {
            let mut labels = before.labels.clone().unwrap_or_default();
            let parsed_labels = parse_sprite_labels(&labels);
            let current_cpu = before
                .config
                .as_ref()
                .and_then(|c| c.max_cpus)
                .or_else(|| parsed_labels.get(LBL_CPU).and_then(|s| s.parse().ok()))
                .unwrap_or(SPRITES_MAX_CPU);
            let current_mem = before
                .config
                .as_ref()
                .and_then(|c| c.max_ram_gb)
                .map(ram_gb_to_mib)
                .or_else(|| parsed_labels.get(LBL_MEM).and_then(|s| s.parse().ok()))
                .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);

            let target_cpu = resources.cpu.unwrap_or(current_cpu);
            let target_mem = resources.memory_mib.unwrap_or(current_mem);
            upsert_label_entry(&mut labels, LBL_CPU, &target_cpu.to_string());
            upsert_label_entry(&mut labels, LBL_MEM, &target_mem.to_string());
            let new_cfg = SpriteConfig {
                max_cpus: Some(target_cpu),
                max_ram_gb: Some(mib_to_ram_gb(target_mem)),
                ..Default::default()
            };
            self.update_sprite(&id.0, Some(labels), Some(new_cfg))
                .await?
        };

        if before.status == "running" || before.status == "warm" {
            self.restart_sprite_and_wait_ready(&id.0).await?;
            let refreshed = self.get_sprite(&id.0).await.unwrap_or(updated);
            return Ok(sprite_to_sandbox_info(&refreshed));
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
            if is_snapshot_sprite(&sprite, &labels) {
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
        let path = format!("/v1/sprites/{}/keep-awake", percent_encode(&id.0));
        let (status, req_id, retry_after, text) = self
            .send_json_request(
                Method::POST,
                &path,
                &[],
                Some(&KeepAwakeRequest {
                    duration_ms: SPRITES_KEEP_AWAKE_DURATION_MS,
                }),
                self.limits.http_budget(),
                "POST /v1/sprites/{name}/keep-awake",
            )
            .await?;
        if status.is_success() {
            return Ok(());
        }
        if status == StatusCode::NOT_FOUND {
            // Check whether this is a legacy `sprites_1` Sandbox lacking `/keep-awake`
            // vs. a missing Sandbox.
            let sprite = self.get_sprite(&id.0).await?;
            if is_sprites_1(&sprite) {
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
                return Ok(());
            }
        }
        Err(self.format_http_error(
            "POST /v1/sprites/{name}/keep-awake",
            status,
            req_id.as_deref(),
            retry_after.as_deref(),
            &text,
        ))
    }

    async fn release_lease(&self, id: &SandboxId) -> Result<(), ProviderError> {
        // Avoid waking an already-sleeping Sprite just to release an expired keep-awake hold.
        let sprite = match self.get_sprite(&id.0).await {
            Ok(sp) if sp.status != "running" => return Ok(()),
            Ok(sp) => sp,
            Err(ProviderError::SandboxNotFound(_)) => return Ok(()),
            Err(_) => return Ok(()),
        };
        self.release_lease_for_sprite(&sprite).await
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

fn parse_rfc3339_nanos(raw: Option<&str>) -> Option<i128> {
    raw.and_then(|s| {
        time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .ok()
            .map(|dt| dt.unix_timestamp_nanos())
    })
}

fn is_sprites_1(sprite: &SpriteResponse) -> bool {
    sprite.backend.as_deref() == Some(SPRITES_BACKEND_V1)
}

fn is_snapshot_sprite(sprite: &SpriteResponse, labels: &BTreeMap<String, String>) -> bool {
    labels.get(LBL_KIND).map(String::as_str) == Some(LBL_KIND_SNAPSHOT)
        || sprite.name.starts_with(SNAP_SPRITE_PREFIX)
}

fn docker_mode_label(mode: DockerMode) -> &'static str {
    match mode {
        DockerMode::Dind => "dind",
        DockerMode::Off | DockerMode::Host => "off",
    }
}

fn mib_to_ram_gb(mib: u64) -> f64 {
    (mib as f64) / 1024.0
}

fn ram_gb_to_mib(gb: f64) -> u64 {
    (gb * 1024.0).round() as u64
}

fn resource_spec_to_sprite_config(spec: &ResourceSpec) -> Option<SpriteConfig> {
    if spec.cpu.is_none() && spec.memory_mib.is_none() {
        return None;
    }
    Some(SpriteConfig {
        max_cpus: spec.cpu,
        max_ram_gb: spec.memory_mib.map(mib_to_ram_gb),
        max_disk_gb: None,
        ephemeral_disk: None,
    })
}

fn sprites_2_opt_in_error(legacy_sandbox: Option<&str>) -> ProviderError {
    if let Some(name) = legacy_sandbox {
        ProviderError::Other(format!(
            "Sandbox `{name}` runs on legacy Fly Sprites backend `sprites_1`, which does not \
             support `/fork` shared snapshots; enable Sprites 2 in your Fly.io Organization \
             Settings (https://fly.io/dashboard) and run `offrig sandbox reset` to migrate"
        ))
    } else {
        ProviderError::Other(
            "Fly Sprites organization is still provisioned on legacy backend `sprites_1`; \
             enable Sprites 2 in your Fly.io Organization Settings (https://fly.io/dashboard) \
             to use shared snapshots and `/fork`"
                .to_string(),
        )
    }
}

fn validate_sprite_labels(labels: &[String]) -> Result<(), ProviderError> {
    for entry in labels {
        if entry.len() > MAX_SPRITE_LABEL_BYTES {
            let key = entry.split_once('=').map(|(k, _)| k).unwrap_or(entry);
            return Err(ProviderError::Other(format!(
                "Fly Sprites label `{key}` ({} bytes) exceeds {MAX_SPRITE_LABEL_BYTES}-byte platform limit",
                entry.len()
            )));
        }
    }
    Ok(())
}

fn upsert_label_entry(labels: &mut Vec<String>, key: &str, val: &str) {
    let entry = format!("{key}={val}");
    let prefix = format!("{key}=");
    for item in labels.iter_mut() {
        if item.starts_with(&prefix) {
            *item = entry;
            return;
        }
    }
    labels.push(entry);
}

fn make_base_snapshot_name(env_hash: &str) -> String {
    let env12 = sanitize_dns_slug(short_prefix(env_hash, 12), 12);
    let nonce4 = next_hex_nonce(4);
    format!("{SNAP_BASE_PREFIX}{env12}-{nonce4}")
}

fn make_deps_snapshot_name(env_hash: &str, lock_hash: &str) -> String {
    let env12 = sanitize_dns_slug(short_prefix(env_hash, 12), 12);
    let lock12 = sanitize_dns_slug(short_prefix(lock_hash, 12), 12);
    let nonce4 = next_hex_nonce(4);
    format!("offrig-snap-deps-{env12}-{lock12}-{nonce4}")
}

fn make_saved_snapshot_name(snap_name: &str) -> String {
    let slug16 = sanitize_dns_slug(snap_name, 16);
    let nonce6 = next_hex_nonce(6);
    format!("offrig-snap-saved-{slug16}-{nonce6}")
}

fn make_sprite_name(kind: SandboxKind, worktree_hash: &str, repo_slug: &str) -> String {
    let wt12 = sanitize_dns_slug(worktree_hash, 12);
    match kind {
        SandboxKind::Sandbox => {
            let slug12 = sanitize_dns_slug(repo_slug, 12);
            let nonce4 = next_hex_nonce(4);
            format!("offrig-sb-{wt12}-{slug12}-{nonce4}")
        }
        SandboxKind::Isolated => {
            let nonce8 = next_hex_nonce(8);
            format!("offrig-iso-{wt12}-{nonce8}")
        }
        SandboxKind::Builder => {
            let nonce8 = next_hex_nonce(8);
            format!("offrig-bld-{wt12}-{nonce8}")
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
            } else if sprite.name.starts_with("offrig-bld-") {
                SandboxKind::Builder
            } else {
                SandboxKind::Sandbox
            }
        });
    let state = match sprite.status.as_str() {
        "running" => SandboxState::Running,
        "warm" | "cold" | "suspended" => SandboxState::Stopped,
        "" => SandboxState::Created,
        other => SandboxState::Other(other.to_string()),
    };
    if !sprite.status.is_empty() {
        labels.insert("sprites.status".to_string(), sprite.status.clone());
    }
    if let Some(ref backend) = sprite.backend {
        labels.insert("sprites.backend".to_string(), backend.clone());
    }
    let env_hash = labels.get(LBL_ENV).cloned().unwrap_or_default();
    let lock_hash = labels.get(LBL_LOCK).cloned().unwrap_or_default();
    let worktree_hash = labels.get(LBL_WT).cloned().unwrap_or_default();
    let repo_id = labels.get(LBL_REPO).map(|h| format!("hash:{h}"));
    let docker_mode = match labels.get(LBL_DOCKER).map(String::as_str) {
        Some("dind") => DockerMode::Dind,
        _ => DockerMode::Off,
    };
    let cpu = sprite
        .config
        .as_ref()
        .and_then(|c| c.max_cpus)
        .or_else(|| labels.get(LBL_CPU).and_then(|s| s.parse::<u32>().ok()))
        .unwrap_or(SPRITES_MAX_CPU);
    let mem_mib = sprite
        .config
        .as_ref()
        .and_then(|c| c.max_ram_gb)
        .map(ram_gb_to_mib)
        .or_else(|| labels.get(LBL_MEM).and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(SPRITES_DEFAULT_MEMORY_MIB);
    let image_id = labels.get(LBL_SNAP).cloned().filter(|s| !s.is_empty());
    let image = image_id
        .clone()
        .or_else(|| sprite.version.clone())
        .or_else(|| {
            (sprite.backend.as_deref() == Some(SPRITES_BACKEND_V2)).then(|| "v2".to_string())
        });

    SandboxInfo {
        id: SandboxId(sprite.name.clone()),
        name: sprite.name.clone(),
        kind,
        state,
        env_hash,
        lock_hash,
        applied_lock_hash: None,
        worktree_hash,
        worktree_path: None,
        repo_id,
        image,
        image_id,
        arch: Some(TargetArch::X86_64),
        created_at: sprite.created_at.clone(),
        resources: ResourceSpec {
            cpu: Some(cpu),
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
