//! Modal control-plane (`modal.client.ModalClient`) and Task Command Router
//! (`modal.task_command_router.TaskCommandRouter`) gRPC clients built on `tonic 0.14`
//! (`tls-ring`, `tls-webpki-roots`; `ADR-0018`).
//!
//! Incorporates all live-verified Phase 1 wire rules (`docs/research/modal.md §6.1`):
//! - Always sends `x-modal-token-id` + `x-modal-token-secret` alongside `x-modal-auth-token`.
//! - Sends `x-modal-client-type: 9` with `x-modal-libmodal-version: "modal-go/0.6.0"`.
//! - Supports automatic `api.modal2.com:443` fallback when targeting default `api.modal.com:443`.
//! - Lazily recovers `TaskExecStdinWriteStream` after Modal's 120-second idle `DeadlineExceeded`
//!   via `TaskExecStdinStatus` + a 1 MiB sliding replay ring without tearing down `yamux`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{Stream, StreamExt};
use http::uri::PathAndQuery;
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, Request, Status};
use tonic_prost::ProstCodec;

use crate::config::{DEFAULT_MODAL_SERVER_URL, FALLBACK_MODAL_SERVER_URL};
use crate::provider::modal::auth::{extract_modal_host, redact_modal_text};
use crate::provider::modal::proto::*;
use crate::provider::{ProviderError, ensure_rustls_crypto_provider, http_client_builder};
use crate::secrets::SecretValue;

const MAX_GRPC_MSG_BYTES: usize = 100 * 1024 * 1024;
const GRPC_WINDOW_BYTES: u32 = 64 * 1024 * 1024;
const MAX_RETRY_ATTEMPTS: u32 = 4;
const MAX_THROTTLE_WAIT_SECS: f32 = 30.0;
const VOLUME_BLOCK_BYTES: usize = 8 * 1024 * 1024;
const DUPLEX_BUF_BYTES: usize = 256 * 1024;
const STDIN_READ_CHUNK_BYTES: usize = 64 * 1024;
const STDIN_REPLAY_RING_BYTES: usize = 1024 * 1024;
const STDERR_RING_BYTES: usize = 8 * 1024;
const MAX_BUILD_LOG_TAIL_BYTES: usize = 8 * 1024;

/// Pluggable TCR stdin write mode (`OFFRIG_MODAL_TCR_STDIN_MODE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TcrStdinMode {
    #[default]
    Stream,
    Unary,
}

impl TcrStdinMode {
    pub fn from_env(var: &'static str) -> Result<Self, ProviderError> {
        match std::env::var(var) {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "stream" => Ok(Self::Stream),
                "unary" => Ok(Self::Unary),
                _ => Err(ProviderError::InvalidEnv {
                    env_var: var,
                    value: raw,
                    reason: "expected `stream` or `unary`".to_string(),
                }),
            },
            Err(std::env::VarError::NotPresent) => Ok(Self::Stream),
            Err(std::env::VarError::NotUnicode(_)) => Err(ProviderError::InvalidEnv {
                env_var: var,
                value: "<non-unicode>".to_string(),
                reason: "environment variable is not valid UTF-8".to_string(),
            }),
        }
    }
}

/// Minimal `futures_util::Stream` adapter over `tokio::sync::mpsc::Receiver` (avoids a direct
/// `tokio-stream` dependency in `crates/offrig/Cargo.toml`).
struct MpscStream<T>(mpsc::Receiver<T>);

impl<T> Stream for MpscStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[derive(Clone)]
struct CachedJwt {
    token: String,
    refresh_at: Option<SystemTime>,
}

impl CachedJwt {
    fn from_token(token: String, proactive_fraction_num: u64, proactive_fraction_den: u64) -> Self {
        let refresh_at = parse_jwt_iat_exp(&token).map(|(iat, exp)| {
            let lifetime = exp.saturating_sub(iat);
            let offset = lifetime
                .saturating_mul(proactive_fraction_num)
                .checked_div(proactive_fraction_den)
                .unwrap_or(0);
            UNIX_EPOCH + Duration::from_secs(iat.saturating_add(offset))
        });
        Self { token, refresh_at }
    }

    fn from_tcr_token(token: String, margin_secs: u64) -> Self {
        let refresh_at = parse_jwt_iat_exp(&token)
            .map(|(_, exp)| UNIX_EPOCH + Duration::from_secs(exp.saturating_sub(margin_secs)));
        Self { token, refresh_at }
    }

    fn needs_refresh(&self) -> bool {
        self.refresh_at.is_some_and(|at| SystemTime::now() >= at)
    }
}

#[derive(Clone)]
struct ConnectedPlane {
    channel: Channel,
    host: String,
    using_fallback: bool,
}

/// Parameters for [`ModalControlClient::build_image`].
pub struct BuildImageReq<'a> {
    pub app_id: &'a str,
    pub builder_version: &'a str,
    pub image: Image,
    pub force_build: bool,
    pub ignore_cache: bool,
    pub build_timeout: Duration,
    pub build_timeout_env: &'static str,
}

type ActiveStdinStream = (
    mpsc::Sender<TaskExecStdinWriteStreamRequest>,
    tokio::task::JoinHandle<Result<TaskExecStdinWriteStreamResponse, Status>>,
);

/// RAII guard that aborts a spawned background task if the owning future returns
/// early or is cancelled.
struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn disarm(mut self) -> tokio::task::JoinHandle<T> {
        self.0.take().expect("AbortOnDrop handle already taken")
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Control-plane client for `modal.client.ModalClient` + presigned Volume v2 HTTP transfers.
pub struct ModalControlClient {
    primary_url: String,
    primary_host: String,
    token_id: SecretValue,
    token_secret: SecretValue,
    rpc_timeout: Duration,
    plane: Mutex<Option<ConnectedPlane>>,
    auth_jwt: Mutex<Option<CachedJwt>>,
    http: reqwest::Client,
}

impl ModalControlClient {
    pub fn new(
        server_url: String,
        token_id: SecretValue,
        token_secret: SecretValue,
        rpc_timeout: Duration,
    ) -> Result<Self, ProviderError> {
        ensure_rustls_crypto_provider();
        let primary_host = extract_modal_host(&server_url)?;
        let http = http_client_builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(rpc_timeout.max(Duration::from_secs(60)))
            .build()
            .map_err(|err| {
                ProviderError::Transport(format!("failed building Modal HTTP client: {err}"))
            })?;
        Ok(Self {
            primary_url: server_url,
            primary_host,
            token_id,
            token_secret,
            rpc_timeout,
            plane: Mutex::new(None),
            auth_jwt: Mutex::new(None),
            http,
        })
    }

    pub fn redact(&self, text: &str) -> String {
        let mut secrets: Vec<&str> = vec![self.token_id.expose(), self.token_secret.expose()];
        let jwt_copy = self
            .auth_jwt
            .try_lock()
            .ok()
            .and_then(|g| g.as_ref().map(|j| j.token.clone()));
        if let Some(ref jwt) = jwt_copy {
            secrets.push(jwt.as_str());
            return redact_modal_text(text, &secrets);
        }
        redact_modal_text(text, &secrets)
    }

    fn allows_modal2_fallback(&self) -> bool {
        self.primary_url
            .eq_ignore_ascii_case(DEFAULT_MODAL_SERVER_URL)
    }

    async fn connect_endpoint(url: &str) -> Result<Channel, ProviderError> {
        ensure_rustls_crypto_provider();
        let mut ep = Endpoint::from_shared(url.to_string()).map_err(|err| {
            ProviderError::Transport(format!("invalid Modal endpoint `{url}`: {err}"))
        })?;
        if url.starts_with("https://") {
            ep = ep
                .tls_config(ClientTlsConfig::new().with_webpki_roots())
                .map_err(|err| {
                    ProviderError::Transport(format!("Modal TLS configuration failed: {err}"))
                })?;
        }
        ep = ep
            .connect_timeout(Duration::from_secs(15))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            .initial_connection_window_size(GRPC_WINDOW_BYTES)
            .initial_stream_window_size(GRPC_WINDOW_BYTES);
        ep.connect().await.map_err(|err| {
            ProviderError::DaemonUnreachable(format!("failed connecting to Modal `{url}`: {err}"))
        })
    }

    async fn get_plane(&self) -> Result<ConnectedPlane, ProviderError> {
        {
            let guard = self.plane.lock().await;
            if let Some(ref p) = *guard {
                return Ok(p.clone());
            }
        }
        let mut guard = self.plane.lock().await;
        if let Some(ref p) = *guard {
            return Ok(p.clone());
        }
        match Self::connect_endpoint(&self.primary_url).await {
            Ok(channel) => {
                let p = ConnectedPlane {
                    channel,
                    host: self.primary_host.clone(),
                    using_fallback: false,
                };
                *guard = Some(p.clone());
                Ok(p)
            }
            Err(primary_err) if self.allows_modal2_fallback() => {
                let fallback_host = extract_modal_host(FALLBACK_MODAL_SERVER_URL)?;
                match Self::connect_endpoint(FALLBACK_MODAL_SERVER_URL).await {
                    Ok(channel) => {
                        let p = ConnectedPlane {
                            channel,
                            host: fallback_host,
                            using_fallback: true,
                        };
                        *guard = Some(p.clone());
                        Ok(p)
                    }
                    Err(fb_err) => Err(ProviderError::DaemonUnreachable(format!(
                        "{}; fallback `{FALLBACK_MODAL_SERVER_URL}` also failed: {}",
                        self.redact(&primary_err.to_string()),
                        self.redact(&fb_err.to_string())
                    ))),
                }
            }
            Err(err) => Err(ProviderError::DaemonUnreachable(
                self.redact(&err.to_string()),
            )),
        }
    }

    async fn switch_to_fallback_if_available(&self) -> Result<bool, ProviderError> {
        if !self.allows_modal2_fallback() {
            return Ok(false);
        }
        let mut guard = self.plane.lock().await;
        if guard.as_ref().is_some_and(|p| p.using_fallback) {
            return Ok(false);
        }
        let fallback_host = extract_modal_host(FALLBACK_MODAL_SERVER_URL)?;
        let channel = Self::connect_endpoint(FALLBACK_MODAL_SERVER_URL).await?;
        *guard = Some(ConnectedPlane {
            channel,
            host: fallback_host,
            using_fallback: true,
        });
        Ok(true)
    }

    fn apply_base_headers<T>(&self, req: &mut Request<T>, host: &str) -> Result<(), ProviderError> {
        let md = req.metadata_mut();
        md.insert("x-modal-client-type", MetadataValue::from_static("9"));
        md.insert(
            "x-modal-client-version",
            MetadataValue::from_static("1.0.0"),
        );
        // Modal parses `x-modal-libmodal-version` on AppGetOrCreate when client type == 9
        // and rejects non-`modal-go/<semver>` values with FailedPrecondition (Phase 1 Gate 1).
        md.insert(
            "x-modal-libmodal-version",
            MetadataValue::from_static("modal-go/0.6.0"),
        );
        md.insert(
            "x-modal-host",
            MetadataValue::try_from(host).map_err(|_| {
                ProviderError::Transport("invalid x-modal-host metadata value".to_string())
            })?,
        );
        // Every control-plane RPC requires both token headers alongside x-modal-auth-token
        // (Phase 1 Gate 1).
        md.insert(
            "x-modal-token-id",
            MetadataValue::try_from(self.token_id.expose()).map_err(|_| {
                ProviderError::Transport(
                    "Modal token_id contains invalid gRPC header bytes".to_string(),
                )
            })?,
        );
        md.insert(
            "x-modal-token-secret",
            MetadataValue::try_from(self.token_secret.expose()).map_err(|_| {
                ProviderError::Transport(
                    "Modal token_secret contains invalid gRPC header bytes".to_string(),
                )
            })?,
        );
        Ok(())
    }

    /// Fetch a fresh control-plane JWT via `AuthTokenGet` and cache it in memory.
    pub async fn fetch_auth_token(&self) -> Result<String, Status> {
        let mut tried_fallback = false;
        loop {
            let plane = self
                .get_plane()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            let mut grpc = tonic::client::Grpc::new(plane.channel.clone())
                .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
                .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
            if let Err(err) = grpc.ready().await {
                if !tried_fallback
                    && self
                        .switch_to_fallback_if_available()
                        .await
                        .unwrap_or(false)
                {
                    tried_fallback = true;
                    continue;
                }
                return Err(Status::unavailable(format!(
                    "Modal channel not ready: {err}"
                )));
            }

            let mut req = Request::new(AuthTokenGetRequest {});
            self.apply_base_headers(&mut req, &plane.host)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            req.set_timeout(self.rpc_timeout.min(Duration::from_secs(30)));

            let path = PathAndQuery::from_static("/modal.client.ModalClient/AuthTokenGet");
            let codec: ProstCodec<AuthTokenGetRequest, AuthTokenGetResponse> =
                ProstCodec::default();
            match grpc.unary(req, path, codec).await {
                Ok(resp) => {
                    let token = resp.into_inner().token;
                    let cached = CachedJwt::from_token(token.clone(), 5, 10);
                    *self.auth_jwt.lock().await = Some(cached);
                    return Ok(token);
                }
                Err(status)
                    if status.code() == Code::Unavailable
                        && !tried_fallback
                        && self
                            .switch_to_fallback_if_available()
                            .await
                            .unwrap_or(false) =>
                {
                    tried_fallback = true;
                    continue;
                }
                Err(status) => return Err(status),
            }
        }
    }

    async fn get_auth_jwt(&self, force_refresh: bool) -> Result<String, Status> {
        if !force_refresh {
            let guard = self.auth_jwt.lock().await;
            if let Some(ref cached) = *guard
                && !cached.needs_refresh()
            {
                return Ok(cached.token.clone());
            }
        }
        self.fetch_auth_token().await
    }

    /// Invoke a unary `ModalClient` RPC with auth JWT refresh, `RPCRetryPolicy` throttling
    /// backoff, transient `Unavailable` retry, and `api.modal2.com` fallback.
    pub async fn unary<Req, Resp>(
        &self,
        rpc_path: &'static str,
        body: Req,
        timeout: Option<Duration>,
    ) -> Result<Resp, Status>
    where
        Req: Message + Default + Clone + 'static,
        Resp: Message + Default + 'static,
    {
        let idempotency_key = gen_uuid_v4();
        let mut retry_attempt: u32 = 0;
        let mut throttle_attempt: u32 = 0;
        let mut auth_refreshed = false;
        let effective_timeout = timeout.unwrap_or(self.rpc_timeout);

        loop {
            let jwt = self.get_auth_jwt(false).await?;
            let plane = self
                .get_plane()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;

            let mut grpc = tonic::client::Grpc::new(plane.channel.clone())
                .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
                .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
            if let Err(err) = grpc.ready().await {
                if retry_attempt < MAX_RETRY_ATTEMPTS {
                    retry_attempt += 1;
                    let _ = self.switch_to_fallback_if_available().await;
                    tokio::time::sleep(Duration::from_millis(150 * u64::from(retry_attempt))).await;
                    continue;
                }
                return Err(Status::unavailable(format!(
                    "Modal channel not ready: {err}"
                )));
            }

            let mut req = Request::new(body.clone());
            self.apply_base_headers(&mut req, &plane.host)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            let md = req.metadata_mut();
            if let Ok(val) = MetadataValue::try_from(jwt.as_str()) {
                md.insert("x-modal-auth-token", val);
            }
            if let Ok(val) = MetadataValue::try_from(idempotency_key.as_str()) {
                md.insert("x-idempotency-key", val);
            }
            if retry_attempt > 0
                && let Ok(val) = MetadataValue::try_from(retry_attempt.to_string().as_str())
            {
                md.insert("x-retry-attempt", val);
            }
            if throttle_attempt > 0
                && let Ok(val) = MetadataValue::try_from(throttle_attempt.to_string().as_str())
            {
                md.insert("x-throttle-retry-attempt", val);
            }
            req.set_timeout(effective_timeout);

            let path = PathAndQuery::from_static(rpc_path);
            let codec: ProstCodec<Req, Resp> = ProstCodec::default();
            match grpc.unary(req, path, codec).await {
                Ok(resp) => return Ok(resp.into_inner()),
                Err(status) if status.code() == Code::Unauthenticated && !auth_refreshed => {
                    auth_refreshed = true;
                    *self.auth_jwt.lock().await = None;
                    let _ = self.get_auth_jwt(true).await?;
                    continue;
                }
                Err(status)
                    if status.code() == Code::ResourceExhausted
                        && throttle_attempt < MAX_RETRY_ATTEMPTS =>
                {
                    throttle_attempt += 1;
                    let delay = parse_retry_after_secs(&status)
                        .unwrap_or_else(|| (0.5f32 * (1u32 << throttle_attempt) as f32).min(10.0));
                    tokio::time::sleep(Duration::from_secs_f32(
                        delay.clamp(0.05, MAX_THROTTLE_WAIT_SECS),
                    ))
                    .await;
                    continue;
                }
                Err(status)
                    if status.code() == Code::Unavailable && retry_attempt < MAX_RETRY_ATTEMPTS =>
                {
                    retry_attempt += 1;
                    if retry_attempt == 1 {
                        let _ = self.switch_to_fallback_if_available().await;
                    }
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retry_attempt - 1))))
                        .await;
                    continue;
                }
                Err(status) => return Err(status),
            }
        }
    }

    pub async fn server_streaming<Req, Resp>(
        &self,
        rpc_path: &'static str,
        body: Req,
        timeout: Duration,
    ) -> Result<tonic::Streaming<Resp>, Status>
    where
        Req: Message + Default + Clone + 'static,
        Resp: Message + Default + 'static,
    {
        let mut auth_refreshed = false;
        let mut retry_attempt: u32 = 0;

        loop {
            let jwt = self.get_auth_jwt(false).await?;
            let plane = self
                .get_plane()
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;

            let mut grpc = tonic::client::Grpc::new(plane.channel.clone())
                .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
                .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
            if let Err(err) = grpc.ready().await {
                if retry_attempt < MAX_RETRY_ATTEMPTS {
                    retry_attempt += 1;
                    let _ = self.switch_to_fallback_if_available().await;
                    tokio::time::sleep(Duration::from_millis(150 * u64::from(retry_attempt))).await;
                    continue;
                }
                return Err(Status::unavailable(format!(
                    "Modal channel not ready: {err}"
                )));
            }

            let mut req = Request::new(body.clone());
            self.apply_base_headers(&mut req, &plane.host)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            if let Ok(val) = MetadataValue::try_from(jwt.as_str()) {
                req.metadata_mut().insert("x-modal-auth-token", val);
            }
            req.set_timeout(timeout);

            let path = PathAndQuery::from_static(rpc_path);
            let codec: ProstCodec<Req, Resp> = ProstCodec::default();
            match grpc.server_streaming(req, path, codec).await {
                Ok(resp) => return Ok(resp.into_inner()),
                Err(status) if status.code() == Code::Unauthenticated && !auth_refreshed => {
                    auth_refreshed = true;
                    *self.auth_jwt.lock().await = None;
                    let _ = self.get_auth_jwt(true).await?;
                    continue;
                }
                Err(status)
                    if status.code() == Code::Unavailable && retry_attempt < MAX_RETRY_ATTEMPTS =>
                {
                    retry_attempt += 1;
                    if retry_attempt == 1 {
                        let _ = self.switch_to_fallback_if_available().await;
                    }
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << (retry_attempt - 1))))
                        .await;
                    continue;
                }
                Err(status) => return Err(status),
            }
        }
    }

    // -----------------------------------------------------------------------
    // High-level Modal control-plane RPCs
    // -----------------------------------------------------------------------

    pub async fn build_image(&self, req: BuildImageReq<'_>) -> Result<String, ProviderError> {
        let BuildImageReq {
            app_id,
            builder_version,
            image,
            force_build,
            ignore_cache,
            build_timeout,
            build_timeout_env,
        } = req;
        let resp: ImageGetOrCreateResponse = self
            .unary(
                "/modal.client.ModalClient/ImageGetOrCreate",
                ImageGetOrCreateRequest {
                    image: Some(image),
                    app_id: app_id.to_string(),
                    force_build,
                    namespace: DEPLOYMENT_NAMESPACE_WORKSPACE,
                    builder_version: builder_version.to_string(),
                    ignore_cache,
                },
                Some(self.rpc_timeout.max(Duration::from_secs(60))),
            )
            .await
            .map_err(|s| {
                ProviderError::ImageBuild(format!(
                    "Modal ImageGetOrCreate failed: {}",
                    self.redact(&s.to_string())
                ))
            })?;

        let image_id = resp.image_id.clone();
        if let Some(res) = resp.result {
            if res.status == GENERIC_STATUS_SUCCESS {
                return Ok(image_id);
            }
            return Err(ProviderError::ImageBuild(format!(
                "Modal Image build failed (status={}, exit={}): {}",
                res.status,
                res.exitcode,
                self.redact(format!("{} {}", res.exception, res.traceback).trim())
            )));
        }

        let mut logs = String::new();
        let mut last_entry_id = String::new();
        let mut transient_errs: u32 = 0;
        let deadline = Instant::now() + build_timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(ProviderError::Timeout {
                    limit: "modal_build",
                    timeout_secs: build_timeout.as_secs().max(1),
                    env_var: build_timeout_env,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let chunk_secs = remaining.as_secs_f32().clamp(1.0, 55.0);
            let mut stream: tonic::Streaming<ImageJoinStreamingResponse> = match self
                .server_streaming(
                    "/modal.client.ModalClient/ImageJoinStreaming",
                    ImageJoinStreamingRequest {
                        image_id: image_id.clone(),
                        timeout: chunk_secs,
                        last_entry_id: last_entry_id.clone(),
                        include_logs_for_finished: false,
                    },
                    Duration::from_secs((chunk_secs as u64).saturating_add(30)),
                )
                .await
            {
                Ok(s) => s,
                Err(st)
                    if matches!(st.code(), Code::Unavailable | Code::DeadlineExceeded)
                        && transient_errs < MAX_RETRY_ATTEMPTS =>
                {
                    transient_errs += 1;
                    tokio::time::sleep(Duration::from_millis(200 * (1u64 << (transient_errs - 1))))
                        .await;
                    continue;
                }
                Err(s) => {
                    return Err(ProviderError::ImageBuild(format!(
                        "Modal ImageJoinStreaming failed: {}",
                        self.redact(&s.to_string())
                    )));
                }
            };

            while let Some(item) = stream.next().await {
                let msg = match item {
                    Ok(m) => {
                        transient_errs = 0;
                        m
                    }
                    Err(st) if st.code() == Code::DeadlineExceeded => break,
                    Err(st)
                        if matches!(st.code(), Code::Unavailable | Code::Unauthenticated)
                            && transient_errs < MAX_RETRY_ATTEMPTS =>
                    {
                        transient_errs += 1;
                        if st.code() == Code::Unauthenticated {
                            *self.auth_jwt.lock().await = None;
                        } else {
                            let _ = self.switch_to_fallback_if_available().await;
                        }
                        tokio::time::sleep(Duration::from_millis(
                            200 * (1u64 << (transient_errs - 1)),
                        ))
                        .await;
                        break;
                    }
                    Err(st) => {
                        return Err(ProviderError::ImageBuild(format!(
                            "Modal ImageJoinStreaming stream error: {}",
                            self.redact(&st.to_string())
                        )));
                    }
                };
                if !msg.entry_id.is_empty() {
                    last_entry_id = msg.entry_id;
                }
                for tl in msg.task_logs {
                    logs.push_str(&tl.data);
                    if logs.len() > MAX_BUILD_LOG_TAIL_BYTES {
                        let cut = logs.len() - MAX_BUILD_LOG_TAIL_BYTES;
                        let boundary = logs
                            .char_indices()
                            .find(|(idx, _)| *idx >= cut)
                            .map(|(idx, _)| idx)
                            .unwrap_or(logs.len());
                        logs.drain(..boundary);
                    }
                }
                if let Some(res) = msg.result {
                    if res.status == GENERIC_STATUS_SUCCESS {
                        return Ok(image_id);
                    }
                    let tail = self.redact(logs.trim());
                    let detail = self.redact(format!("{} {}", res.exception, res.traceback).trim());
                    return Err(ProviderError::ImageBuild(format!(
                        "Modal Image build failed (status={}, exit={}): {detail}{}",
                        res.status,
                        res.exitcode,
                        if tail.is_empty() {
                            String::new()
                        } else {
                            format!("\nBuild log tail:\n{tail}")
                        }
                    )));
                }
                if msg.eof {
                    break;
                }
            }
        }
    }

    pub async fn image_list_tags_all(
        &self,
        environment_name: &str,
        tag_prefix: &str,
        image_id: &str,
    ) -> Result<Vec<ImageListTagsItem>, Status> {
        let mut all = Vec::new();
        let mut page_token = String::new();
        loop {
            let resp: ImageListTagsResponse = self
                .unary(
                    "/modal.client.ModalClient/ImageListTags",
                    ImageListTagsRequest {
                        environment_name: environment_name.to_string(),
                        tag_prefix: tag_prefix.to_string(),
                        max_objects: 100,
                        page_token: page_token.clone(),
                        image_id: image_id.to_string(),
                    },
                    None,
                )
                .await?;
            all.extend(resp.items);
            if resp.next_page_token.is_empty() || resp.next_page_token == page_token {
                break;
            }
            page_token = resp.next_page_token;
        }
        Ok(all)
    }

    pub async fn sandbox_terminate(&self, modal_sandbox_id: &str) -> Result<(), Status> {
        let rpc = if is_v1_sandbox_id(modal_sandbox_id) {
            "/modal.client.ModalClient/SandboxTerminate"
        } else {
            "/modal.client.ModalClient/SandboxTerminateV2"
        };
        let _: SandboxTerminateResponse = self
            .unary(
                rpc,
                SandboxTerminateRequest {
                    sandbox_id: modal_sandbox_id.to_string(),
                },
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn sandbox_tags_get(
        &self,
        modal_sandbox_id: &str,
    ) -> Result<Vec<SandboxTag>, Status> {
        let rpc = if is_v1_sandbox_id(modal_sandbox_id) {
            "/modal.client.ModalClient/SandboxTagsGet"
        } else {
            "/modal.client.ModalClient/SandboxTagsGetV2"
        };
        let resp: SandboxTagsGetResponse = self
            .unary(
                rpc,
                SandboxTagsGetRequest {
                    sandbox_id: modal_sandbox_id.to_string(),
                },
                None,
            )
            .await?;
        Ok(resp.tags)
    }

    pub async fn get_command_router_access(
        &self,
        modal_sandbox_id: &str,
        known_task_id: Option<&str>,
    ) -> Result<(String, String, String), Status> {
        if is_v1_sandbox_id(modal_sandbox_id) {
            let task_id = match known_task_id {
                Some(t) if !t.is_empty() => t.to_string(),
                _ => {
                    let tid_resp: SandboxGetTaskIdResponse = self
                        .unary(
                            "/modal.client.ModalClient/SandboxGetTaskId",
                            SandboxGetTaskIdRequest {
                                sandbox_id: modal_sandbox_id.to_string(),
                                timeout: Some(60.0),
                                wait_until_ready: true,
                            },
                            Some(Duration::from_secs(75)),
                        )
                        .await?;
                    tid_resp.task_id.ok_or_else(|| {
                        Status::failed_precondition(
                            "Modal V1 Sandbox exited before a task was scheduled",
                        )
                    })?
                }
            };
            let resp: TaskGetCommandRouterAccessResponse = self
                .unary(
                    "/modal.client.ModalClient/TaskGetCommandRouterAccess",
                    TaskGetCommandRouterAccessRequest {
                        task_id: task_id.clone(),
                    },
                    None,
                )
                .await?;
            Ok((resp.url, resp.jwt, task_id))
        } else {
            let task_id = match known_task_id {
                Some(t) if !t.is_empty() => t.to_string(),
                _ => {
                    let tid_resp: SandboxGetTaskIdResponse = self
                        .unary(
                            "/modal.client.ModalClient/SandboxGetTaskIdV2",
                            SandboxGetTaskIdRequest {
                                sandbox_id: modal_sandbox_id.to_string(),
                                timeout: Some(60.0),
                                wait_until_ready: false,
                            },
                            Some(Duration::from_secs(75)),
                        )
                        .await?;
                    tid_resp.task_id.unwrap_or_default()
                }
            };
            let resp: SandboxGetCommandRouterAccessResponse = self
                .unary(
                    "/modal.client.ModalClient/SandboxGetCommandRouterAccess",
                    SandboxGetCommandRouterAccessRequest {
                        sandbox_id: modal_sandbox_id.to_string(),
                    },
                    None,
                )
                .await?;
            Ok((resp.url, resp.jwt, task_id))
        }
    }

    // -----------------------------------------------------------------------
    // Unmounted Modal Volume v2 file operations
    // -----------------------------------------------------------------------

    pub async fn volume_list_files(
        &self,
        volume_id: &str,
        path: &str,
    ) -> Result<Vec<FileEntry>, Status> {
        let mut stream: tonic::Streaming<VolumeListFiles2Response> = self
            .server_streaming(
                "/modal.client.ModalClient/VolumeListFiles2",
                VolumeListFiles2Request {
                    volume_id: volume_id.to_string(),
                    path: path.to_string(),
                    max_entries: None,
                    recursive: false,
                },
                self.rpc_timeout,
            )
            .await?;
        let mut entries = Vec::new();
        while let Some(item) = stream.next().await {
            let msg = item?;
            entries.extend(msg.entries);
        }
        Ok(entries)
    }

    pub async fn volume_get_file(
        &self,
        volume_id: &str,
        path: &str,
    ) -> Result<Vec<u8>, ProviderError> {
        let resp: VolumeGetFile2Response = self
            .unary(
                "/modal.client.ModalClient/VolumeGetFile2",
                VolumeGetFile2Request {
                    volume_id: volume_id.to_string(),
                    path: path.to_string(),
                    start: 0,
                    len: 0,
                    client_pads_blocks: false,
                },
                None,
            )
            .await
            .map_err(|st| map_volume_grpc_err(st, path, |s| self.redact(s)))?;

        let mut out = Vec::with_capacity(
            usize::try_from(resp.size)
                .unwrap_or(0)
                .min(16 * 1024 * 1024),
        );
        for url in resp.get_urls {
            let get_resp = self.http.get(&url).send().await.map_err(|err| {
                ProviderError::Transport(format!(
                    "Modal Volume HTTP GET failed: {}",
                    self.redact(&err.to_string())
                ))
            })?;
            if !get_resp.status().is_success() {
                return Err(ProviderError::Transport(format!(
                    "Modal Volume HTTP GET returned HTTP {}",
                    get_resp.status().as_u16()
                )));
            }
            let bytes = get_resp.bytes().await.map_err(|err| {
                ProviderError::Transport(format!(
                    "Modal Volume HTTP GET body failed: {}",
                    self.redact(&err.to_string())
                ))
            })?;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    pub async fn volume_put_file(
        &self,
        volume_id: &str,
        path: &str,
        data: &[u8],
    ) -> Result<(), ProviderError> {
        let raw_blocks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(VOLUME_BLOCK_BYTES).collect()
        };
        let mut blocks: Vec<VolumePutBlock> = raw_blocks
            .iter()
            .map(|chunk| {
                let mut h = Sha256::new();
                h.update(chunk);
                VolumePutBlock {
                    contents_sha256: h.finalize().to_vec(),
                    put_response: None,
                }
            })
            .collect();

        let resp1: VolumePutFiles2Response = self
            .unary(
                "/modal.client.ModalClient/VolumePutFiles2",
                VolumePutFiles2Request {
                    volume_id: volume_id.to_string(),
                    files: vec![VolumePutFile {
                        path: path.to_string(),
                        size: data.len() as u64,
                        blocks: blocks.clone(),
                        mode: Some(0o644),
                    }],
                    disallow_overwrite_existing_files: false,
                },
                None,
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal VolumePutFiles2 (prepare) failed: {}",
                    self.redact(&st.to_string())
                ))
            })?;

        if resp1.missing_blocks.is_empty() {
            return Ok(());
        }

        for mb in resp1.missing_blocks {
            let idx = mb.block_index as usize;
            let chunk = raw_blocks
                .get(idx)
                .ok_or_else(|| {
                    ProviderError::Transport(format!(
                        "Modal VolumePutFiles2 returned out-of-range block_index {idx}"
                    ))
                })?
                .to_vec();
            let put_resp = self
                .http
                .put(&mb.put_url)
                .body(chunk)
                .send()
                .await
                .map_err(|err| {
                    ProviderError::Transport(format!(
                        "Modal Volume HTTP PUT failed: {}",
                        self.redact(&err.to_string())
                    ))
                })?;
            if !put_resp.status().is_success() {
                return Err(ProviderError::Transport(format!(
                    "Modal Volume HTTP PUT returned HTTP {}",
                    put_resp.status().as_u16()
                )));
            }
            let body_bytes = put_resp
                .bytes()
                .await
                .map_err(|err| {
                    ProviderError::Transport(format!(
                        "Modal Volume HTTP PUT body failed: {}",
                        self.redact(&err.to_string())
                    ))
                })?
                .to_vec();
            blocks[idx].put_response = Some(body_bytes);
        }

        let resp2: VolumePutFiles2Response = self
            .unary(
                "/modal.client.ModalClient/VolumePutFiles2",
                VolumePutFiles2Request {
                    volume_id: volume_id.to_string(),
                    files: vec![VolumePutFile {
                        path: path.to_string(),
                        size: data.len() as u64,
                        blocks,
                        mode: Some(0o644),
                    }],
                    disallow_overwrite_existing_files: false,
                },
                None,
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal VolumePutFiles2 (commit) failed: {}",
                    self.redact(&st.to_string())
                ))
            })?;
        if !resp2.missing_blocks.is_empty() {
            return Err(ProviderError::Transport(format!(
                "Modal VolumePutFiles2 still reported {} missing block(s) after upload",
                resp2.missing_blocks.len()
            )));
        }
        Ok(())
    }

    pub async fn volume_remove_file(&self, volume_id: &str, path: &str) -> Result<(), Status> {
        let _: Empty = self
            .unary(
                "/modal.client.ModalClient/VolumeRemoveFile2",
                VolumeRemoveFile2Request {
                    volume_id: volume_id.to_string(),
                    path: path.to_string(),
                    recursive: false,
                },
                None,
            )
            .await?;
        Ok(())
    }
}

fn map_volume_grpc_err<F: FnOnce(&str) -> String>(
    st: Status,
    path: &str,
    redact: F,
) -> ProviderError {
    if st.code() == Code::NotFound {
        ProviderError::SandboxNotFound(path.to_string())
    } else {
        ProviderError::Transport(format!(
            "Modal VolumeGetFile2 failed: {}",
            redact(&st.to_string())
        ))
    }
}

// ---------------------------------------------------------------------------
// Per-task Task Command Router (TCR) data-plane client
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TcrClient {
    channel: Channel,
    jwt: Arc<Mutex<CachedJwt>>,
    control: Arc<ModalControlClient>,
    pub modal_sandbox_id: String,
    pub task_id: String,
}

/// Full-duplex worker stream over `tokio::io::DuplexStream` that surfaces terminal
/// [`TcrStdinError`] diagnostics instead of silent EOF or bare `BrokenPipe` when the
/// background TCR stdin task fails.
#[derive(Debug)]
pub struct TcrWorkerStream {
    inner: DuplexStream,
    terminal_stdin_error: Arc<StdMutex<Option<String>>>,
}

impl TcrWorkerStream {
    fn new(inner: DuplexStream, terminal_stdin_error: Arc<StdMutex<Option<String>>>) -> Self {
        Self {
            inner,
            terminal_stdin_error,
        }
    }

    fn terminal_error(&self) -> Option<std::io::Error> {
        self.terminal_stdin_error
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
            .map(std::io::Error::other)
    }
}

impl AsyncRead for TcrWorkerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let had_capacity = buf.remaining() > 0;
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if had_capacity
                    && buf.filled().len() == before
                    && let Some(err) = self.terminal_error()
                {
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if let Some(term) = self.terminal_error() {
                    return Poll::Ready(Err(term));
                }
                Poll::Ready(Err(err))
            }
            other => other,
        }
    }
}

impl AsyncWrite for TcrWorkerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if let Some(term) = self.terminal_error() {
                    return Poll::Ready(Err(term));
                }
                Poll::Ready(Err(err))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if let Some(term) = self.terminal_error() {
                    return Poll::Ready(Err(term));
                }
                Poll::Ready(Err(err))
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if let Some(term) = self.terminal_error() {
                    return Poll::Ready(Err(term));
                }
                Poll::Ready(Err(err))
            }
            other => other,
        }
    }
}

/// Outcome of opening an interactive worker exec stream with an expected readiness marker.
pub enum WorkerDuplexOutcome {
    Ready(TcrWorkerStream),
    ExitedBeforeReady { exit_code: i32, stderr: String },
}

impl TcrClient {
    pub async fn connect(
        url: &str,
        jwt: String,
        modal_sandbox_id: String,
        task_id: String,
        control: Arc<ModalControlClient>,
    ) -> Result<Self, ProviderError> {
        let channel = ModalControlClient::connect_endpoint(url).await?;
        Ok(Self {
            channel,
            jwt: Arc::new(Mutex::new(CachedJwt::from_tcr_token(jwt, 30))),
            control,
            modal_sandbox_id,
            task_id,
        })
    }

    async fn bearer_header(
        &self,
        force_refresh: bool,
    ) -> Result<MetadataValue<tonic::metadata::Ascii>, Status> {
        let need_refresh = {
            let guard = self.jwt.lock().await;
            force_refresh || guard.needs_refresh()
        };
        if need_refresh {
            let (_, new_jwt, _) = self
                .control
                .get_command_router_access(&self.modal_sandbox_id, Some(&self.task_id))
                .await?;
            *self.jwt.lock().await = CachedJwt::from_tcr_token(new_jwt, 30);
        }
        let tok = self.jwt.lock().await.token.clone();
        MetadataValue::try_from(format!("Bearer {tok}"))
            .map_err(|_| Status::invalid_argument("invalid TCR JWT metadata"))
    }

    pub async fn unary<Req, Resp>(
        &self,
        rpc_path: &'static str,
        body: Req,
        timeout: Duration,
    ) -> Result<Resp, Status>
    where
        Req: Message + Default + Clone + 'static,
        Resp: Message + Default + 'static,
    {
        let mut refreshed = false;
        loop {
            let auth = self.bearer_header(refreshed).await?;
            let mut grpc = tonic::client::Grpc::new(self.channel.clone())
                .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
                .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
            grpc.ready()
                .await
                .map_err(|e| Status::unavailable(format!("TCR channel not ready: {e}")))?;

            let mut req = Request::new(body.clone());
            req.metadata_mut().insert("authorization", auth);
            req.set_timeout(timeout);
            let path = PathAndQuery::from_static(rpc_path);
            let codec: ProstCodec<Req, Resp> = ProstCodec::default();
            match grpc.unary(req, path, codec).await {
                Ok(resp) => return Ok(resp.into_inner()),
                Err(st) if st.code() == Code::Unauthenticated && !refreshed => {
                    refreshed = true;
                    continue;
                }
                Err(st) => return Err(st),
            }
        }
    }

    pub async fn server_streaming<Req, Resp>(
        &self,
        rpc_path: &'static str,
        body: Req,
    ) -> Result<tonic::Streaming<Resp>, Status>
    where
        Req: Message + Default + Clone + 'static,
        Resp: Message + Default + 'static,
    {
        let mut refreshed = false;
        loop {
            let auth = self.bearer_header(refreshed).await?;
            let mut grpc = tonic::client::Grpc::new(self.channel.clone())
                .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
                .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
            grpc.ready()
                .await
                .map_err(|e| Status::unavailable(format!("TCR channel not ready: {e}")))?;

            let mut req = Request::new(body.clone());
            req.metadata_mut().insert("authorization", auth);
            let path = PathAndQuery::from_static(rpc_path);
            let codec: ProstCodec<Req, Resp> = ProstCodec::default();
            match grpc.server_streaming(req, path, codec).await {
                Ok(resp) => return Ok(resp.into_inner()),
                Err(st) if st.code() == Code::Unauthenticated && !refreshed => {
                    refreshed = true;
                    continue;
                }
                Err(st) => return Err(st),
            }
        }
    }

    async fn open_stdin_stream(
        &self,
        exec_id: &str,
        offset: u64,
        force_refresh: bool,
    ) -> Result<
        (
            mpsc::Sender<TaskExecStdinWriteStreamRequest>,
            tokio::task::JoinHandle<Result<TaskExecStdinWriteStreamResponse, Status>>,
        ),
        Status,
    > {
        let auth = self.bearer_header(force_refresh).await?;
        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MSG_BYTES)
            .max_encoding_message_size(MAX_GRPC_MSG_BYTES);
        grpc.ready()
            .await
            .map_err(|e| Status::unavailable(format!("TCR channel not ready: {e}")))?;

        let (tx, rx) = mpsc::channel::<TaskExecStdinWriteStreamRequest>(8);
        tx.send(TaskExecStdinWriteStreamRequest {
            payload: Some(StdinStreamPayload::Start(TaskExecStdinWriteStreamStart {
                task_id: self.task_id.clone(),
                exec_id: exec_id.to_string(),
                offset,
            })),
        })
        .await
        .map_err(|_| Status::internal("failed queuing TCR stdin stream start"))?;

        let mut req = Request::new(MpscStream(rx));
        req.metadata_mut().insert("authorization", auth);
        let path = PathAndQuery::from_static(
            "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWriteStream",
        );
        let codec: ProstCodec<TaskExecStdinWriteStreamRequest, TaskExecStdinWriteStreamResponse> =
            ProstCodec::default();
        let handle = tokio::spawn(async move {
            grpc.client_streaming(req, path, codec)
                .await
                .map(|r| r.into_inner())
        });
        Ok((tx, handle))
    }

    pub async fn wait_until_ready(&self, timeout: Duration) -> Result<(), ProviderError> {
        let secs = timeout.as_secs_f32().clamp(1.0, 180.0);
        let _: SandboxWaitUntilReadyTcrResponse = self
            .unary(
                "/modal.task_command_router.TaskCommandRouter/SandboxWaitUntilReady",
                SandboxWaitUntilReadyTcrRequest {
                    task_id: self.task_id.clone(),
                    timeout: secs,
                },
                timeout + Duration::from_secs(10),
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal SandboxWaitUntilReady failed: {}",
                    self.control.redact(&st.to_string())
                ))
            })?;
        Ok(())
    }

    pub async fn snapshot_filesystem(
        &self,
        ttl_seconds: i64,
        timeout: Duration,
        timeout_env: &'static str,
    ) -> Result<String, ProviderError> {
        let resp: TaskSnapshotFilesystemResponse = self
            .unary(
                "/modal.task_command_router.TaskCommandRouter/TaskSnapshotFilesystem",
                TaskSnapshotFilesystemRequest {
                    task_id: self.task_id.clone(),
                    snapshot_id: gen_uuid_v4(),
                    ttl_seconds: Some(ttl_seconds),
                },
                timeout,
            )
            .await
            .map_err(|st| {
                if st.code() == Code::DeadlineExceeded {
                    ProviderError::Timeout {
                        limit: "modal_snapshot",
                        timeout_secs: timeout.as_secs().max(1),
                        env_var: timeout_env,
                    }
                } else {
                    ProviderError::Transport(format!(
                        "Modal TaskSnapshotFilesystem failed: {}",
                        self.control.redact(&st.to_string())
                    ))
                }
            })?;
        Ok(resp.image_id)
    }

    /// Execute a command inside the Sandbox and capture `(exit_code, stdout, stderr)`.
    pub async fn exec_capture(
        &self,
        args: Vec<String>,
        stdin_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), ProviderError> {
        let exec_id = gen_uuid_v4();
        let timeout_secs = Some(timeout.as_secs().clamp(1, u32::MAX as u64) as u32);
        let _: TaskExecStartResponse = self
            .unary(
                "/modal.task_command_router.TaskCommandRouter/TaskExecStart",
                TaskExecStartRequest {
                    task_id: self.task_id.clone(),
                    exec_id: exec_id.clone(),
                    command_args: args,
                    stdout_config: TASK_EXEC_STDOUT_PIPE,
                    stderr_config: TASK_EXEC_STDERR_PIPE,
                    timeout_secs,
                    workdir: None,
                },
                timeout + Duration::from_secs(10),
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal TaskExecStart failed: {}",
                    self.control.redact(&st.to_string())
                ))
            })?;

        let tcr_out = self.clone();
        let eid_out = exec_id.clone();
        let stdout_task = AbortOnDrop::new(tokio::spawn(async move {
            read_stdio_to_end(&tcr_out, &eid_out, TASK_EXEC_FD_STDOUT).await
        }));

        let tcr_err = self.clone();
        let eid_err = exec_id.clone();
        let stderr_task = AbortOnDrop::new(tokio::spawn(async move {
            read_stdio_to_end(&tcr_err, &eid_err, TASK_EXEC_FD_STDERR).await
        }));

        if let Some(bytes) = stdin_data {
            let mut refreshed = false;
            loop {
                let (tx, handle) = self
                    .open_stdin_stream(&exec_id, 0, refreshed)
                    .await
                    .map_err(|st| {
                        ProviderError::Transport(format!(
                            "Modal TaskExecStdinWriteStream failed: {}",
                            self.control.redact(&st.to_string())
                        ))
                    })?;
                let handle_guard = AbortOnDrop::new(handle);
                let mut send_failed = false;
                for chunk in bytes.chunks(DUPLEX_BUF_BYTES) {
                    if tx
                        .send(TaskExecStdinWriteStreamRequest {
                            payload: Some(StdinStreamPayload::Data(chunk.to_vec())),
                        })
                        .await
                        .is_err()
                    {
                        send_failed = true;
                        break;
                    }
                }
                if !send_failed
                    && tx
                        .send(TaskExecStdinWriteStreamRequest {
                            payload: Some(StdinStreamPayload::End(TaskExecStdinWriteStreamEnd {})),
                        })
                        .await
                        .is_err()
                {
                    send_failed = true;
                }
                drop(tx);
                let handle = handle_guard.disarm();
                match handle.await {
                    Ok(Ok(_)) if !send_failed => break,
                    Ok(Err(st)) if st.code() == Code::Unauthenticated && !refreshed => {
                        refreshed = true;
                        continue;
                    }
                    Ok(Err(st)) => {
                        return Err(ProviderError::Transport(format!(
                            "Modal TCR stdin stream error: {}",
                            self.control.redact(&st.to_string())
                        )));
                    }
                    Ok(Ok(_)) => {
                        return Err(ProviderError::Transport(
                            "Modal TCR stdin stream closed unexpectedly".into(),
                        ));
                    }
                    Err(e) => {
                        return Err(ProviderError::Transport(format!(
                            "Modal TCR stdin join failed: {e}"
                        )));
                    }
                }
            }
        } else {
            let _: TaskExecStdinWriteResponse = self
                .unary(
                    "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWrite",
                    TaskExecStdinWriteRequest {
                        task_id: self.task_id.clone(),
                        exec_id: exec_id.clone(),
                        offset: 0,
                        data: Vec::new(),
                        eof: true,
                    },
                    timeout,
                )
                .await
                .map_err(|st| {
                    ProviderError::Transport(format!(
                        "Modal TaskExecStdinWrite(eof) failed: {}",
                        self.control.redact(&st.to_string())
                    ))
                })?;
        }

        let wait: TaskExecWaitResponse = self
            .unary(
                "/modal.task_command_router.TaskCommandRouter/TaskExecWait",
                TaskExecWaitRequest {
                    task_id: self.task_id.clone(),
                    exec_id: exec_id.clone(),
                },
                timeout + Duration::from_secs(15),
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal TaskExecWait failed: {}",
                    self.control.redact(&st.to_string())
                ))
            })?;

        let mut stdout_handle = stdout_task.disarm();
        let stdout = match tokio::time::timeout(Duration::from_secs(10), &mut stdout_handle).await {
            Ok(joined) => joined
                .map_err(|e| ProviderError::Transport(format!("Modal stdout task failed: {e}")))?
                .map_err(|st| {
                    ProviderError::Transport(format!(
                        "Modal stdout stream failed: {}",
                        self.control.redact(&st.to_string())
                    ))
                })?,
            Err(_) => {
                stdout_handle.abort();
                return Err(ProviderError::Transport(
                    "Modal stdout stream timed out waiting for EOF after TaskExecWait".into(),
                ));
            }
        };
        let mut stderr_handle = stderr_task.disarm();
        let stderr = match tokio::time::timeout(Duration::from_secs(10), &mut stderr_handle).await {
            Ok(joined) => joined
                .map_err(|e| ProviderError::Transport(format!("Modal stderr task failed: {e}")))?
                .map_err(|st| {
                    ProviderError::Transport(format!(
                        "Modal stderr stream failed: {}",
                        self.control.redact(&st.to_string())
                    ))
                })?,
            Err(_) => {
                stderr_handle.abort();
                return Err(ProviderError::Transport(
                    "Modal stderr stream timed out waiting for EOF after TaskExecWait".into(),
                ));
            }
        };

        let code = match wait.exit_status {
            Some(ExecExitStatus::Code(c)) => c,
            Some(ExecExitStatus::Signal(sig)) => 128 + sig,
            None => -1,
        };
        Ok((code, stdout, stderr))
    }

    /// Open a full-duplex `DuplexStream` bridged to an interactive TCR `exec` process
    /// running `offrigd worker`.
    ///
    /// Waits for `ready_marker` (e.g. `b"OFFRIG_STREAM_GO\n"`) inside the stdout task and
    /// immediately forwards any subsequent bytes (such as `offrigd`'s `ServerHello`) without
    /// losing a single byte. If the process exits before emitting `ready_marker` (such as
    /// exit `42` on cold/mismatched worker), returns [`WorkerDuplexOutcome::ExitedBeforeReady`].
    pub async fn open_worker_duplex(
        &self,
        args: Vec<String>,
        ready_marker: &'static [u8],
        stdin_mode: TcrStdinMode,
        startup_timeout: Duration,
    ) -> Result<WorkerDuplexOutcome, ProviderError> {
        let exec_id = gen_uuid_v4();
        let _: TaskExecStartResponse = self
            .unary(
                "/modal.task_command_router.TaskCommandRouter/TaskExecStart",
                TaskExecStartRequest {
                    task_id: self.task_id.clone(),
                    exec_id: exec_id.clone(),
                    command_args: args,
                    stdout_config: TASK_EXEC_STDOUT_PIPE,
                    stderr_config: TASK_EXEC_STDERR_PIPE,
                    timeout_secs: None,
                    workdir: Some("/workspace".to_string()),
                },
                startup_timeout,
            )
            .await
            .map_err(|st| {
                ProviderError::Transport(format!(
                    "Modal worker TaskExecStart failed: {}",
                    self.control.redact(&st.to_string())
                ))
            })?;

        let (client_end, bridge_end) = tokio::io::duplex(DUPLEX_BUF_BYTES);
        let (bridge_reader, mut bridge_writer) = tokio::io::split(bridge_end);
        let stderr_ring = Arc::new(StdMutex::new(VecDeque::<u8>::new()));
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

        // Bounded 8 KiB stderr collector.
        let tcr_err = self.clone();
        let eid_err = exec_id.clone();
        let err_ring_clone = Arc::clone(&stderr_ring);
        let mut err_handle = tokio::spawn(async move {
            let mut offset = 0u64;
            let mut errs = 0u32;
            loop {
                let res = tcr_err
                    .server_streaming::<_, TaskExecStdioReadResponse>(
                        "/modal.task_command_router.TaskCommandRouter/TaskExecStdioRead",
                        TaskExecStdioReadRequest {
                            task_id: tcr_err.task_id.clone(),
                            exec_id: eid_err.clone(),
                            offset,
                            file_descriptor: TASK_EXEC_FD_STDERR,
                        },
                    )
                    .await;
                let mut stream = match res {
                    Ok(s) => s,
                    Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                        errs += 1;
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(errs))).await;
                        continue;
                    }
                    Err(_) => break,
                };
                let mut clean_eof = true;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(msg) => {
                            if !msg.data.is_empty() {
                                offset += msg.data.len() as u64;
                                errs = 0;
                                if let Ok(mut g) = err_ring_clone.lock() {
                                    for b in msg.data {
                                        if g.len() >= STDERR_RING_BYTES {
                                            g.pop_front();
                                        }
                                        g.push_back(b);
                                    }
                                }
                            }
                        }
                        Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                            errs += 1;
                            clean_eof = false;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            break;
                        }
                        Err(_) => return,
                    }
                }
                if clean_eof {
                    break;
                }
            }
        });

        // Stdout bridge task: strips `ready_marker` cleanly and resumes on offset across
        // transient disconnects or TCR JWT refreshes.
        let tcr_out = self.clone();
        let eid_out = exec_id.clone();
        let out_handle = tokio::spawn(async move {
            let mut offset = 0u64;
            let mut errs = 0u32;
            let mut ready_tx = Some(ready_tx);
            let mut preamble = Vec::<u8>::new();
            let mut marker_passed = false;

            loop {
                let res = tcr_out
                    .server_streaming::<_, TaskExecStdioReadResponse>(
                        "/modal.task_command_router.TaskCommandRouter/TaskExecStdioRead",
                        TaskExecStdioReadRequest {
                            task_id: tcr_out.task_id.clone(),
                            exec_id: eid_out.clone(),
                            offset,
                            file_descriptor: TASK_EXEC_FD_STDOUT,
                        },
                    )
                    .await;
                let mut stream = match res {
                    Ok(s) => s,
                    Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                        errs += 1;
                        tokio::time::sleep(Duration::from_millis(100 * (1u64 << errs.min(4))))
                            .await;
                        continue;
                    }
                    Err(st) => {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Err(st.to_string()));
                        }
                        break;
                    }
                };
                let mut clean_eof = true;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(msg) => {
                            if msg.data.is_empty() {
                                continue;
                            }
                            offset += msg.data.len() as u64;
                            errs = 0;

                            if !marker_passed {
                                preamble.extend_from_slice(&msg.data);
                                if preamble.len() >= ready_marker.len() {
                                    if preamble.starts_with(ready_marker) {
                                        marker_passed = true;
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(Ok(()));
                                        }
                                        let tail = &preamble[ready_marker.len()..];
                                        if !tail.is_empty() {
                                            if bridge_writer.write_all(tail).await.is_err() {
                                                return;
                                            }
                                            let _ = bridge_writer.flush().await;
                                        }
                                        preamble.clear();
                                    } else {
                                        let preview = String::from_utf8_lossy(
                                            &preamble[..preamble.len().min(64)],
                                        )
                                        .into_owned();
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(Err(format!(
                                                "unexpected worker preamble: {preview:?}"
                                            )));
                                        }
                                        return;
                                    }
                                }
                                continue;
                            }

                            if bridge_writer.write_all(&msg.data).await.is_err() {
                                return;
                            }
                            let _ = bridge_writer.flush().await;
                        }
                        Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                            errs += 1;
                            clean_eof = false;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            break;
                        }
                        Err(st) => {
                            if let Some(tx) = ready_tx.take() {
                                let _ = tx.send(Err(st.to_string()));
                            }
                            return;
                        }
                    }
                }
                if clean_eof {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err("eof".to_string()));
                    }
                    let _ = bridge_writer.shutdown().await;
                    break;
                }
            }
        });

        // Wait for `OFFRIG_STREAM_GO\n` (or early exit such as exit 42 on cold/mismatch).
        match tokio::time::timeout(startup_timeout, ready_rx).await {
            Ok(Ok(Ok(()))) => {
                // Spawn stdin writer task now that worker is live!
                let tcr_in = self.clone();
                let eid_in = exec_id.clone();
                let terminal_stdin_error = Arc::new(StdMutex::new(None::<String>));
                let terminal_stdin_error_writer = Arc::clone(&terminal_stdin_error);
                tokio::spawn(async move {
                    let mut bridge_reader = bridge_reader;
                    let result =
                        drive_tcr_stdin(tcr_in.clone(), eid_in, &mut bridge_reader, stdin_mode)
                            .await;
                    if let Err(err) = result {
                        let redacted = tcr_in.control.redact(&err.to_string());
                        if let Ok(mut slot) = terminal_stdin_error_writer.lock() {
                            *slot = Some(redacted);
                        }
                    }
                    out_handle.abort();
                    err_handle.abort();
                    drop(bridge_reader);
                });
                Ok(WorkerDuplexOutcome::Ready(TcrWorkerStream::new(
                    client_end,
                    terminal_stdin_error,
                )))
            }
            Ok(Ok(Err(reason))) => {
                // Process exited or failed before marker; query TaskExecWait for exact exit code.
                let wait_res: Result<TaskExecWaitResponse, Status> = self
                    .unary(
                        "/modal.task_command_router.TaskCommandRouter/TaskExecWait",
                        TaskExecWaitRequest {
                            task_id: self.task_id.clone(),
                            exec_id: exec_id.clone(),
                        },
                        Duration::from_secs(10),
                    )
                    .await;
                let _ = tokio::time::timeout(Duration::from_millis(500), &mut err_handle).await;
                err_handle.abort();
                out_handle.abort();
                let stderr_text = stderr_ring
                    .lock()
                    .map(|g| {
                        let bytes: Vec<u8> = g.iter().copied().collect();
                        String::from_utf8_lossy(&bytes).trim().to_string()
                    })
                    .unwrap_or_default();
                if let Ok(wait) = wait_res {
                    let exit_code = match wait.exit_status {
                        Some(ExecExitStatus::Code(c)) => c,
                        Some(ExecExitStatus::Signal(sig)) => 128 + sig,
                        None => -1,
                    };
                    return Ok(WorkerDuplexOutcome::ExitedBeforeReady {
                        exit_code,
                        stderr: self.control.redact(&stderr_text),
                    });
                }
                Err(ProviderError::WorkerSidecar(format!(
                    "Modal worker stream failed before handshake ({}){}",
                    self.control.redact(&reason),
                    if stderr_text.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", self.control.redact(&stderr_text))
                    }
                )))
            }
            Ok(Err(_)) => {
                out_handle.abort();
                err_handle.abort();
                Err(ProviderError::WorkerSidecar(
                    "Modal worker stdout bridge ended unexpectedly".to_string(),
                ))
            }
            Err(_) => {
                out_handle.abort();
                err_handle.abort();
                Err(ProviderError::Timeout {
                    limit: "modal_sandbox",
                    timeout_secs: startup_timeout.as_secs().max(1),
                    env_var: crate::provider::modal::ENV_MODAL_SANDBOX_TIMEOUT_SECS,
                })
            }
        }
    }
}

async fn read_stdio_to_end(tcr: &TcrClient, exec_id: &str, fd: i32) -> Result<Vec<u8>, Status> {
    let mut buf = Vec::new();
    let mut offset = 0u64;
    let mut errs = 0u32;
    loop {
        let mut stream: tonic::Streaming<TaskExecStdioReadResponse> = match tcr
            .server_streaming(
                "/modal.task_command_router.TaskCommandRouter/TaskExecStdioRead",
                TaskExecStdioReadRequest {
                    task_id: tcr.task_id.clone(),
                    exec_id: exec_id.to_string(),
                    offset,
                    file_descriptor: fd,
                },
            )
            .await
        {
            Ok(s) => s,
            Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                errs += 1;
                tokio::time::sleep(Duration::from_millis(100 * u64::from(errs))).await;
                continue;
            }
            Err(st) => return Err(st),
        };
        let mut clean_eof = true;
        while let Some(item) = stream.next().await {
            match item {
                Ok(msg) => {
                    offset += msg.data.len() as u64;
                    errs = 0;
                    buf.extend_from_slice(&msg.data);
                }
                Err(st) if is_resumable_tcr_code(st.code()) && errs < 5 => {
                    errs += 1;
                    clean_eof = false;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    break;
                }
                Err(st) => return Err(st),
            }
        }
        if clean_eof {
            return Ok(buf);
        }
    }
}

/// Deterministic errors returned by [`ReplayRing`] and [`TcrStdinMachine`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TcrStdinError {
    #[error(
        "Modal TCR stdin replay buffer exhausted: server offset {server_offset} is behind \
         replay window [{replay_base}..{sent_offset}] \
         (limit: STDIN_REPLAY_RING_BYTES = {ring_capacity_bytes} bytes, hardcoded constant)"
    )]
    ReplayBufferExhausted {
        server_offset: u64,
        replay_base: u64,
        sent_offset: u64,
        ring_capacity_bytes: usize,
    },

    #[error(
        "Modal TCR stdin server offset {server_offset} exceeds client sent_offset {sent_offset}"
    )]
    ServerOffsetAhead {
        server_offset: u64,
        sent_offset: u64,
    },

    #[error("Modal TCR stdin server offset regressed from {last_observed} to {server_offset}")]
    ServerOffsetRegressed {
        server_offset: u64,
        last_observed: u64,
    },

    #[error(
        "Modal TCR stdin exceeded consecutive replay drop limit: {drops} drops without \
         server offset progress at offset {server_offset}/{sent_offset} \
         (limit: MAX_RETRY_ATTEMPTS = {max_drops}, hardcoded constant)"
    )]
    ReplayDropLimitExceeded {
        drops: u32,
        max_drops: u32,
        server_offset: u64,
        sent_offset: u64,
    },

    #[error(
        "Modal TCR stdin closed remotely at offset {server_offset} while client sent_offset is {sent_offset}"
    )]
    RemoteClosed {
        server_offset: u64,
        sent_offset: u64,
    },

    #[error("Modal TCR stdin status query failed: {message}")]
    StatusQueryFailed { message: String },

    #[error("Modal TCR stdin stream open failed at offset {offset}: {message}")]
    StreamOpenFailed { offset: u64, message: String },

    #[error("Modal TCR stdin local bridge read failed: {message}")]
    LocalReadFailed { message: String },

    #[error(
        "Modal TCR stdin offset overflow while appending {chunk_len} bytes at offset {sent_offset}"
    )]
    OffsetOverflow { sent_offset: u64, chunk_len: usize },

    #[error("Modal TCR stdin invalid transition: event `{event}` in state `{state}`")]
    InvalidTransition {
        state: &'static str,
        event: &'static str,
    },
}

/// Result of reconciling a server-reported `TaskExecStdinStatus.num_bytes_written` offset
/// against [`ReplayRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServerOffsetSync {
    pub(crate) server_offset: u64,
    pub(crate) unacked_bytes: u64,
    pub(crate) progressed: bool,
}

/// Bounded sliding replay buffer encapsulating TCR stdin offset invariants:
///
/// - `replay_base + buf.len() as u64 == sent_offset`
/// - `buf.len() <= capacity`
/// - `last_observed_server_offset <= sent_offset`
#[derive(Debug, Clone)]
pub(crate) struct ReplayRing {
    capacity: usize,
    sent_offset: u64,
    replay_base: u64,
    last_observed_server_offset: u64,
    buf: VecDeque<u8>,
}

impl ReplayRing {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            sent_offset: 0,
            replay_base: 0,
            last_observed_server_offset: 0,
            buf: VecDeque::new(),
        }
    }

    pub(crate) fn sent_offset(&self) -> u64 {
        self.sent_offset
    }

    #[cfg(test)]
    pub(crate) fn replay_base(&self) -> u64 {
        self.replay_base
    }

    #[cfg(test)]
    pub(crate) fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> Result<(), TcrStdinError> {
        let len_u64 = bytes.len() as u64;
        let new_sent =
            self.sent_offset
                .checked_add(len_u64)
                .ok_or(TcrStdinError::OffsetOverflow {
                    sent_offset: self.sent_offset,
                    chunk_len: bytes.len(),
                })?;

        if self.capacity == 0 {
            self.sent_offset = new_sent;
            self.replay_base = new_sent;
            return Ok(());
        }

        if bytes.len() >= self.capacity {
            self.buf.clear();
            let keep_from = bytes.len() - self.capacity;
            self.buf.extend(&bytes[keep_from..]);
            self.sent_offset = new_sent;
            self.replay_base = new_sent - (self.buf.len() as u64);
        } else {
            let excess = (self.buf.len() + bytes.len()).saturating_sub(self.capacity);
            if excess > 0 {
                self.buf.drain(..excess);
                self.replay_base += excess as u64;
            }
            self.buf.extend(bytes);
            self.sent_offset = new_sent;
        }
        debug_assert_eq!(self.replay_base + (self.buf.len() as u64), self.sent_offset);
        Ok(())
    }

    /// Validate that `server_offset` is monotonic and does not exceed `sent_offset`.
    fn validate_server_bounds(&self, server_offset: u64) -> Result<(), TcrStdinError> {
        if server_offset > self.sent_offset {
            return Err(TcrStdinError::ServerOffsetAhead {
                server_offset,
                sent_offset: self.sent_offset,
            });
        }
        if server_offset < self.last_observed_server_offset {
            return Err(TcrStdinError::ServerOffsetRegressed {
                server_offset,
                last_observed: self.last_observed_server_offset,
            });
        }
        Ok(())
    }

    /// Reconcile a server-reported offset against the sliding replay window and update
    /// `last_observed_server_offset`.
    pub(crate) fn reconcile_server_offset(
        &mut self,
        server_offset: u64,
    ) -> Result<ServerOffsetSync, TcrStdinError> {
        self.validate_server_bounds(server_offset)?;
        if server_offset < self.replay_base {
            return Err(TcrStdinError::ReplayBufferExhausted {
                server_offset,
                replay_base: self.replay_base,
                sent_offset: self.sent_offset,
                ring_capacity_bytes: self.capacity,
            });
        }
        let progressed = server_offset > self.last_observed_server_offset;
        self.last_observed_server_offset = server_offset;
        Ok(ServerOffsetSync {
            server_offset,
            unacked_bytes: self.sent_offset - server_offset,
            progressed,
        })
    }

    /// Extract unacknowledged bytes `[server_offset..sent_offset]` in chunks of `chunk_size`.
    pub(crate) fn replay_chunks_from(
        &self,
        server_offset: u64,
        chunk_size: usize,
    ) -> Result<Vec<Vec<u8>>, TcrStdinError> {
        if server_offset > self.sent_offset {
            return Err(TcrStdinError::ServerOffsetAhead {
                server_offset,
                sent_offset: self.sent_offset,
            });
        }
        if server_offset < self.replay_base {
            return Err(TcrStdinError::ReplayBufferExhausted {
                server_offset,
                replay_base: self.replay_base,
                sent_offset: self.sent_offset,
                ring_capacity_bytes: self.capacity,
            });
        }
        let skip = (server_offset - self.replay_base) as usize;
        if skip >= self.buf.len() {
            return Ok(Vec::new());
        }
        let tail: Vec<u8> = self.buf.iter().skip(skip).copied().collect();
        let step = chunk_size.max(1);
        Ok(tail.chunks(step).map(<[u8]>::to_vec).collect())
    }
}

/// Server-reported stdin progress from `TaskExecStdinStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StdinStatusSnapshot {
    pub(crate) num_bytes_written: u64,
    pub(crate) closed: bool,
}

/// Why [`TcrStdinMachine`] entered [`TcrStdinState::Recovering`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryReason {
    /// Active stream completed (for example Modal's 120s idle `DeadlineExceeded` or a drop).
    StreamEnded,
    /// Writing a frame on the active stream failed.
    WriteFailed,
    /// New local bytes arrived while `IdleClosed`; held outside [`ReplayRing`] until
    /// `TaskExecStdinStatus` validates the server offset against already-sent bytes.
    IdleWakeup { pending_bytes: Vec<u8> },
}

/// Sub-phase within [`TcrStdinState::Recovering`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryPhase {
    AwaitingStatus { reason: RecoveryReason },
    Replaying { server_offset: u64 },
}

/// Sub-phase within [`TcrStdinState::Finishing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishingPhase {
    ClosingActive,
    AwaitingStatus {
        force_refresh: bool,
        count_drop: bool,
    },
    ReplayingAndClosing {
        server_offset: u64,
        force_refresh: bool,
    },
}

/// Explicit lifecycle state of Modal's lazy-reopening TCR stdin stream (`ADR-0018`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TcrStdinState {
    Active,
    IdleClosed {
        force_refresh: bool,
    },
    Recovering {
        force_refresh: bool,
        phase: RecoveryPhase,
    },
    Finishing {
        phase: FinishingPhase,
    },
    Closed,
    Failed(TcrStdinError),
}

/// Failure details from closing an active stream with `End`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActiveEofError {
    pub(crate) force_refresh: bool,
}

/// Failure details from opening a stdin stream and replaying buffered tail bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReopenError {
    OpenFailed {
        resumable: bool,
        force_refresh: bool,
        message: String,
    },
    ReplaySendFailed {
        force_refresh: bool,
    },
}

/// Next I/O action emitted by [`TcrStdinMachine`] for [`drive_tcr_stdin_stream`] to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TcrStdinAction {
    AwaitIo,
    SendData(Vec<u8>),
    QueryStatus,
    ReopenAndReplay {
        offset: u64,
        force_refresh: bool,
        backoff: Option<Duration>,
        replay_chunks: Vec<Vec<u8>>,
    },
    CloseActiveWithEnd,
    ReopenReplayAndEnd {
        offset: u64,
        force_refresh: bool,
        backoff: Option<Duration>,
        replay_chunks: Vec<Vec<u8>>,
    },
    StopClean,
    StopFailed(TcrStdinError),
}

/// Pure, deterministic state machine encapsulating Modal TCR stdin lazy-reopen, replay-ring
/// offsets, consecutive drop ceiling, clean EOF teardown, and terminal failure (`ADR-0018`).
pub(crate) struct TcrStdinMachine {
    state: TcrStdinState,
    ring: ReplayRing,
    consecutive_replay_drops: u32,
    max_consecutive_replay_drops: u32,
    chunk_size: usize,
}

impl TcrStdinMachine {
    pub(crate) fn new_active() -> Self {
        Self::with_limits(
            true,
            false,
            STDIN_REPLAY_RING_BYTES,
            MAX_RETRY_ATTEMPTS,
            STDIN_READ_CHUNK_BYTES,
        )
    }

    pub(crate) fn new_idle_closed(force_refresh: bool) -> Self {
        Self::with_limits(
            false,
            force_refresh,
            STDIN_REPLAY_RING_BYTES,
            MAX_RETRY_ATTEMPTS,
            STDIN_READ_CHUNK_BYTES,
        )
    }

    pub(crate) fn with_limits(
        initial_active: bool,
        initial_force_refresh: bool,
        replay_capacity: usize,
        max_consecutive_replay_drops: u32,
        chunk_size: usize,
    ) -> Self {
        let state = if initial_active {
            TcrStdinState::Active
        } else {
            TcrStdinState::IdleClosed {
                force_refresh: initial_force_refresh,
            }
        };
        Self {
            state,
            ring: ReplayRing::with_capacity(replay_capacity),
            consecutive_replay_drops: 0,
            max_consecutive_replay_drops,
            chunk_size: chunk_size.max(1),
        }
    }

    pub(crate) fn state(&self) -> &TcrStdinState {
        &self.state
    }

    #[cfg(test)]
    pub(crate) fn sent_offset(&self) -> u64 {
        self.ring.sent_offset()
    }

    #[cfg(test)]
    pub(crate) fn consecutive_replay_drops(&self) -> u32 {
        self.consecutive_replay_drops
    }

    fn state_name(&self) -> &'static str {
        match self.state {
            TcrStdinState::Active => "Active",
            TcrStdinState::IdleClosed { .. } => "IdleClosed",
            TcrStdinState::Recovering { .. } => "Recovering",
            TcrStdinState::Finishing { .. } => "Finishing",
            TcrStdinState::Closed => "Closed",
            TcrStdinState::Failed(_) => "Failed",
        }
    }

    fn fail(&mut self, err: TcrStdinError) -> TcrStdinAction {
        self.state = TcrStdinState::Failed(err.clone());
        TcrStdinAction::StopFailed(err)
    }

    fn backoff_for_drops(&self) -> Option<Duration> {
        (self.consecutive_replay_drops > 1)
            .then(|| Duration::from_millis(100 * u64::from(self.consecutive_replay_drops)))
    }

    /// Handle new local bytes read from the `DuplexStream` bridge.
    pub(crate) fn on_local_bytes(&mut self, bytes: &[u8]) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Closed => return TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => return TcrStdinAction::StopFailed(err.clone()),
            _ => {}
        }
        if bytes.is_empty() {
            return match self.state {
                TcrStdinState::Active | TcrStdinState::IdleClosed { .. } => TcrStdinAction::AwaitIo,
                _ => self.fail(TcrStdinError::InvalidTransition {
                    state: self.state_name(),
                    event: "on_local_bytes",
                }),
            };
        }

        match self.state {
            TcrStdinState::Active => {
                if let Err(err) = self.ring.append(bytes) {
                    return self.fail(err);
                }
                TcrStdinAction::SendData(bytes.to_vec())
            }
            TcrStdinState::IdleClosed { force_refresh } => {
                self.state = TcrStdinState::Recovering {
                    force_refresh,
                    phase: RecoveryPhase::AwaitingStatus {
                        reason: RecoveryReason::IdleWakeup {
                            pending_bytes: bytes.to_vec(),
                        },
                    },
                };
                TcrStdinAction::QueryStatus
            }
            TcrStdinState::Recovering { .. }
            | TcrStdinState::Finishing { .. }
            | TcrStdinState::Closed
            | TcrStdinState::Failed(_) => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_local_bytes",
            }),
        }
    }

    /// Handle clean EOF on the local `DuplexStream` bridge.
    pub(crate) fn on_local_eof(&mut self) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Active => {
                self.state = TcrStdinState::Finishing {
                    phase: FinishingPhase::ClosingActive,
                };
                TcrStdinAction::CloseActiveWithEnd
            }
            TcrStdinState::IdleClosed { force_refresh } => {
                self.state = TcrStdinState::Finishing {
                    phase: FinishingPhase::AwaitingStatus {
                        force_refresh,
                        count_drop: false,
                    },
                };
                TcrStdinAction::QueryStatus
            }
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            TcrStdinState::Recovering { .. } | TcrStdinState::Finishing { .. } => {
                self.fail(TcrStdinError::InvalidTransition {
                    state: self.state_name(),
                    event: "on_local_eof",
                })
            }
        }
    }

    /// Handle an I/O error reading from the local `DuplexStream` bridge.
    pub(crate) fn on_local_read_error(&mut self, message: String) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            _ => self.fail(TcrStdinError::LocalReadFailed { message }),
        }
    }

    /// Handle completion or error of the active `TaskExecStdinWriteStream` RPC handle.
    pub(crate) fn on_active_stream_ended(&mut self, force_refresh: bool) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Active => {
                self.state = TcrStdinState::Recovering {
                    force_refresh,
                    phase: RecoveryPhase::AwaitingStatus {
                        reason: RecoveryReason::StreamEnded,
                    },
                };
                TcrStdinAction::QueryStatus
            }
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            TcrStdinState::IdleClosed { .. }
            | TcrStdinState::Recovering { .. }
            | TcrStdinState::Finishing { .. } => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_active_stream_ended",
            }),
        }
    }

    /// Handle failure sending a `Data` frame onto the active stream's mpsc channel.
    pub(crate) fn on_write_failed(&mut self, force_refresh: bool) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Active => {
                self.state = TcrStdinState::Recovering {
                    force_refresh,
                    phase: RecoveryPhase::AwaitingStatus {
                        reason: RecoveryReason::WriteFailed,
                    },
                };
                TcrStdinAction::QueryStatus
            }
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            TcrStdinState::IdleClosed { .. }
            | TcrStdinState::Recovering { .. }
            | TcrStdinState::Finishing { .. } => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_write_failed",
            }),
        }
    }

    /// Handle the result of a `TaskExecStdinStatus` RPC query.
    pub(crate) fn on_status(&mut self, res: Result<StdinStatusSnapshot, String>) -> TcrStdinAction {
        match &self.state {
            TcrStdinState::Closed => return TcrStdinAction::StopClean,
            TcrStdinState::Failed(err) => return TcrStdinAction::StopFailed(err.clone()),
            TcrStdinState::Recovering {
                phase: RecoveryPhase::AwaitingStatus { .. },
                ..
            }
            | TcrStdinState::Finishing {
                phase: FinishingPhase::AwaitingStatus { .. },
            } => {}
            _ => {
                return self.fail(TcrStdinError::InvalidTransition {
                    state: self.state_name(),
                    event: "on_status",
                });
            }
        }

        let prev_state = std::mem::replace(&mut self.state, TcrStdinState::Closed);
        match prev_state {
            TcrStdinState::Recovering {
                force_refresh,
                phase: RecoveryPhase::AwaitingStatus { reason },
            } => {
                let status = match res {
                    Ok(st) => st,
                    Err(message) => {
                        return self.fail(TcrStdinError::StatusQueryFailed { message });
                    }
                };
                if let Err(err) = self.ring.validate_server_bounds(status.num_bytes_written) {
                    return self.fail(err);
                }
                if status.closed {
                    return self.fail(TcrStdinError::RemoteClosed {
                        server_offset: status.num_bytes_written,
                        sent_offset: self.ring.sent_offset(),
                    });
                }
                let sync = match self.ring.reconcile_server_offset(status.num_bytes_written) {
                    Ok(s) => s,
                    Err(err) => return self.fail(err),
                };
                if sync.progressed {
                    self.consecutive_replay_drops = 0;
                }
                match reason {
                    RecoveryReason::IdleWakeup { pending_bytes } => {
                        if let Err(err) = self.ring.append(&pending_bytes) {
                            return self.fail(err);
                        }
                    }
                    RecoveryReason::StreamEnded | RecoveryReason::WriteFailed => {
                        if sync.unacked_bytes == 0 {
                            // All sent bytes are acknowledged on the server: stay lazy until the
                            // next local write or EOF arrives.
                            self.consecutive_replay_drops = 0;
                            self.state = TcrStdinState::IdleClosed { force_refresh };
                            return TcrStdinAction::AwaitIo;
                        }
                        self.consecutive_replay_drops += 1;
                        if self.consecutive_replay_drops > self.max_consecutive_replay_drops {
                            return self.fail(TcrStdinError::ReplayDropLimitExceeded {
                                drops: self.consecutive_replay_drops,
                                max_drops: self.max_consecutive_replay_drops,
                                server_offset: sync.server_offset,
                                sent_offset: self.ring.sent_offset(),
                            });
                        }
                    }
                }
                let replay_chunks = match self
                    .ring
                    .replay_chunks_from(sync.server_offset, self.chunk_size)
                {
                    Ok(chunks) => chunks,
                    Err(err) => return self.fail(err),
                };
                let backoff = self.backoff_for_drops();
                self.state = TcrStdinState::Recovering {
                    force_refresh,
                    phase: RecoveryPhase::Replaying {
                        server_offset: sync.server_offset,
                    },
                };
                TcrStdinAction::ReopenAndReplay {
                    offset: sync.server_offset,
                    force_refresh,
                    backoff,
                    replay_chunks,
                }
            }
            TcrStdinState::Finishing {
                phase:
                    FinishingPhase::AwaitingStatus {
                        force_refresh,
                        count_drop,
                    },
            } => {
                let status = match res {
                    Ok(st) => st,
                    Err(message) => {
                        return self.fail(TcrStdinError::StatusQueryFailed { message });
                    }
                };
                if let Err(err) = self.ring.validate_server_bounds(status.num_bytes_written) {
                    return self.fail(err);
                }
                if status.closed {
                    if status.num_bytes_written == self.ring.sent_offset() {
                        self.state = TcrStdinState::Closed;
                        return TcrStdinAction::StopClean;
                    }
                    return self.fail(TcrStdinError::RemoteClosed {
                        server_offset: status.num_bytes_written,
                        sent_offset: self.ring.sent_offset(),
                    });
                }
                let sync = match self.ring.reconcile_server_offset(status.num_bytes_written) {
                    Ok(s) => s,
                    Err(err) => return self.fail(err),
                };
                if sync.progressed {
                    self.consecutive_replay_drops = 0;
                }
                if count_drop {
                    self.consecutive_replay_drops += 1;
                    if self.consecutive_replay_drops > self.max_consecutive_replay_drops {
                        return self.fail(TcrStdinError::ReplayDropLimitExceeded {
                            drops: self.consecutive_replay_drops,
                            max_drops: self.max_consecutive_replay_drops,
                            server_offset: sync.server_offset,
                            sent_offset: self.ring.sent_offset(),
                        });
                    }
                }
                let replay_chunks = match self
                    .ring
                    .replay_chunks_from(sync.server_offset, self.chunk_size)
                {
                    Ok(chunks) => chunks,
                    Err(err) => return self.fail(err),
                };
                let backoff = self.backoff_for_drops();
                self.state = TcrStdinState::Finishing {
                    phase: FinishingPhase::ReplayingAndClosing {
                        server_offset: sync.server_offset,
                        force_refresh,
                    },
                };
                TcrStdinAction::ReopenReplayAndEnd {
                    offset: sync.server_offset,
                    force_refresh,
                    backoff,
                    replay_chunks,
                }
            }
            _ => unreachable!("state checked before mem::replace"),
        }
    }

    /// Handle the outcome of [`TcrStdinAction::ReopenAndReplay`].
    pub(crate) fn on_reopen_result(&mut self, res: Result<(), ReopenError>) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Recovering {
                phase: RecoveryPhase::Replaying { server_offset },
                ..
            } => match res {
                Ok(()) => {
                    self.state = TcrStdinState::Active;
                    TcrStdinAction::AwaitIo
                }
                Err(ReopenError::OpenFailed {
                    resumable: false,
                    message,
                    ..
                }) => self.fail(TcrStdinError::StreamOpenFailed {
                    offset: server_offset,
                    message,
                }),
                Err(
                    ReopenError::OpenFailed {
                        resumable: true,
                        force_refresh,
                        ..
                    }
                    | ReopenError::ReplaySendFailed { force_refresh },
                ) => {
                    self.state = TcrStdinState::Recovering {
                        force_refresh,
                        phase: RecoveryPhase::AwaitingStatus {
                            reason: RecoveryReason::WriteFailed,
                        },
                    };
                    TcrStdinAction::QueryStatus
                }
            },
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            _ => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_reopen_result",
            }),
        }
    }

    /// Handle the outcome of [`TcrStdinAction::CloseActiveWithEnd`].
    pub(crate) fn on_active_eof_result(
        &mut self,
        res: Result<(), ActiveEofError>,
    ) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Finishing {
                phase: FinishingPhase::ClosingActive,
            } => match res {
                Ok(()) => {
                    self.state = TcrStdinState::Closed;
                    TcrStdinAction::StopClean
                }
                Err(ActiveEofError { force_refresh }) => {
                    self.state = TcrStdinState::Finishing {
                        phase: FinishingPhase::AwaitingStatus {
                            force_refresh,
                            count_drop: true,
                        },
                    };
                    TcrStdinAction::QueryStatus
                }
            },
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            _ => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_active_eof_result",
            }),
        }
    }

    /// Handle the outcome of [`TcrStdinAction::ReopenReplayAndEnd`].
    pub(crate) fn on_reopen_eof_result(&mut self, res: Result<(), ReopenError>) -> TcrStdinAction {
        match self.state {
            TcrStdinState::Finishing {
                phase: FinishingPhase::ReplayingAndClosing { server_offset, .. },
            } => match res {
                Ok(()) => {
                    self.state = TcrStdinState::Closed;
                    TcrStdinAction::StopClean
                }
                Err(ReopenError::OpenFailed {
                    resumable: false,
                    message,
                    ..
                }) => self.fail(TcrStdinError::StreamOpenFailed {
                    offset: server_offset,
                    message,
                }),
                Err(
                    ReopenError::OpenFailed {
                        resumable: true,
                        force_refresh,
                        ..
                    }
                    | ReopenError::ReplaySendFailed { force_refresh },
                ) => {
                    self.state = TcrStdinState::Finishing {
                        phase: FinishingPhase::AwaitingStatus {
                            force_refresh,
                            count_drop: true,
                        },
                    };
                    TcrStdinAction::QueryStatus
                }
            },
            TcrStdinState::Closed => TcrStdinAction::StopClean,
            TcrStdinState::Failed(ref err) => TcrStdinAction::StopFailed(err.clone()),
            _ => self.fail(TcrStdinError::InvalidTransition {
                state: self.state_name(),
                event: "on_reopen_eof_result",
            }),
        }
    }
}

/// Drive TCR stdin writes from `bridge_reader` with lazy offset recovery across Modal's
/// 120-second idle `TaskExecStdinWriteStream` `DeadlineExceeded` (`ADR-0018`, Phase 1 Gate 2).
async fn drive_tcr_stdin(
    tcr: TcrClient,
    exec_id: String,
    bridge_reader: &mut tokio::io::ReadHalf<DuplexStream>,
    stdin_mode: TcrStdinMode,
) -> Result<(), TcrStdinError> {
    match stdin_mode {
        TcrStdinMode::Stream => drive_tcr_stdin_stream(tcr, exec_id, bridge_reader).await,
        TcrStdinMode::Unary => {
            drive_tcr_stdin_unary(tcr, exec_id, bridge_reader).await;
            Ok(())
        }
    }
}

async fn drive_tcr_stdin_stream(
    tcr: TcrClient,
    exec_id: String,
    bridge_reader: &mut tokio::io::ReadHalf<DuplexStream>,
) -> Result<(), TcrStdinError> {
    let mut buf = vec![0u8; STDIN_READ_CHUNK_BYTES];
    let (mut active, mut machine) = match tcr.open_stdin_stream(&exec_id, 0, false).await {
        Ok(stream) => (Some(stream), TcrStdinMachine::new_active()),
        Err(st) => (
            None,
            TcrStdinMachine::new_idle_closed(st.code() == Code::Unauthenticated),
        ),
    };

    let mut action = TcrStdinAction::AwaitIo;
    let outcome = loop {
        action = match action {
            TcrStdinAction::AwaitIo => {
                debug_assert_eq!(
                    active.is_some(),
                    matches!(machine.state(), TcrStdinState::Active)
                );
                if let Some((_, ref mut handle)) = active {
                    tokio::select! {
                        // Modal closes idle TaskExecStdinWriteStream at 120 s with
                        // DeadlineExceeded while leaving stdout, Worker, and server stdin
                        // offset (`closed = false`) intact. Feed stream completion into
                        // `TcrStdinMachine` to query `TaskExecStdinStatus` and either stay
                        // `IdleClosed` or immediately replay unacknowledged in-flight bytes.
                        res = handle => {
                            active = None;
                            let force_refresh = matches!(
                                &res,
                                Ok(Err(st)) if st.code() == Code::Unauthenticated
                            );
                            machine.on_active_stream_ended(force_refresh)
                        }
                        rd = bridge_reader.read(&mut buf) => match rd {
                            Ok(0) => machine.on_local_eof(),
                            Ok(n) => machine.on_local_bytes(&buf[..n]),
                            Err(e) => machine.on_local_read_error(e.to_string()),
                        }
                    }
                } else {
                    match bridge_reader.read(&mut buf).await {
                        Ok(0) => machine.on_local_eof(),
                        Ok(n) => machine.on_local_bytes(&buf[..n]),
                        Err(e) => machine.on_local_read_error(e.to_string()),
                    }
                }
            }
            TcrStdinAction::SendData(chunk) => {
                let send_ok = if let Some((ref tx, _)) = active {
                    tx.send(TaskExecStdinWriteStreamRequest {
                        payload: Some(StdinStreamPayload::Data(chunk)),
                    })
                    .await
                    .is_ok()
                } else {
                    false
                };
                if send_ok {
                    TcrStdinAction::AwaitIo
                } else {
                    let force_refresh = teardown_failed_active_stream(active.take()).await;
                    machine.on_write_failed(force_refresh)
                }
            }
            TcrStdinAction::QueryStatus => {
                let status_res = query_stdin_status(&tcr, &exec_id)
                    .await
                    .map(|st| StdinStatusSnapshot {
                        num_bytes_written: st.num_bytes_written,
                        closed: st.closed,
                    })
                    .map_err(|st| tcr.control.redact(&st.to_string()));
                machine.on_status(status_res)
            }
            TcrStdinAction::ReopenAndReplay {
                offset,
                force_refresh,
                backoff,
                replay_chunks,
            } => {
                if let Some(delay) = backoff {
                    tokio::time::sleep(delay).await;
                }
                match open_and_replay_stdin_stream(
                    &tcr,
                    &exec_id,
                    offset,
                    force_refresh,
                    replay_chunks,
                )
                .await
                {
                    Ok(stream) => {
                        active = Some(stream);
                        machine.on_reopen_result(Ok(()))
                    }
                    Err(err) => machine.on_reopen_result(Err(err)),
                }
            }
            TcrStdinAction::CloseActiveWithEnd => {
                let res = close_active_stream_with_end(active.take()).await;
                machine.on_active_eof_result(res)
            }
            TcrStdinAction::ReopenReplayAndEnd {
                offset,
                force_refresh,
                backoff,
                replay_chunks,
            } => {
                if let Some(delay) = backoff {
                    tokio::time::sleep(delay).await;
                }
                let res = reopen_replay_and_end_stdin_stream(
                    &tcr,
                    &exec_id,
                    offset,
                    force_refresh,
                    replay_chunks,
                )
                .await;
                machine.on_reopen_eof_result(res)
            }
            TcrStdinAction::StopClean => break Ok(()),
            TcrStdinAction::StopFailed(err) => break Err(err),
        };
    };

    if let Some((tx, handle)) = active.take() {
        drop(tx);
        handle.abort();
    }
    outcome
}

async fn drive_tcr_stdin_unary(
    tcr: TcrClient,
    exec_id: String,
    bridge_reader: &mut tokio::io::ReadHalf<DuplexStream>,
) {
    let mut buf = vec![0u8; STDIN_READ_CHUNK_BYTES];
    let mut offset = 0u64;
    loop {
        match bridge_reader.read(&mut buf).await {
            Ok(0) => {
                let _: Result<TaskExecStdinWriteResponse, _> = tcr
                    .unary(
                        "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWrite",
                        TaskExecStdinWriteRequest {
                            task_id: tcr.task_id.clone(),
                            exec_id: exec_id.clone(),
                            offset,
                            data: Vec::new(),
                            eof: true,
                        },
                        Duration::from_secs(10),
                    )
                    .await;
                break;
            }
            Ok(n) => {
                let res: Result<TaskExecStdinWriteResponse, _> = tcr
                    .unary(
                        "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWrite",
                        TaskExecStdinWriteRequest {
                            task_id: tcr.task_id.clone(),
                            exec_id: exec_id.clone(),
                            offset,
                            data: buf[..n].to_vec(),
                            eof: false,
                        },
                        Duration::from_secs(30),
                    )
                    .await;
                if res.is_err() {
                    break;
                }
                offset += n as u64;
            }
            Err(_) => break,
        }
    }
}

async fn query_stdin_status(
    tcr: &TcrClient,
    exec_id: &str,
) -> Result<TaskExecStdinStatusResponse, Status> {
    tcr.unary(
        "/modal.task_command_router.TaskCommandRouter/TaskExecStdinStatus",
        TaskExecStdinStatusRequest {
            task_id: tcr.task_id.clone(),
            exec_id: exec_id.to_string(),
        },
        Duration::from_secs(15),
    )
    .await
}

async fn teardown_failed_active_stream(active: Option<ActiveStdinStream>) -> bool {
    let Some((tx, mut handle)) = active else {
        return false;
    };
    drop(tx);
    match tokio::time::timeout(Duration::from_millis(50), &mut handle).await {
        Ok(Ok(Err(st))) => st.code() == Code::Unauthenticated,
        Ok(_) => false,
        Err(_) => {
            handle.abort();
            false
        }
    }
}

async fn open_and_replay_stdin_stream(
    tcr: &TcrClient,
    exec_id: &str,
    offset: u64,
    force_refresh: bool,
    replay_chunks: Vec<Vec<u8>>,
) -> Result<ActiveStdinStream, ReopenError> {
    let (tx, handle) = tcr
        .open_stdin_stream(exec_id, offset, force_refresh)
        .await
        .map_err(|st| ReopenError::OpenFailed {
            resumable: is_resumable_tcr_code(st.code()),
            force_refresh: st.code() == Code::Unauthenticated,
            message: tcr.control.redact(&st.to_string()),
        })?;
    for chunk in replay_chunks {
        if tx
            .send(TaskExecStdinWriteStreamRequest {
                payload: Some(StdinStreamPayload::Data(chunk)),
            })
            .await
            .is_err()
        {
            let force_refresh = teardown_failed_active_stream(Some((tx, handle))).await;
            return Err(ReopenError::ReplaySendFailed { force_refresh });
        }
    }
    Ok((tx, handle))
}

async fn close_active_stream_with_end(
    active: Option<ActiveStdinStream>,
) -> Result<(), ActiveEofError> {
    let Some((tx, mut handle)) = active else {
        return Err(ActiveEofError {
            force_refresh: false,
        });
    };
    let end_sent = tx
        .send(TaskExecStdinWriteStreamRequest {
            payload: Some(StdinStreamPayload::End(TaskExecStdinWriteStreamEnd {})),
        })
        .await
        .is_ok();
    drop(tx);
    if !end_sent {
        let force_refresh = match tokio::time::timeout(Duration::from_millis(50), &mut handle).await
        {
            Ok(Ok(Err(st))) => st.code() == Code::Unauthenticated,
            Ok(_) => false,
            Err(_) => {
                handle.abort();
                false
            }
        };
        return Err(ActiveEofError { force_refresh });
    }
    match tokio::time::timeout(Duration::from_secs(15), &mut handle).await {
        Ok(Ok(Ok(_))) => Ok(()),
        Ok(Ok(Err(st))) => Err(ActiveEofError {
            force_refresh: st.code() == Code::Unauthenticated,
        }),
        Ok(Err(_)) => Err(ActiveEofError {
            force_refresh: false,
        }),
        Err(_) => {
            handle.abort();
            Err(ActiveEofError {
                force_refresh: false,
            })
        }
    }
}

async fn reopen_replay_and_end_stdin_stream(
    tcr: &TcrClient,
    exec_id: &str,
    offset: u64,
    force_refresh: bool,
    replay_chunks: Vec<Vec<u8>>,
) -> Result<(), ReopenError> {
    let stream =
        open_and_replay_stdin_stream(tcr, exec_id, offset, force_refresh, replay_chunks).await?;
    close_active_stream_with_end(Some(stream))
        .await
        .map_err(|err| ReopenError::ReplaySendFailed {
            force_refresh: err.force_refresh,
        })
}

fn is_resumable_tcr_code(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable | Code::Unauthenticated | Code::DeadlineExceeded | Code::Internal
    )
}

/// Decode `RPCRetryPolicy.retry_after_secs` from `grpc-status-details-bin` (`api.proto:4270`).
pub fn parse_retry_after_secs(status: &Status) -> Option<f32> {
    let details = status.details();
    if details.is_empty() {
        return None;
    }
    let rpc_status = RpcStatus::decode(details).ok()?;
    for any in rpc_status.details {
        if any.type_url.ends_with("RPCRetryPolicy")
            && let Ok(policy) = RpcRetryPolicy::decode(any.value.as_slice())
            && policy.retry_after_secs.is_finite()
            && policy.retry_after_secs > 0.0
        {
            return Some(policy.retry_after_secs);
        }
    }
    None
}

/// Extract `(iat, exp)` Unix timestamps from a JWT payload without external JWT crates.
pub fn parse_jwt_iat_exp(jwt: &str) -> Option<(u64, u64)> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let decoded = base64url_decode(payload_b64)?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    let exp = val.get("exp")?.as_u64()?;
    let iat = val
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    Some((iat, exp))
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity((input.len() * 3) / 4);
    let mut accum = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        accum = (accum << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((accum >> bits) & 0xff) as u8);
        }
    }
    Some(buf)
}

pub fn random_bytes(buf: &mut [u8]) {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && std::io::Read::read_exact(&mut f, buf).is_ok()
    {
        return;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&std::process::id().to_le_bytes());
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.update(&d.as_nanos().to_le_bytes());
    }
    let mut xof = hasher.finalize_xof();
    xof.fill(buf);
}

pub fn gen_uuid_v4() -> String {
    let mut b = [0u8; 16];
    random_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub fn rand_hex(n_bytes: usize) -> String {
    let mut b = vec![0u8; n_bytes];
    random_bytes(&mut b);
    let mut s = String::with_capacity(n_bytes * 2);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_exp_iat_parser_decodes_base64url_payload() {
        // {"iat":1700000000,"exp":1700003600}
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.sig";
        assert_eq!(parse_jwt_iat_exp(jwt), Some((1_700_000_000, 1_700_003_600)));
    }

    #[test]
    fn retry_after_decoder_extracts_rpc_retry_policy() {
        let policy = RpcRetryPolicy {
            retry_after_secs: 2.5,
        };
        let rpc_status = RpcStatus {
            code: Code::ResourceExhausted as i32,
            message: "throttled".into(),
            details: vec![ProtoAny {
                type_url: "type.googleapis.com/modal.client.RPCRetryPolicy".into(),
                value: policy.encode_to_vec(),
            }],
        };
        let status = Status::with_details(
            Code::ResourceExhausted,
            "throttled",
            rpc_status.encode_to_vec().into(),
        );
        assert_eq!(parse_retry_after_secs(&status), Some(2.5));
    }

    #[test]
    fn replay_ring_encapsulates_sliding_window_and_rejects_out_of_range_offsets() {
        let mut ring = ReplayRing::with_capacity(8);
        ring.append(b"abcd").unwrap();
        assert_eq!(ring.sent_offset(), 4);
        assert_eq!(ring.replay_base(), 0);
        assert_eq!(ring.buffered_len(), 4);

        // Exceed capacity: oldest 2 bytes evicted, invariant `replay_base + len == sent_offset` holds.
        ring.append(b"efghij").unwrap();
        assert_eq!(ring.sent_offset(), 10);
        assert_eq!(ring.replay_base(), 2);
        assert_eq!(ring.buffered_len(), 8);

        // Partial offset inside window yields exact tail in requested chunks.
        let sync = ring.reconcile_server_offset(4).unwrap();
        assert_eq!(sync.server_offset, 4);
        assert_eq!(sync.unacked_bytes, 6);
        assert!(sync.progressed);
        let chunks = ring.replay_chunks_from(4, 4).unwrap();
        assert_eq!(chunks, vec![b"efgh".to_vec(), b"ij".to_vec()]);

        // Server offset ahead of client sent_offset fails deterministically.
        let ahead = ring.reconcile_server_offset(11).unwrap_err();
        assert_eq!(
            ahead,
            TcrStdinError::ServerOffsetAhead {
                server_offset: 11,
                sent_offset: 10,
            }
        );

        // Server offset regressing below last observed fails deterministically.
        let regressed = ring.reconcile_server_offset(3).unwrap_err();
        assert_eq!(
            regressed,
            TcrStdinError::ServerOffsetRegressed {
                server_offset: 3,
                last_observed: 4,
            }
        );

        // Evict past last observed offset and query an evicted offset -> ReplayBufferExhausted.
        let mut ring2 = ReplayRing::with_capacity(8);
        ring2.append(b"0123456789ab").unwrap(); // 12 bytes -> replay_base = 4, keeps "456789ab"
        assert_eq!(ring2.sent_offset(), 12);
        assert_eq!(ring2.replay_base(), 4);
        assert_eq!(ring2.buffered_len(), 8);
        let exhausted = ring2.reconcile_server_offset(2).unwrap_err();
        assert_eq!(
            exhausted,
            TcrStdinError::ReplayBufferExhausted {
                server_offset: 2,
                replay_base: 4,
                sent_offset: 12,
                ring_capacity_bytes: 8,
            }
        );
        assert!(
            exhausted.to_string().contains("STDIN_REPLAY_RING_BYTES"),
            "error must name limit constant: {exhausted}"
        );
    }

    #[test]
    fn tcr_stdin_machine_idle_close_stays_lazy_and_delivers_new_bytes_once_in_order() {
        let mut m = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        assert_eq!(*m.state(), TcrStdinState::Active);

        // Normal active write.
        assert_eq!(
            m.on_local_bytes(b"hello "),
            TcrStdinAction::SendData(b"hello ".to_vec())
        );
        assert_eq!(*m.state(), TcrStdinState::Active);

        // Simulated 120s idle DeadlineExceeded on active stream.
        assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
        assert!(matches!(
            m.state(),
            TcrStdinState::Recovering {
                force_refresh: false,
                phase: RecoveryPhase::AwaitingStatus {
                    reason: RecoveryReason::StreamEnded,
                },
            }
        ));

        // Server confirms all 6 bytes written -> transition to IdleClosed without reopening.
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 6,
                closed: false,
            })),
            TcrStdinAction::AwaitIo
        );
        assert_eq!(
            *m.state(),
            TcrStdinState::IdleClosed {
                force_refresh: false
            }
        );

        // New local bytes arrive while IdleClosed -> query status, then reopen at offset 6
        // and deliver ONLY the newly arrived bytes once in exact order.
        assert_eq!(m.on_local_bytes(b"world!"), TcrStdinAction::QueryStatus);
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 6,
                closed: false,
            })),
            TcrStdinAction::ReopenAndReplay {
                offset: 6,
                force_refresh: false,
                backoff: None,
                replay_chunks: vec![b"world!".to_vec()],
            }
        );
        assert_eq!(m.on_reopen_result(Ok(())), TcrStdinAction::AwaitIo);
        assert_eq!(*m.state(), TcrStdinState::Active);
        assert_eq!(m.sent_offset(), 12);
        assert_eq!(m.consecutive_replay_drops(), 0);
    }

    #[test]
    fn tcr_stdin_machine_mid_stream_drop_replays_unacked_tail_and_resets_drops_on_progress() {
        let mut m = TcrStdinMachine::with_limits(true, false, 64, 4, 4);
        assert_eq!(
            m.on_local_bytes(b"abcdefghij"),
            TcrStdinAction::SendData(b"abcdefghij".to_vec())
        );

        // Drop with Unauthenticated -> force_refresh propagates into reopen.
        assert_eq!(m.on_active_stream_ended(true), TcrStdinAction::QueryStatus);
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 4,
                closed: false,
            })),
            TcrStdinAction::ReopenAndReplay {
                offset: 4,
                force_refresh: true,
                backoff: None,
                replay_chunks: vec![b"efgh".to_vec(), b"ij".to_vec()],
            }
        );
        assert_eq!(m.consecutive_replay_drops(), 1);

        // Mid-replay drop after server accepted 3 more bytes (offset 4 -> 7).
        assert_eq!(
            m.on_reopen_result(Err(ReopenError::ReplaySendFailed {
                force_refresh: false,
            })),
            TcrStdinAction::QueryStatus
        );
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 7,
                closed: false,
            })),
            TcrStdinAction::ReopenAndReplay {
                offset: 7,
                force_refresh: false,
                backoff: None,
                replay_chunks: vec![b"hij".to_vec()],
            }
        );
        // Progress reset the counter before counting the new drop (stays at 1, no backoff).
        assert_eq!(m.consecutive_replay_drops(), 1);

        assert_eq!(m.on_reopen_result(Ok(())), TcrStdinAction::AwaitIo);
        assert_eq!(*m.state(), TcrStdinState::Active);
    }

    #[test]
    fn tcr_stdin_machine_repeated_drops_without_progress_hit_ceiling_with_actionable_error() {
        let mut m = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = m.on_local_bytes(b"payload");

        for expected_drop in 1..=4u32 {
            assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
            let expected_backoff =
                (expected_drop > 1).then(|| Duration::from_millis(100 * u64::from(expected_drop)));
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: 0,
                    closed: false,
                })),
                TcrStdinAction::ReopenAndReplay {
                    offset: 0,
                    force_refresh: false,
                    backoff: expected_backoff,
                    replay_chunks: vec![b"payload".to_vec()],
                }
            );
            assert_eq!(m.consecutive_replay_drops(), expected_drop);
            assert_eq!(m.on_reopen_result(Ok(())), TcrStdinAction::AwaitIo);
        }

        // 5th consecutive drop without server progress breaches MAX_RETRY_ATTEMPTS = 4.
        assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
        let action = m.on_status(Ok(StdinStatusSnapshot {
            num_bytes_written: 0,
            closed: false,
        }));
        let expected_err = TcrStdinError::ReplayDropLimitExceeded {
            drops: 5,
            max_drops: 4,
            server_offset: 0,
            sent_offset: 7,
        };
        assert_eq!(action, TcrStdinAction::StopFailed(expected_err.clone()));
        assert_eq!(*m.state(), TcrStdinState::Failed(expected_err.clone()));
        assert!(
            expected_err.to_string().contains("MAX_RETRY_ATTEMPTS"),
            "error must name limit constant: {expected_err}"
        );
    }

    #[test]
    fn tcr_stdin_machine_replay_exhaustion_and_remote_close_fail_deterministically() {
        // Replay-buffer exhaustion.
        let mut m = TcrStdinMachine::with_limits(true, false, 8, 4, 16);
        let _ = m.on_local_bytes(b"0123456789ab");
        assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
        let expected_err = TcrStdinError::ReplayBufferExhausted {
            server_offset: 2,
            replay_base: 4,
            sent_offset: 12,
            ring_capacity_bytes: 8,
        };
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 2,
                closed: false,
            })),
            TcrStdinAction::StopFailed(expected_err.clone())
        );
        assert_eq!(*m.state(), TcrStdinState::Failed(expected_err));

        // Remote stdin closed unexpectedly while still active/recovering.
        let mut m2 = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = m2.on_local_bytes(b"abcdef");
        assert_eq!(
            m2.on_active_stream_ended(false),
            TcrStdinAction::QueryStatus
        );
        let closed_err = TcrStdinError::RemoteClosed {
            server_offset: 6,
            sent_offset: 6,
        };
        assert_eq!(
            m2.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 6,
                closed: true,
            })),
            TcrStdinAction::StopFailed(closed_err.clone())
        );
        assert_eq!(*m2.state(), TcrStdinState::Failed(closed_err));
    }

    #[test]
    fn tcr_stdin_machine_clean_eof_from_active_idle_closed_and_eof_recovery() {
        // 1. Clean EOF directly from Active.
        let mut active = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = active.on_local_bytes(b"hello");
        assert_eq!(active.on_local_eof(), TcrStdinAction::CloseActiveWithEnd);
        assert_eq!(
            *active.state(),
            TcrStdinState::Finishing {
                phase: FinishingPhase::ClosingActive
            }
        );
        assert_eq!(
            active.on_active_eof_result(Ok(())),
            TcrStdinAction::StopClean
        );
        assert_eq!(*active.state(), TcrStdinState::Closed);

        // 2. Clean EOF from IdleClosed queries status, reopens at sent_offset, sends End.
        let mut idle = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = idle.on_local_bytes(b"hello");
        let _ = idle.on_active_stream_ended(false);
        assert_eq!(
            idle.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 5,
                closed: false,
            })),
            TcrStdinAction::AwaitIo
        );
        assert_eq!(idle.on_local_eof(), TcrStdinAction::QueryStatus);
        assert_eq!(
            idle.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 5,
                closed: false,
            })),
            TcrStdinAction::ReopenReplayAndEnd {
                offset: 5,
                force_refresh: false,
                backoff: None,
                replay_chunks: vec![],
            }
        );
        assert_eq!(idle.on_reopen_eof_result(Ok(())), TcrStdinAction::StopClean);
        assert_eq!(*idle.state(), TcrStdinState::Closed);

        // 3. Active EOF fails after remote already closed with all bytes acked -> clean Closed.
        let mut already_closed = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = already_closed.on_local_bytes(b"hello");
        assert_eq!(
            already_closed.on_local_eof(),
            TcrStdinAction::CloseActiveWithEnd
        );
        assert_eq!(
            already_closed.on_active_eof_result(Err(ActiveEofError {
                force_refresh: false,
            })),
            TcrStdinAction::QueryStatus
        );
        assert_eq!(
            already_closed.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 5,
                closed: true,
            })),
            TcrStdinAction::StopClean
        );
        assert_eq!(*already_closed.state(), TcrStdinState::Closed);

        // 4. Active EOF fails with unacked tail -> replays tail and sends End.
        let mut eof_tail = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
        let _ = eof_tail.on_local_bytes(b"hello!");
        assert_eq!(eof_tail.on_local_eof(), TcrStdinAction::CloseActiveWithEnd);
        assert_eq!(
            eof_tail.on_active_eof_result(Err(ActiveEofError {
                force_refresh: true,
            })),
            TcrStdinAction::QueryStatus
        );
        assert_eq!(
            eof_tail.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 2,
                closed: false,
            })),
            TcrStdinAction::ReopenReplayAndEnd {
                offset: 2,
                force_refresh: true,
                backoff: None,
                replay_chunks: vec![b"llo!".to_vec()],
            }
        );
        assert_eq!(
            eof_tail.on_reopen_eof_result(Ok(())),
            TcrStdinAction::StopClean
        );
        assert_eq!(*eof_tail.state(), TcrStdinState::Closed);
    }

    #[test]
    fn tcr_stdin_machine_continuous_writes_alternating_with_drops_still_hit_drop_limit() {
        let mut m = TcrStdinMachine::with_limits(true, false, 128, 4, 32);
        let mut cumulative = Vec::new();

        for expected_drop in 1..=4u32 {
            let chunk = [b'a' + (expected_drop as u8 - 1)];
            assert_eq!(
                m.on_local_bytes(&chunk),
                TcrStdinAction::SendData(chunk.to_vec())
            );
            cumulative.extend_from_slice(&chunk);
            assert_eq!(
                m.consecutive_replay_drops(),
                expected_drop - 1,
                "local writes before server progress must not reset consecutive_replay_drops"
            );

            assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
            let expected_backoff =
                (expected_drop > 1).then(|| Duration::from_millis(100 * u64::from(expected_drop)));
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: 0,
                    closed: false,
                })),
                TcrStdinAction::ReopenAndReplay {
                    offset: 0,
                    force_refresh: false,
                    backoff: expected_backoff,
                    replay_chunks: vec![cumulative.clone()],
                }
            );
            assert_eq!(m.consecutive_replay_drops(), expected_drop);
            assert_eq!(m.on_reopen_result(Ok(())), TcrStdinAction::AwaitIo);
            assert_eq!(*m.state(), TcrStdinState::Active);
        }

        // Another local write after the 4th reopen still must not clear the drop counter.
        assert_eq!(
            m.on_local_bytes(b"e"),
            TcrStdinAction::SendData(b"e".to_vec())
        );
        assert_eq!(m.consecutive_replay_drops(), 4);

        // 5th consecutive drop without server progress breaches MAX_RETRY_ATTEMPTS = 4.
        assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
        let expected_err = TcrStdinError::ReplayDropLimitExceeded {
            drops: 5,
            max_drops: 4,
            server_offset: 0,
            sent_offset: 5,
        };
        assert_eq!(
            m.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 0,
                closed: false,
            })),
            TcrStdinAction::StopFailed(expected_err.clone())
        );
        assert_eq!(*m.state(), TcrStdinState::Failed(expected_err.clone()));
        assert!(
            expected_err.to_string().contains("MAX_RETRY_ATTEMPTS"),
            "error must name limit constant: {expected_err}"
        );
    }

    #[test]
    fn tcr_stdin_machine_reopen_eof_drop_queries_status_before_enforcing_drop_limit() {
        let drive_to_final_eof_retry = || {
            let mut m = TcrStdinMachine::with_limits(true, false, 64, 2, 16);
            assert_eq!(
                m.on_local_bytes(b"final-eof"),
                TcrStdinAction::SendData(b"final-eof".to_vec())
            );
            assert_eq!(m.on_local_eof(), TcrStdinAction::CloseActiveWithEnd);
            // Active EOF fails -> drop #1.
            assert_eq!(
                m.on_active_eof_result(Err(ActiveEofError {
                    force_refresh: false,
                })),
                TcrStdinAction::QueryStatus
            );
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: 0,
                    closed: false,
                })),
                TcrStdinAction::ReopenReplayAndEnd {
                    offset: 0,
                    force_refresh: false,
                    backoff: None,
                    replay_chunks: vec![b"final-eof".to_vec()],
                }
            );
            assert_eq!(m.consecutive_replay_drops(), 1);
            // First reopen-EOF fails -> drop #2 (reaches max_drops = 2: final retry).
            assert_eq!(
                m.on_reopen_eof_result(Err(ReopenError::ReplaySendFailed {
                    force_refresh: false,
                })),
                TcrStdinAction::QueryStatus
            );
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: 0,
                    closed: false,
                })),
                TcrStdinAction::ReopenReplayAndEnd {
                    offset: 0,
                    force_refresh: false,
                    backoff: Some(Duration::from_millis(200)),
                    replay_chunks: vec![b"final-eof".to_vec()],
                }
            );
            assert_eq!(m.consecutive_replay_drops(), 2);
            // Final retry response drops: MUST query status before enforcing drop limit.
            assert_eq!(
                m.on_reopen_eof_result(Err(ReopenError::ReplaySendFailed {
                    force_refresh: false,
                })),
                TcrStdinAction::QueryStatus
            );
            m
        };

        // 1. Server actually finished End (`closed = true` at `sent_offset`) -> clean Closed.
        let mut closed_cleanly = drive_to_final_eof_retry();
        assert_eq!(
            closed_cleanly.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 9,
                closed: true,
            })),
            TcrStdinAction::StopClean
        );
        assert_eq!(*closed_cleanly.state(), TcrStdinState::Closed);

        // 2. Server advanced `num_bytes_written` before dropping -> resets drop counter & retries tail.
        let mut progressed = drive_to_final_eof_retry();
        assert_eq!(
            progressed.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 5,
                closed: false,
            })),
            TcrStdinAction::ReopenReplayAndEnd {
                offset: 5,
                force_refresh: false,
                backoff: None,
                replay_chunks: vec![b"-eof".to_vec()],
            }
        );
        assert_eq!(progressed.consecutive_replay_drops(), 1);
        assert_eq!(
            progressed.on_reopen_eof_result(Ok(())),
            TcrStdinAction::StopClean
        );
        assert_eq!(*progressed.state(), TcrStdinState::Closed);

        // 3. Server made no progress and stayed open -> fails with ReplayDropLimitExceeded.
        let mut stalled = drive_to_final_eof_retry();
        let expected_err = TcrStdinError::ReplayDropLimitExceeded {
            drops: 3,
            max_drops: 2,
            server_offset: 0,
            sent_offset: 9,
        };
        assert_eq!(
            stalled.on_status(Ok(StdinStatusSnapshot {
                num_bytes_written: 0,
                closed: false,
            })),
            TcrStdinAction::StopFailed(expected_err.clone())
        );
        assert_eq!(*stalled.state(), TcrStdinState::Failed(expected_err));
    }

    #[test]
    fn tcr_stdin_machine_idle_wakeup_validates_server_offset_before_appending_pending_bytes() {
        for ahead_offset in [7u64, 8, 12] {
            let mut m = TcrStdinMachine::with_limits(true, false, 64, 4, 16);
            assert_eq!(
                m.on_local_bytes(b"hello "),
                TcrStdinAction::SendData(b"hello ".to_vec())
            );
            assert_eq!(m.on_active_stream_ended(false), TcrStdinAction::QueryStatus);
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: 6,
                    closed: false,
                })),
                TcrStdinAction::AwaitIo
            );
            assert_eq!(
                *m.state(),
                TcrStdinState::IdleClosed {
                    force_refresh: false,
                }
            );

            // Local wakeup bytes arrive while IdleClosed: must NOT inflate `sent_offset` yet.
            assert_eq!(m.on_local_bytes(b"world!"), TcrStdinAction::QueryStatus);
            assert_eq!(
                m.sent_offset(),
                6,
                "IdleWakeup must hold unsent bytes outside ReplayRing until QueryStatus validates server_offset"
            );

            // Server reports an out-of-range offset in (6..=12]: must fail with ServerOffsetAhead
            // instead of silently dropping unsent wakeup bytes.
            let expected_err = TcrStdinError::ServerOffsetAhead {
                server_offset: ahead_offset,
                sent_offset: 6,
            };
            assert_eq!(
                m.on_status(Ok(StdinStatusSnapshot {
                    num_bytes_written: ahead_offset,
                    closed: false,
                })),
                TcrStdinAction::StopFailed(expected_err.clone())
            );
            assert_eq!(*m.state(), TcrStdinState::Failed(expected_err));
            assert_eq!(m.sent_offset(), 6);
        }
    }

    #[tokio::test]
    async fn tcr_worker_stream_surfaces_terminal_stdin_error_on_read_eof_and_write_broken_pipe() {
        let (client_end, bridge_end) = tokio::io::duplex(1024);
        let err_slot = Arc::new(StdMutex::new(None::<String>));
        let mut stream = TcrWorkerStream::new(client_end, Arc::clone(&err_slot));

        let expected = TcrStdinError::ReplayBufferExhausted {
            server_offset: 0,
            replay_base: 1024,
            sent_offset: 1024 + STDIN_REPLAY_RING_BYTES as u64,
            ring_capacity_bytes: STDIN_REPLAY_RING_BYTES,
        }
        .to_string();
        *err_slot.lock().unwrap() = Some(expected.clone());
        drop(bridge_end);

        let mut buf = [0u8; 32];
        let read_err = stream
            .read(&mut buf)
            .await
            .expect_err("expected terminal stdin error on read EOF");
        assert_eq!(read_err.to_string(), expected);

        let write_err = stream
            .write_all(b"ping")
            .await
            .expect_err("expected terminal stdin error on write BrokenPipe");
        assert_eq!(write_err.to_string(), expected);

        // Without a recorded terminal error, closing the bridge still produces clean EOF (Ok(0)).
        let (clean_client, clean_bridge) = tokio::io::duplex(1024);
        let mut clean_stream = TcrWorkerStream::new(clean_client, Arc::new(StdMutex::new(None)));
        drop(clean_bridge);
        assert_eq!(clean_stream.read(&mut buf).await.unwrap(), 0);
    }
}
