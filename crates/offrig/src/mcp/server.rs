//! Stdio MCP JSON-RPC 2.0 server loop, `roots/list` resolution, progress/cancellation,
//! and dispatch for all 19 `offrig_*` tools (`ADR-0021`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use offrig_protocol::{OomEvent, RunSignalKind};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};

use crate::cli::{DoctorArgs, McpArgs, RunArgs, SnapBuildTarget};
use crate::commands::doctor::run_doctor_envelope_with_env;
use crate::commands::rig::{execute_rig_list_envelope, execute_rig_status_envelope};
use crate::commands::{
    CommandErrorEnvelope, execute_sandbox_list_envelope, execute_sandbox_reset_envelope,
    execute_sandbox_resize_envelope, execute_sandbox_rm_envelope, execute_sandbox_status_envelope,
    execute_sandbox_stop_envelope, execute_snap_build_envelope, execute_snap_inspect_envelope,
    execute_snap_list_envelope, execute_snap_prune_envelope, execute_snap_rm_envelope,
    execute_snap_rollback_envelope, execute_snap_save_envelope, execute_status_envelope,
};
use crate::config::ResolvedConfig;
use crate::daemon::DaemonConfig;
use crate::daemon::client::{
    DaemonConnectOutcome, best_effort_invalidate_sandbox_at, connect_or_start,
};
use crate::daemon::ipc::DaemonSyncPullRequest;
use crate::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use crate::error::OffrigError;
use crate::git_cred::{GitCredentialProvider, LocalGitCredentialProvider};
use crate::mcp::output::{BoundedOutputBuffer, McpRunEnvelope, OutputByteLimits};
use crate::mcp::protocol::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonRpcId, OutboundFrame, ReadLineOutcome,
    format_frame_overflow_message, read_bounded_line, resolve_max_frame_bytes_from_lookup,
};
use crate::mcp::tools::{
    ParsedToolCall, RunToolArgs, SyncPullToolArgs, build_call_tool_result, list_tools_payload,
    parse_tool_call,
};
use crate::progress::{ProgressEvent, ProgressSink, ProgressTiming, render_progress_event};
use crate::provider::{Provider, ProviderRuntimeEnv, resolve_ssh_bin};
use crate::runner::{
    CoreRunError, CoreSyncPullError, ExecutionSink, RunExecutionResult, RunInputControl,
    RunIoConfig, SyncPullEnvelope, build_daemon_run_request, execute_run_core_with_timing,
    populate_run_request_secrets, run_via_daemon_stream_with_sink,
    sync_pull_via_daemon_stream_with_sink, sync_pull_with_provider_and_sink,
};
use crate::secrets::{LocalSecretResolver, SecretResolver, redact_secrets_with_base64};
use crate::sync::{SyncStats, WorktreeLayout};
use crate::telemetry::{
    ErrorEnvelopeContext, ReportError, RunReport, TELEMETRY_SCHEMA_VERSION, WritebackStats,
    validate_report_file_path, write_report_file_atomic,
};

/// Supported MCP handshake protocol revisions in descending preference order.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
/// Preferred protocol revision echoed when client proposes an unsupported revision.
pub const PREFERRED_PROTOCOL_VERSION: &str = "2025-11-25";

const STDOUT_CHANNEL_CAPACITY: usize = 256;
const ROOTS_LIST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(2);
const FORCED_ABORT_DRAIN_TIMEOUT: Duration = Duration::from_secs(20);
const EOF_DRAIN_TIMEOUT: Duration = Duration::from_secs(25);

/// Configuration and dependency overrides for [`serve_mcp`].
#[derive(Clone)]
pub struct McpServerConfig {
    pub default_cwd: Option<PathBuf>,
    pub default_rig: Option<String>,
    pub no_daemon: bool,
    pub read_only: bool,
    pub process_cwd: PathBuf,
    pub max_frame_bytes: usize,
    pub output_limits: OutputByteLimits,
    pub daemon_config: Option<DaemonConfig>,
    pub user_config_path: Option<PathBuf>,
    pub env_overrides: Option<BTreeMap<String, String>>,
    pub provider_factory: Arc<dyn ProviderFactory>,
    pub progress_timing: ProgressTiming,
    pub cancel_grace: Duration,
}

impl McpServerConfig {
    /// Construct production server configuration from parsed CLI [`McpArgs`] and process env.
    pub fn from_args(args: &McpArgs) -> Result<Self, OffrigError> {
        let process_cwd = std::env::current_dir()?;
        let max_frame_bytes = resolve_max_frame_bytes_from_lookup(|k| std::env::var(k).ok())?;
        let output_limits = OutputByteLimits::from_env()?;
        Ok(Self {
            default_cwd: args.cwd.clone(),
            default_rig: args.rig.clone(),
            no_daemon: args.no_daemon,
            read_only: args.read_only,
            process_cwd,
            max_frame_bytes,
            output_limits,
            daemon_config: None,
            user_config_path: None,
            env_overrides: None,
            provider_factory: Arc::new(DefaultProviderFactory::new()),
            progress_timing: ProgressTiming::default(),
            cancel_grace: DEFAULT_CANCEL_GRACE,
        })
    }

    fn lookup_env(&self, key: &str) -> Option<String> {
        if let Some(ref map) = self.env_overrides {
            map.get(key).cloned()
        } else {
            std::env::var(key).ok()
        }
    }

    fn secret_resolver(&self) -> LocalSecretResolver {
        if let Some(ref map) = self.env_overrides {
            let home = map.get("HOME").filter(|v| !v.is_empty()).map(PathBuf::from);
            LocalSecretResolver::with_env_and_home(map.clone(), home)
        } else {
            LocalSecretResolver::new()
        }
    }

    fn load_worktree_config(&self, worktree_root: &Path) -> Result<ResolvedConfig, OffrigError> {
        if let Some(ref custom_user_cfg) = self.user_config_path {
            let user_cfg_str = custom_user_cfg.to_string_lossy().into_owned();
            ResolvedConfig::load_with_env(worktree_root, |k| {
                if k == crate::config::ENV_OFFRIG_CONFIG {
                    Some(user_cfg_str.clone())
                } else {
                    self.lookup_env(k)
                }
            })
        } else if self.env_overrides.is_some() {
            ResolvedConfig::load_with_env(worktree_root, |k| self.lookup_env(k))
        } else {
            ResolvedConfig::load(worktree_root)
        }
    }

    fn effective_user_config_path(&self) -> Result<PathBuf, OffrigError> {
        if let Some(ref p) = self.user_config_path {
            return Ok(p.clone());
        }
        ResolvedConfig::user_config_write_path()
    }

    fn effective_daemon_config(&self) -> Result<DaemonConfig, OffrigError> {
        if let Some(ref cfg) = self.daemon_config {
            return Ok(cfg.clone());
        }
        if self.env_overrides.is_some() {
            DaemonConfig::from_lookup(|k| self.lookup_env(k))
        } else {
            DaemonConfig::from_env()
        }
    }

    async fn resolve_provider_runtime_env(
        &self,
        rig_cfg: &crate::config::RigConfig,
    ) -> Result<ProviderRuntimeEnv, OffrigError> {
        if self.env_overrides.is_none() {
            return ProviderRuntimeEnv::resolve_for_rig(rig_cfg).await;
        }
        // In deterministic test mode with `env_overrides`, avoid touching process env.
        let mut env = ProviderRuntimeEnv {
            docker_host_env: self.lookup_env("DOCKER_HOST"),
            ..ProviderRuntimeEnv::default()
        };
        let resolver = self.secret_resolver();
        match &rig_cfg.provider {
            crate::config::RigProviderConfig::Daytona { api_key, .. } => {
                let src = crate::secrets::effective_daytona_api_key_source(api_key.as_ref());
                env.daytona_api_key = Some(
                    resolver
                        .resolve(&format!("rigs.{}.api_key", rig_cfg.name), &src)
                        .await?,
                );
            }
            crate::config::RigProviderConfig::Boat { api_key, .. } => {
                let src = crate::secrets::effective_boat_api_key_source(api_key.as_ref());
                env.boat_api_key = Some(
                    resolver
                        .resolve(&format!("rigs.{}.api_key", rig_cfg.name), &src)
                        .await?,
                );
            }
            crate::config::RigProviderConfig::Cloudflare { token, .. } => {
                let src = crate::secrets::effective_cloudflare_token_source(token.as_ref());
                env.cloudflare_token = Some(
                    resolver
                        .resolve(&format!("rigs.{}.token", rig_cfg.name), &src)
                        .await?,
                );
            }
            crate::config::RigProviderConfig::E2b { api_key, .. } => {
                let src = crate::secrets::effective_e2b_api_key_source(api_key.as_ref());
                env.e2b_api_key = Some(
                    resolver
                        .resolve(&format!("rigs.{}.api_key", rig_cfg.name), &src)
                        .await?,
                );
            }
            crate::config::RigProviderConfig::Sprites { token, .. } => {
                let src = crate::secrets::effective_sprites_token_source(token.as_ref());
                env.sprites_token = Some(
                    resolver
                        .resolve(&format!("rigs.{}.token", rig_cfg.name), &src)
                        .await?,
                );
            }
            _ => {}
        }
        Ok(env)
    }

    async fn build_provider(
        &self,
        rig_cfg: &crate::config::RigConfig,
        provider_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        self.provider_factory
            .provider_for_rig(rig_cfg, provider_env)
            .await
    }

    async fn best_effort_invalidate(
        &self,
        rig: &str,
        sandbox_id: Option<&str>,
        worktree_hash: Option<&str>,
    ) {
        if let Some(ref dcfg) = self.daemon_config {
            best_effort_invalidate_sandbox_at(
                &dcfg.paths,
                &dcfg.build_digest,
                rig,
                sandbox_id,
                worktree_hash,
            )
            .await;
        }
    }
}

/// Top-level `offrig mcp` CLI entrypoint binding directly to process `stdin`/`stdout`.
pub async fn run_mcp(args: &McpArgs) -> Result<(), OffrigError> {
    let cfg = McpServerConfig::from_args(args)?;
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_mcp(stdin, stdout, cfg).await
}

type PendingResponseMap = Arc<Mutex<HashMap<JsonRpcId, oneshot::Sender<Result<Value, Value>>>>>;

#[derive(Default)]
struct RootsState {
    client_supports_roots: bool,
    loaded: bool,
    roots: Vec<PathBuf>,
}

struct ActiveTask {
    cancelled: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

struct ServerShared {
    config: McpServerConfig,
    out_tx: mpsc::Sender<OutboundFrame>,
    pending_server_requests: PendingResponseMap,
    next_server_req_id: AtomicU64,
    roots: RwLock<RootsState>,
    active_tasks: Mutex<HashMap<JsonRpcId, ActiveTask>>,
}

impl ServerShared {
    async fn send_frame(&self, frame: OutboundFrame) {
        let _ = self.out_tx.send(frame).await;
    }

    fn try_send_progress(&self, token: &Value, seq: u64, message: String) {
        let _ = self.out_tx.try_send(OutboundFrame::Notification {
            method: "notifications/progress",
            params: json!({
                "progressToken": token,
                "progress": seq,
                "message": message,
            }),
        });
    }

    async fn refresh_roots(&self) {
        if !self.roots.read().await.client_supports_roots {
            return;
        }
        let seq = self.next_server_req_id.fetch_add(1, Ordering::Relaxed);
        let req_id = JsonRpcId::String(format!("offrig-roots-{seq}"));
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending_server_requests.lock().await;
            pending.insert(req_id.clone(), tx);
        }
        if self
            .out_tx
            .send(OutboundFrame::ServerRequest {
                id: req_id.clone(),
                method: "roots/list",
                params: json!({}),
            })
            .await
            .is_err()
        {
            self.pending_server_requests.lock().await.remove(&req_id);
            return;
        }

        let parsed_roots = match tokio::time::timeout(ROOTS_LIST_TIMEOUT, rx).await {
            Ok(Ok(Ok(result))) => parse_roots_result(&result),
            _ => {
                self.pending_server_requests.lock().await.remove(&req_id);
                None
            }
        };

        let mut guard = self.roots.write().await;
        if let Some(roots) = parsed_roots {
            guard.roots = roots;
            guard.loaded = true;
        }
    }

    async fn resolve_cwd(&self, tool_cwd: Option<&str>) -> Result<PathBuf, OffrigError> {
        if let Some(raw) = tool_cwd {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(OffrigError::Cli("`cwd` must not be empty".to_string()));
            }
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                return Ok(p);
            }
            let base = self.resolve_default_cwd().await?;
            return Ok(base.join(p));
        }
        self.resolve_default_cwd().await
    }

    async fn resolve_default_cwd(&self) -> Result<PathBuf, OffrigError> {
        if let Some(ref cli_cwd) = self.config.default_cwd {
            return Ok(cli_cwd.clone());
        }
        let needs_fetch = {
            let guard = self.roots.read().await;
            guard.client_supports_roots && !guard.loaded
        };
        if needs_fetch {
            self.refresh_roots().await;
        }
        let guard = self.roots.read().await;
        if guard.client_supports_roots {
            match guard.roots.len() {
                0 => {}
                1 => return Ok(guard.roots[0].clone()),
                _ => {
                    let listing: Vec<String> = guard
                        .roots
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    return Err(OffrigError::Cli(format!(
                        "multiple MCP roots are registered ({}); pass `cwd` explicitly on this tool call \
                         or start `offrig mcp --cwd <PATH>`",
                        listing.join(", ")
                    )));
                }
            }
        }
        Ok(self.config.process_cwd.clone())
    }
}

/// Run the MCP stdio server over arbitrary async `reader` and `writer` streams.
///
/// Used both by production [`run_mcp`] and by offline `tokio::io::duplex` tests.
pub async fn serve_mcp<R, W>(
    mut reader: R,
    mut writer: W,
    config: McpServerConfig,
) -> Result<(), OffrigError>
where
    R: AsyncBufRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundFrame>(STDOUT_CHANNEL_CAPACITY);
    let (writer_closed_tx, mut writer_closed_rx) = watch::channel(false);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let Ok(line) = frame.to_json_line() else {
                continue;
            };
            if writer.write_all(line.as_bytes()).await.is_err() {
                let _ = writer_closed_tx.send(true);
                break;
            }
            if writer.write_all(b"\n").await.is_err() {
                let _ = writer_closed_tx.send(true);
                break;
            }
            if writer.flush().await.is_err() {
                let _ = writer_closed_tx.send(true);
                break;
            }
        }
    });

    let max_frame_bytes = config.max_frame_bytes;
    let shared = Arc::new(ServerShared {
        config,
        out_tx: out_tx.clone(),
        pending_server_requests: Arc::new(Mutex::new(HashMap::new())),
        next_server_req_id: AtomicU64::new(1),
        roots: RwLock::new(RootsState::default()),
        active_tasks: Mutex::new(HashMap::new()),
    });

    let mut initialized = false;

    loop {
        let line_bytes = match read_bounded_line(&mut reader, max_frame_bytes).await {
            Ok(ReadLineOutcome::Eof) => break,
            Ok(ReadLineOutcome::Overflow { limit }) => {
                shared
                    .send_frame(OutboundFrame::Error {
                        id: None,
                        code: JSONRPC_INVALID_REQUEST,
                        message: format_frame_overflow_message(limit),
                        data: None,
                    })
                    .await;
                continue;
            }
            Ok(ReadLineOutcome::Line(bytes)) => bytes,
            Err(_) => break,
        };

        if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let val: Value = match serde_json::from_slice(&line_bytes) {
            Ok(v) => v,
            Err(err) => {
                shared
                    .send_frame(OutboundFrame::Error {
                        id: None,
                        code: JSONRPC_PARSE_ERROR,
                        message: format!("invalid JSON-RPC message: {err}"),
                        data: None,
                    })
                    .await;
                continue;
            }
        };

        let Some(obj) = val.as_object() else {
            shared
                .send_frame(OutboundFrame::Error {
                    id: None,
                    code: JSONRPC_INVALID_REQUEST,
                    message: "JSON-RPC message must be a JSON object (batching is not supported)"
                        .to_string(),
                    data: None,
                })
                .await;
            continue;
        };

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let id = obj
                .get("id")
                .and_then(|v| serde_json::from_value::<JsonRpcId>(v.clone()).ok());
            shared
                .send_frame(OutboundFrame::Error {
                    id,
                    code: JSONRPC_INVALID_REQUEST,
                    message: "JSON-RPC version must be \"2.0\"".to_string(),
                    data: None,
                })
                .await;
            continue;
        }

        // Response from client to a server-initiated request (e.g. `roots/list`).
        if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error"))
        {
            if let Some(id_val) = obj.get("id")
                && let Ok(req_id) = serde_json::from_value::<JsonRpcId>(id_val.clone())
                && let Some(tx) = shared.pending_server_requests.lock().await.remove(&req_id)
            {
                if let Some(res) = obj.get("result") {
                    let _ = tx.send(Ok(res.clone()));
                } else if let Some(err) = obj.get("error") {
                    let _ = tx.send(Err(err.clone()));
                }
            }
            continue;
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            let id = obj
                .get("id")
                .and_then(|v| serde_json::from_value::<JsonRpcId>(v.clone()).ok());
            shared
                .send_frame(OutboundFrame::Error {
                    id,
                    code: JSONRPC_INVALID_REQUEST,
                    message: "JSON-RPC request missing string `method`".to_string(),
                    data: None,
                })
                .await;
            continue;
        };

        let raw_id = obj.get("id");
        let is_notification = raw_id.is_none();
        let req_id: Option<JsonRpcId> = match raw_id {
            None => None,
            Some(v) => match serde_json::from_value::<JsonRpcId>(v.clone()) {
                Ok(id) => Some(id),
                Err(_) => {
                    shared
                        .send_frame(OutboundFrame::Error {
                            id: None,
                            code: JSONRPC_INVALID_REQUEST,
                            message: "JSON-RPC `id` must be a string or integer".to_string(),
                            data: None,
                        })
                        .await;
                    continue;
                }
            },
        };
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // Notifications (no `id` -> never emit a response).
        if is_notification {
            match method {
                "notifications/initialized" => {
                    if shared.roots.read().await.client_supports_roots {
                        let shared_clone = Arc::clone(&shared);
                        tokio::spawn(async move {
                            shared_clone.refresh_roots().await;
                        });
                    }
                }
                "notifications/roots/list_changed" => {
                    let shared_clone = Arc::clone(&shared);
                    tokio::spawn(async move {
                        shared_clone.refresh_roots().await;
                    });
                }
                "notifications/cancelled" => {
                    if let Some(target_id_val) = params.get("requestId")
                        && let Ok(target_id) =
                            serde_json::from_value::<JsonRpcId>(target_id_val.clone())
                    {
                        let guard = shared.active_tasks.lock().await;
                        if let Some(active) = guard.get(&target_id) {
                            active.cancelled.store(true, Ordering::SeqCst);
                            let _ = active.cancel_tx.send(true);
                        }
                    }
                }
                _ => {
                    // Per JSON-RPC 2.0 / MCP, ignore unknown notifications silently.
                }
            }
            continue;
        }

        let id = req_id.expect("non-notification has validated id");

        match method {
            "initialize" => {
                let negotiated = negotiate_protocol_version(&params);
                let supports_roots = params
                    .get("capabilities")
                    .and_then(|c| c.get("roots"))
                    .is_some_and(|r| r.is_object());
                {
                    let mut guard = shared.roots.write().await;
                    guard.client_supports_roots = supports_roots;
                    guard.loaded = false;
                    guard.roots.clear();
                }
                initialized = true;
                shared
                    .send_frame(OutboundFrame::Response {
                        id,
                        result: json!({
                            "protocolVersion": negotiated,
                            "capabilities": {
                                "tools": {}
                            },
                            "serverInfo": {
                                "name": "offrig",
                                "version": env!("CARGO_PKG_VERSION")
                            }
                        }),
                    })
                    .await;
            }
            "ping" => {
                shared
                    .send_frame(OutboundFrame::Response {
                        id,
                        result: json!({}),
                    })
                    .await;
            }
            "tools/list" => {
                if !initialized {
                    shared
                        .send_frame(OutboundFrame::Error {
                            id: Some(id),
                            code: JSONRPC_INVALID_REQUEST,
                            message: "server not initialized; call `initialize` first".to_string(),
                            data: None,
                        })
                        .await;
                    continue;
                }
                shared
                    .send_frame(OutboundFrame::Response {
                        id,
                        result: list_tools_payload(shared.config.read_only),
                    })
                    .await;
            }
            "tools/call" => {
                if !initialized {
                    shared
                        .send_frame(OutboundFrame::Error {
                            id: Some(id),
                            code: JSONRPC_INVALID_REQUEST,
                            message: "server not initialized; call `initialize` first".to_string(),
                            data: None,
                        })
                        .await;
                    continue;
                }

                let Some(params_obj) = params.as_object() else {
                    shared
                        .send_frame(OutboundFrame::Error {
                            id: Some(id),
                            code: JSONRPC_INVALID_PARAMS,
                            message: "`tools/call` params must be an object".to_string(),
                            data: None,
                        })
                        .await;
                    continue;
                };
                let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
                    shared
                        .send_frame(OutboundFrame::Error {
                            id: Some(id),
                            code: JSONRPC_INVALID_PARAMS,
                            message: "`tools/call` params missing string `name`".to_string(),
                            data: None,
                        })
                        .await;
                    continue;
                };
                let raw_args = params_obj
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let progress_token = params_obj
                    .get("_meta")
                    .and_then(Value::as_object)
                    .and_then(|m| m.get("progressToken"))
                    .filter(|t| t.is_string() || t.is_i64() || t.is_u64())
                    .cloned();

                let parsed_call = match parse_tool_call(
                    tool_name,
                    raw_args,
                    shared.config.read_only,
                    shared.config.output_limits,
                ) {
                    Ok(c) => c,
                    Err(msg) => {
                        shared
                            .send_frame(OutboundFrame::Error {
                                id: Some(id),
                                code: JSONRPC_INVALID_PARAMS,
                                message: msg,
                                data: None,
                            })
                            .await;
                        continue;
                    }
                };

                let (cancel_tx, cancel_rx) = watch::channel(false);
                let cancelled = Arc::new(AtomicBool::new(false));
                let cancelled_task = Arc::clone(&cancelled);
                let shared_task = Arc::clone(&shared);
                let id_task = id.clone();

                let handle = tokio::spawn(async move {
                    let result = dispatch_tool_call(
                        Arc::clone(&shared_task),
                        parsed_call,
                        progress_token,
                        cancel_rx,
                    )
                    .await;

                    if !cancelled_task.load(Ordering::SeqCst) {
                        match result {
                            Ok(call_result) => {
                                shared_task
                                    .send_frame(OutboundFrame::Response {
                                        id: id_task.clone(),
                                        result: call_result,
                                    })
                                    .await;
                            }
                            Err(msg) => {
                                shared_task
                                    .send_frame(OutboundFrame::Error {
                                        id: Some(id_task.clone()),
                                        code: JSONRPC_INTERNAL_ERROR,
                                        message: msg,
                                        data: None,
                                    })
                                    .await;
                            }
                        }
                    }

                    shared_task.active_tasks.lock().await.remove(&id_task);
                });

                shared.active_tasks.lock().await.insert(
                    id,
                    ActiveTask {
                        cancelled,
                        cancel_tx,
                        handle,
                    },
                );
            }
            other => {
                shared
                    .send_frame(OutboundFrame::Error {
                        id: Some(id),
                        code: JSONRPC_METHOD_NOT_FOUND,
                        message: format!("method `{other}` not found"),
                        data: None,
                    })
                    .await;
            }
        }
    }

    // On stdin EOF: drain in-flight tasks cleanly so pipelined requests finish emitting
    // responses. If the client's stdout pipe broke (client exited) or the drain window
    // elapses, cancel remaining tasks cleanly so `--isolated` Sandbox cleanup runs.
    let pending_tasks: Vec<ActiveTask> = {
        let mut guard = shared.active_tasks.lock().await;
        guard.drain().map(|(_, active)| active).collect()
    };
    if !pending_tasks.is_empty() {
        let (cancels, handles): (Vec<_>, Vec<_>) = pending_tasks
            .into_iter()
            .map(|t| ((t.cancelled, t.cancel_tx), t.handle))
            .unzip();

        let mut remaining_handles = handles;
        let mut all_finished = false;

        let drain_fut = async {
            for handle in &mut remaining_handles {
                let _ = handle.await;
            }
        };
        tokio::pin!(drain_fut);

        tokio::select! {
            _ = &mut drain_fut => {
                all_finished = true;
            }
            _ = wait_cancelled(&mut writer_closed_rx) => {}
            _ = tokio::time::sleep(EOF_DRAIN_TIMEOUT) => {}
        }

        if !all_finished {
            for (flag, tx) in cancels {
                flag.store(true, Ordering::SeqCst);
                let _ = tx.send(true);
            }
            let _ = tokio::time::timeout(FORCED_ABORT_DRAIN_TIMEOUT, drain_fut).await;
        }
    }

    drop(shared);
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

fn negotiate_protocol_version(params: &Value) -> &'static str {
    if let Some(requested) = params.get("protocolVersion").and_then(Value::as_str)
        && let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .find(|&&v| v == requested)
    {
        return matched;
    }
    PREFERRED_PROTOCOL_VERSION
}

fn parse_roots_result(result: &Value) -> Option<Vec<PathBuf>> {
    let arr = result.get("roots")?.as_array()?;
    let mut out = Vec::new();
    for item in arr {
        let Some(uri) = item.get("uri").and_then(Value::as_str) else {
            continue;
        };
        if let Some(path) = parse_file_uri(uri) {
            out.push(path);
        }
    }
    Some(out)
}

fn parse_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = if let Some(after_localhost) = rest.strip_prefix("localhost/") {
        format!("/{after_localhost}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return None;
    };
    let decoded = percent_decode_utf8(&path_part)?;
    Some(PathBuf::from(decoded))
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// MCP progress & execution sinks
// ---------------------------------------------------------------------------

struct McpProgressSink {
    shared: Arc<ServerShared>,
    progress_token: Option<Value>,
    progress_seq: AtomicU64,
}

impl McpProgressSink {
    fn new(shared: Arc<ServerShared>, progress_token: Option<Value>) -> Self {
        Self {
            shared,
            progress_token,
            progress_seq: AtomicU64::new(0),
        }
    }

    fn emit_message(&self, message: String) {
        if let Some(ref token) = self.progress_token {
            let seq = self.progress_seq.fetch_add(1, Ordering::Relaxed) + 1;
            self.shared.try_send_progress(token, seq, message);
        }
    }
}

#[async_trait]
impl ProgressSink for McpProgressSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.emit_message(render_progress_event(&event));
        Ok(())
    }

    async fn warning(&mut self, _message: String) -> Result<(), OffrigError> {
        Ok(())
    }

    async fn oom_event(&mut self, _sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.emit_message(crate::telemetry::format_oom_diagnostic(event));
        Ok(())
    }
}

struct McpExecutionSink {
    shared: Arc<ServerShared>,
    progress_token: Option<Value>,
    progress_seq: AtomicU64,
    stdout_buf: BoundedOutputBuffer,
    stderr_buf: BoundedOutputBuffer,
    warnings: Vec<String>,
    oom_events: Vec<OomEvent>,
    sandbox_seen: Option<String>,
    sync_seen: Option<SyncStats>,
    writeback_seen: Option<WritebackStats>,
    run_started_tx: Option<oneshot::Sender<()>>,
}

impl McpExecutionSink {
    fn new(
        shared: Arc<ServerShared>,
        progress_token: Option<Value>,
        max_output_bytes: usize,
        run_started_tx: Option<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            shared,
            progress_token,
            progress_seq: AtomicU64::new(0),
            stdout_buf: BoundedOutputBuffer::new(max_output_bytes),
            stderr_buf: BoundedOutputBuffer::new(max_output_bytes),
            warnings: Vec::new(),
            oom_events: Vec::new(),
            sandbox_seen: None,
            sync_seen: None,
            writeback_seen: None,
            run_started_tx,
        }
    }

    fn emit_progress_msg(&self, message: String) {
        if let Some(ref token) = self.progress_token {
            let seq = self.progress_seq.fetch_add(1, Ordering::Relaxed) + 1;
            self.shared.try_send_progress(token, seq, message);
        }
    }
}

#[async_trait]
impl ExecutionSink for McpExecutionSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.emit_progress_msg(render_progress_event(&event));
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }

    async fn sync_complete(&mut self, sandbox: &str, stats: &SyncStats) -> Result<(), OffrigError> {
        self.sandbox_seen = Some(sandbox.to_string());
        self.sync_seen = Some(stats.clone());
        Ok(())
    }

    async fn run_started(&mut self, _run_id: u64, sandbox: &str) -> Result<(), OffrigError> {
        self.sandbox_seen = Some(sandbox.to_string());
        if let Some(tx) = self.run_started_tx.take() {
            let _ = tx.send(());
        }
        Ok(())
    }

    async fn oom_event(&mut self, _sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.emit_progress_msg(crate::telemetry::format_oom_diagnostic(event));
        self.oom_events.push(event.clone());
        Ok(())
    }

    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stdout_buf.push(bytes);
        Ok(())
    }

    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stderr_buf.push(bytes);
        Ok(())
    }

    async fn writeback_complete(
        &mut self,
        sandbox: &str,
        stats: &WritebackStats,
    ) -> Result<(), OffrigError> {
        self.sandbox_seen = Some(sandbox.to_string());
        self.writeback_seen = Some(stats.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------

fn command_error_result(err: &OffrigError, secrets: &[&str]) -> Result<Value, String> {
    let message = redact_secrets_with_base64(&err.to_string(), secrets);
    let env = CommandErrorEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        exit_code: i32::from(err.exit_code()),
        error: ReportError {
            code: err.error_code().to_string(),
            message,
        },
    };
    let val = serde_json::to_value(env).map_err(|e| e.to_string())?;
    build_call_tool_result(val, true)
}

fn ok_envelope_result<T: Serialize>(env: T, secrets: &[&str]) -> Result<Value, String> {
    let mut val = serde_json::to_value(env).map_err(|e| e.to_string())?;
    if !secrets.is_empty() {
        redact_json_strings(&mut val, secrets);
    }
    build_call_tool_result(val, false)
}

fn redact_json_strings(val: &mut Value, secrets: &[&str]) {
    match val {
        Value::String(s) => {
            *s = redact_secrets_with_base64(s, secrets);
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_strings(item, secrets);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                redact_json_strings(v, secrets);
            }
        }
        _ => {}
    }
}

async fn dispatch_tool_call(
    shared: Arc<ServerShared>,
    call: ParsedToolCall,
    progress_token: Option<Value>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Value, String> {
    match call {
        ParsedToolCall::Run(args) => dispatch_run(shared, args, progress_token, cancel_rx).await,
        ParsedToolCall::SyncPull(args) => {
            tokio::select! {
                res = dispatch_sync_pull(Arc::clone(&shared), args, progress_token) => res,
                _ = wait_cancelled(&mut cancel_rx) => Ok(json!({ "content": [], "isError": true })),
            }
        }
        other => {
            tokio::select! {
                res = dispatch_management(Arc::clone(&shared), other, progress_token) => res,
                _ = wait_cancelled(&mut cancel_rx) => Ok(json!({ "content": [], "isError": true })),
            }
        }
    }
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn effective_rig_arg<'a>(tool_rig: Option<&'a str>, cli_rig: Option<&'a str>) -> Option<&'a str> {
    tool_rig.or(cli_rig)
}

async fn resolve_worktree_provider(
    shared: &ServerShared,
    tool_cwd: Option<&str>,
    tool_rig: Option<&str>,
) -> Result<
    (
        PathBuf,
        WorktreeLayout,
        ResolvedConfig,
        String,
        ProviderRuntimeEnv,
        Arc<dyn Provider>,
    ),
    (OffrigError, Vec<String>),
> {
    let cwd = shared
        .resolve_cwd(tool_cwd)
        .await
        .map_err(|e| (e, Vec::new()))?;
    let layout = WorktreeLayout::discover(&cwd).map_err(|e| (e, Vec::new()))?;
    let cfg = shared
        .config
        .load_worktree_config(&layout.root)
        .map_err(|e| (e, Vec::new()))?;
    let rig_override = effective_rig_arg(tool_rig, shared.config.default_rig.as_deref());
    let rig = cfg.effective_rig(rig_override);
    let rig_cfg = cfg.resolve_active_rig(&rig).map_err(|e| (e, Vec::new()))?;
    let provider_env = shared
        .config
        .resolve_provider_runtime_env(&rig_cfg)
        .await
        .map_err(|e| (e, Vec::new()))?;
    let secret_vals: Vec<String> = provider_env
        .secret_values()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let provider = shared
        .config
        .build_provider(&rig_cfg, &provider_env)
        .await
        .map_err(|e| (e, secret_vals.clone()))?;
    Ok((cwd, layout, cfg, rig, provider_env, provider))
}

async fn dispatch_management(
    shared: Arc<ServerShared>,
    call: ParsedToolCall,
    progress_token: Option<Value>,
) -> Result<Value, String> {
    let timing = shared.config.progress_timing;
    let mut sink = McpProgressSink::new(Arc::clone(&shared), progress_token);

    match call {
        ParsedToolCall::Status(args) => {
            let (_cwd, layout, cfg, rig, _penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let secret_vals: Vec<String> = _penv
                .secret_values()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let refs: Vec<&str> = secret_vals.iter().map(String::as_str).collect();
            match execute_status_envelope(provider.as_ref(), &cfg, &layout, Some(&rig)).await {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::Doctor(args) => {
            let cwd = match shared.resolve_cwd(args.cwd.as_deref()).await {
                Ok(c) => c,
                Err(err) => return command_error_result(&err, &[]),
            };
            let current_exe = std::env::current_exe().ok();
            let runtime_env = if shared.config.env_overrides.is_some() {
                ProviderRuntimeEnv::with_docker_host(shared.config.lookup_env("DOCKER_HOST"))
            } else {
                ProviderRuntimeEnv::from_process_env()
            };
            let ssh_bin = resolve_ssh_bin();
            let rig_arg = if args.all { None } else { args.rig.clone() };
            let doctor_args = DoctorArgs {
                rig: rig_arg,
                all: args.all,
                offline: args.offline,
                json: true,
            };
            let user_cfg_override = shared
                .config
                .user_config_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            let env_lookup = |k: &str| {
                if k == crate::config::ENV_OFFRIG_CONFIG
                    && let Some(ref p) = user_cfg_override
                {
                    return Some(p.clone());
                }
                shared.config.lookup_env(k)
            };
            match run_doctor_envelope_with_env(
                &doctor_args,
                &cwd,
                current_exe.as_deref(),
                &runtime_env,
                &ssh_bin,
                env_lookup,
            )
            .await
            {
                Ok((env, _exit_code)) => ok_envelope_result(env, &[]),
                Err(err) => command_error_result(&err, &[]),
            }
        }

        ParsedToolCall::RigList(_) => {
            let config_path = match shared.config.effective_user_config_path() {
                Ok(p) => p,
                Err(err) => return command_error_result(&err, &[]),
            };
            match execute_rig_list_envelope(&config_path) {
                Ok(env) => ok_envelope_result(env, &[]),
                Err(err) => command_error_result(&err, &[]),
            }
        }

        ParsedToolCall::RigStatus(args) => {
            let config_path = match shared.config.effective_user_config_path() {
                Ok(p) => p,
                Err(err) => return command_error_result(&err, &[]),
            };
            let runtime_env = if shared.config.env_overrides.is_some() {
                ProviderRuntimeEnv::with_docker_host(shared.config.lookup_env("DOCKER_HOST"))
            } else {
                ProviderRuntimeEnv::from_process_env()
            };
            let ssh_bin = resolve_ssh_bin();
            let state_dir = crate::deploy::resolve_state_dir().ok();
            let target_name = if args.all {
                None
            } else {
                args.name
                    .as_deref()
                    .or(shared.config.default_rig.as_deref())
            };
            match execute_rig_status_envelope(
                &config_path,
                target_name,
                args.all,
                &runtime_env,
                &ssh_bin,
                state_dir.as_deref(),
            )
            .await
            {
                Ok((env, _exit_code)) => ok_envelope_result(env, &[]),
                Err(err) => command_error_result(&err, &[]),
            }
        }

        ParsedToolCall::SandboxList(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_sandbox_list_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.all,
                Some(&rig),
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SandboxStatus(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_sandbox_status_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.target.as_deref(),
                Some(&rig),
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SandboxResize(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_sandbox_resize_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.target.as_deref(),
                args.cpu,
                args.memory_mib,
                args.disk_mib,
                Some(&rig),
            )
            .await
            {
                Ok(env) => {
                    shared
                        .config
                        .best_effort_invalidate(&rig, Some(&env.sandbox.id.0), None)
                        .await;
                    ok_envelope_result(env, &refs)
                }
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SandboxReset(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            shared
                .config
                .best_effort_invalidate(&rig, None, Some(&layout.worktree_hash))
                .await;
            match execute_sandbox_reset_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                Some(&rig),
                timing,
                &mut sink,
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SandboxStop(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_sandbox_stop_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.target.as_deref(),
                false,
                Some(&rig),
            )
            .await
            {
                Ok(env) => {
                    for sb in &env.stopped {
                        shared
                            .config
                            .best_effort_invalidate(&rig, Some(&sb.id.0), None)
                            .await;
                    }
                    ok_envelope_result(env, &refs)
                }
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SandboxRm(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_sandbox_rm_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.target.as_deref(),
                false,
                Some(&rig),
                &mut sink,
            )
            .await
            {
                Ok(env) => {
                    for sb in &env.removed {
                        shared
                            .config
                            .best_effort_invalidate(&rig, Some(&sb.id.0), None)
                            .await;
                    }
                    ok_envelope_result(env, &refs)
                }
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapList(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_snap_list_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.kind.map(|k| k.to_cli()),
                args.all,
                Some(&rig),
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapInspect(args) => {
            let (_cwd, _layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_snap_inspect_envelope(provider.as_ref(), &cfg, &args.target, Some(&rig))
                .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapBuild(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            let target = args
                .target
                .map(|t| t.to_cli())
                .unwrap_or(SnapBuildTarget::All);
            match execute_snap_build_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                target,
                args.force,
                args.no_cache,
                Some(&rig),
                timing,
                &mut sink,
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapSave(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_snap_save_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                &args.name,
                args.force,
                args.allow_secrets,
                Some(&rig),
                timing,
                &mut sink,
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapRollback(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            shared
                .config
                .best_effort_invalidate(&rig, None, Some(&layout.worktree_hash))
                .await;
            match execute_snap_rollback_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                &args.name,
                Some(&rig),
                timing,
                &mut sink,
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapPrune(args) => {
            let (_cwd, layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_snap_prune_envelope(
                provider.as_ref(),
                &cfg,
                &layout,
                args.keep.unwrap_or(2),
                args.older_than.as_deref(),
                args.dry_run,
                Some(&rig),
            )
            .await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::SnapRm(args) => {
            let (_cwd, _layout, cfg, rig, penv, provider) =
                match resolve_worktree_provider(&shared, args.cwd.as_deref(), args.rig.as_deref())
                    .await
                {
                    Ok(v) => v,
                    Err((err, secrets)) => {
                        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                        return command_error_result(&err, &refs);
                    }
                };
            let refs = penv.secret_values();
            match execute_snap_rm_envelope(provider.as_ref(), &cfg, &args.target, Some(&rig)).await
            {
                Ok(env) => ok_envelope_result(env, &refs),
                Err(err) => command_error_result(&err, &refs),
            }
        }

        ParsedToolCall::Run(_) | ParsedToolCall::SyncPull(_) => {
            unreachable!("handled directly in dispatch_tool_call")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct SyncPullErrorEnvelope {
    schema_version: u32,
    exit_code: i32,
    rig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    writeback: Option<WritebackStats>,
    error: ReportError,
}

async fn dispatch_sync_pull(
    shared: Arc<ServerShared>,
    args: SyncPullToolArgs,
    progress_token: Option<Value>,
) -> Result<Value, String> {
    let cwd = match shared.resolve_cwd(args.cwd.as_deref()).await {
        Ok(c) => c,
        Err(err) => return command_error_result(&err, &[]),
    };
    let layout = match WorktreeLayout::discover(&cwd) {
        Ok(l) => l,
        Err(err) => return command_error_result(&err, &[]),
    };
    let cfg = match shared.config.load_worktree_config(&layout.root) {
        Ok(c) => c,
        Err(err) => return command_error_result(&err, &[]),
    };
    let rig_override = effective_rig_arg(args.rig.as_deref(), shared.config.default_rig.as_deref());
    let rig = cfg.effective_rig(rig_override);
    let rig_cfg = match cfg.resolve_active_rig(&rig) {
        Ok(r) => r,
        Err(err) => return command_error_result(&err, &[]),
    };
    let provider_env = match shared.config.resolve_provider_runtime_env(&rig_cfg).await {
        Ok(e) => e,
        Err(err) => return command_error_result(&err, &[]),
    };
    let secret_refs = provider_env.secret_values();
    let conflict_policy = args
        .conflict
        .map(|c| c.to_cli().to_policy())
        .unwrap_or(cfg.sync.conflict);

    let mut sink = McpExecutionSink::new(
        Arc::clone(&shared),
        progress_token,
        shared.config.output_limits.default_bytes,
        None,
    );

    let daemon_attempt = if !shared.config.no_daemon {
        match shared.config.effective_daemon_config() {
            Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
                Ok(DaemonConnectOutcome::Connected { stream, .. }) => {
                    let req = DaemonSyncPullRequest {
                        layout: layout.clone(),
                        config: cfg.clone(),
                        rig: rig.clone(),
                        provider_env: provider_env.clone(),
                        pull_globs: args.pull.clone(),
                        conflict_policy,
                        quiet: false,
                    };
                    Some(sync_pull_via_daemon_stream_with_sink(stream, req, &mut sink).await)
                }
                Ok(DaemonConnectOutcome::FallbackBusy { .. }) => None,
                Err(err) => Some(Err(Box::new(CoreSyncPullError {
                    error: err,
                    sandbox: None,
                    writeback: None,
                }))),
            },
            Err(err) => Some(Err(Box::new(CoreSyncPullError {
                error: err,
                sandbox: None,
                writeback: None,
            }))),
        }
    } else {
        None
    };

    let result = match daemon_attempt {
        Some(res) => res,
        None => match shared.config.build_provider(&rig_cfg, &provider_env).await {
            Ok(provider) => {
                sync_pull_with_provider_and_sink(
                    provider.as_ref(),
                    &cfg,
                    &layout,
                    &rig,
                    provider_env.clone(),
                    args.pull,
                    conflict_policy,
                    false,
                    &mut sink,
                )
                .await
            }
            Err(err) => Err(Box::new(CoreSyncPullError {
                error: err,
                sandbox: None,
                writeback: None,
            })),
        },
    };

    match result {
        Ok((sandbox, writeback)) => {
            let env = SyncPullEnvelope {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                rig,
                sandbox,
                writeback,
            };
            ok_envelope_result(env, &secret_refs)
        }
        Err(core_err) => {
            let env = SyncPullErrorEnvelope {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                exit_code: i32::from(core_err.error.exit_code()),
                rig,
                sandbox: core_err.sandbox,
                writeback: core_err.writeback,
                error: ReportError {
                    code: core_err.error.error_code().to_string(),
                    message: redact_secrets_with_base64(&core_err.error.to_string(), &secret_refs),
                },
            };
            let val = serde_json::to_value(env).map_err(|e| e.to_string())?;
            build_call_tool_result(val, true)
        }
    }
}

async fn dispatch_run(
    shared: Arc<ServerShared>,
    args: RunToolArgs,
    progress_token: Option<Value>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Value, String> {
    let started = Instant::now();
    let max_output_bytes = args
        .max_output_bytes
        .unwrap_or(shared.config.output_limits.default_bytes);
    let early_rig = args
        .rig
        .clone()
        .or_else(|| shared.config.default_rig.clone())
        .unwrap_or_else(|| "local".to_string());

    let build_early_error = |rig: &str, err: &OffrigError, secrets: &[&str]| {
        let mut report = RunReport::error_envelope(ErrorEnvelopeContext::early(rig, true), err);
        if let Some(ref mut re) = report.error {
            re.message = redact_secrets_with_base64(&re.message, secrets);
        }
        let env = McpRunEnvelope {
            report,
            stdout_truncated: false,
            stderr_truncated: false,
            stdout_total_bytes: 0,
            stderr_total_bytes: 0,
            max_output_bytes,
            warnings: Vec::new(),
        };
        serde_json::to_value(env)
            .map_err(|e| e.to_string())
            .and_then(|v| build_call_tool_result(v, true))
    };

    let cwd = match shared.resolve_cwd(args.cwd.as_deref()).await {
        Ok(c) => c,
        Err(err) => return build_early_error(&early_rig, &err, &[]),
    };

    let report_file_path: Option<PathBuf> = args.report_file.as_deref().map(|raw| {
        let p = PathBuf::from(raw);
        if p.is_absolute() { p } else { cwd.join(p) }
    });
    if let Some(ref rf) = report_file_path
        && let Err(err) = validate_report_file_path(rf)
    {
        return build_early_error(&early_rig, &err, &[]);
    }

    let layout = match WorktreeLayout::discover(&cwd) {
        Ok(l) => l,
        Err(err) => return build_early_error(&early_rig, &err, &[]),
    };
    let cfg = match shared.config.load_worktree_config(&layout.root) {
        Ok(c) => c,
        Err(err) => return build_early_error(&early_rig, &err, &[]),
    };
    let rig_override = effective_rig_arg(args.rig.as_deref(), shared.config.default_rig.as_deref());
    let effective_rig = cfg.effective_rig(rig_override);
    let rig_cfg = match cfg.validate_run_activation(&effective_rig) {
        Ok(r) => r,
        Err(err) => return build_early_error(&effective_rig, &err, &[]),
    };
    let provider_env = match shared.config.resolve_provider_runtime_env(&rig_cfg).await {
        Ok(e) => e,
        Err(err) => return build_early_error(&effective_rig, &err, &[]),
    };

    let mut env_specs: Vec<String> = Vec::with_capacity(args.pass_env.len() + args.env.len());
    for key in &args.pass_env {
        env_specs.push(key.clone());
    }
    for (k, v) in &args.env {
        env_specs.push(format!("{k}={v}"));
    }

    let cli_run_args = RunArgs {
        rig: Some(effective_rig.clone()),
        env: env_specs,
        secret: args.secrets.clone(),
        port: args.ports.clone(),
        reverse_port: args.reverse_ports.clone(),
        no_ports: args.no_ports,
        json: None,
        report_file: report_file_path.clone(),
        tty: false,
        no_tty: true,
        isolated: args.isolated,
        recreate: args.recreate,
        ro: args.ro,
        pull: args.pull.clone(),
        conflict: args.conflict.map(|c| c.to_cli()),
        no_daemon: shared.config.no_daemon,
    };

    let io_cfg = RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    };

    let mut daemon_req =
        match build_daemon_run_request(&cfg, &layout, &cli_run_args, &args.cmd, io_cfg, false) {
            Ok(r) => r,
            Err(err) => {
                let p_refs = provider_env.secret_values();
                return build_early_error(&effective_rig, &err, &p_refs);
            }
        };
    // Re-resolve env using `shared.config.lookup_env` when test `env_overrides` are installed.
    if shared.config.env_overrides.is_some() {
        match cfg.resolve_run_env(&cli_run_args.env, |k| shared.config.lookup_env(k)) {
            Ok(resolved) => daemon_req.remote_env = resolved,
            Err(err) => {
                let p_refs = provider_env.secret_values();
                return build_early_error(&effective_rig, &err, &p_refs);
            }
        }
        match cfg.resolve_run_env(&[], |k| shared.config.lookup_env(k)) {
            Ok(resolved) => daemon_req.deps_env = resolved,
            Err(err) => {
                let p_refs = provider_env.secret_values();
                return build_early_error(&effective_rig, &err, &p_refs);
            }
        }
        let requested_secrets = cfg
            .effective_secret_names(&cli_run_args.secret)
            .unwrap_or_default();
        if let Err(err) = crate::config::validate_env_secret_collisions(
            &daemon_req.remote_env,
            &requested_secrets,
        ) {
            let p_refs = provider_env.secret_values();
            return build_early_error(&effective_rig, &err, &p_refs);
        }
    }

    // Stream stdout/stderr chunks directly to `McpExecutionSink` (zero unbounded daemon buffering).
    daemon_req.capture_streams = false;
    daemon_req.emit_stream_events = false;
    daemon_req.quiet = false;
    daemon_req.suppress_progress = false;
    daemon_req.pty = None;
    daemon_req.stdin_closed = true;

    let resolver = shared.config.secret_resolver();
    if let Err(err) =
        populate_run_request_secrets(&mut daemon_req, &cli_run_args.secret, &resolver).await
    {
        let p_refs = provider_env.secret_values();
        return build_early_error(&effective_rig, &err, &p_refs);
    }
    daemon_req.provider_env = provider_env.clone();

    // Gather all redaction needles: resolved run secrets + Provider credentials.
    let mut redaction_owned: Vec<String> = daemon_req
        .secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect();
    for s in provider_env.secret_values() {
        redaction_owned.push(s.to_string());
    }
    let redaction_refs: Vec<&str> = redaction_owned.iter().map(String::as_str).collect();

    let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(16);
    let (run_started_tx, run_started_rx) = oneshot::channel::<()>();
    let mut sink = McpExecutionSink::new(
        Arc::clone(&shared),
        progress_token,
        max_output_bytes,
        Some(run_started_tx),
    );

    let git_provider: Arc<dyn GitCredentialProvider> = Arc::new(LocalGitCredentialProvider::new(
        &cfg.git.credential_hosts,
        true,
    ));

    // Resolve daemon connection or direct Provider BEFORE driving execution + timeout/cancel.
    let mut pre_warnings: Vec<String> = Vec::new();
    let daemon_stream = if !shared.config.no_daemon {
        match shared.config.effective_daemon_config() {
            Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
                Ok(DaemonConnectOutcome::Connected { stream, .. }) => Some(stream),
                Ok(DaemonConnectOutcome::FallbackBusy { active_runs }) => {
                    pre_warnings.push(format!(
                        "older Local daemon is serving {active_runs} active Run(s); \
                         falling back to in-process execution (`--no-daemon`) for this Run"
                    ));
                    None
                }
                Err(err) => return build_early_error(&effective_rig, &err, &redaction_refs),
            },
            Err(err) => return build_early_error(&effective_rig, &err, &redaction_refs),
        }
    } else {
        None
    };

    let direct_provider = if daemon_stream.is_none() {
        match shared.config.build_provider(&rig_cfg, &provider_env).await {
            Ok(p) => Some(p),
            Err(err) => return build_early_error(&effective_rig, &err, &redaction_refs),
        }
    } else {
        None
    };

    let timing = shared.config.progress_timing;
    let cancel_grace = shared.config.cancel_grace;
    let timeout_secs = args.timeout_secs;

    let mut has_started = false;
    let mut timed_out = false;
    let mut cancelled_by_client = false;

    let exec_result: Option<Result<Result<RunExecutionResult, Box<CoreRunError>>, OffrigError>> = {
        let run_fut = async {
            if let Some(stream) = daemon_stream {
                let (res, _) = run_via_daemon_stream_with_sink(
                    stream,
                    daemon_req,
                    input_rx,
                    git_provider,
                    &mut sink,
                )
                .await;
                res
            } else {
                let provider =
                    direct_provider.expect("direct provider built when no daemon stream");
                Ok(execute_run_core_with_timing(
                    provider.as_ref(),
                    None,
                    daemon_req,
                    input_rx,
                    None,
                    Some(git_provider),
                    timing,
                    &mut sink,
                )
                .await)
            }
        };
        tokio::pin!(run_fut);
        tokio::pin!(run_started_rx);

        let timeout_sleep = async {
            if let Some(secs) = timeout_secs {
                tokio::time::sleep(Duration::from_secs(secs)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(timeout_sleep);

        loop {
            tokio::select! {
                biased;
                res = &mut run_fut => break Some(res),
                started_res = &mut run_started_rx, if !has_started => {
                    if started_res.is_ok() {
                        has_started = true;
                    }
                }
                _ = &mut timeout_sleep => {
                    timed_out = true;
                    if !has_started {
                        break None;
                    }
                    let _ = input_tx
                        .send(RunInputControl::Signal {
                            signal: RunSignalKind::Int,
                            forced_abort: false,
                        })
                        .await;
                    match tokio::time::timeout(cancel_grace, &mut run_fut).await {
                        Ok(res) => break Some(res),
                        Err(_) => {
                            let _ = input_tx
                                .send(RunInputControl::Signal {
                                    signal: RunSignalKind::Term,
                                    forced_abort: true,
                                })
                                .await;
                            match tokio::time::timeout(FORCED_ABORT_DRAIN_TIMEOUT, &mut run_fut).await {
                                Ok(res) => break Some(res),
                                Err(_) => break None,
                            }
                        }
                    }
                }
                _ = wait_cancelled(&mut cancel_rx) => {
                    cancelled_by_client = true;
                    if !has_started {
                        break None;
                    }
                    let _ = input_tx
                        .send(RunInputControl::Signal {
                            signal: RunSignalKind::Int,
                            forced_abort: false,
                        })
                        .await;
                    match tokio::time::timeout(cancel_grace, &mut run_fut).await {
                        Ok(res) => break Some(res),
                        Err(_) => {
                            let _ = input_tx
                                .send(RunInputControl::Signal {
                                    signal: RunSignalKind::Term,
                                    forced_abort: true,
                                })
                                .await;
                            match tokio::time::timeout(FORCED_ABORT_DRAIN_TIMEOUT, &mut run_fut).await {
                                Ok(res) => break Some(res),
                                Err(_) => break None,
                            }
                        }
                    }
                }
            }
        }
    };

    if cancelled_by_client {
        return Ok(json!({ "content": [], "isError": true }));
    }

    let stdout_res = sink.stdout_buf.finish();
    let stderr_res = sink.stderr_buf.finish();
    let redacted_stdout = redact_secrets_with_base64(&stdout_res.text, &redaction_refs);
    let redacted_stderr = redact_secrets_with_base64(&stderr_res.text, &redaction_refs);

    let mut warnings = pre_warnings;
    warnings.extend(sink.warnings);
    for w in &mut warnings {
        *w = redact_secrets_with_base64(w, &redaction_refs);
    }

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut report = if timed_out {
        let secs = timeout_secs.unwrap_or(0);
        let base_report = match exec_result {
            Some(Ok(Ok(exec))) => Some(exec.report),
            _ => None,
        };
        let (sandbox, sync, writeback, telemetry) = match base_report {
            Some(r) => (r.sandbox, r.sync, r.writeback, r.telemetry),
            None => (
                sink.sandbox_seen,
                sink.sync_seen,
                sink.writeback_seen,
                crate::telemetry::RunTelemetry {
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: sink.oom_events,
                    estimated_cost_usd: None,
                },
            ),
        };
        RunReport {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            exit_code: 125,
            signal: None,
            duration_ms,
            rig: effective_rig.clone(),
            sandbox,
            sync,
            writeback,
            stdout: Some(redacted_stdout),
            stderr: Some(redacted_stderr),
            telemetry,
            error: Some(ReportError {
                code: "run_timeout".to_string(),
                message: format!(
                    "Run exceeded timeout_secs ({secs}s); raise `timeout_secs` on `offrig_run` \
                     or break the command into smaller steps"
                ),
            }),
        }
    } else {
        match exec_result {
            Some(Ok(Ok(exec))) => {
                let mut r = exec.report;
                r.stdout = Some(redacted_stdout);
                r.stderr = Some(redacted_stderr);
                if let Some(ref mut re) = r.error {
                    re.message = redact_secrets_with_base64(&re.message, &redaction_refs);
                }
                r
            }
            Some(Ok(Err(core_err))) => {
                let ctx = ErrorEnvelopeContext {
                    rig: effective_rig.clone(),
                    sandbox: core_err.sandbox.or(sink.sandbox_seen),
                    sync: core_err.sync.or(sink.sync_seen),
                    writeback: core_err.writeback.or(sink.writeback_seen),
                    duration_ms: if core_err.duration_ms > 0 {
                        core_err.duration_ms
                    } else {
                        duration_ms
                    },
                    include_streams: true,
                    stdout: redacted_stdout,
                    stderr: redacted_stderr,
                };
                let mut r = RunReport::error_envelope(ctx, &core_err.error);
                if let Some(ref mut re) = r.error {
                    re.message = redact_secrets_with_base64(&re.message, &redaction_refs);
                }
                if !sink.oom_events.is_empty() {
                    r.telemetry.oom_events = sink.oom_events;
                }
                r
            }
            Some(Err(err)) => {
                let ctx = ErrorEnvelopeContext {
                    rig: effective_rig.clone(),
                    sandbox: sink.sandbox_seen,
                    sync: sink.sync_seen,
                    writeback: sink.writeback_seen,
                    duration_ms,
                    include_streams: true,
                    stdout: redacted_stdout,
                    stderr: redacted_stderr,
                };
                let mut r = RunReport::error_envelope(ctx, &err);
                if let Some(ref mut re) = r.error {
                    re.message = redact_secrets_with_base64(&re.message, &redaction_refs);
                }
                r
            }
            None => {
                let err = OffrigError::Sync("Run aborted before completion".to_string());
                let ctx = ErrorEnvelopeContext {
                    rig: effective_rig.clone(),
                    sandbox: sink.sandbox_seen,
                    sync: sink.sync_seen,
                    writeback: sink.writeback_seen,
                    duration_ms,
                    include_streams: true,
                    stdout: redacted_stdout,
                    stderr: redacted_stderr,
                };
                RunReport::error_envelope(ctx, &err)
            }
        }
    };

    if let Some(ref rf_path) = report_file_path
        && let Err(write_err) = write_report_file_atomic(rf_path, &report)
    {
        let redacted_write_err =
            redact_secrets_with_base64(&write_err.to_string(), &redaction_refs);
        warnings.push(redacted_write_err.clone());
        if report.error.is_none() {
            report.exit_code = i32::from(write_err.exit_code());
            report.error = Some(ReportError {
                code: write_err.error_code().to_string(),
                message: redacted_write_err,
            });
        }
    }

    let is_error = report.error.is_some();
    let envelope = McpRunEnvelope {
        report,
        stdout_truncated: stdout_res.truncated,
        stderr_truncated: stderr_res.truncated,
        stdout_total_bytes: stdout_res.total_bytes,
        stderr_total_bytes: stderr_res.total_bytes,
        max_output_bytes,
        warnings,
    };
    let val = serde_json::to_value(envelope).map_err(|e| e.to_string())?;
    build_call_tool_result(val, is_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_uris_with_percent_encoding_and_ignores_non_file_uris() {
        assert_eq!(
            parse_file_uri("file:///tmp/my%20repo/src"),
            Some(PathBuf::from("/tmp/my repo/src"))
        );
        assert_eq!(
            parse_file_uri("file://localhost/var/work"),
            Some(PathBuf::from("/var/work"))
        );
        assert_eq!(parse_file_uri("https://example.com/repo"), None);
    }

    #[test]
    fn negotiates_supported_mcp_revisions_and_falls_back_to_2025_11_25() {
        assert_eq!(
            negotiate_protocol_version(&json!({"protocolVersion": "2025-11-25"})),
            "2025-11-25"
        );
        assert_eq!(
            negotiate_protocol_version(&json!({"protocolVersion": "2025-06-18"})),
            "2025-06-18"
        );
        assert_eq!(
            negotiate_protocol_version(&json!({"protocolVersion": "2025-03-26"})),
            "2025-03-26"
        );
        assert_eq!(
            negotiate_protocol_version(&json!({"protocolVersion": "2099-01-01"})),
            "2025-11-25"
        );
    }
}
