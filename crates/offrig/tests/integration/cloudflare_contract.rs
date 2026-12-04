//! Offline contract test suite for `CloudflareProvider`, `tokio-tungstenite` `BoxedStream`
//! transport, **Local daemon** 3-secret `credential_tag` rotation, `offrig rig add/status/doctor`,
//! and sticky `dev.offrig.last_stop_warning` delivery (`SPI-1494`, `ADR-0017`).
//!
//! Uses an in-process mock **Cloudflare Gateway** (`tokio::net::TcpListener` multiplexing
//! HTTP/1.1 REST and `tokio-tungstenite` WebSocket upgrades) that bridges WebSocket binary
//! frames directly to the real locally built host `offrigd worker` binary for genuine `yamux`
//! delta sync, remote execution, `> 256 KiB` chunked streaming, and **Write-back**.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::offrigd_bin;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use offrig::cli::{RigAddArgs, RigCommand, RigProviderArg, RunArgs, SandboxCommand};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::commands::run_sandbox_with_config;
use offrig::config::{
    DEFAULT_CLOUDFLARE_DISK_MIB, DEFAULT_CLOUDFLARE_IDLE_MINUTES, DockerMode, ResolvedConfig,
    RigConfig, RigProviderConfig,
};
use offrig::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use offrig::error::OffrigError;
use offrig::provider::cloudflare::{CloudflareProvider, CloudflareProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq,
    LBL_LAST_STOP_WARNING, Provider, ProviderError, ProviderRuntimeEnv, ResourceSpec,
    SandboxFilter, SandboxKind, SandboxState, SnapshotFilter, SnapshotKind, SnapshotMeta,
    TargetArch,
};
use offrig::runner::{
    ExecutionSink, RunIoConfig, build_daemon_run_request, execute_run_core,
    run_with_provider_and_config,
};
use offrig::secrets::SecretValue;
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command as TokioCommand;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request as WsReq, Response as WsResp};
use tokio_tungstenite::tungstenite::http::HeaderValue;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("offrig-cf-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_fake_x86_64_elf(path: &Path) -> String {
    let mut buf = vec![0u8; 128];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    fs::write(path, &buf).unwrap();
    let hash = blake3::hash(&buf).to_hex().to_string();
    format!("{}:{hash}", offrig_protocol::PROTOCOL_VERSION)
}

// ---------------------------------------------------------------------------
// In-process mock Cloudflare Gateway (HTTP/1.1 REST + tokio-tungstenite WS)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockSnapshot {
    id: String,
    tag: String,
    kind: String,
    name: Option<String>,
    env_hash: String,
    repo: Option<String>,
    lock_hash: Option<String>,
    arch: String,
    image_digest: String,
    age_days: u64,
    status: String,
    polls_until_ready: usize,
    size_bytes: Option<u64>,
}

#[derive(Clone)]
struct MockSandbox {
    id: String,
    name: String,
    kind: String,
    state: String,
    env_hash: String,
    lock_hash: String,
    worktree_hash: String,
    worktree_path: String,
    repo_id: String,
    image: String,
    image_id: String,
    cpu: u32,
    memory_mib: u64,
    disk_mib: u64,
    docker_mode: String,
    idle_minutes: u64,
    hold_cap_minutes: u64,
    source_snapshot_id: String,
    worker_uploaded_fp: Option<String>,
    supervisor_ready: bool,
    last_stop_warning: Option<String>,
    expired_l2: bool,
    resize_leak_block: bool,
}

struct MockGatewayState {
    expected_token: String,
    expected_cf_id: Option<String>,
    expected_cf_secret: Option<String>,
    current_image_digest: String,
    host_offrigd: PathBuf,
    remote_root: PathBuf,
    snapshots: HashMap<String, MockSnapshot>,
    sandboxes: HashMap<String, MockSandbox>,
    next_id: u64,
    upload_calls: usize,
    supervisor_calls: usize,
    stream_428_calls: usize,
    stream_101_calls: usize,
    ping_frames_received: Arc<AtomicUsize>,
    max_client_binary_frame: Arc<AtomicUsize>,
    probe_tokens_seen: Vec<String>,
}

impl MockGatewayState {
    fn new(
        token: &str,
        cf_id: Option<&str>,
        cf_secret: Option<&str>,
        host_offrigd: PathBuf,
        remote_root: PathBuf,
    ) -> Self {
        Self {
            expected_token: token.to_string(),
            expected_cf_id: cf_id.map(str::to_string),
            expected_cf_secret: cf_secret.map(str::to_string),
            current_image_digest: "sha256:gateway-v1".to_string(),
            host_offrigd,
            remote_root,
            snapshots: HashMap::new(),
            sandboxes: HashMap::new(),
            next_id: 1,
            upload_calls: 0,
            supervisor_calls: 0,
            stream_428_calls: 0,
            stream_101_calls: 0,
            ping_frames_received: Arc::new(AtomicUsize::new(0)),
            max_client_binary_frame: Arc::new(AtomicUsize::new(0)),
            probe_tokens_seen: Vec::new(),
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}-{id}")
    }
}

fn snapshot_to_json(s: &MockSnapshot) -> Value {
    json!({
        "id": s.id,
        "tag": s.tag,
        "kind": s.kind,
        "name": s.name,
        "env_hash": s.env_hash,
        "repo": s.repo,
        "lock_hash": s.lock_hash,
        "arch": s.arch,
        "created_at": "2026-12-01T00:00:00Z",
        "size_bytes": s.size_bytes,
        "status": s.status,
        "labels": { "dev.offrig.managed": "true" }
    })
}

fn sandbox_to_json(sb: &MockSandbox) -> Value {
    let mut labels = serde_json::Map::new();
    labels.insert("dev.offrig.managed".to_string(), json!("true"));
    if let Some(ref warn) = sb.last_stop_warning {
        labels.insert(LBL_LAST_STOP_WARNING.to_string(), json!(warn));
    }
    json!({
        "id": sb.id,
        "name": sb.name,
        "kind": sb.kind,
        "state": sb.state,
        "env_hash": sb.env_hash,
        "lock_hash": sb.lock_hash,
        "applied_lock_hash": sb.lock_hash,
        "worktree_hash": sb.worktree_hash,
        "worktree_path": sb.worktree_path,
        "repo_id": sb.repo_id,
        "image": sb.image,
        "image_id": sb.image_id,
        "arch": "x86_64",
        "created_at": "2026-12-01T00:00:00Z",
        "resources": {
            "cpu": sb.cpu,
            "memory_mib": sb.memory_mib,
            "disk_mib": sb.disk_mib
        },
        "docker_mode": sb.docker_mode,
        "idle_minutes": sb.idle_minutes,
        "hold_cap_minutes": sb.hold_cap_minutes,
        "labels": labels
    })
}

async fn start_mock_gateway(
    state: Arc<Mutex<MockGatewayState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_mock_conn(stream, st).await;
            });
        }
    });
    (base_url, handle)
}

async fn handle_mock_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockGatewayState>>,
) -> std::io::Result<()> {
    // Peek raw HTTP request head without consuming bytes needed by tokio-tungstenite on upgrade.
    let mut peek_buf = vec![0u8; 16 * 1024];
    let n = stream.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }
    let head_end = peek_buf[..n]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(n);
    let head_str = String::from_utf8_lossy(&peek_buf[..head_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_ws_upgrade = headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    // Check auth on both HTTP and WS routes.
    let auth_ok = {
        let mut st = state.lock().unwrap();
        let auth = headers.get("authorization").cloned().unwrap_or_default();
        if target == "/v1/probe" {
            st.probe_tokens_seen.push(auth.clone());
        }
        let tok_match = auth == format!("Bearer {}", st.expected_token);
        let cf_id_match = match &st.expected_cf_id {
            Some(expected) => {
                headers.get("cf-access-client-id").map(String::as_str) == Some(expected.as_str())
            }
            None => true,
        };
        let cf_sec_match = match &st.expected_cf_secret {
            Some(expected) => {
                headers.get("cf-access-client-secret").map(String::as_str)
                    == Some(expected.as_str())
            }
            None => true,
        };
        tok_match && cf_id_match && cf_sec_match
    };

    if !auth_ok {
        // Consume head so client gets clean HTTP 401.
        let mut discard = vec![0u8; head_end];
        let _ = stream.read_exact(&mut discard).await;
        // Deliberately echo provided headers back in body to verify client redacts them!
        let echo_auth = headers.get("authorization").cloned().unwrap_or_default();
        let echo_cf_id = headers
            .get("cf-access-client-id")
            .cloned()
            .unwrap_or_default();
        let echo_cf_sec = headers
            .get("cf-access-client-secret")
            .cloned()
            .unwrap_or_default();
        let body = json!({
            "error": "unauthorized",
            "message": format!("bad credentials: {echo_auth} {echo_cf_id} {echo_cf_sec}")
        });
        write_http_json(&mut stream, 401, &body).await?;
        return Ok(());
    }

    // Handle WebSocket upgrade route `/v1/sandboxes/:id/stream`.
    if is_ws_upgrade
        && method == "GET"
        && target.starts_with("/v1/sandboxes/")
        && target.ends_with("/stream")
    {
        let sb_id = target
            .trim_start_matches("/v1/sandboxes/")
            .trim_end_matches("/stream")
            .to_string();
        let expected_fp = headers
            .get("x-offrig-worker-fingerprint")
            .cloned()
            .unwrap_or_default();

        let ready_check = {
            let mut st = state.lock().unwrap();
            let sb = st.sandboxes.get(&sb_id).cloned();
            match sb {
                None => Err((
                    404,
                    json!({"error": "sandbox_not_found", "message": format!("Sandbox `{sb_id}` not found")}),
                )),
                Some(sb) => {
                    let need_upload =
                        sb.worker_uploaded_fp.as_deref() != Some(expected_fp.as_str());
                    let need_supervisor = !sb.supervisor_ready;
                    if need_upload || need_supervisor {
                        st.stream_428_calls += 1;
                        Err((
                            428,
                            json!({
                                "error": "worker_not_ready",
                                "need_upload": need_upload,
                                "need_supervisor": need_supervisor,
                                "last_stop_warning": sb.last_stop_warning
                            }),
                        ))
                    } else {
                        st.stream_101_calls += 1;
                        Ok((
                            st.host_offrigd.clone(),
                            st.remote_root.join(&sb_id),
                            Arc::clone(&st.ping_frames_received),
                            Arc::clone(&st.max_client_binary_frame),
                        ))
                    }
                }
            }
        };

        match ready_check {
            Err((status, body)) => {
                let mut discard = vec![0u8; head_end];
                let _ = stream.read_exact(&mut discard).await;
                write_http_json(&mut stream, status, &body).await?;
                return Ok(());
            }
            Ok((host_offrigd, sb_root, ping_counter, max_frame_counter)) => {
                #[allow(clippy::result_large_err)]
                let ws_stream = tokio_tungstenite::accept_hdr_async(
                    stream,
                    |_req: &WsReq, mut resp: WsResp| {
                        resp.headers_mut()
                            .insert("x-offrig-gateway-version", HeaderValue::from_static("1"));
                        Ok(resp)
                    },
                )
                .await
                .map_err(std::io::Error::other)?;

                let ws_dir = sb_root.join("workspace");
                let state_dir = sb_root.join("state");
                fs::create_dir_all(&ws_dir)?;
                fs::create_dir_all(&state_dir)?;

                let mut child = TokioCommand::new(&host_offrigd)
                    .args([
                        "worker",
                        "--workspace",
                        ws_dir.to_str().unwrap(),
                        "--state-dir",
                        state_dir.to_str().unwrap(),
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()?;

                let mut child_in = child.stdin.take().unwrap();
                let mut child_out = child.stdout.take().unwrap();
                let (mut ws_sink, mut ws_source) = ws_stream.split();
                let mut out_buf = vec![0u8; 64 * 1024];

                loop {
                    tokio::select! {
                        r = child_out.read(&mut out_buf) => {
                            match r {
                                Ok(0) | Err(_) => {
                                    let _ = ws_sink.send(Message::Close(None)).await;
                                    break;
                                }
                                Ok(n) => {
                                    if ws_sink.send(Message::Binary(Bytes::copy_from_slice(&out_buf[..n]))).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        m = ws_source.next() => {
                            match m {
                                Some(Ok(Message::Binary(data))) => {
                                    max_frame_counter.fetch_max(data.len(), Ordering::Relaxed);
                                    if child_in.write_all(&data).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(Message::Ping(p))) => {
                                    ping_counter.fetch_add(1, Ordering::Relaxed);
                                    let _ = ws_sink.send(Message::Pong(p)).await;
                                }
                                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let _ = child.kill().await;
                return Ok(());
            }
        }
    }

    // Consume HTTP head + body for standard REST calls.
    let mut head_consumed = vec![0u8; head_end];
    stream.read_exact(&mut head_consumed).await?;
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        stream.read_exact(&mut body_bytes).await?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));

    let (status, resp_body) = match (method.as_str(), path) {
        ("GET", "/v1/probe") => (
            200,
            json!({
                "gateway_version": "1",
                "runtime_version": "cloudflare-gateway/1",
                "arch": "x86_64",
                "supports_dind": true,
                "supports_host_docker": false,
                "supports_resize": true,
                "supports_live_snapshot": true,
                "max_cpu": 4,
                "max_memory_mib": 12288,
                "max_disk_mib": 20480
            }),
        ),
        ("POST", "/v1/snapshots/base") => {
            let req: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
            let mode = req["mode"].as_str().unwrap_or("curated_default");
            let env_hash = req["env_hash"].as_str().unwrap_or("").to_string();
            let arch = req["arch"].as_str().unwrap_or("x86_64").to_string();
            let mut st = state.lock().unwrap();
            let id = st.alloc_id("snap");
            let is_derived = mode == "curated_derived";
            let snap = MockSnapshot {
                id: id.clone(),
                tag: format!("offrig/base:{arch}-{}", &env_hash[..env_hash.len().min(12)]),
                kind: "base".to_string(),
                name: None,
                env_hash,
                repo: None,
                lock_hash: None,
                arch,
                image_digest: st.current_image_digest.clone(),
                age_days: 0,
                status: if is_derived { "building" } else { "ready" }.to_string(),
                polls_until_ready: if is_derived { 2 } else { 0 },
                size_bytes: if is_derived { Some(8192) } else { None },
            };
            let json_val = snapshot_to_json(&snap);
            st.snapshots.insert(id, snap);
            (if is_derived { 202 } else { 200 }, json_val)
        }
        ("GET", "/v1/snapshots") => {
            let st = state.lock().unwrap();
            let q_param = |key: &str| {
                query
                    .split('&')
                    .find_map(|p| p.strip_prefix(&format!("{key}=")))
            };
            let kind_filter = q_param("kind");
            let env_filter = q_param("env_hash");
            let arch_filter = q_param("arch");
            let list: Vec<Value> = st
                .snapshots
                .values()
                .filter(|s| {
                    s.image_digest == st.current_image_digest
                        && s.age_days <= 29
                        && s.status == "ready"
                        && kind_filter.is_none_or(|k| s.kind == k)
                        && env_filter.is_none_or(|e| s.env_hash == e)
                        && arch_filter.is_none_or(|a| s.arch == a)
                })
                .map(snapshot_to_json)
                .collect();
            (200, json!({ "snapshots": list }))
        }
        ("GET", p) if p.starts_with("/v1/snapshots/") => {
            let snap_id = p.trim_start_matches("/v1/snapshots/");
            let mut st = state.lock().unwrap();
            if let Some(s) = st.snapshots.get_mut(snap_id) {
                if s.polls_until_ready > 0 {
                    s.polls_until_ready -= 1;
                    if s.polls_until_ready == 0 {
                        s.status = "ready".to_string();
                    }
                }
                (200, snapshot_to_json(s))
            } else {
                (
                    404,
                    json!({"error": "snapshot_not_found", "message": format!("Snapshot `{snap_id}` not found")}),
                )
            }
        }
        ("DELETE", p) if p.starts_with("/v1/snapshots/") => {
            let snap_id = p.trim_start_matches("/v1/snapshots/");
            let mut st = state.lock().unwrap();
            let in_use = st
                .sandboxes
                .values()
                .any(|sb| sb.source_snapshot_id == snap_id);
            if in_use {
                (
                    409,
                    json!({"error": "snapshot_in_use", "message": format!("Snapshot `{snap_id}` is currently referenced by a Sandbox")}),
                )
            } else if st.snapshots.remove(snap_id).is_some() {
                (200, json!({ "deleted": true }))
            } else {
                (
                    404,
                    json!({"error": "snapshot_not_found", "message": format!("Snapshot `{snap_id}` not found")}),
                )
            }
        }
        ("POST", "/v1/sandboxes") => {
            let req: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
            let mut st = state.lock().unwrap();
            let id = st.alloc_id("cf");
            let wt = req["worktree_hash"].as_str().unwrap_or("").to_string();
            let sb = MockSandbox {
                id: id.clone(),
                name: format!("offrig-sb-{id}"),
                kind: req["kind"].as_str().unwrap_or("sandbox").to_string(),
                state: "created".to_string(),
                env_hash: req["env_hash"].as_str().unwrap_or("").to_string(),
                lock_hash: req["lock_hash"].as_str().unwrap_or("").to_string(),
                worktree_hash: wt,
                worktree_path: req["worktree_path"].as_str().unwrap_or("").to_string(),
                repo_id: req["repo_id"].as_str().unwrap_or("").to_string(),
                image: req["snapshot_tag"].as_str().unwrap_or("").to_string(),
                image_id: req["snapshot_id"].as_str().unwrap_or("").to_string(),
                cpu: req["resources"]["cpu"].as_u64().unwrap_or(2) as u32,
                memory_mib: req["resources"]["memory_mib"].as_u64().unwrap_or(8192),
                disk_mib: req["resources"]["disk_mib"].as_u64().unwrap_or(16384),
                docker_mode: req["docker_mode"].as_str().unwrap_or("off").to_string(),
                idle_minutes: req["idle_minutes"].as_u64().unwrap_or(2),
                hold_cap_minutes: req["hold_cap_minutes"].as_u64().unwrap_or(60),
                source_snapshot_id: req["snapshot_id"].as_str().unwrap_or("").to_string(),
                worker_uploaded_fp: None,
                supervisor_ready: false,
                last_stop_warning: None,
                expired_l2: false,
                resize_leak_block: false,
            };
            let out = sandbox_to_json(&sb);
            st.sandboxes.insert(id, sb);
            (201, out)
        }
        ("GET", "/v1/sandboxes") => {
            let st = state.lock().unwrap();
            let pct_decode = |raw: &str| -> String {
                let bytes = raw.as_bytes();
                let mut out = Vec::with_capacity(bytes.len());
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'%'
                        && i + 2 < bytes.len()
                        && let (Some(hi), Some(lo)) = (
                            (bytes[i + 1] as char).to_digit(16),
                            (bytes[i + 2] as char).to_digit(16),
                        )
                    {
                        out.push(((hi << 4) | lo) as u8);
                        i += 3;
                        continue;
                    }
                    out.push(bytes[i]);
                    i += 1;
                }
                String::from_utf8_lossy(&out).into_owned()
            };
            let q_param = |key: &str| {
                query
                    .split('&')
                    .find_map(|p| p.strip_prefix(&format!("{key}=")))
                    .map(pct_decode)
            };
            let kind_filter = q_param("kind");
            let wt_filter = q_param("worktree_hash");
            let repo_filter = q_param("repo_id");
            let include_ephemeral = q_param("include_ephemeral").as_deref() == Some("true");
            let list: Vec<Value> = st
                .sandboxes
                .values()
                .filter(|sb| {
                    if !include_ephemeral && kind_filter.is_none() && sb.kind != "sandbox" {
                        return false;
                    }
                    kind_filter.as_deref().is_none_or(|k| sb.kind == k)
                        && wt_filter.as_deref().is_none_or(|w| sb.worktree_hash == w)
                        && repo_filter.as_deref().is_none_or(|r| sb.repo_id == r)
                })
                .map(sandbox_to_json)
                .collect();
            (200, json!({ "sandboxes": list }))
        }
        ("GET", p) if p.starts_with("/v1/sandboxes/") && !p[14..].contains('/') => {
            let sb_id = &p[14..];
            let st = state.lock().unwrap();
            match st.sandboxes.get(sb_id) {
                Some(sb) => (200, sandbox_to_json(sb)),
                None => (
                    404,
                    json!({"error": "sandbox_not_found", "message": format!("Sandbox `{sb_id}` not found")}),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/sandboxes/") && !p[14..].contains('/') => {
            let sb_id = &p[14..];
            let mut st = state.lock().unwrap();
            st.sandboxes.remove(sb_id);
            (200, json!({ "deleted": true }))
        }
        ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/start") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/start");
            let mut st = state.lock().unwrap();
            match st.sandboxes.get_mut(sb_id) {
                None => (
                    404,
                    json!({"error": "sandbox_not_found", "message": "not found"}),
                ),
                Some(sb) if sb.expired_l2 => (
                    410,
                    json!({
                        "error": "snapshot_expired",
                        "message": "Sandbox Layer-2 snapshot expired; run `offrig sandbox reset` to recreate it"
                    }),
                ),
                Some(sb) => {
                    sb.state = "running".to_string();
                    (200, sandbox_to_json(sb))
                }
            }
        }
        ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/stop") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/stop");
            let mut st = state.lock().unwrap();
            match st.sandboxes.get_mut(sb_id) {
                None => (
                    404,
                    json!({"error": "sandbox_not_found", "message": "not found"}),
                ),
                Some(sb) => {
                    sb.state = "stopped".to_string();
                    (
                        200,
                        json!({ "sandbox": sandbox_to_json(sb), "snapshotted": true }),
                    )
                }
            }
        }
        ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/resize") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/resize");
            let req: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
            let mut st = state.lock().unwrap();
            match st.sandboxes.get_mut(sb_id) {
                None => (
                    404,
                    json!({"error": "sandbox_not_found", "message": "not found"}),
                ),
                Some(sb) => {
                    let next_disk = req["disk_mib"].as_u64().unwrap_or(sb.disk_mib);
                    if next_disk < sb.disk_mib {
                        (
                            400,
                            json!({"error": "invalid_resource", "message": "cannot shrink disk_mib on resize"}),
                        )
                    } else if sb.state == "running" && sb.resize_leak_block {
                        (
                            422,
                            json!({
                                "error": "resize_blocked_secret_scan",
                                "message": "auto-snapshot skipped on resize: secret leak detected in /workspace/.env",
                                "sandbox_still_running": true
                            }),
                        )
                    } else {
                        if let Some(c) = req["cpu"].as_u64() {
                            sb.cpu = c as u32;
                        }
                        if let Some(m) = req["memory_mib"].as_u64() {
                            sb.memory_mib = m;
                        }
                        sb.disk_mib = next_disk;
                        (200, sandbox_to_json(sb))
                    }
                }
            }
        }
        ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/snapshot") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/snapshot");
            let req: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
            let mut st = state.lock().unwrap();
            let id = st.alloc_id("snap");
            let kind = req["kind"].as_str().unwrap_or("saved").to_string();
            let name = req["name"].as_str().map(str::to_string);
            if kind == "saved"
                && let Some(ref saved_name) = name
            {
                let dup_ids: Vec<String> = st
                    .snapshots
                    .values()
                    .filter(|s| s.kind == "saved" && s.name.as_deref() == Some(saved_name.as_str()))
                    .map(|s| s.id.clone())
                    .collect();
                for dup_id in dup_ids {
                    let in_use = st
                        .sandboxes
                        .values()
                        .any(|sb| sb.source_snapshot_id == dup_id);
                    if in_use {
                        if let Some(dup) = st.snapshots.get_mut(&dup_id) {
                            dup.name = None;
                            dup.tag = dup.id.clone();
                        }
                    } else {
                        st.snapshots.remove(&dup_id);
                    }
                }
            }
            let snap = MockSnapshot {
                id: id.clone(),
                tag: format!("offrig/{kind}:{}", name.as_deref().unwrap_or(sb_id)),
                kind,
                name,
                env_hash: req["env_hash"].as_str().unwrap_or("").to_string(),
                repo: req["repo"].as_str().map(str::to_string),
                lock_hash: req["lock_hash"].as_str().map(str::to_string),
                arch: "x86_64".to_string(),
                image_digest: st.current_image_digest.clone(),
                age_days: 0,
                status: "ready".to_string(),
                polls_until_ready: 0,
                size_bytes: Some(2048),
            };
            let out = snapshot_to_json(&snap);
            st.snapshots.insert(id, snap);
            (200, out)
        }
        ("PUT", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/worker") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/worker");
            let fp = headers
                .get("x-offrig-worker-fingerprint")
                .cloned()
                .unwrap_or_default();
            let mut st = state.lock().unwrap();
            st.upload_calls += 1;
            if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                sb.worker_uploaded_fp = Some(fp.clone());
                (200, json!({ "fingerprint": fp }))
            } else {
                (
                    404,
                    json!({"error": "sandbox_not_found", "message": "not found"}),
                )
            }
        }
        ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/supervisor") => {
            let sb_id = p
                .trim_start_matches("/v1/sandboxes/")
                .trim_end_matches("/supervisor");
            let mut st = state.lock().unwrap();
            st.supervisor_calls += 1;
            if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                sb.supervisor_ready = true;
                (200, json!({ "ready": true }))
            } else {
                (
                    404,
                    json!({"error": "sandbox_not_found", "message": "not found"}),
                )
            }
        }
        _ => (
            404,
            json!({"error": "not_found", "message": format!("unknown route {method} {path}")}),
        ),
    };

    write_http_json(&mut stream, status, &resp_body).await?;
    Ok(())
}

async fn write_http_json(stream: &mut TcpStream, status: u16, body: &Value) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        422 => "Unprocessable Entity",
        428 => "Precondition Required",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         x-offrig-gateway-version: 1\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

struct RecordingSink {
    warnings: Vec<String>,
    stdout: Vec<u8>,
}

#[async_trait]
impl ExecutionSink for RecordingSink {
    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }
    async fn sync_complete(
        &mut self,
        _sandbox: &str,
        _stats: &SyncStats,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn run_started(&mut self, _run_id: u64, _sandbox: &str) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stdout.extend_from_slice(bytes);
        Ok(())
    }
    async fn stderr(&mut self, _bytes: &[u8]) -> Result<(), OffrigError> {
        Ok(())
    }
    async fn writeback_complete(
        &mut self,
        _sandbox: &str,
        _stats: &WritebackStats,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Contract Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cloudflare_auth_cf_access_redaction_snapshots_428_warm_1rtt_chunking_and_keepalive() {
    let tmp = TempDir::new("contract");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);

    let token = "cf_gw_token_secret_9876543210abcdef";
    let cf_id = "cf_access_id_secret_11112222.access";
    let cf_sec = "cf_access_secret_3333444455556666";

    let state = Arc::new(Mutex::new(MockGatewayState::new(
        token,
        Some(cf_id),
        Some(cf_sec),
        host_offrigd,
        tmp.path.join("remote"),
    )));
    let (base_url, srv) = start_mock_gateway(Arc::clone(&state)).await;

    // 1. Auth failure redacts token + CF Access ID + CF Access Secret completely!
    let bad_provider = CloudflareProvider::new(CloudflareProviderConfig {
        rig_name: "cf".into(),
        url: base_url.clone(),
        token: SecretValue::new("wrong_token_must_be_redacted_12345".into()),
        token_descriptor: "env:OFFRIG_CLOUDFLARE_TOKEN".into(),
        cf_access_client_id: Some(SecretValue::new("wrong_cf_id_redacted_12345".into())),
        cf_access_client_secret: Some(SecretValue::new("wrong_cf_sec_redacted_12345".into())),
        default_disk_mib: DEFAULT_CLOUDFLARE_DISK_MIB,
        idle_minutes: None,
        hold_cap_minutes: None,
        worker_bin: Some(fake_elf.clone()),
    })
    .unwrap();
    let auth_err = bad_provider.probe().await.unwrap_err().to_string();
    assert!(
        !auth_err.contains("wrong_token_must_be_redacted_12345"),
        "err={auth_err}"
    );
    assert!(
        !auth_err.contains("wrong_cf_id_redacted_12345"),
        "err={auth_err}"
    );
    assert!(
        !auth_err.contains("wrong_cf_sec_redacted_12345"),
        "err={auth_err}"
    );

    // 2. Authenticated probe + capabilities.
    let provider = CloudflareProvider::new(CloudflareProviderConfig {
        rig_name: "cf".into(),
        url: base_url.clone(),
        token: SecretValue::new(token.into()),
        token_descriptor: "env:OFFRIG_CLOUDFLARE_TOKEN".into(),
        cf_access_client_id: Some(SecretValue::new(cf_id.into())),
        cf_access_client_secret: Some(SecretValue::new(cf_sec.into())),
        default_disk_mib: DEFAULT_CLOUDFLARE_DISK_MIB,
        idle_minutes: Some(2),
        hold_cap_minutes: Some(60),
        worker_bin: Some(fake_elf.clone()),
    })
    .unwrap()
    .with_ws_keepalive(Duration::from_millis(80), Duration::from_secs(5));

    let caps = provider.probe().await.unwrap();
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Cloudflare);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    assert_eq!(caps.max_cpu, Some(4));
    assert_eq!(caps.max_memory_mib, Some(12_288));
    assert_eq!(caps.max_disk_mib, Some(20_480));

    // 3. CuratedDefault (200), CuratedDerived (202 -> poll -> ready), CustomImage/CustomDockerfile (Unsupported).
    let base_default = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "aaaa1111bbbb2222".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert!(base_default.tag.contains("aaaa1111bbbb"));

    let base_derived = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "cccc3333dddd4444".into(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: "FROM ubuntu:24.04".into(),
                base_env_hash: "aaaa1111bbbb2222".into(),
                docker_mode: DockerMode::Dind,
                packages: vec!["sqlite3".into()],
                mise_files: vec![("mise.toml".into(), b"[tools]\n".to_vec())],
                setup: Some("echo hi".into()),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert!(base_derived.tag.contains("cccc3333dddd"));

    let custom_img_err = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "eeee5555ffff6666".into(),
            build: BaseSnapshotBuild::CustomImage {
                image: "alpine:3.20".into(),
                docker_mode: DockerMode::Off,
                packages: vec![],
                mise_files: vec![],
                setup: None,
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        custom_img_err,
        ProviderError::Unsupported {
            provider: "cloudflare",
            ..
        }
    ));

    let custom_df_err = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "ffff6666aaaa7777".into(),
            build: BaseSnapshotBuild::CustomDockerfile {
                worktree_root: tmp.path.clone(),
                dockerfile_rel_path: "Dockerfile".into(),
                raw_hash: "1234567890ab".into(),
                docker_mode: DockerMode::Off,
                packages: vec![],
                mise_files: vec![],
                setup: None,
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        custom_df_err,
        ProviderError::Unsupported {
            provider: "cloudflare",
            ..
        }
    ));

    // 3b. `lookup_base_snapshot`: upfront resource validation, cache hit/miss, `force_rebuild`, and
    // ignoring non-ready (`building`) snapshots.
    let bad_res_err = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_default.env_hash.clone(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "".into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec {
                cpu: Some(32),
                memory_mib: None,
                disk_mib: None,
            },
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_res_err, ProviderError::InvalidResource(_)));

    let hit = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_default.env_hash.clone(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "".into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert_eq!(hit.as_ref().map(|r| &r.id), Some(&base_default.id));

    let force_miss = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_default.env_hash.clone(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "".into(),
            },
            force_rebuild: true,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert!(force_miss.is_none());

    let missing_env = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "0000000000000000".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "".into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert!(missing_env.is_none());

    // 4. 29-day + image_digest filtering and SnapshotInUse (409).
    {
        let mut st = state.lock().unwrap();
        st.snapshots.insert(
            "snap-old".into(),
            MockSnapshot {
                id: "snap-old".into(),
                tag: "offrig/deps:old".into(),
                kind: "deps".into(),
                name: None,
                env_hash: "aaaa1111bbbb2222".into(),
                repo: Some("repo".into()),
                lock_hash: Some("1111".into()),
                arch: "x86_64".into(),
                image_digest: "sha256:gateway-v1".into(),
                age_days: 30,
                status: "ready".into(),
                polls_until_ready: 0,
                size_bytes: Some(1024),
            },
        );
        st.snapshots.insert(
            "snap-stale-digest".into(),
            MockSnapshot {
                id: "snap-stale-digest".into(),
                tag: "offrig/deps:stale".into(),
                kind: "deps".into(),
                name: None,
                env_hash: "aaaa1111bbbb2222".into(),
                repo: Some("repo".into()),
                lock_hash: Some("2222".into()),
                arch: "x86_64".into(),
                image_digest: "sha256:old-digest".into(),
                age_days: 1,
                status: "ready".into(),
                polls_until_ready: 0,
                size_bytes: Some(1024),
            },
        );
    }
    let visible = provider
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert!(
        visible
            .iter()
            .all(|s| s.id.0 != "snap-old" && s.id.0 != "snap-stale-digest")
    );

    // 5. Create Sandbox (standard-3 default), verify SnapshotInUse, cold 428 -> upload -> supervisor -> 101,
    //    warm 1-RTT 101, > 256 KiB payload chunking + Ping/Pong + Write-back!
    let wt_dir = tmp.path.join("worktree");
    fs::create_dir_all(&wt_dir).unwrap();
    let big_input = vec![b'Z'; 300 * 1024]; // > 256 KiB forces multi-frame 64 KiB WS chunking!
    fs::write(wt_dir.join("big.bin"), &big_input).unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_default.clone(),
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: wt_dir.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    assert_eq!(sb.resources.cpu, Some(2));
    assert_eq!(sb.resources.memory_mib, Some(8_192));
    assert_eq!(sb.resources.disk_mib, Some(16_384));

    // SnapshotInUse while referenced by Sandbox.
    let del_err = provider
        .delete_snapshot(&base_default.id)
        .await
        .unwrap_err();
    assert!(matches!(del_err, ProviderError::SnapshotInUse(_)));

    provider.start_sandbox(&sb.id).await.unwrap();

    // First Run (cold): triggers 428 -> PUT /worker -> POST /supervisor -> 101, syncs 300 KiB,
    // sleeps 150ms so keepalive Ping/Pong fires, and writes a file back to local Worktree!
    let mut cfg = ResolvedConfig::default();
    cfg.rigs.insert(
        "cf".into(),
        RigConfig {
            name: "cf".into(),
            provider: RigProviderConfig::Cloudflare {
                url: base_url.clone(),
                token: None,
                cf_access_client_id: None,
                cf_access_client_secret: None,
                default_disk_mib: None,
            },
            allow_host_docker: false,
            idle_minutes: None,
            hold_cap_minutes: None,
        },
    );
    cfg.default_rig = Some("cf".into());

    let run_args = RunArgs {
        rig: Some("cf".into()),
        env: vec![],
        secret: vec![],
        port: vec![],
        reverse_port: vec![],
        no_ports: true,
        json: None,
        report_file: None,
        tty: false,
        no_tty: true,
        isolated: false,
        recreate: false,
        ro: false,
        pull: vec![],
        conflict: None,
        no_daemon: true,
    };
    let io_cfg = RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    };
    let res1 = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &run_args,
        &[
            "sh".into(),
            "-c".into(),
            "sleep 0.16; wc -c < big.bin; echo WRITTEN_FROM_CF > out.txt".into(),
        ],
        io_cfg,
        false,
    )
    .await
    .unwrap();
    assert_eq!(res1.exit_code, 0);
    assert_eq!(
        fs::read_to_string(wt_dir.join("out.txt")).unwrap().trim(),
        "WRITTEN_FROM_CF"
    );

    {
        let st = state.lock().unwrap();
        assert_eq!(st.stream_428_calls, 1, "cold connect must hit 428 once");
        assert_eq!(st.upload_calls, 1, "worker uploaded once");
        assert_eq!(st.supervisor_calls, 1, "supervisor started once");
        assert_eq!(st.stream_101_calls, 1);
        assert!(
            st.max_client_binary_frame.load(Ordering::Relaxed) <= 64 * 1024,
            "every outbound client WS binary frame must stay <= 64 KiB"
        );
        assert!(
            st.ping_frames_received.load(Ordering::Relaxed) >= 1,
            "keepalive Ping/Pong must fire on open WS"
        );
    }

    // Second connect (warm): 1-RTT 101 directly with ZERO 428/upload/supervisor calls!
    let warm_stream = provider.open_worker_stream(&sb.id).await.unwrap();
    drop(warm_stream);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.stream_428_calls, 1, "warm connect must NOT hit 428");
        assert_eq!(st.upload_calls, 1);
        assert_eq!(st.supervisor_calls, 1);
        assert_eq!(st.stream_101_calls, 2);
    }

    // 6. Running resize_sandbox: abort on secret leak (422) vs clean resize + disk shrink rejection.
    {
        let mut st = state.lock().unwrap();
        st.sandboxes.get_mut(&sb.id.0).unwrap().resize_leak_block = true;
    }
    let leak_resize = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(12_288),
                disk_mib: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        leak_resize.to_string().contains("secret leak"),
        "err={leak_resize}"
    );
    // Sandbox must still be running!
    let listed = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(listed[0].state, SandboxState::Running);

    // Shrink rejected cleanly.
    let shrink_err = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: None,
                memory_mib: None,
                disk_mib: Some(4_096),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(shrink_err, ProviderError::InvalidResource(_)));

    // Clean running resize succeeds.
    {
        let mut st = state.lock().unwrap();
        st.sandboxes.get_mut(&sb.id.0).unwrap().resize_leak_block = false;
    }
    let resized = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(12_288),
                disk_mib: Some(20_480),
            },
        )
        .await
        .unwrap();
    assert_eq!(resized.resources.cpu, Some(4));
    assert_eq!(resized.resources.memory_mib, Some(12_288));
    assert_eq!(resized.resources.disk_mib, Some(20_480));

    // 7. Capture Saved Snapshot.
    let saved = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("checkpoint-1".into()),
                env_hash: base_default.env_hash.clone(),
                repo: Some("repo1".into()),
                lock_hash: None,
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.id.0.clone()),
            },
        )
        .await
        .unwrap();
    assert_eq!(saved.tag, "offrig/saved:checkpoint-1");

    // 8. Sticky `dev.offrig.last_stop_warning` delivery on Run acquisition AND `offrig sandbox status`!
    {
        let mut st = state.lock().unwrap();
        let entry = st.sandboxes.get_mut(&sb.id.0).unwrap();
        entry.last_stop_warning =
            Some("auto-snapshot skipped on idle_timeout: secret leak detected".into());
    }
    let status_text = run_sandbox_with_config(
        &provider,
        &cfg,
        &layout,
        &SandboxCommand::Status {
            target: None,
            json: false,
            rig: Some("cf".into()),
        },
    )
    .await
    .unwrap();
    assert!(
        status_text.contains("Warning:") && status_text.contains("secret leak detected"),
        "status={status_text}"
    );

    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["echo".into(), "ok".into()],
        io_cfg,
        true,
    )
    .unwrap();
    let mut rec_sink = RecordingSink {
        warnings: vec![],
        stdout: vec![],
    };
    let (_rx_tx, rx) = tokio::sync::mpsc::channel(4);
    let _ = execute_run_core(&provider, None, req, rx, &mut rec_sink)
        .await
        .unwrap();
    assert!(
        rec_sink
            .warnings
            .iter()
            .any(|w| w.contains("secret leak detected")),
        "warnings={:?}",
        rec_sink.warnings
    );
    // Unset `[resources]` must NOT produce spurious resource-drift warnings after `resize_sandbox`!
    assert!(
        !rec_sink
            .warnings
            .iter()
            .any(|w| w.contains("resources") || w.contains("resize")),
        "unexpected resource drift warning after resize with unset [resources]: {:?}",
        rec_sink.warnings
    );

    // 8b. Stopped `resize_sandbox` updates resources in place while staying stopped.
    provider.stop_sandbox(&sb.id).await.unwrap();
    let stopped_resized = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(3),
                memory_mib: Some(10_240),
                disk_mib: Some(20_480),
            },
        )
        .await
        .unwrap();
    assert_eq!(stopped_resized.state, SandboxState::Stopped);
    assert_eq!(stopped_resized.resources.cpu, Some(3));
    assert_eq!(stopped_resized.resources.memory_mib, Some(10_240));
    assert_eq!(stopped_resized.resources.disk_mib, Some(20_480));

    // 9. Layer-2 restore failure (`HTTP 410 snapshot_expired`) surfaces `offrig sandbox reset` hint!
    {
        let mut st = state.lock().unwrap();
        let entry = st.sandboxes.get_mut(&sb.id.0).unwrap();
        entry.state = "stopped".into();
        entry.expired_l2 = true;
    }
    let exp_err = provider
        .start_sandbox(&sb.id)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        exp_err.contains("offrig sandbox reset"),
        "exp_err={exp_err}"
    );

    srv.abort();
}

#[tokio::test]
async fn cloudflare_rig_cli_doctor_idle_default_docker_host_rejection_and_daemon_3_secret_rotation()
{
    let tmp = TempDir::new("cli-daemon");
    let host_offrigd = offrigd_bin();
    let token_v1 = "cf_secret_token_v1_1234567890abcd";
    let token_v2 = "cf_secret_token_v2_1234567890abcd";
    let cf_id_v1 = "cf_id_v1_123456.access";
    let cf_id_v2 = "cf_id_v2_123456.access";
    let cf_sec_v1 = "cf_sec_v1_abcdef123456";
    let cf_sec_v2 = "cf_sec_v2_abcdef123456";

    let state = Arc::new(Mutex::new(MockGatewayState::new(
        token_v1,
        Some(cf_id_v1),
        Some(cf_sec_v1),
        host_offrigd,
        tmp.path.join("remote"),
    )));
    let (base_url, srv) = start_mock_gateway(Arc::clone(&state)).await;

    let cfg_path = tmp.path.join("config.toml");
    let runtime_v1 = ProviderRuntimeEnv {
        cloudflare_token: Some(SecretValue::new(token_v1.into())),
        cloudflare_cf_access_client_id: Some(SecretValue::new(cf_id_v1.into())),
        cloudflare_cf_access_client_secret: Some(SecretValue::new(cf_sec_v1.into())),
        ..ProviderRuntimeEnv::default()
    };

    // 1. `offrig rig add cf --provider cloudflare --url ...` probes Gateway and persists config.toml.
    let add = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "cf".into(),
            provider: RigProviderArg::Cloudflare,
            url: Some(base_url.clone()),
            token_env: Some("OFFRIG_CLOUDFLARE_TOKEN".into()),
            cf_access_client_id_env: Some("CF_ID".into()),
            cf_access_client_secret_env: Some("CF_SEC".into()),
            default_disk_mib: Some(12_288),
            default: true,
            ..RigAddArgs::default()
        })),
        &cfg_path,
        &runtime_v1,
        "nonexistent-ssh-bin", // proves Cloudflare never needs `ssh`!
        false,
    )
    .await
    .unwrap();
    assert_eq!(add.exit_code, 0, "add={}", add.output);
    assert!(add.output.contains("Probed cloudflare"));
    let cfg_raw = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        !cfg_raw.contains(token_v1),
        "secret must never be written to config.toml"
    );

    // 2. `offrig rig status` & `offrig rig doctor` pass even with nonexistent `ssh` binary!
    let status = run_rig_with_runtime_env(
        &RigCommand::Status {
            name: Some("cf".into()),
            all: false,
            json: true,
        },
        &cfg_path,
        &runtime_v1,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert_eq!(status.exit_code, 0, "status={}", status.output);
    assert!(status.output.contains("\"runtime_kind\": \"cloudflare\""));

    let doctor = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("cf".into()),
            json: true,
        },
        &cfg_path,
        &runtime_v1,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert_eq!(doctor.exit_code, 0, "doctor={}", doctor.output);
    let doc_json: Value = serde_json::from_str(&doctor.output).unwrap();
    assert_eq!(doc_json["ok"], true);
    assert_eq!(doc_json["checks"].as_array().unwrap().len(), 10);

    // 3. `idle_minutes = 2` default, `requires_ssh_client() == false`, and `docker = "host"` rejected!
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let mut loaded = ResolvedConfig::load_user_only_with_env(|k| {
        (k == offrig::config::ENV_OFFRIG_CONFIG).then(|| cfg_str.clone())
    })
    .unwrap();
    let cf_rig = loaded.resolve_rig("cf").unwrap();
    assert!(!cf_rig.requires_ssh_client());
    assert_eq!(
        loaded.effective_idle_minutes(&cf_rig),
        DEFAULT_CLOUDFLARE_IDLE_MINUTES
    );
    assert_eq!(loaded.effective_idle_minutes(&cf_rig), 2);

    loaded.run.docker = DockerMode::Host;
    let host_err = loaded
        .validate_run_activation("cf")
        .unwrap_err()
        .to_string();
    assert!(
        host_err.contains("not supported on Cloudflare"),
        "err={host_err}"
    );

    // 4. Non-secret `endpoint_fingerprint` + `DefaultProviderFactory` 3-secret `credential_tag` rotation!
    let fp = cf_rig.endpoint_fingerprint(&runtime_v1);
    assert!(!fp.contains(token_v1) && !fp.contains(cf_id_v1) && !fp.contains(cf_sec_v1));

    let factory = DefaultProviderFactory::new();
    let p1 = factory
        .provider_for_rig(&cf_rig, &runtime_v1)
        .await
        .unwrap();
    p1.probe().await.unwrap();

    // Rotate token -> factory MUST rebuild Provider immediately (no daemon restart!).
    state.lock().unwrap().expected_token = token_v2.into();
    let runtime_v2 = ProviderRuntimeEnv {
        cloudflare_token: Some(SecretValue::new(token_v2.into())),
        cloudflare_cf_access_client_id: Some(SecretValue::new(cf_id_v1.into())),
        cloudflare_cf_access_client_secret: Some(SecretValue::new(cf_sec_v1.into())),
        ..ProviderRuntimeEnv::default()
    };
    let p2 = factory
        .provider_for_rig(&cf_rig, &runtime_v2)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&p1, &p2),
        "rotating cloudflare_token must invalidate cached Provider"
    );
    p2.probe().await.unwrap();

    // Rotate CF Access Client ID -> factory MUST rebuild Provider immediately!
    state.lock().unwrap().expected_cf_id = Some(cf_id_v2.into());
    let runtime_v3 = ProviderRuntimeEnv {
        cloudflare_token: Some(SecretValue::new(token_v2.into())),
        cloudflare_cf_access_client_id: Some(SecretValue::new(cf_id_v2.into())),
        cloudflare_cf_access_client_secret: Some(SecretValue::new(cf_sec_v1.into())),
        ..ProviderRuntimeEnv::default()
    };
    let p3 = factory
        .provider_for_rig(&cf_rig, &runtime_v3)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&p2, &p3),
        "rotating cf_access_client_id must invalidate cached Provider"
    );
    p3.probe().await.unwrap();

    // Rotate CF Access Client Secret -> factory MUST rebuild Provider immediately!
    state.lock().unwrap().expected_cf_secret = Some(cf_sec_v2.into());
    let runtime_v4 = ProviderRuntimeEnv {
        cloudflare_token: Some(SecretValue::new(token_v2.into())),
        cloudflare_cf_access_client_id: Some(SecretValue::new(cf_id_v2.into())),
        cloudflare_cf_access_client_secret: Some(SecretValue::new(cf_sec_v2.into())),
        ..ProviderRuntimeEnv::default()
    };
    let p4 = factory
        .provider_for_rig(&cf_rig, &runtime_v4)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&p3, &p4),
        "rotating cf_access_client_secret must invalidate cached Provider"
    );
    p4.probe().await.unwrap();

    // Non-loopback http:// URL rejected by config validation.
    let http_err = offrig::config::normalize_cloudflare_url("http://gw.example.com").unwrap_err();
    assert!(http_err.contains("https://"), "err={http_err}");
    assert!(offrig::config::normalize_cloudflare_url("https://gw.example.com/").is_ok());

    srv.abort();
}

struct CloudflareConformanceFixture {
    _tmp: TempDir,
    provider: CloudflareProvider,
    state: Arc<Mutex<MockGatewayState>>,
    srv: tokio::task::JoinHandle<()>,
}

impl Drop for CloudflareConformanceFixture {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

#[async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture
    for CloudflareConformanceFixture
{
    type Provider = CloudflareProvider;

    fn provider(&self) -> &Self::Provider {
        &self.provider
    }

    fn base_snapshot_spec(&self, env_hash: &str, arch: TargetArch) -> BaseSnapshotSpec {
        BaseSnapshotSpec {
            arch,
            env_hash: env_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        }
    }

    fn invalid_base_snapshot_specs(
        &self,
        env_hash: &str,
        _arch: TargetArch,
    ) -> Vec<(&'static str, BaseSnapshotSpec)> {
        vec![
            (
                "unsupported_aarch64",
                self.base_snapshot_spec(env_hash, TargetArch::Aarch64),
            ),
            (
                "unsupported_custom_image",
                BaseSnapshotSpec {
                    arch: TargetArch::X86_64,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CustomImage {
                        image: "alpine:3.20".to_string(),
                        docker_mode: DockerMode::Off,
                        packages: vec![],
                        mise_files: vec![],
                        setup: None,
                    },
                    force_rebuild: false,
                    no_cache: false,
                    resources: ResourceSpec::default(),
                },
            ),
        ]
    }

    async fn seed_non_ready_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<bool, ProviderError> {
        let mut st = self.state.lock().unwrap();
        let id = st.alloc_id("snap-nonready");
        let digest = st.current_image_digest.clone();
        st.snapshots.insert(
            id.clone(),
            MockSnapshot {
                id,
                tag: format!(
                    "offrig/base:{}-{}",
                    spec.arch.as_str(),
                    &spec.env_hash[..spec.env_hash.len().min(12)]
                ),
                kind: "base".to_string(),
                name: None,
                env_hash: spec.env_hash.clone(),
                repo: None,
                lock_hash: None,
                arch: spec.arch.as_str().to_string(),
                image_digest: digest,
                age_days: 0,
                status: "building".to_string(),
                polls_until_ready: 99,
                size_bytes: None,
            },
        );
        Ok(true)
    }
}

#[tokio::test]
async fn cloudflare_provider_conformance_suite() {
    let tmp = TempDir::new("conformance");
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let token = "cf_conformance_secret_token_1234";
    let state = Arc::new(Mutex::new(MockGatewayState::new(
        token,
        None,
        None,
        offrigd_bin(),
        tmp.path.join("remote"),
    )));
    let (base_url, srv) = start_mock_gateway(Arc::clone(&state)).await;
    let provider = CloudflareProvider::new(CloudflareProviderConfig {
        rig_name: "cf-cf".into(),
        url: base_url,
        token: SecretValue::new(token.into()),
        token_descriptor: "env:OFFRIG_CLOUDFLARE_TOKEN".into(),
        cf_access_client_id: None,
        cf_access_client_secret: None,
        default_disk_mib: DEFAULT_CLOUDFLARE_DISK_MIB,
        idle_minutes: Some(2),
        hold_cap_minutes: Some(60),
        worker_bin: Some(fake_elf),
    })
    .unwrap();
    let fixture = CloudflareConformanceFixture {
        _tmp: tmp,
        provider,
        state,
        srv,
    };
    crate::common::provider_conformance::run_provider_conformance_suite::<CloudflareProvider, _>(
        &fixture,
    )
    .await;
}
