//! Offline contract test suite for `E2bProvider`, `e2b_connect` Connect-RPC streaming,
//! cold/warm `offrigd` bootstrap over raw HTTP/1.1 `POST /files`, `memory: false` one-to-many
//! Snapshots, `Provider::tracks_disk_resources` drift detection, **Local daemon** `credential_tag`
//! rotation, and `offrig rig add/ls/rm/status/doctor --provider e2b` (`ADR-0019`, #43, #39).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::offrigd_bin;

use async_trait::async_trait;
use bytes::BytesMut;
use offrig::cli::{RigAddArgs, RigCommand, RigProviderArg, RunArgs};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::config::{DockerMode, ResolvedConfig, RigConfig, RigProviderConfig};
use offrig::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use offrig::error::OffrigError;
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::e2b::{E2bProvider, E2bProviderConfig};
use offrig::provider::e2b_connect::{
    ConnectFrame, decode_close_stdin_request, decode_send_input_request,
    decode_send_signal_request, decode_start_request, encode_start_response_data,
    encode_start_response_end, encode_start_response_keepalive, encode_start_response_start,
    try_pop_connect_frame, wrap_connect_frame,
};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ProviderRuntimeEnv, ResourceSpec, SandboxFilter, SandboxId, SandboxKind,
    SnapshotFilter, SnapshotId, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
};
use offrig::runner::{ExecutionSink, RunIoConfig, build_daemon_run_request, execute_run_core};
use offrig::secrets::SecretValue;
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("offrig-e2b-{tag}-{}-{n}", std::process::id()));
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
// Single-listener dual-plane mock (E2B REST control plane + envd Connect-RPC)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockTemplate {
    template_id: String,
    alias: String,
    is_snapshot_template: bool,
    build_status: String,
    polls_until_ready: usize,
    created_at: String,
    disk_size_mb: u64,
    cpu_count: u32,
    memory_mb: u64,
    min_free_disk_mb: Option<u64>,
    from_image: Option<String>,
    from_template: Option<String>,
    steps: Vec<Value>,
}

#[derive(Clone)]
struct MockSandbox {
    sandbox_id: String,
    template_id: String,
    alias: String,
    state: String,
    cpu_count: u32,
    memory_mb: u64,
    disk_size_mb: u64,
    envd_version: String,
    envd_access_token: String,
    traffic_access_token: String,
    domain: Option<String>,
    metadata: BTreeMap<String, String>,
    auto_pause: bool,
    auto_pause_memory: Option<bool>,
    auto_resume_enabled: Option<bool>,
    paused_retention_seconds: Option<u64>,
    allow_public_traffic: Option<bool>,
    timeout: u64,
    worker_uploaded: bool,
    supervisor_ready: bool,
    last_supervisor_had_dind: bool,
    guest_unresponsive_on_next_connect: bool,
}

enum ProcControl {
    Stdin(Vec<u8>),
    CloseStdin,
    Signal,
}

struct MockE2bState {
    expected_api_key: String,
    host_offrigd: PathBuf,
    remote_root: PathBuf,
    templates: HashMap<String, MockTemplate>,
    sandboxes: HashMap<String, MockSandbox>,
    processes: HashMap<(String, u32), mpsc::Sender<ProcControl>>,
    next_id: u64,
    next_pid: u32,
    // Counters & fault injection
    api_calls: usize,
    api_keys_seen: Vec<String>,
    idempotency_keys_seen: Vec<(String, String)>,
    upload_calls: usize,
    install_calls: usize,
    supervisor_calls: usize,
    warm_start_calls: usize,
    send_input_calls: Arc<AtomicUsize>,
    max_send_input_bytes: Arc<AtomicUsize>,
    close_stdin_calls: Arc<AtomicUsize>,
    send_signal_calls: Arc<AtomicUsize>,
    timeout_refresh_calls: Vec<(String, u64)>,
    snapshot_requests_seen: Vec<Value>,
    connect_requests_seen: Vec<Value>,
    reject_next_envd_with_401: bool,
    snapshot_error_override: Option<(u16, Value)>,
    pause_responses_queue: Vec<(u16, Value)>,
    pausing_polls_remaining: usize,
    retry_429_should_retry_false: bool,
    retry_429_remaining: usize,
    echo_secrets_in_error: bool,
    fail_hydration_404: bool,
    sandbox_detail_calls: usize,
    ignore_close_stdin_on_worker: bool,
}

impl MockE2bState {
    fn new(api_key: &str, host_offrigd: PathBuf, remote_root: PathBuf) -> Self {
        Self {
            expected_api_key: api_key.to_string(),
            host_offrigd,
            remote_root,
            templates: HashMap::new(),
            sandboxes: HashMap::new(),
            processes: HashMap::new(),
            next_id: 1,
            next_pid: 1000,
            api_calls: 0,
            api_keys_seen: Vec::new(),
            idempotency_keys_seen: Vec::new(),
            upload_calls: 0,
            install_calls: 0,
            supervisor_calls: 0,
            warm_start_calls: 0,
            send_input_calls: Arc::new(AtomicUsize::new(0)),
            max_send_input_bytes: Arc::new(AtomicUsize::new(0)),
            close_stdin_calls: Arc::new(AtomicUsize::new(0)),
            send_signal_calls: Arc::new(AtomicUsize::new(0)),
            timeout_refresh_calls: Vec::new(),
            snapshot_requests_seen: Vec::new(),
            connect_requests_seen: Vec::new(),
            reject_next_envd_with_401: false,
            snapshot_error_override: None,
            pause_responses_queue: Vec::new(),
            pausing_polls_remaining: 0,
            retry_429_should_retry_false: false,
            retry_429_remaining: 0,
            echo_secrets_in_error: false,
            fail_hydration_404: false,
            sandbox_detail_calls: 0,
            ignore_close_stdin_on_worker: false,
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}{id:04}")
    }

    fn alloc_pid(&mut self) -> u32 {
        let p = self.next_pid;
        self.next_pid += 1;
        p
    }

    fn find_template_mut(&mut self, id_or_alias: &str) -> Option<&mut MockTemplate> {
        let bare = id_or_alias
            .rsplit_once('/')
            .map_or(id_or_alias, |(_, r)| r)
            .split_once(':')
            .map_or(id_or_alias, |(b, _)| b);
        if self.templates.contains_key(bare) {
            return self.templates.get_mut(bare);
        }
        self.templates
            .values_mut()
            .find(|t| t.alias == bare || t.template_id == bare)
    }

    fn find_template(&self, id_or_alias: &str) -> Option<&MockTemplate> {
        let bare = id_or_alias
            .rsplit_once('/')
            .map_or(id_or_alias, |(_, r)| r)
            .split_once(':')
            .map_or(id_or_alias, |(b, _)| b);
        self.templates.get(bare).or_else(|| {
            self.templates
                .values()
                .find(|t| t.alias == bare || t.template_id == bare)
        })
    }
}

struct MockE2bServer {
    base_url: String,
    state: Arc<Mutex<MockE2bState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockE2bServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_mock_e2b(
    api_key: &str,
    host_offrigd: PathBuf,
    remote_root: PathBuf,
) -> MockE2bServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockE2bState::new(
        api_key,
        host_offrigd,
        remote_root,
    )));
    let st_clone = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&st_clone);
            tokio::spawn(async move {
                let _ = handle_conn(stream, st).await;
            });
        }
    });
    MockE2bServer {
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        state,
        handle,
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<Option<(String, String, HashMap<String, String>, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 128 * 1024 {
            return Err(std::io::Error::other("HTTP header too large"));
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = buf[head_end..].to_vec();
    if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        while body.len() < cl {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        body = decode_chunked_body(stream, body).await?;
    }

    Ok(Some((method, target, headers, body)))
}

async fn decode_chunked_body(stream: &mut TcpStream, mut raw: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        while !raw.windows(2).any(|w| w == b"\r\n") {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(out);
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let crlf = raw.windows(2).position(|w| w == b"\r\n").unwrap();
        let size_line = String::from_utf8_lossy(&raw[..crlf]);
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        raw.drain(..crlf + 2);
        if size == 0 {
            break;
        }
        while raw.len() < size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&raw[..size.min(raw.len())]);
        let consume = (size + 2).min(raw.len());
        raw.drain(..consume);
    }
    Ok(out)
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let hdr = format!("{:x}\r\n", data.len());
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockE2bState>>,
) -> std::io::Result<()> {
    let Some((method, target, headers, body)) = read_http_request(&mut stream).await? else {
        return Ok(());
    };
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));

    // -----------------------------------------------------------------------
    // Data plane (`envd` Connect-RPC & raw HTTP/1.1 `/files`)
    // -----------------------------------------------------------------------
    if path.starts_with("/process.Process/") || path == "/files" {
        return handle_envd(stream, state, &method, path, query, &headers, &body).await;
    }

    // -----------------------------------------------------------------------
    // Control plane (E2B REST API)
    // -----------------------------------------------------------------------
    let (auth_ok, echo_secrets, expected_key) = {
        let mut st = state.lock().unwrap();
        st.api_calls += 1;
        let got_key = headers.get("x-api-key").cloned().unwrap_or_default();
        st.api_keys_seen.push(got_key.clone());
        if let Some(idem) = headers.get("idempotency-key") {
            st.idempotency_keys_seen
                .push((format!("{method} {path}"), idem.clone()));
        }
        (
            got_key == st.expected_api_key,
            st.echo_secrets_in_error,
            st.expected_api_key.clone(),
        )
    };
    if !auth_ok {
        let msg = if echo_secrets {
            format!(
                "invalid apiKey={expected_key} envdAccessToken\":\"tok-secret\" trafficAccessToken\":\"traf-secret\""
            )
        } else {
            "invalid API key".to_string()
        };
        let bytes = serde_json::to_vec(&json!({"code": 401, "message": msg})).unwrap();
        return write_http_response(&mut stream, 401, "application/json", &[], &bytes).await;
    }

    // Optional injected 429 retry test.
    let inject_429 = {
        let mut st = state.lock().unwrap();
        if st.retry_429_remaining > 0 {
            st.retry_429_remaining -= 1;
            Some(st.retry_429_should_retry_false)
        } else {
            None
        }
    };
    if let Some(should_retry_false) = inject_429 {
        let mut hdrs = vec![("Retry-After", "1".to_string())];
        if should_retry_false {
            hdrs.push(("Should-Retry", "false".to_string()));
        }
        let bytes = serde_json::to_vec(&json!({"message": "rate limited"})).unwrap();
        return write_http_response(&mut stream, 429, "application/json", &hdrs, &bytes).await;
    }

    let (status, extra_hdrs, resp_bytes) = match (method.as_str(), path) {
        ("GET", "/v2/sandboxes") => {
            let st = state.lock().unwrap();
            let list: Vec<Value> = st
                .sandboxes
                .values()
                .map(|sb| {
                    json!({
                        "sandboxID": sb.sandbox_id,
                        "templateID": sb.template_id,
                        "alias": sb.alias,
                        "state": sb.state,
                        "cpuCount": sb.cpu_count,
                        "memoryMB": sb.memory_mb,
                        "diskSizeMB": sb.disk_size_mb,
                        "startedAt": "2026-12-02T12:00:00Z",
                        "metadata": sb.metadata,
                    })
                })
                .collect();
            (200, vec![], serde_json::to_vec(&list).unwrap())
        }
        ("POST", "/v2/sandboxes") => {
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = state.lock().unwrap();
            let tpl_id = req["templateID"].as_str().unwrap_or("tpl-base").to_string();
            let (alias, cpu, mem) = st
                .find_template(&tpl_id)
                .map(|t| (t.alias.clone(), t.cpu_count, t.memory_mb))
                .unwrap_or_else(|| (tpl_id.clone(), 2, 4096));
            let sb_id = st.alloc_id("sbx");
            let mut meta = BTreeMap::new();
            if let Some(obj) = req["metadata"].as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        meta.insert(k.clone(), s.to_string());
                    }
                }
            }
            let envd_tok = format!("envd-tok-{sb_id}-v1");
            let traffic_tok = format!("traffic-tok-{sb_id}-secret");
            let sb = MockSandbox {
                sandbox_id: sb_id.clone(),
                template_id: tpl_id.clone(),
                alias: alias.clone(),
                state: "running".to_string(),
                cpu_count: cpu,
                memory_mb: mem,
                disk_size_mb: 18_432, // intentionally different from minFreeDiskMb!
                envd_version: "0.12.1".to_string(),
                envd_access_token: envd_tok.clone(),
                traffic_access_token: traffic_tok.clone(),
                domain: None,
                metadata: meta,
                auto_pause: req["autoPause"].as_bool().unwrap_or(false),
                auto_pause_memory: req["autoPauseMemory"].as_bool(),
                auto_resume_enabled: req["autoResume"]["enabled"].as_bool(),
                paused_retention_seconds: req["pausedRetentionSeconds"].as_u64(),
                allow_public_traffic: req["network"]["allowPublicTraffic"].as_bool(),
                timeout: req["timeout"].as_u64().unwrap_or(300),
                worker_uploaded: false,
                supervisor_ready: false,
                last_supervisor_had_dind: false,
                guest_unresponsive_on_next_connect: false,
            };
            st.sandboxes.insert(sb_id.clone(), sb);
            let resp = json!({
                "sandboxID": sb_id,
                "templateID": tpl_id,
                "alias": alias,
                "envdVersion": "0.12.1",
                "envdAccessToken": envd_tok,
                "trafficAccessToken": traffic_tok,
                "domain": null,
                "cpuCount": cpu,
                "memoryMB": mem,
            });
            (201, vec![], serde_json::to_vec(&resp).unwrap())
        }
        ("GET", p) if p.starts_with("/sandboxes/") && !p[11..].contains('/') => {
            let sb_id = &p[11..];
            let mut st = state.lock().unwrap();
            st.sandbox_detail_calls += 1;
            let pausing_done = if st.pausing_polls_remaining > 0 {
                st.pausing_polls_remaining -= 1;
                st.pausing_polls_remaining == 0
            } else {
                false
            };
            if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                if pausing_done {
                    sb.state = "paused".to_string();
                }
                let resp = json!({
                    "sandboxID": sb.sandbox_id,
                    "state": sb.state,
                    "envdVersion": sb.envd_version,
                    "envdAccessToken": sb.envd_access_token,
                    "trafficAccessToken": sb.traffic_access_token,
                    "domain": sb.domain,
                    "cpuCount": sb.cpu_count,
                    "memoryMB": sb.memory_mb,
                    "diskSizeMB": sb.disk_size_mb,
                    "metadata": sb.metadata,
                });
                (200, vec![], serde_json::to_vec(&resp).unwrap())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                )
            }
        }
        ("DELETE", p) if p.starts_with("/sandboxes/") && !p[11..].contains('/') => {
            let sb_id = &p[11..];
            let mut st = state.lock().unwrap();
            if st.sandboxes.remove(sb_id).is_some() {
                (204, vec![], Vec::new())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                )
            }
        }
        ("POST", p) if p.starts_with("/v2/sandboxes/") && p.ends_with("/connect") => {
            let sb_id = &p[14..p.len() - 8];
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = state.lock().unwrap();
            st.connect_requests_seen.push(req.clone());
            if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                if sb.guest_unresponsive_on_next_connect && req["memory"].as_bool() != Some(false) {
                    sb.guest_unresponsive_on_next_connect = false;
                    let err = json!({
                        "code": 409,
                        "error_code": "sandbox_snapshot_guest_agent_unresponsive",
                        "message": "guest agent unresponsive at pause"
                    });
                    (409, vec![], serde_json::to_vec(&err).unwrap())
                } else {
                    let was_paused = sb.state == "paused";
                    sb.state = "running".to_string();
                    sb.envd_access_token = format!("envd-tok-{sb_id}-resumed");
                    if req["memory"].as_bool() == Some(false) {
                        // Cold boot from disk resets supervisor process but preserves uploaded offrigd binary.
                        sb.supervisor_ready = false;
                    }
                    let resp = json!({
                        "sandboxID": sb.sandbox_id,
                        "templateID": sb.template_id,
                        "alias": sb.alias,
                        "envdVersion": sb.envd_version,
                        "envdAccessToken": sb.envd_access_token,
                        "trafficAccessToken": sb.traffic_access_token,
                        "domain": sb.domain,
                        "cpuCount": sb.cpu_count,
                        "memoryMB": sb.memory_mb,
                    });
                    (
                        if was_paused { 201 } else { 200 },
                        vec![],
                        serde_json::to_vec(&resp).unwrap(),
                    )
                }
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "sandbox not found"})).unwrap(),
                )
            }
        }
        ("POST", p) if p.starts_with("/sandboxes/") && p.ends_with("/pause") => {
            let sb_id = &p[11..p.len() - 6];
            let mut st = state.lock().unwrap();
            if !st.pause_responses_queue.is_empty() {
                let (code, payload) = st.pause_responses_queue.remove(0);
                (code, vec![], serde_json::to_vec(&payload).unwrap())
            } else if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                if sb.state == "paused" {
                    (
                        409,
                        vec![],
                        serde_json::to_vec(
                            &json!({"message": format!("Sandbox {sb_id} is already paused")}),
                        )
                        .unwrap(),
                    )
                } else {
                    sb.state = "paused".to_string();
                    (204, vec![], Vec::new())
                }
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                )
            }
        }
        ("POST", p) if p.starts_with("/sandboxes/") && p.ends_with("/timeout") => {
            let sb_id = &p[11..p.len() - 8];
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let timeout = req["timeout"].as_u64().unwrap_or(0);
            let mut st = state.lock().unwrap();
            if let Some(sb) = st.sandboxes.get_mut(sb_id) {
                sb.timeout = timeout;
                st.timeout_refresh_calls.push((sb_id.to_string(), timeout));
                (204, vec![], Vec::new())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                )
            }
        }
        ("POST", p) if p.starts_with("/sandboxes/") && p.ends_with("/snapshots") => {
            let sb_id = &p[11..p.len() - 10];
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = state.lock().unwrap();
            st.snapshot_requests_seen.push(req.clone());
            if let Some((code, payload)) = st.snapshot_error_override.take() {
                (code, vec![], serde_json::to_vec(&payload).unwrap())
            } else if let Some(sb) = st.sandboxes.get(sb_id).cloned() {
                let alias = req["name"].as_str().unwrap_or("").to_string();
                let snap_id = st
                    .templates
                    .values()
                    .find(|t| t.is_snapshot_template && t.alias == alias)
                    .map(|t| t.template_id.clone())
                    .unwrap_or_else(|| st.alloc_id("snp"));
                st.templates.insert(
                    snap_id.clone(),
                    MockTemplate {
                        template_id: snap_id.clone(),
                        alias: alias.clone(),
                        is_snapshot_template: true,
                        build_status: "ready".to_string(),
                        polls_until_ready: 0,
                        created_at: "2026-12-02T12:34:56Z".to_string(),
                        disk_size_mb: 2048,
                        cpu_count: sb.cpu_count,
                        memory_mb: sb.memory_mb,
                        min_free_disk_mb: None,
                        from_image: None,
                        from_template: None,
                        steps: Vec::new(),
                    },
                );
                let resp = json!({
                    "snapshotID": snap_id,
                    "names": [format!("acme/{alias}:default")],
                });
                (201, vec![], serde_json::to_vec(&resp).unwrap())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "sandbox not found"})).unwrap(),
                )
            }
        }
        ("GET", "/snapshots") => {
            let st = state.lock().unwrap();
            let mut list: Vec<Value> = st
                .templates
                .values()
                .filter(|t| t.is_snapshot_template)
                .map(|t| {
                    json!({
                        "snapshotID": t.template_id,
                        "names": [format!("acme/{}:default", t.alias)],
                    })
                })
                .collect();
            // Inject non-offrig and non-default-tag entries to ensure parser filters them out.
            list.push(json!({
                "snapshotID": "user-snap-ignored",
                "names": ["acme/user-custom-snap:default", "acme/offrig-saved-amd64-none-none-none-tagskip:v2"],
            }));
            (200, vec![], serde_json::to_vec(&list).unwrap())
        }
        ("GET", "/v2/templates") => {
            let st = state.lock().unwrap();
            let mut list: Vec<Value> = st
                .templates
                .values()
                .filter(|t| !t.is_snapshot_template)
                .map(|t| {
                    json!({
                        "templateID": t.template_id,
                        "aliases": [t.alias],
                        "names": [format!("acme/{}:default", t.alias)],
                        "buildStatus": t.build_status,
                        "createdAt": t.created_at,
                        "diskSizeMB": t.disk_size_mb,
                        "defaultBuild": {
                            "createdAt": t.created_at,
                            "diskSizeMB": t.disk_size_mb,
                            "cpuCount": t.cpu_count,
                            "memoryMB": t.memory_mb,
                        },
                    })
                })
                .collect();
            list.push(json!({
                "templateID": "stock-base",
                "aliases": ["base"],
                "names": ["base:default"],
                "buildStatus": "ready",
            }));
            (200, vec![], serde_json::to_vec(&list).unwrap())
        }
        ("GET", p) if p.starts_with("/v2/templates/") && !p[14..].contains('/') => {
            let alias = &p[14..];
            let st = state.lock().unwrap();
            if st.fail_hydration_404 {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                )
            } else if let Some(t) = st.find_template(alias) {
                let resp = json!({
                    "templateID": t.template_id,
                    "buildStatus": t.build_status,
                    "createdAt": t.created_at,
                    "defaultBuild": {
                        "createdAt": t.created_at,
                        "diskSizeMB": t.disk_size_mb,
                        "cpuCount": t.cpu_count,
                        "memoryMB": t.memory_mb,
                        "envdVersion": "0.12.1",
                    },
                });
                (200, vec![], serde_json::to_vec(&resp).unwrap())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "template not found"})).unwrap(),
                )
            }
        }
        ("POST", "/v3/templates") => {
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = state.lock().unwrap();
            let alias = req["name"].as_str().unwrap_or("").to_string();
            let tpl_id = st
                .find_template(&alias)
                .map(|t| t.template_id.clone())
                .unwrap_or_else(|| st.alloc_id("tpl"));
            let build_id = st.alloc_id("bld");
            st.templates.insert(
                tpl_id.clone(),
                MockTemplate {
                    template_id: tpl_id.clone(),
                    alias: alias.clone(),
                    is_snapshot_template: false,
                    build_status: "building".to_string(),
                    polls_until_ready: 1,
                    created_at: "2026-12-02T12:00:00Z".to_string(),
                    disk_size_mb: 1024,
                    cpu_count: req["cpuCount"].as_u64().unwrap_or(2) as u32,
                    memory_mb: req["memoryMB"].as_u64().unwrap_or(4096),
                    min_free_disk_mb: req.get("minFreeDiskMb").and_then(Value::as_u64),
                    from_image: None,
                    from_template: None,
                    steps: Vec::new(),
                },
            );
            let resp = json!({
                "templateID": tpl_id,
                "buildID": build_id,
                "names": [format!("acme/{alias}:default")],
                "tags": ["default"],
                "public": false,
            });
            (202, vec![], serde_json::to_vec(&resp).unwrap())
        }
        ("POST", p) if p.starts_with("/v2/templates/") && p.contains("/builds/") => {
            let rest = &p[14..];
            let tpl_id = rest.split('/').next().unwrap_or("");
            let req: Value = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = state.lock().unwrap();
            if let Some(t) = st.find_template_mut(tpl_id) {
                t.from_image = req["fromImage"].as_str().map(str::to_string);
                t.from_template = req["fromTemplate"].as_str().map(str::to_string);
                t.steps = req["steps"].as_array().cloned().unwrap_or_default();
                (
                    202,
                    vec![],
                    serde_json::to_vec(&json!({"ok": true})).unwrap(),
                )
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "template not found"})).unwrap(),
                )
            }
        }
        ("GET", p) if p.starts_with("/templates/") && p.ends_with("/status") => {
            let rest = &p[11..];
            let tpl_id = rest.split('/').next().unwrap_or("");
            let mut st = state.lock().unwrap();
            if let Some(t) = st.find_template_mut(tpl_id) {
                if t.polls_until_ready > 0 {
                    t.polls_until_ready -= 1;
                    if t.polls_until_ready == 0 {
                        t.build_status = "ready".to_string();
                    }
                }
                let resp = json!({
                    "status": t.build_status,
                    "logEntries": [{"message": "build step ok"}],
                });
                (200, vec![], serde_json::to_vec(&resp).unwrap())
            } else {
                (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "template not found"})).unwrap(),
                )
            }
        }
        ("DELETE", p) if p.starts_with("/templates/") => {
            let raw_id = &p[11..];
            let mut st = state.lock().unwrap();
            let found_key = st.find_template(raw_id).map(|t| t.template_id.clone());
            match found_key {
                None => (
                    404,
                    vec![],
                    serde_json::to_vec(&json!({"message": "not found"})).unwrap(),
                ),
                Some(key) => {
                    let alias = st
                        .templates
                        .get(&key)
                        .map(|t| t.alias.clone())
                        .unwrap_or_default();
                    let in_use = st
                        .sandboxes
                        .values()
                        .any(|sb| sb.template_id == key || sb.alias == alias);
                    if in_use {
                        (
                            400,
                            vec![],
                            serde_json::to_vec(&json!({
                                "code": 400,
                                "message": format!("cannot delete template '{key}' because there are running/paused sandboxes using it")
                            }))
                            .unwrap(),
                        )
                    } else {
                        st.templates.remove(&key);
                        (204, vec![], Vec::new())
                    }
                }
            }
        }
        _ => (
            404,
            vec![],
            serde_json::to_vec(&json!({"message": format!("unhandled {method} {path}?{query}")}))
                .unwrap(),
        ),
    };

    write_http_response(
        &mut stream,
        status,
        "application/json",
        &extra_hdrs,
        &resp_bytes,
    )
    .await
}

async fn handle_envd(
    mut stream: TcpStream,
    state: Arc<Mutex<MockE2bState>>,
    _method: &str,
    path: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> std::io::Result<()> {
    let sb_id = headers.get("e2b-sandbox-id").cloned().unwrap_or_default();
    let got_tok = headers.get("x-access-token").cloned().unwrap_or_default();

    // Validate X-Access-Token + optional injected 401 refresh test.
    let auth_check = {
        let mut st = state.lock().unwrap();
        if st.reject_next_envd_with_401 {
            st.reject_next_envd_with_401 = false;
            if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                sb.envd_access_token = format!("envd-tok-{sb_id}-rotated");
            }
            Err((401u16, "expired envd access token".to_string()))
        } else if let Some(sb) = st.sandboxes.get(&sb_id) {
            if sb.envd_access_token == got_tok {
                Ok(())
            } else {
                Err((401u16, "invalid envd access token".to_string()))
            }
        } else {
            Err((404u16, "sandbox not found".to_string()))
        }
    };
    if let Err((code, msg)) = auth_check {
        let bytes =
            serde_json::to_vec(&json!({"code": "unauthenticated", "message": msg})).unwrap();
        return write_http_response(&mut stream, code, "application/json", &[], &bytes).await;
    }

    match path {
        "/files" => {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/octet-stream")
            );
            assert!(query.contains("username=root"), "query={query}");
            assert!(query.contains(".offrigd.tmp."), "query={query}");
            assert!(body.starts_with(&[0x7f, b'E', b'L', b'F']));
            state.lock().unwrap().upload_calls += 1;
            let bytes =
                serde_json::to_vec(&json!([{"path": "/usr/local/lib/offrig/.offrigd.tmp"}]))
                    .unwrap();
            write_http_response(&mut stream, 200, "application/json", &[], &bytes).await
        }
        "/process.Process/SendInput" => {
            let (pid, data) = decode_send_input_request(body).unwrap();
            let (tx, calls, max_bytes) = {
                let st = state.lock().unwrap();
                (
                    st.processes.get(&(sb_id.clone(), pid)).cloned(),
                    Arc::clone(&st.send_input_calls),
                    Arc::clone(&st.max_send_input_bytes),
                )
            };
            calls.fetch_add(1, Ordering::Relaxed);
            max_bytes.fetch_max(data.len(), Ordering::Relaxed);
            if let Some(tx) = tx {
                let _ = tx.send(ProcControl::Stdin(data)).await;
                write_http_response(&mut stream, 200, "application/proto", &[], &[]).await
            } else {
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &[],
                    br#"{"code":"not_found"}"#,
                )
                .await
            }
        }
        "/process.Process/CloseStdin" => {
            let pid = decode_close_stdin_request(body).unwrap();
            let (tx, counter) = {
                let st = state.lock().unwrap();
                (
                    st.processes.get(&(sb_id.clone(), pid)).cloned(),
                    Arc::clone(&st.close_stdin_calls),
                )
            };
            counter.fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = tx {
                let _ = tx.send(ProcControl::CloseStdin).await;
                write_http_response(&mut stream, 200, "application/proto", &[], &[]).await
            } else {
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &[],
                    br#"{"code":"not_found"}"#,
                )
                .await
            }
        }
        "/process.Process/SendSignal" => {
            let (pid, _sig) = decode_send_signal_request(body).unwrap();
            let (tx, counter) = {
                let st = state.lock().unwrap();
                (
                    st.processes.get(&(sb_id.clone(), pid)).cloned(),
                    Arc::clone(&st.send_signal_calls),
                )
            };
            counter.fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = tx {
                let _ = tx.send(ProcControl::Signal).await;
                write_http_response(&mut stream, 200, "application/proto", &[], &[]).await
            } else {
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &[],
                    br#"{"code":"not_found"}"#,
                )
                .await
            }
        }
        "/process.Process/Start" => {
            assert_eq!(
                headers.get("keepalive-ping-interval").map(String::as_str),
                Some("25")
            );
            assert!(
                !headers.contains_key("connect-timeout-ms"),
                "Connect-Timeout-Ms must be omitted"
            );
            assert!(
                !headers.contains_key("connect-accept-encoding"),
                "Connect-Accept-Encoding must be omitted"
            );
            let mut fbuf = BytesMut::from(body);
            let Some(ConnectFrame::Proto(req_proto)) = try_pop_connect_frame(&mut fbuf).unwrap()
            else {
                return write_http_response(&mut stream, 400, "application/json", &[], b"{}").await;
            };
            let start_req = decode_start_request(&req_proto).unwrap();
            let script = start_req.args.get(1).cloned().unwrap_or_default();

            // Write chunked Connect-RPC streaming response header.
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/connect+proto\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;

            // Case 1: atomic install oneshot script
            if script.contains(".install.lock") {
                let pid = {
                    let mut st = state.lock().unwrap();
                    st.install_calls += 1;
                    if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                        sb.worker_uploaded = true;
                    }
                    st.alloc_pid()
                };
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_start(pid)).unwrap(),
                )
                .await?;
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_end(0, true, "", None))
                        .unwrap(),
                )
                .await?;
                write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await?;
                stream.write_all(b"0\r\n\r\n").await?;
                return stream.flush().await;
            }

            // Case 2: supervisor bootstrap oneshot script
            if script.contains("supervisor --background --idle-minutes 0") {
                assert!(script.contains("/run/offrig/supervisor.log"));
                assert!(script.contains("9>&-"));
                let pid = {
                    let mut st = state.lock().unwrap();
                    st.supervisor_calls += 1;
                    if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                        sb.supervisor_ready = true;
                        sb.last_supervisor_had_dind = script.contains("--dind");
                    }
                    st.alloc_pid()
                };
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_start(pid)).unwrap(),
                )
                .await?;
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_end(0, true, "", None))
                        .unwrap(),
                )
                .await?;
                write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await?;
                stream.write_all(b"0\r\n\r\n").await?;
                return stream.flush().await;
            }

            // Case 3: 1-RTT warm bootstrap probe -> either OFFRIG_NEED_SETUP or live host `offrigd worker`!
            assert!(script.contains("/usr/local/lib/offrig/env.sh"));
            let (pid, need_bin, need_sup, host_offrigd, sb_root) = {
                let mut st = state.lock().unwrap();
                let pid = st.alloc_pid();
                let sb = st.sandboxes.get(&sb_id).unwrap();
                let nb = !sb.worker_uploaded;
                let ns = nb || !sb.supervisor_ready;
                if !nb && !ns {
                    st.warm_start_calls += 1;
                }
                (
                    pid,
                    nb,
                    ns,
                    st.host_offrigd.clone(),
                    st.remote_root.join(&sb_id),
                )
            };

            write_chunk(
                &mut stream,
                &wrap_connect_frame(0x00, &encode_start_response_start(pid)).unwrap(),
            )
            .await?;

            if need_bin || need_sup {
                let msg = format!(
                    "OFFRIG_NEED_SETUP:{}:{}\n",
                    u8::from(need_bin),
                    u8::from(need_sup)
                );
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_data(msg.as_bytes(), b""))
                        .unwrap(),
                )
                .await?;
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_end(0, true, "", None))
                        .unwrap(),
                )
                .await?;
                write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await?;
                stream.write_all(b"0\r\n\r\n").await?;
                return stream.flush().await;
            }

            // Spawn real host `offrigd worker` and stream bidirectionally over Connect-RPC!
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

            let mut child_in = child.stdin.take();
            let mut child_out = child.stdout.take().unwrap();
            let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ProcControl>(64);
            state
                .lock()
                .unwrap()
                .processes
                .insert((sb_id.clone(), pid), ctrl_tx);

            // Emit KeepAlive + OFFRIG_STREAM_GO sentinel.
            write_chunk(
                &mut stream,
                &wrap_connect_frame(0x00, &encode_start_response_keepalive()).unwrap(),
            )
            .await?;
            write_chunk(
                &mut stream,
                &wrap_connect_frame(
                    0x00,
                    &encode_start_response_data(b"OFFRIG_STREAM_GO\n", b""),
                )
                .unwrap(),
            )
            .await?;

            let mut out_buf = vec![0u8; 32 * 1024];
            loop {
                tokio::select! {
                    r = child_out.read(&mut out_buf) => {
                        match r {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let frame = wrap_connect_frame(
                                    0x00,
                                    &encode_start_response_data(&out_buf[..n], b""),
                                ).unwrap();
                                if write_chunk(&mut stream, &frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    ctrl = ctrl_rx.recv() => {
                        match ctrl {
                            Some(ProcControl::Stdin(bytes)) => {
                                if let Some(ref mut sin) = child_in
                                    && sin.write_all(&bytes).await.is_err()
                                {
                                    child_in = None;
                                }
                            }
                            Some(ProcControl::CloseStdin) => {
                                if !state.lock().unwrap().ignore_close_stdin_on_worker {
                                    child_in = None;
                                }
                            }
                            Some(ProcControl::Signal) | None => {
                                let _ = child.kill().await;
                                break;
                            }
                        }
                    }
                }
            }

            let _ = child.kill().await;
            state.lock().unwrap().processes.remove(&(sb_id, pid));
            let _ = write_chunk(
                &mut stream,
                &wrap_connect_frame(0x00, &encode_start_response_end(0, true, "", None)).unwrap(),
            )
            .await;
            let _ = write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await;
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.flush().await;
            Ok(())
        }
        _ => write_http_response(&mut stream, 404, "application/json", &[], b"{}").await,
    }
}

struct CaptureSink {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    warnings: Vec<String>,
}

impl CaptureSink {
    fn new() -> Self {
        Self {
            stdout: Vec::new(),
            stderr: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

#[async_trait]
impl ExecutionSink for CaptureSink {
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
    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stderr.extend_from_slice(bytes);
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

fn make_provider(
    server: &MockE2bServer,
    api_key: &str,
    worker_bin: PathBuf,
    idle_minutes: Option<u64>,
    paused_retention_days: Option<u64>,
) -> E2bProvider {
    E2bProvider::new(E2bProviderConfig {
        rig_name: "e2b-test".to_string(),
        domain: "e2b.app".to_string(),
        api_url: server.base_url.clone(),
        sandbox_url: Some(server.base_url.clone()),
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:E2B_API_KEY".to_string(),
        idle_minutes,
        paused_retention_days,
        worker_bin: Some(worker_bin),
        lease_refresh_override: None,
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// 1. End-to-end Run + Write-back + Cold/Warm Bootstrap + 401 Refresh + Drop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_end_to_end_run_writeback_cold_to_warm_bootstrap_and_401_refresh() {
    let tmp = TempDir::new("e2e");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let remote_root = tmp.path.join("remote");
    let wt_root = tmp.path.join("worktree");
    fs::create_dir_all(&wt_root).unwrap();
    fs::write(wt_root.join("hello.txt"), "from-local-worktree\n").unwrap();
    // Write a 300 KiB binary payload to verify multi-chunk coalesced SendInput over yamux!
    let big_blob: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
    fs::write(wt_root.join("blob.bin"), &big_blob).unwrap();

    let server = start_mock_e2b("e2b_test_secret_1234", host_offrigd, remote_root).await;
    let provider = Arc::new(make_provider(
        &server,
        "e2b_test_secret_1234",
        fake_elf,
        Some(15),
        Some(30),
    ));

    // Probe verifies capabilities (`supports_dind: true`, `supports_resize: false`, `max_disk_mib: None`).
    let caps = provider.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::E2b);
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(!caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    assert_eq!(caps.max_cpu, Some(32));
    assert_eq!(caps.max_disk_mib, None);
    assert!(provider.tracks_disk_resources());

    // Build CuratedDerived with DinD + disk_mib = 10_240: builds CuratedDefault first, then layers via fromTemplate!
    let derived_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            base_env_hash: "222222222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            docker_mode: DockerMode::Dind,
            packages: vec!["jq".to_string()],
            mise_files: Vec::new(),
            setup: Some("echo derived-setup".to_string()),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec {
            cpu: None,
            memory_mib: None,
            disk_mib: Some(10_240),
        },
    };
    let derived_ref = provider.ensure_base_snapshot(&derived_spec).await.unwrap();
    assert!(derived_ref.tag.contains("c2m4096d10240"));

    {
        let st = server.state.lock().unwrap();
        let derived_tpl = st.find_template(&derived_ref.id.0).unwrap();
        assert!(derived_tpl.from_template.is_some());
        assert_eq!(derived_tpl.min_free_disk_mb, Some(10_240));
    }

    // Run end-to-end command via real `execute_run_core` (sync -> exec -> Write-back).
    let layout = WorktreeLayout::discover(&wt_root).unwrap();
    let mut cfg = ResolvedConfig {
        rigs: BTreeMap::from([(
            "e2b-test".to_string(),
            RigConfig {
                name: "e2b-test".to_string(),
                provider: RigProviderConfig::E2b {
                    api_key: None,
                    domain: None,
                    api_url: Some(server.base_url.clone()),
                    sandbox_url: Some(server.base_url.clone()),
                    paused_retention_days: Some(30),
                },
                allow_host_docker: false,
                idle_minutes: Some(15),
                hold_cap_minutes: None,
            },
        )]),
        default_rig: Some("e2b-test".to_string()),
        ..Default::default()
    };
    cfg.deps.enabled = false;
    let args = RunArgs {
        rig: Some("e2b-test".to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: true,
        json: None,
        report_file: None,
        tty: false,
        no_tty: true,
        isolated: false,
        recreate: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
        no_daemon: true,
    };
    let io_cfg = RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    };
    let cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "cat hello.txt && wc -c < blob.bin && echo written-from-e2b > out.txt".to_string(),
    ];

    let req1 = build_daemon_run_request(&cfg, &layout, &args, &cmd, io_cfg, false).unwrap();
    let (_tx1, rx1) = mpsc::channel(4);
    let mut sink1 = CaptureSink::new();
    let res1 = execute_run_core(provider.as_ref(), None, req1, rx1, &mut sink1)
        .await
        .unwrap();
    let out1 = String::from_utf8_lossy(&sink1.stdout);
    let err1 = String::from_utf8_lossy(&sink1.stderr);
    assert_eq!(res1.exit_code, 0, "stdout={out1} stderr={err1}");
    assert!(out1.contains("from-local-worktree"), "stdout={out1}");
    assert!(out1.contains("307200"), "stdout={out1}");
    assert_eq!(
        fs::read_to_string(wt_root.join("out.txt")).unwrap().trim(),
        "written-from-e2b"
    );

    // Assert cold bootstrap uploaded exactly once, installed once, started supervisor once,
    // and `allowPublicTraffic = false` + `autoPause = true` + `autoResume = false` + `pausedRetentionSeconds`.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.upload_calls, 1);
        assert_eq!(st.install_calls, 1);
        assert_eq!(st.supervisor_calls, 1);
        assert_eq!(st.warm_start_calls, 1);
        assert!(st.send_input_calls.load(Ordering::Relaxed) >= 1);
        assert!(st.max_send_input_bytes.load(Ordering::Relaxed) <= 1024 * 1024);
        let sb = st.sandboxes.values().next().unwrap();
        assert!(sb.auto_pause);
        assert_eq!(sb.auto_pause_memory, Some(true));
        assert_eq!(sb.auto_resume_enabled, Some(false));
        assert_eq!(sb.paused_retention_seconds, Some(30 * 86_400));
        assert_eq!(sb.allow_public_traffic, Some(false));
        assert!(
            st.idempotency_keys_seen
                .iter()
                .any(|(ep, _)| ep == "POST /v2/sandboxes")
        );
    }

    // Second Run with injected `401` on `envd` proves single-flight token refresh + 1-RTT warm path (0 re-uploads!).
    server.state.lock().unwrap().reject_next_envd_with_401 = true;
    let req2 = build_daemon_run_request(&cfg, &layout, &args, &cmd, io_cfg, false).unwrap();
    let (_tx2, rx2) = mpsc::channel(4);
    let mut sink2 = CaptureSink::new();
    let res2 = execute_run_core(provider.as_ref(), None, req2, rx2, &mut sink2)
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0);
    {
        let st = server.state.lock().unwrap();
        assert_eq!(
            st.upload_calls, 1,
            "warm reconnect must not re-upload offrigd"
        );
        assert_eq!(st.supervisor_calls, 1);
        assert_eq!(st.warm_start_calls, 2);
    }
    // Give Drop teardown task a brief moment to deliver CloseStdin.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .close_stdin_calls
            .load(Ordering::Relaxed)
            >= 1
    );

    // End-to-end `disk_mib` drift via `Provider::tracks_disk_resources()` (`ADR-0019`):
    // Existing Sandbox was created with `disk_mib = None`; running with `disk_mib = Some(10_240)`
    // emits a drift warning even though `caps.max_disk_mib == None`.
    let mut cfg_disk1 = cfg.clone();
    cfg_disk1.resources.disk_mib = Some(10_240);
    let req_d1 = build_daemon_run_request(&cfg_disk1, &layout, &args, &cmd, io_cfg, false).unwrap();
    let (_tx_d1, rx_d1) = mpsc::channel(4);
    let mut sink_drift1 = CaptureSink::new();
    let res_drift1 = execute_run_core(provider.as_ref(), None, req_d1, rx_d1, &mut sink_drift1)
        .await
        .unwrap();
    assert_eq!(res_drift1.exit_code, 0);
    assert!(
        sink_drift1
            .warnings
            .iter()
            .any(|w| w.contains("disk_mib=unset") && w.contains("disk_mib=10240")),
        "expected unset -> Some(10240) disk drift warning, got: {:?}",
        sink_drift1.warnings
    );

    // Recreate with `disk_mib = Some(10_240)`, then drift to `Some(20_480)`.
    let mut recreate_args = args.clone();
    recreate_args.recreate = true;
    let req_rec =
        build_daemon_run_request(&cfg_disk1, &layout, &recreate_args, &cmd, io_cfg, false).unwrap();
    let (_tx_rec, rx_rec) = mpsc::channel(4);
    let mut sink_rec = CaptureSink::new();
    execute_run_core(provider.as_ref(), None, req_rec, rx_rec, &mut sink_rec)
        .await
        .unwrap();

    let mut cfg_disk2 = cfg.clone();
    cfg_disk2.resources.disk_mib = Some(20_480);
    let req_d2 = build_daemon_run_request(&cfg_disk2, &layout, &args, &cmd, io_cfg, false).unwrap();
    let (_tx_d2, rx_d2) = mpsc::channel(4);
    let mut sink_drift2 = CaptureSink::new();
    execute_run_core(provider.as_ref(), None, req_d2, rx_d2, &mut sink_drift2)
        .await
        .unwrap();
    assert!(
        sink_drift2
            .warnings
            .iter()
            .any(|w| w.contains("disk_mib=10240") && w.contains("disk_mib=20480")),
        "expected Some(10240) -> Some(20480) disk drift warning, got: {:?}",
        sink_drift2.warnings
    );
}

// ---------------------------------------------------------------------------
// 2. Snapshots: `memory: false`, Hydration, In-Use `400`, Saved Overwrite
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_snapshots_memory_false_hydration_in_use_delete_and_saved_overwrite() {
    let tmp = TempDir::new("snaps");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let server = start_mock_e2b("e2b_snap_key_9999", host_offrigd, tmp.path.join("remote")).await;
    let provider = make_provider(&server, "e2b_snap_key_9999", fake_elf, Some(15), None);

    let env_h = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let lock_h = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: env_h.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    // `d0` omits `minFreeDiskMb` on `POST /v3/templates`.
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .find_template(&base_ref.id.0)
            .unwrap()
            .min_free_disk_mb,
        None
    );

    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref.clone(),
            worktree_hash: "wt1234567890".to_string(),
            worktree_path: "/tmp/wt".to_string(),
            repo_id: "github-acme-web".to_string(),
            repo_slug: "acme-web".to_string(),
            lock_hash: lock_h.to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Capture Deps Snapshot -> asserts `memory: false` and `Idempotency-Key`.
    let deps_ref = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Deps,
                name: None,
                env_hash: env_h.to_string(),
                repo: Some("github-acme-web".to_string()),
                lock_hash: Some(lock_h.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.id.0.clone()),
            },
        )
        .await
        .unwrap();
    assert!(
        deps_ref
            .tag
            .starts_with("offrig-deps-amd64-aaaaaaaaaaaa-bbbbbbbbbbbb-c2m4096d0-")
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .snapshot_requests_seen
            .last()
            .unwrap()["memory"],
        json!(false)
    );

    // Feature-flag disabled `400` and unsupported-node `409` fail loud, NEVER sending `memory: true`.
    server.state.lock().unwrap().snapshot_error_override = Some((
        400,
        json!({"error_code": "snapshot_filesystem_only_disabled", "message": "disabled"}),
    ));
    let err_400 = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("flagcheck".to_string()),
                env_hash: env_h.to_string(),
                repo: Some("github-acme-web".to_string()),
                lock_hash: Some(lock_h.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_400,
        ProviderError::Unsupported {
            provider: "e2b",
            ..
        }
    ));

    server.state.lock().unwrap().snapshot_error_override = Some((
        409,
        json!({"error_code": "snapshot_filesystem_only_unsupported_node", "message": "old node"}),
    ));
    let err_409 = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("nodecheck".to_string()),
                env_hash: env_h.to_string(),
                repo: Some("github-acme-web".to_string()),
                lock_hash: Some(lock_h.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_409,
        ProviderError::Unsupported {
            provider: "e2b",
            ..
        }
    ));
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .snapshot_requests_seen
            .iter()
            .all(|req| req["memory"] == json!(false)),
        "capture_snapshot must never downgrade to memory: true"
    );

    // Capture Saved Snapshot, then overwrite with changed lock_hash -> superseded alias deleted!
    let saved_v1 = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("cp_1".to_string()),
                env_hash: env_h.to_string(),
                repo: Some("github-acme-web".to_string()),
                lock_hash: Some(lock_h.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: None,
            },
        )
        .await
        .unwrap();
    let lock_h2 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let saved_v2 = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("cp_1".to_string()),
                env_hash: env_h.to_string(),
                repo: Some("github-acme-web".to_string()),
                lock_hash: Some(lock_h2.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: None,
            },
        )
        .await
        .unwrap();
    assert_ne!(saved_v1.id, saved_v2.id);

    // `list_snapshots` merges `/v2/templates` + `/snapshots`, hydrates Deps/Saved, and ignores non-offrig entries.
    let all_snaps = provider
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert_eq!(
        all_snaps.len(),
        3,
        "expected base + deps + replaced saved_v2"
    );
    let deps_info = all_snaps
        .iter()
        .find(|s| s.kind == SnapshotKind::Deps)
        .unwrap();
    assert_eq!(
        deps_info.created_at.as_deref(),
        Some("2026-12-02T12:34:56Z")
    );
    assert_eq!(deps_info.size_bytes, Some(2048 * 1024 * 1024));

    // Graceful degradation when hydration returns 404.
    server.state.lock().unwrap().fail_hydration_404 = true;
    let degraded = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Deps),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(degraded.len(), 1);
    assert_eq!(degraded[0].created_at, None);
    assert_eq!(degraded[0].size_bytes, None);
    server.state.lock().unwrap().fail_hydration_404 = false;

    // `DELETE /templates/{id}` `400` in-use -> `ProviderError::SnapshotInUse`, then `204` once Sandbox deleted.
    let in_use = provider.delete_snapshot(&base_ref.id).await.unwrap_err();
    assert!(matches!(in_use, ProviderError::SnapshotInUse(_)));
    provider.delete_sandbox(&sb.id).await.unwrap();
    provider.delete_snapshot(&base_ref.id).await.unwrap();
    assert!(matches!(
        provider.delete_snapshot(&base_ref.id).await,
        Err(ProviderError::SnapshotNotFound(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Pause/Connect 409 Disambiguation, Unresponsive Guest Recovery, & Retries
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_pause_connect_409_recovery_lease_refresh_and_should_retry_false() {
    let tmp = TempDir::new("lifecycle");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let server = start_mock_e2b("e2b_life_key_7777", host_offrigd, tmp.path.join("remote")).await;
    let provider = make_provider(&server, "e2b_life_key_7777", fake_elf, Some(15), None);

    // Lease refresh interval is `clamp(900 / 3, 30, 300) = 300s`.
    assert_eq!(
        provider.lease_refresh_interval(),
        Some(Duration::from_secs(300))
    );

    let base_ref = SnapshotRef {
        id: SnapshotId("tpl-pre".to_string()),
        tag: "offrig-base-amd64-aaaaaaaaaaaa-c2m4096d0".to_string(),
        env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        arch: TargetArch::X86_64,
    };
    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref,
            worktree_hash: "wt-life".to_string(),
            worktree_path: "/tmp/wt-life".to_string(),
            repo_id: "github-acme-life".to_string(),
            repo_slug: "acme-life".to_string(),
            lock_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // `refresh_lease` sends `POST /sandboxes/{id}/timeout` with `{ timeout: 900 }`.
    provider.refresh_lease(&sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().timeout_refresh_calls,
        vec![(sb.id.0.clone(), 900)]
    );

    // Pause `409` disambiguation:
    // 1) "was resumed while it was being paused" -> retries and succeeds.
    server.state.lock().unwrap().pause_responses_queue = vec![(
        409,
        json!({"message": "sandbox was resumed while it was being paused"}),
    )];
    provider.stop_sandbox(&sb.id).await.unwrap();

    // 2) Second pause hits "already paused" `409` -> idempotent `Ok(())`.
    provider.stop_sandbox(&sb.id).await.unwrap();

    // 3) Connect with `409 sandbox_snapshot_guest_agent_unresponsive` -> retries once with `memory: false`!
    server
        .state
        .lock()
        .unwrap()
        .sandboxes
        .get_mut(&sb.id.0)
        .unwrap()
        .guest_unresponsive_on_next_connect = true;
    provider.start_sandbox(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.connect_requests_seen.len(), 2);
        assert!(st.connect_requests_seen[0].get("memory").is_none());
        assert_eq!(st.connect_requests_seen[1]["memory"], json!(false));
    }

    // 4) Pause `409` "while in 'pausing' state" -> polls `GET /sandboxes/{id}` until `paused`.
    {
        let mut st = server.state.lock().unwrap();
        st.sandboxes.get_mut(&sb.id.0).unwrap().state = "pausing".to_string();
        st.pausing_polls_remaining = 2;
        st.pause_responses_queue = vec![(
            409,
            json!({"message": "cannot pause sandbox while in 'pausing' state"}),
        )];
    }
    provider.stop_sandbox(&sb.id).await.unwrap();
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb.id.0)
            .unwrap()
            .state,
        "paused"
    );

    // `Should-Retry: false` on 429 aborts without retrying.
    let calls_before = server.state.lock().unwrap().api_calls;
    {
        let mut st = server.state.lock().unwrap();
        st.retry_429_remaining = 3;
        st.retry_429_should_retry_false = true;
    }
    let err = provider.refresh_lease(&sb.id).await.unwrap_err();
    assert!(err.to_string().contains("429"));
    assert_eq!(
        server.state.lock().unwrap().api_calls,
        calls_before + 1,
        "Should-Retry: false must not retry"
    );
}

// ---------------------------------------------------------------------------
// 4. Issue #39 Conformance, Disk Drift Seam, Redaction, & Credential Rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_issue_39_conformance_disk_drift_redaction_and_credential_tag_rotation() {
    let tmp = TempDir::new("conformance");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let server = start_mock_e2b("e2b_conf_key_1111", host_offrigd, tmp.path.join("remote")).await;
    let provider = Arc::new(make_provider(
        &server,
        "e2b_conf_key_1111",
        fake_elf.clone(),
        Some(15),
        None,
    ));

    // `lookup_base_snapshot` validates upfront with ZERO network calls.
    let calls_0 = server.state.lock().unwrap().api_calls;
    assert!(matches!(
        provider
            .lookup_base_snapshot(&BaseSnapshotSpec {
                arch: TargetArch::Aarch64,
                env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                build: BaseSnapshotBuild::CuratedDefault {
                    dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                },
                force_rebuild: false,
                no_cache: false,
                resources: ResourceSpec::default(),
            })
            .await,
        Err(ProviderError::Unsupported {
            provider: "e2b",
            ..
        })
    ));
    assert!(matches!(
        provider
            .lookup_base_snapshot(&BaseSnapshotSpec {
                arch: TargetArch::X86_64,
                env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                build: BaseSnapshotBuild::CustomImage {
                    image: "ubuntu:24.04".to_string(),
                    docker_mode: DockerMode::Host,
                    packages: Vec::new(),
                    mise_files: Vec::new(),
                    setup: None,
                },
                force_rebuild: false,
                no_cache: false,
                resources: ResourceSpec::default(),
            })
            .await,
        Err(ProviderError::Unsupported {
            provider: "e2b",
            ..
        })
    ));
    assert!(matches!(
        provider
            .lookup_base_snapshot(&BaseSnapshotSpec {
                arch: TargetArch::X86_64,
                env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                build: BaseSnapshotBuild::CuratedDefault {
                    dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                },
                force_rebuild: false,
                no_cache: false,
                resources: ResourceSpec {
                    cpu: Some(3),
                    ..Default::default()
                },
            })
            .await,
        Err(ProviderError::InvalidResource(_))
    ));
    // Multi-stage Dockerfile fails fast before any API call.
    fs::write(
        tmp.path.join("Dockerfile.bad"),
        "FROM alpine AS a\nFROM ubuntu\n",
    )
    .unwrap();
    assert!(matches!(
        provider
            .lookup_base_snapshot(&BaseSnapshotSpec {
                arch: TargetArch::X86_64,
                env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                build: BaseSnapshotBuild::CustomDockerfile {
                    worktree_root: tmp.path.clone(),
                    dockerfile_rel_path: "Dockerfile.bad".to_string(),
                    raw_hash: "cccccccccccc".to_string(),
                    docker_mode: DockerMode::Off,
                    packages: Vec::new(),
                    mise_files: Vec::new(),
                    setup: None,
                },
                force_rebuild: false,
                no_cache: false,
                resources: ResourceSpec::default(),
            })
            .await,
        Err(ProviderError::Unsupported {
            provider: "e2b",
            ..
        })
    ));
    assert_eq!(
        server.state.lock().unwrap().api_calls,
        calls_0,
        "lookup_base_snapshot validation must run before any HTTP call"
    );

    // `list_sandboxes` #39 ephemeral hiding & `dev.offrig.disk_mib` decoupling from `diskSizeMB`.
    let base_ref = SnapshotRef {
        id: SnapshotId("tpl-base".to_string()),
        tag: "offrig-base-amd64-aaaaaaaaaaaa-c2m4096d0".to_string(),
        env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        arch: TargetArch::X86_64,
    };
    let make_req = |kind: SandboxKind, wt: &str, disk: Option<u64>| CreateSandboxReq {
        kind,
        snapshot: base_ref.clone(),
        worktree_hash: wt.to_string(),
        worktree_path: format!("/tmp/{wt}"),
        repo_id: "github-acme-app".to_string(),
        repo_slug: "acme-app".to_string(),
        lock_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        resources: ResourceSpec {
            cpu: None,
            memory_mib: None,
            disk_mib: disk,
        },
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: true,
        runtime_policy: None,
    };

    let sb_persist = provider
        .create_sandbox(&make_req(SandboxKind::Sandbox, "wt-persist", None))
        .await
        .unwrap();
    let sb_builder = provider
        .create_sandbox(&make_req(SandboxKind::Builder, "wt-builder", Some(10_240)))
        .await
        .unwrap();
    assert_eq!(
        sb_persist.resources.disk_mib, None,
        "unset disk_mib must stay None (not diskSizeMB=18432)"
    );
    assert_eq!(sb_builder.resources.disk_mib, Some(10_240));
    // Ephemeral builder uses `autoPause = false`!
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb_builder.id.0)
            .unwrap()
            .auto_pause
    );

    let default_list = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(default_list.len(), 1);
    assert_eq!(default_list[0].id, sb_persist.id);

    let builder_only = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Builder),
            include_ephemeral: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(builder_only.len(), 1);
    assert_eq!(builder_only[0].id, sb_builder.id);

    let with_ephemeral = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(with_ephemeral.len(), 2);

    // `validate_saved_snapshot_name` & `resize_sandbox`
    assert!(provider.validate_saved_snapshot_name("Bad.Name").is_err());
    assert!(provider.validate_saved_snapshot_name("good_name-1").is_ok());
    assert!(matches!(
        provider
            .resize_sandbox(&sb_persist.id, &ResourceSpec::default())
            .await,
        Err(ProviderError::Unsupported {
            provider: "e2b",
            ..
        })
    ));

    // Error redaction scrubs API key, envdAccessToken, and trafficAccessToken before truncation.
    server.state.lock().unwrap().echo_secrets_in_error = true;
    let bad_provider = make_provider(
        &server,
        "e2b_wrong_key_0000",
        fake_elf.clone(),
        Some(15),
        None,
    );
    let auth_err = bad_provider.probe().await.unwrap_err().to_string();
    assert!(
        !auth_err.contains("e2b_conf_key_1111"),
        "leaked api key: {auth_err}"
    );
    assert!(
        !auth_err.contains("tok-secret"),
        "leaked envd token: {auth_err}"
    );
    assert!(
        !auth_err.contains("traf-secret"),
        "leaked traffic token: {auth_err}"
    );
    server.state.lock().unwrap().echo_secrets_in_error = false;

    // `DefaultProviderFactory` `credential_tag` rotation invalidates cached `E2bProvider`.
    let factory = DefaultProviderFactory::with_overrides(None, Some(fake_elf.clone()));
    let rig = RigConfig {
        name: "e2b-rot".to_string(),
        provider: RigProviderConfig::E2b {
            api_key: None,
            domain: None,
            api_url: Some(server.base_url.clone()),
            sandbox_url: Some(server.base_url.clone()),
            paused_retention_days: None,
        },
        allow_host_docker: false,
        idle_minutes: Some(15),
        hold_cap_minutes: None,
    };
    let env_v1 = ProviderRuntimeEnv {
        e2b_api_key: Some(SecretValue::new("e2b_conf_key_1111".to_string())),
        ..Default::default()
    };
    let p1 = factory.provider_for_rig(&rig, &env_v1).await.unwrap();
    p1.probe().await.unwrap();

    server.state.lock().unwrap().expected_api_key = "e2b_conf_key_2222".to_string();
    let env_v2 = ProviderRuntimeEnv {
        e2b_api_key: Some(SecretValue::new("e2b_conf_key_2222".to_string())),
        ..Default::default()
    };
    let p2 = factory.provider_for_rig(&rig, &env_v2).await.unwrap();
    p2.probe().await.unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .api_keys_seen
            .iter()
            .any(|k| k == "e2b_conf_key_2222")
    );
}

// ---------------------------------------------------------------------------
// 5. CLI `offrig rig add/ls/rm/status/doctor --provider e2b` & `idle_minutes = 0`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_cli_rig_lifecycle_and_idle_minutes_zero_validation() {
    let tmp = TempDir::new("cli-rig");
    let host_offrigd = offrigd_bin();
    let server = start_mock_e2b("e2b_cli_secret_5555", host_offrigd, tmp.path.join("remote")).await;
    let cfg_path = tmp.path.join("config.toml");
    let runtime_env = ProviderRuntimeEnv {
        e2b_api_key: Some(SecretValue::new("e2b_cli_secret_5555".to_string())),
        ..Default::default()
    };

    let base_add = |idle: Option<u64>, ret: Option<u64>, allow_hd: bool| {
        RigCommand::Add(Box::new(RigAddArgs {
            name: "e2b1".to_string(),
            provider: RigProviderArg::E2b,
            allow_host_docker: allow_hd,
            idle_minutes: idle,
            api_key_env: Some("E2B_API_KEY".to_string()),
            api_url: Some(server.base_url.clone()),
            domain: Some("e2b.app".to_string()),
            sandbox_url: Some(server.base_url.clone()),
            paused_retention_days: ret,
            default: true,
            ..RigAddArgs::default()
        }))
    };

    // Reject `idle_minutes = 0`, `idle_minutes = 1441`, `paused_retention_days = 0`, and `--allow-host-docker`.
    let err_zero = run_rig_with_runtime_env(
        &base_add(Some(0), None, false),
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap_err();
    assert!(err_zero.to_string().contains("idle_minutes = 0"));
    assert!(err_zero.to_string().contains("Hobby"));

    let err_over = run_rig_with_runtime_env(
        &base_add(Some(1441), None, false),
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap_err();
    assert!(err_over.to_string().contains("1440"));

    assert!(
        run_rig_with_runtime_env(
            &base_add(Some(15), Some(0), false),
            &cfg_path,
            &runtime_env,
            "nonexistent-ssh",
            false,
        )
        .await
        .is_err()
    );
    assert!(
        run_rig_with_runtime_env(
            &base_add(Some(15), None, true),
            &cfg_path,
            &runtime_env,
            "nonexistent-ssh",
            false,
        )
        .await
        .is_err()
    );

    // Add valid E2B Rig with `idle_minutes = 90` (> 60 triggers Hobby warning in `rig doctor`).
    let added = run_rig_with_runtime_env(
        &base_add(Some(90), Some(14), false),
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh", // proves E2B never requires `ssh`
        false,
    )
    .await
    .unwrap();
    assert_eq!(added.exit_code, 0);
    assert!(!added.output.contains("e2b_cli_secret_5555"));
    let persisted = fs::read_to_string(&cfg_path).unwrap();
    assert!(persisted.contains("provider = \"e2b\""));
    assert!(persisted.contains("paused_retention_days = 14"));
    assert!(!persisted.contains("e2b_cli_secret_5555"));

    // `offrig rig ls --json`
    let ls = run_rig_with_runtime_env(
        &RigCommand::Ls { json: true },
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap();
    let ls_json: Value = serde_json::from_str(&ls.output).unwrap();
    let entry = ls_json["rigs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "e2b1")
        .unwrap();
    assert_eq!(entry["provider"], "e2b");
    assert_eq!(entry["paused_retention_days"], 14);
    assert!(!ls.output.contains("e2b_cli_secret_5555"));

    // `offrig rig status e2b1 --json`
    let st_out = run_rig_with_runtime_env(
        &RigCommand::Status {
            name: Some("e2b1".to_string()),
            all: false,
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(st_out.exit_code, 0);
    let st_json: Value = serde_json::from_str(&st_out.output).unwrap();
    assert_eq!(st_json["rigs"][0]["reachable"], true);
    assert_eq!(st_json["rigs"][0]["runtime_kind"], "e2b");
    assert_eq!(st_json["rigs"][0]["supports_dind"], true);
    assert_eq!(st_json["rigs"][0]["supports_resize"], false);

    // `offrig rig doctor e2b1 --json` -> SSH checks pass without `ssh`, compatibility warns on `idle_minutes = 90` & notes bare `env.image` root user.
    let doc = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("e2b1".to_string()),
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(doc.exit_code, 0);
    let doc_json: Value = serde_json::from_str(&doc.output).unwrap();
    let compat = doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "runtime_compatibility")
        .unwrap();
    assert_eq!(compat["status"], "warn");
    assert!(compat["detail"].as_str().unwrap().contains("env.image"));
    assert!(compat["detail"].as_str().unwrap().contains("Hobby"));
    assert!(!doc.output.contains("e2b_cli_secret_5555"));

    // Repo `offrig.toml` setting `[resources] idle_minutes = 0` or `[run] docker = "host"` rejected at activation.
    let wt_bad = tmp.path.join("wt-bad");
    fs::create_dir_all(&wt_bad).unwrap();
    fs::write(
        wt_bad.join("offrig.toml"),
        "rig = \"e2b1\"\n[resources]\nidle_minutes = 0\n",
    )
    .unwrap();
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let loaded = ResolvedConfig::load_with_env(&wt_bad, |k| {
        (k == "OFFRIG_CONFIG").then(|| cfg_path_str.clone())
    })
    .unwrap();
    let act_err = loaded.validate_run_activation("e2b1").unwrap_err();
    assert!(act_err.to_string().contains("idle_minutes = 0"));

    fs::write(
        wt_bad.join("offrig.toml"),
        "rig = \"e2b1\"\n[run]\ndocker = \"host\"\n",
    )
    .unwrap();
    let loaded_hd = ResolvedConfig::load_with_env(&wt_bad, |k| {
        (k == "OFFRIG_CONFIG").then(|| cfg_path_str.clone())
    })
    .unwrap();
    let hd_err = loaded_hd.validate_run_activation("e2b1").unwrap_err();
    assert!(hd_err.to_string().contains("E2B"));

    // `offrig rig rm e2b1 --force`
    let rm = run_rig_with_runtime_env(
        &RigCommand::Rm {
            name: "e2b1".to_string(),
            force: true,
        },
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(rm.exit_code, 0);
}

// ---------------------------------------------------------------------------
// 6. Review Regressions: DinD Resume, Expired 404 Hint, Single-Flight 401, & Teardown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_review_regressions_dind_resume_expired_404_singleflight_401_and_teardown() {
    let tmp = TempDir::new("regressions");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let server = start_mock_e2b("e2b_reg_key_4444", host_offrigd, tmp.path.join("remote")).await;
    let provider = Arc::new(make_provider(
        &server,
        "e2b_reg_key_4444",
        fake_elf.clone(),
        Some(15),
        None,
    ));

    // 1) Expired paused Sandbox `404` surfaces `ProviderError::SandboxNotFound` with `offrig sandbox reset` hint.
    let err_404 = provider
        .start_sandbox(&SandboxId("sb-expired".to_string()))
        .await
        .unwrap_err();
    assert!(matches!(err_404, ProviderError::SandboxNotFound(_)));
    assert!(
        err_404.to_string().contains("offrig sandbox reset"),
        "expected reset hint in `{err_404}`"
    );

    // 2) DinD `docker_mode` survives `stop_sandbox` -> `start_sandbox` -> `open_worker_stream`
    //    both on the same provider instance and on a fresh provider instance (cold cache).
    let base_ref = SnapshotRef {
        id: SnapshotId("tpl-dind".to_string()),
        tag: "offrig-base-amd64-bbbbbbbbbbbb-c2m4096d0".to_string(),
        env_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        arch: TargetArch::X86_64,
    };
    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref,
            worktree_hash: "wt-dind".to_string(),
            worktree_path: "/tmp/wt-dind".to_string(),
            repo_id: "github-acme-dind".to_string(),
            repo_slug: "acme-dind".to_string(),
            lock_hash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Dind,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Initial cold bootstrap uses `--dind`.
    let s1 = provider.open_worker_stream(&sb.id).await.unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb.id.0)
            .unwrap()
            .last_supervisor_had_dind
    );
    // Clean worker exits within 500 ms grace wait after `Drop` -> `CloseStdin` without `SIGTERM`.
    let sig_before_clean = server
        .state
        .lock()
        .unwrap()
        .send_signal_calls
        .load(Ordering::Relaxed);
    drop(s1);
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .close_stdin_calls
            .load(Ordering::Relaxed)
            >= 1
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .send_signal_calls
            .load(Ordering::Relaxed),
        sig_before_clean,
        "cleanly exiting worker must not receive SIGTERM during grace wait"
    );

    // Pause + cold-boot recovery on SAME provider preserves `DockerMode::Dind`.
    provider.stop_sandbox(&sb.id).await.unwrap();
    {
        let mut st = server.state.lock().unwrap();
        let mock_sb = st.sandboxes.get_mut(&sb.id.0).unwrap();
        mock_sb.supervisor_ready = false;
        mock_sb.last_supervisor_had_dind = false;
    }
    provider.start_sandbox(&sb.id).await.unwrap();
    let s2 = provider.open_worker_stream(&sb.id).await.unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb.id.0)
            .unwrap()
            .last_supervisor_had_dind,
        "same-process resume must preserve DockerMode::Dind"
    );
    drop(s2);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Pause + resume on a BRAND-NEW provider instance (cold cache) hydrates `dev.offrig.docker_mode` via `GET /sandboxes/{id}`.
    provider.stop_sandbox(&sb.id).await.unwrap();
    {
        let mut st = server.state.lock().unwrap();
        let mock_sb = st.sandboxes.get_mut(&sb.id.0).unwrap();
        mock_sb.supervisor_ready = false;
        mock_sb.last_supervisor_had_dind = false;
    }
    let fresh_provider = Arc::new(make_provider(
        &server,
        "e2b_reg_key_4444",
        fake_elf,
        Some(15),
        None,
    ));
    fresh_provider.start_sandbox(&sb.id).await.unwrap();
    let s3 = fresh_provider.open_worker_stream(&sb.id).await.unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb.id.0)
            .unwrap()
            .last_supervisor_had_dind,
        "fresh-process resume must recover DockerMode::Dind from sandbox metadata"
    );
    drop(s3);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 3) Single-flight 401 refresh: rotate token so two concurrent `open_worker_stream` calls
    //    both receive HTTP 401, and verify only ONE `GET /sandboxes/{id}` is issued.
    let details_before = {
        let mut st = server.state.lock().unwrap();
        st.sandboxes.get_mut(&sb.id.0).unwrap().envd_access_token =
            "envd-tok-rotated-concurrent".to_string();
        st.sandbox_detail_calls
    };
    let (r_a, r_b) = tokio::join!(
        fresh_provider.open_worker_stream(&sb.id),
        fresh_provider.open_worker_stream(&sb.id),
    );
    let mut stream_a = r_a.unwrap();
    let stream_b = r_b.unwrap();
    assert_eq!(
        server.state.lock().unwrap().sandbox_detail_calls,
        details_before + 1,
        "concurrent 401 refreshes must collapse to a single GET /sandboxes/{{id}}"
    );
    drop(stream_b);

    // 4) Half-close (`shutdown`) followed by `Drop` on a hung worker still escalates to `SIGTERM`.
    server.state.lock().unwrap().ignore_close_stdin_on_worker = true;
    let sig_before_hung = server
        .state
        .lock()
        .unwrap()
        .send_signal_calls
        .load(Ordering::Relaxed);
    stream_a.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    drop(stream_a);
    let mut got_sigterm = false;
    for _ in 0..25 {
        if server
            .state
            .lock()
            .unwrap()
            .send_signal_calls
            .load(Ordering::Relaxed)
            > sig_before_hung
        {
            got_sigterm = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        got_sigterm,
        "Drop must escalate to SIGTERM for a hung worker even after stdin half-close"
    );

    // 5) Repo-level `[resources].idle_minutes = 2` (120s) on a 15m Rig shortens `lease_refresh_interval`
    //    to 40s and is preserved by `refresh_lease`, `start_sandbox`, and fresh-provider hydration.
    let short_sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: SnapshotRef {
                id: SnapshotId("tpl-short".to_string()),
                tag: "offrig-base-amd64-cccccccccccc-c2m4096d0".to_string(),
                env_hash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                    .to_string(),
                arch: TargetArch::X86_64,
            },
            worktree_hash: "wt-short".to_string(),
            worktree_path: "/tmp/wt-short".to_string(),
            repo_id: "github-acme-short".to_string(),
            repo_slug: "acme-short".to_string(),
            lock_hash: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                .to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: Some(offrig_protocol::RuntimePolicy {
                idle_minutes: 2,
                hold_cap_minutes: 60,
                memory_guard: offrig_protocol::MemoryGuardConfig::default(),
            }),
        })
        .await
        .unwrap();
    assert_eq!(
        provider.lease_refresh_interval(),
        Some(Duration::from_secs(40)),
        "repo idle_minutes=2 (120s) must lower lease_refresh_interval to 40s"
    );
    provider.refresh_lease(&short_sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().timeout_refresh_calls.last(),
        Some(&(short_sb.id.0.clone(), 120))
    );
    provider.stop_sandbox(&short_sb.id).await.unwrap();
    provider.start_sandbox(&short_sb.id).await.unwrap();
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .connect_requests_seen
            .last()
            .and_then(|v| v.get("timeout"))
            .and_then(Value::as_u64),
        Some(120),
        "start_sandbox must preserve repo-level 120s timeout"
    );
    provider.delete_sandbox(&short_sb.id).await.unwrap();
    assert_eq!(
        provider.lease_refresh_interval(),
        Some(Duration::from_secs(300)),
        "deleting the short-idle Sandbox must restore Rig-level 300s refresh interval"
    );
}

struct E2bConformanceFixture {
    _tmp: TempDir,
    server: MockE2bServer,
    provider: E2bProvider,
}

#[async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture for E2bConformanceFixture {
    type Provider = E2bProvider;

    fn provider(&self) -> &Self::Provider {
        &self.provider
    }

    fn base_snapshot_spec(&self, env_hash: &str, arch: TargetArch) -> BaseSnapshotSpec {
        BaseSnapshotSpec {
            arch,
            env_hash: env_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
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
        vec![(
            "unsupported_aarch64",
            self.base_snapshot_spec(env_hash, TargetArch::Aarch64),
        )]
    }

    fn invalid_saved_snapshot_names(&self) -> &'static [&'static str] {
        &["UpperCase", "-leading-hyphen", "bad.dot", "bad/slash"]
    }

    async fn seed_non_ready_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<bool, ProviderError> {
        let profile = offrig::provider::e2b::E2bResourceProfile {
            cpu: spec
                .resources
                .cpu
                .unwrap_or(offrig::provider::e2b::DEFAULT_E2B_CPU),
            memory_mib: spec
                .resources
                .memory_mib
                .unwrap_or(offrig::provider::e2b::DEFAULT_E2B_MEMORY_MIB),
            disk_mib: spec.resources.disk_mib.unwrap_or(0),
        };
        let alias =
            offrig::provider::e2b::format_e2b_base_alias(spec.arch, &spec.env_hash, profile)?;
        let mut st = self.server.state.lock().unwrap();
        let tpl_id = st.alloc_id("tpl");
        st.templates.insert(
            tpl_id.clone(),
            MockTemplate {
                template_id: tpl_id,
                alias,
                is_snapshot_template: false,
                build_status: "building".to_string(),
                polls_until_ready: 99,
                created_at: "2026-12-02T12:00:00Z".to_string(),
                disk_size_mb: 1024,
                cpu_count: profile.cpu,
                memory_mb: profile.memory_mib,
                min_free_disk_mb: None,
                from_image: None,
                from_template: None,
                steps: Vec::new(),
            },
        );
        Ok(true)
    }
}

#[tokio::test]
async fn e2b_provider_conformance_suite() {
    let tmp = TempDir::new("conformance");
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let api_key = "e2b_conformance_secret_key_1234";
    let server = start_mock_e2b(api_key, offrigd_bin(), tmp.path.join("remote")).await;
    let provider = E2bProvider::new(E2bProviderConfig {
        rig_name: "e2b-cf".to_string(),
        domain: "e2b.app".to_string(),
        api_url: server.base_url.clone(),
        sandbox_url: Some(server.base_url.clone()),
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:E2B_API_KEY".to_string(),
        idle_minutes: Some(15),
        paused_retention_days: None,
        worker_bin: Some(fake_elf),
        lease_refresh_override: None,
    })
    .unwrap();
    let fixture = E2bConformanceFixture {
        _tmp: tmp,
        server,
        provider,
    };
    crate::common::provider_conformance::run_provider_conformance_suite::<E2bProvider, _>(&fixture)
        .await;
}
