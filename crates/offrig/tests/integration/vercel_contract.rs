//! Offline contract test suite for `VercelProvider`:
//! - Shared `Provider` trait conformance (`run_provider_conformance_suite`)
//! - Cold→warm `offrigd` bootstrap via `POST /fs/write` + WSS `openInteractive` + Ping keepalive
//! - Option A fail-closed secret-session tainting (all seams + `0x04` git-cred fail-closed gate)
//! - G2 tainted-timeout recovery (`DELETE ?deleteOrphanSnapshots=false` + same-name `POST /v4/sandboxes`)
//! - R6 `keepLastSnapshots: null` + ref-checked orphan cleanup + `410 snapshot_not_found`
//! - Additive `extend-timeout`, config/CLI/doctor/redaction/`credential_tag`/telemetry scrubbing

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use flate2::read::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use offrig::cli::{RigAddArgs, RigCommand, RigProviderArg};
use offrig::commands::rig::run_rig_with_state_dir;
use offrig::config::{
    DockerMode, ENV_OFFRIG_CONFIG, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
};
use offrig::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use offrig::git_cred::{GitCredentialProvider, SecretTaintingGitCredentialProvider};
use offrig::product_telemetry::scrub::scrub_message;
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::vercel::{VercelProvider, VercelProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq,
    LBL_LAST_STOP_WARNING, Provider, ProviderError, ProviderRuntimeEnv, ResourceSpec,
    SandboxFilter, SandboxId, SandboxKind, SandboxState, SecretSessionTainter, SnapshotFilter,
    SnapshotKind, SnapshotMeta, TargetArch,
};
use offrig::runner::{ExecutionSink, RunIoConfig, build_daemon_run_request, execute_run_core};
use offrig::secrets::{SecretResolver, SecretValue};
use offrig::snapshot::scan_sandbox_before_save_with_progress_and_resolver;
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
use offrig_protocol::{
    ClientHello, GitCredentialRequest, GitCredentialResponse, PROTOCOL_VERSION, ProtocolLimits,
    RunEvent, RunStart, RuntimePolicy, WorkerSession,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::common::offrigd_bin;
use crate::common::provider_conformance::{
    ProviderConformanceFixture, run_provider_conformance_suite,
};

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/ofr-vrc-{tag}-{}-{n}", std::process::id()));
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

fn pct_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(pct_decode(k), pct_decode(v));
        }
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000)
}

// ---------------------------------------------------------------------------
// Realistic Loopback Mock Vercel Sandbox Server (HTTP + WSS /ws/interactive)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MockSandbox {
    name: String,
    status: String,
    region: String,
    architecture: String,
    persistent: bool,
    timeout: u64,
    snapshot_expiration: u64,
    current_session_id: Option<String>,
    current_snapshot_id: Option<String>,
    source_snapshot_id: Option<String>,
    vcpus: u32,
    memory: u64,
    tags: BTreeMap<String, String>,
    created_at: u64,
}

#[derive(Debug, Clone)]
struct MockSession {
    id: String,
    sandbox_name: String,
    timeout: u64,
    started_at: u64,
    architecture: String,
}

#[derive(Debug, Clone)]
struct MockSnapshot {
    id: String,
    status: String,
    size_bytes: u64,
    created_at: u64,
    architecture: String,
}

#[derive(Default)]
struct MockState {
    expected_token: String,
    plan: String,
    sandboxes: HashMap<String, MockSandbox>,
    sessions: HashMap<String, MockSession>,
    snapshots: HashMap<String, MockSnapshot>,
    next_seq: u64,
    patch_persistent_false_count: usize,
    fail_patch_persistent_false: bool,
    secret_scan_exit_code: i32,
    secret_scan_stdout: String,
    secret_scan_calls: usize,
    resume_calls: Vec<String>,
    delete_calls: Vec<(String, Option<String>)>,
    create_calls: Vec<Value>,
    extend_calls: Vec<(String, u64)>,
    fs_write_count: usize,
    interactive_count: usize,
    ws_pings_received: usize,
    keep_last_snapshots_violations: usize,
    interactive_missing_body_415: usize,
    omit_persistent_on_get: bool,
    omit_resources_on_get: bool,
    fail_create_for_vcpus_gt_1: usize,
    interactive_url_override: Option<String>,
    cmd_scripts: Vec<String>,
    stop_session_calls: Vec<String>,
    snapshot_create_calls: usize,
    guest_root: Option<PathBuf>,
    host_offrigd: Option<PathBuf>,
    guest_worker_installed: HashMap<String, bool>,
    guest_supervisor_running: HashMap<String, bool>,
}

impl MockState {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_seq += 1;
        format!("{prefix}_{:08x}", self.next_seq)
    }
}

struct MockVercelServer {
    base_url: String,
    state: Arc<Mutex<MockState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockVercelServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockVercelServer {
    async fn start(token: &str, plan: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(MockState {
            expected_token: token.to_string(),
            plan: plan.to_string(),
            secret_scan_exit_code: 0,
            secret_scan_stdout: r#"{"clean":true,"matches":[]}"#.to_string(),
            ..Default::default()
        }));
        let st_clone = Arc::clone(&state);
        let url_clone = base_url.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_clone);
                let url = url_clone.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st, url).await;
                });
            }
        });
        Self {
            base_url,
            state,
            handle,
        }
    }

    fn provider(&self, rig_name: &str, worker_bin: Option<PathBuf>) -> VercelProvider {
        self.provider_with_arch(rig_name, worker_bin, None)
    }

    fn provider_with_arch(
        &self,
        rig_name: &str,
        worker_bin: Option<PathBuf>,
        arch: Option<TargetArch>,
    ) -> VercelProvider {
        let token = self.state.lock().unwrap().expected_token.clone();
        VercelProvider::new(VercelProviderConfig {
            rig_name: rig_name.to_string(),
            project: "prj_test123".to_string(),
            team: Some("team_test123".to_string()),
            token: SecretValue::new(token),
            token_descriptor: "env:OFFRIG_VERCEL_TOKEN".to_string(),
            region: "iad1".to_string(),
            arch,
            base_image: "vcr.vercel.com/vercel/sandbox/ubuntu:latest".to_string(),
            snapshot_expiration_days: 30,
            api_url: self.base_url.clone(),
            idle_minutes: Some(5),
            worker_bin,
            lease_refresh_override: None,
            ws_ping_interval_override: Some(Duration::from_millis(60)),
        })
        .unwrap()
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<Option<(String, String, HashMap<String, String>, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 256 * 1024 {
            return Ok(None);
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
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
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Ok(Some((method, target, headers, body)))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        410 => "Gone",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn sandbox_json_opts(sb: &MockSandbox, omit_persistent: bool, omit_resources: bool) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), json!(sb.name));
    obj.insert("status".into(), json!(sb.status));
    obj.insert("region".into(), json!(sb.region));
    obj.insert("architecture".into(), json!(sb.architecture));
    if !omit_persistent {
        obj.insert("persistent".into(), json!(sb.persistent));
    }
    obj.insert("timeout".into(), json!(sb.timeout));
    obj.insert("snapshotExpiration".into(), json!(sb.snapshot_expiration));
    obj.insert("currentSessionId".into(), json!(sb.current_session_id));
    obj.insert("currentSnapshotId".into(), json!(sb.current_snapshot_id));
    obj.insert("sourceSnapshotId".into(), json!(sb.source_snapshot_id));
    if !omit_resources {
        obj.insert(
            "resources".into(),
            json!({ "vcpus": sb.vcpus, "memory": sb.memory }),
        );
    }
    obj.insert("tags".into(), json!(sb.tags));
    obj.insert("createdAt".into(), json!(sb.created_at));
    Value::Object(obj)
}

fn sandbox_json(sb: &MockSandbox) -> Value {
    sandbox_json_opts(sb, false, false)
}

fn session_json(s: &MockSession) -> Value {
    json!({
        "id": s.id,
        "status": "running",
        "timeout": s.timeout,
        "createdAt": s.started_at,
        "startedAt": s.started_at,
        "architecture": s.architecture,
    })
}

fn snapshot_json(s: &MockSnapshot) -> Value {
    json!({
        "id": s.id,
        "status": s.status,
        "region": "iad1",
        "sizeBytes": s.size_bytes,
        "createdAt": s.created_at,
        "architecture": s.architecture,
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
    base_url: String,
) -> std::io::Result<()> {
    let mut peek = [0u8; 512];
    let n = stream.peek(&mut peek).await?;
    let peek_str = String::from_utf8_lossy(&peek[..n]);
    if peek_str.contains("/ws/interactive")
        && peek_str.to_ascii_lowercase().contains("upgrade: websocket")
    {
        let req_line = peek_str.lines().next().unwrap_or("");
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let q = target
            .split_once('?')
            .map(|(_, q)| query_map(q))
            .unwrap_or_default();
        let token = q.get("token").cloned().unwrap_or_default();
        handle_interactive_ws(stream, state, token).await;
        return Ok(());
    }

    let Some((method, target, headers, body)) = read_http_request(&mut stream).await? else {
        return Ok(());
    };
    let (path, raw_query) = target.split_once('?').unwrap_or((&target, ""));
    let query = query_map(raw_query);

    let (status, ct, resp_body) =
        dispatch_http_request(&state, &base_url, &method, path, &query, &headers, &body);
    write_http_response(&mut stream, status, ct, &resp_body).await
}

fn json_resp(status: u16, val: Value) -> (u16, &'static str, Vec<u8>) {
    (status, "application/json", val.to_string().into_bytes())
}

fn dispatch_http_request(
    state: &Arc<Mutex<MockState>>,
    base_url: &str,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    if path == "/health" {
        return (200, "text/plain", b"ok".to_vec());
    }

    let mut st = state.lock().unwrap();
    let expected_auth = format!("Bearer {}", st.expected_token);
    if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        return json_resp(
            401,
            json!({"error": {"code": "unauthorized", "message": "Invalid token"}}),
        );
    }

    // GET /v2/teams/{team}
    if method == "GET" && path.starts_with("/v2/teams/") {
        return json_resp(
            200,
            json!({"slug": "test-team", "billing": {"plan": st.plan}}),
        );
    }

    // POST /v4/sandboxes
    if method == "POST" && path == "/v4/sandboxes" {
        let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        st.create_calls.push(val.clone());
        match val.get("keepLastSnapshots") {
            Some(Value::Null) => {}
            _ => st.keep_last_snapshots_violations += 1,
        }
        if let Some(src) = val.get("source")
            && src.get("image").is_some()
        {
            return json_resp(
                400,
                json!({"error": {"code": "bad_request", "message": "image must be top-level"}}),
            );
        }
        let name = val["name"].as_str().unwrap_or("unnamed").to_string();
        let region = val["region"].as_str().unwrap_or("iad1").to_string();
        let arch = val["architecture"].as_str().unwrap_or("amd64").to_string();
        let persistent = val["persistent"].as_bool().unwrap_or(false);
        let timeout = val["timeout"].as_u64().unwrap_or(300_000);
        let snap_exp = val["snapshotExpiration"].as_u64().unwrap_or(0);
        let vcpus = val["resources"]["vcpus"].as_u64().unwrap_or(2) as u32;
        let memory = val["resources"]["memory"].as_u64().unwrap_or(4096);
        if vcpus > 1 && st.fail_create_for_vcpus_gt_1 > 0 {
            st.fail_create_for_vcpus_gt_1 -= 1;
            return json_resp(
                503,
                json!({"error": {"code": "capacity_unavailable", "message": "transient capacity error"}}),
            );
        }
        let source_snap = val
            .get("source")
            .and_then(|s| s.get("snapshotId"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let mut tags = BTreeMap::new();
        if let Some(obj) = val.get("tags").and_then(|v| v.as_object()) {
            if obj.len() > 5 {
                return json_resp(
                    400,
                    json!({"error": {"code": "bad_request", "message": "tags > 5"}}),
                );
            }
            for (k, v) in obj {
                let vs = v.as_str().unwrap_or("").to_string();
                if vs.len() > 256 {
                    return json_resp(
                        400,
                        json!({"error": {"code": "bad_request", "message": "tag value > 256"}}),
                    );
                }
                tags.insert(k.clone(), vs);
            }
        }
        let sid = st.next_id("sbx");
        let ts = now_ms();
        let sess = MockSession {
            id: sid.clone(),
            sandbox_name: name.clone(),
            timeout,
            started_at: ts,
            architecture: arch.clone(),
        };
        let sb = MockSandbox {
            name: name.clone(),
            status: "running".to_string(),
            region,
            architecture: arch,
            persistent,
            timeout,
            snapshot_expiration: snap_exp,
            current_session_id: Some(sid.clone()),
            current_snapshot_id: None,
            source_snapshot_id: source_snap,
            vcpus,
            memory,
            tags,
            created_at: ts,
        };
        st.sessions.insert(sid, sess.clone());
        st.sandboxes.insert(name, sb.clone());
        return json_resp(
            200,
            json!({"sandbox": sandbox_json(&sb), "session": session_json(&sess), "routes": []}),
        );
    }

    // GET /v2/sandboxes/snapshots
    if method == "GET" && path == "/v2/sandboxes/snapshots" {
        assert!(
            query.contains_key("project"),
            "list snapshots must pass `project=` query param"
        );
        let list: Vec<Value> = st.snapshots.values().map(snapshot_json).collect();
        return json_resp(
            200,
            json!({"snapshots": list, "pagination": {"next": null}}),
        );
    }

    // GET/DELETE /v2/sandboxes/snapshots/{id}
    if let Some(snap_id) = path.strip_prefix("/v2/sandboxes/snapshots/") {
        let snap_id = pct_decode(snap_id);
        if method == "GET" {
            return match st.snapshots.get(&snap_id) {
                Some(s) => json_resp(200, json!({"snapshot": snapshot_json(s)})),
                None => json_resp(
                    404,
                    json!({"error": {"code": "not_found", "message": "not found"}}),
                ),
            };
        }
        if method == "DELETE" {
            return match st.snapshots.get_mut(&snap_id) {
                Some(s) => {
                    s.status = "deleted".to_string();
                    json_resp(200, json!({}))
                }
                None => json_resp(
                    404,
                    json!({"error": {"code": "not_found", "message": "not found"}}),
                ),
            };
        }
    }

    // POST /v3/sandboxes/sessions/{sid}/snapshot
    if method == "POST"
        && path.starts_with("/v3/sandboxes/sessions/")
        && path.ends_with("/snapshot")
    {
        let sid = pct_decode(
            path.trim_start_matches("/v3/sandboxes/sessions/")
                .trim_end_matches("/snapshot"),
        );
        let Some(sess) = st.sessions.get(&sid).cloned() else {
            return json_resp(
                404,
                json!({"error": {"code": "not_found", "message": "session not found"}}),
            );
        };
        let snap_id = st.next_id("snap");
        let snap = MockSnapshot {
            id: snap_id.clone(),
            status: "created".to_string(),
            size_bytes: 42_000_000,
            created_at: now_ms(),
            architecture: sess.architecture.clone(),
        };
        st.snapshots.insert(snap_id.clone(), snap.clone());
        st.snapshot_create_calls += 1;
        if let Some(sb) = st.sandboxes.get_mut(&sess.sandbox_name) {
            sb.status = "stopped".to_string();
            sb.current_snapshot_id = Some(snap_id);
        }
        return json_resp(201, json!({"snapshot": snapshot_json(&snap)}));
    }

    // Session routes: /v2/sandboxes/sessions/{sid}/(stop|cmd|fs/write|interactive|extend-timeout)
    if let Some(rest) = path.strip_prefix("/v2/sandboxes/sessions/")
        && let Some((sid_raw, sub)) = rest.split_once('/')
    {
        let sid = pct_decode(sid_raw);
        if method == "POST" && sub == "stop" {
            st.stop_session_calls.push(sid.clone());
            if let Some(sess) = st.sessions.get(&sid).cloned()
                && let Some(sb) = st.sandboxes.get_mut(&sess.sandbox_name)
            {
                sb.status = "stopped".to_string();
            }
            return json_resp(200, json!({}));
        }
        if method == "POST" && sub == "extend-timeout" {
            let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let dur = val["duration"].as_u64().unwrap_or(0);
            st.extend_calls.push((sid.clone(), dur));
            let cap = if st.plan == "hobby" {
                2_700_000
            } else {
                86_400_000
            };
            let Some(sess) = st.sessions.get_mut(&sid) else {
                return json_resp(
                    404,
                    json!({"error": {"code": "not_found", "message": "session not found"}}),
                );
            };
            if sess.timeout + dur > cap {
                return json_resp(
                    400,
                    json!({"error": {"code": "sandbox_timeout_invalid", "message": "extension would exceed maximum execution timeout"}}),
                );
            }
            sess.timeout += dur;
            let resp = json!({"session": session_json(sess)});
            return json_resp(200, resp);
        }
        if method == "POST" && sub == "fs/write" {
            let mut dec = GzDecoder::new(body);
            let mut tar_bytes = Vec::new();
            dec.read_to_end(&mut tar_bytes).unwrap();
            let mut ar = tar::Archive::new(tar_bytes.as_slice());
            let entries: usize = ar.entries().unwrap().count();
            assert!(entries >= 1, "fs/write tar must contain at least one file");

            st.fs_write_count += 1;
            if let Some(sess) = st.sessions.get(&sid).cloned() {
                st.guest_worker_installed.insert(sess.sandbox_name, true);
            }
            return json_resp(200, json!({}));
        }
        if method == "POST" && sub == "interactive" {
            let ct = headers
                .get("content-type")
                .map(String::as_str)
                .unwrap_or("");
            if !ct.contains("application/json") || body.is_empty() {
                st.interactive_missing_body_415 += 1;
                return json_resp(415, json!({"error": {"message": "Unsupported Media Type"}}));
            }
            st.interactive_count += 1;
            let url = st
                .interactive_url_override
                .clone()
                .unwrap_or_else(|| format!("{base_url}/ws/interactive"));
            return json_resp(
                200,
                json!({
                    "url": url,
                    "token": format!("ws_{sid}"),
                }),
            );
        }
        if method == "POST" && sub == "cmd" {
            let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            assert!(
                val.get("command").is_some(),
                "POST /cmd must use `command` field (not `cmd`)"
            );
            let args_joined = val["args"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            st.cmd_scripts.push(args_joined.clone());
            let (exit_code, stdout) = if args_joined.contains("secret-scan") {
                st.secret_scan_calls += 1;
                (st.secret_scan_exit_code, st.secret_scan_stdout.clone())
            } else if args_joined.contains("supervisor --background") {
                if let Some(sess) = st.sessions.get(&sid).cloned() {
                    st.guest_supervisor_running.insert(sess.sandbox_name, true);
                }
                (0, String::new())
            } else {
                (0, String::new())
            };
            return json_resp(
                200,
                json!({
                    "command": { "id": "cmd_1", "exitCode": exit_code },
                    "stdout": stdout,
                    "stderr": "",
                }),
            );
        }
    }

    // GET /v2/sandboxes
    if method == "GET" && path == "/v2/sandboxes" {
        assert!(
            query.contains_key("project"),
            "list sandboxes must pass `project=` query param"
        );
        let tag_filter = query.get("tags").cloned();
        let list: Vec<Value> = st
            .sandboxes
            .values()
            .filter(|sb| match &tag_filter {
                Some(tf) => {
                    if let Some((k, v)) = tf.split_once(':') {
                        sb.tags.get(k).map(String::as_str) == Some(v)
                    } else {
                        true
                    }
                }
                None => true,
            })
            .map(sandbox_json)
            .collect();
        return json_resp(
            200,
            json!({"sandboxes": list, "pagination": {"next": null}}),
        );
    }

    // GET/PATCH/DELETE /v2/sandboxes/{name}
    if let Some(name_raw) = path.strip_prefix("/v2/sandboxes/") {
        let name = pct_decode(name_raw);
        if method == "GET" {
            let resume = query.get("resume").map(String::as_str) == Some("true");
            if resume {
                st.resume_calls.push(name.clone());
            }
            let Some(mut sb) = st.sandboxes.get(&name).cloned() else {
                return json_resp(
                    404,
                    json!({"error": {"code": "not_found", "message": "sandbox not found"}}),
                );
            };
            if resume && sb.status == "stopped" {
                let snap_ok = sb
                    .current_snapshot_id
                    .as_deref()
                    .and_then(|id| st.snapshots.get(id))
                    .is_some_and(|s| s.status == "created");
                if !snap_ok {
                    return json_resp(
                        410,
                        json!({"error": {"code": "snapshot_not_found", "message": "Cannot resume sandbox: no snapshot available."}}),
                    );
                }
                let sid = st.next_id("sbx");
                let sess = MockSession {
                    id: sid.clone(),
                    sandbox_name: name.clone(),
                    timeout: sb.timeout,
                    started_at: now_ms(),
                    architecture: sb.architecture.clone(),
                };
                sb.status = "running".to_string();
                sb.current_session_id = Some(sid.clone());
                st.sessions.insert(sid, sess.clone());
                st.sandboxes.insert(name, sb.clone());
                return json_resp(
                    200,
                    json!({"sandbox": sandbox_json(&sb), "session": session_json(&sess)}),
                );
            }
            let sess = sb
                .current_session_id
                .as_deref()
                .and_then(|id| st.sessions.get(id))
                .map(session_json);
            let sb_val =
                sandbox_json_opts(&sb, st.omit_persistent_on_get, st.omit_resources_on_get);
            return json_resp(200, json!({"sandbox": sb_val, "session": sess}));
        }
        if method == "PATCH" {
            let val: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            if val.get("persistent").and_then(|v| v.as_bool()) == Some(false) {
                st.patch_persistent_false_count += 1;
                if st.fail_patch_persistent_false {
                    return json_resp(
                        500,
                        json!({"error": {"code": "internal_error", "message": "injected taint PATCH failure"}}),
                    );
                }
            }
            if let Some(kls) = val.get("keepLastSnapshots")
                && !kls.is_null()
            {
                st.keep_last_snapshots_violations += 1;
            }
            let Some(sb) = st.sandboxes.get_mut(&name) else {
                return json_resp(
                    404,
                    json!({"error": {"code": "not_found", "message": "sandbox not found"}}),
                );
            };
            if let Some(p) = val.get("persistent").and_then(|v| v.as_bool()) {
                sb.persistent = p;
            }
            if let Some(snap) = val.get("currentSnapshotId").and_then(|v| v.as_str()) {
                sb.current_snapshot_id = Some(snap.to_string());
            }
            if let Some(res) = val.get("resources") {
                if let Some(c) = res.get("vcpus").and_then(|v| v.as_u64()) {
                    sb.vcpus = c as u32;
                }
                if let Some(m) = res.get("memory").and_then(|v| v.as_u64()) {
                    sb.memory = m;
                }
            }
            if let Some(obj) = val.get("tags").and_then(|v| v.as_object()) {
                let mut new_tags = BTreeMap::new();
                for (k, v) in obj {
                    new_tags.insert(k.clone(), v.as_str().unwrap_or("").to_string());
                }
                sb.tags = new_tags;
            }
            let resp = json!({"sandbox": sandbox_json(sb)});
            return json_resp(200, resp);
        }
        if method == "DELETE" {
            st.delete_calls
                .push((name.clone(), query.get("deleteOrphanSnapshots").cloned()));
            st.sandboxes.remove(&name);
            return json_resp(200, json!({}));
        }
    }

    json_resp(
        404,
        json!({"error": {"code": "not_found", "message": format!("unhandled {method} {path}")}}),
    )
}

async fn handle_interactive_ws(stream: TcpStream, state: Arc<Mutex<MockState>>, token: String) {
    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let sid = token.strip_prefix("ws_").unwrap_or(&token).to_string();
    let Some(Ok(Message::Text(_start_txt))) = ws.next().await else {
        return;
    };

    let (sandbox_name, installed, sup_running, guest_root, host_offrigd) = {
        let st = state.lock().unwrap();
        let sb_name = st
            .sessions
            .get(&sid)
            .map(|s| s.sandbox_name.clone())
            .unwrap_or_default();
        let inst = st
            .guest_worker_installed
            .get(&sb_name)
            .copied()
            .unwrap_or(false);
        let sup = st
            .guest_supervisor_running
            .get(&sb_name)
            .copied()
            .unwrap_or(false);
        (
            sb_name,
            inst,
            sup,
            st.guest_root.clone(),
            st.host_offrigd.clone(),
        )
    };

    if !installed || !sup_running {
        let _ = ws
            .send(Message::Binary(Bytes::from_static(b"OFFRIG_STREAM_COLD")))
            .await;
        let _ = ws
            .send(Message::Text(
                r#"{"type":"exit","code":42}"#.to_string().into(),
            ))
            .await;
        let _ = ws.close(None).await;
        return;
    }

    let (Some(root), Some(offrigd)) = (guest_root, host_offrigd) else {
        let _ = ws
            .send(Message::Binary(Bytes::from_static(b"OFFRIG_STREAM_GO")))
            .await;
        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Ping(p) => {
                    state.lock().unwrap().ws_pings_received += 1;
                    let _ = ws.send(Message::Pong(p)).await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        return;
    };

    let sb_dir = root.join(&sandbox_name);
    let ws_dir = sb_dir.join("ws");
    let st_dir = sb_dir.join("st");
    let run_dir = sb_dir.join("run");
    let _ = fs::create_dir_all(&ws_dir);
    let _ = fs::create_dir_all(&st_dir);
    let _ = fs::create_dir_all(&run_dir);

    let Ok(mut child) = TokioCommand::new(&offrigd)
        .args([
            "worker",
            "--workspace",
            ws_dir.to_str().unwrap(),
            "--state-dir",
            st_dir.to_str().unwrap(),
            "--runtime-dir",
            run_dir.to_str().unwrap(),
            "--scan-root",
            ws_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        let _ = ws.close(None).await;
        return;
    };

    let _ = ws
        .send(Message::Binary(Bytes::from_static(b"OFFRIG_STREAM_GO")))
        .await;

    let mut child_in = child.stdin.take().unwrap();
    let mut child_out = child.stdout.take().unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (pong_tx, mut pong_rx) = mpsc::channel::<Bytes>(8);
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(32);

    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match child_out.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(p) = pong_rx.recv() => {
                    if ws_tx.send(Message::Pong(p)).await.is_err() { break; }
                }
                maybe_out = out_rx.recv() => {
                    match maybe_out {
                        Some(b) => {
                            if ws_tx.send(Message::Binary(b)).await.is_err() { break; }
                        }
                        None => break,
                    }
                }
            }
        }
        let _ = ws_tx
            .send(Message::Text(
                r#"{"type":"exit","code":0}"#.to_string().into(),
            ))
            .await;
        let _ = ws_tx.close().await;
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(data) => {
                if child_in.write_all(&data).await.is_err() {
                    break;
                }
            }
            Message::Ping(p) => {
                state.lock().unwrap().ws_pings_received += 1;
                let _ = pong_tx.send(p).await;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    drop(child_in);
    let _ = child.kill().await;
    reader_task.abort();
    writer_task.abort();
}

// ---------------------------------------------------------------------------
// 1. Shared Provider Conformance Suite
// ---------------------------------------------------------------------------

struct VercelConformanceFixture {
    server: MockVercelServer,
    provider: VercelProvider,
}

#[async_trait]
impl ProviderConformanceFixture for VercelConformanceFixture {
    type Provider = VercelProvider;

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
        arch: TargetArch,
    ) -> Vec<(&'static str, BaseSnapshotSpec)> {
        vec![
            (
                "docker_host_unsupported",
                BaseSnapshotSpec {
                    arch,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CuratedDerived {
                        base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                        base_env_hash: env_hash.to_string(),
                        docker_mode: DockerMode::Host,
                        packages: vec![],
                        mise_files: vec![],
                        setup: None,
                    },
                    force_rebuild: false,
                    no_cache: false,
                    resources: ResourceSpec::default(),
                },
            ),
            (
                "non_vcr_custom_image",
                BaseSnapshotSpec {
                    arch,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CustomImage {
                        image: "docker.io/library/ubuntu:24.04".to_string(),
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
            (
                "custom_dockerfile_unsupported",
                BaseSnapshotSpec {
                    arch,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CustomDockerfile {
                        worktree_root: PathBuf::from("/tmp"),
                        dockerfile_rel_path: "Dockerfile".to_string(),
                        raw_hash: env_hash.to_string(),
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
            (
                "odd_vcpus_3",
                BaseSnapshotSpec {
                    arch,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                    },
                    force_rebuild: false,
                    no_cache: false,
                    resources: ResourceSpec {
                        cpu: Some(3),
                        memory_mib: Some(6144),
                        disk_mib: None,
                    },
                },
            ),
            (
                "mismatched_memory_ratio",
                BaseSnapshotSpec {
                    arch,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                    },
                    force_rebuild: false,
                    no_cache: false,
                    resources: ResourceSpec {
                        cpu: Some(2),
                        memory_mib: Some(2048),
                        disk_mib: None,
                    },
                },
            ),
        ]
    }

    fn invalid_saved_snapshot_names(&self) -> &'static [&'static str] {
        &["", "v1.0", "-leading", "has space", "a/b"]
    }

    async fn seed_non_ready_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<bool, ProviderError> {
        let env12 = &spec.env_hash[..12];
        let arch = match spec.arch {
            TargetArch::X86_64 => "amd64",
            TargetArch::Aarch64 => "arm64",
        };
        let anchor_name = format!("offrig-snap-base-iad1-{arch}-{env12}");
        let mut tags = BTreeMap::new();
        tags.insert("dev.offrig.managed".to_string(), "true".to_string());
        tags.insert("dev.offrig.role".to_string(), "sbx:builder".to_string());
        let mut st = self.server.state.lock().unwrap();
        st.sandboxes.insert(
            anchor_name.clone(),
            MockSandbox {
                name: anchor_name,
                status: "running".to_string(),
                region: "iad1".to_string(),
                architecture: arch.to_string(),
                persistent: false,
                timeout: 300_000,
                snapshot_expiration: 0,
                current_session_id: Some("sbx_building".to_string()),
                current_snapshot_id: None,
                source_snapshot_id: None,
                vcpus: 2,
                memory: 4096,
                tags,
                created_at: now_ms(),
            },
        );
        Ok(true)
    }
}

#[tokio::test]
async fn vercel_provider_conformance_suite() {
    let server = MockVercelServer::start("vcp_test_conformance_token", "hobby").await;
    let provider = server.provider("vercel-test", None);
    let fixture = VercelConformanceFixture { server, provider };

    run_provider_conformance_suite::<VercelProvider, _>(&fixture).await;

    let st = fixture.server.state.lock().unwrap();
    assert_eq!(
        st.keep_last_snapshots_violations, 0,
        "keepLastSnapshots must ALWAYS be null (R6)"
    );
    assert_eq!(st.interactive_missing_body_415, 0);
}

// ---------------------------------------------------------------------------
// 2. Cold -> Warm `offrigd` Bootstrap + Real `WorkerSession` + WS Ping Keepalive
// ---------------------------------------------------------------------------

fn write_fake_linux_x86_64_elf(path: &Path) {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    fs::write(path, &elf).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn vercel_cold_to_warm_bootstrap_interactive_stream_and_ws_ping() {
    let tmp = TempDir::new("ws");
    let fake_sidecar = tmp.path.join("offrigd-linux-x86_64");
    write_fake_linux_x86_64_elf(&fake_sidecar);

    let server = MockVercelServer::start("vcp_ws_secret_token", "pro").await;
    {
        let mut st = server.state.lock().unwrap();
        st.guest_root = Some(tmp.path.join("guest"));
        st.host_offrigd = Some(offrigd_bin());
    }
    let provider = server.provider("vercel-ws", Some(fake_sidecar));

    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "a".repeat(64),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = provider
        .create_sandbox(&offrig::provider::CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref,
            worktree_hash: "b".repeat(64),
            worktree_path: tmp.path.display().to_string(),
            repo_id: "repo-ws".to_string(),
            repo_slug: "repo-ws".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // 1. Cold open_worker_stream: triggers /fs/write upload + supervisor start + retry /interactive.
    let stream1 = provider.open_worker_stream(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert_eq!(
            st.fs_write_count, 1,
            "cold path must upload sidecar via /fs/write"
        );
        assert_eq!(
            st.interactive_count, 2,
            "cold path retries /interactive after install"
        );
        assert_eq!(st.interactive_missing_body_415, 0);
    }

    let session = WorkerSession::connect(
        stream1,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        },
        ProtocolLimits::default(),
    )
    .await
    .unwrap();

    // Wait briefly so the 60 ms test WS Ping ticker fires at least once over the live stream.
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        server.state.lock().unwrap().ws_pings_received >= 1,
        "client WS Ping keepalive must fire on open interactive worker stream"
    );

    let run = session
        .start_run(RunStart {
            run_id: 1,
            argv: vec![
                "sh".into(),
                "-c".into(),
                "printf hello_vercel_stream".into(),
            ],
            cwd: None,
            env: vec![],
            secrets: vec![],
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let (_stdin, mut output) = run.split();
    let mut captured = Vec::new();
    while let Some(ev) = output.next_event().await.unwrap() {
        match ev {
            RunEvent::Stdout(b) => captured.extend_from_slice(&b),
            RunEvent::Complete(c) => {
                assert_eq!(c.exit_code, 0);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(String::from_utf8_lossy(&captured), "hello_vercel_stream");
    let _ = session.close().await;

    // 2. Warm open_worker_stream: zero /fs/write uploads, single /interactive call!
    let stream2 = provider.open_worker_stream(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.fs_write_count, 1, "warm path must NOT re-upload sidecar");
        assert_eq!(
            st.interactive_count, 3,
            "warm path succeeds in 1 /interactive call"
        );
    }
    drop(stream2);
}

// ---------------------------------------------------------------------------
// 3. Option A Secret-Session Tainting (All Seams + Fail-Closed 0x04 Git Cred + Scan Abort)
// ---------------------------------------------------------------------------

struct StaticGitCredProvider(GitCredentialResponse);

#[async_trait]
impl GitCredentialProvider for StaticGitCredProvider {
    async fn fill(&self, _req: GitCredentialRequest) -> GitCredentialResponse {
        self.0.clone()
    }
}

struct RecordingTainter {
    calls: AtomicUsize,
    fail: bool,
}

#[async_trait]
impl SecretSessionTainter for RecordingTainter {
    async fn taint_session(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(ProviderError::Transport("injected taint failure".into()))
        } else {
            Ok(())
        }
    }
}

struct NullSink;

#[async_trait]
impl ExecutionSink for NullSink {
    async fn warning(&mut self, _msg: String) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
    async fn sync_complete(
        &mut self,
        _sandbox: &str,
        _stats: &SyncStats,
    ) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
    async fn run_started(
        &mut self,
        _run_id: u64,
        _sandbox: &str,
    ) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
    async fn stdout(&mut self, _bytes: &[u8]) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
    async fn stderr(&mut self, _bytes: &[u8]) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
    async fn writeback_complete(
        &mut self,
        _sandbox: &str,
        _stats: &WritebackStats,
    ) -> Result<(), offrig::error::OffrigError> {
        Ok(())
    }
}

struct MapResolver(HashMap<String, String>);

#[async_trait]
impl SecretResolver for MapResolver {
    async fn resolve(
        &self,
        name: &str,
        _source: &SecretSource,
    ) -> Result<SecretValue, offrig::error::OffrigError> {
        self.0
            .get(name)
            .map(|v| SecretValue::new(v.clone()))
            .ok_or_else(|| offrig::error::OffrigError::Config(format!("missing secret {name}")))
    }
}

#[tokio::test]
async fn vercel_option_a_tainting_all_seams_and_fail_closed_git_cred() {
    // Part A: Fail-closed `SecretTaintingGitCredentialProvider` blocks Found on taint Err.
    let inner = Arc::new(StaticGitCredProvider(GitCredentialResponse::Found {
        username: "bot".to_string(),
        password: "ghp_super_secret_password".to_string(),
    }));
    let failing_tainter = Arc::new(RecordingTainter {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let guarded = SecretTaintingGitCredentialProvider::new(
        inner.clone(),
        failing_tainter.clone(),
        SandboxId("sbx-1".into()),
    );
    let resp = guarded
        .fill(GitCredentialRequest {
            run_id: 1,
            protocol: "https".into(),
            host: "github.com".into(),
            path: None,
            username: None,
        })
        .await;
    assert_eq!(failing_tainter.calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(resp, GitCredentialResponse::Error { .. }),
        "taint failure MUST block credential delivery (got {resp:?})"
    );

    // Succeeding tainter allows delivery after tainting synchronously.
    let ok_tainter = Arc::new(RecordingTainter {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let guarded_ok = SecretTaintingGitCredentialProvider::new(
        inner,
        ok_tainter.clone(),
        SandboxId("sbx-1".into()),
    );
    let resp_ok = guarded_ok
        .fill(GitCredentialRequest {
            run_id: 1,
            protocol: "https".into(),
            host: "github.com".into(),
            path: None,
            username: None,
        })
        .await;
    assert_eq!(ok_tainter.calls.load(Ordering::SeqCst), 1);
    assert!(matches!(resp_ok, GitCredentialResponse::Found { .. }));

    // Part B: VercelProvider taint caching, clean stop secret-scan + restore persistent:true,
    // and leak (exit 10) / timeout (exit 11) aborts.
    let tmp = TempDir::new("taint");
    let fake_sidecar = tmp.path.join("offrigd-linux-x86_64");
    write_fake_linux_x86_64_elf(&fake_sidecar);

    let server = MockVercelServer::start("vcp_taint_token", "hobby").await;
    {
        let mut st = server.state.lock().unwrap();
        st.guest_root = Some(tmp.path.join("guest"));
        st.host_offrigd = Some(offrigd_bin());
    }
    let provider = server.provider("vercel-taint", Some(fake_sidecar));

    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "c".repeat(64),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = provider
        .create_sandbox(&offrig::provider::CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref,
            worktree_hash: "d".repeat(64),
            worktree_path: tmp.path.display().to_string(),
            repo_id: "repo-taint".to_string(),
            repo_slug: "repo-taint".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    let tainter = provider
        .secret_session_tainter()
        .expect("VercelProvider must expose SecretSessionTainter");

    // Repeated taint_session in the same session issues exactly 1 PATCH { persistent: false }.
    tainter.taint_session(&sb.id).await.unwrap();
    tainter.taint_session(&sb.id).await.unwrap();
    assert_eq!(server.state.lock().unwrap().patch_persistent_false_count, 1);
    assert!(
        !server.state.lock().unwrap().sandboxes[&sb.id.0].persistent,
        "live sandbox must be patched persistent=false"
    );

    // Pre-snapshot secret scan exit 10 (leak) aborts stop_sandbox fail-closed!
    {
        let mut st = server.state.lock().unwrap();
        st.secret_scan_exit_code = 10;
        st.secret_scan_stdout =
            r#"{"matches":[{"path":"/workspace/.env","secret_name":"API_KEY"}]}"#.to_string();
    }
    let leak_err = provider.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        leak_err.to_string().contains("exit 10") && leak_err.to_string().contains("API_KEY"),
        "expected exit 10 leak error, got {leak_err}"
    );

    // Pre-snapshot secret scan exit 11 (timeout) aborts with ProviderError::Timeout!
    server.state.lock().unwrap().secret_scan_exit_code = 11;
    let timeout_err = provider.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        matches!(timeout_err, ProviderError::Timeout { .. }),
        "expected Timeout on exit 11, got {timeout_err:?}"
    );

    // Clean secret scan (exit 0) -> explicit snapshot -> PATCH persistent:true!
    {
        let mut st = server.state.lock().unwrap();
        st.secret_scan_exit_code = 0;
        st.secret_scan_stdout = r#"{"clean":true,"matches":[]}"#.to_string();
    }
    provider.stop_sandbox(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        let rec = &st.sandboxes[&sb.id.0];
        assert_eq!(rec.status, "stopped");
        assert!(
            rec.persistent,
            "clean stop_sandbox must restore persistent=true after explicit snapshot"
        );
    }

    // Resume after clean stop uses fast GET ?resume=true!
    provider.start_sandbox(&sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().resume_calls,
        vec![sb.id.0.clone()]
    );

    // Part C: `scan_sandbox_before_save` taints session when `[run].secrets` is non-empty!
    let mut cfg = ResolvedConfig::default();
    cfg.secrets.insert(
        "MY_SECRET".to_string(),
        SecretSource::Env {
            var: "MY_SECRET".to_string(),
        },
    );
    cfg.run.secrets.push("MY_SECRET".to_string());
    let mut map = HashMap::new();
    map.insert(
        "MY_SECRET".to_string(),
        "super_secret_val_12345".to_string(),
    );
    let resolver = MapResolver(map);
    let mut progress_sink = offrig::progress::NullProgressSink;
    let mut sb_running = sb.clone();
    sb_running.state = SandboxState::Running;
    let _ = provider.open_worker_stream(&sb.id).await.unwrap();
    let patch_before = server.state.lock().unwrap().patch_persistent_false_count;
    let _ = scan_sandbox_before_save_with_progress_and_resolver(
        &provider,
        &sb_running,
        &cfg,
        false,
        &resolver,
        offrig::progress::ProgressTiming::default(),
        &mut progress_sink,
    )
    .await
    .unwrap();
    assert_eq!(
        server.state.lock().unwrap().patch_persistent_false_count,
        patch_before + 1,
        "snap save pre-scan with non-empty extra_secrets must taint session first"
    );

    // Part D: `execute_run_core` with non-empty secrets taints session before `start_run`!
    let ws_dir = tmp.path.join("worktree");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(ws_dir.join("hello.txt"), "hi").unwrap();
    let layout = WorktreeLayout {
        root: ws_dir.clone(),
        relative_cwd: None,
        worktree_hash: "d".repeat(64),
        repo_id: "repo-taint".to_string(),
        repo_slug: "repo-taint".to_string(),
    };
    let mut run_cfg = ResolvedConfig::default();
    run_cfg.rigs.insert(
        "vercel-taint".to_string(),
        RigConfig {
            name: "vercel-taint".to_string(),
            provider: RigProviderConfig::Vercel {
                project: "prj_test123".to_string(),
                team: Some("team_test123".to_string()),
                token: None,
                region: Some("iad1".to_string()),
                arch: None,
                base_image: None,
                snapshot_expiration_days: None,
                api_url: Some(server.base_url.clone()),
            },
            allow_host_docker: false,
            idle_minutes: Some(5),
            hold_cap_minutes: None,
        },
    );
    let mut req = build_daemon_run_request(
        &run_cfg,
        &layout,
        &offrig::cli::RunArgs {
            rig: Some("vercel-taint".to_string()),
            ..Default::default()
        },
        &["true".to_string()],
        RunIoConfig {
            stdin_is_tty: false,
            stdout_is_tty: false,
            forward_local_stdin: false,
        },
        false,
    )
    .unwrap();
    req.secrets.push((
        "RUN_SECRET".to_string(),
        SecretValue::new("secret_run_999".to_string()),
    ));

    // Stop & start sandbox so it's a fresh clean persistent=true session before execute_run_core!
    provider.stop_sandbox(&sb.id).await.unwrap();
    provider.start_sandbox(&sb.id).await.unwrap();
    let patches_before_run = server.state.lock().unwrap().patch_persistent_false_count;
    let (_tx, rx) = mpsc::channel(4);
    let mut sink = NullSink;
    let _ = execute_run_core(&provider, None, req, rx, &mut sink)
        .await
        .unwrap();
    assert!(
        server.state.lock().unwrap().patch_persistent_false_count > patches_before_run,
        "execute_run_core with non-empty secrets must taint live session before start_run"
    );
}

// ---------------------------------------------------------------------------
// 4. G2 Tainted-Timeout Recovery & 410 `snapshot_not_found` Fail-Loud
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vercel_g2_tainted_timeout_recovery_and_410_expired_snapshot() {
    let server = MockVercelServer::start("vcp_g2_token", "hobby").await;
    let provider = server.provider("vercel-g2", None);

    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "e".repeat(64),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = provider
        .create_sandbox(&offrig::provider::CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref.clone(),
            worktree_hash: "f".repeat(64),
            worktree_path: "/tmp/wt-g2".to_string(),
            repo_id: "repo-g2".to_string(),
            repo_slug: "repo-g2".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Simulate unattended tainted timeout: status = "stopped", persistent = false, currentSnapshotId = base_ref.id.
    {
        let mut st = server.state.lock().unwrap();
        let rec = st.sandboxes.get_mut(&sb.id.0).unwrap();
        rec.status = "stopped".to_string();
        rec.persistent = false;
        rec.current_snapshot_id = Some(base_ref.id.0.clone());
    }

    // `list_sandboxes` must synthesize `LBL_LAST_STOP_WARNING` on stopped persistent:false Worktree Sandbox!
    let listed = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    let found = listed.iter().find(|s| s.id == sb.id).unwrap();
    assert!(
        found.labels.contains_key(LBL_LAST_STOP_WARNING),
        "stopped persistent=false Worktree Sandbox must synthesize LBL_LAST_STOP_WARNING"
    );

    // G2 Recovery: `start_sandbox` must NOT call `GET ?resume=true`; it must DELETE with
    // `deleteOrphanSnapshots=false` and recreate with the exact same `name` and `persistent: true`!
    provider.start_sandbox(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert!(
            st.resume_calls.is_empty(),
            "G2 recovery must NOT call GET ?resume=true on stopped persistent=false sandbox"
        );
        assert!(
            st.delete_calls
                .iter()
                .any(|(n, del_orph)| n == &sb.id.0 && del_orph.as_deref() == Some("false")),
            "G2 recovery must DELETE with deleteOrphanSnapshots=false"
        );
        let rec = &st.sandboxes[&sb.id.0];
        assert_eq!(rec.status, "running");
        assert!(
            rec.persistent,
            "G2 recreated sandbox must restore persistent=true"
        );
        assert_eq!(
            rec.source_snapshot_id.as_deref(),
            Some(base_ref.id.0.as_str())
        );
    }

    // Expired / deleted snapshot: `list_sandboxes` marks `Other("expired")` and `start_sandbox` fails loud!
    {
        let mut st = server.state.lock().unwrap();
        let rec = st.sandboxes.get_mut(&sb.id.0).unwrap();
        rec.status = "stopped".to_string();
        rec.persistent = true;
        if let Some(snap_id) = rec
            .current_snapshot_id
            .clone()
            .or_else(|| rec.source_snapshot_id.clone())
            && let Some(snap) = st.snapshots.get_mut(&snap_id)
        {
            snap.status = "deleted".to_string();
        }
    }
    let expired_list = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    let expired_sb = expired_list.iter().find(|s| s.id == sb.id).unwrap();
    assert_eq!(expired_sb.state, SandboxState::Other("expired".to_string()));

    let err = provider.start_sandbox(&sb.id).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::SnapshotNotFound(_))
            && err.to_string().contains("offrig sandbox reset"),
        "410 snapshot_not_found must fail loud with `offrig sandbox reset`, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. R6 Orphan Cleanup, Additive `extend-timeout`, Config/CLI/Doctor/Redaction/Scrub
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vercel_r6_cleanup_additive_extend_timeout_and_cli_config_redaction() {
    let server = MockVercelServer::start("vcp_secret_token_987654321", "hobby").await;
    let provider = server.provider("vercel-ops", None);

    let caps = provider.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Vercel);
    assert_eq!(caps.max_cpu, Some(4));
    assert_eq!(caps.max_memory_mib, Some(8_192));
    assert_eq!(caps.max_disk_mib, Some(65_536));
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(caps.supports_resize);
    assert!(!caps.supports_live_snapshot);
    assert!(caps.supports_shared_snapshots);

    let diag = provider.diagnose_runtime().await.unwrap();
    let (is_warn, detail, _hint) = diag.compatibility_note.unwrap();
    assert!(is_warn, "Hobby plan must emit compatibility warning");
    assert!(detail.contains("45 min") && detail.contains("15 GB"));

    // R6 orphan cleanup: Base -> WT -> Saved (`snap_1`) -> WT stop (`snap_2`) -> WT delete
    // must keep Base + `snap_1` alive (`status: "created"`) while deleting orphaned `snap_2`!
    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1".repeat(64),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = provider
        .create_sandbox(&offrig::provider::CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref.clone(),
            worktree_hash: "2".repeat(64),
            worktree_path: "/tmp/wt-r6".to_string(),
            repo_id: "repo-r6".to_string(),
            repo_slug: "repo-r6".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    let saved_ref = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("checkpoint_r6".to_string()),
                env_hash: "1".repeat(64),
                repo: Some("repo-r6".to_string()),
                lock_hash: None,
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.id.0.clone()),
            },
        )
        .await
        .unwrap();

    // Resume WT, stop WT (produces `snap_2`), then delete WT!
    provider.start_sandbox(&sb.id).await.unwrap();
    provider.stop_sandbox(&sb.id).await.unwrap();
    let snap_2_id = server.state.lock().unwrap().sandboxes[&sb.id.0]
        .current_snapshot_id
        .clone()
        .unwrap();
    assert_ne!(snap_2_id, saved_ref.id.0);

    provider.delete_sandbox(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        let saved_raw_id = saved_ref.id.0.split('@').next().unwrap();
        assert_eq!(st.snapshots[&base_ref.id.0].status, "created");
        assert_eq!(st.snapshots[saved_raw_id].status, "created");
        assert_eq!(
            st.snapshots[&snap_2_id].status, "deleted",
            "orphaned Worktree-only snapshot must be explicitly deleted on delete_sandbox"
        );
    }

    // Additive `extend-timeout`: test skip when <10s needed, additive extension when elapsed.
    let sb_lease = provider
        .create_sandbox(&offrig::provider::CreateSandboxReq {
            kind: SandboxKind::Isolated,
            snapshot: base_ref.clone(),
            worktree_hash: "3".repeat(64),
            worktree_path: "/tmp/wt-lease".to_string(),
            repo_id: "repo-lease".to_string(),
            repo_slug: "repo-lease".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();
    provider.refresh_lease(&sb_lease.id).await.unwrap();
    assert!(server.state.lock().unwrap().extend_calls.is_empty());

    let sid = server.state.lock().unwrap().sandboxes[&sb_lease.id.0]
        .current_session_id
        .clone()
        .unwrap();
    {
        let mut st = server.state.lock().unwrap();
        st.sessions.get_mut(&sid).unwrap().started_at = now_ms().saturating_sub(240_000);
    }
    let provider2 = server.provider("vercel-ops", None);
    let _ = provider2.probe().await.unwrap();
    provider2.refresh_lease(&sb_lease.id).await.unwrap();
    let extends = server.state.lock().unwrap().extend_calls.clone();
    assert_eq!(extends.len(), 1);
    assert!(
        extends[0].1 >= 230_000 && extends[0].1 <= 250_000,
        "expected ~240s additive extension, got {}ms",
        extends[0].1
    );

    // Config + CLI `rig add` + `rig doctor` + `credential_tag` + telemetry scrub!
    let tmp = TempDir::new("cfg");
    let cfg_path = tmp.path.join("config.toml");
    let runtime_env = ProviderRuntimeEnv {
        vercel_token: Some(SecretValue::new("vcp_secret_token_987654321".to_string())),
        ..Default::default()
    };

    // Reject idle_minutes = 0 upfront
    let bad_idle = run_rig_with_state_dir(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "vrc".to_string(),
            provider: RigProviderArg::Vercel,
            project: Some("prj_test123".to_string()),
            idle_minutes: Some(0),
            no_probe: true,
            ..Default::default()
        })),
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
        Some(tmp.path.as_path()),
    )
    .await;
    assert!(bad_idle.is_err(), "idle_minutes=0 must be rejected upfront");

    // Add valid Vercel Rig and reload via config loader + doctor
    run_rig_with_state_dir(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "vrc".to_string(),
            provider: RigProviderArg::Vercel,
            project: Some("prj_test123".to_string()),
            team: Some("team_test123".to_string()),
            region: vec!["iad1".to_string()],
            api_url: Some(server.base_url.clone()),
            idle_minutes: Some(10),
            no_probe: false,
            ..Default::default()
        })),
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
        Some(tmp.path.as_path()),
    )
    .await
    .unwrap();

    let cfg_path_str = cfg_path.to_string_lossy().to_string();
    let loaded = ResolvedConfig::load_with_env(&tmp.path, |k| {
        if k == ENV_OFFRIG_CONFIG {
            Some(cfg_path_str.clone())
        } else {
            None
        }
    })
    .unwrap();
    let vrc_rig = loaded.rigs.get("vrc").expect("vrc rig persisted");
    assert_eq!(vrc_rig.provider_kind(), "vercel");
    assert_eq!(loaded.effective_idle_minutes(vrc_rig), 10);

    let doctor_out = run_rig_with_state_dir(
        &RigCommand::Doctor {
            name: Some("vrc".to_string()),
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
        Some(tmp.path.as_path()),
    )
    .await
    .unwrap();
    let doctor_json: Value = serde_json::from_str(&doctor_out.output).unwrap();
    let checks = doctor_json["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "daemon_reachable" && c["status"] == "pass"),
        "doctor must pass daemon_reachable for mock Vercel Rig: {checks:?}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "runtime_compatibility" && c["status"] == "warn"),
        "doctor must emit Hobby compatibility warning: {checks:?}"
    );

    // Verify `DefaultProviderFactory` differentiates cached providers on `vercel_token` rotation!
    let factory = DefaultProviderFactory::new();
    let env_a = ProviderRuntimeEnv {
        vercel_token: Some(SecretValue::new("vcp_token_alpha_111111".to_string())),
        ..Default::default()
    };
    let env_b = ProviderRuntimeEnv {
        vercel_token: Some(SecretValue::new("vcp_token_beta_222222".to_string())),
        ..Default::default()
    };
    let p_a = factory.provider_for_rig(vrc_rig, &env_a).await.unwrap();
    let p_a2 = factory.provider_for_rig(vrc_rig, &env_a).await.unwrap();
    let p_b = factory.provider_for_rig(vrc_rig, &env_b).await.unwrap();
    assert!(
        Arc::ptr_eq(&p_a, &p_a2),
        "same token should reuse cached provider"
    );
    assert!(
        !Arc::ptr_eq(&p_a, &p_b),
        "rotated vercel_token must invalidate cached provider slot"
    );

    // Verify telemetry scrubbing redacts `vcp_`, `vca_`, and `vck_` token prefixes!
    let scrubbed = scrub_message(
        "failed auth with vcp_abc1234567890 and vca_xyz9876543210 and vck_deadbeef1234",
        &[],
        None,
    );
    assert!(!scrubbed.contains("vcp_abc"));
    assert!(!scrubbed.contains("vca_xyz"));
    assert!(!scrubbed.contains("vck_deadbeef"));

    // Verify ProviderError::redact_with preserves variant and scrubs secret.
    let redacted = ProviderError::DaemonUnreachable("leaked vcp_secret_token_987654321".into())
        .redact_with(&["vcp_secret_token_987654321"]);
    assert!(matches!(redacted, ProviderError::DaemonUnreachable(_)));
    assert!(!redacted.to_string().contains("vcp_secret_token_987654321"));

    let _ = provider.delete_sandbox(&sb_lease.id).await;
    let _ = provider.delete_snapshot(&saved_ref.id).await;
    let _ = provider.delete_snapshot(&base_ref.id).await;
}

// ---------------------------------------------------------------------------
// 6. Cycle 1 Review Regressions (B1–B8, B-B1–B-B4)
// ---------------------------------------------------------------------------

fn write_fake_linux_aarch64_elf(path: &Path) {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    fs::write(path, &elf).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn vercel_cycle1_review_regressions_b1_through_b8() {
    let tmp = TempDir::new("reg");
    let fake_arm_sidecar = tmp.path.join("offrigd-linux-aarch64");
    write_fake_linux_aarch64_elf(&fake_arm_sidecar);

    let server = MockVercelServer::start("vcp_reg_token_987654321", "hobby").await;
    let provider = server.provider("vrc-reg", Some(fake_arm_sidecar));

    // B5 & B6: Layer-0 `root_script` has `set -eu` and SHA-256 pinned `mise` (never `mise.run`).
    let env_hash = "d".repeat(64);
    let spec = BaseSnapshotSpec {
        arch: TargetArch::Aarch64,
        env_hash: env_hash.clone(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            base_env_hash: env_hash.clone(),
            docker_mode: DockerMode::Off,
            packages: vec!["jq".to_string()],
            mise_files: vec![(
                "mise.toml".to_string(),
                b"[tools]\nnode = \"22\"\n".to_vec(),
            )],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };

    // B-B3: Running existing Base anchor must be stopped (persistent:false + POST /stop) before promote.
    let existing_anchor_name = format!("offrig-snap-base-iad1-arm64-{}", &env_hash[..12]);
    {
        let mut st = server.state.lock().unwrap();
        let mut tags = BTreeMap::new();
        tags.insert("dev.offrig.managed".to_string(), "true".to_string());
        tags.insert("dev.offrig.role".to_string(), "sbx:builder".to_string());
        st.sandboxes.insert(
            existing_anchor_name.clone(),
            MockSandbox {
                name: existing_anchor_name.clone(),
                status: "running".to_string(),
                region: "iad1".to_string(),
                architecture: "arm64".to_string(),
                persistent: true,
                timeout: 300_000,
                snapshot_expiration: 0,
                current_session_id: Some("sbx_stale_anchor".to_string()),
                current_snapshot_id: None,
                source_snapshot_id: None,
                vcpus: 2,
                memory: 4096,
                tags,
                created_at: now_ms(),
            },
        );
        st.sessions.insert(
            "sbx_stale_anchor".to_string(),
            MockSession {
                id: "sbx_stale_anchor".to_string(),
                sandbox_name: existing_anchor_name.clone(),
                timeout: 300_000,
                started_at: now_ms(),
                architecture: "arm64".to_string(),
            },
        );
    }

    let base_ref = provider.ensure_base_snapshot(&spec).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert!(
            st.stop_session_calls
                .iter()
                .any(|s| s == "sbx_stale_anchor"),
            "ensure_base_snapshot must stop running existing anchor before promoting"
        );
        assert_eq!(
            st.sandboxes
                .get(&existing_anchor_name)
                .map(|s| s.status.as_str()),
            Some("stopped"),
            "promoted base anchor must be stopped so lookup_base_snapshot hits"
        );
        let root_cmd = st
            .cmd_scripts
            .iter()
            .find(|s| s.contains("mkdir -p /workspace"))
            .expect("Layer-0 root script executed");
        assert!(
            root_cmd.starts_with("-c set -eu\n"),
            "Layer-0 root script must start with `set -eu`, got: {root_cmd}"
        );
        assert!(
            root_cmd.contains("sha256sum -c -") && !root_cmd.contains("mise.run"),
            "Layer-0 mise install must use SHA-256 verification and never curl mise.run"
        );
    }
    assert!(
        provider
            .lookup_base_snapshot(&spec)
            .await
            .unwrap()
            .is_some()
    );

    // B8: `create_sandbox` honors `runtime_policy.idle_minutes`, lazily clamps to Hobby 45m
    // (without prior `probe()`), and `arch: Some(TargetArch::Aarch64)` probes `aarch64`.
    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref.clone(),
            worktree_hash: "e".repeat(64),
            worktree_path: "/tmp/wt-reg".to_string(),
            repo_id: "repo-reg".to_string(),
            repo_slug: "repo-reg".to_string(),
            lock_hash: "f".repeat(64),
            resources: ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(8192),
                disk_mib: None,
            },
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: Some(RuntimePolicy {
                idle_minutes: 60, // exceeds Hobby 45m -> must clamp to 2_700_000 ms lazily
                hold_cap_minutes: 60,
                memory_guard: Default::default(),
            }),
        })
        .await
        .unwrap();
    {
        let st = server.state.lock().unwrap();
        let last_create = st.create_calls.last().unwrap();
        assert_eq!(
            last_create["timeout"].as_u64(),
            Some(2_700_000),
            "unprimed plan_cache must lazily discover Hobby plan and clamp 60m to 45m"
        );
    }

    let arm_provider = server.provider_with_arch("vrc-arm", None, Some(TargetArch::Aarch64));
    let arm_caps = arm_provider.probe().await.unwrap();
    assert_eq!(arm_caps.arch, TargetArch::Aarch64);

    // B-B2: Fail-closed tainting when `persistent` is omitted (`None`) on GET.
    {
        let mut st = server.state.lock().unwrap();
        st.omit_persistent_on_get = true;
        st.patch_persistent_false_count = 0;
    }
    let tainter = provider.secret_session_tainter().unwrap();
    tainter.taint_session(&sb.id).await.unwrap();
    {
        let mut st = server.state.lock().unwrap();
        assert_eq!(
            st.patch_persistent_false_count, 1,
            "omitted `persistent: None` must fail-closed and issue PATCH persistent:false"
        );
        st.omit_persistent_on_get = false;
    }

    // B1: Fail-closed `run_pre_snapshot_secret_scan` on unparseable/non-clean exit 0 JSON & exit 12.
    {
        let mut st = server.state.lock().unwrap();
        st.secret_scan_exit_code = 0;
        st.secret_scan_stdout = String::new();
    }
    let bad_json_err = provider.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        bad_json_err.to_string().contains("unparseable JSON"),
        "exit 0 with empty stdout must fail closed, got: {bad_json_err}"
    );
    {
        let mut st = server.state.lock().unwrap();
        st.secret_scan_exit_code = 12;
        st.secret_scan_stdout = String::new();
    }
    let missing_sock_err = provider.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        missing_sock_err.to_string().contains("failed closed"),
        "exit 12 missing supervisor socket must fail closed, got: {missing_sock_err}"
    );
    {
        let mut st = server.state.lock().unwrap();
        st.secret_scan_exit_code = 0;
        st.secret_scan_stdout = r#"{"clean":true,"matches":[]}"#.to_string();
    }

    // B2: `discard_stop_session` stops tainted session WITHOUT creating a snapshot.
    let snaps_before_discard = server.state.lock().unwrap().snapshot_create_calls;
    tainter.discard_stop_session(&sb.id).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert_eq!(
            st.snapshot_create_calls, snaps_before_discard,
            "discard_stop_session must never snapshot tainted disk"
        );
        let rec = st.sandboxes.get(&sb.id.0).unwrap();
        assert_eq!(rec.status, "stopped");
        assert!(!rec.persistent);
        assert!(
            rec.current_snapshot_id.is_none() && rec.source_snapshot_id.is_some(),
            "first-session tainted stop has current_snapshot_id=None and source_snapshot_id=Some"
        );
    }

    // B-B2: Tainting a stopped sandbox must fail closed.
    assert!(tainter.taint_session(&sb.id).await.is_err());

    // B7 & B-B1: First-session tainted timeout recovery with omitted nested `resources` preserves
    // custom `4 vCPU / 8192 MiB` + `arm64`, AND 1-vCPU anchor fallback preserves anchor on failure.
    {
        let mut st = server.state.lock().unwrap();
        st.omit_resources_on_get = true;
        st.fail_create_for_vcpus_gt_1 = 10; // force all 3 recreate attempts at 4 vCPU to fail
    }
    let fallback_err = provider.start_sandbox(&sb.id).await.unwrap_err();
    assert!(
        fallback_err.to_string().contains(&base_ref.id.0),
        "failed G2 recreate must surface preserved snapshot id: {fallback_err}"
    );
    {
        let mut st = server.state.lock().unwrap();
        let preserved = st
            .sandboxes
            .get(&sb.id.0)
            .expect("1-vCPU anchor fallback must preserve sandbox anchor");
        assert_eq!(preserved.status, "stopped");
        assert!(!preserved.persistent);
        assert_eq!(preserved.vcpus, 4);
        assert_eq!(preserved.memory, 8192);
        assert_eq!(
            preserved.current_snapshot_id.as_deref(),
            Some(base_ref.id.0.as_str())
        );
        st.fail_create_for_vcpus_gt_1 = 0;
    }

    // Now retry G2 recovery with resources omitted on GET: must recreate at 4 vCPU / 8192 MiB / arm64!
    provider.start_sandbox(&sb.id).await.unwrap();
    {
        let mut st = server.state.lock().unwrap();
        st.omit_resources_on_get = false;
        let last_create = st.create_calls.last().unwrap();
        assert_eq!(last_create["resources"]["vcpus"].as_u64(), Some(4));
        assert_eq!(last_create["resources"]["memory"].as_u64(), Some(8192));
        assert_eq!(last_create["architecture"].as_str(), Some("arm64"));
    }

    // B3: Non-loopback plaintext `http://` interactive URL is refused.
    {
        server.state.lock().unwrap().interactive_url_override =
            Some("http://sb-remote.vercel.run/ws/interactive".to_string());
    }
    let http_err = provider
        .open_worker_stream(&sb.id)
        .await
        .err()
        .expect("non-loopback http:// interactive URL must fail");
    assert!(
        http_err.to_string().contains("refusing plaintext"),
        "non-loopback http:// interactive URL must be refused, got: {http_err}"
    );
    server.state.lock().unwrap().interactive_url_override = None;

    // Clean stop moves `sb` onto a new Layer-2 snapshot `snap_wt_new` (distinct from `base_ref`).
    provider.stop_sandbox(&sb.id).await.unwrap();

    // B-B4: Historical `sourceSnapshotId` (`base_ref`) must NOT permanently block deleting `base_ref`
    // once `sb` has moved onto its own newer `currentSnapshotId`.
    provider.delete_snapshot(&base_ref.id).await.unwrap();

    // B4: Saving two Saved Snapshots from the same stopped sandbox creates unique `@anchor` IDs;
    // deleting `snap-a` must NOT delete `snap-b` or the underlying Vercel snapshot!
    let saved_a = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("snap-a".to_string()),
                env_hash: env_hash.clone(),
                lock_hash: None,
                repo: Some("repo-reg".to_string()),
                arch: TargetArch::Aarch64,
                source_sandbox: Some(sb.id.0.clone()),
            },
        )
        .await
        .unwrap();
    let saved_b = provider
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("snap-b".to_string()),
                env_hash: env_hash.clone(),
                lock_hash: None,
                repo: Some("repo-reg".to_string()),
                arch: TargetArch::Aarch64,
                source_sandbox: Some(sb.id.0.clone()),
            },
        )
        .await
        .unwrap();
    assert_ne!(saved_a.id, saved_b.id);
    assert!(saved_a.id.0.contains('@') && saved_b.id.0.contains('@'));

    provider.delete_snapshot(&saved_a.id).await.unwrap();
    let remaining_saved = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(remaining_saved.len(), 1);
    assert_eq!(remaining_saved[0].name.as_deref(), Some("snap-b"));

    // B-B3: `rollback_sandbox` validates `req` BEFORE deleting `existing_sandbox`.
    let invalid_rb = provider
        .rollback_sandbox(
            Some(&sb.id),
            &remaining_saved[0],
            &CreateSandboxReq {
                kind: SandboxKind::Sandbox,
                snapshot: saved_b.clone(),
                worktree_hash: "e".repeat(64),
                worktree_path: "/tmp/wt-reg".to_string(),
                repo_id: "repo-reg".to_string(),
                repo_slug: "repo-reg".to_string(),
                lock_hash: "f".repeat(64),
                resources: ResourceSpec {
                    cpu: Some(3), // invalid odd vCPU
                    memory_mib: Some(6144),
                    disk_mib: None,
                },
                docker_mode: DockerMode::Off,
                allow_host_docker: false,
                quiet_warnings: true,
                runtime_policy: None,
            },
        )
        .await;
    assert!(invalid_rb.is_err());
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .contains_key(&sb.id.0),
        "failed rollback validation must NOT delete existing sandbox"
    );

    // Cleanup & assert zero `keepLastSnapshots` violations across all operations.
    let _ = provider.delete_sandbox(&sb.id).await;
    let _ = provider.delete_snapshot(&saved_b.id).await;
    assert_eq!(
        server.state.lock().unwrap().keep_last_snapshots_violations,
        0
    );
}
