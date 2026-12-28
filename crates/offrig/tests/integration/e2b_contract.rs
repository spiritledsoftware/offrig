//! Offline contract test suite for `E2bProvider`, `e2b_connect` Connect-RPC streaming,
//! cold/warm `offrigd` bootstrap over raw HTTP/1.1 `POST /files`, pause/resume 409 recovery,
//! single-flight 401 refresh, and shared conformance (`ADR-0019`, #43, #39).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::offrigd_bin;

use async_trait::async_trait;
use bytes::BytesMut;
use offrig::cli::RunArgs;
use offrig::config::{DockerMode, ResolvedConfig, RigConfig, RigProviderConfig};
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
    ProviderError, ResourceSpec, SandboxId, SandboxKind, SnapshotId, SnapshotRef, TargetArch,
};
use offrig::runner::{ExecutionSink, RunIoConfig, build_daemon_run_request, execute_run_core};
use offrig::secrets::SecretValue;
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
use rustix::process::{Pid, Signal, kill_process};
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
        // Keep socket paths comfortably below macOS's 104-byte Unix `SUN_LEN`.
        let path = PathBuf::from(format!("/tmp/ofr-e2b-{tag}-{}-{n}", std::process::id()));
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

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(pct_decode(v));
        }
    }
    None
}

fn shell_sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

struct SandboxFsPaths {
    lib_dir: PathBuf,
    run_dir: PathBuf,
    ws_dir: PathBuf,
    state_dir: PathBuf,
    bin_dir: PathBuf,
}

fn ensure_sandbox_fs(remote_root: &Path, sb_id: &str) -> std::io::Result<SandboxFsPaths> {
    let root = remote_root.join(sb_id);
    let lib_dir = root.join("l");
    let run_dir = root.join("r");
    let ws_dir = root.join("w");
    let state_dir = root.join("s");
    let bin_dir = root.join("b");
    fs::create_dir_all(&lib_dir)?;
    fs::create_dir_all(&run_dir)?;
    fs::create_dir_all(&ws_dir)?;
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&bin_dir)?;
    // Non-root test runner cannot `chown 0:0` in the atomic install script; provide a no-op
    // `chown` on PATH for the guest shell while keeping `chmod`, `mv`, `offrigd`, etc. real.
    let chown_shim = bin_dir.join("chown");
    if !chown_shim.exists() {
        fs::write(&chown_shim, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&chown_shim, fs::Permissions::from_mode(0o755))?;
    }
    Ok(SandboxFsPaths {
        lib_dir,
        run_dir,
        ws_dir,
        state_dir,
        bin_dir,
    })
}

fn kill_sandbox_supervisor(remote_root: &Path, sb_id: &str) {
    let run_dir = remote_root.join(sb_id).join("r");
    let started = run_dir.join("started");
    if let Ok(raw) = fs::read_to_string(&started)
        && let Ok(pid_raw) = raw.trim().parse::<i32>()
        && let Some(pid) = Pid::from_raw(pid_raw)
    {
        let _ = kill_process(pid, Signal::TERM);
        for _ in 0..20 {
            if kill_process(pid, Signal::KILL).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let _ = fs::remove_file(&started);
    let _ = fs::remove_file(run_dir.join("supervisor.sock"));
    let _ = fs::remove_file(run_dir.join(".dind_requested"));
}

fn write_offrigd_guest_shim(
    dest: &Path,
    host_offrigd: &Path,
    fs_paths: &SandboxFsPaths,
    uploaded_fp: &str,
) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         HOST_BIN={host_bin}\n\
         WS_DIR={ws_dir}\n\
         STATE_DIR={state_dir}\n\
         RUN_DIR={run_dir}\n\
         UPLOADED_FP={fp}\n\
         if [ \"${{1:-}}\" = \"--fingerprint\" ]; then\n\
           printf '%s\\n' \"$UPLOADED_FP\"\n\
           exit 0\n\
         fi\n\
         if [ \"${{1:-}}\" = \"worker\" ]; then\n\
           exec \"$HOST_BIN\" \"$@\" --workspace \"$WS_DIR\" --state-dir \"$STATE_DIR\"\n\
         fi\n\
         if [ \"${{1:-}}\" = \"supervisor\" ]; then\n\
           n=$#\n\
           i=0\n\
           while [ \"$i\" -lt \"$n\" ]; do\n\
             arg=$1\n\
             shift\n\
             if [ \"$arg\" = \"--dind\" ]; then\n\
               mkdir -p \"$RUN_DIR\"\n\
               : > \"$RUN_DIR/.dind_requested\"\n\
             else\n\
               set -- \"$@\" \"$arg\"\n\
             fi\n\
             i=$((i + 1))\n\
           done\n\
           exec \"$HOST_BIN\" \"$@\"\n\
         fi\n\
         if [ \"${{1:-}}\" = \"probe-supervisor\" ] || [ \"${{1:-}}\" = \"wait-ready\" ]; then\n\
           if [ -f \"$RUN_DIR/.dind_requested\" ]; then\n\
             n=$#\n\
             i=0\n\
             while [ \"$i\" -lt \"$n\" ]; do\n\
               arg=$1\n\
               shift\n\
               if [ \"$arg\" != \"--require-dind\" ]; then\n\
                 set -- \"$@\" \"$arg\"\n\
               fi\n\
               i=$((i + 1))\n\
             done\n\
           fi\n\
           exec \"$HOST_BIN\" \"$@\"\n\
         fi\n\
         exec \"$HOST_BIN\" \"$@\"\n",
        host_bin = shell_sq(&host_offrigd.to_string_lossy()),
        ws_dir = shell_sq(&fs_paths.ws_dir.to_string_lossy()),
        state_dir = shell_sq(&fs_paths.state_dir.to_string_lossy()),
        run_dir = shell_sq(&fs_paths.run_dir.to_string_lossy()),
        fp = shell_sq(uploaded_fp),
    );
    fs::write(dest, script)?;
    fs::set_permissions(dest, fs::Permissions::from_mode(0o755))?;
    Ok(())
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

#[derive(Clone, Debug)]
enum EnvdStartFault {
    /// Emit `Start` + `EndStream({})` without `ProcessEvent::End` and hold the HTTP stream open
    /// briefly to prove `run_envd_oneshot_script` breaks on `EndStream` and errors.
    OneshotEndStreamWithoutExit,
    /// Emit `Start` + `Data` then close the stream without `ProcessEvent::End` or `EndStream`.
    OneshotTruncatedEof,
    /// Emit `Start` + `OFFRIG_STREAM_GO\n`, then a Connect frame with unsupported compressed flag
    /// `0x01`, followed by extra chunks while holding the stream open briefly.
    WorkerStreamBadConnectFrame,
    /// Emit `Start` + `OFFRIG_STREAM_GO\n`, then a Connect Proto frame (`0x00`) with truncated
    /// protobuf bytes while holding the stream open briefly.
    WorkerStreamBadProtoPayload,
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
    connect_requests_seen: Vec<Value>,
    reject_next_envd_with_401: bool,
    pause_responses_queue: Vec<(u16, Value)>,
    pausing_polls_remaining: usize,
    retry_429_should_retry_false: bool,
    retry_429_remaining: usize,
    sandbox_detail_calls: usize,
    ignore_close_stdin_on_worker: bool,
    oneshot_faults: VecDeque<EnvdStartFault>,
    worker_stream_faults: VecDeque<EnvdStartFault>,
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
            connect_requests_seen: Vec::new(),
            reject_next_envd_with_401: false,
            pause_responses_queue: Vec::new(),
            pausing_polls_remaining: 0,
            retry_429_should_retry_false: false,
            retry_429_remaining: 0,
            sandbox_detail_calls: 0,
            ignore_close_stdin_on_worker: false,
            oneshot_faults: VecDeque::new(),
            worker_stream_faults: VecDeque::new(),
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

impl MockE2bServer {
    fn kill_supervisor(&self, sb_id: &str) {
        let remote_root = self.state.lock().unwrap().remote_root.clone();
        kill_sandbox_supervisor(&remote_root, sb_id);
        let mut st = self.state.lock().unwrap();
        if let Some(sb) = st.sandboxes.get_mut(sb_id) {
            sb.supervisor_ready = false;
            sb.last_supervisor_had_dind = false;
        }
    }
}

impl Drop for MockE2bServer {
    fn drop(&mut self) {
        self.handle.abort();
        let (remote_root, sb_ids) = {
            let st = self.state.lock().unwrap();
            (
                st.remote_root.clone(),
                st.sandboxes.keys().cloned().collect::<Vec<_>>(),
            )
        };
        for sb_id in sb_ids {
            kill_sandbox_supervisor(&remote_root, &sb_id);
        }
        if let Ok(entries) = fs::read_dir(&remote_root) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    kill_sandbox_supervisor(&remote_root, name);
                }
            }
        }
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
    let auth_ok = {
        let mut st = state.lock().unwrap();
        st.api_calls += 1;
        let got_key = headers.get("x-api-key").cloned().unwrap_or_default();
        if let Some(idem) = headers.get("idempotency-key") {
            st.idempotency_keys_seen
                .push((format!("{method} {path}"), idem.clone()));
        }
        got_key == st.expected_api_key
    };
    if !auth_ok {
        let bytes =
            serde_json::to_vec(&json!({"code": 401, "message": "invalid API key"})).unwrap();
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
                let remote_root = st.remote_root.clone();
                drop(st);
                kill_sandbox_supervisor(&remote_root, sb_id);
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
            let remote_root = st.remote_root.clone();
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
                        kill_sandbox_supervisor(&remote_root, sb_id);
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
            if let Some(sb) = st.sandboxes.get(sb_id).cloned() {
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
            if let Some(t) = st.find_template(alias) {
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
            let remote_path = query_param(query, "path").unwrap();
            let uploaded_fp = format!(
                "{}:{}",
                offrig_protocol::PROTOCOL_VERSION,
                blake3::hash(body).to_hex()
            );
            let (host_offrigd, remote_root) = {
                let mut st = state.lock().unwrap();
                st.upload_calls += 1;
                (st.host_offrigd.clone(), st.remote_root.clone())
            };
            let fs_paths = ensure_sandbox_fs(&remote_root, &sb_id)?;
            let local_dest = if let Some(rel) = remote_path.strip_prefix("/usr/local/lib/offrig/") {
                fs_paths.lib_dir.join(rel)
            } else {
                fs_paths.lib_dir.join(
                    Path::new(&remote_path)
                        .file_name()
                        .unwrap_or_else(|| std::ffi::OsStr::new(".offrigd.tmp")),
                )
            };
            write_offrigd_guest_shim(&local_dest, &host_offrigd, &fs_paths, &uploaded_fp)?;
            let bytes = serde_json::to_vec(&json!([{"path": remote_path}])).unwrap();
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

            // Inject optional Connect-RPC stream faults for P1-31 / P1-32 tests.
            let is_oneshot = !start_req.stdin;
            let maybe_fault = {
                let mut st = state.lock().unwrap();
                if is_oneshot {
                    st.oneshot_faults.pop_front()
                } else {
                    st.worker_stream_faults.pop_front()
                }
            };
            if let Some(fault) = maybe_fault {
                let pid = state.lock().unwrap().alloc_pid();
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_start(pid)).unwrap(),
                )
                .await?;
                match fault {
                    EnvdStartFault::OneshotEndStreamWithoutExit => {
                        write_chunk(
                            &mut stream,
                            &wrap_connect_frame(
                                0x00,
                                &encode_start_response_data(b"", b"no end event\n"),
                            )
                            .unwrap(),
                        )
                        .await?;
                        write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await?;
                        // Hold connection open briefly without chunked terminator to verify
                        // `run_envd_oneshot_script` breaks immediately on `EndStream`.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                    EnvdStartFault::OneshotTruncatedEof => {
                        write_chunk(
                            &mut stream,
                            &wrap_connect_frame(
                                0x00,
                                &encode_start_response_data(b"partial stdout\n", b"truncated\n"),
                            )
                            .unwrap(),
                        )
                        .await?;
                        stream.write_all(b"0\r\n\r\n").await?;
                        return stream.flush().await;
                    }
                    EnvdStartFault::WorkerStreamBadConnectFrame => {
                        write_chunk(
                            &mut stream,
                            &wrap_connect_frame(
                                0x00,
                                &encode_start_response_data(b"OFFRIG_STREAM_GO\n", b""),
                            )
                            .unwrap(),
                        )
                        .await?;
                        // Invalid compressed flag `0x01` triggers `ConnectCodecError::UnsupportedFlags`.
                        let bad_frame = [0x01u8, 0x00, 0x00, 0x00, 0x04, b'x', b'x', b'x', b'x'];
                        let _ = write_chunk(&mut stream, &bad_frame).await;
                        // Keep sending chunks so an unfixed `while let Ok(Some(...))` loop would
                        // spin forever instead of closing `bridge_write`.
                        for _ in 0..10 {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            if write_chunk(&mut stream, b"more").await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                    EnvdStartFault::WorkerStreamBadProtoPayload => {
                        write_chunk(
                            &mut stream,
                            &wrap_connect_frame(
                                0x00,
                                &encode_start_response_data(b"OFFRIG_STREAM_GO\n", b""),
                            )
                            .unwrap(),
                        )
                        .await?;
                        // Valid Connect Proto frame with truncated protobuf varint (`0x08, 0x80`).
                        let _ = write_chunk(
                            &mut stream,
                            &wrap_connect_frame(0x00, &[0x08, 0x80]).unwrap(),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                }
            }

            // Record passive counters and prepare per-sandbox guest filesystem paths.
            // Crucially, we execute the ACTUAL generated shell script (with path rewriting only)
            // so CLI flag or runtime-dir permission regressions fail the real host `offrigd`.
            let is_install = script.contains(".install.lock");
            let is_supervisor = script.contains("supervisor --background --idle-minutes 0");
            let is_warm_script = script.contains("OFFRIG_STREAM_GO");
            let (pid, remote_root) = {
                let mut st = state.lock().unwrap();
                if is_install {
                    st.install_calls += 1;
                }
                if is_supervisor {
                    assert!(script.contains("/run/offrig/supervisor.log"));
                    assert!(script.contains("9>&-"));
                    st.supervisor_calls += 1;
                    if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                        sb.last_supervisor_had_dind = script.contains("--dind");
                    }
                }
                if is_warm_script {
                    assert!(script.contains("/usr/local/lib/offrig/env.sh"));
                }
                (st.alloc_pid(), st.remote_root.clone())
            };

            let fs_paths = ensure_sandbox_fs(&remote_root, &sb_id)?;
            if is_supervisor && script.contains("--dind") {
                // Pre-create `.dind_requested` before background `nohup supervisor &` races with
                // `wait-ready --require-dind` on unprivileged hosts without `dockerd`.
                let _ = fs::write(fs_paths.run_dir.join(".dind_requested"), b"");
            }

            let rewritten_script = script
                .replace("/usr/local/lib/offrig", &fs_paths.lib_dir.to_string_lossy())
                .replace("/run/offrig", &fs_paths.run_dir.to_string_lossy());

            let orig_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
            let guest_path = format!("{}:{orig_path}", fs_paths.bin_dir.display());

            let mut cmd = TokioCommand::new(&start_req.cmd);
            cmd.arg("-c")
                .arg(&rewritten_script)
                .current_dir(&fs_paths.ws_dir)
                .env("PATH", guest_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if start_req.stdin {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            let mut child = cmd.spawn()?;

            let mut child_in = child.stdin.take();
            let mut child_out = child.stdout.take().unwrap();
            let mut child_err = child.stderr.take().unwrap();
            let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ProcControl>(64);
            state
                .lock()
                .unwrap()
                .processes
                .insert((sb_id.clone(), pid), ctrl_tx);

            write_chunk(
                &mut stream,
                &wrap_connect_frame(0x00, &encode_start_response_start(pid)).unwrap(),
            )
            .await?;
            if is_warm_script {
                write_chunk(
                    &mut stream,
                    &wrap_connect_frame(0x00, &encode_start_response_keepalive()).unwrap(),
                )
                .await?;
            }

            let mut out_buf = vec![0u8; 32 * 1024];
            let mut err_buf = vec![0u8; 16 * 1024];
            let mut out_eof = false;
            let mut err_eof = false;
            let mut first_line_acc = Vec::<u8>::new();
            let mut counted_warm = false;
            let mut client_broken = false;

            while !out_eof || !err_eof {
                tokio::select! {
                    r = child_out.read(&mut out_buf), if !out_eof => {
                        match r {
                            Ok(0) | Err(_) => out_eof = true,
                            Ok(n) => {
                                let chunk = &out_buf[..n];
                                if is_warm_script && !counted_warm {
                                    first_line_acc.extend_from_slice(chunk);
                                    if let Some(nl) = first_line_acc.iter().position(|&b| b == b'\n') {
                                        if &first_line_acc[..nl] == b"OFFRIG_STREAM_GO" {
                                            state.lock().unwrap().warm_start_calls += 1;
                                        }
                                        counted_warm = true;
                                    }
                                }
                                let frame = wrap_connect_frame(
                                    0x00,
                                    &encode_start_response_data(chunk, b""),
                                ).unwrap();
                                if write_chunk(&mut stream, &frame).await.is_err() {
                                    client_broken = true;
                                    break;
                                }
                            }
                        }
                    }
                    r = child_err.read(&mut err_buf), if !err_eof => {
                        match r {
                            Ok(0) | Err(_) => err_eof = true,
                            Ok(n) => {
                                let frame = wrap_connect_frame(
                                    0x00,
                                    &encode_start_response_data(b"", &err_buf[..n]),
                                ).unwrap();
                                if write_chunk(&mut stream, &frame).await.is_err() {
                                    client_broken = true;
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
                            Some(ProcControl::Signal) => {
                                let _ = child.kill().await;
                                break;
                            }
                            None => {}
                        }
                    }
                }
            }

            drop(child_in);
            let exit_code = if client_broken {
                let _ = child.kill().await;
                let _ = child.wait().await;
                -1
            } else {
                match child.wait().await {
                    Ok(status) => status.code().unwrap_or(-1),
                    Err(_) => -1,
                }
            };
            {
                let mut st = state.lock().unwrap();
                st.processes.remove(&(sb_id.clone(), pid));
                if exit_code == 0
                    && let Some(sb) = st.sandboxes.get_mut(&sb_id)
                {
                    if is_install {
                        sb.worker_uploaded = true;
                    }
                    if is_supervisor {
                        sb.supervisor_ready = true;
                    }
                }
            }
            if !client_broken {
                let _ = write_chunk(
                    &mut stream,
                    &wrap_connect_frame(
                        0x00,
                        &encode_start_response_end(exit_code, true, "", None),
                    )
                    .unwrap(),
                )
                .await;
                let _ = write_chunk(&mut stream, &wrap_connect_frame(0x02, b"{}").unwrap()).await;
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
            }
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
    server.kill_supervisor(&sb.id.0);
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
    server.kill_supervisor(&sb.id.0);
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
    provider: E2bProvider,
    server: MockE2bServer,
    _tmp: TempDir,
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

// ---------------------------------------------------------------------------
// 7. Connect-RPC Stream Decode Errors & Truncated Oneshot Fail-Closed (P1-31, P1-32)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2b_connect_stream_decode_errors_and_truncated_oneshot_fail_closed() {
    let tmp = TempDir::new("faults");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let server = start_mock_e2b("e2b_fault_key_9999", host_offrigd, tmp.path.join("remote")).await;
    let provider = make_provider(&server, "e2b_fault_key_9999", fake_elf, Some(15), None);

    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: SnapshotRef {
                id: SnapshotId("tpl-fault".to_string()),
                tag: "offrig-base-amd64-eeeeeeeeeeee-c2m4096d0".to_string(),
                env_hash: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                    .to_string(),
                arch: TargetArch::X86_64,
            },
            worktree_hash: "wt-fault".to_string(),
            worktree_path: "/tmp/wt-fault".to_string(),
            repo_id: "github-acme-fault".to_string(),
            repo_slug: "acme-fault".to_string(),
            lock_hash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // P1-32a: `EndStream({})` without `ProcessEvent::End` breaks immediately (does not wait
    // for the 3s server hold) and fails closed with `ProviderError::Transport`.
    server
        .state
        .lock()
        .unwrap()
        .oneshot_faults
        .push_back(EnvdStartFault::OneshotEndStreamWithoutExit);
    let started = Instant::now();
    let err = match provider.open_worker_stream(&sb.id).await {
        Ok(_) => panic!("expected Transport error on EndStream without ProcessEvent::End"),
        Err(err) => err,
    };
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "oneshot should break on EndStream immediately, took {:?}",
        started.elapsed()
    );
    assert!(
        matches!(err, ProviderError::Transport(_)) && err.to_string().contains("ProcessEvent::End"),
        "unexpected error: {err}"
    );

    // P1-32b: Truncated EOF without `ProcessEvent::End` fails closed with `ProviderError::Transport`.
    server
        .state
        .lock()
        .unwrap()
        .oneshot_faults
        .push_back(EnvdStartFault::OneshotTruncatedEof);
    let err = match provider.open_worker_stream(&sb.id).await {
        Ok(_) => panic!("expected Transport error on truncated oneshot EOF"),
        Err(err) => err,
    };
    assert!(
        matches!(err, ProviderError::Transport(_)) && err.to_string().contains("ProcessEvent::End"),
        "unexpected error: {err}"
    );

    // P1-31a: Invalid Connect frame flags (`0x01`) in `E2bWorkerStream` `reader_task` must
    // shut down `bridge_write`, mark `exited`, and return instead of spinning unboundedly.
    server
        .state
        .lock()
        .unwrap()
        .worker_stream_faults
        .push_back(EnvdStartFault::WorkerStreamBadConnectFrame);
    let close_before = server
        .state
        .lock()
        .unwrap()
        .close_stdin_calls
        .load(Ordering::Relaxed);
    let sig_before = server
        .state
        .lock()
        .unwrap()
        .send_signal_calls
        .load(Ordering::Relaxed);
    let mut bad_frame_stream = provider.open_worker_stream(&sb.id).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(1), bad_frame_stream.read(&mut buf))
        .await
        .expect("reader_task must close stream promptly on Connect frame error")
        .unwrap();
    assert_eq!(n, 0, "expected EOF after Connect frame error");
    drop(bad_frame_stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .close_stdin_calls
            .load(Ordering::Relaxed),
        close_before,
        "exited flag should prevent Drop CloseStdin after frame error"
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .send_signal_calls
            .load(Ordering::Relaxed),
        sig_before,
        "exited flag should prevent Drop SIGTERM after frame error"
    );

    // P1-31b: Protobuf decode error in `E2bWorkerStream` `reader_task` must also shut down
    // `bridge_write`, mark `exited`, and avoid Drop grace wait / SIGTERM.
    server
        .state
        .lock()
        .unwrap()
        .worker_stream_faults
        .push_back(EnvdStartFault::WorkerStreamBadProtoPayload);
    let mut bad_proto_stream = provider.open_worker_stream(&sb.id).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(1), bad_proto_stream.read(&mut buf))
        .await
        .expect("reader_task must close stream promptly on protobuf decode error")
        .unwrap();
    assert_eq!(n, 0, "expected EOF after protobuf decode error");
    drop(bad_proto_stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .close_stdin_calls
            .load(Ordering::Relaxed),
        close_before,
        "exited flag should prevent Drop CloseStdin after proto decode error"
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .send_signal_calls
            .load(Ordering::Relaxed),
        sig_before,
        "exited flag should prevent Drop SIGTERM after proto decode error"
    );
}
