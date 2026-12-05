//! Offline contract test suite for `ModalProvider`, pure-Rust `tonic 0.14` gRPC control plane,
//! Task Command Router (TCR) `BoxedStream` transport with 120s idle stdin resume, 3-layer
//! Named Image + Volume v2 catalog, V2/V1 GPU routing, **Local daemon** 7-slot `credential_tag`
//! rotation, and `offrig rig add/ls/status/doctor --provider modal` (`#44`, `#39`, `ADR-0018`).
//!
//! Uses an in-process HTTP/2 mock Modal gRPC server (`h2::server::handshake`, zero `tonic`
//! server/axum dependencies in `Cargo.lock`) plus an HTTP/1.1 mock presigned blob store,
//! bridging TCR worker exec streams directly to the real locally built host `offrigd worker`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::common::offrigd_bin;

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use offrig::cli::{RigAddArgs, RigCommand, RigProviderArg, RunArgs};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::config::{
    DEFAULT_MODAL_IDLE_MINUTES, DockerMode, ModalRuntime, ResolvedConfig, RigConfig,
    RigProviderConfig, SecretSource,
};
use offrig::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::modal::client::{
    ModalControlClient, TcrClient, TcrStdinMode, TcrWorkerStream, WorkerDuplexOutcome,
};
use offrig::provider::modal::proto::{
    self, AppGetOrCreateRequest, AppGetOrCreateResponse, AuthTokenGetRequest, AuthTokenGetResponse,
    ClientHelloResponse, CommandRouterAccess, Empty, EnvironmentGetOrCreateRequest,
    EnvironmentGetOrCreateResponse, ExecExitStatus, FileEntry, GenericResult, ImageDeleteRequest,
    ImageGetByTagRequest, ImageGetByTagResponse, ImageGetOrCreateRequest, ImageGetOrCreateResponse,
    ImageJoinStreamingRequest, ImageJoinStreamingResponse, ImageListTagsItem, ImageListTagsRequest,
    ImageListTagsResponse, ImageNameDeleteRequest, ImagePublishRequest, ImagePublishResponse,
    ModalSandboxInfo, ResourceInfo, ResourceValue, SandboxCreateRequest, SandboxCreateResponse,
    SandboxCreateV2Request, SandboxCreateV2Response, SandboxGetCommandRouterAccessRequest,
    SandboxGetCommandRouterAccessResponse, SandboxGetFromNameRequest, SandboxGetFromNameResponse,
    SandboxGetStatusRequest, SandboxGetStatusResponse, SandboxGetTaskIdRequest,
    SandboxGetTaskIdResponse, SandboxListRequest, SandboxListResponse, SandboxStatus, SandboxTag,
    SandboxTagsGetRequest, SandboxTagsGetResponse, SandboxTerminateRequest,
    SandboxTerminateResponse, SandboxWaitUntilReadyTcrRequest, SandboxWaitUntilReadyTcrResponse,
    TaskExecStartRequest, TaskExecStartResponse, TaskExecStdinStatusRequest,
    TaskExecStdinStatusResponse, TaskExecStdinWriteRequest, TaskExecStdinWriteResponse,
    TaskExecStdinWriteStreamRequest, TaskExecStdinWriteStreamResponse, TaskExecStdioReadRequest,
    TaskExecStdioReadResponse, TaskExecWaitRequest, TaskExecWaitResponse,
    TaskGetCommandRouterAccessRequest, TaskGetCommandRouterAccessResponse,
    TaskSnapshotFilesystemRequest, TaskSnapshotFilesystemResponse, VolumeGetFile2Request,
    VolumeGetFile2Response, VolumeGetOrCreateRequest, VolumeGetOrCreateResponse,
    VolumeListFiles2Request, VolumeListFiles2Response, VolumeMissingBlock, VolumePutFiles2Request,
    VolumePutFiles2Response, VolumeRemoveFile2Request,
};
use offrig::provider::modal::{ModalProvider, ModalProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq,
    LBL_LAST_STOP_WARNING, Provider, ProviderError, ProviderRuntimeEnv, ResourceSpec,
    SandboxFilter, SandboxKind, SandboxState, SnapshotFilter, SnapshotKind, SnapshotMeta,
    TargetArch,
};
use offrig::runner::{RunIoConfig, run_with_provider_and_config};
use offrig::secrets::SecretValue;
use offrig::sync::WorktreeLayout;
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::{mpsc, oneshot};

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("offrig-modal-{tag}-{}-{n}", std::process::id()));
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

fn make_test_jwt(iat: u64, exp: u64, tag: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b64url = |input: &[u8]| {
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3f) as usize] as char);
            }
        }
        out
    };
    let h = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let p = b64url(format!(r#"{{"iat":{iat},"exp":{exp},"sub":"{tag}"}}"#).as_bytes());
    format!("{h}.{p}.mock-signature-token-value")
}

// ---------------------------------------------------------------------------
// Minimal HTTP/2 gRPC framing helpers (no `tonic` server/axum dependency)
// ---------------------------------------------------------------------------

fn encode_grpc_frame<M: Message>(msg: &M) -> Bytes {
    let payload = msg.encode_to_vec();
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(payload.len() as u32);
    buf.put_slice(&payload);
    buf.freeze()
}

fn decode_first_grpc_frame<M: Message + Default>(raw: &[u8]) -> Result<M, String> {
    if raw.len() < 5 {
        return Err(format!("truncated grpc frame: {} bytes", raw.len()));
    }
    let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if raw.len() < 5 + len {
        return Err(format!(
            "incomplete grpc frame: want {len}, have {}",
            raw.len() - 5
        ));
    }
    M::decode(&raw[5..5 + len]).map_err(|e| format!("prost decode error: {e}"))
}

fn send_grpc_ok<M: Message>(
    respond: &mut h2::server::SendResponse<Bytes>,
    msg: &M,
) -> Result<(), String> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut send = respond
        .send_response(resp, false)
        .map_err(|e| format!("send_response: {e}"))?;
    send.send_data(encode_grpc_frame(msg), false)
        .map_err(|e| format!("send_data: {e}"))?;
    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static("grpc-status"),
        HeaderValue::from_static("0"),
    );
    send.send_trailers(trailers)
        .map_err(|e| format!("send_trailers: {e}"))?;
    Ok(())
}

fn send_grpc_err(
    respond: &mut h2::server::SendResponse<Bytes>,
    code: i32,
    message: &str,
) -> Result<(), String> {
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut send = respond
        .send_response(resp, false)
        .map_err(|e| format!("send_response: {e}"))?;
    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static("grpc-status"),
        HeaderValue::from_str(&code.to_string()).unwrap(),
    );
    let safe_msg: String = message
        .bytes()
        .map(|b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    trailers.insert(
        HeaderName::from_static("grpc-message"),
        HeaderValue::from_str(&safe_msg).unwrap_or_else(|_| HeaderValue::from_static("error")),
    );
    send.send_trailers(trailers)
        .map_err(|e| format!("send_trailers: {e}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// In-process Mock Modal Control Plane + TCR + Presigned Blob Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockLiveSandbox {
    modal_sandbox_id: String,
    task_id: String,
    app_id: String,
    name: String,
    is_v1: bool,
    image_id: String,
    tags: BTreeMap<String, String>,
    bootstrapped: bool,
    running: bool,
    termination_reason: i32,
    exit_code: i32,
    milli_cpu: u32,
    milli_cpu_max: u32,
    memory_mb: u32,
    memory_mb_max: u32,
    idle_timeout_secs: Option<u32>,
    workspace_dir: PathBuf,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    snapshot_counter: usize,
}

impl MockLiveSandbox {
    fn to_modal_info(&self) -> ModalSandboxInfo {
        let status = SandboxStatus {
            state: if self.running {
                proto::SANDBOX_STATE_READY
            } else {
                proto::SANDBOX_STATE_TERMINATED
            },
            state_str: if self.running {
                "ready".into()
            } else {
                "terminated".into()
            },
            termination_reason: self.termination_reason,
            termination_reason_str: String::new(),
            exit_code: (!self.running).then_some(self.exit_code),
            message: None,
            is_terminal: !self.running,
            is_running: self.running,
        };
        ModalSandboxInfo {
            id: self.modal_sandbox_id.clone(),
            created_at: 1_700_000_000.0,
            app_id: self.app_id.clone(),
            tags: self
                .tags
                .iter()
                .map(|(k, v)| SandboxTag {
                    tag_name: k.clone(),
                    tag_value: v.clone(),
                })
                .collect(),
            name: self.name.clone(),
            image_id: self.image_id.clone(),
            resource_info: Some(ResourceInfo {
                memory_mb: (self.memory_mb > 0).then_some(ResourceValue {
                    value: self.memory_mb,
                    is_default: false,
                }),
                milli_cpu: (self.milli_cpu > 0).then_some(ResourceValue {
                    value: self.milli_cpu,
                    is_default: false,
                }),
                gpu_type: String::new(),
                memory_mb_max: self.memory_mb_max,
                milli_cpu_max: self.milli_cpu_max,
            }),
            regions: vec!["us-east".into()],
            timeout_secs: 86_400,
            idle_timeout_secs: self.idle_timeout_secs,
            status: Some(status),
        }
    }
}

struct MockExecSession {
    stdout_chunks: Vec<Vec<u8>>,
    exit_code: i32,
    is_worker_stream: bool,
    stdin_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    stdin_bytes_written: u64,
    stdin_closed: bool,
    stdout_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    _stdout_keepalive: Option<mpsc::UnboundedSender<Vec<u8>>>,
    wait_rx: Option<oneshot::Receiver<i32>>,
    drop_stdin_after_writes: Option<usize>,
    partial_ack_drop: Option<(usize, usize)>,
    stall_ack_and_drop_after_bytes: Option<usize>,
    stdin_stalled_wire_bytes: usize,
    stdin_writes_seen: usize,
    stdin_received: Vec<u8>,
    stdin_stream_opens: Vec<u64>,
    stdin_end_frames: usize,
    idle_close_pending: bool,
    stdin_idle_notify: Arc<tokio::sync::Notify>,
}

struct MockModalState {
    expected_token_id: String,
    expected_token_secret: String,
    active_jwt: String,
    base_url: String,
    blob_url: String,
    host_offrigd: PathBuf,
    root_dir: PathBuf,

    // Recorded wire audit logs
    rpc_log: Vec<(String, BTreeMap<String, String>)>,
    app_creates: Vec<(String, i32)>,
    volume_creates: Vec<(String, i32)>,
    image_creates: Vec<proto::Image>,
    v2_creates: Vec<SandboxCreateV2Request>,
    v1_creates: Vec<SandboxCreateRequest>,
    snapshot_requests: Vec<TaskSnapshotFilesystemRequest>,
    image_name_deletes: Vec<String>,
    stdin_status_calls: usize,
    secret_scan_calls: usize,

    // Stored cloud resources
    apps: HashMap<String, String>,
    volumes: HashMap<String, String>,
    volume_files: HashMap<String, Vec<u8>>,
    images: HashMap<String, String>,
    named_images: HashMap<String, String>, // full tag ("name:tag") -> image_id
    sandboxes: HashMap<String, MockLiveSandbox>,
    execs: HashMap<String, MockExecSession>,
    next_id: u64,

    // Scenario injection knobs
    reject_already_exists_remaining: usize,
    fail_blob_get_once: bool,
    fail_volume_put_once: bool,
    arm_volume_put_failure_on_next_v2_create: bool,
    fail_wait_until_ready_once: bool,
    fail_snapshot_filesystem_once: bool,
    fail_v2_create_on_milli_cpu: Option<u32>,
    fail_sandbox_terminate_once: bool,
    fail_get_command_router_access: bool,
    secret_scan_leak: Option<String>,
    secret_scan_raw_override: Option<(i32, Vec<u8>)>,
    simulate_active_holds: usize,
    simulate_mid_snapshot_activity: bool,
    simulate_mid_snapshot_restart: bool,
    simulate_supervisor_unreachable: bool,
    simulate_post_snapshot_probe_unreachable: bool,
    simulate_post_snapshot_probe_rpc_err: bool,
    kill_sandbox_unattended_on_next_probe: Option<i32>,
    inject_stdin_idle_deadline_after: Option<usize>,
    inject_stdin_partial_ack_drop: Option<(usize, usize)>,
    inject_stdin_stall_drop_after_bytes: Option<usize>,
    last_sink_exec_id: Option<String>,
    cold_bootstrap_enabled: bool,
}

impl MockModalState {
    fn next_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{:08}", self.next_id)
    }

    fn next_v1_sandbox_id(&mut self) -> String {
        self.next_id += 1;
        // Exact V1 format: "sb-" + 22 ASCII alphanumeric chars (`is_v1_sandbox_id == true`).
        format!("sb-V1{:020}", self.next_id)
    }

    fn next_v2_sandbox_id(&mut self) -> String {
        self.next_id += 1;
        // V2 ULID-like format (26 chars after "sb-", `is_v1_sandbox_id == false`).
        format!("sb-019a{:022}", self.next_id)
    }
}

struct MockModalServer {
    base_url: String,
    state: Arc<Mutex<MockModalState>>,
    _grpc_handle: tokio::task::JoinHandle<()>,
    _blob_handle: tokio::task::JoinHandle<()>,
}

impl MockModalServer {
    async fn start(root_dir: &Path, token_id: &str, token_secret: &str) -> Self {
        let host_offrigd = offrigd_bin();
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", grpc_addr.port());

        let blob_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blob_addr = blob_listener.local_addr().unwrap();
        let blob_url = format!("http://127.0.0.1:{}", blob_addr.port());

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let active_jwt = make_test_jwt(now, now + 3600, "modal-test");

        let state = Arc::new(Mutex::new(MockModalState {
            expected_token_id: token_id.to_string(),
            expected_token_secret: token_secret.to_string(),
            active_jwt,
            base_url: base_url.clone(),
            blob_url,
            host_offrigd,
            root_dir: root_dir.to_path_buf(),
            rpc_log: Vec::new(),
            app_creates: Vec::new(),
            volume_creates: Vec::new(),
            image_creates: Vec::new(),
            v2_creates: Vec::new(),
            v1_creates: Vec::new(),
            snapshot_requests: Vec::new(),
            image_name_deletes: Vec::new(),
            stdin_status_calls: 0,
            secret_scan_calls: 0,
            apps: HashMap::new(),
            volumes: HashMap::new(),
            volume_files: HashMap::new(),
            images: HashMap::new(),
            named_images: HashMap::from([(
                "team-ml:latest".to_string(),
                "im-foreign-1".to_string(),
            )]),
            sandboxes: HashMap::new(),
            execs: HashMap::new(),
            next_id: 1,
            reject_already_exists_remaining: 0,
            fail_blob_get_once: false,
            fail_volume_put_once: false,
            arm_volume_put_failure_on_next_v2_create: false,
            fail_wait_until_ready_once: false,
            fail_snapshot_filesystem_once: false,
            fail_v2_create_on_milli_cpu: None,
            fail_sandbox_terminate_once: false,
            fail_get_command_router_access: false,
            secret_scan_leak: None,
            secret_scan_raw_override: None,
            simulate_active_holds: 0,
            simulate_mid_snapshot_activity: false,
            simulate_mid_snapshot_restart: false,
            simulate_supervisor_unreachable: false,
            simulate_post_snapshot_probe_unreachable: false,
            simulate_post_snapshot_probe_rpc_err: false,
            kill_sandbox_unattended_on_next_probe: None,
            inject_stdin_idle_deadline_after: None,
            inject_stdin_partial_ack_drop: None,
            inject_stdin_stall_drop_after_bytes: None,
            last_sink_exec_id: None,
            cold_bootstrap_enabled: true,
        }));

        // Spawn HTTP/1.1 mock presigned blob server.
        let blob_state = Arc::clone(&state);
        let blob_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = blob_listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&blob_state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let raw_target = parts.next().unwrap_or("/");
                    let path_only = raw_target.split('?').next().unwrap_or("/");
                    let key = path_only.trim_start_matches("/blob/").to_string();

                    let content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[header_end..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    match method {
                        "PUT" => {
                            st.lock().unwrap().volume_files.insert(key, body);
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        "GET" => {
                            let (fail_once, maybe) = {
                                let mut g = st.lock().unwrap();
                                if g.fail_blob_get_once {
                                    g.fail_blob_get_once = false;
                                    (true, None)
                                } else {
                                    (false, g.volume_files.get(&key).cloned())
                                }
                            };
                            if fail_once {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom")
                                    .await;
                                return;
                            }
                            if let Some(data) = maybe {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                                let _ = stream.write_all(&data).await;
                            } else {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                        }
                        _ => {
                            let _ = stream
                                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        // Spawn HTTP/2 gRPC mock server.
        let grpc_state = Arc::clone(&state);
        let grpc_handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = grpc_listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&grpc_state);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        let st_req = Arc::clone(&st);
                        tokio::spawn(async move {
                            handle_grpc_request(st_req, req, respond).await;
                        });
                    }
                });
            }
        });

        Self {
            base_url,
            state,
            _grpc_handle: grpc_handle,
            _blob_handle: blob_handle,
        }
    }

    fn provider(
        &self,
        runtime: ModalRuntime,
        gpu: Vec<String>,
        worker_bin: PathBuf,
    ) -> ModalProvider {
        let (tid, tsec) = {
            let g = self.state.lock().unwrap();
            (g.expected_token_id.clone(), g.expected_token_secret.clone())
        };
        ModalProvider::new(ModalProviderConfig {
            rig_name: "modal-test".to_string(),
            app: "offrig-test".to_string(),
            modal_environment: Some("main".to_string()),
            server_url: self.base_url.clone(),
            token_id: SecretValue::new(tid),
            token_secret: SecretValue::new(tsec),
            token_id_descriptor: "env:MODAL_TOKEN_ID".to_string(),
            token_secret_descriptor: "env:MODAL_TOKEN_SECRET".to_string(),
            runtime,
            gpu,
            regions: vec!["us-east".to_string()],
            arch: TargetArch::X86_64,
            snapshot_ttl_days: None,
            idle_minutes: Some(DEFAULT_MODAL_IDLE_MINUTES),
            hold_cap_minutes: Some(60),
            worker_bin: Some(worker_bin),
        })
        .unwrap()
    }
}

async fn read_full_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    out
}

async fn handle_grpc_request(
    state: Arc<Mutex<MockModalState>>,
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let path = req.uri().path().to_string();
    let mut hdrs = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(vs) = v.to_str() {
            hdrs.insert(k.as_str().to_string(), vs.to_string());
        }
    }

    if path == "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWriteStream" {
        handle_tcr_stdin_stream(state, req.into_body(), respond).await;
        return;
    }

    let raw_body = read_full_h2_body(req.into_body()).await;

    // Control-plane header verification (Phase 1 wire requirements).
    if path.starts_with("/modal.client.ModalClient/") {
        let auth_check: Result<(), (i32, String)> = {
            let mut g = state.lock().unwrap();
            g.rpc_log.push((path.clone(), hdrs.clone()));
            let tid = hdrs.get("x-modal-token-id").cloned().unwrap_or_default();
            let tsec = hdrs
                .get("x-modal-token-secret")
                .cloned()
                .unwrap_or_default();
            if tid != g.expected_token_id || tsec != g.expected_token_secret {
                Err((
                    16,
                    format!(
                        "invalid credentials token_id={tid} token_secret={tsec} jwt={}",
                        g.active_jwt
                    ),
                ))
            } else if path != "/modal.client.ModalClient/AuthTokenGet"
                && hdrs.get("x-modal-auth-token").map(String::as_str) != Some(g.active_jwt.as_str())
            {
                Err((16, "missing or invalid x-modal-auth-token".into()))
            } else if hdrs.get("x-modal-libmodal-version").map(String::as_str)
                != Some("modal-go/0.6.0")
            {
                Err((9, "invalid x-modal-libmodal-version".into()))
            } else {
                Ok(())
            }
        };
        if let Err((code, msg)) = auth_check {
            let _ = send_grpc_err(&mut respond, code, &msg);
            return;
        }
    }

    match path.as_str() {
        "/modal.client.ModalClient/AuthTokenGet" => {
            let _req: AuthTokenGetRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let jwt = state.lock().unwrap().active_jwt.clone();
            let _ = send_grpc_ok(&mut respond, &AuthTokenGetResponse { token: jwt });
        }
        "/modal.client.ModalClient/EnvironmentGetOrCreate" => {
            let req: EnvironmentGetOrCreateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let _ = send_grpc_ok(
                &mut respond,
                &EnvironmentGetOrCreateResponse {
                    environment_id: format!("en-{}", req.deployment_name),
                    metadata: None,
                },
            );
        }
        "/modal.client.ModalClient/ClientHello" => {
            let _ = send_grpc_ok(
                &mut respond,
                &ClientHelloResponse {
                    warning: String::new(),
                    image_builder_version: "2025.06".to_string(),
                },
            );
        }
        "/modal.client.ModalClient/AppGetOrCreate" => {
            let req: AppGetOrCreateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let res = {
                let mut g = state.lock().unwrap();
                g.app_creates
                    .push((req.app_name.clone(), req.object_creation_type));
                if let Some(id) = g.apps.get(&req.app_name).cloned() {
                    Ok(id)
                } else if req.object_creation_type == proto::OBJECT_CREATION_TYPE_CREATE_IF_MISSING
                {
                    let id = g.next_id("ap");
                    g.apps.insert(req.app_name, id.clone());
                    Ok(id)
                } else {
                    Err("app not found")
                }
            };
            match res {
                Ok(app_id) => {
                    let _ = send_grpc_ok(&mut respond, &AppGetOrCreateResponse { app_id });
                }
                Err(msg) => {
                    let _ = send_grpc_err(&mut respond, 5, msg);
                }
            }
        }
        "/modal.client.ModalClient/VolumeGetOrCreate" => {
            let req: VolumeGetOrCreateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let res = {
                let mut g = state.lock().unwrap();
                g.volume_creates
                    .push((req.deployment_name.clone(), req.object_creation_type));
                if let Some(id) = g.volumes.get(&req.deployment_name).cloned() {
                    Ok(id)
                } else if req.object_creation_type == proto::OBJECT_CREATION_TYPE_CREATE_IF_MISSING
                {
                    let id = g.next_id("vo");
                    g.volumes.insert(req.deployment_name, id.clone());
                    Ok(id)
                } else {
                    Err("volume not found")
                }
            };
            match res {
                Ok(volume_id) => {
                    let _ = send_grpc_ok(
                        &mut respond,
                        &VolumeGetOrCreateResponse {
                            volume_id,
                            version: proto::VOLUME_FS_VERSION_V2,
                        },
                    );
                }
                Err(msg) => {
                    let _ = send_grpc_err(&mut respond, 5, msg);
                }
            }
        }
        "/modal.client.ModalClient/VolumePutFiles2" => {
            let req: VolumePutFiles2Request = decode_first_grpc_frame(&raw_body).unwrap();
            let outcome: Result<Vec<VolumeMissingBlock>, &'static str> = {
                let mut g = state.lock().unwrap();
                if g.fail_volume_put_once {
                    g.fail_volume_put_once = false;
                    Err("injected VolumePutFiles2 failure")
                } else {
                    let mut missing = Vec::new();
                    for (f_idx, f) in req.files.iter().enumerate() {
                        let needs_put = g.volume_files.get(&f.path).is_none_or(|existing| {
                            let existing_hash = Sha256::digest(existing).to_vec();
                            f.blocks.first().map(|b| &b.contents_sha256) != Some(&existing_hash)
                        });
                        if needs_put {
                            missing.push(VolumeMissingBlock {
                                file_index: f_idx as u64,
                                block_index: 0,
                                put_url: format!(
                                    "{}/blob/{}?X-Amz-Signature=SUPER_SECRET_PUT_SIG",
                                    g.blob_url, f.path
                                ),
                            });
                        }
                    }
                    Ok(missing)
                }
            };
            match outcome {
                Ok(missing_blocks) => {
                    let _ = send_grpc_ok(&mut respond, &VolumePutFiles2Response { missing_blocks });
                }
                Err(msg) => {
                    let _ = send_grpc_err(&mut respond, 13, msg);
                }
            }
        }
        "/modal.client.ModalClient/VolumeGetFile2" => {
            let req: VolumeGetFile2Request = decode_first_grpc_frame(&raw_body).unwrap();
            let found = {
                let g = state.lock().unwrap();
                g.volume_files.get(&req.path).map(|bytes| {
                    let url = format!(
                        "{}/blob/{}?X-Amz-Signature=SUPER_SECRET_GET_SIG",
                        g.blob_url, req.path
                    );
                    (url, bytes.len() as u64)
                })
            };
            if let Some((url, size)) = found {
                let _ = send_grpc_ok(
                    &mut respond,
                    &VolumeGetFile2Response {
                        get_urls: vec![url],
                        size,
                        start: 0,
                        len: size,
                    },
                );
            } else {
                let _ = send_grpc_err(&mut respond, 5, "file not found");
            }
        }
        "/modal.client.ModalClient/VolumeListFiles2" => {
            let req: VolumeListFiles2Request = decode_first_grpc_frame(&raw_body).unwrap();
            let entries: Vec<FileEntry> = {
                let g = state.lock().unwrap();
                let prefix = req.path.trim_matches('/');
                g.volume_files
                    .iter()
                    .filter(|(k, _)| {
                        prefix.is_empty()
                            || k.starts_with(&format!("{prefix}/"))
                            || k.as_str() == prefix
                    })
                    .map(|(k, v)| FileEntry {
                        path: k.clone(),
                        file_type: 1,
                        mtime: 1_700_000_000,
                        size: v.len() as u64,
                    })
                    .collect()
            };
            let _ = send_grpc_ok(&mut respond, &VolumeListFiles2Response { entries });
        }
        "/modal.client.ModalClient/VolumeRemoveFile2" => {
            let req: VolumeRemoveFile2Request = decode_first_grpc_frame(&raw_body).unwrap();
            state.lock().unwrap().volume_files.remove(&req.path);
            let _ = send_grpc_ok(&mut respond, &Empty {});
        }
        "/modal.client.ModalClient/ImageGetOrCreate" => {
            let req: ImageGetOrCreateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let image_id = {
                let mut g = state.lock().unwrap();
                if let Some(img) = req.image.clone() {
                    g.image_creates.push(img);
                }
                let id = g.next_id("im-base");
                g.images.insert(id.clone(), "ready".to_string());
                id
            };
            let _ = send_grpc_ok(
                &mut respond,
                &ImageGetOrCreateResponse {
                    image_id,
                    result: Some(GenericResult {
                        status: proto::GENERIC_STATUS_SUCCESS,
                        exception: String::new(),
                        exitcode: 0,
                        traceback: String::new(),
                    }),
                },
            );
        }
        "/modal.client.ModalClient/ImageJoinStreaming" => {
            let _req: ImageJoinStreamingRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let _ = send_grpc_ok(
                &mut respond,
                &ImageJoinStreamingResponse {
                    result: Some(GenericResult {
                        status: proto::GENERIC_STATUS_SUCCESS,
                        exception: String::new(),
                        exitcode: 0,
                        traceback: String::new(),
                    }),
                    task_logs: Vec::new(),
                    entry_id: "1".into(),
                    eof: true,
                },
            );
        }
        "/modal.client.ModalClient/ImagePublish" => {
            let req: ImagePublishRequest = decode_first_grpc_frame(&raw_body).unwrap();
            {
                let mut g = state.lock().unwrap();
                g.named_images.insert(req.tag.clone(), req.image_id.clone());
                g.images.insert(req.image_id.clone(), "published".into());
            }
            let _ = send_grpc_ok(
                &mut respond,
                &ImagePublishResponse {
                    image_id: req.image_id,
                    revision_id: "rev-1".into(),
                },
            );
        }
        "/modal.client.ModalClient/ImageGetByTag" => {
            let req: ImageGetByTagRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let found = state.lock().unwrap().named_images.get(&req.tag).cloned();
            if let Some(image_id) = found {
                let _ = send_grpc_ok(&mut respond, &ImageGetByTagResponse { image_id });
            } else {
                let _ = send_grpc_err(&mut respond, 5, "named image not found");
            }
        }
        "/modal.client.ModalClient/ImageListTags" => {
            let req: ImageListTagsRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let items: Vec<ImageListTagsItem> = {
                let g = state.lock().unwrap();
                g.named_images
                    .iter()
                    .filter(|(tag, img_id)| {
                        (req.image_id.is_empty() || *img_id == &req.image_id)
                            && (req.tag_prefix.is_empty() || tag.starts_with(&req.tag_prefix))
                    })
                    .map(|(tag, img_id)| ImageListTagsItem {
                        tag: tag.clone(),
                        image_id: img_id.clone(),
                        revision_id: "rev-1".into(),
                        created_at: 1_700_000_000.0,
                        updated_at: 1_700_000_123.0,
                    })
                    .collect()
            };
            let _ = send_grpc_ok(
                &mut respond,
                &ImageListTagsResponse {
                    items,
                    next_page_token: String::new(),
                    environment_name: req.environment_name,
                },
            );
        }
        "/modal.client.ModalClient/ImageNameDelete" => {
            let req: ImageNameDeleteRequest = decode_first_grpc_frame(&raw_body).unwrap();
            {
                let mut g = state.lock().unwrap();
                g.image_name_deletes.push(req.tag.clone());
                let bare = req
                    .tag
                    .split_once('/')
                    .map(|(_, rest)| rest)
                    .unwrap_or(&req.tag);
                g.named_images.remove(bare);
            }
            let _ = send_grpc_ok(&mut respond, &Empty {});
        }
        "/modal.client.ModalClient/ImageDelete" => {
            let req: ImageDeleteRequest = decode_first_grpc_frame(&raw_body).unwrap();
            {
                let mut g = state.lock().unwrap();
                g.images.remove(&req.image_id);
                g.named_images.retain(|_, v| v != &req.image_id);
            }
            let _ = send_grpc_ok(&mut respond, &Empty {});
        }
        "/modal.client.ModalClient/SandboxCreateV2" => {
            let req: SandboxCreateV2Request = decode_first_grpc_frame(&raw_body).unwrap();
            let outcome: Result<SandboxCreateV2Response, (i32, &'static str)> = {
                let mut g = state.lock().unwrap();
                g.v2_creates.push(req.clone());
                if g.reject_already_exists_remaining > 0 {
                    g.reject_already_exists_remaining -= 1;
                    Err((6, "sandbox name already exists"))
                } else {
                    let def = req.definition.unwrap_or_default();
                    let req_milli_cpu = def.resources.as_ref().map(|r| r.milli_cpu).unwrap_or(0);
                    if g.fail_v2_create_on_milli_cpu == Some(req_milli_cpu) {
                        Err((8, "injected capacity error for requested CPU size"))
                    } else if !def.image_id.is_empty() && !g.images.contains_key(&def.image_id) {
                        Err((5, "image not found"))
                    } else {
                        let sb_id = g.next_v2_sandbox_id();
                        let task_id = g.next_id("ta");
                        let sb_root = g.root_dir.join(&sb_id);
                        let ws = sb_root.join("workspace");
                        let st_dir = sb_root.join("state");
                        let run_dir = sb_root.join("run");
                        fs::create_dir_all(&ws).unwrap();
                        fs::create_dir_all(&st_dir).unwrap();
                        fs::create_dir_all(&run_dir).unwrap();
                        let res = def.resources.unwrap_or_default();
                        let mut tags = BTreeMap::new();
                        for t in req.tags {
                            tags.insert(t.tag_name, t.tag_value);
                        }
                        let bootstrapped = !g.cold_bootstrap_enabled;
                        let jwt = g.active_jwt.clone();
                        let url = g.base_url.clone();
                        g.sandboxes.insert(
                            sb_id.clone(),
                            MockLiveSandbox {
                                modal_sandbox_id: sb_id.clone(),
                                task_id: task_id.clone(),
                                app_id: req.app_id,
                                name: def.name.unwrap_or_default(),
                                is_v1: false,
                                image_id: def.image_id,
                                tags,
                                bootstrapped,
                                running: true,
                                termination_reason: 0,
                                exit_code: 0,
                                milli_cpu: res.milli_cpu,
                                milli_cpu_max: res.milli_cpu_max,
                                memory_mb: res.memory_mb,
                                memory_mb_max: res.memory_mb_max,
                                idle_timeout_secs: def.idle_timeout_secs,
                                workspace_dir: ws,
                                state_dir: st_dir,
                                runtime_dir: run_dir,
                                snapshot_counter: 0,
                            },
                        );
                        if g.arm_volume_put_failure_on_next_v2_create {
                            g.arm_volume_put_failure_on_next_v2_create = false;
                            g.fail_volume_put_once = true;
                        }
                        Ok(SandboxCreateV2Response {
                            sandbox_id: sb_id,
                            task_id,
                            command_router_access: Some(CommandRouterAccess { jwt, url }),
                        })
                    }
                }
            };
            match outcome {
                Ok(resp) => {
                    let _ = send_grpc_ok(&mut respond, &resp);
                }
                Err((code, msg)) => {
                    let _ = send_grpc_err(&mut respond, code, msg);
                }
            }
        }
        "/modal.client.ModalClient/SandboxCreate" => {
            let req: SandboxCreateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let sb_id = {
                let mut g = state.lock().unwrap();
                g.v1_creates.push(req.clone());
                let def = req.definition.unwrap_or_default();
                let sb_id = g.next_v1_sandbox_id();
                let task_id = g.next_id("ta");
                let sb_root = g.root_dir.join(&sb_id);
                let ws = sb_root.join("workspace");
                let st_dir = sb_root.join("state");
                let run_dir = sb_root.join("run");
                fs::create_dir_all(&ws).unwrap();
                fs::create_dir_all(&st_dir).unwrap();
                fs::create_dir_all(&run_dir).unwrap();
                let res = def.resources.unwrap_or_default();
                let mut tags = BTreeMap::new();
                for t in req.tags {
                    tags.insert(t.tag_name, t.tag_value);
                }
                let bootstrapped = !g.cold_bootstrap_enabled;
                g.sandboxes.insert(
                    sb_id.clone(),
                    MockLiveSandbox {
                        modal_sandbox_id: sb_id.clone(),
                        task_id,
                        app_id: req.app_id,
                        name: def.name.unwrap_or_default(),
                        is_v1: true,
                        image_id: def.image_id,
                        tags,
                        bootstrapped,
                        running: true,
                        termination_reason: 0,
                        exit_code: 0,
                        milli_cpu: res.milli_cpu,
                        milli_cpu_max: res.milli_cpu_max,
                        memory_mb: res.memory_mb,
                        memory_mb_max: res.memory_mb_max,
                        idle_timeout_secs: def.idle_timeout_secs,
                        workspace_dir: ws,
                        state_dir: st_dir,
                        runtime_dir: run_dir,
                        snapshot_counter: 0,
                    },
                );
                sb_id
            };
            let _ = send_grpc_ok(
                &mut respond,
                &SandboxCreateResponse {
                    sandbox_id: sb_id,
                    metadata: None,
                },
            );
        }
        "/modal.client.ModalClient/SandboxTagsGet"
        | "/modal.client.ModalClient/SandboxTagsGetV2" => {
            let req: SandboxTagsGetRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let tags = state
                .lock()
                .unwrap()
                .sandboxes
                .get(&req.sandbox_id)
                .map(|sb| {
                    sb.tags
                        .iter()
                        .map(|(k, v)| SandboxTag {
                            tag_name: k.clone(),
                            tag_value: v.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let _ = send_grpc_ok(&mut respond, &SandboxTagsGetResponse { tags });
        }
        "/modal.client.ModalClient/SandboxGetFromName"
        | "/modal.client.ModalClient/SandboxGetFromNameV2" => {
            let req: SandboxGetFromNameRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let want_v1 = path.ends_with("SandboxGetFromName");
            let found = state
                .lock()
                .unwrap()
                .sandboxes
                .values()
                .find(|sb| sb.is_v1 == want_v1 && sb.name == req.sandbox_name && sb.running)
                .map(|sb| sb.modal_sandbox_id.clone());
            if let Some(sandbox_id) = found {
                let _ = send_grpc_ok(
                    &mut respond,
                    &SandboxGetFromNameResponse {
                        sandbox_id,
                        metadata: None,
                    },
                );
            } else {
                let _ = send_grpc_err(&mut respond, 5, "sandbox not found");
            }
        }
        "/modal.client.ModalClient/SandboxGetTaskId"
        | "/modal.client.ModalClient/SandboxGetTaskIdV2" => {
            let req: SandboxGetTaskIdRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let maybe = state
                .lock()
                .unwrap()
                .sandboxes
                .get(&req.sandbox_id)
                .map(|sb| (sb.task_id.clone(), sb.running));
            if let Some((task_id, running)) = maybe {
                let _ = send_grpc_ok(
                    &mut respond,
                    &SandboxGetTaskIdResponse {
                        task_id: running.then_some(task_id),
                        task_result: None,
                    },
                );
            } else {
                let _ = send_grpc_err(&mut respond, 5, "sandbox not found");
            }
        }
        "/modal.client.ModalClient/SandboxGetCommandRouterAccess" => {
            let _req: SandboxGetCommandRouterAccessRequest =
                decode_first_grpc_frame(&raw_body).unwrap();
            let (fail, jwt, url) = {
                let g = state.lock().unwrap();
                (
                    g.fail_get_command_router_access,
                    g.active_jwt.clone(),
                    g.base_url.clone(),
                )
            };
            if fail {
                let _ = send_grpc_err(&mut respond, 14, "injected command router access failure");
            } else {
                let _ = send_grpc_ok(
                    &mut respond,
                    &SandboxGetCommandRouterAccessResponse {
                        jwt,
                        url,
                        worker_ipv4_address: "127.0.0.1".into(),
                    },
                );
            }
        }
        "/modal.client.ModalClient/TaskGetCommandRouterAccess" => {
            let _req: TaskGetCommandRouterAccessRequest =
                decode_first_grpc_frame(&raw_body).unwrap();
            let (fail, jwt, url) = {
                let g = state.lock().unwrap();
                (
                    g.fail_get_command_router_access,
                    g.active_jwt.clone(),
                    g.base_url.clone(),
                )
            };
            if fail {
                let _ = send_grpc_err(&mut respond, 14, "injected command router access failure");
            } else {
                let _ = send_grpc_ok(
                    &mut respond,
                    &TaskGetCommandRouterAccessResponse { jwt, url },
                );
            }
        }
        "/modal.client.ModalClient/SandboxGetStatus" => {
            let req: SandboxGetStatusRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let maybe = state
                .lock()
                .unwrap()
                .sandboxes
                .get(&req.sandbox_id)
                .map(|sb| sb.to_modal_info().status);
            if let Some(status) = maybe {
                let _ = send_grpc_ok(&mut respond, &SandboxGetStatusResponse { status });
            } else {
                let _ = send_grpc_err(&mut respond, 5, "sandbox not found");
            }
        }
        "/modal.client.ModalClient/SandboxListV2" | "/modal.client.ModalClient/SandboxList" => {
            let req: SandboxListRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let want_v1 = path.ends_with("SandboxList");
            let sandboxes: Vec<ModalSandboxInfo> = state
                .lock()
                .unwrap()
                .sandboxes
                .values()
                .filter(|sb| sb.is_v1 == want_v1 && sb.running)
                .filter(|sb| {
                    req.tags
                        .iter()
                        .all(|t| sb.tags.get(&t.tag_name) == Some(&t.tag_value))
                })
                .map(MockLiveSandbox::to_modal_info)
                .collect();
            let _ = send_grpc_ok(&mut respond, &SandboxListResponse { sandboxes });
        }
        "/modal.client.ModalClient/SandboxTerminateV2"
        | "/modal.client.ModalClient/SandboxTerminate" => {
            let req: SandboxTerminateRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let inject_err = {
                let mut g = state.lock().unwrap();
                if g.fail_sandbox_terminate_once {
                    g.fail_sandbox_terminate_once = false;
                    true
                } else {
                    if let Some(sb) = g.sandboxes.get_mut(&req.sandbox_id) {
                        sb.running = false;
                        sb.termination_reason = proto::TERMINATION_REASON_USER_TERMINATED;
                    }
                    false
                }
            };
            if inject_err {
                let _ = send_grpc_err(&mut respond, 13, "internal terminate failure");
            } else {
                let _ = send_grpc_ok(
                    &mut respond,
                    &SandboxTerminateResponse {
                        existing_result: None,
                    },
                );
            }
        }
        "/modal.task_command_router.TaskCommandRouter/SandboxWaitUntilReady" => {
            let _req: SandboxWaitUntilReadyTcrRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let fail_once = {
                let mut g = state.lock().unwrap();
                if g.fail_wait_until_ready_once {
                    g.fail_wait_until_ready_once = false;
                    true
                } else {
                    false
                }
            };
            if fail_once {
                let _ = send_grpc_err(&mut respond, 14, "injected SandboxWaitUntilReady failure");
            } else {
                let _ = send_grpc_ok(
                    &mut respond,
                    &SandboxWaitUntilReadyTcrResponse {
                        ready_at: 1_700_000_000.0,
                    },
                );
            }
        }
        "/modal.task_command_router.TaskCommandRouter/TaskSnapshotFilesystem" => {
            let req: TaskSnapshotFilesystemRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let outcome: Result<String, (i32, &'static str)> = {
                let mut g = state.lock().unwrap();
                let target_stopped = g
                    .sandboxes
                    .values()
                    .find(|s| s.task_id == req.task_id)
                    .is_none_or(|s| !s.running);
                if target_stopped {
                    Err((5, "sandbox task is no longer running"))
                } else {
                    g.snapshot_requests.push(req.clone());
                    if g.fail_snapshot_filesystem_once {
                        g.fail_snapshot_filesystem_once = false;
                        Err((13, "injected TaskSnapshotFilesystem failure"))
                    } else {
                        let id = g.next_id("im-snap");
                        g.images.insert(id.clone(), "snapshot".into());
                        if let Some(sb) =
                            g.sandboxes.values_mut().find(|s| s.task_id == req.task_id)
                        {
                            sb.snapshot_counter += 1;
                        }
                        Ok(id)
                    }
                }
            };
            match outcome {
                Ok(image_id) => {
                    let _ =
                        send_grpc_ok(&mut respond, &TaskSnapshotFilesystemResponse { image_id });
                }
                Err((code, msg)) => {
                    let _ = send_grpc_err(&mut respond, code, msg);
                }
            }
        }
        "/modal.task_command_router.TaskCommandRouter/TaskExecStart" => {
            let req: TaskExecStartRequest = decode_first_grpc_frame(&raw_body).unwrap();
            handle_tcr_exec_start(state, req, &mut respond).await;
        }
        "/modal.task_command_router.TaskCommandRouter/TaskExecStdinWrite" => {
            let req: TaskExecStdinWriteRequest = decode_first_grpc_frame(&raw_body).unwrap();
            {
                let mut g = state.lock().unwrap();
                if let Some(exec) = g.execs.get_mut(&req.exec_id) {
                    if let Some(ref tx) = exec.stdin_tx
                        && !req.data.is_empty()
                    {
                        let _ = tx.send(req.data.clone());
                    }
                    exec.stdin_bytes_written = req.offset + req.data.len() as u64;
                    if req.eof {
                        exec.stdin_closed = true;
                        exec.stdin_tx = None;
                    }
                }
            }
            let _ = send_grpc_ok(&mut respond, &TaskExecStdinWriteResponse {});
        }
        "/modal.task_command_router.TaskCommandRouter/TaskExecStdinStatus" => {
            let req: TaskExecStdinStatusRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let (written, closed) = {
                let mut g = state.lock().unwrap();
                g.stdin_status_calls += 1;
                g.execs
                    .get(&req.exec_id)
                    .map(|e| (e.stdin_bytes_written, e.stdin_closed))
                    .unwrap_or((0, true))
            };
            let _ = send_grpc_ok(
                &mut respond,
                &TaskExecStdinStatusResponse {
                    num_bytes_written: written,
                    closed,
                },
            );
        }
        "/modal.task_command_router.TaskCommandRouter/TaskExecStdioRead" => {
            let req: TaskExecStdioReadRequest = decode_first_grpc_frame(&raw_body).unwrap();
            handle_tcr_stdio_read(state, req, respond).await;
        }
        "/modal.task_command_router.TaskCommandRouter/TaskExecWait" => {
            let req: TaskExecWaitRequest = decode_first_grpc_frame(&raw_body).unwrap();
            let wait_rx = state
                .lock()
                .unwrap()
                .execs
                .get_mut(&req.exec_id)
                .and_then(|e| e.wait_rx.take());
            let code = if let Some(rx) = wait_rx {
                rx.await.unwrap_or(0)
            } else {
                state
                    .lock()
                    .unwrap()
                    .execs
                    .get(&req.exec_id)
                    .map(|e| e.exit_code)
                    .unwrap_or(0)
            };
            let _ = send_grpc_ok(
                &mut respond,
                &TaskExecWaitResponse {
                    exit_status: Some(ExecExitStatus::Code(code)),
                    stop_reason: 0,
                },
            );
        }
        other => {
            let _ = send_grpc_err(&mut respond, 12, &format!("unimplemented RPC {other}"));
        }
    }
}

async fn handle_tcr_exec_start(
    state: Arc<Mutex<MockModalState>>,
    req: TaskExecStartRequest,
    respond: &mut h2::server::SendResponse<Bytes>,
) {
    let cmd_str = req.command_args.join(" ");

    if req.command_args.first().map(String::as_str) == Some("__mock_tcr_stdin_sink__") {
        let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let _ = stdout_tx.send(b"OFFRIG_STREAM_GO\n".to_vec());
        let mut g = state.lock().unwrap();
        let drop_after = g.inject_stdin_idle_deadline_after.take();
        let partial_ack_drop = g.inject_stdin_partial_ack_drop.take();
        let stall_drop = g.inject_stdin_stall_drop_after_bytes.take();
        g.last_sink_exec_id = Some(req.exec_id.clone());
        g.execs.insert(
            req.exec_id.clone(),
            MockExecSession {
                stdout_chunks: Vec::new(),
                exit_code: 0,
                is_worker_stream: true,
                stdin_tx: None,
                stdin_bytes_written: 0,
                stdin_closed: false,
                stdout_rx: Some(stdout_rx),
                _stdout_keepalive: Some(stdout_tx),
                wait_rx: None,
                drop_stdin_after_writes: drop_after,
                partial_ack_drop,
                stall_ack_and_drop_after_bytes: stall_drop,
                stdin_stalled_wire_bytes: 0,
                stdin_writes_seen: 0,
                stdin_received: Vec::new(),
                stdin_stream_opens: Vec::new(),
                stdin_end_frames: 0,
                idle_close_pending: false,
                stdin_idle_notify: Arc::new(tokio::sync::Notify::new()),
            },
        );
        drop(g);
        let _ = send_grpc_ok(respond, &TaskExecStartResponse {});
        return;
    }

    if cmd_str.contains("OFFRIG_STREAM_GO") {
        let maybe_spawn = {
            let mut g = state.lock().unwrap();
            let sb = g
                .sandboxes
                .values()
                .find(|s| s.task_id == req.task_id)
                .cloned();
            match sb {
                None => Err("task not found"),
                Some(sb) if !sb.running => Err("sandbox task is no longer running"),
                Some(sb) if !sb.bootstrapped => {
                    g.execs.insert(
                        req.exec_id.clone(),
                        MockExecSession {
                            stdout_chunks: Vec::new(),
                            exit_code: 42,
                            is_worker_stream: false,
                            stdin_tx: None,
                            stdin_bytes_written: 0,
                            stdin_closed: true,
                            stdout_rx: None,
                            _stdout_keepalive: None,
                            wait_rx: None,
                            drop_stdin_after_writes: None,
                            partial_ack_drop: None,
                            stall_ack_and_drop_after_bytes: None,
                            stdin_stalled_wire_bytes: 0,
                            stdin_writes_seen: 0,
                            stdin_received: Vec::new(),
                            stdin_stream_opens: Vec::new(),
                            stdin_end_frames: 0,
                            idle_close_pending: false,
                            stdin_idle_notify: Arc::new(tokio::sync::Notify::new()),
                        },
                    );
                    Ok(None)
                }
                Some(sb) => {
                    let offrigd_bin = g.host_offrigd.clone();
                    let drop_after = g.inject_stdin_idle_deadline_after.take();
                    Ok(Some((sb, offrigd_bin, drop_after)))
                }
            }
        };

        match maybe_spawn {
            Err(msg) => {
                let _ = send_grpc_err(respond, 5, msg);
                return;
            }
            Ok(None) => {
                let _ = send_grpc_ok(respond, &TaskExecStartResponse {});
                return;
            }
            Ok(Some((sb, offrigd_bin, drop_after))) => {
                let mut child = TokioCommand::new(&offrigd_bin)
                    .args([
                        "worker",
                        "--workspace",
                        sb.workspace_dir.to_str().unwrap(),
                        "--state-dir",
                        sb.state_dir.to_str().unwrap(),
                        "--runtime-dir",
                        sb.runtime_dir.to_str().unwrap(),
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("spawn host offrigd worker");

                let mut child_stdin = child.stdin.take().unwrap();
                let mut child_stdout = child.stdout.take().unwrap();

                let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                tokio::spawn(async move {
                    while let Some(chunk) = stdin_rx.recv().await {
                        if child_stdin.write_all(&chunk).await.is_err() {
                            break;
                        }
                        let _ = child_stdin.flush().await;
                    }
                    let _ = child_stdin.shutdown().await;
                });

                let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let _ = stdout_tx.send(b"OFFRIG_STREAM_GO\n".to_vec());
                tokio::spawn(async move {
                    let mut buf = [0u8; 32 * 1024];
                    loop {
                        match child_stdout.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stdout_tx.send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                let (wait_tx, wait_rx) = oneshot::channel();
                tokio::spawn(async move {
                    let status = child.wait().await;
                    let code = status.ok().and_then(|s| s.code()).unwrap_or(0);
                    let _ = wait_tx.send(code);
                });

                state.lock().unwrap().execs.insert(
                    req.exec_id.clone(),
                    MockExecSession {
                        stdout_chunks: Vec::new(),
                        exit_code: 0,
                        is_worker_stream: true,
                        stdin_tx: Some(stdin_tx),
                        stdin_bytes_written: 0,
                        stdin_closed: false,
                        stdout_rx: Some(stdout_rx),
                        _stdout_keepalive: None,
                        wait_rx: Some(wait_rx),
                        drop_stdin_after_writes: drop_after,
                        partial_ack_drop: None,
                        stall_ack_and_drop_after_bytes: None,
                        stdin_stalled_wire_bytes: 0,
                        stdin_writes_seen: 0,
                        stdin_received: Vec::new(),
                        stdin_stream_opens: Vec::new(),
                        stdin_end_frames: 0,
                        idle_close_pending: false,
                        stdin_idle_notify: Arc::new(tokio::sync::Notify::new()),
                    },
                );
                let _ = send_grpc_ok(respond, &TaskExecStartResponse {});
                return;
            }
        }
    }

    // Scripted short execs (`probe-supervisor`, `secret-scan`, `--fingerprint`, `--replace`, supervisor launch).
    {
        let mut g = state.lock().unwrap();
        let target_stopped = g
            .sandboxes
            .values()
            .find(|s| s.task_id == req.task_id)
            .is_none_or(|s| !s.running);
        if target_stopped {
            drop(g);
            let _ = send_grpc_err(respond, 5, "sandbox task is no longer running");
            return;
        }
        let (stdout, exit_code) = if cmd_str.contains("probe-supervisor") {
            if let Some(reason) = g.kill_sandbox_unattended_on_next_probe.take() {
                if let Some(sb) = g.sandboxes.values_mut().find(|s| s.task_id == req.task_id) {
                    sb.running = false;
                    sb.termination_reason = reason;
                }
                drop(g);
                let _ = send_grpc_err(respond, 5, "sandbox task is no longer running");
                return;
            }
            if g.simulate_post_snapshot_probe_rpc_err
                && g.sandboxes
                    .values()
                    .find(|s| s.task_id == req.task_id)
                    .is_some_and(|s| s.snapshot_counter > 0)
            {
                drop(g);
                let _ = send_grpc_err(respond, 14, "injected post-snapshot probe transport error");
                return;
            }
            let mut out = String::new();
            let mut code = if cmd_str.contains("exit 43") { 43 } else { 1 };
            let active_holds = g.simulate_active_holds;
            let mid_activity = g.simulate_mid_snapshot_activity;
            let mid_restart = g.simulate_mid_snapshot_restart;
            let sup_unreachable = g.simulate_supervisor_unreachable;
            let post_snap_unreachable = g.simulate_post_snapshot_probe_unreachable;
            if let Some(sb) = g.sandboxes.values_mut().find(|s| s.task_id == req.task_id)
                && sb.bootstrapped
            {
                if sup_unreachable || (post_snap_unreachable && sb.snapshot_counter > 0) {
                    code = 1;
                } else {
                    let started_ns = if mid_restart && sb.snapshot_counter > 0 {
                        1_700_000_999i64
                    } else {
                        1_700_000_000i64
                    };
                    let phase_ms = if mid_activity && sb.snapshot_counter > 0 {
                        100u64
                    } else {
                        60_000u64
                    };
                    out = format!(
                        r#"{{"started_marker_ns":{started_ns},"phase_elapsed_ms":{phase_ms},"active_runs":{active_holds},"forward_tunnels":0,"reverse_tunnels":0,"had_run_since_boot":true}}"#
                    );
                    code = 0;
                }
            }
            (out.into_bytes(), code)
        } else if cmd_str.contains("--fingerprint") {
            let bootstrapped = g
                .sandboxes
                .values()
                .find(|s| s.task_id == req.task_id)
                .is_some_and(|s| s.bootstrapped);
            (Vec::new(), if bootstrapped { 0 } else { 1 })
        } else if cmd_str.contains("secret-scan") {
            g.secret_scan_calls += 1;
            if let Some((code, ref raw)) = g.secret_scan_raw_override {
                (raw.clone(), code)
            } else if let Some(ref leak_path) = g.secret_scan_leak {
                let out = format!(
                    r#"{{"clean":false,"matches":[{{"path":"{leak_path}","secret_name":"STRIPE_LIVE_KEY"}}]}}"#
                );
                (out.into_bytes(), 10)
            } else {
                (br#"{"clean":true,"matches":[]}"#.to_vec(), 0)
            }
        } else if cmd_str.contains("--replace") || cmd_str.contains("exec-supervisor.sh") {
            if cmd_str.contains("exec-supervisor.sh")
                && let Some(sb) = g.sandboxes.values_mut().find(|s| s.task_id == req.task_id)
            {
                sb.bootstrapped = true;
            }
            (Vec::new(), 0)
        } else {
            (Vec::new(), 0)
        };

        g.execs.insert(
            req.exec_id.clone(),
            MockExecSession {
                stdout_chunks: if stdout.is_empty() {
                    Vec::new()
                } else {
                    vec![stdout]
                },
                exit_code,
                is_worker_stream: false,
                stdin_tx: None,
                stdin_bytes_written: 0,
                stdin_closed: true,
                stdout_rx: None,
                _stdout_keepalive: None,
                wait_rx: None,
                drop_stdin_after_writes: None,
                partial_ack_drop: None,
                stall_ack_and_drop_after_bytes: None,
                stdin_stalled_wire_bytes: 0,
                stdin_writes_seen: 0,
                stdin_received: Vec::new(),
                stdin_stream_opens: Vec::new(),
                stdin_end_frames: 0,
                idle_close_pending: false,
                stdin_idle_notify: Arc::new(tokio::sync::Notify::new()),
            },
        );
    }
    let _ = send_grpc_ok(respond, &TaskExecStartResponse {});
}

async fn handle_tcr_stdio_read(
    state: Arc<Mutex<MockModalState>>,
    req: TaskExecStdioReadRequest,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let (is_worker, static_chunks, stdout_rx) = {
        let mut g = state.lock().unwrap();
        if req.file_descriptor == proto::TASK_EXEC_FD_STDOUT
            && let Some(e) = g.execs.get_mut(&req.exec_id)
        {
            (
                e.is_worker_stream,
                e.stdout_chunks.clone(),
                e.stdout_rx.take(),
            )
        } else {
            (false, Vec::new(), None)
        }
    };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };

    if req.file_descriptor == proto::TASK_EXEC_FD_STDOUT {
        if is_worker {
            if let Some(mut rx) = stdout_rx {
                while let Some(chunk) = rx.recv().await {
                    let frame = encode_grpc_frame(&TaskExecStdioReadResponse { data: chunk });
                    if send.send_data(frame, false).is_err() {
                        return;
                    }
                }
            }
        } else {
            for chunk in static_chunks {
                let frame = encode_grpc_frame(&TaskExecStdioReadResponse { data: chunk });
                let _ = send.send_data(frame, false);
            }
        }
    }

    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static("grpc-status"),
        HeaderValue::from_static("0"),
    );
    let _ = send.send_trailers(trailers);
}

async fn handle_tcr_stdin_stream(
    state: Arc<Mutex<MockModalState>>,
    mut body: h2::RecvStream,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let mut buf = BytesMut::new();
    let mut exec_id: Option<String> = None;
    let mut idle_notify: Option<Arc<tokio::sync::Notify>> = None;
    let mut inject_deadline = false;

    loop {
        let next_chunk = if let Some(ref notify) = idle_notify {
            tokio::select! {
                chunk = body.data() => chunk,
                () = notify.notified() => {
                    if let Some(ref eid) = exec_id {
                        let mut g = state.lock().unwrap();
                        if let Some(exec) = g.execs.get_mut(eid)
                            && exec.idle_close_pending
                        {
                            exec.idle_close_pending = false;
                            inject_deadline = true;
                            break;
                        }
                    }
                    continue;
                }
            }
        } else {
            body.data().await
        };

        let Some(Ok(chunk)) = next_chunk else {
            break;
        };
        let _ = body.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
        while buf.len() >= 5 {
            let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if buf.len() < 5 + len {
                break;
            }
            let frame = buf.split_to(5 + len);
            let Ok(msg) = TaskExecStdinWriteStreamRequest::decode(&frame[5..]) else {
                break;
            };
            match msg.payload {
                Some(proto::StdinStreamPayload::Start(start)) => {
                    let mut g = state.lock().unwrap();
                    if let Some(exec) = g.execs.get_mut(&start.exec_id) {
                        exec.stdin_stream_opens.push(start.offset);
                        idle_notify = Some(Arc::clone(&exec.stdin_idle_notify));
                    }
                    exec_id = Some(start.exec_id);
                }
                Some(proto::StdinStreamPayload::Data(data)) => {
                    if let Some(ref eid) = exec_id {
                        let mut g = state.lock().unwrap();
                        if let Some(exec) = g.execs.get_mut(eid) {
                            exec.stdin_writes_seen += 1;
                            if let Some((target_write, prefix_bytes)) = exec.partial_ack_drop
                                && exec.stdin_writes_seen == target_write
                            {
                                exec.partial_ack_drop = None;
                                let take = prefix_bytes.min(data.len());
                                if let Some(ref tx) = exec.stdin_tx {
                                    let _ = tx.send(data[..take].to_vec());
                                }
                                exec.stdin_received.extend_from_slice(&data[..take]);
                                exec.stdin_bytes_written += take as u64;
                                inject_deadline = true;
                                break;
                            }
                            if let Some(threshold) = exec.stall_ack_and_drop_after_bytes {
                                exec.stdin_stalled_wire_bytes += data.len();
                                if exec.stdin_stalled_wire_bytes >= threshold {
                                    exec.stall_ack_and_drop_after_bytes = None;
                                    inject_deadline = true;
                                    break;
                                }
                                continue;
                            }
                            if let Some(limit) = exec.drop_stdin_after_writes
                                && exec.stdin_writes_seen == limit
                            {
                                exec.drop_stdin_after_writes = None;
                                inject_deadline = true;
                                break;
                            }
                            if let Some(ref tx) = exec.stdin_tx {
                                let _ = tx.send(data.clone());
                            }
                            exec.stdin_received.extend_from_slice(&data);
                            exec.stdin_bytes_written += data.len() as u64;
                        }
                    }
                }
                Some(proto::StdinStreamPayload::End(_)) => {
                    if let Some(ref eid) = exec_id {
                        let mut g = state.lock().unwrap();
                        if let Some(exec) = g.execs.get_mut(eid) {
                            exec.stdin_end_frames += 1;
                            exec.stdin_closed = true;
                            exec.stdin_tx = None;
                        }
                    }
                }
                None => {}
            }
            if inject_deadline {
                break;
            }
        }
        if inject_deadline {
            break;
        }
    }

    if inject_deadline {
        let _ = send_grpc_err(&mut respond, 4, "stream idle deadline exceeded (120s)");
    } else {
        let _ = send_grpc_ok(&mut respond, &TaskExecStdinWriteStreamResponse {});
    }
}

// ---------------------------------------------------------------------------
// Contract Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn modal_probe_is_read_only_verifies_headers_and_redacts_secrets() {
    let tmp = TempDir::new("probe");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-live-123456", "as-secret-987654").await;

    // 1. Read-only probe + diagnose_runtime (gvisor and vm).
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());
    let caps = prov.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Modal);
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert!(!caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    assert_eq!(caps.max_cpu, Some(64));
    assert_eq!(caps.max_memory_mib, Some(344_064));

    let diag = prov.diagnose_runtime().await.unwrap();
    assert!(diag.start_blocked.is_none());
    let (is_warn, detail, _) = diag.compatibility_note.unwrap();
    assert!(!is_warn);
    assert!(detail.contains("gvisor"), "detail={detail}");

    // Verify probe + diagnose_runtime NEVER created an App or Volume!
    {
        let g = server.state.lock().unwrap();
        assert!(g.app_creates.is_empty(), "probe must not create App");
        assert!(g.volume_creates.is_empty(), "probe must not create Volume");
        assert!(
            g.rpc_log.iter().any(|(p, h)| {
                p == "/modal.client.ModalClient/ClientHello"
                    && h.get("x-modal-token-id").map(String::as_str) == Some("ak-live-123456")
                    && h.get("x-modal-token-secret").map(String::as_str) == Some("as-secret-987654")
                    && h.get("x-modal-auth-token").is_some()
                    && h.get("x-modal-libmodal-version").map(String::as_str)
                        == Some("modal-go/0.6.0")
            }),
            "expected verified Modal headers on ClientHello"
        );
    }

    // 2. VM runtime advertises supports_dind = true.
    let prov_vm = server.provider(ModalRuntime::Vm, Vec::new(), worker_elf.clone());
    assert!(prov_vm.probe().await.unwrap().supports_dind);

    // 3. Invalid credentials fail fast and redact tokens & JWTs.
    let bad_prov = ModalProvider::new(ModalProviderConfig {
        rig_name: "bad".into(),
        app: "offrig-test".into(),
        modal_environment: None,
        server_url: server.base_url.clone(),
        token_id: SecretValue::new("ak-WRONG-TOKEN-ID".into()),
        token_secret: SecretValue::new("as-WRONG-SECRET-VAL".into()),
        token_id_descriptor: "env:MODAL_TOKEN_ID".into(),
        token_secret_descriptor: "env:MODAL_TOKEN_SECRET".into(),
        runtime: ModalRuntime::Gvisor,
        gpu: Vec::new(),
        regions: Vec::new(),
        arch: TargetArch::X86_64,
        snapshot_ttl_days: None,
        idle_minutes: Some(5),
        hold_cap_minutes: Some(60),
        worker_bin: Some(worker_elf),
    })
    .unwrap();
    let err = bad_prov.probe().await.unwrap_err().to_string();
    assert!(!err.contains("ak-WRONG-TOKEN-ID"), "token_id leaked: {err}");
    assert!(
        !err.contains("as-WRONG-SECRET-VAL"),
        "token_secret leaked: {err}"
    );
    assert!(
        !err.contains("mock-signature-token-value"),
        "JWT leaked: {err}"
    );

    // 4. Presigned URL query redaction on Volume GET HTTP 500 error.
    {
        let mut g = server.state.lock().unwrap();
        g.volumes
            .insert("offrig-state-offrig-test".into(), "vo-1".into());
        g.volume_files.insert(
            "sandboxes/offrig-sb-abc123456789.json".into(),
            b"{}".to_vec(),
        );
        g.fail_blob_get_once = true;
    }
    let vol_err = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !vol_err.contains("SUPER_SECRET_GET_SIG"),
        "presigned URL query leaked: {vol_err}"
    );
}

#[tokio::test]
async fn modal_base_snapshot_lookup_and_builds_honor_contract_invariants() {
    let tmp = TempDir::new("base-snaps");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-1", "as-1").await;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    // #39 upfront validation in lookup_base_snapshot BEFORE any RPC:
    let bad_disk = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "a1b2c3d4e5f60000".into(),
        build: BaseSnapshotBuild::CuratedDefault {
            dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec {
            disk_mib: Some(4096),
            ..Default::default()
        },
    };
    let disk_err = prov.lookup_base_snapshot(&bad_disk).await.unwrap_err();
    assert!(matches!(disk_err, ProviderError::InvalidResource(_)));

    let bad_dind = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "a1b2c3d4e5f61111".into(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            base_env_hash: "0000111122223333".into(),
            docker_mode: DockerMode::Dind,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    let dind_err = prov.lookup_base_snapshot(&bad_dind).await.unwrap_err();
    assert!(
        dind_err.to_string().contains("runtime = \"vm\""),
        "{dind_err}"
    );

    let wt = tmp.path.join("wt-df");
    fs::create_dir_all(&wt).unwrap();
    fs::write(
        wt.join("Dockerfile.bad"),
        "FROM ubuntu:24.04\nCOPY ./app /app\n",
    )
    .unwrap();
    let bad_df = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "a1b2c3d4e5f62222".into(),
        build: BaseSnapshotBuild::CustomDockerfile {
            worktree_root: wt.clone(),
            dockerfile_rel_path: "Dockerfile.bad".into(),
            raw_hash: "deadbeef12345678".into(),
            docker_mode: DockerMode::Off,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    let df_err = prov.lookup_base_snapshot(&bad_df).await.unwrap_err();
    assert!(df_err.to_string().contains("COPY"), "{df_err}");

    // Ensure zero RPCs were made during upfront validation rejections!
    assert!(server.state.lock().unwrap().rpc_log.is_empty());

    // Build CuratedDerived: verifies root base has platform="linux/amd64" and derived omits platform=""!
    let derived_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "1122334455667788".into(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            base_env_hash: "aabbccddeeff0011".into(),
            docker_mode: DockerMode::Off,
            packages: vec!["jq".into()],
            mise_files: vec![],
            setup: Some("echo ok".into()),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    assert!(
        prov.lookup_base_snapshot(&derived_spec)
            .await
            .unwrap()
            .is_none()
    );
    let built = prov.ensure_base_snapshot(&derived_spec).await.unwrap();
    assert_eq!(built.tag, "offrig-base:amd64-112233445566");

    {
        let g = server.state.lock().unwrap();
        assert_eq!(g.image_creates.len(), 2);
        assert_eq!(g.image_creates[0].platform, "linux/amd64");
        assert!(g.image_creates[0].base_images.is_empty());
        assert_eq!(g.image_creates[1].platform, "");
        assert_eq!(g.image_creates[1].base_images.len(), 1);
    }

    // Cached lookup hits; force_rebuild returns Ok(None).
    assert_eq!(
        prov.lookup_base_snapshot(&derived_spec)
            .await
            .unwrap()
            .unwrap()
            .id,
        built.id
    );
    let mut force_spec = derived_spec.clone();
    force_spec.force_rebuild = true;
    assert!(
        prov.lookup_base_snapshot(&force_spec)
            .await
            .unwrap()
            .is_none()
    );

    // Multi-stage CustomDockerfile with backslash continuation + USER extraction.
    fs::write(
        wt.join("Dockerfile.ok"),
        "FROM ubuntu:24.04 AS build\nRUN echo hi \\\n    && echo bye\nFROM ubuntu:24.04\nCOPY --from=build /etc/hostname /tmp/h\nUSER ubuntu\n",
    )
    .unwrap();
    let ok_df = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "9988776655443322".into(),
        build: BaseSnapshotBuild::CustomDockerfile {
            worktree_root: wt,
            dockerfile_rel_path: "Dockerfile.ok".into(),
            raw_hash: "cafebabe00112233".into(),
            docker_mode: DockerMode::Off,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    prov.ensure_base_snapshot(&ok_df).await.unwrap();
    {
        let g = server.state.lock().unwrap();
        let last = g.image_creates.last().unwrap();
        assert!(
            last.dockerfile_commands
                .iter()
                .any(|c| c.contains("RUN echo hi \\\n    && echo bye")),
            "backslash continuation must be preserved: {:?}",
            last.dockerfile_commands
        );
        assert!(
            !last
                .dockerfile_commands
                .iter()
                .any(|c| c.trim_start().starts_with("USER ")),
            "USER directive must be stripped for Modal: {:?}",
            last.dockerfile_commands
        );
    }

    // list_snapshots ignores foreign `team-ml:latest` and filters by kind/env_hash.
    let all_snaps = prov
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert!(!all_snaps.iter().any(|s| s.tag.contains("team-ml")));
    assert_eq!(all_snaps.len(), 3);
    let only_df = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Base),
            env_hash: Some("9988776655443322".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(only_df.len(), 1);
}

#[tokio::test]
async fn modal_full_lifecycle_real_worker_yamux_writeback_and_stdin_idle_resume() {
    let tmp = TempDir::new("e2e");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-live", "as-live").await;
    // Inject 1 ALREADY_EXISTS on SandboxCreateV2 to exercise name-release retry!
    server.state.lock().unwrap().reject_already_exists_remaining = 1;

    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    // Create local worktree with source file.
    let wt_dir = tmp.path.join("repo");
    fs::create_dir_all(&wt_dir).unwrap();
    fs::write(wt_dir.join("hello.txt"), "from-laptop\n").unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    cfg.resources.cpu = Some(2);
    cfg.resources.memory_mib = Some(2048);
    cfg.rigs.insert(
        "modal-test".into(),
        RigConfig {
            name: "modal-test".into(),
            provider: RigProviderConfig::Modal {
                app: Some("offrig-test".into()),
                modal_environment: Some("main".into()),
                profile: None,
                server_url: Some(server.base_url.clone()),
                token_id: None,
                token_secret: None,
                runtime: ModalRuntime::Gvisor,
                gpu: Vec::new(),
                regions: Vec::new(),
                arch: Some(TargetArch::X86_64),
                snapshot_ttl_days: None,
            },
            allow_host_docker: false,
            idle_minutes: Some(5),
            hold_cap_minutes: Some(60),
        },
    );
    cfg.default_rig = Some("modal-test".into());

    let run_args = RunArgs {
        rig: Some("modal-test".into()),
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

    // Run 1: cold bootstrap + real yamux delta sync + remote exec + write-back!
    let out1 = run_with_provider_and_config(
        &prov,
        &cfg,
        &layout,
        &run_args,
        &[
            "/bin/sh".into(),
            "-c".into(),
            "cat hello.txt && printf 'written-in-modal\\n' > created.txt".into(),
        ],
        io_cfg,
        false,
    )
    .await
    .unwrap();
    assert_eq!(out1.exit_code, 0);
    assert_eq!(
        fs::read_to_string(wt_dir.join("created.txt")).unwrap(),
        "written-in-modal\n"
    );

    // Verify 1:1 CPU mapping (2 -> 2000 mCPU) and ALREADY_EXISTS retry (2 V2 creates).
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.v2_creates.len(),
            2,
            "expected 1 retry after ALREADY_EXISTS"
        );
        let res = g.v2_creates[1]
            .definition
            .as_ref()
            .unwrap()
            .resources
            .as_ref()
            .unwrap();
        assert_eq!(res.milli_cpu, 2000);
        assert_eq!(res.milli_cpu_max, 2000);
        assert_eq!(res.memory_mb, 2048);
        assert_eq!(res.memory_mb_max, 2048);
    }

    // Run 2: inject simulated 120s idle `DeadlineExceeded` on the 2nd stdin write frame!
    // Must transparently query `TaskExecStdinStatus`, replay from the 1 MiB ring, and finish Run 2!
    server
        .state
        .lock()
        .unwrap()
        .inject_stdin_idle_deadline_after = Some(2);
    fs::write(wt_dir.join("hello.txt"), "updated-after-resume\n").unwrap();
    let out2 = run_with_provider_and_config(
        &prov,
        &cfg,
        &layout,
        &run_args,
        &[
            "/bin/sh".into(),
            "-c".into(),
            "cat hello.txt > echoed.txt".into(),
        ],
        io_cfg,
        false,
    )
    .await
    .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert_eq!(
        fs::read_to_string(wt_dir.join("echoed.txt")).unwrap(),
        "updated-after-resume\n"
    );
    assert!(
        server.state.lock().unwrap().stdin_status_calls >= 1,
        "expected TaskExecStdinStatus lazy resume after DeadlineExceeded"
    );

    // Saved snapshot name validation (>51 chars rejected), capture_snapshot + SnapshotInUse.
    assert!(prov.validate_saved_snapshot_name(&"a".repeat(52)).is_err());
    prov.validate_saved_snapshot_name("checkpoint-1").unwrap();

    let sbs = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sbs.len(), 1);
    let sb = &sbs[0];
    let saved = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("checkpoint-1".into()),
                env_hash: sb.env_hash.clone(),
                repo: sb.repo_id.clone(),
                lock_hash: Some(sb.lock_hash.clone()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap();
    assert!(saved.tag.starts_with("offrig-saved-checkpoint-1:"));

    // Overwriting Saved snapshot atomically re-points tag and deletes the superseded image.
    let saved_v2 = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("checkpoint-1".into()),
                env_hash: sb.env_hash.clone(),
                repo: sb.repo_id.clone(),
                lock_hash: Some(sb.lock_hash.clone()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap();
    assert_ne!(saved_v2.id, saved.id);
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .images
            .contains_key(&saved.id.0),
        "superseded Saved image should be cleaned up"
    );

    // Unary TCR stdin mode fallback also completes a full real yamux Run cleanly.
    let unary_prov = server
        .provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone())
        .with_stdin_mode(TcrStdinMode::Unary);
    let out_unary = run_with_provider_and_config(
        &unary_prov,
        &cfg,
        &layout,
        &run_args,
        &[
            "/bin/sh".into(),
            "-c".into(),
            "printf 'unary-ok\\n' > unary.txt".into(),
        ],
        io_cfg,
        false,
    )
    .await
    .unwrap();
    assert_eq!(out_unary.exit_code, 0);
    assert_eq!(
        fs::read_to_string(wt_dir.join("unary.txt")).unwrap(),
        "unary-ok\n"
    );

    // Explicit stop_sandbox with secret leak aborts fail-closed keeping Sandbox alive!
    server.state.lock().unwrap().secret_scan_leak = Some(".env.prod".into());
    let leak_err = prov.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(leak_err.to_string().contains("SecretScan"), "{leak_err}");
    let still_running = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(still_running[0].state, SandboxState::Running);

    // Clear leak -> clean stop captures Layer-2 snapshot, terminates, marks Stopped.
    server.state.lock().unwrap().secret_scan_leak = None;
    prov.stop_sandbox(&sb.id).await.unwrap();
    let stopped = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(stopped[0].state, SandboxState::Stopped);

    // Base snapshot in use by stopped Sandbox cannot be deleted (`SnapshotInUse`).
    let base_snaps = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Base),
            ..Default::default()
        })
        .await
        .unwrap();
    let in_use_err = prov.delete_snapshot(&base_snaps[0].id).await.unwrap_err();
    assert!(matches!(in_use_err, ProviderError::SnapshotInUse(_)));

    // start_sandbox restores from Layer-2 snapshot; missing/expired Layer-2 image fails loud
    // with an `offrig sandbox reset` hint!
    let layer2_img_id = stopped[0].image_id.clone().unwrap();
    let saved_layer2 = server.state.lock().unwrap().images.remove(&layer2_img_id);
    let missing_err = prov.start_sandbox(&sb.id).await.unwrap_err();
    assert!(
        missing_err.to_string().contains("offrig sandbox reset"),
        "expected reset hint: {missing_err}"
    );
    if let Some(status) = saved_layer2 {
        server
            .state
            .lock()
            .unwrap()
            .images
            .insert(layer2_img_id, status);
    }

    prov.start_sandbox(&sb.id).await.unwrap();
    let restarted = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(restarted[0].state, SandboxState::Running);

    prov.delete_sandbox(&sb.id).await.unwrap();
    assert!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
    let saved_after = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        saved_after.len(),
        1,
        "shared Saved snapshot must survive delete_sandbox"
    );
}

#[tokio::test]
async fn modal_idle_stop_fail_open_warning_mid_snapshot_race_and_resize() {
    let tmp = TempDir::new("idle-resize");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-2", "as-2").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base.clone(),
            worktree_hash: "abcd1234567890ef".into(),
            worktree_path: "/repo/wt".into(),
            repo_id: "github-acme-app".into(),
            repo_slug: "acme-app".into(),
            lock_hash: "lock000011112222".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    assert!(prov.uses_client_idle_stop());

    // 1. Mid-snapshot activity race: abort idle stop and delete newly captured image!
    server.state.lock().unwrap().simulate_mid_snapshot_activity = true;
    let snap_count_before = server.state.lock().unwrap().snapshot_requests.len();
    let img_count_before = server.state.lock().unwrap().images.len();
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().snapshot_requests.len(),
        snap_count_before + 1
    );
    assert_eq!(
        server.state.lock().unwrap().images.len(),
        img_count_before,
        "discarded mid-snapshot image must be deleted"
    );
    assert_eq!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()[0]
            .state,
        SandboxState::Running,
        "mid-snapshot activity must keep Sandbox running"
    );
    server.state.lock().unwrap().simulate_mid_snapshot_activity = false;

    // 2. Automated stop_sandbox_on_idle on secret leak skips snapshot, writes sticky
    //    `dev.offrig.last_stop_warning`, and STILL terminates Sandbox to bound billing!
    server.state.lock().unwrap().secret_scan_leak = Some(".env".into());
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    let listed = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(listed[0].state, SandboxState::Stopped);
    assert!(
        listed[0].labels.contains_key(LBL_LAST_STOP_WARNING),
        "expected sticky last_stop_warning: {:?}",
        listed[0].labels
    );

    // start_sandbox clears sticky warning.
    server.state.lock().unwrap().secret_scan_leak = None;
    prov.start_sandbox(&sb.id).await.unwrap();
    let listed2 = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert!(!listed2[0].labels.contains_key(LBL_LAST_STOP_WARNING));

    // 3. Running resize_sandbox aborts fail-closed on secret leak, succeeds when clean.
    server.state.lock().unwrap().secret_scan_leak = Some("secret.key".into());
    let resize_req = ResourceSpec {
        cpu: Some(4),
        memory_mib: Some(4096),
        disk_mib: None,
    };
    assert!(prov.resize_sandbox(&sb.id, &resize_req).await.is_err());

    server.state.lock().unwrap().secret_scan_leak = None;
    let resized = prov.resize_sandbox(&sb.id, &resize_req).await.unwrap();
    assert_eq!(resized.resources.cpu, Some(4));
    assert_eq!(resized.resources.memory_mib, Some(4096));
    assert_eq!(resized.state, SandboxState::Running);

    // 4. Cold never-bootstrapped stop skips secret-scan and snapshot cleanly.
    server.state.lock().unwrap().cold_bootstrap_enabled = true;
    let cold_sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base,
            worktree_hash: "ffff1234567890aa".into(),
            worktree_path: "/repo/cold".into(),
            repo_id: "github-acme-app".into(),
            repo_slug: "acme-app".into(),
            lock_hash: "lock000011112222".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    let snaps_before_cold = server.state.lock().unwrap().snapshot_requests.len();
    server.state.lock().unwrap().secret_scan_leak = Some("would-fail-if-scanned".into());
    prov.stop_sandbox(&cold_sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().snapshot_requests.len(),
        snaps_before_cold,
        "cold stop must skip snapshot"
    );
}

#[tokio::test]
async fn modal_v1_gpu_routing_ephemeral_filter_unattended_stop_and_rig_cli_daemon_cache() {
    let tmp = TempDir::new("gpu-cli");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-3", "as-3").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;

    let cpu_prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());
    let gpu_prov = server.provider(
        ModalRuntime::Gvisor,
        vec!["H100".into(), "A100-80GB:2".into()],
        worker_elf.clone(),
    );

    let base = cpu_prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "5555666677778888".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    // 1. GPU Rig routes create_sandbox to V1 `SandboxCreate` with gpu_config + ranked_gpus.
    let gpu_sb = gpu_prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base.clone(),
            worktree_hash: "1111aaaa2222bbbb".into(),
            worktree_path: "/repo/ml".into(),
            repo_id: "github-acme-ml".into(),
            repo_slug: "acme-ml".into(),
            lock_hash: "lockaaaa11112222".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    {
        let g = server.state.lock().unwrap();
        assert_eq!(g.v1_creates.len(), 1);
        let def = g.v1_creates[0].definition.as_ref().unwrap();
        let res = def.resources.as_ref().unwrap();
        assert_eq!(res.gpu_config.as_ref().unwrap().gpu_type, "H100");
        assert_eq!(def.ranked_gpus.len(), 2);
        assert_eq!(def.ranked_gpus[1].gpu_type, "A100-80GB");
        assert_eq!(def.ranked_gpus[1].count, 2);
    }

    // 2. Ephemeral Isolated Sandbox writes ZERO Volume files and obeys #39 filter invariants.
    let vol_files_before = server.state.lock().unwrap().volume_files.len();
    let iso_sb = cpu_prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Isolated,
            snapshot: base,
            worktree_hash: "1111aaaa2222bbbb".into(),
            worktree_path: "/repo/ml".into(),
            repo_id: "github-acme-ml".into(),
            repo_slug: "acme-ml".into(),
            lock_hash: "lockaaaa11112222".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    assert_eq!(
        server.state.lock().unwrap().volume_files.len(),
        vol_files_before,
        "ephemeral Sandbox must not write to Volume catalog"
    );
    assert!(iso_sb.id.0.starts_with("offrig-iso-"));
    {
        let g = server.state.lock().unwrap();
        let live_iso = g
            .sandboxes
            .values()
            .find(|s| s.name == iso_sb.id.0)
            .unwrap();
        assert!(live_iso.tags.len() <= 10);
        let total_bytes: usize = live_iso.tags.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(total_bytes <= 512, "tag bytes={total_bytes}");
        assert!(live_iso.tags.keys().all(|k| k.starts_with("offrig.")));
    }

    // #39 filter: default hides ephemeral, explicit kind=Some(Isolated) or include_ephemeral=true shows it.
    let default_list = cpu_prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(default_list.len(), 1);
    assert_eq!(default_list[0].id, gpu_sb.id);

    let only_iso = cpu_prov
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Isolated),
            include_ephemeral: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(only_iso.len(), 1);
    assert_eq!(only_iso[0].id, iso_sb.id);

    let all_list = cpu_prov
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all_list.len(), 2);

    // 3. Unattended termination updates catalog to Stopped + records sticky warning.
    {
        let mut g = server.state.lock().unwrap();
        let live_gpu = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == gpu_sb.id.0)
            .unwrap();
        live_gpu.running = false;
        live_gpu.termination_reason = proto::TERMINATION_REASON_IDLE_TIMEOUT;
    }
    let after_unattended = cpu_prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_unattended[0].state, SandboxState::Stopped);
    assert!(
        after_unattended[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("idle_timeout")),
        "labels={:?}",
        after_unattended[0].labels
    );

    // 4. DefaultProviderFactory 7-slot credential_tag evicts cached provider on token rotation.
    let factory = DefaultProviderFactory::with_test_overrides(None, None, Some(worker_elf), None);
    let rig_cfg = RigConfig {
        name: "m".into(),
        provider: RigProviderConfig::Modal {
            app: Some("offrig-test".into()),
            modal_environment: Some("main".into()),
            profile: None,
            server_url: Some(server.base_url.clone()),
            token_id: Some(SecretSource::Env {
                var: "MODAL_TOKEN_ID".into(),
            }),
            token_secret: Some(SecretSource::Env {
                var: "MODAL_TOKEN_SECRET".into(),
            }),
            runtime: ModalRuntime::Gvisor,
            gpu: Vec::new(),
            regions: Vec::new(),
            arch: Some(TargetArch::X86_64),
            snapshot_ttl_days: None,
        },
        allow_host_docker: false,
        idle_minutes: Some(5),
        hold_cap_minutes: None,
    };
    let env_v1 = ProviderRuntimeEnv {
        modal_token_id: Some(SecretValue::new("ak-3".into())),
        modal_token_secret: Some(SecretValue::new("as-3".into())),
        ..ProviderRuntimeEnv::default()
    };
    let env_v2 = ProviderRuntimeEnv {
        modal_token_id: Some(SecretValue::new("ak-3".into())),
        modal_token_secret: Some(SecretValue::new("as-ROTATED".into())),
        ..ProviderRuntimeEnv::default()
    };
    let p1 = factory.provider_for_rig(&rig_cfg, &env_v1).await.unwrap();
    let p1_same = factory.provider_for_rig(&rig_cfg, &env_v1).await.unwrap();
    assert!(Arc::ptr_eq(&p1, &p1_same));
    let p2 = factory.provider_for_rig(&rig_cfg, &env_v2).await.unwrap();
    assert!(
        !Arc::ptr_eq(&p1, &p2),
        "rotating modal_token_secret must evict cached provider"
    );

    // 5. `offrig rig add --provider modal`, `rig doctor` (zero `ssh` needed, ~/.modal.toml fallback).
    let cfg_path = tmp.path.join("config.toml");
    let modal_toml = tmp.path.join("modal.toml");
    fs::write(
        &modal_toml,
        format!(
            "[work]\ntoken_id = \"ak-3\"\ntoken_secret = \"as-3\"\nserver_url = \"{}\"\nenvironment = \"main\"\nactive = true\n",
            server.base_url
        ),
    )
    .unwrap();
    let toml_runtime = ProviderRuntimeEnv {
        modal_config_path_env: Some(modal_toml.to_string_lossy().into_owned()),
        ..ProviderRuntimeEnv::default()
    };
    let add_out = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "modal1".into(),
            provider: RigProviderArg::Modal,
            idle_minutes: Some(5),
            app: Some("offrig-test".into()),
            modal_environment: Some("main".into()),
            profile: Some("work".into()),
            server_url: Some(server.base_url.clone()),
            runtime: Some("gvisor".into()),
            gpu: vec!["L4".into()],
            region: vec!["us-east".into()],
            arch: Some("x86_64".into()),
            snapshot_ttl_days: Some(30),
            default: true,
            ..RigAddArgs::default()
        })),
        &cfg_path,
        &toml_runtime,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert_eq!(add_out.exit_code, 0, "add={}", add_out.output);
    assert!(add_out.output.contains("Probed modal"));
    let persisted = fs::read_to_string(&cfg_path).unwrap();
    assert!(!persisted.contains("ak-3") && !persisted.contains("as-3"));

    let doc_out = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("modal1".into()),
            json: true,
        },
        &cfg_path,
        &toml_runtime,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert_eq!(doc_out.exit_code, 0, "doctor={}", doc_out.output);
    let doc_v: serde_json::Value = serde_json::from_str(&doc_out.output).unwrap();
    assert_eq!(doc_v["ok"], true);
    let checks = doc_v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 10);
    let docker_chk = checks.iter().find(|c| c["id"] == "docker_modes").unwrap();
    assert!(
        docker_chk["detail"].as_str().unwrap().contains("gvisor"),
        "docker_chk={docker_chk}"
    );
    assert!(
        docker_chk["hint"]
            .as_str()
            .unwrap()
            .contains("runtime = \"vm\""),
        "docker_chk={docker_chk}"
    );
}

#[tokio::test]
async fn modal_regression_image_delete_prefix_stdin_write_at_close_cache_eviction_and_fail_closed()
{
    let tmp = TempDir::new("regress");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-reg", "as-reg").await;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    // 1. Base snapshot list populates `created_at`, and `delete_snapshot` prefixes `<env>/` on `ImageNameDelete`.
    let base_unused = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "aaaa1111bbbb2222".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let snaps = prov
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(
        snaps[0].created_at.as_deref(),
        Some("2023-11-14T22:15:23Z"),
        "list_snapshots must decode ImageListTagsItem timestamps"
    );
    prov.delete_snapshot(&base_unused.id).await.unwrap();
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.image_name_deletes
                .iter()
                .any(|t| t == &format!("main/{}", base_unused.tag)),
            "ImageNameDelete must prefix `<env>/`: {:?}",
            g.image_name_deletes
        );
    }

    // 2. Write-at-close race on frame #1 of `TaskExecStdinWriteStream` recovers immediately without deadlocking!
    let wt_dir = tmp.path.join("repo");
    fs::create_dir_all(&wt_dir).unwrap();
    fs::write(wt_dir.join("seed.txt"), "frame-1-drop-test\n").unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    cfg.rigs.insert(
        "modal-test".into(),
        RigConfig {
            name: "modal-test".into(),
            provider: RigProviderConfig::Modal {
                app: Some("offrig-test".into()),
                modal_environment: Some("main".into()),
                profile: None,
                server_url: Some(server.base_url.clone()),
                token_id: None,
                token_secret: None,
                runtime: ModalRuntime::Gvisor,
                gpu: Vec::new(),
                regions: Vec::new(),
                arch: Some(TargetArch::X86_64),
                snapshot_ttl_days: None,
            },
            allow_host_docker: false,
            idle_minutes: Some(5),
            hold_cap_minutes: Some(60),
        },
    );
    cfg.default_rig = Some("modal-test".into());

    let run_args = RunArgs {
        rig: Some("modal-test".into()),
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

    // Inject DeadlineExceeded on the VERY FIRST stdin frame (frame #1 = yamux handshake)!
    server
        .state
        .lock()
        .unwrap()
        .inject_stdin_idle_deadline_after = Some(1);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_with_provider_and_config(
            &prov,
            &cfg,
            &layout,
            &run_args,
            &[
                "/bin/sh".into(),
                "-c".into(),
                "cat seed.txt > out.txt".into(),
            ],
            io_cfg,
            false,
        ),
    )
    .await
    .expect("frame-1 write-at-close DeadlineExceeded must NOT deadlock")
    .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        fs::read_to_string(wt_dir.join("out.txt")).unwrap(),
        "frame-1-drop-test\n"
    );
    assert!(
        server.state.lock().unwrap().stdin_status_calls >= 1,
        "expected TaskExecStdinStatus query on frame-1 drop"
    );

    let sbs = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sbs.len(), 1);
    let sb_id = sbs[0].id.clone();

    // 3. Fail-closed secret-scan on exit 0 with corrupt or non-clean JSON.
    server.state.lock().unwrap().secret_scan_raw_override = Some((0, b"not valid json".to_vec()));
    let corrupt_err = prov.stop_sandbox(&sb_id).await.unwrap_err().to_string();
    assert!(
        corrupt_err.contains("unparseable JSON"),
        "expected fail-closed corrupt JSON error: {corrupt_err}"
    );
    server.state.lock().unwrap().secret_scan_raw_override =
        Some((0, br#"{"clean":false,"matches":[]}"#.to_vec()));
    let nonclean_err = prov.stop_sandbox(&sb_id).await.unwrap_err().to_string();
    assert!(
        nonclean_err.contains("non-clean"),
        "expected fail-closed non-clean error: {nonclean_err}"
    );
    server.state.lock().unwrap().secret_scan_raw_override = None;

    // 4. Unattended exit on a warm `ModalProvider`: `stop_sandbox_on_idle` recovers cleanly
    //    WITHOUT any intervening `list_sandboxes`, updates catalog + sticky warning!
    {
        let mut g = server.state.lock().unwrap();
        let live = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == sb_id.0 && s.running)
            .unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_IDLE_TIMEOUT;
    }
    prov.stop_sandbox_on_idle(&sb_id).await.unwrap();
    let after_idle = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_idle[0].state, SandboxState::Stopped);
    assert!(
        after_idle[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("idle_timeout")),
        "expected sticky idle_timeout warning: {:?}",
        after_idle[0].labels
    );

    // 5. Warm `start_sandbox` after an unattended exit (ZERO intervening `list_sandboxes`)
    //    must detect the dead Sandbox and launch a brand-new live Sandbox!
    prov.start_sandbox(&sb_id).await.unwrap();
    let creates_before = server.state.lock().unwrap().v2_creates.len();
    {
        let mut g = server.state.lock().unwrap();
        let live = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == sb_id.0 && s.running)
            .unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_PREEMPTED;
    }
    // Directly call `start_sandbox` without calling `list_sandboxes` first!
    prov.start_sandbox(&sb_id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().v2_creates.len(),
        creates_before + 1,
        "start_sandbox must not trust stale live_cache after unattended exit"
    );

    // 6. `delete_sandbox` propagates non-NotFound `SandboxTerminate` errors BEFORE removing catalog.
    server.state.lock().unwrap().fail_sandbox_terminate_once = true;
    assert!(prov.delete_sandbox(&sb_id).await.is_err());
    assert_eq!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()
            .len(),
        1,
        "catalog record must remain intact when SandboxTerminate fails"
    );
    prov.delete_sandbox(&sb_id).await.unwrap();
    assert!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
}

struct ModalConformanceFixture {
    _tmp: TempDir,
    _server: MockModalServer,
    provider: ModalProvider,
}

#[async_trait::async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture for ModalConformanceFixture {
    type Provider = ModalProvider;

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
        vec![
            (
                "unsupported_aarch64",
                self.base_snapshot_spec(env_hash, TargetArch::Aarch64),
            ),
            (
                "unsupported_disk_mib",
                BaseSnapshotSpec {
                    arch: TargetArch::X86_64,
                    env_hash: env_hash.to_string(),
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                    },
                    force_rebuild: false,
                    no_cache: false,
                    resources: ResourceSpec {
                        cpu: None,
                        memory_mib: None,
                        disk_mib: Some(1024),
                    },
                },
            ),
        ]
    }

    fn invalid_saved_snapshot_names(&self) -> &'static [&'static str] {
        &[
            "-leading-hyphen",
            "bad..dots",
            "bad/slash",
            "this-modal-saved-snapshot-name-is-way-too-long-for-the-sixty-four-char-cap",
        ]
    }
}

#[tokio::test]
async fn modal_provider_conformance_suite() {
    let tmp = TempDir::new("conformance");
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let token_id = "ak-conformance-id";
    let token_secret = "as-conformance-secret";
    let server = MockModalServer::start(&tmp.path, token_id, token_secret).await;
    let provider = ModalProvider::new(ModalProviderConfig {
        rig_name: "modal-cf".to_string(),
        app: "offrig-cf".to_string(),
        modal_environment: Some("main".to_string()),
        server_url: server.base_url.clone(),
        token_id: SecretValue::new(token_id.to_string()),
        token_secret: SecretValue::new(token_secret.to_string()),
        token_id_descriptor: "env:MODAL_TOKEN_ID".to_string(),
        token_secret_descriptor: "env:MODAL_TOKEN_SECRET".to_string(),
        runtime: ModalRuntime::default(),
        gpu: Vec::new(),
        regions: Vec::new(),
        arch: TargetArch::X86_64,
        snapshot_ttl_days: None,
        idle_minutes: Some(DEFAULT_MODAL_IDLE_MINUTES),
        hold_cap_minutes: Some(60),
        worker_bin: Some(fake_elf),
    })
    .unwrap();
    let fixture = ModalConformanceFixture {
        _tmp: tmp,
        _server: server,
        provider,
    };
    crate::common::provider_conformance::run_provider_conformance_suite::<ModalProvider, _>(
        &fixture,
    )
    .await;
}

async fn connect_mock_tcr_sink(
    server: &MockModalServer,
    token_id: &str,
    token_secret: &str,
) -> (TcrWorkerStream, String) {
    let control = Arc::new(
        ModalControlClient::new(
            server.base_url.clone(),
            SecretValue::new(token_id.to_string()),
            SecretValue::new(token_secret.to_string()),
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    );
    let jwt = server.state.lock().unwrap().active_jwt.clone();
    let tcr = TcrClient::connect(
        &server.base_url,
        jwt,
        "sb-tcr-stdin-test".to_string(),
        "ta-tcr-stdin-test".to_string(),
        control,
    )
    .await
    .unwrap();
    let duplex = match tcr
        .open_worker_duplex(
            vec!["__mock_tcr_stdin_sink__".to_string()],
            b"OFFRIG_STREAM_GO\n",
            TcrStdinMode::Stream,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap()
    {
        WorkerDuplexOutcome::Ready(stream) => stream,
        WorkerDuplexOutcome::ExitedBeforeReady { exit_code, stderr } => {
            panic!("mock TCR stdin sink exited before ready ({exit_code}): {stderr}");
        }
    };
    let exec_id = server
        .state
        .lock()
        .unwrap()
        .last_sink_exec_id
        .clone()
        .expect("sink exec_id recorded");
    (duplex, exec_id)
}

async fn wait_for_mock_state<F>(state: &Arc<Mutex<MockModalState>>, label: &str, mut pred: F)
where
    F: FnMut(&MockModalState) -> bool,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if pred(&state.lock().unwrap()) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for mock Modal state: {label}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn modal_tcr_stdin_idle_close_lazy_reopen_delivers_new_bytes_once_in_order() {
    let tmp = TempDir::new("tcr-idle-reopen");
    let server = MockModalServer::start(&tmp.path, "ak-tcr-idle", "as-tcr-idle").await;
    let (mut duplex, exec_id) = connect_mock_tcr_sink(&server, "ak-tcr-idle", "as-tcr-idle").await;

    let first = b"alpha-first-frame|";
    duplex.write_all(first).await.unwrap();
    duplex.flush().await.unwrap();
    wait_for_mock_state(&server.state, "first frame received", |g| {
        g.execs
            .get(&exec_id)
            .is_some_and(|e| e.stdin_bytes_written == first.len() as u64)
    })
    .await;

    // Simulate Modal's 120-second idle `DeadlineExceeded` while no writes are in flight.
    {
        let mut g = server.state.lock().unwrap();
        let exec = g.execs.get_mut(&exec_id).unwrap();
        assert_eq!(exec.stdin_stream_opens, vec![0]);
        exec.idle_close_pending = true;
        exec.stdin_idle_notify.notify_one();
    }

    // Client queries TaskExecStdinStatus and stays IdleClosed without eagerly reopening.
    wait_for_mock_state(&server.state, "idle-close status check", |g| {
        g.stdin_status_calls == 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    {
        let g = server.state.lock().unwrap();
        let exec = g.execs.get(&exec_id).unwrap();
        assert_eq!(
            exec.stdin_stream_opens,
            vec![0],
            "stream must stay IdleClosed without eagerly reopening while idle"
        );
    }

    // New local bytes arriving while IdleClosed lazily reopen at offset 18 and deliver once.
    let second = b"beta-after-idle-close";
    duplex.write_all(second).await.unwrap();
    duplex.flush().await.unwrap();
    let expected: Vec<u8> = [first.as_slice(), second.as_slice()].concat();
    wait_for_mock_state(&server.state, "post-idle frame received", |g| {
        g.execs
            .get(&exec_id)
            .is_some_and(|e| e.stdin_received.len() == expected.len())
    })
    .await;

    {
        let g = server.state.lock().unwrap();
        let exec = g.execs.get(&exec_id).unwrap();
        assert_eq!(g.stdin_status_calls, 2);
        assert_eq!(exec.stdin_stream_opens, vec![0, first.len() as u64]);
        assert_eq!(exec.stdin_received, expected);
    }

    duplex.shutdown().await.unwrap();
    wait_for_mock_state(&server.state, "clean EOF after lazy reopen", |g| {
        g.execs.get(&exec_id).is_some_and(|e| e.stdin_closed)
    })
    .await;
    let g = server.state.lock().unwrap();
    let exec = g.execs.get(&exec_id).unwrap();
    assert_eq!(exec.stdin_end_frames, 1);
    assert_eq!(exec.stdin_received, expected);
}

#[tokio::test]
async fn modal_tcr_stdin_mid_stream_drop_performs_exact_partial_replay() {
    let tmp = TempDir::new("tcr-partial-replay");
    let server = MockModalServer::start(&tmp.path, "ak-tcr-partial", "as-tcr-partial").await;
    // Accept only the first 73 bytes of write #1, then drop with DeadlineExceeded.
    server.state.lock().unwrap().inject_stdin_partial_ack_drop = Some((1, 73));

    let (mut duplex, exec_id) =
        connect_mock_tcr_sink(&server, "ak-tcr-partial", "as-tcr-partial").await;

    let payload: Vec<u8> = (0u8..=255).collect();
    duplex.write_all(&payload).await.unwrap();
    duplex.flush().await.unwrap();

    wait_for_mock_state(&server.state, "partial replay completed", |g| {
        g.execs
            .get(&exec_id)
            .is_some_and(|e| e.stdin_received.len() == payload.len())
    })
    .await;

    {
        let g = server.state.lock().unwrap();
        let exec = g.execs.get(&exec_id).unwrap();
        assert!(g.stdin_status_calls >= 1);
        assert_eq!(exec.stdin_stream_opens, vec![0, 73]);
        assert_eq!(exec.stdin_received, payload);
    }

    duplex.shutdown().await.unwrap();
    wait_for_mock_state(&server.state, "clean EOF after partial replay", |g| {
        g.execs.get(&exec_id).is_some_and(|e| e.stdin_closed)
    })
    .await;
    assert_eq!(
        server.state.lock().unwrap().execs[&exec_id].stdin_end_frames,
        1
    );
}

#[tokio::test]
async fn modal_tcr_stdin_replay_buffer_exhaustion_fails_deterministically() {
    let tmp = TempDir::new("tcr-replay-exhausted");
    let server = MockModalServer::start(&tmp.path, "ak-tcr-exhaust", "as-tcr-exhaust").await;
    // Exceed the 1 MiB replay ring (1 MiB + 128 KiB) while server reports offset 0, then drop.
    let overflow_bytes = 1024 * 1024 + 128 * 1024;
    server
        .state
        .lock()
        .unwrap()
        .inject_stdin_stall_drop_after_bytes = Some(overflow_bytes);

    let (mut duplex, exec_id) =
        connect_mock_tcr_sink(&server, "ak-tcr-exhaust", "as-tcr-exhaust").await;

    let payload = vec![0x5Au8; overflow_bytes];
    if let Err(err) = duplex.write_all(&payload).await {
        assert!(
            err.to_string().contains("STDIN_REPLAY_RING_BYTES"),
            "write error must surface STDIN_REPLAY_RING_BYTES, got: {err}"
        );
    } else {
        let _ = duplex.flush().await;
    }

    // Terminal ReplayBufferExhausted tears down the bridge and surfaces the actionable
    // STDIN_REPLAY_RING_BYTES error instead of silent EOF (`Ok(0)`).
    let mut read_buf = [0u8; 64];
    let read_err = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        duplex.read(&mut read_buf),
    )
    .await
    .expect("replay-buffer exhaustion must terminate bridge promptly")
    .expect_err("expected terminal stdin error on bridge read, not silent EOF");
    assert!(
        read_err.to_string().contains("STDIN_REPLAY_RING_BYTES"),
        "read error must surface STDIN_REPLAY_RING_BYTES, got: {read_err}"
    );

    let write_err = duplex
        .write_all(b"post-exhaustion")
        .await
        .expect_err("expected terminal stdin error on subsequent write");
    assert!(
        write_err.to_string().contains("STDIN_REPLAY_RING_BYTES"),
        "subsequent write error must surface STDIN_REPLAY_RING_BYTES, got: {write_err}"
    );

    let g = server.state.lock().unwrap();
    let exec = g.execs.get(&exec_id).unwrap();
    assert_eq!(g.stdin_status_calls, 1);
    assert_eq!(
        exec.stdin_stream_opens,
        vec![0],
        "must not reopen stream when server offset is behind replay_base"
    );
}

#[tokio::test]
async fn modal_tcr_stdin_clean_eof_teardown_from_active_and_idle_closed() {
    let tmp = TempDir::new("tcr-clean-eof");
    let server = MockModalServer::start(&tmp.path, "ak-tcr-eof", "as-tcr-eof").await;

    // 1. Clean EOF directly from Active state sends End on the open stream without reopening.
    let (mut active_duplex, active_exec_id) =
        connect_mock_tcr_sink(&server, "ak-tcr-eof", "as-tcr-eof").await;
    let active_payload = b"active-eof-payload";
    active_duplex.write_all(active_payload).await.unwrap();
    active_duplex.flush().await.unwrap();
    wait_for_mock_state(&server.state, "active payload written", |g| {
        g.execs
            .get(&active_exec_id)
            .is_some_and(|e| e.stdin_bytes_written == active_payload.len() as u64)
    })
    .await;
    active_duplex.shutdown().await.unwrap();
    wait_for_mock_state(&server.state, "active EOF closed", |g| {
        g.execs.get(&active_exec_id).is_some_and(|e| e.stdin_closed)
    })
    .await;
    {
        let g = server.state.lock().unwrap();
        let exec = g.execs.get(&active_exec_id).unwrap();
        assert_eq!(g.stdin_status_calls, 0);
        assert_eq!(exec.stdin_stream_opens, vec![0]);
        assert_eq!(exec.stdin_end_frames, 1);
        assert_eq!(exec.stdin_received, active_payload);
    }

    // 2. Clean EOF while IdleClosed queries status, reopens at exact offset, and sends End.
    let (mut idle_duplex, idle_exec_id) =
        connect_mock_tcr_sink(&server, "ak-tcr-eof", "as-tcr-eof").await;
    let idle_payload = b"idle-eof-payload";
    idle_duplex.write_all(idle_payload).await.unwrap();
    idle_duplex.flush().await.unwrap();
    wait_for_mock_state(&server.state, "idle payload written", |g| {
        g.execs
            .get(&idle_exec_id)
            .is_some_and(|e| e.stdin_bytes_written == idle_payload.len() as u64)
    })
    .await;
    {
        let mut g = server.state.lock().unwrap();
        let exec = g.execs.get_mut(&idle_exec_id).unwrap();
        exec.idle_close_pending = true;
        exec.stdin_idle_notify.notify_one();
    }
    wait_for_mock_state(&server.state, "idle EOF stream entered IdleClosed", |g| {
        g.stdin_status_calls == 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert_eq!(
        server.state.lock().unwrap().execs[&idle_exec_id].stdin_stream_opens,
        vec![0]
    );

    idle_duplex.shutdown().await.unwrap();
    wait_for_mock_state(&server.state, "idle EOF closed", |g| {
        g.execs.get(&idle_exec_id).is_some_and(|e| e.stdin_closed)
    })
    .await;
    let g = server.state.lock().unwrap();
    let exec = g.execs.get(&idle_exec_id).unwrap();
    assert_eq!(g.stdin_status_calls, 2);
    assert_eq!(exec.stdin_stream_opens, vec![0, idle_payload.len() as u64]);
    assert_eq!(exec.stdin_end_frames, 1);
    assert_eq!(exec.stdin_received, idle_payload);
}

#[tokio::test]
async fn modal_unattended_exit_reconciles_uniformly_across_lifecycle_operations() {
    let tmp = TempDir::new("unattended-reconcile");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-uexit", "as-uexit").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "u111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let make_req = |wt: &str| CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: base.clone(),
        worktree_hash: wt.into(),
        worktree_path: format!("/repo/{wt}"),
        repo_id: "github-acme-uexit".into(),
        repo_slug: "acme-uexit".into(),
        lock_hash: "lock111122223333".into(),
        resources: ResourceSpec {
            cpu: Some(2),
            memory_mib: Some(2048),
            disk_mib: None,
        },
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: false,
        runtime_policy: None,
    };

    // 1. Unattended exit observed directly by `resize_sandbox` (no intervening list)
    //    must reconcile catalog to Stopped, persist sticky unattended-exit warning,
    //    and apply the requested resource update cleanly.
    let sb_resize = prov
        .create_sandbox(&make_req("aaaa1111bbbb2222"))
        .await
        .unwrap();
    {
        let mut g = server.state.lock().unwrap();
        let live = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == sb_resize.id.0 && s.running)
            .unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_MEMORY_LIMIT;
    }
    let resized = prov
        .resize_sandbox(
            &sb_resize.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(resized.state, SandboxState::Stopped);
    assert_eq!(resized.resources.cpu, Some(4));
    assert_eq!(resized.resources.memory_mib, Some(4096));
    assert!(
        resized
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("OOM") || w.contains("memory")),
        "resize on unattended-exited Sandbox must preserve sticky OOM warning: {:?}",
        resized.labels
    );

    // 2. Unattended exit observed directly by `start_sandbox` whose launch fails
    //    (expired/missing image) must heal the dead catalog record from `running` to
    //    `stopped` with the sticky unattended-exit warning so catalog stays consistent.
    let sb_start_fail = prov
        .create_sandbox(&make_req("cccc3333dddd4444"))
        .await
        .unwrap();
    {
        let mut g = server.state.lock().unwrap();
        let live = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == sb_start_fail.id.0 && s.running)
            .unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_PREEMPTED;
    }
    let saved_img = server.state.lock().unwrap().images.remove(&base.id.0);
    let start_err = prov.start_sandbox(&sb_start_fail.id).await.unwrap_err();
    assert!(
        start_err.to_string().contains("offrig sandbox reset"),
        "expected reset hint: {start_err}"
    );
    // Inspect persisted catalog JSON directly (before calling list_sandboxes!) to prove
    // `start_sandbox` itself healed the catalog instead of leaving `state: "running"`.
    {
        let g = server.state.lock().unwrap();
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb_start_fail.id.0))
            .expect("catalog file exists");
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            json["state"], "stopped",
            "failed start after unattended exit must heal catalog to stopped: {json}"
        );
        assert!(
            json["modal_sandbox_id"].is_null(),
            "dead modal_sandbox_id must be cleared: {json}"
        );
        assert!(
            json["last_stop_warning"]
                .as_str()
                .is_some_and(|w| w.contains("preempted")),
            "expected preempted sticky warning: {json}"
        );
    }
    if let Some(status) = saved_img {
        server
            .state
            .lock()
            .unwrap()
            .images
            .insert(base.id.0, status);
    }

    // 3. Explicit `stop_sandbox` on an unattended-exited Sandbox reconciles idempotently.
    prov.start_sandbox(&sb_start_fail.id).await.unwrap();
    {
        let mut g = server.state.lock().unwrap();
        let live = g
            .sandboxes
            .values_mut()
            .find(|s| s.name == sb_start_fail.id.0 && s.running)
            .unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_TIMEOUT;
    }
    prov.stop_sandbox(&sb_start_fail.id).await.unwrap();
    let listed = prov
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some("cccc3333dddd4444".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, SandboxState::Stopped);
    assert!(
        listed[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("24-hour")),
        "expected 24-hour timeout sticky warning: {:?}",
        listed[0].labels
    );

    // 4. `delete_sandbox` cleans up unattended-exited catalog record cleanly.
    prov.delete_sandbox(&sb_resize.id).await.unwrap();
    prov.delete_sandbox(&sb_start_fail.id).await.unwrap();
    assert!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn modal_cold_never_bootstrapped_stop_and_idle_stop_skip_scan_and_snapshot() {
    let tmp = TempDir::new("cold-stop");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-cold", "as-cold").await;
    // Cold bootstrap enabled: fresh Sandboxes start unbootstrapped (no exec-supervisor.sh).
    server.state.lock().unwrap().cold_bootstrap_enabled = true;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "c111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base,
            worktree_hash: "cold111122223333".into(),
            worktree_path: "/repo/cold-wt".into(),
            repo_id: "github-acme-cold".into(),
            repo_slug: "acme-cold".into(),
            lock_hash: "lockcold11112222".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Even with a simulated secret leak configured, cold-never-bootstrapped automated idle
    // stop must skip both secret-scan and snapshot, terminate cleanly, and emit NO warning.
    server.state.lock().unwrap().secret_scan_leak = Some(".env.should_not_scan".into());
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.secret_scan_calls, 0,
            "cold idle stop must skip secret-scan"
        );
        assert!(
            g.snapshot_requests.is_empty(),
            "cold idle stop must skip snapshot"
        );
    }
    let after_idle = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_idle[0].state, SandboxState::Stopped);
    assert!(
        !after_idle[0].labels.contains_key(LBL_LAST_STOP_WARNING),
        "cold stop must not record a sticky warning: {:?}",
        after_idle[0].labels
    );

    // Restart -> still cold-never-bootstrapped -> explicit `stop_sandbox` also skips scan/snapshot.
    prov.start_sandbox(&sb.id).await.unwrap();
    prov.stop_sandbox(&sb.id).await.unwrap();
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.secret_scan_calls, 0,
            "cold explicit stop must skip secret-scan"
        );
        assert!(
            g.snapshot_requests.is_empty(),
            "cold explicit stop must skip snapshot"
        );
    }

    // Restart -> perform cold Worker/supervisor bootstrap handoff via `open_worker_stream` ->
    // now stop MUST run secret-scan (blocking fail-closed on leak) and snapshot when clean!
    prov.start_sandbox(&sb.id).await.unwrap();
    let stream = prov.open_worker_stream(&sb.id).await.unwrap();
    drop(stream);

    let leak_err = prov.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        leak_err.to_string().contains("SecretScan"),
        "post-bootstrap stop must run secret-scan: {leak_err}"
    );
    assert!(server.state.lock().unwrap().secret_scan_calls >= 1);

    server.state.lock().unwrap().secret_scan_leak = None;
    prov.stop_sandbox(&sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().snapshot_requests.len(),
        1,
        "post-bootstrap clean stop must capture Layer-2 snapshot"
    );
}

#[tokio::test]
async fn modal_mid_snapshot_activity_abort_and_idle_snapshot_failure_bounds_billing() {
    let tmp = TempDir::new("idle-snapshot-fail");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-midsnap", "as-midsnap").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "m111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base,
            worktree_hash: "mid1111222233334".into(),
            worktree_path: "/repo/mid-wt".into(),
            repo_id: "github-acme-mid".into(),
            repo_slug: "acme-mid".into(),
            lock_hash: "lockmid111122223".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // 1. Mid-snapshot supervisor restart (`started_marker_ns` changed during snapshot)
    //    must discard the newly captured image and leave the Sandbox running!
    server.state.lock().unwrap().simulate_mid_snapshot_restart = true;
    let imgs_before = server.state.lock().unwrap().images.len();
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().images.len(),
        imgs_before,
        "discarded mid-snapshot image must be deleted on supervisor restart"
    );
    assert_eq!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()[0]
            .state,
        SandboxState::Running
    );
    server.state.lock().unwrap().simulate_mid_snapshot_restart = false;

    // 2. Active holds (`active_runs > 0`) before snapshot abort automated idle stop cleanly
    //    without even running secret-scan or snapshot.
    server.state.lock().unwrap().simulate_active_holds = 1;
    let scans_before = server.state.lock().unwrap().secret_scan_calls;
    let snaps_before = server.state.lock().unwrap().snapshot_requests.len();
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    assert_eq!(server.state.lock().unwrap().secret_scan_calls, scans_before);
    assert_eq!(
        server.state.lock().unwrap().snapshot_requests.len(),
        snaps_before
    );
    server.state.lock().unwrap().simulate_active_holds = 0;

    // 3. Snapshot capture failure on EXPLICIT stop fails closed and keeps Sandbox running!
    server.state.lock().unwrap().fail_snapshot_filesystem_once = true;
    let explicit_err = prov.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        explicit_err.to_string().contains("TaskSnapshotFilesystem"),
        "expected snapshot error on explicit stop: {explicit_err}"
    );
    assert_eq!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()[0]
            .state,
        SandboxState::Running,
        "explicit stop must keep Sandbox running when snapshot fails"
    );

    // 4. Snapshot capture failure on AUTOMATED IDLE stop fails closed on snapshot capture,
    //    records sticky `dev.offrig.last_stop_warning`, and STILL terminates compute!
    server.state.lock().unwrap().fail_snapshot_filesystem_once = true;
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    let after_idle_fail = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(
        after_idle_fail[0].state,
        SandboxState::Stopped,
        "automated idle stop must terminate compute on snapshot failure to bound billing"
    );
    assert!(
        after_idle_fail[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("snapshot") && w.contains("bound billing")),
        "expected sticky stop warning on idle snapshot failure: {:?}",
        after_idle_fail[0].labels
    );
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .sandboxes
            .values()
            .all(|s| !s.running),
        "no running Modal Sandbox may remain after idle stop snapshot failure"
    );
}

#[tokio::test]
async fn modal_mid_flight_failures_and_live_resize_execute_deterministic_rollback() {
    let tmp = TempDir::new("rollback");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-rb", "as-rb").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "r111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let create_req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: base.clone(),
        worktree_hash: "rb11112222333344".into(),
        worktree_path: "/repo/rb-wt".into(),
        repo_id: "github-acme-rb".into(),
        repo_slug: "acme-rb".into(),
        lock_hash: "lockrb1111222233".into(),
        resources: ResourceSpec {
            cpu: Some(2),
            memory_mib: Some(2048),
            disk_mib: None,
        },
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: false,
        runtime_policy: None,
    };

    // 1. Post-create `SandboxWaitUntilReady` failure inside `launch_modal_sandbox`
    //    must terminate the newly created Modal Sandbox (zero running orphans).
    server.state.lock().unwrap().fail_wait_until_ready_once = true;
    assert!(prov.create_sandbox(&create_req).await.is_err());
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "post-create SandboxWaitUntilReady failure must not leave an orphaned running Sandbox"
        );
        assert!(
            g.volume_files.is_empty(),
            "failed create must not persist catalog record"
        );
    }

    // 2. `create_sandbox` Volume catalog write failure terminates newly created Sandbox.
    server.state.lock().unwrap().fail_volume_put_once = true;
    assert!(prov.create_sandbox(&create_req).await.is_err());
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "create_sandbox catalog PUT failure must terminate newly created Sandbox"
        );
        assert!(g.volume_files.is_empty());
    }

    // Create cleanly now (cpu=2, memory_mib=2048).
    let sb = prov.create_sandbox(&create_req).await.unwrap();
    let initial_modal_id = sb.labels["dev.offrig.modal.sandbox_id"].clone();

    // 3. `stop_sandbox` `SandboxTerminate` failure after catalog write rolls back catalog
    //    to `running` pointing to the still-running Sandbox and cleans up the uncommitted
    //    Layer-2 snapshot image!
    let imgs_before_failed_stop = server.state.lock().unwrap().images.len();
    server.state.lock().unwrap().fail_sandbox_terminate_once = true;
    assert!(prov.stop_sandbox(&sb.id).await.is_err());
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.sandboxes[&initial_modal_id].running,
            "Sandbox must still be running after failed terminate"
        );
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            json["state"], "running",
            "failed SandboxTerminate must roll back catalog to running: {json}"
        );
        assert_eq!(
            json["modal_sandbox_id"].as_str(),
            Some(initial_modal_id.as_str()),
            "failed SandboxTerminate must restore modal_sandbox_id: {json}"
        );
        assert_eq!(
            g.images.len(),
            imgs_before_failed_stop,
            "uncommitted Layer-2 snapshot from rolled-back stop must be deleted"
        );
    }

    // 4. Clean stop + `start_sandbox` catalog PUT failure terminates newly launched Sandbox
    //    and leaves catalog cleanly `stopped`.
    prov.stop_sandbox(&sb.id).await.unwrap();
    server.state.lock().unwrap().fail_volume_put_once = true;
    assert!(prov.start_sandbox(&sb.id).await.is_err());
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "start_sandbox catalog PUT failure must terminate newly created Sandbox"
        );
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(json["state"], "stopped");
        assert!(json["modal_sandbox_id"].is_null());
    }

    // Start cleanly so Sandbox is running with cpu=2, memory_mib=2048.
    prov.start_sandbox(&sb.id).await.unwrap();

    // 5. Live `resize_sandbox` rollback when launching with new resources (`cpu=8` -> 8000 mCPU)
    //    fails: MUST relaunch Sandbox with previous resources (`cpu=2, memory_mib=2048`) from the
    //    captured Layer-2 snapshot and keep catalog + live compute consistent!
    server.state.lock().unwrap().fail_v2_create_on_milli_cpu = Some(8000);
    let resize_err = prov
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(8),
                memory_mib: Some(8192),
                disk_mib: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        resize_err.to_string().contains("rolled back"),
        "expected rollback diagnostic in error: {resize_err}"
    );
    server.state.lock().unwrap().fail_v2_create_on_milli_cpu = None;

    let after_rollback = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_rollback.len(), 1);
    assert_eq!(
        after_rollback[0].state,
        SandboxState::Running,
        "live resize rollback must restore running Sandbox"
    );
    assert_eq!(
        after_rollback[0].resources.cpu,
        Some(2),
        "live resize rollback must preserve previous CPU"
    );
    assert_eq!(
        after_rollback[0].resources.memory_mib,
        Some(2048),
        "live resize rollback must preserve previous memory_mib"
    );
    {
        let g = server.state.lock().unwrap();
        let running_sbs: Vec<_> = g.sandboxes.values().filter(|s| s.running).collect();
        assert_eq!(
            running_sbs.len(),
            1,
            "exactly 1 live Sandbox must exist after resize rollback"
        );
        assert_eq!(running_sbs[0].milli_cpu, 2000);
        assert_eq!(running_sbs[0].memory_mb, 2048);
    }

    // 6. Live `resize_sandbox` snapshot failure fails closed keeping original Sandbox running.
    server.state.lock().unwrap().fail_snapshot_filesystem_once = true;
    let pre_resize_id = after_rollback[0].labels["dev.offrig.modal.sandbox_id"].clone();
    assert!(
        prov.resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        )
        .await
        .is_err()
    );
    let after_snap_fail = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_snap_fail[0].state, SandboxState::Running);
    assert_eq!(
        after_snap_fail[0].labels["dev.offrig.modal.sandbox_id"], pre_resize_id,
        "snapshot failure during live resize must leave original Sandbox running untouched"
    );
    assert_eq!(after_snap_fail[0].resources.cpu, Some(2));

    // 7. Live `resize_sandbox` post-launch catalog PUT failure (armed to trigger right after
    //    the resized `SandboxCreateV2` succeeds) must terminate the newly launched resized
    //    Sandbox (zero running orphans) and leave catalog cleanly `stopped` with previous
    //    resources (`cpu=2, memory_mib=2048`) and the freshly captured Layer-2 snapshot intact!
    let pre_put_fail_img = after_snap_fail[0].image_id.clone().unwrap();
    server
        .state
        .lock()
        .unwrap()
        .arm_volume_put_failure_on_next_v2_create = true;
    assert!(
        prov.resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        )
        .await
        .is_err()
    );
    {
        let g = server.state.lock().unwrap();
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "post-launch resize catalog PUT failure must terminate newly launched resized Sandbox"
        );
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(json["state"], "stopped");
        assert!(json["modal_sandbox_id"].is_null());
        assert_eq!(
            json["resources"]["cpu"], 2,
            "failed resize catalog commit must keep previous CPU in stopped catalog: {json}"
        );
        assert_eq!(
            json["resources"]["memory_mib"], 2048,
            "failed resize catalog commit must keep previous memory_mib in stopped catalog: {json}"
        );
        assert_ne!(
            json["latest_image_id"].as_str(),
            Some(pre_put_fail_img.as_str()),
            "freshly captured Layer-2 snapshot from pre-resize stop must be preserved: {json}"
        );
    }

    // 8. Supervisor unreachable on running Sandbox: explicit stop fails closed keeping Sandbox
    //    alive, while automated idle stop records sticky warning and terminates to bound billing.
    prov.start_sandbox(&sb.id).await.unwrap();
    server.state.lock().unwrap().simulate_supervisor_unreachable = true;
    assert!(prov.stop_sandbox(&sb.id).await.is_err());
    assert_eq!(
        prov.list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()[0]
            .state,
        SandboxState::Running,
        "explicit stop must keep Sandbox running when supervisor is unreachable"
    );
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    server.state.lock().unwrap().simulate_supervisor_unreachable = false;
    let after_sup_unreach = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_sup_unreach[0].state, SandboxState::Stopped);
    assert!(
        after_sup_unreach[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("supervisor") && w.contains("bound billing")),
        "expected sticky supervisor-unreachable warning: {:?}",
        after_sup_unreach[0].labels
    );
}

#[tokio::test]
async fn modal_idle_post_snapshot_probe_failure_and_tcr_attach_failure_fail_closed_and_bound_billing()
 {
    let tmp = TempDir::new("idle-failclosed");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-fc", "as-fc").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "fc11222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base,
            worktree_hash: "fc11112222333344".into(),
            worktree_path: "/repo/fc-wt".into(),
            repo_id: "github-acme-fc".into(),
            repo_slug: "acme-fc".into(),
            lock_hash: "lockfc1111222233".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Establish a clean Layer-2 restore image first via an explicit stop + restart.
    prov.stop_sandbox(&sb.id).await.unwrap();
    let prior_layer2_img = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap()[0]
        .image_id
        .clone()
        .unwrap();
    prov.start_sandbox(&sb.id).await.unwrap();

    // 1a. Post-snapshot probe returns `SupervisorUnreachable` on automated idle stop:
    //     MUST discard/delete the unverified snapshot image, preserve `prior_layer2_img`,
    //     write sticky `dev.offrig.last_stop_warning`, and terminate compute to bound billing!
    server
        .state
        .lock()
        .unwrap()
        .simulate_post_snapshot_probe_unreachable = true;
    let imgs_before = server.state.lock().unwrap().images.len();
    let snaps_before = server.state.lock().unwrap().snapshot_requests.len();
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    server
        .state
        .lock()
        .unwrap()
        .simulate_post_snapshot_probe_unreachable = false;
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.snapshot_requests.len(),
            snaps_before + 1,
            "snapshot must have been taken before post-snapshot re-check failed"
        );
        assert_eq!(
            g.images.len(),
            imgs_before,
            "unverified post-snapshot image must be deleted"
        );
        assert!(
            g.images.contains_key(&prior_layer2_img),
            "prior Layer-2 restore handle must be preserved"
        );
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "compute must be terminated to bound billing"
        );
    }
    let after_unreach = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_unreach[0].state, SandboxState::Stopped);
    assert_eq!(
        after_unreach[0].image_id.as_deref(),
        Some(prior_layer2_img.as_str()),
        "catalog must keep prior Layer-2 restore handle when post-snapshot probe is unreachable"
    );
    assert!(
        after_unreach[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("post-snapshot") && w.contains("bound billing")),
        "expected post-snapshot verification warning: {:?}",
        after_unreach[0].labels
    );

    // 1b. Post-snapshot probe returns gRPC transport `Err` on automated idle stop:
    //     same fail-closed + billing-bound behavior!
    prov.start_sandbox(&sb.id).await.unwrap();
    server
        .state
        .lock()
        .unwrap()
        .simulate_post_snapshot_probe_rpc_err = true;
    let imgs_before = server.state.lock().unwrap().images.len();
    let snaps_before = server.state.lock().unwrap().snapshot_requests.len();
    prov.stop_sandbox_on_idle(&sb.id).await.unwrap();
    server
        .state
        .lock()
        .unwrap()
        .simulate_post_snapshot_probe_rpc_err = false;
    {
        let g = server.state.lock().unwrap();
        assert_eq!(g.snapshot_requests.len(), snaps_before + 1);
        assert_eq!(
            g.images.len(),
            imgs_before,
            "unverified post-snapshot image must be deleted on probe Err"
        );
        assert!(g.sandboxes.values().all(|s| !s.running));
    }
    let after_rpc_err = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_rpc_err[0].state, SandboxState::Stopped);
    assert_eq!(
        after_rpc_err[0].image_id.as_deref(),
        Some(prior_layer2_img.as_str())
    );
    assert!(
        after_rpc_err[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("post-snapshot") && w.contains("bound billing")),
        "expected post-snapshot probe Err warning: {:?}",
        after_rpc_err[0].labels
    );

    // 2. TCR attach (`ensure_live_session_for_record`) failure from a fresh provider with cold
    //    `live_cache`: explicit stop fails closed keeping Sandbox alive, while automated idle
    //    stop skips snapshot, records sticky warning, and terminates compute to bound billing!
    prov.start_sandbox(&sb.id).await.unwrap();
    let prov_cold = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);
    server.state.lock().unwrap().fail_get_command_router_access = true;

    let explicit_attach_err = prov_cold.stop_sandbox(&sb.id).await.unwrap_err();
    assert!(
        explicit_attach_err
            .to_string()
            .contains("get_command_router_access"),
        "explicit stop must propagate TCR attach error: {explicit_attach_err}"
    );
    assert_eq!(
        prov_cold
            .list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()[0]
            .state,
        SandboxState::Running,
        "explicit stop must keep Sandbox running when TCR attach fails"
    );

    let snaps_before = server.state.lock().unwrap().snapshot_requests.len();
    prov_cold.stop_sandbox_on_idle(&sb.id).await.unwrap();
    server.state.lock().unwrap().fail_get_command_router_access = false;
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.snapshot_requests.len(),
            snaps_before,
            "automated idle stop must skip snapshot when TCR attach fails"
        );
        assert!(
            g.sandboxes.values().all(|s| !s.running),
            "automated idle stop must terminate compute when TCR attach fails"
        );
    }
    let after_attach_fail = prov_cold
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after_attach_fail[0].state, SandboxState::Stopped);
    assert!(
        after_attach_fail[0]
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("supervisor") && w.contains("bound billing")),
        "expected sticky warning after idle TCR attach failure: {:?}",
        after_attach_fail[0].labels
    );
}

#[tokio::test]
async fn modal_live_resize_mid_stop_unattended_exit_and_stream_or_capture_reconcile_catalog() {
    let tmp = TempDir::new("resize-and-drift");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-rd", "as-rd").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf.clone());

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "rd11222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base.clone(),
            worktree_hash: "rd11112222333344".into(),
            worktree_path: "/repo/rd-wt".into(),
            repo_id: "github-acme-rd".into(),
            repo_slug: "acme-rd".into(),
            lock_hash: "lockrd1111222233".into(),
            resources: ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(2048),
                disk_mib: None,
            },
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // 1. Live `resize_sandbox` encountering `UnattendedExit` mid-stop (between initial
    //    `reconcile_sandbox` and `probe_supervisor_for_stop` inside `stop_sandbox_inner`):
    //    MUST NOT launch a new resized Sandbox, MUST preserve the unattended-exit sticky
    //    warning, and MUST persist the updated resources on the stopped catalog record!
    let creates_before = server.state.lock().unwrap().v2_creates.len();
    server
        .state
        .lock()
        .unwrap()
        .kill_sandbox_unattended_on_next_probe = Some(proto::TERMINATION_REASON_MEMORY_LIMIT);
    let resized = prov
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        resized.state,
        SandboxState::Stopped,
        "mid-resize UnattendedExit must leave Sandbox Stopped, not launch a resized one"
    );
    assert_eq!(resized.resources.cpu, Some(4));
    assert_eq!(resized.resources.memory_mib, Some(4096));
    assert!(
        resized
            .labels
            .get(LBL_LAST_STOP_WARNING)
            .is_some_and(|w| w.contains("memory limit") || w.contains("OOM")),
        "mid-resize UnattendedExit must preserve sticky OOM warning: {:?}",
        resized.labels
    );
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.v2_creates.len(),
            creates_before,
            "mid-resize UnattendedExit must NOT launch a new resized Sandbox"
        );
        assert!(g.sandboxes.values().all(|s| !s.running));
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(json["state"], "stopped");
        assert!(json["modal_sandbox_id"].is_null());
        assert_eq!(json["resources"]["cpu"], 4);
        assert_eq!(json["resources"]["memory_mib"], 4096);
        assert!(
            json["last_stop_warning"]
                .as_str()
                .is_some_and(|w| w.contains("memory limit") || w.contains("OOM")),
            "catalog must retain unattended-exit warning: {json}"
        );
    }

    // 2. `open_worker_stream` encountering unattended-exit drift (warm `live_cache`) MUST
    //    persist `Stopped` + cleared `modal_sandbox_id` + sticky warning to the Volume catalog
    //    BEFORE returning the `(now 'stopped')` error!
    prov.start_sandbox(&sb.id).await.unwrap();
    {
        let mut g = server.state.lock().unwrap();
        let live = g.sandboxes.values_mut().find(|s| s.running).unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_IDLE_TIMEOUT;
    }
    let stream_err = match prov.open_worker_stream(&sb.id).await {
        Ok(_) => panic!("expected open_worker_stream to fail on unattended exit"),
        Err(err) => err,
    };
    assert!(
        stream_err.to_string().contains("terminated unattended")
            && stream_err.to_string().contains("now `stopped`"),
        "unexpected open_worker_stream error: {stream_err}"
    );
    {
        let g = server.state.lock().unwrap();
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            json["state"], "stopped",
            "open_worker_stream must persist Stopped to Volume catalog on unattended exit: {json}"
        );
        assert!(json["modal_sandbox_id"].is_null());
        assert!(
            json["last_stop_warning"]
                .as_str()
                .is_some_and(|w| w.contains("idle_timeout")),
            "open_worker_stream must persist unattended-exit warning: {json}"
        );
    }

    // 3. `capture_snapshot` encountering unattended-exit drift (both warm cache and cold cache
    //    via a separate provider) MUST persist `Stopped` + sticky warning to the Volume catalog
    //    BEFORE returning the `(now 'stopped')` error!
    prov.start_sandbox(&sb.id).await.unwrap();
    {
        let mut g = server.state.lock().unwrap();
        let live = g.sandboxes.values_mut().find(|s| s.running).unwrap();
        live.running = false;
        live.termination_reason = proto::TERMINATION_REASON_PREEMPTED;
    }
    let prov_cold = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);
    let snap_meta = SnapshotMeta {
        kind: SnapshotKind::Saved,
        name: Some("unattended-check".into()),
        env_hash: base.env_hash.clone(),
        lock_hash: Some("lockrd1111222233".into()),
        repo: Some("github-acme-rd".into()),
        arch: TargetArch::X86_64,
        source_sandbox: Some(sb.id.0.clone()),
    };
    let capture_err = prov_cold
        .capture_snapshot(&sb.id, &snap_meta)
        .await
        .unwrap_err();
    assert!(
        capture_err.to_string().contains("terminated unattended")
            && capture_err.to_string().contains("now `stopped`"),
        "unexpected capture_snapshot error: {capture_err}"
    );
    {
        let g = server.state.lock().unwrap();
        let raw = g
            .volume_files
            .get(&format!("sandboxes/{}.json", sb.id.0))
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            json["state"], "stopped",
            "capture_snapshot must persist Stopped to Volume catalog on unattended exit: {json}"
        );
        assert!(json["modal_sandbox_id"].is_null());
        assert!(
            json["last_stop_warning"]
                .as_str()
                .is_some_and(|w| w.contains("preempted")),
            "capture_snapshot must persist unattended-exit warning: {json}"
        );
    }
}
