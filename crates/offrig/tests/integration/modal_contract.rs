//! Offline contract test suite for `ModalProvider`, pure-Rust `tonic 0.14` gRPC control plane,
//! Task Command Router (TCR) `BoxedStream` transport with 120s idle stdin resume, 3-layer
//! Named Image + Volume v2 catalog, unattended-exit reconciliation, mid-flight rollback, and
//! shared conformance (`#44`, `#39`, `ADR-0018`).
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
use offrig::cli::RunArgs;
use offrig::config::{
    DEFAULT_MODAL_IDLE_MINUTES, DockerMode, ModalRuntime, ResolvedConfig, RigConfig,
    RigProviderConfig,
};
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::modal::client::{
    ModalControlClient, TcrClient, TcrStdinMode, WorkerDuplexOutcome,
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
    BaseSnapshotBuild, BaseSnapshotSpec, CreateSandboxReq, LBL_LAST_STOP_WARNING, Provider,
    ProviderError, ResourceSpec, SandboxFilter, SandboxKind, SandboxState, SnapshotFilter,
    SnapshotKind, SnapshotMeta, TargetArch,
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
    hang_stdio_until_reset: bool,
    stdio_opened_tx: Option<mpsc::UnboundedSender<i32>>,
    stdio_reset_tx: Option<mpsc::UnboundedSender<i32>>,
    trailing_stdout_on_eof: Option<Vec<Vec<u8>>>,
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
    image_deletes: Vec<String>,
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
    fail_image_publish_once: bool,
    fail_unary_stdin_write_error: Option<(i32, String)>,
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
    inject_stdio_opened_tx: Option<mpsc::UnboundedSender<i32>>,
    inject_stdio_reset_tx: Option<mpsc::UnboundedSender<i32>>,
    inject_trailing_stdout_on_eof: Option<Vec<Vec<u8>>>,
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
            image_deletes: Vec::new(),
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
            fail_image_publish_once: false,
            fail_unary_stdin_write_error: None,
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
            inject_stdio_opened_tx: None,
            inject_stdio_reset_tx: None,
            inject_trailing_stdout_on_eof: None,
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
            let fail_once = {
                let mut g = state.lock().unwrap();
                if g.fail_image_publish_once {
                    g.fail_image_publish_once = false;
                    true
                } else {
                    g.named_images.insert(req.tag.clone(), req.image_id.clone());
                    g.images.insert(req.image_id.clone(), "published".into());
                    false
                }
            };
            if fail_once {
                let _ = send_grpc_err(&mut respond, 13, "injected ImagePublish failure");
            } else {
                let _ = send_grpc_ok(
                    &mut respond,
                    &ImagePublishResponse {
                        image_id: req.image_id,
                        revision_id: "rev-1".into(),
                    },
                );
            }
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
                g.image_deletes.push(req.image_id.clone());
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
            let (err_override, trailing_task) = {
                let mut g = state.lock().unwrap();
                if let Some((code, msg)) = g.fail_unary_stdin_write_error.clone() {
                    (Some((code, msg)), None)
                } else {
                    let mut trailing = None;
                    if let Some(exec) = g.execs.get_mut(&req.exec_id) {
                        if let Some(ref tx) = exec.stdin_tx
                            && !req.data.is_empty()
                        {
                            let _ = tx.send(req.data.clone());
                        }
                        exec.stdin_received.extend_from_slice(&req.data);
                        exec.stdin_bytes_written = req.offset + req.data.len() as u64;
                        if req.eof {
                            exec.stdin_closed = true;
                            exec.stdin_tx = None;
                            if let (Some(chunks), Some(out_tx)) = (
                                exec.trailing_stdout_on_eof.take(),
                                exec._stdout_keepalive.take(),
                            ) {
                                trailing = Some((chunks, out_tx));
                            }
                        }
                    }
                    (None, trailing)
                }
            };
            if let Some((chunks, out_tx)) = trailing_task {
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    for chunk in chunks {
                        let _ = out_tx.send(chunk);
                    }
                    drop(out_tx);
                });
            }
            if let Some((code, msg)) = err_override {
                let _ = send_grpc_err(&mut respond, code, &msg);
            } else {
                let _ = send_grpc_ok(&mut respond, &TaskExecStdinWriteResponse {});
            }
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

    if req.command_args.first().map(String::as_str) == Some("__mock_tcr_hang_before_ready__") {
        let mut g = state.lock().unwrap();
        let opened_tx = g.inject_stdio_opened_tx.take();
        let reset_tx = g.inject_stdio_reset_tx.take();
        g.execs.insert(
            req.exec_id.clone(),
            MockExecSession {
                stdout_chunks: Vec::new(),
                exit_code: 0,
                is_worker_stream: true,
                stdin_tx: None,
                stdin_bytes_written: 0,
                stdin_closed: false,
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
                hang_stdio_until_reset: true,
                stdio_opened_tx: opened_tx,
                stdio_reset_tx: reset_tx,
                trailing_stdout_on_eof: None,
            },
        );
        drop(g);
        let _ = send_grpc_ok(respond, &TaskExecStartResponse {});
        return;
    }

    if req.command_args.first().map(String::as_str) == Some("__mock_tcr_stdin_sink__") {
        let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let _ = stdout_tx.send(b"OFFRIG_STREAM_GO\n".to_vec());
        let mut g = state.lock().unwrap();
        let drop_after = g.inject_stdin_idle_deadline_after.take();
        let partial_ack_drop = g.inject_stdin_partial_ack_drop.take();
        let stall_drop = g.inject_stdin_stall_drop_after_bytes.take();
        let trailing_stdout_on_eof = g.inject_trailing_stdout_on_eof.take();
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
                hang_stdio_until_reset: false,
                stdio_opened_tx: None,
                stdio_reset_tx: None,
                trailing_stdout_on_eof,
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
                            hang_stdio_until_reset: false,
                            stdio_opened_tx: None,
                            stdio_reset_tx: None,
                            trailing_stdout_on_eof: None,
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
                        hang_stdio_until_reset: false,
                        stdio_opened_tx: None,
                        stdio_reset_tx: None,
                        trailing_stdout_on_eof: None,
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
                hang_stdio_until_reset: false,
                stdio_opened_tx: None,
                stdio_reset_tx: None,
                trailing_stdout_on_eof: None,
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
    let (is_worker, static_chunks, stdout_rx, hang_until_reset, opened_tx, reset_tx) = {
        let mut g = state.lock().unwrap();
        if let Some(e) = g.execs.get_mut(&req.exec_id) {
            let hang = e.hang_stdio_until_reset;
            let opened = e.stdio_opened_tx.clone();
            let reset = e.stdio_reset_tx.clone();
            if req.file_descriptor == proto::TASK_EXEC_FD_STDOUT {
                (
                    e.is_worker_stream,
                    e.stdout_chunks.clone(),
                    e.stdout_rx.take(),
                    hang,
                    opened,
                    reset,
                )
            } else {
                (false, Vec::new(), None, hang, opened, reset)
            }
        } else {
            (false, Vec::new(), None, false, None, None)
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

    if hang_until_reset {
        if let Some(tx) = opened_tx {
            let _ = tx.send(req.file_descriptor);
        }
        let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
        if let Some(tx) = reset_tx {
            let _ = tx.send(req.file_descriptor);
        }
        return;
    }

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
                    let mut trailing = None;
                    if let Some(ref eid) = exec_id {
                        let mut g = state.lock().unwrap();
                        if let Some(exec) = g.execs.get_mut(eid) {
                            exec.stdin_end_frames += 1;
                            exec.stdin_closed = true;
                            exec.stdin_tx = None;
                            if let (Some(chunks), Some(out_tx)) = (
                                exec.trailing_stdout_on_eof.take(),
                                exec._stdout_keepalive.take(),
                            ) {
                                trailing = Some((chunks, out_tx));
                            }
                        }
                    }
                    if let Some((chunks, out_tx)) = trailing {
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                            for chunk in chunks {
                                let _ = out_tx.send(chunk);
                            }
                            drop(out_tx);
                        });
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
async fn modal_open_worker_duplex_drop_before_ready_aborts_stdio_reader_tasks() {
    let tmp = TempDir::new("duplex-cancel-before-ready");
    let server = MockModalServer::start(&tmp.path, "ak-cancel", "as-cancel").await;

    let (opened_tx, mut opened_rx) = mpsc::unbounded_channel::<i32>();
    let (reset_tx, mut reset_rx) = mpsc::unbounded_channel::<i32>();
    {
        let mut g = server.state.lock().unwrap();
        g.inject_stdio_opened_tx = Some(opened_tx);
        g.inject_stdio_reset_tx = Some(reset_tx);
    }

    let control = Arc::new(
        ModalControlClient::new(
            server.base_url.clone(),
            SecretValue::new("ak-cancel".to_string()),
            SecretValue::new("as-cancel".to_string()),
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    );
    let jwt = server.state.lock().unwrap().active_jwt.clone();
    let tcr = TcrClient::connect(
        &server.base_url,
        jwt,
        "sb-019acancel0000000000000000".to_string(),
        "ta-cancel-1".to_string(),
        control,
    )
    .await
    .unwrap();

    let mut open_task = tokio::spawn(async move {
        tcr.open_worker_duplex(
            vec!["__mock_tcr_hang_before_ready__".to_string()],
            b"OFFRIG_STREAM_GO\n",
            TcrStdinMode::Stream,
            std::time::Duration::from_secs(30),
        )
        .await
    });

    // Wait until BOTH stdout and stderr TaskExecStdioRead streams are open on the server.
    let mut opened_fds = Vec::new();
    for _ in 0..2 {
        let fd = tokio::time::timeout(std::time::Duration::from_secs(5), opened_rx.recv())
            .await
            .expect("timed out waiting for TaskExecStdioRead stream to open")
            .expect("opened_rx closed unexpectedly");
        opened_fds.push(fd);
    }
    opened_fds.sort_unstable();
    assert_eq!(
        opened_fds,
        vec![proto::TASK_EXEC_FD_STDOUT, proto::TASK_EXEC_FD_STDERR],
        "expected both stdout and stderr TaskExecStdioRead streams to be open"
    );

    // Cancel open_worker_duplex before OFFRIG_STREAM_GO is emitted.
    open_task.abort();
    let _ = (&mut open_task).await;

    // Both server-side TaskExecStdioRead streams must observe HTTP/2 reset promptly.
    let mut reset_fds = Vec::new();
    for _ in 0..2 {
        let fd = tokio::time::timeout(std::time::Duration::from_secs(5), reset_rx.recv())
            .await
            .expect("timed out waiting for server-side TaskExecStdioRead cancellation")
            .expect("reset_rx closed unexpectedly");
        reset_fds.push(fd);
    }
    reset_fds.sort_unstable();
    assert_eq!(
        reset_fds,
        vec![proto::TASK_EXEC_FD_STDOUT, proto::TASK_EXEC_FD_STDERR],
        "dropping open_worker_duplex before Ready must abort both stdout and stderr reader tasks"
    );
}

#[tokio::test]
async fn modal_tcr_worker_stream_half_close_drains_trailing_stdout_after_eof() {
    let tmp = TempDir::new("half-close-drain");
    let server = MockModalServer::start(&tmp.path, "ak-drain", "as-drain").await;

    let control = Arc::new(
        ModalControlClient::new(
            server.base_url.clone(),
            SecretValue::new("ak-drain".to_string()),
            SecretValue::new("as-drain".to_string()),
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    );
    let jwt = server.state.lock().unwrap().active_jwt.clone();
    let tcr = TcrClient::connect(
        &server.base_url,
        jwt,
        "sb-019adrain00000000000000000".to_string(),
        "ta-drain-1".to_string(),
        control,
    )
    .await
    .unwrap();

    for mode in [TcrStdinMode::Stream, TcrStdinMode::Unary] {
        server.state.lock().unwrap().inject_trailing_stdout_on_eof = Some(vec![
            b"trailing-chunk-1:".to_vec(),
            b"trailing-chunk-2-after-eof".to_vec(),
        ]);

        let outcome = tcr
            .open_worker_duplex(
                vec!["__mock_tcr_stdin_sink__".to_string()],
                b"OFFRIG_STREAM_GO\n",
                mode,
                std::time::Duration::from_secs(10),
            )
            .await
            .unwrap();
        let WorkerDuplexOutcome::Ready(stream) = outcome else {
            panic!("expected Ready worker stream for mode {mode:?}");
        };

        let (mut rd, mut wr) = tokio::io::split(stream);
        wr.write_all(b"request-payload").await.unwrap();
        wr.shutdown().await.unwrap();

        let mut received = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rd.read_to_end(&mut received),
        )
        .await
        .expect("timed out draining trailing stdout after stdin EOF")
        .unwrap();
        assert_eq!(
            received, b"trailing-chunk-1:trailing-chunk-2-after-eof",
            "half-closing stdin in {mode:?} mode must drain 100% of trailing stdout"
        );
    }
}

#[tokio::test]
async fn modal_tcr_worker_stream_unary_stdin_rpc_failure_surfaces_redacted_io_error() {
    let tmp = TempDir::new("unary-stdin-err");
    let secret = "as-unary-err-secret-token";
    let server = MockModalServer::start(&tmp.path, "ak-unary-err", secret).await;
    server.state.lock().unwrap().fail_unary_stdin_write_error = Some((
        14,
        format!("injected unary stdin unavailable secret={secret}"),
    ));

    let control = Arc::new(
        ModalControlClient::new(
            server.base_url.clone(),
            SecretValue::new("ak-unary-err".to_string()),
            SecretValue::new(secret.to_string()),
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    );
    let jwt = server.state.lock().unwrap().active_jwt.clone();
    let tcr = TcrClient::connect(
        &server.base_url,
        jwt,
        "sb-019aunary00000000000000000".to_string(),
        "ta-unary-1".to_string(),
        control,
    )
    .await
    .unwrap();

    let outcome = tcr
        .open_worker_duplex(
            vec!["__mock_tcr_stdin_sink__".to_string()],
            b"OFFRIG_STREAM_GO\n",
            TcrStdinMode::Unary,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    let WorkerDuplexOutcome::Ready(mut stream) = outcome else {
        panic!("expected Ready worker stream");
    };

    stream.write_all(b"hello-unary").await.unwrap();
    let mut buf = [0u8; 64];
    let err = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("timed out waiting for unary stdin error propagation")
        .expect_err("unary TaskExecStdinWrite RPC failure must surface as io::Error");
    let msg = err.to_string();
    assert!(
        msg.contains("Modal TCR unary stdin write failed")
            && msg.contains("injected unary stdin unavailable"),
        "unexpected unary stdin error message: {msg}"
    );
    assert!(
        !msg.contains(secret),
        "unary stdin error message leaked secret: {msg}"
    );
}

#[tokio::test]
async fn modal_image_publish_failure_deletes_unreferenced_image() {
    let tmp = TempDir::new("image-publish-cleanup");
    let worker_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let server = MockModalServer::start(&tmp.path, "ak-pubfail", "as-pubfail").await;
    server.state.lock().unwrap().cold_bootstrap_enabled = false;
    let prov = server.provider(ModalRuntime::Gvisor, Vec::new(), worker_elf);

    // 1. ensure_base_snapshot (CuratedDefault): ImagePublish failure deletes the built base image.
    server.state.lock().unwrap().fail_image_publish_once = true;
    let err = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "p111222233334444".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("ImagePublish"),
        "expected ImagePublish error: {err}"
    );
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.image_deletes.len(),
            1,
            "ImagePublish failure in ensure_base_snapshot must delete unreferenced base image"
        );
        assert!(
            !g.images.contains_key(&g.image_deletes[0]),
            "deleted base image should no longer exist in mock store"
        );
    }

    // 2. ensure_base_snapshot (CuratedDerived): ImagePublish failure on parent image deletes it.
    server.state.lock().unwrap().fail_image_publish_once = true;
    let derived_err = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "p222333344445555".into(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.into(),
                base_env_hash: "p000111122223333".into(),
                docker_mode: DockerMode::Off,
                packages: vec!["jq".into()],
                mise_files: Vec::new(),
                setup: None,
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap_err();
    assert!(
        derived_err.to_string().contains("ImagePublish"),
        "expected ImagePublish error on CuratedDerived parent: {derived_err}"
    );
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.image_deletes.len(),
            2,
            "ImagePublish failure on CuratedDerived parent must delete unreferenced parent image"
        );
        assert!(!g.images.contains_key(&g.image_deletes[1]));
    }

    // 3. capture_snapshot: ImagePublish failure deletes the newly captured snapshot image.
    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "p333444455556666".into(),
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
            worktree_hash: "pub1111222233334".into(),
            worktree_path: "/repo/pub-wt".into(),
            repo_id: "github-acme-pub".into(),
            repo_slug: "acme-pub".into(),
            lock_hash: "lockpub111122223".into(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();

    server.state.lock().unwrap().fail_image_publish_once = true;
    let cap_err = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("publish-fail-snap".into()),
                env_hash: sb.env_hash.clone(),
                repo: sb.repo_id.clone(),
                lock_hash: Some(sb.lock_hash.clone()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap_err();
    assert!(
        cap_err.to_string().contains("ImagePublish"),
        "expected ImagePublish error in capture_snapshot: {cap_err}"
    );
    {
        let g = server.state.lock().unwrap();
        assert_eq!(
            g.image_deletes.len(),
            3,
            "ImagePublish failure in capture_snapshot must delete unreferenced snapshot image"
        );
        assert!(
            g.image_deletes[2].starts_with("im-snap-"),
            "expected captured snapshot image to be deleted, got: {}",
            g.image_deletes[2]
        );
        assert!(!g.images.contains_key(&g.image_deletes[2]));
    }
}
