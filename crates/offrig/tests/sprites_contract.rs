//! Offline in-process HTTP + WebSocket contract test suite for `SpritesProvider`
//! (`ADR-0020`, `docs/research/fly-sprites.md`, GitHub `#42` & `#39` invariants).

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use offrig::cli::{
    RigAddArgs, RigCommand, RigProviderArg, SandboxCommand, SnapBuildTarget, SnapCommand,
};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::commands::{run_sandbox_with_config, run_snap_with_config};
use offrig::config::{DockerMode, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource};
use offrig::daemon::pool::{DaemonPool, DefaultProviderFactory, ProviderFactory};
use offrig::provider::sprites::{
    ENV_SPRITES_DIND_TIMEOUT_SECS, LBL_SPRITES_HAS_SAVED, SPRITES_DEFAULT_MEMORY_MIB,
    SPRITES_MAX_CPU, SPRITES_MAX_DISK_MIB, SPRITES_MAX_MEMORY_MIB, SpritesProvider,
    SpritesProviderConfig,
};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ProviderRuntimeEnv, ResourceSpec, SandboxFilter, SandboxKind, SandboxState,
    SnapshotFilter, SnapshotId, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
    run_with_lease_refresh,
};
use offrig::secrets::SecretValue;
use offrig::snapshot::{DepsPlan, SnapshotStore};
use offrig::sync::WorktreeLayout;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

// ---------------------------------------------------------------------------
// In-process mock Fly Sprites HTTP + WebSocket server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MockCheckpoint {
    id: String,
    create_time: String,
    comment: Option<String>,
    health: Option<String>,
    is_auto: bool,
}

#[derive(Debug, Clone)]
struct MockSprite {
    name: String,
    status: String,
    labels: Vec<String>,
    memory_limit_mb: u64,
    checkpoints: Vec<MockCheckpoint>,
    uploaded_files: HashMap<String, Vec<u8>>,
    worker_installed: bool,
    active_exec_sessions: Vec<String>,
}

#[derive(Debug, Default)]
struct MockSpritesState {
    expected_token: String,
    running_limit: Option<u64>,
    warm_limit: Option<u64>,
    sprites: BTreeMap<String, MockSprite>,
    next_cp_seq: u64,
    checkpoint_list_calls: Vec<String>,
    checkpoint_delete_calls: Vec<(String, String)>,
    restore_calls: Vec<(String, String)>,
    restart_calls: Vec<String>,
    killed_exec_sessions: Vec<(String, String)>,
    policy_updates: Vec<(String, u64)>,
    exec_commands: Vec<(String, String)>,
    fs_write_calls: Vec<(String, String)>,
    ws_stdin_max_frame: usize,
    force_http_error: Option<(u16, String, Option<String>)>,
    force_ws_status: Option<(u16, String)>,
    emit_ws_error_frame: Option<String>,
    fail_next_lease_refresh: bool,
    fail_next_worker_setup_dind_timeout: bool,
    truncate_next_checkpoint: bool,
    truncate_next_restore: bool,
    linger_on_exit: bool,
    echo_worker_stream: bool,
    ws_open_connections: Arc<AtomicUsize>,
}

struct MockSpritesServer {
    base_url: String,
    state: Arc<Mutex<MockSpritesState>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockSpritesServer {
    async fn start(expected_token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockSpritesState {
            expected_token: expected_token.to_string(),
            running_limit: Some(10),
            warm_limit: Some(10),
            next_cp_seq: 2,
            ..Default::default()
        }));
        let state_clone = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state_clone);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st).await;
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
            _task: task,
        }
    }

    fn provider(&self, token: &str) -> SpritesProvider {
        SpritesProvider::new(SpritesProviderConfig {
            rig_name: "sprites-test".to_string(),
            api_url: self.base_url.clone(),
            token: SecretValue::new(token.to_string()),
            token_descriptor: "env:SPRITES_TOKEN".to_string(),
            worker_bin: None,
            lease_initial_delay_override: None,
            lease_refresh_override: None,
            idle_session_ttl_override: None,
        })
        .unwrap()
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockSpritesState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head_str.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::<String, String>::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    // Check WebSocket upgrade.
    if headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    {
        return handle_ws_upgrade(stream, &raw, &target, &headers, state).await;
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);

    let (status, content_type, extra_headers, resp_body) =
        dispatch_http(&method, &target, &headers, &body, &state);
    let mut resp = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nFly-Request-Id: req-mock-123\r\nConnection: close\r\n",
        resp_body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(&resp_body).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_ws_upgrade(
    mut stream: TcpStream,
    _raw: &[u8],
    target: &str,
    headers: &HashMap<String, String>,
    state: Arc<Mutex<MockSpritesState>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let forced_ws = state.lock().unwrap().force_ws_status.take();
    if let Some((code, body)) = forced_ws {
        let resp = format!(
            "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nFly-Request-Id: req-ws-err\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let expected_auth = format!("Bearer {}", state.lock().unwrap().expected_token);
    if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        let body = format!(
            r#"{{"error":"authentication failed for {}"}}"#,
            headers.get("authorization").cloned().unwrap_or_default()
        );
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nFly-Request-Id: req-ws-401\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let sprite_name = path
        .strip_prefix("/v1/sprites/")
        .and_then(|rest| rest.strip_suffix("/exec"))
        .map(percent_decode)
        .unwrap_or_default();

    if !state.lock().unwrap().sprites.contains_key(&sprite_name) {
        let body = r#"{"error":"sprite not found"}"#;
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nFly-Request-Id: req-ws-404\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let key = headers
        .get("sec-websocket-key")
        .cloned()
        .unwrap_or_default();
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    struct WsConnGuard(Arc<AtomicUsize>);
    impl Drop for WsConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let open_counter = {
        let st = state.lock().unwrap();
        st.ws_open_connections.fetch_add(1, Ordering::AcqRel);
        Arc::clone(&st.ws_open_connections)
    };
    let _conn_guard = WsConnGuard(open_counter);

    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;

    let cmds: Vec<String> = query
        .split('&')
        .filter_map(|kv| kv.strip_prefix("cmd="))
        .map(percent_decode)
        .collect();
    let full_cmd = cmds.join(" ");

    let (worker_installed, echo_worker, linger, error_frame, fail_lease) = {
        let mut st = state.lock().unwrap();
        st.exec_commands
            .push((sprite_name.clone(), full_cmd.clone()));
        if let Some(sp) = st.sprites.get_mut(&sprite_name) {
            sp.status = "running".to_string();
        }
        let installed = st
            .sprites
            .get(&sprite_name)
            .is_some_and(|s| s.worker_installed);
        let err_frame = st.emit_ws_error_frame.take();
        let fail_lease = if full_cmd.contains("-X PUT")
            && full_cmd.contains("/v1/tasks/offrig-active")
            && st.fail_next_lease_refresh
        {
            st.fail_next_lease_refresh = false;
            true
        } else {
            false
        };
        (
            installed,
            st.echo_worker_stream,
            st.linger_on_exit,
            err_frame,
            fail_lease,
        )
    };

    if let Some(err_msg) = error_frame {
        let _ = ws
            .send(Message::Text(
                json!({"type": "error", "message": err_msg})
                    .to_string()
                    .into(),
            ))
            .await;
        return Ok(());
    }

    // Out-of-band JSON notification on text frame (must never corrupt 0x01 stdout).
    let _ = ws
        .send(Message::Text(
            json!({"type": "session_info", "session_id": "42", "tty": false})
                .to_string()
                .into(),
        ))
        .await;

    if full_cmd.contains("OFFRIG_STREAM_GO") {
        if !worker_installed {
            let _ = ws
                .send(Message::Binary(Bytes::from_static(
                    b"\x02OFFRIG_STREAM_COLD\n",
                )))
                .await;
            let _ = ws
                .send(Message::Binary(Bytes::from_static(&[0x03, 42])))
                .await;
            if linger {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            return Ok(());
        }

        let _ = ws
            .send(Message::Binary(Bytes::from_static(
                b"\x02OFFRIG_STREAM_GO\n",
            )))
            .await;
        if echo_worker {
            // Send benign port_opened JSON text frame interleaved with binary echo.
            let _ = ws
                .send(Message::Text(
                    json!({"type": "port_opened", "port": 19999})
                        .to_string()
                        .into(),
                ))
                .await;
            while let Some(Ok(msg)) = ws.next().await {
                if let Message::Binary(data) = msg {
                    if data.is_empty() {
                        continue;
                    }
                    if data[0] == 0x00 {
                        let payload_len = data.len() - 1;
                        {
                            let mut st = state.lock().unwrap();
                            if payload_len > st.ws_stdin_max_frame {
                                st.ws_stdin_max_frame = payload_len;
                            }
                        }
                        let mut out = Vec::with_capacity(data.len());
                        out.push(0x01);
                        out.extend_from_slice(&data[1..]);
                        if ws.send(Message::Binary(Bytes::from(out))).await.is_err() {
                            break;
                        }
                    } else if data[0] == 0x04 {
                        let _ = ws
                            .send(Message::Binary(Bytes::from_static(&[0x03, 0])))
                            .await;
                        if linger {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        break;
                    }
                }
            }
        }
        return Ok(());
    }

    // If installing offrigd via atomic setup command, either simulate DinD readiness timeout
    // or mark worker_installed = true.
    let mut fail_dind_timeout = false;
    if full_cmd.contains("install -m 0755 /tmp/offrigd.upload /usr/local/bin/.offrigd.new")
        && full_cmd.contains("mv -f /usr/local/bin/.offrigd.new /usr/local/bin/offrigd")
    {
        let mut st = state.lock().unwrap();
        if st.fail_next_worker_setup_dind_timeout {
            st.fail_next_worker_setup_dind_timeout = false;
            fail_dind_timeout = true;
        } else if let Some(sp) = st.sprites.get_mut(&sprite_name) {
            sp.worker_installed = true;
        }
    }

    let exit_byte = if fail_lease || fail_dind_timeout {
        1
    } else {
        0
    };
    if fail_dind_timeout {
        let _ = ws
            .send(Message::Binary(Bytes::from_static(
                b"\x02docker_ready_timeout: increase OFFRIG_DOCKER_TIMEOUT_SECS\n",
            )))
            .await;
    } else if fail_lease {
        let _ = ws
            .send(Message::Binary(Bytes::from_static(
                b"\x02tasks api unreachable\n",
            )))
            .await;
    }
    let _ = ws
        .send(Message::Binary(Bytes::from(vec![0x03, exit_byte])))
        .await;
    if linger {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Ok(())
}

fn dispatch_http(
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<MockSpritesState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let mut st = state.lock().unwrap();
    let expected_auth = format!("Bearer {}", st.expected_token);
    if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        return (
            401,
            "application/json",
            vec![],
            br#"{"error":"authentication failed"}"#.to_vec(),
        );
    }
    if let Some((code, err_body, retry_after)) = st.force_http_error.take() {
        let mut extra = Vec::new();
        if let Some(ra) = retry_after {
            extra.push(("Retry-After", ra));
        }
        return (code, "application/json", extra, err_body.into_bytes());
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query_map: HashMap<String, String> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect();

    // GET /v1/sprites
    if method == "GET" && path == "/v1/sprites" {
        let prefix = query_map.get("prefix").map(String::as_str).unwrap_or("");
        let max_results: usize = query_map
            .get("max_results")
            .and_then(|v| v.parse().ok())
            .unwrap_or(50);
        let sprites: Vec<Value> = st
            .sprites
            .values()
            .filter(|s| s.name.starts_with(prefix))
            .take(max_results)
            .map(sprite_json)
            .collect();
        let running = st
            .sprites
            .values()
            .filter(|s| s.status == "running")
            .count() as u64;
        let warm = st.sprites.values().filter(|s| s.status == "warm").count() as u64;
        let cold = st.sprites.values().filter(|s| s.status == "cold").count() as u64;
        let resp = json!({
            "name": "mock-org",
            "sprites": sprites,
            "has_more": false,
            "next_continuation_token": null,
            "running": running,
            "warm": warm,
            "cold": cold,
            "running_limit": st.running_limit,
            "warm_limit": st.warm_limit,
        });
        return (
            200,
            "application/json",
            vec![],
            resp.to_string().into_bytes(),
        );
    }

    // POST /v1/sprites
    if method == "POST" && path == "/v1/sprites" {
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let name = v["name"].as_str().unwrap_or("").to_string();
        let labels: Vec<String> = v["labels"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let sp = MockSprite {
            name: name.clone(),
            status: "cold".to_string(),
            labels,
            memory_limit_mb: SPRITES_DEFAULT_MEMORY_MIB,
            checkpoints: vec![
                MockCheckpoint {
                    id: "Current".to_string(),
                    create_time: "2026-12-02T20:00:00Z".to_string(),
                    comment: None,
                    health: None,
                    is_auto: false,
                },
                MockCheckpoint {
                    id: "v1".to_string(),
                    create_time: "2026-12-02T20:00:00Z".to_string(),
                    comment: Some("initial checkpoint".to_string()),
                    health: None,
                    is_auto: false,
                },
            ],
            uploaded_files: HashMap::new(),
            worker_installed: false,
            active_exec_sessions: Vec::new(),
        };
        let out = sprite_json(&sp);
        st.sprites.insert(name, sp);
        return (
            201,
            "application/json",
            vec![],
            out.to_string().into_bytes(),
        );
    }

    let Some(rest) = path.strip_prefix("/v1/sprites/") else {
        return (
            404,
            "application/json",
            vec![],
            br#"{"error":"not found"}"#.to_vec(),
        );
    };
    let segs: Vec<&str> = rest.split('/').collect();
    let sprite_name = percent_decode(segs[0]);

    // /v1/sprites/{name}
    if segs.len() == 1 {
        match method {
            "GET" => {
                if let Some(sp) = st.sprites.get(&sprite_name) {
                    return (
                        200,
                        "application/json",
                        vec![],
                        sprite_json(sp).to_string().into_bytes(),
                    );
                }
                return (
                    404,
                    "application/json",
                    vec![],
                    br#"{"error":"not found"}"#.to_vec(),
                );
            }
            "PUT" => {
                // Full replacement semantics matching live Fly Sprites (Phase 1 Exp 1).
                let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let Some(sp) = st.sprites.get_mut(&sprite_name) else {
                    return (
                        404,
                        "application/json",
                        vec![],
                        br#"{"error":"not found"}"#.to_vec(),
                    );
                };
                if let Some(arr) = v.get("labels").and_then(|x| x.as_array()) {
                    sp.labels = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect();
                }
                return (
                    200,
                    "application/json",
                    vec![],
                    sprite_json(sp).to_string().into_bytes(),
                );
            }
            "DELETE" => {
                if st.sprites.remove(&sprite_name).is_some() {
                    return (204, "application/json", vec![], vec![]);
                }
                return (
                    404,
                    "application/json",
                    vec![],
                    br#"{"error":"not found"}"#.to_vec(),
                );
            }
            _ => {}
        }
    }

    // PUT /v1/sprites/{name}/fs/write
    if method == "PUT" && segs.len() == 3 && segs[1] == "fs" && segs[2] == "write" {
        let Some(sp) = st.sprites.get_mut(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        let remote_path = query_map.get("path").cloned().unwrap_or_default();
        sp.uploaded_files.insert(remote_path.clone(), body.to_vec());
        st.fs_write_calls.push((sprite_name, remote_path.clone()));
        let resp = json!({"path": remote_path, "size": body.len(), "mode": "755"});
        return (
            200,
            "application/json",
            vec![],
            resp.to_string().into_bytes(),
        );
    }

    // POST /v1/sprites/{name}/policy/resources
    if method == "POST" && segs.len() == 3 && segs[1] == "policy" && segs[2] == "resources" {
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let limit_mb = v["memory"]["limit_mb"].as_u64().unwrap_or(8192);
        let Some(sp) = st.sprites.get_mut(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        sp.memory_limit_mb = limit_mb;
        st.policy_updates.push((sprite_name, limit_mb));
        return (204, "application/json", vec![], vec![]);
    }

    // POST /v1/sprites/{name}/restart
    if method == "POST" && segs.len() == 2 && segs[1] == "restart" {
        if !st.sprites.contains_key(&sprite_name) {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        }
        st.restart_calls.push(sprite_name);
        return (
            202,
            "application/json",
            vec![],
            br#"{"message":"Restart requested"}"#.to_vec(),
        );
    }

    // POST /v1/sprites/{name}/checkpoint
    if method == "POST" && segs.len() == 2 && segs[1] == "checkpoint" {
        let truncate = st.truncate_next_checkpoint;
        st.truncate_next_checkpoint = false;
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let comment = v["comment"].as_str().map(str::to_owned);
        let cp_seq = st.next_cp_seq;
        st.next_cp_seq += 1;
        let cp_id = format!("v{cp_seq}");
        let Some(sp) = st.sprites.get_mut(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        if truncate {
            let ndjson = "{\"type\":\"info\",\"data\":\"Creating checkpoint...\"}\n";
            return (
                200,
                "application/x-ndjson",
                vec![],
                ndjson.as_bytes().to_vec(),
            );
        }
        sp.checkpoints.push(MockCheckpoint {
            id: cp_id.clone(),
            create_time: format!("2026-12-02T20:10:{:02}Z", cp_seq % 60),
            comment,
            health: None,
            is_auto: false,
        });
        let ndjson = format!(
            "{{\"type\":\"info\",\"data\":\"Creating checkpoint...\"}}\n\
             {{\"type\":\"info\",\"data\":\"  ID: {cp_id}\"}}\n\
             {{\"type\":\"complete\",\"data\":\"Checkpoint {cp_id} created successfully\"}}\n"
        );
        return (200, "application/x-ndjson", vec![], ndjson.into_bytes());
    }

    // GET /v1/sprites/{name}/checkpoints
    if method == "GET" && segs.len() == 2 && segs[1] == "checkpoints" {
        st.checkpoint_list_calls.push(sprite_name.clone());
        let Some(sp) = st.sprites.get_mut(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        // Live wake-on-list behavior (Phase 1 Exp 2).
        sp.status = "running".to_string();
        let arr: Vec<Value> = sp
            .checkpoints
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "create_time": c.create_time,
                    "comment": c.comment,
                    "health": c.health,
                    "is_auto": c.is_auto,
                })
            })
            .collect();
        return (
            200,
            "application/json",
            vec![],
            Value::Array(arr).to_string().into_bytes(),
        );
    }

    // DELETE /v1/sprites/{name}/checkpoints/{id}
    if method == "DELETE" && segs.len() == 3 && segs[1] == "checkpoints" {
        let cp_id = percent_decode(segs[2]);
        st.checkpoint_delete_calls
            .push((sprite_name.clone(), cp_id.clone()));
        let Some(sp) = st.sprites.get_mut(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        let before = sp.checkpoints.len();
        sp.checkpoints.retain(|c| c.id != cp_id);
        if sp.checkpoints.len() == before {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        }
        return (204, "application/json", vec![], vec![]);
    }

    // POST /v1/sprites/{name}/checkpoints/{id}/restore
    if method == "POST" && segs.len() == 4 && segs[1] == "checkpoints" && segs[3] == "restore" {
        let cp_id = percent_decode(segs[2]);
        let truncate = st.truncate_next_restore;
        st.truncate_next_restore = false;
        st.restore_calls.push((sprite_name.clone(), cp_id.clone()));
        if !st.sprites.contains_key(&sprite_name) {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        }
        if truncate {
            let ndjson = "{\"type\":\"info\",\"data\":\"Restoring...\"}\n";
            return (
                200,
                "application/x-ndjson",
                vec![],
                ndjson.as_bytes().to_vec(),
            );
        }
        let ndjson = format!(
            "{{\"type\":\"info\",\"data\":\"Restoring from checkpoint {cp_id}...\"}}\n\
             {{\"type\":\"complete\",\"data\":\"Restore from {cp_id} complete\"}}\n"
        );
        return (200, "application/x-ndjson", vec![], ndjson.into_bytes());
    }

    // GET /v1/sprites/{name}/exec
    if method == "GET" && segs.len() == 2 && segs[1] == "exec" {
        let Some(sp) = st.sprites.get(&sprite_name) else {
            return (
                404,
                "application/json",
                vec![],
                br#"{"error":"not found"}"#.to_vec(),
            );
        };
        let sessions: Vec<Value> = sp
            .active_exec_sessions
            .iter()
            .map(|sid| json!({"id": sid, "is_active": true}))
            .collect();
        return (
            200,
            "application/json",
            vec![],
            json!({"sessions": sessions}).to_string().into_bytes(),
        );
    }

    // POST /v1/sprites/{name}/exec/{sid}/kill
    if method == "POST" && segs.len() == 4 && segs[1] == "exec" && segs[3] == "kill" {
        let sid = percent_decode(segs[2]);
        st.killed_exec_sessions
            .push((sprite_name.clone(), sid.clone()));
        if let Some(sp) = st.sprites.get_mut(&sprite_name) {
            sp.active_exec_sessions.retain(|s| s != &sid);
            sp.status = "warm".to_string();
        }
        return (
            200,
            "application/json",
            vec![],
            br#"{"type":"complete","exit_code":143}"#.to_vec(),
        );
    }

    (
        404,
        "application/json",
        vec![],
        br#"{"error":"not found"}"#.to_vec(),
    )
}

fn sprite_json(sp: &MockSprite) -> Value {
    json!({
        "id": format!("sprite-id-{}", sp.name),
        "name": sp.name,
        "status": sp.status,
        "version": "0.0.5",
        "labels": sp.labels,
        "created_at": "2026-12-02T20:00:00Z",
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sample_create_req(snap: SnapshotRef, kind: SandboxKind, wt: &str) -> CreateSandboxReq {
    CreateSandboxReq {
        kind,
        snapshot: snap,
        worktree_hash: wt.to_string(),
        worktree_path: "/tmp/wt".to_string(),
        repo_id: "github-acme-app".to_string(),
        repo_slug: "acme-app".to_string(),
        lock_hash: String::new(),
        resources: ResourceSpec::default(),
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: false,
        runtime_policy: None,
    }
}

// ---------------------------------------------------------------------------
// Contract tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn probe_and_diagnose_runtime_report_capabilities_and_org_stats() {
    let srv = MockSpritesServer::start("org/id/tok/secret-value-1234").await;
    let prov = srv.provider("org/id/tok/secret-value-1234");

    let caps = prov.probe().await.unwrap();
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Sprites);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    assert!(!caps.supports_shared_snapshots);
    assert_eq!(caps.max_cpu, Some(SPRITES_MAX_CPU));
    assert_eq!(caps.max_memory_mib, Some(SPRITES_MAX_MEMORY_MIB));
    assert_eq!(caps.max_disk_mib, Some(SPRITES_MAX_DISK_MIB));
    assert!(!prov.supports_shared_snapshots());

    let diag = prov.diagnose_runtime().await.unwrap();
    assert!(diag.start_blocked.is_none());
    let (_, note, _) = diag.compatibility_note.unwrap();
    assert!(note.contains("mock-org"));
    assert!(note.contains("per-Sandbox"));

    // running_limit == 0 marks start_blocked.
    srv.state.lock().unwrap().running_limit = Some(0);
    let blocked = prov.diagnose_runtime().await.unwrap();
    assert!(blocked.start_blocked.is_some());
}

#[tokio::test]
async fn auth_and_structured_errors_redact_token_and_emit_flyv1_hint() {
    let srv = MockSpritesServer::start("real-token-secret-9999").await;

    // FlyV1 macaroon triggers targeted hint and never leaks secret value.
    let fly_tok = "FlyV1 fm2_super_secret_macaroon_xyz";
    let bad_prov = srv.provider(fly_tok);
    let err = bad_prov.probe().await.unwrap_err().to_string();
    assert!(err.contains("FlyV1"));
    assert!(err.contains("sprites.dev/account"));
    assert!(err.contains("req-mock-123"));
    assert!(!err.contains("fm2_super_secret_macaroon_xyz"));

    // Structured 429 with Retry-After and Fly-Request-Id.
    let ok_prov = srv.provider("real-token-secret-9999");
    srv.state.lock().unwrap().force_http_error = Some((
        429,
        r#"{"error":"concurrent_sprite_limit_exceeded","message":"Max 3 sprites on Free plan"}"#
            .to_string(),
        Some("12".to_string()),
    ));
    let err429 = ok_prov.probe().await.unwrap_err().to_string();
    assert!(err429.contains("429"));
    assert!(err429.contains("retry after 12s"));
    assert!(err429.contains("concurrent_sprite_limit_exceeded"));
    assert!(err429.contains("req-mock-123"));
    assert!(!err429.contains("real-token-secret-9999"));

    // Map-shaped 400 validation error.
    srv.state.lock().unwrap().force_http_error = Some((
        400,
        r#"{"errors":{"labels":["label at index 0 must be at most 128 bytes"]}}"#.to_string(),
        None,
    ));
    let err400 = ok_prov.probe().await.unwrap_err().to_string();
    assert!(err400.contains("labels: label at index 0 must be at most 128 bytes"));
}

#[tokio::test]
async fn lookup_and_ensure_base_snapshot_enforce_upfront_validation_and_derived_cache() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = srv.provider("tok-12345");

    // #39: reject non-x86_64 upfront.
    let arm_spec = BaseSnapshotSpec {
        arch: TargetArch::Aarch64,
        env_hash: "aabbccddeeff0011".into(),
        build: BaseSnapshotBuild::CuratedDefault {
            dockerfile: String::new(),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    assert!(matches!(
        prov.lookup_base_snapshot(&arm_spec).await,
        Err(ProviderError::Unsupported { .. })
    ));

    // Reject CustomImage & CustomDockerfile upfront.
    let custom_img = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "aabbccddeeff0022".into(),
        build: BaseSnapshotBuild::CustomImage {
            image: "ubuntu:24.04".into(),
            docker_mode: DockerMode::Off,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    assert!(matches!(
        prov.lookup_base_snapshot(&custom_img).await,
        Err(ProviderError::Unsupported { .. })
    ));

    // Reject DockerMode::Host upfront.
    let host_docker = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "aabbccddeeff0033".into(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: String::new(),
            base_env_hash: "112233445566".into(),
            docker_mode: DockerMode::Host,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    assert!(matches!(
        prov.ensure_base_snapshot(&host_docker).await,
        Err(ProviderError::Unsupported { .. })
    ));

    // Reject out-of-bounds memory upfront.
    let huge_mem = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "aabbccddeeff0044".into(),
        build: BaseSnapshotBuild::CuratedDefault {
            dockerfile: String::new(),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec {
            memory_mib: Some(SPRITES_MAX_MEMORY_MIB + 1),
            ..Default::default()
        },
    };
    assert!(matches!(
        prov.lookup_base_snapshot(&huge_mem).await,
        Err(ProviderError::InvalidResource(_))
    ));

    // force_rebuild returns None from lookup_base_snapshot; false returns warm virtual ref.
    let mut default_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "aabbccddeeff0055".into(),
        build: BaseSnapshotBuild::CuratedDefault {
            dockerfile: String::new(),
        },
        force_rebuild: true,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    assert!(
        prov.lookup_base_snapshot(&default_spec)
            .await
            .unwrap()
            .is_none()
    );
    default_spec.force_rebuild = false;
    let warm = prov
        .lookup_base_snapshot(&default_spec)
        .await
        .unwrap()
        .unwrap();
    assert!(warm.tag.ends_with(":default"));

    // Uncached `:derived` fails fast with SnapshotNotFound in create_sandbox.
    let uncached_ref = SnapshotRef {
        id: SnapshotId("sprites:base:amd64:deadbeefcafe:derived".into()),
        tag: "sprites:base:amd64:deadbeefcafe:derived".into(),
        env_hash: "deadbeefcafe0000".into(),
        arch: TargetArch::X86_64,
    };
    let uncached_req = sample_create_req(uncached_ref, SandboxKind::Sandbox, "111122223333");
    assert!(matches!(
        prov.create_sandbox(&uncached_req).await,
        Err(ProviderError::SnapshotNotFound(_))
    ));

    // Cached `:derived` succeeds and runs packages + mise + setup + dind provisioning.
    let derived_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "deadbeefcafe0000".into(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: String::new(),
            base_env_hash: "001122334455".into(),
            docker_mode: DockerMode::Dind,
            packages: vec!["ripgrep".into()],
            mise_files: vec![
                ("mise.toml".into(), b"[tools]\nnode = \"22\"\n".to_vec()),
                (
                    ".config/mise.toml".into(),
                    b"[tools]\npython = \"3.12\"\n".to_vec(),
                ),
            ],
            setup: Some("echo custom-setup-ran".into()),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    let derived_ref = prov.ensure_base_snapshot(&derived_spec).await.unwrap();
    assert!(derived_ref.tag.ends_with(":derived"));
    let mut req = sample_create_req(derived_ref, SandboxKind::Sandbox, "111122223333");
    req.docker_mode = DockerMode::Dind;
    let created = prov.create_sandbox(&req).await.unwrap();
    assert_eq!(created.docker_mode, DockerMode::Dind);

    let st = srv.state.lock().unwrap();
    let sp = st.sprites.get(&created.name).unwrap();
    assert!(
        sp.uploaded_files
            .contains_key("/tmp/offrig-mise-stage/mise.toml")
    );
    assert!(
        sp.uploaded_files
            .contains_key("/tmp/offrig-mise-stage/.config/mise.toml")
    );
    assert!(!sp.uploaded_files.contains_key("/workspace/mise.toml"));
    let prov_cmd = st
        .exec_commands
        .iter()
        .find(|(n, _)| n == &created.name)
        .map(|(_, c)| c.as_str())
        .unwrap();
    assert!(prov_cmd.contains("export OFFRIG_IN_SANDBOX=1"));
    assert!(prov_cmd.contains("export MISE_TRUSTED_CONFIG_PATHS=/workspace"));
    assert!(prov_cmd.contains("docker-ce"));
    assert!(prov_cmd.contains("ripgrep"));
    assert!(prov_cmd.contains("mise.run"));
    assert!(prov_cmd.contains("/var/cache/offrig/mise/shims"));
    assert!(!prov_cmd.contains("$HOME/.local/share/mise/shims"));
    assert!(prov_cmd.contains("mise trust '/tmp/offrig-mise-stage/mise.toml'"));
    assert!(prov_cmd.contains("mise trust '/tmp/offrig-mise-stage/.config/mise.toml'"));
    assert!(prov_cmd.contains("mise reshim"));
    assert!(prov_cmd.contains("rm -rf /tmp/offrig-mise-stage"));
    assert!(prov_cmd.contains("custom-setup-ran"));
}

#[tokio::test]
async fn list_sandboxes_enforces_ephemeral_filter_and_maps_states() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = srv.provider("tok-12345");

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref.clone(),
            SandboxKind::Sandbox,
            "aaaa1111bbbb2222",
        ))
        .await
        .unwrap();
    let iso = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Isolated,
            "aaaa1111bbbb2222",
        ))
        .await
        .unwrap();

    // Put sb into warm and iso into cold to check state mapping.
    {
        let mut st = srv.state.lock().unwrap();
        st.sprites.get_mut(&sb.name).unwrap().status = "warm".to_string();
        st.sprites.get_mut(&iso.name).unwrap().status = "cold".to_string();
    }

    // #39 invariant: default filter hides Isolated.
    let default_list = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(default_list.len(), 1);
    assert_eq!(default_list[0].name, sb.name);
    assert_eq!(default_list[0].state, SandboxState::Stopped);
    assert_eq!(
        default_list[0]
            .labels
            .get("sprites.status")
            .map(String::as_str),
        Some("warm")
    );

    // Explicit kind: Some(Isolated) returns Isolated even with include_ephemeral == false!
    let iso_list = prov
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Isolated),
            include_ephemeral: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(iso_list.len(), 1);
    assert_eq!(iso_list[0].name, iso.name);
    assert_eq!(
        iso_list[0].labels.get("sprites.status").map(String::as_str),
        Some("cold")
    );

    // include_ephemeral: true returns both.
    let all = prov
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
}

#[tokio::test]
async fn saved_snapshots_wake_guard_rmw_labels_uniqueness_and_in_place_rollback() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = srv.provider("tok-12345");

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    let sb1 = prov
        .create_sandbox(&sample_create_req(
            base_ref.clone(),
            SandboxKind::Sandbox,
            "111111111111",
        ))
        .await
        .unwrap();
    let sb2 = prov
        .create_sandbox(&sample_create_req(
            base_ref.clone(),
            SandboxKind::Sandbox,
            "222222222222",
        ))
        .await
        .unwrap();

    // Put sb2 to warm so we can prove list_snapshots NEVER wakes it.
    srv.state
        .lock()
        .unwrap()
        .sprites
        .get_mut(&sb2.name)
        .unwrap()
        .status = "warm".to_string();

    // Capture Saved Snapshot on sb1.
    let meta1 = SnapshotMeta {
        kind: SnapshotKind::Saved,
        name: Some("before-migration".into()),
        env_hash: "1122334455667788".into(),
        repo: Some("github-acme-app".into()),
        lock_hash: Some("fedcba9876543210".into()),
        arch: TargetArch::X86_64,
        source_sandbox: Some(sb1.name.clone()),
    };
    let snap1 = prov.capture_snapshot(&sb1.id, &meta1).await.unwrap();
    assert!(snap1.id.0.starts_with(&format!("{}/v", sb1.name)));

    // Verify read-modify-write PUT preserved ALL original offrig:* labels alongside offrig:has_saved=1!
    {
        let st = srv.state.lock().unwrap();
        let labels = &st.sprites.get(&sb1.name).unwrap().labels;
        assert!(labels.iter().any(|l| l == "offrig:managed=true"));
        assert!(labels.iter().any(|l| l == "offrig:kind=sandbox"));
        assert!(labels.iter().any(|l| l == "offrig:wt=111111111111"));
        assert!(
            labels
                .iter()
                .any(|l| l == &format!("{LBL_SPRITES_HAS_SAVED}=1"))
        );
    }

    // Add an auto checkpoint and an unhealthy checkpoint on sb1 to verify filtering.
    {
        let mut st = srv.state.lock().unwrap();
        let sp = st.sprites.get_mut(&sb1.name).unwrap();
        sp.checkpoints.push(MockCheckpoint {
            id: "auto-99".into(),
            create_time: "2026-12-02T20:20:00Z".into(),
            comment: Some(
                r#"{"offrig":1,"kind":"saved","name":"auto","env":"112233445566","arch":"amd64"}"#
                    .into(),
            ),
            health: None,
            is_auto: true,
        });
        sp.checkpoints.push(MockCheckpoint {
            id: "v98".into(),
            create_time: "2026-12-02T20:20:01Z".into(),
            comment: Some(r#"{"offrig":1,"kind":"saved","name":"broken","env":"112233445566","arch":"amd64"}"#.into()),
            health: Some("mount_failed".into()),
            is_auto: false,
        });
    }

    // list_snapshots queries ONLY sb1 (sb2 stays warm and is NEVER queried).
    srv.state.lock().unwrap().checkpoint_list_calls.clear();
    let listed = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            repo: Some("github-acme-app".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name.as_deref(), Some("before-migration"));
    assert_eq!(listed[0].source_sandbox.as_deref(), Some(sb1.name.as_str()));
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.checkpoint_list_calls, vec![sb1.name.clone()]);
        assert_eq!(st.sprites.get(&sb2.name).unwrap().status, "warm");
    }

    // Cross-Sandbox collision on the same Saved Snapshot name is rejected!
    let cross_err = prov.capture_snapshot(&sb2.id, &meta1).await.unwrap_err();
    assert!(cross_err.to_string().contains("already exists on Sandbox"));

    // Same-Sandbox overwrite captures a new checkpoint and deletes the superseded one.
    let snap2 = prov.capture_snapshot(&sb1.id, &meta1).await.unwrap();
    assert_ne!(snap2.id, snap1.id);
    {
        let st = srv.state.lock().unwrap();
        let old_cp_id = snap1.id.0.split_once('/').unwrap().1;
        assert!(
            st.checkpoint_delete_calls
                .contains(&(sb1.name.clone(), old_cp_id.to_string()))
        );
    }

    // In-place rollback on sb1 restores without deleting sb1; cross-Sandbox rollback fails fast.
    let latest = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let dummy_req = sample_create_req(base_ref, SandboxKind::Sandbox, "111111111111");
    assert!(matches!(
        prov.rollback_sandbox(Some(&sb2.id), &latest, &dummy_req)
            .await,
        Err(ProviderError::Unsupported { .. })
    ));
    let restored = prov
        .rollback_sandbox(Some(&sb1.id), &latest, &dummy_req)
        .await
        .unwrap();
    assert_eq!(restored.id, sb1.id);
    assert_eq!(srv.state.lock().unwrap().restore_calls.len(), 1);

    // delete_snapshot succeeds and second delete returns SnapshotNotFound.
    prov.delete_snapshot(&snap2.id).await.unwrap();
    assert!(matches!(
        prov.delete_snapshot(&snap2.id).await,
        Err(ProviderError::SnapshotNotFound(_))
    ));
}

#[tokio::test]
async fn checkpoint_and_restore_fail_closed_on_truncated_ndjson() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = srv.provider("tok-12345");
    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref.clone(),
            SandboxKind::Sandbox,
            "333333333333",
        ))
        .await
        .unwrap();

    srv.state.lock().unwrap().truncate_next_checkpoint = true;
    let meta = SnapshotMeta {
        kind: SnapshotKind::Saved,
        name: Some("trunc-test".into()),
        env_hash: "1122334455667788".into(),
        repo: None,
        lock_hash: None,
        arch: TargetArch::X86_64,
        source_sandbox: Some(sb.name.clone()),
    };
    let err = prov.capture_snapshot(&sb.id, &meta).await.unwrap_err();
    assert!(err.to_string().contains("truncated"));

    // Capture a real checkpoint, then test truncated restore.
    let snap = prov.capture_snapshot(&sb.id, &meta).await.unwrap();
    let info = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(info.id, snap.id);
    srv.state.lock().unwrap().truncate_next_restore = true;
    let req = sample_create_req(base_ref, SandboxKind::Sandbox, "333333333333");
    let r_err = prov
        .rollback_sandbox(Some(&sb.id), &info, &req)
        .await
        .unwrap_err();
    assert!(r_err.to_string().contains("truncated"));
}

#[tokio::test]
async fn resize_sandbox_enforces_memory_only_updates_policy_label_and_restarts() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = srv.provider("tok-12345");
    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Sandbox,
            "444444444444",
        ))
        .await
        .unwrap();

    // Reject CPU and disk changes cleanly.
    assert!(matches!(
        prov.resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(4),
                ..Default::default()
            }
        )
        .await,
        Err(ProviderError::InvalidResource(_))
    ));
    assert!(matches!(
        prov.resize_sandbox(
            &sb.id,
            &ResourceSpec {
                disk_mib: Some(50_000),
                ..Default::default()
            }
        )
        .await,
        Err(ProviderError::InvalidResource(_))
    ));

    // Memory resize on running Sprite updates policy, preserves labels, restarts,
    // AND executes a post-restart readiness probe (`true`).
    srv.state.lock().unwrap().exec_commands.clear();
    let updated = prov
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                memory_mib: Some(4096),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.resources.memory_mib, Some(4096));
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.policy_updates, vec![(sb.name.clone(), 4096)]);
        assert_eq!(st.restart_calls, vec![sb.name.clone()]);
        assert!(
            st.exec_commands
                .iter()
                .any(|(name, cmd)| name == &sb.name && cmd == "true"),
            "resize_sandbox must run readiness check after POST /restart"
        );
        let labels = &st.sprites.get(&sb.name).unwrap().labels;
        assert!(labels.iter().any(|l| l == "offrig:mem=4096"));
        assert!(labels.iter().any(|l| l == "offrig:managed=true"));
    }
}

#[tokio::test]
async fn open_worker_stream_cold_upload_64k_chunking_and_zero_5s_linger() {
    let srv = MockSpritesServer::start("tok-12345").await;
    {
        let mut st = srv.state.lock().unwrap();
        st.echo_worker_stream = true;
        st.linger_on_exit = true; // Server deliberately stalls 5 s after 0x03!
    }

    let tmp = tempfile_dir("sprites-worker-bin");
    let fake_worker = tmp.join("offrigd");
    std::fs::write(&fake_worker, b"\x7fELFfake-worker-binary-bytes").unwrap();

    let prov = SpritesProvider::new(SpritesProviderConfig {
        rig_name: "sprites-test".into(),
        api_url: srv.base_url.clone(),
        token: SecretValue::new("tok-12345".into()),
        token_descriptor: "env:SPRITES_TOKEN".into(),
        worker_bin: Some(fake_worker),
        lease_initial_delay_override: None,
        lease_refresh_override: None,
        idle_session_ttl_override: None,
    })
    .unwrap();

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Sandbox,
            "555555555555",
        ))
        .await
        .unwrap();

    // If `offrigd wait-ready` hits DinD readiness timeout, surface Timeout naming
    // `OFFRIG_SPRITES_DIND_TIMEOUT_SECS` (never `OFFRIG_DOCKER_TIMEOUT_SECS`).
    srv.state
        .lock()
        .unwrap()
        .fail_next_worker_setup_dind_timeout = true;
    match prov.open_worker_stream(&sb.id).await {
        Err(ProviderError::Timeout { env_var, .. }) => {
            assert_eq!(env_var, ENV_SPRITES_DIND_TIMEOUT_SECS);
        }
        Ok(_) => panic!("expected DinD readiness Timeout error"),
        Err(other) => {
            panic!("expected Timeout naming OFFRIG_SPRITES_DIND_TIMEOUT_SECS, got {other:?}")
        }
    }

    let t0 = Instant::now();
    let stream = prov.open_worker_stream(&sb.id).await.unwrap();

    // Cold upload happened via PUT /fs/write.
    {
        let st = srv.state.lock().unwrap();
        assert!(
            st.sprites
                .get(&sb.name)
                .unwrap()
                .uploaded_files
                .contains_key("/tmp/offrigd.upload")
        );
    }

    // Stream 150 KiB binary payload containing every byte 0x00..=0xFF.
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 256) as u8).collect();
    let expected = payload.clone();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        wr.write_all(&payload).await.unwrap();
        wr.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    rd.read_to_end(&mut echoed).await.unwrap();
    writer.await.unwrap();

    // Exact 8-bit parity, <= 64 KiB WS frames, AND zero 5-second Close linger!
    assert_eq!(echoed, expected);
    assert!(srv.state.lock().unwrap().ws_stdin_max_frame <= 64 * 1024);
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "stream lingered on 0x03 close: {:?}",
        t0.elapsed()
    );

    // Warm 1-RTT path: second open_worker_stream skips PUT /fs/write, dials exactly 1 WS,
    // and sources `/usr/local/lib/offrig/env.sh` ahead of `exec offrigd worker`.
    let warm_conns = Arc::new(AtomicUsize::new(0));
    {
        let mut st = srv.state.lock().unwrap();
        st.fs_write_calls.clear();
        st.exec_commands.clear();
        st.linger_on_exit = false;
        st.ws_open_connections = Arc::clone(&warm_conns);
    }
    let warm_stream = prov.open_worker_stream(&sb.id).await.unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert!(
            st.fs_write_calls.is_empty(),
            "1-RTT warm path must not re-upload offrigd"
        );
        assert_eq!(
            st.exec_commands.len(),
            1,
            "1-RTT warm path must use exactly 1 WS exec dial"
        );
        assert!(
            st.exec_commands[0]
                .1
                .contains("/usr/local/lib/offrig/env.sh"),
            "warm worker command must source /usr/local/lib/offrig/env.sh"
        );
    }
    assert_eq!(warm_conns.load(Ordering::Acquire), 1);

    // Dropping an idle worker stream tears down BOTH WS halves so the server sees EOF
    // immediately (never leaking an open TCP socket that would pin the Sprite `running`).
    drop(warm_stream);
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while warm_conns.load(Ordering::Acquire) > 0 {
        assert!(
            Instant::now() < close_deadline,
            "client drop of idle worker stream leaked open server WS connection"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stop_sandbox_lazy_leases_and_daemon_pool_idle_session_ttl() {
    let srv = MockSpritesServer::start("tok-12345").await;
    let prov = SpritesProvider::new(SpritesProviderConfig {
        rig_name: "sprites-test".into(),
        api_url: srv.base_url.clone(),
        token: SecretValue::new("tok-12345".into()),
        token_descriptor: "env:SPRITES_TOKEN".into(),
        worker_bin: None,
        lease_initial_delay_override: Some(Duration::from_millis(80)),
        lease_refresh_override: Some(Duration::from_millis(200)),
        idle_session_ttl_override: Some(Duration::from_millis(40)),
    })
    .unwrap();

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Sandbox,
            "666666666666",
        ))
        .await
        .unwrap();

    // Short Run (< 80 ms initial delay) emits ZERO Tasks API calls.
    srv.state.lock().unwrap().exec_commands.clear();
    run_with_lease_refresh(&prov, &sb.id, true, async {
        tokio::time::sleep(Duration::from_millis(20)).await;
    })
    .await;
    assert!(
        srv.state
            .lock()
            .unwrap()
            .exec_commands
            .iter()
            .all(|(_, c)| !c.contains("/v1/tasks/offrig-active"))
    );

    // Longer Run (> 80 ms) acquires Tasks API lease AND releases it on completion!
    run_with_lease_refresh(&prov, &sb.id, true, async {
        tokio::time::sleep(Duration::from_millis(120)).await;
    })
    .await;
    {
        let st = srv.state.lock().unwrap();
        assert!(
            st.exec_commands
                .iter()
                .any(|(_, c)| c.contains("-X PUT") && c.contains("/v1/tasks/offrig-active"))
        );
        assert!(
            st.exec_commands
                .iter()
                .any(|(_, c)| c.contains("-X DELETE") && c.contains("/v1/tasks/offrig-active"))
        );
    }

    // stop_sandbox kills active exec sessions on a running Sprite.
    {
        let mut st = srv.state.lock().unwrap();
        let sp = st.sprites.get_mut(&sb.name).unwrap();
        sp.status = "running".to_string();
        sp.active_exec_sessions = vec!["101".to_string(), "102".to_string()];
    }
    prov.stop_sandbox(&sb.id).await.unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.killed_exec_sessions.len(), 2);
    }

    // DaemonPool::evict_idle evicts pooled slot at Sprites' short idle_session_ttl (40 ms)
    // while retaining the local Worktree watch for watch_ttl (60 s)!
    let wt_dir = tempfile_dir("sprites-pool-wt");
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();
    let pool = DaemonPool::new(4);
    let prov_arc: Arc<dyn Provider> = Arc::new(prov);
    pool.register_rig_provider("sprites-test", "fp-1", prov_arc)
        .await;
    let _slot = pool
        .get_or_create_slot("sprites-test", "fp-1", &sb.id.0, &layout.worktree_hash)
        .await;
    let _watch = pool.get_or_create_watch(&layout).await;

    tokio::time::sleep(Duration::from_millis(60)).await;
    pool.evict_idle(Duration::from_secs(60)).await;
    let (sessions, watches) = pool.snapshot_status().await;
    assert!(
        sessions.is_empty(),
        "pooled Sprites slot should evict at idle_session_ttl"
    );
    assert_eq!(
        watches.len(),
        1,
        "local Worktree watcher should remain alive for watch_ttl"
    );

    // DefaultProviderFactory 9-slot credential_tag rotates provider on sprites_token change.
    let factory = DefaultProviderFactory::new();
    let rig_cfg = RigConfig {
        name: "sp".into(),
        provider: RigProviderConfig::Sprites {
            token: None,
            api_url: Some(srv.base_url.clone()),
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    let env1 = ProviderRuntimeEnv {
        sprites_token: Some(SecretValue::new("token-aaa".into())),
        ..Default::default()
    };
    let env2 = ProviderRuntimeEnv {
        sprites_token: Some(SecretValue::new("token-bbb".into())),
        ..Default::default()
    };
    let p1 = factory.provider_for_rig(&rig_cfg, &env1).await.unwrap();
    let p1_again = factory.provider_for_rig(&rig_cfg, &env1).await.unwrap();
    let p2 = factory.provider_for_rig(&rig_cfg, &env2).await.unwrap();
    assert!(Arc::ptr_eq(&p1, &p1_again));
    assert!(!Arc::ptr_eq(&p1, &p2));

    let _ = std::fs::remove_dir_all(&wt_dir);
}

#[tokio::test]
async fn cli_rig_add_doctor_config_and_snap_build_wiring() {
    let srv = MockSpritesServer::start("tok-cli-9999").await;
    let tmp = tempfile_dir("sprites-cli-test");
    let cfg_path = tmp.join("config.toml");
    let wt_dir = tmp.join("wt");
    std::fs::create_dir_all(&wt_dir).unwrap();
    std::fs::write(wt_dir.join("Cargo.lock"), "# lock\n").unwrap();

    let runtime_env = ProviderRuntimeEnv {
        sprites_token: Some(SecretValue::new("tok-cli-9999".into())),
        ..Default::default()
    };

    // Mismatched flag (--url instead of --api-url) fails cleanly.
    let bad_add = RigCommand::Add(Box::new(RigAddArgs {
        name: "my-sprites".into(),
        provider: RigProviderArg::Sprites,
        url: Some(srv.base_url.clone()),
        no_probe: true,
        ..RigAddArgs::default()
    }));
    assert!(
        run_rig_with_runtime_env(
            &bad_add,
            &cfg_path,
            &runtime_env,
            "nonexistent-ssh-bin",
            false
        )
        .await
        .is_err()
    );

    // Valid `offrig rig add --provider sprites` persists and probes cleanly.
    let ok_add = RigCommand::Add(Box::new(RigAddArgs {
        name: "my-sprites".into(),
        provider: RigProviderArg::Sprites,
        idle_minutes: Some(10),
        api_url: Some(srv.base_url.clone()),
        token_env: Some("MY_SPRITES_TOKEN".into()),
        default: true,
        ..RigAddArgs::default()
    }));
    let add_out = run_rig_with_runtime_env(
        &ok_add,
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert!(add_out.output.contains("my-sprites"));
    assert!(add_out.output.contains("Probed sprites"));

    // Reload persisted user config and verify endpoint_fingerprint & docker=host refusal.
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let loaded = ResolvedConfig::load_with_env(&wt_dir, |k| {
        if k == offrig::config::ENV_OFFRIG_CONFIG {
            Some(cfg_path_str.clone())
        } else {
            None
        }
    })
    .unwrap();
    let rig = loaded.resolve_active_rig("my-sprites").unwrap();
    assert_eq!(rig.provider_kind(), "sprites");
    assert!(rig.is_hosted_cloud());
    assert!(!rig.requires_ssh_client());
    assert_eq!(
        rig.endpoint_fingerprint(&ProviderRuntimeEnv::default()),
        format!("sprites:{}:env:MY_SPRITES_TOKEN", srv.base_url)
    );
    assert!(matches!(
        rig.provider,
        RigProviderConfig::Sprites {
            token: Some(SecretSource::Env { ref var }),
            ..
        } if var == "MY_SPRITES_TOKEN"
    ));

    // `offrig rig doctor --json` passes SSH checks and surfaces org diagnostics.
    let doc_out = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("my-sprites".into()),
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "nonexistent-ssh-bin",
        false,
    )
    .await
    .unwrap();
    assert!(doc_out.output.contains("not required for sprites Rig"));
    assert!(doc_out.output.contains("mock-org"));

    // `offrig snap build deps` fails fast Unsupported; `snap build base` succeeds;
    // SnapshotStore::resolve_parent skips builder and sets needs_incremental_deps=true.
    let prov = srv.provider("tok-cli-9999");
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();
    let base_out = run_snap_with_config(
        &prov,
        &loaded,
        &layout,
        &SnapCommand::Build {
            target: SnapBuildTarget::Base,
            force: false,
            no_cache: false,
            rig: Some("my-sprites".into()),
        },
    )
    .await
    .unwrap();
    assert!(base_out.contains("virtual; applied per-Sandbox on creation"));

    let deps_err = run_snap_with_config(
        &prov,
        &loaded,
        &layout,
        &SnapCommand::Build {
            target: SnapBuildTarget::Deps,
            force: false,
            no_cache: false,
            rig: Some("my-sprites".into()),
        },
    )
    .await
    .unwrap_err();
    assert!(deps_err.to_string().contains("shared Deps Snapshots"));

    let store = SnapshotStore::new(&prov);
    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let parent = store
        .resolve_parent_for_new_sandbox(
            &layout,
            &loaded,
            &base_ref,
            &DepsPlan::Active {
                lockfiles: vec!["Cargo.lock".into()],
                command: "cargo fetch".into(),
                lock_hash: "abcdef0123456789".into(),
                source: offrig::snapshot::DepsPlanSource::AutoDetected,
                warnings: vec![],
            },
            true,
        )
        .await
        .unwrap();
    assert!(parent.needs_incremental_deps);
    assert_eq!(parent.snapshot.id, base_ref.id);
    assert!(srv.state.lock().unwrap().sprites.is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn ws_error_frames_redaction_and_404_mappings() {
    let secret = "ws-super-secret-token-7788";
    let srv = MockSpritesServer::start(secret).await;
    let prov = srv.provider(secret);

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Sandbox,
            "777777777777",
        ))
        .await
        .unwrap();

    // Put sb to warm so start_sandbox dials WS exec `true` (and refresh_lease dials WS directly).
    srv.state
        .lock()
        .unwrap()
        .sprites
        .get_mut(&sb.name)
        .unwrap()
        .status = "warm".to_string();

    // Error JSON text frame over WS exec fails cleanly and redacts the secret token.
    srv.state.lock().unwrap().emit_ws_error_frame = Some(format!("vm exec failed: {secret}"));
    let err_frame = prov.start_sandbox(&sb.id).await.unwrap_err().to_string();
    assert!(err_frame.contains("vm exec failed"));
    assert!(!err_frame.contains(secret));

    // WS 401 handshake error (via direct WS dial in refresh_lease) redacts the bearer token.
    let bad_secret = "wrong-ws-bearer-secret-5544";
    let bad_prov = srv.provider(bad_secret);
    let err401 = bad_prov.refresh_lease(&sb.id).await.unwrap_err();
    let err401_msg = err401.to_string();
    assert!(err401_msg.contains("401"));
    assert!(!err401_msg.contains(bad_secret));

    // WS 404 on missing Sprite (via direct WS dial in refresh_lease) returns
    // SandboxNotFound(sprite_name), NOT rig_name.
    let missing_id = offrig::provider::SandboxId("offrig-missing-sprite".into());
    let err_ws404 = prov.refresh_lease(&missing_id).await.unwrap_err();
    match err_ws404 {
        ProviderError::SandboxNotFound(name) => assert_eq!(name, "offrig-missing-sprite"),
        other => panic!("expected SandboxNotFound(sprite_name), got {other:?}"),
    }

    // POST /checkpoint 404 on missing Sprite returns SandboxNotFound (not SnapshotNotFound).
    let meta = SnapshotMeta {
        kind: SnapshotKind::Saved,
        name: Some("missing-sb".into()),
        env_hash: "1122334455667788".into(),
        repo: None,
        lock_hash: None,
        arch: TargetArch::X86_64,
        source_sandbox: Some(missing_id.0.clone()),
    };
    let err_cp404 = prov.capture_snapshot(&missing_id, &meta).await.unwrap_err();
    assert!(matches!(err_cp404, ProviderError::SandboxNotFound(_)));
}

#[tokio::test]
async fn snap_save_validates_upfront_rollback_preserves_sandbox_and_list_dedups_before_filtering() {
    let srv = MockSpritesServer::start("tok-snap-1234").await;
    let prov = srv.provider("tok-snap-1234");
    let tmp = tempfile_dir("sprites-snap-cmd");
    let wt_dir = tmp.join("wt");
    std::fs::create_dir_all(&wt_dir).unwrap();
    let cfg_path = tmp.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "default_rig = \"my-sprites\"\n\
             [rigs.my-sprites]\n\
             provider = \"sprites\"\n\
             api_url = \"{}\"\n",
            srv.base_url
        ),
    )
    .unwrap();
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let loaded = ResolvedConfig::load_with_env(&wt_dir, |k| {
        if k == offrig::config::ENV_OFFRIG_CONFIG {
            Some(cfg_path_str.clone())
        } else {
            None
        }
    })
    .unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let mut create_req = sample_create_req(
        base_ref.clone(),
        SandboxKind::Sandbox,
        &layout.worktree_hash,
    );
    create_req.repo_id = layout.repo_id.clone();
    create_req.repo_slug = layout.repo_slug.clone();
    let sb = prov.create_sandbox(&create_req).await.unwrap();
    let sb_other = prov
        .create_sandbox(&sample_create_req(
            base_ref.clone(),
            SandboxKind::Sandbox,
            "999999999999",
        ))
        .await
        .unwrap();

    // Without offrig:has_saved=1, delete_sandbox_warning is None.
    assert!(prov.delete_sandbox_warning(&sb).is_none());

    // `offrig sandbox status --json` must match the 12-char `offrig:wt` label against the
    // 64-char `layout.worktree_hash` via prefix matching so drift fields are populated!
    let status_out = run_sandbox_with_config(
        &prov,
        &loaded,
        &layout,
        &SandboxCommand::Status {
            target: None,
            rig: Some("my-sprites".into()),
            json: true,
        },
    )
    .await
    .unwrap();
    let status_json: Value = serde_json::from_str(&status_out).unwrap();
    assert!(
        status_json["env_drifted"].is_boolean(),
        "expected env_drifted bool in sandbox status JSON, got {status_json}"
    );
    assert_eq!(status_json["docker_drifted"], Value::Bool(false));

    // Put sb to warm and attempt `snap save -invalid`: must fail upfront WITHOUT waking sb!
    {
        let mut st = srv.state.lock().unwrap();
        st.sprites.get_mut(&sb.name).unwrap().status = "warm".to_string();
        st.exec_commands.clear();
        st.checkpoint_list_calls.clear();
    }
    let invalid_err = run_snap_with_config(
        &prov,
        &loaded,
        &layout,
        &SnapCommand::Save {
            name: "-invalid".into(),
            rig: Some("my-sprites".into()),
            force: false,
            allow_secrets: false,
        },
    )
    .await
    .unwrap_err();
    assert!(invalid_err.to_string().contains("invalid"));
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.sprites.get(&sb.name).unwrap().status, "warm");
        assert!(st.exec_commands.is_empty());
        assert!(st.checkpoint_list_calls.is_empty());
    }

    // Capture a real Saved Snapshot on sb, then verify delete_sandbox_warning triggers.
    let save_out = run_snap_with_config(
        &prov,
        &loaded,
        &layout,
        &SnapCommand::Save {
            name: "clean-state".into(),
            rig: Some("my-sprites".into()),
            force: false,
            allow_secrets: true,
        },
    )
    .await
    .unwrap();
    assert!(save_out.contains("Saved Snapshot") && save_out.contains("clean-state"));
    let refreshed_sb = prov
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let warn = prov
        .delete_sandbox_warning(&refreshed_sb)
        .expect("should warn when offrig:has_saved=1 is set");
    assert!(warn.contains("Saved Snapshot(s)"));

    // Verify `rollback_sandbox(None, ...)` and cross-Sandbox rollback return Unsupported
    // naming the owning Sandbox.
    let saved_info = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let none_err = prov
        .rollback_sandbox(None, &saved_info, &create_req)
        .await
        .unwrap_err();
    assert!(matches!(none_err, ProviderError::Unsupported { .. }));
    assert!(none_err.to_string().contains(&sb.name));
    let cross_err = prov
        .rollback_sandbox(Some(&sb_other.id), &saved_info, &create_req)
        .await
        .unwrap_err();
    assert!(matches!(cross_err, ProviderError::Unsupported { .. }));
    assert!(cross_err.to_string().contains(&sb.name));

    // Full `SnapCommand::Rollback` restores sb in place WITHOUT deleting sb!
    let rb_out = run_snap_with_config(
        &prov,
        &loaded,
        &layout,
        &SnapCommand::Rollback {
            name: "clean-state".into(),
            rig: Some("my-sprites".into()),
        },
    )
    .await
    .unwrap();
    assert!(rb_out.contains("Rolled back Sandbox"));
    {
        let st = srv.state.lock().unwrap();
        assert!(st.sprites.contains_key(&sb.name));
        assert_eq!(st.restore_calls.len(), 1);
    }

    // Filter-after-dedup: if an older checkpoint and newer checkpoint share name "dup-snap"
    // with different env hashes, filtering by the OLD env hash must NOT resurrect the older one.
    {
        let mut st = srv.state.lock().unwrap();
        let sp = st.sprites.get_mut(&sb.name).unwrap();
        sp.checkpoints.push(MockCheckpoint {
            id: "v50".into(),
            create_time: "2026-12-02T20:30:00Z".into(),
            comment: Some(
                r#"{"offrig":1,"kind":"saved","name":"dup-snap","env":"aaaa11112222","arch":"amd64"}"#
                    .into(),
            ),
            health: None,
            is_auto: false,
        });
        sp.checkpoints.push(MockCheckpoint {
            id: "v51".into(),
            create_time: "2026-12-02T20:31:00Z".into(),
            comment: Some(
                r#"{"offrig":1,"kind":"saved","name":"dup-snap","env":"bbbb33334444","arch":"amd64"}"#
                    .into(),
            ),
            health: None,
            is_auto: false,
        });
    }
    let old_env_matches = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            env_hash: Some("aaaa11112222".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        old_env_matches.is_empty(),
        "superseded older checkpoint must not be resurrected by env_hash filter"
    );
    let new_env_matches = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            env_hash: Some("bbbb33334444".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(new_env_matches.len(), 1);
    assert_eq!(new_env_matches[0].id.0, format!("{}/v51", sb.name));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn daemon_pool_refresh_active_leases_active_run_guard_invalidation_and_failed_refresh_no_release()
 {
    let srv = MockSpritesServer::start("tok-lease-9999").await;
    let prov = SpritesProvider::new(SpritesProviderConfig {
        rig_name: "sprites-test".into(),
        api_url: srv.base_url.clone(),
        token: SecretValue::new("tok-lease-9999".into()),
        token_descriptor: "env:SPRITES_TOKEN".into(),
        worker_bin: None,
        lease_initial_delay_override: Some(Duration::from_millis(60)),
        lease_refresh_override: Some(Duration::from_millis(120)),
        idle_session_ttl_override: Some(Duration::from_millis(80)),
    })
    .unwrap();

    let base_ref = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "1122334455667788".into(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: String::new(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    let sb = prov
        .create_sandbox(&sample_create_req(
            base_ref,
            SandboxKind::Sandbox,
            "888888888888",
        ))
        .await
        .unwrap();

    // 1. Failed refresh_lease in run_with_lease_refresh must NOT invoke release_lease!
    {
        let mut st = srv.state.lock().unwrap();
        st.exec_commands.clear();
        st.fail_next_lease_refresh = true;
    }
    run_with_lease_refresh(&prov, &sb.id, true, async {
        tokio::time::sleep(Duration::from_millis(100)).await;
    })
    .await;
    {
        let st = srv.state.lock().unwrap();
        assert!(
            st.exec_commands
                .iter()
                .any(|(_, c)| c.contains("-X PUT") && c.contains("/v1/tasks/offrig-active")),
            "expected failed PUT attempt"
        );
        assert!(
            st.exec_commands
                .iter()
                .all(|(_, c)| !(c.contains("-X DELETE") && c.contains("/v1/tasks/offrig-active"))),
            "failed refresh_lease must not trigger release_lease"
        );
    }

    // 2. DaemonPool::refresh_active_leases + ActiveRunGuard::drop idle reset + invalidate_sandbox.
    let wt_dir = tempfile_dir("sprites-pool-lease");
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();
    let pool = DaemonPool::new(4);
    let prov_arc: Arc<dyn Provider> = Arc::new(prov);
    pool.register_rig_provider("sprites-test", "fp-lease", prov_arc)
        .await;
    let slot = pool
        .get_or_create_slot("sprites-test", "fp-lease", &sb.id.0, &layout.worktree_hash)
        .await;

    srv.state.lock().unwrap().exec_commands.clear();
    let run_guard = pool.begin_run(Some(Arc::clone(&slot)));
    // First tick records active_since without acquiring lease yet (< 60 ms).
    pool.refresh_active_leases().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Past initial delay (60 ms) AND past idle_session_ttl (80 ms): acquire lease!
    pool.refresh_active_leases().await;
    let put_deadline = Instant::now() + Duration::from_secs(2);
    while !srv
        .state
        .lock()
        .unwrap()
        .exec_commands
        .iter()
        .any(|(_, c)| c.contains("-X PUT") && c.contains("/v1/tasks/offrig-active"))
    {
        assert!(
            Instant::now() < put_deadline,
            "DaemonPool::refresh_active_leases did not acquire lease"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Dropping ActiveRunGuard bumps last_used_at, so immediate evict_idle MUST NOT evict the slot!
    drop(run_guard);
    pool.evict_idle(Duration::from_secs(60)).await;
    let (sessions_after_drop, _) = pool.snapshot_status().await;
    assert_eq!(
        sessions_after_drop.len(),
        1,
        "ActiveRunGuard::drop must reset last_used_at so slot is not immediately evicted"
    );

    // Next refresh_active_leases sees active_runs == 0 and lease_acquired == true -> releases lease!
    pool.refresh_active_leases().await;
    let del_deadline = Instant::now() + Duration::from_secs(2);
    while !srv
        .state
        .lock()
        .unwrap()
        .exec_commands
        .iter()
        .any(|(_, c)| c.contains("-X DELETE") && c.contains("/v1/tasks/offrig-active"))
    {
        assert!(
            Instant::now() < del_deadline,
            "DaemonPool::refresh_active_leases did not release lease after run completed"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Local daemon slot invalidation evicts the rolled-back/deleted Sandbox slot immediately.
    pool.invalidate_sandbox("sprites-test", Some(&sb.id.0), None)
        .await;
    let (sessions_after_inv, _) = pool.snapshot_status().await;
    assert!(sessions_after_inv.is_empty());

    let _ = std::fs::remove_dir_all(&wt_dir);
}

fn tempfile_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "offrig-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct SpritesConformanceFixture {
    _srv: MockSpritesServer,
    provider: SpritesProvider,
}

#[async_trait::async_trait]
impl common::provider_conformance::ProviderConformanceFixture for SpritesConformanceFixture {
    type Provider = SpritesProvider;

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

    fn invalid_saved_snapshot_names(&self) -> &'static [&'static str] {
        &["-leading-hyphen", "bad/slash", "bad space"]
    }
}

#[tokio::test]
async fn sprites_provider_conformance_suite() {
    let token = "spr_conformance_secret_token_1234";
    let srv = MockSpritesServer::start(token).await;
    let provider = srv.provider(token);
    let fixture = SpritesConformanceFixture {
        _srv: srv,
        provider,
    };
    common::provider_conformance::run_provider_conformance_suite::<SpritesProvider, _>(&fixture)
        .await;
}
