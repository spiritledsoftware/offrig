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
use offrig::config::DockerMode;
use offrig::daemon::pool::DaemonPool;
use offrig::provider::sprites::{
    ENV_SPRITES_DIND_TIMEOUT_SECS, LBL_SPRITES_HAS_SAVED, SPRITES_DEFAULT_MEMORY_MIB,
    SpritesProvider, SpritesProviderConfig,
};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, CreateSandboxReq, Provider, ProviderError, ResourceSpec,
    SandboxKind, SnapshotFilter, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
    run_with_lease_refresh,
};
use offrig::secrets::SecretValue;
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
    checkpoint_post_calls: Vec<String>,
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
    fail_next_put_label: bool,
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
    if full_cmd.contains("/tmp/offrigd.upload.")
        && full_cmd.contains("/usr/local/bin/.offrigd.new.")
        && full_cmd.contains("install -m 0755")
        && full_cmd.contains("/usr/local/bin/offrigd")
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
                if st.fail_next_put_label {
                    st.fail_next_put_label = false;
                    return (
                        500,
                        "application/json",
                        vec![],
                        br#"{"error":"label write failed"}"#.to_vec(),
                    );
                }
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
        st.checkpoint_post_calls.push(sprite_name.clone());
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
                .keys()
                .any(|k| k.starts_with("/tmp/offrigd.upload."))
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

#[cfg(unix)]
#[tokio::test]
async fn provisioned_env_sh_bypasses_sprite_cargo_wrapper_and_preserves_cache() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let srv = MockSpritesServer::start("tok-12345").await;
    let tmp = tempfile_dir("sprites-env-sh");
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
            "666666666666",
        ))
        .await
        .unwrap();

    let extract_env_sh = |script: &str| -> String {
        let start_marker =
            "cat <<'OFFRIG_ENV_EOF' | sudo tee /usr/local/lib/offrig/env.sh >/dev/null\n";
        let start = script
            .find(start_marker)
            .expect("env.sh heredoc start marker missing")
            + start_marker.len();
        let end = script[start..]
            .find("\nOFFRIG_ENV_EOF\n")
            .expect("env.sh heredoc end marker missing");
        script[start..start + end].to_string()
    };

    let provision_script = srv
        .state
        .lock()
        .unwrap()
        .exec_commands
        .iter()
        .find(|(_, cmd)| cmd.contains("/usr/local/lib/offrig/env.sh"))
        .map(|(_, cmd)| cmd.clone())
        .expect("create_sandbox must write /usr/local/lib/offrig/env.sh");
    let env_sh = extract_env_sh(&provision_script);
    let marker = env_sh
        .lines()
        .next()
        .expect("env.sh must start with a version marker line");
    assert!(
        marker.starts_with("# offrig-sprite-env-v"),
        "expected env.sh version marker, got `{marker}`"
    );

    // Cold worker setup also installs the exact same `env.sh` and the warm-stream probe gates on
    // its version marker so pre-fix warm Sprites heal automatically on next connection.
    srv.state.lock().unwrap().exec_commands.clear();
    let _stream = prov.open_worker_stream(&sb.id).await.unwrap();
    {
        let st = srv.state.lock().unwrap();
        let warm_cmd = st
            .exec_commands
            .iter()
            .find(|(_, cmd)| cmd.contains("OFFRIG_STREAM_GO"))
            .map(|(_, cmd)| cmd.as_str())
            .expect("open_worker_stream must invoke warm probe");
        assert!(
            warm_cmd.contains(marker),
            "warm stream gate must verify env.sh version marker `{marker}`"
        );
        let cold_setup_cmd = st
            .exec_commands
            .iter()
            .find(|(_, cmd)| cmd.contains("/tmp/offrigd.upload."))
            .map(|(_, cmd)| cmd.as_str())
            .expect("cold open_worker_stream must run supervisor/worker setup");
        assert_eq!(
            extract_env_sh(cold_setup_cmd),
            env_sh,
            "cold worker setup must install the exact same env.sh as create_sandbox"
        );
    }

    // Simulate Fly Sprites' real filesystem layout in a temp directory:
    // - `<root>/.sprite/bin/cargo`: the stock wrapper that fails when CARGO_HOME=/var/cache/offrig/cargo
    // - `<root>/.sprite/languages/rust/cargo/bin/cargo`: the real preinstalled binary
    // - `<root>/.sprite/languages/rust/rustup`: the preinstalled rustup home
    let sprite_root = tmp.join("sprite");
    let sprite_bin = sprite_root.join("bin");
    let rust_cargo_bin = sprite_root.join("languages/rust/cargo/bin");
    let rust_rustup = sprite_root.join("languages/rust/rustup");
    let home_dir = tmp.join("home");
    std::fs::create_dir_all(&sprite_bin).unwrap();
    std::fs::create_dir_all(&rust_cargo_bin).unwrap();
    std::fs::create_dir_all(&rust_rustup).unwrap();
    std::fs::create_dir_all(home_dir.join(".local/bin")).unwrap();

    let failing_wrapper = sprite_bin.join("cargo");
    std::fs::write(
        &failing_wrapper,
        format!(
            "#!/bin/sh\n\
             export RUSTUP_HOME=\"${{RUSTUP_HOME:-{}}}\"\n\
             export CARGO_HOME=\"${{CARGO_HOME:-{}}}\"\n\
             exec \"$CARGO_HOME/bin/$(basename \"$0\")\" \"$@\"\n",
            rust_rustup.display(),
            sprite_root.join("languages/rust/cargo").display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&failing_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    let real_cargo = rust_cargo_bin.join("cargo");
    std::fs::write(
        &real_cargo,
        "#!/bin/sh\nprintf 'real-cargo|%s|%s\\n' \"${CARGO_HOME:-}\" \"${RUSTUP_HOME:-}\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&real_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

    let localized_env_sh = env_sh.replace("/.sprite", &sprite_root.display().to_string());
    let env_sh_path = tmp.join("env.sh");
    std::fs::write(&env_sh_path, &localized_env_sh).unwrap();

    let run_sh = |script: &str, path: &str, extra_env: &[(&str, &str)]| -> String {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-eu", "-c", script])
            .env_clear()
            .env("HOME", &home_dir)
            .env("PATH", path);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "shell snippet failed (exit={:?}, stderr={})",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    let initial_path = format!(
        "{}:{}:/usr/bin:/bin",
        home_dir.join(".local/bin").display(),
        sprite_bin.display()
    );

    // 1. Default Sprite invocation: `cargo` hits preinstalled toolchain, NOT the failing wrapper,
    //    preserves `CARGO_HOME=/var/cache/offrig/cargo`, and defaults `RUSTUP_HOME`.
    let default_out = run_sh(
        &format!(". '{}' && cargo", env_sh_path.display()),
        &initial_path,
        &[],
    );
    assert_eq!(
        default_out,
        format!(
            "real-cargo|/var/cache/offrig/cargo|{}",
            rust_rustup.display()
        )
    );

    // 2. Explicit `RUSTUP_HOME` is preserved rather than overwritten.
    let custom_out = run_sh(
        &format!(
            ". '{}' && printf '%s\\n' \"$RUSTUP_HOME\"",
            env_sh_path.display()
        ),
        &initial_path,
        &[("RUSTUP_HOME", "/custom/rustup")],
    );
    assert_eq!(custom_out, "/custom/rustup");

    // 3. PATH precedence and idempotency across repeated sourcing:
    //    mise shims > $HOME/.local/bin > /var/cache/offrig/cargo/bin > /.sprite/languages/rust/cargo/bin > /.sprite/bin.
    let final_path = run_sh(
        &format!(
            ". '{p}' && . '{p}' && printf '%s\\n' \"$PATH\"",
            p = env_sh_path.display()
        ),
        &initial_path,
        &[],
    );
    let entries: Vec<&str> = final_path.split(':').collect();
    let idx = |needle: &str| {
        entries
            .iter()
            .position(|e| *e == needle)
            .unwrap_or_else(|| panic!("expected `{needle}` in PATH `{final_path}`"))
    };
    let mise_idx = idx("/var/cache/offrig/mise/shims");
    let local_bin_str = home_dir.join(".local/bin").display().to_string();
    let local_idx = idx(&local_bin_str);
    let cargo_cache_bin_idx = idx("/var/cache/offrig/cargo/bin");
    let rust_bin_str = rust_cargo_bin.display().to_string();
    let rust_bin_idx = idx(&rust_bin_str);
    let sprite_bin_str = sprite_bin.display().to_string();
    let sprite_bin_idx = idx(&sprite_bin_str);
    assert!(mise_idx < local_idx);
    assert!(local_idx < cargo_cache_bin_idx);
    assert!(cargo_cache_bin_idx < rust_bin_idx);
    assert!(rust_bin_idx < sprite_bin_idx);
    assert_eq!(
        entries.iter().filter(|e| **e == rust_bin_str).count(),
        1,
        "preinstalled rust bin must not be duplicated on repeated sourcing"
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| **e == "/var/cache/offrig/cargo/bin")
            .count(),
        1,
        "/var/cache/offrig/cargo/bin must not be duplicated on repeated sourcing"
    );

    // 4. Inverted incoming PATH (`/.sprite/bin` ahead of `/.sprite/languages/rust/cargo/bin`)
    //    is repaired so preinstalled `cargo` still wins over the wrapper, and stays idempotent.
    let inverted_path = format!(
        "{}:{}:/usr/bin:/bin",
        sprite_bin.display(),
        rust_cargo_bin.display()
    );
    let inverted_out = run_sh(
        &format!(". '{p}' && . '{p}' && cargo", p = env_sh_path.display()),
        &inverted_path,
        &[],
    );
    assert_eq!(
        inverted_out,
        format!(
            "real-cargo|/var/cache/offrig/cargo|{}",
            rust_rustup.display()
        )
    );

    // 5. When `/.sprite/languages/rust` is absent, `RUSTUP_HOME` stays unset and no phantom dir is added.
    let missing_root = tmp.join("no-sprite");
    let missing_env_sh = env_sh.replace("/.sprite", &missing_root.display().to_string());
    let missing_env_sh_path = tmp.join("env-missing.sh");
    std::fs::write(&missing_env_sh_path, &missing_env_sh).unwrap();
    let missing_stdout = run_sh(
        &format!(
            ". '{}' && printf '%s|%s\\n' \"${{RUSTUP_HOME:-UNSET}}\" \"$PATH\"",
            missing_env_sh_path.display()
        ),
        "/usr/bin:/bin",
        &[],
    );
    let (rustup_val, missing_path) = missing_stdout.split_once('|').unwrap();
    assert_eq!(rustup_val, "UNSET");
    assert!(!missing_path.contains("languages/rust/cargo/bin"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn auth_errors_guide_flyv1_to_fm2_and_legacy_tokens_without_leaking_secrets() {
    let assert_flyv1_hint_without_leak = |err: ProviderError, secret_fragment: &str| {
        assert!(matches!(err, ProviderError::DaemonUnreachable(_)));
        let msg = err.to_string();
        assert!(msg.contains("FlyV1"), "expected FlyV1 hint in `{msg}`");
        assert!(msg.contains("fm2_"), "expected fm2_ format hint in `{msg}`");
        assert!(
            msg.contains("<org>/<id>/<secret>"),
            "expected legacy token format hint in `{msg}`"
        );
        assert!(
            msg.contains("https://sprites.dev/account"),
            "expected account URL in `{msg}`"
        );
        assert!(
            !msg.contains(secret_fragment),
            "error message must never leak token secret: `{msg}`"
        );
    };

    let valid_fm2 = "fm2_valid_sprites_token_secret_98765";
    let srv = MockSpritesServer::start(valid_fm2).await;

    // 1. Valid `fm2_...` token authenticates cleanly.
    let ok_prov = srv.provider(valid_fm2);
    ok_prov
        .probe()
        .await
        .expect("valid fm2_ token must pass probe");

    // 2. Fly.io `FlyV1 fm2_...` macaroon gets a 401 hint naming both `fm2_...` and legacy
    //    `<org>/<id>/<secret>` formats while never leaking the token secret.
    let secret_fragment = "fm2_macaroon_secret_should_not_leak";
    let flyv1_prov = srv.provider(&format!("FlyV1 {secret_fragment}"));
    let err = flyv1_prov.probe().await.unwrap_err();
    assert_flyv1_hint_without_leak(err, secret_fragment);

    // 3. Invalid plain `fm2_...` token gets a clean 401 error WITHOUT the false-positive FlyV1 hint.
    let bad_fm2 = "fm2_revoked_secret_should_not_leak";
    let bad_prov = srv.provider(bad_fm2);
    let bad_err = bad_prov.probe().await.unwrap_err();
    assert!(matches!(bad_err, ProviderError::DaemonUnreachable(_)));
    let bad_msg = bad_err.to_string();
    assert!(
        !bad_msg.contains("FlyV1"),
        "plain fm2_ token must not trigger FlyV1 macaroon hint: `{bad_msg}`"
    );
    assert!(
        !bad_msg.contains(bad_fm2),
        "error message must never leak token secret: `{bad_msg}`"
    );

    // 4. WebSocket 401 with `FlyV1` macaroon also surfaces the updated hint without leaking secrets.
    let ws_err = flyv1_prov
        .refresh_lease(&offrig::provider::SandboxId("offrig-sb-dummy".into()))
        .await
        .unwrap_err();
    assert_flyv1_hint_without_leak(ws_err, secret_fragment);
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

#[tokio::test]
async fn sprites_provision_flock_stop_supervisor_and_label_before_checkpoint() {
    let token = "spr_p1_29_30_secret";
    let srv = MockSpritesServer::start(token).await;
    let tmp = std::env::temp_dir().join(format!("offrig-sprites-p1-29-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let fake_elf = tmp.join("offrigd-linux-amd64");
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    std::fs::write(&fake_elf, &elf).unwrap();

    let prov = SpritesProvider::new(SpritesProviderConfig {
        rig_name: "sprites-p1".to_string(),
        api_url: srv.base_url.clone(),
        token: SecretValue::new(token.to_string()),
        token_descriptor: "env:SPRITES_TOKEN".to_string(),
        worker_bin: Some(fake_elf),
        lease_initial_delay_override: None,
        lease_refresh_override: None,
        idle_session_ttl_override: None,
    })
    .unwrap();

    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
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
            worktree_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            worktree_path: "/tmp/wt".to_string(),
            repo_id: "my-repo".to_string(),
            repo_slug: "my-repo".to_string(),
            lock_hash: "2222222222222222222222222222222222222222222222222222222222222222"
                .to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // P1-29: cold provision uses unique per-call temp paths, root flock + 9>&-,
    // stop-supervisor --if-stale (no pkill), and --match-self.
    let _stream = prov.open_worker_stream(&sb.id).await.unwrap();
    {
        let st = srv.state.lock().unwrap();
        let cold_cmd = st
            .exec_commands
            .iter()
            .find(|(_, cmd)| cmd.contains("/tmp/offrigd.upload."))
            .map(|(_, cmd)| cmd.as_str())
            .expect("cold provision command must be recorded");
        assert!(cold_cmd.contains("sudo sh -eu -c "));
        assert!(cold_cmd.contains("/run/offrig/worker-provision.lock"));
        assert!(cold_cmd.contains("flock -x 9"));
        assert!(cold_cmd.contains("/run/offrig/worker-provision.lockdir"));
        assert!(cold_cmd.contains("trap cleanup EXIT"));
        assert!(cold_cmd.contains("9>&- &"));
        assert!(
            cold_cmd.contains(
                "stop-supervisor --socket /run/offrig/supervisor.sock --if-stale --timeout-secs 10 || true"
            )
        );
        assert!(cold_cmd.contains("--match-self"));
        assert!(!cold_cmd.contains("pkill"));
        assert!(
            st.sprites
                .get(&sb.name)
                .unwrap()
                .uploaded_files
                .keys()
                .any(|k| k.starts_with("/tmp/offrigd.upload.")
                    && k.len() > "/tmp/offrigd.upload.".len())
        );
    }

    // P1-30: label PUT failure MUST abort before POST /checkpoint is ever called.
    srv.state.lock().unwrap().fail_next_put_label = true;
    let err = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                arch: TargetArch::X86_64,
                env_hash: base.env_hash.clone(),
                lock_hash: None,
                repo: Some("my-repo".to_string()),
                name: Some("before-risky-op".to_string()),
                source_sandbox: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("500") || err.to_string().contains("label"),
        "expected label write error: {err}"
    );
    assert!(
        srv.state.lock().unwrap().checkpoint_post_calls.is_empty(),
        "POST /checkpoint must never run when upfront label write fails"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}
