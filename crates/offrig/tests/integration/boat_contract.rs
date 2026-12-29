//! Offline contract test suite for `BoatProvider`, active-hold lease refresh,
//! isolated SSH keypair + per-stream `hostKey` pinning, and shared conformance
//! (`SPI-1495`, `ADR-0016`).
//!
//! Uses a zero-extra-dependency in-process mock `boat.dev` HTTP/1.1 server
//! (`tokio::net::TcpListener`), stub `ssh` and `ssh-keygen` scripts, and the real locally
//! built host `offrigd` binary for genuine `yamux` delta sync, remote execution, and
//! **Write-back**.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::{SocketTempDir, offrigd_bin};

use offrig::cli::{JsonMode, RunArgs};
use offrig::config::{
    BoatMachineType, DockerMode, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
};
use offrig::daemon::client::{DaemonConnectOutcome, connect_or_start_with_spawner};
use offrig::daemon::pool::StaticProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::provider::boat::{BoatProvider, BoatProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, CreateSandboxReq, Provider, ProviderError, ResourceSpec,
    SandboxFilter, SandboxId, SandboxKind, SandboxState, TargetArch,
};
use offrig::runner::{
    RunIoConfig, build_daemon_run_request, run_via_daemon_stream, run_with_provider_and_config,
};
use offrig::secrets::SecretValue;
use offrig::sync::WorktreeLayout;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("offrig-boat-{tag}-{}-{n}", std::process::id()));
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

fn write_stub_ssh_keygen(script_path: &Path) {
    let script = r#"#!/bin/sh
set -eu
if [ "${1:-}" = "-?" ]; then
  echo "usage: ssh-keygen [-t type] [-f output_keyfile]" >&2
  exit 1
fi
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -f) OUT="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'FAKE-ED25519-PRIVATE-KEY\n' > "$OUT"
chmod 0600 "$OUT"
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBoatClientKey offrig-boat\n' > "${OUT}.pub"
chmod 0644 "${OUT}.pub"
"#;
    fs::write(script_path, script).unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn write_stub_boat_ssh(
    script_path: &Path,
    host_offrigd: &Path,
    remote_root: &Path,
    expected_fp: &str,
    expected_host: &str,
    expected_port: u16,
    expected_host_key: &str,
    log_path: &Path,
) {
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG="{log}"
REMOTE_ROOT="{remote_root}"
HOST_OFFRIGD="{host_offrigd}"
EXPECTED_FP="{expected_fp}"
EXPECTED_HOST="{expected_host}"
EXPECTED_PORT="{expected_port}"
EXPECTED_HOST_KEY="{expected_host_key}"

if [ "${{1:-}}" = "-V" ]; then
  echo "OpenSSH_9.9p1, LibreSSL 3.3.6" >&2
  exit 0
fi

CFG=""
while [ $# -gt 0 ]; do
  case "$1" in
    -F) CFG="$2"; shift 2 ;;
    -T) shift ;;
    -e) shift 2 ;;
    --) shift; break ;;
    *) shift ;;
  esac
done
HOST_ALIAS="$1"; shift
REMOTE_CMD="$*"

# Verify isolated 0600 ssh_config & pinned per-stream 0600 known_hosts.
grep -q "HostName $EXPECTED_HOST" "$CFG"
grep -q "Port $EXPECTED_PORT" "$CFG"
grep -q "IdentitiesOnly yes" "$CFG"
grep -q "IdentityAgent none" "$CFG"
grep -q "StrictHostKeyChecking yes" "$CFG"
grep -q "GlobalKnownHostsFile /dev/null" "$CFG"
KH_PATH="$(sed -n 's/^  UserKnownHostsFile "\(.*\)"$/\1/p' "$CFG")"
[ -f "$KH_PATH" ]
grep -Fq "$EXPECTED_HOST_KEY" "$KH_PATH"
ID_PATH="$(sed -n 's/^  IdentityFile "\(.*\)"$/\1/p' "$CFG")"
[ -f "$ID_PATH" ]

mkdir -p "$REMOTE_ROOT/workspace" "$REMOTE_ROOT/state" "$REMOTE_ROOT/runtime"
printf '%s\n' "$REMOTE_CMD" >> "$LOG"

if printf '%s' "$REMOTE_CMD" | grep -q 'OFFRIG_NEED_SETUP:'; then
  NEED_UP=1
  NEED_SUP=1
  NEED_DOCK=0
  [ -f "$REMOTE_ROOT/uploaded.fp" ] && [ "$(cat "$REMOTE_ROOT/uploaded.fp")" = "$EXPECTED_FP" ] && NEED_UP=0
  [ -f "$REMOTE_ROOT/sup.ready" ] && NEED_SUP=0
  if printf '%s' "$REMOTE_CMD" | grep -q 'docker info'; then
    if [ ! -f "$REMOTE_ROOT/docker.ready" ]; then
      NEED_DOCK=1
    fi
  fi
  if [ "$NEED_UP" = 0 ] && [ "$NEED_SUP" = 0 ] && [ "$NEED_DOCK" = 0 ]; then
    printf 'OFFRIG_STREAM_GO\n'
    exec "$HOST_OFFRIGD" worker \
      --workspace "$REMOTE_ROOT/workspace" \
      --state-dir "$REMOTE_ROOT/state" \
      --runtime-dir "$REMOTE_ROOT/runtime"
  else
    printf 'OFFRIG_NEED_SETUP:%s:%s:%s\n' "$NEED_UP" "$NEED_SUP" "$NEED_DOCK"
    exit 0
  fi
elif printf '%s' "$REMOTE_CMD" | grep -q '\.offrigd\.tmp\.'; then
  cat > "$REMOTE_ROOT/uploaded.bin"
  printf '%s' "$EXPECTED_FP" > "$REMOTE_ROOT/uploaded.fp"
  printf '%s\n' "$EXPECTED_FP"
  exit 0
elif printf '%s' "$REMOTE_CMD" | grep -q 'supervisor --background'; then
  if printf '%s' "$REMOTE_CMD" | grep -q 'systemctl list-unit-files'; then
    touch "$REMOTE_ROOT/docker.ready"
    touch "$REMOTE_ROOT/sup.ready"
    exit 0
  fi
  # Assert Boat supervisor bootstrap NEVER passes `--dind` on non-DinD supervisor launch.
  if printf '%s' "$REMOTE_CMD" | grep -q -- '--dind'; then
    echo "UNEXPECTED_DIND_FLAG_ON_SUPERVISOR" >&2
    exit 98
  fi
  touch "$REMOTE_ROOT/sup.ready"
  exit 0
elif printf '%s' "$REMOTE_CMD" | grep -q 'OFFRIG_STREAM_GO'; then
  printf 'OFFRIG_STREAM_GO\n'
  exec "$HOST_OFFRIGD" worker \
    --workspace "$REMOTE_ROOT/workspace" \
    --state-dir "$REMOTE_ROOT/state" \
    --runtime-dir "$REMOTE_ROOT/runtime"
else
  echo "UNHANDLED_SSH_CMD: $REMOTE_CMD" >&2
  exit 97
fi
"#,
        log = log_path.display(),
        remote_root = remote_root.display(),
        host_offrigd = host_offrigd.display(),
        expected_fp = expected_fp,
        expected_host = expected_host,
        expected_port = expected_port,
        expected_host_key = expected_host_key,
    );
    fs::write(script_path, script).unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

// ---------------------------------------------------------------------------
// In-process mock `boat.dev` API v1 server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MockSandbox {
    id: String,
    name: String,
    state: String,
    hydrated: bool,
    hydrate_polls_left: usize,
    stop_failing_polls_left: usize,
    data_expired_at: Option<String>,
    access: String,
    machine_type: String,
    labels: BTreeMap<String, String>,
    ttl_seconds: Option<u64>,
    created_at: String,
}

#[derive(Clone, Debug)]
struct MockSnapshot {
    name: String,
    status: String,
    saving_polls_left: usize,
    source_sandbox_id: String,
    created_at: String,
}

#[derive(Clone, Debug)]
struct MockCommand {
    process_id: u64,
    polls_left: usize,
    exit_code: i32,
    stderr: String,
}

#[derive(Default)]
struct MockBoatState {
    valid_keys: Vec<String>,
    seen_keys: Vec<String>,
    seen_orgs: Vec<Option<String>>,
    can_start: bool,
    start_blocked_reason: Option<String>,
    billing_status: Option<String>,
    zero_data_retention: bool,
    available_tiers: Vec<(String, bool, Option<String>)>,
    ambiguous_org: Option<String>,
    sandboxes: BTreeMap<String, MockSandbox>,
    snapshots: BTreeMap<String, MockSnapshot>,
    commands: BTreeMap<String, MockCommand>,
    idempotency_map: HashMap<String, String>,
    create_failures_left: Vec<(u16, Value)>,
    next_id: u64,
    next_cmd_id: u64,
    fail_next_command_exit: Option<i32>,
    fail_resize_type_too_small: bool,
    fail_resume_expired_409: bool,
    fail_delete_snapshot_in_progress: bool,
    fail_lease_patches: bool,
    next_create_state: Option<String>,
    page_size: usize,
    ssh_endpoint: String,
    machine_ip: String,
    ssh_user: String,
    host_key: String,
    // Recorded audit log
    create_bodies: Vec<Value>,
    delete_sandbox_headers: Vec<(String, Option<String>)>,
    delete_snapshot_headers: Vec<(String, Option<String>)>,
    stop_bodies: Vec<(String, Value)>,
    lease_patches: Vec<(String, Value)>,
    authorized_pubkeys: Vec<(String, String)>,
    command_stdins: Vec<String>,
    seen_idempotency_keys: Vec<String>,
    limits_calls: usize,
}

impl MockBoatState {
    fn standard(api_key: &str) -> Self {
        Self {
            valid_keys: vec![api_key.to_string()],
            can_start: true,
            available_tiers: vec![
                ("small".to_string(), true, None),
                ("default".to_string(), true, None),
                ("large".to_string(), true, None),
                ("xlarge".to_string(), true, None),
            ],
            page_size: 200,
            ssh_endpoint: "ssh-fwd.boat.test:22022".to_string(),
            machine_ip: "10.99.0.1".to_string(),
            ssh_user: "ubuntu".to_string(),
            host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBoatHostKey".to_string(),
            ..Default::default()
        }
    }

    fn sandbox_json(sb: &MockSandbox) -> Value {
        let mt = BoatMachineType::parse_config_str(&sb.machine_type).unwrap_or_default();
        let stop = if sb.stop_failing_polls_left > 0 {
            json!({ "status": "failing" })
        } else {
            Value::Null
        };
        json!({
            "id": sb.id,
            "name": sb.name,
            "state": sb.state,
            "hydrated": sb.hydrated,
            "dataExpiredAt": sb.data_expired_at,
            "access": sb.access,
            "type": sb.machine_type,
            "vcpu": mt.vcpu(),
            "memoryGB": mt.memory_mib() / 1024,
            "labels": sb.labels,
            "ttlSeconds": sb.ttl_seconds,
            "createdAt": sb.created_at,
            "desktopAvailable": false,
            "snapshotAvailable": true,
            "desktopUrl": "https://desktop.boat.dev/session?_token=secret_desktop_tok_999",
            "stop": stop
        })
    }

    fn snapshot_json(sn: &MockSnapshot) -> Value {
        json!({
            "name": sn.name,
            "status": sn.status,
            "sourceSandboxId": sn.source_sandbox_id,
            "createdAt": sn.created_at,
            "sizeBytes": 1048576
        })
    }
}

async fn start_mock_boat_server(
    state: Arc<Mutex<MockBoatState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}/api/v1");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Some((method, target, headers, body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                let (status, resp_body) =
                    handle_mock_boat_request(&st, &method, &target, &headers, &body);
                let resp_bytes = resp_body.to_string();
                let header = format!(
                    "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status_reason(status),
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(resp_bytes.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (base_url, handle)
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
    }
    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_string();
    let target = req_parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, target, headers, body))
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((pct_decode(k), pct_decode(v)))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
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

fn handle_mock_boat_request(
    state: &Arc<Mutex<MockBoatState>>,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> (u16, Value) {
    let mut st = state.lock().unwrap();

    // Auth check.
    let auth = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !st.valid_keys.iter().any(|k| k == auth) {
        return (
            401,
            json!({
                "ok": false,
                "code": "unauthorized",
                "message": format!("bad token {auth} desktopUrl=\"https://d.boat.dev?_token=tok_leak_123\"")
            }),
        );
    }
    st.seen_keys.push(auth.to_string());

    let org_hdr = headers.get("x-boat-org").cloned();
    st.seen_orgs.push(org_hdr.clone());
    if let (Some(amb), Some(got)) = (&st.ambiguous_org, &org_hdr)
        && amb == got
    {
        return (
            409,
            json!({
                "ok": false,
                "code": "ambiguous_org",
                "message": format!("organization `{got}` matches multiple teams")
            }),
        );
    }

    let (raw_path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let path = raw_path.strip_prefix("/api/v1").unwrap_or(raw_path);
    let query = parse_query(query_str);
    let json_body: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body).unwrap_or(Value::Null)
    };

    // GET /limits
    if method == "GET" && path == "/limits" {
        st.limits_calls += 1;
        let mts: Vec<Value> = st
            .available_tiers
            .iter()
            .map(|(t, avail, reason)| json!({ "type": t, "available": avail, "reason": reason }))
            .collect();
        return (
            200,
            json!({
                "ok": true,
                "canStart": st.can_start,
                "startBlockedReason": st.start_blocked_reason,
                "billingStatus": st.billing_status,
                "sandboxPlanKey": "pro",
                "machineTypes": mts
            }),
        );
    }

    // GET /me
    if method == "GET" && path == "/me" {
        return (
            200,
            json!({
                "ok": true,
                "user": {
                    "id": "usr_1",
                    "login": "tester",
                    "zeroDataRetention": st.zero_data_retention
                }
            }),
        );
    }

    // GET /saved-snapshots
    if method == "GET" && path == "/saved-snapshots" {
        // Boat strictly rejects unknown query params like `limit` or `cursor` on /saved-snapshots.
        for (k, _) in &query {
            if k != "namePrefix" {
                return (
                    400,
                    json!({ "ok": false, "code": "invalid_query", "message": format!("unknown query param `{k}`") }),
                );
            }
        }
        let prefix = query
            .iter()
            .find(|(k, _)| k == "namePrefix")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let snaps: Vec<Value> = st
            .snapshots
            .values()
            .filter(|sn| sn.name.starts_with(prefix))
            .map(MockBoatState::snapshot_json)
            .collect();
        return (
            200,
            json!({
                "ok": true,
                "snapshots": snaps,
                "allowance": { "included": 10, "used": snaps.len() }
            }),
        );
    }

    // POST /saved-snapshots
    if method == "POST" && path == "/saved-snapshots" {
        let sb_id = json_body["sandboxId"].as_str().unwrap_or("").to_string();
        let name = json_body["name"].as_str().unwrap_or("").to_string();
        if !st.sandboxes.contains_key(&sb_id) {
            return (
                404,
                json!({ "ok": false, "code": "not_found", "message": "sandbox not found" }),
            );
        }
        let sn = MockSnapshot {
            name: name.clone(),
            status: "saving".to_string(),
            saving_polls_left: 1,
            source_sandbox_id: sb_id,
            created_at: "2026-12-01T12:00:00Z".to_string(),
        };
        let resp = MockBoatState::snapshot_json(&sn);
        st.snapshots.insert(name, sn);
        return (
            202,
            json!({ "ok": true, "status": "saving", "snapshot": resp }),
        );
    }

    // GET /saved-snapshots/{name}
    if method == "GET"
        && let Some(raw_name) = path.strip_prefix("/saved-snapshots/")
    {
        let name = pct_decode(raw_name);
        if let Some(sn) = st.snapshots.get_mut(&name) {
            if sn.saving_polls_left > 0 {
                sn.saving_polls_left -= 1;
                if sn.saving_polls_left == 0 {
                    sn.status = "ready".to_string();
                }
            }
            let resp = MockBoatState::snapshot_json(sn);
            return (200, json!({ "ok": true, "snapshot": resp }));
        }
        return (
            404,
            json!({ "ok": false, "code": "not_found", "message": "snapshot not found" }),
        );
    }

    // DELETE /saved-snapshots/{name}
    if method == "DELETE"
        && let Some(raw_name) = path.strip_prefix("/saved-snapshots/")
    {
        let name = pct_decode(raw_name);
        st.delete_snapshot_headers
            .push((name.clone(), headers.get("x-ascii-confirm-delete").cloned()));
        if st.fail_delete_snapshot_in_progress {
            return (
                409,
                json!({ "ok": false, "code": "save_in_progress", "message": "snapshot save in progress" }),
            );
        }
        st.snapshots.remove(&name);
        return (
            200,
            json!({ "ok": true, "name": name, "status": "deleted" }),
        );
    }

    // POST /sandboxes
    if method == "POST" && path == "/sandboxes" {
        if let Some(idem) = headers.get("idempotency-key") {
            st.seen_idempotency_keys.push(idem.clone());
        }
        if !st.create_failures_left.is_empty() {
            let (code, body) = st.create_failures_left.remove(0);
            return (code, body);
        }
        if !st.can_start {
            return (
                402,
                json!({ "ok": false, "code": "subscription_required", "message": "billing required" }),
            );
        }
        if let Some(idem) = headers.get("idempotency-key")
            && let Some(existing_id) = st.idempotency_map.get(idem).cloned()
            && let Some(existing) = st.sandboxes.get(&existing_id)
        {
            return (
                202,
                json!({ "ok": true, "sandbox": MockBoatState::sandbox_json(existing) }),
            );
        }
        st.create_bodies.push(json_body.clone());
        st.next_id += 1;
        let id = format!("sb_{}", st.next_id);
        let labels: BTreeMap<String, String> = json_body["labels"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let initial_state = st
            .next_create_state
            .take()
            .unwrap_or_else(|| "ready".to_string());
        let sb = MockSandbox {
            id: id.clone(),
            name: json_body["name"].as_str().unwrap_or(&id).to_string(),
            state: initial_state,
            hydrated: false,
            hydrate_polls_left: 1,
            stop_failing_polls_left: 0,
            data_expired_at: None,
            access: "owner".to_string(),
            machine_type: json_body["type"].as_str().unwrap_or("default").to_string(),
            labels,
            ttl_seconds: json_body["ttlSeconds"].as_u64(),
            created_at: "2026-12-01T12:00:00Z".to_string(),
        };
        let resp = MockBoatState::sandbox_json(&sb);
        st.sandboxes.insert(id.clone(), sb);
        if let Some(idem) = headers.get("idempotency-key") {
            st.idempotency_map.insert(idem.clone(), id);
        }
        return (202, json!({ "ok": true, "sandbox": resp }));
    }

    // GET /sandboxes
    if method == "GET" && path == "/sandboxes" {
        let label_filters: Vec<(&str, &str)> = query
            .iter()
            .filter(|(k, _)| k == "label")
            .filter_map(|(_, v)| v.split_once('='))
            .collect();
        let cursor_idx: usize = query
            .iter()
            .find(|(k, _)| k == "cursor")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let matching: Vec<&MockSandbox> = st
            .sandboxes
            .values()
            .filter(|sb| {
                label_filters
                    .iter()
                    .all(|(k, v)| sb.labels.get(*k).map(String::as_str) == Some(*v))
            })
            .collect();
        let page_size = st.page_size.max(1);
        let slice_end = (cursor_idx + page_size).min(matching.len());
        let page: Vec<Value> = if cursor_idx < matching.len() {
            matching[cursor_idx..slice_end]
                .iter()
                .map(|sb| MockBoatState::sandbox_json(sb))
                .collect()
        } else {
            Vec::new()
        };
        let has_more = slice_end < matching.len();
        return (
            200,
            json!({
                "ok": true,
                "sandboxes": page,
                "pageInfo": {
                    "hasMore": has_more,
                    "nextCursor": has_more.then(|| slice_end.to_string()),
                    "limit": page_size
                }
            }),
        );
    }

    // Per-sandbox routes `/sandboxes/{id}...`
    if let Some(rest) = path.strip_prefix("/sandboxes/") {
        let (raw_id, sub) = rest.split_once('/').unwrap_or((rest, ""));
        let sb_id = pct_decode(raw_id);

        if method == "GET" && sub.is_empty() {
            if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                if !sb.hydrated && sb.hydrate_polls_left > 0 {
                    sb.hydrate_polls_left -= 1;
                    if sb.hydrate_polls_left == 0 {
                        sb.hydrated = true;
                    }
                }
                if sb.state == "archiving" && sb.stop_failing_polls_left > 0 {
                    sb.stop_failing_polls_left -= 1;
                    if sb.stop_failing_polls_left == 0 {
                        sb.state = "archived".to_string();
                    }
                }
                let resp = MockBoatState::sandbox_json(sb);
                return (200, json!({ "ok": true, "sandbox": resp }));
            }
            return (
                404,
                json!({ "ok": false, "code": "not_found", "message": "sandbox not found" }),
            );
        }

        if method == "PATCH" && sub.is_empty() {
            st.lease_patches.push((sb_id.clone(), json_body.clone()));
            if st.fail_lease_patches {
                return (
                    500,
                    json!({ "ok": false, "code": "internal_error", "message": "transient error" }),
                );
            }
            if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                sb.ttl_seconds = json_body["ttlSeconds"].as_u64();
                let resp = MockBoatState::sandbox_json(sb);
                return (200, json!({ "ok": true, "sandbox": resp }));
            }
            return (
                404,
                json!({ "ok": false, "code": "not_found", "message": "sandbox not found" }),
            );
        }

        if method == "DELETE" && sub.is_empty() {
            let confirm = headers.get("x-ascii-confirm-delete").cloned();
            st.delete_sandbox_headers
                .push((sb_id.clone(), confirm.clone()));
            if confirm.as_deref() != Some(sb_id.as_str()) {
                return (
                    409,
                    json!({
                        "ok": false,
                        "code": "delete_confirmation_required",
                        "message": "missing or mismatched X-Ascii-Confirm-Delete"
                    }),
                );
            }
            st.sandboxes.remove(&sb_id);
            return (202, json!({ "ok": true, "operation": { "id": "bdop_1" } }));
        }

        if method == "POST" && sub == "stop" {
            st.stop_bodies.push((sb_id.clone(), json_body.clone()));
            if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                if sb.stop_failing_polls_left > 0 {
                    sb.state = "archiving".to_string();
                } else {
                    sb.state = "archived".to_string();
                }
                let resp = MockBoatState::sandbox_json(sb);
                return (200, json!({ "ok": true, "sandbox": resp }));
            }
            return (404, json!({ "ok": false, "code": "not_found" }));
        }

        if method == "POST" && sub == "resume" {
            if st.fail_resume_expired_409 {
                return (
                    409,
                    json!({
                        "ok": false,
                        "code": "snapshot_data_expired",
                        "message": "sandbox data expired after 14 days"
                    }),
                );
            }
            if st.fail_resize_type_too_small && json_body.get("type").is_some() {
                return (
                    409,
                    json!({
                        "ok": false,
                        "code": "type_too_small",
                        "message": "disk usage exceeds target tier"
                    }),
                );
            }
            if let Some(sb) = st.sandboxes.get_mut(&sb_id) {
                if let Some(t) = json_body["type"].as_str() {
                    sb.machine_type = t.to_string();
                }
                sb.state = "ready".to_string();
                sb.hydrated = true;
                let resp = MockBoatState::sandbox_json(sb);
                return (202, json!({ "ok": true, "sandbox": resp }));
            }
            return (404, json!({ "ok": false, "code": "not_found" }));
        }

        if method == "POST" && sub == "commands" {
            let stdin = json_body["stdin"].as_str().unwrap_or("").to_string();
            st.command_stdins.push(stdin);
            st.next_cmd_id += 1;
            let pid_num = st.next_cmd_id;
            let pid_key = pid_num.to_string();
            let exit_code = st.fail_next_command_exit.take().unwrap_or(0);
            st.commands.insert(
                pid_key,
                MockCommand {
                    process_id: pid_num,
                    polls_left: 1,
                    exit_code,
                    stderr: if exit_code == 0 {
                        String::new()
                    } else {
                        "apt-get failed with boat_secret_99999".to_string()
                    },
                },
            );
            return (
                200,
                json!({ "ok": true, "success": true, "processId": pid_num, "pid": pid_num + 1000 }),
            );
        }

        if method == "GET"
            && let Some(raw_pid) = sub.strip_prefix("commands/")
        {
            let pid = pct_decode(raw_pid);
            if let Some(cmd) = st.commands.get_mut(&pid) {
                if cmd.polls_left > 0 {
                    cmd.polls_left -= 1;
                    return (
                        200,
                        json!({
                            "ok": true,
                            "processId": cmd.process_id,
                            "status": "running",
                            "running": true
                        }),
                    );
                }
                return (
                    200,
                    json!({
                        "ok": true,
                        "processId": cmd.process_id,
                        "status": if cmd.exit_code == 0 { "completed" } else { "failed" },
                        "running": false,
                        "exitCode": cmd.exit_code,
                        "oomKilled": false,
                        "stderr": cmd.stderr
                    }),
                );
            }
            return (404, json!({ "ok": false, "code": "not_found" }));
        }

        if method == "POST" && sub == "sshkey" {
            let key = json_body["key"].as_str().unwrap_or("").to_string();
            st.authorized_pubkeys.push((sb_id, key));
            return (
                200,
                json!({
                    "ok": true,
                    "success": true,
                    "sshUser": st.ssh_user,
                    "machineIp": st.machine_ip,
                    "sshEndpoint": st.ssh_endpoint,
                    "hostKey": st.host_key
                }),
            );
        }
    }

    (
        404,
        json!({ "ok": false, "code": "not_found", "message": format!("unhandled {method} {path}") }),
    )
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn default_run_args(rig: &str, no_daemon: bool) -> RunArgs {
    RunArgs {
        rig: Some(rig.to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: true,
        json: Some(JsonMode::Summary),
        report_file: None,
        tty: false,
        no_tty: true,
        isolated: false,
        recreate: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
        no_daemon,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_provider(
    base_url: &str,
    api_key: &str,
    org: Option<&str>,
    machine_type: BoatMachineType,
    idle_minutes: Option<u64>,
    ssh_bin: Option<String>,
    ssh_keygen_bin: Option<String>,
    worker_bin: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    lease_refresh_override: Option<Duration>,
) -> BoatProvider {
    BoatProvider::new(BoatProviderConfig {
        rig_name: "boat-test".to_string(),
        api_url: base_url.to_string(),
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:BOAT_API_KEY".to_string(),
        org: org.map(str::to_string),
        machine_type,
        idle_minutes,
        no_env: true,
        ssh_bin,
        ssh_keygen_bin,
        worker_bin,
        cache_dir,
        lease_refresh_override,
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// 4. Sandbox inventory (`access == "owner"`, pagination, hydration, expiry, stop safety, delete)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_sandbox_inventory_owner_filter_hydration_expiry_stop_safety_and_delete() {
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_key_inv")));
    {
        let mut st = state.lock().unwrap();
        st.page_size = 1; // force cursor pagination across multiple pages
        let managed = BTreeMap::from([
            ("dev.offrig.managed".to_string(), "true".to_string()),
            ("dev.offrig.kind".to_string(), "sandbox".to_string()),
            ("dev.offrig.worktree".to_string(), "wt1".to_string()),
            ("dev.offrig.name".to_string(), "offrig-mine".to_string()),
        ]);
        // Owner's active sandbox
        st.sandboxes.insert(
            "sb_owner".to_string(),
            MockSandbox {
                id: "sb_owner".to_string(),
                name: "offrig-mine".to_string(),
                state: "ready".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 2, // exercises `stop.status == "failing"` retry without `force`
                data_expired_at: None,
                access: "owner".to_string(),
                machine_type: "default".to_string(),
                labels: managed.clone(),
                ttl_seconds: Some(900),
                created_at: "2026-12-01T12:00:00Z".to_string(),
            },
        );
        // Teammate's shared sandbox (`access: "use"`) — MUST be excluded!
        st.sandboxes.insert(
            "sb_teammate_use".to_string(),
            MockSandbox {
                id: "sb_teammate_use".to_string(),
                name: "offrig-teammate".to_string(),
                state: "ready".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 0,
                data_expired_at: None,
                access: "use".to_string(),
                machine_type: "default".to_string(),
                labels: managed.clone(),
                ttl_seconds: Some(900),
                created_at: "2026-12-01T12:00:00Z".to_string(),
            },
        );
        // Cancelled sandbox — MUST be excluded!
        st.sandboxes.insert(
            "sb_cancelled".to_string(),
            MockSandbox {
                id: "sb_cancelled".to_string(),
                name: "offrig-cancelled".to_string(),
                state: "cancelled".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 0,
                data_expired_at: None,
                access: "owner".to_string(),
                machine_type: "default".to_string(),
                labels: managed.clone(),
                ttl_seconds: Some(900),
                created_at: "2026-12-01T12:00:00Z".to_string(),
            },
        );
        // 14-day expired archived sandbox — mapped to Other("expired") and fails fast on start!
        st.sandboxes.insert(
            "sb_expired".to_string(),
            MockSandbox {
                id: "sb_expired".to_string(),
                name: "offrig-expired".to_string(),
                state: "archived".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 0,
                data_expired_at: Some("2026-11-15T00:00:00Z".to_string()),
                access: "owner".to_string(),
                machine_type: "default".to_string(),
                labels: managed.clone(),
                ttl_seconds: Some(900),
                created_at: "2026-11-01T12:00:00Z".to_string(),
            },
        );
        // Ephemeral builder sandbox: hidden by default, returned when `filter.kind` explicitly requests Builder.
        let mut builder_labels = managed;
        builder_labels.insert("dev.offrig.kind".to_string(), "builder".to_string());
        builder_labels.insert(
            "dev.offrig.name".to_string(),
            "offrig-builder-1".to_string(),
        );
        st.sandboxes.insert(
            "sb_builder".to_string(),
            MockSandbox {
                id: "sb_builder".to_string(),
                name: "offrig-builder-1".to_string(),
                state: "ready".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 0,
                data_expired_at: None,
                access: "owner".to_string(),
                machine_type: "default".to_string(),
                labels: builder_labels,
                ttl_seconds: Some(900),
                created_at: "2026-12-01T12:00:00Z".to_string(),
            },
        );
    }
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_key_inv",
        None,
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );

    let listed = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    let ids: Vec<&str> = listed.iter().map(|s| s.id.0.as_str()).collect();
    assert_eq!(
        ids.len(),
        2,
        "expected only owner's non-cancelled sandboxes: {ids:?}"
    );
    assert!(ids.contains(&"sb_owner"));
    assert!(ids.contains(&"sb_expired"));
    let builders = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: false,
            kind: Some(SandboxKind::Builder),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(builders.len(), 1);
    assert_eq!(builders[0].id.0, "sb_builder");
    let exp = listed.iter().find(|s| s.id.0 == "sb_expired").unwrap();
    assert_eq!(exp.state, SandboxState::Other("expired".to_string()));

    // Starting an expired sandbox fails fast pointing to `offrig sandbox reset` / `--recreate`.
    let exp_err = provider
        .start_sandbox(&SandboxId("sb_expired".to_string()))
        .await
        .unwrap_err();
    assert!(exp_err.to_string().contains("14 days"), "{exp_err}");
    assert!(
        exp_err.to_string().contains("offrig sandbox reset"),
        "{exp_err}"
    );

    // Stop polls through `stop.status == "failing"` and NEVER sends `force: true`.
    provider
        .stop_sandbox(&SandboxId("sb_owner".to_string()))
        .await
        .unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(st.stop_bodies.len(), 1);
        assert!(
            st.stop_bodies[0].1.get("force").is_none(),
            "stop must never auto-send force: {:?}",
            st.stop_bodies[0].1
        );
    }

    // Resume returning `409 snapshot_data_expired` surfaces actionable 14-day error.
    state.lock().unwrap().fail_resume_expired_409 = true;
    let resume_exp = provider
        .start_sandbox(&SandboxId("sb_owner".to_string()))
        .await
        .unwrap_err();
    assert!(
        resume_exp.to_string().contains("snapshot_data_expired"),
        "{resume_exp}"
    );
    assert!(
        resume_exp.to_string().contains("offrig sandbox reset"),
        "{resume_exp}"
    );

    // Delete sends mandatory `X-Ascii-Confirm-Delete: <sandboxId>` and returns on 202.
    provider
        .delete_sandbox(&SandboxId("sb_owner".to_string()))
        .await
        .unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(st.delete_sandbox_headers.len(), 1);
        assert_eq!(st.delete_sandbox_headers[0].0, "sb_owner");
        assert_eq!(st.delete_sandbox_headers[0].1.as_deref(), Some("sb_owner"));
    }

    srv.abort();
}

// ---------------------------------------------------------------------------
// 6. Isolated SSH + real host `offrigd` Run & Write-back + DinD / host Docker refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_isolated_ssh_real_offrigd_run_writeback_dind_and_host_docker_refusal() {
    let tmp = TempDir::new("ssh-run");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    let expected_fp = write_fake_x86_64_elf(&fake_elf);
    let remote_root = tmp.path.join("remote-vm");
    let ssh_log = tmp.path.join("ssh.log");
    let stub_ssh = tmp.path.join("stub-ssh");
    let stub_keygen = tmp.path.join("stub-keygen");

    write_stub_ssh_keygen(&stub_keygen);
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_key_ssh")));
    {
        let st = state.lock().unwrap();
        write_stub_boat_ssh(
            &stub_ssh,
            &host_offrigd,
            &remote_root,
            &expected_fp,
            "ssh-fwd.boat.test",
            22022,
            &st.host_key,
            &ssh_log,
        );
    }

    let cache_dir = tmp.path.join("cache");
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_key_ssh",
        None,
        BoatMachineType::Default,
        Some(15),
        Some(stub_ssh.to_string_lossy().into_owned()),
        Some(stub_keygen.to_string_lossy().into_owned()),
        Some(fake_elf),
        Some(cache_dir.clone()),
        None,
    );

    let wt_dir = tmp.path.join("worktree");
    fs::create_dir_all(&wt_dir).unwrap();
    fs::write(wt_dir.join("input.txt"), "hello-boat\n").unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    cfg.default_rig = Some("boat-test".to_string());
    cfg.rigs.insert(
        "boat-test".to_string(),
        RigConfig {
            name: "boat-test".to_string(),
            provider: RigProviderConfig::Boat {
                api_key: Some(SecretSource::Env {
                    var: "BOAT_API_KEY".to_string(),
                }),
                api_url: Some(base_url.clone()),
                org: None,
                machine_type: Some(BoatMachineType::Default),
                no_env: true,
            },
            allow_host_docker: false,
            idle_minutes: Some(15),
            hold_cap_minutes: None,
        },
    );

    // Host Docker is refused by `validate_run_activation`.
    let mut host_cfg = cfg.clone();
    host_cfg.run.docker = DockerMode::Host;
    let host_err = host_cfg.validate_run_activation("boat-test").unwrap_err();
    assert!(
        host_err.to_string().contains("not supported on Boat Rig"),
        "{host_err}"
    );

    // Run with `docker = "dind"` and `[resources].idle_minutes = 3` (180s) to verify
    // `[resources].idle_minutes` flows into `POST /sandboxes` (lease patching is verified below).
    cfg.run.docker = DockerMode::Dind;
    cfg.resources.idle_minutes = Some(3);
    let args = default_run_args("boat-test", true);

    let out = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat input.txt && printf 'written-in-vm\\n' > output.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, 0, "stderr={:?}", out.report.stderr);
    assert!(
        out.report
            .stdout
            .as_deref()
            .is_some_and(|s| s.contains("hello-boat")),
        "stdout={:?}",
        out.report.stdout
    );
    assert_eq!(
        fs::read_to_string(wt_dir.join("output.txt")).unwrap(),
        "written-in-vm\n"
    );

    {
        let st = state.lock().unwrap();
        assert!(
            !st.authorized_pubkeys.is_empty(),
            "POST /sshkey must be called"
        );
        assert!(
            st.authorized_pubkeys[0].1.starts_with("ssh-ed25519 "),
            "expected managed ed25519 public key"
        );
        assert!(
            cache_dir.join("boat_id_ed25519").is_file(),
            "managed keypair must live in isolated cache_dir"
        );
    }

    // Verify VM-native Docker startup was invoked (not supervisor --dind).
    assert!(remote_root.join("sup.ready").exists());
    assert!(remote_root.join("docker.ready").exists());

    // Reusing an already-running Sandbox via `list_sandboxes` on a fresh provider whose
    // Rig has `idle_minutes = 0` must still observe the Sandbox's `ttlSeconds = 180` so
    // `run_with_lease_refresh` computes `clamp(180 / 3, 30s, 300s) = 60s` and patches `180`.
    let reuse_provider = make_provider(
        &base_url,
        "boat_key_ssh",
        None,
        BoatMachineType::Default,
        Some(0),
        None,
        None,
        None,
        Some(cache_dir),
        None,
    );
    assert_eq!(reuse_provider.lease_refresh_interval(), None);
    let reused = reuse_provider
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(reused.len(), 1);
    assert_eq!(
        reuse_provider.lease_refresh_interval(),
        Some(Duration::from_secs(60))
    );
    let patches_before = state.lock().unwrap().lease_patches.len();
    reuse_provider.refresh_lease(&reused[0].id).await.unwrap();
    {
        let st = state.lock().unwrap();
        assert_eq!(st.lease_patches.len(), patches_before + 1);
        assert_eq!(st.lease_patches.last().unwrap().1["ttlSeconds"], 180);
    }

    srv.abort();
}

#[tokio::test]
async fn boat_daemon_active_run_refreshes_lease_then_stops_when_idle() {
    let tmp = TempDir::new("daemon-lease");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    let expected_fp = write_fake_x86_64_elf(&fake_elf);
    let remote_root = tmp.path.join("remote-vm");
    let ssh_log = tmp.path.join("ssh.log");
    let stub_ssh = tmp.path.join("stub-ssh");
    let stub_keygen = tmp.path.join("stub-keygen");
    write_stub_ssh_keygen(&stub_keygen);

    let key = "boat_key_daemon_lease";
    let state = Arc::new(Mutex::new(MockBoatState::standard(key)));
    {
        let st = state.lock().unwrap();
        write_stub_boat_ssh(
            &stub_ssh,
            &host_offrigd,
            &remote_root,
            &expected_fp,
            "ssh-fwd.boat.test",
            22022,
            &st.host_key,
            &ssh_log,
        );
    }

    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider: Arc<dyn Provider> = Arc::new(make_provider(
        &base_url,
        key,
        None,
        BoatMachineType::Default,
        Some(15),
        Some(stub_ssh.to_string_lossy().into_owned()),
        Some(stub_keygen.to_string_lossy().into_owned()),
        Some(fake_elf),
        Some(tmp.path.join("cache")),
        Some(Duration::from_millis(80)),
    ));

    let wt_dir = tmp.path.join("worktree");
    fs::create_dir_all(&wt_dir).unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    cfg.default_rig = Some("boat-lease".to_string());
    cfg.rigs.insert(
        "boat-lease".to_string(),
        RigConfig {
            name: "boat-lease".to_string(),
            provider: RigProviderConfig::Boat {
                api_key: Some(SecretSource::Env {
                    var: "BOAT_API_KEY".to_string(),
                }),
                api_url: Some(base_url),
                org: None,
                machine_type: Some(BoatMachineType::Default),
                no_env: true,
            },
            allow_host_docker: false,
            idle_minutes: Some(15),
            hold_cap_minutes: None,
        },
    );

    let daemon_dir = SocketTempDir::new();
    let dcfg = DaemonConfig {
        paths: DaemonPaths::from_socket_path(daemon_dir.socket_path("daemon.sock")),
        build_digest: "test-boat-lease".to_string(),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(10),
        max_watches: 4,
    };
    let mut by_rig = HashMap::new();
    by_rig.insert("boat-lease".to_string(), provider);
    let factory = Arc::new(StaticProviderFactory::for_rigs(by_rig));
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bound daemon server");
    let pool = server.pool();
    let server_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    // Keep the active Run alive until at least one daemon maintenance_tick lease-refresh PATCH
    // is observed (instead of racing a hardcoded `sleep 1.25` against the 1s daemon tick).
    let stop_marker = tmp.path.join("release-active-run");
    let args = default_run_args("boat-lease", false);
    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "i=0; while [ ! -f \"$1\" ] && [ \"$i\" -lt 300 ]; do sleep 0.02; i=$((i + 1)); done"
                .to_string(),
            "_".to_string(),
            stop_marker.display().to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let state_for_wait = Arc::clone(&state);
    let marker_for_wait = stop_marker.clone();
    let release_run_task = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while state_for_wait.lock().unwrap().lease_patches.is_empty()
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = fs::write(&marker_for_wait, b"done");
    });
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected daemon connection");
    };
    let res = run_via_daemon_stream(stream, &args, req, non_interactive_io())
        .await
        .unwrap();
    release_run_task.await.unwrap();
    assert_eq!(res.exit_code, 0);

    // Synchronize idle lease state with the daemon pool instead of wall-clock sleeps.
    assert_eq!(pool.active_runs(), 0);
    pool.refresh_active_leases().await;
    tokio::task::yield_now().await;

    // Active daemon Run MUST have refreshed the lease via maintenance_tick!
    let count_after_active = state.lock().unwrap().lease_patches.len();
    assert!(
        count_after_active >= 1,
        "expected daemon active-hold lease refresh PATCH during active Run, got {count_after_active}"
    );

    // Once idle (warm pooled connection still open), maintenance ticks must emit ZERO further PATCHes!
    let (pooled_sessions, _) = pool.snapshot_status().await;
    assert_eq!(pooled_sessions.len(), 1);
    assert!(pooled_sessions[0].connected);
    pool.refresh_active_leases().await;
    tokio::task::yield_now().await;
    pool.refresh_active_leases().await;
    tokio::task::yield_now().await;
    assert_eq!(
        state.lock().unwrap().lease_patches.len(),
        count_after_active,
        "warm idle daemon slot must emit zero lease-refresh PATCH calls"
    );

    server_task.abort();
    srv.abort();
}

#[tokio::test]
async fn boat_open_worker_stream_rejects_malicious_ssh_fields_without_spawning_sentinel_ssh() {
    let tmp = TempDir::new("ssh-sentinel");
    let worker_elf = tmp.path.join("offrigd-linux-x86_64");
    write_fake_x86_64_elf(&worker_elf);
    let keygen_bin = tmp.path.join("stub-ssh-keygen.sh");
    write_stub_ssh_keygen(&keygen_bin);
    let sentinel_marker = tmp.path.join("ssh-invoked.marker");
    let sentinel_ssh = tmp.path.join("sentinel-ssh.sh");
    fs::write(
        &sentinel_ssh,
        format!(
            "#!/bin/sh\necho invoked > \"{}\"\nexit 0\n",
            sentinel_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&sentinel_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_sentinel_key")));
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_sentinel_key",
        None,
        BoatMachineType::Default,
        Some(15),
        Some(sentinel_ssh.to_string_lossy().into_owned()),
        Some(keygen_bin.to_string_lossy().into_owned()),
        Some(worker_elf),
        Some(tmp.path.join("cache")),
        None,
    );

    let base = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04\n".to_string(),
            },
            resources: ResourceSpec::default(),
            force_rebuild: false,
            no_cache: false,
        })
        .await
        .unwrap();

    let sb = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base,
            worktree_hash: "wt-boat-sentinel".to_string(),
            worktree_path: "/tmp/wt-boat-sentinel".to_string(),
            repo_id: "repo-boat-sentinel".to_string(),
            repo_slug: "repo-boat-sentinel".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Malicious sshEndpoint (must fail closed without falling back to machineIp or spawning ssh).
    for bad_ep in ["-oProxyCommand=id", "ssh.boat.dev\nProxyCommand id"] {
        {
            let mut st = state.lock().unwrap();
            st.ssh_endpoint = bad_ep.to_string();
            st.machine_ip = "203.0.113.10".to_string();
            st.ssh_user = "ubuntu".to_string();
            st.host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBoatHostKey".to_string();
        }
        assert!(
            provider.open_worker_stream(&sb.id).await.is_err(),
            "BoatProvider::open_worker_stream must reject sshEndpoint `{bad_ep:?}`"
        );
    }

    // Malicious sshUser.
    for bad_user in ["-oProxyCommand=id", "ubuntu\nProxyCommand id"] {
        {
            let mut st = state.lock().unwrap();
            st.ssh_endpoint = "ssh-fwd.boat.test:22022".to_string();
            st.ssh_user = bad_user.to_string();
            st.host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBoatHostKey".to_string();
        }
        assert!(
            provider.open_worker_stream(&sb.id).await.is_err(),
            "BoatProvider::open_worker_stream must reject sshUser `{bad_user:?}`"
        );
    }

    // Malicious hostKey.
    for bad_key in ["ssh-ed25519 AAAA\n* ssh-rsa BBBB", "not-a-valid-key"] {
        {
            let mut st = state.lock().unwrap();
            st.ssh_endpoint = "ssh-fwd.boat.test:22022".to_string();
            st.ssh_user = "ubuntu".to_string();
            st.host_key = bad_key.to_string();
        }
        assert!(
            provider.open_worker_stream(&sb.id).await.is_err(),
            "BoatProvider::open_worker_stream must reject hostKey `{bad_key:?}`"
        );
    }

    assert!(
        !sentinel_marker.exists(),
        "Boat sentinel ssh binary must NEVER be executed for rejected inputs"
    );

    srv.abort();
}

struct BoatConformanceFixture {
    _tmp: TempDir,
    provider: BoatProvider,
    state: Arc<Mutex<MockBoatState>>,
    srv: tokio::task::JoinHandle<()>,
}

impl Drop for BoatConformanceFixture {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

#[async_trait::async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture for BoatConformanceFixture {
    type Provider = BoatProvider;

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
        &[
            "UpperCase",
            "has_underscore",
            "-leading-hyphen",
            "this-saved-snapshot-name-exceeds-twenty-seven-chars",
        ]
    }

    async fn seed_non_ready_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<bool, ProviderError> {
        let name =
            offrig::provider::boat::format_boat_base_snapshot_name(spec.arch, &spec.env_hash)?;
        let mut st = self.state.lock().unwrap();
        st.snapshots.insert(
            name.clone(),
            MockSnapshot {
                name,
                status: "saving".to_string(),
                saving_polls_left: 99,
                source_sandbox_id: "sb-builder-nonready".to_string(),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
        );
        Ok(true)
    }
}

#[tokio::test]
async fn boat_provider_conformance_suite() {
    let tmp = TempDir::new("conformance");
    let api_key = "boat_conformance_secret_key_1234";
    let state = Arc::new(Mutex::new(MockBoatState::standard(api_key)));
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let keygen = tmp.path.join("stub-keygen.sh");
    write_stub_ssh_keygen(&keygen);
    let provider = BoatProvider::new(BoatProviderConfig {
        rig_name: "boat-cf".to_string(),
        api_url: base_url,
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:BOAT_API_KEY".to_string(),
        org: None,
        machine_type: BoatMachineType::Default,
        idle_minutes: Some(15),
        no_env: true,
        ssh_bin: None,
        ssh_keygen_bin: Some(keygen.to_string_lossy().into_owned()),
        worker_bin: Some(fake_elf),
        cache_dir: Some(tmp.path.join("cache")),
        lease_refresh_override: None,
    })
    .unwrap();
    let fixture = BoatConformanceFixture {
        _tmp: tmp,
        provider,
        state,
        srv,
    };
    crate::common::provider_conformance::run_provider_conformance_suite::<BoatProvider, _>(
        &fixture,
    )
    .await;
}

#[tokio::test]
async fn boat_create_sandbox_rolls_back_on_post_create_wait_failure() {
    let tmp = TempDir::new("rollback");
    let api_key = "boat_rollback_secret_key";
    let state = Arc::new(Mutex::new(MockBoatState::standard(api_key)));
    let (base_url, _srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let fake_elf = tmp.path.join("offrigd-x86_64");
    write_fake_x86_64_elf(&fake_elf);
    let keygen = tmp.path.join("stub-keygen.sh");
    write_stub_ssh_keygen(&keygen);
    let provider = BoatProvider::new(BoatProviderConfig {
        rig_name: "boat-rb".to_string(),
        api_url: base_url,
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:BOAT_API_KEY".to_string(),
        org: None,
        machine_type: BoatMachineType::Default,
        idle_minutes: Some(15),
        no_env: true,
        ssh_bin: None,
        ssh_keygen_bin: Some(keygen.to_string_lossy().into_owned()),
        worker_bin: Some(fake_elf),
        cache_dir: Some(tmp.path.join("cache")),
        lease_refresh_override: None,
    })
    .unwrap();

    // Seed a ready base snapshot directly in mock state.
    let snap_name = "offrig-base-x86_64-aaaaaaaaaaaa".to_string();
    state.lock().unwrap().snapshots.insert(
        snap_name.clone(),
        MockSnapshot {
            name: snap_name.clone(),
            status: "ready".to_string(),
            saving_polls_left: 0,
            source_sandbox_id: "sb-builder".to_string(),
            created_at: "2026-12-01T00:00:00Z".to_string(),
        },
    );
    state.lock().unwrap().next_create_state = Some("cancelled".to_string());

    let err = provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: offrig::provider::SnapshotRef {
                id: offrig::provider::SnapshotId(snap_name.clone()),
                tag: snap_name,
                env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                arch: TargetArch::X86_64,
            },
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
        .unwrap_err();
    assert!(
        !err.to_string().is_empty(),
        "expected post-create wait error"
    );
    let st = state.lock().unwrap();
    assert_eq!(
        st.delete_sandbox_headers.len(),
        1,
        "failed post-create wait must invoke DELETE /sandboxes/{{id}} rollback"
    );
}
