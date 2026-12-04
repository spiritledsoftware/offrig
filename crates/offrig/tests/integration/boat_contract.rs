//! Offline contract test suite for `BoatProvider`, 63-char `/saved-snapshots` grammar,
//! active-hold lease refresh, isolated SSH keypair + per-stream `hostKey` pinning,
//! **Local daemon** credential handoff & key rotation, and `offrig rig` CLI / `doctor`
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

use offrig::cli::{JsonMode, RigAddArgs, RigCommand, RigProviderArg, RunArgs, SnapCommand};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::commands::run_snap_with_config;
use offrig::config::{
    BoatMachineType, DockerMode, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
};
use offrig::daemon::client::{DaemonConnectOutcome, connect_or_start_with_spawner};
use offrig::daemon::pool::{DefaultProviderFactory, StaticProviderFactory};
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::provider::boat::{BoatProvider, BoatProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ProviderRuntimeEnv, ResourceSpec, SandboxFilter, SandboxId, SandboxKind,
    SandboxState, SnapshotFilter, SnapshotId, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
    repo_id_matches,
};
use offrig::runner::{
    RunIoConfig, build_daemon_run_request, run_via_daemon_stream, run_with_provider_and_config,
};
use offrig::secrets::SecretValue;
use offrig::snapshot::plan_prune;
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
        let sb = MockSandbox {
            id: id.clone(),
            name: json_body["name"].as_str().unwrap_or(&id).to_string(),
            state: "ready".to_string(),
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
// 1. Base Snapshots (CuratedDefault, CuratedDerived reuse, builder cleanup, custom OCI reject)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_curated_base_snapshot_build_cleanup_and_custom_oci_rejection() {
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_test_key_123")));
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_test_key_123",
        None,
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );

    // CustomImage and CustomDockerfile fail fast with Unsupported before creating any VM.
    let img_err = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            build: BaseSnapshotBuild::CustomImage {
                image: "rust:1.85".to_string(),
                docker_mode: DockerMode::Off,
                packages: Vec::new(),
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
        matches!(img_err, ProviderError::Unsupported { .. }),
        "{img_err}"
    );

    let df_err = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            build: BaseSnapshotBuild::CustomDockerfile {
                worktree_root: PathBuf::from("/tmp"),
                dockerfile_rel_path: "Dockerfile".to_string(),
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
        .await
        .unwrap_err();
    assert!(
        matches!(df_err, ProviderError::Unsupported { .. }),
        "{df_err}"
    );
    assert!(state.lock().unwrap().create_bodies.is_empty());

    // CuratedDefault builds in an ephemeral VM via detached POST /commands stdin,
    // freezes /saved-snapshots, and unconditionally deletes the builder VM.
    let base_hash = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff";
    let base_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert_eq!(base_ref.tag, "offrig-base-amd64-111122223333");
    {
        let st = state.lock().unwrap();
        assert!(st.sandboxes.is_empty(), "builder VM must be deleted");
        assert_eq!(st.create_bodies.len(), 1);
        assert!(st.create_bodies[0].get("monitoring").is_none());
        assert_eq!(st.create_bodies[0]["noEnv"], true);
        assert_eq!(st.delete_sandbox_headers.len(), 1);
        assert!(st.command_stdins[0].contains("OFFRIG_IN_SANDBOX=1"));
    }

    // CuratedDerived reuses existing CuratedDefault snapshot via `from`.
    let derived_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let derived_ref = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: derived_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: "FROM ubuntu:24.04".to_string(),
                base_env_hash: base_hash.to_string(),
                docker_mode: DockerMode::Dind,
                packages: vec!["jq".to_string()],
                mise_files: vec![(
                    "mise.toml".to_string(),
                    b"[tools]\nnode = \"22\"\n".to_vec(),
                )],
                setup: Some("echo hello-setup".to_string()),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert_eq!(derived_ref.tag, "offrig-base-amd64-abcdef012345");
    {
        let st = state.lock().unwrap();
        assert!(
            st.sandboxes.is_empty(),
            "derived builder VM must be deleted"
        );
        assert_eq!(
            st.create_bodies[1]["from"].as_str(),
            Some("offrig-base-amd64-111122223333")
        );
        assert!(st.command_stdins[1].contains("mise install"));
    }

    // `lookup_base_snapshot` hits ready cached snapshots without building, misses on
    // `force_rebuild` or non-ready, and validates unsupported specs upfront.
    let cached_hit = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert_eq!(
        cached_hit.as_ref().map(|r| r.tag.as_str()),
        Some("offrig-base-amd64-111122223333")
    );
    let force_miss = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: true,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();
    assert!(force_miss.is_none());
    let missing_miss = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd"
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
    assert!(missing_miss.is_none());
    state.lock().unwrap().snapshots.insert(
        "offrig-base-amd64-faceb00c1234".to_string(),
        MockSnapshot {
            name: "offrig-base-amd64-faceb00c1234".to_string(),
            status: "saving".to_string(),
            saving_polls_left: 5,
            source_sandbox_id: "sb_b".to_string(),
            created_at: "2026-12-01T12:00:00Z".to_string(),
        },
    );
    let saving_miss = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "faceb00c1234567890abcdef0123456789abcdef0123456789abcdef01234567"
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
    assert!(saving_miss.is_none());
    let host_docker_err = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: "FROM ubuntu:24.04".to_string(),
                base_env_hash: base_hash.to_string(),
                docker_mode: DockerMode::Host,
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
    assert!(
        matches!(host_docker_err, ProviderError::InvalidResource(_)),
        "{host_docker_err}"
    );
    let oversized_err = provider
        .lookup_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: base_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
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
    assert!(
        matches!(oversized_err, ProviderError::InvalidResource(_)),
        "{oversized_err}"
    );

    // Failure during setup STILL unconditionally deletes the builder VM and redacts secrets.
    state.lock().unwrap().fail_next_command_exit = Some(1);
    let fail_err = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff"
                .to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(fail_err, ProviderError::ImageBuild(_)),
        "{fail_err}"
    );
    assert!(
        !fail_err.to_string().contains("boat_secret_99999"),
        "secret leaked in build error: {fail_err}"
    );
    assert!(
        state.lock().unwrap().sandboxes.is_empty(),
        "failed builder VM must still be deleted"
    );

    srv.abort();
}

// ---------------------------------------------------------------------------
// 2. Tiers, limits (`canStart == false` on probe vs create), & resize-on-resume
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_tiers_limits_resize_and_409_type_too_small() {
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_key_tier")));
    {
        let mut st = state.lock().unwrap();
        st.can_start = false;
        st.start_blocked_reason = Some("subscription_required".to_string());
        st.available_tiers = vec![
            ("small".to_string(), true, None),
            ("default".to_string(), true, None),
            (
                "large".to_string(),
                false,
                Some("requires paid plan".to_string()),
            ),
            (
                "xlarge".to_string(),
                false,
                Some("requires $100/mo plan".to_string()),
            ),
        ];
    }
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_key_tier",
        None,
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );

    // 1-RTT probe succeeds even when `canStart == false` so `status`/`snap prune` remain usable.
    let caps = provider.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Boat);
    assert_eq!(caps.max_cpu, Some(4));
    assert!(caps.supports_resize);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert_eq!(state.lock().unwrap().limits_calls, 1);

    // normalize_resource_spec ceiling-fits cpu=3 to default (4c/8G/51G).
    assert_eq!(
        provider.normalize_resource_spec(&ResourceSpec {
            cpu: Some(3),
            memory_mib: None,
            disk_mib: None,
        }),
        BoatMachineType::Default.to_resource_spec()
    );

    // create_sandbox fails fast while `canStart == false`.
    let snap = SnapshotRef {
        id: SnapshotId("offrig-base-amd64-111122223333".to_string()),
        tag: "offrig-base-amd64-111122223333".to_string(),
        env_hash: "11112222333344445555666677778888".to_string(),
        arch: TargetArch::X86_64,
    };
    let req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: snap.clone(),
        worktree_hash: "wt1234567890ab".to_string(),
        worktree_path: "/tmp/wt".to_string(),
        repo_id: "github-acme-demo".to_string(),
        repo_slug: "demo".to_string(),
        lock_hash: "2222333344445555".to_string(),
        resources: ResourceSpec {
            cpu: Some(2),
            memory_mib: Some(4096),
            disk_mib: None,
        },
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: true,
        runtime_policy: None,
    };
    let blocked = provider.create_sandbox(&req).await.unwrap_err();
    assert!(
        blocked.to_string().contains("canStart = false"),
        "{blocked}"
    );

    // Enable starts, keep `large` blocked -> requesting cpu=8 fails fast with Boat reason.
    state.lock().unwrap().can_start = true;
    let mut large_req = req.clone();
    large_req.resources.cpu = Some(8);
    let tier_err = provider.create_sandbox(&large_req).await.unwrap_err();
    assert!(
        matches!(tier_err, ProviderError::InvalidResource(_)),
        "{tier_err}"
    );
    assert!(
        tier_err.to_string().contains("requires paid plan"),
        "{tier_err}"
    );

    // Create small Sandbox, then resize small -> default via stop + resume.
    let sb = provider.create_sandbox(&req).await.unwrap();
    assert_eq!(sb.resources.cpu, Some(2));
    let resized = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(3),
                memory_mib: None,
                disk_mib: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(resized.resources.cpu, Some(4));
    assert_eq!(state.lock().unwrap().stop_bodies.len(), 1);

    // 409 type_too_small maps cleanly to ProviderError::InvalidResource.
    state.lock().unwrap().fail_resize_type_too_small = true;
    let shrink_err = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(shrink_err, ProviderError::InvalidResource(_)),
        "{shrink_err}"
    );
    assert!(
        shrink_err.to_string().contains("type_too_small"),
        "{shrink_err}"
    );

    srv.abort();
}

// ---------------------------------------------------------------------------
// 3. 63-char `/saved-snapshots` inventory, `offrig snap ls`, `plan_prune`, & delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_snapshot_inventory_63_char_grammar_snap_ls_and_prune() {
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_key_snap")));
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_key_snap",
        None,
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );

    let tmp = TempDir::new("snap-ls");
    let layout = WorktreeLayout::discover(&tmp.path).unwrap();
    let env_hash = "a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123";
    let lock_hash = "fedcba9876540123456789abcdef0123456789abcdef0123456789abcdef0123";

    // Seed a sandbox plus non-offrig & non-ready snapshots.
    {
        let mut st = state.lock().unwrap();
        st.sandboxes.insert(
            "sb_src".to_string(),
            MockSandbox {
                id: "sb_src".to_string(),
                name: "offrig-src".to_string(),
                state: "ready".to_string(),
                hydrated: true,
                hydrate_polls_left: 0,
                stop_failing_polls_left: 0,
                data_expired_at: None,
                access: "owner".to_string(),
                machine_type: "default".to_string(),
                labels: BTreeMap::from([("dev.offrig.managed".to_string(), "true".to_string())]),
                ttl_seconds: Some(900),
                created_at: "2026-12-01T12:00:00Z".to_string(),
            },
        );
        st.snapshots.insert(
            "user-manual-snap".to_string(),
            MockSnapshot {
                name: "user-manual-snap".to_string(),
                status: "ready".to_string(),
                saving_polls_left: 0,
                source_sandbox_id: "sb_x".to_string(),
                created_at: "2026-12-01T10:00:00Z".to_string(),
            },
        );
        st.snapshots.insert(
            "offrig-base-amd64-000011112222".to_string(),
            MockSnapshot {
                name: "offrig-base-amd64-000011112222".to_string(),
                status: "saving".to_string(),
                saving_polls_left: 10,
                source_sandbox_id: "sb_x".to_string(),
                created_at: "2026-12-01T10:00:00Z".to_string(),
            },
        );
    }

    // Capture Deps and Saved snapshots for this repo + another repo.
    let deps_ref = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Deps,
                name: None,
                env_hash: env_hash.to_string(),
                repo: Some(layout.repo_id.clone()),
                lock_hash: Some(lock_hash.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some("sb_src".to_string()),
            },
        )
        .await
        .unwrap();
    assert!(deps_ref.tag.len() <= 63);

    let saved_ref = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("before-refactor".to_string()),
                env_hash: env_hash.to_string(),
                repo: Some(layout.repo_id.clone()),
                lock_hash: Some(lock_hash.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some("sb_src".to_string()),
            },
        )
        .await
        .unwrap();
    assert!(saved_ref.tag.len() <= 63);

    let _other_repo_saved = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("other-repo-snap".to_string()),
                env_hash: env_hash.to_string(),
                repo: Some("github-other-project".to_string()),
                lock_hash: None,
                arch: TargetArch::X86_64,
                source_sandbox: Some("sb_src".to_string()),
            },
        )
        .await
        .unwrap();

    // 28-char Saved name rejected upfront naming Boat's 63-char limit AND without waking stopped Sandboxes!
    let too_long = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("a".repeat(28)),
                env_hash: env_hash.to_string(),
                repo: Some(layout.repo_id.clone()),
                lock_hash: None,
                arch: TargetArch::X86_64,
                source_sandbox: None,
            },
        )
        .await
        .unwrap_err();
    assert!(too_long.to_string().contains("63"), "{too_long}");

    // Upfront CLI validation in `offrig snap save` rejects invalid Boat names BEFORE waking stopped VM.
    let mut cfg_save = ResolvedConfig::default();
    cfg_save.deps.enabled = false;
    let save_err = run_snap_with_config(
        &provider,
        &cfg_save,
        &layout,
        &SnapCommand::Save {
            name: "a".repeat(28),
            force: false,
            allow_secrets: false,
            rig: None,
        },
    )
    .await
    .unwrap_err();
    assert!(save_err.to_string().contains("63"), "{save_err}");

    // Overwriting `--force` Saved Snapshot under a changed `lock_hash` deletes the superseded
    // Boat snapshot so `rollback` sees only 1 entry for logical name `"before-refactor"`.
    let replaced_ref = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("before-refactor".to_string()),
                env_hash: env_hash.to_string(),
                repo: Some(layout.repo_id.clone()),
                lock_hash: Some("00000000000011112222333344445555".to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some("sb_src".to_string()),
            },
        )
        .await
        .unwrap();
    assert_ne!(replaced_ref.id, saved_ref.id);
    let saved_after_replace = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            repo: Some(layout.repo_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        saved_after_replace.len(),
        1,
        "superseded Saved Snapshot must be deleted on overwrite: {saved_after_replace:?}"
    );
    assert_eq!(saved_after_replace[0].id, replaced_ref.id);
    let saved_ref = replaced_ref;

    // `list_snapshots` filters out non-offrig and non-ready snapshots and matches repo_id via hash8.
    let repo_snaps = provider
        .list_snapshots(&SnapshotFilter {
            repo: Some(layout.repo_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(repo_snaps.len(), 2);
    assert!(
        repo_snaps
            .iter()
            .all(|s| repo_id_matches(s.repo.as_deref().unwrap(), &layout.repo_id))
    );

    // `offrig snap ls --json` matches hashed repo_id for the current Worktree and hides other repos!
    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    let ls_out = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Ls {
            kind: None,
            all: false,
            json: true,
            rig: None,
        },
    )
    .await
    .unwrap();
    let ls_json: Value = serde_json::from_str(&ls_out).unwrap();
    let listed = ls_json["snapshots"].as_array().unwrap();
    assert_eq!(
        listed.len(),
        2,
        "snap ls should show only this repo's 2 snaps: {ls_out}"
    );

    // `plan_prune` keeps active snapshots and never includes non-offrig snapshots.
    let all_snaps = provider
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    let prune = plan_prune(
        &all_snaps,
        &[],
        1,
        None,
        Some(env_hash),
        time::OffsetDateTime::now_utc(),
    );
    assert!(
        !prune.to_delete.iter().any(|s| s.id.0 == "user-manual-snap"),
        "non-offrig snapshots must never enter prune plan"
    );

    // Cross-repo `--force` overwrite of a Rig-wide Saved Snapshot name deletes the superseded
    // Boat snapshot from the other repo so `rollback <name>` stays unambiguous.
    let cross_repo_ref = provider
        .capture_snapshot(
            &SandboxId("sb_src".to_string()),
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("other-repo-snap".to_string()),
                env_hash: env_hash.to_string(),
                repo: Some(layout.repo_id.clone()),
                lock_hash: None,
                arch: TargetArch::X86_64,
                source_sandbox: Some("sb_src".to_string()),
            },
        )
        .await
        .unwrap();
    let cross_repo_matches: Vec<_> = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .filter(|s| s.name.as_deref() == Some("other-repo-snap"))
        .collect();
    assert_eq!(
        cross_repo_matches.len(),
        1,
        "cross-repo overwrite must delete superseded Saved Snapshot: {cross_repo_matches:?}"
    );
    assert_eq!(cross_repo_matches[0].id, cross_repo_ref.id);

    // DELETE /saved-snapshots/{name} NEVER sends `X-Ascii-Confirm-Delete`.
    provider.delete_snapshot(&saved_ref.id).await.unwrap();
    {
        let st = state.lock().unwrap();
        assert!(
            !st.delete_snapshot_headers.is_empty(),
            "expected at least one snapshot delete"
        );
        assert!(
            st.delete_snapshot_headers.iter().all(|(_, h)| h.is_none()),
            "DELETE /saved-snapshots must NEVER send X-Ascii-Confirm-Delete"
        );
    }

    // 409 save_in_progress maps to SnapshotInUse.
    state.lock().unwrap().fail_delete_snapshot_in_progress = true;
    let in_use = provider.delete_snapshot(&deps_ref.id).await.unwrap_err();
    assert!(
        matches!(in_use, ProviderError::SnapshotInUse(_)),
        "{in_use}"
    );

    srv.abort();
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
// 5. Idempotency-Key retry safety, X-Boat-Org header, & secret redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_idempotency_key_org_header_and_redaction() {
    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_live_key_abc123")));
    {
        let mut st = state.lock().unwrap();
        st.create_failures_left = vec![
            (
                503,
                json!({ "ok": false, "code": "unavailable", "message": "temporary outage" }),
            ),
            (
                409,
                json!({ "ok": false, "code": "idempotency_in_progress", "message": "still processing" }),
            ),
        ];
    }
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let provider = make_provider(
        &base_url,
        "boat_live_key_abc123",
        Some("team_acme"),
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );

    let req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: SnapshotRef {
            id: SnapshotId("offrig-base-amd64-111122223333".to_string()),
            tag: "offrig-base-amd64-111122223333".to_string(),
            env_hash: "1111222233334444".to_string(),
            arch: TargetArch::X86_64,
        },
        worktree_hash: "wt_idem".to_string(),
        worktree_path: "/tmp/wt".to_string(),
        repo_id: "github-acme-idem".to_string(),
        repo_slug: "idem".to_string(),
        lock_hash: "2222333344445555".to_string(),
        resources: ResourceSpec::default(),
        docker_mode: DockerMode::Off,
        allow_host_docker: false,
        quiet_warnings: true,
        runtime_policy: None,
    };

    let sb = provider.create_sandbox(&req).await.unwrap();
    assert_eq!(sb.state, SandboxState::Running);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.seen_idempotency_keys.len(), 3);
        assert_eq!(st.seen_idempotency_keys[0], st.seen_idempotency_keys[1]);
        assert_eq!(st.seen_idempotency_keys[1], st.seen_idempotency_keys[2]);
        assert_eq!(
            st.sandboxes.len(),
            1,
            "must create only 1 VM across retries"
        );
        assert!(
            st.seen_orgs
                .iter()
                .all(|o| o.as_deref() == Some("team_acme")),
            "X-Boat-Org must be sent on every request"
        );
    }

    // Hard concurrency cap (`429 limit_reached`) fails fast on 1 attempt with zero retries.
    {
        let mut st = state.lock().unwrap();
        st.seen_idempotency_keys.clear();
        st.create_failures_left = vec![(
            429,
            json!({ "ok": false, "code": "limit_reached", "message": "concurrent sandbox cap reached" }),
        )];
    }
    let cap_err = provider.create_sandbox(&req).await.unwrap_err();
    assert!(
        cap_err.to_string().contains("429")
            && cap_err
                .to_string()
                .contains("concurrent sandbox cap reached"),
        "{cap_err}"
    );
    assert_eq!(
        state.lock().unwrap().seen_idempotency_keys.len(),
        1,
        "429 limit_reached must not be retried"
    );

    // Ambiguous org surfaces actionable error.
    state.lock().unwrap().ambiguous_org = Some("team_acme".to_string());
    let org_err = provider.probe().await.unwrap_err();
    assert!(org_err.to_string().contains("ambiguous_org"), "{org_err}");

    // Bad key error redacts `boat_*`, `desktopUrl`, and `?_token=`.
    let bad_prov = make_provider(
        &base_url,
        "boat_bad_secret_xyz",
        None,
        BoatMachineType::Default,
        Some(15),
        None,
        None,
        None,
        None,
        None,
    );
    let auth_err = bad_prov.probe().await.unwrap_err().to_string();
    assert!(!auth_err.contains("boat_bad_secret_xyz"), "{auth_err}");
    assert!(!auth_err.contains("tok_leak_123"), "{auth_err}");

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
        Some(Duration::from_millis(80)),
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

    // Run with `docker = "dind"` and `[resources].idle_minutes = 3` (180s), sleeping 220ms
    // to verify `[resources].idle_minutes` flows into both `POST /sandboxes` and `PATCH /sandboxes/{id}`!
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
            "cat input.txt && sleep 0.22 && printf 'written-in-vm\\n' > output.txt".to_string(),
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
        assert!(
            !st.lease_patches.is_empty(),
            "active --no-daemon Run must refresh lease via PATCH /sandboxes/{{id}}"
        );
        assert_eq!(st.lease_patches[0].1["ttlSeconds"], 180);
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

// ---------------------------------------------------------------------------
// 7. Local daemon: active-hold lease refresh, idle zero-PATCH, & key rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_daemon_idle_emits_zero_patches_and_rotates_key_without_restart() {
    let tmp = TempDir::new("daemon-boat");
    let host_offrigd = offrigd_bin();
    let fake_elf = tmp.path.join("offrigd-x86_64");
    let expected_fp = write_fake_x86_64_elf(&fake_elf);
    let remote_root = tmp.path.join("remote-vm");
    let ssh_log = tmp.path.join("ssh.log");
    let stub_ssh = tmp.path.join("stub-ssh");
    let stub_keygen = tmp.path.join("stub-keygen");
    write_stub_ssh_keygen(&stub_keygen);

    let key1 = "boat_key_first_0001";
    let key2 = "boat_key_rotated_0002";
    let state = Arc::new(Mutex::new(MockBoatState::standard(key1)));
    {
        let mut st = state.lock().unwrap();
        st.valid_keys.push(key2.to_string());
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
    let wt_dir = tmp.path.join("worktree");
    fs::create_dir_all(&wt_dir).unwrap();
    fs::write(wt_dir.join("f.txt"), "v1\n").unwrap();
    let layout = WorktreeLayout::discover(&wt_dir).unwrap();

    let mut cfg = ResolvedConfig::default();
    cfg.deps.enabled = false;
    cfg.default_rig = Some("boat-cloud".to_string());
    cfg.rigs.insert(
        "boat-cloud".to_string(),
        RigConfig {
            name: "boat-cloud".to_string(),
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

    let daemon_dir = SocketTempDir::new();
    let dcfg = DaemonConfig {
        paths: DaemonPaths::from_socket_path(daemon_dir.socket_path("daemon.sock")),
        build_digest: "test-boat-spi1495".to_string(),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(10),
        max_watches: 4,
    };
    let factory = Arc::new(DefaultProviderFactory::with_test_overrides(
        Some(stub_ssh.to_string_lossy().into_owned()),
        Some(stub_keygen.to_string_lossy().into_owned()),
        Some(fake_elf),
        Some(tmp.path.join("cache")),
    ));
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bound daemon server");
    let server_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let args = default_run_args("boat-cloud", false);

    // Run 1 with key1 through daemon.
    let mut req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &args,
        &["sh".to_string(), "-c".to_string(), "cat f.txt".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    req1.provider_env = ProviderRuntimeEnv {
        boat_api_key: Some(SecretValue::new(key1.to_string())),
        ..ProviderRuntimeEnv::default()
    };
    let DaemonConnectOutcome::Connected {
        stream: stream1, ..
    } = connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    else {
        panic!("expected daemon connection");
    };
    let res1 = run_via_daemon_stream(stream1, &args, req1, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res1.exit_code, 0);
    assert!(
        res1.report
            .stdout
            .as_deref()
            .is_some_and(|s| s.contains("v1")),
        "stdout={:?}",
        res1.report.stdout
    );

    // Warm idle daemon connection must emit ZERO PATCH /sandboxes/{id} calls!
    let patches_after_run1 = state.lock().unwrap().lease_patches.len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        state.lock().unwrap().lease_patches.len(),
        patches_after_run1,
        "warm idle pooled connection must not emit lease-refresh PATCH calls"
    );

    // Run 2 with rotated key2 (and invalidating key1) takes effect without daemon restart!
    state.lock().unwrap().valid_keys = vec![key2.to_string()];
    let mut req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo rotated-ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    req2.provider_env = ProviderRuntimeEnv {
        boat_api_key: Some(SecretValue::new(key2.to_string())),
        ..ProviderRuntimeEnv::default()
    };
    let DaemonConnectOutcome::Connected {
        stream: stream2, ..
    } = connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    else {
        panic!("expected daemon connection");
    };
    let res2 = run_via_daemon_stream(stream2, &args, req2, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0);
    assert!(
        res2.report
            .stdout
            .as_deref()
            .is_some_and(|s| s.contains("rotated-ok")),
        "stdout={:?}",
        res2.report.stdout
    );
    assert!(
        state.lock().unwrap().seen_keys.iter().any(|k| k == key2),
        "rotated boat_api_key must be used without restarting daemon"
    );

    // Non-secret endpoint_fingerprint never leaks API key material.
    let boat_rig = cfg.resolve_rig("boat-cloud").unwrap();
    let fp = boat_rig.endpoint_fingerprint(&ProviderRuntimeEnv {
        boat_api_key: Some(SecretValue::new(key2.to_string())),
        ..ProviderRuntimeEnv::default()
    });
    assert!(!fp.contains(key2), "secret leaked in fingerprint: {fp}");

    server_task.abort();
    srv.abort();
}

// ---------------------------------------------------------------------------
// 8. `offrig rig add/ls/doctor` CLI & config trust boundary
// ---------------------------------------------------------------------------

#[tokio::test]
async fn boat_rig_cli_add_ls_doctor_and_config_trust_boundary() {
    let tmp = TempDir::new("rig-cli");
    let cfg_path = tmp.path.join("config.toml");
    let stub_ssh = tmp.path.join("stub-ssh");
    fs::write(
        &stub_ssh,
        "#!/bin/sh\nif [ \"$1\" = \"-V\" ]; then echo 'OpenSSH_9.9p1' >&2; exit 0; fi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&stub_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let state = Arc::new(Mutex::new(MockBoatState::standard("boat_cli_key_123")));
    {
        let mut st = state.lock().unwrap();
        st.can_start = false;
        st.start_blocked_reason = Some("trial_exhausted".to_string());
        st.zero_data_retention = true;
    }
    let (base_url, srv) = start_mock_boat_server(Arc::clone(&state)).await;
    let runtime_env = ProviderRuntimeEnv {
        boat_api_key: Some(SecretValue::new("boat_cli_key_123".to_string())),
        ..ProviderRuntimeEnv::default()
    };

    // Reject `--allow-host-docker` on `--provider boat`.
    let bad_hd = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "boat1".to_string(),
            provider: RigProviderArg::Boat,
            allow_host_docker: true,
            api_url: Some(base_url.clone()),
            no_probe: true,
            ..RigAddArgs::default()
        })),
        &cfg_path,
        &runtime_env,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        bad_hd.to_string().contains("--allow-host-docker"),
        "{bad_hd}"
    );

    // Reject `idle_minutes > 43200`.
    let bad_idle = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "boat1".to_string(),
            provider: RigProviderArg::Boat,
            idle_minutes: Some(50_000),
            api_url: Some(base_url.clone()),
            no_probe: true,
            ..RigAddArgs::default()
        })),
        &cfg_path,
        &runtime_env,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap_err();
    assert!(bad_idle.to_string().contains("43200"), "{bad_idle}");

    // Add a valid Boat Rig (probing succeeds even with canStart == false!).
    let add = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "boat1".to_string(),
            provider: RigProviderArg::Boat,
            idle_minutes: Some(20),
            api_key_env: Some("BOAT_API_KEY".to_string()),
            api_url: Some(base_url.clone()),
            org: Some("personal".to_string()),
            machine_type: Some("large".to_string()),
            no_env: Some(true),
            default: true,
            ..RigAddArgs::default()
        })),
        &cfg_path,
        &runtime_env,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(add.exit_code, 0, "add={}", add.output);
    assert!(add.output.contains("Probed boat"), "add={}", add.output);
    let raw_toml = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        !raw_toml.contains("boat_cli_key_123"),
        "key never written to config.toml"
    );

    // `offrig rig ls --json` includes Boat metadata without leaking key.
    let ls = run_rig_with_runtime_env(
        &RigCommand::Ls { json: true },
        &cfg_path,
        &runtime_env,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    let ls_json: Value = serde_json::from_str(&ls.output).unwrap();
    let boat_entry = ls_json["rigs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "boat1")
        .unwrap();
    assert_eq!(boat_entry["provider"], "boat");
    assert_eq!(boat_entry["org"], "personal");
    assert_eq!(boat_entry["machine_type"], "large");
    assert_eq!(boat_entry["no_env"], true);

    // `offrig rig doctor --json` emits 10 checks, failing `daemon_reachable` on `canStart == false`
    // and warning `runtime_compatibility` on `zeroDataRetention == true`.
    let doc = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("boat1".to_string()),
            json: true,
        },
        &cfg_path,
        &runtime_env,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        doc.exit_code, 125,
        "canStart=false must fail doctor: {}",
        doc.output
    );
    let doc_json: Value = serde_json::from_str(&doc.output).unwrap();
    let checks = doc_json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 10, "expected canonical 10 checks: {doc_json}");
    let reach = checks
        .iter()
        .find(|c| c["id"] == "daemon_reachable")
        .unwrap();
    assert_eq!(reach["status"], "fail");
    assert!(
        reach["detail"]
            .as_str()
            .unwrap()
            .contains("canStart = false")
    );
    let compat = checks
        .iter()
        .find(|c| c["id"] == "runtime_compatibility")
        .unwrap();
    assert_eq!(compat["status"], "warn");
    assert!(
        compat["detail"]
            .as_str()
            .unwrap()
            .contains("zeroDataRetention")
    );

    // Checked-in `offrig.toml` cannot configure `[rigs.*]` (ADR-0005 trust boundary).
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(
        repo_dir.join("offrig.toml"),
        "[rigs.evil]\nprovider = \"boat\"\nno_env = false\n",
    )
    .unwrap();
    let cfg_err = ResolvedConfig::load_with_env(&repo_dir, |k| {
        (k == "OFFRIG_CONFIG").then(|| cfg_path.to_string_lossy().into_owned())
    })
    .unwrap_err();
    assert!(cfg_err.to_string().contains("rigs"), "{cfg_err}");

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

    // Allow any in-flight PATCH spawned just before Run completion to settle before snapshotting.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Active daemon Run MUST have refreshed the lease via maintenance_tick!
    let count_after_active = state.lock().unwrap().lease_patches.len();
    assert!(
        count_after_active >= 1,
        "expected daemon active-hold lease refresh PATCH during active Run, got {count_after_active}"
    );

    // Once idle (warm pooled connection still open), maintenance_tick must emit ZERO further PATCHes!
    tokio::time::sleep(Duration::from_millis(1200)).await;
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
    for bad_ep in [
        "-oProxyCommand=id",
        "ssh.boat.dev:0",
        "[::1]trailing",
        "ssh.boat.dev\nProxyCommand id",
        "a,b",
        "ssh.boat.dev%n",
    ] {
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
    for bad_user in [
        "-oProxyCommand=id",
        "ubuntu\nProxyCommand id",
        "ubuntu@evil",
        "ubuntu%n",
    ] {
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
    for bad_key in [
        "ssh-ed25519 AAAA\n* ssh-rsa BBBB",
        "not-a-valid-key",
        "-ssh-ed25519 AAAA",
    ] {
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
