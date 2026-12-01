//! Offline contract test suite for `DaytonaProvider`, `SecretResolver`, inline Dockerfile
//! composition, **Local daemon** credential handoff & key rotation, and `offrig rig` CLI
//! (`SPI-1474`, `ADR-0013`).
//!
//! Uses a zero-extra-dependency in-process mock Daytona HTTP/1.1 server (`tokio::net::TcpListener`)
//! and an executable stub `ssh` script (`OFFRIG_SSH_BIN`) that verifies `0600` `-F ssh_config`,
//! enforces zero token leakage in `argv`, simulates remote `offrigd` upload & DinD readiness,
//! and executes the real locally built host `offrigd worker` binary for genuine `yamux`
//! delta sync, remote execution, and **Write-back**.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use offrig::cli::{JsonMode, RigCommand, RigProviderArg, RunArgs};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::config::{DockerMode, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource};
use offrig::daemon::client::{DaemonConnectOutcome, connect_or_start_with_spawner};
use offrig::daemon::pool::DefaultProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::error::OffrigError;
use offrig::provider::base_image::{
    CURATED_UBUNTU_2404_DOCKERFILE, detect_local_build_context_inputs,
    render_daytona_inline_dockerfile,
};
use offrig::provider::daytona::{
    DaytonaProvider, DaytonaProviderConfig, DaytonaResourceProfile, ENV_DAYTONA_DIND_TIMEOUT_SECS,
};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ProviderRuntimeEnv, ResourceSpec, SandboxFilter, SandboxKind, SnapshotFilter,
    SnapshotKind, SnapshotMeta, TargetArch,
};
use offrig::runner::{
    ExecutionSink, RunIoConfig, build_daemon_run_request, execute_run_core, run_via_daemon_stream,
    run_with_provider_and_config,
};
use offrig::secrets::SecretValue;
use offrig::snapshot::{DepsSnapshotLookup, SnapshotStore, plan_prune};
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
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
            std::env::temp_dir().join(format!("offrig-dtn-{tag}-{}-{n}", std::process::id()));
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

fn build_host_offrigd() -> PathBuf {
    // Reuse already-built host `offrigd` if present next to target/debug, otherwise build it once.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let candidate = workspace_root.join("target/debug/offrigd");
    if candidate.is_file() {
        return candidate;
    }
    let status = StdCommand::new("cargo")
        .args(["build", "-p", "offrigd"])
        .current_dir(workspace_root)
        .status()
        .expect("cargo build -p offrigd");
    assert!(status.success(), "building host offrigd failed");
    assert!(candidate.is_file(), "expected {}", candidate.display());
    candidate
}

fn write_fake_x86_64_elf(path: &Path) -> String {
    let mut buf = vec![0u8; 128];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // 64-bit
    buf[5] = 1; // little-endian
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    fs::write(path, &buf).unwrap();
    let hash = blake3::hash(&buf).to_hex().to_string();
    format!("{}:{hash}", offrig_protocol::PROTOCOL_VERSION)
}

fn write_stub_ssh_script(
    script_path: &Path,
    host_offrigd: &Path,
    remote_root: &Path,
    expected_token: &str,
    expected_fp: &str,
    log_path: &Path,
) {
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG="{log}"
REMOTE_ROOT="{remote_root}"
HOST_OFFRIGD="{host_offrigd}"
EXPECTED_TOKEN="{expected_token}"
EXPECTED_FP="{expected_fp}"

# Handle `ssh -V` for `offrig rig doctor`.
if [ "${{1:-}}" = "-V" ]; then
  echo "OpenSSH_9.9p1, LibreSSL 3.3.6" >&2
  exit 0
fi

# Verify token never appears in argv.
for arg in "$@"; do
  case "$arg" in
    *"$EXPECTED_TOKEN"*)
      echo "TOKEN_LEAKED_IN_ARGV" >&2
      exit 99
      ;;
  esac
done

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

# Verify 0600 ssh_config inside 0700 dir with strict options.
[ -n "$CFG" ] && [ -f "$CFG" ]
CFG_MODE="$(stat -c '%a' "$CFG" 2>/dev/null || /usr/bin/stat -f '%Lp' "$CFG")"
DIR_MODE="$(stat -c '%a' "$(dirname "$CFG")" 2>/dev/null || /usr/bin/stat -f '%Lp' "$(dirname "$CFG")")"
[ "$CFG_MODE" = "600" ] || {{ echo "BAD_CFG_MODE=$CFG_MODE" >&2; exit 98; }}
[ "$DIR_MODE" = "700" ] || {{ echo "BAD_DIR_MODE=$DIR_MODE" >&2; exit 97; }}
grep -q "PubkeyAuthentication no" "$CFG"
grep -q "IdentityAgent none" "$CFG"
grep -q "User $EXPECTED_TOKEN" "$CFG"

# Verify generated remote command passes real POSIX `sh -n` syntax validation.
/bin/sh -n -c "$REMOTE_CMD" || {{ echo "BAD_POSIX_SH_SYNTAX" >&2; exit 95; }}

WS="$REMOTE_ROOT/workspace"
STATE="$REMOTE_ROOT/state"
mkdir -p "$WS" "$STATE"

# Distinguish upload, supervisor/DinD setup, and bootstrap/worker exec calls.
case "$REMOTE_CMD" in
  *"offrigd.tmp."*)
    echo "UPLOAD" >> "$LOG"
    cat > "$REMOTE_ROOT/uploaded.elf"
    printf '%s\n' "$EXPECTED_FP" > "$REMOTE_ROOT/installed.fp"
    printf '%s\n' "$EXPECTED_FP"
    exit 0
    ;;
  *"supervisor --background"*)
    case "$REMOTE_CMD" in
      *"--dind"*)
        echo "DIND_START" >> "$LOG"
        printf 'ready\n' > "$REMOTE_ROOT/dind.ready"
        ;;
      *)
        echo "SUPERVISOR_START" >> "$LOG"
        ;;
    esac
    printf 'ready\n' > "$REMOTE_ROOT/supervisor.ready"
    exit 0
    ;;
  *"OFFRIG_NEED_SETUP:"*)
    NEED_UP=1
    if [ -f "$REMOTE_ROOT/installed.fp" ] && [ "$(cat "$REMOTE_ROOT/installed.fp")" = "$EXPECTED_FP" ]; then
      NEED_UP=0
    fi
    NEED_SUP=0
    case "$REMOTE_CMD" in
      *"probe-supervisor --socket"*)
        if [ ! -f "$REMOTE_ROOT/supervisor.ready" ]; then
          NEED_SUP=1
        fi
        case "$REMOTE_CMD" in
          *"--require-dind"*)
            if [ ! -f "$REMOTE_ROOT/dind.ready" ]; then
              NEED_SUP=1
            fi
            ;;
        esac
        ;;
    esac
    if [ "$NEED_UP" = 0 ] && [ "$NEED_SUP" = 0 ]; then
      echo "WARM_GO" >> "$LOG"
      printf 'OFFRIG_STREAM_GO\n'
      exec "$HOST_OFFRIGD" worker --workspace "$WS" --state-dir "$STATE"
    else
      echo "NEED_SETUP:$NEED_UP:$NEED_SUP" >> "$LOG"
      printf 'OFFRIG_NEED_SETUP:%s:%s\n' "$NEED_UP" "$NEED_SUP"
      exit 0
    fi
    ;;
  *"OFFRIG_STREAM_GO"*)
    echo "COLD_GO" >> "$LOG"
    printf 'OFFRIG_STREAM_GO\n'
    exec "$HOST_OFFRIGD" worker --workspace "$WS" --state-dir "$STATE"
    ;;
  *)
    echo "UNKNOWN_CMD: $REMOTE_CMD" >&2
    exit 96
    ;;
esac
"#,
        log = log_path.display(),
        remote_root = remote_root.display(),
        host_offrigd = host_offrigd.display(),
        expected_token = expected_token,
        expected_fp = expected_fp,
    );
    fs::write(script_path, script).unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

// ---------------------------------------------------------------------------
// In-process mock Daytona HTTP/1.1 Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockSnapshot {
    id: String,
    name: String,
    state: String,
    poll_reads_until_active: usize,
    fail_on_poll_with: Option<String>,
    delete_polls_until_gone: usize,
    general: bool,
    cpu: u32,
    mem: u32,
    disk: u32,
    region_ids: Vec<String>,
    source_sandbox_id: Option<String>,
    created_at: String,
    dockerfile_content: Option<String>,
}

#[derive(Clone)]
struct MockSandbox {
    id: String,
    name: String,
    state: String,
    snapshot: String,
    target: String,
    cpu: u32,
    memory: u32,
    disk: u32,
    labels: BTreeMap<String, String>,
    auto_stop_interval: Option<u64>,
    auto_archive_interval: Option<u64>,
    unarchive_polls_left: usize,
}

struct MockDaytonaState {
    expected_keys: Vec<String>,
    seen_keys: Vec<String>,
    snapshots: Vec<MockSnapshot>,
    sandboxes: HashMap<String, MockSandbox>,
    next_id: u64,
    next_capture_error: Option<String>,
    resize_enabled: bool,
    ssh_token: String,
    snapshot_page_size: usize,
    sandbox_page_size: usize,
}

impl MockDaytonaState {
    fn new(key: &str, ssh_token: &str) -> Self {
        Self {
            expected_keys: vec![key.to_string()],
            seen_keys: Vec::new(),
            snapshots: vec![
                MockSnapshot {
                    id: "sys-small".to_string(),
                    name: "daytona-small".to_string(),
                    state: "active".to_string(),
                    poll_reads_until_active: 0,
                    fail_on_poll_with: None,
                    delete_polls_until_gone: 0,
                    general: true,
                    cpu: 1,
                    mem: 1,
                    disk: 3,
                    region_ids: vec!["us".to_string()],
                    source_sandbox_id: None,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    dockerfile_content: None,
                },
                MockSnapshot {
                    id: "user-adhoc".to_string(),
                    name: "offrig-debug".to_string(),
                    state: "active".to_string(),
                    poll_reads_until_active: 0,
                    fail_on_poll_with: None,
                    delete_polls_until_gone: 0,
                    general: false,
                    cpu: 1,
                    mem: 1,
                    disk: 3,
                    region_ids: vec!["us".to_string()],
                    source_sandbox_id: None,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    dockerfile_content: None,
                },
            ],
            sandboxes: HashMap::new(),
            next_id: 1,
            next_capture_error: None,
            resize_enabled: false,
            ssh_token: ssh_token.to_string(),
            snapshot_page_size: 2, // Force multi-page pagination in tests!
            sandbox_page_size: 2,  // Force cursor pagination in tests!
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
        "name": s.name,
        "state": s.state,
        "general": s.general,
        "cpu": s.cpu,
        "mem": s.mem,
        "disk": s.disk,
        "size": 0.125,
        "errorReason": if s.state == "error" { s.fail_on_poll_with.clone() } else { None },
        "createdAt": s.created_at,
        "regionIds": s.region_ids,
        "sourceSandboxId": s.source_sandbox_id,
    })
}

fn sandbox_to_json(sb: &MockSandbox) -> Value {
    json!({
        "id": sb.id,
        "name": sb.name,
        "state": sb.state,
        "snapshot": sb.snapshot,
        "target": sb.target,
        "cpu": sb.cpu,
        "memory": sb.memory,
        "disk": sb.disk,
        "labels": sb.labels,
        "autoStopInterval": sb.auto_stop_interval,
        "autoArchiveInterval": sb.auto_archive_interval,
        "createdAt": "2026-11-30T12:00:00Z",
    })
}

async fn start_mock_daytona_server(
    state: Arc<Mutex<MockDaytonaState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}/api");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_text = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_text.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = header_end else {
                    return;
                };
                let hdr_text = String::from_utf8_lossy(&raw[..end - 4]).to_string();
                let body_bytes = &raw[end..(end + content_len).min(raw.len())];
                let body_str = String::from_utf8_lossy(body_bytes).to_string();

                let mut lines = hdr_text.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let target = parts.next().unwrap_or("/");
                let mut auth_bearer: Option<String> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("authorization")
                        && let Some(tok) = v.trim().strip_prefix("Bearer ")
                    {
                        auth_bearer = Some(tok.to_string());
                    }
                }

                let (status, resp_body) =
                    handle_mock_request(&st, method, target, auth_bearer.as_deref(), &body_str);
                let resp = format!(
                    "HTTP/1.1 {status}\r\n\
                     Content-Type: application/json\r\n\
                     x-daytona-api-version: v0.238.0\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (base_url, handle)
}

fn pct_decode(s: &str) -> String {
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

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(pct_decode(k), pct_decode(v));
        }
    }
    map
}

fn handle_mock_request(
    state: &Arc<Mutex<MockDaytonaState>>,
    method: &str,
    target: &str,
    auth: Option<&str>,
    body: &str,
) -> (&'static str, String) {
    let mut guard = state.lock().unwrap();
    let Some(tok) = auth else {
        return (
            "401 Unauthorized",
            json!({"statusCode": 401, "message": "Missing Authorization header"}).to_string(),
        );
    };
    guard.seen_keys.push(tok.to_string());
    if !guard.expected_keys.iter().any(|k| k == tok) {
        return (
            "401 Unauthorized",
            json!({"statusCode": 401, "message": format!("Invalid API key `{tok}`")}).to_string(),
        );
    }

    let (raw_path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let path = raw_path.strip_prefix("/api").unwrap_or(raw_path);
    let query = parse_query(query_str);

    match (method, path) {
        ("GET", "/regions") => (
            "200 OK",
            json!([
                {"id": "us", "name": "US East", "regionType": "shared", "sshGatewayUrl": null},
                {"id": "eu", "name": "Europe West", "regionType": "shared", "sshGatewayUrl": "ssh.eu.daytona.local:2222"}
            ])
            .to_string(),
        ),
        ("GET", "/snapshots") => {
            let name_filter = query.get("name").cloned().unwrap_or_default();
            let page: usize = query
                .get("page")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1)
                .max(1);
            let filtered: Vec<Value> = guard
                .snapshots
                .iter()
                .filter(|s| name_filter.is_empty() || s.name.contains(&name_filter))
                .map(snapshot_to_json)
                .collect();
            let per_page = guard.snapshot_page_size.max(1);
            let total = filtered.len();
            let total_pages = total.div_ceil(per_page).max(1);
            let start = (page - 1) * per_page;
            let items: Vec<Value> = filtered
                .into_iter()
                .skip(start)
                .take(per_page)
                .collect();
            (
                "200 OK",
                json!({
                    "items": items,
                    "total": total,
                    "page": page,
                    "totalPages": total_pages,
                })
                .to_string(),
            )
        }
        ("POST", "/snapshots") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let name = v["name"].as_str().unwrap_or("").to_string();
            if guard
                .snapshots
                .iter()
                .any(|s| s.name == name && s.state != "deleted")
            {
                return (
                    "409 Conflict",
                    json!({"statusCode": 409, "message": format!("Snapshot `{name}` already exists")})
                        .to_string(),
                );
            }
            let id = guard.alloc_id("snap");
            let snap = MockSnapshot {
                id,
                name,
                state: "pending".to_string(),
                poll_reads_until_active: 1,
                fail_on_poll_with: None,
                delete_polls_until_gone: 1,
                general: false,
                cpu: v["cpu"].as_u64().unwrap_or(2) as u32,
                mem: v["memory"].as_u64().unwrap_or(4) as u32,
                disk: v["disk"].as_u64().unwrap_or(10) as u32,
                region_ids: vec![v["regionId"].as_str().unwrap_or("us").to_string()],
                source_sandbox_id: None,
                created_at: format!("2026-11-30T12:00:{:02}Z", guard.next_id % 60),
                dockerfile_content: v["buildInfo"]["dockerfileContent"]
                    .as_str()
                    .map(str::to_string),
            };
            let out = snapshot_to_json(&snap).to_string();
            guard.snapshots.push(snap);
            ("200 OK", out)
        }
        ("GET", p) if p.starts_with("/snapshots/") => {
            let key = pct_decode(&p["/snapshots/".len()..]);
            let mut remove_idx = None;
            let mut resp = None;
            for (idx, s) in guard.snapshots.iter_mut().enumerate() {
                if s.id == key || s.name == key {
                    if s.state == "removing" {
                        if s.delete_polls_until_gone == 0 {
                            remove_idx = Some(idx);
                            break;
                        }
                        s.delete_polls_until_gone -= 1;
                    } else if matches!(s.state.as_str(), "pending" | "building" | "snapshotting") {
                        if s.poll_reads_until_active > 0 {
                            s.poll_reads_until_active -= 1;
                            if s.state == "pending" {
                                s.state = "building".to_string();
                            }
                        } else if s.fail_on_poll_with.is_some() {
                            s.state = "error".to_string();
                        } else {
                            s.state = "active".to_string();
                        }
                    }
                    resp = Some(snapshot_to_json(s).to_string());
                    break;
                }
            }
            if let Some(idx) = remove_idx {
                guard.snapshots.remove(idx);
                return (
                    "404 Not Found",
                    json!({"statusCode": 404, "message": "Snapshot not found"}).to_string(),
                );
            }
            match resp {
                Some(body) => ("200 OK", body),
                None => (
                    "404 Not Found",
                    json!({"statusCode": 404, "message": "Snapshot not found"}).to_string(),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/snapshots/") => {
            let key = pct_decode(&p["/snapshots/".len()..]);
            if let Some(s) = guard
                .snapshots
                .iter_mut()
                .find(|s| s.id == key || s.name == key)
            {
                s.state = "removing".to_string();
                s.delete_polls_until_gone = 1;
                return ("200 OK", json!({"deleted": true}).to_string());
            }
            (
                "404 Not Found",
                json!({"statusCode": 404, "message": "Snapshot not found"}).to_string(),
            )
        }
        ("GET", "/sandbox") => {
            let mut all: Vec<Value> = guard.sandboxes.values().map(sandbox_to_json).collect();
            all.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
            let offset: usize = query
                .get("cursor")
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            let page_sz = guard.sandbox_page_size.max(1);
            let items: Vec<Value> = all.iter().skip(offset).take(page_sz).cloned().collect();
            let next_cursor = if offset + items.len() < all.len() {
                Some((offset + items.len()).to_string())
            } else {
                None
            };
            (
                "200 OK",
                json!({"items": items, "nextCursor": next_cursor}).to_string(),
            )
        }
        ("POST", "/sandbox") => {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            // Enforce live Daytona Cloud rule: reject cpu/memory/disk alongside snapshot!
            if v.get("snapshot").is_some()
                && (v.get("cpu").is_some() || v.get("memory").is_some() || v.get("disk").is_some())
            {
                return (
                    "400 Bad Request",
                    json!({
                        "statusCode": 400,
                        "message": "Cannot specify Sandbox resources when using a snapshot"
                    })
                    .to_string(),
                );
            }
            let snap_name = v["snapshot"].as_str().unwrap_or("").to_string();
            let (cpu, mem, disk) = guard
                .snapshots
                .iter()
                .find(|s| s.name == snap_name || s.id == snap_name)
                .map(|s| (s.cpu, s.mem, s.disk))
                .unwrap_or((2, 4, 10));
            let id = guard.alloc_id("sb");
            let labels: BTreeMap<String, String> = v["labels"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let sb = MockSandbox {
                id: id.clone(),
                name: v["name"].as_str().unwrap_or(&id).to_string(),
                state: "started".to_string(),
                snapshot: snap_name,
                target: v["target"].as_str().unwrap_or("us").to_string(),
                cpu,
                memory: mem,
                disk,
                labels,
                auto_stop_interval: v["autoStopInterval"].as_u64(),
                auto_archive_interval: v["autoArchiveInterval"].as_u64(),
                unarchive_polls_left: 0,
            };
            let out = sandbox_to_json(&sb).to_string();
            guard.sandboxes.insert(id, sb);
            ("200 OK", out)
        }
        ("GET", p) if p.starts_with("/sandbox/") => {
            let id = pct_decode(&p["/sandbox/".len()..]);
            if let Some(sb) = guard.sandboxes.get_mut(&id) {
                if sb.state == "restoring" {
                    if sb.unarchive_polls_left == 0 {
                        sb.state = "started".to_string();
                    } else {
                        sb.unarchive_polls_left -= 1;
                    }
                }
                return ("200 OK", sandbox_to_json(sb).to_string());
            }
            (
                "404 Not Found",
                json!({"statusCode": 404, "message": "Sandbox not found"}).to_string(),
            )
        }
        ("POST", p) if p.starts_with("/sandbox/") && p.ends_with("/start") => {
            let id = pct_decode(&p["/sandbox/".len()..p.len() - "/start".len()]);
            if let Some(sb) = guard.sandboxes.get_mut(&id) {
                if sb.state == "archived" {
                    sb.state = "restoring".to_string();
                    sb.unarchive_polls_left = 1;
                } else {
                    sb.state = "started".to_string();
                }
                return ("200 OK", sandbox_to_json(sb).to_string());
            }
            ("404 Not Found", json!({"statusCode": 404}).to_string())
        }
        ("POST", p) if p.starts_with("/sandbox/") && p.ends_with("/stop") => {
            let id = pct_decode(&p["/sandbox/".len()..p.len() - "/stop".len()]);
            if let Some(sb) = guard.sandboxes.get_mut(&id) {
                sb.state = "stopped".to_string();
                return ("200 OK", sandbox_to_json(sb).to_string());
            }
            ("404 Not Found", json!({"statusCode": 404}).to_string())
        }
        ("DELETE", p) if p.starts_with("/sandbox/") => {
            let id = pct_decode(&p["/sandbox/".len()..]);
            if guard.sandboxes.remove(&id).is_some() {
                return ("200 OK", json!({"deleted": true}).to_string());
            }
            ("404 Not Found", json!({"statusCode": 404}).to_string())
        }
        ("POST", p) if p.starts_with("/sandbox/") && p.ends_with("/resize") => {
            if !guard.resize_enabled {
                return (
                    "404 Not Found",
                    json!({"statusCode": 404, "message": format!("Cannot POST /api{p}")})
                        .to_string(),
                );
            }
            let id = pct_decode(&p["/sandbox/".len()..p.len() - "/resize".len()]);
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            if let Some(sb) = guard.sandboxes.get_mut(&id) {
                if let Some(c) = v["cpu"].as_u64() {
                    sb.cpu = c as u32;
                }
                if let Some(m) = v["memory"].as_u64() {
                    sb.memory = m as u32;
                }
                if let Some(d) = v["disk"].as_u64() {
                    sb.disk = d as u32;
                }
                return ("200 OK", sandbox_to_json(sb).to_string());
            }
            ("404 Not Found", json!({"statusCode": 404}).to_string())
        }
        ("POST", p) if p.starts_with("/sandbox/") && p.ends_with("/snapshot") => {
            let id = pct_decode(&p["/sandbox/".len()..p.len() - "/snapshot".len()]);
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let snap_name = v["name"].as_str().unwrap_or("").to_string();
            let Some(sb) = guard.sandboxes.get(&id).cloned() else {
                return ("404 Not Found", json!({"statusCode": 404}).to_string());
            };
            let fail_reason = guard.next_capture_error.take();
            let snap_id = guard.alloc_id("snap");
            let snap = MockSnapshot {
                id: snap_id,
                name: snap_name,
                state: "snapshotting".to_string(),
                poll_reads_until_active: 1,
                fail_on_poll_with: fail_reason,
                delete_polls_until_gone: 1,
                general: false,
                cpu: sb.cpu,
                mem: sb.memory,
                disk: sb.disk,
                region_ids: vec![sb.target.clone()],
                source_sandbox_id: Some(sb.id.clone()),
                created_at: format!("2026-11-30T12:01:{:02}Z", guard.next_id % 60),
                dockerfile_content: None,
            };
            guard.snapshots.push(snap);
            ("200 OK", sandbox_to_json(&sb).to_string())
        }
        ("POST", p) if p.starts_with("/sandbox/") && p.ends_with("/ssh-access") => {
            let id = pct_decode(&p["/sandbox/".len()..p.len() - "/ssh-access".len()]);
            let tok = guard.ssh_token.clone();
            (
                "200 OK",
                json!({
                    "id": "ssh-acc-1",
                    "sandboxId": id,
                    "token": tok,
                    "sshCommand": format!("ssh -p 2222 {tok}@ssh.mock.daytona.local"),
                })
                .to_string(),
            )
        }
        _ => (
            "404 Not Found",
            json!({"statusCode": 404, "message": format!("unhandled {method} {path}")}).to_string(),
        ),
    }
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn default_run_args(rig: &str) -> RunArgs {
    RunArgs {
        rig: Some(rig.to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: false,
        json: Some(JsonMode::Summary),
        report_file: None,
        tty: false,
        no_tty: true,
        isolated: false,
        recreate: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
        no_daemon: true,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daytona_probe_regions_auth_redaction_and_rig_cli_doctor() {
    let secret = "dtn_contract_secret_key_987654321";
    let state = Arc::new(Mutex::new(MockDaytonaState::new(secret, "ssh_tok_1")));
    let (base_url, srv) = start_mock_daytona_server(Arc::clone(&state)).await;

    // 1. Valid probe returns Daytona capabilities (`x86_64`, `supports_dind`, `supports_resize=false`).
    let prov = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: base_url.clone(),
        api_key: SecretValue::new(secret.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("us".to_string()),
        auto_stop_minutes: Some(15),
        auto_archive_days: Some(7),
        ssh_bin: Some("ssh".to_string()),
        worker_bin: None,
    })
    .unwrap();
    let caps = prov.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Daytona);
    assert_eq!(caps.runtime_version.as_deref(), Some("v0.238.0"));
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(!caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    // Self-hosted / mock host has uncapped resources (`None`).
    assert_eq!(caps.max_cpu, None);

    // 2. Bad target fails with available regions list.
    let bad_target = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: base_url.clone(),
        api_key: SecretValue::new(secret.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("mars".to_string()),
        auto_stop_minutes: None,
        auto_archive_days: None,
        ssh_bin: None,
        worker_bin: None,
    })
    .unwrap();
    let err = bad_target.probe().await.unwrap_err().to_string();
    assert!(err.contains("mars") && err.contains("us"), "err={err}");

    // 3. 401 error redacts the rejected API key completely!
    let wrong_key = "dtn_wrong_secret_must_not_leak";
    let bad_auth = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: base_url.clone(),
        api_key: SecretValue::new(wrong_key.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: None,
        auto_stop_minutes: None,
        auto_archive_days: None,
        ssh_bin: None,
        worker_bin: None,
    })
    .unwrap();
    let auth_err = bad_auth.probe().await.unwrap_err().to_string();
    assert!(auth_err.contains("env:DAYTONA_API_KEY"), "err={auth_err}");
    assert!(auth_err.contains("<redacted>"), "err={auth_err}");
    assert!(!auth_err.contains(wrong_key), "SECRET LEAKED: {auth_err}");

    // 4. `offrig rig add/ls/status/doctor` against mock Daytona server (`schema_version: 1`).
    let tmp = TempDir::new("rig-cli");
    let cfg_path = tmp.path.join("config.toml");
    let runtime_env = ProviderRuntimeEnv {
        docker_host_env: None,
        daytona_api_url_env: None,
        daytona_target_env: None,
        daytona_api_key: Some(SecretValue::new(secret.to_string())),
    };
    let add = run_rig_with_runtime_env(
        &RigCommand::Add {
            name: "cloud".to_string(),
            provider: RigProviderArg::Daytona,
            host: None,
            socket: None,
            allow_host_docker: false,
            idle_minutes: Some(20),
            api_key_env: Some("DAYTONA_API_KEY".to_string()),
            api_key_file: None,
            api_url: Some(base_url.clone()),
            target: Some("us".to_string()),
            auto_stop_minutes: Some(15),
            auto_archive_days: Some(7),
            default: true,
            no_probe: false,
            force: false,
        },
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(add.exit_code, 0, "add={}", add.output);
    assert!(add.output.contains("Probed daytona v0.238.0 (x86_64)"));

    let st = run_rig_with_runtime_env(
        &RigCommand::Status {
            name: Some("cloud".to_string()),
            all: false,
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(st.exit_code, 0, "st={}", st.output);
    let st_v: Value = serde_json::from_str(&st.output).unwrap();
    assert_eq!(st_v["schema_version"], 1);
    assert_eq!(st_v["rigs"][0]["reachable"], true);
    assert_eq!(st_v["rigs"][0]["runtime_kind"], "daytona");
    assert_eq!(st_v["rigs"][0]["supports_dind"], true);
    assert_eq!(st_v["rigs"][0]["supports_resize"], false);

    let doc = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("cloud".to_string()),
            json: true,
        },
        &cfg_path,
        &runtime_env,
        "ssh",
        false,
    )
    .await
    .unwrap();
    assert_eq!(doc.exit_code, 0, "doc={}", doc.output);
    let doc_v: Value = serde_json::from_str(&doc.output).unwrap();
    assert_eq!(doc_v["schema_version"], 1);
    assert_eq!(doc_v["checks"].as_array().unwrap().len(), 10);
    assert_eq!(doc_v["ok"], true);

    srv.abort();
}

#[tokio::test]
async fn daytona_snapshots_pagination_async_enospc_force_delete_and_prefix_prune() {
    let secret = "dtn_snap_secret_1234";
    let state = Arc::new(Mutex::new(MockDaytonaState::new(secret, "ssh_tok_snap")));
    let (base_url, srv) = start_mock_daytona_server(Arc::clone(&state)).await;

    let prov = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: base_url,
        api_key: SecretValue::new(secret.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("us".to_string()),
        auto_stop_minutes: None,
        auto_archive_days: None,
        ssh_bin: None,
        worker_bin: None,
    })
    .unwrap();

    let env_full = "a1b2c3d4e5f61111111111111111111111111111111111111111111111111111";
    let lock_full = "0123456789ab2222222222222222222222222222222222222222222222222222";
    let res_small = ResourceSpec {
        cpu: Some(2),
        memory_mib: Some(4096),
        disk_mib: Some(10240),
    };
    let res_big = ResourceSpec {
        cpu: Some(4),
        memory_mib: Some(8192),
        disk_mib: Some(20480),
    };

    // Build two Base Snapshots with distinct resource profiles (exercises multi-page pagination too).
    let base1 = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: env_full.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: res_small.clone(),
        })
        .await
        .unwrap();
    assert_eq!(base1.tag, "offrig-base-amd64-a1b2c3d4e5f6-c2m4d10");

    // Verify Base Snapshot Dockerfile content was sent inline.
    assert!(state.lock().unwrap().snapshots.iter().any(|s| {
        s.name == base1.tag
            && s.dockerfile_content
                .as_deref()
                .is_some_and(|d| d.contains("FROM ubuntu:24.04"))
    }));

    let base2 = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: env_full.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: res_big.clone(),
        })
        .await
        .unwrap();
    assert_eq!(base2.tag, "offrig-base-amd64-a1b2c3d4e5f6-c4m8d20");

    // Force rebuild waits for async `removing -> 404` before creating replacement cleanly.
    let base1_rebuilt = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: env_full.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: true,
            no_cache: false,
            resources: res_small.clone(),
        })
        .await
        .unwrap();
    assert_ne!(base1_rebuilt.id, base1.id);

    // Non-offrig snapshots (`daytona-small`, `offrig-debug`) are never returned.
    let all = prov
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|s| s.tag.starts_with("offrig-base-")));

    // Create a Sandbox and test live Deps capture + async ENOSPC (`daytonaio/daytona#5156`).
    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base1_rebuilt.clone(),
            worktree_hash: "wt1234567890abcdef".to_string(),
            worktree_path: "/tmp/wt".to_string(),
            repo_id: "my-cool-app-deadbeef1234".to_string(),
            repo_slug: "my-cool-app".to_string(),
            lock_hash: lock_full.to_string(),
            resources: res_small.clone(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Script async ENOSPC failure on next capture -> surfaces errorReason + disk hint!
    state.lock().unwrap().next_capture_error =
        Some("volume sync failed: no space left on device (ENOSPC)".to_string());
    let enospc_err = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Deps,
                name: None,
                env_hash: env_full.to_string(),
                repo: Some("my-cool-app-deadbeef1234".to_string()),
                lock_hash: Some(lock_full.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(enospc_err.contains("ENOSPC"), "err={enospc_err}");
    assert!(enospc_err.contains("disk_mib"), "err={enospc_err}");

    // Now capture Deps Snapshot cleanly (deleting the failed snapshot of same name first).
    let deps_ref = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Deps,
                name: None,
                env_hash: env_full.to_string(),
                repo: Some("my-cool-app-deadbeef1234".to_string()),
                lock_hash: Some(lock_full.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        deps_ref.tag,
        "offrig-deps-amd64-a1b2c3d4e5f6-0123456789ab-c2m4d10-my-cool-app-deadbeef1234"
    );

    // Prefix-safe + resource-scoped `lookup_deps_for_resources` hits Exact for `res_small`
    // and Missing for `res_big` (E1!).
    let store = SnapshotStore::new(&prov);
    let hit_small = store
        .lookup_deps_for_resources(
            TargetArch::X86_64,
            env_full,
            "my-cool-app-deadbeef1234",
            lock_full,
            Some(res_small.clone()),
        )
        .await
        .unwrap();
    assert!(matches!(hit_small, DepsSnapshotLookup::Exact(_)));

    let miss_big = store
        .lookup_deps_for_resources(
            TargetArch::X86_64,
            env_full,
            "my-cool-app-deadbeef1234",
            lock_full,
            Some(res_big.clone()),
        )
        .await
        .unwrap();
    assert!(matches!(miss_big, DepsSnapshotLookup::Missing));

    // Prefix-safe `plan_prune` protects 12-hex Base Snapshot when Sandbox holds 64-hex `env_hash`.
    let all_snaps = prov
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    let all_sbs = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    let prune = plan_prune(
        &all_snaps,
        &all_sbs,
        1,
        None,
        Some(env_full),
        time::OffsetDateTime::now_utc(),
    );
    assert!(
        prune.kept.iter().any(|s| s.id == base1_rebuilt.id),
        "active Base Snapshot must be protected via prefix matching"
    );

    // Capture-first Saved Snapshot `--force` overwrite on changed hash keeps only the new one.
    let saved_v1 = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("Before_Upgrade.1.0".to_string()),
                env_hash: env_full.to_string(),
                repo: Some("my-cool-app-deadbeef1234".to_string()),
                lock_hash: Some(lock_full.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap();
    let env_v2 = "ffffffffffff1111111111111111111111111111111111111111111111111111";
    let saved_v2 = prov
        .capture_snapshot(
            &sb.id,
            &SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some("Before_Upgrade.1.0".to_string()),
                env_hash: env_v2.to_string(),
                repo: Some("my-cool-app-deadbeef1234".to_string()),
                lock_hash: Some(lock_full.to_string()),
                arch: TargetArch::X86_64,
                source_sandbox: Some(sb.name.clone()),
            },
        )
        .await
        .unwrap();
    assert_ne!(saved_v1.id, saved_v2.id);
    let saved_list = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(saved_list.len(), 1);
    assert_eq!(saved_list[0].id, saved_v2.id);
    assert_eq!(saved_list[0].name.as_deref(), Some("Before_Upgrade.1.0"));

    srv.abort();
}

#[tokio::test]
async fn daytona_e2e_run_writeback_warm_archived_drift_resize_dind_and_daemon_rotation() {
    let host_offrigd = build_host_offrigd();
    let tmp = TempDir::new("e2e");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("hello.txt"), "initial\n").unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n[resources]\ncpu = 2\nmemory_mib = 4096\ndisk_mib = 10240\n[run]\ndocker = \"dind\"\n",
    )
    .unwrap();

    let fake_elf = tmp.path.join("offrigd-linux-x86_64");
    let fake_fp = write_fake_x86_64_elf(&fake_elf);

    let secret1 = "dtn_e2e_secret_v1_aaaa";
    let secret2 = "dtn_e2e_secret_v2_bbbb";
    let ssh_tok = "ssh_ephemeral_token_9999";
    let state = Arc::new(Mutex::new(MockDaytonaState::new(secret1, ssh_tok)));
    let (base_url, srv) = start_mock_daytona_server(Arc::clone(&state)).await;

    let remote_root = tmp.path.join("remote-sandbox");
    let ssh_log = tmp.path.join("ssh.log");
    let stub_ssh = tmp.path.join("stub-ssh.sh");
    write_stub_ssh_script(
        &stub_ssh,
        &host_offrigd,
        &remote_root,
        ssh_tok,
        &fake_fp,
        &ssh_log,
    );

    let user_cfg_path = tmp.path.join("config.toml");
    fs::write(
        &user_cfg_path,
        format!(
            "default_rig = \"cloud\"\n\n\
             [rigs.cloud]\n\
             provider = \"daytona\"\n\
             api_url = \"{base_url}\"\n\
             target = \"us\"\n\
             auto_stop_minutes = 15\n\
             auto_archive_days = 7\n"
        ),
    )
    .unwrap();

    let layout = WorktreeLayout::discover(&repo).unwrap();
    let env_map = HashMap::from([(
        offrig::config::ENV_OFFRIG_CONFIG,
        user_cfg_path.to_string_lossy().into_owned(),
    )]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env_map.get(k).cloned()).unwrap();

    let prov = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: base_url.clone(),
        api_key: SecretValue::new(secret1.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("us".to_string()),
        auto_stop_minutes: Some(15),
        auto_archive_days: Some(7),
        ssh_bin: Some(stub_ssh.to_string_lossy().into_owned()),
        worker_bin: Some(fake_elf.clone()),
    })
    .unwrap();

    // 1. Cold Run with `docker = "dind"`: triggers `NEED_SETUP:1:1` (upload + DinD) + Write-back!
    let res1 = run_with_provider_and_config(
        &prov,
        &cfg,
        &layout,
        &default_run_args("cloud"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo from-daytona > out.txt && cat hello.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(res1.exit_code, 0);
    assert_eq!(res1.report.stdout.as_deref(), Some("initial\n"));
    assert_eq!(
        fs::read_to_string(repo.join("out.txt")).unwrap(),
        "from-daytona\n"
    );
    let log1 = fs::read_to_string(&ssh_log).unwrap();
    assert!(log1.contains("NEED_SETUP:1:1"), "log1={log1}");
    assert!(log1.contains("UPLOAD"), "log1={log1}");
    assert!(log1.contains("DIND_START"), "log1={log1}");

    // 2. Warm Run: takes 1-RTT `WARM_GO` path with ZERO extra upload or DinD startup!
    let res2 = run_with_provider_and_config(
        &prov,
        &cfg,
        &layout,
        &default_run_args("cloud"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo warm-ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(res2.exit_code, 0);
    assert_eq!(res2.report.stdout.as_deref(), Some("warm-ok\n"));
    let log2 = fs::read_to_string(&ssh_log).unwrap();
    assert!(log2.contains("WARM_GO"), "log2={log2}");

    // 3. `resize_sandbox` maps live HTTP 404 to `ProviderError::Unsupported` with reset hint.
    let sbs = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sbs.len(), 1);
    let sb_id = sbs[0].id.clone();
    let resize_err = prov
        .resize_sandbox(
            &sb_id,
            &ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(8192),
                disk_mib: Some(20480),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(resize_err, ProviderError::Unsupported { .. }));
    assert!(resize_err.to_string().contains("offrig sandbox reset"));

    // 4. Mark Sandbox `archived` + change `[resources]` -> explicitly assert BOTH
    //    the transparent unarchive stderr notice AND the E2 resource-drift warning!
    #[derive(Default)]
    struct CaptureSink {
        warnings: Vec<String>,
        stderr: Vec<u8>,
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
        async fn stdout(&mut self, _bytes: &[u8]) -> Result<(), OffrigError> {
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

    state
        .lock()
        .unwrap()
        .sandboxes
        .get_mut(&sb_id.0)
        .unwrap()
        .state = "archived".to_string();
    let mut cfg_bigger = cfg.clone();
    cfg_bigger.resources.cpu = Some(4);
    let mut args_visible = default_run_args("cloud");
    args_visible.json = None; // allow stderr notice (non-quiet)
    let core_req = build_daemon_run_request(
        &cfg_bigger,
        &layout,
        &args_visible,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo woke".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_in_tx, in_rx) = tokio::sync::mpsc::channel(4);
    let mut sink = CaptureSink::default();
    let res3 = execute_run_core(&prov, None, core_req, in_rx, &mut sink)
        .await
        .expect("execute_run_core on archived drifted sandbox");
    assert_eq!(res3.exit_code, 0);
    assert_eq!(
        state.lock().unwrap().sandboxes.get(&sb_id.0).unwrap().state,
        "started"
    );
    let captured_stderr = String::from_utf8_lossy(&sink.stderr);
    assert!(
        captured_stderr.contains("unarchiving Sandbox"),
        "expected unarchive notice on stderr, got: {captured_stderr:?}"
    );
    assert!(
        sink.warnings.iter().any(|w| {
            w.contains("cpu=2")
                && w.contains("cpu=4")
                && w.contains("offrig sandbox reset")
                && w.contains("--recreate")
        }),
        "expected E2 resource-drift warning, got: {:?}",
        sink.warnings
    );

    // 5. Real Unix-socket Local daemon IPC with caller-resolved `ProviderRuntimeEnv`
    //    and live API key rotation (E3)!
    let daemon_dir = TempDir::new("daemon");
    let dcfg = DaemonConfig {
        paths: DaemonPaths {
            socket_path: daemon_dir.path.join("daemon.sock"),
            pid_path: daemon_dir.path.join("daemon.pid"),
            lock_path: daemon_dir.path.join("daemon.lock"),
        },
        build_digest: "test-daytona-m4b".to_string(),
        idle_timeout: std::time::Duration::from_secs(60),
        start_timeout: std::time::Duration::from_secs(10),
        max_watches: 8,
    };
    let factory = Arc::new(DefaultProviderFactory::with_overrides(
        Some(stub_ssh.to_string_lossy().into_owned()),
        Some(fake_elf.clone()),
    ));
    let bound = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bound daemon server");
    let server_task = tokio::spawn(async move { bound.serve().await });

    let mut req_v1 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args("cloud"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo daemon-v1".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    req_v1.provider_env.daytona_api_key = Some(SecretValue::new(secret1.to_string()));
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected daemon connected");
    };
    let d_res1 = run_via_daemon_stream(
        stream,
        &default_run_args("cloud"),
        req_v1,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(d_res1.exit_code, 0);
    assert_eq!(d_res1.report.stdout.as_deref(), Some("daemon-v1\n"));

    // Rotate expected key on server to `secret2` ONLY; pass `secret2` on next daemon request
    // WITHOUT restarting daemon -> salted BLAKE3 credential_tag swaps cached DaytonaProvider!
    state.lock().unwrap().expected_keys = vec![secret2.to_string()];
    let mut req_v2 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args("cloud"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo daemon-v2".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    req_v2.provider_env.daytona_api_key = Some(SecretValue::new(secret2.to_string()));
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected daemon connected");
    };
    let d_res2 = run_via_daemon_stream(
        stream,
        &default_run_args("cloud"),
        req_v2,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(d_res2.exit_code, 0);
    assert_eq!(d_res2.report.stdout.as_deref(), Some("daemon-v2\n"));
    assert!(
        state.lock().unwrap().seen_keys.iter().any(|k| k == secret2),
        "rotated key must be used by daemon without restart"
    );

    // Non-secret `endpoint_fingerprint` never contains resolved API key material.
    let cloud_rig = cfg.resolve_rig("cloud").unwrap();
    let fp = cloud_rig.endpoint_fingerprint(&ProviderRuntimeEnv {
        daytona_api_key: Some(SecretValue::new(secret2.to_string())),
        ..ProviderRuntimeEnv::default()
    });
    assert!(!fp.contains(secret2), "secret leaked in fingerprint: {fp}");
    assert!(fp.contains("env:DAYTONA_API_KEY"), "fp={fp}");

    server_task.abort();
    srv.abort();
}

#[test]
fn daytona_inline_dockerfile_rendering_and_local_context_rejection() {
    let tmp = TempDir::new("df-render");

    // 1. CuratedDerived inlines base64 mise files, setup script, packages, and DinD layer.
    let derived = render_daytona_inline_dockerfile(&BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "a1b2c3d4e5f6".to_string(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            base_env_hash: "base12345678".to_string(),
            docker_mode: DockerMode::Dind,
            packages: vec!["jq".to_string()],
            mise_files: vec![(
                "mise.toml".to_string(),
                b"[tools]\nnode = \"22\"\n".to_vec(),
            )],
            setup: Some("echo setup-done".to_string()),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    })
    .unwrap();
    assert!(derived.contains("docker-ce"));
    assert!(derived.contains("jq"));
    assert!(derived.contains("base64 -d"));
    assert!(derived.contains("mise trust"));
    assert!(!derived.contains("FROM offrig/base:"));

    // 2. CustomImage emits two-stage `offrig_probe` preserving declared runtime USER.
    let custom_img = render_daytona_inline_dockerfile(&BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "b1b2c3d4e5f6".to_string(),
        build: BaseSnapshotBuild::CustomImage {
            image: "node:22-bookworm".to_string(),
            docker_mode: DockerMode::Off,
            packages: Vec::new(),
            mise_files: Vec::new(),
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    })
    .unwrap();
    assert!(custom_img.contains("FROM node:22-bookworm AS offrig_probe"));
    assert!(custom_img.contains(
        "COPY --from=offrig_probe /tmp/.offrig-runtime-user /usr/local/lib/offrig/runtime-user"
    ));

    // 3. Self-contained CustomDockerfile (with multi-stage COPY --from, RUN <<EOF containing COPY,
    //    COPY <<EOF heredoc, and remote ADD https://) succeeds.
    let good_df = "\
FROM ubuntu:24.04 AS builder
RUN <<'EOF'
echo \"COPY inside RUN heredoc must be ignored\"
EOF
COPY <<EOF /tmp/hello.txt
hi
EOF
ADD https://example.com/tool.tar.gz /tmp/
FROM ubuntu:24.04
COPY --from=builder /tmp/hello.txt /tmp/hello.txt
";
    assert!(detect_local_build_context_inputs(good_df).is_ok());
    fs::write(tmp.path.join("Dockerfile.good"), good_df).unwrap();
    let wrapped = render_daytona_inline_dockerfile(&BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "c1b2c3d4e5f6".to_string(),
        build: BaseSnapshotBuild::CustomDockerfile {
            worktree_root: tmp.path.clone(),
            dockerfile_rel_path: "Dockerfile.good".to_string(),
            raw_hash: "raw123456789".to_string(),
            docker_mode: DockerMode::Off,
            packages: Vec::new(),
            mise_files: Vec::new(),
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    })
    .unwrap();
    assert!(wrapped.contains("AS offrig_custom_final"));
    assert!(wrapped.contains("FROM offrig_custom_final AS offrig_probe"));

    // 4. Local-context COPY, host RUN --mount=type=bind, and unresolved $VAR fail closed.
    let bad_df =
        "FROM ubuntu:24.04\nCOPY ./package.json /app/\nRUN --mount=type=bind,target=/src ls /src\n";
    fs::write(tmp.path.join("Dockerfile.bad"), bad_df).unwrap();
    let err = render_daytona_inline_dockerfile(&BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "d1b2c3d4e5f6".to_string(),
        build: BaseSnapshotBuild::CustomDockerfile {
            worktree_root: tmp.path.clone(),
            dockerfile_rel_path: "Dockerfile.bad".to_string(),
            raw_hash: "raw987654321".to_string(),
            docker_mode: DockerMode::Off,
            packages: Vec::new(),
            mise_files: Vec::new(),
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("local build-context inputs"), "err={err}");
    assert!(err.contains("COPY ./package.json"), "err={err}");
    assert!(err.contains("RUN --mount=type=bind"), "err={err}");

    // Ensure `DaytonaResourceProfile` rounds correctly.
    let _ = DaytonaResourceProfile::from_spec(&ResourceSpec::default()).unwrap();
    let _ = RigConfig {
        name: "d".to_string(),
        provider: RigProviderConfig::Daytona {
            api_key: Some(SecretSource::Env {
                var: "DAYTONA_API_KEY".to_string(),
            }),
            api_url: None,
            target: None,
            auto_stop_minutes: None,
            auto_archive_days: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
}

#[tokio::test]
async fn daytona_region_name_target_host_docker_refusal_and_dind_timeout_hint() {
    let secret = "dtn_region_dind_secret_1234";
    let state = Arc::new(Mutex::new(MockDaytonaState::new(
        secret,
        "dtn_ssh_tok_region_dind_5678",
    )));
    let (base_url, srv) = start_mock_daytona_server(Arc::clone(&state)).await;
    let tmp = TempDir::new("region-dind");
    let fake_elf = tmp.path.join("fake-offrigd");
    let _fp = write_fake_x86_64_elf(&fake_elf);

    // Stub SSH script that simulates `NEED_SETUP:0:1` (DinD needed) and then fails
    // `offrigd wait-ready` with `docker_ready_timeout ... (raise via OFFRIG_DOCKER_TIMEOUT_SECS)`
    // so we verify DaytonaProvider rewrites it to `daytona_dind_timeout` / `OFFRIG_DAYTONA_DIND_TIMEOUT_SECS`.
    let dind_timeout_ssh = tmp.path.join("stub-ssh-dind-timeout");
    fs::write(
        &dind_timeout_ssh,
        r#"#!/bin/sh
set -eu
cmd=""
for arg in "$@"; do
  cmd="$arg"
done
case "$cmd" in
  *"OFFRIG_NEED_SETUP:"*)
    printf 'OFFRIG_NEED_SETUP:0:1\n'
    exit 0
    ;;
  *"wait-ready"*)
    printf 'docker_ready_timeout after 60s (raise via OFFRIG_DOCKER_TIMEOUT_SECS)\n' >&2
    exit 1
    ;;
esac
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&dind_timeout_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Target configured by region `name` ("Europe West" -> id "eu") resolves consistently
    //    across probe, Base Snapshot build, list_snapshots, create_sandbox, and list_sandboxes.
    let prov = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "eu-cloud".to_string(),
        api_url: base_url.clone(),
        api_key: SecretValue::new(secret.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("Europe West".to_string()),
        auto_stop_minutes: Some(15),
        auto_archive_days: Some(3),
        ssh_bin: Some(dind_timeout_ssh.to_string_lossy().into_owned()),
        worker_bin: Some(fake_elf.clone()),
    })
    .unwrap();

    let caps = prov.probe().await.unwrap();
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Daytona);

    let env_hash = "e1e2e3e4e5e60000000000000000000000000000000000000000000000000000";
    let base = prov
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: env_hash.to_string(),
            build: BaseSnapshotBuild::CuratedDefault {
                dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: ResourceSpec::default(),
        })
        .await
        .unwrap();

    // Verify snapshot was created in canonical region id `eu` and is visible via `list_snapshots`!
    {
        let g = state.lock().unwrap();
        let stored = g.snapshots.iter().find(|s| s.id == base.id.0).unwrap();
        assert_eq!(stored.region_ids, vec!["eu".to_string()]);
    }
    let listed_snaps = prov
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Base),
            env_hash: Some(env_hash.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed_snaps.len(), 1);
    assert_eq!(listed_snaps[0].id, base.id);

    // Create DinD Sandbox under region-name target -> stored with target `eu` and visible.
    let sb = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base.clone(),
            worktree_hash: "euwt1234567890ab".to_string(),
            worktree_path: "/tmp/eu".to_string(),
            repo_id: "eu-repo".to_string(),
            repo_slug: "eu-repo".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Dind,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    assert_eq!(
        state
            .lock()
            .unwrap()
            .sandboxes
            .get(&sb.id.0)
            .unwrap()
            .target,
        "eu"
    );
    let listed_sbs = prov
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(listed_sbs.len(), 1);
    assert_eq!(listed_sbs[0].id, sb.id);

    // 2. `docker = "host"` is refused at both config activation AND DaytonaProvider seams.
    let wt_dir = TempDir::new("host-refuse");
    fs::write(
        wt_dir.path.join("offrig.toml"),
        "[run]\ndocker = \"host\"\n",
    )
    .unwrap();
    let mut cfg = ResolvedConfig::load(&wt_dir.path).unwrap();
    cfg.rigs.insert(
        "eu-cloud".to_string(),
        RigConfig {
            name: "eu-cloud".to_string(),
            provider: RigProviderConfig::Daytona {
                api_key: Some(SecretSource::Env {
                    var: "DAYTONA_API_KEY".to_string(),
                }),
                api_url: Some(base_url.clone()),
                target: Some("Europe West".to_string()),
                auto_stop_minutes: None,
                auto_archive_days: None,
            },
            allow_host_docker: true,
            idle_minutes: None,
            hold_cap_minutes: None,
        },
    );
    let act_err = cfg
        .validate_run_activation("eu-cloud")
        .unwrap_err()
        .to_string();
    assert!(act_err.contains("host"), "act_err={act_err}");
    let sb_host_err = prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base.clone(),
            worktree_hash: "hostwt1234567890".to_string(),
            worktree_path: "/tmp/host".to_string(),
            repo_id: "host-repo".to_string(),
            repo_slug: "host-repo".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Host,
            allow_host_docker: true,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(sb_host_err.contains("host"), "sb_host_err={sb_host_err}");

    // 3. DinD `wait-ready` timeout maps cleanly to `daytona_dind_timeout` /
    //    `OFFRIG_DAYTONA_DIND_TIMEOUT_SECS` (never leaking `OFFRIG_DOCKER_TIMEOUT_SECS`).
    let dind_err = match prov.open_worker_stream(&sb.id).await {
        Ok(_) => panic!("expected DinD wait-ready timeout error"),
        Err(err) => err,
    };
    let dind_msg = dind_err.to_string();
    assert!(
        matches!(
            dind_err,
            ProviderError::Timeout {
                limit: "daytona_dind_timeout",
                env_var: ENV_DAYTONA_DIND_TIMEOUT_SECS,
                ..
            }
        ),
        "expected daytona_dind_timeout Timeout error, got: {dind_err:?} ({dind_msg})"
    );
    assert!(
        !dind_msg.contains("OFFRIG_DOCKER_TIMEOUT_SECS"),
        "must not leak Docker timeout env var: {dind_msg}"
    );

    // 4. Spaced region names like `"Europe West"` pass `validate_daytona_target` / config validation.
    assert_eq!(
        offrig::config::validate_daytona_target("  Europe West  ").unwrap(),
        "Europe West"
    );

    // 5. SSH stderr token redaction holds even when the token straddles a 1 KiB read boundary.
    let split_ssh_tok = "dtn_ssh_tok_region_dind_5678";
    let split_stderr_ssh = tmp.path.join("stub-ssh-split-token");
    fs::write(
        &split_stderr_ssh,
        format!(
            "#!/bin/sh\nset -eu\n\
             printf '%1018s%s tail\\n' '' '{split_ssh_tok}' >&2\n\
             exit 1\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&split_stderr_ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let prov_redact = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "eu-cloud".to_string(),
        api_url: base_url,
        api_key: SecretValue::new(secret.to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("Europe West".to_string()),
        auto_stop_minutes: Some(15),
        auto_archive_days: Some(3),
        ssh_bin: Some(split_stderr_ssh.to_string_lossy().into_owned()),
        worker_bin: Some(fake_elf),
    })
    .unwrap();
    let redact_err = match prov_redact.open_worker_stream(&sb.id).await {
        Ok(_) => panic!("expected SSH bootstrap failure"),
        Err(err) => err.to_string(),
    };
    assert!(
        !redact_err.contains(split_ssh_tok),
        "cross-chunk SSH token leaked in error: {redact_err}"
    );
    assert!(
        redact_err.contains("<redacted>"),
        "expected <redacted> marker in SSH stderr error: {redact_err}"
    );

    srv.abort();
}
