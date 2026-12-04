//! Offline contract test suite for `InstaVmProvider`, memory+disk Snapshot trust boundary
//! (`ADR-0005` / `ADR-0014` / `ADR-0024`), isolated ed25519 SSH `exec` Worker streams,
//! `resume` `vm_id` rotation & cross-process self-healing, `snapshot_volume_transition`,
//! `429`/`403` handling, `disk_mib` drift, `docker = "dind"`, `rig add`/`status`/`doctor`,
//! `credential_tag` rotation, and the 4-step day-one parallel-fork acceptance flow driving
//! a real host `offrigd worker` over `yamux`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::common::offrigd_bin;

use offrig::cli::{JsonMode, RigAddArgs, RigCommand, RigProviderArg, RunArgs, SnapCommand};
use offrig::commands::rig::run_rig_with_runtime_env;
use offrig::commands::{
    DaemonInvalidation, execute_sandbox_reset_envelope_with_options,
    execute_snap_save_envelope_with_resolver, run_snap_with_config,
};
use offrig::config::{
    BaseImageSource, DockerMode, ResolvedConfig, RigConfig, RigProviderConfig, SecretSource,
};
use offrig::daemon::pool::{DefaultProviderFactory, ProviderFactory};
use offrig::progress::{NullProgressSink, ProgressTiming};
use offrig::provider::instavm::{InstaVmProvider, InstaVmProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ProviderRuntimeEnv, ResourceSpec, SandboxFilter, SandboxId, SandboxKind,
    SandboxState, SnapshotFilter, SnapshotId, SnapshotKind, SnapshotRef, TargetArch,
};
use offrig::runner::{RunIoConfig, run_with_provider_and_config};
use offrig::secrets::{LocalSecretResolver, SecretValue};
use offrig::snapshot::{DepsPlan, SnapshotStore};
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
            std::env::temp_dir().join(format!("offrig-instavm-{tag}-{}-{n}", std::process::id()));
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
printf 'FAKE-INSTAVM-ED25519-PRIVATE-KEY\n' > "$OUT"
chmod 0600 "$OUT"
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockInstaVmClientKey offrig-instavm\n' > "${OUT}.pub"
chmod 0644 "${OUT}.pub"
"#;
    fs::write(script_path, script).unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Stub OpenSSH client verifying every Gate-2 isolation flag, maintaining per-VM
/// directories under `fs_root/<vm_id>`, recording quiesce/dind/bootstrap commands,
/// and execing the real host `offrigd worker` over `yamux`!
fn write_stub_instavm_ssh(
    script_path: &Path,
    host_offrigd: &Path,
    fs_root: &Path,
    expected_fp: &str,
    log_path: &Path,
) {
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG="{log}"
FS_ROOT="{fs_root}"
HOST_OFFRIGD="{host_offrigd}"
EXPECTED_FP="{expected_fp}"

if [ "${{1:-}}" = "-V" ]; then
  echo "OpenSSH_9.9p1, LibreSSL 3.3.6" >&2
  exit 0
fi

# Verify mandatory Gate-2 SSH isolation flags.
HAS_F_DEVNULL=0
HAS_T=0
HAS_E_NONE=0
HAS_IDENT_ONLY=0
HAS_AGENT_NONE=0
HAS_NO_X11=0
HAS_NO_FWD_AGENT=0
HAS_ACCEPT_NEW=0
HAS_GLOBAL_DEVNULL=0
HAS_END_OF_OPTS=0
USER_KH=""
ID_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    -F)
      [ "$2" = "/dev/null" ] && HAS_F_DEVNULL=1
      shift 2
      ;;
    -T) HAS_T=1; shift ;;
    -e)
      [ "$2" = "none" ] && HAS_E_NONE=1
      shift 2
      ;;
    -i) ID_FILE="$2"; shift 2 ;;
    -p) shift 2 ;;
    -o)
      case "$2" in
        IdentitiesOnly=yes) HAS_IDENT_ONLY=1 ;;
        IdentityAgent=none) HAS_AGENT_NONE=1 ;;
        ForwardX11=no) HAS_NO_X11=1 ;;
        ForwardAgent=no) HAS_NO_FWD_AGENT=1 ;;
        StrictHostKeyChecking=accept-new) HAS_ACCEPT_NEW=1 ;;
        GlobalKnownHostsFile=/dev/null) HAS_GLOBAL_DEVNULL=1 ;;
        UserKnownHostsFile=*) USER_KH="${{2#UserKnownHostsFile=}}" ;;
      esac
      shift 2
      ;;
    --) HAS_END_OF_OPTS=1; shift; break ;;
    -*) shift ;;
    *) break ;;
  esac
done

[ "$HAS_F_DEVNULL" = 1 ] || {{ echo "missing -F /dev/null" >&2; exit 255; }}
[ "$HAS_T" = 1 ] || {{ echo "missing -T" >&2; exit 255; }}
[ "$HAS_E_NONE" = 1 ] || {{ echo "missing -e none" >&2; exit 255; }}
[ "$HAS_IDENT_ONLY" = 1 ] || {{ echo "missing IdentitiesOnly=yes" >&2; exit 255; }}
[ "$HAS_AGENT_NONE" = 1 ] || {{ echo "missing IdentityAgent=none" >&2; exit 255; }}
[ "$HAS_NO_X11" = 1 ] || {{ echo "missing ForwardX11=no" >&2; exit 255; }}
[ "$HAS_NO_FWD_AGENT" = 1 ] || {{ echo "missing ForwardAgent=no" >&2; exit 255; }}
[ "$HAS_ACCEPT_NEW" = 1 ] || {{ echo "missing StrictHostKeyChecking=accept-new" >&2; exit 255; }}
[ "$HAS_GLOBAL_DEVNULL" = 1 ] || {{ echo "missing GlobalKnownHostsFile=/dev/null" >&2; exit 255; }}
[ "$HAS_END_OF_OPTS" = 1 ] || {{ echo "missing -- separator before destination" >&2; exit 255; }}
[ -f "$ID_FILE" ] || {{ echo "missing identity file $ID_FILE" >&2; exit 255; }}
[ -f "$USER_KH" ] || {{ echo "missing known_hosts file $USER_KH" >&2; exit 255; }}

TARGET="$1"; shift
REMOTE_CMD="$*"
VM_ID="${{TARGET%%@*}}"
VM_DIR="$FS_ROOT/vms/$VM_ID"
mkdir -p "$VM_DIR/workspace" "$VM_DIR/state" "$VM_DIR/runtime"

printf 'VM=%s CMD=%s\n' "$VM_ID" "$REMOTE_CMD" >> "$LOG"

if printf '%s' "$REMOTE_CMD" | grep -q 'OFFRIG_NEED_SETUP:'; then
  NEED_UP=1
  NEED_SUP=1
  NEED_DOCK=0
  [ -f "$VM_DIR/uploaded.fp" ] && [ "$(cat "$VM_DIR/uploaded.fp")" = "$EXPECTED_FP" ] && NEED_UP=0
  [ -f "$VM_DIR/sup.ready" ] && NEED_SUP=0
  if printf '%s' "$REMOTE_CMD" | grep -q -- '--require-dind'; then
    if [ ! -f "$VM_DIR/dind.ready" ]; then
      NEED_SUP=1
      NEED_DOCK=1
    fi
  fi
  if [ "$NEED_UP" = 0 ] && [ "$NEED_SUP" = 0 ] && [ "$NEED_DOCK" = 0 ]; then
    printf 'OFFRIG_STREAM_GO\n'
    exec "$HOST_OFFRIGD" worker \
      --workspace "$VM_DIR/workspace" \
      --state-dir "$VM_DIR/state" \
      --runtime-dir "$VM_DIR/runtime"
  else
    printf 'OFFRIG_NEED_SETUP:%s:%s:%s\n' "$NEED_UP" "$NEED_SUP" "$NEED_DOCK"
    exit 0
  fi
elif printf '%s' "$REMOTE_CMD" | grep -q '\.offrigd\.tmp\.'; then
  cat > "$VM_DIR/uploaded.bin"
  printf '%s' "$EXPECTED_FP" > "$VM_DIR/uploaded.fp"
  printf '%s\n' "$EXPECTED_FP"
  exit 0
elif printf '%s' "$REMOTE_CMD" | grep -q 'supervisor --background'; then
  printf 'ready\n' > "$VM_DIR/sup.ready"
  if printf '%s' "$REMOTE_CMD" | grep -q -- '--dind'; then
    printf 'dind\n' > "$VM_DIR/dind.ready"
  fi
  exit 0
elif printf '%s' "$REMOTE_CMD" | grep -Fq '[o]ffrigd supervisor'; then
  # Pre-snapshot quiesce command
  rm -f "$VM_DIR/sup.ready" "$VM_DIR/dind.ready"
  rm -rf "$VM_DIR/runtime"/*
  printf 'quiesced\n' > "$VM_DIR/quiesced.marker"
  exit 0
elif printf '%s' "$REMOTE_CMD" | grep -q 'OFFRIG_STREAM_GO'; then
  printf 'OFFRIG_STREAM_GO\n'
  exec "$HOST_OFFRIGD" worker \
    --workspace "$VM_DIR/workspace" \
    --state-dir "$VM_DIR/state" \
    --runtime-dir "$VM_DIR/runtime"
else
  echo "stub ssh unhandled command: $REMOTE_CMD" >&2
  exit 1
fi
"#,
        log = log_path.display(),
        fs_root = fs_root.display(),
        host_offrigd = host_offrigd.display(),
        expected_fp = expected_fp,
    );
    fs::write(script_path, script).unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    if !src.exists() {
        return;
    }
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_p = entry.path();
        let dst_p = dst.join(entry.file_name());
        if src_p.is_dir() {
            copy_dir_recursive(&src_p, &dst_p);
        } else if src_p.is_file() {
            let _ = fs::copy(&src_p, &dst_p);
        }
    }
}

// ---------------------------------------------------------------------------
// In-process mock InstaVM REST API server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MockSnapshot {
    snapshot_id: String,
    name: String,
    status: String,
    snapshot_type: String,
    created_at: String,
    size_bytes: u64,
    in_use: bool,
    oci_image: Option<String>,
    build_args: Option<Value>,
}

#[derive(Debug, Clone)]
struct MockVm {
    vm_id: String,
    session_id: String,
    status: String,
    created_at: String,
    ssh_host: String,
    vcpu_count: u32,
    memory_mb: u64,
    snapshot_id: String,
    successor_vm_id: Option<String>,
    auto_suspend: bool,
    auto_resume: bool,
    snapshot_on_terminate: bool,
    vm_lifetime_seconds: Value,
    metadata: BTreeMap<String, String>,
    /// Optional scripted status sequence returned on consecutive `GET /v1/vms/{id}` polls.
    poll_statuses: Vec<String>,
}

#[derive(Debug, Default)]
struct MockInstaVmState {
    expected_api_key: String,
    ssh_host: String,
    fs_root: PathBuf,
    next_snap_seq: u64,
    next_vm_seq: u64,
    snapshots: HashMap<String, MockSnapshot>,
    vms: HashMap<String, MockVm>,
    ssh_keys: Vec<Value>,
    requests: Vec<(String, String, Option<Value>)>,
    /// Number of `POST /v1/vms/{id}/snapshot` or `POST /v1/snapshots` calls to fail with 429.
    fail_snapshot_429_remaining: usize,
    /// When set, `POST /v1/vms` rejects `vcpu_count != 2` with Free-tier HTTP 403.
    enforce_free_tier_2vcpu: bool,
    /// When true, `POST /v1/vms/{id}/suspend` transitions `suspending` -> `snapshot_volume_transition` -> `suspended`.
    use_snapshot_volume_transition: bool,
}

struct MockInstaVmServer {
    base_url: String,
    state: Arc<Mutex<MockInstaVmState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockInstaVmServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockInstaVmServer {
    async fn start(expected_api_key: &str, ssh_host: &str, fs_root: PathBuf) -> Self {
        let state = Arc::new(Mutex::new(MockInstaVmState {
            expected_api_key: expected_api_key.to_string(),
            ssh_host: ssh_host.to_string(),
            fs_root,
            ..Default::default()
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let st_clone = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_clone);
                tokio::spawn(async move {
                    let _ = handle_http_conn(&mut sock, st).await;
                });
            }
        });

        Self {
            base_url,
            state,
            handle,
        }
    }
}

async fn handle_http_conn(
    sock: &mut tokio::net::TcpStream,
    state: Arc<Mutex<MockInstaVmState>>,
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut content_length: usize = 0;
    let mut api_key: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "content-length" {
                content_length = vt.parse().unwrap_or(0);
            } else if kl == "x-api-key" {
                api_key = Some(vt.to_string());
            }
        }
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_length);

    let body_json: Option<Value> = if body.is_empty() {
        None
    } else {
        serde_json::from_slice(&body).ok()
    };

    let (status, extra_headers, resp_json) =
        dispatch_mock_request(&state, &method, &target, api_key.as_deref(), body_json);
    let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
    let status_text = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let mut resp_head = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_bytes.len()
    );
    for (hk, hv) in extra_headers {
        resp_head.push_str(&format!("{hk}: {hv}\r\n"));
    }
    resp_head.push_str("\r\n");
    sock.write_all(resp_head.as_bytes()).await?;
    sock.write_all(&resp_bytes).await?;
    sock.shutdown().await?;
    Ok(())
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
    String::from_utf8_lossy(&out).to_string()
}

fn dispatch_mock_request(
    state: &Arc<Mutex<MockInstaVmState>>,
    method: &str,
    target: &str,
    api_key: Option<&str>,
    body: Option<Value>,
) -> (u16, Vec<(&'static str, String)>, Value) {
    let mut st = state.lock().unwrap();
    st.requests
        .push((method.to_string(), target.to_string(), body.clone()));

    let supplied_key = api_key.unwrap_or("");
    if supplied_key != st.expected_api_key {
        // Deliberately echo the invalid key in error detail to verify `InstaVmProvider` redacts it!
        return (
            401,
            vec![],
            json!({ "detail": format!("Invalid API key: {supplied_key}") }),
        );
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    // SSH Keys
    if method == "GET" && path == "/v1/ssh-keys" {
        return (200, vec![], json!({ "keys": st.ssh_keys }));
    }
    if method == "POST" && path == "/v1/ssh-keys" {
        let req = body.unwrap_or_default();
        let pub_key = req["public_key"].as_str().unwrap_or("").to_string();
        let comment = pub_key.split_whitespace().nth(2).unwrap_or("").to_string();
        if !st
            .ssh_keys
            .iter()
            .any(|k| k["public_key"].as_str() == Some(pub_key.as_str()))
        {
            let id = st.ssh_keys.len() + 1;
            st.ssh_keys.push(json!({
                "id": id,
                "comment": comment,
                "public_key": pub_key,
            }));
        }
        return (
            201,
            vec![],
            json!({ "id": st.ssh_keys.len(), "status": "ok" }),
        );
    }

    // Snapshots
    if method == "GET" && path == "/v1/snapshots" {
        let list: Vec<Value> = st
            .snapshots
            .values()
            .map(|s| {
                json!({
                    "id": s.snapshot_id,
                    "name": s.name,
                    "status": s.status,
                    "type": s.snapshot_type,
                    "created_at": s.created_at,
                    "size_bytes": s.size_bytes,
                })
            })
            .collect();
        return (200, vec![], json!(list));
    }
    if method == "POST" && path == "/v1/snapshots" {
        if st.fail_snapshot_429_remaining > 0 {
            st.fail_snapshot_429_remaining -= 1;
            return (
                429,
                vec![("Retry-After", "0".to_string())],
                json!({ "detail": "Snapshot rate limit exceeded (2/2 per minute)." }),
            );
        }
        let req = body.unwrap_or_default();
        st.next_snap_seq += 1;
        let id = format!("snap-base-{}", st.next_snap_seq);
        let name = req["name"].as_str().unwrap_or("").to_string();
        let created_at = format!("2026-12-04T12:00:{:02}Z", st.next_snap_seq % 60);
        let snap = MockSnapshot {
            snapshot_id: id.clone(),
            name: name.clone(),
            status: "ready".to_string(),
            snapshot_type: "user".to_string(),
            created_at: created_at.clone(),
            size_bytes: 1_024_000_000,
            in_use: false,
            oci_image: req["oci_image"].as_str().map(str::to_string),
            build_args: req.get("build_args").cloned(),
        };
        st.snapshots.insert(id.clone(), snap);
        return (
            201,
            vec![],
            json!({
                "id": id,
                "name": name,
                "status": "building",
                "type": "user",
                "created_at": created_at,
            }),
        );
    }
    if let Some(snap_id) = path.strip_prefix("/v1/snapshots/") {
        if method == "GET" {
            if let Some(s) = st.snapshots.get(snap_id) {
                return (
                    200,
                    vec![],
                    json!({
                        "id": s.snapshot_id,
                        "name": s.name,
                        "status": s.status,
                        "type": s.snapshot_type,
                        "created_at": s.created_at,
                        "size_bytes": s.size_bytes,
                    }),
                );
            }
            return (404, vec![], json!({ "detail": "snapshot not found" }));
        }
        if method == "DELETE" {
            if let Some(s) = st.snapshots.get(snap_id) {
                if s.in_use {
                    return (
                        409,
                        vec![],
                        json!({ "detail": "snapshot is currently in use by an active VM" }),
                    );
                }
                st.snapshots.remove(snap_id);
                return (
                    200,
                    vec![],
                    json!({ "status": "deleted", "snapshot_id": snap_id }),
                );
            }
            return (404, vec![], json!({ "detail": "snapshot not found" }));
        }
    }

    // Sessions / Sandboxes list with optional `?metadata=<json>`
    if method == "GET" && path == "/v1/sessions/sandboxes" {
        let mut meta_filter: Option<BTreeMap<String, String>> = None;
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("metadata=") {
                let decoded = pct_decode(val);
                if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(&decoded) {
                    meta_filter = Some(map);
                }
            }
        }
        let items: Vec<Value> = st
            .vms
            .values()
            .filter(|vm| {
                if let Some(ref mf) = meta_filter {
                    mf.iter().all(|(k, v)| vm.metadata.get(k) == Some(v))
                } else {
                    true
                }
            })
            .map(|vm| {
                // Deliberately match live-verified OpenAPI `VMSandboxInfo` schema: `sandbox_id`,
                // `template_id`, `started_at`, no `vcpu_count`/`memory_mb` (round-tripped via metadata).
                json!({
                    "sandbox_id": vm.vm_id,
                    "session_id": vm.session_id,
                    "status": vm.status,
                    "started_at": vm.created_at,
                    "template_id": vm.snapshot_id,
                    "successor_vm_id": vm.successor_vm_id,
                    "metadata": vm.metadata,
                })
            })
            .collect();
        return (200, vec![], json!({ "sandboxes": items }));
    }

    // Create VM
    if method == "POST" && path == "/v1/vms" {
        let req = body.unwrap_or_default();
        let vcpu = req["vcpu_count"].as_u64().unwrap_or(2) as u32;
        if st.enforce_free_tier_2vcpu && vcpu != 2 {
            return (
                403,
                vec![],
                json!({ "detail": "Free tier is limited to 2 CPU cores. Upgrade to Pro for configurable CPU." }),
            );
        }
        st.next_vm_seq += 1;
        let vm_id = format!("vm-{}", st.next_vm_seq);
        let session_id = format!("sess-{}", st.next_vm_seq);
        let snapshot_id = req["snapshot_id"].as_str().unwrap_or("").to_string();
        let memory_mb = req["memory_mb"].as_u64().unwrap_or(4096);
        let mut metadata = BTreeMap::new();
        if let Some(obj) = req["metadata"].as_object() {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    metadata.insert(k.clone(), s.to_string());
                }
            }
        }
        let created_at = format!("2026-12-04T12:10:{:02}Z", st.next_vm_seq % 60);
        let ssh_host = format!("{vm_id}@{}", st.ssh_host);

        // Copy snapshot filesystem into the new VM's isolated directory (simulating CoW fork!).
        let snap_fs = st.fs_root.join("snaps").join(&snapshot_id);
        let vm_fs = st.fs_root.join("vms").join(&vm_id);
        fs::create_dir_all(vm_fs.join("workspace")).unwrap();
        fs::create_dir_all(vm_fs.join("state")).unwrap();
        fs::create_dir_all(vm_fs.join("runtime")).unwrap();
        if snap_fs.exists() {
            copy_dir_recursive(&snap_fs, &vm_fs);
        }

        let vm = MockVm {
            vm_id: vm_id.clone(),
            session_id: session_id.clone(),
            status: "active".to_string(),
            created_at: created_at.clone(),
            ssh_host: ssh_host.clone(),
            vcpu_count: vcpu,
            memory_mb,
            snapshot_id: snapshot_id.clone(),
            successor_vm_id: None,
            auto_suspend: req["auto_suspend"].as_bool().unwrap_or(false),
            auto_resume: req["auto_resume"].as_bool().unwrap_or(false),
            snapshot_on_terminate: req["snapshot_on_terminate"].as_bool().unwrap_or(false),
            vm_lifetime_seconds: req["vm_lifetime_seconds"].clone(),
            metadata: metadata.clone(),
            poll_statuses: Vec::new(),
        };
        st.vms.insert(vm_id.clone(), vm);
        return (
            201,
            vec![],
            json!({
                "vm_id": vm_id,
                "session_id": session_id,
                "status": "active",
                "created_at": created_at,
                "ssh_host": ssh_host,
                "vcpu_count": vcpu,
                "memory_mb": memory_mb,
                "snapshot_id": snapshot_id,
                "metadata": metadata,
            }),
        );
    }

    // Termination status
    if method == "GET"
        && let Some(sid) = path.strip_prefix("/v1/vms/termination-status/")
    {
        return (
            200,
            vec![],
            json!({
                "session_id": sid,
                "state": "terminated",
                "cleanup_complete": true,
            }),
        );
    }

    // VM actions: /v1/vms/{id}[/suspend|/resume|/snapshot]
    if let Some(rest) = path.strip_prefix("/v1/vms/") {
        if let Some(vm_id) = rest.strip_suffix("/suspend")
            && method == "POST"
        {
            let use_transition = st.use_snapshot_volume_transition;
            if let Some(vm) = st.vms.get_mut(vm_id) {
                if use_transition {
                    vm.status = "suspending".to_string();
                    vm.poll_statuses = vec![
                        "snapshot_volume_transition".to_string(),
                        "suspended".to_string(),
                    ];
                } else {
                    vm.status = "suspended".to_string();
                }
                return (200, vec![], json!({ "vm_id": vm_id, "status": vm.status }));
            }
            return (404, vec![], json!({ "detail": "vm not found" }));
        }
        if let Some(vm_id) = rest.strip_suffix("/resume")
            && method == "POST"
        {
            let Some(old) = st.vms.get(vm_id).cloned() else {
                return (404, vec![], json!({ "detail": "vm not found" }));
            };
            st.next_vm_seq += 1;
            let new_id = format!("vm-{}", st.next_vm_seq);
            let new_ssh = format!("{new_id}@{}", st.ssh_host);
            let new_created = format!("2026-12-04T12:20:{:02}Z", st.next_vm_seq % 60);

            // Copy VM disk state to the newly minted `vm_id`.
            let old_fs = st.fs_root.join("vms").join(vm_id);
            let new_fs = st.fs_root.join("vms").join(&new_id);
            copy_dir_recursive(&old_fs, &new_fs);

            if let Some(old_mut) = st.vms.get_mut(vm_id) {
                old_mut.status = "killed".to_string();
                old_mut.successor_vm_id = Some(new_id.clone());
            }
            let new_vm = MockVm {
                vm_id: new_id.clone(),
                session_id: old.session_id.clone(),
                status: "active".to_string(),
                created_at: new_created,
                ssh_host: new_ssh.clone(),
                vcpu_count: old.vcpu_count,
                memory_mb: old.memory_mb,
                snapshot_id: old.snapshot_id,
                successor_vm_id: None,
                auto_suspend: old.auto_suspend,
                auto_resume: old.auto_resume,
                snapshot_on_terminate: old.snapshot_on_terminate,
                vm_lifetime_seconds: old.vm_lifetime_seconds,
                metadata: old.metadata,
                poll_statuses: Vec::new(),
            };
            st.vms.insert(new_id.clone(), new_vm);
            return (
                200,
                vec![],
                json!({
                    "vm_id": new_id,
                    "session_id": old.session_id,
                    "status": "active",
                    "ssh_host": new_ssh,
                }),
            );
        }
        if let Some(vm_id) = rest.strip_suffix("/snapshot")
            && method == "POST"
        {
            if st.fail_snapshot_429_remaining > 0 {
                st.fail_snapshot_429_remaining -= 1;
                return (
                    429,
                    vec![("Retry-After", "0".to_string())],
                    json!({ "detail": "Snapshot rate limit exceeded (2/2 per minute)." }),
                );
            }
            if !st.vms.contains_key(vm_id) {
                return (404, vec![], json!({ "detail": "vm not found" }));
            }
            let req = body.unwrap_or_default();
            st.next_snap_seq += 1;
            let snap_id = format!("snap-vm-{}", st.next_snap_seq);
            let name = req["name"].as_str().unwrap_or("").to_string();
            let created_at = format!("2026-12-04T12:30:{:02}Z", st.next_snap_seq % 60);

            // Capture VM's filesystem into the snapshot store so forks inherit it!
            let vm_fs = st.fs_root.join("vms").join(vm_id);
            let snap_fs = st.fs_root.join("snaps").join(&snap_id);
            copy_dir_recursive(&vm_fs, &snap_fs);

            let snap = MockSnapshot {
                snapshot_id: snap_id.clone(),
                name,
                status: "ready".to_string(),
                snapshot_type: "user".to_string(),
                created_at,
                size_bytes: 2_048_000_000,
                in_use: false,
                oci_image: None,
                build_args: None,
            };
            st.snapshots.insert(snap_id.clone(), snap);
            return (
                200,
                vec![],
                json!({ "snapshot_id": snap_id, "status": "ready" }),
            );
        }

        // Plain `/v1/vms/{vm_id}`
        if !rest.contains('/') {
            if method == "GET" {
                if let Some(vm) = st.vms.get_mut(rest) {
                    if !vm.poll_statuses.is_empty() {
                        vm.status = vm.poll_statuses.remove(0);
                    }
                    return (
                        200,
                        vec![],
                        json!({
                            "vm_id": vm.vm_id,
                            "session_id": vm.session_id,
                            "status": vm.status,
                            "created_at": vm.created_at,
                            "ssh_host": vm.ssh_host,
                            "successor_vm_id": vm.successor_vm_id,
                            "metadata": vm.metadata,
                        }),
                    );
                }
                return (404, vec![], json!({ "detail": "vm not found" }));
            }
            if method == "DELETE" {
                if let Some(vm) = st.vms.get_mut(rest) {
                    vm.status = "terminated".to_string();
                    return (
                        200,
                        vec![],
                        json!({ "status": "terminating", "vm_id": rest }),
                    );
                }
                return (404, vec![], json!({ "detail": "vm not found" }));
            }
        }
    }

    (
        404,
        vec![],
        json!({ "detail": format!("unhandled mock route {method} {target}") }),
    )
}

struct TestHarness {
    _tmp: TempDir,
    server: MockInstaVmServer,
    provider: InstaVmProvider,
    ssh_bin: PathBuf,
    keygen_bin: PathBuf,
    worker_elf: PathBuf,
    cache_dir: PathBuf,
    ssh_log: PathBuf,
    fs_root: PathBuf,
    api_key: String,
}

impl TestHarness {
    async fn new(tag: &str) -> Self {
        let tmp = TempDir::new(tag);
        let host_offrigd = offrigd_bin();
        let fs_root = tmp.path.join("fs");
        fs::create_dir_all(&fs_root).unwrap();
        let worker_elf = tmp.path.join("offrigd-linux-x86_64");
        let expected_fp = write_fake_x86_64_elf(&worker_elf);
        let ssh_bin = tmp.path.join("stub-ssh.sh");
        let keygen_bin = tmp.path.join("stub-ssh-keygen.sh");
        let cache_dir = tmp.path.join("cache");
        let ssh_log = tmp.path.join("ssh.log");
        write_stub_ssh_keygen(&keygen_bin);
        write_stub_instavm_ssh(&ssh_bin, &host_offrigd, &fs_root, &expected_fp, &ssh_log);

        let api_key = "instavm_sk_test_secret_token_987654".to_string();
        let server = MockInstaVmServer::start(&api_key, "instavm.dev", fs_root.clone()).await;
        let provider = InstaVmProvider::new(InstaVmProviderConfig {
            rig_name: "instavm".to_string(),
            api_url: server.base_url.clone(),
            ssh_host: "instavm.dev".to_string(),
            api_key: SecretValue::new(api_key.clone()),
            api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
            idle_minutes: Some(15),
            hold_cap_minutes: Some(45),
            ssh_bin: Some(ssh_bin.to_string_lossy().into_owned()),
            ssh_keygen_bin: Some(keygen_bin.to_string_lossy().into_owned()),
            worker_bin: Some(worker_elf.clone()),
            cache_dir: Some(cache_dir.clone()),
        })
        .unwrap();

        Self {
            _tmp: tmp,
            server,
            provider,
            ssh_bin,
            keygen_bin,
            worker_elf,
            cache_dir,
            ssh_log,
            fs_root,
            api_key,
        }
    }

    fn make_second_provider(&self) -> InstaVmProvider {
        InstaVmProvider::new(InstaVmProviderConfig {
            rig_name: "instavm".to_string(),
            api_url: self.server.base_url.clone(),
            ssh_host: "instavm.dev".to_string(),
            api_key: SecretValue::new(self.api_key.clone()),
            api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
            idle_minutes: Some(15),
            hold_cap_minutes: Some(45),
            ssh_bin: Some(self.ssh_bin.to_string_lossy().into_owned()),
            ssh_keygen_bin: Some(self.keygen_bin.to_string_lossy().into_owned()),
            worker_bin: Some(self.worker_elf.clone()),
            cache_dir: Some(self.cache_dir.clone()),
        })
        .unwrap()
    }
}

fn make_instavm_config(rig_url: &str) -> ResolvedConfig {
    let mut cfg = ResolvedConfig {
        default_rig: Some("instavm".to_string()),
        ..Default::default()
    };
    cfg.rigs.insert(
        "instavm".to_string(),
        RigConfig {
            name: "instavm".to_string(),
            provider: RigProviderConfig::InstaVm {
                api_key: Some(SecretSource::Env {
                    var: "INSTAVM_API_KEY".to_string(),
                }),
                api_url: Some(rig_url.to_string()),
                ssh_host: Some("instavm.dev".to_string()),
            },
            allow_host_docker: false,
            idle_minutes: Some(15),
            hold_cap_minutes: Some(45),
        },
    );
    cfg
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn instavm_probe_capabilities_auth_redaction_and_fail_fast_guards() {
    let h = TestHarness::new("probe").await;
    let caps = h.provider.probe().await.unwrap();
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::InstaVm);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(!caps.supports_resize);
    assert!(caps.supports_live_snapshot);
    assert!(caps.supports_shared_snapshots);
    assert!(h.provider.snapshots_capture_memory());
    assert!(h.provider.tracks_disk_resources());
    assert!(h.provider.uses_client_idle_stop());

    // Invalid key must return DaemonUnreachable and NEVER leak the secret token in error output.
    let bad_key = "instavm_sk_SUPER_SECRET_WRONG_KEY_999";
    let bad_provider = InstaVmProvider::new(InstaVmProviderConfig {
        rig_name: "instavm".to_string(),
        api_url: h.server.base_url.clone(),
        ssh_host: "instavm.dev".to_string(),
        api_key: SecretValue::new(bad_key.to_string()),
        api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
        idle_minutes: Some(15),
        hold_cap_minutes: None,
        ssh_bin: None,
        ssh_keygen_bin: None,
        worker_bin: None,
        cache_dir: None,
    })
    .unwrap();
    let err = bad_provider.probe().await.unwrap_err();
    assert!(matches!(err, ProviderError::DaemonUnreachable(_)));
    let msg = err.to_string();
    assert!(!msg.contains(bad_key), "API key leaked in error: {msg}");
    assert!(msg.contains("env:INSTAVM_API_KEY"));

    // idle_minutes = 0 rejected upfront in provider constructor.
    let zero_idle = InstaVmProvider::new(InstaVmProviderConfig {
        rig_name: "instavm".to_string(),
        api_url: h.server.base_url.clone(),
        ssh_host: "instavm.dev".to_string(),
        api_key: SecretValue::new(h.api_key.clone()),
        api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
        idle_minutes: Some(0),
        hold_cap_minutes: None,
        ssh_bin: None,
        ssh_keygen_bin: None,
        worker_bin: None,
        cache_dir: None,
    });
    assert!(zero_idle.is_err());

    // CustomDockerfile, unpinned/latest CustomImage, docker="host", and resize fail fast upfront.
    let env_h = "abcdef0123456789abcdef0123456789";
    let df_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: env_h.to_string(),
        build: BaseSnapshotBuild::CustomDockerfile {
            worktree_root: PathBuf::from("/tmp"),
            dockerfile_rel_path: "Dockerfile".to_string(),
            raw_hash: env_h.to_string(),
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
        h.provider.lookup_base_snapshot(&df_spec).await,
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        h.provider.ensure_base_snapshot(&df_spec).await,
        Err(ProviderError::Unsupported { .. })
    ));

    let latest_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: env_h.to_string(),
        build: BaseSnapshotBuild::CustomImage {
            image: "debian:latest".to_string(),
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
        h.provider.lookup_base_snapshot(&latest_spec).await,
        Err(ProviderError::ImageBuild(_))
    ));

    let host_docker_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: env_h.to_string(),
        build: BaseSnapshotBuild::CustomImage {
            image: "debian:bookworm-slim".to_string(),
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
        h.provider.ensure_base_snapshot(&host_docker_spec).await,
        Err(ProviderError::Unsupported { .. })
    ));

    assert!(matches!(
        h.provider
            .resize_sandbox(
                &SandboxId("offrig-sb-123456789012".to_string()),
                &ResourceSpec::default()
            )
            .await,
        Err(ProviderError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn instavm_day_one_parallel_fork_acceptance_flow_with_real_offrigd_yamux() {
    let h = TestHarness::new("day1").await;

    // Step 1: Custom pinned OCI Base Snapshot
    let env_h = "11112222333344445555666677778888";
    let base_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: env_h.to_string(),
        build: BaseSnapshotBuild::CustomImage {
            image: "debian:bookworm-slim".to_string(),
            docker_mode: DockerMode::Off,
            packages: vec!["jq".to_string()],
            mise_files: vec![],
            setup: Some("echo base-setup".to_string()),
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec {
            cpu: Some(2),
            memory_mib: Some(4096),
            disk_mib: Some(5000), // rounds up to 5 GiB = 5120 MiB
        },
    };
    let base_ref = h.provider.ensure_base_snapshot(&base_spec).await.unwrap();
    assert_eq!(base_ref.tag, "offrig-base-amd64-111122223333-c2m4096d5");

    // Verify CustomImage omitted `extra_apt_packages` and passed `disk_size_gb: 5`.
    {
        let st = h.server.state.lock().unwrap();
        let snap = st.snapshots.get(&base_ref.id.0).unwrap();
        assert_eq!(snap.oci_image.as_deref(), Some("debian:bookworm-slim"));
        let args = snap.build_args.as_ref().unwrap();
        assert!(args.get("extra_apt_packages").is_none());
        assert_eq!(args["disk_size_gb"], 5);
        assert!(
            args["post_build_cmd"]
                .as_str()
                .unwrap()
                .contains("base64 -d")
        );
    }

    // Step 2: Install project dependencies once into a cached Layer-1 Deps Snapshot
    let wt_parent = TempDir::new("wt-parent");
    let wt1_dir = wt_parent.path.join("wt1");
    let wt2_dir = wt_parent.path.join("wt2");
    fs::create_dir_all(&wt1_dir).unwrap();
    fs::create_dir_all(&wt2_dir).unwrap();
    fs::write(
        wt1_dir.join("package-lock.json"),
        "{\"lockfileVersion\":3}\n",
    )
    .unwrap();
    fs::write(
        wt2_dir.join("package-lock.json"),
        "{\"lockfileVersion\":3}\n",
    )
    .unwrap();
    fs::write(wt1_dir.join("src.txt"), "worktree-one\n").unwrap();
    fs::write(wt2_dir.join("src.txt"), "worktree-two\n").unwrap();

    let mut cfg = make_instavm_config(&h.server.base_url);
    cfg.env.source = BaseImageSource::Image {
        image: "debian:bookworm-slim".to_string(),
    };
    cfg.env.packages = vec!["jq".to_string()];
    cfg.env.setup = Some("echo base-setup".to_string());
    cfg.resources.cpu = Some(2);
    cfg.resources.memory_mib = Some(4096);
    cfg.resources.disk_mib = Some(5000);
    cfg.sync.remote_only = vec!["node_modules".to_string()];
    cfg.deps.command =
        Some("mkdir -p node_modules && echo 'deps-v1' > node_modules/dep.txt".to_string());

    let layout1 = WorktreeLayout {
        root: wt1_dir.clone(),
        relative_cwd: None,
        repo_id: "acme-app".to_string(),
        repo_slug: "acme-app".to_string(),
        worktree_hash: "aaaa1111bbbb2222cccc3333dddd4444".to_string(),
    };
    let layout2 = WorktreeLayout {
        root: wt2_dir.clone(),
        relative_cwd: None,
        repo_id: "acme-app".to_string(),
        repo_slug: "acme-app".to_string(),
        worktree_hash: "eeee5555ffff66660000777788889999".to_string(),
    };

    let lock_hash = "99998888777766665555444433332222".to_string();
    let deps_plan = DepsPlan::Active {
        command: cfg.deps.command.clone().unwrap(),
        lockfiles: vec!["package-lock.json".to_string()],
        lock_hash: lock_hash.clone(),
        source: offrig::snapshot::DepsPlanSource::Configured,
        warnings: Vec::new(),
    };

    let store = SnapshotStore::new(&h.provider);
    let deps_ref = store
        .build_deps_snapshot(&layout1, &cfg, &base_ref, &deps_plan, true)
        .await
        .unwrap();
    assert!(
        deps_ref
            .tag
            .starts_with("offrig-deps-amd64-111122223333-999988887777-c2m4096d5-")
    );

    // Verify builder VM was quiesced before snapshot and deleted immediately afterwards.
    {
        let st = h.server.state.lock().unwrap();
        let builder_vm = st
            .vms
            .values()
            .find(|v| v.metadata.get("dev.offrig.kind").map(String::as_str) == Some("builder"))
            .expect("builder vm recorded");
        assert_eq!(builder_vm.status, "terminated");
        assert!(!builder_vm.auto_suspend);
        assert!(!builder_vm.auto_resume);
        assert!(!builder_vm.snapshot_on_terminate);
        assert!(
            h.fs_root
                .join("vms")
                .join(&builder_vm.vm_id)
                .join("quiesced.marker")
                .exists()
        );
    }

    // Step 3 & 4: Fork the cached Deps Snapshot into 2 independent Worktree Sandboxes
    // and run concurrent commands with guarded Write-back to each local Worktree!
    let sb1 = h
        .provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: deps_ref.clone(),
            worktree_hash: layout1.worktree_hash.clone(),
            worktree_path: layout1.root.to_string_lossy().into_owned(),
            repo_id: layout1.repo_id.clone(),
            repo_slug: layout1.repo_slug.clone(),
            lock_hash: lock_hash.clone(),
            resources: cfg.resources.to_resource_spec(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: Some(cfg.effective_runtime_policy(cfg.rigs.get("instavm").unwrap())),
        })
        .await
        .unwrap();
    let sb2 = h
        .provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: deps_ref.clone(),
            worktree_hash: layout2.worktree_hash.clone(),
            worktree_path: layout2.root.to_string_lossy().into_owned(),
            repo_id: layout2.repo_id.clone(),
            repo_slug: layout2.repo_slug.clone(),
            lock_hash: lock_hash.clone(),
            resources: cfg.resources.to_resource_spec(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: Some(cfg.effective_runtime_policy(cfg.rigs.get("instavm").unwrap())),
        })
        .await
        .unwrap();
    assert_eq!(sb1.id.0, "offrig-sb-aaaa1111bbbb");
    assert_eq!(sb2.id.0, "offrig-sb-eeee5555ffff");
    assert_eq!(sb1.resources.disk_mib, Some(5120)); // tracks_disk_resources + ceil-GiB

    let run_args = default_run_args("instavm", true);
    let cmd1 = vec![
        "sh".to_string(),
        "-eu".to_string(),
        "-c".to_string(),
        "test \"$(cat node_modules/dep.txt)\" = 'deps-v1' && printf 'from-sb1:%s' \"$(cat src.txt)\" > out1.txt".to_string(),
    ];
    let cmd2 = vec![
        "sh".to_string(),
        "-eu".to_string(),
        "-c".to_string(),
        "test \"$(cat node_modules/dep.txt)\" = 'deps-v1' && printf 'from-sb2:%s' \"$(cat src.txt)\" > out2.txt".to_string(),
    ];

    // Execute both Runs concurrently against the two independent Sandboxes!
    let (res1, res2) = tokio::join!(
        run_with_provider_and_config(
            &h.provider,
            &cfg,
            &layout1,
            &run_args,
            &cmd1,
            non_interactive_io(),
            false,
        ),
        run_with_provider_and_config(
            &h.provider,
            &cfg,
            &layout2,
            &run_args,
            &cmd2,
            non_interactive_io(),
            false,
        )
    );
    assert_eq!(res1.unwrap().exit_code, 0);
    assert_eq!(res2.unwrap().exit_code, 0);

    // Verify independent guarded Write-back into each local Worktree (no cross-contamination!).
    assert_eq!(
        fs::read_to_string(wt1_dir.join("out1.txt")).unwrap(),
        "from-sb1:worktree-one"
    );
    assert!(!wt1_dir.join("out2.txt").exists());
    assert_eq!(
        fs::read_to_string(wt2_dir.join("out2.txt")).unwrap(),
        "from-sb2:worktree-two"
    );
    assert!(!wt2_dir.join("out1.txt").exists());
}

#[tokio::test]
async fn instavm_memory_snapshot_trust_boundary_blocks_secret_deps_and_requires_allow_secrets_on_save()
 {
    let h = TestHarness::new("mem-guard").await;
    let base_ref = SnapshotRef {
        id: SnapshotId("snap-base-1".to_string()),
        tag: "offrig-base-amd64-111122223333-c2m4096d0".to_string(),
        env_hash: "11112222333344445555666677778888".to_string(),
        arch: TargetArch::X86_64,
    };
    let wt = TempDir::new("mem-wt");
    let layout = WorktreeLayout {
        root: wt.path.clone(),
        relative_cwd: None,
        repo_id: "acme-sec".to_string(),
        repo_slug: "acme-sec".to_string(),
        worktree_hash: "abcd1234abcd1234abcd1234abcd1234".to_string(),
    };
    let deps_plan = DepsPlan::Active {
        command: "echo install".to_string(),
        lockfiles: vec!["Cargo.lock".to_string()],
        lock_hash: "22223333444455556666777788889999".to_string(),
        source: offrig::snapshot::DepsPlanSource::Configured,
        warnings: Vec::new(),
    };

    // 1. Shared Layer-1 Deps Snapshot hard-refused upfront when `[run].secrets` is set
    //    (BEFORE resolving secrets or creating a builder VM!).
    let mut cfg_with_secret = make_instavm_config(&h.server.base_url);
    cfg_with_secret.run.secrets = vec!["UNCONFIGURED_SECRET_SHOULD_NOT_BE_RESOLVED".to_string()];
    let store = SnapshotStore::new(&h.provider);
    let err = store
        .build_deps_snapshot(&layout, &cfg_with_secret, &base_ref, &deps_plan, true)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("ADR-0005") && msg.contains("memory + disk"),
        "{msg}"
    );
    assert!(
        h.server.state.lock().unwrap().vms.is_empty(),
        "must not create builder VM"
    );

    // 2. Also refused when `[git].credential_hosts` is configured.
    let mut cfg_with_git = make_instavm_config(&h.server.base_url);
    cfg_with_git.git.credential_hosts = vec!["github.com".to_string()];
    let err2 = store
        .build_deps_snapshot(&layout, &cfg_with_git, &base_ref, &deps_plan, true)
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("credential_hosts"));
    assert!(h.server.state.lock().unwrap().vms.is_empty());

    // 2b. `sandbox reset` (CLI & MCP) must refuse cold Deps builds on memory+disk Providers
    //     BEFORE resolving local `[run].secrets` (never invoking secret executors).
    {
        fs::write(layout.root.join("Cargo.lock"), "version = 3\n").unwrap();
        let mut cfg_reset = make_instavm_config(&h.server.base_url);
        cfg_reset.deps.enabled = true;
        cfg_reset.deps.lockfiles = Some(vec!["Cargo.lock".to_string()]);
        cfg_reset.deps.command = Some("echo install".to_string());
        cfg_reset.run.secrets = vec!["UNCONFIGURED_SECRET_SHOULD_NOT_BE_RESOLVED".to_string()];
        let mut reset_sink = NullProgressSink;
        let reset_resolver = LocalSecretResolver::new();
        let reset_err = execute_sandbox_reset_envelope_with_options(
            &h.provider,
            &cfg_reset,
            &layout,
            Some("instavm"),
            &reset_resolver,
            true,
            DaemonInvalidation::Skip,
            ProgressTiming::default(),
            &mut reset_sink,
        )
        .await
        .unwrap_err();
        let rmsg = reset_err.to_string();
        assert!(
            rmsg.contains("ADR-0005") && rmsg.contains("memory + disk"),
            "expected memory+disk Deps refusal before secret resolution, got: {rmsg}"
        );
        assert!(h.server.state.lock().unwrap().vms.is_empty());
    }

    // 3. Create a persistent Sandbox and suspend it (simulating stopped Sandbox before `snap save`).
    let cfg = make_instavm_config(&h.server.base_url);
    let sb = h
        .provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref.clone(),
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();
    h.provider.stop_sandbox(&sb.id).await.unwrap();

    // `offrig snap save` (CLI + MCP shared entrypoint) MUST refuse without `--allow-secrets`
    // upfront BEFORE waking the suspended Sandbox!
    let resolver = LocalSecretResolver::new();
    let mut sink = NullProgressSink;
    let save_err = execute_snap_save_envelope_with_resolver(
        &h.provider,
        &cfg,
        &layout,
        "my-save",
        false,
        false, // allow_secrets = false
        Some("instavm"),
        &resolver,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(save_err.to_string().contains("--allow-secrets"));
    // Verify Sandbox was NOT woken (`POST .../resume` never called).
    assert!(
        !h.server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(m, p, _)| m == "POST" && p.contains("/resume"))
    );

    // 4. With `--allow-secrets`, `capture_snapshot` resumes the suspended Sandbox, quiesces it,
    //    captures the Saved Snapshot, emits a memory+disk warning, and re-suspends it!
    let env = execute_snap_save_envelope_with_resolver(
        &h.provider,
        &cfg,
        &layout,
        "my-save",
        false,
        true, // allow_secrets = true
        Some("instavm"),
        &resolver,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
    .unwrap();
    assert_eq!(env.name, "my-save");
    assert!(
        env.warnings
            .iter()
            .any(|w| w.contains("memory (RAM) and disk"))
    );

    // Confirm Sandbox was resumed, quiesced, snapshotted, and re-suspended!
    let listed = h
        .provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, sb.id);
    assert_eq!(listed[0].state, SandboxState::Stopped);

    // Confirm `--force` overwrite cleans up the superseded Saved Snapshot.
    let old_snap_id = env.snapshot.id.clone();
    let env2 = execute_snap_save_envelope_with_resolver(
        &h.provider,
        &cfg,
        &layout,
        "my-save",
        true, // force
        true,
        Some("instavm"),
        &resolver,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
    .unwrap();
    assert_ne!(env2.snapshot.id, old_snap_id);
    let saved = h
        .provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].id.0, env2.snapshot.id);
}

#[tokio::test]
async fn instavm_resume_vm_id_rotation_cross_process_healing_and_volume_transition() {
    let h = TestHarness::new("resume-heal").await;
    h.server
        .state
        .lock()
        .unwrap()
        .use_snapshot_volume_transition = true;

    let base_ref = SnapshotRef {
        id: SnapshotId("snap-base-1".to_string()),
        tag: "offrig-base-amd64-111122223333-c2m4096d0".to_string(),
        env_hash: "11112222333344445555666677778888".to_string(),
        arch: TargetArch::X86_64,
    };
    let sb = h
        .provider
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base_ref,
            worktree_hash: "deadbeef1234deadbeef1234deadbeef".to_string(),
            worktree_path: "/tmp/wt".to_string(),
            repo_id: "acme-heal".to_string(),
            repo_slug: "acme-heal".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    // Seed an unrelated non-offrig VM to verify `list_sandboxes` ignores it.
    {
        let mut st = h.server.state.lock().unwrap();
        st.vms.insert(
            "vm-foreign".to_string(),
            MockVm {
                vm_id: "vm-foreign".to_string(),
                session_id: "sess-foreign".to_string(),
                status: "active".to_string(),
                created_at: "2026-12-04T12:00:00Z".to_string(),
                ssh_host: "vm-foreign@instavm.dev".to_string(),
                vcpu_count: 2,
                memory_mb: 512,
                snapshot_id: "sys-1".to_string(),
                successor_vm_id: None,
                auto_suspend: false,
                auto_resume: false,
                snapshot_on_terminate: false,
                vm_lifetime_seconds: json!(300),
                metadata: BTreeMap::new(),
                poll_statuses: Vec::new(),
            },
        );
    }

    // Second provider instance simulates a separate CLI/daemon process caching the pre-resume `vm-1`.
    let peer_provider = h.make_second_provider();
    let peer_list = peer_provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(peer_list.len(), 1);
    assert_eq!(peer_list[0].id, sb.id);

    // Stop handles `suspending` -> `snapshot_volume_transition` -> `suspended`.
    h.provider.stop_sandbox(&sb.id).await.unwrap();
    // Start resumes, minting a new `vm_id` (`vm-2`) while `vm-1` becomes `killed` with `successor_vm_id = "vm-2"`.
    h.provider.start_sandbox(&sb.id).await.unwrap();

    // `list_sandboxes` MUST hide the `"killed"` ancestor and foreign VM, showing only the live Sandbox.
    let after = h
        .provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, sb.id);
    assert_eq!(after[0].state, SandboxState::Running);

    // Peer process (still holding stale hint `vm-1`) self-heals via `successor_vm_id` and opens a stream cleanly!
    let _stream = peer_provider.open_worker_stream(&sb.id).await.unwrap();

    // Verify SSH key was registered with deterministic `offrig-<pubkey_sha256_12>` OpenSSH comment.
    {
        let st = h.server.state.lock().unwrap();
        assert_eq!(st.ssh_keys.len(), 1);
        let comment = st.ssh_keys[0]["comment"].as_str().unwrap_or("");
        assert!(
            comment.starts_with("offrig-")
                && comment.len() == "offrig-".len() + 12
                && comment["offrig-".len()..]
                    .chars()
                    .all(|c| c.is_ascii_hexdigit()),
            "expected offrig-<12hex> SSH key comment, got `{comment}`"
        );
    }

    // Second peer process holds a STALE pre-resume hint (`vm-1`) when calling `delete_sandbox`:
    // MUST resolve live successor `vm-2` and terminate it (not delete already-killed `vm-1` and leak `vm-2`!).
    let stale_deleter = h.make_second_provider();
    // Populate `stale_deleter`'s hint cache with `vm-2`, then rotate `vm-2` -> `vm-3` via `h.provider`.
    let _ = stale_deleter
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    h.provider.stop_sandbox(&sb.id).await.unwrap();
    h.provider.start_sandbox(&sb.id).await.unwrap();
    stale_deleter.delete_sandbox(&sb.id).await.unwrap();
    let final_list = stale_deleter
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert!(
        final_list.is_empty(),
        "stale-hint peer delete_sandbox must terminate rotated successor VM, not leak it"
    );
}

#[tokio::test]
async fn instavm_snapshot_filtering_429_403_and_dind_scripts() {
    let h = TestHarness::new("edge-cases").await;

    // Seed system, non-offrig user, building, and valid offrig snapshots + in-use snapshot.
    {
        let mut st = h.server.state.lock().unwrap();
        st.snapshots.insert(
            "sys-1".to_string(),
            MockSnapshot {
                snapshot_id: "sys-1".to_string(),
                name: "offrig-base-amd64-111122223333-c2m4096d0".to_string(),
                status: "ready".to_string(),
                snapshot_type: "system".to_string(),
                created_at: "2026-12-04T12:00:00Z".to_string(),
                size_bytes: 100,
                in_use: false,
                oci_image: None,
                build_args: None,
            },
        );
        st.snapshots.insert(
            "user-foreign".to_string(),
            MockSnapshot {
                snapshot_id: "user-foreign".to_string(),
                name: "my-custom-vm-template".to_string(),
                status: "ready".to_string(),
                snapshot_type: "user".to_string(),
                created_at: "2026-12-04T12:00:01Z".to_string(),
                size_bytes: 100,
                in_use: false,
                oci_image: None,
                build_args: None,
            },
        );
        st.snapshots.insert(
            "user-building".to_string(),
            MockSnapshot {
                snapshot_id: "user-building".to_string(),
                name: "offrig-base-amd64-aaaa1111bbbb-c2m4096d0".to_string(),
                status: "building".to_string(),
                snapshot_type: "user".to_string(),
                created_at: "2026-12-04T12:00:02Z".to_string(),
                size_bytes: 100,
                in_use: false,
                oci_image: None,
                build_args: None,
            },
        );
        st.snapshots.insert(
            "user-inuse".to_string(),
            MockSnapshot {
                snapshot_id: "user-inuse".to_string(),
                name: "offrig-base-amd64-cccc1111dddd-c2m4096d0".to_string(),
                status: "ready".to_string(),
                snapshot_type: "user".to_string(),
                created_at: "2026-12-04T12:00:03Z".to_string(),
                size_bytes: 500,
                in_use: true,
                oci_image: None,
                build_args: None,
            },
        );
    }

    let snaps = h
        .provider
        .list_snapshots(&SnapshotFilter::default())
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].id.0, "user-inuse");

    // delete_snapshot maps 404 -> SnapshotNotFound and 409 -> SnapshotInUse.
    assert!(matches!(
        h.provider
            .delete_snapshot(&SnapshotId("missing-snap".to_string()))
            .await,
        Err(ProviderError::SnapshotNotFound(_))
    ));
    assert!(matches!(
        h.provider
            .delete_snapshot(&SnapshotId("user-inuse".to_string()))
            .await,
        Err(ProviderError::SnapshotInUse(_))
    ));

    // HTTP 429 on POST /v1/snapshots retries with Retry-After and succeeds!
    h.server.state.lock().unwrap().fail_snapshot_429_remaining = 1;
    let dind_spec = BaseSnapshotSpec {
        arch: TargetArch::X86_64,
        env_hash: "dddd1111eeee2222ffff333344445555".to_string(),
        build: BaseSnapshotBuild::CuratedDerived {
            base_dockerfile: String::new(),
            base_env_hash: "00001111222233334444555566667777".to_string(),
            docker_mode: DockerMode::Dind,
            packages: vec![],
            mise_files: vec![],
            setup: None,
        },
        force_rebuild: false,
        no_cache: false,
        resources: ResourceSpec::default(),
    };
    let dind_base = h.provider.ensure_base_snapshot(&dind_spec).await.unwrap();

    // Free-tier 2-vCPU lock (HTTP 403) surfaces immediately without retrying as InvalidResource.
    h.server.state.lock().unwrap().enforce_free_tier_2vcpu = true;
    let req_1cpu = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: dind_base.clone(),
        worktree_hash: "1234567890abcdef1234567890abcdef".to_string(),
        worktree_path: "/tmp/wt".to_string(),
        repo_id: "acme-dind".to_string(),
        repo_slug: "acme-dind".to_string(),
        lock_hash: String::new(),
        resources: ResourceSpec {
            cpu: Some(1),
            memory_mib: Some(2048),
            disk_mib: None,
        },
        docker_mode: DockerMode::Dind,
        allow_host_docker: false,
        quiet_warnings: true,
        runtime_policy: None,
    };
    let before_reqs = h.server.state.lock().unwrap().requests.len();
    let err_403 = h.provider.create_sandbox(&req_1cpu).await.unwrap_err();
    assert!(matches!(err_403, ProviderError::InvalidResource(_)));
    assert!(err_403.to_string().contains("Free tier"));
    // Verify 403 was NOT retried (only POST /v1/vms + SSH key checks at most once).
    let post_vm_count = h.server.state.lock().unwrap().requests[before_reqs..]
        .iter()
        .filter(|(m, p, _)| m == "POST" && p.starts_with("/v1/vms"))
        .count();
    assert_eq!(post_vm_count, 1);

    // Creating a DinD Sandbox with 2 vCPU succeeds and launches `--dind` supervisor with `/rom/overlay/docker` bind-mount!
    let mut req_2cpu = req_1cpu;
    req_2cpu.resources.cpu = Some(2);
    let dind_sb = h.provider.create_sandbox(&req_2cpu).await.unwrap();
    let _stream = h.provider.open_worker_stream(&dind_sb.id).await.unwrap();
    let ssh_log = fs::read_to_string(&h.ssh_log).unwrap();
    assert!(ssh_log.contains("net.ipv4.ip_forward=1"));
    assert!(ssh_log.contains("/rom/overlay/docker /var/lib/docker"));
    assert!(ssh_log.contains("--dind"));
}

#[tokio::test]
async fn instavm_rig_cli_doctor_and_daemon_credential_tag_rotation() {
    let h = TestHarness::new("rig-cli").await;
    let cfg_dir = TempDir::new("rig-cfg");
    let config_path = cfg_dir.path.join("config.toml");

    let runtime_env = ProviderRuntimeEnv {
        instavm_api_key: Some(SecretValue::new(h.api_key.clone())),
        ..Default::default()
    };

    // `offrig rig add --provider instavm --idle-minutes 0` must fail fast!
    let bad_add = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "ivm".to_string(),
            provider: RigProviderArg::InstaVm,
            idle_minutes: Some(0),
            api_key_env: Some("INSTAVM_API_KEY".to_string()),
            api_url: Some(h.server.base_url.clone()),
            ssh_host: Some("instavm.dev".to_string()),
            default: true,
            no_probe: true,
            ..RigAddArgs::default()
        })),
        &config_path,
        &runtime_env,
        h.ssh_bin.to_str().unwrap(),
        false,
    )
    .await;
    assert!(bad_add.is_err());

    // Valid `rig add --provider instavm` with live probe against mock server.
    let added = run_rig_with_runtime_env(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "ivm".to_string(),
            provider: RigProviderArg::InstaVm,
            idle_minutes: Some(20),
            api_key_env: Some("INSTAVM_API_KEY".to_string()),
            api_url: Some(h.server.base_url.clone()),
            ssh_host: Some("instavm.dev".to_string()),
            default: true,
            ..RigAddArgs::default()
        })),
        &config_path,
        &runtime_env,
        h.ssh_bin.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(added.exit_code, 0);
    assert!(added.output.contains("Probed instavm firecracker (x86_64)"));

    // Verify `rig status --json` and `rig doctor --json` work and never leak the API key.
    let status_out = run_rig_with_runtime_env(
        &RigCommand::Status {
            name: Some("ivm".to_string()),
            all: false,
            json: true,
        },
        &config_path,
        &runtime_env,
        h.ssh_bin.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(status_out.exit_code, 0);
    assert!(!status_out.output.contains(&h.api_key));
    let status_json: Value = serde_json::from_str(&status_out.output).unwrap();
    assert_eq!(status_json["rigs"][0]["reachable"], true);
    assert_eq!(status_json["rigs"][0]["runtime_kind"], "instavm");
    assert_eq!(status_json["rigs"][0]["supports_dind"], true);

    let doctor_out = run_rig_with_runtime_env(
        &RigCommand::Doctor {
            name: Some("ivm".to_string()),
            json: true,
        },
        &config_path,
        &runtime_env,
        h.ssh_bin.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert!(!doctor_out.output.contains(&h.api_key));
    assert!(doctor_out.output.contains("registry-1.docker.io"));

    // Verify `DefaultProviderFactory` immediately swaps cached Provider on API key rotation
    // via `credential_tag` without restarting the Local daemon!
    let factory = DefaultProviderFactory::new();
    let rig = RigConfig {
        name: "ivm".to_string(),
        provider: RigProviderConfig::InstaVm {
            api_key: Some(SecretSource::Env {
                var: "INSTAVM_API_KEY".to_string(),
            }),
            api_url: Some(h.server.base_url.clone()),
            ssh_host: Some("instavm.dev".to_string()),
        },
        allow_host_docker: false,
        idle_minutes: Some(20),
        hold_cap_minutes: None,
    };
    let env_v1 = ProviderRuntimeEnv {
        instavm_api_key: Some(SecretValue::new(h.api_key.clone())),
        ..Default::default()
    };
    let p1 = factory.provider_for_rig(&rig, &env_v1).await.unwrap();
    assert!(p1.probe().await.is_ok());

    // Rotate expected key on server + supply new key in runtime_env -> factory must rebuild provider!
    let rotated_key = "instavm_sk_rotated_key_222222".to_string();
    h.server.state.lock().unwrap().expected_api_key = rotated_key.clone();
    let env_v2 = ProviderRuntimeEnv {
        instavm_api_key: Some(SecretValue::new(rotated_key)),
        ..Default::default()
    };
    let p2 = factory.provider_for_rig(&rig, &env_v2).await.unwrap();
    assert!(
        !Arc::ptr_eq(&p1, &p2),
        "credential rotation must swap cached Provider"
    );
    assert!(p2.probe().await.is_ok());

    // Verify `run_snap_with_config` refuses `snap save` without `--allow-secrets` on InstaVM.
    let wt = TempDir::new("snap-cli-wt");
    let layout = WorktreeLayout {
        root: wt.path.clone(),
        relative_cwd: None,
        repo_id: "acme-cli".to_string(),
        repo_slug: "acme-cli".to_string(),
        worktree_hash: "0123456789abcdef0123456789abcdef".to_string(),
    };
    let cfg = make_instavm_config(&h.server.base_url);
    let snap_err = run_snap_with_config(
        &h.provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "test-save".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("instavm".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert!(snap_err.to_string().contains("--allow-secrets"));
}

#[tokio::test]
async fn instavm_config_toml_validation_disk_mib_drift_and_prune_protection() {
    let dir = TempDir::new("cfg-valid");
    let cfg_path = dir.path.join("config.toml");
    let wt_dir = dir.path.join("wt");
    fs::create_dir_all(&wt_dir).unwrap();

    // Valid `[rigs.ivm]` config loads cleanly.
    fs::write(
        &cfg_path,
        r#"
default_rig = "ivm"

[rigs.ivm]
provider = "instavm"
api_url = "https://api.instavm.io"
ssh_host = "instavm.dev"
idle_minutes = 15

[rigs.ivm.api_key]
env = "OFFRIG_INSTAVM_API_KEY"
"#,
    )
    .unwrap();
    let loaded = ResolvedConfig::load_with_env(&wt_dir, |k| {
        if k == "OFFRIG_CONFIG" {
            Some(cfg_path.to_string_lossy().into_owned())
        } else {
            None
        }
    })
    .unwrap();
    let rig = loaded.validate_run_activation("ivm").unwrap();
    assert_eq!(rig.provider_kind(), "instavm");
    assert!(rig.is_hosted_cloud());
    assert!(rig.requires_ssh_client());

    // `idle_minutes = 0` rejected at config load AND at activation when set in `[resources]`.
    fs::write(
        &cfg_path,
        "[rigs.ivm]\nprovider = \"instavm\"\nidle_minutes = 0\n",
    )
    .unwrap();
    assert!(
        ResolvedConfig::load_with_env(&wt_dir, |k| {
            (k == "OFFRIG_CONFIG").then(|| cfg_path.to_string_lossy().into_owned())
        })
        .is_err()
    );

    // Non-loopback plaintext `http://` rejected.
    fs::write(
        &cfg_path,
        "[rigs.ivm]\nprovider = \"instavm\"\napi_url = \"http://api.instavm.io\"\n",
    )
    .unwrap();
    assert!(
        ResolvedConfig::load_with_env(&wt_dir, |k| {
            (k == "OFFRIG_CONFIG").then(|| cfg_path.to_string_lossy().into_owned())
        })
        .is_err()
    );

    // `ssh_host` rejected on non-instavm provider (`e2b`).
    fs::write(
        &cfg_path,
        "[rigs.bad]\nprovider = \"e2b\"\nssh_host = \"instavm.dev\"\n",
    )
    .unwrap();
    assert!(
        ResolvedConfig::load_with_env(&wt_dir, |k| {
            (k == "OFFRIG_CONFIG").then(|| cfg_path.to_string_lossy().into_owned())
        })
        .is_err()
    );

    // Verify `disk_mib` normalization & drift (`unset` vs `Some(5000)` -> `Some(5120)`).
    let h = TestHarness::new("disk-drift").await;
    assert!(h.provider.tracks_disk_resources());
    let norm_unset = h.provider.normalize_resource_spec(&ResourceSpec::default());
    let norm_5000 = h.provider.normalize_resource_spec(&ResourceSpec {
        cpu: None,
        memory_mib: None,
        disk_mib: Some(5000),
    });
    let norm_5120 = h.provider.normalize_resource_spec(&ResourceSpec {
        cpu: None,
        memory_mib: None,
        disk_mib: Some(5120),
    });
    assert_ne!(norm_unset.disk_mib, norm_5000.disk_mib);
    assert_eq!(norm_5000, norm_5120);
}

#[tokio::test]
async fn instavm_open_worker_stream_rejects_malicious_ssh_targets_without_spawning_sentinel_ssh() {
    let tmp = TempDir::new("ssh-sentinel");
    let fs_root = tmp.path.join("fs");
    fs::create_dir_all(&fs_root).unwrap();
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

    let api_key = "instavm_sk_sentinel_key_1234";
    let server = MockInstaVmServer::start(api_key, "instavm.dev", fs_root).await;
    let provider = InstaVmProvider::new(InstaVmProviderConfig {
        rig_name: "instavm".to_string(),
        api_url: server.base_url.clone(),
        ssh_host: "instavm.dev".to_string(),
        api_key: SecretValue::new(api_key.to_string()),
        api_key_descriptor: "env:INSTAVM_API_KEY".to_string(),
        idle_minutes: Some(15),
        hold_cap_minutes: Some(45),
        ssh_bin: Some(sentinel_ssh.to_string_lossy().into_owned()),
        ssh_keygen_bin: Some(keygen_bin.to_string_lossy().into_owned()),
        worker_bin: Some(worker_elf),
        cache_dir: Some(tmp.path.join("cache")),
    })
    .unwrap();

    let base = provider
        .ensure_base_snapshot(&BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "e1e2e3e4e5e60000000000000000000000000000000000000000000000000000"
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
            worktree_hash: "wt-ivm-sentinel".to_string(),
            worktree_path: "/tmp/wt-ivm-sentinel".to_string(),
            repo_id: "repo-ivm-sentinel".to_string(),
            repo_slug: "repo-ivm-sentinel".to_string(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        })
        .await
        .unwrap();

    for bad_target in [
        "-oProxyCommand=id@instavm.dev",
        "vm-1@-oProxyCommand=id",
        "vm-1@instavm.dev:0",
        "vm-1@[::1]trailing",
        "vm-1@a@b",
        "vm-1@instavm.dev\nProxyCommand id",
        "vm-1%n@instavm.dev",
        "vm-1@instavm.dev$HOME",
    ] {
        {
            let mut st = server.state.lock().unwrap();
            let vm = st
                .vms
                .values_mut()
                .find(|v| {
                    v.metadata.get("dev.offrig.sandbox_id").map(String::as_str)
                        == Some(sb.id.0.as_str())
                })
                .expect("mock vm exists");
            vm.ssh_host = bad_target.to_string();
        }
        assert!(
            provider.open_worker_stream(&sb.id).await.is_err(),
            "InstaVmProvider::open_worker_stream must reject ssh_host `{bad_target:?}`"
        );
    }

    assert!(
        !sentinel_marker.exists(),
        "InstaVM sentinel ssh binary must NEVER be executed for rejected inputs"
    );
}

struct InstaVmConformanceFixture {
    harness: TestHarness,
}

#[async_trait::async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture for InstaVmConformanceFixture {
    type Provider = InstaVmProvider;

    fn provider(&self) -> &Self::Provider {
        &self.harness.provider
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
        let profile = offrig::provider::instavm::InstaVmResourceProfile {
            cpu: spec
                .resources
                .cpu
                .unwrap_or(offrig::provider::instavm::DEFAULT_INSTAVM_CPU),
            memory_mib: spec
                .resources
                .memory_mib
                .unwrap_or(offrig::provider::instavm::DEFAULT_INSTAVM_MEMORY_MIB),
            disk_gb: 0,
        };
        let name = offrig::provider::instavm::format_instavm_base_snapshot_name(
            spec.arch,
            &spec.env_hash,
            profile,
        )?;
        let mut st = self.harness.server.state.lock().unwrap();
        st.next_snap_seq += 1;
        let snap_id = format!("snap-nonready-{}", st.next_snap_seq);
        st.snapshots.insert(
            snap_id.clone(),
            MockSnapshot {
                snapshot_id: snap_id,
                name,
                status: "creating".to_string(),
                snapshot_type: "base".to_string(),
                created_at: "2026-12-01T00:00:00Z".to_string(),
                size_bytes: 0,
                in_use: false,
                oci_image: Some("ubuntu:24.04".to_string()),
                build_args: None,
            },
        );
        Ok(true)
    }
}

#[tokio::test]
async fn instavm_provider_conformance_suite() {
    let harness = TestHarness::new("conformance").await;
    let fixture = InstaVmConformanceFixture { harness };
    crate::common::provider_conformance::run_provider_conformance_suite::<InstaVmProvider, _>(
        &fixture,
    )
    .await;
}
