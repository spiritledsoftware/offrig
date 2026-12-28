use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use offrig_protocol::{ErrorFrame, OomEvent, RuntimePolicy, SecretScanRequest, SecretScanResponse};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};

pub(crate) const DEFAULT_ROOT_RUNTIME_DIR: &str = "/run/offrig";
pub(crate) const DEFAULT_NONROOT_RUNTIME_DIR: &str = "/var/lib/offrig/run";
pub(crate) const SUPERVISOR_SOCK_NAME: &str = "supervisor.sock";
pub(crate) const SUPERVISOR_LOCK_NAME: &str = "supervisor.lock";
pub(crate) const SUPERVISOR_TOKEN_NAME: &str = "supervisor.token";
pub(crate) const ENV_SUPERVISOR_TOKEN: &str = "OFFRIG_SUPERVISOR_TOKEN";
pub(crate) const STARTED_MARKER_NAME: &str = "started";
pub(crate) const SUPERVISOR_IPC_VERSION: u32 = 2;

const MAX_SUPERVISOR_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SupervisorEnvelope {
    pub id: u64,
    pub req: SupervisorRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
}

impl std::fmt::Debug for SupervisorEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupervisorEnvelope")
            .field("id", &self.id)
            .field("req", &self.req)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum SupervisorRequest {
    Ping {
        require_dind: bool,
        #[serde(default)]
        client_ipc_version: u32,
    },
    WorkerHello {
        worker_pid: u32,
    },
    RunStarted {
        run_id: u64,
        pgid: u32,
        sid: Option<u32>,
        secrets: Vec<(String, String)>,
    },
    RunFinished {
        run_id: u64,
    },
    RegisterSecret {
        name: String,
        value: String,
    },
    SetTunnelHold {
        forward_count: u32,
        reverse_count: u32,
    },
    ConfigureRuntime(RuntimePolicy),
    SecretScan(SecretScanRequest),
}

impl std::fmt::Debug for SupervisorRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ping {
                require_dind,
                client_ipc_version,
            } => f
                .debug_struct("Ping")
                .field("require_dind", require_dind)
                .field("client_ipc_version", client_ipc_version)
                .finish(),
            Self::WorkerHello { worker_pid } => f
                .debug_struct("WorkerHello")
                .field("worker_pid", worker_pid)
                .finish(),
            Self::RunStarted {
                run_id,
                pgid,
                sid,
                secrets,
            } => {
                let names: Vec<&str> = secrets.iter().map(|(k, _)| k.as_str()).collect();
                f.debug_struct("RunStarted")
                    .field("run_id", run_id)
                    .field("pgid", pgid)
                    .field("sid", sid)
                    .field("secrets", &names)
                    .finish()
            }
            Self::RunFinished { run_id } => f
                .debug_struct("RunFinished")
                .field("run_id", run_id)
                .finish(),
            Self::RegisterSecret { name, .. } => f
                .debug_struct("RegisterSecret")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
            Self::SetTunnelHold {
                forward_count,
                reverse_count,
            } => f
                .debug_struct("SetTunnelHold")
                .field("forward_count", forward_count)
                .field("reverse_count", reverse_count)
                .finish(),
            Self::ConfigureRuntime(policy) => {
                f.debug_tuple("ConfigureRuntime").field(policy).finish()
            }
            Self::SecretScan(req) => f.debug_tuple("SecretScan").field(req).finish(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum SupervisorResponse {
    Pong {
        pid: u32,
        started_marker_ns: u64,
        dind_ready: bool,
        dind_failed: Option<String>,
        runtime_dir: String,
        #[serde(default)]
        lifecycle_state: String,
        #[serde(default)]
        phase_elapsed_ms: u64,
        #[serde(default)]
        active_runs: u64,
        #[serde(default)]
        forward_tunnels: u64,
        #[serde(default)]
        reverse_tunnels: u64,
        #[serde(default)]
        had_run_since_boot: bool,
        #[serde(default)]
        idle_minutes: u64,
        #[serde(default)]
        hold_cap_minutes: u64,
        #[serde(default)]
        ipc_version: u32,
        #[serde(default)]
        fingerprint: String,
    },
    Ok,
    RunFinished {
        oom_events: Vec<OomEvent>,
    },
    SecretScan(SecretScanResponse),
    Error(ErrorFrame),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum SupervisorPush {
    OomEvent(OomEvent),
    HoldCapExpired { hold_cap_minutes: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub(crate) enum SupervisorFrame {
    Response { id: u64, resp: SupervisorResponse },
    Push(SupervisorPush),
}

/// Compute the directory mode for an explicit `--runtime-dir` path.
///
/// When `offrigd supervisor` runs as root (`euid == 0`) with a non-root `--socket-user`,
/// the runtime directory must be `0755` so the non-root worker can traverse it to reach
/// `supervisor.sock` (which stays `0600`, owned by `--socket-user`). Otherwise `0700`.
fn explicit_runtime_dir_mode(euid: u32, socket_user_uid: Option<u32>) -> u32 {
    if euid == 0 && socket_user_uid.is_some_and(|uid| uid != 0) {
        0o755
    } else {
        0o700
    }
}

/// Deterministically resolve the per-Sandbox runtime directory (`supervisor.sock`, `started`, `supervisor.lock`).
pub(crate) fn resolve_runtime_dir(
    explicit: Option<PathBuf>,
    socket_user_uid: Option<u32>,
) -> Result<PathBuf, String> {
    let euid = rustix::process::geteuid().as_raw();
    if let Some(dir) = explicit {
        let mode = explicit_runtime_dir_mode(euid, socket_user_uid);
        ensure_owned_dir(&dir, euid, mode)?;
        return Ok(dir);
    }

    if euid == 0 {
        let root_dir = PathBuf::from(DEFAULT_ROOT_RUNTIME_DIR);
        if ensure_owned_dir(&root_dir, 0, 0o755).is_ok() {
            return Ok(root_dir);
        }
    }

    let nonroot_dir = PathBuf::from(DEFAULT_NONROOT_RUNTIME_DIR);
    if ensure_owned_dir(&nonroot_dir, euid, 0o700).is_ok() {
        return Ok(nonroot_dir);
    }

    let tmp_dir = PathBuf::from(format!("/tmp/offrig-run-{euid}"));
    ensure_owned_dir(&tmp_dir, euid, 0o700)?;
    Ok(tmp_dir)
}

fn strip_trailing_slashes(path: &Path) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(std::ffi::OsString::from_vec(bytes[..end].to_vec()))
}

fn ensure_owned_dir(path: &Path, expected_uid: u32, mode: u32) -> Result<(), String> {
    let clean = strip_trailing_slashes(path);
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;

    let fd = match rustix::fs::open(&clean, flags, rustix::fs::Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => {
            fs::create_dir_all(&clean).map_err(|err| {
                format!("failed creating runtime dir `{}`: {err}", clean.display())
            })?;
            rustix::fs::open(&clean, flags, rustix::fs::Mode::empty()).map_err(|err| {
                format!(
                    "runtime dir `{}` failed non-symlink directory open: {err}",
                    clean.display()
                )
            })?
        }
        Err(err) => {
            return Err(format!(
                "runtime dir `{}` exists and is not a real directory (or cannot be opened): {err}",
                clean.display()
            ));
        }
    };

    let stat = rustix::fs::fstat(&fd)
        .map_err(|err| format!("failed stating runtime dir `{}`: {err}", clean.display()))?;
    if stat.st_uid != expected_uid {
        return Err(format!(
            "runtime dir `{}` is owned by uid {}, expected {expected_uid}",
            clean.display(),
            stat.st_uid
        ));
    }

    let raw_mode = rustix::fs::RawMode::try_from(mode).map_err(|_| {
        format!(
            "invalid mode 0o{mode:o} for runtime dir `{}`",
            clean.display()
        )
    })?;
    let perm_mode = rustix::fs::Mode::from_bits(raw_mode).ok_or_else(|| {
        format!(
            "invalid mode 0o{mode:o} for runtime dir `{}`",
            clean.display()
        )
    })?;
    rustix::fs::fchmod(&fd, perm_mode)
        .map_err(|err| format!("failed fchmod on runtime dir `{}`: {err}", clean.display()))?;
    Ok(())
}

/// Resolve a directory writable by the current `offrigd worker` process for per-worker
/// local Unix sockets (such as `git-cred-<pid>.sock`).
///
/// When `supervisor` runs as root (Daytona or Docker DinD/Host), `/run/offrig` is `0755 root:root`
/// and therefore not writable by a non-root worker; this helper probes writability and falls back
/// cleanly to `/var/lib/offrig/run` or `/tmp/offrig-run-<euid>` (`0700`, verified owner/non-symlink).
pub(crate) fn resolve_writable_worker_sock_dir(preferred: &Path) -> Result<PathBuf, String> {
    let euid = rustix::process::geteuid().as_raw();
    if is_dir_writable_by_current_user(preferred) {
        return Ok(preferred.to_path_buf());
    }
    let nonroot_dir = PathBuf::from(DEFAULT_NONROOT_RUNTIME_DIR);
    if ensure_owned_dir(&nonroot_dir, euid, 0o700).is_ok()
        && is_dir_writable_by_current_user(&nonroot_dir)
    {
        return Ok(nonroot_dir);
    }
    let tmp_dir = PathBuf::from(format!("/tmp/offrig-run-{euid}"));
    ensure_owned_dir(&tmp_dir, euid, 0o700)?;
    Ok(tmp_dir)
}

fn is_dir_writable_by_current_user(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".offrig-wprobe-{}-{seq}", std::process::id()));
    match OpenOptions::new().create_new(true).write(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn is_absent_or_stale_socket_err(err: &io::Error, ignore_eacces: bool) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    ) {
        return true;
    }
    if ignore_eacces && err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    match err.raw_os_error() {
        Some(code)
            if code == rustix::io::Errno::NOENT.raw_os_error()
                || code == rustix::io::Errno::CONNREFUSED.raw_os_error()
                || code == rustix::io::Errno::NOTSOCK.raw_os_error() =>
        {
            true
        }
        Some(code) if ignore_eacces && code == rustix::io::Errno::ACCESS.raw_os_error() => true,
        _ => false,
    }
}

/// Discover a live `supervisor.sock` from explicit overrides or canonical locations.
///
/// Actively tests each candidate with `StdUnixStream::connect` so stale socket files
/// (`ENOENT`/`ECONNREFUSED`/`ENOTSOCK`) or inaccessible root-only sockets (`EACCES`) are
/// skipped, while ANY live listener (even if busy, timing out, or returning an IPC error)
/// is returned as `Some(path)` so `ProcessWorkerHandler::new` fails closed rather than
/// silently downgrading to `supervisor = None`.
pub(crate) fn discover_supervisor_socket(
    explicit_runtime: Option<&Path>,
    explicit_state: Option<&Path>,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = explicit_runtime {
        candidates.push(dir.join(SUPERVISOR_SOCK_NAME));
    }
    if let Some(dir) = explicit_state {
        candidates.push(dir.join(SUPERVISOR_SOCK_NAME));
    }
    candidates.push(PathBuf::from(DEFAULT_ROOT_RUNTIME_DIR).join(SUPERVISOR_SOCK_NAME));
    candidates.push(PathBuf::from(DEFAULT_NONROOT_RUNTIME_DIR).join(SUPERVISOR_SOCK_NAME));
    let euid = rustix::process::geteuid().as_raw();
    candidates.push(PathBuf::from(format!("/tmp/offrig-run-{euid}")).join(SUPERVISOR_SOCK_NAME));

    candidates.into_iter().find(|p| {
        if !p.exists() {
            return false;
        }
        match StdUnixStream::connect(p) {
            Ok(_) => true,
            Err(err) => !is_absent_or_stale_socket_err(&err, true),
        }
    })
}

#[derive(Debug, Clone)]
pub(crate) enum SyncIpcError {
    Unreachable(String),
    Timeout(String),
    Other(String),
}

impl SyncIpcError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Unreachable(m) | Self::Timeout(m) | Self::Other(m) => m,
        }
    }
}

fn map_sync_connect_error(context: &str, err: io::Error) -> SyncIpcError {
    let msg = format!("{context}: {err}");
    if is_absent_or_stale_socket_err(&err, false) {
        SyncIpcError::Unreachable(msg)
    } else if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        SyncIpcError::Timeout(msg)
    } else {
        SyncIpcError::Other(msg)
    }
}

fn map_sync_io_error(context: &str, err: io::Error) -> SyncIpcError {
    let msg = format!("{context}: {err}");
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => SyncIpcError::Timeout(msg),
        _ => SyncIpcError::Other(msg),
    }
}

/// Read the per-boot supervisor capability token from `OFFRIG_SUPERVISOR_TOKEN` or
/// `<sock_dir>/supervisor.token` (returns `None` when absent or unreadable, e.g. `EACCES`).
pub(crate) fn read_supervisor_token(socket_path: &Path) -> Option<String> {
    if let Ok(tok) = std::env::var(ENV_SUPERVISOR_TOKEN) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let token_path = socket_path.parent()?.join(SUPERVISOR_TOKEN_NAME);
    let raw = fs::read_to_string(token_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Synchronous single-request RPC against `supervisor.sock` (used by `offrigd probe-supervisor`,
/// `offrigd wait-ready --socket`, and `offrigd secret-scan`).
pub(crate) fn send_supervisor_request_sync(
    socket_path: &Path,
    req: SupervisorRequest,
    auth_token: Option<String>,
    timeout: Duration,
) -> Result<SupervisorResponse, SyncIpcError> {
    let mut stream = StdUnixStream::connect(socket_path).map_err(|err| {
        map_sync_connect_error(
            &format!("failed connecting to `{}`", socket_path.display()),
            err,
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let env = SupervisorEnvelope {
        id: 1,
        req,
        auth_token,
    };
    let payload = rmp_serde::to_vec_named(&env)
        .map_err(|err| SyncIpcError::Other(format!("failed encoding supervisor request: {err}")))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| SyncIpcError::Other("supervisor request frame exceeds u32".to_string()))?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|err| map_sync_io_error("failed writing supervisor request", err))?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| map_sync_io_error("failed reading supervisor response length", err))?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len > MAX_SUPERVISOR_FRAME_BYTES {
        return Err(SyncIpcError::Other(format!(
            "max_supervisor_ipc_frame_bytes safety cap exceeded ({resp_len} > {MAX_SUPERVISOR_FRAME_BYTES}; fixed internal limit)"
        )));
    }
    let mut resp_buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_buf)
        .map_err(|err| map_sync_io_error("failed reading supervisor response body", err))?;
    let frame: SupervisorFrame = rmp_serde::from_slice(&resp_buf)
        .map_err(|err| SyncIpcError::Other(format!("failed decoding supervisor frame: {err}")))?;
    match frame {
        SupervisorFrame::Response { resp, .. } => Ok(resp),
        SupervisorFrame::Push(_) => Err(SyncIpcError::Other(
            "unexpected push frame during supervisor request".to_string(),
        )),
    }
}

/// Synchronous `Ping`/`Pong` probe against `supervisor.sock` (used by `offrigd probe-supervisor`
/// and `offrigd wait-ready --socket`).
pub(crate) fn probe_supervisor_sync(
    socket_path: &Path,
    require_dind: bool,
    timeout: Duration,
) -> Result<SupervisorResponse, String> {
    send_supervisor_request_sync(
        socket_path,
        SupervisorRequest::Ping {
            require_dind,
            client_ipc_version: SUPERVISOR_IPC_VERSION,
        },
        None,
        timeout,
    )
    .map_err(|err| err.message().to_string())
}

/// Async length-prefixed MessagePack write helper for supervisor IPC.
pub(crate) async fn write_ipc_frame<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = rmp_serde::to_vec_named(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if payload.len() > MAX_SUPERVISOR_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "max_supervisor_ipc_frame_bytes safety cap exceeded ({} > {MAX_SUPERVISOR_FRAME_BYTES}; fixed internal limit)",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Async length-prefixed MessagePack read helper for supervisor IPC (`Ok(None)` on clean EOF).
pub(crate) async fn read_ipc_frame<R, T>(reader: &mut R) -> io::Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf[..1]).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    reader.read_exact(&mut len_buf[1..4]).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_SUPERVISOR_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "max_supervisor_ipc_frame_bytes safety cap exceeded ({len} > {MAX_SUPERVISOR_FRAME_BYTES}; fixed internal limit)"
            ),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let value = rmp_serde::from_slice(&buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    Ok(Some(value))
}

struct PendingState {
    closed: bool,
    waiters: HashMap<u64, oneshot::Sender<SupervisorResponse>>,
}

/// Persistent async client connection from `offrigd worker` to `offrigd supervisor`.
///
/// Dropping the connection automatically signals EOF to the supervisor, immediately releasing
/// all Run and tunnel leases held by this worker.
pub(crate) struct SupervisorClient {
    tx: mpsc::Sender<SupervisorEnvelope>,
    pending: Arc<Mutex<PendingState>>,
    push_tx: broadcast::Sender<SupervisorPush>,
    next_id: AtomicU64,
    closed: Arc<AtomicBool>,
    started_marker_ns: u64,
    runtime_dir: PathBuf,
}

impl SupervisorClient {
    pub(crate) async fn connect(
        socket_path: &Path,
        auth_token: Option<String>,
    ) -> io::Result<Arc<Self>> {
        let stream = UnixStream::connect(socket_path).await?;
        let (mut reader, mut writer) = stream.into_split();

        let (tx, mut rx) = mpsc::channel::<SupervisorEnvelope>(128);
        let pending = Arc::new(Mutex::new(PendingState {
            closed: false,
            waiters: HashMap::new(),
        }));
        let closed = Arc::new(AtomicBool::new(false));
        let (push_tx, _) = broadcast::channel::<SupervisorPush>(128);

        let pending_writer = Arc::clone(&pending);
        let closed_writer = Arc::clone(&closed);
        tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if write_ipc_frame(&mut writer, &env).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            closed_writer.store(true, Ordering::Release);
            let mut st = pending_writer.lock().await;
            st.closed = true;
            st.waiters.clear();
        });

        let pending_reader = Arc::clone(&pending);
        let closed_reader = Arc::clone(&closed);
        let push_reader = push_tx.clone();
        tokio::spawn(async move {
            while let Ok(Some(frame)) = read_ipc_frame::<_, SupervisorFrame>(&mut reader).await {
                match frame {
                    SupervisorFrame::Response { id, resp } => {
                        if let Some(waiter) = pending_reader.lock().await.waiters.remove(&id) {
                            let _ = waiter.send(resp);
                        }
                    }
                    SupervisorFrame::Push(push) => {
                        let _ = push_reader.send(push);
                    }
                }
            }
            closed_reader.store(true, Ordering::Release);
            let mut st = pending_reader.lock().await;
            st.closed = true;
            st.waiters.clear();
        });

        let mut client = Self {
            tx,
            pending,
            push_tx,
            next_id: AtomicU64::new(1),
            closed,
            started_marker_ns: 0,
            runtime_dir: socket_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_ROOT_RUNTIME_DIR)),
        };

        // 1. Handshake with Ping to verify supervisor IPC protocol version and obtain runtime_dir.
        match client
            .call(SupervisorRequest::Ping {
                require_dind: false,
                client_ipc_version: SUPERVISOR_IPC_VERSION,
            })
            .await
        {
            Ok(SupervisorResponse::Pong {
                started_marker_ns,
                runtime_dir,
                ipc_version,
                ..
            }) => {
                if ipc_version != SUPERVISOR_IPC_VERSION {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "supervisor IPC protocol version mismatch (worker v{SUPERVISOR_IPC_VERSION}, running supervisor v{ipc_version}); restart or reset the Sandbox to upgrade supervisor"
                        ),
                    ));
                }
                client.started_marker_ns = started_marker_ns;
                if !runtime_dir.is_empty() {
                    client.runtime_dir = PathBuf::from(runtime_dir);
                }
            }
            Ok(SupervisorResponse::Error(err)) => {
                return Err(io::Error::other(format!(
                    "supervisor Ping failed: {}",
                    err.message
                )));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected supervisor response to Ping",
                ));
            }
            Err(msg) => {
                return Err(io::Error::other(format!("supervisor Ping failed: {msg}")));
            }
        }

        // 2. Authenticate and register this worker PID with WorkerHello (fail closed).
        match client
            .call_with_token(
                SupervisorRequest::WorkerHello {
                    worker_pid: std::process::id(),
                },
                auth_token,
            )
            .await
        {
            Ok(SupervisorResponse::Ok) => {}
            Ok(SupervisorResponse::Error(err)) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("supervisor rejected WorkerHello: {}", err.message),
                ));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected supervisor response to WorkerHello",
                ));
            }
            Err(msg) => {
                return Err(io::Error::other(format!(
                    "supervisor WorkerHello failed: {msg}"
                )));
            }
        }

        Ok(Arc::new(client))
    }

    pub(crate) fn started_marker_ns(&self) -> u64 {
        self.started_marker_ns
    }

    pub(crate) fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<SupervisorPush> {
        self.push_tx.subscribe()
    }

    pub(crate) async fn call(&self, req: SupervisorRequest) -> Result<SupervisorResponse, String> {
        self.call_with_token(req, None).await
    }

    async fn call_with_token(
        &self,
        req: SupervisorRequest,
        auth_token: Option<String>,
    ) -> Result<SupervisorResponse, String> {
        if self.closed.load(Ordering::Acquire) {
            return Err("supervisor connection closed".to_string());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let mut st = self.pending.lock().await;
            if st.closed {
                return Err("supervisor connection closed".to_string());
            }
            st.waiters.insert(id, reply_tx);
        }
        if self
            .tx
            .send(SupervisorEnvelope {
                id,
                req,
                auth_token,
            })
            .await
            .is_err()
        {
            self.pending.lock().await.waiters.remove(&id);
            return Err("supervisor connection closed".to_string());
        }
        reply_rx
            .await
            .map_err(|_| "supervisor disconnected before replying".to_string())
    }
}

/// Create `<runtime_dir>/started` (`0600`) and return its kernel `(ctime_sec, ctime_nsec)` and
/// monotonic-friendly nanosecond timestamp.
pub(crate) fn create_started_marker(runtime_dir: &Path) -> Result<((i64, i64), u64), String> {
    let marker = runtime_dir.join(STARTED_MARKER_NAME);
    let _ = fs::remove_file(&marker);
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&marker)
        .map_err(|err| format!("failed creating `{}`: {err}", marker.display()))?;
    let _ = fs::set_permissions(&marker, fs::Permissions::from_mode(0o600));
    let _ = writeln!(file, "{}", std::process::id());
    let _ = file.flush();
    let meta = file
        .metadata()
        .map_err(|err| format!("failed stating `{}`: {err}", marker.display()))?;
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ns = u64::try_from(ctime_sec.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(ctime_nsec.max(0)).unwrap_or(0));
    Ok(((ctime_sec, ctime_nsec), ns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn explicit_runtime_dir_mode_allows_traversal_only_for_root_with_nonroot_socket_user() {
        assert_eq!(explicit_runtime_dir_mode(0, Some(1000)), 0o755);
        assert_eq!(explicit_runtime_dir_mode(0, Some(0)), 0o700);
        assert_eq!(explicit_runtime_dir_mode(0, None), 0o700);
        assert_eq!(explicit_runtime_dir_mode(1000, Some(1000)), 0o700);
        assert_eq!(explicit_runtime_dir_mode(1000, Some(2000)), 0o700);
    }

    #[test]
    fn ensure_owned_dir_enforces_mode_ownership_and_non_symlink() {
        static NONCE: AtomicU64 = AtomicU64::new(1);
        let root = std::env::temp_dir().join(format!(
            "offrig-rtdir-{}-{}",
            std::process::id(),
            NONCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let euid = rustix::process::geteuid().as_raw();
        let target = root.join("run");

        // Creating with 0700 then re-running with 0755 upgrades permissions (repairs root lockout).
        ensure_owned_dir(&target, euid, 0o700).unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        ensure_owned_dir(&target, euid, 0o755).unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // Wrong expected UID fails ownership check.
        let wrong_uid = euid.wrapping_add(1);
        assert!(ensure_owned_dir(&target, wrong_uid, 0o755).is_err());

        // Symlink (with or without trailing slash) fails non-symlink check without modifying target.
        let link = root.join("link");
        symlink(&target, &link).unwrap();
        assert!(ensure_owned_dir(&link, euid, 0o700).is_err());
        let link_trailing = PathBuf::from(format!("{}/", link.display()));
        assert!(ensure_owned_dir(&link_trailing, euid, 0o700).is_err());
        let link_multi_trailing = PathBuf::from(format!("{}///", link.display()));
        assert!(ensure_owned_dir(&link_multi_trailing, euid, 0o700).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755,
            "rejected symlink path must not alter target directory permissions"
        );
        assert_eq!(strip_trailing_slashes(Path::new("/")), PathBuf::from("/"));

        let _ = fs::remove_dir_all(&root);
    }
}
