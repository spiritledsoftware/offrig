use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use offrig_protocol::{
    ErrorCode, ErrorFrame, GitCredentialRequest, GitCredentialResponse, HoldCapOutcome, OomEvent,
    PROTOCOL_VERSION, ProtocolError, ProtocolLimits, PtySpec, RunComplete, RunResponder,
    RunSignalKind, RunStart, RunStdinReader, RuntimePolicy, SecretScanRequest, SecretScanResponse,
    ServerHello, SnapshotPrepSummary, SyncBlobReader, SyncBlobResponder, SyncBlobStart,
    SyncPlanRequest, SyncPlanResponse, TcpForwardOpen, TcpTunnelResponder, WorkerHandler,
    WorkerOutbound, WorkerServer, WritebackCommitRequest, WritebackCommitResponse,
    WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse, validate_relative_cwd,
};
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use rustix::process::waitpid;
use rustix::process::{Pid, Signal, WaitOptions, kill_process_group, waitpgid};
use rustix::termios::{Winsize, tcsetwinsize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::process::Command;
use tokio::sync::{Notify, broadcast, mpsc, watch};

use crate::git_credential::{
    LocalGitCredRequest, build_git_config_env, constant_time_eq, generate_random_nonce,
};
use crate::secret_scan::{SecretRegistry, SecretScanOptions, run_secret_scan};
use crate::supervisor_ipc::{
    ENV_SUPERVISOR_TOKEN, SupervisorClient, SupervisorPush, SupervisorRequest, SupervisorResponse,
    discover_supervisor_socket, read_ipc_frame, read_supervisor_token, resolve_runtime_dir,
    resolve_writable_worker_sock_dir, write_ipc_frame,
};
use crate::sync::{SyncManager, resolve_state_dir};
use crate::telemetry::RunTelemetrySampler;

const OUTPUT_READ_BUF_BYTES: usize = 16 * 1024;
const OUTPUT_CHANNEL_CAPACITY: usize = 32;
const PTY_POST_EXIT_DRAIN_IDLE: Duration = Duration::from_millis(100);

struct ActiveRun {
    pgid: Pid,
    pty_master: Option<OwnedFd>,
}

struct ActiveRunRegistration {
    map: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    run_id: u64,
}

impl Drop for ActiveRunRegistration {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.run_id);
        }
    }
}

/// Tracks a live direct `Run` child PID so Linux `PR_SET_CHILD_SUBREAPER` background
/// reaping never steals an exit status owned by a concurrent Tokio `Child::wait()`.
struct DirectChildRegistration {
    set: Arc<Mutex<HashSet<u32>>>,
    pid: Option<u32>,
}

impl DirectChildRegistration {
    fn register(
        locked_set: &mut HashSet<u32>,
        set: &Arc<Mutex<HashSet<u32>>>,
        pid: Option<u32>,
    ) -> Self {
        if let Some(p) = pid {
            locked_set.insert(p);
        }
        Self {
            set: Arc::clone(set),
            pid,
        }
    }

    fn mark_reaped(&mut self) {
        if let Some(p) = self.pid.take()
            && let Ok(mut guard) = self.set.lock()
        {
            guard.remove(&p);
        }
    }
}

impl Drop for DirectChildRegistration {
    fn drop(&mut self) {
        self.mark_reaped();
    }
}

fn reap_exited_pgid_descendants(
    pgid: Option<Pid>,
    live_direct_child_pids: &Arc<Mutex<HashSet<u32>>>,
) {
    let Some(pgid) = pgid else {
        return;
    };
    let raw_pgid = u32::try_from(pgid.as_raw_nonzero().get()).unwrap_or(0);
    let Ok(live) = live_direct_child_pids.lock() else {
        return;
    };
    if live.contains(&raw_pgid) {
        return;
    }
    loop {
        match waitpgid(pgid, WaitOptions::NOHANG) {
            Ok(Some(_)) => continue,
            Ok(None) | Err(Errno::CHILD) => break,
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_stat_ppid(stat: &str) -> Option<u32> {
    let rparen = stat.rfind(')')?;
    let mut fields = stat.get(rparen + 1..)?.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn list_linux_direct_children(my_pid: u32) -> Vec<u32> {
    let mut found = HashSet::new();
    let mut read_children_file = false;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for entry in tasks.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(content) = std::fs::read_to_string(&children_path) {
                read_children_file = true;
                for tok in content.split_whitespace() {
                    if let Ok(pid) = tok.parse::<u32>() {
                        found.insert(pid);
                    }
                }
            }
        }
    }
    if read_children_file {
        return found.into_iter().collect();
    }

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
                && parse_linux_proc_stat_ppid(&stat) == Some(my_pid)
            {
                found.insert(pid);
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(target_os = "linux")]
fn reap_reparented_linux_children(live_direct_child_pids: &Arc<Mutex<HashSet<u32>>>) {
    let my_pid = std::process::id();
    loop {
        let mut reaped_any = false;
        let Ok(live) = live_direct_child_pids.lock() else {
            break;
        };
        let children = list_linux_direct_children(my_pid);
        for child_pid in children {
            if live.contains(&child_pid) {
                continue;
            }
            let Ok(raw_i32) = i32::try_from(child_pid) else {
                continue;
            };
            let Some(pid) = Pid::from_raw(raw_i32) else {
                continue;
            };
            loop {
                match waitpid(Some(pid), WaitOptions::NOHANG) {
                    Ok(Some(_)) => {
                        reaped_any = true;
                        break;
                    }
                    Ok(None) | Err(Errno::CHILD) => break,
                    Err(Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
        }
        drop(live);
        if !reaped_any {
            break;
        }
    }
}

struct GitNonceRegistration {
    map: Arc<Mutex<HashMap<u64, String>>>,
    run_id: u64,
}

impl Drop for GitNonceRegistration {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.run_id);
        }
    }
}

/// Ensures the child's entire process group is terminated if the **Run** task
/// drops before the child exits (Tokio's `kill_on_drop` only kills the leader PID).
struct ProcessGroupGuard {
    pgid: Option<Pid>,
    exited: bool,
}

impl ProcessGroupGuard {
    fn new(child_pid: Option<u32>) -> Self {
        let pgid = child_pid
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(Pid::from_raw);
        Self {
            pgid,
            exited: false,
        }
    }

    fn pgid(&self) -> Option<Pid> {
        self.pgid
    }

    fn mark_exited(&mut self) {
        self.exited = true;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if !self.exited
            && let Some(pgid) = self.pgid
        {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
    }
}

struct ProcessWorkerHandler {
    started_marker_ns: u64,
    explicit_workspace: bool,
    sync: Arc<SyncManager>,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    live_direct_child_pids: Arc<Mutex<HashSet<u32>>>,
    limits: ProtocolLimits,
    supervisor: Option<Arc<SupervisorClient>>,
    local_secrets: Arc<Mutex<SecretRegistry>>,
    scan_root: PathBuf,
    runtime_dir: PathBuf,
    outbound: Arc<Mutex<Option<WorkerOutbound>>>,
    active_git_nonces: Arc<Mutex<HashMap<u64, String>>>,
    git_cred_sock: Mutex<Option<PathBuf>>,
    git_cred_task: Mutex<Option<tokio::task::AbortHandle>>,
    reverse_listeners: Arc<Mutex<HashMap<u64, tokio::task::AbortHandle>>>,
    forward_tunnel_count: Arc<AtomicU32>,
    tunnel_gen: Arc<watch::Sender<u64>>,
    hold_cap_expired_minutes: Arc<Mutex<Option<u64>>>,
    hold_cap_notify: Arc<Notify>,
    push_listener_task: Mutex<Option<tokio::task::AbortHandle>>,
    #[cfg(target_os = "linux")]
    sigchld_reaper_task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl ProcessWorkerHandler {
    async fn new(
        workspace: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        runtime_dir: Option<PathBuf>,
        scan_root: Option<PathBuf>,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError> {
        let explicit_workspace = workspace.is_some();
        let workspace_root = workspace.unwrap_or_else(|| {
            let default_ws = PathBuf::from("/workspace");
            if default_ws.is_dir() {
                default_ws
            } else {
                std::env::current_dir().unwrap_or(default_ws)
            }
        });
        let resolved_state_dir = resolve_state_dir(state_dir.clone());

        let supervisor = if let Some(sock) =
            discover_supervisor_socket(runtime_dir.as_deref(), state_dir.as_deref())
        {
            let auth_token = read_supervisor_token(&sock);
            let client = SupervisorClient::connect(&sock, auth_token)
                .await
                .map_err(|err| {
                    ProtocolError::Transport(format!(
                        "failed connecting to supervisor `{}`: {err}",
                        sock.display()
                    ))
                })?;
            Some(client)
        } else {
            None
        };

        let started_marker_ns = supervisor
            .as_ref()
            .map(|s| s.started_marker_ns())
            .filter(|&ns| ns > 0)
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
                    .unwrap_or(0)
            });

        let effective_runtime_dir = supervisor
            .as_ref()
            .map(|s| s.runtime_dir().to_path_buf())
            .or(runtime_dir)
            .unwrap_or_else(|| {
                resolve_runtime_dir(None, None).unwrap_or_else(|_| std::env::temp_dir())
            });

        let reverse_listeners: Arc<Mutex<HashMap<u64, tokio::task::AbortHandle>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let forward_tunnel_count = Arc::new(AtomicU32::new(0));
        let (tunnel_gen_tx, _tunnel_gen_rx) = watch::channel(0u64);
        let tunnel_gen = Arc::new(tunnel_gen_tx);
        let hold_cap_expired_minutes = Arc::new(Mutex::new(None));
        let hold_cap_notify = Arc::new(Notify::new());

        let push_listener_task = supervisor.as_ref().map(|sup| {
            let mut rx = sup.subscribe();
            let sup_clone = Arc::clone(sup);
            let rev_map = Arc::clone(&reverse_listeners);
            let fwd_count = Arc::clone(&forward_tunnel_count);
            let tunnel_gen_clone = Arc::clone(&tunnel_gen);
            let expired_mins = Arc::clone(&hold_cap_expired_minutes);
            let notify = Arc::clone(&hold_cap_notify);
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(SupervisorPush::HoldCapExpired { hold_cap_minutes }) => {
                            if let Ok(mut map) = rev_map.lock() {
                                for (_, abort) in map.drain() {
                                    abort.abort();
                                }
                            }
                            // Bump generation to immediately tear down active `0x05` forward
                            // streams and established `0x06` reverse stream proxies.
                            tunnel_gen_clone.send_modify(|g| *g = g.wrapping_add(1));
                            fwd_count.store(0, Ordering::Release);
                            let _ = sup_clone
                                .call(SupervisorRequest::SetTunnelHold {
                                    forward_count: 0,
                                    reverse_count: 0,
                                })
                                .await;
                            if let Ok(mut slot) = expired_mins.lock() {
                                *slot = Some(hold_cap_minutes);
                            }
                            notify.notify_waiters();
                        }
                        Ok(SupervisorPush::OomEvent(_)) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            })
            .abort_handle()
        });

        let live_direct_child_pids: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
        #[cfg(target_os = "linux")]
        let sigchld_reaper_task = {
            let live = Arc::clone(&live_direct_child_pids);
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())
                .ok()
                .map(|mut sigchld| {
                    tokio::spawn(async move {
                        loop {
                            if sigchld.recv().await.is_none() {
                                break;
                            }
                            reap_reparented_linux_children(&live);
                        }
                    })
                    .abort_handle()
                })
        };

        Ok(Self {
            started_marker_ns,
            explicit_workspace,
            sync: Arc::new(SyncManager::new(workspace_root, resolved_state_dir)),
            active_runs: Arc::new(Mutex::new(HashMap::new())),
            live_direct_child_pids,
            limits,
            supervisor,
            local_secrets: Arc::new(Mutex::new(SecretRegistry::new())),
            scan_root: scan_root.unwrap_or_else(|| PathBuf::from("/")),
            runtime_dir: effective_runtime_dir,
            outbound: Arc::new(Mutex::new(None)),
            active_git_nonces: Arc::new(Mutex::new(HashMap::new())),
            git_cred_sock: Mutex::new(None),
            git_cred_task: Mutex::new(None),
            reverse_listeners,
            forward_tunnel_count,
            tunnel_gen,
            hold_cap_expired_minutes,
            hold_cap_notify,
            push_listener_task: Mutex::new(push_listener_task),
            #[cfg(target_os = "linux")]
            sigchld_reaper_task: Mutex::new(sigchld_reaper_task),
        })
    }

    fn ensure_git_cred_server(&self) -> Result<PathBuf, ErrorFrame> {
        let mut sock_slot = self.git_cred_sock.lock().unwrap();
        if let Some(existing) = sock_slot.as_ref() {
            return Ok(existing.clone());
        }
        let sock_dir = resolve_writable_worker_sock_dir(&self.runtime_dir)
            .map_err(|msg| ErrorFrame::new(ErrorCode::Internal, msg))?;
        let path = sock_dir.join(format!("git-cred-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::Internal,
                format!(
                    "failed binding git-credential socket `{}`: {err}",
                    path.display()
                ),
            )
        })?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));

        let nonces = Arc::clone(&self.active_git_nonces);
        let outbound = Arc::clone(&self.outbound);
        let supervisor = self.supervisor.clone();
        let local_secrets = Arc::clone(&self.local_secrets);
        let my_euid = rustix::process::geteuid().as_raw();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(cred) = stream.peer_cred() else {
                    continue;
                };
                if cred.uid() != my_euid && cred.uid() != 0 {
                    continue;
                }
                let nonces = Arc::clone(&nonces);
                let outbound = Arc::clone(&outbound);
                let supervisor = supervisor.clone();
                let local_secrets = Arc::clone(&local_secrets);
                tokio::spawn(async move {
                    handle_local_git_cred_conn(stream, nonces, outbound, supervisor, local_secrets)
                        .await;
                });
            }
        });

        *self.git_cred_task.lock().unwrap() = Some(task.abort_handle());
        *sock_slot = Some(path.clone());
        Ok(path)
    }

    async fn sync_tunnel_counts(&self) {
        let Some(sup) = &self.supervisor else {
            return;
        };
        let forward_count = self.forward_tunnel_count.load(Ordering::Acquire);
        let reverse_count = self
            .reverse_listeners
            .lock()
            .map(|m| u32::try_from(m.len()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let _ = sup
            .call(SupervisorRequest::SetTunnelHold {
                forward_count,
                reverse_count,
            })
            .await;
    }
}

async fn handle_local_git_cred_conn(
    mut stream: tokio::net::UnixStream,
    nonces: Arc<Mutex<HashMap<u64, String>>>,
    outbound: Arc<Mutex<Option<WorkerOutbound>>>,
    supervisor: Option<Arc<SupervisorClient>>,
    local_secrets: Arc<Mutex<SecretRegistry>>,
) {
    let Ok(Some(req)) = read_ipc_frame::<_, LocalGitCredRequest>(&mut stream).await else {
        return;
    };

    let nonce_ok = nonces
        .lock()
        .ok()
        .and_then(|m| {
            m.get(&req.run_id)
                .map(|expected| constant_time_eq(expected.as_bytes(), req.nonce.as_bytes()))
        })
        .unwrap_or(false);
    if !nonce_ok {
        let _ = write_ipc_frame(
            &mut stream,
            &GitCredentialResponse::Error {
                message: "invalid git-credential run_id or nonce".to_string(),
            },
        )
        .await;
        return;
    }

    let maybe_out = outbound.lock().ok().and_then(|g| g.clone());
    let Some(out) = maybe_out else {
        let _ = write_ipc_frame(
            &mut stream,
            &GitCredentialResponse::Error {
                message: "worker outbound session unavailable".to_string(),
            },
        )
        .await;
        return;
    };

    let host_key = req.host.trim().to_ascii_lowercase();
    let wire_req = GitCredentialRequest {
        run_id: req.run_id,
        protocol: req.protocol,
        host: req.host,
        path: req.path,
        username: req.username,
    };

    let resp = match out.request_git_credential(wire_req).await {
        Ok(resp) => resp,
        Err(err) => GitCredentialResponse::Error {
            message: err.to_string(),
        },
    };

    // Synchronously register any minted token (>= 8 bytes) in supervisor RAM *before*
    // returning it to `git`, failing closed if supervisor registration fails.
    if let GitCredentialResponse::Found { ref password, .. } = resp
        && password.len() >= crate::secret_scan::MIN_SECRET_PATTERN_LEN
    {
        let secret_name = format!("git:{host_key}");
        if let Some(sup) = &supervisor {
            let reg_res = sup
                .call(SupervisorRequest::RegisterSecret {
                    name: secret_name,
                    value: password.clone(),
                })
                .await;
            let err_msg = match reg_res {
                Ok(SupervisorResponse::Ok) => None,
                Ok(SupervisorResponse::Error(err)) => Some(format!(
                    "failed registering git credential for `{host_key}` with supervisor: {}",
                    err.message
                )),
                Ok(_) => Some(format!(
                    "unexpected supervisor response while registering git credential for `{host_key}`"
                )),
                Err(msg) => Some(format!(
                    "failed registering git credential for `{host_key}` with supervisor: {msg}"
                )),
            };
            if let Some(message) = err_msg {
                let _ =
                    write_ipc_frame(&mut stream, &GitCredentialResponse::Error { message }).await;
                let _ = stream.shutdown().await;
                return;
            }
        } else if let Ok(mut reg) = local_secrets.lock() {
            reg.register(secret_name, password.clone());
        }
    }

    let _ = write_ipc_frame(&mut stream, &resp).await;
    let _ = stream.shutdown().await;
}

enum RunLoopMessage {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Oom(OomEvent),
    StdinError(ProtocolError),
}

impl WorkerHandler for ProcessWorkerHandler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: env!("CARGO_PKG_VERSION").to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pid: std::process::id(),
            manifest_digest: self.sync.current_manifest_digest(),
            started_marker_ns: self.started_marker_ns,
            applied_lock_hash: self.sync.current_applied_lock_hash(),
            git_manifest_digest: self.sync.current_git_manifest_digest(),
        }
    }

    fn on_session_start(&self, outbound: WorkerOutbound) {
        if let Ok(mut slot) = self.outbound.lock() {
            *slot = Some(outbound);
        }
    }

    fn on_session_close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Ok(mut slot) = self.outbound.lock() {
                *slot = None;
            }
            if let Ok(mut map) = self.reverse_listeners.lock() {
                for (_, abort) in map.drain() {
                    abort.abort();
                }
            }
            self.forward_tunnel_count.store(0, Ordering::Release);
            self.sync_tunnel_counts().await;
            if let Ok(mut task) = self.git_cred_task.lock()
                && let Some(abort) = task.take()
            {
                abort.abort();
            }
            if let Ok(mut sock) = self.git_cred_sock.lock()
                && let Some(path) = sock.take()
            {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(mut task) = self.push_listener_task.lock()
                && let Some(abort) = task.take()
            {
                abort.abort();
            }
            #[cfg(target_os = "linux")]
            if let Ok(mut task) = self.sigchld_reaper_task.lock()
                && let Some(abort) = task.take()
            {
                abort.abort();
            }
        })
    }

    fn supports_sync_blob(&self) -> bool {
        true
    }

    fn supports_tcp_forward(&self) -> bool {
        true
    }

    fn handle_sync_plan(
        &self,
        req: SyncPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_sync_plan(req))
                .await
                .map_err(|err| {
                    ErrorFrame::new(ErrorCode::Internal, format!("sync plan task failed: {err}"))
                })?
        })
    }

    fn handle_snapshot_prep(
        &self,
        remote_only: Vec<String>,
        sync_include: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<SnapshotPrepSummary, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                sync.handle_snapshot_prep(remote_only, sync_include)
            })
            .await
            .map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("snapshot prep task failed: {err}"),
                )
            })?
        })
    }

    fn handle_record_lock_hash(
        &self,
        lock_hash: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_record_lock_hash(lock_hash))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("record lock hash task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_plan(
        &self,
        req: WritebackPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackPlanResponse, ErrorFrame>> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        let limits = self.limits.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_plan(req, &limits))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback plan task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_hash_paths(
        &self,
        paths: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WritebackHashEntry>, ErrorFrame>> + Send + '_>>
    {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_hash_paths(paths))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback hash task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_writeback_commit(
        &self,
        req: WritebackCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackCommitResponse, ErrorFrame>> + Send + '_>>
    {
        let sync = Arc::clone(&self.sync);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sync.handle_writeback_commit(req))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("writeback commit task failed: {err}"),
                    )
                })?
        })
    }

    fn handle_configure_runtime(
        &self,
        policy: RuntimePolicy,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let supervisor = self.supervisor.clone();
        Box::pin(async move {
            if let Some(sup) = supervisor {
                match sup.call(SupervisorRequest::ConfigureRuntime(policy)).await {
                    Ok(SupervisorResponse::Ok) => Ok(()),
                    Ok(SupervisorResponse::Error(err)) => Err(err),
                    Ok(_) => Err(ErrorFrame::new(
                        ErrorCode::Internal,
                        "unexpected supervisor response to ConfigureRuntime",
                    )),
                    Err(msg) => Err(ErrorFrame::new(ErrorCode::Internal, msg)),
                }
            } else {
                Ok(())
            }
        })
    }

    fn handle_secret_scan(
        &self,
        req: SecretScanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SecretScanResponse, ErrorFrame>> + Send + '_>> {
        let supervisor = self.supervisor.clone();
        let local_secrets = Arc::clone(&self.local_secrets);
        let scan_root = self.scan_root.clone();
        let runtime_dir = self.runtime_dir.clone();
        Box::pin(async move {
            if let Some(sup) = supervisor {
                match sup.call(SupervisorRequest::SecretScan(req)).await {
                    Ok(SupervisorResponse::SecretScan(resp)) => Ok(resp),
                    Ok(SupervisorResponse::Error(err)) => Err(err),
                    Ok(_) => Err(ErrorFrame::new(
                        ErrorCode::Internal,
                        "unexpected supervisor response to SecretScan",
                    )),
                    Err(msg) => Err(ErrorFrame::new(ErrorCode::Internal, msg)),
                }
            } else {
                let (effective, full_scan) = {
                    let reg = local_secrets.lock().unwrap();
                    let effective = reg.effective_map(&req.extra_secrets);
                    let full_scan = reg.needs_full_scan(req.force_full_scan, &effective);
                    (effective, full_scan)
                };
                let opts =
                    SecretScanOptions::from_env(scan_root, Some(runtime_dir), None, full_scan);
                let eff_scan = effective.clone();
                let resp = tokio::task::spawn_blocking(move || run_secret_scan(&eff_scan, &opts))
                    .await
                    .map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::Internal,
                            format!("secret scan task failed: {err}"),
                        )
                    })??;
                if resp.matches.is_empty() {
                    local_secrets.lock().unwrap().mark_clean(effective);
                }
                Ok(resp)
            }
        })
    }

    fn handle_reverse_forward_bind(
        &self,
        bind_id: u64,
        remote_port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            if remote_port == 0 {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "reverse forward remote_port must be 1..=65535",
                ));
            }
            let outbound = self
                .outbound
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .ok_or_else(|| {
                    ErrorFrame::new(ErrorCode::Internal, "worker outbound session unavailable")
                })?;

            // Bind strictly on loopback 127.0.0.1 inside the Sandbox.
            let listener = TcpListener::bind(("127.0.0.1", remote_port))
                .await
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::Internal,
                        format!(
                            "failed binding reverse tunnel listener on 127.0.0.1:{remote_port} inside Sandbox: {err}"
                        ),
                    )
                })?;

            let tunnel_gen = Arc::clone(&self.tunnel_gen);
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let outbound = outbound.clone();
                    let mut gen_rx = tunnel_gen.subscribe();
                    tokio::spawn(async move {
                        if let Ok(mut sub) = outbound.open_tcp_reverse(bind_id, remote_port).await {
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut tcp, &mut sub) => {}
                                _ = gen_rx.changed() => {}
                            }
                        }
                    });
                }
            });

            if let Ok(mut map) = self.reverse_listeners.lock()
                && let Some(prev) = map.insert(bind_id, task.abort_handle())
            {
                prev.abort();
            }
            // Clear any prior hold-cap expired marker for a fresh tunnel hold.
            if let Ok(mut slot) = self.hold_cap_expired_minutes.lock() {
                *slot = None;
            }
            self.sync_tunnel_counts().await;
            Ok(())
        })
    }

    fn handle_reverse_forward_unbind(
        &self,
        bind_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            if let Ok(mut map) = self.reverse_listeners.lock()
                && let Some(abort) = map.remove(&bind_id)
            {
                abort.abort();
            }
            self.sync_tunnel_counts().await;
            Ok(())
        })
    }

    fn handle_set_forward_tunnel_count(
        &self,
        count: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            self.forward_tunnel_count.store(count, Ordering::Release);
            if count > 0
                && let Ok(mut slot) = self.hold_cap_expired_minutes.lock()
            {
                *slot = None;
            }
            self.sync_tunnel_counts().await;
            Ok(())
        })
    }

    fn handle_await_hold_cap(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<HoldCapOutcome, ErrorFrame>> + Send + '_>> {
        let expired_mins = Arc::clone(&self.hold_cap_expired_minutes);
        let notify = Arc::clone(&self.hold_cap_notify);
        Box::pin(async move {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(mins) = expired_mins.lock().ok().and_then(|g| *g) {
                    return Ok(HoldCapOutcome::Expired {
                        hold_cap_minutes: mins,
                    });
                }
                notified.await;
            }
        })
    }

    fn handle_tcp_forward(
        &self,
        req: TcpForwardOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let mut gen_rx = self.tunnel_gen.subscribe();
        Box::pin(async move {
            if req.remote_port == 0 {
                let _ = responder
                    .reject(ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        "tcp forward remote_port must be 1..=65535",
                    ))
                    .await;
                return;
            }
            // Dial strictly loopback 127.0.0.1 inside the Sandbox.
            match TcpStream::connect(("127.0.0.1", req.remote_port)).await {
                Ok(mut tcp) => {
                    if let Ok(mut sub) = responder.accept().await {
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut sub, &mut tcp) => {}
                            _ = gen_rx.changed() => {}
                        }
                    }
                }
                Err(err) => {
                    let _ = responder
                        .reject(ErrorFrame::new(
                            ErrorCode::Internal,
                            format!(
                                "failed connecting to 127.0.0.1:{} inside Sandbox: {err}",
                                req.remote_port
                            ),
                        ))
                        .await;
                }
            }
        })
    }

    fn handle_sync_blob(
        &self,
        start: SyncBlobStart,
        reader: SyncBlobReader,
        responder: SyncBlobResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let sync = Arc::clone(&self.sync);
        let limits = self.limits.clone();
        Box::pin(async move {
            sync.handle_sync_blob(start, reader, responder, limits)
                .await;
        })
    }

    fn handle_run_signal(
        &self,
        run_id: u64,
        signal: RunSignalKind,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let pgid = self
            .active_runs
            .lock()
            .ok()
            .and_then(|map| map.get(&run_id).map(|r| r.pgid));
        Box::pin(async move {
            if let Some(pgid) = pgid {
                let sig = map_signal(signal);
                if let Err(err) = kill_process_group(pgid, sig)
                    && err != Errno::SRCH
                {
                    return Err(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("failed to send {signal:?} to run {run_id}: {err}"),
                    ));
                }
            }
            Ok(())
        })
    }

    fn handle_run_resize_pty(
        &self,
        run_id: u64,
        cols: u16,
        rows: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let result = self.active_runs.lock().ok().and_then(|map| {
            map.get(&run_id).and_then(|run| {
                run.pty_master.as_ref().map(|fd| {
                    let ws = Winsize {
                        ws_row: rows,
                        ws_col: cols,
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    tcsetwinsize(fd, ws)
                })
            })
        });
        Box::pin(async move {
            if let Some(Err(err)) = result
                && err != Errno::BADF
                && err != Errno::IO
            {
                return Err(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to resize PTY for run {run_id}: {err}"),
                ));
            }
            Ok(())
        })
    }

    fn handle_run(
        &self,
        req: RunStart,
        stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let workspace_root = self.sync.workspace_root().to_path_buf();
        let explicit_workspace = self.explicit_workspace;
        let active_runs = Arc::clone(&self.active_runs);
        let live_direct_child_pids = Arc::clone(&self.live_direct_child_pids);
        let supervisor = self.supervisor.clone();
        let local_secrets = Arc::clone(&self.local_secrets);
        let active_git_nonces = Arc::clone(&self.active_git_nonces);

        let git_cred_sock = if req.git_credentials_enabled {
            Some(self.ensure_git_cred_server())
        } else {
            None
        };

        Box::pin(async move {
            let git_sock = match git_cred_sock {
                Some(Ok(path)) => Some(path),
                Some(Err(err)) => {
                    let _ = responder.fail(err).await;
                    return;
                }
                None => None,
            };
            execute_run(
                req,
                stdin,
                responder,
                &workspace_root,
                explicit_workspace,
                active_runs,
                live_direct_child_pids,
                supervisor,
                local_secrets,
                active_git_nonces,
                git_sock,
            )
            .await;
        })
    }
}

pub(crate) async fn run_stdio_worker(
    workspace: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    scan_root: Option<PathBuf>,
) -> Result<(), ProtocolError> {
    #[cfg(target_os = "linux")]
    {
        let _ =
            rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
        let _ = rustix::process::set_child_subreaper(Some(rustix::process::getpid()));
    }

    let limits = ProtocolLimits::from_env()?;
    let handler = Arc::new(
        ProcessWorkerHandler::new(workspace, state_dir, runtime_dir, scan_root, limits.clone())
            .await?,
    );
    let stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    WorkerServer::serve(stdio, handler, limits).await
}

fn map_signal(kind: RunSignalKind) -> Signal {
    match kind {
        RunSignalKind::Int => Signal::INT,
        RunSignalKind::Term => Signal::TERM,
        RunSignalKind::Kill => Signal::KILL,
        RunSignalKind::Hup => Signal::HUP,
        RunSignalKind::Quit => Signal::QUIT,
    }
}

fn resolve_run_cwd(
    workspace_root: &Path,
    explicit_workspace: bool,
    requested_cwd: Option<&str>,
) -> Result<Option<PathBuf>, ErrorFrame> {
    match requested_cwd {
        None => {
            if explicit_workspace || workspace_root.is_dir() {
                Ok(Some(workspace_root.to_path_buf()))
            } else {
                Ok(None)
            }
        }
        Some(raw) => {
            validate_relative_cwd(raw)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            let canonical_root = std::fs::canonicalize(workspace_root).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!(
                        "Worktree root `{}` is unavailable: {err}",
                        workspace_root.display()
                    ),
                )
            })?;
            let candidate = if raw.is_empty() || raw == "." {
                canonical_root.clone()
            } else {
                workspace_root.join(raw)
            };
            let canonical_cwd = std::fs::canonicalize(&candidate).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` is invalid or does not exist: {err}"),
                )
            })?;
            if !canonical_cwd.starts_with(&canonical_root) {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` escapes Worktree root"),
                ));
            }
            if !canonical_cwd.is_dir() {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("cwd `{raw}` is not a directory"),
                ));
            }
            Ok(Some(canonical_cwd))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_run(
    req: RunStart,
    stdin: RunStdinReader,
    responder: RunResponder,
    workspace_root: &Path,
    explicit_workspace: bool,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    live_direct_child_pids: Arc<Mutex<HashSet<u32>>>,
    supervisor: Option<Arc<SupervisorClient>>,
    local_secrets: Arc<Mutex<SecretRegistry>>,
    active_git_nonces: Arc<Mutex<HashMap<u64, String>>>,
    git_cred_sock: Option<PathBuf>,
) {
    if req.argv.is_empty() {
        let _ = responder
            .fail(ErrorFrame::new(
                ErrorCode::InvalidRequest,
                "RunStart.argv must not be empty",
            ))
            .await;
        return;
    }

    let resolved_cwd = match resolve_run_cwd(workspace_root, explicit_workspace, req.cwd.as_deref())
    {
        Ok(cwd) => cwd,
        Err(err) => {
            let _ = responder.fail(err).await;
            return;
        }
    };

    // Register secrets synchronously before spawning the child (supervisor RAM or local fallback).
    if supervisor.is_none()
        && !req.secrets.is_empty()
        && let Ok(mut reg) = local_secrets.lock()
    {
        for (k, v) in &req.secrets {
            reg.register(k.clone(), v.clone());
        }
    }

    // Prepare per-Run ephemeral git-credential env vars if enabled.
    let mut git_env: Vec<(String, String)> = Vec::new();
    let mut _git_nonce_guard: Option<GitNonceRegistration> = None;
    if let Some(sock_path) = git_cred_sock {
        let nonce = match generate_random_nonce() {
            Ok(n) => n,
            Err(err) => {
                let _ = responder
                    .fail(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("failed generating git-credential nonce: {err}"),
                    ))
                    .await;
                return;
            }
        };
        let exe_path = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("/usr/local/lib/offrig/offrigd"));
        git_env = build_git_config_env(&req.env, &exe_path, &sock_path, req.run_id, &nonce);
        if let Ok(mut map) = active_git_nonces.lock() {
            map.insert(req.run_id, nonce);
        }
        _git_nonce_guard = Some(GitNonceRegistration {
            map: Arc::clone(&active_git_nonces),
            run_id: req.run_id,
        });
    }

    if let Some(pty_spec) = req.pty {
        execute_pty_run(
            req,
            pty_spec,
            resolved_cwd,
            git_env,
            stdin,
            responder,
            active_runs,
            live_direct_child_pids,
            supervisor,
        )
        .await;
    } else {
        execute_pipe_run(
            req,
            resolved_cwd,
            git_env,
            stdin,
            responder,
            active_runs,
            live_direct_child_pids,
            supervisor,
        )
        .await;
    }
}

fn spawn_oom_pump(
    supervisor: &Option<Arc<SupervisorClient>>,
    run_id: u64,
    tx: mpsc::Sender<RunLoopMessage>,
) -> Option<tokio::task::JoinHandle<()>> {
    let sup = supervisor.as_ref()?;
    let mut rx = sup.subscribe();
    Some(tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(SupervisorPush::OomEvent(ev)) => {
                    if (ev.run_id == Some(run_id) || ev.run_id.is_none())
                        && tx.send(RunLoopMessage::Oom(ev)).await.is_err()
                    {
                        break;
                    }
                }
                Ok(SupervisorPush::HoldCapExpired { .. }) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }))
}

async fn register_secrets_with_supervisor(
    sup: &SupervisorClient,
    secrets: &[(String, String)],
) -> Result<(), ErrorFrame> {
    for (name, value) in secrets {
        match sup
            .call(SupervisorRequest::RegisterSecret {
                name: name.clone(),
                value: value.clone(),
            })
            .await
        {
            Ok(SupervisorResponse::Ok) => {}
            Ok(SupervisorResponse::Error(err)) => {
                return Err(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!(
                        "failed registering secret `{name}` with supervisor: {}",
                        err.message
                    ),
                ));
            }
            Ok(_) => {
                return Err(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("unexpected supervisor response while registering secret `{name}`"),
                ));
            }
            Err(msg) => {
                return Err(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed registering secret `{name}` with supervisor: {msg}"),
                ));
            }
        }
    }
    Ok(())
}

async fn notify_supervisor_run_started(
    supervisor: &Option<Arc<SupervisorClient>>,
    run_id: u64,
    pgid: u32,
    sid: Option<u32>,
    secrets: Vec<(String, String)>,
) {
    if let Some(sup) = supervisor {
        let _ = sup
            .call(SupervisorRequest::RunStarted {
                run_id,
                pgid,
                sid,
                secrets,
            })
            .await;
    }
}

async fn notify_supervisor_run_finished(
    supervisor: &Option<Arc<SupervisorClient>>,
    run_id: u64,
) -> Vec<OomEvent> {
    if let Some(sup) = supervisor
        && let Ok(SupervisorResponse::RunFinished { oom_events }) =
            sup.call(SupervisorRequest::RunFinished { run_id }).await
    {
        return oom_events;
    }
    Vec::new()
}

fn merge_oom_events(mut live: Vec<OomEvent>, buffered: Vec<OomEvent>) -> Vec<OomEvent> {
    for ev in buffered {
        if !live.contains(&ev) {
            live.push(ev);
        }
    }
    live
}

#[allow(clippy::too_many_arguments)]
async fn execute_pipe_run(
    req: RunStart,
    resolved_cwd: Option<PathBuf>,
    git_env: Vec<(String, String)>,
    mut stdin: RunStdinReader,
    mut responder: RunResponder,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    live_direct_child_pids: Arc<Mutex<HashSet<u32>>>,
    supervisor: Option<Arc<SupervisorClient>>,
) {
    let program = &req.argv[0];
    let args = &req.argv[1..];

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if req.stdin_closed {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);

    if let Some(cwd) = &resolved_cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }
    for (k, v) in &req.secrets {
        cmd.env(k, v);
    }
    for (k, v) in &git_env {
        cmd.env(k, v);
    }
    cmd.env_remove(ENV_SUPERVISOR_TOKEN);

    // Register secrets with supervisor BEFORE spawning child (fail closed so an unregistered
    // secret can never be written to disk unseen by pre-snapshot SecretScan).
    if let Some(sup) = &supervisor
        && let Err(err) = register_secrets_with_supervisor(sup, &req.secrets).await
    {
        let _ = responder.fail(err).await;
        return;
    }

    let telemetry = RunTelemetrySampler::start();

    let spawn_res = {
        let mut live = live_direct_child_pids.lock().unwrap();
        cmd.spawn().map(|child| {
            let guard =
                DirectChildRegistration::register(&mut live, &live_direct_child_pids, child.id());
            (child, guard)
        })
    };
    let (mut child, mut direct_child_guard) = match spawn_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder.fail(spawn_error_frame(program, &err)).await;
            return;
        }
    };

    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let raw_pgid = child.id().unwrap_or(0);
    let _reg = pg_guard.pgid().map(|pgid| {
        if let Ok(mut guard) = active_runs.lock() {
            guard.insert(
                req.run_id,
                ActiveRun {
                    pgid,
                    pty_master: None,
                },
            );
        }
        ActiveRunRegistration {
            map: Arc::clone(&active_runs),
            run_id: req.run_id,
        }
    });

    notify_supervisor_run_started(&supervisor, req.run_id, raw_pgid, None, Vec::new()).await;

    let (tx, mut rx) = mpsc::channel::<RunLoopMessage>(OUTPUT_CHANNEL_CAPACITY);
    let oom_task = spawn_oom_pump(&supervisor, req.run_id, tx.clone());

    let stdin_task = child.stdin.take().map(|mut child_stdin| {
        let err_tx = tx.downgrade();
        tokio::spawn(async move {
            loop {
                match stdin.next_chunk().await {
                    Ok(Some(chunk)) => {
                        if child_stdin.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        if let Some(strong_tx) = err_tx.upgrade() {
                            let _ = strong_tx.send(RunLoopMessage::StdinError(err)).await;
                        }
                        break;
                    }
                }
            }
            let _ = child_stdin.shutdown().await;
        })
    });

    let stdout_task = child.stdout.take().map(|stdout| {
        let tx = tx.clone();
        tokio::spawn(pump_output(stdout, tx, RunLoopMessage::Stdout))
    });
    let stderr_task = child.stderr.take().map(|stderr| {
        let tx = tx.clone();
        tokio::spawn(pump_output(stderr, tx, RunLoopMessage::Stderr))
    });
    drop(tx);

    let mut stream_broken = false;
    let mut stdin_error: Option<ProtocolError> = None;
    let mut live_oom_events: Vec<OomEvent> = Vec::new();
    let mut child_status: Option<io::Result<std::process::ExitStatus>> = None;

    // Drain stdout, stderr, and live OOM events while monitoring child exit.
    // Note: oom_task keeps `tx` alive while supervisor is connected, so we must race
    // child.wait() against rx.recv() once pipes drain or wait for child exit + pipe close!
    let mut stdout_done = stdout_task.is_none();
    let mut stderr_done = stderr_task.is_none();
    let mut stdout_task = stdout_task;
    let mut stderr_task = stderr_task;

    loop {
        if stdout_done && stderr_done && child_status.is_some() {
            break;
        }
        tokio::select! {
            status = child.wait(), if child_status.is_none() => {
                pg_guard.mark_exited();
                direct_child_guard.mark_reaped();
                reap_exited_pgid_descendants(pg_guard.pgid(), &live_direct_child_pids);
                child_status = Some(status);
            }
            _ = async {
                if let Some(t) = stdout_task.as_mut() {
                    let _ = t.await;
                }
            }, if !stdout_done => {
                stdout_task = None;
                stdout_done = true;
            }
            _ = async {
                if let Some(t) = stderr_task.as_mut() {
                    let _ = t.await;
                }
            }, if !stderr_done => {
                stderr_task = None;
                stderr_done = true;
            }
            maybe_msg = rx.recv() => {
                match maybe_msg {
                    Some(RunLoopMessage::Stdout(bytes)) => {
                        if responder.send_stdout(&bytes).await.is_err() {
                            stream_broken = true;
                            break;
                        }
                    }
                    Some(RunLoopMessage::Stderr(bytes)) => {
                        if responder.send_stderr(&bytes).await.is_err() {
                            stream_broken = true;
                            break;
                        }
                    }
                    Some(RunLoopMessage::Oom(ev)) => {
                        if responder.send_oom_event(&ev).await.is_err() {
                            stream_broken = true;
                            break;
                        }
                        live_oom_events.push(ev);
                    }
                    Some(RunLoopMessage::StdinError(err)) => {
                        stdin_error = Some(err);
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    if let Some(task) = oom_task {
        task.abort();
    }
    if let Some(task) = stdin_task {
        task.abort();
    }
    if let Some(task) = stdout_task {
        task.abort();
    }
    if let Some(task) = stderr_task {
        task.abort();
    }

    // Drain any buffered stdout/stderr/OOM messages queued in `rx` before finishing.
    if !stream_broken && stdin_error.is_none() {
        while let Ok(msg) = rx.try_recv() {
            match msg {
                RunLoopMessage::Stdout(bytes) => {
                    if responder.send_stdout(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                RunLoopMessage::Stderr(bytes) => {
                    if responder.send_stderr(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                RunLoopMessage::Oom(ev) => {
                    let _ = responder.send_oom_event(&ev).await;
                    live_oom_events.push(ev);
                }
                RunLoopMessage::StdinError(err) => {
                    stdin_error = Some(err);
                    break;
                }
            }
        }
    }

    let sup_oom = notify_supervisor_run_finished(&supervisor, req.run_id).await;

    if let Some(err) = stdin_error {
        let _ = telemetry.finish().await;
        let _ = responder.fail(err.to_error_frame()).await;
        return;
    }

    if stream_broken {
        let _ = telemetry.finish().await;
        return;
    }

    let status_res = match child_status {
        Some(res) => res,
        None => {
            let res = child.wait().await;
            pg_guard.mark_exited();
            direct_child_guard.mark_reaped();
            res
        }
    };
    reap_exited_pgid_descendants(pg_guard.pgid(), &live_direct_child_pids);

    match status_res {
        Ok(status) => {
            let (peak_memory_bytes, cpu_ms) = telemetry.finish().await;
            let oom_events = merge_oom_events(live_oom_events, sup_oom);
            let complete =
                exit_status_to_run_complete(status, peak_memory_bytes, cpu_ms, oom_events);
            let _ = responder.finish(complete).await;
        }
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed waiting on `{program}`: {err}"),
                ))
                .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_pty_run(
    req: RunStart,
    pty_spec: PtySpec,
    resolved_cwd: Option<PathBuf>,
    git_env: Vec<(String, String)>,
    mut stdin: RunStdinReader,
    mut responder: RunResponder,
    active_runs: Arc<Mutex<HashMap<u64, ActiveRun>>>,
    live_direct_child_pids: Arc<Mutex<HashSet<u32>>>,
    supervisor: Option<Arc<SupervisorClient>>,
) {
    let program = &req.argv[0];
    let args = &req.argv[1..];

    let (pty, pts) = match pty_process::open() {
        Ok(pair) => pair,
        Err(err) => {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to allocate PTY: {err}"),
                ))
                .await;
            return;
        }
    };

    let rows = pty_spec.rows.max(1);
    let cols = pty_spec.cols.max(1);
    if let Err(err) = pty.resize(pty_process::Size::new(rows, cols)) {
        let _ = responder
            .fail(ErrorFrame::new(
                ErrorCode::Internal,
                format!("failed to set initial PTY size {cols}x{rows}: {err}"),
            ))
            .await;
        return;
    }

    let master_dup = match rustix::io::dup(&pty) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed to duplicate PTY master fd: {err}"),
                ))
                .await;
            return;
        }
    };

    let mut cmd = pty_process::Command::new(program)
        .args(args)
        .kill_on_drop(true);
    if let Some(cwd) = &resolved_cwd {
        cmd = cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd = cmd.env(k, v);
    }
    for (k, v) in &req.secrets {
        cmd = cmd.env(k, v);
    }
    for (k, v) in &git_env {
        cmd = cmd.env(k, v);
    }
    cmd = cmd.env_remove(ENV_SUPERVISOR_TOKEN);

    if let Some(sup) = &supervisor
        && let Err(err) = register_secrets_with_supervisor(sup, &req.secrets).await
    {
        let _ = responder.fail(err).await;
        return;
    }

    let telemetry = RunTelemetrySampler::start();

    let spawn_res = {
        let mut live = live_direct_child_pids.lock().unwrap();
        cmd.spawn(pts).map(|child| {
            let guard =
                DirectChildRegistration::register(&mut live, &live_direct_child_pids, child.id());
            (child, guard)
        })
    };
    let (mut child, mut direct_child_guard) = match spawn_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = telemetry.finish().await;
            let io_err = pty_spawn_to_io_error(err);
            let _ = responder.fail(spawn_error_frame(program, &io_err)).await;
            return;
        }
    };

    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let raw_pgid = child.id().unwrap_or(0);
    let _reg = pg_guard.pgid().map(|pgid| {
        if let Ok(mut guard) = active_runs.lock() {
            guard.insert(
                req.run_id,
                ActiveRun {
                    pgid,
                    pty_master: Some(master_dup),
                },
            );
        }
        ActiveRunRegistration {
            map: Arc::clone(&active_runs),
            run_id: req.run_id,
        }
    });

    notify_supervisor_run_started(
        &supervisor,
        req.run_id,
        raw_pgid,
        Some(raw_pgid),
        Vec::new(),
    )
    .await;

    let (pty_read, mut pty_write) = pty.into_split();
    let (tx, mut rx) = mpsc::channel::<RunLoopMessage>(OUTPUT_CHANNEL_CAPACITY);
    let oom_task = spawn_oom_pump(&supervisor, req.run_id, tx.clone());

    let stdin_task = tokio::spawn({
        let err_tx = tx.downgrade();
        async move {
            loop {
                match stdin.next_chunk().await {
                    Ok(Some(chunk)) => {
                        if pty_write.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        if let Some(strong_tx) = err_tx.upgrade() {
                            let _ = strong_tx.send(RunLoopMessage::StdinError(err)).await;
                        }
                        break;
                    }
                }
            }
        }
    });

    let read_task = tokio::spawn(pump_pty_output(pty_read, tx));

    let mut stream_broken = false;
    let mut stdin_error: Option<ProtocolError> = None;
    let mut child_status: Option<io::Result<std::process::ExitStatus>> = None;
    let mut live_oom_events: Vec<OomEvent> = Vec::new();

    loop {
        if child_status.is_none() {
            tokio::select! {
                status = child.wait() => {
                    pg_guard.mark_exited();
                    direct_child_guard.mark_reaped();
                    reap_exited_pgid_descendants(pg_guard.pgid(), &live_direct_child_pids);
                    child_status = Some(status);
                }
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(RunLoopMessage::Stdout(bytes)) => {
                            if responder.send_stdout(&bytes).await.is_err() {
                                stream_broken = true;
                                break;
                            }
                        }
                        Some(RunLoopMessage::Stderr(bytes)) => {
                            if responder.send_stderr(&bytes).await.is_err() {
                                stream_broken = true;
                                break;
                            }
                        }
                        Some(RunLoopMessage::Oom(ev)) => {
                            if responder.send_oom_event(&ev).await.is_err() {
                                stream_broken = true;
                                break;
                            }
                            live_oom_events.push(ev);
                        }
                        Some(RunLoopMessage::StdinError(err)) => {
                            stdin_error = Some(err);
                            break;
                        }
                        None => {
                            let status = child.wait().await;
                            pg_guard.mark_exited();
                            direct_child_guard.mark_reaped();
                            reap_exited_pgid_descendants(pg_guard.pgid(), &live_direct_child_pids);
                            child_status = Some(status);
                            break;
                        }
                    }
                }
            }
        } else {
            match tokio::time::timeout(PTY_POST_EXIT_DRAIN_IDLE, rx.recv()).await {
                Ok(Some(RunLoopMessage::Stdout(bytes))) => {
                    if responder.send_stdout(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                Ok(Some(RunLoopMessage::Stderr(bytes))) => {
                    if responder.send_stderr(&bytes).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                }
                Ok(Some(RunLoopMessage::Oom(ev))) => {
                    if responder.send_oom_event(&ev).await.is_err() {
                        stream_broken = true;
                        break;
                    }
                    live_oom_events.push(ev);
                }
                Ok(Some(RunLoopMessage::StdinError(err))) => {
                    stdin_error = Some(err);
                    break;
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    if let Some(task) = oom_task {
        task.abort();
    }
    stdin_task.abort();
    read_task.abort();

    let sup_oom = notify_supervisor_run_finished(&supervisor, req.run_id).await;

    if let Some(err) = stdin_error {
        let _ = telemetry.finish().await;
        let _ = responder.fail(err.to_error_frame()).await;
        return;
    }

    if stream_broken {
        let _ = telemetry.finish().await;
        return;
    }

    let status_res = match child_status {
        Some(res) => res,
        None => {
            let res = child.wait().await;
            pg_guard.mark_exited();
            direct_child_guard.mark_reaped();
            res
        }
    };
    reap_exited_pgid_descendants(pg_guard.pgid(), &live_direct_child_pids);

    match status_res {
        Ok(status) => {
            let (peak_memory_bytes, cpu_ms) = telemetry.finish().await;
            let oom_events = merge_oom_events(live_oom_events, sup_oom);
            let complete =
                exit_status_to_run_complete(status, peak_memory_bytes, cpu_ms, oom_events);
            let _ = responder.finish(complete).await;
        }
        Err(err) => {
            let _ = telemetry.finish().await;
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed waiting on `{program}`: {err}"),
                ))
                .await;
        }
    }
}

fn spawn_error_frame(program: &str, err: &io::Error) -> ErrorFrame {
    let code = match err.kind() {
        io::ErrorKind::NotFound => ErrorCode::CommandNotFound,
        io::ErrorKind::PermissionDenied => ErrorCode::CommandNotExecutable,
        _ => ErrorCode::Internal,
    };
    ErrorFrame::new(code, format!("failed to spawn `{program}`: {err}"))
}

fn pty_spawn_to_io_error(err: pty_process::Error) -> io::Error {
    match err {
        pty_process::Error::Io(io_err) => io_err,
        other => io::Error::other(other.to_string()),
    }
}

async fn pump_output<R, F>(mut reader: R, tx: mpsc::Sender<RunLoopMessage>, wrap: F)
where
    R: AsyncRead + Unpin,
    F: Fn(Vec<u8>) -> RunLoopMessage,
{
    let mut buf = vec![0u8; OUTPUT_READ_BUF_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(wrap(buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn pump_pty_output<R>(mut reader: R, tx: mpsc::Sender<RunLoopMessage>)
where
    R: AsyncRead + Unpin,
{
    let eio = Errno::IO.raw_os_error();
    let mut buf = vec![0u8; OUTPUT_READ_BUF_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if tx
                    .send(RunLoopMessage::Stdout(buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(err) if err.raw_os_error() == Some(eio) => break,
            Err(_) => break,
        }
    }
}

fn exit_status_to_run_complete(
    status: std::process::ExitStatus,
    peak_memory_bytes: Option<u64>,
    cpu_ms: Option<u64>,
    oom_events: Vec<OomEvent>,
) -> RunComplete {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return RunComplete {
                exit_code: 128 + sig,
                signal: Some(sig),
                peak_memory_bytes,
                cpu_ms,
                oom_events,
            };
        }
    }
    RunComplete {
        exit_code: status.code().unwrap_or(1),
        signal: None,
        peak_memory_bytes,
        cpu_ms,
        oom_events,
    }
}
