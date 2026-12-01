use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use offrig_protocol::{
    ErrorCode, ErrorFrame, MemoryGuardConfig, OomEvent, RuntimePolicy, SecretScanRequest,
};
use rustix::fs::{FlockOperation, Gid, Uid, chown, flock};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, kill_process, wait};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::memory_guard::{LinuxMemoryPlatform, MemoryGuard, MemoryGuardContext};
use crate::secret_scan::{SecretRegistry, SecretScanOptions, run_secret_scan};
use crate::supervisor_ipc::{
    SUPERVISOR_LOCK_NAME, SUPERVISOR_SOCK_NAME, SupervisorEnvelope, SupervisorFrame,
    SupervisorPush, SupervisorRequest, SupervisorResponse, SyncIpcError, create_started_marker,
    discover_supervisor_socket, probe_supervisor_sync, read_ipc_frame, resolve_runtime_dir,
    send_supervisor_request_sync, write_ipc_frame,
};

pub(crate) const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";
pub(crate) const DEFAULT_DIND_PIDFILE: &str = "/var/run/docker.pid";
pub(crate) const DEFAULT_DIND_LOG: &str = "/var/log/offrig-dockerd.log";
pub(crate) const DEFAULT_DIND_READY: &str = "/run/offrig/dind.ready";
pub(crate) const DEFAULT_DIND_FAILED: &str = "/run/offrig/dind.failed";
pub(crate) const DEFAULT_HOST_DOCKER_READY: &str = "/run/offrig/host-docker.ready";
pub(crate) const DEFAULT_HOST_DOCKER_FAILED: &str = "/run/offrig/host-docker.failed";

const DIND_BOOT_TIMEOUT: Duration = Duration::from_secs(120);
const DIND_RESTART_WINDOW: Duration = Duration::from_secs(60);
const DIND_MAX_RESTARTS_IN_WINDOW: usize = 3;
const DIND_SHUTDOWN_GRACE: Duration = Duration::from_secs(8);
const MEMORY_GUARD_INTERVAL: Duration = Duration::from_millis(250);
const OOM_BUFFER_MAX: usize = 256;
const HOLD_CAP_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
const ENV_SUPERVISOR_MINUTE_MS: &str = "OFFRIG_SUPERVISOR_MINUTE_MS";

/// Operating mode for `offrigd supervisor` (`ADR-0008`, `ADR-0012`, `ADR-0014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupervisorMode {
    Basic,
    Dind {
        listen_socket: PathBuf,
        ready_file: PathBuf,
        failed_file: PathBuf,
        socket_user: Option<String>,
    },
    HostDocker {
        upstream_socket: PathBuf,
        listen_socket: PathBuf,
        ready_file: PathBuf,
        failed_file: PathBuf,
        socket_user: Option<String>,
    },
}

/// Full startup configuration for `offrigd supervisor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SupervisorConfig {
    pub mode: SupervisorMode,
    pub background: bool,
    pub runtime_dir: Option<PathBuf>,
    pub scan_root: PathBuf,
    pub socket_user: Option<String>,
    pub initial_policy: RuntimePolicy,
}

/// 3-state autonomous lifecycle state machine (`ADR-0006`, `ADR-0014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecyclePhase {
    Idle { since: Instant },
    RunHeld,
    TunnelHeld { since: Instant },
}

/// Action emitted by [`LifecycleTracker::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleAction {
    None,
    IdleSelfStop,
    HoldCapExpired {
        hold_cap_minutes: u64,
        shutdown_after_grace: bool,
    },
}

/// Pure, clock-injected 3-state lifecycle tracker for `Idle` / `RunHeld` / `TunnelHeld`.
#[derive(Debug, Clone)]
pub(crate) struct LifecycleTracker {
    phase: LifecyclePhase,
    phase_since: Instant,
    background: bool,
    minute_unit: Duration,
    hold_cap_fired_for_phase: bool,
}

impl LifecycleTracker {
    pub(crate) fn new(now: Instant, background: bool, minute_unit: Duration) -> Self {
        Self {
            phase: LifecyclePhase::Idle { since: now },
            phase_since: now,
            background,
            minute_unit,
            hold_cap_fired_for_phase: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn phase(&self) -> LifecyclePhase {
        self.phase
    }

    pub(crate) fn status_snapshot(&self, now: Instant) -> (&'static str, u64) {
        let name = match self.phase {
            LifecyclePhase::Idle { .. } => "idle",
            LifecyclePhase::RunHeld => "run_held",
            LifecyclePhase::TunnelHeld { .. } => "tunnel_held",
        };
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.phase_since).as_millis())
            .unwrap_or(u64::MAX);
        (name, elapsed_ms)
    }

    /// Recompute phase whenever active Run count or total tunnel count changes.
    ///
    /// Note: warm idle `yamux` connections (0 Runs, 0 tunnels) keep `Idle` without resetting
    /// the idle clock; `RunHeld -> TunnelHeld` starts a fresh **Hold cap** clock.
    pub(crate) fn update_counts(&mut self, now: Instant, active_runs: usize, total_tunnels: u64) {
        let next = if active_runs > 0 {
            if !matches!(self.phase, LifecyclePhase::RunHeld) {
                self.phase_since = now;
            }
            LifecyclePhase::RunHeld
        } else if total_tunnels > 0 {
            match self.phase {
                LifecyclePhase::TunnelHeld { since } => LifecyclePhase::TunnelHeld { since },
                LifecyclePhase::Idle { .. } | LifecyclePhase::RunHeld => {
                    self.hold_cap_fired_for_phase = false;
                    self.phase_since = now;
                    LifecyclePhase::TunnelHeld { since: now }
                }
            }
        } else {
            match self.phase {
                LifecyclePhase::Idle { since } => LifecyclePhase::Idle { since },
                LifecyclePhase::RunHeld | LifecyclePhase::TunnelHeld { .. } => {
                    self.hold_cap_fired_for_phase = false;
                    self.phase_since = now;
                    LifecyclePhase::Idle { since: now }
                }
            }
        };
        self.phase = next;
    }

    /// Evaluate whether the current idle timer or **Hold cap** has expired.
    pub(crate) fn evaluate(&mut self, now: Instant, policy: &RuntimePolicy) -> LifecycleAction {
        match self.phase {
            LifecyclePhase::RunHeld => LifecycleAction::None,
            LifecyclePhase::Idle { since } => {
                if self.background || policy.idle_minutes == 0 {
                    return LifecycleAction::None;
                }
                let limit = self
                    .minute_unit
                    .saturating_mul(u32::try_from(policy.idle_minutes).unwrap_or(u32::MAX));
                if now.duration_since(since) >= limit {
                    LifecycleAction::IdleSelfStop
                } else {
                    LifecycleAction::None
                }
            }
            LifecyclePhase::TunnelHeld { since } => {
                if self.hold_cap_fired_for_phase {
                    return LifecycleAction::None;
                }
                let effective_mins = if policy.hold_cap_minutes == 0 {
                    policy.idle_minutes
                } else {
                    policy.hold_cap_minutes
                };
                if effective_mins == 0 {
                    return LifecycleAction::None;
                }
                let limit = self
                    .minute_unit
                    .saturating_mul(u32::try_from(effective_mins).unwrap_or(u32::MAX));
                if now.duration_since(since) >= limit {
                    self.hold_cap_fired_for_phase = true;
                    LifecycleAction::HoldCapExpired {
                        hold_cap_minutes: effective_mins,
                        shutdown_after_grace: !self.background,
                    }
                } else {
                    LifecycleAction::None
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveRunMeta {
    pgid: u32,
    sid: Option<u32>,
    started_at: Instant,
}

#[derive(Debug, Clone)]
enum SupervisorBroadcast {
    OomEvent {
        target_conn_id: Option<u64>,
        event: OomEvent,
    },
    HoldCapExpired {
        hold_cap_minutes: u64,
    },
}

#[derive(Debug, Clone, Default)]
struct WorkerLease {
    worker_pid: Option<u32>,
    forward_tunnels: u32,
    reverse_tunnels: u32,
}

struct SharedState {
    policy: RuntimePolicy,
    lifecycle: LifecycleTracker,
    workers: HashMap<u64, WorkerLease>,
    /// Keyed by `(worker_conn_id, run_id)` so concurrent `--no-daemon` workers starting at
    /// `run_id = 1` never overwrite each other's active Run metadata (`ADR-0014`).
    active_runs: HashMap<(u64, u64), ActiveRunMeta>,
    /// RAM-only flag set once any Run starts during this Sandbox boot (`ADR-0017`).
    had_run_since_boot: bool,
    secrets: SecretRegistry,
    oom_buffer: VecDeque<(Instant, Option<u64>, OomEvent)>,
    dockerd_pid: Option<u32>,
    dind_ready: bool,
    dind_failed: Option<String>,
    runtime_dir: PathBuf,
    scan_root: PathBuf,
    started_ctime: (i64, i64),
    started_marker_ns: u64,
}

impl SharedState {
    fn recompute_lifecycle(&mut self, now: Instant) {
        let active_runs = self.active_runs.len();
        let total_tunnels: u64 = self
            .workers
            .values()
            .map(|w| u64::from(w.forward_tunnels) + u64::from(w.reverse_tunnels))
            .sum();
        self.lifecycle
            .update_counts(now, active_runs, total_tunnels);
    }

    fn memory_guard_context(&self) -> MemoryGuardContext {
        let mut protected_pids = HashSet::new();
        protected_pids.insert(std::process::id());
        for w in self.workers.values() {
            if let Some(pid) = w.worker_pid {
                protected_pids.insert(pid);
            }
        }
        let mut active_run_pgids = HashMap::new();
        let mut active_run_sids = HashMap::new();
        for (&(conn_id, run_id), meta) in &self.active_runs {
            active_run_pgids.insert(meta.pgid, (conn_id, run_id));
            if let Some(sid) = meta.sid {
                active_run_sids.insert(sid, (conn_id, run_id));
            }
        }
        MemoryGuardContext {
            config: self.policy.memory_guard.clone(),
            protected_pids,
            active_run_pgids,
            active_run_sids,
            dockerd_pid: self.dockerd_pid,
        }
    }

    fn record_oom_event(&mut self, now: Instant, target_conn_id: Option<u64>, ev: OomEvent) {
        if self.oom_buffer.len() >= OOM_BUFFER_MAX {
            self.oom_buffer.pop_front();
        }
        self.oom_buffer.push_back((now, target_conn_id, ev));
    }

    fn collect_run_oom_events(
        &self,
        conn_id: u64,
        run_id: u64,
        started_at: Instant,
    ) -> Vec<OomEvent> {
        self.oom_buffer
            .iter()
            .filter(|(ts, target_cid, ev)| {
                (*target_cid == Some(conn_id) && ev.run_id == Some(run_id))
                    || (target_cid.is_none() && ev.run_id.is_none() && *ts >= started_at)
            })
            .map(|(_, _, ev)| ev.clone())
            .collect()
    }
}

struct WorkerConnGuard {
    conn_id: u64,
    state: Arc<StdMutex<SharedState>>,
}

impl Drop for WorkerConnGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.workers.remove(&self.conn_id);
            st.active_runs.retain(|(cid, _), _| *cid != self.conn_id);
            st.recompute_lifecycle(Instant::now());
        }
    }
}

/// Unified resident `offrigd supervisor` across `local`, `ssh`, and `daytona` (`ADR-0014`).
pub(crate) fn run_supervisor(config: SupervisorConfig) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("offrigd supervisor: failed to start runtime: {err}");
            return ExitCode::from(1);
        }
    };

    rt.block_on(run_supervisor_async(config))
}

async fn run_supervisor_async(config: SupervisorConfig) -> ExitCode {
    let (mut sigchld, mut sigterm, mut sigint) = match install_signals() {
        Ok(s) => s,
        Err(code) => return code,
    };

    let runtime_dir = match resolve_runtime_dir(config.runtime_dir.clone()) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("offrigd supervisor: {err}");
            return ExitCode::from(1);
        }
    };

    let _lock_file = match acquire_supervisor_lock(&runtime_dir) {
        Ok(Some(file)) => file,
        Ok(None) => {
            // Another live supervisor already owns this runtime_dir.
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("offrigd supervisor: {err}");
            return ExitCode::from(1);
        }
    };

    let sock_path = runtime_dir.join(SUPERVISOR_SOCK_NAME);
    let _ = fs::remove_file(&sock_path);

    let (started_ctime, started_marker_ns) = match create_started_marker(&runtime_dir) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("offrigd supervisor: {err}");
            return ExitCode::from(1);
        }
    };
    // Sleep 20 ms so any file created after supervisor startup strictly satisfies `ctime > started`.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let supervisor_listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "offrigd supervisor: failed binding `{}`: {err}",
                sock_path.display()
            );
            return ExitCode::from(1);
        }
    };
    if let Err(err) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
        eprintln!(
            "offrigd supervisor: failed chmod 0600 on `{}`: {err}",
            sock_path.display()
        );
        let _ = fs::remove_file(&sock_path);
        return ExitCode::from(1);
    }

    let effective_socket_user = config.socket_user.as_deref().or(match &config.mode {
        SupervisorMode::Dind { socket_user, .. }
        | SupervisorMode::HostDocker { socket_user, .. } => socket_user.as_deref(),
        SupervisorMode::Basic => None,
    });
    let mut allowed_peer_uid: Option<u32> = None;
    if let Some(spec) = effective_socket_user
        && !spec.trim().is_empty()
    {
        match resolve_socket_owner(spec) {
            Ok((uid, gid)) => {
                allowed_peer_uid = Some(uid);
                let _ = chown(
                    &sock_path,
                    Some(Uid::from_raw(uid)),
                    Some(Gid::from_raw(gid)),
                );
            }
            Err(err) => {
                eprintln!("offrigd supervisor: warning resolving `--socket-user`: {err}");
            }
        }
    }

    let minute_ms = std::env::var(ENV_SUPERVISOR_MINUTE_MS)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(60_000);
    let now = Instant::now();
    let state = Arc::new(StdMutex::new(SharedState {
        policy: config.initial_policy.clone(),
        lifecycle: LifecycleTracker::new(now, config.background, Duration::from_millis(minute_ms)),
        workers: HashMap::new(),
        active_runs: HashMap::new(),
        had_run_since_boot: false,
        secrets: SecretRegistry::new(),
        oom_buffer: VecDeque::new(),
        dockerd_pid: None,
        dind_ready: false,
        dind_failed: None,
        runtime_dir: runtime_dir.clone(),
        scan_root: config.scan_root.clone(),
        started_ctime,
        started_marker_ns,
    }));

    let (push_tx, _) = broadcast::channel::<SupervisorBroadcast>(128);
    let shutdown_notify = Arc::new(Notify::new());

    // Spawn supervisor.sock IPC accept loop.
    let ipc_task = tokio::spawn(run_supervisor_ipc_loop(
        supervisor_listener,
        Arc::clone(&state),
        push_tx.clone(),
        allowed_peer_uid,
    ));

    // Spawn 250 ms cgroup v2 / `/proc/meminfo` memory guard + lifecycle monitor loop.
    let guard_task = tokio::spawn(run_guard_and_lifecycle_loop(
        Arc::clone(&state),
        push_tx.clone(),
        Arc::clone(&shutdown_notify),
    ));

    // Run mode-specific nested Docker or basic signal loop until SIGTERM/SIGINT or autonomous stop.
    let exit_code = match &config.mode {
        SupervisorMode::Basic => {
            run_basic_loop(&mut sigchld, &mut sigterm, &mut sigint, &shutdown_notify).await
        }
        SupervisorMode::HostDocker {
            upstream_socket,
            listen_socket,
            ready_file,
            failed_file,
            socket_user,
        } => {
            run_host_docker_loop(
                upstream_socket,
                listen_socket,
                ready_file,
                failed_file,
                socket_user.as_deref(),
                &state,
                &mut sigchld,
                &mut sigterm,
                &mut sigint,
                &shutdown_notify,
            )
            .await
        }
        SupervisorMode::Dind {
            listen_socket,
            ready_file,
            failed_file,
            socket_user,
        } => {
            run_dind_loop(
                listen_socket,
                ready_file,
                failed_file,
                socket_user.as_deref(),
                &state,
                &mut sigchld,
                &mut sigterm,
                &mut sigint,
                &shutdown_notify,
            )
            .await
        }
    };

    guard_task.abort();
    ipc_task.abort();
    let _ = fs::remove_file(&sock_path);
    reap_zombies();
    exit_code
}

fn acquire_supervisor_lock(runtime_dir: &Path) -> Result<Option<File>, String> {
    let lock_path = runtime_dir.join(SUPERVISOR_LOCK_NAME);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("failed opening `{}`: {err}", lock_path.display()))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(err) => Err(format!("failed locking `{}`: {err}", lock_path.display())),
    }
}

async fn run_supervisor_ipc_loop(
    listener: UnixListener,
    state: Arc<StdMutex<SharedState>>,
    push_tx: broadcast::Sender<SupervisorBroadcast>,
    allowed_peer_uid: Option<u32>,
) {
    let my_euid = rustix::process::geteuid().as_raw();
    let mut next_conn_id = 1u64;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        let peer_uid = cred.uid();
        let authorized = peer_uid == 0 || peer_uid == my_euid || Some(peer_uid) == allowed_peer_uid;
        if !authorized {
            continue;
        }
        let conn_id = next_conn_id;
        next_conn_id = next_conn_id.wrapping_add(1);
        let state = Arc::clone(&state);
        let push_rx = push_tx.subscribe();
        tokio::spawn(handle_supervisor_connection(
            stream, conn_id, state, push_rx,
        ));
    }
}

async fn handle_supervisor_connection(
    stream: UnixStream,
    conn_id: u64,
    state: Arc<StdMutex<SharedState>>,
    mut push_rx: broadcast::Receiver<SupervisorBroadcast>,
) {
    let _guard = WorkerConnGuard {
        conn_id,
        state: Arc::clone(&state),
    };
    let (mut reader, mut writer) = stream.into_split();
    let (frame_tx, mut frame_rx) = mpsc::channel::<SupervisorFrame>(128);

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if write_ipc_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let push_writer = frame_tx.clone();
    let push_task = tokio::spawn(async move {
        loop {
            match push_rx.recv().await {
                Ok(SupervisorBroadcast::OomEvent {
                    target_conn_id,
                    event,
                }) => {
                    if target_conn_id.is_some_and(|cid| cid != conn_id) {
                        continue;
                    }
                    if push_writer
                        .send(SupervisorFrame::Push(SupervisorPush::OomEvent(event)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(SupervisorBroadcast::HoldCapExpired { hold_cap_minutes }) => {
                    if push_writer
                        .send(SupervisorFrame::Push(SupervisorPush::HoldCapExpired {
                            hold_cap_minutes,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    while let Ok(Some(env)) = read_ipc_frame::<_, SupervisorEnvelope>(&mut reader).await {
        let resp = dispatch_supervisor_request(conn_id, env.req, &state).await;
        if frame_tx
            .send(SupervisorFrame::Response { id: env.id, resp })
            .await
            .is_err()
        {
            break;
        }
    }

    push_task.abort();
    drop(frame_tx);
    let _ = writer_task.await;
}

async fn dispatch_supervisor_request(
    conn_id: u64,
    req: SupervisorRequest,
    state: &Arc<StdMutex<SharedState>>,
) -> SupervisorResponse {
    match req {
        SupervisorRequest::Ping { .. } => {
            let st = state.lock().unwrap();
            let now = Instant::now();
            let (lifecycle_state, phase_elapsed_ms) = st.lifecycle.status_snapshot(now);
            let forward_tunnels: u64 = st
                .workers
                .values()
                .map(|w| u64::from(w.forward_tunnels))
                .sum();
            let reverse_tunnels: u64 = st
                .workers
                .values()
                .map(|w| u64::from(w.reverse_tunnels))
                .sum();
            SupervisorResponse::Pong {
                pid: std::process::id(),
                started_marker_ns: st.started_marker_ns,
                dind_ready: st.dind_ready,
                dind_failed: st.dind_failed.clone(),
                runtime_dir: st.runtime_dir.to_string_lossy().into_owned(),
                lifecycle_state: lifecycle_state.to_string(),
                phase_elapsed_ms,
                active_runs: u64::try_from(st.active_runs.len()).unwrap_or(u64::MAX),
                forward_tunnels,
                reverse_tunnels,
                had_run_since_boot: st.had_run_since_boot,
                idle_minutes: st.policy.idle_minutes,
                hold_cap_minutes: st.policy.hold_cap_minutes,
            }
        }
        SupervisorRequest::WorkerHello { worker_pid } => {
            let mut st = state.lock().unwrap();
            let entry = st.workers.entry(conn_id).or_default();
            entry.worker_pid = Some(worker_pid);
            SupervisorResponse::Ok
        }
        SupervisorRequest::RunStarted {
            run_id,
            pgid,
            sid,
            secrets,
        } => {
            let mut st = state.lock().unwrap();
            let now = Instant::now();
            st.had_run_since_boot = true;
            for (k, v) in secrets {
                st.secrets.register(k, v);
            }
            st.workers.entry(conn_id).or_default();
            st.active_runs.insert(
                (conn_id, run_id),
                ActiveRunMeta {
                    pgid,
                    sid,
                    started_at: now,
                },
            );
            st.recompute_lifecycle(now);
            SupervisorResponse::Ok
        }
        SupervisorRequest::RunFinished { run_id } => {
            let mut st = state.lock().unwrap();
            let now = Instant::now();
            let oom_events = if let Some(meta) = st.active_runs.remove(&(conn_id, run_id)) {
                st.collect_run_oom_events(conn_id, run_id, meta.started_at)
            } else {
                Vec::new()
            };
            st.recompute_lifecycle(now);
            SupervisorResponse::RunFinished { oom_events }
        }
        SupervisorRequest::RegisterSecret { name, value } => {
            let mut st = state.lock().unwrap();
            st.secrets.register(name, value);
            SupervisorResponse::Ok
        }
        SupervisorRequest::SetTunnelHold {
            forward_count,
            reverse_count,
        } => {
            let mut st = state.lock().unwrap();
            let now = Instant::now();
            let entry = st.workers.entry(conn_id).or_default();
            entry.forward_tunnels = forward_count;
            entry.reverse_tunnels = reverse_count;
            st.recompute_lifecycle(now);
            SupervisorResponse::Ok
        }
        SupervisorRequest::ConfigureRuntime(policy) => {
            let mut st = state.lock().unwrap();
            st.policy = policy;
            SupervisorResponse::Ok
        }
        SupervisorRequest::SecretScan(scan_req) => {
            handle_supervisor_secret_scan(scan_req, state).await
        }
    }
}

async fn handle_supervisor_secret_scan(
    req: SecretScanRequest,
    state: &Arc<StdMutex<SharedState>>,
) -> SupervisorResponse {
    let (effective, opts) = {
        let st = state.lock().unwrap();
        let effective = st.secrets.effective_map(&req.extra_secrets);
        let full_scan = st.secrets.needs_full_scan(req.force_full_scan, &effective);
        let opts = SecretScanOptions::from_env(
            st.scan_root.clone(),
            Some(st.runtime_dir.clone()),
            Some(st.started_ctime),
            full_scan,
        );
        (effective, opts)
    };

    let effective_for_scan = effective.clone();
    let scan_res =
        tokio::task::spawn_blocking(move || run_secret_scan(&effective_for_scan, &opts)).await;

    match scan_res {
        Ok(Ok(resp)) => {
            if resp.matches.is_empty() {
                let mut st = state.lock().unwrap();
                st.secrets.mark_clean(effective);
            }
            SupervisorResponse::SecretScan(resp)
        }
        Ok(Err(err)) => SupervisorResponse::Error(err),
        Err(err) => SupervisorResponse::Error(ErrorFrame::new(
            ErrorCode::Internal,
            format!("secret scan task failed: {err}"),
        )),
    }
}

async fn run_guard_and_lifecycle_loop(
    state: Arc<StdMutex<SharedState>>,
    push_tx: broadcast::Sender<SupervisorBroadcast>,
    shutdown_notify: Arc<Notify>,
) {
    let platform = LinuxMemoryPlatform::default_linux();
    let mut guard = MemoryGuard::new();
    let mut tick = tokio::time::interval(MEMORY_GUARD_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pending_shutdown_at: Option<Instant> = None;

    loop {
        tick.tick().await;
        let now = Instant::now();

        if let Some(deadline) = pending_shutdown_at {
            if now >= deadline {
                shutdown_notify.notify_waiters();
                break;
            }
            continue;
        }

        // 1. Evaluate memory guard outside the state lock (filesystem reads happen here).
        let ctx = { state.lock().unwrap().memory_guard_context() };
        let oom_events = guard.step(now, &platform, &ctx);
        if !oom_events.is_empty() {
            let mut st = state.lock().unwrap();
            for attr in oom_events {
                st.record_oom_event(now, attr.worker_conn_id, attr.event.clone());
                let _ = push_tx.send(SupervisorBroadcast::OomEvent {
                    target_conn_id: attr.worker_conn_id,
                    event: attr.event,
                });
            }
        }

        // 2. Evaluate autonomous Idle self-stop / Hold cap lifecycle.
        let action = {
            let mut st = state.lock().unwrap();
            let policy = st.policy.clone();
            st.lifecycle.evaluate(now, &policy)
        };
        match action {
            LifecycleAction::None => {}
            LifecycleAction::IdleSelfStop => {
                shutdown_notify.notify_waiters();
                break;
            }
            LifecycleAction::HoldCapExpired {
                hold_cap_minutes,
                shutdown_after_grace,
            } => {
                let _ = push_tx.send(SupervisorBroadcast::HoldCapExpired { hold_cap_minutes });
                if shutdown_after_grace {
                    pending_shutdown_at = Some(now + HOLD_CAP_SHUTDOWN_GRACE);
                }
            }
        }
    }
}

async fn run_basic_loop(
    sigchld: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    shutdown_notify: &Notify,
) -> ExitCode {
    reap_zombies();
    loop {
        tokio::select! {
            _ = sigchld.recv() => {
                reap_zombies();
            }
            _ = sigterm.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = sigint.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = shutdown_notify.notified() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_host_docker_loop(
    upstream_socket: &Path,
    listen_socket: &Path,
    ready_file: &Path,
    failed_file: &Path,
    socket_user: Option<&str>,
    state: &Arc<StdMutex<SharedState>>,
    sigchld: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    shutdown_notify: &Notify,
) -> ExitCode {
    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(failed_file);
    let _ = fs::remove_file(listen_socket);
    ensure_parent_dir(ready_file);
    ensure_parent_dir(failed_file);
    ensure_parent_dir(listen_socket);

    if let Err(err) = UnixStream::connect(upstream_socket).await {
        let msg = format!(
            "failed connecting to upstream host Docker socket `{}`: {err}",
            upstream_socket.display()
        );
        state.lock().unwrap().dind_failed = Some(msg.clone());
        write_marker_file(failed_file, &format!("{msg}\n"));
        return run_basic_loop(sigchld, sigterm, sigint, shutdown_notify).await;
    }

    let listener = match UnixListener::bind(listen_socket) {
        Ok(l) => l,
        Err(err) => {
            let msg = format!(
                "failed binding host-docker proxy socket `{}`: {err}",
                listen_socket.display()
            );
            state.lock().unwrap().dind_failed = Some(msg.clone());
            write_marker_file(failed_file, &format!("{msg}\n"));
            return run_basic_loop(sigchld, sigterm, sigint, shutdown_notify).await;
        }
    };

    if let Err(err) = apply_socket_ownership_and_mode(listen_socket, socket_user) {
        let _ = fs::remove_file(listen_socket);
        state.lock().unwrap().dind_failed = Some(err.clone());
        write_marker_file(failed_file, &format!("{err}\n"));
        return run_basic_loop(sigchld, sigterm, sigint, shutdown_notify).await;
    }

    state.lock().unwrap().dind_ready = true;
    write_marker_file(ready_file, "ready\n");
    reap_zombies();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((mut client, _)) = accepted {
                    let upstream_path = upstream_socket.to_path_buf();
                    tokio::spawn(async move {
                        if let Ok(mut upstream) = UnixStream::connect(&upstream_path).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    });
                }
            }
            _ = sigchld.recv() => {
                reap_zombies();
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sigint.recv() => {
                break;
            }
            _ = shutdown_notify.notified() => {
                break;
            }
        }
    }

    let _ = fs::remove_file(listen_socket);
    let _ = fs::remove_file(ready_file);
    reap_zombies();
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
async fn run_dind_loop(
    listen_socket: &Path,
    ready_file: &Path,
    failed_file: &Path,
    socket_user: Option<&str>,
    state: &Arc<StdMutex<SharedState>>,
    sigchld: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    shutdown_notify: &Notify,
) -> ExitCode {
    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(failed_file);
    let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
    let _ = fs::remove_file(listen_socket);
    ensure_parent_dir(ready_file);
    ensure_parent_dir(failed_file);
    ensure_parent_dir(listen_socket);
    ensure_parent_dir(Path::new(DEFAULT_DIND_LOG));

    prepare_cgroup_v2_for_dind();

    let mut dockerd_pid: Option<u32> = match spawn_dockerd(listen_socket, true) {
        Ok(pid) => {
            state.lock().unwrap().dockerd_pid = Some(pid);
            Some(pid)
        }
        Err(err) => {
            let msg = format!("failed spawning dockerd: {err}");
            state.lock().unwrap().dind_failed = Some(msg.clone());
            write_marker_file(failed_file, &format!("{msg}\n"));
            return run_basic_loop(sigchld, sigterm, sigint, shutdown_notify).await;
        }
    };

    let boot_deadline = Instant::now() + DIND_BOOT_TIMEOUT;
    let mut ping_tick = tokio::time::interval(Duration::from_millis(100));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut initial_ready = false;

    loop {
        tokio::select! {
            _ = ping_tick.tick() => {
                if docker_unix_ping(listen_socket).await {
                    if let Err(err) = apply_socket_ownership_and_mode(listen_socket, socket_user) {
                        state.lock().unwrap().dind_failed = Some(err.clone());
                        write_marker_file(failed_file, &format!("{err}\n"));
                    } else {
                        state.lock().unwrap().dind_ready = true;
                        write_marker_file(ready_file, "ready\n");
                        initial_ready = true;
                    }
                    break;
                }
                if Instant::now() >= boot_deadline {
                    let tail = read_file_tail(Path::new(DEFAULT_DIND_LOG), 2048);
                    let msg = format!(
                        "dind_boot_timeout exceeded after {}s waiting for dockerd at `{}` \
                         (inspect `{DEFAULT_DIND_LOG}` inside the Sandbox)\n{tail}",
                        DIND_BOOT_TIMEOUT.as_secs(),
                        listen_socket.display()
                    );
                    state.lock().unwrap().dind_failed = Some(msg.clone());
                    write_marker_file(failed_file, &msg);
                    break;
                }
            }
            _ = sigchld.recv() => {
                let exited = reap_zombies_with_pids();
                if let Some(dpid) = dockerd_pid
                    && exited.iter().any(|(pid, _)| *pid == dpid)
                {
                    dockerd_pid = None;
                    state.lock().unwrap().dockerd_pid = None;
                    let tail = read_file_tail(Path::new(DEFAULT_DIND_LOG), 2048);
                    let msg = format!("dockerd exited before becoming ready:\n{tail}");
                    state.lock().unwrap().dind_failed = Some(msg.clone());
                    write_marker_file(failed_file, &msg);
                    break;
                }
            }
            _ = sigterm.recv() => {
                shutdown_dockerd(dockerd_pid).await;
                let _ = fs::remove_file(ready_file);
                return ExitCode::SUCCESS;
            }
            _ = sigint.recv() => {
                shutdown_dockerd(dockerd_pid).await;
                let _ = fs::remove_file(ready_file);
                return ExitCode::SUCCESS;
            }
            _ = shutdown_notify.notified() => {
                shutdown_dockerd(dockerd_pid).await;
                let _ = fs::remove_file(ready_file);
                return ExitCode::SUCCESS;
            }
        }
    }

    let mut restart_times: VecDeque<Instant> = VecDeque::new();
    let mut pending_restart: Option<Instant> = None;
    let mut wait_ping_after_restart = false;
    let mut monitor_tick = tokio::time::interval(Duration::from_millis(200));
    monitor_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = sigchld.recv() => {
                let exited = reap_zombies_with_pids();
                if let Some(dpid) = dockerd_pid
                    && exited.iter().any(|(pid, _)| *pid == dpid)
                {
                    dockerd_pid = None;
                    state.lock().unwrap().dockerd_pid = None;
                    wait_ping_after_restart = false;
                    if initial_ready {
                        let now = Instant::now();
                        while let Some(&front) = restart_times.front() {
                            if now.duration_since(front) > DIND_RESTART_WINDOW {
                                restart_times.pop_front();
                            } else {
                                break;
                            }
                        }
                        if restart_times.len() < DIND_MAX_RESTARTS_IN_WINDOW {
                            let backoff_secs = 1u64 << restart_times.len();
                            restart_times.push_back(now);
                            pending_restart = Some(now + Duration::from_secs(backoff_secs));
                        } else if let Ok(mut log) = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(DEFAULT_DIND_LOG)
                        {
                            use std::io::Write;
                            let _ = writeln!(
                                log,
                                "offrigd supervisor: dind_restart_budget exceeded ({} restarts in {}s); halting automatic dockerd restarts (run `offrig sandbox reset` to recover)",
                                DIND_MAX_RESTARTS_IN_WINDOW,
                                DIND_RESTART_WINDOW.as_secs()
                            );
                        }
                    }
                }
            }
            _ = monitor_tick.tick() => {
                if let Some(when) = pending_restart
                    && Instant::now() >= when
                {
                    pending_restart = None;
                    let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
                    let _ = fs::remove_file(listen_socket);
                    if let Ok(pid) = spawn_dockerd(listen_socket, false) {
                        dockerd_pid = Some(pid);
                        state.lock().unwrap().dockerd_pid = Some(pid);
                        wait_ping_after_restart = true;
                    }
                }
                if wait_ping_after_restart && docker_unix_ping(listen_socket).await {
                    let _ = apply_socket_ownership_and_mode(listen_socket, socket_user);
                    wait_ping_after_restart = false;
                }
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sigint.recv() => {
                break;
            }
            _ = shutdown_notify.notified() => {
                break;
            }
        }
    }

    shutdown_dockerd(dockerd_pid).await;
    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(listen_socket);
    reap_zombies();
    ExitCode::SUCCESS
}

fn format_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_json_opt_string(opt: Option<&str>) -> String {
    match opt {
        Some(s) => format_json_string(s),
        None => "null".to_string(),
    }
}

/// Fast synchronous liveness and lifecycle probe
/// (`offrigd probe-supervisor --socket <path> [--require-dind] [--json] [--timeout-secs <n>]`).
///
/// Replaces `/proc/$pid` checks on Daytona/Cloudflare and `wait-ready` so stale runtime files
/// baked into **Saved Snapshots** can never cause PID-reuse false positives.
pub(crate) fn run_probe_supervisor(
    socket_path: &Path,
    require_dind: bool,
    json: bool,
    timeout_secs: u64,
) -> ExitCode {
    match probe_supervisor_sync(
        socket_path,
        require_dind,
        Duration::from_secs(timeout_secs.max(1)),
    ) {
        Ok(SupervisorResponse::Pong {
            pid,
            started_marker_ns,
            dind_ready,
            dind_failed,
            runtime_dir,
            lifecycle_state,
            phase_elapsed_ms,
            active_runs,
            forward_tunnels,
            reverse_tunnels,
            had_run_since_boot,
            idle_minutes,
            hold_cap_minutes,
        }) => {
            if json {
                let lc = if lifecycle_state.is_empty() {
                    "idle"
                } else {
                    lifecycle_state.as_str()
                };
                println!(
                    "{{\"pid\":{pid},\"started_marker_ns\":{started_marker_ns},\"dind_ready\":{dind_ready},\"dind_failed\":{},\"runtime_dir\":{},\"lifecycle_state\":{},\"phase_elapsed_ms\":{phase_elapsed_ms},\"active_runs\":{active_runs},\"forward_tunnels\":{forward_tunnels},\"reverse_tunnels\":{reverse_tunnels},\"had_run_since_boot\":{had_run_since_boot},\"idle_minutes\":{idle_minutes},\"hold_cap_minutes\":{hold_cap_minutes}}}",
                    format_json_opt_string(dind_failed.as_deref()),
                    format_json_string(&runtime_dir),
                    format_json_string(lc),
                );
            }
            if !require_dind {
                return ExitCode::SUCCESS;
            }
            if dind_ready {
                return ExitCode::SUCCESS;
            }
            if let Some(msg) = dind_failed {
                let trimmed = msg.trim();
                if !trimmed.is_empty() && !json {
                    eprintln!("{trimmed}");
                }
                return ExitCode::from(2);
            }
            ExitCode::from(1)
        }
        Ok(_) | Err(_) => ExitCode::from(1),
    }
}

/// Standalone pre-snapshot secret scan CLI wrapping `supervisor.sock` IPC
/// (`offrigd secret-scan --socket <path> [--force-full] [--timeout-secs <n>] [--json]`).
///
/// Exit codes (`ADR-0017`):
/// - `0`: clean (zero matches)
/// - `10`: leak detected (paths + secret names only; never secret values)
/// - `11`: scan or IPC timeout
/// - `1`: supervisor unreachable or internal error
pub(crate) fn run_secret_scan_cli(
    socket_path: &Path,
    force_full: bool,
    timeout_secs: u64,
    json: bool,
) -> ExitCode {
    let effective_timeout = timeout_secs.max(1);
    let req = SupervisorRequest::SecretScan(SecretScanRequest {
        force_full_scan: force_full,
        extra_secrets: Vec::new(),
    });
    match send_supervisor_request_sync(socket_path, req, Duration::from_secs(effective_timeout)) {
        Ok(SupervisorResponse::SecretScan(resp)) => {
            let clean = resp.matches.is_empty();
            if json {
                let mut matches_json = String::from("[");
                for (idx, m) in resp.matches.iter().enumerate() {
                    if idx > 0 {
                        matches_json.push(',');
                    }
                    matches_json.push_str("{\"path\":");
                    matches_json.push_str(&format_json_string(&m.path));
                    matches_json.push_str(",\"secret_name\":");
                    matches_json.push_str(&format_json_string(&m.secret_name));
                    matches_json.push('}');
                }
                matches_json.push(']');
                println!(
                    "{{\"clean\":{clean},\"matches\":{matches_json},\"files_scanned\":{},\"files_skipped_large\":{},\"full_scan\":{}}}",
                    resp.files_scanned, resp.files_skipped_large, resp.full_scan
                );
            } else if clean {
                println!(
                    "secret-scan clean ({} files scanned, full_scan={})",
                    resp.files_scanned, resp.full_scan
                );
            } else {
                for m in &resp.matches {
                    eprintln!("secret leak detected: {} ({})", m.path, m.secret_name);
                }
            }
            if clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(10)
            }
        }
        Ok(SupervisorResponse::Error(err)) if err.code == ErrorCode::LimitExceeded => {
            if json {
                println!(
                    "{{\"clean\":false,\"error\":\"timeout\",\"message\":{}}}",
                    format_json_string(&err.message)
                );
            } else {
                eprintln!("offrigd secret-scan: timeout: {}", err.message);
            }
            ExitCode::from(11)
        }
        Ok(SupervisorResponse::Error(err)) => {
            if json {
                println!(
                    "{{\"clean\":false,\"error\":\"supervisor_error\",\"message\":{}}}",
                    format_json_string(&err.message)
                );
            } else {
                eprintln!("offrigd secret-scan: {}", err.message);
            }
            ExitCode::from(1)
        }
        Ok(_) => {
            let msg = "unexpected supervisor response to secret-scan";
            if json {
                println!(
                    "{{\"clean\":false,\"error\":\"supervisor_error\",\"message\":{}}}",
                    format_json_string(msg)
                );
            } else {
                eprintln!("offrigd secret-scan: {msg}");
            }
            ExitCode::from(1)
        }
        Err(SyncIpcError::Timeout(msg)) => {
            if json {
                println!(
                    "{{\"clean\":false,\"error\":\"timeout\",\"message\":{}}}",
                    format_json_string(&msg)
                );
            } else {
                eprintln!("offrigd secret-scan: timeout: {msg}");
            }
            ExitCode::from(11)
        }
        Err(SyncIpcError::Other(msg)) => {
            if json {
                println!(
                    "{{\"clean\":false,\"error\":\"supervisor_error\",\"message\":{}}}",
                    format_json_string(&msg)
                );
            } else {
                eprintln!("offrigd secret-scan: {msg}");
            }
            ExitCode::from(1)
        }
    }
}

/// 1-RTT readiness helper (`offrigd wait-ready [--socket <p>] [--ready <p> --failed <p>] [--timeout-secs <n>]`).
pub(crate) fn run_wait_ready(
    ready: Option<&Path>,
    failed: Option<&Path>,
    socket: Option<&Path>,
    require_dind: bool,
    timeout_secs: u64,
) -> ExitCode {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        if let Some(sock) = socket {
            let resolved_sock = if sock == Path::new("auto") {
                discover_supervisor_socket(None, None)
            } else {
                Some(sock.to_path_buf())
            };
            if let Some(ref probe_path) = resolved_sock
                && let Ok(SupervisorResponse::Pong {
                    dind_ready,
                    dind_failed,
                    ..
                }) = probe_supervisor_sync(probe_path, require_dind, Duration::from_millis(500))
            {
                if !require_dind || dind_ready {
                    return ExitCode::SUCCESS;
                }
                if let Some(msg) = dind_failed {
                    let trimmed = msg.trim();
                    if trimmed.is_empty() {
                        eprintln!("nested Docker initialization failed");
                    } else {
                        eprintln!("{trimmed}");
                    }
                    return ExitCode::from(1);
                }
            }
        } else {
            if let Some(r) = ready
                && r.exists()
            {
                return ExitCode::SUCCESS;
            }
            if let Some(f) = failed
                && f.exists()
            {
                let msg = fs::read_to_string(f).unwrap_or_default();
                let trimmed = msg.trim();
                if trimmed.is_empty() {
                    eprintln!("nested Docker initialization failed");
                } else {
                    eprintln!("{trimmed}");
                }
                return ExitCode::from(1);
            }
        }

        if Instant::now() >= deadline {
            let target = socket
                .or(ready)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "supervisor".to_string());
            if require_dind || socket.is_none() {
                eprintln!(
                    "docker_ready_timeout exceeded after {}s waiting for `{target}` (raise via `OFFRIG_DOCKER_TIMEOUT_SECS`)",
                    timeout_secs.max(1),
                );
            } else {
                eprintln!(
                    "supervisor_ready_timeout exceeded after {}s waiting for `{target}` (raise via `--timeout-secs` or provider timeout env var such as `OFFRIG_DOCKER_TIMEOUT_SECS`)",
                    timeout_secs.max(1),
                );
            }
            return ExitCode::from(1);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn install_signals() -> Result<
    (
        tokio::signal::unix::Signal,
        tokio::signal::unix::Signal,
        tokio::signal::unix::Signal,
    ),
    ExitCode,
> {
    let sigchld = signal(SignalKind::child()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGCHLD: {err}");
        ExitCode::from(1)
    })?;
    let sigterm = signal(SignalKind::terminate()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGTERM: {err}");
        ExitCode::from(1)
    })?;
    let sigint = signal(SignalKind::interrupt()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGINT: {err}");
        ExitCode::from(1)
    })?;
    Ok((sigchld, sigterm, sigint))
}

fn prepare_cgroup_v2_for_dind() {
    let controllers_path = Path::new("/sys/fs/cgroup/cgroup.controllers");
    let Ok(controllers) = fs::read_to_string(controllers_path) else {
        return;
    };
    let procs_path = Path::new("/sys/fs/cgroup/cgroup.procs");
    let Ok(procs) = fs::read_to_string(procs_path) else {
        return;
    };
    let init_dir = Path::new("/sys/fs/cgroup/init");
    let _ = fs::create_dir_all(init_dir);
    let init_procs = init_dir.join("cgroup.procs");
    for line in procs.lines() {
        let pid = line.trim();
        if !pid.is_empty() {
            let _ = fs::write(&init_procs, pid);
        }
    }
    let subtree = Path::new("/sys/fs/cgroup/cgroup.subtree_control");
    for ctrl in controllers.split_whitespace() {
        let _ = fs::write(subtree, format!("+{ctrl}"));
    }
}

fn spawn_dockerd(listen_socket: &Path, truncate_log: bool) -> Result<u32, String> {
    let log_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate_log)
        .append(!truncate_log)
        .open(DEFAULT_DIND_LOG)
        .map_err(|err| format!("failed opening `{DEFAULT_DIND_LOG}`: {err}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|err| format!("failed cloning log fd: {err}"))?;

    let host_arg = format!("--host=unix://{}", listen_socket.display());
    let child = StdCommand::new("dockerd")
        .args([
            host_arg.as_str(),
            "--data-root=/var/lib/docker",
            &format!("--pidfile={DEFAULT_DIND_PIDFILE}"),
            "--exec-opt=native.cgroupdriver=cgroupfs",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|err| format!("failed launching `dockerd`: {err}"))?;
    Ok(child.id())
}

async fn shutdown_dockerd(dockerd_pid: Option<u32>) {
    let Some(raw_pid) = dockerd_pid else {
        return;
    };
    let Ok(pid_i32) = i32::try_from(raw_pid) else {
        return;
    };
    let Some(pid) = Pid::from_raw(pid_i32) else {
        return;
    };
    let _ = kill_process(pid, Signal::TERM);

    let deadline = Instant::now() + DIND_SHUTDOWN_GRACE;
    while Instant::now() < deadline {
        let exited = reap_zombies_with_pids();
        if exited.iter().any(|(p, _)| *p == raw_pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = kill_process(pid, Signal::KILL);
    reap_zombies();
}

async fn docker_unix_ping(socket_path: &Path) -> bool {
    let Ok(stream) =
        tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(socket_path)).await
    else {
        return false;
    };
    let Ok(mut stream) = stream else {
        return false;
    };
    if stream
        .write_all(b"GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.contains("200 OK") && text.contains("OK")
}

fn apply_socket_ownership_and_mode(
    socket_path: &Path,
    socket_user: Option<&str>,
) -> Result<(), String> {
    if let Some(spec) = socket_user
        && !spec.trim().is_empty()
    {
        let (uid, gid) = resolve_socket_owner(spec)?;
        chown(
            socket_path,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|err| {
            format!(
                "failed chowning `{}` to {uid}:{gid}: {err}",
                socket_path.display()
            )
        })?;
    }
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).map_err(|err| {
        format!(
            "failed setting 0660 permissions on `{}`: {err}",
            socket_path.display()
        )
    })?;
    Ok(())
}

/// Pure-Rust `--socket-user` resolver reading `/etc/passwd` and `/etc/group` directly
/// (zero `unsafe`, zero NSS/libc dependency).
pub(crate) fn resolve_socket_owner(spec: &str) -> Result<(u32, u32), String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    resolve_socket_owner_from_tables(spec, &passwd, &group)
}

pub(crate) fn resolve_socket_owner_from_tables(
    spec: &str,
    passwd_content: &str,
    group_content: &str,
) -> Result<(u32, u32), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty `--socket-user` specification".to_string());
    }

    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };

    let (uid, default_gid) = if let Ok(num_uid) = user_part.parse::<u32>() {
        let matched_gid = find_passwd_gid_by_uid(passwd_content, num_uid).unwrap_or(0);
        (num_uid, matched_gid)
    } else {
        find_passwd_uid_gid_by_name(passwd_content, user_part)
            .ok_or_else(|| format!("user `{user_part}` not found in /etc/passwd"))?
    };

    let gid = match group_part {
        None | Some("") => default_gid,
        Some(g) => {
            if let Ok(num_gid) = g.parse::<u32>() {
                num_gid
            } else {
                find_group_gid_by_name(group_content, g)
                    .ok_or_else(|| format!("group `{g}` not found in /etc/group"))?
            }
        }
    };

    Ok((uid, gid))
}

fn parse_passwd_line(line: &str) -> Option<(&str, u32, u32)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split(':');
    let uname = fields.next()?;
    let _pw = fields.next()?;
    let uid = fields.next()?.parse::<u32>().ok()?;
    let gid = fields.next()?.parse::<u32>().ok()?;
    Some((uname, uid, gid))
}

fn find_passwd_uid_gid_by_name(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd
        .lines()
        .filter_map(parse_passwd_line)
        .find(|(uname, _, _)| *uname == name)
        .map(|(_, uid, gid)| (uid, gid))
}

fn find_passwd_gid_by_uid(passwd: &str, target_uid: u32) -> Option<u32> {
    passwd
        .lines()
        .filter_map(parse_passwd_line)
        .find(|(_, uid, _)| *uid == target_uid)
        .map(|(_, _, gid)| gid)
}

fn find_group_gid_by_name(group: &str, name: &str) -> Option<u32> {
    for line in group.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let gname = fields.next()?;
        let _pw = fields.next()?;
        let gid = fields.next()?.parse::<u32>().ok()?;
        if gname == name {
            return Some(gid);
        }
    }
    None
}

fn ensure_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
}

fn write_marker_file(path: &Path, content: &str) {
    ensure_parent_dir(path);
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, content).is_ok() {
        let _ = fs::rename(&tmp, path);
    } else {
        let _ = fs::write(path, content);
    }
}

fn read_file_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Drain every exited child across all process groups (`pid = -1`).
pub(crate) fn reap_zombies() -> usize {
    reap_zombies_with_pids().len()
}

fn reap_zombies_with_pids() -> Vec<(u32, i32)> {
    let mut reaped = Vec::new();
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some((pid, status))) => {
                let raw_pid = u32::try_from(pid.as_raw_nonzero().get()).unwrap_or(0);
                let code = status.exit_status().unwrap_or(1);
                reaped.push((raw_pid, code));
            }
            Ok(None) | Err(Errno::CHILD) => break,
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
    reaped
}

/// Default initial `RuntimePolicy` for `offrigd supervisor` when no policy flags are supplied.
pub(crate) fn default_supervisor_policy(idle_minutes: u64, hold_cap_minutes: u64) -> RuntimePolicy {
    RuntimePolicy {
        idle_minutes,
        hold_cap_minutes,
        memory_guard: MemoryGuardConfig::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTempDir {
        path: PathBuf,
    }

    impl ShortTempDir {
        fn new(tag: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(format!("/tmp/offrigd-sup-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for ShortTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn lifecycle_transitions_warm_idle_non_hold_and_hold_cap_pid1_vs_background() {
        let t0 = Instant::now();
        let minute = Duration::from_secs(60);
        let policy = RuntimePolicy {
            idle_minutes: 10,
            hold_cap_minutes: 5,
            memory_guard: MemoryGuardConfig::default(),
        };

        // PID-1 mode: warm idle connection (0 runs, 0 tunnels) does NOT reset idle clock.
        let mut lc = LifecycleTracker::new(t0, false, minute);
        assert_eq!(lc.phase(), LifecyclePhase::Idle { since: t0 });
        lc.update_counts(t0 + Duration::from_secs(300), 0, 0);
        assert_eq!(lc.phase(), LifecyclePhase::Idle { since: t0 });
        assert_eq!(
            lc.evaluate(t0 + Duration::from_secs(599), &policy),
            LifecycleAction::None
        );
        assert_eq!(
            lc.evaluate(t0 + Duration::from_secs(600), &policy),
            LifecycleAction::IdleSelfStop
        );

        // RunHeld -> TunnelHeld starts a fresh Hold cap clock.
        let mut lc2 = LifecycleTracker::new(t0, false, minute);
        lc2.update_counts(t0 + Duration::from_secs(100), 1, 1);
        assert_eq!(lc2.phase(), LifecyclePhase::RunHeld);
        // Unlimited during active Run.
        assert_eq!(
            lc2.evaluate(t0 + Duration::from_secs(10_000), &policy),
            LifecycleAction::None
        );
        // Run ends with tunnel still active -> fresh TunnelHeld clock at t1.
        let t1 = t0 + Duration::from_secs(10_000);
        lc2.update_counts(t1, 0, 1);
        assert_eq!(lc2.phase(), LifecyclePhase::TunnelHeld { since: t1 });
        assert_eq!(
            lc2.evaluate(t1 + Duration::from_secs(299), &policy),
            LifecycleAction::None
        );
        assert_eq!(
            lc2.evaluate(t1 + Duration::from_secs(300), &policy),
            LifecycleAction::HoldCapExpired {
                hold_cap_minutes: 5,
                shutdown_after_grace: true,
            }
        );

        // Background mode (Daytona): never IdleSelfStop; HoldCapExpired sets shutdown_after_grace=false.
        let mut bg = LifecycleTracker::new(t0, true, minute);
        assert_eq!(
            bg.evaluate(t0 + Duration::from_secs(10_000), &policy),
            LifecycleAction::None
        );
        bg.update_counts(t0 + Duration::from_secs(10), 0, 2);
        // hold_cap_minutes = 0 inherits idle_minutes (10).
        let inherit_policy = RuntimePolicy {
            idle_minutes: 10,
            hold_cap_minutes: 0,
            memory_guard: MemoryGuardConfig::default(),
        };
        assert_eq!(
            bg.evaluate(t0 + Duration::from_secs(610), &inherit_policy),
            LifecycleAction::HoldCapExpired {
                hold_cap_minutes: 10,
                shutdown_after_grace: false,
            }
        );
    }

    #[test]
    fn parses_socket_user_specs_from_passwd_and_group_tables() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1001:Ubuntu:/home/ubuntu:/bin/bash
node:x:1002:1002:Node:/home/node:/bin/sh
";
        let group = "\
root:x:0:
docker:x:999:ubuntu
staff:x:50:
";
        assert_eq!(
            resolve_socket_owner_from_tables("ubuntu", passwd, group).unwrap(),
            (1000, 1001)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("ubuntu:docker", passwd, group).unwrap(),
            (1000, 999)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("1000", passwd, group).unwrap(),
            (1000, 1001)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("1000:staff", passwd, group).unwrap(),
            (1000, 50)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("9999", passwd, group).unwrap(),
            (9999, 0)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("9999:8888", passwd, group).unwrap(),
            (9999, 8888)
        );
        assert!(resolve_socket_owner_from_tables("nonexistent", passwd, group).is_err());
        assert!(resolve_socket_owner_from_tables("ubuntu:nogroup", passwd, group).is_err());
    }

    #[tokio::test]
    async fn host_docker_proxy_forwards_bidirectionally_and_sets_0660() {
        let tmp = ShortTempDir::new("proxy");
        let upstream_sock = tmp.path.join("upstream.sock");
        let listen_sock = tmp.path.join("docker.sock");
        let ready_file = tmp.path.join("host.ready");
        let failed_file = tmp.path.join("host.failed");

        let upstream_listener = UnixListener::bind(&upstream_sock).unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = conn.read(&mut buf).await
                        && n > 0
                    {
                        let _ = conn.write_all(b"ECHO:").await;
                        let _ = conn.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let listener = UnixListener::bind(&listen_sock).unwrap();
        apply_socket_ownership_and_mode(&listen_sock, None).unwrap();
        let mode = fs::metadata(&listen_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        write_marker_file(&ready_file, "ready\n");
        assert_eq!(
            run_wait_ready(Some(&ready_file), Some(&failed_file), None, false, 2),
            ExitCode::SUCCESS
        );

        let up_clone = upstream_sock.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((mut client, _)) = listener.accept().await
                && let Ok(mut upstream) = UnixStream::connect(&up_clone).await
            {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let mut client = UnixStream::connect(&listen_sock).await.unwrap();
        client.write_all(b"ping-docker").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ECHO:ping-docker");

        let _ = proxy_task.await;
        upstream_task.abort();
    }
}
