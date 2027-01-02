use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use offrig_protocol::{
    ErrorCode, ErrorFrame, MemoryGuardConfig, OomEvent, RuntimePolicy, SecretScanRequest,
};
use rustix::fs::{FlockOperation, Gid, Uid, chown, flock};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, kill_process, test_kill_process, wait};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};

use crate::git_credential::{constant_time_eq, generate_random_nonce};
use crate::memory_guard::{
    LinuxMemoryPlatform, MemoryGuard, MemoryGuardContext, MemoryGuardPlatform,
};
use crate::secret_scan::{SecretRegistry, SecretScanOptions, run_secret_scan};
use crate::supervisor_ipc::{
    SUPERVISOR_IPC_VERSION, SUPERVISOR_LOCK_NAME, SUPERVISOR_SOCK_NAME, SUPERVISOR_TOKEN_NAME,
    SupervisorEnvelope, SupervisorFrame, SupervisorPush, SupervisorRequest, SupervisorResponse,
    SyncIpcError, create_started_marker, discover_supervisor_socket, probe_supervisor_sync,
    read_ipc_frame, read_supervisor_token, resolve_runtime_dir, send_supervisor_request_sync,
    write_ipc_frame,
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
const MAX_SUPERVISOR_IPC_CONNS: usize = 64;
const MAX_UNAUTH_SUPERVISOR_IPC_CONNS: usize = 16;
const UNAUTH_IPC_READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_UNAUTH_IPC_FRAMES: usize = 2;
const MAX_CONCURRENT_SECRET_SCANS: usize = 1;
const MAX_SECRET_SCAN_EXTRA_SECRETS: usize = 256;
const MAX_SECRET_SCAN_EXTRA_SECRET_NAME_BYTES: usize = 256;
const MAX_SECRET_SCAN_EXTRA_SECRET_VALUE_BYTES: usize = 64 * 1024;
const MAX_SECRET_SCAN_EXTRA_SECRETS_TOTAL_BYTES: usize = 1024 * 1024;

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

/// Autonomous lifecycle state machine (`ADR-0006`, `ADR-0014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecyclePhase {
    Idle { since: Instant },
    RunHeld,
    TunnelHeld { since: Instant },
    HoldCapGrace { since: Instant, deadline: Instant },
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
    HoldCapSelfStop,
}

/// Pure, clock-injected lifecycle tracker for `Idle` / `RunHeld` / `TunnelHeld` / `HoldCapGrace`.
#[derive(Debug, Clone)]
pub(crate) struct LifecycleTracker {
    phase: LifecyclePhase,
    phase_since: Instant,
    background: bool,
    minute_unit: Duration,
    hold_cap_grace: Duration,
    hold_cap_fired_for_phase: bool,
}

impl LifecycleTracker {
    pub(crate) fn new(now: Instant, background: bool, minute_unit: Duration) -> Self {
        Self::with_grace(now, background, minute_unit, HOLD_CAP_SHUTDOWN_GRACE)
    }

    pub(crate) fn with_grace(
        now: Instant,
        background: bool,
        minute_unit: Duration,
        hold_cap_grace: Duration,
    ) -> Self {
        Self {
            phase: LifecyclePhase::Idle { since: now },
            phase_since: now,
            background,
            minute_unit,
            hold_cap_grace,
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
            LifecyclePhase::HoldCapGrace { .. } => "hold_cap_grace",
        };
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.phase_since).as_millis())
            .unwrap_or(u64::MAX);
        (name, elapsed_ms)
    }

    /// Recompute phase whenever active Run count or total tunnel count changes.
    ///
    /// Note: warm idle `yamux` connections (0 Runs, 0 tunnels) keep `Idle` without resetting
    /// the idle clock; `RunHeld -> TunnelHeld` starts a fresh **Hold cap** clock; and a new
    /// active Run during `HoldCapGrace` cancels pending shutdown and transitions to `RunHeld`,
    /// whereas tunnel teardown alone during `HoldCapGrace` keeps the grace deadline active.
    pub(crate) fn update_counts(&mut self, now: Instant, active_runs: usize, total_tunnels: u64) {
        let next = if active_runs > 0 {
            if !matches!(self.phase, LifecyclePhase::RunHeld) {
                self.hold_cap_fired_for_phase = false;
                self.phase_since = now;
            }
            LifecyclePhase::RunHeld
        } else if let LifecyclePhase::HoldCapGrace { since, deadline } = self.phase {
            LifecyclePhase::HoldCapGrace { since, deadline }
        } else if total_tunnels > 0 {
            match self.phase {
                LifecyclePhase::TunnelHeld { since } => LifecyclePhase::TunnelHeld { since },
                LifecyclePhase::Idle { .. } | LifecyclePhase::RunHeld => {
                    self.hold_cap_fired_for_phase = false;
                    self.phase_since = now;
                    LifecyclePhase::TunnelHeld { since: now }
                }
                LifecyclePhase::HoldCapGrace { .. } => unreachable!(),
            }
        } else {
            match self.phase {
                LifecyclePhase::Idle { since } => LifecyclePhase::Idle { since },
                LifecyclePhase::RunHeld | LifecyclePhase::TunnelHeld { .. } => {
                    self.hold_cap_fired_for_phase = false;
                    self.phase_since = now;
                    LifecyclePhase::Idle { since: now }
                }
                LifecyclePhase::HoldCapGrace { .. } => unreachable!(),
            }
        };
        self.phase = next;
    }

    /// Evaluate whether the current idle timer, **Hold cap**, or shutdown grace window has expired.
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
                    let shutdown_after_grace = !self.background;
                    if shutdown_after_grace {
                        self.phase_since = now;
                        self.phase = LifecyclePhase::HoldCapGrace {
                            since: now,
                            deadline: now + self.hold_cap_grace,
                        };
                    }
                    LifecycleAction::HoldCapExpired {
                        hold_cap_minutes: effective_mins,
                        shutdown_after_grace,
                    }
                } else {
                    LifecycleAction::None
                }
            }
            LifecyclePhase::HoldCapGrace { deadline, .. } => {
                if self.background {
                    LifecycleAction::None
                } else if now >= deadline {
                    LifecycleAction::HoldCapSelfStop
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
    auth_token: String,
    self_fingerprint: String,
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

    let effective_socket_user = config.socket_user.as_deref().or(match &config.mode {
        SupervisorMode::Dind { socket_user, .. }
        | SupervisorMode::HostDocker { socket_user, .. } => socket_user.as_deref(),
        SupervisorMode::Basic => None,
    });
    let mut resolved_socket_owner: Option<(u32, u32)> = None;
    if let Some(spec) = effective_socket_user
        && !spec.trim().is_empty()
    {
        match resolve_socket_owner(spec) {
            Ok((uid, gid)) => {
                resolved_socket_owner = Some((uid, gid));
            }
            Err(err) => {
                eprintln!("offrigd supervisor: warning resolving `--socket-user`: {err}");
            }
        }
    }

    let runtime_dir = match resolve_runtime_dir(
        config.runtime_dir.clone(),
        resolved_socket_owner.map(|(uid, _)| uid),
    ) {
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
    let token_path = runtime_dir.join(SUPERVISOR_TOKEN_NAME);
    let _ = fs::remove_file(&sock_path);

    // Compute binary fingerprint once at startup so later atomic on-disk replacement
    // (`offrigd --replace`) cannot break `/proc/self/exe` reads.
    let self_fingerprint = crate::compute_self_fingerprint().unwrap_or_default();

    // Generate per-boot 256-bit capability token owned strictly by supervisor's own euid:egid
    // (`0600`, NEVER chowned to `--socket-user`).
    let auth_token = match generate_random_nonce() {
        Ok(tok) => tok,
        Err(err) => {
            eprintln!("offrigd supervisor: failed generating supervisor auth token: {err}");
            return ExitCode::from(1);
        }
    };
    if let Err(err) = write_supervisor_token_atomic(&runtime_dir, &token_path, &auth_token) {
        eprintln!("offrigd supervisor: {err}");
        return ExitCode::from(1);
    }

    let (started_ctime, started_marker_ns) = match create_started_marker(&runtime_dir) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = fs::remove_file(&token_path);
            eprintln!("offrigd supervisor: {err}");
            return ExitCode::from(1);
        }
    };
    // Sleep 20 ms so any file created after supervisor startup strictly satisfies `ctime > started`.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let supervisor_listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err) => {
            let _ = fs::remove_file(&token_path);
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
        let _ = fs::remove_file(&token_path);
        return ExitCode::from(1);
    }

    let mut allowed_peer_uid: Option<u32> = None;
    if let Some((uid, gid)) = resolved_socket_owner {
        allowed_peer_uid = Some(uid);
        let _ = chown(
            &sock_path,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        );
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
        auth_token,
        self_fingerprint,
    }));

    let (push_tx, _) = broadcast::channel::<SupervisorBroadcast>(128);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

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
        shutdown_tx,
    ));

    // Run mode-specific nested Docker or basic signal loop until SIGTERM/SIGINT or autonomous stop.
    let exit_code = match &config.mode {
        SupervisorMode::Basic => {
            run_basic_loop(&mut sigchld, &mut sigterm, &mut sigint, &mut shutdown_rx).await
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
                &mut shutdown_rx,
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
                &mut shutdown_rx,
            )
            .await
        }
    };

    guard_task.abort();
    ipc_task.abort();
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(&token_path);
    reap_zombies();
    exit_code
}

fn write_supervisor_token_atomic(
    runtime_dir: &Path,
    token_path: &Path,
    token: &str,
) -> Result<(), String> {
    let tmp_path = runtime_dir.join(format!(
        ".{SUPERVISOR_TOKEN_NAME}.tmp.{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_path);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|err| format!("failed creating `{}`: {err}", tmp_path.display()))?;
    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed chmod 0600 on `{}`: {err}",
            tmp_path.display()
        ));
    }
    if let Err(err) = file.write_all(token.as_bytes()).and_then(|()| file.flush()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing `{}`: {err}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, token_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed renaming `{}` -> `{}`: {err}",
            tmp_path.display(),
            token_path.display()
        ));
    }
    Ok(())
}

struct SupervisorLockGuard(File);

impl Drop for SupervisorLockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

fn acquire_supervisor_lock(runtime_dir: &Path) -> Result<Option<SupervisorLockGuard>, String> {
    let lock_path = runtime_dir.join(SUPERVISOR_LOCK_NAME);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("failed opening `{}`: {err}", lock_path.display()))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(SupervisorLockGuard(file))),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(err) => Err(format!("failed locking `{}`: {err}", lock_path.display())),
    }
}

struct PeerAuthContext {
    peer_uid: u32,
    peer_pid: Option<u32>,
    authenticated: bool,
}

fn spawn_ipc_limit_reject(reject_sem: &Arc<Semaphore>, mut stream: UnixStream, message: String) {
    if let Ok(rej_permit) = Arc::clone(reject_sem).try_acquire_owned() {
        tokio::spawn(async move {
            let _rej_permit = rej_permit;
            let req_id = match tokio::time::timeout(
                Duration::from_millis(50),
                read_ipc_frame::<_, SupervisorEnvelope>(&mut stream),
            )
            .await
            {
                Ok(Ok(Some(env))) => env.id,
                _ => 1,
            };
            let err_frame = SupervisorFrame::Response {
                id: req_id,
                resp: SupervisorResponse::Error(ErrorFrame::new(ErrorCode::LimitExceeded, message)),
            };
            let _ = write_ipc_frame(&mut stream, &err_frame).await;
            let _ = stream.shutdown().await;
        });
    }
}

async fn run_supervisor_ipc_loop(
    listener: UnixListener,
    state: Arc<StdMutex<SharedState>>,
    push_tx: broadcast::Sender<SupervisorBroadcast>,
    allowed_peer_uid: Option<u32>,
) {
    let my_euid = rustix::process::geteuid().as_raw();
    let conn_sem = Arc::new(Semaphore::new(MAX_SUPERVISOR_IPC_CONNS));
    let unauth_sem = Arc::new(Semaphore::new(MAX_UNAUTH_SUPERVISOR_IPC_CONNS));
    let scan_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SECRET_SCANS));
    let reject_sem = Arc::new(Semaphore::new(16));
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
        let unauth_permit = if peer_uid != 0 {
            match Arc::clone(&unauth_sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    spawn_ipc_limit_reject(
                        &reject_sem,
                        stream,
                        format!(
                            "max_unauth_supervisor_ipc_conns exceeded ({MAX_UNAUTH_SUPERVISOR_IPC_CONNS}; fixed internal limit)"
                        ),
                    );
                    continue;
                }
            }
        } else {
            None
        };
        let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(unauth_permit);
            spawn_ipc_limit_reject(
                &reject_sem,
                stream,
                format!(
                    "max_supervisor_ipc_conns exceeded ({MAX_SUPERVISOR_IPC_CONNS}; fixed internal limit)"
                ),
            );
            continue;
        };
        let peer_pid = cred.pid().and_then(|p| u32::try_from(p).ok());
        let auth = PeerAuthContext {
            peer_uid,
            peer_pid,
            authenticated: peer_uid == 0,
        };
        let conn_id = next_conn_id;
        next_conn_id = next_conn_id.wrapping_add(1);
        let state = Arc::clone(&state);
        let push_rx = push_tx.subscribe();
        let scan_sem = Arc::clone(&scan_sem);
        tokio::spawn(handle_supervisor_connection(
            stream,
            conn_id,
            auth,
            conn_permit,
            unauth_permit,
            state,
            push_rx,
            scan_sem,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_supervisor_connection(
    stream: UnixStream,
    conn_id: u64,
    mut auth: PeerAuthContext,
    _conn_permit: tokio::sync::OwnedSemaphorePermit,
    mut unauth_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    state: Arc<StdMutex<SharedState>>,
    mut push_rx: broadcast::Receiver<SupervisorBroadcast>,
    scan_sem: Arc<Semaphore>,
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

    let mut unauth_frames: usize = 0;
    loop {
        let read_res = if auth.authenticated {
            read_ipc_frame::<_, SupervisorEnvelope>(&mut reader).await
        } else {
            match tokio::time::timeout(
                UNAUTH_IPC_READ_TIMEOUT,
                read_ipc_frame::<_, SupervisorEnvelope>(&mut reader),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => break,
            }
        };
        let Ok(Some(env)) = read_res else {
            break;
        };
        let req_id = env.id;
        let resp = dispatch_supervisor_request(conn_id, env, &mut auth, &state, &scan_sem).await;
        if auth.authenticated {
            unauth_permit = None;
        }
        if frame_tx
            .send(SupervisorFrame::Response { id: req_id, resp })
            .await
            .is_err()
        {
            break;
        }
        if !auth.authenticated {
            unauth_frames += 1;
            if unauth_frames >= MAX_UNAUTH_IPC_FRAMES {
                break;
            }
        }
    }

    drop(unauth_permit);
    push_task.abort();
    drop(frame_tx);
    let _ = writer_task.await;
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_state_and_ids(stat: &str) -> Option<(char, u32, u32, u32)> {
    let rparen = stat.rfind(')')?;
    let mut fields = stat.get(rparen + 1..)?.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<u32>().ok()?;
    let sid = fields.next()?.parse::<u32>().ok()?;
    Some((state, ppid, pgid, sid))
}

#[cfg(target_os = "linux")]
fn is_peer_in_active_run_or_worker_descendant(
    peer_pid: u32,
    conn_id: u64,
    st: &SharedState,
) -> bool {
    let active_pgids: HashSet<u32> = st.active_runs.values().map(|m| m.pgid).collect();
    let active_sids: HashSet<u32> = st.active_runs.values().filter_map(|m| m.sid).collect();
    let other_worker_pids: HashSet<u32> = st
        .workers
        .iter()
        .filter(|&(&cid, _)| cid != conn_id)
        .filter_map(|(_, w)| w.worker_pid)
        .collect();
    if active_pgids.is_empty() && active_sids.is_empty() && other_worker_pids.is_empty() {
        return false;
    }

    let mut cur = peer_pid;
    let mut visited = HashSet::new();
    for _ in 0..64 {
        if cur <= 1 {
            return false;
        }
        if !visited.insert(cur) {
            return true;
        }
        if other_worker_pids.contains(&cur) {
            return true;
        }
        let Ok(stat) = fs::read_to_string(format!("/proc/{cur}/stat")) else {
            // Fail closed if `/proc/<pid>/stat` cannot be read (e.g. a forked Run child
            // connected, exited/was reaped, and passed the socket FD back to its parent).
            return true;
        };
        let Some((_state, ppid, pgid, sid)) = parse_linux_proc_stat_state_and_ids(&stat) else {
            return true;
        };
        if active_pgids.contains(&pgid) || active_sids.contains(&sid) {
            return true;
        }
        if ppid <= 1 || ppid == cur {
            return false;
        }
        cur = ppid;
    }
    // Fail closed if the ancestry chain exceeds 64 hops without reaching PID 1.
    true
}

async fn dispatch_supervisor_request(
    conn_id: u64,
    env: SupervisorEnvelope,
    auth: &mut PeerAuthContext,
    state: &Arc<StdMutex<SharedState>>,
    scan_sem: &Arc<Semaphore>,
) -> SupervisorResponse {
    match env.req {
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
                ipc_version: SUPERVISOR_IPC_VERSION,
                fingerprint: st.self_fingerprint.clone(),
            }
        }
        SupervisorRequest::WorkerHello { worker_pid } => {
            if auth.peer_pid.is_some_and(|p| p != worker_pid) {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "unauthorized supervisor IPC request",
                ));
            }
            let mut st = state.lock().unwrap();
            let token_ok = auth.peer_uid == 0
                || env
                    .auth_token
                    .as_deref()
                    .is_some_and(|t| constant_time_eq(t.as_bytes(), st.auth_token.as_bytes()));
            if !token_ok {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "unauthorized supervisor IPC request",
                ));
            }
            #[cfg(target_os = "linux")]
            {
                let blocked = match auth.peer_pid {
                    Some(peer_pid) => {
                        is_peer_in_active_run_or_worker_descendant(peer_pid, conn_id, &st)
                    }
                    None => auth.peer_uid != 0,
                };
                if blocked {
                    return SupervisorResponse::Error(ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        "unauthorized supervisor IPC request",
                    ));
                }
            }
            auth.authenticated = true;
            let entry = st.workers.entry(conn_id).or_default();
            entry.worker_pid = auth.peer_pid.or(Some(worker_pid));
            SupervisorResponse::Ok
        }
        SupervisorRequest::RunStarted {
            run_id,
            pgid,
            sid,
            secrets,
        } => {
            if !auth.authenticated {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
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
            if !auth.authenticated {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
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
            if !auth.authenticated {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
            let mut st = state.lock().unwrap();
            st.secrets.register(name, value);
            SupervisorResponse::Ok
        }
        SupervisorRequest::SetTunnelHold {
            forward_count,
            reverse_count,
        } => {
            if !auth.authenticated {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
            let mut st = state.lock().unwrap();
            let now = Instant::now();
            let entry = st.workers.entry(conn_id).or_default();
            entry.forward_tunnels = forward_count;
            entry.reverse_tunnels = reverse_count;
            st.recompute_lifecycle(now);
            SupervisorResponse::Ok
        }
        SupervisorRequest::ConfigureRuntime(policy) => {
            if !auth.authenticated {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
            let mut st = state.lock().unwrap();
            st.policy = policy;
            SupervisorResponse::Ok
        }
        SupervisorRequest::SecretScan(scan_req) => {
            let authorized = auth.authenticated || {
                let st = state.lock().unwrap();
                let token_ok = env
                    .auth_token
                    .as_deref()
                    .is_some_and(|t| constant_time_eq(t.as_bytes(), st.auth_token.as_bytes()));
                #[cfg(target_os = "linux")]
                let descendant_blocked = auth.peer_uid != 0
                    && auth.peer_pid.is_none_or(|p| {
                        is_peer_in_active_run_or_worker_descendant(p, conn_id, &st)
                    });
                #[cfg(not(target_os = "linux"))]
                let descendant_blocked = false;
                token_ok && !descendant_blocked
            };
            if !authorized {
                return SupervisorResponse::Error(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    "supervisor IPC connection is not authenticated",
                ));
            }
            handle_supervisor_secret_scan(scan_req, state, scan_sem).await
        }
    }
}

async fn handle_supervisor_secret_scan(
    req: SecretScanRequest,
    state: &Arc<StdMutex<SharedState>>,
    scan_sem: &Arc<Semaphore>,
) -> SupervisorResponse {
    if req.extra_secrets.len() > MAX_SECRET_SCAN_EXTRA_SECRETS {
        return SupervisorResponse::Error(ErrorFrame::new(
            ErrorCode::LimitExceeded,
            format!(
                "max_secret_scan_extra_secrets exceeded ({} > {MAX_SECRET_SCAN_EXTRA_SECRETS}; fixed internal limit)",
                req.extra_secrets.len()
            ),
        ));
    }
    let mut total_extra_bytes: usize = 0;
    for (k, v) in &req.extra_secrets {
        if k.len() > MAX_SECRET_SCAN_EXTRA_SECRET_NAME_BYTES {
            return SupervisorResponse::Error(ErrorFrame::new(
                ErrorCode::LimitExceeded,
                format!(
                    "max_secret_scan_extra_secret_bytes exceeded (name {} > {MAX_SECRET_SCAN_EXTRA_SECRET_NAME_BYTES}; fixed internal limit)",
                    k.len()
                ),
            ));
        }
        if v.len() > MAX_SECRET_SCAN_EXTRA_SECRET_VALUE_BYTES {
            return SupervisorResponse::Error(ErrorFrame::new(
                ErrorCode::LimitExceeded,
                format!(
                    "max_secret_scan_extra_secret_bytes exceeded (value {} > {MAX_SECRET_SCAN_EXTRA_SECRET_VALUE_BYTES}; fixed internal limit)",
                    v.len()
                ),
            ));
        }
        total_extra_bytes = total_extra_bytes
            .saturating_add(k.len())
            .saturating_add(v.len());
        if total_extra_bytes > MAX_SECRET_SCAN_EXTRA_SECRETS_TOTAL_BYTES {
            return SupervisorResponse::Error(ErrorFrame::new(
                ErrorCode::LimitExceeded,
                format!(
                    "max_secret_scan_extra_secrets_total_bytes exceeded ({total_extra_bytes} > {MAX_SECRET_SCAN_EXTRA_SECRETS_TOTAL_BYTES}; fixed internal limit)"
                ),
            ));
        }
    }

    let Ok(_scan_permit) = scan_sem.try_acquire() else {
        return SupervisorResponse::Error(ErrorFrame::new(
            ErrorCode::LimitExceeded,
            format!(
                "max_concurrent_secret_scans exceeded ({MAX_CONCURRENT_SECRET_SCANS}; fixed internal limit)"
            ),
        ));
    };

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

/// Execute one memory-guard sampling and autonomous lifecycle tick.
///
/// Memory protection runs unconditionally on every tick — including during `HoldCapGrace` —
/// and lifecycle evaluation determines whether the supervisor should initiate self-stop.
fn step_guard_and_lifecycle<P: MemoryGuardPlatform>(
    now: Instant,
    platform: &P,
    guard: &mut MemoryGuard,
    state: &Arc<StdMutex<SharedState>>,
    push_tx: &broadcast::Sender<SupervisorBroadcast>,
) -> bool {
    // 1. Evaluate memory guard outside the state lock (filesystem reads happen here).
    let ctx = { state.lock().unwrap().memory_guard_context() };
    let oom_events = guard.step(now, platform, &ctx);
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

    // 2. Evaluate autonomous Idle self-stop / Hold cap / Hold cap grace lifecycle.
    let action = {
        let mut st = state.lock().unwrap();
        let policy = st.policy.clone();
        st.lifecycle.evaluate(now, &policy)
    };
    match action {
        LifecycleAction::None => false,
        LifecycleAction::IdleSelfStop | LifecycleAction::HoldCapSelfStop => true,
        LifecycleAction::HoldCapExpired {
            hold_cap_minutes, ..
        } => {
            let _ = push_tx.send(SupervisorBroadcast::HoldCapExpired { hold_cap_minutes });
            false
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    // Wait until the latched shutdown flag becomes `true`. If `shutdown_tx` already sent `true`
    // (and exited) while the main loop was busy awaiting an async step (e.g., `DindDriver::on_tick`),
    // `wait_for` inspects the current value first and returns immediately instead of losing the wakeup.
    if shutdown_rx.wait_for(|&stopped| stopped).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn run_guard_and_lifecycle_loop(
    state: Arc<StdMutex<SharedState>>,
    push_tx: broadcast::Sender<SupervisorBroadcast>,
    shutdown_tx: watch::Sender<bool>,
) {
    let platform = LinuxMemoryPlatform::default_linux();
    let mut guard = MemoryGuard::new();
    let mut tick = tokio::time::interval(MEMORY_GUARD_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tick.tick().await;
        let now = Instant::now();
        if step_guard_and_lifecycle(now, &platform, &mut guard, &state, &push_tx) {
            let _ = shutdown_tx.send(true);
            break;
        }
    }
}

async fn run_basic_loop(
    sigchld: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
    shutdown_rx: &mut watch::Receiver<bool>,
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
            _ = wait_for_shutdown(shutdown_rx) => {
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
    shutdown_rx: &mut watch::Receiver<bool>,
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
        return run_basic_loop(sigchld, sigterm, sigint, shutdown_rx).await;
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
            return run_basic_loop(sigchld, sigterm, sigint, shutdown_rx).await;
        }
    };

    if let Err(err) = apply_socket_ownership_and_mode(listen_socket, socket_user) {
        let _ = fs::remove_file(listen_socket);
        state.lock().unwrap().dind_failed = Some(err.clone());
        write_marker_file(failed_file, &format!("{err}\n"));
        return run_basic_loop(sigchld, sigterm, sigint, shutdown_rx).await;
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
            _ = wait_for_shutdown(shutdown_rx) => {
                break;
            }
        }
    }

    let _ = fs::remove_file(listen_socket);
    let _ = fs::remove_file(ready_file);
    reap_zombies();
    ExitCode::SUCCESS
}

/// Configuration parameters for the nested Docker (`dind`) supervision state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DindConfig {
    pub boot_timeout: Duration,
    pub restart_window: Duration,
    pub max_restarts_in_window: usize,
    pub backoff_base: Duration,
}

impl Default for DindConfig {
    fn default() -> Self {
        Self {
            boot_timeout: DIND_BOOT_TIMEOUT,
            restart_window: DIND_RESTART_WINDOW,
            max_restarts_in_window: DIND_MAX_RESTARTS_IN_WINDOW,
            backoff_base: Duration::from_secs(1),
        }
    }
}

/// Explicit nested Docker (`dind`) lifecycle state machine (`ADR-0012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DindState {
    /// Initial `dockerd` process spawned; waiting for `/_ping` and socket ownership/mode.
    Booting { pid: u32, deadline: Instant },
    /// `dockerd` is running, answered `/_ping`, and socket ownership/mode is configured.
    Ready { pid: u32 },
    /// Terminal failure during initial boot or post-crash respawn/socket setup.
    Failed { reason: String },
    /// `dockerd` crashed after becoming ready; waiting out exponential backoff before respawn.
    BackoffRestarting { restart_at: Instant },
    /// Respawned `dockerd` process running; waiting for `/_ping` and socket ownership/mode.
    WaitingReadyAfterRestart { pid: u32, deadline: Instant },
    /// Crash-restart budget exhausted within the rolling window; automatic restarts halted.
    RestartBudgetExhausted { reason: String },
}

impl DindState {
    pub(crate) fn dockerd_pid(&self) -> Option<u32> {
        match *self {
            Self::Booting { pid, .. }
            | Self::Ready { pid }
            | Self::WaitingReadyAfterRestart { pid, .. } => Some(pid),
            Self::Failed { .. }
            | Self::BackoffRestarting { .. }
            | Self::RestartBudgetExhausted { .. } => None,
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }

    pub(crate) fn failure_reason(&self) -> Option<&str> {
        match self {
            Self::Failed { reason } | Self::RestartBudgetExhausted { reason } => {
                Some(reason.as_str())
            }
            Self::Booting { .. }
            | Self::Ready { .. }
            | Self::BackoffRestarting { .. }
            | Self::WaitingReadyAfterRestart { .. } => None,
        }
    }

    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Failed { .. } | Self::RestartBudgetExhausted { .. }
        )
    }

    pub(crate) fn needs_polling(&self) -> bool {
        matches!(
            self,
            Self::Booting { .. }
                | Self::BackoffRestarting { .. }
                | Self::WaitingReadyAfterRestart { .. }
        )
    }
}

/// Pure, clock-injected nested Docker (`dind`) supervision state machine.
#[derive(Debug, Clone)]
pub(crate) struct DindStateMachine {
    state: DindState,
    config: DindConfig,
    restart_times: VecDeque<Instant>,
}

impl DindStateMachine {
    pub(crate) fn from_initial_spawn(
        now: Instant,
        config: DindConfig,
        spawn_result: Result<u32, String>,
    ) -> Self {
        let state = match spawn_result {
            Ok(pid) => DindState::Booting {
                pid,
                deadline: now + config.boot_timeout,
            },
            Err(err) => DindState::Failed {
                reason: format!("failed spawning dockerd: {err}"),
            },
        };
        Self {
            state,
            config,
            restart_times: VecDeque::new(),
        }
    }

    pub(crate) fn state(&self) -> &DindState {
        &self.state
    }

    /// Handle a successful `/_ping` followed by socket ownership/mode configuration.
    ///
    /// Returns `Some(pid)` when socket setup failed and `dockerd` must be terminated.
    pub(crate) fn on_ping_succeeded(&mut self, socket_setup: Result<(), String>) -> Option<u32> {
        let pid = match self.state {
            DindState::Booting { pid, .. } | DindState::WaitingReadyAfterRestart { pid, .. } => pid,
            _ => return None,
        };
        match socket_setup {
            Ok(()) => {
                self.state = DindState::Ready { pid };
                None
            }
            Err(reason) => {
                self.state = DindState::Failed { reason };
                Some(pid)
            }
        }
    }

    /// Check whether `Booting` or `WaitingReadyAfterRestart` has exceeded `dind_boot_timeout`.
    ///
    /// Returns `Some(pid)` when the deadline expired and `dockerd` must be terminated.
    pub(crate) fn on_boot_timeout(
        &mut self,
        now: Instant,
        listen_socket: &Path,
        log_tail: &str,
    ) -> Option<u32> {
        let (pid, descriptor) = match self.state {
            DindState::Booting { pid, deadline } if now >= deadline => (pid, "dockerd"),
            DindState::WaitingReadyAfterRestart { pid, deadline } if now >= deadline => {
                (pid, "restarted dockerd")
            }
            _ => return None,
        };
        let reason = format!(
            "dind_boot_timeout exceeded after {}s waiting for {descriptor} at `{}` \
             (inspect `{DEFAULT_DIND_LOG}` inside the Sandbox)\n{log_tail}",
            self.config.boot_timeout.as_secs(),
            listen_socket.display()
        );
        self.state = DindState::Failed { reason };
        Some(pid)
    }

    /// Handle a reaped child PID; returns `true` when it matched the supervised `dockerd`.
    pub(crate) fn on_dockerd_exited(
        &mut self,
        exited_pid: u32,
        now: Instant,
        log_tail: impl FnOnce() -> String,
    ) -> bool {
        match self.state {
            DindState::Booting { pid, .. } if pid == exited_pid => {
                let tail = log_tail();
                self.state = DindState::Failed {
                    reason: format!("dockerd exited before becoming ready:\n{tail}"),
                };
                true
            }
            DindState::Ready { pid } | DindState::WaitingReadyAfterRestart { pid, .. }
                if pid == exited_pid =>
            {
                while let Some(&front) = self.restart_times.front() {
                    if now.duration_since(front) > self.config.restart_window {
                        self.restart_times.pop_front();
                    } else {
                        break;
                    }
                }
                if self.restart_times.len() < self.config.max_restarts_in_window {
                    let shift = u32::try_from(self.restart_times.len())
                        .unwrap_or(30)
                        .min(30);
                    let backoff = self.config.backoff_base.saturating_mul(1u32 << shift);
                    self.restart_times.push_back(now);
                    self.state = DindState::BackoffRestarting {
                        restart_at: now + backoff,
                    };
                } else {
                    let reason = format!(
                        "dind_restart_budget exceeded ({} restarts in {}s); halting automatic dockerd restarts (run `offrig sandbox reset` to recover)",
                        self.config.max_restarts_in_window,
                        self.config.restart_window.as_secs()
                    );
                    self.state = DindState::RestartBudgetExhausted { reason };
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) fn should_spawn_restart(&self, now: Instant) -> bool {
        matches!(self.state, DindState::BackoffRestarting { restart_at } if now >= restart_at)
    }

    pub(crate) fn on_restart_spawned(&mut self, now: Instant, spawn_result: Result<u32, String>) {
        if !matches!(self.state, DindState::BackoffRestarting { .. }) {
            return;
        }
        self.state = match spawn_result {
            Ok(pid) => DindState::WaitingReadyAfterRestart {
                pid,
                deadline: now + self.config.boot_timeout,
            },
            Err(err) => DindState::Failed {
                reason: format!("failed respawning dockerd after crash: {err}"),
            },
        };
    }
}

trait DindOps {
    fn prepare_initial_env(&mut self, listen_socket: &Path);
    fn remove_stale_runtime_files(&mut self, listen_socket: &Path);
    fn spawn_dockerd(&mut self, listen_socket: &Path, truncate_log: bool) -> Result<u32, String>;
    async fn shutdown_dockerd(&mut self, pid: u32);
    async fn ping_docker(&mut self, listen_socket: &Path) -> bool;
    fn apply_socket_perms(
        &mut self,
        listen_socket: &Path,
        socket_user: Option<&str>,
    ) -> Result<(), String>;
    fn read_log_tail(&self, max_bytes: usize) -> String;
    fn append_log_line(&mut self, line: &str);
}

struct RealDindOps;

impl DindOps for RealDindOps {
    fn prepare_initial_env(&mut self, listen_socket: &Path) {
        let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
        let _ = fs::remove_file(listen_socket);
        ensure_parent_dir(listen_socket);
        ensure_parent_dir(Path::new(DEFAULT_DIND_LOG));
        prepare_cgroup_v2_for_dind();
    }

    fn remove_stale_runtime_files(&mut self, listen_socket: &Path) {
        let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
        let _ = fs::remove_file(listen_socket);
    }

    fn spawn_dockerd(&mut self, listen_socket: &Path, truncate_log: bool) -> Result<u32, String> {
        spawn_dockerd(listen_socket, truncate_log)
    }

    async fn shutdown_dockerd(&mut self, pid: u32) {
        shutdown_dockerd(Some(pid)).await;
    }

    async fn ping_docker(&mut self, listen_socket: &Path) -> bool {
        docker_unix_ping(listen_socket).await
    }

    fn apply_socket_perms(
        &mut self,
        listen_socket: &Path,
        socket_user: Option<&str>,
    ) -> Result<(), String> {
        apply_socket_ownership_and_mode(listen_socket, socket_user)
    }

    fn read_log_tail(&self, max_bytes: usize) -> String {
        read_file_tail(Path::new(DEFAULT_DIND_LOG), max_bytes)
    }

    fn append_log_line(&mut self, line: &str) {
        if let Ok(mut log) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(DEFAULT_DIND_LOG)
        {
            use std::io::Write;
            let _ = writeln!(log, "{line}");
        }
    }
}

#[derive(Debug, Clone)]
struct DindPaths {
    listen_socket: PathBuf,
    ready_file: PathBuf,
    failed_file: PathBuf,
    socket_user: Option<String>,
}

struct DindDriver<O: DindOps> {
    machine: DindStateMachine,
    ops: O,
    paths: DindPaths,
    state: Arc<StdMutex<SharedState>>,
}

impl<O: DindOps> DindDriver<O> {
    fn start(
        now: Instant,
        config: DindConfig,
        mut ops: O,
        paths: DindPaths,
        state: Arc<StdMutex<SharedState>>,
    ) -> Self {
        let _ = fs::remove_file(&paths.ready_file);
        let _ = fs::remove_file(&paths.failed_file);
        ensure_parent_dir(&paths.ready_file);
        ensure_parent_dir(&paths.failed_file);
        ops.prepare_initial_env(&paths.listen_socket);
        let spawn_result = ops.spawn_dockerd(&paths.listen_socket, true);
        let machine = DindStateMachine::from_initial_spawn(now, config, spawn_result);
        let driver = Self {
            machine,
            ops,
            paths,
            state,
        };
        driver.sync_markers_and_state();
        driver
    }

    #[cfg(test)]
    fn state(&self) -> &DindState {
        self.machine.state()
    }

    fn is_terminal(&self) -> bool {
        self.machine.state().is_terminal()
    }

    fn needs_polling(&self) -> bool {
        self.machine.state().needs_polling()
    }

    fn sync_markers_and_state(&self) {
        sync_dind_markers_and_state(
            self.machine.state(),
            &self.state,
            &self.paths.ready_file,
            &self.paths.failed_file,
        );
    }

    async fn on_tick(&mut self, now: Instant) {
        match self.machine.state() {
            DindState::Booting { .. } | DindState::WaitingReadyAfterRestart { .. } => {
                let was_restart = matches!(
                    self.machine.state(),
                    DindState::WaitingReadyAfterRestart { .. }
                );
                if self.ops.ping_docker(&self.paths.listen_socket).await {
                    let perm_res = self.ops.apply_socket_perms(
                        &self.paths.listen_socket,
                        self.paths.socket_user.as_deref(),
                    );
                    if let Some(stop_pid) = self.machine.on_ping_succeeded(perm_res) {
                        if was_restart && let Some(reason) = self.machine.state().failure_reason() {
                            self.ops
                                .append_log_line(&format!("offrigd supervisor: {reason}"));
                        }
                        self.ops.shutdown_dockerd(stop_pid).await;
                        self.ops
                            .remove_stale_runtime_files(&self.paths.listen_socket);
                    }
                    self.sync_markers_and_state();
                } else {
                    let deadline_expired = match self.machine.state() {
                        DindState::Booting { deadline, .. }
                        | DindState::WaitingReadyAfterRestart { deadline, .. } => now >= *deadline,
                        _ => false,
                    };
                    if deadline_expired {
                        let tail = self.ops.read_log_tail(2048);
                        if let Some(stop_pid) =
                            self.machine
                                .on_boot_timeout(now, &self.paths.listen_socket, &tail)
                        {
                            if was_restart
                                && let Some(reason) = self.machine.state().failure_reason()
                            {
                                self.ops
                                    .append_log_line(&format!("offrigd supervisor: {reason}"));
                            }
                            self.ops.shutdown_dockerd(stop_pid).await;
                            self.ops
                                .remove_stale_runtime_files(&self.paths.listen_socket);
                            self.sync_markers_and_state();
                        }
                    }
                }
            }
            DindState::BackoffRestarting { .. } => {
                if self.machine.should_spawn_restart(now) {
                    self.ops
                        .remove_stale_runtime_files(&self.paths.listen_socket);
                    let spawn_res = self.ops.spawn_dockerd(&self.paths.listen_socket, false);
                    self.machine.on_restart_spawned(now, spawn_res);
                    if let DindState::Failed { reason } = self.machine.state() {
                        self.ops
                            .append_log_line(&format!("offrigd supervisor: {reason}"));
                    }
                    self.sync_markers_and_state();
                }
            }
            DindState::Ready { .. }
            | DindState::Failed { .. }
            | DindState::RestartBudgetExhausted { .. } => {}
        }
    }

    fn on_exited_pids(&mut self, exited: &[(u32, i32)], now: Instant) {
        let Some(active_pid) = self.machine.state().dockerd_pid() else {
            return;
        };
        if !exited.iter().any(|(pid, _)| *pid == active_pid) {
            return;
        }
        let ops = &self.ops;
        let changed = self
            .machine
            .on_dockerd_exited(active_pid, now, || ops.read_log_tail(2048));
        if changed {
            if let DindState::RestartBudgetExhausted { reason } = self.machine.state() {
                self.ops
                    .append_log_line(&format!("offrigd supervisor: {reason}"));
            }
            self.sync_markers_and_state();
        }
    }

    async fn shutdown(&mut self) {
        if let Some(pid) = self.machine.state().dockerd_pid() {
            self.ops.shutdown_dockerd(pid).await;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.dockerd_pid = None;
            st.dind_ready = false;
        }
        let _ = fs::remove_file(&self.paths.ready_file);
        self.ops
            .remove_stale_runtime_files(&self.paths.listen_socket);
    }
}

fn sync_dind_markers_and_state(
    dind_state: &DindState,
    state: &Arc<StdMutex<SharedState>>,
    ready_file: &Path,
    failed_file: &Path,
) {
    {
        let mut st = state.lock().unwrap();
        st.dockerd_pid = dind_state.dockerd_pid();
        st.dind_ready = dind_state.is_ready();
        st.dind_failed = dind_state.failure_reason().map(str::to_owned);
    }
    match dind_state {
        DindState::Ready { .. } => {
            let _ = fs::remove_file(failed_file);
            write_marker_file(ready_file, "ready\n");
        }
        DindState::Failed { reason } | DindState::RestartBudgetExhausted { reason } => {
            let _ = fs::remove_file(ready_file);
            let content = if reason.ends_with('\n') {
                reason.clone()
            } else {
                format!("{reason}\n")
            };
            write_marker_file(failed_file, &content);
        }
        DindState::Booting { .. }
        | DindState::BackoffRestarting { .. }
        | DindState::WaitingReadyAfterRestart { .. } => {
            let _ = fs::remove_file(ready_file);
            let _ = fs::remove_file(failed_file);
        }
    }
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
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ExitCode {
    let mut driver = DindDriver::start(
        Instant::now(),
        DindConfig::default(),
        RealDindOps,
        DindPaths {
            listen_socket: listen_socket.to_path_buf(),
            ready_file: ready_file.to_path_buf(),
            failed_file: failed_file.to_path_buf(),
            socket_user: socket_user.map(str::to_owned),
        },
        Arc::clone(state),
    );

    if driver.is_terminal() {
        return run_basic_loop(sigchld, sigterm, sigint, shutdown_rx).await;
    }

    let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if driver.is_terminal() {
            return run_basic_loop(sigchld, sigterm, sigint, shutdown_rx).await;
        }
        let should_poll = driver.needs_polling();
        tokio::select! {
            _ = poll_tick.tick(), if should_poll => {
                driver.on_tick(Instant::now()).await;
            }
            _ = sigchld.recv() => {
                let exited = reap_zombies_with_pids();
                driver.on_exited_pids(&exited, Instant::now());
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sigint.recv() => {
                break;
            }
            _ = wait_for_shutdown(shutdown_rx) => {
                break;
            }
        }
    }

    driver.shutdown().await;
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
/// (`offrigd probe-supervisor --socket <path> [--require-dind] [--match-self] [--expect-fingerprint <fp>] [--json] [--timeout-secs <n>]`).
///
/// Replaces `/proc/$pid` checks on Daytona/Cloudflare and `wait-ready` so stale runtime files
/// baked into **Saved Snapshots** can never cause PID-reuse false positives.
pub(crate) fn run_probe_supervisor(
    socket_path: &Path,
    require_dind: bool,
    match_self: bool,
    expect_fingerprint: Option<&str>,
    json: bool,
    timeout_secs: u64,
) -> ExitCode {
    let expected_fp = if let Some(fp) = expect_fingerprint {
        Some(fp.to_string())
    } else if match_self {
        match crate::compute_self_fingerprint() {
            Ok(fp) => Some(fp),
            Err(err) => {
                eprintln!("offrigd probe-supervisor: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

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
            ipc_version,
            fingerprint,
        }) => {
            if json {
                let lc = if lifecycle_state.is_empty() {
                    "idle"
                } else {
                    lifecycle_state.as_str()
                };
                println!(
                    "{{\"pid\":{pid},\"started_marker_ns\":{started_marker_ns},\"dind_ready\":{dind_ready},\"dind_failed\":{},\"runtime_dir\":{},\"lifecycle_state\":{},\"phase_elapsed_ms\":{phase_elapsed_ms},\"active_runs\":{active_runs},\"forward_tunnels\":{forward_tunnels},\"reverse_tunnels\":{reverse_tunnels},\"had_run_since_boot\":{had_run_since_boot},\"idle_minutes\":{idle_minutes},\"hold_cap_minutes\":{hold_cap_minutes},\"ipc_version\":{ipc_version},\"fingerprint\":{}}}",
                    format_json_opt_string(dind_failed.as_deref()),
                    format_json_string(&runtime_dir),
                    format_json_string(lc),
                    format_json_string(&fingerprint),
                );
            }
            if let Some(ref want_fp) = expected_fp
                && (ipc_version != SUPERVISOR_IPC_VERSION || fingerprint != *want_fp)
            {
                return ExitCode::from(3);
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

fn is_supervisor_lock_free(socket_path: &Path) -> bool {
    let Some(dir) = socket_path.parent() else {
        return false;
    };
    let lock_path = dir.join(SUPERVISOR_LOCK_NAME);
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return true;
    };
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let _ = flock(&file, FlockOperation::Unlock);
            true
        }
        Err(_) => false,
    }
}

#[cfg(any(target_os = "linux", test))]
fn verify_linux_supervisor_pid_with(
    pid: u32,
    read_cmdline: impl FnOnce(u32) -> std::io::Result<Vec<u8>>,
    read_stat: impl FnOnce(u32) -> std::io::Result<String>,
) -> Result<bool, String> {
    match read_cmdline(pid) {
        Ok(raw) if raw.is_empty() => {
            // An exited zombie (`Z`) has an empty cmdline; treat it as already exited.
            if let Ok(stat) = read_stat(pid)
                && let Some((state, _, _, _)) = parse_linux_proc_stat_state_and_ids(&stat)
                && state == 'Z'
            {
                return Ok(false);
            }
            Err(format!(
                "refusing to signal pid {pid}: /proc/{pid}/cmdline is empty and process is not a zombie"
            ))
        }
        Ok(raw) => {
            let cmdline = String::from_utf8_lossy(&raw);
            if cmdline.contains("offrigd") && cmdline.contains("supervisor") {
                Ok(true)
            } else {
                Err(format!(
                    "refusing to signal pid {pid}: /proc/{pid}/cmdline does not match `offrigd supervisor`"
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "refusing to signal pid {pid}: failed reading /proc/{pid}/cmdline: {err}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_supervisor_pid(pid: u32) -> Result<bool, String> {
    verify_linux_supervisor_pid_with(
        pid,
        |p| fs::read(format!("/proc/{p}/cmdline")),
        |p| fs::read_to_string(format!("/proc/{p}/stat")),
    )
}

/// Cleanly terminate ONLY the running `offrigd supervisor` PID (never `pkill`, never PID 1,
/// never worker or unrelated processes).
pub(crate) fn run_stop_supervisor(
    socket_path: &Path,
    if_stale: bool,
    timeout_secs: u64,
) -> ExitCode {
    let (pid, ipc_version, fingerprint) = match send_supervisor_request_sync(
        socket_path,
        SupervisorRequest::Ping {
            require_dind: false,
            client_ipc_version: SUPERVISOR_IPC_VERSION,
        },
        None,
        Duration::from_secs(2),
    ) {
        Ok(SupervisorResponse::Pong {
            pid,
            ipc_version,
            fingerprint,
            ..
        }) => (pid, ipc_version, fingerprint),
        Err(SyncIpcError::Unreachable(_)) => return ExitCode::SUCCESS,
        Ok(SupervisorResponse::Error(err)) => {
            eprintln!(
                "offrigd stop-supervisor: supervisor probe error ({:?}): {}",
                err.code, err.message
            );
            return ExitCode::from(1);
        }
        Ok(_) => {
            eprintln!("offrigd stop-supervisor: unexpected supervisor response to Ping");
            return ExitCode::from(1);
        }
        Err(SyncIpcError::Timeout(msg)) | Err(SyncIpcError::Other(msg)) => {
            eprintln!("offrigd stop-supervisor: {msg}");
            return ExitCode::from(1);
        }
    };

    if if_stale {
        let self_fp = match crate::compute_self_fingerprint() {
            Ok(fp) => fp,
            Err(err) => {
                eprintln!("offrigd stop-supervisor: {err}");
                return ExitCode::from(1);
            }
        };
        if ipc_version == SUPERVISOR_IPC_VERSION && fingerprint == self_fp {
            return ExitCode::SUCCESS;
        }
    }

    if pid <= 1 {
        eprintln!("offrigd stop-supervisor: refusing to signal pid {pid}");
        return ExitCode::from(4);
    }

    #[cfg(target_os = "linux")]
    match verify_linux_supervisor_pid(pid) {
        Ok(true) => {}
        Ok(false) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("offrigd stop-supervisor: {msg}");
            return ExitCode::from(4);
        }
    }

    let Ok(pid_i32) = i32::try_from(pid) else {
        eprintln!("offrigd stop-supervisor: invalid supervisor pid {pid}");
        return ExitCode::from(4);
    };
    let Some(target_pid) = Pid::from_raw(pid_i32) else {
        eprintln!("offrigd stop-supervisor: invalid supervisor pid {pid}");
        return ExitCode::from(4);
    };

    match kill_process(target_pid, Signal::TERM) {
        Ok(()) => {}
        Err(Errno::SRCH) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("offrigd stop-supervisor: failed sending SIGTERM to pid {pid}: {err}");
            return ExitCode::from(1);
        }
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    while Instant::now() < deadline {
        if matches!(test_kill_process(target_pid), Err(Errno::SRCH)) {
            return ExitCode::SUCCESS;
        }
        if probe_supervisor_sync(socket_path, false, Duration::from_millis(100)).is_err()
            && is_supervisor_lock_free(socket_path)
        {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Re-verify target PID identity before escalating to SIGKILL to guard against PID reuse.
    #[cfg(target_os = "linux")]
    match verify_linux_supervisor_pid(pid) {
        Ok(true) => {}
        Ok(false) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("offrigd stop-supervisor: {msg}");
            return ExitCode::from(4);
        }
    }

    let _ = kill_process(target_pid, Signal::KILL);
    let kill_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < kill_deadline {
        if matches!(test_kill_process(target_pid), Err(Errno::SRCH)) {
            return ExitCode::SUCCESS;
        }
        if probe_supervisor_sync(socket_path, false, Duration::from_millis(50)).is_err()
            && is_supervisor_lock_free(socket_path)
        {
            return ExitCode::SUCCESS;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    ExitCode::SUCCESS
}

fn emit_secret_scan_error(json: bool, code: &str, message: &str) {
    if json {
        println!(
            "{{\"clean\":false,\"error\":{},\"message\":{}}}",
            format_json_string(code),
            format_json_string(message)
        );
    } else if code == "timeout" {
        eprintln!("offrigd secret-scan: timeout: {message}");
    } else {
        eprintln!("offrigd secret-scan: {message}");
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
    let auth_token = read_supervisor_token(socket_path);
    let req = SupervisorRequest::SecretScan(SecretScanRequest {
        force_full_scan: force_full,
        extra_secrets: Vec::new(),
    });
    match send_supervisor_request_sync(
        socket_path,
        req,
        auth_token,
        Duration::from_secs(effective_timeout),
    ) {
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
            emit_secret_scan_error(json, "timeout", &err.message);
            ExitCode::from(11)
        }
        Ok(SupervisorResponse::Error(err)) => {
            emit_secret_scan_error(json, "supervisor_error", &err.message);
            ExitCode::from(1)
        }
        Ok(_) => {
            emit_secret_scan_error(
                json,
                "supervisor_error",
                "unexpected supervisor response to secret-scan",
            );
            ExitCode::from(1)
        }
        Err(SyncIpcError::Timeout(msg)) => {
            let detailed = format!(
                "secret_scan_ipc_timeout exceeded after {effective_timeout}s \
                 (raise via `--timeout-secs`): {msg}"
            );
            emit_secret_scan_error(json, "timeout", &detailed);
            ExitCode::from(11)
        }
        Err(SyncIpcError::Unreachable(msg)) | Err(SyncIpcError::Other(msg)) => {
            emit_secret_scan_error(json, "supervisor_error", &msg);
            ExitCode::from(1)
        }
    }
}

/// 1-RTT readiness helper (`offrigd wait-ready [--socket <p> [--match-self]] [--ready <p> --failed <p>] [--timeout-secs <n>]`).
pub(crate) fn run_wait_ready(
    ready: Option<&Path>,
    failed: Option<&Path>,
    socket: Option<&Path>,
    require_dind: bool,
    match_self: bool,
    timeout_secs: u64,
) -> ExitCode {
    let expected_fp = if match_self {
        match crate::compute_self_fingerprint() {
            Ok(fp) => Some(fp),
            Err(err) => {
                eprintln!("offrigd wait-ready: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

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
                    ipc_version,
                    fingerprint,
                    ..
                }) = probe_supervisor_sync(probe_path, require_dind, Duration::from_millis(500))
            {
                if let Some(ref want_fp) = expected_fp
                    && (ipc_version != SUPERVISOR_IPC_VERSION || fingerprint != *want_fp)
                {
                    // Stale supervisor is still shutting down; keep waiting for upgraded one.
                } else if !require_dind || dind_ready {
                    return ExitCode::SUCCESS;
                } else if let Some(msg) = dind_failed {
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
    if matches!(kill_process(pid, Signal::TERM), Err(Errno::SRCH)) {
        reap_zombies();
        return;
    }

    let deadline = Instant::now() + DIND_SHUTDOWN_GRACE;
    while Instant::now() < deadline {
        let exited = reap_zombies_with_pids();
        if exited.iter().any(|(p, _)| *p == raw_pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = kill_process(pid, Signal::KILL);
    let kill_deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < kill_deadline {
        let exited = reap_zombies_with_pids();
        if exited.iter().any(|(p, _)| *p == raw_pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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

/// Resolved target user/group/home/supplementary-gids for `offrigd worker --drop-user <spec>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedDropUser {
    pub uid: u32,
    pub gid: u32,
    pub home: Option<String>,
    pub supp_gids: Vec<u32>,
}

/// Pure-Rust `--drop-user` resolver reading `/etc/passwd` and `/etc/group` directly
/// (zero `unsafe`, zero NSS/libc dependency).
pub(crate) fn resolve_drop_user(spec: &str) -> Result<ResolvedDropUser, String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    resolve_drop_user_from_tables(spec, &passwd, &group)
}

pub(crate) fn resolve_drop_user_from_tables(
    spec: &str,
    passwd_content: &str,
    group_content: &str,
) -> Result<ResolvedDropUser, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty `--drop-user` specification".to_string());
    }

    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };

    let (uid, default_gid, uname, home) = if let Ok(num_uid) = user_part.parse::<u32>() {
        match find_passwd_entry_by_uid(passwd_content, num_uid) {
            Some((name, _, gid, home)) => (
                num_uid,
                gid,
                Some(name.to_string()),
                (!home.is_empty()).then(|| home.to_string()),
            ),
            None => (num_uid, 0, None, None),
        }
    } else {
        let (name, uid, gid, home) = find_passwd_entry_by_name(passwd_content, user_part)
            .ok_or_else(|| format!("user `{user_part}` not found in /etc/passwd"))?;
        (
            uid,
            gid,
            Some(name.to_string()),
            (!home.is_empty()).then(|| home.to_string()),
        )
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

    let mut supp_gids = vec![gid];
    if let Some(ref name) = uname {
        for ggid in find_supplementary_gids(group_content, name) {
            if !supp_gids.contains(&ggid) {
                supp_gids.push(ggid);
            }
        }
    }

    Ok(ResolvedDropUser {
        uid,
        gid,
        home,
        supp_gids,
    })
}

fn parse_passwd_entry(line: &str) -> Option<(&str, u32, u32, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split(':');
    let uname = fields.next()?;
    let _pw = fields.next()?;
    let uid = fields.next()?.parse::<u32>().ok()?;
    let gid = fields.next()?.parse::<u32>().ok()?;
    let _gecos = fields.next().unwrap_or("");
    let home = fields.next().unwrap_or("");
    Some((uname, uid, gid, home))
}

fn find_passwd_entry_by_name<'a>(
    passwd: &'a str,
    name: &str,
) -> Option<(&'a str, u32, u32, &'a str)> {
    passwd
        .lines()
        .filter_map(parse_passwd_entry)
        .find(|(uname, _, _, _)| *uname == name)
}

fn find_passwd_entry_by_uid(passwd: &str, target_uid: u32) -> Option<(&str, u32, u32, &str)> {
    passwd
        .lines()
        .filter_map(parse_passwd_entry)
        .find(|(_, uid, _, _)| *uid == target_uid)
}

fn find_supplementary_gids(group: &str, username: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for line in group.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(_gname) = fields.next() else {
            continue;
        };
        let Some(_pw) = fields.next() else {
            continue;
        };
        let Some(gid) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        let Some(members) = fields.next() else {
            continue;
        };
        if members.split(',').any(|m| m.trim() == username) {
            out.push(gid);
        }
    }
    out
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
        let matched_gid = find_passwd_entry_by_uid(passwd_content, num_uid)
            .map(|(_, _, gid, _)| gid)
            .unwrap_or(0);
        (num_uid, matched_gid)
    } else {
        find_passwd_entry_by_name(passwd_content, user_part)
            .map(|(_, uid, gid, _)| (uid, gid))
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

    fn make_test_shared_state(
        now: Instant,
        policy: RuntimePolicy,
        background: bool,
        minute_unit: Duration,
        grace: Duration,
        runtime_dir: PathBuf,
    ) -> Arc<StdMutex<SharedState>> {
        Arc::new(StdMutex::new(SharedState {
            policy,
            lifecycle: LifecycleTracker::with_grace(now, background, minute_unit, grace),
            workers: HashMap::new(),
            active_runs: HashMap::new(),
            had_run_since_boot: false,
            secrets: SecretRegistry::new(),
            oom_buffer: VecDeque::new(),
            dockerd_pid: None,
            dind_ready: false,
            dind_failed: None,
            runtime_dir: runtime_dir.clone(),
            scan_root: runtime_dir,
            started_ctime: (0, 0),
            started_marker_ns: 0,
            auth_token: "test-token".to_string(),
            self_fingerprint: "1:test".to_string(),
        }))
    }

    struct FakeMemoryPlatform {
        samples_taken: StdMutex<usize>,
        signals_sent: StdMutex<Vec<(u32, Signal)>>,
        sample: StdMutex<Option<crate::memory_guard::MemorySample>>,
        procs: StdMutex<Vec<crate::memory_guard::ProcInfo>>,
    }

    impl FakeMemoryPlatform {
        fn new(
            sample: Option<crate::memory_guard::MemorySample>,
            procs: Vec<crate::memory_guard::ProcInfo>,
        ) -> Self {
            Self {
                samples_taken: StdMutex::new(0),
                signals_sent: StdMutex::new(Vec::new()),
                sample: StdMutex::new(sample),
                procs: StdMutex::new(procs),
            }
        }

        fn sample_count(&self) -> usize {
            *self.samples_taken.lock().unwrap()
        }

        fn signals(&self) -> Vec<(u32, Signal)> {
            self.signals_sent.lock().unwrap().clone()
        }
    }

    impl MemoryGuardPlatform for FakeMemoryPlatform {
        fn read_memory_usage(&self) -> Option<crate::memory_guard::MemorySample> {
            *self.samples_taken.lock().unwrap() += 1;
            *self.sample.lock().unwrap()
        }

        fn list_processes(&self) -> Vec<crate::memory_guard::ProcInfo> {
            self.procs.lock().unwrap().clone()
        }

        fn send_signal(&self, pid: u32, signal: Signal) -> Result<(), Errno> {
            self.signals_sent.lock().unwrap().push((pid, signal));
            Ok(())
        }

        fn current_time_rfc3339(&self) -> String {
            "2026-01-01T00:00:00Z".to_string()
        }
    }

    #[test]
    fn memory_guard_continues_sampling_during_hold_cap_grace() {
        let tmp = ShortTempDir::new("mem-grace");
        let t0 = Instant::now();
        let minute = Duration::from_secs(60);
        let grace = Duration::from_millis(500);
        let policy = RuntimePolicy {
            idle_minutes: 10,
            hold_cap_minutes: 1,
            memory_guard: MemoryGuardConfig::default(),
        };
        let state = make_test_shared_state(t0, policy, false, minute, grace, tmp.path.clone());
        {
            let mut st = state.lock().unwrap();
            st.workers.insert(
                1,
                WorkerLease {
                    worker_pid: Some(100),
                    forward_tunnels: 1,
                    reverse_tunnels: 0,
                },
            );
            st.recompute_lifecycle(t0);
        }

        let (push_tx, mut push_rx) = broadcast::channel::<SupervisorBroadcast>(16);
        let mut guard = MemoryGuard::new();
        let offender = crate::memory_guard::ProcInfo {
            pid: 9999,
            ppid: 100,
            pgid: 9999,
            sid: 9999,
            comm: "hog".to_string(),
            rss_bytes: 900 * 1024 * 1024,
            is_zombie: false,
            is_kthread: false,
        };
        let platform = FakeMemoryPlatform::new(
            Some(crate::memory_guard::MemorySample {
                used_bytes: 500 * 1024 * 1024,
                limit_bytes: 1024 * 1024 * 1024,
            }),
            vec![offender],
        );

        // Tick 1: Hold cap expires -> broadcasts HoldCapExpired and enters HoldCapGrace.
        let t_exp = t0 + Duration::from_secs(60);
        assert!(!step_guard_and_lifecycle(
            t_exp, &platform, &mut guard, &state, &push_tx
        ));
        assert_eq!(platform.sample_count(), 1);
        assert!(matches!(
            push_rx.try_recv(),
            Ok(SupervisorBroadcast::HoldCapExpired {
                hold_cap_minutes: 1
            })
        ));
        assert_eq!(
            state.lock().unwrap().lifecycle.phase(),
            LifecyclePhase::HoldCapGrace {
                since: t_exp,
                deadline: t_exp + grace,
            }
        );

        // Raise memory usage above the 90% soft threshold while inside HoldCapGrace.
        *platform.sample.lock().unwrap() = Some(crate::memory_guard::MemorySample {
            used_bytes: 950 * 1024 * 1024,
            limit_bytes: 1024 * 1024 * 1024,
        });

        // Tick 2 (mid-grace): MemoryGuard MUST still sample and intervene!
        let t_mid = t_exp + Duration::from_millis(250);
        assert!(!step_guard_and_lifecycle(
            t_mid, &platform, &mut guard, &state, &push_tx
        ));
        assert_eq!(platform.sample_count(), 2);
        assert_eq!(platform.signals(), vec![(9999, Signal::TERM)]);
        assert!(matches!(
            push_rx.try_recv(),
            Ok(SupervisorBroadcast::OomEvent { .. })
        ));
        assert_eq!(state.lock().unwrap().oom_buffer.len(), 1);

        // Tick 3 (at grace deadline, with no new Run): still samples memory guard and signals stop.
        let t_end = t_exp + grace;
        assert!(step_guard_and_lifecycle(
            t_end, &platform, &mut guard, &state, &push_tx
        ));
        assert_eq!(platform.sample_count(), 3);
    }

    struct FakeDindOps {
        spawn_queue: VecDeque<Result<u32, String>>,
        ping_results: VecDeque<bool>,
        default_ping: bool,
        perm_results: VecDeque<Result<(), String>>,
        log_tail: String,
        spawned_calls: Vec<bool>,
        shutdown_pids: Vec<u32>,
        removed_runtime_files: usize,
        log_lines: Vec<String>,
    }

    impl FakeDindOps {
        fn new() -> Self {
            Self {
                spawn_queue: VecDeque::new(),
                ping_results: VecDeque::new(),
                default_ping: false,
                perm_results: VecDeque::new(),
                log_tail: "dockerd test log tail".to_string(),
                spawned_calls: Vec::new(),
                shutdown_pids: Vec::new(),
                removed_runtime_files: 0,
                log_lines: Vec::new(),
            }
        }
    }

    impl DindOps for FakeDindOps {
        fn prepare_initial_env(&mut self, listen_socket: &Path) {
            let _ = fs::remove_file(listen_socket);
            ensure_parent_dir(listen_socket);
        }

        fn remove_stale_runtime_files(&mut self, listen_socket: &Path) {
            self.removed_runtime_files += 1;
            let _ = fs::remove_file(listen_socket);
        }

        fn spawn_dockerd(
            &mut self,
            _listen_socket: &Path,
            truncate_log: bool,
        ) -> Result<u32, String> {
            self.spawned_calls.push(truncate_log);
            self.spawn_queue
                .pop_front()
                .unwrap_or_else(|| Err("no scripted spawn result".to_string()))
        }

        async fn shutdown_dockerd(&mut self, pid: u32) {
            self.shutdown_pids.push(pid);
        }

        async fn ping_docker(&mut self, _listen_socket: &Path) -> bool {
            self.ping_results.pop_front().unwrap_or(self.default_ping)
        }

        fn apply_socket_perms(
            &mut self,
            _listen_socket: &Path,
            _socket_user: Option<&str>,
        ) -> Result<(), String> {
            self.perm_results.pop_front().unwrap_or(Ok(()))
        }

        fn read_log_tail(&self, _max_bytes: usize) -> String {
            self.log_tail.clone()
        }

        fn append_log_line(&mut self, line: &str) {
            self.log_lines.push(line.to_string());
        }
    }

    #[tokio::test]
    async fn dind_initial_boot_timeout_and_socket_perm_failure_stop_dockerd_without_restart() {
        let cfg = DindConfig {
            boot_timeout: Duration::from_secs(10),
            restart_window: Duration::from_secs(60),
            max_restarts_in_window: 3,
            backoff_base: Duration::from_secs(1),
        };
        let t0 = Instant::now();

        // Case A: Initial boot timeout terminates dockerd, records failure, and stays terminal.
        {
            let tmp = ShortTempDir::new("dind-boot-timeout");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(4242));
            ops.default_ping = false;

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock.clone(),
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: Some("ubuntu".to_string()),
                },
                Arc::clone(&state),
            );
            assert_eq!(
                driver.state(),
                &DindState::Booting {
                    pid: 4242,
                    deadline: t0 + cfg.boot_timeout,
                }
            );
            assert!(!driver.is_terminal());
            assert_eq!(state.lock().unwrap().dockerd_pid, Some(4242));
            assert!(!state.lock().unwrap().dind_ready);

            // Before deadline: stays Booting, does not stop dockerd.
            driver.on_tick(t0 + Duration::from_secs(5)).await;
            assert!(matches!(
                driver.state(),
                DindState::Booting { pid: 4242, .. }
            ));
            assert!(driver.ops.shutdown_pids.is_empty());

            // At deadline: stops dockerd, removes socket, records Failed, never restarts.
            driver.on_tick(t0 + Duration::from_secs(10)).await;
            assert_eq!(driver.ops.shutdown_pids, vec![4242]);
            assert!(driver.is_terminal());
            assert!(matches!(driver.state(), DindState::Failed { .. }));
            {
                let st = state.lock().unwrap();
                assert_eq!(st.dockerd_pid, None);
                assert!(!st.dind_ready);
                assert!(
                    st.dind_failed
                        .as_deref()
                        .is_some_and(|m| m.contains("dind_boot_timeout"))
                );
            }
            assert!(!ready.exists());
            assert!(failed.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("dind_boot_timeout")
            );

            // Subsequent exits/ticks must NOT enter crash-restart loop.
            driver.on_exited_pids(&[(4242, 1)], t0 + Duration::from_secs(11));
            driver.on_tick(t0 + Duration::from_secs(20)).await;
            assert_eq!(driver.ops.spawned_calls.len(), 1);
            assert!(matches!(driver.state(), DindState::Failed { .. }));
        }

        // Case B: Initial socket ownership/mode failure stops dockerd, records failure, and stays terminal.
        {
            let tmp = ShortTempDir::new("dind-sock-perm");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(4343));
            ops.ping_results.push_back(true);
            ops.perm_results
                .push_back(Err("failed chowning docker.sock: EPERM".to_string()));

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock.clone(),
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: Some("ubuntu".to_string()),
                },
                Arc::clone(&state),
            );
            fs::write(&sock, "dummy-sock").unwrap();

            driver.on_tick(t0 + Duration::from_secs(1)).await;
            assert_eq!(driver.ops.shutdown_pids, vec![4343]);
            assert!(!sock.exists());
            assert!(driver.is_terminal());
            assert_eq!(
                driver.state(),
                &DindState::Failed {
                    reason: "failed chowning docker.sock: EPERM".to_string(),
                }
            );
            {
                let st = state.lock().unwrap();
                assert_eq!(st.dockerd_pid, None);
                assert!(!st.dind_ready);
                assert_eq!(
                    st.dind_failed.as_deref(),
                    Some("failed chowning docker.sock: EPERM")
                );
            }
            assert!(!ready.exists());
            assert!(failed.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("failed chowning docker.sock: EPERM")
            );
            assert_eq!(driver.ops.spawned_calls.len(), 1);
        }

        // Case C: Premature dockerd exit during initial boot records Failed and stays terminal.
        {
            let tmp = ShortTempDir::new("dind-boot-exit");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(4444));
            ops.log_tail = "fatal: failed to start daemon".to_string();

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock,
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: None,
                },
                Arc::clone(&state),
            );
            driver.on_exited_pids(&[(4444, 1)], t0 + Duration::from_secs(1));
            assert!(driver.is_terminal());
            assert!(matches!(driver.state(), DindState::Failed { .. }));
            assert!(!state.lock().unwrap().dind_ready);
            assert!(!ready.exists());
            assert!(failed.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("dockerd exited before becoming ready")
            );
            driver.on_tick(t0 + Duration::from_secs(20)).await;
            assert_eq!(driver.ops.spawned_calls.len(), 1);
        }
    }

    #[tokio::test]
    async fn dind_post_ready_crash_respawn_failure_and_restart_budget_exhaustion_clear_readiness() {
        let cfg = DindConfig {
            boot_timeout: Duration::from_secs(10),
            restart_window: Duration::from_secs(60),
            max_restarts_in_window: 3,
            backoff_base: Duration::from_secs(1),
        };
        let t0 = Instant::now();

        // Case A: Crash -> BackoffRestarting -> WaitingReadyAfterRestart -> Ready (x3), then 4th crash exhausts budget.
        {
            let tmp = ShortTempDir::new("dind-budget");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(100));
            ops.spawn_queue.push_back(Ok(101));
            ops.spawn_queue.push_back(Ok(102));
            ops.spawn_queue.push_back(Ok(103));
            ops.default_ping = true;

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock.clone(),
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: None,
                },
                Arc::clone(&state),
            );
            driver.on_tick(t0 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 100 });
            assert!(state.lock().unwrap().dind_ready);
            assert!(ready.exists());
            assert!(!failed.exists());

            // Crash 1 (backoff = 1s): immediately clears readiness and ready_file!
            let t_c1 = t0 + Duration::from_secs(2);
            driver.on_exited_pids(&[(100, 137)], t_c1);
            assert_eq!(
                driver.state(),
                &DindState::BackoffRestarting {
                    restart_at: t_c1 + Duration::from_secs(1),
                }
            );
            assert!(!state.lock().unwrap().dind_ready);
            assert_eq!(state.lock().unwrap().dockerd_pid, None);
            assert!(!ready.exists());
            assert!(!failed.exists());

            // Before backoff expires: no respawn yet.
            driver.on_tick(t_c1 + Duration::from_millis(500)).await;
            assert!(matches!(
                driver.state(),
                DindState::BackoffRestarting { .. }
            ));

            // At backoff deadline: respawns pid 101 -> WaitingReadyAfterRestart.
            let t_r1 = t_c1 + Duration::from_secs(1);
            driver.on_tick(t_r1).await;
            assert_eq!(
                driver.state(),
                &DindState::WaitingReadyAfterRestart {
                    pid: 101,
                    deadline: t_r1 + cfg.boot_timeout,
                }
            );
            assert!(!state.lock().unwrap().dind_ready);
            assert!(!ready.exists());

            // Ping succeeds -> Ready { pid: 101 }, ready_file restored.
            driver.on_tick(t_r1 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 101 });
            assert!(state.lock().unwrap().dind_ready);
            assert!(ready.exists());

            // Crash 2 (backoff = 2s) -> pid 102 -> Ready.
            let t_c2 = t_r1 + Duration::from_secs(1);
            driver.on_exited_pids(&[(101, 1)], t_c2);
            assert_eq!(
                driver.state(),
                &DindState::BackoffRestarting {
                    restart_at: t_c2 + Duration::from_secs(2),
                }
            );
            let t_r2 = t_c2 + Duration::from_secs(2);
            driver.on_tick(t_r2).await;
            assert!(matches!(
                driver.state(),
                DindState::WaitingReadyAfterRestart { pid: 102, .. }
            ));
            driver.on_tick(t_r2 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 102 });

            // Crash 3 (backoff = 4s) -> pid 103 -> Ready.
            let t_c3 = t_r2 + Duration::from_secs(1);
            driver.on_exited_pids(&[(102, 1)], t_c3);
            assert_eq!(
                driver.state(),
                &DindState::BackoffRestarting {
                    restart_at: t_c3 + Duration::from_secs(4),
                }
            );
            let t_r3 = t_c3 + Duration::from_secs(4);
            driver.on_tick(t_r3).await;
            assert!(matches!(
                driver.state(),
                DindState::WaitingReadyAfterRestart { pid: 103, .. }
            ));
            driver.on_tick(t_r3 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 103 });
            assert!(state.lock().unwrap().dind_ready);
            assert!(ready.exists());

            // Crash 4 (within 60s window): RestartBudgetExhausted -> clears readiness and writes failed marker!
            let t_c4 = t_r3 + Duration::from_secs(1);
            driver.on_exited_pids(&[(103, 1)], t_c4);
            assert!(matches!(
                driver.state(),
                DindState::RestartBudgetExhausted { .. }
            ));
            assert!(driver.is_terminal());
            {
                let st = state.lock().unwrap();
                assert_eq!(st.dockerd_pid, None);
                assert!(!st.dind_ready);
                assert!(
                    st.dind_failed
                        .as_deref()
                        .is_some_and(|m| m.contains("dind_restart_budget"))
                );
            }
            assert!(!ready.exists());
            assert!(failed.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("dind_restart_budget")
            );
            assert!(
                driver
                    .ops
                    .log_lines
                    .iter()
                    .any(|l| l.contains("dind_restart_budget"))
            );

            // Further ticks must not spawn any more dockerd instances.
            driver.on_tick(t_c4 + Duration::from_secs(10)).await;
            assert_eq!(driver.ops.spawned_calls, vec![true, false, false, false]);
        }

        // Case B: Post-ready crash whose respawn fails clears readiness and records Failed.
        {
            let tmp = ShortTempDir::new("dind-respawn-fail");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(200));
            ops.spawn_queue
                .push_back(Err("ENOENT: dockerd missing".to_string()));
            ops.default_ping = true;

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock.clone(),
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: None,
                },
                Arc::clone(&state),
            );
            driver.on_tick(t0 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 200 });
            assert!(ready.exists());

            let t_c1 = t0 + Duration::from_secs(2);
            driver.on_exited_pids(&[(200, 1)], t_c1);
            assert!(!ready.exists());
            assert!(!state.lock().unwrap().dind_ready);

            driver.on_tick(t_c1 + Duration::from_secs(1)).await;
            assert!(matches!(driver.state(), DindState::Failed { .. }));
            assert!(driver.is_terminal());
            {
                let st = state.lock().unwrap();
                assert_eq!(st.dockerd_pid, None);
                assert!(!st.dind_ready);
                assert!(
                    st.dind_failed
                        .as_deref()
                        .is_some_and(|m| m.contains("failed respawning dockerd after crash"))
                );
            }
            assert!(!ready.exists());
            assert!(failed.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("failed respawning dockerd after crash")
            );
        }

        // Case C: Post-restart socket ownership/mode failure stops respawned dockerd and records Failed.
        {
            let tmp = ShortTempDir::new("dind-restart-perm");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(300));
            ops.spawn_queue.push_back(Ok(301));
            ops.default_ping = true;
            ops.perm_results.push_back(Ok(()));
            ops.perm_results
                .push_back(Err("failed chmod on docker.sock after restart".to_string()));

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock,
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: Some("ubuntu".to_string()),
                },
                Arc::clone(&state),
            );
            driver.on_tick(t0 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 300 });

            let t_c1 = t0 + Duration::from_secs(2);
            driver.on_exited_pids(&[(300, 1)], t_c1);
            driver.on_tick(t_c1 + Duration::from_secs(1)).await;
            assert!(matches!(
                driver.state(),
                DindState::WaitingReadyAfterRestart { pid: 301, .. }
            ));

            driver
                .on_tick(t_c1 + Duration::from_secs(1) + Duration::from_millis(100))
                .await;
            assert_eq!(driver.ops.shutdown_pids, vec![301]);
            assert!(driver.is_terminal());
            assert!(matches!(driver.state(), DindState::Failed { .. }));
            assert!(!state.lock().unwrap().dind_ready);
            assert!(!ready.exists());
            assert!(failed.exists());
        }

        // Case D: Post-restart boot timeout stops respawned dockerd and records Failed.
        {
            let tmp = ShortTempDir::new("dind-restart-timeout");
            let sock = tmp.path.join("docker.sock");
            let ready = tmp.path.join("dind.ready");
            let failed = tmp.path.join("dind.failed");
            let state = make_test_shared_state(
                t0,
                default_supervisor_policy(0, 60),
                false,
                Duration::from_secs(60),
                HOLD_CAP_SHUTDOWN_GRACE,
                tmp.path.clone(),
            );
            let mut ops = FakeDindOps::new();
            ops.spawn_queue.push_back(Ok(400));
            ops.spawn_queue.push_back(Ok(401));
            ops.ping_results.push_back(true);
            ops.default_ping = false;

            let mut driver = DindDriver::start(
                t0,
                cfg,
                ops,
                DindPaths {
                    listen_socket: sock,
                    ready_file: ready.clone(),
                    failed_file: failed.clone(),
                    socket_user: None,
                },
                Arc::clone(&state),
            );
            driver.on_tick(t0 + Duration::from_millis(100)).await;
            assert_eq!(driver.state(), &DindState::Ready { pid: 400 });

            let t_c1 = t0 + Duration::from_secs(2);
            driver.on_exited_pids(&[(400, 1)], t_c1);
            let t_r1 = t_c1 + Duration::from_secs(1);
            driver.on_tick(t_r1).await;
            assert!(matches!(
                driver.state(),
                DindState::WaitingReadyAfterRestart { pid: 401, .. }
            ));

            driver.on_tick(t_r1 + cfg.boot_timeout).await;
            assert_eq!(driver.ops.shutdown_pids, vec![401]);
            assert!(driver.is_terminal());
            assert!(matches!(driver.state(), DindState::Failed { .. }));
            assert!(!state.lock().unwrap().dind_ready);
            assert!(!ready.exists());
            assert!(
                fs::read_to_string(&failed)
                    .unwrap()
                    .contains("dind_boot_timeout")
            );
        }
    }

    #[test]
    fn verify_linux_supervisor_pid_fails_closed_on_proc_io_errors() {
        let perm_err = verify_linux_supervisor_pid_with(
            4242,
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ))
            },
            |_| unreachable!("stat should not be read when cmdline open fails"),
        )
        .expect_err("PermissionDenied reading /proc/<pid>/cmdline must fail closed");
        assert!(
            perm_err.contains("refusing to signal pid 4242")
                && perm_err.contains("/proc/4242/cmdline"),
            "unexpected error: {perm_err}"
        );

        let io_err = verify_linux_supervisor_pid_with(
            4242,
            |_| Err(std::io::Error::other("procfs I/O failure")),
            |_| unreachable!("stat should not be read when cmdline open fails"),
        )
        .expect_err("non-NotFound I/O error reading /proc/<pid>/cmdline must fail closed");
        assert!(
            io_err.contains("refusing to signal pid 4242") && io_err.contains("procfs I/O failure"),
            "unexpected error: {io_err}"
        );

        // NotFound still means the process already exited.
        assert_eq!(
            verify_linux_supervisor_pid_with(
                4242,
                |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone")),
                |_| unreachable!(),
            ),
            Ok(false)
        );

        // Matching cmdline verifies true; unrelated cmdline fails closed; zombie empty cmdline -> Ok(false).
        assert_eq!(
            verify_linux_supervisor_pid_with(
                4242,
                |_| Ok(b"/usr/local/bin/offrigd\0supervisor\0--background\0".to_vec()),
                |_| unreachable!(),
            ),
            Ok(true)
        );
        assert!(
            verify_linux_supervisor_pid_with(
                4242,
                |_| Ok(b"/usr/bin/sleep\x0060\0".to_vec()),
                |_| unreachable!(),
            )
            .is_err()
        );
        assert_eq!(
            verify_linux_supervisor_pid_with(
                4242,
                |_| Ok(Vec::new()),
                |_| Ok("4242 (offrigd) Z 1 4242 4242 0 -1".to_string()),
            ),
            Ok(false)
        );
        assert!(
            verify_linux_supervisor_pid_with(
                4242,
                |_| Ok(Vec::new()),
                |_| Ok("4242 (kworker) S 2 0 0 0 -1".to_string()),
            )
            .is_err()
        );
    }
}
