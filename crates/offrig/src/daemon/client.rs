//! Thin-client IPC connector, atomic `daemon.lock`-serialized lazy auto-start,
//! binary-digest self-heal, management invalidation notice, and `offrig daemon`
//! command handlers (`ADR-0011`).

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use offrig_protocol::ProtocolLimits;
use tokio::net::UnixStream;

use crate::daemon::ipc::{
    DAEMON_IPC_VERSION, DaemonEvent, DaemonHello, DaemonRequest, DaemonStatusReport, DaemonWelcome,
    read_ipc_control, write_ipc_control,
};
use crate::daemon::{DaemonConfig, DaemonPaths, StartupLockGuard, is_pid_lock_held};
use crate::error::OffrigError;
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

const INVALIDATE_TIMEOUT: Duration = Duration::from_millis(200);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Result of attempting to connect to (or lazily start) the **Local daemon**.
pub enum DaemonConnectOutcome {
    Connected {
        stream: UnixStream,
        pid: u32,
        build_digest: String,
    },
    /// An older daemon binary is currently serving `active_runs > 0` active Runs;
    /// callers (`Run`, `shell`, `sync pull`) should warn and fall back in-process.
    FallbackBusy { active_runs: usize },
}

/// Spawn detached `offrig daemon run` (100% safe Rust under `unsafe_code = "forbid"`).
pub fn spawn_detached_daemon_process(cfg: &DaemonConfig) -> Result<(), OffrigError> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "run"])
        .env(crate::daemon::ENV_DAEMON_SOCK, &cfg.paths.socket_path)
        .env(
            crate::daemon::ENV_DAEMON_IDLE_SECS,
            cfg.idle_timeout.as_secs().to_string(),
        )
        .env(
            crate::daemon::ENV_DAEMON_MAX_WATCHES,
            cfg.max_watches.to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    cmd.spawn().map_err(|err| {
        OffrigError::Sync(format!("failed spawning detached Local daemon: {err}"))
    })?;
    Ok(())
}

/// Connect to the **Local daemon**, lazily starting or replacing it under `daemon.lock`
/// if not running or if an idle version-mismatched daemon was detected.
pub async fn connect_or_start(
    cfg: &DaemonConfig,
    allow_version_mismatch: bool,
) -> Result<DaemonConnectOutcome, OffrigError> {
    connect_or_start_with_spawner(cfg, allow_version_mismatch, |c| {
        spawn_detached_daemon_process(c)
    })
    .await
}

/// Same as [`connect_or_start`], accepting a custom spawner hook for deterministic
/// `FakeProvider` + Unix-socket tests.
pub async fn connect_or_start_with_spawner<F>(
    cfg: &DaemonConfig,
    allow_version_mismatch: bool,
    mut spawner: F,
) -> Result<DaemonConnectOutcome, OffrigError>
where
    F: FnMut(&DaemonConfig) -> Result<(), OffrigError>,
{
    let limits = ProtocolLimits::from_env().unwrap_or_default();

    // Fast path: try connecting directly without taking `daemon.lock`.
    match try_connect_and_hello(
        &cfg.paths,
        &cfg.build_digest,
        allow_version_mismatch,
        &limits,
    )
    .await
    {
        Ok(Some(HelloStep::Ready {
            stream,
            pid,
            build_digest,
        })) => {
            return Ok(DaemonConnectOutcome::Connected {
                stream,
                pid,
                build_digest,
            });
        }
        Ok(Some(HelloStep::Busy { active_runs })) => {
            return Ok(DaemonConnectOutcome::FallbackBusy { active_runs });
        }
        Ok(Some(HelloStep::VersionMismatchExiting)) | Ok(None) => {}
        Err(err) => return Err(err),
    }

    // Slow path: serialize cold-start / stale-socket cleanup / version-mismatch respawn
    // under `daemon.lock` (blocking `flock` run on a blocking thread so async tasks never stall).
    let paths_clone = cfg.paths.clone();
    let _startup_lock =
        tokio::task::spawn_blocking(move || StartupLockGuard::acquire(&paths_clone))
            .await
            .map_err(|err| OffrigError::Sync(format!("daemon lock task failed: {err}")))??;

    // Wait briefly if an exiting version-mismatched daemon is still releasing `daemon.pid`.
    let deadline = Instant::now() + cfg.start_timeout;
    loop {
        match try_connect_and_hello(
            &cfg.paths,
            &cfg.build_digest,
            allow_version_mismatch,
            &limits,
        )
        .await
        {
            Ok(Some(HelloStep::Ready {
                stream,
                pid,
                build_digest,
            })) => {
                return Ok(DaemonConnectOutcome::Connected {
                    stream,
                    pid,
                    build_digest,
                });
            }
            Ok(Some(HelloStep::Busy { active_runs })) => {
                return Ok(DaemonConnectOutcome::FallbackBusy { active_runs });
            }
            Ok(Some(HelloStep::VersionMismatchExiting)) => {
                if Instant::now() >= deadline {
                    return Err(OffrigError::Sync(format!(
                        "exceeded `start_timeout` ({} ms) waiting for older Local daemon to exit \
                         (raise `{}` or pass `--no-daemon`)",
                        cfg.start_timeout.as_millis(),
                        crate::daemon::ENV_DAEMON_START_TIMEOUT_MS
                    )));
                }
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
            Ok(None) => {
                // Socket missing or connection refused. If `daemon.pid` lock is NOT held,
                // any leftover socket is stale and safe to remove before spawning.
                if is_pid_lock_held(&cfg.paths)? {
                    if Instant::now() >= deadline {
                        return Err(OffrigError::Sync(format!(
                            "exceeded `start_timeout` ({} ms) waiting for Local daemon socket `{}` \
                             (raise `{}` or pass `--no-daemon`)",
                            cfg.start_timeout.as_millis(),
                            cfg.paths.socket_path.display(),
                            crate::daemon::ENV_DAEMON_START_TIMEOUT_MS
                        )));
                    }
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                }
                let _ = fs::remove_file(&cfg.paths.socket_path);
                break;
            }
            Err(err) => return Err(err),
        }
    }

    // Spawn the daemon and poll until ready or `start_timeout` expires.
    spawner(cfg)?;

    loop {
        match try_connect_and_hello(
            &cfg.paths,
            &cfg.build_digest,
            allow_version_mismatch,
            &limits,
        )
        .await
        {
            Ok(Some(HelloStep::Ready {
                stream,
                pid,
                build_digest,
            })) => {
                return Ok(DaemonConnectOutcome::Connected {
                    stream,
                    pid,
                    build_digest,
                });
            }
            Ok(Some(HelloStep::Busy { active_runs })) => {
                return Ok(DaemonConnectOutcome::FallbackBusy { active_runs });
            }
            Ok(Some(HelloStep::VersionMismatchExiting)) | Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(OffrigError::Sync(format!(
                        "timed out after {} ms waiting for Local daemon to start on `{}` \
                         (raise `{}` or pass `--no-daemon`)",
                        cfg.start_timeout.as_millis(),
                        cfg.paths.socket_path.display(),
                        crate::daemon::ENV_DAEMON_START_TIMEOUT_MS
                    )));
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            Err(err) => return Err(err),
        }
    }
}

enum HelloStep {
    Ready {
        stream: UnixStream,
        pid: u32,
        build_digest: String,
    },
    VersionMismatchExiting,
    Busy {
        active_runs: usize,
    },
}

async fn try_connect_and_hello(
    paths: &DaemonPaths,
    build_digest: &str,
    allow_version_mismatch: bool,
    limits: &ProtocolLimits,
) -> Result<Option<HelloStep>, OffrigError> {
    let mut stream = match UnixStream::connect(&paths.socket_path).await {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };

    let hello = DaemonHello {
        ipc_version: DAEMON_IPC_VERSION,
        build_digest: build_digest.to_string(),
        allow_version_mismatch,
    };
    if write_ipc_control(&mut stream, &hello, limits)
        .await
        .is_err()
    {
        return Ok(None);
    }

    let welcome: DaemonWelcome = match read_ipc_control(&mut stream, limits).await {
        Ok(w) => w,
        Err(_) => return Ok(None),
    };

    match welcome {
        DaemonWelcome::Ready {
            pid, build_digest, ..
        } => Ok(Some(HelloStep::Ready {
            stream,
            pid,
            build_digest,
        })),
        DaemonWelcome::VersionMismatchExiting => Ok(Some(HelloStep::VersionMismatchExiting)),
        DaemonWelcome::VersionMismatchBusy { active_runs } => {
            Ok(Some(HelloStep::Busy { active_runs }))
        }
        DaemonWelcome::Error { message, .. } => Err(OffrigError::Sync(message)),
    }
}

/// Best-effort (200 ms timeout) notice sent by mutating management commands (`sandbox stop/rm/reset`,
/// `snap rollback`) to evict warm pooled sessions without ever starting the daemon.
pub async fn best_effort_invalidate_sandbox(
    rig: &str,
    sandbox_id: Option<&str>,
    worktree_hash: Option<&str>,
) {
    let Ok(cfg) = DaemonConfig::from_env() else {
        return;
    };
    best_effort_invalidate_sandbox_at(
        &cfg.paths,
        &cfg.build_digest,
        rig,
        sandbox_id,
        worktree_hash,
    )
    .await;
}

pub async fn best_effort_invalidate_sandbox_at(
    paths: &DaemonPaths,
    build_digest: &str,
    rig: &str,
    sandbox_id: Option<&str>,
    worktree_hash: Option<&str>,
) {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let _ = tokio::time::timeout(INVALIDATE_TIMEOUT, async {
        let Ok(Some(HelloStep::Ready { mut stream, .. })) =
            try_connect_and_hello(paths, build_digest, true, &limits).await
        else {
            return;
        };
        let req = DaemonRequest::InvalidateSandbox {
            rig: rig.to_string(),
            sandbox_id: sandbox_id.map(str::to_owned),
            worktree_hash: worktree_hash.map(str::to_owned),
        };
        if write_ipc_control(&mut stream, &req, &limits).await.is_ok() {
            let _: Result<DaemonEvent, _> = read_ipc_control(&mut stream, &limits).await;
        }
    })
    .await;
}

/// Query `offrig daemon status` (allows version mismatch, never auto-starts or resets idle timer).
pub async fn query_daemon_status(cfg: &DaemonConfig) -> Result<DaemonStatusReport, OffrigError> {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    if let Ok(Some(HelloStep::Ready { mut stream, .. })) =
        try_connect_and_hello(&cfg.paths, &cfg.build_digest, true, &limits).await
    {
        write_ipc_control(&mut stream, &DaemonRequest::Status, &limits).await?;
        match read_ipc_control::<_, DaemonEvent>(&mut stream, &limits).await? {
            DaemonEvent::Status(report) => return Ok(*report),
            DaemonEvent::Error { message, .. } => return Err(OffrigError::Sync(message)),
            other => {
                return Err(OffrigError::Sync(format!(
                    "unexpected response to daemon status: {other:?}"
                )));
            }
        }
    }

    Ok(DaemonStatusReport {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        running: false,
        pid: None,
        socket_path: cfg.paths.socket_path.to_string_lossy().into_owned(),
        build_digest: None,
        uptime_secs: None,
        idle_secs: None,
        idle_timeout_secs: cfg.idle_timeout.as_secs(),
        active_runs: 0,
        active_tunnels: 0,
        pooled_sessions: Vec::new(),
        watched_worktrees: Vec::new(),
    })
}

/// Machine-readable daemon action reported in `offrig update --json` (`ADR-0022`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonUpdateAction {
    NotRunning,
    Stopped,
    BusyDeferred,
    AlreadyCurrent,
    RestartRequired,
}

/// Outcome of post-update idle-only **Local daemon** handshake (`ADR-0011`, `ADR-0022`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonUpdateOutcome {
    NotRunning,
    Stopped,
    BusyDeferred { active_runs: usize },
    AlreadyCurrent,
    RestartRequired { detail: String },
}

impl DaemonUpdateOutcome {
    pub fn action(&self) -> DaemonUpdateAction {
        match self {
            Self::NotRunning => DaemonUpdateAction::NotRunning,
            Self::Stopped => DaemonUpdateAction::Stopped,
            Self::BusyDeferred { .. } => DaemonUpdateAction::BusyDeferred,
            Self::AlreadyCurrent => DaemonUpdateAction::AlreadyCurrent,
            Self::RestartRequired { .. } => DaemonUpdateAction::RestartRequired,
        }
    }
}

/// Connect to an already-running **Local daemon** with `DaemonHello { allow_version_mismatch: false,
/// build_digest: new_build_digest }` so an idle daemon stops cleanly without disturbing active
/// **Runs** or port-forward tunnels, never auto-starting a daemon and never failing the caller.
pub async fn stop_idle_daemon_for_update(
    paths: &DaemonPaths,
    new_build_digest: &str,
) -> DaemonUpdateOutcome {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let mut stream = match UnixStream::connect(&paths.socket_path).await {
        Ok(s) => s,
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return DaemonUpdateOutcome::NotRunning;
        }
        Err(err) => {
            return DaemonUpdateOutcome::RestartRequired {
                detail: format!("failed connecting to Local daemon socket: {err}"),
            };
        }
    };

    let hello = DaemonHello {
        ipc_version: DAEMON_IPC_VERSION,
        build_digest: new_build_digest.to_string(),
        allow_version_mismatch: false,
    };
    let handshake = tokio::time::timeout(Duration::from_secs(2), async {
        write_ipc_control(&mut stream, &hello, &limits).await?;
        read_ipc_control::<_, DaemonWelcome>(&mut stream, &limits).await
    })
    .await;

    let welcome = match handshake {
        Ok(Ok(w)) => w,
        Ok(Err(err)) => {
            return DaemonUpdateOutcome::RestartRequired {
                detail: format!("Local daemon handshake failed: {err}"),
            };
        }
        Err(_) => {
            return DaemonUpdateOutcome::RestartRequired {
                detail: "timed out during Local daemon handshake".to_string(),
            };
        }
    };

    drop(stream);

    match welcome {
        DaemonWelcome::Ready { .. } => DaemonUpdateOutcome::AlreadyCurrent,
        DaemonWelcome::VersionMismatchBusy { active_runs } => {
            DaemonUpdateOutcome::BusyDeferred { active_runs }
        }
        DaemonWelcome::VersionMismatchExiting => {
            let deadline = Instant::now() + STOP_WAIT_TIMEOUT;
            loop {
                match is_pid_lock_held(paths) {
                    Ok(false) => return DaemonUpdateOutcome::Stopped,
                    Ok(true) => {
                        if Instant::now() >= deadline {
                            return DaemonUpdateOutcome::RestartRequired {
                                detail: "Local daemon did not release daemon.pid within 5s"
                                    .to_string(),
                            };
                        }
                        tokio::time::sleep(POLL_INTERVAL).await;
                    }
                    Err(err) => {
                        return DaemonUpdateOutcome::RestartRequired {
                            detail: format!("failed checking daemon.pid lock: {err}"),
                        };
                    }
                }
            }
        }
        DaemonWelcome::Error { code, message } => DaemonUpdateOutcome::RestartRequired {
            detail: format!("{code}: {message}"),
        },
    }
}

/// Stop the **Local daemon** if running (allows version mismatch, drains up to 5 s, idempotent).
pub async fn stop_daemon(cfg: &DaemonConfig) -> Result<bool, OffrigError> {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let Some(HelloStep::Ready { mut stream, .. }) =
        try_connect_and_hello(&cfg.paths, &cfg.build_digest, true, &limits).await?
    else {
        return Ok(false);
    };

    write_ipc_control(&mut stream, &DaemonRequest::Stop, &limits).await?;
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        read_ipc_control::<_, DaemonEvent>(&mut stream, &limits),
    )
    .await;
    drop(stream);

    let deadline = Instant::now() + STOP_WAIT_TIMEOUT;
    while is_pid_lock_held(&cfg.paths)? && Instant::now() < deadline {
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    Ok(true)
}

/// Start the **Local daemon** idempotently (`offrig daemon start`).
/// Fails with exit `125` if an older busy daemon is serving active Runs.
pub async fn start_daemon(cfg: &DaemonConfig) -> Result<u32, OffrigError> {
    match connect_or_start(cfg, false).await? {
        DaemonConnectOutcome::Connected { pid, .. } => Ok(pid),
        DaemonConnectOutcome::FallbackBusy { active_runs } => Err(OffrigError::Cli(format!(
            "an older Local daemon is currently serving {active_runs} active Run(s); \
             wait for them to finish or run `offrig daemon stop` before restarting"
        ))),
    }
}

/// Render human-readable `offrig daemon status` text.
pub fn format_daemon_status(report: &DaemonStatusReport) -> String {
    if !report.running {
        return format!("Local daemon: stopped\nSocket: {}\n", report.socket_path);
    }
    let mut out = String::new();
    out.push_str(&format!(
        "Local daemon: running (pid {})\n",
        report.pid.unwrap_or(0)
    ));
    out.push_str(&format!("Socket: {}\n", report.socket_path));
    if let Some(up) = report.uptime_secs {
        out.push_str(&format!("Uptime: {up}s\n"));
    }
    if let Some(idle) = report.idle_secs {
        out.push_str(&format!("Idle: {idle}s / {}s\n", report.idle_timeout_secs));
    }
    out.push_str(&format!(
        "Active Runs: {}  Active Tunnels: {}\n",
        report.active_runs, report.active_tunnels
    ));
    if !report.pooled_sessions.is_empty() {
        out.push_str(&format!(
            "Pooled sessions ({}):\n",
            report.pooled_sessions.len()
        ));
        for s in &report.pooled_sessions {
            let state = if s.connected { "connected" } else { "closed" };
            out.push_str(&format!(
                "  - {}:{} [{}] active_runs={} idle={}s\n",
                s.rig, s.sandbox_id, state, s.active_runs, s.idle_secs
            ));
        }
    }
    if !report.watched_worktrees.is_empty() {
        out.push_str(&format!(
            "Watched Worktrees ({}):\n",
            report.watched_worktrees.len()
        ));
        for w in &report.watched_worktrees {
            let mode = if w.degraded_polling {
                "degraded-polling"
            } else {
                "watching"
            };
            out.push_str(&format!(
                "  - {} [{}] files={} idle={}s\n",
                w.worktree_root, mode, w.files_indexed, w.idle_secs
            ));
        }
    }
    out
}
