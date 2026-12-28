//! **Local daemon** Unix-socket server (`offrig daemon run`) with warm `yamux` pool,
//! live `notify` watcher index, binary-digest self-heal, and two-tier idle self-exit (`ADR-0011`).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use offrig_protocol::{
    GitCredentialRequest, GitCredentialResponse, OomEvent, PROTOCOL_VERSION, ProtocolLimits,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};

use crate::daemon::ipc::{
    DAEMON_IPC_VERSION, DaemonClientControl, DaemonEvent, DaemonHello, DaemonRequest,
    DaemonStatusReport, DaemonWelcome, IPC_KIND_CONTROL, IPC_KIND_STDERR, IPC_KIND_STDIN,
    IPC_KIND_STDOUT, read_ipc_control, read_ipc_envelope, write_ipc_chunked, write_ipc_control,
};
use crate::daemon::pool::{DaemonPool, ProviderFactory};
use crate::daemon::{DaemonConfig, PidLockGuard, unlink_socket_if_same_inode};
use crate::error::OffrigError;
use crate::git_cred::DynamicSecretCollector;
use crate::progress::{ProgressEvent, ProgressTiming};
use crate::runner::{
    ExecutionSink, ForwardSink, ForwardStopSignal, RunInputControl,
    execute_forward_core_with_owned_provider, execute_run_core_with_owned_provider,
    execute_sync_pull_core_with_owned_provider,
};
use crate::sync::SyncStats;
use crate::telemetry::{TELEMETRY_SCHEMA_VERSION, WritebackStats};
use crate::tunnels::{ForwardPortSpec, ReversePortSpec};

const IDLE_COALESCE_INTERVAL: Duration = Duration::from_millis(50);

struct AdmissionState {
    draining: bool,
    admitted_ops: usize,
}

/// Atomic admission/drain gate ensuring version-mismatch drains and idle self-exit never
/// race with a newly admitted `Run`, `SyncPull`, or `Forward` still booting before `begin_run`.
struct AdmissionController {
    state: StdMutex<AdmissionState>,
    pool: Arc<DaemonPool>,
}

impl AdmissionController {
    fn new(pool: Arc<DaemonPool>) -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(AdmissionState {
                draining: false,
                admitted_ops: 0,
            }),
            pool,
        })
    }

    fn begin_drain(&self) {
        let mut state = self.state.lock().expect("daemon admission mutex");
        state.draining = true;
    }

    fn try_begin_version_mismatch_drain(&self) -> Result<(), usize> {
        let mut state = self.state.lock().expect("daemon admission mutex");
        let busy = state
            .admitted_ops
            .max(self.pool.active_runs() + self.pool.active_tunnels());
        if busy == 0 {
            state.draining = true;
            Ok(())
        } else {
            Err(busy)
        }
    }

    fn try_admit(self: &Arc<Self>) -> Option<AdmittedOpGuard> {
        let mut state = self.state.lock().expect("daemon admission mutex");
        if state.draining {
            return None;
        }
        state.admitted_ops += 1;
        self.pool.set_admitted_ops(state.admitted_ops);
        Some(AdmittedOpGuard {
            controller: Arc::clone(self),
            touch_activity_on_drop: false,
        })
    }

    fn try_begin_idle_exit(&self, idle_timeout: Duration) -> bool {
        let mut state = self.state.lock().expect("daemon admission mutex");
        if state.admitted_ops == 0
            && self.pool.active_runs() == 0
            && self.pool.active_tunnels() == 0
            && self.pool.idle_elapsed() >= idle_timeout
        {
            state.draining = true;
            true
        } else {
            false
        }
    }
}

struct AdmittedOpGuard {
    controller: Arc<AdmissionController>,
    touch_activity_on_drop: bool,
}

impl AdmittedOpGuard {
    fn mark_active_op(&mut self) {
        self.touch_activity_on_drop = true;
    }
}

impl Drop for AdmittedOpGuard {
    fn drop(&mut self) {
        {
            let mut state = self
                .controller
                .state
                .lock()
                .expect("daemon admission mutex");
            state.admitted_ops = state.admitted_ops.saturating_sub(1);
            self.controller.pool.set_admitted_ops(state.admitted_ops);
        }
        if self.touch_activity_on_drop {
            self.controller.pool.touch_activity();
        }
    }
}

/// Handle returned by [`DaemonServer::bind`] allowing tests or `daemon run` to await
/// server completion or request graceful shutdown.
pub struct BoundDaemonServer {
    config: DaemonConfig,
    listener: UnixListener,
    socket_dev_ino: (u64, u64),
    _pid_lock: PidLockGuard,
    factory: Arc<dyn ProviderFactory>,
    pool: Arc<DaemonPool>,
    admission: Arc<AdmissionController>,
    shutdown_notify: Arc<Notify>,
}

impl BoundDaemonServer {
    /// Bind the daemon's Unix socket after acquiring the non-blocking `daemon.pid` lock.
    ///
    /// Returns `Ok(None)` if another live daemon already owns `daemon.pid`.
    pub fn bind(
        config: DaemonConfig,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<Option<Self>, OffrigError> {
        let Some(mut pid_lock) = PidLockGuard::try_acquire(&config.paths)? else {
            return Ok(None);
        };
        pid_lock.write_pid(std::process::id())?;

        // Safe to remove any stale socket file because we exclusively own `daemon.pid`.
        let _ = fs::remove_file(&config.paths.socket_path);
        let listener = UnixListener::bind(&config.paths.socket_path).map_err(|err| {
            OffrigError::Sync(format!(
                "failed binding Local daemon socket `{}`: {err}",
                config.paths.socket_path.display()
            ))
        })?;
        fs::set_permissions(&config.paths.socket_path, fs::Permissions::from_mode(0o600))?;
        let sock_meta = fs::symlink_metadata(&config.paths.socket_path)?;
        let socket_dev_ino = (sock_meta.dev(), sock_meta.ino());
        let pool = Arc::new(DaemonPool::new(config.max_watches));
        let admission = AdmissionController::new(Arc::clone(&pool));

        Ok(Some(Self {
            config,
            listener,
            socket_dev_ino,
            _pid_lock: pid_lock,
            factory,
            pool,
            admission,
            shutdown_notify: Arc::new(Notify::new()),
        }))
    }

    pub fn pool(&self) -> Arc<DaemonPool> {
        Arc::clone(&self.pool)
    }

    pub fn shutdown_trigger(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown_notify)
    }

    /// Run the daemon accept + maintenance loop until `Stop`, idle self-exit,
    /// version-mismatch drain, or `SIGINT`/`SIGTERM`.
    pub async fn serve(self) -> Result<(), OffrigError> {
        let Self {
            config,
            listener,
            socket_dev_ino,
            _pid_lock,
            factory,
            pool,
            admission,
            shutdown_notify,
        } = self;

        // Ignore SIGHUP safely so terminal hangup never kills a detached daemon.
        let mut sighup = signal(SignalKind::hangup())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;

        let watch_ttl = config.watch_ttl();
        let tick_period = (watch_ttl / 2)
            .min(Duration::from_secs(1))
            .max(IDLE_COALESCE_INTERVAL);
        let mut maintenance_tick = tokio::time::interval(tick_period);
        maintenance_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut telemetry_tick = tokio::time::interval(Duration::from_secs(60));
        telemetry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        telemetry_tick.tick().await;

        let mut conn_tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    while conn_tasks.try_join_next().is_some() {}
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let cfg = config.clone();
                            let factory = Arc::clone(&factory);
                            let pool = Arc::clone(&pool);
                            let admission = Arc::clone(&admission);
                            let shutdown = Arc::clone(&shutdown_notify);
                            conn_tasks.spawn(async move {
                                handle_connection(
                                    stream,
                                    cfg,
                                    factory,
                                    pool,
                                    admission,
                                    shutdown,
                                )
                                .await;
                            });
                        }
                        Err(_) => break,
                    }
                }
                _ = maintenance_tick.tick() => {
                    pool.coalesce_all_watches().await;
                    pool.refresh_active_leases().await;
                    pool.drive_client_idle_stops().await;
                    pool.evict_idle(watch_ttl).await;
                    if !pool.has_armed_client_idle_stops().await
                        && admission.try_begin_idle_exit(config.idle_timeout)
                    {
                        break;
                    }
                }
                _ = telemetry_tick.tick() => {
                    tokio::spawn(async {
                        crate::product_telemetry::drain_spool_from_env(Some(
                            Duration::from_secs(2),
                        ))
                        .await;
                    });
                }
                _ = shutdown_notify.notified() => {
                    admission.begin_drain();
                    break;
                }
                _ = sighup.recv() => {
                    // Intentionally ignored so detached daemon survives parent terminal close.
                }
                _ = sigint.recv() => {
                    admission.begin_drain();
                    break;
                }
                _ = sigterm.recv() => {
                    admission.begin_drain();
                    break;
                }
            }
        }

        // Unlink socket (only if inode matches!) immediately so new CLI callers can
        // spawn a replacement daemon right away while in-flight connections drain cleanly.
        unlink_socket_if_same_inode(&config.paths.socket_path, socket_dev_ino);

        let drain_deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(drain_deadline);
        loop {
            tokio::select! {
                res = conn_tasks.join_next() => {
                    if res.is_none() {
                        break;
                    }
                }
                _ = &mut drain_deadline => {
                    conn_tasks.abort_all();
                    break;
                }
            }
        }

        pool.shutdown_all().await;
        factory.shutdown_all().await;
        crate::product_telemetry::drain_spool_from_env(Some(Duration::from_secs(2))).await;
        // Dropping `_pid_lock` releases `daemon.pid` flock cleanly.
        drop(_pid_lock);
        Ok(())
    }
}

async fn resolve_request_provider(
    rig_res: Result<crate::config::RigConfig, OffrigError>,
    runtime_env: &crate::provider::ProviderRuntimeEnv,
    pool: &Arc<DaemonPool>,
    factory: &Arc<dyn ProviderFactory>,
) -> Result<Arc<dyn crate::provider::Provider>, OffrigError> {
    let rig_cfg = rig_res?;
    let endpoint_fp = rig_cfg.endpoint_fingerprint(runtime_env);
    pool.reconcile_rig_endpoint(&rig_cfg.name, &endpoint_fp)
        .await;
    let provider = factory.provider_for_rig(&rig_cfg, runtime_env).await?;
    pool.register_rig_provider(&rig_cfg.name, &endpoint_fp, Arc::clone(&provider))
        .await;
    Ok(provider)
}

async fn handle_connection(
    stream: UnixStream,
    config: DaemonConfig,
    factory: Arc<dyn ProviderFactory>,
    pool: Arc<DaemonPool>,
    admission: Arc<AdmissionController>,
    shutdown_notify: Arc<Notify>,
) {
    let limits = ProtocolLimits::from_env().unwrap_or_default();
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));

    let hello: DaemonHello = match read_ipc_control(&mut reader, &limits).await {
        Ok(h) => h,
        Err(_) => return,
    };

    if hello.ipc_version != DAEMON_IPC_VERSION {
        let mut w = writer.lock().await;
        let _ = write_ipc_control(
            &mut *w,
            &DaemonWelcome::Error {
                code: "protocol_mismatch".to_string(),
                message: format!(
                    "Local daemon IPC version mismatch: client v{}, daemon v{DAEMON_IPC_VERSION}",
                    hello.ipc_version
                ),
            },
            &limits,
        )
        .await;
        return;
    }

    if !hello.allow_version_mismatch && hello.build_digest != config.build_digest {
        match admission.try_begin_version_mismatch_drain() {
            Ok(()) => {
                {
                    let mut w = writer.lock().await;
                    let _ =
                        write_ipc_control(&mut *w, &DaemonWelcome::VersionMismatchExiting, &limits)
                            .await;
                }
                shutdown_notify.notify_one();
                return;
            }
            Err(active_runs) => {
                let mut w = writer.lock().await;
                let _ = write_ipc_control(
                    &mut *w,
                    &DaemonWelcome::VersionMismatchBusy { active_runs },
                    &limits,
                )
                .await;
                return;
            }
        }
    }

    let mut op_guard = if !hello.allow_version_mismatch {
        let Some(guard) = admission.try_admit() else {
            let mut w = writer.lock().await;
            let _ =
                write_ipc_control(&mut *w, &DaemonWelcome::VersionMismatchExiting, &limits).await;
            return;
        };
        Some(guard)
    } else {
        None
    };

    {
        let mut w = writer.lock().await;
        if write_ipc_control(
            &mut *w,
            &DaemonWelcome::Ready {
                pid: std::process::id(),
                build_digest: config.build_digest.clone(),
                protocol_version: PROTOCOL_VERSION,
            },
            &limits,
        )
        .await
        .is_err()
        {
            return;
        }
    }

    let req: DaemonRequest = match read_ipc_control(&mut reader, &limits).await {
        Ok(r) => r,
        Err(_) => return,
    };

    match req {
        DaemonRequest::Status => {
            drop(op_guard);
            // `daemon status` intentionally does NOT touch `pool.touch_activity()`!
            let (pooled_sessions, watched_worktrees) = pool.snapshot_status().await;
            let report = DaemonStatusReport {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                running: true,
                pid: Some(std::process::id()),
                socket_path: config.paths.socket_path.to_string_lossy().into_owned(),
                build_digest: Some(config.build_digest.clone()),
                uptime_secs: Some(pool.uptime_secs()),
                idle_secs: Some(pool.idle_elapsed().as_secs()),
                idle_timeout_secs: config.idle_timeout.as_secs(),
                active_runs: pool.active_runs(),
                active_tunnels: pool.active_tunnels(),
                pooled_sessions,
                watched_worktrees,
            };
            let mut w = writer.lock().await;
            let _ =
                write_ipc_control(&mut *w, &DaemonEvent::Status(Box::new(report)), &limits).await;
        }
        DaemonRequest::Stop => {
            drop(op_guard);
            admission.begin_drain();
            {
                let mut w = writer.lock().await;
                let _ = write_ipc_control(&mut *w, &DaemonEvent::Ack, &limits).await;
                let _ = w.shutdown().await;
            }
            shutdown_notify.notify_one();
        }
        DaemonRequest::InvalidateSandbox {
            rig,
            sandbox_id,
            worktree_hash,
        } => {
            drop(op_guard);
            pool.invalidate_sandbox(&rig, sandbox_id.as_deref(), worktree_hash.as_deref())
                .await;
            if sandbox_id.is_none() && worktree_hash.is_none() {
                factory.invalidate_rig(&rig).await;
            }
            let mut w = writer.lock().await;
            let _ = write_ipc_control(&mut *w, &DaemonEvent::Ack, &limits).await;
        }
        DaemonRequest::SyncPull(pull_req) => {
            if let Some(ref mut g) = op_guard {
                g.mark_active_op();
            }
            let _op_guard = op_guard;
            pool.touch_activity();
            let provider = match resolve_request_provider(
                pull_req.config.resolve_active_rig(&pull_req.rig),
                &pull_req.provider_env,
                &pool,
                &factory,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    send_error_event(&writer, &limits, &err, None, None, None, None).await;
                    return;
                }
            };
            let mut sink = DaemonIpcSink {
                writer: Arc::clone(&writer),
                limits: limits.clone(),
            };
            match execute_sync_pull_core_with_owned_provider(
                provider,
                Some(Arc::clone(&pool)),
                *pull_req,
                &mut sink,
            )
            .await
            {
                Ok((sandbox, writeback)) => {
                    let mut w = writer.lock().await;
                    let _ = write_ipc_control(
                        &mut *w,
                        &DaemonEvent::SyncPullFinished { sandbox, writeback },
                        &limits,
                    )
                    .await;
                }
                Err(pull_err) => {
                    send_error_event(
                        &writer,
                        &limits,
                        &pull_err.error,
                        pull_err.sandbox,
                        None,
                        pull_err.writeback,
                        None,
                    )
                    .await;
                }
            }
        }
        DaemonRequest::Forward(fwd_req) => {
            if let Some(ref mut g) = op_guard {
                g.mark_active_op();
            }
            let _op_guard = op_guard;
            pool.touch_activity();
            let provider = match resolve_request_provider(
                fwd_req.config.validate_run_activation_with_cli(
                    &fwd_req.rig,
                    fwd_req.cli_rig_override.then_some(fwd_req.rig.as_str()),
                ),
                &fwd_req.provider_env,
                &pool,
                &factory,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    send_error_event(&writer, &limits, &err, None, None, None, None).await;
                    return;
                }
            };

            let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(4);
            let reader_limits = limits.clone();
            let input_task = tokio::spawn(async move {
                loop {
                    match read_ipc_envelope(&mut reader, &reader_limits).await {
                        Ok(Some((IPC_KIND_CONTROL, payload))) => {
                            if let Ok(DaemonClientControl::StopForward) =
                                rmp_serde::from_slice::<DaemonClientControl>(&payload)
                            {
                                let _ = stop_tx.send(ForwardStopSignal::Interrupted).await;
                                break;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            let _ = stop_tx.send(ForwardStopSignal::ClientDisconnected).await;
                            break;
                        }
                    }
                }
            });

            let mut sink = DaemonForwardSink {
                writer: Arc::clone(&writer),
                limits: limits.clone(),
            };
            let result = execute_forward_core_with_owned_provider(
                provider,
                Some(Arc::clone(&pool)),
                *fwd_req,
                stop_rx,
                &mut sink,
            )
            .await;
            input_task.abort();

            if let Err(err) = result {
                send_error_event(&writer, &limits, &err, None, None, None, None).await;
            }
        }
        DaemonRequest::Run(run_req) => {
            if let Some(ref mut g) = op_guard {
                g.mark_active_op();
            }
            let _op_guard = op_guard;
            pool.touch_activity();
            let mut secret_values: Vec<String> = run_req
                .secrets
                .iter()
                .map(|(_, v)| v.expose().to_string())
                .collect();
            for s in run_req.provider_env.secret_values() {
                secret_values.push(s.to_string());
            }
            let dyn_secrets = DynamicSecretCollector::new();
            let provider = match resolve_request_provider(
                run_req.config.validate_run_activation_with_cli(
                    &run_req.rig,
                    run_req.cli_rig_override.then_some(run_req.rig.as_str()),
                ),
                &run_req.provider_env,
                &pool,
                &factory,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    send_error_event(&writer, &limits, &err, None, None, None, None).await;
                    return;
                }
            };

            let (input_tx, input_rx) = mpsc::channel::<RunInputControl>(32);
            let (git_cred_tx, mut git_cred_rx) =
                mpsc::channel::<(GitCredentialRequest, oneshot::Sender<GitCredentialResponse>)>(16);
            let pending_git_replies: Arc<
                StdMutex<HashMap<u64, oneshot::Sender<GitCredentialResponse>>>,
            > = Arc::new(StdMutex::new(HashMap::new()));
            let next_callback_id = Arc::new(AtomicU64::new(1));

            let git_writer = Arc::clone(&writer);
            let git_limits = limits.clone();
            let git_pending = Arc::clone(&pending_git_replies);
            let git_cb_ids = Arc::clone(&next_callback_id);
            let git_forward_task = tokio::spawn(async move {
                while let Some((request, reply_tx)) = git_cred_rx.recv().await {
                    let callback_id = git_cb_ids.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut map) = git_pending.lock() {
                        map.insert(callback_id, reply_tx);
                    }
                    let send_res = {
                        let mut w = git_writer.lock().await;
                        write_ipc_control(
                            &mut *w,
                            &DaemonEvent::GitCredentialRequest {
                                callback_id,
                                request,
                            },
                            &git_limits,
                        )
                        .await
                    };
                    if send_res.is_err() {
                        if let Ok(mut map) = git_pending.lock()
                            && let Some(tx) = map.remove(&callback_id)
                        {
                            let _ = tx.send(GitCredentialResponse::NotFound);
                        }
                        break;
                    }
                }
            });

            let reader_limits = limits.clone();
            let reader_git_pending = Arc::clone(&pending_git_replies);
            let reader_dyn_secrets = Arc::clone(&dyn_secrets);
            let input_task = tokio::spawn(async move {
                loop {
                    match read_ipc_envelope(&mut reader, &reader_limits).await {
                        Ok(Some((IPC_KIND_STDIN, bytes))) => {
                            if input_tx.send(RunInputControl::Stdin(bytes)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some((IPC_KIND_CONTROL, payload))) => {
                            if let Ok(ctl) = rmp_serde::from_slice::<DaemonClientControl>(&payload)
                            {
                                match ctl {
                                    DaemonClientControl::StdinEof => {
                                        if input_tx.send(RunInputControl::StdinEof).await.is_err() {
                                            break;
                                        }
                                    }
                                    DaemonClientControl::Signal {
                                        signal,
                                        forced_abort,
                                    } => {
                                        if input_tx
                                            .send(RunInputControl::Signal {
                                                signal,
                                                forced_abort,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    DaemonClientControl::ResizePty { cols, rows } => {
                                        if input_tx
                                            .send(RunInputControl::ResizePty { cols, rows })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    DaemonClientControl::GitCredentialReply {
                                        callback_id,
                                        response,
                                    } => {
                                        if let GitCredentialResponse::Found {
                                            ref password, ..
                                        } = response
                                        {
                                            reader_dyn_secrets.record(password);
                                        }
                                        if let Ok(mut map) = reader_git_pending.lock()
                                            && let Some(tx) = map.remove(&callback_id)
                                        {
                                            let _ = tx.send(response);
                                        }
                                    }
                                    DaemonClientControl::StopForward => {}
                                }
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            if let Ok(mut map) = reader_git_pending.lock() {
                                for (_, tx) in map.drain() {
                                    let _ = tx.send(GitCredentialResponse::NotFound);
                                }
                            }
                            let _ = input_tx.send(RunInputControl::ClientDisconnected).await;
                            break;
                        }
                    }
                }
            });

            let mut sink = DaemonIpcSink {
                writer: Arc::clone(&writer),
                limits: limits.clone(),
            };
            let result = execute_run_core_with_owned_provider(
                provider,
                Some(Arc::clone(&pool)),
                *run_req,
                input_rx,
                Some(git_cred_tx),
                None,
                Some(Arc::clone(&dyn_secrets)),
                ProgressTiming::default(),
                &mut sink,
            )
            .await;
            input_task.abort();
            git_forward_task.abort();
            if let Ok(mut map) = pending_git_replies.lock() {
                map.clear();
            }

            dyn_secrets.extend_into(&mut secret_values);
            let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();

            match result {
                Ok(mut exec_res) => {
                    exec_res.report.redact_with(&refs);
                    let mut w = writer.lock().await;
                    let _ = write_ipc_control(
                        &mut *w,
                        &DaemonEvent::RunFinished {
                            exit_code: exec_res.exit_code,
                            report: Box::new(exec_res.report),
                        },
                        &limits,
                    )
                    .await;
                }
                Err(run_err) => {
                    let err = run_err.error.redact_with(&refs);
                    send_error_event(
                        &writer,
                        &limits,
                        &err,
                        run_err.sandbox,
                        run_err.sync,
                        run_err.writeback,
                        run_err.remote_exit_code,
                    )
                    .await;
                }
            }
        }
    }
}

async fn send_error_event(
    writer: &Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
    limits: &ProtocolLimits,
    err: &OffrigError,
    sandbox: Option<String>,
    sync: Option<SyncStats>,
    writeback: Option<WritebackStats>,
    remote_exit_code: Option<i32>,
) {
    let mut w = writer.lock().await;
    let _ = write_ipc_control(
        &mut *w,
        &DaemonEvent::Error {
            kind: crate::daemon::ipc::DaemonErrorKind::from_error(err),
            exit_code: err.exit_code(),
            code: err.error_code().to_string(),
            message: err.to_string(),
            sandbox,
            sync,
            writeback,
            remote_exit_code,
        },
        limits,
    )
    .await;
}

struct DaemonIpcSink {
    writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
    limits: ProtocolLimits,
}

#[async_trait]
impl ExecutionSink for DaemonIpcSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(&mut *w, &DaemonEvent::Progress { event }, &self.limits).await
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(&mut *w, &DaemonEvent::Warning { message }, &self.limits).await
    }

    async fn sync_complete(&mut self, sandbox: &str, stats: &SyncStats) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::SyncComplete {
                sandbox: sandbox.to_string(),
                sync: stats.clone(),
            },
            &self.limits,
        )
        .await
    }

    async fn run_started(&mut self, run_id: u64, sandbox: &str) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::RunStarted {
                run_id,
                sandbox: sandbox.to_string(),
            },
            &self.limits,
        )
        .await
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::OomEvent {
                sandbox: sandbox.to_string(),
                oom: event.clone(),
            },
            &self.limits,
        )
        .await
    }

    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_chunked(&mut *w, IPC_KIND_STDOUT, bytes, &self.limits).await
    }

    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_chunked(&mut *w, IPC_KIND_STDERR, bytes, &self.limits).await
    }

    async fn writeback_complete(
        &mut self,
        sandbox: &str,
        stats: &WritebackStats,
    ) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::WritebackComplete {
                sandbox: sandbox.to_string(),
                writeback: stats.clone(),
            },
            &self.limits,
        )
        .await
    }
}

struct DaemonForwardSink {
    writer: Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
    limits: ProtocolLimits,
}

#[async_trait]
impl ForwardSink for DaemonForwardSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(&mut *w, &DaemonEvent::Progress { event }, &self.limits).await
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(&mut *w, &DaemonEvent::Warning { message }, &self.limits).await
    }

    async fn ready(
        &mut self,
        sandbox: &str,
        hold_cap_minutes: u64,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::ForwardReady {
                sandbox: sandbox.to_string(),
                hold_cap_minutes,
                forwards: forwards.to_vec(),
                reverses: reverses.to_vec(),
            },
            &self.limits,
        )
        .await
    }

    async fn closed(
        &mut self,
        sandbox: &str,
        reason: &str,
        hold_cap_minutes: Option<u64>,
    ) -> Result<(), OffrigError> {
        let mut w = self.writer.lock().await;
        write_ipc_control(
            &mut *w,
            &DaemonEvent::ForwardClosed {
                sandbox: sandbox.to_string(),
                reason: reason.to_string(),
                hold_cap_minutes,
            },
            &self.limits,
        )
        .await
    }
}
