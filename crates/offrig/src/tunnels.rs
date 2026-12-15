//! Shared refcounted loopback-only `-p` (forward) and `-R` (reverse) TCP tunnel manager
//! and bidirectional `ClientInboundHandler` (`ADR-0014`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Window during which a local forward port recently closed by this `TunnelManager`
/// may briefly return `AddrInUse` on immediate rebind if a concurrent subprocess spawn
/// is mid-`fork()`..`exec()` holding an inherited `FD_CLOEXEC` copy of the closed socket.
const RECENT_PORT_CLOSE_WINDOW: Duration = Duration::from_secs(1);
const REBIND_RETRY_BUDGET: Duration = Duration::from_millis(250);
const REBIND_RETRY_INTERVAL: Duration = Duration::from_millis(5);

use offrig_protocol::{
    ClientInboundHandler, ErrorCode, ErrorFrame, GitCredentialRequest, GitCredentialResponse,
    TcpReverseOpen, TcpTunnelResponder, WorkerSession,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};

use crate::config::PortMapping;
use crate::error::OffrigError;
use crate::git_cred::GitCredentialProvider;

/// Parsed `-p <[LOCAL:]REMOTE>` forward TCP tunnel specification (loopback-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ForwardPortSpec {
    pub local_port: u16,
    pub remote_port: u16,
}

/// Parsed `-R <[REMOTE:][localhost|127.0.0.1:]LOCAL>` reverse TCP tunnel specification (loopback-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReversePortSpec {
    pub remote_port: u16,
    pub local_port: u16,
}

/// Parse `-p <[LOCAL:]REMOTE>` strictly enforcing loopback-only v1 bindings.
pub fn parse_forward_port_spec(raw: &str) -> Result<ForwardPortSpec, OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OffrigError::Cli(
            "`-p` port specification must not be empty (expected `[LOCAL:]REMOTE`)".to_string(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [single] => {
            let p = parse_nonzero_port(single, "-p")?;
            Ok(ForwardPortSpec {
                local_port: p,
                remote_port: p,
            })
        }
        [first, second] => {
            if is_host_token(first) {
                if !is_loopback_host(first) {
                    return Err(OffrigError::Cli(format!(
                        "invalid `-p {trimmed}`: binding non-loopback addresses is not supported \
                         (forward tunnels bind strictly on 127.0.0.1; use `[LOCAL:]REMOTE`)"
                    )));
                }
                let p = parse_nonzero_port(second, "-p")?;
                return Ok(ForwardPortSpec {
                    local_port: p,
                    remote_port: p,
                });
            }
            Ok(ForwardPortSpec {
                local_port: parse_nonzero_port(first, "-p")?,
                remote_port: parse_nonzero_port(second, "-p")?,
            })
        }
        [host, local, remote] => {
            if !is_loopback_host(host) {
                return Err(OffrigError::Cli(format!(
                    "invalid `-p {trimmed}`: non-loopback bind host `{host}` is not allowed \
                     (only `127.0.0.1` or `localhost` is permitted)"
                )));
            }
            Ok(ForwardPortSpec {
                local_port: parse_nonzero_port(local, "-p")?,
                remote_port: parse_nonzero_port(remote, "-p")?,
            })
        }
        _ => Err(OffrigError::Cli(format!(
            "invalid `-p {trimmed}` (expected `PORT` or `LOCAL:REMOTE`)"
        ))),
    }
}

/// Parse `-R <[REMOTE:][localhost|127.0.0.1:]LOCAL>` strictly enforcing loopback-only targets.
pub fn parse_reverse_port_spec(raw: &str) -> Result<ReversePortSpec, OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OffrigError::Cli(
            "`-R` reverse port specification must not be empty (expected `[REMOTE:][localhost:]LOCAL`)"
                .to_string(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [single] => {
            let p = parse_nonzero_port(single, "-R")?;
            Ok(ReversePortSpec {
                remote_port: p,
                local_port: p,
            })
        }
        [first, second] => {
            if is_host_token(first) {
                if !is_loopback_host(first) {
                    return Err(OffrigError::Cli(format!(
                        "invalid `-R {trimmed}`: non-loopback target host `{first}` is not allowed \
                         (reverse tunnels dial only `127.0.0.1` / `localhost`)"
                    )));
                }
                let p = parse_nonzero_port(second, "-R")?;
                return Ok(ReversePortSpec {
                    remote_port: p,
                    local_port: p,
                });
            }
            Ok(ReversePortSpec {
                remote_port: parse_nonzero_port(first, "-R")?,
                local_port: parse_nonzero_port(second, "-R")?,
            })
        }
        [remote, host, local] => {
            if !is_loopback_host(host) {
                return Err(OffrigError::Cli(format!(
                    "invalid `-R {trimmed}`: non-loopback target host `{host}` is not allowed \
                     (reverse tunnels dial only `127.0.0.1` / `localhost`)"
                )));
            }
            Ok(ReversePortSpec {
                remote_port: parse_nonzero_port(remote, "-R")?,
                local_port: parse_nonzero_port(local, "-R")?,
            })
        }
        _ => Err(OffrigError::Cli(format!(
            "invalid `-R {trimmed}` (expected `PORT`, `REMOTE:LOCAL`, or `REMOTE:127.0.0.1:LOCAL`)"
        ))),
    }
}

/// Merge `[run].ports` (unless `no_ports` is set) with CLI `-p` and `-R` flags.
pub fn resolve_tunnel_specs(
    config_ports: &[PortMapping],
    cli_ports: &[String],
    cli_reverse_ports: &[String],
    no_ports: bool,
) -> Result<(Vec<ForwardPortSpec>, Vec<ReversePortSpec>), OffrigError> {
    let mut forwards: Vec<ForwardPortSpec> = Vec::new();
    if !no_ports {
        for p in config_ports {
            if p.local == 0 || p.remote == 0 {
                return Err(OffrigError::Cli(
                    "port `0` is not allowed in `[run].ports` (expected 1..=65535)".to_string(),
                ));
            }
            let spec = ForwardPortSpec {
                local_port: p.local,
                remote_port: p.remote,
            };
            push_forward_spec(&mut forwards, spec, "`[run].ports`")?;
        }
    }
    for raw in cli_ports {
        let spec = parse_forward_port_spec(raw)?;
        push_forward_spec(&mut forwards, spec, "`-p`")?;
    }

    let mut reverses: Vec<ReversePortSpec> = Vec::new();
    for raw in cli_reverse_ports {
        let spec = parse_reverse_port_spec(raw)?;
        if let Some(existing) = reverses.iter().find(|r| r.remote_port == spec.remote_port) {
            if existing.local_port != spec.local_port {
                return Err(OffrigError::Cli(format!(
                    "conflicting `-R` mappings for Sandbox port {}: both local {} and {} requested",
                    spec.remote_port, existing.local_port, spec.local_port
                )));
            }
        } else {
            reverses.push(spec);
        }
    }
    Ok((forwards, reverses))
}

fn push_forward_spec(
    forwards: &mut Vec<ForwardPortSpec>,
    spec: ForwardPortSpec,
    source: &str,
) -> Result<(), OffrigError> {
    if let Some(existing) = forwards.iter().find(|f| f.local_port == spec.local_port) {
        if existing.remote_port != spec.remote_port {
            return Err(OffrigError::Cli(format!(
                "conflicting {source} mappings for local port {}: both remote {} and {} requested",
                spec.local_port, existing.remote_port, spec.remote_port
            )));
        }
    } else {
        forwards.push(spec);
    }
    Ok(())
}

fn parse_nonzero_port(raw: &str, flag: &str) -> Result<u16, OffrigError> {
    let p = raw.parse::<u16>().map_err(|_| {
        OffrigError::Cli(format!(
            "invalid port `{raw}` for `{flag}` (expected integer in 1..=65535)"
        ))
    })?;
    if p == 0 {
        return Err(OffrigError::Cli(format!(
            "port `0` is not allowed for `{flag}` (expected 1..=65535)"
        )));
    }
    Ok(p)
}

fn is_host_token(s: &str) -> bool {
    !s.is_empty() && !s.bytes().all(|b| b.is_ascii_digit())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
}

fn is_same_live_session(owner: &Weak<WorkerSession>, current: &Arc<WorkerSession>) -> bool {
    owner
        .upgrade()
        .is_some_and(|s| Arc::ptr_eq(&s, current) && !s.is_closed())
}

fn is_owner_session_alive(owner: &Weak<WorkerSession>) -> bool {
    owner.upgrade().is_some_and(|s| !s.is_closed())
}

/// Drops the OS `TcpListener` FD before signaling `closed_tx = true`, so any waiter
/// observing `*closed_rx.borrow() == true` is guaranteed the port is unbound.
struct ListenerDropGuard {
    listener: Option<TcpListener>,
    closed_tx: tokio::sync::watch::Sender<bool>,
}

impl Drop for ListenerDropGuard {
    fn drop(&mut self) {
        drop(self.listener.take());
        let _ = self.closed_tx.send(true);
    }
}

struct ActiveForward {
    binding_id: u64,
    sandbox_key: String,
    session: Weak<WorkerSession>,
    remote_port: u16,
    refcount: usize,
    task: tokio::task::JoinHandle<()>,
    cancel: tokio::sync::watch::Sender<bool>,
    closed: tokio::sync::watch::Receiver<bool>,
}

struct ActiveReverse {
    bind_id: u64,
    session: Weak<WorkerSession>,
    local_port: u16,
    refcount: usize,
}

struct ReverseBindEntry {
    sandbox_key: String,
    session: Weak<WorkerSession>,
    local_port: u16,
    cancel: tokio::sync::watch::Sender<bool>,
}

struct PendingListenerClose {
    sandbox_key: String,
    session: Weak<WorkerSession>,
    closed: tokio::sync::watch::Receiver<bool>,
}

struct PendingReverseUnbind {
    bind_id: u64,
    session: Weak<WorkerSession>,
}

#[derive(Default)]
struct TunnelState {
    forwards: HashMap<u16, ActiveForward>,
    reverses: HashMap<(String, u16), ActiveReverse>,
    bind_table: HashMap<u64, ReverseBindEntry>,
    /// Aborted forward accept tasks whose OS `TcpListener` FD may not have dropped yet.
    /// Awaited and pruned under `bind_gate` before rebinding the same `local_port`.
    pending_listener_closes: HashMap<u16, Vec<PendingListenerClose>>,
    /// Reverse `bind_id`s released synchronously in `Drop` whose remote `reverse_forward_unbind`
    /// RPC has not yet been flushed. Flushed per owning session before rebinding `(sandbox_key, remote_port)`.
    pending_reverse_unbinds: HashMap<(String, u16), Vec<PendingReverseUnbind>>,
    /// Local forward ports recently closed by this manager, used to distinguish a transient
    /// `fork()`..`exec()` `FD_CLOEXEC` rebind race from a genuine external port conflict.
    recently_closed_ports: HashMap<u16, Instant>,
}

struct SyncReleaseResult {
    unbind_entries: Vec<(u16, u64)>,
    forwards_changed: bool,
    aborted_tasks: Vec<(u16, tokio::task::JoinHandle<()>)>,
    aborted_ports: Vec<u16>,
}

impl SyncReleaseResult {
    fn has_async_work(&self) -> bool {
        !self.unbind_entries.is_empty()
            || self.forwards_changed
            || !self.aborted_tasks.is_empty()
            || !self.aborted_ports.is_empty()
    }
}

impl TunnelState {
    /// Synchronously decrement lease refcounts for the exact `binding_id` / `bind_id`
    /// instances acquired by a lease set, aborting/cancelling any bindings whose refcount
    /// reaches zero. Matching by monotonic binding ID ensures a stale `TunnelLeaseSet` from
    /// an earlier dead `WorkerSession` can never tear down a live binding re-acquired after
    /// reconnect.
    fn release_leases_sync(
        &mut self,
        sandbox_key: &str,
        forwards: &[(ForwardPortSpec, u64)],
        reverses: &[(ReversePortSpec, u64)],
    ) -> SyncReleaseResult {
        let mut unbind_entries = Vec::new();
        let mut forwards_changed = false;
        let mut aborted_tasks = Vec::new();
        for &(spec, binding_id) in forwards {
            if let Some(entry) = self.forwards.get_mut(&spec.local_port)
                && entry.sandbox_key == sandbox_key
                && entry.binding_id == binding_id
            {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0
                    && let Some(removed) = self.forwards.remove(&spec.local_port)
                {
                    let _ = removed.cancel.send(true);
                    removed.task.abort();
                    self.mark_port_recently_closed(spec.local_port);
                    if !*removed.closed.borrow() {
                        self.pending_listener_closes
                            .entry(spec.local_port)
                            .or_default()
                            .push(PendingListenerClose {
                                sandbox_key: removed.sandbox_key,
                                session: removed.session,
                                closed: removed.closed,
                            });
                    }
                    aborted_tasks.push((spec.local_port, removed.task));
                    forwards_changed = true;
                }
            }
        }
        for &(spec, bind_id) in reverses {
            let key = (sandbox_key.to_string(), spec.remote_port);
            if let Some(entry) = self.reverses.get_mut(&key)
                && entry.bind_id == bind_id
            {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0
                    && let Some(removed) = self.reverses.remove(&key)
                {
                    if let Some(bind_entry) = self.bind_table.remove(&removed.bind_id) {
                        let _ = bind_entry.cancel.send(true);
                    }
                    if is_owner_session_alive(&removed.session) {
                        self.pending_reverse_unbinds.entry(key).or_default().push(
                            PendingReverseUnbind {
                                bind_id: removed.bind_id,
                                session: removed.session,
                            },
                        );
                    }
                    unbind_entries.push((spec.remote_port, removed.bind_id));
                }
            }
        }
        SyncReleaseResult {
            unbind_entries,
            forwards_changed,
            aborted_tasks,
            aborted_ports: Vec::new(),
        }
    }

    fn prune_closed_listeners(&mut self, local_port: u16) {
        if let Some(closes) = self.pending_listener_closes.get_mut(&local_port) {
            closes.retain(|entry| !*entry.closed.borrow() && entry.closed.has_changed().is_ok());
            if closes.is_empty() {
                self.pending_listener_closes.remove(&local_port);
            }
        }
    }

    fn mark_port_recently_closed(&mut self, local_port: u16) {
        let now = Instant::now();
        self.recently_closed_ports.retain(|_, closed_at| {
            now.saturating_duration_since(*closed_at) < RECENT_PORT_CLOSE_WINDOW
        });
        self.recently_closed_ports.insert(local_port, now);
    }

    fn was_port_recently_closed(&mut self, local_port: u16) -> bool {
        let now = Instant::now();
        self.recently_closed_ports.retain(|_, closed_at| {
            now.saturating_duration_since(*closed_at) < RECENT_PORT_CLOSE_WINDOW
        });
        self.recently_closed_ports.contains_key(&local_port)
    }

    fn remove_pending_reverse_unbind(&mut self, key: &(String, u16), bind_id: u64) {
        if let Some(pending) = self.pending_reverse_unbinds.get_mut(key) {
            if let Some(pos) = pending.iter().position(|e| e.bind_id == bind_id) {
                pending.swap_remove(pos);
            }
            if pending.is_empty() {
                self.pending_reverse_unbinds.remove(key);
            }
        }
    }
}

/// Shared refcounted loopback-only TCP tunnel manager (`ADR-0014`).
///
/// Used persistently inside `DaemonPool` and ephemerally under `--no-daemon`.
pub struct TunnelManager {
    state: Mutex<TunnelState>,
    /// Serializes async acquire/release mutations so concurrent callers never race
    /// `TcpListener::bind` or remote `reverse_forward_bind` / rollback transitions.
    bind_gate: tokio::sync::Mutex<()>,
    next_bind_id: AtomicU64,
}

impl TunnelManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TunnelState::default()),
            bind_gate: tokio::sync::Mutex::new(()),
            next_bind_id: AtomicU64::new(1),
        })
    }

    /// Total unique active tunnel bindings across all Sandboxes (drives `DaemonStatusReport.active_tunnels`).
    pub fn active_tunnels_total(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.forwards.len() + st.reverses.len()
    }

    /// Unique active tunnel bindings for a specific Sandbox key.
    pub fn active_tunnels_for_sandbox(&self, sandbox_key: &str) -> usize {
        let st = self.state.lock().unwrap();
        let fwd = st
            .forwards
            .values()
            .filter(|f| f.sandbox_key == sandbox_key)
            .count();
        let rev = st.reverses.keys().filter(|(k, _)| k == sandbox_key).count();
        fwd + rev
    }

    fn forward_count_for_sandbox_locked(st: &TunnelState, sandbox_key: &str) -> u32 {
        let n = st
            .forwards
            .values()
            .filter(|f| f.sandbox_key == sandbox_key)
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    async fn bind_loopback_forward(
        local_port: u16,
        allow_rebind_retry: bool,
    ) -> std::io::Result<TcpListener> {
        let deadline = allow_rebind_retry.then(|| Instant::now() + REBIND_RETRY_BUDGET);
        loop {
            match TcpListener::bind(("127.0.0.1", local_port)).await {
                Ok(listener) => return Ok(listener),
                Err(err)
                    if err.kind() == std::io::ErrorKind::AddrInUse
                        && deadline.is_some_and(|d| Instant::now() < d) =>
                {
                    tokio::time::sleep(REBIND_RETRY_INTERVAL).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Atomically acquire refcounted forward (`-p`) and reverse (`-R`) leases on `session`.
    ///
    /// Cancel-safe: if any listener/remote bind fails or the future is dropped mid-flight,
    /// every binding acquired (and any in-flight reverse `bind_id`) is rolled back.
    pub async fn acquire_leases(
        self: &Arc<Self>,
        sandbox_key: String,
        session: Arc<WorkerSession>,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<TunnelLeaseSet, OffrigError> {
        // Drop-order invariant: `_gate` is declared before `rollback`, so on cancellation
        // `rollback` drops *while* `_gate` is still held, synchronously restoring `TunnelState`
        // (locking only `self.state`, never `bind_gate`) before `_gate` releases and any spawned
        // `finish_release_async` or concurrent caller can acquire `bind_gate`.
        let _gate = self.bind_gate.lock().await;
        if session.is_closed() {
            return Err(OffrigError::Cli(
                "cannot bind tunnels: WorkerSession is already closed".to_string(),
            ));
        }
        let mut rollback = AcquireRollbackGuard::new(
            Arc::clone(self),
            sandbox_key,
            session,
            tokio::runtime::Handle::try_current().ok(),
        );

        // 1. Acquire forward listeners (`127.0.0.1:<local_port>` -> `0x05` `remote_port`).
        for &spec in forwards {
            let mut evicted_task: Option<tokio::task::JoinHandle<()>> = None;
            let mut pending_closes: Vec<tokio::sync::watch::Receiver<bool>> = Vec::new();
            let mut recently_closed = false;
            let bind_decision: Result<bool, String> = {
                let mut st = self.state.lock().unwrap();
                let stale_existing = st.forwards.get(&spec.local_port).is_some_and(|existing| {
                    if existing.sandbox_key == rollback.sandbox_key {
                        !is_same_live_session(&existing.session, &rollback.session)
                    } else {
                        !is_owner_session_alive(&existing.session)
                    }
                });
                if stale_existing && let Some(removed) = st.forwards.remove(&spec.local_port) {
                    let _ = removed.cancel.send(true);
                    removed.task.abort();
                    st.mark_port_recently_closed(spec.local_port);
                    if !*removed.closed.borrow() {
                        st.pending_listener_closes
                            .entry(spec.local_port)
                            .or_default()
                            .push(PendingListenerClose {
                                sandbox_key: removed.sandbox_key,
                                session: removed.session,
                                closed: removed.closed,
                            });
                    }
                    evicted_task = Some(removed.task);
                }

                if let Some(existing) = st.forwards.get_mut(&spec.local_port) {
                    if existing.sandbox_key == rollback.sandbox_key
                        && existing.remote_port == spec.remote_port
                    {
                        existing.refcount += 1;
                        rollback.acquired_forwards.push((spec, existing.binding_id));
                        Ok(true)
                    } else if existing.sandbox_key != rollback.sandbox_key {
                        Err(format!(
                            "local port 127.0.0.1:{} is already forwarded to another Sandbox (`{}`); \
                             pass `-p <OTHER_LOCAL>:{}` or `--no-ports`",
                            spec.local_port, existing.sandbox_key, spec.remote_port
                        ))
                    } else {
                        Err(format!(
                            "local port 127.0.0.1:{} is already forwarded to remote port {} on this Sandbox; \
                             pass `-p <OTHER_LOCAL>:{}`",
                            spec.local_port, existing.remote_port, spec.remote_port
                        ))
                    }
                } else {
                    if let Some(closes) = st.pending_listener_closes.get(&spec.local_port) {
                        pending_closes = closes.iter().map(|e| e.closed.clone()).collect();
                    }
                    recently_closed = st.was_port_recently_closed(spec.local_port);
                    Ok(false)
                }
            };
            let had_evicted_task = evicted_task.is_some();
            if let Some(task) = evicted_task {
                // Ensure the evicted listener task finishes dropping its OS socket before rebind.
                let _ = task.await;
            }
            let waited_for_closes = !pending_closes.is_empty();
            for mut closed_rx in pending_closes {
                // Ensure any synchronously-dropped forward lease's accept task has closed its OS
                // `TcpListener` FD before rebinding the same local port.
                let _ = closed_rx.wait_for(|closed| *closed).await;
            }
            if waited_for_closes {
                let mut st = self.state.lock().unwrap();
                st.prune_closed_listeners(spec.local_port);
            }
            let already_acquired = match bind_decision {
                Ok(v) => v,
                Err(msg) => {
                    rollback.rollback_locked().await;
                    return Err(OffrigError::Cli(msg));
                }
            };

            if !already_acquired {
                let allow_rebind_retry = had_evicted_task || waited_for_closes || recently_closed;
                let listener = match Self::bind_loopback_forward(
                    spec.local_port,
                    allow_rebind_retry,
                )
                .await
                {
                    Ok(l) => l,
                    Err(err) => {
                        rollback.rollback_locked().await;
                        return Err(OffrigError::Cli(format!(
                            "failed binding local forward port 127.0.0.1:{} -> Sandbox:{}: {err} \
                             (port already in use; pass `-p <OTHER_LOCAL>:{}` or `--no-ports`)",
                            spec.local_port, spec.remote_port, spec.remote_port
                        )));
                    }
                };
                if rollback.session.is_closed() {
                    drop(listener);
                    rollback.rollback_locked().await;
                    return Err(OffrigError::Cli(
                        "WorkerSession closed while binding forward tunnel".to_string(),
                    ));
                }
                let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
                let (closed_tx, closed_rx) = tokio::sync::watch::channel(false);
                let cancel_for_accept = cancel_tx.clone();
                let remote_port = spec.remote_port;
                let sess = Arc::clone(&rollback.session);
                let guard = ListenerDropGuard {
                    listener: Some(listener),
                    closed_tx,
                };
                let task = tokio::spawn(async move {
                    let guard = guard;
                    let Some(listener) = guard.listener.as_ref() else {
                        return;
                    };
                    loop {
                        let Ok((mut tcp, _)) = listener.accept().await else {
                            break;
                        };
                        let sess = Arc::clone(&sess);
                        let mut cancel_rx = cancel_for_accept.subscribe();
                        tokio::spawn(async move {
                            if *cancel_rx.borrow() {
                                return;
                            }
                            let open_res = tokio::select! {
                                res = sess.open_tcp_forward(remote_port) => res,
                                _ = cancel_rx.changed() => return,
                            };
                            if let Ok(mut sub) = open_res {
                                if *cancel_rx.borrow() {
                                    return;
                                }
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut tcp, &mut sub) => {}
                                    _ = cancel_rx.changed() => {}
                                }
                            }
                        });
                    }
                });

                let new_id = self.next_bind_id.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.forwards.insert(
                    spec.local_port,
                    ActiveForward {
                        binding_id: new_id,
                        sandbox_key: rollback.sandbox_key.clone(),
                        session: Arc::downgrade(&rollback.session),
                        remote_port: spec.remote_port,
                        refcount: 1,
                        task,
                        cancel: cancel_tx,
                        closed: closed_rx,
                    },
                );
                rollback.acquired_forwards.push((spec, new_id));
            }
        }

        // Notify supervisor of updated forward tunnel count if we acquired any forwards.
        if !rollback.acquired_forwards.is_empty() {
            let count = {
                let st = self.state.lock().unwrap();
                Self::forward_count_for_sandbox_locked(&st, &rollback.sandbox_key)
            };
            let _ = rollback.session.set_forward_tunnel_count(count).await;
        }

        // 2. Acquire reverse bindings (`0x01` `ReverseForwardBind` -> `0x06` `bind_id` -> `127.0.0.1:<local_port>`).
        for &spec in reverses {
            let key = (rollback.sandbox_key.clone(), spec.remote_port);
            let mut pending_unbinds: Vec<u64> = Vec::new();
            let bind_decision: Result<Option<u64>, String> = {
                let mut st = self.state.lock().unwrap();
                if st.reverses.get(&key).is_some_and(|existing| {
                    !is_same_live_session(&existing.session, &rollback.session)
                }) && let Some(removed) = st.reverses.remove(&key)
                    && let Some(bind_entry) = st.bind_table.remove(&removed.bind_id)
                {
                    let _ = bind_entry.cancel.send(true);
                }

                if let Some(existing) = st.reverses.get_mut(&key) {
                    if existing.local_port == spec.local_port {
                        existing.refcount += 1;
                        rollback.acquired_reverses.push((spec, existing.bind_id));
                        Ok(None)
                    } else {
                        Err(format!(
                            "Sandbox port 127.0.0.1:{} is already reverse-forwarded to local port {} \
                             (cannot also bind to local port {})",
                            spec.remote_port, existing.local_port, spec.local_port
                        ))
                    }
                } else {
                    if let Some(unbinds) = st.pending_reverse_unbinds.get_mut(&key) {
                        unbinds.retain(|e| is_owner_session_alive(&e.session));
                        pending_unbinds = unbinds
                            .iter()
                            .filter(|e| is_same_live_session(&e.session, &rollback.session))
                            .map(|e| e.bind_id)
                            .collect();
                        if unbinds.is_empty() {
                            st.pending_reverse_unbinds.remove(&key);
                        }
                    }
                    let bind_id = self.next_bind_id.fetch_add(1, Ordering::Relaxed);
                    let (cancel_tx, _) = tokio::sync::watch::channel(false);
                    // Register unique `bind_id` so an immediate inbound `0x06` connection
                    // is authorized, but hold off inserting into `st.reverses` until the
                    // remote bind succeeds (`bind_gate` prevents concurrent callers racing).
                    st.bind_table.insert(
                        bind_id,
                        ReverseBindEntry {
                            sandbox_key: rollback.sandbox_key.clone(),
                            session: Arc::downgrade(&rollback.session),
                            local_port: spec.local_port,
                            cancel: cancel_tx,
                        },
                    );
                    rollback.in_flight_reverse = Some(InFlightReverse {
                        spec,
                        bind_id,
                        remote_bind_started: false,
                    });
                    Ok(Some(bind_id))
                }
            };
            let pending_bind_id = match bind_decision {
                Ok(v) => v,
                Err(msg) => {
                    rollback.rollback_locked().await;
                    return Err(OffrigError::Cli(msg));
                }
            };

            if let Some(bind_id) = pending_bind_id {
                if !rollback.session.is_closed() {
                    for old_bind_id in pending_unbinds {
                        let _ = rollback.session.reverse_forward_unbind(old_bind_id).await;
                        let mut st = self.state.lock().unwrap();
                        st.remove_pending_reverse_unbind(&key, old_bind_id);
                    }
                }
                if let Some(in_flight) = rollback.in_flight_reverse.as_mut() {
                    in_flight.remote_bind_started = true;
                }
                if let Err(err) = rollback
                    .session
                    .reverse_forward_bind(bind_id, spec.remote_port)
                    .await
                {
                    if matches!(err, offrig_protocol::ProtocolError::Remote { .. })
                        && let Some(in_flight) = rollback.in_flight_reverse.as_mut()
                    {
                        // Worker explicitly rejected the bind; no remote unbind needed.
                        in_flight.remote_bind_started = false;
                    }
                    rollback.rollback_locked().await;
                    return Err(OffrigError::Cli(format!(
                        "failed binding reverse tunnel Sandbox 127.0.0.1:{} -> laptop 127.0.0.1:{}: {err}",
                        spec.remote_port, spec.local_port
                    )));
                }
                if rollback.session.is_closed() {
                    rollback.rollback_locked().await;
                    return Err(OffrigError::Cli(
                        "WorkerSession closed while binding reverse tunnel".to_string(),
                    ));
                }
                let mut st = self.state.lock().unwrap();
                st.reverses.insert(
                    key,
                    ActiveReverse {
                        bind_id,
                        session: Arc::downgrade(&rollback.session),
                        local_port: spec.local_port,
                        refcount: 1,
                    },
                );
                rollback.in_flight_reverse = None;
                rollback.acquired_reverses.push((spec, bind_id));
            }
        }

        Ok(rollback.into_lease_set())
    }

    async fn release_inner(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        forwards: &[(ForwardPortSpec, u64)],
        reverses: &[(ReversePortSpec, u64)],
    ) {
        let _gate = self.bind_gate.lock().await;
        self.release_locked(sandbox_key, session, forwards, reverses)
            .await;
    }

    async fn release_locked(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        forwards: &[(ForwardPortSpec, u64)],
        reverses: &[(ReversePortSpec, u64)],
    ) {
        let mut released = {
            let mut st = self.state.lock().unwrap();
            st.release_leases_sync(sandbox_key, forwards, reverses)
        };
        self.finish_release_locked(sandbox_key, session, &mut released)
            .await;
    }

    fn spawn_finish_release(
        self: &Arc<Self>,
        sandbox_key: String,
        session: Arc<WorkerSession>,
        runtime: Option<tokio::runtime::Handle>,
        released: SyncReleaseResult,
    ) {
        if released.has_async_work()
            && let Some(handle) = tokio::runtime::Handle::try_current().ok().or(runtime)
        {
            let manager = Arc::clone(self);
            handle.spawn(async move {
                manager
                    .finish_release_async(&sandbox_key, &session, released)
                    .await;
            });
        }
    }

    async fn finish_release_async(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        mut released: SyncReleaseResult,
    ) {
        let _gate = self.bind_gate.lock().await;
        self.finish_release_locked(sandbox_key, session, &mut released)
            .await;
    }

    /// Finish async cleanup for a synchronous release while holding `bind_gate`.
    ///
    /// Mutates `released` in place as each step completes so a caller guarding this future
    /// with [`FinishReleaseGuard`] can safely hand any uncompleted remainder off to
    /// [`Self::spawn_finish_release`] if cancelled mid-`.await`.
    async fn finish_release_locked(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        released: &mut SyncReleaseResult,
    ) {
        // Await aborted forward listener tasks while holding `bind_gate` so their OS
        // `TcpListener` FDs are closed and their `pending_listener_closes` markers pruned.
        while let Some((local_port, task)) = released.aborted_tasks.pop() {
            released.aborted_ports.push(local_port);
            let _ = task.await;
        }

        if !released.aborted_ports.is_empty() {
            let mut st = self.state.lock().unwrap();
            for local_port in released.aborted_ports.drain(..) {
                st.prune_closed_listeners(local_port);
            }
        }

        while let Some((remote_port, bind_id)) = released.unbind_entries.last().copied() {
            let key = (sandbox_key.to_string(), remote_port);
            let should_unbind = {
                let mut st = self.state.lock().unwrap();
                if session.is_closed() {
                    st.remove_pending_reverse_unbind(&key, bind_id);
                    false
                } else {
                    st.pending_reverse_unbinds
                        .get(&key)
                        .is_some_and(|pending| pending.iter().any(|e| e.bind_id == bind_id))
                }
            };
            if should_unbind {
                let _ = session.reverse_forward_unbind(bind_id).await;
                let mut st = self.state.lock().unwrap();
                st.remove_pending_reverse_unbind(&key, bind_id);
            }
            released.unbind_entries.pop();
        }

        if released.forwards_changed {
            if !session.is_closed() {
                let remaining_forwards = {
                    let st = self.state.lock().unwrap();
                    Self::forward_count_for_sandbox_locked(&st, sandbox_key)
                };
                let _ = session.set_forward_tunnel_count(remaining_forwards).await;
            }
            released.forwards_changed = false;
        }
    }

    /// Drop stale/dead tunnel bindings for `sandbox_key` whose owning `WorkerSession` is
    /// no longer alive (e.g. after closing a pooled session on shutdown or reconnect).
    ///
    /// Serialized under `bind_gate` and scoped strictly to dead sessions (`!is_owner_session_alive`)
    /// so an evicted `PooledSlot::shutdown` finishing asynchronously can never tear down live
    /// tunnels owned by a concurrent replacement slot for the same `sandbox_key`.
    pub async fn drop_sandbox_tunnels(&self, sandbox_key: &str) {
        let _gate = self.bind_gate.lock().await;
        let (evicted_tasks, pending_closes, pending_close_ports) = {
            let mut st = self.state.lock().unwrap();
            let fwd_ports: Vec<u16> = st
                .forwards
                .iter()
                .filter(|(_, f)| {
                    f.sandbox_key == sandbox_key && !is_owner_session_alive(&f.session)
                })
                .map(|(p, _)| *p)
                .collect();
            let mut tasks = Vec::with_capacity(fwd_ports.len());
            for p in fwd_ports {
                if let Some(removed) = st.forwards.remove(&p) {
                    let _ = removed.cancel.send(true);
                    removed.task.abort();
                    st.mark_port_recently_closed(p);
                    tasks.push(removed.task);
                }
            }
            let mut pending_closes = Vec::new();
            let mut pending_close_ports = Vec::new();
            for (&port, closes) in &st.pending_listener_closes {
                let mut matched = false;
                for entry in closes {
                    if entry.sandbox_key == sandbox_key && !is_owner_session_alive(&entry.session) {
                        pending_closes.push(entry.closed.clone());
                        matched = true;
                    }
                }
                if matched {
                    pending_close_ports.push(port);
                }
            }
            let rev_keys: Vec<(String, u16)> = st
                .reverses
                .iter()
                .filter(|((k, _), r)| k == sandbox_key && !is_owner_session_alive(&r.session))
                .map(|(key, _)| key.clone())
                .collect();
            for key in rev_keys {
                st.reverses.remove(&key);
            }
            st.pending_reverse_unbinds.retain(|(k, _), entries| {
                if k == sandbox_key {
                    entries.retain(|e| is_owner_session_alive(&e.session));
                }
                !entries.is_empty()
            });
            let bind_ids: Vec<u64> = st
                .bind_table
                .iter()
                .filter(|(_, entry)| {
                    entry.sandbox_key == sandbox_key && !is_owner_session_alive(&entry.session)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in bind_ids {
                if let Some(bind_entry) = st.bind_table.remove(&id) {
                    let _ = bind_entry.cancel.send(true);
                }
            }
            (tasks, pending_closes, pending_close_ports)
        };
        for task in evicted_tasks {
            let _ = task.await;
        }
        for mut closed_rx in pending_closes {
            let _ = closed_rx.wait_for(|closed| *closed).await;
        }
        if !pending_close_ports.is_empty() {
            let mut st = self.state.lock().unwrap();
            for port in pending_close_ports {
                st.prune_closed_listeners(port);
            }
        }
    }

    /// Authenticate and service a Worker-initiated `0x06` `TcpReverse` connection strictly
    /// from the client-owned trusted `bind_id` table (never dialing a Sandbox-supplied port).
    pub async fn handle_inbound_tcp_reverse(
        &self,
        sandbox_key: &str,
        req: TcpReverseOpen,
        responder: TcpTunnelResponder,
    ) {
        let trusted_entry = {
            let st = self.state.lock().unwrap();
            st.bind_table
                .get(&req.bind_id)
                .filter(|entry| entry.sandbox_key == sandbox_key)
                .map(|entry| (entry.local_port, entry.cancel.subscribe()))
        };
        let Some((local_port, mut cancel_rx)) = trusted_entry else {
            let _ = responder
                .reject(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "unknown or unauthorized reverse tunnel bind_id {}",
                        req.bind_id
                    ),
                ))
                .await;
            return;
        };

        // Dial strictly laptop loopback 127.0.0.1:<trusted_local_port>.
        match TcpStream::connect(("127.0.0.1", local_port)).await {
            Ok(mut local_tcp) => {
                if let Ok(mut sub) = responder.accept().await {
                    if *cancel_rx.borrow() {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut sub, &mut local_tcp) => {}
                        _ = cancel_rx.changed() => {}
                    }
                }
            }
            Err(err) => {
                let _ = responder
                    .reject(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("failed connecting to laptop 127.0.0.1:{local_port}: {err}"),
                    ))
                    .await;
            }
        }
    }
}

struct InFlightReverse {
    spec: ReversePortSpec,
    bind_id: u64,
    remote_bind_started: bool,
}

/// RAII partial-acquisition guard for [`TunnelManager::acquire_leases`].
///
/// On cancellation/drop mid-flight, synchronously rolls back all acquired leases and any
/// in-flight `bind_table` entry while holding only `manager.state` (never `bind_gate`), then
/// spawns `finish_release_async` to flush OS socket closes, remote unbinds, and forward counts.
struct AcquireRollbackGuard {
    manager: Arc<TunnelManager>,
    sandbox_key: String,
    session: Arc<WorkerSession>,
    runtime: Option<tokio::runtime::Handle>,
    acquired_forwards: Vec<(ForwardPortSpec, u64)>,
    acquired_reverses: Vec<(ReversePortSpec, u64)>,
    in_flight_reverse: Option<InFlightReverse>,
    disarmed: bool,
}

/// Cancel-safety guard around [`TunnelManager::finish_release_locked`]: if the awaiting
/// future is dropped mid-flush, any uncompleted async cleanup is handed off to
/// [`TunnelManager::spawn_finish_release`].
struct FinishReleaseGuard {
    manager: Arc<TunnelManager>,
    sandbox_key: String,
    session: Arc<WorkerSession>,
    runtime: Option<tokio::runtime::Handle>,
    pending: Option<SyncReleaseResult>,
}

impl Drop for FinishReleaseGuard {
    fn drop(&mut self) {
        if let Some(released) = self.pending.take() {
            self.manager.spawn_finish_release(
                std::mem::take(&mut self.sandbox_key),
                Arc::clone(&self.session),
                self.runtime.take(),
                released,
            );
        }
    }
}

impl AcquireRollbackGuard {
    fn new(
        manager: Arc<TunnelManager>,
        sandbox_key: String,
        session: Arc<WorkerSession>,
        runtime: Option<tokio::runtime::Handle>,
    ) -> Self {
        Self {
            manager,
            sandbox_key,
            session,
            runtime,
            acquired_forwards: Vec::new(),
            acquired_reverses: Vec::new(),
            in_flight_reverse: None,
            disarmed: false,
        }
    }

    fn rollback_sync(&mut self) -> Option<SyncReleaseResult> {
        if self.disarmed {
            return None;
        }
        self.disarmed = true;
        let in_flight = self.in_flight_reverse.take();
        let forward_leases = std::mem::take(&mut self.acquired_forwards);
        let reverse_leases = std::mem::take(&mut self.acquired_reverses);
        if in_flight.is_none() && forward_leases.is_empty() && reverse_leases.is_empty() {
            return None;
        }
        let mut st = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut released =
            st.release_leases_sync(&self.sandbox_key, &forward_leases, &reverse_leases);
        if let Some(in_flight) = in_flight {
            if let Some(entry) = st.bind_table.remove(&in_flight.bind_id) {
                let _ = entry.cancel.send(true);
            }
            if in_flight.remote_bind_started && !self.session.is_closed() {
                let key = (self.sandbox_key.clone(), in_flight.spec.remote_port);
                st.pending_reverse_unbinds
                    .entry(key)
                    .or_default()
                    .push(PendingReverseUnbind {
                        bind_id: in_flight.bind_id,
                        session: Arc::downgrade(&self.session),
                    });
                released
                    .unbind_entries
                    .push((in_flight.spec.remote_port, in_flight.bind_id));
            }
        }
        Some(released)
    }

    /// Explicit error-path rollback while `bind_gate` is already held by `acquire_leases`.
    ///
    /// Wrapped in [`FinishReleaseGuard`] so cancelling `acquire_leases` mid-rollback still
    /// finishes remaining remote unbinds and `set_forward_tunnel_count` asynchronously.
    async fn rollback_locked(&mut self) {
        let Some(released) = self.rollback_sync() else {
            return;
        };
        if !released.has_async_work() {
            return;
        }
        let mut finish_guard = FinishReleaseGuard {
            manager: Arc::clone(&self.manager),
            sandbox_key: self.sandbox_key.clone(),
            session: Arc::clone(&self.session),
            runtime: self.runtime.clone(),
            pending: Some(released),
        };
        if let Some(pending) = finish_guard.pending.as_mut() {
            self.manager
                .finish_release_locked(&self.sandbox_key, &self.session, pending)
                .await;
        }
        finish_guard.pending = None;
    }

    fn into_lease_set(mut self) -> TunnelLeaseSet {
        debug_assert!(self.in_flight_reverse.is_none());
        self.disarmed = true;
        let forward_leases = std::mem::take(&mut self.acquired_forwards);
        let reverse_leases = std::mem::take(&mut self.acquired_reverses);
        let forwards = forward_leases.iter().map(|(s, _)| *s).collect();
        let reverses = reverse_leases.iter().map(|(s, _)| *s).collect();
        TunnelLeaseSet {
            manager: Arc::clone(&self.manager),
            sandbox_key: std::mem::take(&mut self.sandbox_key),
            session: Arc::clone(&self.session),
            runtime: self.runtime.take(),
            forwards,
            forward_leases,
            reverses,
            reverse_leases,
            released: false,
        }
    }
}

impl Drop for AcquireRollbackGuard {
    fn drop(&mut self) {
        if let Some(released) = self.rollback_sync() {
            self.manager.spawn_finish_release(
                std::mem::take(&mut self.sandbox_key),
                Arc::clone(&self.session),
                self.runtime.take(),
                released,
            );
        }
    }
}

/// RAII lease set returned by [`TunnelManager::acquire_leases`].
///
/// Call [`Self::release`] explicitly on normal shutdown; `Drop` automatically releases
/// local listeners and fires best-effort async remote unbinds on abrupt disconnect/panic.
pub struct TunnelLeaseSet {
    manager: Arc<TunnelManager>,
    sandbox_key: String,
    session: Arc<WorkerSession>,
    runtime: Option<tokio::runtime::Handle>,
    forwards: Vec<ForwardPortSpec>,
    forward_leases: Vec<(ForwardPortSpec, u64)>,
    reverses: Vec<ReversePortSpec>,
    reverse_leases: Vec<(ReversePortSpec, u64)>,
    released: bool,
}

impl TunnelLeaseSet {
    pub fn forwards(&self) -> &[ForwardPortSpec] {
        &self.forwards
    }

    pub fn reverses(&self) -> &[ReversePortSpec] {
        &self.reverses
    }

    pub fn is_empty(&self) -> bool {
        self.forwards.is_empty() && self.reverses.is_empty()
    }

    pub async fn release(mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.manager
            .release_inner(
                &self.sandbox_key,
                &self.session,
                &self.forward_leases,
                &self.reverse_leases,
            )
            .await;
    }
}

impl Drop for TunnelLeaseSet {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let forward_leases = std::mem::take(&mut self.forward_leases);
        let reverse_leases = std::mem::take(&mut self.reverse_leases);
        if forward_leases.is_empty() && reverse_leases.is_empty() {
            return;
        }
        // Always release local state synchronously so `active_tunnels_total()` and
        // subsequent `acquire_leases` calls observe the release immediately.
        let released = {
            let mut st = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            st.release_leases_sync(&self.sandbox_key, &forward_leases, &reverse_leases)
        };
        self.manager.spawn_finish_release(
            self.sandbox_key.clone(),
            Arc::clone(&self.session),
            self.runtime.clone(),
            released,
        );
    }
}

/// Unified [`ClientInboundHandler`] plugged into `WorkerSession::connect_with_handler`
/// for both `DaemonPool` and `--no-daemon` sessions.
pub struct SessionClientInboundHandler {
    sandbox_key: String,
    git_provider: Arc<dyn GitCredentialProvider>,
    tunnels: Arc<TunnelManager>,
}

impl SessionClientInboundHandler {
    pub fn new(
        sandbox_key: String,
        git_provider: Arc<dyn GitCredentialProvider>,
        tunnels: Arc<TunnelManager>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sandbox_key,
            git_provider,
            tunnels,
        })
    }
}

impl ClientInboundHandler for SessionClientInboundHandler {
    fn handle_git_credential(
        &self,
        req: GitCredentialRequest,
    ) -> Pin<Box<dyn Future<Output = GitCredentialResponse> + Send + '_>> {
        let provider = Arc::clone(&self.git_provider);
        Box::pin(async move { provider.fill(req).await })
    }

    fn handle_tcp_reverse(
        &self,
        req: TcpReverseOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let tunnels = Arc::clone(&self.tunnels);
        let sandbox_key = self.sandbox_key.clone();
        Box::pin(async move {
            tunnels
                .handle_inbound_tcp_reverse(&sandbox_key, req, responder)
                .await;
        })
    }
}

/// `schema_version: 1` NDJSON lifecycle events emitted by `offrig sandbox forward --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ForwardStreamEvent {
    ForwardReady {
        schema_version: u32,
        rig: String,
        sandbox: String,
        hold_cap_minutes: u64,
        forwards: Vec<ForwardPortSpec>,
        reverses: Vec<ReversePortSpec>,
    },
    ForwardClosed {
        schema_version: u32,
        rig: String,
        sandbox: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        hold_cap_minutes: Option<u64>,
    },
}

/// Summary map of active mappings formatted cleanly for human output and `--json` events.
pub fn format_tunnel_summary_lines(
    forwards: &[ForwardPortSpec],
    reverses: &[ReversePortSpec],
) -> Vec<String> {
    let mut lines = Vec::with_capacity(forwards.len() + reverses.len());
    let mut sorted_fwd: BTreeMap<u16, u16> = BTreeMap::new();
    for f in forwards {
        sorted_fwd.insert(f.local_port, f.remote_port);
    }
    for (local, remote) in sorted_fwd {
        lines.push(format!(
            "  -p 127.0.0.1:{local} -> Sandbox 127.0.0.1:{remote}"
        ));
    }
    let mut sorted_rev: BTreeMap<u16, u16> = BTreeMap::new();
    for r in reverses {
        sorted_rev.insert(r.remote_port, r.local_port);
    }
    for (remote, local) in sorted_rev {
        lines.push(format!(
            "  -R Sandbox 127.0.0.1:{remote} -> 127.0.0.1:{local}"
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_loopback_forward_and_reverse_specs_and_rejects_non_loopback() {
        assert_eq!(
            parse_forward_port_spec("3000").unwrap(),
            ForwardPortSpec {
                local_port: 3000,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("8080:3000").unwrap(),
            ForwardPortSpec {
                local_port: 8080,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("127.0.0.1:3000").unwrap(),
            ForwardPortSpec {
                local_port: 3000,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("localhost:3000").unwrap(),
            ForwardPortSpec {
                local_port: 3000,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("LOCALHOST:3000").unwrap(),
            ForwardPortSpec {
                local_port: 3000,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("127.0.0.1:8080:3000").unwrap(),
            ForwardPortSpec {
                local_port: 8080,
                remote_port: 3000
            }
        );
        assert_eq!(
            parse_forward_port_spec("localhost:8080:3000").unwrap(),
            ForwardPortSpec {
                local_port: 8080,
                remote_port: 3000
            }
        );
        assert!(parse_forward_port_spec("0.0.0.0:3000").is_err());
        assert!(parse_forward_port_spec("192.168.1.5:3000").is_err());
        assert!(parse_forward_port_spec("0.0.0.0:8080:3000").is_err());
        assert!(parse_forward_port_spec("::1").is_err());
        assert!(parse_forward_port_spec("127.0.0.1:0").is_err());
        assert!(parse_forward_port_spec("127.0.0.1:notaport").is_err());
        assert!(parse_forward_port_spec("0").is_err());

        assert_eq!(
            parse_reverse_port_spec("5432").unwrap(),
            ReversePortSpec {
                remote_port: 5432,
                local_port: 5432
            }
        );
        assert_eq!(
            parse_reverse_port_spec("15432:5432").unwrap(),
            ReversePortSpec {
                remote_port: 15432,
                local_port: 5432
            }
        );
        assert_eq!(
            parse_reverse_port_spec("15432:localhost:5432").unwrap(),
            ReversePortSpec {
                remote_port: 15432,
                local_port: 5432
            }
        );
        assert_eq!(
            parse_reverse_port_spec("127.0.0.1:5432").unwrap(),
            ReversePortSpec {
                remote_port: 5432,
                local_port: 5432
            }
        );
        assert!(parse_reverse_port_spec("5432:192.168.1.5:5432").is_err());
        assert!(parse_reverse_port_spec("0.0.0.0:5432").is_err());
    }

    #[test]
    fn resolve_tunnel_specs_rejects_conflicts_and_zero_ports_and_dedups_identical_entries() {
        // Conflicting local_port within config_ports must be rejected.
        let conflicting_cfg = vec![
            PortMapping {
                local: 3000,
                remote: 8000,
            },
            PortMapping {
                local: 3000,
                remote: 9000,
            },
        ];
        assert!(resolve_tunnel_specs(&conflicting_cfg, &[], &[], false).is_err());

        // `no_ports` ignores config_ports entirely.
        let (forwards, reverses) =
            resolve_tunnel_specs(&conflicting_cfg, &["3000:9000".to_string()], &[], true).unwrap();
        assert_eq!(
            forwards,
            vec![ForwardPortSpec {
                local_port: 3000,
                remote_port: 9000
            }]
        );
        assert!(reverses.is_empty());

        // Identical duplicate in config_ports and matching CLI -p deduplicate cleanly.
        let dup_cfg = vec![
            PortMapping {
                local: 3000,
                remote: 8000,
            },
            PortMapping {
                local: 3000,
                remote: 8000,
            },
        ];
        let (forwards, _) =
            resolve_tunnel_specs(&dup_cfg, &["3000:8000".to_string()], &[], false).unwrap();
        assert_eq!(
            forwards,
            vec![ForwardPortSpec {
                local_port: 3000,
                remote_port: 8000
            }]
        );

        // Conflict between config_ports and CLI -p is rejected.
        assert!(resolve_tunnel_specs(&dup_cfg, &["3000:9000".to_string()], &[], false).is_err());

        // Conflict within CLI -p is rejected; identical CLI -p deduplicates.
        assert!(
            resolve_tunnel_specs(
                &[],
                &["3000:8000".to_string(), "3000:9000".to_string()],
                &[],
                false,
            )
            .is_err()
        );
        let (forwards, _) = resolve_tunnel_specs(
            &[],
            &["3000:8000".to_string(), "3000:8000".to_string()],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(forwards.len(), 1);

        // Zero port in config_ports (local or remote) is rejected.
        assert!(
            resolve_tunnel_specs(
                &[PortMapping {
                    local: 0,
                    remote: 8000,
                }],
                &[],
                &[],
                false,
            )
            .is_err()
        );
        assert!(
            resolve_tunnel_specs(
                &[PortMapping {
                    local: 3000,
                    remote: 0,
                }],
                &[],
                &[],
                false,
            )
            .is_err()
        );

        // Reverse port conflicts are rejected; identical reverses deduplicate.
        assert!(
            resolve_tunnel_specs(
                &[],
                &[],
                &["5432:5432".to_string(), "5432:15432".to_string()],
                false,
            )
            .is_err()
        );
        let (_, reverses) = resolve_tunnel_specs(
            &[],
            &[],
            &["5432:5432".to_string(), "5432".to_string()],
            false,
        )
        .unwrap();
        assert_eq!(
            reverses,
            vec![ReversePortSpec {
                remote_port: 5432,
                local_port: 5432
            }]
        );
    }

    #[tokio::test]
    async fn stale_lease_from_prior_session_does_not_tear_down_reacquired_binding() {
        let mut st = TunnelState::default();
        let (fwd_cancel, fwd_rx) = tokio::sync::watch::channel(false);
        let (_fwd_closed_tx, fwd_closed_rx) = tokio::sync::watch::channel(false);
        let dummy_task = tokio::spawn(std::future::pending::<()>());
        let fwd_spec = ForwardPortSpec {
            local_port: 18080,
            remote_port: 8080,
        };
        let rev_spec = ReversePortSpec {
            remote_port: 15432,
            local_port: 5432,
        };
        let (rev_cancel, rev_rx) = tokio::sync::watch::channel(false);

        // Simulate session_2 binding IDs 20 (forward) and 21 (reverse) after session_1 (IDs 10, 11) died.
        st.forwards.insert(
            fwd_spec.local_port,
            ActiveForward {
                binding_id: 20,
                sandbox_key: "sb-1".to_string(),
                session: Weak::new(),
                remote_port: fwd_spec.remote_port,
                refcount: 1,
                task: dummy_task,
                cancel: fwd_cancel,
                closed: fwd_closed_rx,
            },
        );
        st.reverses.insert(
            ("sb-1".to_string(), rev_spec.remote_port),
            ActiveReverse {
                bind_id: 21,
                session: Weak::new(),
                local_port: rev_spec.local_port,
                refcount: 1,
            },
        );
        st.bind_table.insert(
            21,
            ReverseBindEntry {
                sandbox_key: "sb-1".to_string(),
                session: Weak::new(),
                local_port: rev_spec.local_port,
                cancel: rev_cancel,
            },
        );

        // Releasing stale leases from session_1 (IDs 10, 11) must be a no-op!
        let released = st.release_leases_sync("sb-1", &[(fwd_spec, 10)], &[(rev_spec, 11)]);
        assert!(released.unbind_entries.is_empty());
        assert!(!released.forwards_changed);
        assert!(released.aborted_tasks.is_empty());
        assert_eq!(st.forwards.get(&fwd_spec.local_port).unwrap().refcount, 1);
        assert_eq!(
            st.reverses
                .get(&("sb-1".to_string(), rev_spec.remote_port))
                .unwrap()
                .refcount,
            1
        );
        assert!(!*fwd_rx.borrow());
        assert!(!*rev_rx.borrow());

        // Releasing the actual session_2 leases (IDs 20, 21) cleans up both cleanly and
        // returns the aborted forward task handle so callers can await OS socket close.
        let released2 = st.release_leases_sync("sb-1", &[(fwd_spec, 20)], &[(rev_spec, 21)]);
        assert_eq!(released2.unbind_entries, vec![(rev_spec.remote_port, 21)]);
        assert!(released2.forwards_changed);
        assert_eq!(released2.aborted_tasks.len(), 1);
        for (_, task) in released2.aborted_tasks {
            let _ = task.await;
        }
        assert!(st.forwards.is_empty());
        assert!(st.reverses.is_empty());
        assert!(st.bind_table.is_empty());
        assert!(*fwd_rx.borrow());
        assert!(*rev_rx.borrow());
    }

    #[derive(Default)]
    struct FakeTunnelWorker {
        bound_reverses: Mutex<HashMap<u64, u16>>,
        forward_tunnel_count: std::sync::atomic::AtomicU32,
        reverse_bind_gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    }

    impl offrig_protocol::WorkerHandler for FakeTunnelWorker {
        fn server_hello(&self) -> offrig_protocol::ServerHello {
            offrig_protocol::ServerHello {
                protocol_version: offrig_protocol::PROTOCOL_VERSION,
                worker_version: "test".to_string(),
                arch: "test".to_string(),
                pid: 1,
                manifest_digest: None,
                started_marker_ns: 0,
                applied_lock_hash: None,
                git_manifest_digest: None,
            }
        }

        fn handle_run(
            &self,
            _start: offrig_protocol::RunStart,
            _stdin: offrig_protocol::RunStdinReader,
            _responder: offrig_protocol::RunResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }

        fn handle_reverse_forward_bind(
            &self,
            bind_id: u64,
            remote_port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
            Box::pin(async move {
                {
                    let mut bound = self.bound_reverses.lock().unwrap();
                    if bound.values().any(|&p| p == remote_port) {
                        return Err(ErrorFrame::new(
                            ErrorCode::Internal,
                            format!("remote port {remote_port} is already bound"),
                        ));
                    }
                    bound.insert(bind_id, remote_port);
                }
                let gate = self.reverse_bind_gate.lock().unwrap().take();
                if let Some((entered, release)) = gate {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(())
            })
        }

        fn handle_reverse_forward_unbind(
            &self,
            bind_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
            Box::pin(async move {
                self.bound_reverses.lock().unwrap().remove(&bind_id);
                Ok(())
            })
        }

        fn handle_set_forward_tunnel_count(
            &self,
            count: u32,
        ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
            Box::pin(async move {
                self.forward_tunnel_count.store(count, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    async fn connect_fake_tunnel_session() -> (
        Arc<WorkerSession>,
        Arc<FakeTunnelWorker>,
        tokio::task::JoinHandle<()>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let worker = Arc::new(FakeTunnelWorker::default());
        let worker_for_server = Arc::clone(&worker);
        let server_task = tokio::spawn(async move {
            let _ = offrig_protocol::WorkerServer::serve(
                server_io,
                worker_for_server,
                offrig_protocol::ProtocolLimits::default(),
            )
            .await;
        });
        let session = WorkerSession::connect(
            client_io,
            offrig_protocol::ClientHello {
                protocol_version: offrig_protocol::PROTOCOL_VERSION,
                client_version: "test".to_string(),
            },
            offrig_protocol::ProtocolLimits::default(),
        )
        .await
        .expect("connect fake tunnel worker");
        (Arc::new(session), worker, server_task)
    }

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        listener.local_addr().expect("local addr").port()
    }

    async fn assert_sync_drop_allows_immediate_reacquire(iterations: usize) {
        let mgr = TunnelManager::new();
        let (session, worker, server_task) = connect_fake_tunnel_session().await;
        let port = free_loopback_port();
        let fwd = ForwardPortSpec {
            local_port: port,
            remote_port: 8080,
        };
        let rev = ReversePortSpec {
            remote_port: 15432,
            local_port: 5432,
        };

        for _ in 0..iterations {
            let lease_a = mgr
                .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[fwd], &[])
                .await
                .expect("acquire sb-a forward lease");
            assert_eq!(mgr.active_tunnels_total(), 1);
            drop(lease_a);
            assert_eq!(
                mgr.active_tunnels_total(),
                0,
                "active_tunnels_total must drop to 0 synchronously on TunnelLeaseSet::drop"
            );

            let lease_b = mgr
                .acquire_leases("sb-b".to_string(), Arc::clone(&session), &[fwd], &[])
                .await
                .expect("immediate acquire on sb-b after drop(sb-a) must succeed");
            assert_eq!(mgr.active_tunnels_total(), 1);
            drop(lease_b);
            assert_eq!(mgr.active_tunnels_total(), 0);
        }

        // Immediate drop + reacquire on the same Sandbox must keep refcounts accurate
        // and not allow a delayed background drop task to clobber forward_tunnel_count.
        let lease_1 = mgr
            .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[fwd], &[])
            .await
            .expect("acquire sb-a lease 1");
        let lease_2 = mgr
            .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[fwd], &[])
            .await
            .expect("acquire shared sb-a lease 2");
        drop(lease_1);
        assert_eq!(mgr.active_tunnels_total(), 1);
        drop(lease_2);
        assert_eq!(mgr.active_tunnels_total(), 0);
        let lease_3 = mgr
            .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[fwd], &[])
            .await
            .expect("reacquire sb-a after drop");
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            worker.forward_tunnel_count.load(Ordering::SeqCst),
            1,
            "delayed drop cleanup must not clobber active forward_tunnel_count back to 0"
        );
        lease_3.release().await;
        assert_eq!(mgr.active_tunnels_total(), 0);

        let rev_lease = mgr
            .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[], &[rev])
            .await
            .expect("acquire reverse lease");
        assert_eq!(mgr.active_tunnels_total(), 1);
        drop(rev_lease);
        assert_eq!(
            mgr.active_tunnels_total(),
            0,
            "reverse lease drop must decrement active_tunnels_total synchronously"
        );
        let rev_lease_2 = mgr
            .acquire_leases("sb-a".to_string(), Arc::clone(&session), &[], &[rev])
            .await
            .expect("immediate reverse reacquire after drop must flush unbind before rebind");
        assert_eq!(mgr.active_tunnels_total(), 1);
        rev_lease_2.release().await;
        assert_eq!(mgr.active_tunnels_total(), 0);
        assert!(worker.bound_reverses.lock().unwrap().is_empty());

        drop(session);
        server_task.abort();
    }

    #[test]
    fn tunnel_lease_drop_releases_synchronously_and_allows_immediate_reacquire() {
        let rt_current = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");
        rt_current.block_on(assert_sync_drop_allows_immediate_reacquire(3));

        let rt_multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("multi_thread runtime");
        rt_multi.block_on(assert_sync_drop_allows_immediate_reacquire(10));
    }

    #[tokio::test]
    async fn acquire_leases_cancel_during_reverse_bind_rolls_back_all_state() {
        let mgr = TunnelManager::new();
        let (session, worker, server_task) = connect_fake_tunnel_session().await;
        let port = free_loopback_port();
        let fwd = ForwardPortSpec {
            local_port: port,
            remote_port: 8080,
        };
        let rev = ReversePortSpec {
            remote_port: 15432,
            local_port: 5432,
        };

        let bind_entered = Arc::new(tokio::sync::Notify::new());
        let bind_release = Arc::new(tokio::sync::Notify::new());
        *worker.reverse_bind_gate.lock().unwrap() =
            Some((Arc::clone(&bind_entered), Arc::clone(&bind_release)));

        // Cancel `acquire_leases` mid-flight once `reverse_forward_bind` has already bound
        // `rev.remote_port` on the remote Worker and is awaiting its reply.
        {
            let forwards = [fwd];
            let reverses = [rev];
            let acquire_fut = mgr.acquire_leases(
                "sb-cancel".to_string(),
                Arc::clone(&session),
                &forwards,
                &reverses,
            );
            tokio::pin!(acquire_fut);
            tokio::select! {
                res = &mut acquire_fut => {
                    panic!(
                        "expected acquire_leases to stall in reverse_forward_bind, completed early (is_ok={})",
                        res.is_ok()
                    );
                }
                _ = bind_entered.notified() => {}
            }
        }

        // 1. Synchronous rollback: active_tunnels_total() and bind_table must be clean immediately.
        assert_eq!(
            mgr.active_tunnels_total(),
            0,
            "cancelling acquire_leases mid-flight must roll back acquired forwards immediately"
        );
        assert!(
            mgr.state.lock().unwrap().bind_table.is_empty(),
            "cancelling acquire_leases mid-flight must remove in-flight bind_id from bind_table"
        );

        // Allow the Worker to finish the in-flight bind RPC (leaving remote_port bound until
        // the rollback's best-effort reverse_forward_unbind arrives).
        bind_release.notify_one();

        // 2 & 3. Immediate subsequent acquire on the same local forward port AND same remote
        // reverse port must succeed (proving local listener closed and in-flight bind_id was unbound).
        let lease = mgr
            .acquire_leases("sb-cancel".to_string(), Arc::clone(&session), &[fwd], &[rev])
            .await
            .expect("subsequent acquire_leases after cancellation must succeed for both forward and reverse");
        assert_eq!(mgr.active_tunnels_total(), 2);

        lease.release().await;
        assert_eq!(mgr.active_tunnels_total(), 0);
        assert!(worker.bound_reverses.lock().unwrap().is_empty());

        drop(session);
        server_task.abort();
    }

    #[tokio::test]
    async fn rebind_retries_transient_addr_in_use_for_recently_closed_port_only() {
        let mgr = TunnelManager::new();
        let (session, _worker, server_task) = connect_fake_tunnel_session().await;

        // 1. A port recently closed by this TunnelManager tolerates a brief transient
        // AddrInUse (e.g. a concurrent subprocess mid-fork..exec holding an inherited FD).
        let rebind_port = free_loopback_port();
        let rebind_fwd = ForwardPortSpec {
            local_port: rebind_port,
            remote_port: 8080,
        };
        let lease = mgr
            .acquire_leases(
                "sb-rebind".to_string(),
                Arc::clone(&session),
                &[rebind_fwd],
                &[],
            )
            .await
            .expect("initial forward acquire");
        lease.release().await;

        let blocker = std::net::TcpListener::bind(("127.0.0.1", rebind_port))
            .expect("simulate transient FD holder on recently closed port");
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(blocker);
        });

        let reacquired = mgr
            .acquire_leases(
                "sb-rebind".to_string(),
                Arc::clone(&session),
                &[rebind_fwd],
                &[],
            )
            .await
            .expect("rebind on recently closed port must succeed once transient holder closes");
        release_task.await.expect("release task");
        reacquired.release().await;

        // 2. A port NOT recently closed by this TunnelManager fails immediately without retrying.
        let external_blocker =
            std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind external blocker");
        let external_port = external_blocker.local_addr().unwrap().port();
        let external_fwd = ForwardPortSpec {
            local_port: external_port,
            remote_port: 8081,
        };
        let started = Instant::now();
        let err = mgr
            .acquire_leases(
                "sb-ext".to_string(),
                Arc::clone(&session),
                &[external_fwd],
                &[],
            )
            .await
            .err()
            .expect("external port conflict must fail");
        assert!(
            started.elapsed() < REBIND_RETRY_BUDGET,
            "external port conflict must fail immediately without retry backoff (elapsed={:?})",
            started.elapsed()
        );
        assert!(
            err.to_string()
                .contains("failed binding local forward port"),
            "unexpected error: {err}"
        );
        drop(external_blocker);

        drop(session);
        server_task.abort();
    }
}
