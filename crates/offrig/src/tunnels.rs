//! Shared refcounted loopback-only `-p` (forward) and `-R` (reverse) TCP tunnel manager
//! and bidirectional `ClientInboundHandler` (`ADR-0014`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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
        [local, remote] => {
            if is_host_token(local) {
                return Err(OffrigError::Cli(format!(
                    "invalid `-p {trimmed}`: binding non-loopback addresses is not supported \
                     (forward tunnels bind strictly on 127.0.0.1; use `[LOCAL:]REMOTE`)"
                )));
            }
            Ok(ForwardPortSpec {
                local_port: parse_nonzero_port(local, "-p")?,
                remote_port: parse_nonzero_port(remote, "-p")?,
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
            let spec = ForwardPortSpec {
                local_port: p.local,
                remote_port: p.remote,
            };
            if !forwards.contains(&spec) {
                forwards.push(spec);
            }
        }
    }
    for raw in cli_ports {
        let spec = parse_forward_port_spec(raw)?;
        if let Some(existing) = forwards.iter().find(|f| f.local_port == spec.local_port)
            && existing.remote_port != spec.remote_port
        {
            return Err(OffrigError::Cli(format!(
                "conflicting `-p` mappings for local port {}: both remote {} and {} requested",
                spec.local_port, existing.remote_port, spec.remote_port
            )));
        }
        if !forwards.contains(&spec) {
            forwards.push(spec);
        }
    }

    let mut reverses: Vec<ReversePortSpec> = Vec::new();
    for raw in cli_reverse_ports {
        let spec = parse_reverse_port_spec(raw)?;
        if let Some(existing) = reverses.iter().find(|r| r.remote_port == spec.remote_port)
            && existing.local_port != spec.local_port
        {
            return Err(OffrigError::Cli(format!(
                "conflicting `-R` mappings for Sandbox port {}: both local {} and {} requested",
                spec.remote_port, existing.local_port, spec.local_port
            )));
        }
        if !reverses.contains(&spec) {
            reverses.push(spec);
        }
    }
    Ok((forwards, reverses))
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

struct ActiveForward {
    sandbox_key: String,
    remote_port: u16,
    refcount: usize,
    abort: tokio::task::AbortHandle,
    cancel: tokio::sync::watch::Sender<bool>,
}

struct ActiveReverse {
    bind_id: u64,
    local_port: u16,
    refcount: usize,
}

#[derive(Debug, Clone)]
struct ReverseBindEntry {
    sandbox_key: String,
    local_port: u16,
    cancel: tokio::sync::watch::Sender<bool>,
}

#[derive(Default)]
struct TunnelState {
    forwards: HashMap<u16, ActiveForward>,
    reverses: HashMap<(String, u16), ActiveReverse>,
    bind_table: HashMap<u64, ReverseBindEntry>,
}

impl TunnelState {
    /// Synchronously decrement lease refcounts, aborting/cancelling any bindings whose
    /// refcount reaches zero. Returns `(unbind_ids, forwards_changed, remaining_forwards)`.
    fn release_leases_sync(
        &mut self,
        sandbox_key: &str,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> (Vec<u64>, bool, u32) {
        let mut unbind_ids = Vec::new();
        let mut forwards_changed = false;
        for spec in forwards {
            if let Some(entry) = self.forwards.get_mut(&spec.local_port)
                && entry.sandbox_key == sandbox_key
            {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0
                    && let Some(removed) = self.forwards.remove(&spec.local_port)
                {
                    let _ = removed.cancel.send(true);
                    removed.abort.abort();
                    forwards_changed = true;
                }
            }
        }
        for spec in reverses {
            let key = (sandbox_key.to_string(), spec.remote_port);
            if let Some(entry) = self.reverses.get_mut(&key) {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0
                    && let Some(removed) = self.reverses.remove(&key)
                {
                    if let Some(bind_entry) = self.bind_table.remove(&removed.bind_id) {
                        let _ = bind_entry.cancel.send(true);
                    }
                    unbind_ids.push(removed.bind_id);
                }
            }
        }
        let remaining_forwards = TunnelManager::forward_count_for_sandbox_locked(self, sandbox_key);
        (unbind_ids, forwards_changed, remaining_forwards)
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

    /// Atomically acquire refcounted forward (`-p`) and reverse (`-R`) leases on `session`.
    ///
    /// If any listener or remote bind fails, every binding acquired in this call is rolled
    /// back before returning an actionable error.
    pub async fn acquire_leases(
        self: &Arc<Self>,
        sandbox_key: String,
        session: Arc<WorkerSession>,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<TunnelLeaseSet, OffrigError> {
        let _gate = self.bind_gate.lock().await;
        let mut acquired_forwards: Vec<ForwardPortSpec> = Vec::new();
        let mut acquired_reverses: Vec<ReversePortSpec> = Vec::new();

        // 1. Acquire forward listeners (`127.0.0.1:<local_port>` -> `0x05` `remote_port`).
        for &spec in forwards {
            let bind_decision: Result<bool, String> = {
                let mut st = self.state.lock().unwrap();
                if let Some(existing) = st.forwards.get_mut(&spec.local_port) {
                    if existing.sandbox_key == sandbox_key
                        && existing.remote_port == spec.remote_port
                    {
                        existing.refcount += 1;
                        Ok(false)
                    } else if existing.sandbox_key != sandbox_key {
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
                    Ok(true)
                }
            };
            let need_bind = match bind_decision {
                Ok(v) => v,
                Err(msg) => {
                    self.release_locked(
                        &sandbox_key,
                        &session,
                        &acquired_forwards,
                        &acquired_reverses,
                    )
                    .await;
                    return Err(OffrigError::Cli(msg));
                }
            };

            if need_bind {
                let listener = match TcpListener::bind(("127.0.0.1", spec.local_port)).await {
                    Ok(l) => l,
                    Err(err) => {
                        self.release_locked(
                            &sandbox_key,
                            &session,
                            &acquired_forwards,
                            &acquired_reverses,
                        )
                        .await;
                        return Err(OffrigError::Cli(format!(
                            "failed binding local forward port 127.0.0.1:{} -> Sandbox:{}: {err} \
                             (port already in use; pass `-p <OTHER_LOCAL>:{}` or `--no-ports`)",
                            spec.local_port, spec.remote_port, spec.remote_port
                        )));
                    }
                };
                let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
                let cancel_for_accept = cancel_tx.clone();
                let remote_port = spec.remote_port;
                let sess = Arc::clone(&session);
                let task = tokio::spawn(async move {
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
                            if let Ok(mut sub) = sess.open_tcp_forward(remote_port).await {
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut tcp, &mut sub) => {}
                                    _ = cancel_rx.changed() => {}
                                }
                            }
                        });
                    }
                });

                let mut st = self.state.lock().unwrap();
                st.forwards.insert(
                    spec.local_port,
                    ActiveForward {
                        sandbox_key: sandbox_key.clone(),
                        remote_port: spec.remote_port,
                        refcount: 1,
                        abort: task.abort_handle(),
                        cancel: cancel_tx,
                    },
                );
            }
            acquired_forwards.push(spec);
        }

        // Notify supervisor of updated forward tunnel count if we acquired any forwards.
        if !acquired_forwards.is_empty() {
            let count = {
                let st = self.state.lock().unwrap();
                Self::forward_count_for_sandbox_locked(&st, &sandbox_key)
            };
            let _ = session.set_forward_tunnel_count(count).await;
        }

        // 2. Acquire reverse bindings (`0x01` `ReverseForwardBind` -> `0x06` `bind_id` -> `127.0.0.1:<local_port>`).
        for &spec in reverses {
            let key = (sandbox_key.clone(), spec.remote_port);
            let bind_decision: Result<Option<u64>, String> = {
                let mut st = self.state.lock().unwrap();
                if let Some(existing) = st.reverses.get_mut(&key) {
                    if existing.local_port == spec.local_port {
                        existing.refcount += 1;
                        Ok(None)
                    } else {
                        Err(format!(
                            "Sandbox port 127.0.0.1:{} is already reverse-forwarded to local port {} \
                             (cannot also bind to local port {})",
                            spec.remote_port, existing.local_port, spec.local_port
                        ))
                    }
                } else {
                    let bind_id = self.next_bind_id.fetch_add(1, Ordering::Relaxed);
                    let (cancel_tx, _) = tokio::sync::watch::channel(false);
                    // Register unique `bind_id` so an immediate inbound `0x06` connection
                    // is authorized, but hold off inserting into `st.reverses` until the
                    // remote bind succeeds (`bind_gate` prevents concurrent callers racing).
                    st.bind_table.insert(
                        bind_id,
                        ReverseBindEntry {
                            sandbox_key: sandbox_key.clone(),
                            local_port: spec.local_port,
                            cancel: cancel_tx,
                        },
                    );
                    Ok(Some(bind_id))
                }
            };
            let need_remote_bind = match bind_decision {
                Ok(v) => v,
                Err(msg) => {
                    self.release_locked(
                        &sandbox_key,
                        &session,
                        &acquired_forwards,
                        &acquired_reverses,
                    )
                    .await;
                    return Err(OffrigError::Cli(msg));
                }
            };

            if let Some(bind_id) = need_remote_bind {
                if let Err(err) = session
                    .reverse_forward_bind(bind_id, spec.remote_port)
                    .await
                {
                    {
                        let mut st = self.state.lock().unwrap();
                        if let Some(entry) = st.bind_table.remove(&bind_id) {
                            let _ = entry.cancel.send(true);
                        }
                    }
                    self.release_locked(
                        &sandbox_key,
                        &session,
                        &acquired_forwards,
                        &acquired_reverses,
                    )
                    .await;
                    return Err(OffrigError::Cli(format!(
                        "failed binding reverse tunnel Sandbox 127.0.0.1:{} -> laptop 127.0.0.1:{}: {err}",
                        spec.remote_port, spec.local_port
                    )));
                }
                let mut st = self.state.lock().unwrap();
                st.reverses.insert(
                    key,
                    ActiveReverse {
                        bind_id,
                        local_port: spec.local_port,
                        refcount: 1,
                    },
                );
            }
            acquired_reverses.push(spec);
        }

        Ok(TunnelLeaseSet {
            manager: Arc::clone(self),
            sandbox_key,
            session,
            forwards: acquired_forwards,
            reverses: acquired_reverses,
            released: false,
        })
    }

    async fn release_inner(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) {
        let _gate = self.bind_gate.lock().await;
        self.release_locked(sandbox_key, session, forwards, reverses)
            .await;
    }

    async fn release_locked(
        &self,
        sandbox_key: &str,
        session: &Arc<WorkerSession>,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) {
        let (unbind_ids, forwards_changed, remaining_forwards) = {
            let mut st = self.state.lock().unwrap();
            st.release_leases_sync(sandbox_key, forwards, reverses)
        };

        if !session.is_closed() {
            for bind_id in unbind_ids {
                let _ = session.reverse_forward_unbind(bind_id).await;
            }
            if forwards_changed {
                let _ = session.set_forward_tunnel_count(remaining_forwards).await;
            }
        }
    }

    /// Drop all active tunnel bindings for `sandbox_key` (e.g. when a Sandbox session closes).
    pub fn drop_sandbox_tunnels(&self, sandbox_key: &str) {
        let mut st = self.state.lock().unwrap();
        let fwd_ports: Vec<u16> = st
            .forwards
            .iter()
            .filter(|(_, f)| f.sandbox_key == sandbox_key)
            .map(|(p, _)| *p)
            .collect();
        for p in fwd_ports {
            if let Some(removed) = st.forwards.remove(&p) {
                let _ = removed.cancel.send(true);
                removed.abort.abort();
            }
        }
        let rev_keys: Vec<(String, u16)> = st
            .reverses
            .keys()
            .filter(|(k, _)| k == sandbox_key)
            .cloned()
            .collect();
        for key in rev_keys {
            if let Some(removed) = st.reverses.remove(&key)
                && let Some(bind_entry) = st.bind_table.remove(&removed.bind_id)
            {
                let _ = bind_entry.cancel.send(true);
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

/// RAII lease set returned by [`TunnelManager::acquire_leases`].
///
/// Call [`Self::release`] explicitly on normal shutdown; `Drop` automatically releases
/// local listeners and fires best-effort async remote unbinds on abrupt disconnect/panic.
pub struct TunnelLeaseSet {
    manager: Arc<TunnelManager>,
    sandbox_key: String,
    session: Arc<WorkerSession>,
    forwards: Vec<ForwardPortSpec>,
    reverses: Vec<ReversePortSpec>,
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
                &self.forwards,
                &self.reverses,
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
        let manager = Arc::clone(&self.manager);
        let sandbox_key = self.sandbox_key.clone();
        let session = Arc::clone(&self.session);
        let forwards = std::mem::take(&mut self.forwards);
        let reverses = std::mem::take(&mut self.reverses);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                manager
                    .release_inner(&sandbox_key, &session, &forwards, &reverses)
                    .await;
            });
        } else {
            // Synchronously release local listeners when outside a Tokio runtime.
            let mut st = manager.state.lock().unwrap();
            let _ = st.release_leases_sync(&sandbox_key, &forwards, &reverses);
        }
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
            parse_forward_port_spec("127.0.0.1:8080:3000").unwrap(),
            ForwardPortSpec {
                local_port: 8080,
                remote_port: 3000
            }
        );
        assert!(parse_forward_port_spec("0.0.0.0:8080:3000").is_err());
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
}
