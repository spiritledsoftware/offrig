//! Warm `yamux` `WorkerSession` pool, per-**Worktree** watched index LRU, and
//! injectable `ProviderFactory` seam for the **Local daemon** (`ADR-0011`).

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use offrig_protocol::{
    ClientHello, ClientInboundHandler, PROTOCOL_VERSION, ProtocolLimits, WorkerSession,
};
use tokio::sync::{Mutex, Notify};

use crate::config::RigConfig;
use crate::daemon::ipc::PooledSessionStatus;
use crate::daemon::slot_state::{
    IdleStopFailureOutcome, IdleStopState, LeaseRefreshOutcome, LeaseReleaseOutcome,
    LeaseShutdownAction, LeaseState, SessionState,
};
use crate::error::OffrigError;
use crate::git_cred::{DaemonGitCredentialBridge, wrap_git_credential_provider_with_tainter};
use crate::provider::{
    Provider, ProviderRuntimeEnv, SandboxId, build_provider_for_rig_with_test_overrides,
};
use crate::sync::WorktreeLayout;
use crate::sync::git_view::GitObjectHashCache;
use crate::sync::index::{
    WatchedWorktreeIndex, WatchedWorktreeStatus, git_cache_path, index_cache_path,
};
use crate::tunnels::{SessionClientInboundHandler, TunnelManager};

/// Injectable `Provider` factory seam allowing `DaemonServer` to serve either real
/// `DockerProvider`/`DaytonaProvider` instances or `FakeProvider` instances in E2E tests.
#[async_trait]
pub trait ProviderFactory: Send + Sync + 'static {
    async fn provider_for_rig(
        &self,
        rig: &RigConfig,
        runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError>;

    async fn invalidate_rig(&self, _rig_name: &str) {}

    async fn shutdown_all(&self) {}
}

fn generate_credential_salt() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"offrig-daemon-salt-v1\0");
    hasher.update(&std::process::id().to_le_bytes());
    let s1 = RandomState::new();
    let s2 = RandomState::new();
    hasher.update(&s1.build_hasher().finish().to_le_bytes());
    hasher.update(&s2.build_hasher().finish().to_le_bytes());
    if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.update(&d.as_nanos().to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn compute_credential_tag(salt: &[u8; 32], runtime_env: &ProviderRuntimeEnv) -> Option<[u8; 32]> {
    let slots: [Option<&crate::secrets::SecretValue>; 11] = [
        runtime_env.daytona_api_key.as_ref(),
        runtime_env.boat_api_key.as_ref(),
        runtime_env.cloudflare_token.as_ref(),
        runtime_env.cloudflare_cf_access_client_id.as_ref(),
        runtime_env.cloudflare_cf_access_client_secret.as_ref(),
        runtime_env.modal_token_id.as_ref(),
        runtime_env.modal_token_secret.as_ref(),
        runtime_env.e2b_api_key.as_ref(),
        runtime_env.sprites_token.as_ref(),
        runtime_env.instavm_api_key.as_ref(),
        runtime_env.vercel_token.as_ref(),
    ];
    if slots.iter().all(Option::is_none) {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"offrig-daemon-cred-v2\0");
    hasher.update(salt);
    for slot in slots {
        match slot {
            Some(secret) => {
                let bytes = secret.expose().as_bytes();
                hasher.update(&[1u8]);
                hasher.update(&(bytes.len() as u64).to_le_bytes());
                hasher.update(bytes);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }
    Some(*hasher.finalize().as_bytes())
}

type ProviderCacheKey = (String, String, Option<[u8; 32]>);
const MAX_CACHED_PROVIDERS: usize = 64;

struct CachedProvider {
    provider: Arc<dyn Provider>,
    last_used: Instant,
}

/// Default production `ProviderFactory` caching `Provider` instances keyed by
/// `(rig.name, endpoint_fingerprint, credential_tag)`, keeping `SshDockerTransport`
/// bridges and cloud HTTP pools warm across **Runs** without thrashing across concurrent
/// accounts sharing a **Rig** name (`ADR-0013`).
pub struct DefaultProviderFactory {
    cred_salt: [u8; 32],
    ssh_bin: Option<String>,
    ssh_keygen_bin: Option<String>,
    worker_bin: Option<std::path::PathBuf>,
    cache_dir: Option<std::path::PathBuf>,
    cache: Mutex<HashMap<ProviderCacheKey, CachedProvider>>,
}

impl Default for DefaultProviderFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultProviderFactory {
    pub fn new() -> Self {
        Self::with_overrides(None, None)
    }

    /// Construct a `DefaultProviderFactory` with explicit `ssh` and `offrigd` worker
    /// binary overrides (for deterministic offline daemon tests).
    pub fn with_overrides(ssh_bin: Option<String>, worker_bin: Option<std::path::PathBuf>) -> Self {
        Self::with_test_overrides(ssh_bin, None, worker_bin, None)
    }

    /// Construct a `DefaultProviderFactory` with explicit `ssh`, `ssh-keygen`, `offrigd`,
    /// and isolated cache-directory overrides for offline daemon tests.
    pub fn with_test_overrides(
        ssh_bin: Option<String>,
        ssh_keygen_bin: Option<String>,
        worker_bin: Option<std::path::PathBuf>,
        cache_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            cred_salt: generate_credential_salt(),
            ssh_bin,
            ssh_keygen_bin,
            worker_bin,
            cache_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn credential_tag(&self, runtime_env: &ProviderRuntimeEnv) -> Option<[u8; 32]> {
        compute_credential_tag(&self.cred_salt, runtime_env)
    }
}

#[async_trait]
impl ProviderFactory for DefaultProviderFactory {
    async fn provider_for_rig(
        &self,
        rig: &RigConfig,
        runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        let fp = rig.endpoint_fingerprint(runtime_env);
        let cred_tag = self.credential_tag(runtime_env);
        let key: ProviderCacheKey = (rig.name.clone(), fp, cred_tag);
        {
            let mut guard = self.cache.lock().await;
            if let Some(entry) = guard.get_mut(&key) {
                entry.last_used = Instant::now();
                return Ok(Arc::clone(&entry.provider));
            }
        }

        let built = build_provider_for_rig_with_test_overrides(
            rig,
            runtime_env,
            self.ssh_bin.as_deref(),
            self.ssh_keygen_bin.as_deref(),
            self.worker_bin.as_deref(),
            self.cache_dir.as_deref(),
        )
        .await?;
        let mut guard = self.cache.lock().await;
        if let Some(entry) = guard.get_mut(&key) {
            entry.last_used = Instant::now();
            return Ok(Arc::clone(&entry.provider));
        }
        if guard.len() >= MAX_CACHED_PROVIDERS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            key,
            CachedProvider {
                provider: Arc::clone(&built),
                last_used: Instant::now(),
            },
        );
        Ok(built)
    }

    async fn invalidate_rig(&self, rig_name: &str) {
        let mut guard = self.cache.lock().await;
        guard.retain(|(cached_rig, _, _), _| cached_rig != rig_name);
    }

    async fn shutdown_all(&self) {
        let mut guard = self.cache.lock().await;
        guard.clear();
    }
}

/// Fixed-provider factory wrapping one or more existing `Arc<dyn Provider>` instances (used in tests).
pub struct StaticProviderFactory {
    default_provider: Option<Arc<dyn Provider>>,
    by_rig: HashMap<String, Arc<dyn Provider>>,
}

impl StaticProviderFactory {
    pub fn new(provider: Arc<dyn Provider>) -> Self {
        Self {
            default_provider: Some(provider),
            by_rig: HashMap::new(),
        }
    }

    pub fn for_rigs(by_rig: HashMap<String, Arc<dyn Provider>>) -> Self {
        Self {
            default_provider: None,
            by_rig,
        }
    }
}

#[async_trait]
impl ProviderFactory for StaticProviderFactory {
    async fn provider_for_rig(
        &self,
        rig: &RigConfig,
        _runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        if let Some(p) = self.by_rig.get(&rig.name) {
            return Ok(Arc::clone(p));
        }
        if let Some(ref p) = self.default_provider
            && rig.name == "local"
        {
            return Ok(Arc::clone(p));
        }
        Err(OffrigError::Config(format!(
            "Rig `{}` has no configured test Provider",
            rig.name
        )))
    }
}

const CLIENT_IDLE_STOP_MAX_FAILURES: u32 = 5;
const DEFAULT_CLIENT_IDLE_UNIT: Duration = Duration::from_secs(60);
const DEFAULT_CLIENT_IDLE_BACKOFF_BASE: Duration = Duration::from_secs(15);
const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

enum LeaseDriveStep {
    Refresh,
    Release,
}

struct SlotInner {
    session: SessionState,
    lease: LeaseState,
    idle_stop: IdleStopState,
}

/// One warm pooled `WorkerSession` slot keyed by
/// `(rig, endpoint_fingerprint, credential_tag, sandbox_id)`.
pub struct PooledSlot {
    pub rig: String,
    pub endpoint_fingerprint: String,
    pub credential_tag: Option<[u8; 32]>,
    pub sandbox_id: String,
    pub worktree_hash: String,
    tunnels: Arc<TunnelManager>,
    git_bridge: Arc<DaemonGitCredentialBridge>,
    /// Serializes establishing/reconnecting the underlying `WorkerSession` (and client idle-stop teardown).
    connect_lock: Mutex<()>,
    /// Held ONLY across delta push and **Write-back** — NEVER during command execution.
    sync_gate: Mutex<()>,
    active_runs: AtomicUsize,
    active_since: StdMutex<Option<Instant>>,
    last_activity_at: StdMutex<Instant>,
    last_used_at: StdMutex<Instant>,
    last_lease_warn: StdMutex<Option<Instant>>,
    idle_stop_done: Notify,
    lease_idle_done: Notify,
    /// Set when a fresh slot replaced one evicted by a concurrent client idle stop, so the
    /// first `get_or_connect` transparently restarts the stopped Sandbox before connecting.
    needs_start_on_connect: AtomicBool,
    /// Owning `Provider` bound to this slot so background lease refreshes, idle stops,
    /// and shutdown always use the exact credentials that opened the Sandbox.
    provider: StdMutex<Option<Arc<dyn Provider>>>,
    inner: Mutex<SlotInner>,
}

impl PooledSlot {
    #[allow(clippy::too_many_arguments)]
    fn new(
        rig: String,
        endpoint_fingerprint: String,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: String,
        worktree_hash: String,
        tunnels: Arc<TunnelManager>,
        git_bridge: Arc<DaemonGitCredentialBridge>,
        needs_start_on_connect: bool,
    ) -> Self {
        let now = Instant::now();
        Self {
            rig,
            endpoint_fingerprint,
            credential_tag,
            sandbox_id,
            worktree_hash,
            tunnels,
            git_bridge,
            connect_lock: Mutex::new(()),
            sync_gate: Mutex::new(()),
            active_runs: AtomicUsize::new(0),
            active_since: StdMutex::new(None),
            last_activity_at: StdMutex::new(now),
            last_used_at: StdMutex::new(now),
            last_lease_warn: StdMutex::new(None),
            idle_stop_done: Notify::new(),
            lease_idle_done: Notify::new(),
            needs_start_on_connect: AtomicBool::new(needs_start_on_connect),
            provider: StdMutex::new(None),
            inner: Mutex::new(SlotInner {
                session: SessionState::Disconnected,
                lease: LeaseState::new(now),
                idle_stop: IdleStopState::Disarmed,
            }),
        }
    }

    /// Bind the owning [`Provider`] instance for this slot so background maintenance
    /// never uses another account's credentials registered under the same Rig name.
    pub fn set_provider(&self, provider: Arc<dyn Provider>) {
        *self.provider.lock().expect("slot provider mutex") = Some(provider);
    }

    pub(crate) fn bound_provider(&self) -> Option<Arc<dyn Provider>> {
        self.provider.lock().expect("slot provider mutex").clone()
    }

    pub fn touch_activity_now(&self) {
        *self.last_activity_at.lock().expect("slot activity mutex") = Instant::now();
    }

    pub fn touch_last_used(&self) {
        *self.last_used_at.lock().expect("last_used_at mutex") = Instant::now();
    }

    fn idle_elapsed(&self) -> Duration {
        self.last_used_at
            .lock()
            .expect("last_used_at mutex")
            .elapsed()
    }

    /// Arm, update, or disarm this slot's client-orchestrated idle-stop timer (`ADR-0018`).
    pub async fn configure_client_idle_stop(&self, timeout: Option<Duration>) {
        self.touch_activity_now();
        self.touch_last_used();
        let mut guard = self.inner.lock().await;
        guard.idle_stop.configure(timeout);
    }

    /// Return `true` when this slot has an armed client-idle-stop timer, backoff, or in-flight stop.
    pub async fn has_armed_client_idle_stop(&self) -> bool {
        let guard = self.inner.lock().await;
        guard.idle_stop.is_armed_or_active()
    }

    async fn wait_idle_stop_if_in_flight(&self) {
        loop {
            let notified = self.idle_stop_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let guard = self.inner.lock().await;
                if !guard.idle_stop.is_stopping() {
                    return;
                }
            }
            notified.await;
        }
    }

    async fn wait_lease_quiescent(&self) {
        loop {
            let notified = self.lease_idle_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let guard = self.inner.lock().await;
                if !guard.lease.is_in_flight() {
                    return;
                }
            }
            notified.await;
        }
    }

    fn is_active(&self) -> bool {
        self.active_runs() > 0 || self.active_tunnels() > 0
    }

    async fn release_lease_and_finish(&self, provider: &dyn Provider) {
        self.drive_lease_lifecycle(provider, LeaseDriveStep::Release)
            .await;
    }

    async fn drive_lease_lifecycle(&self, provider: &dyn Provider, mut step: LeaseDriveStep) {
        let sandbox_id = SandboxId(self.sandbox_id.clone());
        let retry_backoff = provider
            .lease_refresh_interval()
            .map_or(Duration::from_secs(15), |i| i.min(Duration::from_secs(15)));

        loop {
            match step {
                LeaseDriveStep::Refresh => {
                    let pre_abort = {
                        let mut guard = self.inner.lock().await;
                        let is_shutting_down = guard.session.is_shutting_down();
                        guard
                            .lease
                            .abort_refresh_if_unneeded(is_shutting_down, self.is_active())
                    };
                    if let Some(outcome) = pre_abort {
                        match outcome {
                            LeaseRefreshOutcome::Settled => {
                                self.lease_idle_done.notify_waiters();
                                return;
                            }
                            LeaseRefreshOutcome::ReleaseNow => {
                                step = LeaseDriveStep::Release;
                                continue;
                            }
                        }
                    }
                    let res = provider.refresh_lease(&sandbox_id).await;
                    let (outcome, err_to_warn) = {
                        let mut guard = self.inner.lock().await;
                        let now = Instant::now();
                        let is_shutting_down = guard.session.is_shutting_down();
                        let is_active = self.is_active();
                        match res {
                            Ok(()) => (
                                guard
                                    .lease
                                    .finish_refresh_ok(now, is_shutting_down, is_active),
                                None,
                            ),
                            Err(err) => (
                                guard.lease.finish_refresh_err(
                                    now,
                                    retry_backoff,
                                    is_shutting_down,
                                    is_active,
                                ),
                                Some(err),
                            ),
                        }
                    };
                    if let Some(err) = err_to_warn {
                        let mut warn_guard = self.last_lease_warn.lock().expect("lease warn mutex");
                        if warn_guard.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                            eprintln!(
                                "offrig: warning: failed refreshing Sandbox `{}` lease: {err}",
                                sandbox_id.0
                            );
                            *warn_guard = Some(Instant::now());
                        }
                    }
                    match outcome {
                        LeaseRefreshOutcome::Settled => {
                            self.lease_idle_done.notify_waiters();
                            return;
                        }
                        LeaseRefreshOutcome::ReleaseNow => {
                            step = LeaseDriveStep::Release;
                        }
                    }
                }
                LeaseDriveStep::Release => {
                    let aborted = {
                        let mut guard = self.inner.lock().await;
                        let is_shutting_down = guard.session.is_shutting_down();
                        guard
                            .lease
                            .abort_release_if_active(is_shutting_down, self.is_active())
                    };
                    if aborted {
                        self.lease_idle_done.notify_waiters();
                        return;
                    }
                    let _ = tokio::time::timeout(
                        LEASE_RELEASE_TIMEOUT,
                        provider.release_lease(&sandbox_id),
                    )
                    .await;
                    let outcome = {
                        let mut guard = self.inner.lock().await;
                        let is_shutting_down = guard.session.is_shutting_down();
                        guard
                            .lease
                            .finish_release(is_shutting_down, self.is_active())
                    };
                    match outcome {
                        LeaseReleaseOutcome::Settled => {
                            self.lease_idle_done.notify_waiters();
                            return;
                        }
                        LeaseReleaseOutcome::RefreshNow => {
                            step = LeaseDriveStep::Refresh;
                        }
                    }
                }
            }
        }
    }

    fn effective_idle_elapsed(&self) -> Duration {
        let act_elapsed = self
            .last_activity_at
            .lock()
            .expect("slot activity mutex")
            .elapsed();
        self.idle_elapsed().min(act_elapsed)
    }

    pub fn sandbox_key(&self) -> String {
        match self.credential_tag {
            Some(tag) => {
                let mut hex = String::with_capacity(64);
                for b in tag {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                }
                format!(
                    "{}:{}:{}:{}",
                    self.rig, self.endpoint_fingerprint, hex, self.sandbox_id
                )
            }
            None => format!(
                "{}:{}:{}",
                self.rig, self.endpoint_fingerprint, self.sandbox_id
            ),
        }
    }

    pub fn active_runs(&self) -> usize {
        self.active_runs.load(Ordering::Acquire)
    }

    pub fn active_tunnels(&self) -> usize {
        self.tunnels.active_tunnels_for_sandbox(&self.sandbox_key())
    }

    fn inbound_handler(
        &self,
        provider: &dyn Provider,
        sandbox_id: &SandboxId,
    ) -> Arc<dyn ClientInboundHandler> {
        let git_prov = wrap_git_credential_provider_with_tainter(
            Arc::clone(&self.git_bridge) as Arc<dyn crate::git_cred::GitCredentialProvider>,
            provider,
            sandbox_id,
        );
        SessionClientInboundHandler::new(self.sandbox_key(), git_prov, Arc::clone(&self.tunnels))
    }

    /// Acquire the per-Sandbox `sync_gate` guard (held only across push and Write-back).
    pub async fn lock_sync_gate(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync_gate.lock().await
    }

    /// Return an existing live pooled `WorkerSession` without establishing a new connection.
    pub async fn try_get_warm_session(&self) -> Option<Arc<WorkerSession>> {
        let guard = self.inner.lock().await;
        if let Some(session) = guard.session.live_session() {
            self.touch_last_used();
            return Some(session);
        }
        None
    }

    /// Return an existing live `WorkerSession` without an extra `Ping` RTT, or establish
    /// a fresh one under `connect_lock`. Returns `(session, was_reused)`.
    pub async fn get_or_connect(
        &self,
        provider: &dyn Provider,
        sandbox_id: &SandboxId,
    ) -> Result<(Arc<WorkerSession>, bool), OffrigError> {
        {
            let guard = self.inner.lock().await;
            if let Some(session) = guard.session.live_session() {
                self.touch_last_used();
                return Ok((session, true));
            }
            if guard.session.is_shutting_down() {
                return Err(OffrigError::Sync(format!(
                    "pooled Sandbox slot `{}` is shutting down",
                    self.sandbox_id
                )));
            }
        }

        let _conn_guard = self.connect_lock.lock().await;
        // Double-check after acquiring connect_lock in case a peer just connected.
        let stale_old = {
            let mut guard = self.inner.lock().await;
            if let Some(session) = guard.session.live_session() {
                self.touch_last_used();
                return Ok((session, true));
            }
            guard.session.disconnect().map_err(|()| {
                OffrigError::Sync(format!(
                    "pooled Sandbox slot `{}` is shutting down",
                    self.sandbox_id
                ))
            })?
        };
        if let Some(old) = stale_old {
            let _ = old.shutdown().await;
        }
        // Evict any tunnels bound to a previous dead/closed session before connecting a fresh one.
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;

        if self.needs_start_on_connect.load(Ordering::Acquire) {
            provider.start_sandbox(sandbox_id).await?;
            self.needs_start_on_connect.store(false, Ordering::Release);
        }

        let session = connect_worker_session_with_handler(
            provider,
            sandbox_id,
            self.inbound_handler(provider, sandbox_id),
        )
        .await?;
        let install_res = {
            let mut guard = self.inner.lock().await;
            let res = guard.session.install_connected(Arc::clone(&session));
            if res.is_ok() {
                guard.idle_stop.reset_backoff_on_activity();
            }
            res
        };
        if let Err(orphan) = install_res {
            let _ = orphan.shutdown().await;
            return Err(OffrigError::Sync(format!(
                "pooled Sandbox slot `{}` shut down while connecting",
                self.sandbox_id
            )));
        }
        self.touch_last_used();
        Ok((session, false))
    }

    /// Evict a broken reused session, ensure the **Sandbox** is started, and reconnect once.
    pub async fn reconnect_after_transport_error(
        &self,
        provider: &dyn Provider,
        sandbox_id: &SandboxId,
        failed_session: &Arc<WorkerSession>,
    ) -> Result<Arc<WorkerSession>, OffrigError> {
        let _conn_guard = self.connect_lock.lock().await;
        let old = {
            let mut guard = self.inner.lock().await;
            if let Some(cur) = guard
                .session
                .live_session()
                .filter(|c| !Arc::ptr_eq(c, failed_session))
            {
                self.touch_last_used();
                return Ok(cur);
            }
            match guard.session.disconnect() {
                Ok(old) => old,
                Err(()) => {
                    drop(guard);
                    let _ = failed_session.shutdown().await;
                    return Err(OffrigError::Sync(format!(
                        "pooled Sandbox slot `{}` is shutting down",
                        self.sandbox_id
                    )));
                }
            }
        };
        if let Some(old) = old {
            let _ = old.shutdown().await;
        } else {
            let _ = failed_session.shutdown().await;
        }
        // Drop any tunnel listeners/reverse bindings attached to the dead WorkerSession
        // so stale listeners are never left orphaned after reconnect.
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;

        let _ = provider.start_sandbox(sandbox_id).await;
        let session = connect_worker_session_with_handler(
            provider,
            sandbox_id,
            self.inbound_handler(provider, sandbox_id),
        )
        .await?;
        let install_res = {
            let mut guard = self.inner.lock().await;
            let res = guard.session.install_connected(Arc::clone(&session));
            if res.is_ok() {
                guard.idle_stop.reset_backoff_on_activity();
            }
            res
        };
        if let Err(orphan) = install_res {
            let _ = orphan.shutdown().await;
            return Err(OffrigError::Sync(format!(
                "pooled Sandbox slot `{}` shut down while reconnecting",
                self.sandbox_id
            )));
        }
        self.touch_last_used();
        Ok(session)
    }

    pub async fn known_remote_digests(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        let guard = self.inner.lock().await;
        guard.session.known_digests()
    }

    pub async fn set_remote_manifest_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        if guard.session.set_manifest_digest(digest) {
            self.touch_last_used();
        }
    }

    pub async fn set_remote_git_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        if guard.session.set_git_digest(digest) {
            self.touch_last_used();
        }
    }

    pub async fn shutdown(&self) {
        self.shutdown_with_provider(None).await;
    }

    pub async fn shutdown_with_provider(&self, provider: Option<&dyn Provider>) {
        let (old, lease_action) = {
            let mut guard = self.inner.lock().await;
            let old = guard.session.begin_shutdown();
            *self.active_since.lock().expect("active_since mutex") = None;
            guard.idle_stop.on_shutdown();
            let lease_action = guard.lease.on_shutdown(provider.is_some());
            (old, lease_action)
        };
        // Shut down the WorkerSession BEFORE acquiring `bind_gate` in `drop_sandbox_tunnels`
        // so any in-flight tunnel RPC on a wedged session aborts immediately and cannot re-insert
        // bindings after the sweep completes.
        if let Some(session) = old {
            let _ = session.shutdown().await;
        }
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;
        match lease_action {
            LeaseShutdownAction::ReleaseNow => {
                if let Some(prov) = provider {
                    self.release_lease_and_finish(prov).await;
                }
            }
            LeaseShutdownAction::WaitInFlight => {
                let _ =
                    tokio::time::timeout(LEASE_RELEASE_TIMEOUT, self.wait_lease_quiescent()).await;
            }
            LeaseShutdownAction::Idle => {}
        }
        *self.provider.lock().expect("slot provider mutex") = None;
    }

    async fn status(&self) -> PooledSessionStatus {
        let guard = self.inner.lock().await;
        PooledSessionStatus {
            rig: self.rig.clone(),
            sandbox_id: self.sandbox_id.clone(),
            worktree_hash: self.worktree_hash.clone(),
            connected: guard.session.is_connected(),
            active_runs: self.active_runs(),
            idle_secs: self.idle_elapsed().as_secs(),
        }
    }

    async fn is_idle_past(&self, ttl: Duration) -> bool {
        if self.active_runs() > 0 || self.active_tunnels() > 0 {
            return false;
        }
        let guard = self.inner.lock().await;
        if self.active_runs() > 0 || self.active_tunnels() > 0 {
            return false;
        }
        if guard.idle_stop.is_armed_or_active() {
            return false;
        }
        self.effective_idle_elapsed() >= ttl
    }
}

/// RAII guard tracking an active **Run** on both global daemon count and optional pooled slot.
pub struct ActiveRunGuard {
    global_active: Arc<AtomicUsize>,
    slot: Option<Arc<PooledSlot>>,
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        if let Some(ref slot) = self.slot {
            // Reset idle timers at Run completion so short `idle_session_ttl` Providers
            // (e.g., Fly Sprites `15s`) and client-idle-stop Providers (Modal) grant a full
            // warm-reuse window after long Runs.
            slot.touch_activity_now();
            slot.touch_last_used();
            if slot.active_runs.fetch_sub(1, Ordering::AcqRel) == 1 && slot.active_tunnels() == 0 {
                let mut active = slot.active_since.lock().expect("active_since mutex");
                if slot.active_runs() == 0 && slot.active_tunnels() == 0 {
                    *active = None;
                }
            }
        }
        self.global_active.fetch_sub(1, Ordering::AcqRel);
    }
}

type SlotKey = (String, String, Option<[u8; 32]>, String);
type SlotMap = HashMap<SlotKey, Arc<PooledSlot>>;

/// Shared daemon state holding warm `WorkerSession` slots, watched `WorktreeIndex` LRU,
/// git object hash caches, shared tunnel manager, git credential bridge, and activity counters.
pub struct DaemonPool {
    max_watches: usize,
    cred_salt: [u8; 32],
    slots: Arc<Mutex<SlotMap>>,
    /// Keys whose Sandbox was recently stopped by client idle-stop; consumed by the next
    /// fresh slot created for that key so `get_or_connect` transparently restarts it.
    idle_stopped_keys: Arc<StdMutex<std::collections::HashSet<SlotKey>>>,
    rig_providers: Mutex<HashMap<(String, String), Arc<dyn Provider>>>,
    watches: Mutex<HashMap<String, Arc<WatchedWorktreeIndex>>>,
    git_caches: Mutex<HashMap<String, Arc<StdMutex<GitObjectHashCache>>>>,
    tunnels: Arc<TunnelManager>,
    git_bridge: Arc<DaemonGitCredentialBridge>,
    next_run_id: AtomicU64,
    active_runs: Arc<AtomicUsize>,
    admitted_ops: Arc<AtomicUsize>,
    last_activity_at: StdMutex<Instant>,
    started_at: Instant,
    client_idle_unit: StdMutex<Duration>,
    client_idle_backoff_base: StdMutex<Duration>,
}

impl DaemonPool {
    pub fn new(max_watches: usize) -> Self {
        let now = Instant::now();
        Self {
            max_watches: max_watches.max(1),
            cred_salt: generate_credential_salt(),
            slots: Arc::new(Mutex::new(HashMap::new())),
            idle_stopped_keys: Arc::new(StdMutex::new(std::collections::HashSet::new())),
            rig_providers: Mutex::new(HashMap::new()),
            watches: Mutex::new(HashMap::new()),
            git_caches: Mutex::new(HashMap::new()),
            tunnels: TunnelManager::new(),
            git_bridge: DaemonGitCredentialBridge::new(),
            next_run_id: AtomicU64::new(1),
            active_runs: Arc::new(AtomicUsize::new(0)),
            admitted_ops: Arc::new(AtomicUsize::new(0)),
            last_activity_at: StdMutex::new(now),
            started_at: now,
            client_idle_unit: StdMutex::new(DEFAULT_CLIENT_IDLE_UNIT),
            client_idle_backoff_base: StdMutex::new(DEFAULT_CLIENT_IDLE_BACKOFF_BASE),
        }
    }

    /// Compute the per-daemon salted BLAKE3 credential tag isolating accounts that share
    /// the same `(rig, endpoint_fingerprint)` and deterministic `SandboxId`.
    pub fn credential_tag(&self, runtime_env: &ProviderRuntimeEnv) -> Option<[u8; 32]> {
        compute_credential_tag(&self.cred_salt, runtime_env)
    }

    /// Override the unit duration per `idle_minutes` and base retry backoff for deterministic
    /// offline tests of client-orchestrated idle stop (`ADR-0018`).
    #[doc(hidden)]
    pub fn set_client_idle_test_timings(&self, minute_unit: Duration, backoff_base: Duration) {
        *self
            .client_idle_unit
            .lock()
            .expect("client idle unit mutex") = minute_unit;
        *self
            .client_idle_backoff_base
            .lock()
            .expect("client idle backoff mutex") = backoff_base;
    }

    /// Convert a resolved `idle_minutes` value into a client-idle-stop [`Duration`] (`None` for `0`).
    pub fn client_idle_duration(&self, idle_minutes: u64) -> Option<Duration> {
        if idle_minutes == 0 {
            return None;
        }
        let unit = *self
            .client_idle_unit
            .lock()
            .expect("client idle unit mutex");
        let mult = u32::try_from(idle_minutes).unwrap_or(u32::MAX);
        Some(unit.saturating_mul(mult))
    }

    /// Return `true` if any pooled slot currently has an armed client-idle-stop timer or
    /// an in-flight `stop_sandbox_on_idle` call (`ADR-0018`).
    pub async fn has_armed_client_idle_stops(&self) -> bool {
        let slot_list: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard.values().cloned().collect()
        };
        for slot in slot_list {
            if slot.has_armed_client_idle_stop().await {
                return true;
            }
        }
        false
    }

    /// Wait for any in-flight client-idle-stop on `(rig, worktree_hash)` to settle and
    /// refresh idle timestamps on any remaining slots for that Worktree so a new Run
    /// never races with a background idle stop (`ADR-0018`).
    pub async fn wait_idle_stops_for_worktree(&self, rig: &str, worktree_hash: &str) {
        let matching: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard
                .values()
                .filter(|s| s.rig == rig && s.worktree_hash == worktree_hash)
                .cloned()
                .collect()
        };
        for slot in matching {
            slot.wait_idle_stop_if_in_flight().await;
            slot.touch_activity_now();
            slot.touch_last_used();
        }
    }

    /// Account-scoped variant of [`Self::wait_idle_stops_for_worktree`] matching
    /// `(rig, endpoint_fingerprint, credential_tag, worktree_hash)` so one account's
    /// Run never resets another account's idle-stop timer on the same Worktree.
    pub async fn wait_idle_stops_for_worktree_with_credential(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        worktree_hash: &str,
    ) {
        let matching: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard
                .values()
                .filter(|s| {
                    s.rig == rig
                        && s.endpoint_fingerprint == endpoint_fingerprint
                        && s.credential_tag == credential_tag
                        && s.worktree_hash == worktree_hash
                })
                .cloned()
                .collect()
        };
        for slot in matching {
            slot.wait_idle_stop_if_in_flight().await;
            slot.touch_activity_now();
            slot.touch_last_used();
        }
    }

    /// Drive client-orchestrated idle stops for any pooled slots whose Provider advertises
    /// [`Provider::uses_client_idle_stop`] and whose idle timer has elapsed (`ADR-0018`).
    pub async fn drive_client_idle_stops(&self) {
        let slot_list: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard.values().cloned().collect()
        };
        if slot_list.is_empty() {
            return;
        }
        let providers: HashMap<(String, String), Arc<dyn Provider>> = {
            let guard = self.rig_providers.lock().await;
            guard.clone()
        };
        let backoff_base = *self
            .client_idle_backoff_base
            .lock()
            .expect("client idle backoff mutex");
        let backoff_cap = backoff_base.saturating_mul(8);

        for slot in slot_list {
            if slot.active_runs() > 0 || slot.active_tunnels() > 0 {
                // Keep idle countdown anchored to when the last tunnel/Run actually closed.
                slot.touch_activity_now();
                let mut guard = slot.inner.lock().await;
                guard.idle_stop.reset_backoff_on_activity();
                continue;
            }
            let Some(provider) = slot.bound_provider().or_else(|| {
                providers
                    .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                    .cloned()
            }) else {
                // Defensive cleanup: if the provider entry was somehow cleared while a slot
                // still had an armed idle timer, disarm it so it cannot pin DaemonServer alive.
                let mut guard = slot.inner.lock().await;
                guard.idle_stop.disarm_if_not_stopping();
                continue;
            };
            if !provider.uses_client_idle_stop() {
                continue;
            }
            let started_stop = {
                let mut guard = slot.inner.lock().await;
                if slot.active_runs() > 0 || slot.active_tunnels() > 0 {
                    slot.touch_activity_now();
                    guard.idle_stop.reset_backoff_on_activity();
                    false
                } else if guard.session.is_shutting_down() {
                    guard.idle_stop.disarm_if_not_stopping();
                    false
                } else {
                    guard
                        .idle_stop
                        .begin_stop_if_due(slot.effective_idle_elapsed(), Instant::now())
                }
            };
            if !started_stop {
                continue;
            }

            let slot_clone = Arc::clone(&slot);
            let slots_map = Arc::clone(&self.slots);
            let idle_stopped_keys = Arc::clone(&self.idle_stopped_keys);
            tokio::spawn(async move {
                let sandbox_id = SandboxId(slot_clone.sandbox_id.clone());
                let slot_key: SlotKey = (
                    slot_clone.rig.clone(),
                    slot_clone.endpoint_fingerprint.clone(),
                    slot_clone.credential_tag,
                    slot_clone.sandbox_id.clone(),
                );

                // Hold `connect_lock` across disconnect, `stop_sandbox_on_idle`, pool removal,
                // and state transition so concurrent `get_or_connect` / `reconnect_after_transport_error`
                // cannot open a live WorkerSession while the Sandbox is being stopped.
                // Crucially, disconnect transitions `SessionState` to `Disconnected` (NOT `ShuttingDown`)
                // so a transient `stop_sandbox_on_idle` error leaves the slot healthy and reusable.
                //
                // Lock ordering: `connect_lock` -> `slots` -> `inner` -> leaf `StdMutex`es.
                let _conn_guard = slot_clone.connect_lock.lock().await;
                let (still_idle, old_session) = {
                    let mut guard = slot_clone.inner.lock().await;
                    let is_active = slot_clone.active_runs() > 0 || slot_clone.active_tunnels() > 0;
                    let is_shutting_down = guard.session.is_shutting_down();
                    let due = guard.idle_stop.confirm_still_due_while_stopping(
                        slot_clone.effective_idle_elapsed(),
                        is_active,
                        is_shutting_down,
                    );
                    if due {
                        let old = guard.session.disconnect().ok().flatten();
                        (true, old)
                    } else {
                        (false, None)
                    }
                };
                if still_idle {
                    if let Some(session) = old_session {
                        let _ = session.shutdown().await;
                    }
                    slot_clone
                        .tunnels
                        .drop_sandbox_tunnels(&slot_clone.sandbox_key())
                        .await;

                    match provider.stop_sandbox_on_idle(&sandbox_id).await {
                        Ok(()) | Err(crate::provider::ProviderError::SandboxNotFound(_)) => {
                            let should_shutdown = {
                                let map = slots_map.lock().await;
                                map.get(&slot_key)
                                    .is_some_and(|current| Arc::ptr_eq(current, &slot_clone))
                                    && slot_clone.active_runs() == 0
                                    && slot_clone.active_tunnels() == 0
                            };
                            if should_shutdown {
                                slot_clone
                                    .shutdown_with_provider(Some(provider.as_ref()))
                                    .await;
                            }
                            let removed = {
                                let mut map = slots_map.lock().await;
                                if let Some(current) = map.get(&slot_key)
                                    && Arc::ptr_eq(current, &slot_clone)
                                    && slot_clone.active_runs() == 0
                                    && slot_clone.active_tunnels() == 0
                                {
                                    map.remove(&slot_key);
                                    idle_stopped_keys
                                        .lock()
                                        .expect("idle stopped keys mutex")
                                        .insert(slot_key.clone());
                                    true
                                } else {
                                    false
                                }
                            };
                            {
                                let mut inner = slot_clone.inner.lock().await;
                                inner.idle_stop.finish_succeeded(removed);
                            }
                        }
                        Err(err) => {
                            let outcome = {
                                let mut inner = slot_clone.inner.lock().await;
                                let is_shutting_down = inner.session.is_shutting_down();
                                inner.idle_stop.finish_failed(
                                    Instant::now(),
                                    backoff_base,
                                    backoff_cap,
                                    CLIENT_IDLE_STOP_MAX_FAILURES,
                                    is_shutting_down,
                                )
                            };
                            match outcome {
                                IdleStopFailureOutcome::Disarmed { failures } => {
                                    eprintln!(
                                        "offrig: warning: client idle-stop for Sandbox `{}` failed {failures} \
                                         consecutive times ({err}); disarming Local daemon timer (in-Sandbox \
                                         supervisor safety net remains active)",
                                        sandbox_id.0
                                    );
                                }
                                IdleStopFailureOutcome::BackedOff {
                                    failures,
                                    max_failures,
                                } => {
                                    eprintln!(
                                        "offrig: warning: client idle-stop for Sandbox `{}` failed \
                                         (attempt {failures}/{max_failures}): {err}",
                                        sandbox_id.0
                                    );
                                }
                                IdleStopFailureOutcome::Superseded => {}
                            }
                        }
                    }
                }

                drop(_conn_guard);
                slot_clone.idle_stop_done.notify_waiters();
            });
        }
    }

    /// Record the active [`Provider`] handle for `(rig, endpoint_fingerprint)` so
    /// [`Self::refresh_active_leases`] can extend active **Sandbox** leases during
    /// **Runs** and tunnels (`ADR-0016`).
    pub async fn register_rig_provider(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        provider: Arc<dyn Provider>,
    ) {
        let mut guard = self.rig_providers.lock().await;
        guard.insert(
            (rig.to_string(), endpoint_fingerprint.to_string()),
            provider,
        );
    }

    /// Refresh cloud **Sandbox** leases for pooled slots that currently have at least one
    /// active **Run** or tunnel (`active_runs > 0 || active_tunnels > 0`), and release any
    /// previously acquired lease once a slot becomes idle (`ADR-0016`, `ADR-0020`). Warm idle
    /// pooled connections never trigger lease refreshes.
    pub async fn refresh_active_leases(&self) {
        let all_slots: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard.values().cloned().collect()
        };
        if all_slots.is_empty() {
            return;
        }
        let providers: HashMap<(String, String), Arc<dyn Provider>> = {
            let guard = self.rig_providers.lock().await;
            guard.clone()
        };
        for slot in all_slots {
            let Some(provider) = slot.bound_provider().or_else(|| {
                providers
                    .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                    .cloned()
            }) else {
                continue;
            };
            let Some(interval) = provider.lease_refresh_interval() else {
                continue;
            };
            let initial_delay = provider.initial_lease_delay();
            let step = {
                let mut guard = slot.inner.lock().await;
                let is_idle = {
                    let mut active = slot.active_since.lock().expect("active_since mutex");
                    if slot.active_runs() == 0 && slot.active_tunnels() == 0 {
                        *active = None;
                        true
                    } else {
                        false
                    }
                };
                if is_idle {
                    guard.lease.on_idle().then_some(LeaseDriveStep::Release)
                } else if guard.session.is_shutting_down() {
                    None
                } else {
                    let now = Instant::now();
                    guard
                        .lease
                        .begin_refresh_if_due(now, interval, initial_delay, || {
                            let mut active = slot.active_since.lock().expect("active_since mutex");
                            *active.get_or_insert(now)
                        })
                        .then_some(LeaseDriveStep::Refresh)
                }
            };
            let Some(step) = step else {
                continue;
            };

            let slot_clone = Arc::clone(&slot);
            tokio::spawn(async move {
                slot_clone
                    .drive_lease_lifecycle(provider.as_ref(), step)
                    .await;
            });
        }
    }

    pub fn allocate_run_id(&self) -> u64 {
        self.next_run_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn tunnels(&self) -> Arc<TunnelManager> {
        Arc::clone(&self.tunnels)
    }

    pub fn git_bridge(&self) -> Arc<DaemonGitCredentialBridge> {
        Arc::clone(&self.git_bridge)
    }

    /// Record real client activity (`Run`, `SyncPull`, or tunnel).
    /// Never called by `notify` watcher events or `daemon status`.
    pub fn touch_activity(&self) {
        *self.last_activity_at.lock().expect("activity mutex") = Instant::now();
    }

    pub fn idle_elapsed(&self) -> Duration {
        self.last_activity_at
            .lock()
            .expect("activity mutex")
            .elapsed()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn active_runs(&self) -> usize {
        self.active_runs.load(Ordering::Acquire)
    }

    pub fn admitted_ops(&self) -> usize {
        self.admitted_ops.load(Ordering::Acquire)
    }

    pub(crate) fn set_admitted_ops(&self, count: usize) {
        self.admitted_ops.store(count, Ordering::Release);
    }

    pub fn active_tunnels(&self) -> usize {
        self.tunnels.active_tunnels_total()
    }

    pub fn begin_run(&self, slot: Option<Arc<PooledSlot>>) -> ActiveRunGuard {
        self.touch_activity();
        self.active_runs.fetch_add(1, Ordering::AcqRel);
        if let Some(ref s) = slot {
            s.touch_activity_now();
            s.touch_last_used();
            if s.active_runs.fetch_add(1, Ordering::AcqRel) == 0 {
                let mut active = s.active_since.lock().expect("active_since mutex");
                if active.is_none() {
                    *active = Some(Instant::now());
                }
            }
        }
        ActiveRunGuard {
            global_active: Arc::clone(&self.active_runs),
            slot,
        }
    }

    /// Count active **Runs** currently in flight on a specific **Sandbox**
    /// (`rig`, `endpoint_fingerprint`, `sandbox_id`) across all accounts.
    pub async fn active_runs_for_sandbox(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        sandbox_id: &str,
    ) -> usize {
        let guard = self.slots.lock().await;
        guard
            .iter()
            .filter(|((r, fp, _, id), _)| {
                r == rig && fp == endpoint_fingerprint && id == sandbox_id
            })
            .map(|(_, s)| s.active_runs())
            .sum()
    }

    /// Count active **Runs** currently in flight on a specific account-scoped **Sandbox**
    /// (`rig`, `endpoint_fingerprint`, `credential_tag`, `sandbox_id`).
    pub async fn active_runs_for_sandbox_with_credential(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: &str,
    ) -> usize {
        let guard = self.slots.lock().await;
        guard
            .get(&(
                rig.to_string(),
                endpoint_fingerprint.to_string(),
                credential_tag,
                sandbox_id.to_string(),
            ))
            .map(|s| s.active_runs())
            .unwrap_or(0)
    }

    async fn get_or_create_slot_inner(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: &str,
        worktree_hash: &str,
        register_run: bool,
    ) -> (Arc<PooledSlot>, Option<ActiveRunGuard>) {
        let key: SlotKey = (
            rig.to_string(),
            endpoint_fingerprint.to_string(),
            credential_tag,
            sandbox_id.to_string(),
        );
        let mut waited_for_idle_stop = false;
        loop {
            let stopping: Arc<PooledSlot> = 'lookup: {
                let mut guard = self.slots.lock().await;
                if let Some(existing) = guard.get(&key) {
                    let inner = existing.inner.lock().await;
                    if inner.idle_stop.is_stopping() {
                        break 'lookup Arc::clone(existing);
                    }
                    if !inner.session.is_shutting_down() {
                        let slot = Arc::clone(existing);
                        // Register the Run while still holding `slots` and `inner` so neither
                        // `evict_idle` nor `drive_client_idle_stops` can transition this slot
                        // into `ShuttingDown` or `Stopping` before `active_runs` is visible.
                        let run_guard = if register_run {
                            Some(self.begin_run(Some(Arc::clone(&slot))))
                        } else {
                            slot.touch_activity_now();
                            slot.touch_last_used();
                            None
                        };
                        drop(inner);
                        return (slot, run_guard);
                    }
                }
                let needs_start = waited_for_idle_stop
                    || self
                        .idle_stopped_keys
                        .lock()
                        .expect("idle stopped keys mutex")
                        .remove(&key);
                let slot = Arc::new(PooledSlot::new(
                    rig.to_string(),
                    endpoint_fingerprint.to_string(),
                    credential_tag,
                    sandbox_id.to_string(),
                    worktree_hash.to_string(),
                    Arc::clone(&self.tunnels),
                    Arc::clone(&self.git_bridge),
                    needs_start,
                ));
                guard.insert(key, Arc::clone(&slot));
                let run_guard = register_run.then(|| self.begin_run(Some(Arc::clone(&slot))));
                return (slot, run_guard);
            };
            waited_for_idle_stop = true;
            stopping.wait_idle_stop_if_in_flight().await;
        }
    }

    pub async fn get_or_create_slot(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        sandbox_id: &str,
        worktree_hash: &str,
    ) -> Arc<PooledSlot> {
        self.get_or_create_slot_with_credential(
            rig,
            endpoint_fingerprint,
            None,
            sandbox_id,
            worktree_hash,
        )
        .await
    }

    pub async fn get_or_create_slot_with_credential(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: &str,
        worktree_hash: &str,
    ) -> Arc<PooledSlot> {
        self.get_or_create_slot_inner(
            rig,
            endpoint_fingerprint,
            credential_tag,
            sandbox_id,
            worktree_hash,
            false,
        )
        .await
        .0
    }

    /// Atomically obtain a live pooled slot and register an active **Run** on it while
    /// holding the pool lock, waiting for any in-flight client idle-stop to settle first and
    /// preventing concurrent [`Self::evict_idle`] or [`Self::drive_client_idle_stops`] ticks
    /// from evicting or stopping the slot before `begin_run` runs.
    pub async fn get_or_create_slot_for_run(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        sandbox_id: &str,
        worktree_hash: &str,
    ) -> (Arc<PooledSlot>, ActiveRunGuard) {
        self.get_or_create_slot_for_run_with_credential(
            rig,
            endpoint_fingerprint,
            None,
            sandbox_id,
            worktree_hash,
        )
        .await
    }

    /// Account-scoped variant of [`Self::get_or_create_slot_for_run`] isolating slots with
    /// distinct `credential_tag`s even when their Provider uses deterministic `SandboxId`s.
    pub async fn get_or_create_slot_for_run_with_credential(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: &str,
        worktree_hash: &str,
    ) -> (Arc<PooledSlot>, ActiveRunGuard) {
        let (slot, run_guard) = self
            .get_or_create_slot_inner(
                rig,
                endpoint_fingerprint,
                credential_tag,
                sandbox_id,
                worktree_hash,
                true,
            )
            .await;
        (slot, run_guard.expect("register_run=true returns guard"))
    }

    async fn shutdown_slots_with_providers(
        providers: &HashMap<(String, String), Arc<dyn Provider>>,
        slots: Vec<Arc<PooledSlot>>,
    ) {
        for slot in slots {
            let prov = slot.bound_provider().or_else(|| {
                providers
                    .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                    .cloned()
            });
            slot.shutdown_with_provider(prov.as_deref()).await;
            slot.wait_idle_stop_if_in_flight().await;
        }
    }

    async fn shutdown_slots(&self, slots: Vec<Arc<PooledSlot>>) {
        if slots.is_empty() {
            return;
        }
        let providers: HashMap<(String, String), Arc<dyn Provider>> = {
            let guard = self.rig_providers.lock().await;
            guard.clone()
        };
        Self::shutdown_slots_with_providers(&providers, slots).await;
    }

    /// Evict idle pooled slots for `rig` whose `endpoint_fingerprint` no longer matches
    /// the current caller's resolved endpoint (`config.toml` / `OFFRIG_CONFIG` / `DOCKER_HOST`).
    pub async fn reconcile_rig_endpoint(&self, rig: &str, active_fingerprint: &str) {
        let (removed, remaining_provider_keys): (
            Vec<Arc<PooledSlot>>,
            std::collections::HashSet<(String, String)>,
        ) = {
            let mut guard = self.slots.lock().await;
            let stale_keys: Vec<SlotKey> = guard
                .iter()
                .filter(|((slot_rig, slot_fp, _, _), slot)| {
                    slot_rig == rig
                        && slot_fp != active_fingerprint
                        && slot.active_runs() == 0
                        && slot.active_tunnels() == 0
                })
                .map(|(k, _)| k.clone())
                .collect();
            let removed = stale_keys
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect();
            let remaining = guard
                .keys()
                .map(|(slot_rig, slot_fp, _, _)| (slot_rig.clone(), slot_fp.clone()))
                .collect();
            (removed, remaining)
        };
        self.shutdown_slots(removed).await;
        let mut provs = self.rig_providers.lock().await;
        provs.retain(|(r, fp), _| {
            r != rig
                || fp == active_fingerprint
                || remaining_provider_keys.contains(&(r.clone(), fp.clone()))
        });
    }

    /// Return the live watched index for `layout`, LRU-evicting the oldest **idle**
    /// **Worktree** if `max_watches` would be exceeded.
    pub async fn get_or_create_watch(&self, layout: &WorktreeLayout) -> Arc<WatchedWorktreeIndex> {
        // Snapshot active Worktrees before locking `watches` (consistent lock ordering:
        // `slots` -> drop -> `watches`, never nested).
        let active_worktrees: std::collections::HashSet<String> = {
            let slots = self.slots.lock().await;
            slots
                .values()
                .filter(|s| s.active_runs() > 0 || s.active_tunnels() > 0)
                .map(|s| s.worktree_hash.clone())
                .collect()
        };

        let mut guard = self.watches.lock().await;
        if let Some(existing) = guard.get(&layout.worktree_hash) {
            existing.touch();
            return Arc::clone(existing);
        }

        while guard.len() >= self.max_watches {
            let victim = guard
                .iter()
                .filter(|(k, _)| !active_worktrees.contains(*k))
                .min_by_key(|(_, idx)| idx.last_used_at())
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                guard.remove(&k);
            } else {
                break;
            }
        }

        let cache_file = index_cache_path(&layout.worktree_hash);
        let idx = Arc::new(WatchedWorktreeIndex::new(
            layout.root.clone(),
            layout.worktree_hash.clone(),
            cache_file,
        ));
        guard.insert(layout.worktree_hash.clone(), Arc::clone(&idx));
        idx
    }

    pub async fn get_or_create_git_cache(
        &self,
        worktree_hash: &str,
    ) -> Arc<StdMutex<GitObjectHashCache>> {
        let mut guard = self.git_caches.lock().await;
        if let Some(existing) = guard.get(worktree_hash) {
            return Arc::clone(existing);
        }
        let cache = git_cache_path(worktree_hash)
            .as_deref()
            .map(GitObjectHashCache::load)
            .unwrap_or_default();
        let arc = Arc::new(StdMutex::new(cache));
        guard.insert(worktree_hash.to_string(), Arc::clone(&arc));
        arc
    }

    pub async fn invalidate_sandbox(
        &self,
        rig: &str,
        sandbox_id: Option<&str>,
        worktree_hash: Option<&str>,
    ) {
        let removed: Vec<Arc<PooledSlot>> = {
            let mut guard = self.slots.lock().await;
            let keys: Vec<SlotKey> = guard
                .iter()
                .filter(|((slot_rig, _slot_fp, _cred_tag, slot_id), slot)| {
                    if slot_rig != rig {
                        return false;
                    }
                    if let Some(target_id) = sandbox_id {
                        slot_id == target_id
                    } else if let Some(target_wt) = worktree_hash {
                        slot.worktree_hash == target_wt
                    } else {
                        true
                    }
                })
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
        };

        self.shutdown_slots(removed).await;
        if sandbox_id.is_none() && worktree_hash.is_none() {
            let mut provs = self.rig_providers.lock().await;
            provs.retain(|(r, _), _| r != rig);
        }
    }

    /// Account-scoped invalidation removing and shutting down ONLY the slot matching
    /// `(rig, endpoint_fingerprint, credential_tag, sandbox_id)` and pruning that exact
    /// key from `idle_stopped_keys` (used by `--recreate` so one account never disrupts
    /// another account sharing a deterministic `SandboxId`).
    pub async fn invalidate_sandbox_with_credential(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        credential_tag: Option<[u8; 32]>,
        sandbox_id: &str,
    ) {
        let key: SlotKey = (
            rig.to_string(),
            endpoint_fingerprint.to_string(),
            credential_tag,
            sandbox_id.to_string(),
        );
        let removed = {
            let mut guard = self.slots.lock().await;
            self.idle_stopped_keys
                .lock()
                .expect("idle stopped keys mutex")
                .remove(&key);
            guard.remove(&key)
        };
        if let Some(slot) = removed {
            self.shutdown_slots(vec![slot]).await;
        }
    }

    /// Coalesce idle filesystem watcher events without touching activity timestamps.
    pub async fn coalesce_all_watches(&self) {
        let list: Vec<Arc<WatchedWorktreeIndex>> = {
            let guard = self.watches.lock().await;
            guard.values().cloned().collect()
        };
        for idx in list {
            idx.coalesce_idle_events();
        }
    }

    /// Evict idle watches past `watch_ttl` and idle pooled sessions past each Provider's
    /// effective idle session TTL (`idle_session_ttl().min(watch_ttl)`, `ADR-0020`).
    pub async fn evict_idle(&self, watch_ttl: Duration) {
        let providers: HashMap<(String, String), Arc<dyn Provider>> = {
            let guard = self.rig_providers.lock().await;
            guard.clone()
        };
        let expired_slots: Vec<Arc<PooledSlot>> = {
            let mut guard = self.slots.lock().await;
            let keys: Vec<_> = guard.keys().cloned().collect();
            let mut expired = Vec::new();
            for k in keys {
                let Some(slot) = guard.get(&k) else {
                    continue;
                };
                let slot_ttl = slot
                    .bound_provider()
                    .or_else(|| {
                        providers
                            .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                            .cloned()
                    })
                    .and_then(|p| p.idle_session_ttl())
                    .map(|t| t.min(watch_ttl))
                    .unwrap_or(watch_ttl);
                if slot.is_idle_past(slot_ttl).await
                    && let Some(removed) = guard.remove(&k)
                {
                    expired.push(removed);
                }
            }
            expired
        };
        Self::shutdown_slots_with_providers(&providers, expired_slots).await;

        let active_hashes: std::collections::HashSet<String> = {
            let slots = self.slots.lock().await;
            slots
                .values()
                .filter(|s| s.active_runs() > 0 || s.active_tunnels() > 0)
                .map(|s| s.worktree_hash.clone())
                .collect()
        };
        let mut watches = self.watches.lock().await;
        watches.retain(|hash, idx| {
            active_hashes.contains(hash) || idx.last_used_at().elapsed() < watch_ttl
        });
    }

    pub async fn shutdown_all(&self) {
        let slots: Vec<Arc<PooledSlot>> = {
            let mut guard = self.slots.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        self.shutdown_slots(slots).await;
        self.rig_providers.lock().await.clear();
        self.watches.lock().await.clear();
    }

    pub async fn snapshot_status(&self) -> (Vec<PooledSessionStatus>, Vec<WatchedWorktreeStatus>) {
        let slot_list: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard.values().cloned().collect()
        };
        let mut sessions = Vec::with_capacity(slot_list.len());
        for s in slot_list {
            sessions.push(s.status().await);
        }
        sessions.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));

        let watch_list: Vec<Arc<WatchedWorktreeIndex>> = {
            let guard = self.watches.lock().await;
            guard.values().cloned().collect()
        };
        let mut watches: Vec<WatchedWorktreeStatus> =
            watch_list.iter().map(|w| w.status()).collect();
        watches.sort_by(|a, b| a.worktree_root.cmp(&b.worktree_root));

        (sessions, watches)
    }
}

pub async fn connect_worker_session(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
) -> Result<Arc<WorkerSession>, OffrigError> {
    let stream = provider.open_worker_stream(sandbox_id).await?;
    let limits = ProtocolLimits::from_env()?;
    let session = WorkerSession::connect(
        stream,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        },
        limits,
    )
    .await?;
    Ok(Arc::new(session))
}

pub async fn connect_worker_session_with_handler(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
    handler: Arc<dyn ClientInboundHandler>,
) -> Result<Arc<WorkerSession>, OffrigError> {
    let stream = provider.open_worker_stream(sandbox_id).await?;
    let limits = ProtocolLimits::from_env()?;
    let session = WorkerSession::connect_with_handler(
        stream,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: env!("CARGO_PKG_VERSION").to_string(),
        },
        limits,
        handler,
    )
    .await?;
    Ok(Arc::new(session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;

    use offrig_protocol::{
        RunComplete, RunResponder, RunStart, RunStdinReader, ServerHello, WorkerHandler,
        WorkerServer,
    };

    use crate::provider::{
        BaseSnapshotSpec, BoxedStream, CreateSandboxReq, ProviderError, ResourceSpec,
        RigCapabilities, SandboxFilter, SandboxInfo, SnapshotFilter, SnapshotId, SnapshotInfo,
        SnapshotMeta, SnapshotRef,
    };

    struct TestWorkerHandler {
        manifest_digest: Option<[u8; 32]>,
        git_manifest_digest: Option<[u8; 32]>,
    }

    impl WorkerHandler for TestWorkerHandler {
        fn server_hello(&self) -> ServerHello {
            ServerHello {
                protocol_version: PROTOCOL_VERSION,
                worker_version: "0.1.0-test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                pid: 1,
                manifest_digest: self.manifest_digest,
                started_marker_ns: 0,
                applied_lock_hash: None,
                git_manifest_digest: self.git_manifest_digest,
            }
        }

        fn handle_run(
            &self,
            _req: RunStart,
            _stdin: RunStdinReader,
            responder: RunResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                let _ = responder
                    .finish(RunComplete {
                        exit_code: 0,
                        signal: None,
                        peak_memory_bytes: None,
                        cpu_ms: None,
                        oom_events: Vec::new(),
                    })
                    .await;
            })
        }
    }

    struct LeaseScript {
        started: Arc<Notify>,
        gate: Arc<Notify>,
        result: Result<(), String>,
    }

    type HelloDigests = (Option<[u8; 32]>, Option<[u8; 32]>);

    #[derive(Default)]
    struct MockPoolProviderState {
        next_hellos: VecDeque<HelloDigests>,
        open_stream_count: usize,
        start_sandbox_count: usize,
        lease_refresh_interval: Option<Duration>,
        initial_lease_delay: Option<Duration>,
        refresh_scripts: VecDeque<LeaseScript>,
        refresh_lease_count: usize,
        release_scripts: VecDeque<LeaseScript>,
        release_lease_count: usize,
        uses_client_idle_stop: bool,
        idle_stop_scripts: VecDeque<LeaseScript>,
        idle_stop_in_flight: bool,
        open_stream_while_idle_stop_in_flight: bool,
        sandbox_stopped: bool,
    }

    struct MockPoolProvider {
        state: StdMutex<MockPoolProviderState>,
    }

    impl MockPoolProvider {
        fn new() -> Self {
            Self {
                state: StdMutex::new(MockPoolProviderState::default()),
            }
        }

        fn with_lease_timings(
            self,
            refresh_interval: Option<Duration>,
            initial_delay: Option<Duration>,
        ) -> Self {
            let mut st = self.state.lock().expect("mock provider mutex");
            st.lease_refresh_interval = refresh_interval;
            st.initial_lease_delay = initial_delay;
            drop(st);
            self
        }

        fn with_client_idle_stop(self, enabled: bool) -> Self {
            self.state
                .lock()
                .expect("mock provider mutex")
                .uses_client_idle_stop = enabled;
            self
        }

        fn push_gated_idle_stop(&self, result: Result<(), String>) -> (Arc<Notify>, Arc<Notify>) {
            let started = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            self.state
                .lock()
                .expect("mock provider mutex")
                .idle_stop_scripts
                .push_back(LeaseScript {
                    started: Arc::clone(&started),
                    gate: Arc::clone(&gate),
                    result,
                });
            (started, gate)
        }

        fn saw_open_stream_during_idle_stop(&self) -> bool {
            self.state
                .lock()
                .expect("mock provider mutex")
                .open_stream_while_idle_stop_in_flight
        }

        fn push_hello(&self, manifest: Option<[u8; 32]>, git: Option<[u8; 32]>) {
            self.state
                .lock()
                .expect("mock provider mutex")
                .next_hellos
                .push_back((manifest, git));
        }

        fn push_gated_refresh(&self, result: Result<(), String>) -> (Arc<Notify>, Arc<Notify>) {
            let started = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            self.state
                .lock()
                .expect("mock provider mutex")
                .refresh_scripts
                .push_back(LeaseScript {
                    started: Arc::clone(&started),
                    gate: Arc::clone(&gate),
                    result,
                });
            (started, gate)
        }

        fn push_gated_release(&self) -> (Arc<Notify>, Arc<Notify>) {
            let started = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            self.state
                .lock()
                .expect("mock provider mutex")
                .release_scripts
                .push_back(LeaseScript {
                    started: Arc::clone(&started),
                    gate: Arc::clone(&gate),
                    result: Ok(()),
                });
            (started, gate)
        }

        fn open_stream_count(&self) -> usize {
            self.state
                .lock()
                .expect("mock provider mutex")
                .open_stream_count
        }

        fn refresh_lease_count(&self) -> usize {
            self.state
                .lock()
                .expect("mock provider mutex")
                .refresh_lease_count
        }

        fn release_lease_count(&self) -> usize {
            self.state
                .lock()
                .expect("mock provider mutex")
                .release_lease_count
        }
    }

    #[async_trait]
    impl Provider for MockPoolProvider {
        async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "probe".into(),
            })
        }

        async fn lookup_base_snapshot(
            &self,
            _spec: &BaseSnapshotSpec,
        ) -> Result<Option<SnapshotRef>, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "mock".into(),
            })
        }

        async fn ensure_base_snapshot(
            &self,
            _spec: &BaseSnapshotSpec,
        ) -> Result<SnapshotRef, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "mock".into(),
            })
        }

        async fn capture_snapshot(
            &self,
            _sandbox_id: &SandboxId,
            _meta: &SnapshotMeta,
        ) -> Result<SnapshotRef, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "mock".into(),
            })
        }

        async fn list_snapshots(
            &self,
            _filter: &SnapshotFilter,
        ) -> Result<Vec<SnapshotInfo>, ProviderError> {
            Ok(Vec::new())
        }

        async fn delete_snapshot(&self, _id: &SnapshotId) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn create_sandbox(
            &self,
            _req: &CreateSandboxReq,
        ) -> Result<SandboxInfo, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "mock".into(),
            })
        }

        async fn start_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            let mut st = self.state.lock().expect("mock provider mutex");
            st.start_sandbox_count += 1;
            st.sandbox_stopped = false;
            Ok(())
        }

        async fn stop_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn delete_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            Ok(())
        }

        async fn resize_sandbox(
            &self,
            _id: &SandboxId,
            _resources: &ResourceSpec,
        ) -> Result<SandboxInfo, ProviderError> {
            Err(ProviderError::Unsupported {
                provider: "mock",
                operation: "mock".into(),
            })
        }

        async fn list_sandboxes(
            &self,
            _filter: &SandboxFilter,
        ) -> Result<Vec<SandboxInfo>, ProviderError> {
            Ok(Vec::new())
        }

        async fn open_worker_stream(&self, _id: &SandboxId) -> Result<BoxedStream, ProviderError> {
            let (manifest_digest, git_manifest_digest) = {
                let mut st = self.state.lock().expect("mock provider mutex");
                if st.idle_stop_in_flight {
                    st.open_stream_while_idle_stop_in_flight = true;
                }
                if st.sandbox_stopped {
                    return Err(ProviderError::Transport("sandbox is stopped".to_string()));
                }
                st.open_stream_count += 1;
                st.next_hellos.pop_front().unwrap_or((None, None))
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let handler = Arc::new(TestWorkerHandler {
                manifest_digest,
                git_manifest_digest,
            });
            tokio::spawn(async move {
                let _ = WorkerServer::serve(server_io, handler, ProtocolLimits::default()).await;
            });
            Ok(Box::pin(client_io))
        }

        fn lease_refresh_interval(&self) -> Option<Duration> {
            self.state
                .lock()
                .expect("mock provider mutex")
                .lease_refresh_interval
        }

        fn initial_lease_delay(&self) -> Option<Duration> {
            self.state
                .lock()
                .expect("mock provider mutex")
                .initial_lease_delay
        }

        async fn refresh_lease(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            let script = {
                let mut st = self.state.lock().expect("mock provider mutex");
                st.refresh_lease_count += 1;
                st.refresh_scripts.pop_front()
            };
            if let Some(script) = script {
                script.started.notify_waiters();
                script.gate.notified().await;
                return script.result.map_err(ProviderError::Transport);
            }
            Ok(())
        }

        async fn release_lease(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            let script = {
                let mut st = self.state.lock().expect("mock provider mutex");
                st.release_scripts.pop_front()
            };
            if let Some(script) = script {
                script.started.notify_waiters();
                script.gate.notified().await;
            }
            self.state
                .lock()
                .expect("mock provider mutex")
                .release_lease_count += 1;
            Ok(())
        }

        fn uses_client_idle_stop(&self) -> bool {
            self.state
                .lock()
                .expect("mock provider mutex")
                .uses_client_idle_stop
        }

        async fn stop_sandbox_on_idle(&self, _id: &SandboxId) -> Result<(), ProviderError> {
            let script = {
                let mut st = self.state.lock().expect("mock provider mutex");
                st.idle_stop_in_flight = true;
                st.idle_stop_scripts.pop_front()
            };
            let res = if let Some(script) = script {
                script.started.notify_waiters();
                script.gate.notified().await;
                script.result
            } else {
                Ok(())
            };
            let mut st = self.state.lock().expect("mock provider mutex");
            st.idle_stop_in_flight = false;
            if res.is_ok() {
                st.sandbox_stopped = true;
            }
            res.map_err(ProviderError::Transport)
        }
    }

    #[tokio::test]
    async fn session_digests_cannot_outlive_session_and_reset_across_reconnect() {
        let pool = DaemonPool::new(4);
        let provider = Arc::new(MockPoolProvider::new());
        let sb_id = SandboxId("sb-digests".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-1", &sb_id.0, "wt-1")
            .await;

        let stale_manifest = [0x11u8; 32];
        let stale_git = [0x22u8; 32];

        // Setting digests while disconnected must not persist them.
        slot.set_remote_manifest_digest(Some(stale_manifest)).await;
        slot.set_remote_git_digest(Some(stale_git)).await;
        assert_eq!(
            slot.known_remote_digests().await,
            (None, None),
            "disconnected slot must not retain cached digests"
        );

        // Initial connect seeds digests from ServerHello.
        let hello1_manifest = [0x33u8; 32];
        let hello1_git = [0x44u8; 32];
        provider.push_hello(Some(hello1_manifest), Some(hello1_git));
        let (sess1, reused) = slot
            .get_or_connect(provider.as_ref(), &sb_id)
            .await
            .unwrap();
        assert!(!reused);
        assert_eq!(
            slot.known_remote_digests().await,
            (Some(hello1_manifest), Some(hello1_git))
        );

        // Connected slot accepts digest updates.
        let updated_manifest = [0x55u8; 32];
        let updated_git = [0x66u8; 32];
        slot.set_remote_manifest_digest(Some(updated_manifest))
            .await;
        slot.set_remote_git_digest(Some(updated_git)).await;
        assert_eq!(
            slot.known_remote_digests().await,
            (Some(updated_manifest), Some(updated_git))
        );

        // Reconnect replaces the session and resets cached digests to the new ServerHello.
        let hello2_manifest = [0x77u8; 32];
        provider.push_hello(Some(hello2_manifest), None);
        let sess2 = slot
            .reconnect_after_transport_error(provider.as_ref(), &sb_id, &sess1)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&sess1, &sess2));
        assert_eq!(
            slot.known_remote_digests().await,
            (Some(hello2_manifest), None),
            "reconnect must reset cached digests to the new session's ServerHello"
        );

        // Closing the active session externally invalidates its cached digests immediately.
        let _ = sess2.shutdown().await;
        assert_eq!(
            slot.known_remote_digests().await,
            (None, None),
            "closed session must not expose stale digests"
        );
        slot.set_remote_manifest_digest(Some(stale_manifest)).await;
        assert_eq!(
            slot.known_remote_digests().await,
            (None, None),
            "closed session must ignore digest updates"
        );

        // Permanent shutdown refuses future connects and keeps digests empty.
        slot.shutdown().await;
        slot.set_remote_manifest_digest(Some(stale_manifest)).await;
        assert_eq!(slot.known_remote_digests().await, (None, None));
        let err = slot.get_or_connect(provider.as_ref(), &sb_id).await;
        assert!(
            err.is_err(),
            "shutting-down slot must refuse new WorkerSession connections"
        );
        assert_eq!(provider.open_stream_count(), 2);
    }

    #[tokio::test]
    async fn concurrent_failed_initial_lease_refresh_during_shutdown_skips_release() {
        let pool = Arc::new(DaemonPool::new(4));
        let provider = Arc::new(MockPoolProvider::new().with_lease_timings(
            Some(Duration::from_millis(20)),
            Some(Duration::from_millis(1)),
        ));
        let (refresh_started, refresh_gate) =
            provider.push_gated_refresh(Err("transient timeout".to_string()));

        pool.register_rig_provider(
            "test",
            "fp-lease",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-lease-fail-init".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-lease", &sb_id.0, "wt-lease")
            .await;

        let _run = pool.begin_run(Some(Arc::clone(&slot)));
        tokio::time::sleep(Duration::from_millis(5)).await;

        let started_fut = refresh_started.notified();
        tokio::pin!(started_fut);
        started_fut.as_mut().enable();
        pool.refresh_active_leases().await;
        tokio::time::timeout(Duration::from_secs(2), started_fut)
            .await
            .expect("refresh_lease should start");

        let pool_for_inv = Arc::clone(&pool);
        let sb_id_str = sb_id.0.clone();
        let inv_handle = tokio::spawn(async move {
            pool_for_inv
                .invalidate_sandbox("test", Some(&sb_id_str), None)
                .await;
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !slot.inner.lock().await.session.is_shutting_down() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(slot.inner.lock().await.session.is_shutting_down());
        refresh_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), inv_handle)
            .await
            .expect("invalidate_sandbox should finish once failed initial refresh settles")
            .unwrap();

        assert_eq!(provider.refresh_lease_count(), 1);
        assert_eq!(
            provider.release_lease_count(),
            0,
            "failed initial refresh during shutdown must not call release_lease"
        );
    }

    #[tokio::test]
    async fn concurrent_failed_renewal_lease_refresh_during_shutdown_releases_prior_lease_once() {
        let pool = Arc::new(DaemonPool::new(4));
        let provider = Arc::new(MockPoolProvider::new().with_lease_timings(
            Some(Duration::from_millis(15)),
            Some(Duration::from_millis(1)),
        ));

        pool.register_rig_provider(
            "test",
            "fp-lease",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-lease-fail-renew".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-lease", &sb_id.0, "wt-lease")
            .await;

        let _run = pool.begin_run(Some(Arc::clone(&slot)));
        tokio::time::sleep(Duration::from_millis(5)).await;

        // First refresh acquires the lease cleanly.
        pool.refresh_active_leases().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while provider.refresh_lease_count() < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(provider.refresh_lease_count(), 1);

        // Second refresh (renewal) is gated and will fail transiently.
        let (renew_started, renew_gate) =
            provider.push_gated_refresh(Err("transient renewal error".to_string()));
        tokio::time::sleep(Duration::from_millis(25)).await;
        let started_fut = renew_started.notified();
        tokio::pin!(started_fut);
        started_fut.as_mut().enable();
        pool.refresh_active_leases().await;
        tokio::time::timeout(Duration::from_secs(2), started_fut)
            .await
            .expect("renewal refresh_lease should start");

        // Shut down while renewal is in flight; when renewal fails, prior lease must still be
        // released once BEFORE invalidate_sandbox returns.
        let pool_for_inv = Arc::clone(&pool);
        let sb_id_str = sb_id.0.clone();
        let inv_handle = tokio::spawn(async move {
            pool_for_inv
                .invalidate_sandbox("test", Some(&sb_id_str), None)
                .await;
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !slot.inner.lock().await.session.is_shutting_down() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(slot.inner.lock().await.session.is_shutting_down());
        renew_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), inv_handle)
            .await
            .expect("invalidate_sandbox should finish after prior acquired lease is released once")
            .unwrap();
        assert_eq!(provider.release_lease_count(), 1);
    }

    #[tokio::test]
    async fn shutdown_with_provider_waits_for_in_flight_refresh_and_release_before_returning() {
        let pool = DaemonPool::new(4);
        let provider = Arc::new(MockPoolProvider::new().with_lease_timings(
            Some(Duration::from_millis(20)),
            Some(Duration::from_millis(1)),
        ));
        let (refresh_started, refresh_gate) = provider.push_gated_refresh(Ok(()));
        let (release_started, release_gate) = provider.push_gated_release();

        pool.register_rig_provider(
            "test",
            "fp-drain",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-shutdown-drain".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-drain", &sb_id.0, "wt-drain")
            .await;

        let _run = pool.begin_run(Some(Arc::clone(&slot)));
        tokio::time::sleep(Duration::from_millis(5)).await;

        let refresh_started_fut = refresh_started.notified();
        tokio::pin!(refresh_started_fut);
        refresh_started_fut.as_mut().enable();
        pool.refresh_active_leases().await;
        tokio::time::timeout(Duration::from_secs(2), refresh_started_fut)
            .await
            .expect("refresh_lease should start");

        // Call shutdown_with_provider while refresh_lease is in flight.
        let slot_for_shutdown = Arc::clone(&slot);
        let prov_for_shutdown = Arc::clone(&provider);
        let shutdown_handle = tokio::spawn(async move {
            slot_for_shutdown
                .shutdown_with_provider(Some(prov_for_shutdown.as_ref()))
                .await;
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !slot.inner.lock().await.session.is_shutting_down() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(slot.inner.lock().await.session.is_shutting_down());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown_with_provider must not return while refresh_lease is still in flight"
        );

        // Unblock refresh_lease; release_lease starts and is itself gated.
        let release_started_fut = release_started.notified();
        tokio::pin!(release_started_fut);
        release_started_fut.as_mut().enable();
        refresh_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), release_started_fut)
            .await
            .expect("release_lease should start after refresh_lease completes");

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown_with_provider must not return while release_lease is still pending"
        );
        assert_eq!(provider.release_lease_count(), 0);

        // Unblock release_lease; shutdown_with_provider must now complete with lease released.
        release_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), shutdown_handle)
            .await
            .expect("shutdown_with_provider should return once release_lease finishes")
            .unwrap();
        assert_eq!(provider.release_lease_count(), 1);
        assert!(!slot.inner.lock().await.lease.is_in_flight());
    }

    #[tokio::test]
    async fn successful_idle_stop_completes_shutdown_and_lease_release_before_waking_waiters() {
        let pool = DaemonPool::new(4);
        pool.set_client_idle_test_timings(Duration::from_millis(10), Duration::from_millis(50));
        let provider = Arc::new(
            MockPoolProvider::new()
                .with_client_idle_stop(true)
                .with_lease_timings(
                    Some(Duration::from_millis(50)),
                    Some(Duration::from_millis(1)),
                ),
        );
        let (release_started, release_gate) = provider.push_gated_release();

        pool.register_rig_provider(
            "test",
            "fp-idle-drain",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-idle-drain".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-idle-drain", &sb_id.0, "wt-idle-drain")
            .await;

        // Acquire a lease during Run 1, then end the Run (without running an idle lease tick)
        // so the slot enters client idle stop with an acquired lease that shutdown_with_provider
        // must release.
        let run = pool.begin_run(Some(Arc::clone(&slot)));
        tokio::time::sleep(Duration::from_millis(5)).await;
        pool.refresh_active_leases().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while provider.refresh_lease_count() < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        while slot.inner.lock().await.lease.is_in_flight() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(provider.refresh_lease_count(), 1);
        drop(run);

        slot.configure_client_idle_stop(Some(Duration::from_millis(10)))
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let release_started_fut = release_started.notified();
        tokio::pin!(release_started_fut);
        release_started_fut.as_mut().enable();
        pool.drive_client_idle_stops().await;
        tokio::time::timeout(Duration::from_secs(2), release_started_fut)
            .await
            .expect(
                "successful idle stop should invoke release_lease during shutdown_with_provider",
            );

        // While release_lease is still pending, wait_idle_stop_if_in_flight MUST stay blocked.
        let slot_for_wait = Arc::clone(&slot);
        let wait_handle = tokio::spawn(async move {
            slot_for_wait.wait_idle_stop_if_in_flight().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !wait_handle.is_finished(),
            "wait_idle_stop_if_in_flight must not return before shutdown_with_provider finishes release_lease"
        );
        assert_eq!(provider.release_lease_count(), 0);

        // Unblock release_lease; waiter wakes only after shutdown_with_provider and release finish.
        release_gate.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), wait_handle)
            .await
            .expect(
                "wait_idle_stop_if_in_flight should return once shutdown_with_provider finishes",
            )
            .unwrap();
        assert_eq!(provider.release_lease_count(), 1);
        assert!(slot.inner.lock().await.session.is_shutting_down());
        assert!(
            slot.get_or_connect(provider.as_ref(), &sb_id)
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_or_create_slot_and_evict_idle_never_race_into_shutting_down() {
        let pool = Arc::new(DaemonPool::new(4));
        let provider = Arc::new(MockPoolProvider::new());
        let sb_id = SandboxId("sb-evict-race".to_string());

        // 1. `get_or_create_slot` must never return a slot that is already `ShuttingDown`.
        let shutting_down_slot = pool
            .get_or_create_slot("test", "fp-race", &sb_id.0, "wt-race")
            .await;
        shutting_down_slot.shutdown().await;
        let replacement = pool
            .get_or_create_slot("test", "fp-race", &sb_id.0, "wt-race")
            .await;
        assert!(
            !Arc::ptr_eq(&shutting_down_slot, &replacement),
            "get_or_create_slot must replace a ShuttingDown slot instead of returning it"
        );
        assert!(
            !replacement.inner.lock().await.session.is_shutting_down(),
            "replacement slot must not be ShuttingDown"
        );

        // 2. Concurrent Run slot acquisition + connect vs. aggressive `evict_idle(Duration::ZERO)`
        //    must never fail with "pooled Sandbox slot ... is shutting down".
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let evictor_pool = Arc::clone(&pool);
        let evictor_stop = Arc::clone(&stop);
        let evictor = tokio::spawn(async move {
            while !evictor_stop.load(Ordering::Relaxed) {
                evictor_pool.evict_idle(Duration::ZERO).await;
                tokio::task::yield_now().await;
            }
        });

        for iter in 0..16 {
            let (slot, _run_guard) = pool
                .get_or_create_slot_for_run("test", "fp-race", &sb_id.0, "wt-race")
                .await;
            slot.configure_client_idle_stop(None).await;
            slot.get_or_connect(provider.as_ref(), &sb_id)
                .await
                .unwrap_or_else(|err| {
                    panic!("iteration {iter}: concurrent evict_idle raced with Run connect: {err}")
                });
        }

        stop.store(true, Ordering::Relaxed);
        evictor.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drive_client_idle_stops_holds_connect_lock_and_serializes_concurrent_run() {
        let pool = Arc::new(DaemonPool::new(4));
        pool.set_client_idle_test_timings(Duration::from_millis(10), Duration::from_millis(50));
        let provider = Arc::new(MockPoolProvider::new().with_client_idle_stop(true));
        pool.register_rig_provider(
            "test",
            "fp-idle-lock",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-idle-lock".to_string());

        // Phase 1: Successful idle stop in flight vs concurrent `get_or_connect` and
        // `get_or_create_slot_for_run`.
        let slot = pool
            .get_or_create_slot("test", "fp-idle-lock", &sb_id.0, "wt-idle-lock")
            .await;
        slot.configure_client_idle_stop(Some(Duration::from_millis(10)))
            .await;
        let (_sess1, reused1) = slot
            .get_or_connect(provider.as_ref(), &sb_id)
            .await
            .unwrap();
        assert!(!reused1);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let (stop_started, stop_gate) = provider.push_gated_idle_stop(Ok(()));
        let started_fut = stop_started.notified();
        tokio::pin!(started_fut);
        started_fut.as_mut().enable();
        pool.drive_client_idle_stops().await;
        tokio::time::timeout(Duration::from_secs(2), started_fut)
            .await
            .expect("stop_sandbox_on_idle should start");

        // Concurrent direct `get_or_connect` on the stopping slot must block on `connect_lock`.
        let slot_for_connect = Arc::clone(&slot);
        let prov_for_connect = Arc::clone(&provider);
        let sb_for_connect = sb_id.clone();
        let direct_connect = tokio::spawn(async move {
            slot_for_connect
                .get_or_connect(prov_for_connect.as_ref(), &sb_for_connect)
                .await
        });

        // Concurrent `get_or_create_slot_for_run` must wait for the in-flight idle stop without
        // incrementing `active_runs` on the stopping slot.
        let pool_for_run = Arc::clone(&pool);
        let sb_for_run = sb_id.0.clone();
        let start_run = tokio::spawn(async move {
            pool_for_run
                .get_or_create_slot_for_run("test", "fp-idle-lock", &sb_for_run, "wt-idle-lock")
                .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !direct_connect.is_finished(),
            "get_or_connect must block on connect_lock while stop_sandbox_on_idle is in flight"
        );
        assert!(
            !start_run.is_finished(),
            "get_or_create_slot_for_run must wait while stop_sandbox_on_idle is in flight"
        );
        assert_eq!(
            slot.active_runs(),
            0,
            "active_runs must remain 0 while stop_sandbox_on_idle is executing"
        );
        assert!(
            !provider.saw_open_stream_during_idle_stop(),
            "open_worker_stream must never be invoked while stop_sandbox_on_idle is in flight"
        );

        // Complete the idle stop; direct connect on the evicted slot must see ShuttingDown and
        // `get_or_create_slot_for_run` must receive a fresh slot.
        stop_gate.notify_waiters();
        let direct_res = tokio::time::timeout(Duration::from_secs(2), direct_connect)
            .await
            .expect("direct get_or_connect should unblock once idle stop completes")
            .unwrap();
        assert!(
            direct_res.is_err(),
            "evicted slot must reject get_or_connect after successful idle stop"
        );
        let (fresh_slot, run_guard) = tokio::time::timeout(Duration::from_secs(2), start_run)
            .await
            .expect("get_or_create_slot_for_run should unblock once idle stop completes")
            .unwrap();
        assert!(
            !Arc::ptr_eq(&slot, &fresh_slot),
            "Run arriving during a successful idle stop must obtain a fresh slot"
        );
        assert_eq!(fresh_slot.active_runs(), 1);
        // `get_or_connect` must transparently restart the stopped Sandbox without requiring
        // the caller to invoke `start_sandbox` manually.
        let (_sess2, reused2) = fresh_slot
            .get_or_connect(provider.as_ref(), &sb_id)
            .await
            .unwrap();
        assert!(!reused2);
        drop(run_guard);

        // Phase 2: Transient error from `stop_sandbox_on_idle` releases `connect_lock`,
        // preserves slot usability, and lets a waiting Run reuse and reconnect cleanly.
        fresh_slot
            .configure_client_idle_stop(Some(Duration::from_millis(10)))
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (err_started, err_gate) =
            provider.push_gated_idle_stop(Err("transient 503".to_string()));
        let err_started_fut = err_started.notified();
        tokio::pin!(err_started_fut);
        err_started_fut.as_mut().enable();
        pool.drive_client_idle_stops().await;
        tokio::time::timeout(Duration::from_secs(2), err_started_fut)
            .await
            .expect("second stop_sandbox_on_idle should start");

        let pool_for_run2 = Arc::clone(&pool);
        let prov_for_run2 = Arc::clone(&provider);
        let sb_for_run2 = sb_id.clone();
        let start_run2 = tokio::spawn(async move {
            let (s, guard) = pool_for_run2
                .get_or_create_slot_for_run("test", "fp-idle-lock", &sb_for_run2.0, "wt-idle-lock")
                .await;
            let (_sess, reused) = s
                .get_or_connect(prov_for_run2.as_ref(), &sb_for_run2)
                .await?;
            Ok::<_, OffrigError>((s, guard, reused))
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !start_run2.is_finished(),
            "Run must wait while failing stop_sandbox_on_idle is still in flight"
        );
        assert_eq!(fresh_slot.active_runs(), 0);

        err_gate.notify_waiters();
        let (reused_slot, _guard2, reused) =
            tokio::time::timeout(Duration::from_secs(2), start_run2)
                .await
                .expect("waiting Run should complete once failed idle stop releases connect_lock")
                .unwrap()
                .expect("slot must remain reusable after transient idle-stop error");
        assert!(Arc::ptr_eq(&fresh_slot, &reused_slot));
        assert!(!reused);
        assert!(!provider.saw_open_stream_during_idle_stop());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refresh_active_leases_and_concurrent_run_aborts_pre_rpc_and_refreshes_post_rpc() {
        let pool = Arc::new(DaemonPool::new(4));
        // Long refresh interval ensures a follow-up refresh after mid-RPC activity cannot be
        // mistaken for a normal periodic tick.
        let provider = Arc::new(MockPoolProvider::new().with_lease_timings(
            Some(Duration::from_secs(60)),
            Some(Duration::from_millis(1)),
        ));
        pool.register_rig_provider(
            "test",
            "fp-lease-toctou",
            Arc::clone(&provider) as Arc<dyn Provider>,
        )
        .await;
        let sb_id = SandboxId("sb-lease-toctou".to_string());
        let slot = pool
            .get_or_create_slot("test", "fp-lease-toctou", &sb_id.0, "wt-lease-toctou")
            .await;

        // Run 1 acquires the lease cleanly.
        let run1 = pool.begin_run(Some(Arc::clone(&slot)));
        tokio::time::sleep(Duration::from_millis(5)).await;
        pool.refresh_active_leases().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while provider.refresh_lease_count() < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        slot.wait_lease_quiescent().await;
        assert_eq!(provider.refresh_lease_count(), 1);
        assert_eq!(provider.release_lease_count(), 0);

        // Phase 1a (TOCTOU in `refresh_active_leases` before locking `slot.inner`):
        // Drop Run 1 so the slot is momentarily idle, hold `slot.inner`, launch
        // `refresh_active_leases`, then start Run 2 before releasing `slot.inner`.
        drop(run1);
        let inner_guard = slot.inner.lock().await;
        let pool_for_refresh = Arc::clone(&pool);
        let refresh_task = tokio::spawn(async move {
            pool_for_refresh.refresh_active_leases().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let run2 = pool.begin_run(Some(Arc::clone(&slot)));
        drop(inner_guard);
        tokio::time::timeout(Duration::from_secs(2), refresh_task)
            .await
            .expect("refresh_active_leases should finish")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        slot.wait_lease_quiescent().await;
        assert_eq!(
            provider.release_lease_count(),
            0,
            "release_lease must not be invoked when begin_run races with refresh_active_leases"
        );
        assert!(
            matches!(slot.inner.lock().await.lease, LeaseState::Acquired { .. }),
            "lease must remain Acquired when Run 2 started before lock"
        );

        // Phase 1b (Pre-RPC abort inside `release_lease_and_finish` after `on_idle`):
        // Transition to `Releasing` under `slot.inner`, spawn `release_lease_and_finish`,
        // then start Run 2b before the spawned task can invoke `provider.release_lease`.
        drop(run2);
        let inner_guard = {
            let mut guard = slot.inner.lock().await;
            assert!(
                guard.lease.on_idle(),
                "Acquired lease should enter Releasing"
            );
            guard
        };
        let slot_for_rel = Arc::clone(&slot);
        let prov_for_rel = Arc::clone(&provider);
        let rel_task = tokio::spawn(async move {
            slot_for_rel
                .release_lease_and_finish(prov_for_rel.as_ref())
                .await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let run2b = pool.begin_run(Some(Arc::clone(&slot)));
        drop(inner_guard);
        tokio::time::timeout(Duration::from_secs(2), rel_task)
            .await
            .expect("aborted release_lease_and_finish should return promptly")
            .unwrap();
        assert_eq!(
            provider.release_lease_count(),
            0,
            "release_lease_and_finish must abort before RPC when a Run became active"
        );
        assert!(
            matches!(slot.inner.lock().await.lease, LeaseState::Acquired { .. }),
            "aborted release must restore LeaseState::Acquired"
        );

        // Phase 2 (Mid-RPC follow-up refresh):
        // Drop Run 2b, let `refresh_active_leases` enter `provider.release_lease`, start Run 3
        // while `release_lease` is in flight, then unblock `release_lease`. A follow-up
        // `refresh_lease` must fire immediately so Run 3 regains an Acquired lease.
        drop(run2b);
        let (release_started, release_gate) = provider.push_gated_release();
        let release_started_fut = release_started.notified();
        tokio::pin!(release_started_fut);
        release_started_fut.as_mut().enable();
        pool.refresh_active_leases().await;
        tokio::time::timeout(Duration::from_secs(2), release_started_fut)
            .await
            .expect("release_lease should start while slot is idle");

        let run3 = pool.begin_run(Some(Arc::clone(&slot)));
        release_gate.notify_waiters();

        let deadline = Instant::now() + Duration::from_secs(2);
        while provider.refresh_lease_count() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::timeout(Duration::from_secs(2), slot.wait_lease_quiescent())
            .await
            .expect("lease should settle after follow-up refresh");
        assert_eq!(provider.release_lease_count(), 1);
        assert_eq!(
            provider.refresh_lease_count(),
            2,
            "Run starting mid-release_lease must trigger an immediate follow-up refresh_lease"
        );
        assert!(
            matches!(slot.inner.lock().await.lease, LeaseState::Acquired { .. }),
            "slot must hold an Acquired lease after follow-up refresh"
        );

        // Clean shutdown after Run 3 ends must release the newly acquired lease once without hanging.
        drop(run3);
        tokio::time::timeout(
            Duration::from_secs(2),
            slot.shutdown_with_provider(Some(provider.as_ref())),
        )
        .await
        .expect("shutdown_with_provider must not hang");
        assert_eq!(provider.release_lease_count(), 2);
        assert!(provider.release_lease_count() <= provider.refresh_lease_count());
    }

    #[tokio::test]
    async fn pooled_slot_bound_provider_isolates_multi_account_leases_and_idle_stops() {
        let pool = Arc::new(DaemonPool::new(4));
        pool.set_client_idle_test_timings(Duration::from_millis(10), Duration::from_millis(20));

        let prov_a = Arc::new(
            MockPoolProvider::new()
                .with_lease_timings(
                    Some(Duration::from_secs(60)),
                    Some(Duration::from_millis(1)),
                )
                .with_client_idle_stop(true),
        );
        let prov_b = Arc::new(
            MockPoolProvider::new()
                .with_lease_timings(
                    Some(Duration::from_secs(60)),
                    Some(Duration::from_millis(1)),
                )
                .with_client_idle_stop(true),
        );

        let env_a = ProviderRuntimeEnv {
            modal_token_id: Some(crate::secrets::SecretValue::new("ak-acct-a".to_string())),
            modal_token_secret: Some(crate::secrets::SecretValue::new("as-acct-a".to_string())),
            ..ProviderRuntimeEnv::default()
        };
        let env_b = ProviderRuntimeEnv {
            modal_token_id: Some(crate::secrets::SecretValue::new("ak-acct-b".to_string())),
            modal_token_secret: Some(crate::secrets::SecretValue::new("as-acct-b".to_string())),
            ..ProviderRuntimeEnv::default()
        };
        let cred_a = pool.credential_tag(&env_a);
        let cred_b = pool.credential_tag(&env_b);
        assert!(cred_a.is_some() && cred_b.is_some() && cred_a != cred_b);

        // Register prov_a then overwrite rig_providers with prov_b for the exact same
        // (rig, endpoint_fingerprint) key, simulating two accounts sharing one Rig name
        // AND a deterministic SandboxId (e.g. Modal/InstaVM `offrig-sb-<wt12>`).
        pool.register_rig_provider(
            "shared",
            "fp-same",
            Arc::clone(&prov_a) as Arc<dyn Provider>,
        )
        .await;
        pool.register_rig_provider(
            "shared",
            "fp-same",
            Arc::clone(&prov_b) as Arc<dyn Provider>,
        )
        .await;

        let slot_a = pool
            .get_or_create_slot_with_credential(
                "shared",
                "fp-same",
                cred_a,
                "offrig-sb-samewt",
                "wt-same",
            )
            .await;
        slot_a.set_provider(Arc::clone(&prov_a) as Arc<dyn Provider>);

        let slot_b = pool
            .get_or_create_slot_with_credential(
                "shared",
                "fp-same",
                cred_b,
                "offrig-sb-samewt",
                "wt-same",
            )
            .await;
        slot_b.set_provider(Arc::clone(&prov_b) as Arc<dyn Provider>);

        assert!(
            !Arc::ptr_eq(&slot_a, &slot_b),
            "distinct accounts sharing deterministic SandboxId must get distinct PooledSlots"
        );
        assert_ne!(slot_a.sandbox_key(), slot_b.sandbox_key());

        let run_a = pool.begin_run(Some(Arc::clone(&slot_a)));
        assert_eq!(
            pool.active_runs_for_sandbox_with_credential(
                "shared",
                "fp-same",
                cred_a,
                "offrig-sb-samewt"
            )
            .await,
            1
        );
        assert_eq!(
            pool.active_runs_for_sandbox_with_credential(
                "shared",
                "fp-same",
                cred_b,
                "offrig-sb-samewt"
            )
            .await,
            0
        );
        let run_b = pool.begin_run(Some(Arc::clone(&slot_b)));
        tokio::time::sleep(Duration::from_millis(5)).await;

        pool.refresh_active_leases().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while (prov_a.refresh_lease_count() < 1 || prov_b.refresh_lease_count() < 1)
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        slot_a.wait_lease_quiescent().await;
        slot_b.wait_lease_quiescent().await;
        assert_eq!(prov_a.refresh_lease_count(), 1);
        assert_eq!(prov_b.refresh_lease_count(), 1);

        drop(run_a);
        drop(run_b);

        slot_a
            .configure_client_idle_stop(Some(Duration::from_millis(10)))
            .await;
        slot_b
            .configure_client_idle_stop(Some(Duration::from_millis(10)))
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        pool.drive_client_idle_stops().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while (prov_a.release_lease_count() < 1 || prov_b.release_lease_count() < 1)
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        slot_a.wait_idle_stop_if_in_flight().await;
        slot_b.wait_idle_stop_if_in_flight().await;
        assert_eq!(prov_a.release_lease_count(), 1);
        assert_eq!(prov_b.release_lease_count(), 1);
        assert!(slot_a.bound_provider().is_none());
        assert!(slot_b.bound_provider().is_none());

        // Scoped `--recreate` invalidation for Account B must not shut down Account A's slot
        // sharing the same deterministic SandboxId.
        let rec_a = pool
            .get_or_create_slot_with_credential(
                "shared",
                "fp-same",
                cred_a,
                "offrig-sb-recreate",
                "wt-same",
            )
            .await;
        let rec_b = pool
            .get_or_create_slot_with_credential(
                "shared",
                "fp-same",
                cred_b,
                "offrig-sb-recreate",
                "wt-same",
            )
            .await;
        pool.invalidate_sandbox_with_credential("shared", "fp-same", cred_b, "offrig-sb-recreate")
            .await;
        assert!(rec_b.inner.lock().await.session.is_shutting_down());
        assert!(!rec_a.inner.lock().await.session.is_shutting_down());
    }

    #[test]
    fn pid_lock_try_acquire_succeeds_under_concurrent_is_pid_lock_held_polling() {
        use crate::daemon::{DaemonPaths, PidLockGuard, is_pid_lock_held};

        let tmp =
            std::env::temp_dir().join(format!("offrig-pid-flock-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let paths = DaemonPaths::from_socket_path(tmp.join("daemon.sock"));

        // Seed the pid file so `is_pid_lock_held` exercises `flock(LOCK_SH)` immediately.
        let initial = PidLockGuard::try_acquire(&paths)
            .unwrap()
            .expect("initial acquire");
        drop(initial);

        let stop = Arc::new(AtomicBool::new(false));
        let mut probers = Vec::new();
        for _ in 0..4 {
            let p = paths.clone();
            let s = Arc::clone(&stop);
            probers.push(std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    let _ = is_pid_lock_held(&p);
                }
            }));
        }

        // Repeatedly acquire & release while 4 threads tight-loop `is_pid_lock_held`.
        for iter in 0..20 {
            let guard = PidLockGuard::try_acquire(&paths)
                .unwrap()
                .unwrap_or_else(|| {
                    panic!(
                        "iteration {iter}: PidLockGuard::try_acquire must not fail spuriously under shared lock probes"
                    )
                });
            assert!(is_pid_lock_held(&paths).unwrap());
            assert!(
                PidLockGuard::try_acquire(&paths).unwrap().is_none(),
                "second exclusive acquire while held must return Ok(None)"
            );
            drop(guard);
        }

        stop.store(true, Ordering::Relaxed);
        for handle in probers {
            handle.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
