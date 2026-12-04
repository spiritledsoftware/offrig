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
use crate::error::OffrigError;
use crate::git_cred::DaemonGitCredentialBridge;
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

struct CachedProvider {
    endpoint_fingerprint: String,
    credential_tag: Option<[u8; 32]>,
    provider: Arc<dyn Provider>,
}

/// Default production `ProviderFactory` caching one `Provider` per **Rig** name keyed
/// by `(endpoint_fingerprint, credential_tag)`, keeping `SshDockerTransport` bridges and
/// `DaytonaProvider` HTTP pools warm across **Runs** while swapping/dropping stale
/// instances immediately on endpoint or API-key rotation (`ADR-0013`).
pub struct DefaultProviderFactory {
    cred_salt: [u8; 32],
    ssh_bin: Option<String>,
    ssh_keygen_bin: Option<String>,
    worker_bin: Option<std::path::PathBuf>,
    cache_dir: Option<std::path::PathBuf>,
    cache: Mutex<HashMap<String, CachedProvider>>,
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
        Self {
            cred_salt: *hasher.finalize().as_bytes(),
            ssh_bin,
            ssh_keygen_bin,
            worker_bin,
            cache_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn credential_tag(&self, runtime_env: &ProviderRuntimeEnv) -> Option<[u8; 32]> {
        let slots: [Option<&crate::secrets::SecretValue>; 10] = [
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
        ];
        if slots.iter().all(Option::is_none) {
            return None;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"offrig-daemon-cred-v2\0");
        hasher.update(&self.cred_salt);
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
        {
            let guard = self.cache.lock().await;
            if let Some(entry) = guard.get(&rig.name)
                && entry.endpoint_fingerprint == fp
                && entry.credential_tag == cred_tag
            {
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
        if let Some(entry) = guard.get(&rig.name)
            && entry.endpoint_fingerprint == fp
            && entry.credential_tag == cred_tag
        {
            return Ok(Arc::clone(&entry.provider));
        }
        guard.insert(
            rig.name.clone(),
            CachedProvider {
                endpoint_fingerprint: fp,
                credential_tag: cred_tag,
                provider: Arc::clone(&built),
            },
        );
        Ok(built)
    }

    async fn invalidate_rig(&self, rig_name: &str) {
        let mut guard = self.cache.lock().await;
        guard.remove(rig_name);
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

struct SlotInner {
    session: Option<Arc<WorkerSession>>,
    remote_manifest_digest: Option<[u8; 32]>,
    remote_git_digest: Option<[u8; 32]>,
    last_lease_refresh_at: Instant,
    lease_backoff_until: Option<Instant>,
    client_idle_stop_timeout: Option<Duration>,
    idle_stop_failures: u32,
    idle_stop_backoff_until: Option<Instant>,
    lease_acquired: bool,
}

/// One warm pooled `WorkerSession` slot keyed by `(rig, endpoint_fingerprint, sandbox_id)`.
pub struct PooledSlot {
    pub rig: String,
    pub endpoint_fingerprint: String,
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
    last_activity_at: Arc<StdMutex<Instant>>,
    last_used_at: StdMutex<Instant>,
    lease_refresh_in_flight: Arc<AtomicBool>,
    lease_release_in_flight: Arc<AtomicBool>,
    is_shut_down: Arc<AtomicBool>,
    last_lease_warn: Arc<StdMutex<Option<Instant>>>,
    idle_stop_in_flight: Arc<AtomicBool>,
    idle_stop_done: Arc<Notify>,
    inner: Mutex<SlotInner>,
}

impl PooledSlot {
    fn new(
        rig: String,
        endpoint_fingerprint: String,
        sandbox_id: String,
        worktree_hash: String,
        tunnels: Arc<TunnelManager>,
        git_bridge: Arc<DaemonGitCredentialBridge>,
    ) -> Self {
        let now = Instant::now();
        Self {
            rig,
            endpoint_fingerprint,
            sandbox_id,
            worktree_hash,
            tunnels,
            git_bridge,
            connect_lock: Mutex::new(()),
            sync_gate: Mutex::new(()),
            active_runs: AtomicUsize::new(0),
            active_since: StdMutex::new(None),
            last_activity_at: Arc::new(StdMutex::new(now)),
            last_used_at: StdMutex::new(now),
            lease_refresh_in_flight: Arc::new(AtomicBool::new(false)),
            lease_release_in_flight: Arc::new(AtomicBool::new(false)),
            is_shut_down: Arc::new(AtomicBool::new(false)),
            last_lease_warn: Arc::new(StdMutex::new(None)),
            idle_stop_in_flight: Arc::new(AtomicBool::new(false)),
            idle_stop_done: Arc::new(Notify::new()),
            inner: Mutex::new(SlotInner {
                session: None,
                remote_manifest_digest: None,
                remote_git_digest: None,
                last_lease_refresh_at: now,
                lease_backoff_until: None,
                client_idle_stop_timeout: None,
                idle_stop_failures: 0,
                idle_stop_backoff_until: None,
                lease_acquired: false,
            }),
        }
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
        guard.client_idle_stop_timeout = timeout;
        guard.idle_stop_failures = 0;
        guard.idle_stop_backoff_until = None;
    }

    /// Return `true` when this slot has an armed client-idle-stop timer or an in-flight stop.
    pub async fn has_armed_client_idle_stop(&self) -> bool {
        if self.idle_stop_in_flight.load(Ordering::Acquire) {
            return true;
        }
        let guard = self.inner.lock().await;
        guard.client_idle_stop_timeout.is_some()
    }

    async fn wait_idle_stop_if_in_flight(&self) {
        while self.idle_stop_in_flight.load(Ordering::Acquire) {
            let notified = self.idle_stop_done.notified();
            if !self.idle_stop_in_flight.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
    }

    fn effective_idle_elapsed_with_guard(&self, _guard: &SlotInner) -> Duration {
        let act_elapsed = self
            .last_activity_at
            .lock()
            .expect("slot activity mutex")
            .elapsed();
        self.idle_elapsed().min(act_elapsed)
    }

    pub fn sandbox_key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.rig, self.endpoint_fingerprint, self.sandbox_id
        )
    }

    pub fn active_runs(&self) -> usize {
        self.active_runs.load(Ordering::Acquire)
    }

    pub fn active_tunnels(&self) -> usize {
        self.tunnels.active_tunnels_for_sandbox(&self.sandbox_key())
    }

    fn inbound_handler(&self) -> Arc<dyn ClientInboundHandler> {
        SessionClientInboundHandler::new(
            self.sandbox_key(),
            Arc::clone(&self.git_bridge) as Arc<dyn crate::git_cred::GitCredentialProvider>,
            Arc::clone(&self.tunnels),
        )
    }

    /// Acquire the per-Sandbox `sync_gate` guard (held only across push and Write-back).
    pub async fn lock_sync_gate(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.sync_gate.lock().await
    }

    /// Return an existing live pooled `WorkerSession` without establishing a new connection.
    pub async fn try_get_warm_session(&self) -> Option<Arc<WorkerSession>> {
        let guard = self.inner.lock().await;
        if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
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
            if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
                self.touch_last_used();
                return Ok((session, true));
            }
        }

        let _conn_guard = self.connect_lock.lock().await;
        // Double-check after acquiring connect_lock in case a peer just connected.
        let stale_old = {
            let mut guard = self.inner.lock().await;
            if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
                self.touch_last_used();
                return Ok((session, true));
            }
            guard.remote_manifest_digest = None;
            guard.remote_git_digest = None;
            guard.session.take()
        };
        if let Some(old) = stale_old {
            let _ = old.shutdown().await;
        }
        // Evict any tunnels bound to a previous dead/closed session before connecting a fresh one.
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;

        let session =
            connect_worker_session_with_handler(provider, sandbox_id, self.inbound_handler())
                .await?;
        let manifest_digest = session.server_hello().manifest_digest;
        let git_digest = session.server_hello().git_manifest_digest;
        let mut guard = self.inner.lock().await;
        guard.session = Some(Arc::clone(&session));
        guard.remote_manifest_digest = manifest_digest;
        guard.remote_git_digest = git_digest;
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
                .as_ref()
                .filter(|c| !Arc::ptr_eq(c, failed_session) && !c.is_closed())
                .cloned()
            {
                self.touch_last_used();
                return Ok(cur);
            }
            guard.remote_manifest_digest = None;
            guard.remote_git_digest = None;
            guard.session.take()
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
        let session =
            connect_worker_session_with_handler(provider, sandbox_id, self.inbound_handler())
                .await?;
        let manifest_digest = session.server_hello().manifest_digest;
        let git_digest = session.server_hello().git_manifest_digest;
        let mut guard = self.inner.lock().await;
        guard.session = Some(Arc::clone(&session));
        guard.remote_manifest_digest = manifest_digest;
        guard.remote_git_digest = git_digest;
        self.touch_last_used();
        Ok(session)
    }

    pub async fn known_remote_digests(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        let guard = self.inner.lock().await;
        (guard.remote_manifest_digest, guard.remote_git_digest)
    }

    pub async fn set_remote_manifest_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        guard.remote_manifest_digest = digest;
        self.touch_last_used();
    }

    pub async fn set_remote_git_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        guard.remote_git_digest = digest;
        self.touch_last_used();
    }

    pub async fn shutdown(&self) {
        self.shutdown_with_provider(None).await;
    }

    pub async fn shutdown_with_provider(&self, provider: Option<&dyn Provider>) {
        self.is_shut_down.store(true, Ordering::Release);
        let (old, should_release_lease) = {
            let mut guard = self.inner.lock().await;
            guard.remote_manifest_digest = None;
            guard.remote_git_digest = None;
            *self.active_since.lock().expect("active_since mutex") = None;
            let release =
                guard.lease_acquired || self.lease_refresh_in_flight.load(Ordering::Acquire);
            guard.lease_acquired = false;
            (guard.session.take(), release)
        };
        // Shut down the WorkerSession BEFORE acquiring `bind_gate` in `drop_sandbox_tunnels`
        // so any in-flight tunnel RPC on a wedged session aborts immediately and cannot re-insert
        // bindings after the sweep completes.
        if let Some(session) = old {
            let _ = session.shutdown().await;
        }
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;
        if should_release_lease
            && let Some(prov) = provider
            && self
                .lease_release_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let sandbox_id = SandboxId(self.sandbox_id.clone());
            let _ =
                tokio::time::timeout(Duration::from_secs(5), prov.release_lease(&sandbox_id)).await;
            self.lease_release_in_flight.store(false, Ordering::Release);
        }
    }

    async fn status(&self) -> PooledSessionStatus {
        let guard = self.inner.lock().await;
        PooledSessionStatus {
            rig: self.rig.clone(),
            sandbox_id: self.sandbox_id.clone(),
            worktree_hash: self.worktree_hash.clone(),
            connected: guard.session.as_ref().is_some_and(|s| !s.is_closed()),
            active_runs: self.active_runs(),
            idle_secs: self.idle_elapsed().as_secs(),
        }
    }

    async fn is_idle_past(&self, ttl: Duration) -> bool {
        if self.active_runs() > 0 || self.active_tunnels() > 0 {
            return false;
        }
        if self.idle_stop_in_flight.load(Ordering::Acquire) {
            return false;
        }
        let guard = self.inner.lock().await;
        if guard.client_idle_stop_timeout.is_some() {
            return false;
        }
        self.effective_idle_elapsed_with_guard(&guard) >= ttl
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

type SlotMap = HashMap<(String, String, String), Arc<PooledSlot>>;

/// Shared daemon state holding warm `WorkerSession` slots, watched `WorktreeIndex` LRU,
/// git object hash caches, shared tunnel manager, git credential bridge, and activity counters.
pub struct DaemonPool {
    max_watches: usize,
    slots: Arc<Mutex<SlotMap>>,
    rig_providers: Mutex<HashMap<(String, String), Arc<dyn Provider>>>,
    watches: Mutex<HashMap<String, Arc<WatchedWorktreeIndex>>>,
    git_caches: Mutex<HashMap<String, Arc<StdMutex<GitObjectHashCache>>>>,
    tunnels: Arc<TunnelManager>,
    git_bridge: Arc<DaemonGitCredentialBridge>,
    next_run_id: AtomicU64,
    active_runs: Arc<AtomicUsize>,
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
            slots: Arc::new(Mutex::new(HashMap::new())),
            rig_providers: Mutex::new(HashMap::new()),
            watches: Mutex::new(HashMap::new()),
            git_caches: Mutex::new(HashMap::new()),
            tunnels: TunnelManager::new(),
            git_bridge: DaemonGitCredentialBridge::new(),
            next_run_id: AtomicU64::new(1),
            active_runs: Arc::new(AtomicUsize::new(0)),
            last_activity_at: StdMutex::new(now),
            started_at: now,
            client_idle_unit: StdMutex::new(DEFAULT_CLIENT_IDLE_UNIT),
            client_idle_backoff_base: StdMutex::new(DEFAULT_CLIENT_IDLE_BACKOFF_BASE),
        }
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
                continue;
            }
            let Some(provider) = providers
                .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                .cloned()
            else {
                // Defensive cleanup: if the provider entry was somehow cleared while a slot
                // still had an armed idle timer, disarm it so it cannot pin DaemonServer alive.
                let mut guard = slot.inner.lock().await;
                guard.client_idle_stop_timeout = None;
                continue;
            };
            if !provider.uses_client_idle_stop() {
                continue;
            }
            let due_ttl = {
                let guard = slot.inner.lock().await;
                match guard.client_idle_stop_timeout {
                    Some(ttl)
                        if slot.effective_idle_elapsed_with_guard(&guard) >= ttl
                            && guard
                                .idle_stop_backoff_until
                                .is_none_or(|until| Instant::now() >= until) =>
                    {
                        Some(ttl)
                    }
                    _ => None,
                }
            };
            let Some(ttl) = due_ttl else {
                continue;
            };
            if slot
                .idle_stop_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }

            let slot_clone = Arc::clone(&slot);
            let slots_map = Arc::clone(&self.slots);
            tokio::spawn(async move {
                let sandbox_id = SandboxId(slot_clone.sandbox_id.clone());
                let slot_key = (
                    slot_clone.rig.clone(),
                    slot_clone.endpoint_fingerprint.clone(),
                    slot_clone.sandbox_id.clone(),
                );

                // Serialize against concurrent `get_or_connect` while closing the warm stream.
                let still_idle = {
                    let _conn_guard = slot_clone.connect_lock.lock().await;
                    let still_due = {
                        let guard = slot_clone.inner.lock().await;
                        slot_clone.active_runs() == 0
                            && slot_clone.active_tunnels() == 0
                            && guard.client_idle_stop_timeout.is_some()
                            && slot_clone.effective_idle_elapsed_with_guard(&guard) >= ttl
                    };
                    if still_due {
                        slot_clone.shutdown().await;
                    }
                    still_due
                };

                if still_idle {
                    match provider.stop_sandbox_on_idle(&sandbox_id).await {
                        Ok(()) | Err(crate::provider::ProviderError::SandboxNotFound(_)) => {
                            let mut map = slots_map.lock().await;
                            if let Some(current) = map.get(&slot_key)
                                && Arc::ptr_eq(current, &slot_clone)
                                && slot_clone.active_runs() == 0
                                && slot_clone.active_tunnels() == 0
                            {
                                map.remove(&slot_key);
                            }
                            let mut inner = slot_clone.inner.lock().await;
                            inner.client_idle_stop_timeout = None;
                            inner.idle_stop_failures = 0;
                            inner.idle_stop_backoff_until = None;
                        }
                        Err(err) => {
                            let mut inner = slot_clone.inner.lock().await;
                            inner.idle_stop_failures = inner.idle_stop_failures.saturating_add(1);
                            let failures = inner.idle_stop_failures;
                            if failures >= CLIENT_IDLE_STOP_MAX_FAILURES {
                                eprintln!(
                                    "offrig: warning: client idle-stop for Sandbox `{}` failed {failures} \
                                     consecutive times ({err}); disarming Local daemon timer (in-Sandbox \
                                     supervisor safety net remains active)",
                                    sandbox_id.0
                                );
                                inner.client_idle_stop_timeout = None;
                                inner.idle_stop_backoff_until = None;
                            } else {
                                let shift = failures.saturating_sub(1).min(3);
                                let delay =
                                    backoff_base.saturating_mul(1u32 << shift).min(backoff_cap);
                                inner.idle_stop_backoff_until = Some(Instant::now() + delay);
                                eprintln!(
                                    "offrig: warning: client idle-stop for Sandbox `{}` failed \
                                     (attempt {failures}/{CLIENT_IDLE_STOP_MAX_FAILURES}): {err}",
                                    sandbox_id.0
                                );
                            }
                        }
                    }
                }

                slot_clone
                    .idle_stop_in_flight
                    .store(false, Ordering::Release);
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
            let Some(provider) = providers
                .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                .cloned()
            else {
                continue;
            };
            let Some(interval) = provider.lease_refresh_interval() else {
                continue;
            };
            let is_active = slot.active_runs() > 0 || slot.active_tunnels() > 0;
            if !is_active {
                {
                    let mut active = slot.active_since.lock().expect("active_since mutex");
                    if slot.active_runs() == 0 && slot.active_tunnels() == 0 {
                        *active = None;
                    }
                }
                let mut guard = slot.inner.lock().await;
                let has_lease = guard.lease_acquired;
                if has_lease
                    && slot
                        .lease_release_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    guard.lease_acquired = false;
                    drop(guard);
                    let slot_clone = Arc::clone(&slot);
                    tokio::spawn(async move {
                        let sandbox_id = SandboxId(slot_clone.sandbox_id.clone());
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            provider.release_lease(&sandbox_id),
                        )
                        .await;
                        slot_clone
                            .lease_release_in_flight
                            .store(false, Ordering::Release);
                    });
                }
                continue;
            }

            let initial_delay = provider.initial_lease_delay();
            let due = {
                let guard = slot.inner.lock().await;
                let now = Instant::now();
                let backoff_clear = guard.lease_backoff_until.is_none_or(|until| now >= until);
                if !backoff_clear {
                    false
                } else if let Some(delay) = initial_delay
                    && !guard.lease_acquired
                {
                    let started = {
                        let mut active = slot.active_since.lock().expect("active_since mutex");
                        *active.get_or_insert(now)
                    };
                    started.elapsed() >= delay
                } else {
                    guard.last_lease_refresh_at.elapsed() >= interval
                }
            };
            if !due {
                continue;
            }
            if slot
                .lease_refresh_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            let slot_clone = Arc::clone(&slot);
            let retry_backoff = interval.min(Duration::from_secs(15));
            tokio::spawn(async move {
                let sandbox_id = SandboxId(slot_clone.sandbox_id.clone());
                match provider.refresh_lease(&sandbox_id).await {
                    Ok(()) => {
                        if slot_clone.is_shut_down.load(Ordering::Acquire) {
                            // Slot was shut down while refresh was in flight; release immediately
                            // so a late-completing hold cannot leak.
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                provider.release_lease(&sandbox_id),
                            )
                            .await;
                        } else {
                            let mut guard = slot_clone.inner.lock().await;
                            guard.last_lease_refresh_at = Instant::now();
                            guard.lease_backoff_until = None;
                            guard.lease_acquired = true;
                        }
                    }
                    Err(err) => {
                        {
                            let mut guard = slot_clone.inner.lock().await;
                            guard.lease_backoff_until = Some(Instant::now() + retry_backoff);
                        }
                        let mut warn_guard =
                            slot_clone.last_lease_warn.lock().expect("lease warn mutex");
                        if warn_guard.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                            eprintln!(
                                "offrig: warning: failed refreshing Sandbox `{}` lease: {err}",
                                sandbox_id.0
                            );
                            *warn_guard = Some(Instant::now());
                        }
                    }
                }
                slot_clone
                    .lease_refresh_in_flight
                    .store(false, Ordering::Release);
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

    pub fn active_tunnels(&self) -> usize {
        self.tunnels.active_tunnels_total()
    }

    pub fn begin_run(&self, slot: Option<Arc<PooledSlot>>) -> ActiveRunGuard {
        self.touch_activity();
        self.active_runs.fetch_add(1, Ordering::AcqRel);
        if let Some(ref s) = slot
            && s.active_runs.fetch_add(1, Ordering::AcqRel) == 0
        {
            let mut active = s.active_since.lock().expect("active_since mutex");
            if active.is_none() {
                *active = Some(Instant::now());
            }
        }
        ActiveRunGuard {
            global_active: Arc::clone(&self.active_runs),
            slot,
        }
    }

    /// Count active **Runs** currently in flight on a specific **Sandbox**
    /// (`rig`, `endpoint_fingerprint`, `sandbox_id`).
    pub async fn active_runs_for_sandbox(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        sandbox_id: &str,
    ) -> usize {
        let guard = self.slots.lock().await;
        guard
            .get(&(
                rig.to_string(),
                endpoint_fingerprint.to_string(),
                sandbox_id.to_string(),
            ))
            .map(|s| s.active_runs())
            .unwrap_or(0)
    }

    pub async fn get_or_create_slot(
        &self,
        rig: &str,
        endpoint_fingerprint: &str,
        sandbox_id: &str,
        worktree_hash: &str,
    ) -> Arc<PooledSlot> {
        let key = (
            rig.to_string(),
            endpoint_fingerprint.to_string(),
            sandbox_id.to_string(),
        );
        let mut guard = self.slots.lock().await;
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
        let slot = Arc::new(PooledSlot::new(
            rig.to_string(),
            endpoint_fingerprint.to_string(),
            sandbox_id.to_string(),
            worktree_hash.to_string(),
            Arc::clone(&self.tunnels),
            Arc::clone(&self.git_bridge),
        ));
        guard.insert(key, Arc::clone(&slot));
        slot
    }

    async fn shutdown_slots_with_providers(
        providers: &HashMap<(String, String), Arc<dyn Provider>>,
        slots: Vec<Arc<PooledSlot>>,
    ) {
        for slot in slots {
            let prov = providers
                .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                .map(|p| p.as_ref());
            slot.shutdown_with_provider(prov).await;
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
            let stale_keys: Vec<(String, String, String)> = guard
                .iter()
                .filter(|((slot_rig, slot_fp, _), slot)| {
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
                .map(|(slot_rig, slot_fp, _)| (slot_rig.clone(), slot_fp.clone()))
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
            let keys: Vec<(String, String, String)> = guard
                .iter()
                .filter(|((slot_rig, _slot_fp, slot_id), slot)| {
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
            let mut to_remove = Vec::new();
            for (k, slot) in guard.iter() {
                let slot_ttl = providers
                    .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                    .and_then(|p| p.idle_session_ttl())
                    .map(|t| t.min(watch_ttl))
                    .unwrap_or(watch_ttl);
                if slot.is_idle_past(slot_ttl).await {
                    to_remove.push(k.clone());
                }
            }
            to_remove
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect()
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
