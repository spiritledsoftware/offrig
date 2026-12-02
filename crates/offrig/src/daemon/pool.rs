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
use tokio::sync::Mutex;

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
        let slots: [Option<&crate::secrets::SecretValue>; 5] = [
            runtime_env.daytona_api_key.as_ref(),
            runtime_env.boat_api_key.as_ref(),
            runtime_env.cloudflare_token.as_ref(),
            runtime_env.cloudflare_cf_access_client_id.as_ref(),
            runtime_env.cloudflare_cf_access_client_secret.as_ref(),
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

struct SlotInner {
    session: Option<Arc<WorkerSession>>,
    remote_manifest_digest: Option<[u8; 32]>,
    remote_git_digest: Option<[u8; 32]>,
    last_used_at: Instant,
    last_lease_refresh_at: Instant,
    lease_backoff_until: Option<Instant>,
}

/// One warm pooled `WorkerSession` slot keyed by `(rig, endpoint_fingerprint, sandbox_id)`.
pub struct PooledSlot {
    pub rig: String,
    pub endpoint_fingerprint: String,
    pub sandbox_id: String,
    pub worktree_hash: String,
    tunnels: Arc<TunnelManager>,
    git_bridge: Arc<DaemonGitCredentialBridge>,
    /// Serializes establishing/reconnecting the underlying `WorkerSession`.
    connect_lock: Mutex<()>,
    /// Held ONLY across delta push and **Write-back** — NEVER during command execution.
    sync_gate: Mutex<()>,
    active_runs: AtomicUsize,
    lease_refresh_in_flight: Arc<AtomicBool>,
    last_lease_warn: Arc<StdMutex<Option<Instant>>>,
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
            lease_refresh_in_flight: Arc::new(AtomicBool::new(false)),
            last_lease_warn: Arc::new(StdMutex::new(None)),
            inner: Mutex::new(SlotInner {
                session: None,
                remote_manifest_digest: None,
                remote_git_digest: None,
                last_used_at: now,
                last_lease_refresh_at: now,
                lease_backoff_until: None,
            }),
        }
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
        let mut guard = self.inner.lock().await;
        if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
            guard.last_used_at = Instant::now();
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
            let mut guard = self.inner.lock().await;
            if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
                guard.last_used_at = Instant::now();
                return Ok((session, true));
            }
        }

        let _conn_guard = self.connect_lock.lock().await;
        // Double-check after acquiring connect_lock in case a peer just connected.
        let stale_old = {
            let mut guard = self.inner.lock().await;
            if let Some(session) = guard.session.as_ref().filter(|s| !s.is_closed()).cloned() {
                guard.last_used_at = Instant::now();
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
        guard.last_used_at = Instant::now();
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
                guard.last_used_at = Instant::now();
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
        guard.last_used_at = Instant::now();
        Ok(session)
    }

    pub async fn known_remote_digests(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        let guard = self.inner.lock().await;
        (guard.remote_manifest_digest, guard.remote_git_digest)
    }

    pub async fn set_remote_manifest_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        guard.remote_manifest_digest = digest;
        guard.last_used_at = Instant::now();
    }

    pub async fn set_remote_git_digest(&self, digest: Option<[u8; 32]>) {
        let mut guard = self.inner.lock().await;
        guard.remote_git_digest = digest;
        guard.last_used_at = Instant::now();
    }

    pub async fn shutdown(&self) {
        let old = {
            let mut guard = self.inner.lock().await;
            guard.remote_manifest_digest = None;
            guard.remote_git_digest = None;
            guard.session.take()
        };
        // Shut down the WorkerSession BEFORE acquiring `bind_gate` in `drop_sandbox_tunnels`
        // so any in-flight tunnel RPC on a wedged session aborts immediately and cannot re-insert
        // bindings after the sweep completes.
        if let Some(session) = old {
            let _ = session.shutdown().await;
        }
        self.tunnels.drop_sandbox_tunnels(&self.sandbox_key()).await;
    }

    async fn status(&self) -> PooledSessionStatus {
        let guard = self.inner.lock().await;
        PooledSessionStatus {
            rig: self.rig.clone(),
            sandbox_id: self.sandbox_id.clone(),
            worktree_hash: self.worktree_hash.clone(),
            connected: guard.session.as_ref().is_some_and(|s| !s.is_closed()),
            active_runs: self.active_runs(),
            idle_secs: guard.last_used_at.elapsed().as_secs(),
        }
    }

    async fn is_idle_past(&self, ttl: Duration) -> bool {
        if self.active_runs() > 0 || self.active_tunnels() > 0 {
            return false;
        }
        let guard = self.inner.lock().await;
        guard.last_used_at.elapsed() >= ttl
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
            slot.active_runs.fetch_sub(1, Ordering::AcqRel);
        }
        self.global_active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared daemon state holding warm `WorkerSession` slots, watched `WorktreeIndex` LRU,
/// git object hash caches, shared tunnel manager, git credential bridge, and activity counters.
pub struct DaemonPool {
    max_watches: usize,
    slots: Mutex<HashMap<(String, String, String), Arc<PooledSlot>>>,
    rig_providers: Mutex<HashMap<(String, String), Arc<dyn Provider>>>,
    watches: Mutex<HashMap<String, Arc<WatchedWorktreeIndex>>>,
    git_caches: Mutex<HashMap<String, Arc<StdMutex<GitObjectHashCache>>>>,
    tunnels: Arc<TunnelManager>,
    git_bridge: Arc<DaemonGitCredentialBridge>,
    next_run_id: AtomicU64,
    active_runs: Arc<AtomicUsize>,
    last_activity_at: StdMutex<Instant>,
    started_at: Instant,
}

impl DaemonPool {
    pub fn new(max_watches: usize) -> Self {
        let now = Instant::now();
        Self {
            max_watches: max_watches.max(1),
            slots: Mutex::new(HashMap::new()),
            rig_providers: Mutex::new(HashMap::new()),
            watches: Mutex::new(HashMap::new()),
            git_caches: Mutex::new(HashMap::new()),
            tunnels: TunnelManager::new(),
            git_bridge: DaemonGitCredentialBridge::new(),
            next_run_id: AtomicU64::new(1),
            active_runs: Arc::new(AtomicUsize::new(0)),
            last_activity_at: StdMutex::new(now),
            started_at: now,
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
    /// active **Run** or tunnel (`active_runs > 0 || active_tunnels > 0`). Warm idle pooled
    /// connections never trigger lease refreshes (`ADR-0016`).
    pub async fn refresh_active_leases(&self) {
        let active_slots: Vec<Arc<PooledSlot>> = {
            let guard = self.slots.lock().await;
            guard
                .values()
                .filter(|s| s.active_runs() > 0 || s.active_tunnels() > 0)
                .cloned()
                .collect()
        };
        if active_slots.is_empty() {
            return;
        }
        let providers: HashMap<(String, String), Arc<dyn Provider>> = {
            let guard = self.rig_providers.lock().await;
            guard.clone()
        };
        for slot in active_slots {
            let Some(provider) = providers
                .get(&(slot.rig.clone(), slot.endpoint_fingerprint.clone()))
                .cloned()
            else {
                continue;
            };
            let Some(interval) = provider.lease_refresh_interval() else {
                continue;
            };
            let due = {
                let guard = slot.inner.lock().await;
                guard.last_lease_refresh_at.elapsed() >= interval
                    && guard
                        .lease_backoff_until
                        .is_none_or(|until| Instant::now() >= until)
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
                        let mut guard = slot_clone.inner.lock().await;
                        guard.last_lease_refresh_at = Instant::now();
                        guard.lease_backoff_until = None;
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
        if let Some(ref s) = slot {
            s.active_runs.fetch_add(1, Ordering::AcqRel);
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

    /// Evict idle pooled slots for `rig` whose `endpoint_fingerprint` no longer matches
    /// the current caller's resolved endpoint (`config.toml` / `OFFRIG_CONFIG` / `DOCKER_HOST`).
    pub async fn reconcile_rig_endpoint(&self, rig: &str, active_fingerprint: &str) {
        let removed: Vec<Arc<PooledSlot>> = {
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
            stale_keys
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect()
        };
        for slot in removed {
            slot.shutdown().await;
        }
        let mut provs = self.rig_providers.lock().await;
        provs.retain(|(r, fp), _| r != rig || fp == active_fingerprint);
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

        for slot in removed {
            slot.shutdown().await;
        }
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

    /// Evict idle watches and idle pooled sessions past `watch_ttl` (Tier 1 idle cleanup).
    pub async fn evict_idle(&self, watch_ttl: Duration) {
        let expired_slots: Vec<Arc<PooledSlot>> = {
            let mut guard = self.slots.lock().await;
            let mut to_remove = Vec::new();
            for (k, slot) in guard.iter() {
                if slot.is_idle_past(watch_ttl).await {
                    to_remove.push(k.clone());
                }
            }
            to_remove
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect()
        };
        for slot in expired_slots {
            slot.shutdown().await;
        }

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
        for slot in slots {
            slot.shutdown().await;
        }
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
