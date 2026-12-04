use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static FAKE_RT_SEQ: AtomicU64 = AtomicU64::new(1);

use async_trait::async_trait;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::process::Command;

use crate::config::DockerMode;
use crate::provider::base_image::{
    base_intermediate_tag, base_snapshot_tag, deps_snapshot_tag, saved_snapshot_tag,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq,
    Provider, ProviderError, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch, validate_resource_spec,
};

#[derive(Debug, Default)]
struct FakeState {
    snapshots: BTreeMap<String, FakeSnapshot>,
    sandboxes: BTreeMap<String, FakeSandbox>,
    next_id: u64,
    base_build_count: u64,
    recorded_builder_docker_modes: Vec<DockerMode>,
    recorded_create_idle_minutes: Vec<Option<u64>>,
    client_idle_stop: bool,
    snapshots_capture_memory: bool,
    idle_stop_calls: Vec<String>,
    idle_stop_fail_remaining: usize,
    idle_stop_delay: Option<std::time::Duration>,
}

#[derive(Debug, Clone)]
struct FakeSnapshot {
    info: SnapshotInfo,
    data_dir: Option<PathBuf>,
}

struct FakeSandbox {
    info: SandboxInfo,
    base_dir: PathBuf,
    workspace_dir: PathBuf,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    supervisor: Option<std::process::Child>,
    worker_stop_tx: tokio::sync::watch::Sender<bool>,
}

impl std::fmt::Debug for FakeSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeSandbox")
            .field("info", &self.info)
            .field("base_dir", &self.base_dir)
            .field("workspace_dir", &self.workspace_dir)
            .field("state_dir", &self.state_dir)
            .field("runtime_dir", &self.runtime_dir)
            .finish()
    }
}

impl FakeSandbox {
    fn stop_supervisor(&mut self) {
        let _ = self.worker_stop_tx.send(true);
        self.worker_stop_tx = tokio::sync::watch::channel(false).0;
        if let Some(mut child) = self.supervisor.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

impl Drop for FakeSandbox {
    fn drop(&mut self) {
        self.stop_supervisor();
    }
}

/// In-memory + directory-backed `Provider` adapter backed by a local `offrigd`
/// subprocess, enabling full M1/M2 client-to-Worker E2E tests without Docker.
pub struct FakeProvider {
    arch: TargetArch,
    worker_bin: PathBuf,
    root_dir: PathBuf,
    max_cpu: Option<u32>,
    max_memory_mib: Option<u64>,
    state: Arc<Mutex<FakeState>>,
}

impl FakeProvider {
    pub fn new(worker_bin: PathBuf, root_dir: PathBuf) -> Self {
        let arch = TargetArch::parse(std::env::consts::ARCH).unwrap_or(TargetArch::X86_64);
        Self {
            arch,
            worker_bin,
            root_dir,
            max_cpu: Some(16),
            max_memory_mib: Some(32_768),
            state: Arc::new(Mutex::new(FakeState::default())),
        }
    }

    pub fn workspace_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.sandboxes.get(&id.0).map(|sb| sb.workspace_dir.clone()))
    }

    pub fn sandbox_root_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.sandboxes.get(&id.0).map(|sb| sb.base_dir.clone()))
    }

    pub fn base_build_count(&self) -> u64 {
        self.state.lock().map(|s| s.base_build_count).unwrap_or(0)
    }

    pub fn recorded_builder_docker_modes(&self) -> Vec<DockerMode> {
        self.state
            .lock()
            .map(|s| s.recorded_builder_docker_modes.clone())
            .unwrap_or_default()
    }

    pub fn with_client_idle_stop(self, enabled: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.client_idle_stop = enabled;
        }
        self
    }

    pub fn with_snapshots_capture_memory(self, enabled: bool) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.snapshots_capture_memory = enabled;
        }
        self
    }

    pub fn set_idle_stop_failures(&self, count: usize) {
        if let Ok(mut guard) = self.state.lock() {
            guard.idle_stop_fail_remaining = count;
        }
    }

    pub fn set_idle_stop_delay(&self, delay: Option<std::time::Duration>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.idle_stop_delay = delay;
        }
    }

    pub fn idle_stop_calls(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.idle_stop_calls.clone())
            .unwrap_or_default()
    }

    pub fn recorded_create_idle_minutes(&self) -> Vec<Option<u64>> {
        self.state
            .lock()
            .map(|s| s.recorded_create_idle_minutes.clone())
            .unwrap_or_default()
    }

    /// Backdate a snapshot's `created_at` timestamp (for deterministic `--older-than` tests).
    pub fn set_snapshot_created_at(&self, id: &SnapshotId, rfc3339: &str) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(snap) = guard.snapshots.get_mut(&id.0)
        {
            snap.info.created_at = Some(rfc3339.to_string());
            snap.info
                .labels
                .insert("dev.offrig.created_at".to_string(), rfc3339.to_string());
        }
    }

    /// Override a Sandbox's reported state (for deterministic `StartSandbox` / `UnarchiveSandbox` tests).
    pub fn set_sandbox_state(&self, id: &SandboxId, state: SandboxState) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(sb) = guard.sandboxes.get_mut(&id.0)
        {
            if state != SandboxState::Running {
                sb.stop_supervisor();
            }
            sb.info.state = state;
        }
    }

    fn caps(&self) -> RigCapabilities {
        RigCapabilities {
            arch: self.arch,
            runtime_kind: ContainerRuntimeKind::Docker,
            runtime_version: Some("fake-28.0".to_string()),
            rootless: Some(false),
            supports_dind: true,
            supports_host_docker: true,
            supports_resize: true,
            supports_live_snapshot: false,
            supports_shared_snapshots: true,
            max_cpu: self.max_cpu,
            max_memory_mib: self.max_memory_mib,
            max_disk_mib: None,
        }
    }
}

#[async_trait]
impl Provider for FakeProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        Ok(self.caps())
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        validate_resource_spec("FakeProvider", &self.caps(), &spec.resources, false)?;
        if spec.force_rebuild {
            return Ok(None);
        }
        let guard = self.state.lock().expect("fake provider mutex poisoned");
        Ok(guard
            .snapshots
            .values()
            .find(|s| {
                s.info.kind == SnapshotKind::Base
                    && s.info.env_hash == spec.env_hash
                    && s.info.arch == Some(spec.arch)
            })
            .map(|existing| SnapshotRef {
                id: existing.info.id.clone(),
                tag: existing.info.tag.clone(),
                env_hash: existing.info.env_hash.clone(),
                arch: spec.arch,
            }))
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        validate_resource_spec("FakeProvider", &self.caps(), &spec.resources, false)?;
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);

        if !spec.force_rebuild
            && let Some(existing) = guard.snapshots.values().find(|s| {
                s.info.kind == SnapshotKind::Base
                    && s.info.env_hash == spec.env_hash
                    && s.info.arch == Some(spec.arch)
            })
        {
            return Ok(SnapshotRef {
                id: existing.info.id.clone(),
                tag: existing.info.tag.clone(),
                env_hash: existing.info.env_hash.clone(),
                arch: spec.arch,
            });
        }

        // If rebuilding an existing tag, drop the old entry for that tag so list_snapshots stays clean.
        guard.snapshots.retain(|_, s| s.info.tag != tag);

        // Record intermediate image for CustomDockerfile so prune tests exercise it too.
        if let BaseSnapshotBuild::CustomDockerfile { raw_hash, .. } = &spec.build {
            let raw_tag = base_intermediate_tag(spec.arch, raw_hash);
            if !guard.snapshots.values().any(|s| s.info.tag == raw_tag) {
                guard.next_id += 1;
                let rid = SnapshotId(format!("fake-raw-{}", guard.next_id));
                let created_at = now_rfc3339();
                let mut labels = BTreeMap::new();
                labels.insert("dev.offrig.managed".to_string(), "true".to_string());
                labels.insert(
                    "dev.offrig.kind".to_string(),
                    SnapshotKind::BaseIntermediate.as_label().to_string(),
                );
                labels.insert("dev.offrig.env_hash".to_string(), raw_hash.clone());
                labels.insert(
                    "dev.offrig.arch".to_string(),
                    spec.arch.as_str().to_string(),
                );
                labels.insert("dev.offrig.created_at".to_string(), created_at.clone());
                guard.snapshots.insert(
                    rid.0.clone(),
                    FakeSnapshot {
                        info: SnapshotInfo {
                            id: rid,
                            tag: raw_tag,
                            kind: SnapshotKind::BaseIntermediate,
                            name: None,
                            env_hash: raw_hash.clone(),
                            parent_env_hash: None,
                            repo: None,
                            lock_hash: None,
                            arch: Some(spec.arch),
                            created_at: Some(created_at),
                            size_bytes: Some(1024),
                            source_sandbox: None,
                            labels,
                        },
                        data_dir: None,
                    },
                );
            }
        }

        guard.next_id += 1;
        guard.base_build_count += 1;
        let id = SnapshotId(format!("fake-snap-{}", guard.next_id));
        let created_at = now_rfc3339();
        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert("dev.offrig.kind".to_string(), "base".to_string());
        labels.insert("dev.offrig.env_hash".to_string(), spec.env_hash.clone());
        let parent_env_hash = match &spec.build {
            BaseSnapshotBuild::CuratedDerived { base_env_hash, .. } => {
                labels.insert(
                    "dev.offrig.parent_env_hash".to_string(),
                    base_env_hash.clone(),
                );
                Some(base_env_hash.clone())
            }
            BaseSnapshotBuild::CustomDockerfile { raw_hash, .. } => {
                labels.insert("dev.offrig.parent_env_hash".to_string(), raw_hash.clone());
                Some(raw_hash.clone())
            }
            BaseSnapshotBuild::CuratedDefault { .. } | BaseSnapshotBuild::CustomImage { .. } => {
                None
            }
        };
        labels.insert(
            "dev.offrig.arch".to_string(),
            spec.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), created_at.clone());

        guard.snapshots.insert(
            id.0.clone(),
            FakeSnapshot {
                info: SnapshotInfo {
                    id: id.clone(),
                    tag: tag.clone(),
                    kind: SnapshotKind::Base,
                    name: None,
                    env_hash: spec.env_hash.clone(),
                    parent_env_hash,
                    repo: None,
                    lock_hash: None,
                    arch: Some(spec.arch),
                    created_at: Some(created_at),
                    size_bytes: Some(4096),
                    source_sandbox: None,
                    labels,
                },
                data_dir: None,
            },
        );
        Ok(SnapshotRef {
            id,
            tag,
            env_hash: spec.env_hash.clone(),
            arch: spec.arch,
        })
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let (sb_workspace_dir, sb_state_dir) = {
            let sb = guard
                .sandboxes
                .get(&sandbox_id.0)
                .ok_or_else(|| ProviderError::SandboxNotFound(sandbox_id.0.clone()))?;
            (sb.workspace_dir.clone(), sb.state_dir.clone())
        };

        let tag = match meta.kind {
            SnapshotKind::Deps => {
                let repo = meta.repo.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires repo".to_string())
                })?;
                let lock = meta.lock_hash.as_deref().ok_or_else(|| {
                    ProviderError::Other("Deps Snapshot requires lock_hash".to_string())
                })?;
                deps_snapshot_tag(repo, meta.arch, lock)
            }
            SnapshotKind::Saved => {
                let name = meta.name.as_deref().ok_or_else(|| {
                    ProviderError::Other("Saved Snapshot requires name".to_string())
                })?;
                saved_snapshot_tag(name)
            }
            other => {
                return Err(ProviderError::Other(format!(
                    "capture_snapshot unsupported kind {other:?}"
                )));
            }
        };

        // Overwrite any existing snapshot with the exact same tag (e.g. `snap save --force`).
        guard.snapshots.retain(|_, s| s.info.tag != tag);

        guard.next_id += 1;
        let id = SnapshotId(format!("fake-snap-{}", guard.next_id));
        let snap_dir = self.root_dir.join("_snapshots").join(&id.0);
        let snap_ws = snap_dir.join("workspace");
        let snap_st = snap_dir.join("state");
        let _ = fs::remove_dir_all(&snap_dir);
        fs::create_dir_all(&snap_ws).map_err(|e| ProviderError::Other(e.to_string()))?;
        fs::create_dir_all(&snap_st).map_err(|e| ProviderError::Other(e.to_string()))?;
        copy_dir_recursive(&sb_workspace_dir, &snap_ws)
            .map_err(|e| ProviderError::Other(e.to_string()))?;
        copy_dir_recursive(&sb_state_dir, &snap_st)
            .map_err(|e| ProviderError::Other(e.to_string()))?;

        let created_at = now_rfc3339();
        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            meta.kind.as_label().to_string(),
        );
        labels.insert("dev.offrig.env_hash".to_string(), meta.env_hash.clone());
        labels.insert(
            "dev.offrig.arch".to_string(),
            meta.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), created_at.clone());
        if let Some(ref repo) = meta.repo {
            labels.insert("dev.offrig.repo".to_string(), repo.clone());
        }
        if let Some(ref lock) = meta.lock_hash {
            labels.insert("dev.offrig.lock_hash".to_string(), lock.clone());
        }
        if let Some(ref name) = meta.name {
            labels.insert("dev.offrig.name".to_string(), name.clone());
        }
        if let Some(ref src) = meta.source_sandbox {
            labels.insert("dev.offrig.source_sandbox".to_string(), src.clone());
        }

        let size_bytes = dir_size_bytes(&snap_dir);
        guard.snapshots.insert(
            id.0.clone(),
            FakeSnapshot {
                info: SnapshotInfo {
                    id: id.clone(),
                    tag: tag.clone(),
                    kind: meta.kind,
                    name: meta.name.clone(),
                    env_hash: meta.env_hash.clone(),
                    parent_env_hash: None,
                    repo: meta.repo.clone(),
                    lock_hash: meta.lock_hash.clone(),
                    arch: Some(meta.arch),
                    created_at: Some(created_at),
                    size_bytes: Some(size_bytes),
                    source_sandbox: meta.source_sandbox.clone(),
                    labels,
                },
                data_dir: Some(snap_dir),
            },
        );

        Ok(SnapshotRef {
            id,
            tag,
            env_hash: meta.env_hash.clone(),
            arch: meta.arch,
        })
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        let guard = self.state.lock().expect("fake provider mutex poisoned");
        Ok(guard
            .snapshots
            .values()
            .filter(|s| {
                !(s.info.kind == SnapshotKind::BaseIntermediate
                    && !filter.include_intermediate
                    && filter.kind != Some(SnapshotKind::BaseIntermediate))
            })
            .filter(|s| filter.kind.is_none_or(|k| s.info.kind == k))
            .filter(|s| {
                filter
                    .env_hash
                    .as_deref()
                    .is_none_or(|h| crate::provider::hash_prefix_matches(&s.info.env_hash, h))
            })
            .filter(|s| {
                filter
                    .repo
                    .as_deref()
                    .is_none_or(|r| s.info.repo.as_deref() == Some(r))
            })
            .filter(|s| {
                filter.lock_hash.as_deref().is_none_or(|l| {
                    s.info
                        .lock_hash
                        .as_deref()
                        .is_some_and(|sl| crate::provider::hash_prefix_matches(sl, l))
                })
            })
            .filter(|s| filter.arch.is_none_or(|a| s.info.arch == Some(a)))
            .map(|s| s.info.clone())
            .collect())
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let snap = guard
            .snapshots
            .get(&id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(id.0.clone()))?;
        let snap_id_str = snap.info.id.0.clone();
        let snap_tag = snap.info.tag.clone();

        // Refuse deleting a Snapshot currently referenced by any Sandbox.
        let in_use = guard.sandboxes.values().any(|sb| {
            sb.info.image_id.as_deref() == Some(snap_id_str.as_str())
                || sb.info.image.as_deref() == Some(snap_tag.as_str())
        });
        if in_use {
            return Err(ProviderError::SnapshotInUse(snap_tag));
        }

        let removed = guard
            .snapshots
            .remove(&id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(id.0.clone()))?;
        if let Some(dir) = removed.data_dir {
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        validate_resource_spec("FakeProvider", &self.caps(), &req.resources, false)?;
        if req.resources.disk_mib.is_some() && !req.quiet_warnings {
            eprintln!(
                "offrig: warning: `[resources].disk_mib` is not enforced by FakeProvider and will be ignored"
            );
        }

        let effective_docker_mode = if req.kind == SandboxKind::Builder {
            DockerMode::Off
        } else {
            req.docker_mode
        };
        if effective_docker_mode == DockerMode::Host && !req.allow_host_docker {
            return Err(ProviderError::Other(
                "`run.docker = \"host\"` requires `allow_host_docker = true` (ADR-0005)"
                    .to_string(),
            ));
        }

        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        guard
            .recorded_create_idle_minutes
            .push(req.runtime_policy.as_ref().map(|p| p.idle_minutes));
        if req.kind == SandboxKind::Builder {
            guard
                .recorded_builder_docker_modes
                .push(effective_docker_mode);
        }
        guard.next_id += 1;
        let seq = guard.next_id;
        let id_str = format!("fake-sb-{seq}");
        let short = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let iso_nonce = format!("{seq:08x}");
        let name = match req.kind {
            SandboxKind::Sandbox => format!("offrig-{}-{short}", req.repo_slug),
            SandboxKind::Isolated => format!("offrig-iso-{}-{iso_nonce}", req.repo_slug),
            SandboxKind::Builder => format!("offrig-builder-{}-{iso_nonce}", req.repo_slug),
        };
        let base_dir = self.root_dir.join(&id_str);
        let workspace_dir = base_dir.join("workspace");
        let state_dir = base_dir.join("state");
        fs::create_dir_all(&workspace_dir).map_err(|err| ProviderError::Other(err.to_string()))?;
        fs::create_dir_all(&state_dir).map_err(|err| ProviderError::Other(err.to_string()))?;

        // Fork filesystem contents from the parent Snapshot if it has captured state.
        if let Some(snap_data) = guard
            .snapshots
            .get(&req.snapshot.id.0)
            .and_then(|s| s.data_dir.clone())
        {
            let snap_ws = snap_data.join("workspace");
            if snap_ws.is_dir() {
                copy_dir_recursive(&snap_ws, &workspace_dir)
                    .map_err(|e| ProviderError::Other(e.to_string()))?;
            }
            let snap_st = snap_data.join("state");
            if snap_st.is_dir() {
                copy_dir_recursive(&snap_st, &state_dir)
                    .map_err(|e| ProviderError::Other(e.to_string()))?;
            }
        }

        let created_at = now_rfc3339();
        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert(
            "dev.offrig.kind".to_string(),
            req.kind.as_label().to_string(),
        );
        if req.kind != SandboxKind::Builder {
            labels.insert("dev.offrig.worktree".to_string(), req.worktree_hash.clone());
            labels.insert(
                "dev.offrig.worktree_path".to_string(),
                req.worktree_path.clone(),
            );
        }
        labels.insert("dev.offrig.repo".to_string(), req.repo_id.clone());
        labels.insert(
            "dev.offrig.env_hash".to_string(),
            req.snapshot.env_hash.clone(),
        );
        if !req.lock_hash.is_empty() {
            labels.insert("dev.offrig.lock_hash".to_string(), req.lock_hash.clone());
        }
        labels.insert(
            "dev.offrig.arch".to_string(),
            req.snapshot.arch.as_str().to_string(),
        );
        labels.insert("dev.offrig.created_at".to_string(), created_at.clone());
        labels.insert(
            "dev.offrig.docker_mode".to_string(),
            effective_docker_mode.as_str().to_string(),
        );

        let info = SandboxInfo {
            id: SandboxId(id_str.clone()),
            name,
            kind: req.kind,
            state: SandboxState::Created,
            env_hash: req.snapshot.env_hash.clone(),
            lock_hash: req.lock_hash.clone(),
            applied_lock_hash: read_local_applied_lock_hash(&state_dir),
            worktree_hash: if req.kind == SandboxKind::Builder {
                String::new()
            } else {
                req.worktree_hash.clone()
            },
            worktree_path: (req.kind != SandboxKind::Builder).then(|| req.worktree_path.clone()),
            repo_id: Some(req.repo_id.clone()),
            image: Some(req.snapshot.tag.clone()),
            image_id: Some(req.snapshot.id.0.clone()),
            arch: Some(req.snapshot.arch),
            created_at: Some(created_at),
            resources: ResourceSpec {
                cpu: req.resources.cpu,
                memory_mib: req.resources.memory_mib,
                disk_mib: None,
            },
            docker_mode: effective_docker_mode,
            labels,
        };

        let rt_seq = FAKE_RT_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = PathBuf::from(format!("/tmp/offrig-fk-{}-{rt_seq}", std::process::id()));
        guard.sandboxes.insert(
            id_str,
            FakeSandbox {
                info: info.clone(),
                base_dir,
                workspace_dir,
                state_dir,
                runtime_dir,
                supervisor: None,
                worker_stop_tx: tokio::sync::watch::channel(false).0,
            },
        );
        Ok(info)
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let (base_dir, runtime_dir, needs_spawn) = {
            let mut guard = self.state.lock().expect("fake provider mutex poisoned");
            let sb = guard
                .sandboxes
                .get_mut(&id.0)
                .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
            sb.info.state = SandboxState::Running;
            let alive = sb
                .supervisor
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
            (sb.base_dir.clone(), sb.runtime_dir.clone(), !alive)
        };

        if needs_spawn {
            let _ = fs::create_dir_all(&runtime_dir);
            let child = std::process::Command::new(&self.worker_bin)
                .arg("supervisor")
                .arg("--background")
                .arg("--runtime-dir")
                .arg(&runtime_dir)
                .arg("--scan-root")
                .arg(&base_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|err| {
                    ProviderError::WorkerSidecar(format!(
                        "failed spawning fake supervisor `{}`: {err}",
                        self.worker_bin.display()
                    ))
                })?;

            {
                let mut guard = self.state.lock().expect("fake provider mutex poisoned");
                if let Some(sb) = guard.sandboxes.get_mut(&id.0) {
                    sb.supervisor = Some(child);
                }
            }

            let sock = runtime_dir.join("supervisor.sock");
            let status = Command::new(&self.worker_bin)
                .args(["wait-ready", "--socket"])
                .arg(&sock)
                .args(["--timeout-secs", "5"])
                .status()
                .await
                .map_err(|err| ProviderError::WorkerSidecar(err.to_string()))?;
            if !status.success() {
                return Err(ProviderError::WorkerSidecar(
                    "fake supervisor failed to become ready".to_string(),
                ));
            }
        }
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let sb = guard
            .sandboxes
            .get_mut(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        sb.stop_supervisor();
        sb.info.state = SandboxState::Stopped;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let mut sb = guard
            .sandboxes
            .remove(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        sb.stop_supervisor();
        let _ = fs::remove_dir_all(&sb.base_dir);
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        validate_resource_spec("FakeProvider", &self.caps(), resources, true)?;
        if resources.cpu.is_none() && resources.memory_mib.is_none() {
            return Err(ProviderError::InvalidResource(
                "specify at least one of `--cpu` or `--memory` to resize a Sandbox".to_string(),
            ));
        }
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let sb = guard
            .sandboxes
            .get_mut(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        if let Some(cpu) = resources.cpu {
            sb.info.resources.cpu = Some(cpu);
        }
        if let Some(mem) = resources.memory_mib {
            sb.info.resources.memory_mib = Some(mem);
        }
        sb.info.applied_lock_hash = read_local_applied_lock_hash(&sb.state_dir);
        Ok(sb.info.clone())
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        let guard = self.state.lock().expect("fake provider mutex poisoned");
        Ok(guard
            .sandboxes
            .values()
            .filter(|sb| {
                if let Some(kind) = filter.kind {
                    sb.info.kind == kind
                } else if filter.include_ephemeral {
                    true
                } else {
                    sb.info.kind == SandboxKind::Sandbox
                }
            })
            .filter(|sb| {
                filter
                    .worktree_hash
                    .as_deref()
                    .is_none_or(|h| sb.info.worktree_hash == h)
            })
            .filter(|sb| {
                filter
                    .repo_id
                    .as_deref()
                    .is_none_or(|r| sb.info.repo_id.as_deref() == Some(r))
            })
            .map(|sb| {
                let mut info = sb.info.clone();
                info.applied_lock_hash = read_local_applied_lock_hash(&sb.state_dir);
                info
            })
            .collect())
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let (base_dir, workspace_dir, state_dir, runtime_dir, mut stop_rx) = {
            let guard = self.state.lock().expect("fake provider mutex poisoned");
            let sb = guard
                .sandboxes
                .get(&id.0)
                .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
            (
                sb.base_dir.clone(),
                sb.workspace_dir.clone(),
                sb.state_dir.clone(),
                sb.runtime_dir.clone(),
                sb.worker_stop_tx.subscribe(),
            )
        };

        let mut child = Command::new(&self.worker_bin)
            .args([
                "worker",
                "--workspace",
                workspace_dir.to_str().unwrap_or("/workspace"),
                "--state-dir",
                state_dir.to_str().unwrap_or("/tmp/offrig-state"),
                "--runtime-dir",
                runtime_dir.to_str().unwrap_or("/tmp/offrig-rt"),
                "--scan-root",
                base_dir.to_str().unwrap_or("/"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| {
                ProviderError::WorkerSidecar(format!(
                    "failed spawning local Worker `{}`: {err}",
                    self.worker_bin.display()
                ))
            })?;

        let stdout = child.stdout.take().expect("worker stdout was piped");
        let stdin = child.stdin.take().expect("worker stdin was piped");
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let stop_fut = async {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = drop_rx => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                _ = stop_fut => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                _ = child.wait() => {}
            }
        });
        Ok(Box::pin(ChildStdioStream {
            io: tokio::io::join(stdout, stdin),
            _drop_tx: drop_tx,
        }))
    }

    fn uses_client_idle_stop(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.client_idle_stop)
            .unwrap_or(false)
    }

    fn snapshots_capture_memory(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.snapshots_capture_memory)
            .unwrap_or(false)
    }

    async fn stop_sandbox_on_idle(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let (delay, should_fail) = {
            let mut guard = self.state.lock().expect("fake provider mutex poisoned");
            guard.idle_stop_calls.push(id.0.clone());
            let fail = if guard.idle_stop_fail_remaining > 0 {
                guard.idle_stop_fail_remaining -= 1;
                true
            } else {
                false
            };
            (guard.idle_stop_delay, fail)
        };
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        if should_fail {
            return Err(ProviderError::Transport(
                "simulated transient idle-stop failure".to_string(),
            ));
        }
        self.stop_sandbox(id).await
    }
}

fn read_local_applied_lock_hash(state_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(state_dir.join("applied-lock-hash")).ok()?;
    let trimmed = raw.trim();
    (trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| trimmed.to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path)?;
            let _ = fs::remove_file(&dst_path);
            symlink(target, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

struct ChildStdioStream {
    io: tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    _drop_tx: tokio::sync::oneshot::Sender<()>,
}

impl tokio::io::AsyncRead for ChildStdioStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ChildStdioStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
