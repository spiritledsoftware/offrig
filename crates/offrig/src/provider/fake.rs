use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::process::Command;

use crate::provider::base_image::base_snapshot_tag;
use crate::provider::{
    BaseSnapshotSpec, BoxedStream, CreateSandboxReq, Provider, ProviderError, ResourceSpec,
    RigCapabilities, SandboxFilter, SandboxId, SandboxInfo, SandboxState, SnapshotFilter,
    SnapshotId, SnapshotInfo, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
};

#[derive(Debug, Default)]
struct FakeState {
    snapshots: BTreeMap<String, SnapshotInfo>,
    sandboxes: BTreeMap<String, FakeSandbox>,
    next_id: u64,
}

#[derive(Debug, Clone)]
struct FakeSandbox {
    info: SandboxInfo,
    workspace_dir: PathBuf,
    state_dir: PathBuf,
}

/// In-memory `Provider` adapter backed by a local `offrigd` subprocess and temp
/// directories, enabling full client-to-Worker E2E tests without Docker.
pub struct FakeProvider {
    arch: TargetArch,
    worker_bin: PathBuf,
    root_dir: PathBuf,
    state: Arc<Mutex<FakeState>>,
}

impl FakeProvider {
    pub fn new(worker_bin: PathBuf, root_dir: PathBuf) -> Self {
        let arch = TargetArch::parse(std::env::consts::ARCH).unwrap_or(TargetArch::X86_64);
        Self {
            arch,
            worker_bin,
            root_dir,
            state: Arc::new(Mutex::new(FakeState::default())),
        }
    }

    pub fn workspace_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.sandboxes.get(&id.0).map(|sb| sb.workspace_dir.clone()))
    }
}

#[async_trait]
impl Provider for FakeProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        Ok(RigCapabilities {
            arch: self.arch,
            supports_dind: false,
            supports_host_docker: false,
            supports_resize: false,
            supports_live_snapshot: false,
            max_cpu: None,
            max_memory_mib: None,
        })
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let tag = base_snapshot_tag(spec.arch, &spec.env_hash);
        if let Some(existing) = guard
            .snapshots
            .values()
            .find(|s| s.kind == SnapshotKind::Base && s.env_hash == spec.env_hash)
        {
            return Ok(SnapshotRef {
                id: existing.id.clone(),
                tag: existing.tag.clone(),
                env_hash: existing.env_hash.clone(),
                arch: spec.arch,
            });
        }
        guard.next_id += 1;
        let id = SnapshotId(format!("fake-snap-{}", guard.next_id));
        guard.snapshots.insert(
            id.0.clone(),
            SnapshotInfo {
                id: id.clone(),
                tag: tag.clone(),
                kind: SnapshotKind::Base,
                env_hash: spec.env_hash.clone(),
                arch: Some(spec.arch),
                created_at: None,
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
        _sandbox_id: &SandboxId,
        _meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        Err(ProviderError::Unsupported {
            provider: "fake",
            operation: "capture_snapshot (M2)",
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
            .filter(|s| filter.kind.is_none_or(|k| s.kind == k))
            .filter(|s| filter.env_hash.as_deref().is_none_or(|h| s.env_hash == h))
            .filter(|s| filter.arch.is_none_or(|a| s.arch == Some(a)))
            .cloned()
            .collect())
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        guard
            .snapshots
            .remove(&id.0)
            .ok_or_else(|| ProviderError::SnapshotNotFound(id.0.clone()))?;
        Ok(())
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        guard.next_id += 1;
        let id_str = format!("fake-sb-{}", guard.next_id);
        let short = &req.worktree_hash[..req.worktree_hash.len().min(12)];
        let name = format!("offrig-{}-{short}", req.repo_slug);
        let base_dir = self.root_dir.join(&id_str);
        let workspace_dir = base_dir.join("workspace");
        let state_dir = base_dir.join("state");
        std::fs::create_dir_all(&workspace_dir)
            .map_err(|err| ProviderError::Other(err.to_string()))?;
        std::fs::create_dir_all(&state_dir).map_err(|err| ProviderError::Other(err.to_string()))?;

        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".to_string(), "true".to_string());
        labels.insert("dev.offrig.kind".to_string(), "sandbox".to_string());
        labels.insert("dev.offrig.worktree".to_string(), req.worktree_hash.clone());
        labels.insert(
            "dev.offrig.worktree_path".to_string(),
            req.worktree_path.clone(),
        );
        labels.insert("dev.offrig.repo".to_string(), req.repo_slug.clone());
        labels.insert(
            "dev.offrig.env_hash".to_string(),
            req.snapshot.env_hash.clone(),
        );

        let info = SandboxInfo {
            id: SandboxId(id_str.clone()),
            name,
            state: SandboxState::Created,
            env_hash: req.snapshot.env_hash.clone(),
            worktree_hash: req.worktree_hash.clone(),
            arch: Some(req.snapshot.arch),
            labels,
        };

        guard.sandboxes.insert(
            id_str,
            FakeSandbox {
                info: info.clone(),
                workspace_dir,
                state_dir,
            },
        );
        Ok(info)
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let sb = guard
            .sandboxes
            .get_mut(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        sb.info.state = SandboxState::Running;
        Ok(())
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let sb = guard
            .sandboxes
            .get_mut(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        sb.info.state = SandboxState::Stopped;
        Ok(())
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        let mut guard = self.state.lock().expect("fake provider mutex poisoned");
        let sb = guard
            .sandboxes
            .remove(&id.0)
            .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
        let _ = std::fs::remove_dir_all(sb.workspace_dir.parent().unwrap_or(&sb.workspace_dir));
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        _id: &SandboxId,
        _resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        Err(ProviderError::Unsupported {
            provider: "fake",
            operation: "resize_sandbox (M2)",
        })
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
                filter
                    .worktree_hash
                    .as_deref()
                    .is_none_or(|h| sb.info.worktree_hash == h)
            })
            .filter(|sb| {
                filter.repo_slug.as_deref().is_none_or(|r| {
                    sb.info.labels.get("dev.offrig.repo").map(String::as_str) == Some(r)
                })
            })
            .map(|sb| sb.info.clone())
            .collect())
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let (workspace_dir, state_dir) = {
            let guard = self.state.lock().expect("fake provider mutex poisoned");
            let sb = guard
                .sandboxes
                .get(&id.0)
                .ok_or_else(|| ProviderError::SandboxNotFound(id.0.clone()))?;
            (sb.workspace_dir.clone(), sb.state_dir.clone())
        };

        let mut child = Command::new(&self.worker_bin)
            .args([
                "worker",
                "--workspace",
                workspace_dir.to_str().unwrap_or("/workspace"),
                "--state-dir",
                state_dir.to_str().unwrap_or("/tmp/offrig-state"),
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
        Ok(Box::pin(ChildStdioStream {
            io: tokio::io::join(stdout, stdin),
            _child: child,
        }))
    }
}

struct ChildStdioStream {
    io: tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    _child: tokio::process::Child,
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
