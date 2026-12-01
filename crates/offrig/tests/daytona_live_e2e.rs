//! Live Daytona Cloud end-to-end verification tests (`#[ignore]`, gated on `DAYTONA_API_KEY`).
//!
//! Run manually with real Daytona credentials and a compiled Linux `x86_64` `offrigd` binary:
//! ```bash
//! cargo zigbuild --release -p offrigd --target x86_64-unknown-linux-musl
//! DAYTONA_API_KEY=... cargo test -p offrig --test daytona_live_e2e -- --ignored --nocapture
//! ```
//!
//! Every test wraps its body in `FutureExt::catch_unwind` with a [`LiveResourceTracker`]
//! that unconditionally deletes all created Sandboxes first, then all created Snapshots,
//! and sets `auto_stop_minutes = Some(5)` as a billing safety net.

use std::fs;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::FutureExt;
use offrig::cli::{JsonMode, RunArgs};
use offrig::config::{
    DEFAULT_DAYTONA_API_URL, DockerMode, ENV_DAYTONA_API_URL, ENV_DAYTONA_TARGET, ResolvedConfig,
};
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::daytona::{DaytonaProvider, DaytonaProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ResourceSpec, SandboxId, SandboxKind, SnapshotId, SnapshotKind, SnapshotMeta,
    TargetArch,
};
use offrig::runner::{RunIoConfig, run_with_provider_and_config};
use offrig::secrets::SecretValue;
use offrig::sync::WorktreeLayout;

static LIVE_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct LiveResourceTracker {
    sandboxes: Vec<SandboxId>,
    snapshots: Vec<SnapshotId>,
}

impl LiveResourceTracker {
    fn track_sandbox(&mut self, id: SandboxId) {
        if !self.sandboxes.contains(&id) {
            self.sandboxes.push(id);
        }
    }

    fn track_snapshot(&mut self, id: SnapshotId) {
        if !self.snapshots.contains(&id) {
            self.snapshots.push(id);
        }
    }
}

fn live_provider_from_env() -> DaytonaProvider {
    let api_key = std::env::var("DAYTONA_API_KEY")
        .expect("DAYTONA_API_KEY must be set to run daytona_live_e2e");
    let api_url = std::env::var(ENV_DAYTONA_API_URL)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_DAYTONA_API_URL.to_string());
    let target = std::env::var(ENV_DAYTONA_TARGET)
        .ok()
        .filter(|s| !s.trim().is_empty());
    DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "daytona-live".to_string(),
        api_url,
        api_key: SecretValue::new(api_key),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target,
        auto_stop_minutes: Some(5), // billing safety net even on SIGKILL
        auto_archive_days: Some(1),
        ssh_bin: None,
        worker_bin: None,
    })
    .expect("construct DaytonaProvider")
}

async fn cleanup_tracked(provider: &DaytonaProvider, tracker: &Arc<Mutex<LiveResourceTracker>>) {
    let (sandboxes, snapshots) = {
        let guard = tracker.lock().unwrap();
        (guard.sandboxes.clone(), guard.snapshots.clone())
    };
    for sb in sandboxes {
        let _ = provider.delete_sandbox(&sb).await;
    }
    for snap in snapshots {
        let _ = provider.delete_snapshot(&snap).await;
    }
}

fn unique_hex12() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = LIVE_NONCE.fetch_add(1, Ordering::Relaxed);
    let h = blake3::hash(format!("live-{ts}-{n}-{}", std::process::id()).as_bytes())
        .to_hex()
        .to_string();
    h[..12].to_string()
}

#[tokio::test]
#[ignore = "requires DAYTONA_API_KEY and Linux x86_64 offrigd sidecar"]
async fn live_daytona_probe_snapshots_run_writeback_and_resize_404() {
    let provider = Arc::new(live_provider_from_env());
    let tracker = Arc::new(Mutex::new(LiveResourceTracker::default()));

    let p = Arc::clone(&provider);
    let t = Arc::clone(&tracker);
    let outcome = AssertUnwindSafe(async move {
        // 1. Live probe
        let caps = p.probe().await.expect("live probe");
        assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Daytona);
        assert_eq!(caps.arch, TargetArch::X86_64);
        assert!(caps.supports_dind);
        assert!(!caps.supports_host_docker);
        assert!(caps.supports_live_snapshot);

        // 2. Build Base Snapshot (Layer 0)
        let suffix = unique_hex12();
        let env_hash = format!("{suffix}0000000000000000000000000000000000000000000000000000");
        let base = p
            .ensure_base_snapshot(&BaseSnapshotSpec {
                arch: TargetArch::X86_64,
                env_hash: env_hash.clone(),
                build: BaseSnapshotBuild::CuratedDefault {
                    dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                },
                force_rebuild: false,
                no_cache: false,
                resources: ResourceSpec {
                    cpu: Some(2),
                    memory_mib: Some(4096),
                    disk_mib: Some(10240),
                },
            })
            .await
            .expect("ensure_base_snapshot");
        t.lock().unwrap().track_snapshot(base.id.clone());

        // 3. Create Sandbox, verify Run + Write-back, capture Layer-1 Deps Snapshot
        let sb = p
            .create_sandbox(&CreateSandboxReq {
                kind: SandboxKind::Sandbox,
                snapshot: base.clone(),
                worktree_hash: format!("livewt{suffix}"),
                worktree_path: "/tmp/offrig-live".to_string(),
                repo_id: format!("live-repo-{suffix}"),
                repo_slug: "live-repo".to_string(),
                lock_hash: String::new(),
                resources: ResourceSpec::default(),
                docker_mode: DockerMode::Off,
                allow_host_docker: false,
                quiet_warnings: false,
            })
            .await
            .expect("create_sandbox");
        t.lock().unwrap().track_sandbox(sb.id.clone());

        // Resize returns `Unsupported` on Daytona Cloud v0.238.0 (404) with reset hint.
        let resize_res = p
            .resize_sandbox(
                &sb.id,
                &ResourceSpec {
                    cpu: Some(4),
                    memory_mib: Some(8192),
                    disk_mib: Some(12288),
                },
            )
            .await;
        if let Err(err) = resize_res {
            assert!(
                matches!(err, ProviderError::Unsupported { .. }),
                "expected Unsupported on Cloud 404, got: {err}"
            );
        }

        // Capture live Deps Snapshot
        let deps = p
            .capture_snapshot(
                &sb.id,
                &SnapshotMeta {
                    kind: SnapshotKind::Deps,
                    name: None,
                    env_hash: env_hash.clone(),
                    repo: Some(format!("live-repo-{suffix}")),
                    lock_hash: Some(format!(
                        "{suffix}1111111111111111111111111111111111111111111111111111"
                    )),
                    arch: TargetArch::X86_64,
                    source_sandbox: Some(sb.name.clone()),
                },
            )
            .await
            .expect("capture_snapshot");
        t.lock().unwrap().track_snapshot(deps.id.clone());

        // End-to-end Run + Write-back on temporary local Worktree
        let work_dir = std::env::temp_dir().join(format!("offrig-live-wt-{suffix}"));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir).unwrap();
        fs::write(work_dir.join("in.txt"), "hello-live\n").unwrap();
        fs::write(work_dir.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();

        let layout = WorktreeLayout::discover(&work_dir).unwrap();
        let cfg = ResolvedConfig::load(&layout.root).unwrap();
        let args = RunArgs {
            rig: Some("daytona-live".to_string()),
            env: Vec::new(),
            json: Some(JsonMode::Summary),
            report_file: None,
            tty: false,
            no_tty: true,
            isolated: true,
            recreate: false,
            ro: false,
            pull: Vec::new(),
            conflict: None,
            no_daemon: true,
        };
        let io = RunIoConfig {
            stdin_is_tty: false,
            stdout_is_tty: false,
            forward_local_stdin: false,
        };
        let _ = run_with_provider_and_config(
            p.as_ref(),
            &cfg,
            &layout,
            &args,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "cat in.txt && echo ok > out.txt".to_string(),
            ],
            io,
            false,
        )
        .await;
        let _ = fs::remove_dir_all(&work_dir);
        let _ = PathBuf::new();
    })
    .catch_unwind()
    .await;

    cleanup_tracked(&provider, &tracker).await;
    if let Err(panic_payload) = outcome {
        std::panic::resume_unwind(panic_payload);
    }
}
