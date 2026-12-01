//! Live `boat.dev` end-to-end verification tests (`#[ignore]`, gated on `BOAT_API_KEY`).
//!
//! Run manually with a funded `boat.dev` account (`canStart == true`) and a compiled Linux
//! `x86_64` `offrigd` binary:
//! ```bash
//! cargo zigbuild --release -p offrigd --target x86_64-unknown-linux-musl
//! BOAT_API_KEY=... cargo test -p offrig --test boat_live_e2e -- --ignored --nocapture
//! ```
//!
//! Every test wraps its body in `FutureExt::catch_unwind` with a [`LiveResourceTracker`]
//! that unconditionally deletes all created Sandboxes first, then all created Snapshots,
//! and configures `idle_minutes = Some(5)` (`ttlSeconds = 300`) as a billing safety net.

use std::fs;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::FutureExt;
use offrig::cli::{JsonMode, RunArgs};
use offrig::config::{
    BoatMachineType, DEFAULT_BOAT_API_URL, ENV_BOAT_API_URL, ENV_BOAT_ORG, ResolvedConfig,
    RigConfig, RigProviderConfig, SecretSource,
};
use offrig::provider::boat::{BoatProvider, BoatProviderConfig};
use offrig::provider::{
    ContainerRuntimeKind, Provider, ResourceSpec, SandboxFilter, SandboxId, SandboxState,
    SnapshotFilter, SnapshotId, SnapshotKind, SnapshotMeta, TargetArch, repo_id_matches,
};
use offrig::runner::{RunIoConfig, run_with_provider_and_config};
use offrig::secrets::SecretValue;
use offrig::sync::WorktreeLayout;

static LIVE_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct LiveResourceTracker {
    sandboxes: Vec<SandboxId>,
    snapshots: Vec<SnapshotId>,
    worktree_hashes: Vec<String>,
    env_hashes: Vec<String>,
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

    fn track_worktree_hash(&mut self, wt_hash: String) {
        if !self.worktree_hashes.contains(&wt_hash) {
            self.worktree_hashes.push(wt_hash);
        }
    }

    fn track_env_hash(&mut self, env_hash: String) {
        if !self.env_hashes.contains(&env_hash) {
            self.env_hashes.push(env_hash);
        }
    }
}

fn live_env_settings() -> (String, String, Option<String>) {
    let api_key =
        std::env::var("BOAT_API_KEY").expect("BOAT_API_KEY must be set to run boat_live_e2e");
    let api_url = std::env::var(ENV_BOAT_API_URL)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BOAT_API_URL.to_string());
    let org = std::env::var(ENV_BOAT_ORG)
        .ok()
        .filter(|s| !s.trim().is_empty());
    (api_key, api_url, org)
}

fn live_provider_from_env() -> BoatProvider {
    let (api_key, api_url, org) = live_env_settings();
    BoatProvider::new(BoatProviderConfig {
        rig_name: "boat-live".to_string(),
        api_url,
        api_key: SecretValue::new(api_key),
        api_key_descriptor: "env:BOAT_API_KEY".to_string(),
        org,
        machine_type: BoatMachineType::Small,
        idle_minutes: Some(5), // 300s billing safety net even on SIGKILL
        no_env: true,
        ssh_bin: None,
        ssh_keygen_bin: None,
        worker_bin: None,
        lease_refresh_override: None,
    })
    .expect("construct BoatProvider")
}

fn attach_live_rig(cfg: &mut ResolvedConfig, api_url: String, org: Option<String>) {
    cfg.rigs.insert(
        "boat-live".to_string(),
        RigConfig {
            name: "boat-live".to_string(),
            provider: RigProviderConfig::Boat {
                api_key: Some(SecretSource::Env {
                    var: "BOAT_API_KEY".to_string(),
                }),
                api_url: Some(api_url),
                org,
                machine_type: Some(BoatMachineType::Small),
                no_env: true,
            },
            allow_host_docker: false,
            idle_minutes: Some(5),
            hold_cap_minutes: None,
        },
    );
}

async fn cleanup_tracked(provider: &BoatProvider, tracker: &Arc<Mutex<LiveResourceTracker>>) {
    let (mut sandboxes, mut snapshots, worktree_hashes, env_hashes) = {
        let guard = tracker.lock().unwrap();
        (
            guard.sandboxes.clone(),
            guard.snapshots.clone(),
            guard.worktree_hashes.clone(),
            guard.env_hashes.clone(),
        )
    };
    for wt_hash in &worktree_hashes {
        if let Ok(found) = provider
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(wt_hash.clone()),
                include_ephemeral: true,
                ..Default::default()
            })
            .await
        {
            for sb in found {
                if !sandboxes.contains(&sb.id) {
                    sandboxes.push(sb.id);
                }
            }
        }
    }
    for env_hash in &env_hashes {
        if let Ok(found) = provider
            .list_snapshots(&SnapshotFilter {
                env_hash: Some(env_hash.clone()),
                ..Default::default()
            })
            .await
        {
            for snap in found {
                if !snapshots.contains(&snap.id) {
                    snapshots.push(snap.id);
                }
            }
        }
    }
    // Delete Sandboxes first, then Saved Snapshots.
    for id in sandboxes {
        let _ = provider.delete_sandbox(&id).await;
    }
    for id in snapshots {
        let _ = provider.delete_snapshot(&id).await;
    }
}

fn unique_tag(prefix: &str) -> String {
    let n = LIVE_NONCE.fetch_add(1, Ordering::Relaxed);
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{prefix}-{secs}-{n}")
}

#[tokio::test]
#[ignore = "requires live BOAT_API_KEY"]
async fn live_boat_probe_and_diagnostics() {
    let provider = live_provider_from_env();
    let caps = provider.probe().await.expect("probe boat.dev /limits");
    assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Boat);
    assert_eq!(caps.arch, TargetArch::X86_64);
    assert!(caps.supports_dind);
    assert!(!caps.supports_host_docker);
    assert!(caps.supports_resize);
    assert!(caps.supports_live_snapshot);

    let diag = provider
        .diagnose_account()
        .await
        .expect("diagnose boat.dev account");
    eprintln!(
        "boat live probe: canStart={} tiers=[{}] zeroDataRetention={:?}",
        diag.can_start,
        diag.available_tiers_summary(),
        diag.zero_data_retention
    );
}

#[tokio::test]
#[ignore = "requires funded live BOAT_API_KEY and Linux x86_64 offrigd"]
async fn live_boat_end_to_end_run_writeback_snapshot_resize_and_lease() {
    let (_, api_url, org) = live_env_settings();
    let provider = live_provider_from_env();
    let tracker = Arc::new(Mutex::new(LiveResourceTracker::default()));

    let outcome = AssertUnwindSafe(async {
        let tag = unique_tag("e2e");
        let work_dir = std::env::temp_dir().join(format!("offrig-boat-live-{tag}"));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir).unwrap();
        fs::write(work_dir.join("hello.txt"), "from-local\n").unwrap();

        let layout = WorktreeLayout::discover(&work_dir).unwrap();
        tracker
            .lock()
            .unwrap()
            .track_worktree_hash(layout.worktree_hash.clone());

        let mut cfg = ResolvedConfig::default();
        attach_live_rig(&mut cfg, api_url, org);
        cfg.default_rig = Some("boat-live".to_string());
        cfg.deps.enabled = false;
        cfg.resources.idle_minutes = Some(5);

        let args = RunArgs {
            rig: Some("boat-live".to_string()),
            env: Vec::new(),
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: Vec::new(),
            no_ports: true,
            json: Some(JsonMode::Summary),
            report_file: None,
            tty: false,
            no_tty: true,
            isolated: false,
            recreate: false,
            ro: false,
            pull: Vec::new(),
            conflict: None,
            no_daemon: true,
        };

        let out = run_with_provider_and_config(
            &provider,
            &cfg,
            &layout,
            &args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "cat hello.txt && printf 'from-boat\\n' > boat_out.txt".to_string(),
            ],
            RunIoConfig {
                stdin_is_tty: false,
                stdout_is_tty: false,
                forward_local_stdin: false,
            },
            false,
        )
        .await
        .expect("live boat run");
        assert_eq!(out.exit_code, 0, "stderr={:?}", out.report.stderr);
        assert!(
            out.report
                .stdout
                .as_deref()
                .is_some_and(|s| s.contains("from-local")),
            "stdout={:?}",
            out.report.stdout
        );
        assert_eq!(
            fs::read_to_string(work_dir.join("boat_out.txt")).unwrap(),
            "from-boat\n"
        );

        let sbs = provider
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(layout.worktree_hash.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(sbs.len(), 1);
        let sb = &sbs[0];
        tracker.lock().unwrap().track_sandbox(sb.id.clone());
        tracker.lock().unwrap().track_env_hash(sb.env_hash.clone());

        // Lease refresh succeeds against running VM.
        provider
            .refresh_lease(&sb.id)
            .await
            .expect("refresh_lease PATCH /sandboxes/{id}");

        // Capture a Saved Snapshot and verify repo_id_matches inventory.
        let saved_ref = provider
            .capture_snapshot(
                &sb.id,
                &SnapshotMeta {
                    kind: SnapshotKind::Saved,
                    name: Some("live-checkpoint".to_string()),
                    env_hash: sb.env_hash.clone(),
                    repo: Some(layout.repo_id.clone()),
                    lock_hash: None,
                    arch: TargetArch::X86_64,
                    source_sandbox: Some(sb.id.0.clone()),
                },
            )
            .await
            .expect("capture Saved Snapshot");
        tracker.lock().unwrap().track_snapshot(saved_ref.id.clone());

        let snaps = provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Saved),
                repo: Some(layout.repo_id.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            snaps.iter().any(|s| {
                s.id == saved_ref.id
                    && s.repo
                        .as_deref()
                        .is_some_and(|r| repo_id_matches(r, &layout.repo_id))
            }),
            "expected saved snapshot in inventory: {snaps:?}"
        );

        // Resize small -> default via stop + resume.
        let resized = provider
            .resize_sandbox(
                &sb.id,
                &ResourceSpec {
                    cpu: Some(4),
                    memory_mib: Some(8192),
                    disk_mib: None,
                },
            )
            .await
            .expect("resize_sandbox small -> default");
        assert_eq!(resized.state, SandboxState::Running);
        assert_eq!(resized.resources.cpu, Some(4));

        // Stop & resume cycle.
        provider.stop_sandbox(&sb.id).await.expect("stop_sandbox");
        provider.start_sandbox(&sb.id).await.expect("start_sandbox");

        let _ = fs::remove_dir_all(&work_dir);
    })
    .catch_unwind()
    .await;

    cleanup_tracked(&provider, &tracker).await;
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}
