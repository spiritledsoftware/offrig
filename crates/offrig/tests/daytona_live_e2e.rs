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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::FutureExt;
use offrig::cli::{JsonMode, RunArgs};
use offrig::config::{
    DEFAULT_DAYTONA_API_URL, DockerMode, ENV_DAYTONA_API_URL, ENV_DAYTONA_TARGET, ResolvedConfig,
    RigConfig, RigProviderConfig, SecretSource,
};
use offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE;
use offrig::provider::daytona::{DaytonaProvider, DaytonaProviderConfig};
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider,
    ProviderError, ResourceSpec, SandboxFilter, SandboxId, SandboxKind, SandboxState,
    SnapshotFilter, SnapshotId, SnapshotKind, SnapshotMeta, TargetArch,
};
use offrig::runner::{RunIoConfig, run_with_provider_and_config};
use offrig::secrets::SecretValue;
use offrig::snapshot::plan_base_snapshot;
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
    let api_key = std::env::var("DAYTONA_API_KEY")
        .expect("DAYTONA_API_KEY must be set to run daytona_live_e2e");
    let api_url = std::env::var(ENV_DAYTONA_API_URL)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_DAYTONA_API_URL.to_string());
    let target = std::env::var(ENV_DAYTONA_TARGET)
        .ok()
        .filter(|s| !s.trim().is_empty());
    (api_key, api_url, target)
}

fn live_provider_from_env() -> DaytonaProvider {
    let (api_key, api_url, target) = live_env_settings();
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

fn attach_live_rig(cfg: &mut ResolvedConfig, api_url: String, target: Option<String>) {
    cfg.rigs.insert(
        "daytona-live".to_string(),
        RigConfig {
            name: "daytona-live".to_string(),
            provider: RigProviderConfig::Daytona {
                api_key: Some(SecretSource::Env {
                    var: "DAYTONA_API_KEY".to_string(),
                }),
                api_url: Some(api_url),
                target,
                auto_stop_minutes: Some(5),
                auto_archive_days: Some(1),
            },
            allow_host_docker: false,
            idle_minutes: Some(5),
            hold_cap_minutes: None,
        },
    );
}

async fn cleanup_tracked(provider: &DaytonaProvider, tracker: &Arc<Mutex<LiveResourceTracker>>) {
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
async fn live_daytona_probe_snapshots_run_writeback_archive_and_resize_404() {
    let (api_key, api_url, target) = live_env_settings();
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

        // 2. Build Base Snapshot (Layer 0) — pre-register env_hash & worktree_hash so even
        //    a mid-poll timeout or error still cleans up all remote resources.
        let suffix = unique_hex12();
        let env_hash = format!("{suffix}0000000000000000000000000000000000000000000000000000");
        let live_wt_hash = format!("livewt{suffix}");
        {
            let mut g = t.lock().unwrap();
            g.track_env_hash(env_hash.clone());
            g.track_worktree_hash(live_wt_hash.clone());
        }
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

        // 3. Create Sandbox, verify resize 404 -> Unsupported, capture Deps & Saved Snapshots
        let sb = p
            .create_sandbox(&CreateSandboxReq {
                kind: SandboxKind::Sandbox,
                snapshot: base.clone(),
                worktree_hash: live_wt_hash.clone(),
                worktree_path: "/tmp/offrig-live".to_string(),
                repo_id: format!("live-repo-{suffix}"),
                repo_slug: "live-repo".to_string(),
                lock_hash: String::new(),
                resources: ResourceSpec::default(),
                docker_mode: DockerMode::Off,
                allow_host_docker: false,
                quiet_warnings: false,
                runtime_policy: None,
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

        // Capture Layer-1 Deps Snapshot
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
            .expect("capture Deps Snapshot");
        t.lock().unwrap().track_snapshot(deps.id.clone());

        // Capture Layer-2 Saved Snapshot and confirm it lists back as `SnapshotKind::Saved`
        let saved_name = format!("live-saved-{suffix}");
        let saved = p
            .capture_snapshot(
                &sb.id,
                &SnapshotMeta {
                    kind: SnapshotKind::Saved,
                    name: Some(saved_name.clone()),
                    env_hash: env_hash.clone(),
                    repo: Some(format!("live-repo-{suffix}")),
                    lock_hash: None,
                    arch: TargetArch::X86_64,
                    source_sandbox: Some(sb.name.clone()),
                },
            )
            .await
            .expect("capture Saved Snapshot");
        t.lock().unwrap().track_snapshot(saved.id.clone());
        let listed_saved = p
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Saved),
                ..Default::default()
            })
            .await
            .expect("list Saved Snapshots");
        assert!(
            listed_saved
                .iter()
                .any(|s| s.id == saved.id && s.name.as_deref() == Some(saved_name.as_str())),
            "expected Saved Snapshot `{saved_name}` in list"
        );

        // 4. Stop -> verify immediate `SandboxState::Stopped` -> Archive -> verify `SandboxState::Archived` -> transparent unarchive via `start_sandbox`
        p.stop_sandbox(&sb.id).await.expect("stop_sandbox");
        let stopped = p
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(format!("livewt{suffix}")),
                ..Default::default()
            })
            .await
            .expect("list_sandboxes immediately after stop_sandbox");
        assert!(
            stopped
                .iter()
                .any(|s| s.id == sb.id && s.state == SandboxState::Stopped),
            "Sandbox should report Stopped immediately after stop_sandbox without sleep"
        );
        let http = offrig::provider::http_client_builder()
            .build()
            .expect("build HTTP client");
        let archive_url = format!(
            "{}/sandbox/{}/archive",
            api_url.trim_end_matches('/'),
            sb.id.0
        );
        let arch_resp = http
            .post(&archive_url)
            .bearer_auth(&api_key)
            .send()
            .await
            .expect("POST /sandbox/{id}/archive");
        assert!(
            arch_resp.status().is_success(),
            "archive failed with HTTP {}",
            arch_resp.status()
        );
        let mut saw_archived = false;
        for _ in 0..30 {
            let sbs = p
                .list_sandboxes(&SandboxFilter {
                    worktree_hash: Some(format!("livewt{suffix}")),
                    ..Default::default()
                })
                .await
                .expect("list_sandboxes polling archived");
            if sbs
                .iter()
                .any(|s| s.id == sb.id && s.state == SandboxState::Archived)
            {
                saw_archived = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        assert!(saw_archived, "Sandbox never reached Archived state");
        p.start_sandbox(&sb.id)
            .await
            .expect("transparent unarchive via start_sandbox");
        let woke = p
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(format!("livewt{suffix}")),
                ..Default::default()
            })
            .await
            .expect("list_sandboxes after unarchive");
        assert!(
            woke.iter()
                .any(|s| s.id == sb.id && s.state == SandboxState::Running),
            "Sandbox should be Running after unarchive"
        );

        // 5. End-to-end persistent Sandbox Run + Write-back on temporary local Worktree
        let work_dir = std::env::temp_dir().join(format!("offrig-live-wt-{suffix}"));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir).unwrap();
        fs::write(work_dir.join("in.txt"), "hello-live\n").unwrap();
        fs::write(work_dir.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();

        let layout = WorktreeLayout::discover(&work_dir).unwrap();
        let mut cfg = ResolvedConfig::load(&layout.root).unwrap();
        attach_live_rig(&mut cfg, api_url.clone(), target.clone());
        // Track worktree and Base Snapshot env_hash BEFORE running so even a panic/error cleans up.
        t.lock()
            .unwrap()
            .track_worktree_hash(layout.worktree_hash.clone());
        if let Ok(plan) = plan_base_snapshot(&layout.root, &cfg, TargetArch::X86_64, false, false) {
            t.lock().unwrap().track_env_hash(plan.env_hash);
        }
        let args = RunArgs {
            rig: Some("daytona-live".to_string()),
            env: Vec::new(),
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: Vec::new(),
            no_ports: false,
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
        let io = RunIoConfig {
            stdin_is_tty: false,
            stdout_is_tty: false,
            forward_local_stdin: false,
        };
        let run_res = run_with_provider_and_config(
            p.as_ref(),
            &cfg,
            &layout,
            &args,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "cat in.txt && echo ok-from-daytona > out.txt".to_string(),
            ],
            io,
            false,
        )
        .await
        .expect("live persistent Run + Write-back");
        // Track persistent Sandbox and any Base Snapshot created by the Run for cleanup.
        if let Ok(run_sbs) = p
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(layout.worktree_hash.clone()),
                include_ephemeral: true,
                ..Default::default()
            })
            .await
        {
            for rsb in run_sbs {
                t.lock().unwrap().track_sandbox(rsb.id);
            }
        }
        assert_eq!(run_res.exit_code, 0);
        assert_eq!(
            fs::read_to_string(work_dir.join("out.txt")).unwrap(),
            "ok-from-daytona\n"
        );
        let _ = fs::remove_dir_all(&work_dir);
    })
    .catch_unwind()
    .await;

    cleanup_tracked(&provider, &tracker).await;
    if let Err(panic_payload) = outcome {
        std::panic::resume_unwind(panic_payload);
    }
}

#[tokio::test]
#[ignore = "requires DAYTONA_API_KEY and Linux x86_64 offrigd sidecar"]
async fn live_daytona_dind_smoke() {
    let (_, api_url, target) = live_env_settings();
    let provider = Arc::new(live_provider_from_env());
    let tracker = Arc::new(Mutex::new(LiveResourceTracker::default()));

    let p = Arc::clone(&provider);
    let t = Arc::clone(&tracker);
    let outcome = AssertUnwindSafe(async move {
        let suffix = unique_hex12();
        let work_dir = std::env::temp_dir().join(format!("offrig-live-dind-{suffix}"));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir).unwrap();
        fs::write(
            work_dir.join("offrig.toml"),
            "[deps]\nenabled = false\n[run]\ndocker = \"dind\"\n",
        )
        .unwrap();

        let layout = WorktreeLayout::discover(&work_dir).unwrap();
        let mut cfg = ResolvedConfig::load(&layout.root).unwrap();
        attach_live_rig(&mut cfg, api_url, target);
        // Track worktree and DinD Base Snapshot env_hash BEFORE running so even a panic/error cleans up.
        t.lock()
            .unwrap()
            .track_worktree_hash(layout.worktree_hash.clone());
        if let Ok(plan) = plan_base_snapshot(&layout.root, &cfg, TargetArch::X86_64, false, false) {
            t.lock().unwrap().track_env_hash(plan.env_hash);
        }
        let args = RunArgs {
            rig: Some("daytona-live".to_string()),
            env: Vec::new(),
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: Vec::new(),
            no_ports: false,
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

        // Exercises Layer-0 DinD Base Snapshot build, lazy `offrigd` upload, lazy `sudo
        // offrigd supervisor --dind` + `wait-ready`, and live `dockerd` inside Daytona!
        let res = run_with_provider_and_config(
            p.as_ref(),
            &cfg,
            &layout,
            &args,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "docker info --format '{{.ServerVersion}}'".to_string(),
            ],
            io,
            false,
        )
        .await
        .expect("live Daytona DinD smoke run");

        if let Ok(sbs) = p
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(layout.worktree_hash.clone()),
                include_ephemeral: true,
                ..Default::default()
            })
            .await
        {
            for sb in sbs {
                t.lock().unwrap().track_sandbox(sb.id);
            }
        }

        assert_eq!(res.exit_code, 0);
        let out = res.report.stdout.as_deref().unwrap_or("").trim();
        assert!(!out.is_empty(), "expected non-empty docker ServerVersion");
        let _ = fs::remove_dir_all(&work_dir);
    })
    .catch_unwind()
    .await;

    cleanup_tracked(&provider, &tracker).await;
    if let Err(panic_payload) = outcome {
        std::panic::resume_unwind(panic_payload);
    }
}
