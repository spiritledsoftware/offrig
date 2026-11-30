//! Real-Docker E2E tests for M1 (`SPI-1470`) and M2 (`SPI-1471`).
//!
//! Marked `#[ignore]` so default `cargo test --workspace` stays green on hosts
//! without Docker (such as macOS GitHub Actions runners). Run locally or in CI with:
//! `OFFRIG_WORKER_BIN=target/<arch>-unknown-linux-musl/release/offrigd \
//!  cargo test --locked -p offrig --test docker_e2e -- --ignored --test-threads=1`

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig::cli::{JsonMode, RunArgs, SandboxCommand, SnapBuildTarget, SnapCommand};
use offrig::commands::{run_sandbox_with_config, run_snap_with_config};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig};
use offrig::provider::docker::{DockerProvider, LocalDockerTransport};
use offrig::provider::{
    DockerTransport, Provider, SandboxFilter, SandboxId, SnapshotFilter, SnapshotId, SnapshotKind,
};
use offrig::runner::{RunIoConfig, run_with_provider, run_with_provider_and_config};
use offrig::sync::WorktreeLayout;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrig-docker-e2e-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn json_run_args() -> RunArgs {
    RunArgs {
        rig: Some("local".to_string()),
        env: Vec::new(),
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
    }
}

fn load_isolated_config(worktree_root: &Path) -> ResolvedConfig {
    ResolvedConfig::load_with_env(worktree_root, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap()
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_local_rig_end_to_end_m1() {
    let tmp = TempDir::new("m1");
    let repo = tmp.path().join("demo-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".github")).unwrap();
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join(".gitignore"), "ignored.tmp\n").unwrap();
    fs::write(repo.join("ignored.tmp"), b"skip").unwrap();
    fs::write(repo.join(".github/note.txt"), b"dotfile").unwrap();
    fs::write(repo.join("sub/hello.txt"), b"hello-docker").unwrap();
    symlink("hello.txt", repo.join("sub/link.txt")).unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let provider = DockerProvider::new(transport).unwrap();
    let caps = provider.probe().await.unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();

    // Track created Sandbox so we always clean up at the end.
    let mut created_sandbox: Option<SandboxId> = None;

    let result: Result<(), String> = async {
        // 1. First Run builds/reuses curated Base Snapshot, creates persistent Sandbox,
        //    injects offrigd pre-start, runs PID 1 `offrigd supervisor`, syncs source,
        //    and executes as non-root `ubuntu` (UID 1000) with passwordless sudo & mise.
        let report_path = tmp.path().join("report.json");
        let mut args = json_run_args();
        args.report_file = Some(report_path.clone());
        args.env = vec!["OFFRIG_TEST_VAR=hello".to_string()];

        let r1 = run_with_provider(
            &provider,
            &args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                concat!(
                    "echo UID=$(id -u); ",
                    "echo USER=$(id -un); ",
                    "echo PID1=$(tr '\\0' ' ' < /proc/1/cmdline); ",
                    "echo IN_SB=$OFFRIG_IN_SANDBOX; ",
                    "echo MISE_TRUST=$MISE_TRUSTED_CONFIG_PATHS; ",
                    "echo ENV=$OFFRIG_TEST_VAR; ",
                    "echo CWD=$(pwd); ",
                    "echo FILE=$(cat hello.txt); ",
                    "echo LINK=$(cat link.txt); ",
                    "echo DOT=$(cat ../.github/note.txt); ",
                    "sudo -n true && echo SUDO=ok; ",
                    "mise --version >/dev/null && echo MISE=ok; ",
                    "mkdir -p /workspace/node_modules/pkg && echo keep > /workspace/node_modules/pkg/a.js"
                )
                .to_string(),
            ],
            &repo.join("sub"),
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 1 failed: {e}"))?;

        let sandboxes = provider
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(layout.worktree_hash.clone()),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?;
        if let Some(sb) = sandboxes.first() {
            created_sandbox = Some(sb.id.clone());
            assert_eq!(sb.arch, Some(caps.arch));
        }

        assert_eq!(r1.exit_code, 0, "stderr={:?}", r1.report.stderr);
        let out1 = r1.report.stdout.as_deref().unwrap_or("");
        assert!(out1.contains("UID=1000"), "out1={out1}");
        assert!(out1.contains("USER=ubuntu"), "out1={out1}");
        assert!(out1.contains("offrigd supervisor"), "out1={out1}");
        assert!(out1.contains("IN_SB=1"), "out1={out1}");
        assert!(out1.contains("MISE_TRUST=/workspace"), "out1={out1}");
        assert!(out1.contains("ENV=hello"), "out1={out1}");
        assert!(out1.contains("CWD=/workspace/sub"), "out1={out1}");
        assert!(out1.contains("FILE=hello-docker"), "out1={out1}");
        assert!(out1.contains("LINK=hello-docker"), "out1={out1}");
        assert!(out1.contains("DOT=dotfile"), "out1={out1}");
        assert!(out1.contains("SUDO=ok"), "out1={out1}");
        assert!(out1.contains("MISE=ok"), "out1={out1}");

        // Verify --report-file wrote schema_version 1 without stdout/stderr.
        let report_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(report_val["schema_version"], 1);
        assert!(report_val.get("stdout").is_none());

        // 2. Second Run reuses persistent Sandbox and hits 1-RTT fast-path!
        let r2 = run_with_provider(
            &provider,
            &json_run_args(),
            &["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 2 failed: {e}"))?;
        assert_eq!(r2.exit_code, 7);
        assert!(r2.report.sync.as_ref().unwrap().fast_path);
        assert_eq!(r2.report.sync.as_ref().unwrap().files_uploaded, 0);

        // 3. Delete local file and confirm remote deletion protects /workspace/node_modules.
        fs::remove_file(repo.join("sub/hello.txt")).unwrap();
        let r3 = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test ! -e /workspace/sub/hello.txt && cat /workspace/node_modules/pkg/a.js"
                    .to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 3 failed: {e}"))?;
        assert_eq!(r3.exit_code, 0);
        assert_eq!(r3.report.stdout.as_deref().unwrap().trim(), "keep");

        // 4. Atomic `offrigd` hot-upgrade while PID 1 `offrigd supervisor` is running.
        let r_mutate = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "sudo cp /usr/local/lib/offrig/offrigd /usr/local/lib/offrig/offrigd.alt && \
                 printf '\\0' | sudo tee -a /usr/local/lib/offrig/offrigd.alt >/dev/null && \
                 sudo chmod 0755 /usr/local/lib/offrig/offrigd.alt && \
                 sudo mv /usr/local/lib/offrig/offrigd.alt /usr/local/lib/offrig/offrigd"
                    .to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("hot-upgrade setup Run failed: {e}"))?;
        assert_eq!(r_mutate.exit_code, 0);

        let r_upgraded = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "echo UPGRADED=ok; tr '\\0' ' ' < /proc/1/cmdline".to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("hot-upgrade Run failed: {e}"))?;
        assert_eq!(r_upgraded.exit_code, 0);
        let out_up = r_upgraded.report.stdout.as_deref().unwrap_or("");
        assert!(out_up.contains("UPGRADED=ok"), "out_up={out_up}");
        assert!(out_up.contains("offrigd supervisor"), "out_up={out_up}");

        // 5. PTY mode inside Docker allocates a real TTY.
        let pty_args = RunArgs {
            rig: Some("local".to_string()),
            env: Vec::new(),
            json: None,
            report_file: None,
            tty: true,
            no_tty: false,
            isolated: false,
            recreate: false,
            ro: false,
            pull: Vec::new(),
            conflict: None,
            no_daemon: true,
        };
        let r4 = run_with_provider(
            &provider,
            &pty_args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test -t 0 && test -t 1".to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 4 (PTY) failed: {e}"))?;
        assert_eq!(r4.exit_code, 0);

        // 6. Missing command returns exit 127 + JSON error envelope.
        let r5 = run_with_provider(
            &provider,
            &json_run_args(),
            &["no-such-binary-offrig-docker-test".to_string()],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 5 failed: {e}"))?;
        assert_eq!(r5.exit_code, 127);
        assert_eq!(
            r5.report.error.as_ref().unwrap().code,
            "command_not_found"
        );

        Ok(())
    }
    .await;

    if let Some(sb_id) = created_sandbox {
        let _ = provider.delete_sandbox(&sb_id).await;
    }

    result.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_local_rig_end_to_end_m2() {
    let tmp = TempDir::new("m2");
    let wt1 = tmp.path().join("m2-wt1");
    let wt2 = tmp.path().join("m2-wt2");
    let custom_repo = tmp.path().join("m2-custom-df");

    fs::create_dir_all(wt1.join(".git/worktrees/wt2")).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    fs::write(wt1.join(".git/worktrees/wt2/commondir"), "../..\n").unwrap();
    fs::write(
        wt1.join(".git/config"),
        format!(
            "[remote \"origin\"]\n\turl = https://github.com/spiritledsoftware/offrig-m2-test-{}.git\n",
            std::process::id()
        ),
    )
    .unwrap();
    fs::write(
        wt2.join(".git"),
        format!("gitdir: {}\n", wt1.join(".git/worktrees/wt2").display()),
    )
    .unwrap();

    let repo_toml = r#"
[deps]
lockfiles = ["deps.lock"]
command = "mkdir -p /workspace/node_modules/pkg && cat /workspace/deps.lock > /workspace/node_modules/pkg/ver.txt"

[resources]
cpu = 1
memory_mib = 256
"#;
    for (dir, who) in [(&wt1, "wt1"), (&wt2, "wt2")] {
        fs::write(dir.join("offrig.toml"), repo_toml).unwrap();
        fs::write(dir.join("deps.lock"), b"m2-lock-v1\n").unwrap();
        fs::write(dir.join("who.txt"), who.as_bytes()).unwrap();
    }

    // Custom Dockerfile repo testing non-root USER preservation + .dockerignore.
    fs::create_dir_all(custom_repo.join(".git")).unwrap();
    fs::write(
        custom_repo.join("Dockerfile"),
        "FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b\n\
         COPY baked.txt /etc/baked.txt\n\
         USER 1000\n",
    )
    .unwrap();
    fs::write(custom_repo.join("baked.txt"), b"custom-df-ok\n").unwrap();
    fs::write(custom_repo.join(".dockerignore"), "ignored.secret\n").unwrap();
    fs::write(custom_repo.join("ignored.secret"), b"secret").unwrap();
    fs::write(
        custom_repo.join("offrig.toml"),
        "[env]\ndockerfile = \"Dockerfile\"\n[deps]\nenabled = false\n",
    )
    .unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let provider = DockerProvider::new(transport.clone()).unwrap();
    let l1 = WorktreeLayout::discover(&wt1).unwrap();
    let l2 = WorktreeLayout::discover(&wt2).unwrap();
    let lc = WorktreeLayout::discover(&custom_repo).unwrap();
    let cfg1 = load_isolated_config(&wt1);
    let cfg2 = load_isolated_config(&wt2);
    let cfgc = load_isolated_config(&custom_repo);
    let saved_name = format!("m2-e2e-save-{}", std::process::id());

    let mut cleanup_sandboxes: Vec<SandboxId> = Vec::new();
    let mut cleanup_snapshots: Vec<SnapshotId> = Vec::new();

    let result: Result<(), String> = async {
        // 1. Build Layer-1 Deps Snapshot via SnapshotPrep and inspect committed OCI image
        //    to prove no `dev.offrig.worktree` label or `offrigd supervisor` Cmd leaked!
        run_snap_with_config(
            &provider,
            &cfg1,
            &l1,
            &SnapCommand::Build {
                target: SnapBuildTarget::All,
                force: false,
                no_cache: false,
                rig: Some("local".to_string()),
            },
        )
        .await
        .map_err(|e| format!("snap build failed: {e}"))?;

        let deps_snaps = provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Deps),
                repo: Some(l1.repo_id.clone()),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(deps_snaps.len(), 1);
        cleanup_snapshots.push(deps_snaps[0].id.clone());
        assert!(!deps_snaps[0].labels.contains_key("dev.offrig.worktree"));
        assert!(
            !deps_snaps[0]
                .labels
                .contains_key("dev.offrig.worktree_path")
        );

        // Inspect committed Deps image via bollard to confirm Cmd does NOT contain `offrigd`.
        let docker = transport
            .connect(std::time::Duration::from_secs(10))
            .await
            .map_err(|e| e.to_string())?;
        let inspected_deps = docker
            .inspect_image(&deps_snaps[0].tag)
            .await
            .map_err(|e| e.to_string())?;
        let cmd_joined = inspected_deps
            .config
            .and_then(|c| c.cmd)
            .unwrap_or_default()
            .join(" ");
        assert!(
            !cmd_joined.contains("offrigd"),
            "committed Deps Snapshot must not inherit offrigd supervisor Cmd: {cmd_joined:?}"
        );

        // 2. Two linked Worktrees run concurrently sharing that single Layer-1 Deps Snapshot.
        let cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            "echo WHO=$(cat who.txt) DEP=$(cat node_modules/pkg/ver.txt)".to_string(),
        ];
        let run_args = json_run_args();
        let (r1, r2) = tokio::join!(
            run_with_provider_and_config(
                &provider,
                &cfg1,
                &l1,
                &run_args,
                &cmd,
                non_interactive_io(),
                false,
            ),
            run_with_provider_and_config(
                &provider,
                &cfg2,
                &l2,
                &run_args,
                &cmd,
                non_interactive_io(),
                false,
            )
        );
        let r1 = r1.map_err(|e| format!("wt1 run failed: {e}"))?;
        let r2 = r2.map_err(|e| format!("wt2 run failed: {e}"))?;
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r2.exit_code, 0);
        assert!(
            r1.report
                .stdout
                .as_deref()
                .unwrap()
                .contains("WHO=wt1 DEP=m2-lock-v1")
        );
        assert!(
            r2.report
                .stdout
                .as_deref()
                .unwrap()
                .contains("WHO=wt2 DEP=m2-lock-v1")
        );

        for sb in provider
            .list_sandboxes(&SandboxFilter {
                repo_id: Some(l1.repo_id.clone()),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?
        {
            cleanup_sandboxes.push(sb.id);
        }

        // 3. Live `sandbox resize` up and down (validates Moby MemorySwap pairing).
        run_sandbox_with_config(
            &provider,
            &cfg1,
            &l1,
            &SandboxCommand::Resize {
                target: None,
                cpu: Some(2),
                memory: Some(512),
                disk: None,
                rig: Some("local".to_string()),
            },
        )
        .await
        .map_err(|e| format!("resize up failed: {e}"))?;

        run_sandbox_with_config(
            &provider,
            &cfg1,
            &l1,
            &SandboxCommand::Resize {
                target: None,
                cpu: Some(1),
                memory: Some(256),
                disk: None,
                rig: Some("local".to_string()),
            },
        )
        .await
        .map_err(|e| format!("resize down failed: {e}"))?;

        // 4. Modify -> `snap save` -> modify -> `snap rollback` -> verify restored!
        run_with_provider_and_config(
            &provider,
            &cfg1,
            &l1,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "echo saved-val > /workspace/node_modules/pkg/state.txt".to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .map_err(|e| format!("mutate before save failed: {e}"))?;

        run_snap_with_config(
            &provider,
            &cfg1,
            &l1,
            &SnapCommand::Save {
                name: saved_name.clone(),
                force: true,
                allow_secrets: false,
                rig: Some("local".to_string()),
            },
        )
        .await
        .map_err(|e| format!("snap save failed: {e}"))?;

        if let Some(saved) = provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Saved),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|s| s.name.as_deref() == Some(saved_name.as_str()))
        {
            cleanup_snapshots.push(saved.id);
        }

        run_with_provider_and_config(
            &provider,
            &cfg1,
            &l1,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "echo overwritten > /workspace/node_modules/pkg/state.txt".to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .map_err(|e| format!("mutate after save failed: {e}"))?;

        run_snap_with_config(
            &provider,
            &cfg1,
            &l1,
            &SnapCommand::Rollback {
                name: saved_name.clone(),
                rig: Some("local".to_string()),
            },
        )
        .await
        .map_err(|e| format!("snap rollback failed: {e}"))?;

        // Refresh cleanup list since rollback created a new Sandbox container.
        for sb in provider
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(l1.worktree_hash.clone()),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?
        {
            cleanup_sandboxes.push(sb.id);
        }

        let r_rb = run_with_provider_and_config(
            &provider,
            &cfg1,
            &l1,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "cat /workspace/node_modules/pkg/state.txt".to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .map_err(|e| format!("verify rollback failed: {e}"))?;
        assert_eq!(r_rb.report.stdout.as_deref().unwrap().trim(), "saved-val");

        // 5. Custom `env.dockerfile` preserves non-root USER 1000 & MISE_TRUSTED_CONFIG_PATHS=/workspace.
        let r_custom = run_with_provider_and_config(
            &provider,
            &cfgc,
            &lc,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "echo UID=$(id -u) BAKED=$(cat /etc/baked.txt) TRUST=$MISE_TRUSTED_CONFIG_PATHS"
                    .to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .map_err(|e| format!("custom dockerfile run failed: {e}"))?;
        assert_eq!(r_custom.exit_code, 0);
        let out_c = r_custom.report.stdout.as_deref().unwrap_or("");
        assert!(out_c.contains("UID=1000"), "out_c={out_c}");
        assert!(out_c.contains("BAKED=custom-df-ok"), "out_c={out_c}");
        assert!(out_c.contains("TRUST=/workspace"), "out_c={out_c}");

        for sb in provider
            .list_sandboxes(&SandboxFilter {
                worktree_hash: Some(lc.worktree_hash.clone()),
                ..Default::default()
            })
            .await
            .map_err(|e| e.to_string())?
        {
            cleanup_sandboxes.push(sb.id);
        }

        Ok(())
    }
    .await;

    for sb_id in cleanup_sandboxes {
        let _ = provider.delete_sandbox(&sb_id).await;
    }
    for snap_id in cleanup_snapshots {
        let _ = provider.delete_snapshot(&snap_id).await;
    }
    // Prune any leftover base_intermediate from custom_repo test and assert prune succeeds cleanly.
    run_snap_with_config(
        &provider,
        &cfg1,
        &l1,
        &SnapCommand::Prune {
            keep: 2,
            older_than: None,
            dry_run: false,
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .expect("snap prune must succeed cleanly without SnapshotInUse conflicts");

    result.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_local_rig_end_to_end_m3() {
    use offrig::daemon::ENV_DAEMON_SOCK;

    let tmp = TempDir::new("m3");
    let main_repo = tmp.path().join("m3-main");
    let linked_wt = tmp.path().join("m3-linked");
    let sock_path = tmp.path().join("sock").join("daemon.sock");
    fs::create_dir_all(&main_repo).unwrap();
    fs::create_dir_all(sock_path.parent().unwrap()).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(
        &main_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://ghp_docker_secret@github.com/spiritledsoftware/demo.git",
        ],
    );
    fs::write(main_repo.join("src.txt"), b"v1\n").unwrap();
    run_git(&main_repo, &["add", "src.txt"]);
    run_git(&main_repo, &["commit", "-m", "init"]);
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat", linked_wt.to_str().unwrap()],
    );
    fs::write(linked_wt.join("src.txt"), b"v1\ndirty-line\n").unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("Docker daemon must be reachable"),
    );
    let provider = DockerProvider::new(transport).expect("DockerProvider init");
    let layout = WorktreeLayout::discover(&linked_wt).unwrap();
    let bin = env!("CARGO_BIN_EXE_offrig");

    let run_cli = |args: &[&str]| {
        std::process::Command::new(bin)
            .current_dir(&linked_wt)
            .args(args)
            .env(ENV_OFFRIG_CONFIG, "/dev/null")
            .env(ENV_DAEMON_SOCK, &sock_path)
            .output()
            .expect("spawn offrig")
    };

    // 1. Remote file edit Write-back + `git rev-parse HEAD` + `git diff` via Local daemon.
    let out1 = run_cli(&[
        "--json",
        "--",
        "sh",
        "-c",
        "git rev-parse HEAD && git diff -- src.txt && cat .git/config && printf 'formatted-remotely\n' > src.txt",
    ]);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    let s1 = j1["stdout"].as_str().unwrap_or("");
    assert!(s1.contains("+dirty-line"), "s1={s1}");
    assert!(
        s1.contains("https://github.com/spiritledsoftware/demo.git"),
        "s1={s1}"
    );
    assert!(!s1.contains("ghp_docker_secret"), "token leaked: {s1}");
    assert_eq!(
        fs::read_to_string(linked_wt.join("src.txt")).unwrap(),
        "formatted-remotely\n"
    );

    // 2. Local edit conflict -> exit 124 without clobbering, then `offrig sync pull --force`.
    let wt_for_edit = linked_wt.clone();
    let edit_thread = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(250));
        fs::write(wt_for_edit.join("src.txt"), b"local-conflict-ver\n").unwrap();
    });
    let out2 = run_cli(&[
        "--json",
        "--",
        "sh",
        "-c",
        "sleep 0.6; printf 'remote-conflict-ver\n' > src.txt",
    ]);
    edit_thread.join().unwrap();
    assert_eq!(
        out2.status.code(),
        Some(124),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        fs::read_to_string(linked_wt.join("src.txt")).unwrap(),
        "local-conflict-ver\n"
    );

    let out3 = run_cli(&["sync", "pull", "--force", "--json"]);
    assert_eq!(
        out3.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
    assert_eq!(
        fs::read_to_string(linked_wt.join("src.txt")).unwrap(),
        "remote-conflict-ver\n"
    );

    let _ = run_cli(&["daemon", "stop"]);
    for sb in provider
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap_or_default()
    {
        let _ = provider.delete_sandbox(&sb.id).await;
    }
}
