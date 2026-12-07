//! Real-Docker E2E tests for M1 (`SPI-1470`) and M2 (`SPI-1471`).
//!
//! Marked `#[ignore]` so default `cargo test --workspace` stays green on hosts
//! without Docker (such as macOS GitHub Actions runners). Run locally or in CI with:
//! `OFFRIG_WORKER_BIN=target/<arch>-unknown-linux-musl/release/offrigd \
//!  cargo test --locked -p offrig --test docker_e2e -- --ignored --test-threads=1`

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bollard::query_parameters::InspectImageOptions;
use offrig::cli::{
    JsonMode, RigAddArgs, RigCommand, RigProviderArg, RunArgs, SandboxCommand, SnapBuildTarget,
    SnapCommand,
};
use offrig::commands::rig::run_rig_with_paths;
use offrig::commands::{run_sandbox_with_config, run_snap_with_config};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig};
use offrig::provider::docker::{DockerProvider, LocalDockerTransport};
use offrig::provider::ssh::SshDockerTransport;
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
    }
}

fn load_isolated_config(worktree_root: &Path) -> ResolvedConfig {
    ResolvedConfig::load_with_env(worktree_root, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap()
}

async fn connect_negotiated(transport: &dyn DockerTransport) -> Result<bollard::Docker, String> {
    let docker = transport
        .connect(std::time::Duration::from_secs(10))
        .await
        .map_err(|e| e.to_string())?;
    docker.negotiate_version().await.map_err(|e| e.to_string())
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
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: Vec::new(),
            no_ports: false,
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
        let docker = connect_negotiated(transport.as_ref()).await?;
        let inspected_deps = docker
            .inspect_image(&deps_snaps[0].tag, None::<InspectImageOptions>)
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
    let sock_dir = common::SocketTempDir::new();
    let sock_path = sock_dir.socket_path("daemon.sock");
    fs::create_dir_all(&main_repo).unwrap();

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

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_host_mode_non_root_compose_env_and_snapshot_hygiene_m4a() {
    let tmp = TempDir::new("m4a-host");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n\n[run]\ndocker = \"host\"\n",
    )
    .unwrap();
    let user_cfg = tmp.path().join("config.toml");
    fs::write(
        &user_cfg,
        "[rigs.local]\nprovider = \"local\"\nallow_host_docker = true\n",
    )
    .unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let host_sock_before = transport.host_docker_socket_path().and_then(|p| {
        fs::metadata(&p)
            .ok()
            .map(|m| (p, m.uid(), m.gid(), m.mode()))
    });

    let provider = DockerProvider::new(Arc::clone(&transport) as Arc<dyn DockerTransport>).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load_with_env(&repo, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| user_cfg.to_string_lossy().into_owned())
    })
    .unwrap();

    let mut args = json_run_args();
    args.ro = true;
    let r1 = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "id -u && printf '%s\n' \"$COMPOSE_PROJECT_NAME\" && docker version --format '{{.Server.Version}}' && docker compose version".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();

    let saved_name = format!("m4a-host-{}", std::process::id());
    let snap_res = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: saved_name.clone(),
            force: true,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await;

    // Inspect committed image directly via bollard to verify User + env hygiene.
    let docker = connect_negotiated(transport.as_ref()).await.unwrap();
    let img_inspect = docker
        .inspect_image(
            &format!("offrig/saved:{saved_name}"),
            None::<InspectImageOptions>,
        )
        .await;

    // Cleanup Sandbox and Saved Snapshot before asserting.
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
    if let Ok(snaps) = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
    {
        for s in snaps
            .into_iter()
            .filter(|s| s.name.as_deref() == Some(saved_name.as_str()))
        {
            let _ = provider.delete_snapshot(&s.id).await;
        }
    }

    assert_eq!(r1.exit_code, 0, "stderr={:?}", r1.report.stderr);
    let stdout = r1.report.stdout.as_deref().unwrap_or("");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("1000"),
        "expected non-root ubuntu UID: {stdout}"
    );
    let expected_project = format!("offrig-{}", &layout.worktree_hash[..12]);
    assert_eq!(
        lines.get(1).copied(),
        Some(expected_project.as_str()),
        "expected COMPOSE_PROJECT_NAME={expected_project}, got {stdout}"
    );
    assert!(
        stdout.contains("Compose") || stdout.contains("compose"),
        "stdout={stdout}"
    );

    // Verify host socket ownership/mode was never mutated on Linux hosts where path is local.
    if let Some((path, uid0, gid0, mode0)) = host_sock_before
        && let Ok(after) = fs::metadata(&path)
    {
        assert_eq!(
            (after.uid(), after.gid(), after.mode()),
            (uid0, gid0, mode0)
        );
    }

    snap_res.expect("snap save must succeed on docker = host Sandbox");
    let img = img_inspect.expect("saved image must exist");
    let ic = img.config.unwrap_or_default();
    assert_eq!(ic.user.as_deref(), Some("ubuntu"));
    let env_list = ic.env.unwrap_or_default();
    assert!(
        !env_list
            .iter()
            .any(|e| e.starts_with("COMPOSE_PROJECT_NAME=offrig-")),
        "auto-injected COMPOSE_PROJECT_NAME leaked into Saved Snapshot: {env_list:?}"
    );
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_dind_nested_container_restart_and_volume_reclaim_m4a() {
    let tmp = TempDir::new("m4a-dind");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n\n[run]\ndocker = \"dind\"\n",
    )
    .unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let provider = DockerProvider::new(Arc::clone(&transport) as Arc<dyn DockerTransport>).unwrap();
    let caps = provider.probe().await.unwrap();
    if !caps.supports_dind {
        eprintln!("skipping DinD test on rootless host");
        return;
    }

    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = load_isolated_config(&repo);
    let mut args = json_run_args();
    args.ro = true;

    let r1 = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "id -u && docker run --rm busybox:1.36 echo nested-dind-ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await;

    // Record anonymous `/var/lib/docker` volume name from container mounts before stopping/deleting.
    let docker = connect_negotiated(transport.as_ref()).await.unwrap();
    let sbs = provider
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let sb_id = sbs.first().map(|s| s.id.clone());
    let mut anon_vol_names = Vec::new();
    if let Some(ref id) = sb_id
        && let Ok(insp) = docker.inspect_container(&id.0, None).await
    {
        for m in insp.mounts.unwrap_or_default() {
            if m.destination.as_deref() == Some("/var/lib/docker")
                && let Some(vname) = m.name
            {
                anon_vol_names.push(vname);
            }
        }
    }

    // Stop Sandbox and verify restart brings nested `dockerd` back cleanly.
    if let Some(ref id) = sb_id {
        provider.stop_sandbox(id).await.unwrap();
    }
    let r2 = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "docker version --format '{{.Server.Version}}' && docker images --format '{{.Repository}}'".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await;

    // Delete persistent Sandbox and verify anonymous `/var/lib/docker` volumes are reclaimed.
    if let Some(ref id) = sb_id {
        let _ = provider.delete_sandbox(id).await;
    }
    for vname in &anon_vol_names {
        let still_exists = docker.inspect_volume(vname).await.is_ok();
        assert!(
            !still_exists,
            "anonymous /var/lib/docker volume `{vname}` leaked after Sandbox deletion"
        );
    }

    // Also verify `--isolated` DinD cleans up cleanly.
    let mut iso_args = json_run_args();
    iso_args.isolated = true;
    iso_args.ro = true;
    let r_iso = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &iso_args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "docker info --format '{{.ServerVersion}}'".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await;

    let r1 = r1.expect("first DinD Run must succeed");
    assert_eq!(r1.exit_code, 0, "stderr={:?}", r1.report.stderr);
    let out1 = r1.report.stdout.as_deref().unwrap_or("");
    assert!(out1.contains("1000"), "expected non-root UID 1000: {out1}");
    assert!(out1.contains("nested-dind-ok"), "out1={out1}");
    assert!(
        !anon_vol_names.is_empty(),
        "expected anonymous /var/lib/docker volume"
    );

    let r2 = r2.expect("post-stop DinD Run must succeed");
    assert_eq!(r2.exit_code, 0, "stderr={:?}", r2.report.stderr);
    assert!(
        r2.report
            .stdout
            .as_deref()
            .unwrap_or("")
            .contains("busybox"),
        "expected cached nested image to survive sandbox stop+start: {:?}",
        r2.report.stdout
    );

    let r_iso = r_iso.expect("isolated DinD Run must succeed");
    assert_eq!(r_iso.exit_code, 0, "stderr={:?}", r_iso.report.stderr);
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_ssh_rig_end_to_end_via_stub_ssh_w_m4a() {
    let tmp = TempDir::new("m4a-ssh");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(repo.join("hello.txt"), "before-ssh\n").unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nlockfiles = [\"Cargo.lock\"]\ncommand = \"mkdir -p .deps-marker && touch .deps-marker/ok\"\n",
    )
    .unwrap();

    let local_transport = LocalDockerTransport::discover()
        .await
        .expect("local Docker required");
    let local_sock = local_transport
        .endpoint_description()
        .strip_prefix("unix://")
        .expect("expected local unix Docker socket")
        .to_string();

    let stub_ssh = tmp.path().join("stub-ssh.sh");
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "-V" ]; then
  echo "OpenSSH_9.9p1" >&2
  exit 0
fi
prev=""
target_sock=""
for a in "$@"; do
  if [ "$prev" = "-W" ]; then
    target_sock="$a"
    break
  fi
  prev="$a"
done
if [ -n "$target_sock" ]; then
  exec python3 -c '
import os, socket, sys, threading
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
stdin_fd = sys.stdin.fileno()
stdout_fd = sys.stdout.fileno()
def in_to_sock():
    try:
        while True:
            data = os.read(stdin_fd, 65536)
            if not data:
                break
            sock.sendall(data)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
threading.Thread(target=in_to_sock, daemon=True).start()
try:
    while True:
        data = sock.recv(65536)
        if not data:
            break
        view = memoryview(data)
        while view:
            n = os.write(stdout_fd, view)
            if n <= 0:
                break
            view = view[n:]
except OSError:
    pass
finally:
    try:
        sock.close()
    except OSError:
        pass
' "$target_sock"
fi
last=""
for a in "$@"; do last="$a"; done
if [ "$last" = "true" ]; then
  exit 0
fi
echo "OK:{local_sock}"
"#
    );
    fs::write(&stub_ssh, script).unwrap();
    fs::set_permissions(&stub_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg_path = tmp.path().join("config.toml");
    let add = run_rig_with_paths(
        &RigCommand::Add(Box::new(RigAddArgs {
            name: "stubbox".to_string(),
            provider: RigProviderArg::Ssh,
            host: Some("dev@stubbox".to_string()),
            ..RigAddArgs::default()
        })),
        &cfg_path,
        None,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(add.exit_code, 0, "add output: {}", add.output);

    let st = run_rig_with_paths(
        &RigCommand::Status {
            name: Some("stubbox".to_string()),
            all: false,
            json: true,
        },
        &cfg_path,
        None,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(st.exit_code, 0, "status output: {}", st.output);
    let st_v: serde_json::Value = serde_json::from_str(&st.output).unwrap();
    assert_eq!(st_v["rigs"][0]["reachable"], true);

    let doc = run_rig_with_paths(
        &RigCommand::Doctor {
            name: Some("stubbox".to_string()),
            json: true,
        },
        &cfg_path,
        None,
        stub_ssh.to_str().unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(doc.exit_code, 0, "doctor output: {}", doc.output);

    // Run full Layer-0/1/2 Snapshot + Run + Write-back over SshDockerTransport.
    let ssh_transport = Arc::new(SshDockerTransport::with_ssh_bin(
        "dev@stubbox",
        Some(local_sock),
        stub_ssh.to_string_lossy().into_owned(),
        None,
    ));
    let provider = DockerProvider::new(ssh_transport).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load_with_env(&repo, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| cfg_path.to_string_lossy().into_owned())
    })
    .unwrap();
    let mut args = json_run_args();
    args.rig = Some("stubbox".to_string());

    let run_res = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test -f .deps-marker/ok && printf 'after-ssh\n' > hello.txt && echo ssh-run-ok"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await;

    // Clean up Sandbox & Deps Snapshot.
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
    for snap in provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Deps),
            repo: Some(layout.repo_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap_or_default()
    {
        let _ = provider.delete_snapshot(&snap.id).await;
    }

    let res = run_res.expect("SSH Rig Run must succeed");
    assert_eq!(res.exit_code, 0, "stderr={:?}", res.report.stderr);
    assert_eq!(res.report.stdout.as_deref().unwrap().trim(), "ssh-run-ok");
    assert_eq!(
        fs::read_to_string(repo.join("hello.txt")).unwrap(),
        "after-ssh\n"
    );
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_e2e_m5_secret_scan_oom_memory_guard_and_port_forwarding() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let tmp = TempDir::new("m5-docker");
    let repo = tmp.path.join("repo");
    let secret_file = tmp.path.join("secret.txt");
    let user_cfg = tmp.path.join("config.toml");
    fs::create_dir_all(&repo).unwrap();

    let secret_val = "sk_docker_e2e_m5_secret_value_0123456789";
    fs::write(&secret_file, format!("{secret_val}\n")).unwrap();
    fs::write(
        &user_cfg,
        format!(
            "[secrets.E2E_SECRET]\nfile = \"{}\"\n",
            secret_file.display()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("offrig.toml"),
        r#"
[deps]
enabled = false

[resources]
memory_mib = 128
memory_guard = true
memory_guard_soft_pct = 50
memory_guard_hard_pct = 75
memory_guard_soft_min_mib = 16
memory_guard_hard_min_mib = 8

[run]
secrets = ["E2E_SECRET"]
"#,
    )
    .unwrap();
    fs::write(repo.join("base.txt"), "initial\n").unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("connect local Docker"),
    );
    let provider = DockerProvider::new(transport).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load_with_env(&repo, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| user_cfg.to_string_lossy().into_owned())
    })
    .unwrap();

    let test_res = async {
        // 1. Secret written to `/tmp/leak` inside the Sandbox blocks `offrig snap save` with
        //    `{path, secret_name}` only (never value), while `--allow-secrets` succeeds.
        let mut args = json_run_args();
        args.ro = true;
        let r1 = run_with_provider_and_config(
            &provider,
            &cfg,
            &layout,
            &args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "printf '%s' \"$E2E_SECRET\" > /tmp/leak && echo leaked-ok".to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .expect("secret write run");
        assert_eq!(r1.exit_code, 0);

        let blocked = run_snap_with_config(
            &provider,
            &cfg,
            &layout,
            &SnapCommand::Save {
                name: "m5-e2e-blocked".to_string(),
                force: true,
                allow_secrets: false,
                rig: Some("local".to_string()),
            },
        )
        .await
        .expect_err("secret scan must block snap save");
        let err_str = blocked.to_string();
        assert!(err_str.contains("/tmp/leak"), "err={err_str}");
        assert!(err_str.contains("E2E_SECRET"), "err={err_str}");
        assert!(!err_str.contains(secret_val), "leaked secret: {err_str}");

        let allowed = run_snap_with_config(
            &provider,
            &cfg,
            &layout,
            &SnapCommand::Save {
                name: "m5-e2e-allowed".to_string(),
                force: true,
                allow_secrets: true,
                rig: Some("local".to_string()),
            },
        )
        .await
        .expect("--allow-secrets should succeed");
        assert!(allowed.contains("Saved Snapshot"));

        // 2. Memory-bomb inside cgroup-limited Sandbox is terminated cleanly by `offrigd`'s
        //    memory guard while `offrigd` stays responsive, reports OOM events, and skips Write-back!
        let oom_args = json_run_args();
        let oom_res = run_with_provider_and_config(
            &provider,
            &cfg,
            &layout,
            &oom_args,
            &[
                "perl".to_string(),
                "-e".to_string(),
                "open(my $fh, '>', 'partial.txt') or die $!; print $fh 'dirty'; close($fh); my @c; for (1..26) { push @c, ('x' x (4 * 1024 * 1024)); select(undef, undef, undef, 0.05); } sleep 10;"
                    .to_string(),
            ],
            non_interactive_io(),
            false,
        )
        .await
        .expect("oom run should complete cleanly with telemetry");
        assert_ne!(oom_res.exit_code, 0);
        assert!(
            !oom_res.report.telemetry.oom_events.is_empty(),
            "expected memory guard OOM event in report: {:?}",
            oom_res.report
        );
        assert_eq!(
            oom_res
                .report
                .writeback
                .as_ref()
                .and_then(|w| w.skipped_reason.as_deref()),
            Some("oom_killed")
        );
        assert!(!repo.join("partial.txt").exists());

        // Follow-up Run verifies `offrigd` stayed alive and responsive after killing the memory bomb!
        let alive = run_with_provider_and_config(
            &provider,
            &cfg,
            &layout,
            &args,
            &["echo".to_string(), "still-responsive".to_string()],
            non_interactive_io(),
            false,
        )
        .await
        .expect("follow-up run");
        assert_eq!(alive.exit_code, 0);
        assert_eq!(
            alive.report.stdout.as_deref(),
            Some("still-responsive\n")
        );

        // 3. `-p` and `-R` live TCP round-trips against the Docker Sandbox!
        let local_fwd_port = {
            let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let laptop_srv = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let laptop_port = laptop_srv.local_addr().unwrap().port();
        let laptop_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = laptop_srv.accept().await {
                let mut buf = [0u8; 32];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"host:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                }
            }
        });

        let mut port_args = json_run_args();
        port_args.ro = true;
        port_args.port = vec![format!("{local_fwd_port}:18080")];
        port_args.reverse_port = vec![format!("15432:127.0.0.1:{laptop_port}")];
        let prov_ref = &provider;
        let cfg_ref = &cfg;
        let layout_ref = &layout;
        let port_cmd = [
            "perl".to_string(),
            "-MSocket".to_string(),
            "-e".to_string(),
            r#"
use strict;
use warnings;
socket(my $r, PF_INET, SOCK_STREAM, 0) or die "socket r: $!";
connect($r, pack_sockaddr_in(15432, inet_aton('127.0.0.1'))) or die "connect r: $!";
send($r, 'hi', 0) or die "send r: $!";
my $resp = '';
recv($r, $resp, 32, 0);
die "unexpected rev resp: $resp" unless $resp eq 'host:hi';
close($r);
socket(my $srv, PF_INET, SOCK_STREAM, 0) or die "socket srv: $!";
setsockopt($srv, SOL_SOCKET, SO_REUSEADDR, 1) or die "setsockopt: $!";
bind($srv, pack_sockaddr_in(18080, inet_aton('127.0.0.1'))) or die "bind: $!";
listen($srv, 1) or die "listen: $!";
my $rin = '';
vec($rin, fileno($srv), 1) = 1;
select($rin, undef, undef, 10) or die "accept timeout";
accept(my $conn, $srv) or die "accept: $!";
my $data = '';
recv($conn, $data, 32, 0);
send($conn, "sandbox:$data", 0) or die "send conn: $!";
close($conn);
close($srv);
print "ports-ok\n";
"#
            .to_string(),
        ];
        let run_fut = run_with_provider_and_config(
            prov_ref,
            cfg_ref,
            layout_ref,
            &port_args,
            &port_cmd,
            non_interactive_io(),
            false,
        );
        let client_fut = async {
            for _ in 0..80 {
                if let Ok(mut c) = TcpStream::connect(("127.0.0.1", local_fwd_port)).await {
                    let _ = c.write_all(b"ping").await;
                    let mut buf = [0u8; 32];
                    if let Ok(n) = c.read(&mut buf).await
                        && &buf[..n] == b"sandbox:ping"
                    {
                        return true;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        };
        let (port_res, fwd_ok) = tokio::join!(run_fut, client_fut);
        laptop_task.abort();
        let port_res = port_res.expect("port run");
        assert_eq!(port_res.exit_code, 0, "stderr={:?}", port_res.report.stderr);
        assert!(fwd_ok, "expected -p forward tunnel to receive sandbox:ping");
        assert_eq!(port_res.report.stdout.as_deref(), Some("ports-ok\n"));
        Ok::<(), String>(())
    }
    .await;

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
    for snap in provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap_or_default()
    {
        if snap.name.as_deref() == Some("m5-e2e-allowed")
            || snap.name.as_deref() == Some("m5-e2e-blocked")
        {
            let _ = provider.delete_snapshot(&snap.id).await;
        }
    }

    test_res.unwrap();
}

struct DockerConformanceFixture {
    provider: DockerProvider,
}

#[async_trait::async_trait]
impl common::provider_conformance::ProviderConformanceFixture for DockerConformanceFixture {
    type Provider = DockerProvider;

    fn provider(&self) -> &Self::Provider {
        &self.provider
    }

    fn base_snapshot_spec(
        &self,
        env_hash: &str,
        arch: offrig::provider::TargetArch,
    ) -> offrig::provider::BaseSnapshotSpec {
        offrig::provider::BaseSnapshotSpec {
            arch,
            env_hash: env_hash.to_string(),
            build: offrig::provider::BaseSnapshotBuild::CuratedDefault {
                dockerfile: offrig::provider::base_image::CURATED_UBUNTU_2404_DOCKERFILE
                    .to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: offrig::provider::ResourceSpec::default(),
        }
    }
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_provider_conformance_suite() {
    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let provider = DockerProvider::new(transport).unwrap();
    let fixture = DockerConformanceFixture { provider };
    common::provider_conformance::run_provider_conformance_suite::<DockerProvider, _>(&fixture)
        .await;
}
