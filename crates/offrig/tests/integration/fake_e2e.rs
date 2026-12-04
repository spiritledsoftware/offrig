use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common::offrigd_bin;
use offrig::cli::{
    InitArgs, JsonMode, RunArgs, SandboxCommand, ShellArgs, SnapBuildTarget, SnapCommand,
    SnapKindArg, StatusArgs,
};
use offrig::commands::{
    run_init, run_sandbox_with_config, run_snap_with_config, run_status_with_config,
};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig};
use offrig::provider::fake::FakeProvider;
use offrig::provider::{Provider, SandboxFilter, SnapshotFilter, SnapshotKind};
use offrig::runner::{
    RunIoConfig, run_with_provider, run_with_provider_and_config, shell_with_provider,
};
use offrig::sync::WorktreeLayout;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrig-fake-e2e-{label}-{}-{id}",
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

fn offrig_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrig"))
}

fn base_run_args() -> RunArgs {
    RunArgs {
        rig: Some("local".to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: false,
        json: None,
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

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn load_isolated_config(worktree_root: &Path) -> ResolvedConfig {
    ResolvedConfig::load_with_env(worktree_root, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap()
}

#[tokio::test]
async fn fake_provider_e2e_sync_fastpath_cwd_env_json_report_and_exit_codes() {
    let tmp = TempDir::new("main");
    let repo = tmp.path().join("my-repo");
    let fake_root = tmp.path().join("sandboxes");
    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"do-not-sync").unwrap();

    // Set up a mock git Worktree with .gitignore, dotfiles, subdirs, executable script, and symlinks.
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join("packages/app")).unwrap();
    fs::write(repo.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(repo.join("ignored.log"), b"ignored").unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), b"name: CI\n").unwrap();
    fs::write(repo.join("packages/app/hello.txt"), b"hello-from-local").unwrap();
    fs::write(
        repo.join("packages/app/noexec.sh"),
        b"#!/bin/sh\necho nope\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.join("packages/app/noexec.sh"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    symlink("hello.txt", repo.join("packages/app/link.txt")).unwrap();
    symlink(&outside, repo.join("escape-abs")).unwrap();
    symlink("../secret.txt", repo.join("escape-rel")).unwrap();

    let provider = FakeProvider::new(offrigd_bin(), fake_root);

    // Run 1 from subdir `packages/app` with --json and --report-file + -e FOO=bar.
    let report_path = tmp.path().join("report1.json");
    let mut args = base_run_args();
    args.json = Some(JsonMode::Summary);
    args.report_file = Some(report_path.clone());
    args.env = vec!["FOO=bar".to_string(), "UNSET_VAR_OFFRIG_TEST".to_string()];

    let res1 = run_with_provider(
        &provider,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat hello.txt; echo; echo FOO=$FOO; test -f ../../.github/workflows/ci.yml && echo DOTFILE=ok; test ! -f ../../ignored.log && echo IGNORED=ok; test ! -e ../../escape-abs && test ! -e ../../escape-rel && echo ESCAPE=blocked; basename $(pwd)".to_string(),
        ],
        &repo.join("packages/app"),
        non_interactive_io(),
    )
    .await
    .unwrap();

    assert_eq!(res1.exit_code, 0);
    assert_eq!(res1.report.schema_version, 1);
    assert_eq!(res1.report.rig, "local");
    let stdout1 = res1.report.stdout.as_deref().unwrap();
    assert!(stdout1.contains("hello-from-local"), "stdout={stdout1}");
    assert!(stdout1.contains("FOO=bar"), "stdout={stdout1}");
    assert!(stdout1.contains("DOTFILE=ok"), "stdout={stdout1}");
    assert!(stdout1.contains("IGNORED=ok"), "stdout={stdout1}");
    assert!(stdout1.contains("ESCAPE=blocked"), "stdout={stdout1}");
    assert!(stdout1.contains("app"), "stdout={stdout1}");
    assert!(!res1.report.sync.as_ref().unwrap().fast_path);
    assert!(res1.report.sync.as_ref().unwrap().files_uploaded >= 3);

    // Verify --report-file omits stdout/stderr and wrote valid schema_version 1 JSON.
    let report_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(report_json["schema_version"], 1);
    assert_eq!(report_json["exit_code"], 0);
    assert!(report_json.get("stdout").is_none());
    assert!(report_json.get("stderr").is_none());
    assert_eq!(report_json["writeback"]["files_written"], 0);
    assert_eq!(report_json["writeback"]["files_deleted"], 0);

    // Pre-populate a remote-only `node_modules` file inside the Sandbox workspace.
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 1);
    let sb_ws = provider.workspace_dir(&sandboxes[0].id).unwrap();
    fs::create_dir_all(sb_ws.join("node_modules/pkg")).unwrap();
    fs::write(sb_ws.join("node_modules/pkg/index.js"), b"keep").unwrap();

    // Run 2 with no local changes hits 1-RTT fast-path!
    let mut args2 = base_run_args();
    args2.json = Some(JsonMode::Summary);
    let res2 = run_with_provider(
        &provider,
        &args2,
        &["sh".to_string(), "-c".to_string(), "exit 42".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res2.exit_code, 42);
    assert!(res2.report.sync.as_ref().unwrap().fast_path);
    assert_eq!(res2.report.sync.as_ref().unwrap().files_uploaded, 0);
    assert_eq!(res2.report.sync.as_ref().unwrap().bytes_transferred, 0);

    // Delete local file and verify remote deletion happens without touching node_modules.
    fs::remove_file(repo.join("packages/app/hello.txt")).unwrap();
    let res3 = run_with_provider(
        &provider,
        &args2,
        &["true".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res3.exit_code, 0);
    assert_eq!(res3.report.sync.as_ref().unwrap().files_deleted, 1);
    assert!(!sb_ws.join("packages/app/hello.txt").exists());
    assert!(sb_ws.join("node_modules/pkg/index.js").exists());

    // Missing command returns exit 127 + structured JSON error envelope.
    let report_127 = tmp.path().join("report127.json");
    let mut args_127 = base_run_args();
    args_127.json = Some(JsonMode::Summary);
    args_127.report_file = Some(report_127.clone());
    let res_127 = run_with_provider(
        &provider,
        &args_127,
        &["definitely-not-a-real-binary-offrig-m1".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res_127.exit_code, 127);
    assert_eq!(
        res_127.report.error.as_ref().unwrap().code,
        "command_not_found"
    );
    let rep127: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_127).unwrap()).unwrap();
    assert_eq!(rep127["exit_code"], 127);
    assert_eq!(rep127["error"]["code"], "command_not_found");

    // Non-executable script returns exit 126.
    let res_126 = run_with_provider(
        &provider,
        &args2,
        &["./packages/app/noexec.sh".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res_126.exit_code, 126);
    assert_eq!(
        res_126.report.error.as_ref().unwrap().code,
        "command_not_executable"
    );
}

#[tokio::test]
async fn fake_provider_pty_mode_allocates_tty_and_forwards_term() {
    let tmp = TempDir::new("pty");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sb"));

    let mut args = base_run_args();
    args.tty = true;
    args.no_tty = false;
    let res = run_with_provider(
        &provider,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test -t 0 && test -t 1 && test -n \"$TERM\"".to_string(),
        ],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0);
}

#[tokio::test]
async fn m2_linked_worktrees_share_deps_snapshot_concurrently_without_collisions() {
    let tmp = TempDir::new("linked-wt");
    let wt1 = tmp.path().join("wt-main");
    let wt2 = tmp.path().join("wt-feat");
    fs::create_dir_all(wt1.join(".git/worktrees/feat")).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    fs::write(wt1.join(".git/worktrees/feat/commondir"), "../..\n").unwrap();
    fs::write(
        wt1.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/spiritledsoftware/demo.git\n",
    )
    .unwrap();
    fs::write(
        wt2.join(".git"),
        format!("gitdir: {}\n", wt1.join(".git/worktrees/feat").display()),
    )
    .unwrap();

    // Configure `[deps]` that installs into remote-only `node_modules/` using a workspace file.
    let offrig_toml = r#"
[deps]
lockfiles = ["deps.lock"]
command = "mkdir -p node_modules/dep && cat deps.lock > node_modules/dep/version.txt"
"#;
    for (dir, label) in [(&wt1, "from-wt1"), (&wt2, "from-wt2")] {
        fs::write(dir.join("offrig.toml"), offrig_toml).unwrap();
        fs::write(dir.join("deps.lock"), b"v1.0.0\n").unwrap();
        fs::write(dir.join("who.txt"), label.as_bytes()).unwrap();
    }

    let provider = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("sb")));
    let l1 = WorktreeLayout::discover(&wt1).unwrap();
    let l2 = WorktreeLayout::discover(&wt2).unwrap();
    assert_eq!(l1.repo_id, l2.repo_id);
    assert_ne!(l1.worktree_hash, l2.worktree_hash);

    let cfg1 = load_isolated_config(&wt1);
    let cfg2 = load_isolated_config(&wt2);

    // Pre-build Layer-1 Deps Snapshot via `offrig snap build` from wt1 so both worktrees
    // reuse the single exact Layer-1 Deps Snapshot concurrently.
    let build_out = run_snap_with_config(
        provider.as_ref(),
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
    .unwrap();
    assert!(build_out.contains("Deps Snapshot:"), "out={build_out}");

    // Verify exactly 1 Deps Snapshot exists and builder Sandbox was unconditionally deleted.
    let deps_snaps = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Deps),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(deps_snaps.len(), 1);
    assert_eq!(deps_snaps[0].repo.as_deref(), Some(l1.repo_id.as_str()));
    assert!(
        provider
            .list_sandboxes(&SandboxFilter {
                include_ephemeral: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .is_empty(),
        "builder Sandbox must be deleted after commit"
    );

    // Run concurrent commands in both linked Worktrees.
    let mut args = base_run_args();
    args.json = Some(JsonMode::Summary);
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo WHO=$(cat who.txt) DEP=$(cat node_modules/dep/version.txt)".to_string(),
    ];
    let (r1, r2) = tokio::join!(
        run_with_provider_and_config(
            provider.as_ref(),
            &cfg1,
            &l1,
            &args,
            &cmd,
            non_interactive_io(),
            false,
        ),
        run_with_provider_and_config(
            provider.as_ref(),
            &cfg2,
            &l2,
            &args,
            &cmd,
            non_interactive_io(),
            false,
        )
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r2.exit_code, 0);
    assert!(
        r1.report
            .stdout
            .as_deref()
            .unwrap()
            .contains("WHO=from-wt1 DEP=v1.0.0")
    );
    assert!(
        r2.report
            .stdout
            .as_deref()
            .unwrap()
            .contains("WHO=from-wt2 DEP=v1.0.0")
    );
    assert_ne!(r1.report.sandbox, r2.report.sandbox);

    // Still exactly 1 shared Deps Snapshot and 2 isolated persistent Sandboxes.
    assert_eq!(
        provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Deps),
                ..Default::default()
            })
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        provider
            .list_sandboxes(&SandboxFilter::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn m2_closest_fallback_drift_auto_update_isolated_recreate_and_all_subcommands() {
    let tmp = TempDir::new("full-m2");
    let wt1 = tmp.path().join("repo-wt1");
    let wt2 = tmp.path().join("repo-wt2");
    fs::create_dir_all(wt1.join(".git/worktrees/wt2")).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    fs::write(wt1.join(".git/worktrees/wt2/commondir"), "../..\n").unwrap();
    fs::write(
        wt2.join(".git"),
        format!("gitdir: {}\n", wt1.join(".git/worktrees/wt2").display()),
    )
    .unwrap();

    let cfg_toml = r#"
[deps]
lockfiles = ["deps.lock"]
command = "mkdir -p node_modules/pkg && cat deps.lock > node_modules/pkg/ver.txt"

[resources]
cpu = 2
memory_mib = 512
disk_mib = 10240
"#;
    fs::write(wt1.join("offrig.toml"), cfg_toml).unwrap();
    fs::write(wt1.join("deps.lock"), b"lock-v1").unwrap();
    fs::write(wt1.join("app.txt"), b"hello").unwrap();

    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sb"));
    let l1 = WorktreeLayout::discover(&wt1).unwrap();
    let cfg1 = load_isolated_config(&wt1);

    // 1. First Run auto-builds Layer-1 Deps Snapshot (with SnapshotPrep stripping source).
    let mut args = base_run_args();
    args.json = Some(JsonMode::Summary);
    let r1 = run_with_provider_and_config(
        &provider,
        &cfg1,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat node_modules/pkg/ver.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r1.report.stdout.as_deref().unwrap().trim(), "lock-v1");

    // 2. New linked Worktree wt2 with updated lockfile (`lock-v2`) forks closest Deps Snapshot
    //    and runs `[deps].command` incrementally in Layer 2 + records `applied-lock-hash`!
    fs::write(wt2.join("offrig.toml"), cfg_toml).unwrap();
    fs::write(wt2.join("deps.lock"), b"lock-v2").unwrap();
    let l2 = WorktreeLayout::discover(&wt2).unwrap();
    let cfg2 = load_isolated_config(&wt2);
    let r2 = run_with_provider_and_config(
        &provider,
        &cfg2,
        &l2,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat node_modules/pkg/ver.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r2.exit_code, 0);
    assert_eq!(r2.report.stdout.as_deref().unwrap().trim(), "lock-v2");
    // Still only 1 Deps Snapshot (wt2 forked closest rather than rebuilding Layer 1).
    assert_eq!(
        provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Deps),
                ..Default::default()
            })
            .await
            .unwrap()
            .len(),
        1
    );

    // 3. `offrig status --json` on wt2 reports zero lockfile drift because applied-lock-hash was recorded.
    let status_wt2 = run_status_with_config(
        &provider,
        &cfg2,
        &l2,
        &StatusArgs {
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let status_val: serde_json::Value = serde_json::from_str(&status_wt2).unwrap();
    assert_eq!(status_val["schema_version"], 1);
    assert_eq!(status_val["deps"]["status"], "closest");
    assert_eq!(status_val["drift"]["lock_drifted"], false);

    // 4. Mutate lockfile in wt1 -> drift detected without wiping; enabling `auto_update = true`
    //    updates in place and clears drift.
    fs::write(wt1.join("deps.lock"), b"lock-v3").unwrap();
    let status_drifted = run_status_with_config(
        &provider,
        &cfg1,
        &l1,
        &StatusArgs {
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let drift_val: serde_json::Value = serde_json::from_str(&status_drifted).unwrap();
    assert_eq!(drift_val["drift"]["lock_drifted"], true);

    let mut cfg1_auto = cfg1.clone();
    cfg1_auto.deps.auto_update = true;
    let r_auto = run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat node_modules/pkg/ver.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_auto.report.stdout.as_deref().unwrap().trim(), "lock-v3");

    // 5. Modify persistent Sandbox in wt1, save Saved Snapshot, modify again, rollback, verify restored!
    run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo state-A > /tmp/marker && echo marker-A > node_modules/pkg/marker.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();

    run_snap_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SnapCommand::Save {
            name: "checkpoint-1".to_string(),
            force: false,
            allow_secrets: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();

    // Duplicate save without --force fails fast.
    assert!(
        run_snap_with_config(
            &provider,
            &cfg1_auto,
            &l1,
            &SnapCommand::Save {
                name: "checkpoint-1".to_string(),
                force: false,
                allow_secrets: false,
                rig: Some("local".to_string()),
            },
        )
        .await
        .is_err()
    );

    // Mutate marker in Layer 2, then rollback to checkpoint-1.
    run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo marker-B > node_modules/pkg/marker.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();

    run_snap_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SnapCommand::Rollback {
            name: "checkpoint-1".to_string(),
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();

    let r_after_rb = run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat node_modules/pkg/marker.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        r_after_rb.report.stdout.as_deref().unwrap().trim(),
        "marker-A"
    );

    // `snap rm` refuses deleting `checkpoint-1` while wt1's Sandbox is forked from it!
    assert!(
        run_snap_with_config(
            &provider,
            &cfg1_auto,
            &l1,
            &SnapCommand::Rm {
                target: "checkpoint-1".to_string(),
                rig: Some("local".to_string()),
            },
        )
        .await
        .is_err()
    );

    // 6. `sandbox resize`: CPU/memory succeeds, `--disk` fails fast with exit 125.
    let resize_ok = run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Resize {
            target: None,
            cpu: Some(4),
            memory: Some(1024),
            disk: None,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    assert!(resize_ok.contains("cpu=4"));
    assert!(resize_ok.contains("memory_mib=1024"));

    let disk_err = run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Resize {
            target: None,
            cpu: None,
            memory: None,
            disk: Some(4096),
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(disk_err.exit_code(), 125);
    assert!(disk_err.to_string().contains("disk_mib"));

    // 7. `sandbox reset` builds/ensures BEFORE deleting old Sandbox: break `[deps]` with
    //    missing lockfile and verify old Sandbox survives intact!
    let mut broken_cfg = cfg1_auto.clone();
    broken_cfg.deps.lockfiles = Some(vec!["does-not-exist.lock".to_string()]);
    assert!(
        run_sandbox_with_config(
            &provider,
            &broken_cfg,
            &l1,
            &SandboxCommand::Reset {
                rig: Some("local".to_string()),
            },
        )
        .await
        .is_err()
    );
    let sb_still_there = provider
        .list_sandboxes(&SandboxFilter {
            worktree_hash: Some(l1.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sb_still_there.len(), 1);

    // Valid `sandbox reset` re-forks cleanly from Layer 1 (dropping marker-A from rollback).
    run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Reset {
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let r_post_reset = run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test ! -e node_modules/pkg/marker.txt && echo CLEAN=ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert!(
        r_post_reset
            .report
            .stdout
            .as_deref()
            .unwrap()
            .contains("CLEAN=ok")
    );

    // 8. `--isolated` forks cleanly and deletes unconditionally on exit and on failure.
    let mut iso_args = base_run_args();
    iso_args.json = Some(JsonMode::Summary);
    iso_args.isolated = true;
    let r_iso = run_with_provider_and_config(
        &provider,
        &cfg1_auto,
        &l1,
        &iso_args,
        &["sh".to_string(), "-c".to_string(), "exit 9".to_string()],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_iso.exit_code, 9);
    let all_sbs = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(all_sbs.len(), 2, "no isolated Sandbox should leak");

    // 9. `sandbox stop` (idempotent), `sandbox ls --json`, `sandbox status --json`, `snap ls/inspect/prune --json`.
    run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Stop {
            target: None,
            all: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    // Second stop is idempotent.
    run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Stop {
            target: None,
            all: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();

    let ls_json = run_sandbox_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SandboxCommand::Ls {
            all: false,
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let ls_val: serde_json::Value = serde_json::from_str(&ls_json).unwrap();
    assert_eq!(ls_val["schema_version"], 1);
    assert_eq!(ls_val["sandboxes"].as_array().unwrap().len(), 2);

    let inspect_json = run_snap_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SnapCommand::Inspect {
            target: "checkpoint-1".to_string(),
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let inspect_val: serde_json::Value = serde_json::from_str(&inspect_json).unwrap();
    assert_eq!(inspect_val["schema_version"], 1);
    assert_eq!(inspect_val["snapshot"]["name"], "checkpoint-1");

    // `snap prune --keep 0 --json` preserves Saved `checkpoint-1` and active Sandbox images.
    let prune_json = run_snap_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SnapCommand::Prune {
            keep: 0,
            older_than: None,
            dry_run: true,
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let prune_val: serde_json::Value = serde_json::from_str(&prune_json).unwrap();
    assert_eq!(prune_val["schema_version"], 1);
    assert_eq!(prune_val["dry_run"], true);
    let saved_after = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(saved_after.len(), 1);

    // 10. `offrig shell` requires TTY when stdin is not a TTY and `-t` is absent.
    let shell_err = shell_with_provider(
        &provider,
        &ShellArgs {
            rig: Some("local".to_string()),
            env: Vec::new(),
            secret: Vec::new(),
            port: Vec::new(),
            reverse_port: Vec::new(),
            no_ports: false,
            tty: false,
            isolated: false,
            recreate: false,
            no_sync: false,
            ro: false,
            pull: Vec::new(),
            conflict: None,
            no_daemon: true,
        },
        &wt1,
        non_interactive_io(),
    )
    .await
    .unwrap_err();
    assert_eq!(shell_err.exit_code(), 125);
    assert!(shell_err.to_string().contains("TTY"));

    // 11. `offrig snap ls --kind saved --json`
    let snap_ls_json = run_snap_with_config(
        &provider,
        &cfg1_auto,
        &l1,
        &SnapCommand::Ls {
            kind: Some(SnapKindArg::Saved),
            all: false,
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let snap_ls_val: serde_json::Value = serde_json::from_str(&snap_ls_json).unwrap();
    assert_eq!(snap_ls_val["schema_version"], 1);
    assert_eq!(snap_ls_val["snapshots"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn snap_build_deps_fails_fast_without_building_base_when_absent_or_disabled() {
    let wt = TempDir::new("snap-build-deps-fast-fail");
    fs::write(wt.path().join("README.md"), b"no lockfile here\n").unwrap();
    let layout = WorktreeLayout::discover(wt.path()).unwrap();
    let cfg = load_isolated_config(wt.path());

    let state = TempDir::new("snap-build-deps-fast-fail-state");
    let provider = FakeProvider::new(offrigd_bin(), state.path().to_path_buf());

    let err = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Build {
            target: SnapBuildTarget::Deps,
            force: false,
            no_cache: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .expect_err("`snap build deps` must fail 125 when no lockfiles exist");
    assert_eq!(err.exit_code(), 125);
    assert_eq!(
        provider.base_build_count(),
        0,
        "`snap build deps` must not pull/build Layer 0 before failing on missing deps"
    );
}

#[test]
fn m2_init_generates_valid_offrig_toml_for_zero_one_and_polyglot_lockfiles() {
    for (label, files) in [
        ("zero", vec![]),
        ("single", vec!["Cargo.lock"]),
        (
            "polyglot",
            vec!["pnpm-lock.yaml", "uv.lock", "Cargo.lock", "mise.toml"],
        ),
    ] {
        let tmp = TempDir::new(label);
        for f in files {
            fs::write(tmp.path().join(f), b"# stub\n").unwrap();
        }
        run_init(
            &InitArgs {
                force: false,
                stdout: false,
            },
            tmp.path(),
        )
        .unwrap();
        // Generated offrig.toml MUST pass strict schema parsing out of the box!
        let parsed = load_isolated_config(tmp.path());
        assert!(parsed.layers.repo.is_some());
        // Second init without --force fails; with --force succeeds.
        assert!(
            run_init(
                &InitArgs {
                    force: false,
                    stdout: false,
                },
                tmp.path(),
            )
            .is_err()
        );
        run_init(
            &InitArgs {
                force: true,
                stdout: false,
            },
            tmp.path(),
        )
        .unwrap();
    }
}

#[test]
fn cli_binary_reserved_subcommands_and_json_error_envelopes() {
    // `offrig version`
    let ver = StdCommand::new(offrig_bin())
        .arg("version")
        .output()
        .unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("protocol v1"));

    // Reserved subcommand (`doctor`) preceded by Run flags without `--` fails exit 125 with hint.
    let doc = StdCommand::new(offrig_bin())
        .args(["--ro", "doctor"])
        .output()
        .unwrap();
    assert_eq!(doc.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&doc.stderr).contains("offrig [OPTIONS] -- doctor"),
        "stderr={}",
        String::from_utf8_lossy(&doc.stderr)
    );

    // `offrig status --json --rig nonexistent` emits a schema_version 1 JSON error envelope!
    let bad_status = StdCommand::new(offrig_bin())
        .env(ENV_OFFRIG_CONFIG, "/dev/null")
        .args(["status", "--json", "--rig", "nonexistent"])
        .output()
        .unwrap();
    assert_eq!(bad_status.status.code(), Some(125));
    let parsed_st: serde_json::Value =
        serde_json::from_slice(&bad_status.stdout).expect("status --json must emit valid JSON");
    assert_eq!(parsed_st["schema_version"], 1);
    assert_eq!(parsed_st["exit_code"], 125);
    assert_eq!(parsed_st["error"]["code"], "config_error");

    // Unknown Rig under `--json` still emits valid JSON on stdout with exit 125.
    let bad_rig = StdCommand::new(offrig_bin())
        .env(ENV_OFFRIG_CONFIG, "/dev/null")
        .args(["--json", "--rig", "nonexistent", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad_rig.status.code(), Some(125));
    let parsed: serde_json::Value =
        serde_json::from_slice(&bad_rig.stdout).expect("stdout must be valid JSON on error");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["exit_code"], 125);
    assert_eq!(parsed["rig"], "nonexistent");
    assert_eq!(parsed["error"]["code"], "config_error");

    // Unknown Rig under `--json=stream` emits a valid NDJSON `error` event.
    let bad_stream = StdCommand::new(offrig_bin())
        .env(ENV_OFFRIG_CONFIG, "/dev/null")
        .args(["--json=stream", "--rig", "nonexistent", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad_stream.status.code(), Some(125));
    let line = String::from_utf8(bad_stream.stdout).unwrap();
    let parsed_ev: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(parsed_ev["type"], "error");
    assert_eq!(parsed_ev["exit_code"], 125);
}

struct FakeConformanceFixture {
    _tmp: TempDir,
    provider: FakeProvider,
}

#[async_trait::async_trait]
impl crate::common::provider_conformance::ProviderConformanceFixture for FakeConformanceFixture {
    type Provider = FakeProvider;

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
                dockerfile: "FROM ubuntu:24.04".to_string(),
            },
            force_rebuild: false,
            no_cache: false,
            resources: offrig::provider::ResourceSpec::default(),
        }
    }
}

#[tokio::test]
async fn fake_provider_conformance_suite() {
    let tmp = TempDir::new("conformance");
    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sandboxes"));
    let fixture = FakeConformanceFixture {
        _tmp: tmp,
        provider,
    };
    crate::common::provider_conformance::run_provider_conformance_suite::<FakeProvider, _>(
        &fixture,
    )
    .await;
}
