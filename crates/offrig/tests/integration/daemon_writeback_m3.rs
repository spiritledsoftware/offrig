use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::common::{SocketTempDir, assert_unix_socket_path_fits, offrigd_bin};

use offrig::cli::{ConflictPolicyArg, JsonMode, RunArgs};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig, SyncConflictPolicy};
use offrig::daemon::client::{
    DaemonConnectOutcome, best_effort_invalidate_sandbox_at, connect_or_start_with_spawner,
    query_daemon_status, stop_daemon,
};
use offrig::daemon::ipc::DaemonSyncPullRequest;
use offrig::daemon::pool::{ProviderFactory, StaticProviderFactory};
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths, ENV_DAEMON_SOCK};
use offrig::provider::fake::FakeProvider;
use offrig::provider::{Provider, SandboxFilter};
use offrig::runner::{
    RunIoConfig, build_daemon_run_request, run_via_daemon_stream, run_with_provider_and_config,
    sync_pull_via_daemon_stream, sync_pull_with_provider,
};
use offrig::sync::WorktreeLayout;

fn offrig_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrig"))
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn base_run_args() -> RunArgs {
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
        no_daemon: false,
    }
}

fn load_isolated_config(worktree_root: &Path) -> ResolvedConfig {
    ResolvedConfig::load_with_env(worktree_root, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap()
}

fn make_daemon_config(dir: &Path, digest: &str, idle_secs: u64) -> DaemonConfig {
    let sock = dir.join("daemon.sock");
    assert_unix_socket_path_fits(&sock);
    DaemonConfig {
        paths: DaemonPaths::from_socket_path(sock),
        idle_timeout: Duration::from_secs(idle_secs),
        start_timeout: Duration::from_secs(5),
        max_watches: 32,
        build_digest: digest.to_string(),
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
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
}

#[tokio::test]
async fn daemon_concurrent_cold_start_status_stop_and_two_tier_idle_exit() {
    let tmp = SocketTempDir::new();
    let sock_dir = tmp.path().join("run");
    fs::create_dir_all(&sock_dir).unwrap();
    let provider = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("sb")));
    let factory: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(provider));

    // 1. Concurrent cold auto-start: 8 parallel callers must spawn the daemon exactly once.
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let cfg = make_daemon_config(&sock_dir, "digest-v1", 1);
        let fac = Arc::clone(&factory);
        let spawns = Arc::clone(&spawn_count);
        handles.push(tokio::spawn(async move {
            connect_or_start_with_spawner(&cfg, false, |c| {
                spawns.fetch_add(1, Ordering::AcqRel);
                let bound = BoundDaemonServer::bind(c.clone(), Arc::clone(&fac))?;
                if let Some(server) = bound {
                    tokio::spawn(async move {
                        let _ = server.serve().await;
                    });
                }
                Ok(())
            })
            .await
        }));
    }
    for h in handles {
        let outcome = h.await.unwrap().unwrap();
        assert!(matches!(outcome, DaemonConnectOutcome::Connected { .. }));
    }
    assert_eq!(
        spawn_count.load(Ordering::Acquire),
        1,
        "daemon.lock must serialize cold auto-start to exactly one spawn"
    );

    // 2. `daemon status` reports running: true and MUST NOT reset the idle timer -> daemon self-exits!
    let cfg = make_daemon_config(&sock_dir, "digest-v1", 1);
    let st = query_daemon_status(&cfg).await.unwrap();
    assert!(st.running);
    assert_eq!(st.schema_version, 1);
    assert_eq!(st.active_runs, 0);

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut exited = false;
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let cur = query_daemon_status(&cfg).await.unwrap();
        if !cur.running {
            exited = true;
            break;
        }
    }
    assert!(
        exited,
        "daemon must idle self-exit even when `daemon status` is polled repeatedly"
    );

    // 3. Real CLI subprocess `offrig daemon start`, `status --json`, and idempotent `stop`.
    let cli_sock = tmp.socket_path("cli-daemon.sock");
    let start_out = Command::new(offrig_bin())
        .args(["daemon", "start"])
        .env(ENV_DAEMON_SOCK, &cli_sock)
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );

    let status_out = Command::new(offrig_bin())
        .args(["daemon", "status", "--json"])
        .env(ENV_DAEMON_SOCK, &cli_sock)
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["schema_version"], 1);
    assert_eq!(status_json["running"], true);

    let stop_out = Command::new(offrig_bin())
        .args(["daemon", "stop"])
        .env(ENV_DAEMON_SOCK, &cli_sock)
        .output()
        .unwrap();
    assert!(stop_out.status.success());

    // Idempotent second stop exits 0 and status reports running: false.
    let stop2 = Command::new(offrig_bin())
        .args(["daemon", "stop"])
        .env(ENV_DAEMON_SOCK, &cli_sock)
        .output()
        .unwrap();
    assert!(stop2.status.success());

    let status_stopped = Command::new(offrig_bin())
        .args(["daemon", "status", "--json"])
        .env(ENV_DAEMON_SOCK, &cli_sock)
        .output()
        .unwrap();
    assert!(status_stopped.status.success());
    let stopped_json: serde_json::Value = serde_json::from_slice(&status_stopped.stdout).unwrap();
    assert_eq!(stopped_json["running"], false);
}

#[tokio::test]
async fn daemon_version_self_heal_busy_fallback_and_recreate_refusal() {
    let tmp = SocketTempDir::new();
    let sock_dir = tmp.path().join("run");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("hello.txt"), b"hi").unwrap();

    let provider = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("sb")));
    let factory: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(provider));

    // Start v1 daemon.
    let cfg_v1 = make_daemon_config(&sock_dir, "digest-v1", 30);
    let server_v1 = BoundDaemonServer::bind(cfg_v1.clone(), Arc::clone(&factory))
        .unwrap()
        .unwrap();
    let v1_task = tokio::spawn(async move { server_v1.serve().await });

    // 1. Idle v1 daemon is replaced automatically when a v2 client connects!
    let cfg_v2 = make_daemon_config(&sock_dir, "digest-v2", 30);
    let mut spawned_v2 = false;
    let outcome = connect_or_start_with_spawner(&cfg_v2, false, |c| {
        spawned_v2 = true;
        let bound = BoundDaemonServer::bind(c.clone(), Arc::clone(&factory))?;
        if let Some(s) = bound {
            tokio::spawn(async move {
                let _ = s.serve().await;
            });
        }
        Ok(())
    })
    .await
    .unwrap();
    assert!(spawned_v2, "v2 daemon must replace idle v1 daemon");
    let DaemonConnectOutcome::Connected {
        stream: run_stream,
        build_digest,
        ..
    } = outcome
    else {
        panic!("expected Connected to v2 daemon");
    };
    assert_eq!(build_digest, "digest-v2");
    v1_task.await.unwrap().unwrap();

    // 2. Start a slow Run on v2 daemon so `active_runs == 1`.
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let rcfg = load_isolated_config(&repo);
    let args = base_run_args();
    let slow_req = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "sleep 0.8; echo done".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let slow_args = args.clone();
    let slow_task = tokio::spawn(async move {
        run_via_daemon_stream(run_stream, &slow_args, slow_req, non_interactive_io()).await
    });

    // Wait until daemon reports `active_runs == 1`.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = query_daemon_status(&cfg_v2).await.unwrap();
        if st.active_runs >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for active run"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 3. While v2 daemon is busy, a v3 client receives `FallbackBusy { active_runs: 1 }`!
    let cfg_v3 = make_daemon_config(&sock_dir, "digest-v3", 30);
    let busy_outcome = connect_or_start_with_spawner(&cfg_v3, false, |_| {
        panic!("must NOT spawn when older daemon is busy");
    })
    .await
    .unwrap();
    assert!(matches!(
        busy_outcome,
        DaemonConnectOutcome::FallbackBusy { active_runs: 1 }
    ));

    // 4. While active_runs > 0 on this Worktree, `--recreate` refuses fast with exit 125!
    let DaemonConnectOutcome::Connected {
        stream: rec_stream, ..
    } = connect_or_start_with_spawner(&cfg_v2, false, |_| Ok(()))
        .await
        .unwrap()
    else {
        panic!("expected connected");
    };
    let mut rec_args = base_run_args();
    rec_args.recreate = true;
    let rec_req = build_daemon_run_request(
        &rcfg,
        &layout,
        &rec_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let rec_res = run_via_daemon_stream(rec_stream, &rec_args, rec_req, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(rec_res.exit_code, 125);
    assert!(
        rec_res
            .report
            .error
            .as_ref()
            .unwrap()
            .message
            .contains("--recreate"),
        "err={:?}",
        rec_res.report.error
    );

    let slow_res = slow_task.await.unwrap().unwrap();
    assert_eq!(slow_res.exit_code, 0);
    assert!(slow_res.report.stdout.as_deref().unwrap().contains("done"));

    let _ = stop_daemon(&cfg_v2).await;
}

#[tokio::test]
async fn daemon_warm_pool_reuse_invalidate_reconnect_and_fast_watched_index() {
    let tmp = SocketTempDir::new();
    let sock_dir = tmp.path().join("run");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();
    for i in 0..20 {
        fs::write(repo.join(format!("file_{i}.txt")), format!("content-{i}")).unwrap();
    }

    let provider = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("sb")));
    let factory = Arc::new(StaticProviderFactory::new(
        Arc::clone(&provider) as Arc<dyn Provider>
    ));
    let dcfg = make_daemon_config(&sock_dir, "digest-warm", 30);
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .unwrap();
    let _srv_task = tokio::spawn(async move { server.serve().await });

    let layout = WorktreeLayout::discover(&repo).unwrap();
    let rcfg = load_isolated_config(&repo);
    let args = base_run_args();

    // Run 1: populates Sandbox, warm pooled session, and watched index.
    let DaemonConnectOutcome::Connected { stream: s1, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req1 = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res1 = run_via_daemon_stream(s1, &args, req1, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res1.exit_code, 0);
    assert!(!res1.report.sync.as_ref().unwrap().fast_path);

    // Run 2: unchanged Worktree reuses warm session and hits watched fast-path!
    let DaemonConnectOutcome::Connected { stream: s2, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req2 = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res2 = run_via_daemon_stream(s2, &args, req2, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0);
    let sync2 = res2.report.sync.as_ref().unwrap();
    assert!(sync2.fast_path, "expected fast-path hit on warm Run");
    assert_eq!(sync2.files_uploaded, 0);
    assert!(
        sync2.duration_ms < 25,
        "warm watched index sync took {}ms",
        sync2.duration_ms
    );

    let st = query_daemon_status(&dcfg).await.unwrap();
    assert_eq!(st.pooled_sessions.len(), 1);
    assert!(st.pooled_sessions[0].connected);
    assert_eq!(st.watched_worktrees.len(), 1);

    // InvalidateSandbox evicts the warm pooled session cleanly.
    let sb_id = st.pooled_sessions[0].sandbox_id.clone();
    best_effort_invalidate_sandbox_at(&dcfg.paths, &dcfg.build_digest, "local", Some(&sb_id), None)
        .await;
    let st_after = query_daemon_status(&dcfg).await.unwrap();
    assert!(st_after.pooled_sessions.is_empty());

    // Run 3 reconnects cleanly, then stop Sandbox behind daemon's back to test 1-shot reconnect!
    let DaemonConnectOutcome::Connected { stream: s3, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req3 = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &["echo".to_string(), "reconnected".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res3 = run_via_daemon_stream(s3, &args, req3, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res3.exit_code, 0);

    // Stop Sandbox without invalidating daemon -> Run 4 must transparently recover via 1-shot reconnect.
    let sbs = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    provider.stop_sandbox(&sbs[0].id).await.unwrap();

    let DaemonConnectOutcome::Connected { stream: s4, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req4 = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &["echo".to_string(), "after-stop".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res4 = run_via_daemon_stream(s4, &args, req4, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res4.exit_code, 0);
    assert!(
        res4.report
            .stdout
            .as_deref()
            .unwrap()
            .contains("after-stop")
    );

    let _ = stop_daemon(&dcfg).await;
}

/// Build a shell command that touches `started` once remote execution begins (strictly after
/// initial delta sync completes), waits for `proceed`, then runs `tail_cmd`.
fn mid_run_barrier_argv(started: &Path, proceed: &Path, tail_cmd: &str) -> Vec<String> {
    vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "printf started > \"$1\"; i=0; while [ ! -f \"$2\" ] && [ \"$i\" -lt 500 ]; do sleep 0.01; i=$((i + 1)); done; {tail_cmd}"
        ),
        "_".to_string(),
        started.display().to_string(),
        proceed.display().to_string(),
    ]
}

/// Wait for `started` to appear, perform a local Worktree file edit, then touch `proceed`.
fn spawn_mid_run_local_edit(
    started: PathBuf,
    proceed: PathBuf,
    target_file: PathBuf,
    content: &'static [u8],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !started.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for remote command barrier `{}`",
                started.display()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fs::write(&target_file, content).unwrap();
        fs::write(&proceed, b"go").unwrap();
    })
}

#[tokio::test]
async fn writeback_mutations_nonzero_exit_signal_skip_ro_pull_conflict_124_and_e1_concurrent_runs()
{
    let tmp = SocketTempDir::new();
    let sock_dir = tmp.path().join("run");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(&repo).unwrap();

    fs::write(repo.join("a.txt"), b"a-v1").unwrap();
    fs::write(repo.join("b.txt"), b"b-v1").unwrap();
    fs::write(repo.join("gone.txt"), b"delete-me").unwrap();
    fs::write(repo.join("tool.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(repo.join("tool.sh"), fs::Permissions::from_mode(0o644)).unwrap();

    let provider = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("sb")));
    let factory = Arc::new(StaticProviderFactory::new(
        Arc::clone(&provider) as Arc<dyn Provider>
    ));
    let dcfg = make_daemon_config(&sock_dir, "digest-wb", 30);
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .unwrap();
    let _srv_task = tokio::spawn(async move { server.serve().await });

    let layout = WorktreeLayout::discover(&repo).unwrap();
    let rcfg = load_isolated_config(&repo);

    // 0. `offrig sync pull` before any Sandbox exists fails fast with SandboxNotFound (exit 125).
    let no_sb_err = sync_pull_with_provider(
        provider.as_ref(),
        &rcfg,
        &layout,
        "local",
        Vec::new(),
        SyncConflictPolicy::Fail,
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(no_sb_err.exit_code(), 125);
    assert_eq!(no_sb_err.error_code(), "sandbox_not_found");

    // 1. Remote edit, create, chmod, symlink, delete + non-zero exit 7 -> ALL write back!
    let args = base_run_args();
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "printf 'a-v2' > a.txt; printf 'created' > new.txt; chmod +x tool.sh; ln -s a.txt link.txt; rm gone.txt; exit 7".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res = run_via_daemon_stream(stream, &args, req, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res.exit_code, 7);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "a-v2");
    assert_eq!(fs::read_to_string(repo.join("new.txt")).unwrap(), "created");
    assert!(!repo.join("gone.txt").exists());
    assert_eq!(
        fs::metadata(repo.join("tool.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        fs::read_link(repo.join("link.txt")).unwrap(),
        PathBuf::from("a.txt")
    );
    let wb1 = res.report.writeback.as_ref().unwrap();
    assert_eq!(wb1.files_written, 4);
    assert_eq!(wb1.files_deleted, 1);

    // 2. Abnormal exit (remote SIGKILL) skips Write-back and preserves local `a.txt`.
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req_kill = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "printf 'corrupt' > a.txt; kill -9 $$".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res_kill = run_via_daemon_stream(stream, &args, req_kill, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res_kill.report.signal, Some(9));
    assert_eq!(
        res_kill
            .report
            .writeback
            .as_ref()
            .unwrap()
            .skipped_reason
            .as_deref(),
        Some("remote_signal")
    );
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "a-v2");

    // 3. `--ro` skips Write-back; `--ro --pull target/art.bin` pulls only the matched Remote-only artifact!
    let mut ro_pull_args = base_run_args();
    ro_pull_args.ro = true;
    ro_pull_args.pull = vec!["target/art.bin".to_string()];
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let req_ro = build_daemon_run_request(
        &rcfg,
        &layout,
        &ro_pull_args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "printf 'ro-ignored' > a.txt; mkdir -p target && printf 'BIN123' > target/art.bin"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res_ro = run_via_daemon_stream(stream, &ro_pull_args, req_ro, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res_ro.exit_code, 0);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "a-v2");
    assert_eq!(
        fs::read_to_string(repo.join("target/art.bin")).unwrap(),
        "BIN123"
    );

    // 4. Atomic exit-124 conflict refusal: remote edits `a.txt` & `b.txt` and exits 5 while
    //    local edits `a.txt` mid-Run -> exit 124 (precedence over 5), ZERO local mutations!
    //    Synchronize via two marker files outside the Worktree so the local edit strictly occurs
    //    after initial delta sync completes and before the remote command exits.
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let conflict_started = tmp.path().join("conflict-started");
    let conflict_proceed = tmp.path().join("conflict-proceed");
    let conflict_argv = mid_run_barrier_argv(
        &conflict_started,
        &conflict_proceed,
        "printf 'remote-a' > a.txt; printf 'remote-b' > b.txt; exit 5",
    );
    let req_conflict = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &conflict_argv,
        non_interactive_io(),
        false,
    )
    .unwrap();
    let local_edit = spawn_mid_run_local_edit(
        conflict_started,
        conflict_proceed,
        repo.join("a.txt"),
        b"local-edit-a",
    );
    let res_conflict = run_via_daemon_stream(stream, &args, req_conflict, non_interactive_io())
        .await
        .unwrap();
    local_edit.await.unwrap();

    assert_eq!(res_conflict.exit_code, 124);
    assert_eq!(
        res_conflict.report.error.as_ref().unwrap().code,
        "writeback_conflict"
    );
    let wb_c = res_conflict.report.writeback.as_ref().unwrap();
    assert_eq!(wb_c.conflicts, vec!["a.txt"]);
    assert_eq!(wb_c.remote_exit_code, Some(5));
    // Atomic guarantee: NEITHER `a.txt` NOR `b.txt` was touched locally!
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "local-edit-a"
    );
    assert_eq!(fs::read_to_string(repo.join("b.txt")).unwrap(), "b-v1");

    // 5. `offrig sync pull --conflict=keep-local` applies clean `b.txt` while keeping local `a.txt`.
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let (_sb, pull_kl) = sync_pull_via_daemon_stream(
        stream,
        DaemonSyncPullRequest {
            layout: layout.clone(),
            config: rcfg.clone(),
            rig: "local".to_string(),
            provider_env: offrig::provider::ProviderRuntimeEnv::default(),
            pull_globs: Vec::new(),
            conflict_policy: SyncConflictPolicy::KeepLocal,
            quiet: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(pull_kl.conflicts, vec!["a.txt"]);
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "local-edit-a"
    );
    assert_eq!(fs::read_to_string(repo.join("b.txt")).unwrap(), "remote-b");

    // 6. `offrig sync pull --force` (Overwrite) overwrites `a.txt` even after Sandbox is stopped!
    let sbs = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    provider.stop_sandbox(&sbs[0].id).await.unwrap();
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let (_sb, pull_force) = sync_pull_via_daemon_stream(
        stream,
        DaemonSyncPullRequest {
            layout: layout.clone(),
            config: rcfg.clone(),
            rig: "local".to_string(),
            provider_env: offrig::provider::ProviderRuntimeEnv::default(),
            pull_globs: Vec::new(),
            conflict_policy: SyncConflictPolicy::Overwrite,
            quiet: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(pull_force.files_written, 1);
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "remote-a");

    // 7. E1 concurrent-Run scenario WITHOUT false conflicts:
    //    Run A and Run B both start at `a.txt == "remote-a"`.
    //    Run A edits `a.txt` -> "from-A" and finishes first.
    //    Run B edits `other.txt` -> "from-B" (leaving `a.txt` untouched) and finishes second.
    //    Run B MUST succeed with exit 0 and ZERO false conflict on `a.txt`!
    let DaemonConnectOutcome::Connected { stream: sa, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let DaemonConnectOutcome::Connected {
        stream: sb_stream, ..
    } = connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    else {
        panic!("expected connected");
    };
    let req_a = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "sleep 0.1; printf 'from-A' > a.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let req_b = build_daemon_run_request(
        &rcfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "sleep 0.45; printf 'from-B' > other.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();

    let (res_a, res_b) = tokio::join!(
        run_via_daemon_stream(sa, &args, req_a, non_interactive_io()),
        run_via_daemon_stream(sb_stream, &args, req_b, non_interactive_io()),
    );
    assert_eq!(res_a.unwrap().exit_code, 0);
    assert_eq!(
        res_b.unwrap().exit_code,
        0,
        "Run B must NOT suffer a false conflict from Run A's committed edit on a.txt (E1)"
    );
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "from-A");
    assert_eq!(
        fs::read_to_string(repo.join("other.txt")).unwrap(),
        "from-B"
    );

    // 8. `--conflict=overwrite` CLI flag on Run overwrites a conflicting local edit cleanly.
    let mut ow_args = base_run_args();
    ow_args.conflict = Some(ConflictPolicyArg::Overwrite);
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let ow_started = tmp.path().join("overwrite-started");
    let ow_proceed = tmp.path().join("overwrite-proceed");
    let ow_argv = mid_run_barrier_argv(&ow_started, &ow_proceed, "printf 'remote-win' > a.txt");
    let req_ow = build_daemon_run_request(
        &rcfg,
        &layout,
        &ow_args,
        &ow_argv,
        non_interactive_io(),
        false,
    )
    .unwrap();
    let edit_ow =
        spawn_mid_run_local_edit(ow_started, ow_proceed, repo.join("a.txt"), b"local-lose");
    let res_ow = run_via_daemon_stream(stream, &ow_args, req_ow, non_interactive_io())
        .await
        .unwrap();
    edit_ow.await.unwrap();
    assert_eq!(res_ow.exit_code, 0);
    assert_eq!(
        fs::read_to_string(repo.join("a.txt")).unwrap(),
        "remote-win"
    );

    let _ = stop_daemon(&dcfg).await;
}

#[tokio::test]
async fn linked_worktree_git_commands_and_credential_stripping_work_end_to_end() {
    let tmp = SocketTempDir::new();
    let main_repo = tmp.path().join("main");
    let linked_wt = tmp.path().join("linked");
    fs::create_dir_all(&main_repo).unwrap();

    git(&main_repo, &["init", "-b", "main"]);
    git(
        &main_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://ghp_secret_leak_check@github.com/org/demo.git",
        ],
    );
    fs::write(main_repo.join("app.txt"), b"line1\n").unwrap();
    git(&main_repo, &["add", "app.txt"]);
    git(&main_repo, &["commit", "-m", "init"]);
    git(
        &main_repo,
        &["worktree", "add", "-b", "feat", linked_wt.to_str().unwrap()],
    );

    // Dirty a tracked file in the linked worktree so `git diff` has output!
    fs::write(linked_wt.join("app.txt"), b"line1\nline2\n").unwrap();

    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sb"));
    let layout = WorktreeLayout::discover(&linked_wt).unwrap();
    let cfg = load_isolated_config(&linked_wt);
    let mut args = base_run_args();
    args.no_daemon = true;

    let res = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "git rev-parse HEAD && git diff -- app.txt && cat .git/config".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0, "stderr={:?}", res.report.stderr);
    let out = res.report.stdout.as_deref().unwrap();
    assert!(out.contains("+line2"), "expected git diff output: {out}");
    assert!(
        out.contains("https://github.com/org/demo.git"),
        "expected sanitized origin URL: {out}"
    );
    assert!(
        !out.contains("ghp_secret_leak_check"),
        "credential token MUST NOT appear in /workspace/.git/config: {out}"
    );
}

#[tokio::test]
async fn daemon_pool_watch_lru_never_evicts_active_worktrees_and_digest_hook_works() {
    use offrig::daemon::compute_current_exe_build_digest_with_override;
    use offrig::daemon::pool::DaemonPool;

    // 1. Build-digest override hook works without touching ambient env.
    assert_eq!(
        compute_current_exe_build_digest_with_override(Some("test-digest-override")).unwrap(),
        "test-digest-override"
    );
    let tmp = SocketTempDir::new();
    let wt1 = tmp.path().join("wt1");
    let wt2 = tmp.path().join("wt2");
    let wt3 = tmp.path().join("wt3");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    fs::create_dir_all(&wt3).unwrap();
    let dcfg = make_daemon_config(&wt1, "initial", 30).with_build_digest("overridden-digest");
    assert_eq!(dcfg.build_digest, "overridden-digest");

    // 2. Watch LRU eviction skips active Worktrees (evicts oldest idle instead).
    let l1 = WorktreeLayout::discover(&wt1).unwrap();
    let l2 = WorktreeLayout::discover(&wt2).unwrap();
    let l3 = WorktreeLayout::discover(&wt3).unwrap();

    let pool = DaemonPool::new(2);
    let _w1 = pool.get_or_create_watch(&l1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let _w2 = pool.get_or_create_watch(&l2).await;

    // Mark `wt1` (the OLDEST watch) as actively running a command on a pooled slot.
    let slot1 = pool
        .get_or_create_slot("local", "local:auto", "sb-wt1", &l1.worktree_hash)
        .await;
    let _active_guard = pool.begin_run(Some(slot1));

    // Adding a 3rd watch must evict `wt2` (idle), NOT `wt1` (active)!
    let _w3 = pool.get_or_create_watch(&l3).await;
    let watched_hashes: Vec<String> = pool
        .snapshot_status()
        .await
        .1
        .into_iter()
        .map(|s| s.worktree_hash)
        .collect();
    assert!(
        watched_hashes.contains(&l1.worktree_hash),
        "active Worktree wt1 must not be evicted: {watched_hashes:?}"
    );
    assert!(
        !watched_hashes.contains(&l2.worktree_hash),
        "idle Worktree wt2 should be LRU-evicted: {watched_hashes:?}"
    );
    assert!(
        watched_hashes.contains(&l3.worktree_hash),
        "new Worktree wt3 must be registered: {watched_hashes:?}"
    );
}

#[tokio::test]
async fn daemon_client_idle_stop_drains_before_self_exit_and_pushes_supervisor_headstart() {
    let tmp = SocketTempDir::new();
    let wt = tmp.path().join("wt");
    let fake_root = tmp.path().join("fake");
    let daemon_dir = tmp.path().join("daemon");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&fake_root).unwrap();
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::write(wt.join("offrig.toml"), "[resources]\nidle_minutes = 5\n").unwrap();

    // 1. `--no-daemon` pushes exact `idle_minutes = 5` to CreateSandboxReq / supervisor.
    let no_daemon_provider =
        FakeProvider::new(offrigd_bin(), fake_root.join("nodaemon")).with_client_idle_stop(true);
    let cfg = load_isolated_config(&wt);
    let layout = WorktreeLayout::discover(&wt).unwrap();
    let mut args = base_run_args();
    args.no_daemon = true;
    let out = run_with_provider_and_config(
        &no_daemon_provider,
        &cfg,
        &layout,
        &args,
        &["true".into()],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        no_daemon_provider.recorded_create_idle_minutes(),
        vec![Some(5)],
        "--no-daemon must push exact idle_minutes"
    );

    // 2. Daemon-proxied Run pushes `idle_minutes + 1` (6) to supervisor, keeps daemon alive
    //    past its own short idle_timeout until `stop_sandbox_on_idle` fires, then self-exits.
    let provider = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("daemon")).with_client_idle_stop(true),
    );
    let factory: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(Arc::clone(
        &provider,
    )
        as Arc<dyn Provider>));
    let mut dcfg = make_daemon_config(&daemon_dir, "idle-stop-digest", 1);
    dcfg.idle_timeout = Duration::from_millis(150);
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bind daemon");
    // Scale 1 "minute" = 140ms -> idle_minutes=5 => 700ms (> daemon idle_timeout 150ms,
    // leaving generous headroom around the 250ms mid-window assertion under CI load).
    server
        .pool()
        .set_client_idle_test_timings(Duration::from_millis(140), Duration::from_millis(20));
    let serve_task = tokio::spawn(async move { server.serve().await });

    let mut run_args = base_run_args();
    run_args.no_daemon = false;
    let stream = match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon"),
    };
    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["true".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res = run_via_daemon_stream(stream, &run_args, req, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(
        provider.recorded_create_idle_minutes(),
        vec![Some(6)],
        "daemon-proxied Run must push idle_minutes + 1 head start"
    );

    // After 250ms (> daemon idle_timeout 150ms, << client idle stop 700ms), daemon must STILL be alive!
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !serve_task.is_finished(),
        "daemon must stay alive while client-idle-stop slot is armed"
    );
    assert!(
        provider.idle_stop_calls().is_empty(),
        "stop_sandbox_on_idle should not have fired yet"
    );

    // Wait for client idle stop to fire AND daemon to cleanly self-exit once drained.
    tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .expect("daemon should self-exit after client idle-stop drains")
        .unwrap()
        .unwrap();
    assert_eq!(
        provider.idle_stop_calls().len(),
        1,
        "stop_sandbox_on_idle should have fired once"
    );
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 1);
    assert_eq!(sandboxes[0].state, offrig::provider::SandboxState::Stopped);
}

#[tokio::test]
async fn daemon_client_idle_stop_backoff_disarms_and_explicit_stop_exits_immediately() {
    let tmp = SocketTempDir::new();
    let case_dir = tmp.path().join("client-idle-backoff");
    let wt = case_dir.join("wt");
    let fake_root = case_dir.join("fake");
    let daemon_dir1 = case_dir.join("daemon1");
    let daemon_dir2 = case_dir.join("daemon2");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&fake_root).unwrap();
    fs::create_dir_all(&daemon_dir1).unwrap();
    fs::create_dir_all(&daemon_dir2).unwrap();
    fs::write(wt.join("offrig.toml"), "[resources]\nidle_minutes = 1\n").unwrap();

    let cfg = load_isolated_config(&wt);
    let layout = WorktreeLayout::discover(&wt).unwrap();

    // 1. 5 consecutive failures disarm the timer so the daemon self-exits instead of pinning forever.
    let provider1 = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("daemon1")).with_client_idle_stop(true),
    );
    provider1.set_idle_stop_failures(10);
    let factory1: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(Arc::clone(
        &provider1,
    )
        as Arc<dyn Provider>));
    let mut dcfg1 = make_daemon_config(&daemon_dir1, "backoff-digest", 1);
    dcfg1.idle_timeout = Duration::from_millis(80);
    let server1 = BoundDaemonServer::bind(dcfg1.clone(), factory1)
        .unwrap()
        .expect("bind daemon1");
    server1
        .pool()
        .set_client_idle_test_timings(Duration::from_millis(30), Duration::from_millis(10));
    let task1 = tokio::spawn(async move { server1.serve().await });

    let run_args1 = base_run_args();
    let stream1 = match connect_or_start_with_spawner(&dcfg1, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon1"),
    };
    let req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args1,
        &["true".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res1 = run_via_daemon_stream(stream1, &run_args1, req1, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res1.exit_code, 0);

    tokio::time::timeout(Duration::from_secs(4), task1)
        .await
        .expect("daemon should disarm after 5 failures and self-exit")
        .unwrap()
        .unwrap();
    assert_eq!(
        provider1.idle_stop_calls().len(),
        5,
        "must stop retrying and disarm after 5 consecutive failures"
    );

    // 2. Explicit `offrig daemon stop` exits immediately even with a long armed client-idle-stop slot.
    let provider2 = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("daemon2")).with_client_idle_stop(true),
    );
    let factory2: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(Arc::clone(
        &provider2,
    )
        as Arc<dyn Provider>));
    let dcfg2 = make_daemon_config(&daemon_dir2, "stop-digest", 30);
    let server2 = BoundDaemonServer::bind(dcfg2.clone(), factory2)
        .unwrap()
        .expect("bind daemon2");
    // Normal 60s unit => armed for 60s.
    let task2 = tokio::spawn(async move { server2.serve().await });

    let run_args2 = base_run_args();
    let stream2 = match connect_or_start_with_spawner(&dcfg2, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon2"),
    };
    let req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args2,
        &["true".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res2 = run_via_daemon_stream(stream2, &run_args2, req2, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0);

    assert!(stop_daemon(&dcfg2).await.unwrap());
    tokio::time::timeout(Duration::from_secs(2), task2)
        .await
        .expect("explicit daemon stop must exit immediately even when client-idle-stop is armed")
        .unwrap()
        .unwrap();
    assert!(provider2.idle_stop_calls().is_empty());
}

#[tokio::test]
async fn daemon_client_idle_stop_serializes_concurrent_run_and_reconcile_retains_active_provider() {
    use offrig::daemon::pool::DaemonPool;

    let tmp = SocketTempDir::new();
    let case_dir = tmp.path().join("client-idle-serialize");
    let wt = case_dir.join("wt");
    let fake_root = case_dir.join("fake");
    let daemon_dir = case_dir.join("daemon");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&fake_root).unwrap();
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::write(wt.join("offrig.toml"), "[resources]\nidle_minutes = 1\n").unwrap();

    // 1. `reconcile_rig_endpoint` retains `rig_providers` for an active slot on an old fingerprint
    //    so its client-idle-stop timer still fires once the active Run completes.
    let pool = DaemonPool::new(4);
    pool.set_client_idle_test_timings(Duration::from_millis(10), Duration::from_millis(10));
    let old_prov = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("reconcile")).with_client_idle_stop(true),
    );
    pool.register_rig_provider("m", "fp-old", Arc::clone(&old_prov) as Arc<dyn Provider>)
        .await;
    let slot = pool
        .get_or_create_slot("m", "fp-old", "sb-old", "wt1")
        .await;
    slot.configure_client_idle_stop(Some(Duration::from_millis(10)))
        .await;
    let run_guard = pool.begin_run(Some(Arc::clone(&slot)));
    pool.reconcile_rig_endpoint("m", "fp-new").await;
    drop(run_guard);
    tokio::time::sleep(Duration::from_millis(25)).await;
    pool.drive_client_idle_stops().await;
    // Wait briefly for the spawned stop_sandbox_on_idle task to run.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while old_prov.idle_stop_calls().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        old_prov.idle_stop_calls(),
        vec!["sb-old".to_string()],
        "reconcile_rig_endpoint must retain rig_providers for active slots"
    );

    // 2. Concurrent incoming Run for the same Worktree while `stop_sandbox_on_idle` is in flight
    //    serializes behind the in-flight idle stop, restarts the Sandbox, and succeeds!
    let provider = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("serialize")).with_client_idle_stop(true),
    );
    provider.set_idle_stop_delay(Some(Duration::from_millis(300)));
    let factory: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(Arc::clone(
        &provider,
    )
        as Arc<dyn Provider>));
    let dcfg = make_daemon_config(&daemon_dir, "ser-digest", 30);
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bind daemon");
    server
        .pool()
        .set_client_idle_test_timings(Duration::from_millis(40), Duration::from_millis(10));
    let serve_task = tokio::spawn(async move { server.serve().await });

    let cfg = load_isolated_config(&wt);
    let layout = WorktreeLayout::discover(&wt).unwrap();
    let run_args = base_run_args();

    // Run 1 starts the Sandbox and arms client-idle-stop (40ms).
    let stream1 = match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon"),
    };
    let req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["true".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res1 = run_via_daemon_stream(stream1, &run_args, req1, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res1.exit_code, 0);

    // Wait until `stop_sandbox_on_idle` is actively in flight (inside its 300ms delay).
    let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while provider.idle_stop_calls().is_empty() && std::time::Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        provider.idle_stop_calls().len(),
        1,
        "expected stop_sandbox_on_idle to be in flight"
    );

    // Dispatch Run 2 immediately while idle stop is still mid-flight!
    let t_run2 = std::time::Instant::now();
    let stream2 = match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon for Run 2"),
    };
    let req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["/bin/sh".into(), "-c".into(), "echo concurrent-ok".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res2 = run_via_daemon_stream(stream2, &run_args, req2, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res2.exit_code, 0, "stderr={:?}", res2.report.stderr);
    assert!(
        t_run2.elapsed() >= Duration::from_millis(150),
        "Run 2 should serialize behind in-flight stop_sandbox_on_idle (elapsed={:?})",
        t_run2.elapsed()
    );
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 1);
    assert_eq!(
        sandboxes[0].state,
        offrig::provider::SandboxState::Running,
        "Sandbox must be Running after serialized Run 2 completes"
    );

    assert!(stop_daemon(&dcfg).await.unwrap());
    tokio::time::timeout(Duration::from_secs(2), serve_task)
        .await
        .expect("daemon stop")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn daemon_client_idle_stop_transient_failure_reuses_slot_for_immediate_run() {
    let tmp = SocketTempDir::new();
    let case_dir = tmp.path().join("client-idle-transient-reuse");
    let wt = case_dir.join("wt");
    let fake_root = case_dir.join("fake");
    let daemon_dir = case_dir.join("daemon");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&fake_root).unwrap();
    fs::create_dir_all(&daemon_dir).unwrap();
    fs::write(wt.join("offrig.toml"), "[resources]\nidle_minutes = 1\n").unwrap();
    fs::write(wt.join("marker.txt"), "v1\n").unwrap();

    let provider = Arc::new(
        FakeProvider::new(offrigd_bin(), fake_root.join("daemon")).with_client_idle_stop(true),
    );
    // Fail the first idle-stop attempt transiently, then succeed on the subsequent attempt.
    provider.set_idle_stop_failures(1);
    let factory: Arc<dyn ProviderFactory> = Arc::new(StaticProviderFactory::new(Arc::clone(
        &provider,
    )
        as Arc<dyn Provider>));
    let mut dcfg = make_daemon_config(&daemon_dir, "transient-reuse-digest", 1);
    dcfg.idle_timeout = Duration::from_millis(120);
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bind daemon");
    let pool = server.pool();
    // 1 "minute" = 50ms idle timeout; long 5s backoff ensures Run 2 arrives strictly before retry.
    pool.set_client_idle_test_timings(Duration::from_millis(50), Duration::from_secs(5));
    let serve_task = tokio::spawn(async move { server.serve().await });

    let cfg = load_isolated_config(&wt);
    let layout = WorktreeLayout::discover(&wt).unwrap();
    let run_args = base_run_args();

    // Run 1 populates the warm pooled slot and arms client idle stop (50ms).
    let stream1 = match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon for Run 1"),
    };
    let req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["cat".into(), "marker.txt".into()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res1 = run_via_daemon_stream(stream1, &run_args, req1, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res1.exit_code, 0, "stderr={:?}", res1.report.stderr);
    assert_eq!(res1.report.stdout.as_deref().map(str::trim), Some("v1"));

    // Wait for the first (transiently failing) idle-stop attempt to fire and enter Backoff.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while provider.idle_stop_calls().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(provider.idle_stop_calls().len(), 1);
    pool.wait_idle_stops_for_worktree("local", &layout.worktree_hash)
        .await;
    assert!(
        pool.has_armed_client_idle_stops().await,
        "slot must remain armed in Backoff after transient idle-stop failure"
    );
    let (sessions_after_fail, _) = pool.snapshot_status().await;
    assert_eq!(
        sessions_after_fail.len(),
        1,
        "slot must remain in DaemonPool after transient idle-stop failure"
    );
    assert!(
        !sessions_after_fail[0].connected,
        "warm WorkerSession must be disconnected after idle-stop attempt"
    );

    let sb_id_before = sessions_after_fail[0].sandbox_id.clone();

    // Dispatch Run 2 immediately while the slot is in Backoff (before the 5s retry delay).
    let stream2 = match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
        .await
        .unwrap()
    {
        DaemonConnectOutcome::Connected { stream, .. } => stream,
        _ => panic!("expected connected daemon for Run 2"),
    };
    let req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &[
            "/bin/sh".into(),
            "-c".into(),
            "cat marker.txt && echo reused-ok > reused.txt".into(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let res2 = run_via_daemon_stream(stream2, &run_args, req2, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(
        res2.exit_code, 0,
        "immediate Run after transient idle-stop failure must succeed; stderr={:?}",
        res2.report.stderr
    );
    assert_eq!(res2.report.stdout.as_deref().map(str::trim), Some("v1"));
    assert_eq!(
        fs::read_to_string(wt.join("reused.txt")).unwrap().trim(),
        "reused-ok",
        "reused slot must complete Write-back cleanly after session reconnect"
    );
    let (sessions_after_run2, _) = pool.snapshot_status().await;
    assert_eq!(sessions_after_run2.len(), 1);
    assert_eq!(sessions_after_run2[0].sandbox_id, sb_id_before);
    assert!(
        sessions_after_run2[0].connected,
        "reused slot must be connected after immediate Run 2"
    );

    // Re-armed idle stop after Run 2 must succeed on the next idle window and let the daemon exit.
    tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .expect("daemon should cleanly stop Sandbox and self-exit after reused Run completes")
        .unwrap()
        .unwrap();
    assert_eq!(provider.idle_stop_calls().len(), 2);
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 1);
    assert_eq!(sandboxes[0].state, offrig::provider::SandboxState::Stopped);
}
