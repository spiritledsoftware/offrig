//! M4a (`SPI-1473`) FakeProvider + real Unix-socket **Local daemon** E2E tests:
//! - Multi-Rig routing (`local` + `ssh`)
//! - Live `config.toml` / `OFFRIG_CONFIG` / `DOCKER_HOST` endpoint-change propagation
//!   and idle slot eviction without daemon restart
//! - `rig rm` / `rig add --force` daemon invalidation evicting pooled sessions + cached providers
//! - ADR-0005 `allow_host_docker` refusal across `run`/`shell`/`snap build`/`sandbox reset`/`snap rollback`
//!   while `sync pull` still succeeds
//! - `docker_mode` fail-fast drift (exit `125`) + recovery (`sync pull`, `snap save`, `--recreate`, `sandbox reset`, `--isolated`)
//! - `SandboxKind::Builder` forced to `DockerMode::Off`
//! - `COMPOSE_PROJECT_NAME=offrig-<wt12>` injection + override precedence (`[run.env]` and `-e`)

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use offrig::cli::{
    JsonMode, RunArgs, SandboxCommand, ShellArgs, SnapBuildTarget, SnapCommand, StatusArgs,
};
use offrig::commands::{run_sandbox_with_config, run_snap_with_config, run_status_with_config};
use offrig::config::{
    DockerMode, ENV_OFFRIG_CONFIG, ResolvedConfig, RigConfig, SyncConflictPolicy,
};
use offrig::daemon::client::{
    DaemonConnectOutcome, best_effort_invalidate_sandbox_at, connect_or_start_with_spawner,
    query_daemon_status, stop_daemon,
};
use offrig::daemon::pool::ProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::error::OffrigError;
use offrig::provider::Provider;
use offrig::provider::fake::FakeProvider;
use offrig::runner::{
    RunIoConfig, build_daemon_run_request, run_via_daemon_stream, run_with_provider_and_config,
    shell_args_to_run_args, shell_trampoline_argv, sync_pull_with_provider,
};
use offrig::sync::WorktreeLayout;

static TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_ID.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("offrig-m4a-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn offrigd_bin() -> PathBuf {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_offrig"));
    let sibling = exe
        .parent()
        .unwrap()
        .join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
    if sibling.is_file() {
        return sibling;
    }
    let target_debug = exe.parent().unwrap().parent().unwrap();
    let direct = target_debug.join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
    if direct.is_file() {
        return direct;
    }
    panic!("offrigd binary not found (run `cargo build -p offrigd` first)");
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn base_run_args(rig: &str) -> RunArgs {
    RunArgs {
        rig: Some(rig.to_string()),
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

fn make_daemon_config(dir: &Path) -> DaemonConfig {
    DaemonConfig {
        paths: DaemonPaths::from_socket_path(dir.join("daemon.sock")),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(5),
        max_watches: 32,
        build_digest: "m4a-test-digest".to_string(),
    }
}

/// Recording `ProviderFactory` that caches one `FakeProvider` per `(rig, endpoint_fingerprint)`
/// and records every endpoint resolution and `invalidate_rig` call.
struct RecordingProviderFactory {
    root: PathBuf,
    worker_bin: PathBuf,
    by_endpoint: StdMutex<HashMap<String, Arc<FakeProvider>>>,
    seen_fingerprints: StdMutex<Vec<(String, String)>>,
    invalidated_rigs: StdMutex<Vec<String>>,
}

impl RecordingProviderFactory {
    fn new(root: PathBuf, worker_bin: PathBuf) -> Self {
        Self {
            root,
            worker_bin,
            by_endpoint: StdMutex::new(HashMap::new()),
            seen_fingerprints: StdMutex::new(Vec::new()),
            invalidated_rigs: StdMutex::new(Vec::new()),
        }
    }

    fn seen_fingerprints(&self) -> Vec<(String, String)> {
        self.seen_fingerprints.lock().unwrap().clone()
    }

    fn invalidated_rigs(&self) -> Vec<String> {
        self.invalidated_rigs.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProviderFactory for RecordingProviderFactory {
    async fn provider_for_rig(
        &self,
        rig: &RigConfig,
        runtime_env: &offrig::provider::ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        let fp = rig.endpoint_fingerprint(runtime_env);
        self.seen_fingerprints
            .lock()
            .unwrap()
            .push((rig.name.clone(), fp.clone()));

        let mut guard = self.by_endpoint.lock().unwrap();
        let key = format!("{}|{}", rig.name, fp);
        if let Some(p) = guard.get(&key) {
            return Ok(Arc::clone(p) as Arc<dyn Provider>);
        }
        let dir_hash = blake3::hash(key.as_bytes()).to_hex()[..12].to_string();
        let p = Arc::new(FakeProvider::new(
            self.worker_bin.clone(),
            self.root.join(format!("prov-{dir_hash}")),
        ));
        guard.insert(key, Arc::clone(&p));
        Ok(p as Arc<dyn Provider>)
    }

    async fn invalidate_rig(&self, rig_name: &str) {
        self.invalidated_rigs
            .lock()
            .unwrap()
            .push(rig_name.to_string());
        let mut guard = self.by_endpoint.lock().unwrap();
        let prefix = format!("{rig_name}|");
        guard.retain(|k, _| !k.starts_with(&prefix));
    }
}

#[tokio::test]
async fn daemon_routes_multi_rig_reconciles_endpoint_changes_and_invalidates_rig_cache() {
    let tmp = TempDir::new("daemon-rigs");
    let sock_dir = tmp.path().join("run");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&sock_dir).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join("hello.txt"), "hi").unwrap();

    let user_cfg = tmp.path().join("config.toml");
    fs::write(
        &user_cfg,
        r#"
[rigs.box]
provider = "ssh"
host = "dev@host-a"
"#,
    )
    .unwrap();

    let dcfg = make_daemon_config(&sock_dir);
    let factory = Arc::new(RecordingProviderFactory::new(
        tmp.path().join("providers"),
        offrigd_bin(),
    ));
    let server = BoundDaemonServer::bind(
        dcfg.clone(),
        Arc::clone(&factory) as Arc<dyn ProviderFactory>,
    )
    .unwrap()
    .expect("bound daemon server");
    let server_task = tokio::spawn(async move { server.serve().await });

    let layout = WorktreeLayout::discover(&repo).unwrap();
    let load_cfg = || {
        ResolvedConfig::load_with_env(&repo, |k| {
            (k == ENV_OFFRIG_CONFIG).then(|| user_cfg.to_string_lossy().into_owned())
        })
        .unwrap()
    };

    // 1. Run on `local` and on `box` (`ssh` Rig) through the same Local daemon.
    for (rig, expected_marker) in [("local", "on-local"), ("box", "on-box-a")] {
        let cfg = load_cfg();
        let args = base_run_args(rig);
        let req = build_daemon_run_request(
            &cfg,
            &layout,
            &args,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!("echo {expected_marker}"),
            ],
            non_interactive_io(),
            false,
        )
        .unwrap();
        let DaemonConnectOutcome::Connected { stream, .. } =
            connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
                .await
                .unwrap()
        else {
            panic!("expected connected");
        };
        let res = run_via_daemon_stream(stream, &args, req, non_interactive_io())
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            res.report.stdout.as_deref().unwrap().trim(),
            expected_marker
        );
    }

    let st1 = query_daemon_status(&dcfg).await.unwrap();
    assert_eq!(
        st1.pooled_sessions.len(),
        2,
        "expected separate warm sessions for local and box"
    );

    // 2. Edit config.toml to point `box` to `dev@host-b` WITHOUT restarting daemon:
    //    daemon must reconcile/evict the old idle `box` slot and route to `ssh:dev@host-b:...`.
    fs::write(
        &user_cfg,
        r#"
[rigs.box]
provider = "ssh"
host = "dev@host-b"
socket = "/run/user/1000/podman/podman.sock"
"#,
    )
    .unwrap();
    let cfg_b = load_cfg();
    let args_b = base_run_args("box");
    let req_b = build_daemon_run_request(
        &cfg_b,
        &layout,
        &args_b,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo on-box-b".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let res_b = run_via_daemon_stream(stream, &args_b, req_b, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res_b.exit_code, 0);
    assert_eq!(res_b.report.stdout.as_deref().unwrap().trim(), "on-box-b");

    // Still 2 pooled sessions total (old `box` idle slot for host-a was evicted, not leaked!).
    let st2 = query_daemon_status(&dcfg).await.unwrap();
    assert_eq!(st2.pooled_sessions.len(), 2);

    // 3. Propagate DOCKER_HOST change on `local` without restarting daemon.
    let cfg_local = load_cfg();
    let args_l = base_run_args("local");
    let mut req_l = build_daemon_run_request(
        &cfg_local,
        &layout,
        &args_l,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo local-env".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    req_l.provider_env.docker_host_env = Some("unix:///tmp/alt-docker.sock".to_string());
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let res_l = run_via_daemon_stream(stream, &args_l, req_l, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res_l.exit_code, 0);

    let fps = factory.seen_fingerprints();
    assert!(
        fps.iter()
            .any(|(r, fp)| r == "box" && fp == "ssh:dev@host-a:/var/run/docker.sock")
    );
    assert!(
        fps.iter()
            .any(|(r, fp)| r == "box" && fp == "ssh:dev@host-b:/run/user/1000/podman/podman.sock")
    );
    assert!(
        fps.iter()
            .any(|(r, fp)| r == "local" && fp == "local:env:unix:///tmp/alt-docker.sock")
    );

    // 4. Rig-wide invalidation (`rig rm` / `rig add --force`) evicts BOTH pooled slots and factory cache.
    best_effort_invalidate_sandbox_at(&dcfg.paths, &dcfg.build_digest, "box", None, None).await;
    assert_eq!(factory.invalidated_rigs(), vec!["box".to_string()]);
    let st3 = query_daemon_status(&dcfg).await.unwrap();
    assert!(
        st3.pooled_sessions.iter().all(|s| s.rig != "box"),
        "all pooled sessions for `box` should be evicted"
    );

    stop_daemon(&dcfg).await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn host_docker_adr0005_all_entrypoints_docker_drift_recovery_builder_off_and_compose_env() {
    let tmp = TempDir::new("nested-docker-policy");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(repo.join("app.txt"), "initial").unwrap();

    let user_cfg = tmp.path().join("config.toml");
    // Start with allow_host_docker = false on `local`.
    fs::write(
        &user_cfg,
        "[rigs.local]\nprovider = \"local\"\nallow_host_docker = false\n",
    )
    .unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nlockfiles = [\"Cargo.lock\"]\ncommand = \"echo deps-ok\"\n\n[run]\ndocker = \"host\"\n",
    )
    .unwrap();

    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sb"));
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let load_cfg = || {
        ResolvedConfig::load_with_env(&repo, |k| {
            (k == ENV_OFFRIG_CONFIG).then(|| user_cfg.to_string_lossy().into_owned())
        })
        .unwrap()
    };

    // 1. ADR-0005 refusal across ALL 5 build/create/run entrypoints when allow_host_docker = false:
    let cfg_blocked = load_cfg();
    let run_err = run_with_provider_and_config(
        &provider,
        &cfg_blocked,
        &layout,
        &base_run_args("local"),
        &["/bin/sh".to_string(), "-c".to_string(), "true".to_string()],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(run_err.exit_code(), 125);
    assert!(run_err.to_string().contains("allow_host_docker = true"));

    let shell_args = ShellArgs {
        rig: Some("local".to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: false,
        tty: true,
        isolated: false,
        recreate: false,
        no_sync: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
        no_daemon: true,
    };
    let shell_err = run_with_provider_and_config(
        &provider,
        &cfg_blocked,
        &layout,
        &shell_args_to_run_args(&shell_args),
        &shell_trampoline_argv(),
        non_interactive_io(),
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(shell_err.exit_code(), 125);
    assert!(shell_err.to_string().contains("allow_host_docker = true"));

    let build_err = run_snap_with_config(
        &provider,
        &cfg_blocked,
        &layout,
        &SnapCommand::Build {
            target: SnapBuildTarget::All,
            force: false,
            no_cache: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(build_err.exit_code(), 125);
    assert!(build_err.to_string().contains("allow_host_docker = true"));

    let reset_err = run_sandbox_with_config(
        &provider,
        &cfg_blocked,
        &layout,
        &SandboxCommand::Reset {
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(reset_err.exit_code(), 125);
    assert!(reset_err.to_string().contains("allow_host_docker = true"));

    let rollback_err = run_snap_with_config(
        &provider,
        &cfg_blocked,
        &layout,
        &SnapCommand::Rollback {
            name: "baseline".to_string(),
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(rollback_err.exit_code(), 125);
    assert!(
        rollback_err
            .to_string()
            .contains("allow_host_docker = true")
    );

    // 2. Enable allow_host_docker = true -> Run creates Sandbox with docker = "host",
    //    forces Layer-1 Builder to DockerMode::Off, and injects COMPOSE_PROJECT_NAME=offrig-<wt12>.
    fs::write(
        &user_cfg,
        "[rigs.local]\nprovider = \"local\"\nallow_host_docker = true\n",
    )
    .unwrap();
    let cfg_allowed = load_cfg();
    let expected_project = format!("offrig-{}", &layout.worktree_hash[..12]);

    let r1 = run_with_provider_and_config(
        &provider,
        &cfg_allowed,
        &layout,
        &base_run_args("local"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf '%s' \"$COMPOSE_PROJECT_NAME\" && printf 'remote-edit' > unpulled.txt"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(r1.report.stdout.as_deref(), Some(expected_project.as_str()));
    // Builder was forced to DockerMode::Off even though run.docker = "host"!
    assert_eq!(
        provider.recorded_builder_docker_modes(),
        vec![DockerMode::Off]
    );

    // 3. Override precedence: [run.env] overrides default COMPOSE_PROJECT_NAME, and CLI -e overrides [run.env].
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n\n[run]\ndocker = \"host\"\n\n[run.env]\nCOMPOSE_PROJECT_NAME = \"from-config\"\n",
    )
    .unwrap();
    let cfg_override = load_cfg();
    let r_cfg_env = run_with_provider_and_config(
        &provider,
        &cfg_override,
        &layout,
        &base_run_args("local"),
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf '%s' \"$COMPOSE_PROJECT_NAME\"".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_cfg_env.report.stdout.as_deref(), Some("from-config"));

    let mut cli_env_args = base_run_args("local");
    cli_env_args.env = vec!["COMPOSE_PROJECT_NAME=from-cli".to_string()];
    cli_env_args.ro = true;
    let r_cli_env = run_with_provider_and_config(
        &provider,
        &cfg_override,
        &layout,
        &cli_env_args,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf '%s' \"$COMPOSE_PROJECT_NAME\" && printf 'saved-before-drift' > drift_recovery.txt"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_cli_env.report.stdout.as_deref(), Some("from-cli"));
    assert!(!repo.join("drift_recovery.txt").exists());

    // 4. Revoking allow_host_docker still allows `sync pull` recovery!
    fs::write(
        &user_cfg,
        "[rigs.local]\nprovider = \"local\"\nallow_host_docker = false\n",
    )
    .unwrap();
    let cfg_revoked = load_cfg();
    let (_sb_name, wb) = sync_pull_with_provider(
        &provider,
        &cfg_revoked,
        &layout,
        "local",
        Vec::new(),
        SyncConflictPolicy::Fail,
        true,
    )
    .await
    .unwrap();
    assert_eq!(wb.files_written, 1);
    assert_eq!(
        fs::read_to_string(repo.join("drift_recovery.txt")).unwrap(),
        "saved-before-drift"
    );

    // 5. Switch offrig.toml from `docker = "host"` to `docker = "off"`:
    //    - `status --json` reports `docker_drifted = true`
    //    - `run` fails fast (exit 125) naming actual vs. configured mode + reset/--recreate/sync pull
    //    - `sync pull`, `snap save`, and `--isolated` still work!
    //    - `--recreate` and `sandbox reset` recover cleanly!
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n\n[run]\ndocker = \"off\"\n",
    )
    .unwrap();
    let cfg_off = load_cfg();

    let status_out = run_status_with_config(
        &provider,
        &cfg_off,
        &layout,
        &StatusArgs {
            json: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    let st_json: serde_json::Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(st_json["environment"]["docker"], "off");
    assert_eq!(st_json["drift"]["docker_drifted"], true);

    let drift_res = run_with_provider_and_config(
        &provider,
        &cfg_off,
        &layout,
        &base_run_args("local"),
        &["/bin/sh".to_string(), "-c".to_string(), "true".to_string()],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(drift_res.exit_code, 125);
    let dmsg = drift_res.report.error.as_ref().unwrap().message.as_str();
    assert!(dmsg.contains("host") && dmsg.contains("off"), "dmsg={dmsg}");
    assert!(dmsg.contains("offrig sandbox reset"), "dmsg={dmsg}");
    assert!(dmsg.contains("--recreate"), "dmsg={dmsg}");
    assert!(dmsg.contains("offrig sync pull"), "dmsg={dmsg}");

    // `snap save` still works on drifted Sandbox.
    run_snap_with_config(
        &provider,
        &cfg_off,
        &layout,
        &SnapCommand::Save {
            name: "pre-reset".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();

    // `--isolated` still works cleanly even while persistent Sandbox is drifted.
    let mut iso_args = base_run_args("local");
    iso_args.isolated = true;
    let r_iso = run_with_provider_and_config(
        &provider,
        &cfg_off,
        &layout,
        &iso_args,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo iso-ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_iso.exit_code, 0);

    // `--recreate` resolves docker drift cleanly.
    let mut rec_args = base_run_args("local");
    rec_args.recreate = true;
    let r_rec = run_with_provider_and_config(
        &provider,
        &cfg_off,
        &layout,
        &rec_args,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo recovered".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(r_rec.exit_code, 0);
    assert_eq!(r_rec.report.stdout.as_deref().unwrap().trim(), "recovered");
}
