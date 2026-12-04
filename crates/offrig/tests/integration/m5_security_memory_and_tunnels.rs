//! M5 end-to-end & integration tests (`SPI-1475`, `ADR-0005`, `ADR-0006`, `ADR-0014`):
//! - Local-only `[secrets.*]` layering, `[git].credential_hosts`, memory-guard & Hold-cap config,
//!   `--secret` validation, env/secret collision rejection, single-pass resolution, zero-leak redaction
//! - Pre-snapshot `SecretScan` blocking `offrig snap save` (live + stopped wake/re-stop) and
//!   Layer-1 **Deps Snapshot** builds (no bypass), plus `--allow-secrets` override
//! - Bidirectional `0x04` ephemeral git credentials (`--no-daemon` and `DaemonGitCredentialBridge`),
//!   exact host allowlist enforcement, and RAM-only minted-token secret-scan registration
//! - OOM intervention live streaming, stderr diagnostics, `RunReport.telemetry.oom_events`, and
//!   `writeback.skipped_reason = "oom_killed"` precedence over `remote_signal`
//! - Loopback-only `-p` / `-R` TCP port forwarding, concurrent-Run refcounting, `EADDRINUSE` /
//!   cross-Sandbox conflict rollback, `active_tunnels` tracking, and `offrig sandbox forward`

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use offrig::cli::{
    JsonMode, ParsedCommand, RunArgs, SandboxCommand, SnapBuildTarget, SnapCommand, parse_argv,
};
use offrig::commands::{run_sandbox_with_config, run_snap_with_config, run_status_with_config};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig, RigConfig, SecretSource};
use offrig::daemon::client::{
    DaemonConnectOutcome, connect_or_start_with_spawner, query_daemon_status, stop_daemon,
};
use offrig::daemon::pool::ProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::error::OffrigError;
use offrig::git_cred::{GitCredentialProvider, LocalGitCredentialProvider};
use offrig::provider::fake::FakeProvider;
use offrig::provider::{
    BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq, Provider, ProviderError,
    ProviderRuntimeEnv, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotInfo, SnapshotMeta, SnapshotRef, TargetArch,
};
use offrig::runner::{
    ForwardSink, ForwardStopSignal, RunIoConfig, build_daemon_forward_request,
    build_daemon_run_request, execute_forward_core, forward_via_daemon_stream_with_sink,
    populate_run_request_secrets, run_prepared_with_provider, run_via_daemon_stream,
    run_via_daemon_stream_with_git_provider, run_with_provider_and_config,
};
use offrig::secrets::{SecretResolver, SecretValue};
use offrig::sync::WorktreeLayout;
use offrig::telemetry::format_oom_diagnostic;
use offrig::tunnels::{ForwardPortSpec, ReversePortSpec};
use offrig_protocol::{
    ErrorFrame, GitCredentialRequest, GitCredentialResponse, OomEvent, OomTrigger,
    PROTOCOL_VERSION, ProtocolLimits, RunComplete, RunResponder, RunStart, RunStdinReader,
    RuntimePolicy, ServerHello, WorkerHandler, WorkerServer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/tmp/offrig-m5-{prefix}-{}-{ts}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn offrigd_bin() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| workspace_root.join("target"));
            let bin = target_dir
                .join("debug")
                .join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
            if bin.is_file() {
                return bin;
            }
            let status = std::process::Command::new("cargo")
                .args(["build", "--quiet", "-p", "offrigd", "--bin", "offrigd"])
                .current_dir(workspace_root)
                .status()
                .expect("build offrigd");
            assert!(status.success(), "cargo build -p offrigd failed");
            assert!(bin.exists(), "expected offrigd at {}", bin.display());
            bin
        })
        .clone()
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

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn make_daemon_config(dir: &Path, digest: &str) -> DaemonConfig {
    DaemonConfig {
        paths: DaemonPaths::from_socket_path(dir.join("daemon.sock")),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(5),
        max_watches: 32,
        build_digest: digest.to_string(),
    }
}

struct SharedFakeFactory {
    provider: Arc<FakeProvider>,
}

#[async_trait]
impl ProviderFactory for SharedFakeFactory {
    async fn provider_for_rig(
        &self,
        _rig: &RigConfig,
        _runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        Ok(Arc::clone(&self.provider) as Arc<dyn Provider>)
    }
}

struct CountingResolver {
    values: HashMap<String, String>,
    calls: Arc<Mutex<HashMap<String, usize>>>,
}

#[async_trait]
impl SecretResolver for CountingResolver {
    async fn resolve(
        &self,
        name: &str,
        _source: &SecretSource,
    ) -> Result<SecretValue, OffrigError> {
        *self
            .calls
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_insert(0) += 1;
        let v = self
            .values
            .get(name)
            .ok_or_else(|| OffrigError::Config(format!("missing test secret `{name}`")))?;
        Ok(SecretValue::new(v.clone()))
    }
}

struct MockGitCredentialProvider {
    allowed_hosts: Vec<String>,
    creds: HashMap<String, (String, String)>,
    seen_requests: Arc<Mutex<Vec<GitCredentialRequest>>>,
}

#[async_trait]
impl GitCredentialProvider for MockGitCredentialProvider {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        self.seen_requests.lock().unwrap().push(req.clone());
        let local_check = LocalGitCredentialProvider::new(&self.allowed_hosts, true);
        if !local_check.is_host_allowed(&req.host) {
            return GitCredentialResponse::NotFound;
        }
        let norm = offrig::config::normalize_credential_host(&req.host).unwrap_or_default();
        match self.creds.get(&norm) {
            Some((u, p)) => GitCredentialResponse::Found {
                username: u.clone(),
                password: p.clone(),
            },
            None => GitCredentialResponse::NotFound,
        }
    }
}

/// Bind `N` loopback listeners simultaneously so all returned ports are distinct, returning the
/// listeners so the caller can keep the ports reserved until right before use.
async fn reserve_distinct_free_ports<const N: usize>() -> ([u16; N], Vec<TcpListener>) {
    let mut listeners = Vec::with_capacity(N);
    let mut ports = [0u16; N];
    for slot in &mut ports {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        *slot = listener.local_addr().unwrap().port();
        listeners.push(listener);
    }
    (ports, listeners)
}

async fn wait_for_active_tunnels(dcfg: &DaemonConfig, expected: usize, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let count = query_daemon_status(dcfg).await.unwrap().active_tunnels;
        if count == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for active_tunnels == {expected} (last observed {count})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// 1. Config layering, CLI validation, single-pass secret resolution & redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn m5_config_layering_secrets_git_memory_guard_hold_cap_and_cli_validation() {
    let tmp = TempDir::new("config");
    let user_cfg = tmp.path.join("user-config.toml");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();

    fs::write(
        &user_cfg,
        r#"
[rigs.local]
provider = "local"
idle_minutes = 25
hold_cap_minutes = 90

[secrets.NPM_TOKEN]
env = "GLOBAL_NPM_TOKEN"

[secrets.API_KEY]
env = "GLOBAL_API_KEY"

[git]
credential_hosts = ["GitHub.com:443", "gitlab.com:80", "bitbucket.org"]

[defaults.resources]
memory_guard = true
memory_guard_soft_pct = 85
memory_guard_hard_pct = 92
memory_guard_soft_min_mib = 256
memory_guard_hard_min_mib = 128
"#,
    )
    .unwrap();

    fs::write(
        repo.join("offrig.toml"),
        r#"
[deps]
enabled = false

[run]
secrets = ["NPM_TOKEN"]
ports = [3000, "8080:3001"]

[run.env]
PLAIN = "ok"

[resources]
idle_minutes = 12
"#,
    )
    .unwrap();

    fs::write(
        repo.join("offrig.local.toml"),
        r#"
[secrets.NPM_TOKEN]
env = "LOCAL_NPM_TOKEN"

[git]
credential_hosts = ["!gitlab.com", "code.internal:8443"]

[resources]
hold_cap_minutes = 45
memory_guard_soft_pct = 88
"#,
    )
    .unwrap();

    let env_map = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env_map.get(k).cloned()).unwrap();

    // `[secrets.*]` local overrides global by key, while global-only keys remain.
    assert_eq!(
        cfg.secrets.get("NPM_TOKEN"),
        Some(&SecretSource::Env {
            var: "LOCAL_NPM_TOKEN".to_string()
        })
    );
    assert_eq!(
        cfg.secrets.get("API_KEY"),
        Some(&SecretSource::Env {
            var: "GLOBAL_API_KEY".to_string()
        })
    );

    // `[git].credential_hosts` list-append + `!` negation + lowercase + default port stripping.
    assert_eq!(
        cfg.git.credential_hosts,
        vec!["github.com", "bitbucket.org", "code.internal:8443"]
    );

    // `idle_minutes` precedence (`[resources]` > `[rigs.<name>]` > default) & `hold_cap_minutes`.
    let local_rig = cfg.resolve_active_rig("local").unwrap();
    assert_eq!(cfg.effective_idle_minutes(&local_rig), 12);
    assert_eq!(cfg.effective_hold_cap_minutes(&local_rig), 45);
    let policy = cfg.effective_runtime_policy(&local_rig);
    assert_eq!(policy.idle_minutes, 12);
    assert_eq!(policy.hold_cap_minutes, 45);
    assert_eq!(policy.memory_guard.soft_pct, 88);
    assert_eq!(policy.memory_guard.hard_pct, 92);
    assert_eq!(policy.memory_guard.soft_min_mib, 256);
    assert_eq!(policy.memory_guard.hard_min_mib, 128);

    // `hold_cap_minutes = 0` inherits effective `idle_minutes`.
    let mut cfg_zero_cap = cfg.clone();
    cfg_zero_cap.resources.hold_cap_minutes = Some(0);
    assert_eq!(cfg_zero_cap.effective_hold_cap_minutes(&local_rig), 12);

    // Checked-in `offrig.toml` cannot define `[secrets.*]` or `[git]`.
    let bad_repo = tmp.path.join("bad-repo");
    fs::create_dir_all(&bad_repo).unwrap();
    fs::write(
        bad_repo.join("offrig.toml"),
        "[secrets.LEAK]\ncmd = [\"echo\", \"nope\"]\n",
    )
    .unwrap();
    let err = ResolvedConfig::load_with_env(&bad_repo, |k| env_map.get(k).cloned()).unwrap_err();
    assert!(err.to_string().contains("offrig.local.toml") || err.to_string().contains("secrets"));

    // Invalid memory-guard thresholds fail fast (`soft_pct >= hard_pct` and `hard_min > soft_min`).
    let bad_mg = tmp.path.join("bad-mg");
    fs::create_dir_all(&bad_mg).unwrap();
    fs::write(
        bad_mg.join("offrig.toml"),
        "[resources]\nmemory_guard_soft_pct = 95\nmemory_guard_hard_pct = 90\n",
    )
    .unwrap();
    assert!(ResolvedConfig::load_with_env(&bad_mg, |k| env_map.get(k).cloned()).is_err());

    fs::write(
        bad_mg.join("offrig.toml"),
        "[resources]\nmemory_guard_soft_min_mib = 128\nmemory_guard_hard_min_mib = 256\n",
    )
    .unwrap();
    assert!(ResolvedConfig::load_with_env(&bad_mg, |k| env_map.get(k).cloned()).is_err());

    // CLI `--secret` name-only validation & env/secret collision rejection.
    let layout = WorktreeLayout::discover(&repo).unwrap();
    for bad in ["NPM_TOKEN=inline", "", "BAD NAME", "NO!NEG", "NUL\0BYTE"] {
        let mut args = base_run_args();
        args.secret = vec![bad.to_string()];
        let err = build_daemon_run_request(
            &cfg,
            &layout,
            &args,
            &["true".to_string()],
            non_interactive_io(),
            false,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 125, "bad={bad:?}, err={err}");
    }

    // Missing resolver fails fast naming the secret and both local config files.
    let mut missing_args = base_run_args();
    missing_args.secret = vec!["UNDEF_SECRET".to_string()];
    let missing_err = build_daemon_run_request(
        &cfg,
        &layout,
        &missing_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(missing_err.contains("UNDEF_SECRET"), "err={missing_err}");
    assert!(missing_err.contains("config.toml"), "err={missing_err}");
    assert!(
        missing_err.contains("offrig.local.toml"),
        "err={missing_err}"
    );

    // Env / secret collision rejected for both `-e` and `[run.env]`.
    let mut collide_e = base_run_args();
    collide_e.env = vec!["NPM_TOKEN=plain".to_string()];
    let err_e = build_daemon_run_request(
        &cfg,
        &layout,
        &collide_e,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(err_e.contains("NPM_TOKEN"), "err={err_e}");

    let mut collide_cfg = base_run_args();
    collide_cfg.secret = vec!["PLAIN".to_string()];
    let mut cfg_with_plain = cfg.clone();
    cfg_with_plain.secrets.insert(
        "PLAIN".to_string(),
        SecretSource::Env {
            var: "X".to_string(),
        },
    );
    let err_cfg = build_daemon_run_request(
        &cfg_with_plain,
        &layout,
        &collide_cfg,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(err_cfg.contains("PLAIN"), "err={err_cfg}");

    // Single-pass secret resolution & zero-leak Debug/redaction verification.
    let mut ok_args = base_run_args();
    ok_args.secret = vec![
        "NPM_TOKEN".to_string(),
        "API_KEY".to_string(),
        "API_KEY".to_string(),
    ];
    let mut req = build_daemon_run_request(
        &cfg,
        &layout,
        &ok_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();

    let calls = Arc::new(Mutex::new(HashMap::new()));
    let resolver = CountingResolver {
        values: HashMap::from([
            (
                "NPM_TOKEN".to_string(),
                "npm_super_secret_123456".to_string(),
            ),
            ("API_KEY".to_string(), "sk_live_secret_987654".to_string()),
        ]),
        calls: Arc::clone(&calls),
    };
    populate_run_request_secrets(&mut req, &ok_args.secret, &resolver)
        .await
        .unwrap();

    // Each distinct secret was resolved strictly ONCE across `[run].secrets` ∪ `--secret` + `deps_secrets`.
    let counts = calls.lock().unwrap().clone();
    assert_eq!(counts.get("NPM_TOKEN"), Some(&1));
    assert_eq!(counts.get("API_KEY"), Some(&1));
    assert_eq!(req.secrets.len(), 2);
    assert_eq!(req.deps_secrets.len(), 1);
    assert_eq!(req.deps_secrets[0].0, "NPM_TOKEN");

    // Zero-leak Debug check on `DaemonRunRequest`, `SecretValue`, `RunStart`, `GitCredentialResponse`, `OffrigError`.
    let dbg_req = format!("{req:?}");
    assert!(
        !dbg_req.contains("npm_super_secret_123456"),
        "leaked in DaemonRunRequest Debug"
    );
    assert!(
        !dbg_req.contains("sk_live_secret_987654"),
        "leaked in DaemonRunRequest Debug"
    );

    let run_start = RunStart {
        run_id: 1,
        argv: vec!["true".to_string()],
        cwd: None,
        env: Vec::new(),
        secrets: vec![(
            "NPM_TOKEN".to_string(),
            "npm_super_secret_123456".to_string(),
        )],
        git_credentials_enabled: false,
        stdin_closed: true,
        pty: None,
    };
    let dbg_start = format!("{run_start:?}");
    assert!(!dbg_start.contains("npm_super_secret_123456"));
    assert!(dbg_start.contains("NPM_TOKEN"));

    let git_resp = GitCredentialResponse::Found {
        username: "x-access-token".to_string(),
        password: "ghp_ephemeral_token_99999".to_string(),
    };
    assert!(!format!("{git_resp:?}").contains("ghp_ephemeral_token_99999"));

    let err_leaking = OffrigError::Sync("boom npm_super_secret_123456 failed".to_string());
    let redacted = err_leaking.redact_with(&["npm_super_secret_123456"]);
    assert!(!redacted.to_string().contains("npm_super_secret_123456"));
    assert!(redacted.to_string().contains("<redacted>"));

    // CLI parsing for `offrig sandbox forward` flags.
    let parsed = parse_argv([
        "offrig",
        "sandbox",
        "forward",
        "-p",
        "3000",
        "-R",
        "5432:127.0.0.1:5432",
        "--no-ports",
        "--json",
        "--no-daemon",
    ])
    .unwrap();
    match parsed {
        ParsedCommand::Sandbox(SandboxCommand::Forward {
            port,
            reverse_port,
            no_ports,
            json,
            no_daemon,
            ..
        }) => {
            assert_eq!(port, vec!["3000"]);
            assert_eq!(reverse_port, vec!["5432:127.0.0.1:5432"]);
            assert!(no_ports);
            assert!(json);
            assert!(no_daemon);
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 2. Secret injection + pre-snapshot SecretScan (`snap save` & Deps Snapshot)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn m5_secrets_injection_and_pre_snapshot_secret_scan_save_and_deps() {
    let worker = offrigd_bin();
    let tmp = TempDir::new("secrets-scan");
    let fake_root = tmp.path.join("fake");
    let repo = tmp.path.join("repo");
    let secret_file = tmp.path.join("token.txt");
    let user_cfg = tmp.path.join("config.toml");
    fs::create_dir_all(&repo).unwrap();

    let secret_val = "sk_m5_topsecret_value_abcdef123456";
    fs::write(&secret_file, format!("{secret_val}\n")).unwrap();
    fs::write(
        &user_cfg,
        format!(
            "[secrets.MY_SECRET]\nfile = \"{}\"\n",
            secret_file.display()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nenabled = false\n[run]\nsecrets = [\"MY_SECRET\"]\n",
    )
    .unwrap();
    fs::write(repo.join("app.txt"), "clean\n").unwrap();

    let env_map = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env_map.get(k).cloned()).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let provider = FakeProvider::new(worker.clone(), fake_root.clone());

    // 1. Run receives secret in env, does not leak into `status --json`, and leaks secret to `leak.txt`.
    let mut args = base_run_args();
    args.no_daemon = true;
    args.ro = true;
    let res = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test -n \"$MY_SECRET\" && printf '%s' \"$MY_SECRET\" > leak.txt && echo injected-ok"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.report.stdout.as_deref(), Some("injected-ok\n"));
    let report_json = serde_json::to_string(&res.report).unwrap();
    assert!(!report_json.contains(secret_val));

    // `offrig status --json` must never serialize secret values.
    let status_json = run_status_with_config(
        &provider,
        &cfg,
        &layout,
        &offrig::cli::StatusArgs {
            rig: Some("local".to_string()),
            json: true,
        },
    )
    .await
    .unwrap();
    assert!(!status_json.contains(secret_val));

    // 2. `offrig snap save` MUST abort with exit 125 reporting `{path, secret_name}` ONLY (no value!).
    let save_err = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "blocked-snap".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(save_err.exit_code(), 125);
    let err_text = save_err.to_string();
    assert!(err_text.contains("leak.txt"), "err={err_text}");
    assert!(err_text.contains("MY_SECRET"), "err={err_text}");
    assert!(
        !err_text.contains(secret_val),
        "secret value leaked: {err_text}"
    );

    // 3. Stopped Sandbox + `offrig snap save`: wakes -> full-scans -> blocks -> re-stops!
    let sbs = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    let sb_id = sbs[0].id.clone();
    provider.stop_sandbox(&sb_id).await.unwrap();

    let stopped_err = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "blocked-stopped".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert!(stopped_err.to_string().contains("MY_SECRET"));
    assert!(!stopped_err.to_string().contains(secret_val));
    let after_blocked = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(
        after_blocked[0].state,
        SandboxState::Stopped,
        "stopped Sandbox must be re-stopped after blocked SecretScan"
    );

    // 4. `--allow-secrets` bypasses scan on stopped Sandbox without failing!
    let saved_bypass = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "allowed-snap".to_string(),
            force: false,
            allow_secrets: true,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    assert!(saved_bypass.contains("Saved Snapshot"));

    // 5. Clean leak, stop Sandbox, verify `offrig snap save` wakes -> full-scans -> captures -> re-stops!
    let clean_res = run_with_provider_and_config(
        &provider,
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "rm -f leak.txt".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(clean_res.exit_code, 0);
    provider.stop_sandbox(&sb_id).await.unwrap();

    let saved_clean = run_snap_with_config(
        &provider,
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "clean-after-stop".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap();
    assert!(saved_clean.contains("Saved Snapshot"));
    let after_clean = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(
        after_clean[0].state,
        SandboxState::Stopped,
        "stopped Sandbox woken for clean scan must be re-stopped after capture"
    );

    // 6. Layer-1 Deps Snapshot build leaking `[run].secrets` blocks with NO bypass!
    let deps_repo = tmp.path.join("deps-repo");
    fs::create_dir_all(&deps_repo).unwrap();
    fs::write(deps_repo.join("Cargo.lock"), "# lock v1\n").unwrap();
    fs::write(
        deps_repo.join("offrig.toml"),
        "[deps]\nlockfiles = [\"Cargo.lock\"]\ncommand = \"mkdir -p target && printf '%s' \\\"$MY_SECRET\\\" > target/leaked.bin\"\n[run]\nsecrets = [\"MY_SECRET\"]\n",
    )
    .unwrap();
    let deps_cfg = ResolvedConfig::load_with_env(&deps_repo, |k| env_map.get(k).cloned()).unwrap();
    let deps_layout = WorktreeLayout::discover(&deps_repo).unwrap();

    let deps_err = run_snap_with_config(
        &provider,
        &deps_cfg,
        &deps_layout,
        &SnapCommand::Build {
            target: SnapBuildTarget::Deps,
            force: true,
            no_cache: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(deps_err.exit_code(), 125);
    let deps_err_text = deps_err.to_string();
    assert!(deps_err_text.contains("MY_SECRET"), "err={deps_err_text}");
    assert!(deps_err_text.contains("leaked.bin"), "err={deps_err_text}");
    assert!(
        !deps_err_text.contains(secret_val),
        "secret leaked in Deps error: {deps_err_text}"
    );
}

// ---------------------------------------------------------------------------
// 3. Ephemeral git credentials (`0x04`) over daemon & direct + secret scan
// ---------------------------------------------------------------------------

#[tokio::test]
async fn m5_ephemeral_git_credentials_callback_daemon_and_direct_plus_secret_scan() {
    let worker = offrigd_bin();
    let tmp = TempDir::new("git-cred");
    let fake_root = tmp.path.join("fake");
    let repo = tmp.path.join("repo");
    let user_cfg = tmp.path.join("config.toml");
    fs::create_dir_all(&repo).unwrap();

    fs::write(&user_cfg, "[git]\ncredential_hosts = [\"github.com\"]\n").unwrap();
    fs::write(repo.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();

    let env_map = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env_map.get(k).cloned()).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let provider = Arc::new(FakeProvider::new(worker.clone(), fake_root));

    let dcfg = make_daemon_config(&tmp.path.join("daemon"), "m5-git-cred");
    let factory = Arc::new(SharedFakeFactory {
        provider: Arc::clone(&provider),
    });
    let server = BoundDaemonServer::bind(dcfg.clone(), factory)
        .unwrap()
        .expect("bind daemon");
    let srv_task = tokio::spawn(async move { server.serve().await });

    let minted_token = "ghp_ephemeral_m5_minted_token_987654321";
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mock_git: Arc<dyn GitCredentialProvider> = Arc::new(MockGitCredentialProvider {
        allowed_hosts: vec!["github.com".to_string()],
        creds: HashMap::from([(
            "github.com".to_string(),
            ("x-access-token".to_string(), minted_token.to_string()),
        )]),
        seen_requests: Arc::clone(&seen),
    });

    // Run through the Local daemon (`DaemonGitCredentialBridge` routed by `run_id`):
    // 1) Lookup allowed host `github.com` via `git credential fill` -> succeeds & writes token to file.
    // 2) Lookup disallowed host `evil.example.com` -> returns NotFound (empty).
    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected daemon connected");
    };
    let mut args = base_run_args();
    args.ro = true;
    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            r#"
set -eu
out="$(printf 'protocol=https\nhost=github.com\npath=org/repo.git\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill)"
user="$(printf '%s\n' "$out" | sed -n 's/^username=//p')"
pass="$(printf '%s\n' "$out" | sed -n 's/^password=//p')"
[ "$user" = "x-access-token" ]
[ -n "$pass" ]
printf '%s' "$pass" > leaked-git-token.txt

# Disallowed host must yield empty output (no token)
denied="$(printf 'protocol=https\nhost=evil.example.com\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null || true)"
printf 'USER=%s LEN=%s DENIED_HAS_PASS=%s\n' "$user" "${#pass}" "$(printf '%s' "$denied" | grep -c '^password=' || true)"
"#
            .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();

    let res = run_via_daemon_stream_with_git_provider(
        stream,
        &args,
        req,
        non_interactive_io(),
        Arc::clone(&mock_git),
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0, "stderr={:?}", res.report.stderr);
    assert_eq!(
        res.report.stdout.as_deref(),
        Some(
            format!(
                "USER=x-access-token LEN={} DENIED_HAS_PASS=0\n",
                minted_token.len()
            )
            .as_str()
        )
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|r| r.host == "github.com" && r.path.as_deref() == Some("org/repo.git"))
    );

    // Minted git token was synchronously registered in supervisor RAM under `git:github.com`!
    // Attempting `offrig snap save` MUST block naming `leaked-git-token.txt` and `git:github.com`, never the token value.
    let snap_err = run_snap_with_config(
        provider.as_ref(),
        &cfg,
        &layout,
        &SnapCommand::Save {
            name: "git-leak".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(snap_err.exit_code(), 125);
    let err_str = snap_err.to_string();
    assert!(err_str.contains("leaked-git-token.txt"), "err={err_str}");
    assert!(err_str.contains("git:github.com"), "err={err_str}");
    assert!(
        !err_str.contains(minted_token),
        "minted token leaked: {err_str}"
    );

    // Also verify `--no-daemon` direct mode works identically with `run_prepared_with_provider`.
    let mut direct_args = base_run_args();
    direct_args.no_daemon = true;
    direct_args.ro = true;
    let direct_req = build_daemon_run_request(
        &cfg,
        &layout,
        &direct_args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill | grep -q '^username=x-access-token$'"
                .to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let direct_res = run_prepared_with_provider(
        provider.as_ref(),
        &direct_args,
        direct_req,
        non_interactive_io(),
        Some(mock_git),
    )
    .await
    .unwrap();
    assert_eq!(direct_res.exit_code, 0);

    let _ = stop_daemon(&dcfg).await;
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 4. OOM event streaming, diagnostics & `writeback.skipped_reason = "oom_killed"`
// ---------------------------------------------------------------------------

struct OomMockWorkerHandler;

impl WorkerHandler for OomMockWorkerHandler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: "0.1.0-mock".to_string(),
            arch: "x86_64".to_string(),
            pid: 1,
            manifest_digest: None,
            git_manifest_digest: None,
            applied_lock_hash: None,
            started_marker_ns: 0,
        }
    }

    fn handle_configure_runtime(
        &self,
        _policy: RuntimePolicy,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn handle_run(
        &self,
        req: RunStart,
        _stdin: RunStdinReader,
        mut responder: RunResponder,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let ev = OomEvent {
                pid: 4242,
                comm: "node".to_string(),
                rss_bytes: 700 * 1024 * 1024,
                used_bytes: 980 * 1024 * 1024,
                limit_bytes: 1024 * 1024 * 1024,
                signal: 9,
                trigger: OomTrigger::Hard,
                threshold_key: "resources.memory_guard_hard_pct".to_string(),
                timestamp: "2026-12-01T12:00:00Z".to_string(),
                run_id: Some(req.run_id),
            };
            let _ = responder.send_oom_event(&ev).await;
            let _ = responder
                .finish(RunComplete {
                    exit_code: 137,
                    signal: Some(9),
                    peak_memory_bytes: Some(980 * 1024 * 1024),
                    cpu_ms: Some(120),
                    oom_events: vec![ev],
                })
                .await;
        })
    }
}

struct OomMockProvider {
    sandbox: SandboxInfo,
    snap: SnapshotRef,
}

#[async_trait]
impl Provider for OomMockProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        Ok(RigCapabilities {
            arch: TargetArch::X86_64,
            runtime_kind: ContainerRuntimeKind::Docker,
            runtime_version: Some("mock".to_string()),
            rootless: Some(false),
            max_cpu: None,
            max_memory_mib: None,
            max_disk_mib: None,
            supports_resize: true,
            supports_live_snapshot: true,
            supports_shared_snapshots: true,
            supports_dind: false,
            supports_host_docker: false,
        })
    }

    async fn ensure_base_snapshot(
        &self,
        _spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        Ok(self.snap.clone())
    }

    async fn capture_snapshot(
        &self,
        _sandbox_id: &SandboxId,
        _meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        Ok(self.snap.clone())
    }

    async fn list_snapshots(
        &self,
        _filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        Ok(Vec::new())
    }

    async fn delete_snapshot(
        &self,
        _id: &offrig::provider::SnapshotId,
    ) -> Result<(), ProviderError> {
        Ok(())
    }

    async fn create_sandbox(&self, _req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        Ok(self.sandbox.clone())
    }

    async fn start_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }

    async fn stop_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }

    async fn delete_sandbox(&self, _id: &SandboxId) -> Result<(), ProviderError> {
        Ok(())
    }

    async fn resize_sandbox(
        &self,
        _id: &SandboxId,
        _resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        Ok(self.sandbox.clone())
    }

    async fn list_sandboxes(
        &self,
        _filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        Ok(vec![self.sandbox.clone()])
    }

    async fn open_worker_stream(&self, _id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = WorkerServer::serve(
                server_io,
                Arc::new(OomMockWorkerHandler),
                ProtocolLimits::default(),
            )
            .await;
        });
        Ok(Box::pin(client_io))
    }
}

struct OomProviderFactory {
    provider: Arc<OomMockProvider>,
}

#[async_trait]
impl ProviderFactory for OomProviderFactory {
    async fn provider_for_rig(
        &self,
        _rig: &RigConfig,
        _runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        Ok(Arc::clone(&self.provider) as Arc<dyn Provider>)
    }
}

#[tokio::test]
async fn m5_oom_event_streaming_diagnostics_and_writeback_skipped_oom_killed() {
    let tmp = TempDir::new("oom-wb");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();
    let cfg = ResolvedConfig::load_with_env(&repo, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();

    let snap = SnapshotRef {
        id: offrig::provider::SnapshotId("mock-base".to_string()),
        tag: "offrig-base-mock".to_string(),
        env_hash: "abcd".to_string(),
        arch: TargetArch::X86_64,
    };
    let sandbox = SandboxInfo {
        id: SandboxId("mock-sb-oom".to_string()),
        name: "offrig-oom-test".to_string(),
        kind: SandboxKind::Sandbox,
        state: SandboxState::Running,
        worktree_hash: layout.worktree_hash.clone(),
        worktree_path: Some(layout.root.to_string_lossy().into_owned()),
        repo_id: Some(layout.repo_id.clone()),
        env_hash: "abcd".to_string(),
        lock_hash: String::new(),
        applied_lock_hash: None,
        image: Some("offrig-base-mock".to_string()),
        image_id: Some("mock-base".to_string()),
        arch: Some(TargetArch::X86_64),
        created_at: None,
        resources: ResourceSpec::default(),
        docker_mode: offrig::config::DockerMode::Off,
        labels: BTreeMap::new(),
    };
    let provider = Arc::new(OomMockProvider { sandbox, snap });

    let dcfg = make_daemon_config(&tmp.path.join("daemon"), "m5-oom");
    let server = BoundDaemonServer::bind(
        dcfg.clone(),
        Arc::new(OomProviderFactory {
            provider: Arc::clone(&provider),
        }),
    )
    .unwrap()
    .expect("bind daemon");
    let srv_task = tokio::spawn(async move { server.serve().await });

    let DaemonConnectOutcome::Connected { stream, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let args = base_run_args();
    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &args,
        &["node".to_string(), "bomb.js".to_string()],
        non_interactive_io(),
        true, // skip_sync because mock worker only handles Run + ConfigureRuntime
    )
    .unwrap();

    let res = run_via_daemon_stream(stream, &args, req, non_interactive_io())
        .await
        .unwrap();
    assert_eq!(res.exit_code, 137);
    assert_eq!(res.report.signal, Some(9));
    // OOM event deduplicated (live + RunComplete merged into 1 entry).
    assert_eq!(res.report.telemetry.oom_events.len(), 1);
    let ev = &res.report.telemetry.oom_events[0];
    assert_eq!(ev.comm, "node");
    assert_eq!(ev.signal, 9);
    // Write-back skip reason MUST be `"oom_killed"` (taking precedence over `"remote_signal"`!).
    assert_eq!(
        res.report
            .writeback
            .as_ref()
            .and_then(|w| w.skipped_reason.as_deref()),
        Some("oom_killed")
    );

    // Verify human stderr diagnostic names killed process, RSS, limit, config key, concurrency flags, and resize command.
    let diag = format_oom_diagnostic(ev);
    assert!(diag.contains("node"), "diag={diag}");
    assert!(diag.contains("SIGKILL"), "diag={diag}");
    assert!(
        diag.contains("resources.memory_guard_hard_pct"),
        "diag={diag}"
    );
    assert!(diag.contains("offrig sandbox resize"), "diag={diag}");

    let _ = stop_daemon(&dcfg).await;
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 5. `-p` / `-R` TCP port forwarding, refcounting, conflicts & `sandbox forward`
// ---------------------------------------------------------------------------

type ForwardReadyEvent = (String, u64, Vec<ForwardPortSpec>, Vec<ReversePortSpec>);
type ForwardClosedEvent = (String, String, Option<u64>);

struct RecordingForwardSink {
    ready_tx: Option<tokio::sync::oneshot::Sender<ForwardReadyEvent>>,
    closed: Arc<Mutex<Option<ForwardClosedEvent>>>,
}

#[async_trait]
impl ForwardSink for RecordingForwardSink {
    async fn warning(&mut self, _message: String) -> Result<(), OffrigError> {
        Ok(())
    }

    async fn ready(
        &mut self,
        sandbox: &str,
        hold_cap_minutes: u64,
        forwards: &[ForwardPortSpec],
        reverses: &[ReversePortSpec],
    ) -> Result<(), OffrigError> {
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send((
                sandbox.to_string(),
                hold_cap_minutes,
                forwards.to_vec(),
                reverses.to_vec(),
            ));
        }
        Ok(())
    }

    async fn closed(
        &mut self,
        sandbox: &str,
        reason: &str,
        hold_cap_minutes: Option<u64>,
    ) -> Result<(), OffrigError> {
        *self.closed.lock().unwrap() =
            Some((sandbox.to_string(), reason.to_string(), hold_cap_minutes));
        Ok(())
    }
}

#[tokio::test]
async fn m5_tcp_forward_reverse_refcounting_conflicts_and_sandbox_forward() {
    let worker = offrigd_bin();
    let tmp = TempDir::new("tunnels");
    let fake_root = tmp.path.join("fake");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();

    // Bind the real "remote" TCP server (simulating a server inside the Sandbox) and "local" TCP
    // server (simulating a laptop DB) directly on port 0 to avoid bind-drop-rebind TOCTOU races,
    // then reserve distinct unbound ephemeral ports for forward (`-p`) and reverse (`-R`) binds.
    let remote_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let remote_srv_port = remote_listener.local_addr().unwrap().port();
    let local_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let local_echo_port = local_listener.local_addr().unwrap().port();
    let ([local_fwd_port, remote_rev_port], tunnel_port_guards) =
        reserve_distinct_free_ports::<2>().await;

    fs::write(
        repo.join("offrig.toml"),
        format!(
            "[deps]\nenabled = false\n[run]\nports = [\"{local_fwd_port}:{remote_srv_port}\"]\n"
        ),
    )
    .unwrap();

    let cfg = ResolvedConfig::load_with_env(&repo, |k| {
        (k == ENV_OFFRIG_CONFIG).then(|| "/dev/null".to_string())
    })
    .unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let provider = Arc::new(FakeProvider::new(worker.clone(), fake_root));

    let dcfg = make_daemon_config(&tmp.path.join("daemon"), "m5-tunnels");
    let server = BoundDaemonServer::bind(
        dcfg.clone(),
        Arc::new(SharedFakeFactory {
            provider: Arc::clone(&provider),
        }),
    )
    .unwrap()
    .expect("bind daemon");
    let srv_task = tokio::spawn(async move { server.serve().await });

    let remote_srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = remote_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"remote:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                }
            });
        }
    });

    let local_hits = Arc::new(AtomicUsize::new(0));
    let local_hits_srv = Arc::clone(&local_hits);
    let local_srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = local_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&local_hits_srv);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"laptop:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                }
            });
        }
    });

    // 1. Concurrent Runs sharing `[run].ports` via refcounting + live `-p` and `-R` round-trips!
    let DaemonConnectOutcome::Connected { stream: s1, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let DaemonConnectOutcome::Connected { stream: s2, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };

    let mut args1 = base_run_args();
    args1.ro = true;
    args1.reverse_port = vec![format!("{remote_rev_port}:127.0.0.1:{local_echo_port}")];
    let req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &args1,
        &[
            "python3".to_string(),
            "-c".to_string(),
            format!(
                "import socket, time; s=socket.create_connection(('127.0.0.1',{remote_rev_port}),5); s.sendall(b'ping'); data=s.recv(64); assert data==b'laptop:ping', data; s.close(); time.sleep(0.5); print('rev-ok')"
            ),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();

    let mut args2 = base_run_args();
    args2.ro = true;
    let req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &args2,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "sleep 1.2; echo run2-ok".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();

    // Release the reserved tunnel port listeners right before dispatching the daemon Runs.
    drop(tunnel_port_guards);
    let t1 =
        tokio::spawn(
            async move { run_via_daemon_stream(s1, &args1, req1, non_interactive_io()).await },
        );
    let t2 =
        tokio::spawn(
            async move { run_via_daemon_stream(s2, &args2, req2, non_interactive_io()).await },
        );

    // Wait until `-p` local listener is active and verify live forward round-trip!
    let mut fwd_ok = false;
    for _ in 0..40 {
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", local_fwd_port)).await {
            c.write_all(b"hello").await.unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).await.unwrap();
            if &buf[..n] == b"remote:hello" {
                fwd_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fwd_ok,
        "expected -p forward tunnel to relay bytes to remote server"
    );

    // Check `DaemonStatusReport.active_tunnels` reflects unique active bindings while running.
    let status = query_daemon_status(&dcfg).await.unwrap();
    assert!(status.active_tunnels >= 1, "status={status:?}");

    // Wait for Run 1 to finish (~0.5s); Run 2 is still running (~1.2s) so `-p` listener MUST stay alive!
    let res1 = t1.await.unwrap().unwrap();
    assert_eq!(res1.exit_code, 0);
    assert_eq!(res1.report.stdout.as_deref(), Some("rev-ok\n"));
    assert!(local_hits.load(Ordering::Relaxed) >= 1);

    // Still reachable via refcounted Run 2!
    let mut c2 = TcpStream::connect(("127.0.0.1", local_fwd_port))
        .await
        .unwrap();
    c2.write_all(b"still-up").await.unwrap();
    let mut buf = [0u8; 64];
    let n = c2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"remote:still-up");

    let res2 = t2.await.unwrap().unwrap();
    assert_eq!(res2.exit_code, 0);
    assert_eq!(res2.report.stdout.as_deref(), Some("run2-ok\n"));

    // After both Runs finish, `active_tunnels` drops back to 0 and port is unbound.
    wait_for_active_tunnels(&dcfg, 0, Duration::from_secs(2)).await;

    // 2. External `EADDRINUSE` conflict fails fast with actionable error & rolls back cleanly.
    let _blocker = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let occupied_port = _blocker.local_addr().unwrap().port();
    let ([free_port2], free_port2_guard) = reserve_distinct_free_ports::<1>().await;
    let DaemonConnectOutcome::Connected { stream: s_err, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let mut conflict_args = base_run_args();
    conflict_args.no_ports = true;
    conflict_args.port = vec![
        format!("{free_port2}:{remote_srv_port}"),
        format!("{occupied_port}:{remote_srv_port}"),
    ];
    let conflict_req = build_daemon_run_request(
        &cfg,
        &layout,
        &conflict_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    drop(free_port2_guard);
    let conflict_res =
        run_via_daemon_stream(s_err, &conflict_args, conflict_req, non_interactive_io())
            .await
            .unwrap();
    assert_eq!(conflict_res.exit_code, 125);
    assert!(
        conflict_res
            .report
            .error
            .as_ref()
            .unwrap()
            .message
            .contains(&occupied_port.to_string())
    );
    // Atomic rollback: `free_port2` must have been released!
    assert_eq!(query_daemon_status(&dcfg).await.unwrap().active_tunnels, 0);
    assert!(TcpListener::bind(("127.0.0.1", free_port2)).await.is_ok());

    // 3. `offrig sandbox forward` fails fast when no ports configured (`--no-ports`).
    let no_port_err =
        build_daemon_forward_request(&cfg, &layout, "local", &[], &[], true, false).unwrap_err();
    assert_eq!(no_port_err.exit_code(), 125);

    // 4. `offrig sandbox forward` through the Local daemon: inherits `[run].ports`,
    //    relays live traffic, prevents version-mismatch eviction, and releases cleanly on stop!
    let DaemonConnectOutcome::Connected { stream: s_fwd, .. } =
        connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
    else {
        panic!("expected connected");
    };
    let fwd_req =
        build_daemon_forward_request(&cfg, &layout, "local", &[], &[], false, true).unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let closed_state = Arc::new(Mutex::new(None));
    let closed_for_sink = Arc::clone(&closed_state);
    let (stop_tx, stop_rx) = mpsc::channel(4);

    let fwd_task = tokio::spawn(async move {
        let mut sink = RecordingForwardSink {
            ready_tx: Some(ready_tx),
            closed: closed_for_sink,
        };
        forward_via_daemon_stream_with_sink(s_fwd, fwd_req, stop_rx, &mut sink).await
    });

    let (sb_name, cap_mins, fwds, revs) = tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("forward_ready timeout")
        .unwrap();
    assert!(!sb_name.is_empty());
    assert_eq!(cap_mins, 60);
    assert_eq!(fwds.len(), 1);
    assert!(revs.is_empty());

    // Verify live traffic through `offrig sandbox forward`!
    let mut cf = TcpStream::connect(("127.0.0.1", local_fwd_port))
        .await
        .unwrap();
    cf.write_all(b"fwd-cmd").await.unwrap();
    let mut buf = [0u8; 64];
    let n = cf.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"remote:fwd-cmd");

    // Verify active tunnel prevents version-mismatch eviction!
    let mut mismatch_cfg = dcfg.clone();
    mismatch_cfg.build_digest = "newer-version-digest".to_string();
    let outcome = connect_or_start_with_spawner(&mismatch_cfg, false, |_| Ok(()))
        .await
        .unwrap();
    assert!(
        matches!(outcome, DaemonConnectOutcome::FallbackBusy { active_runs } if active_runs >= 1),
        "active tunnel must prevent version-mismatch daemon eviction"
    );

    // Trigger clean stop (`Ctrl-C`) -> closes listener and emits `forward_closed`.
    stop_tx.send(ForwardStopSignal::Interrupted).await.unwrap();
    fwd_task.await.unwrap().unwrap();
    let closed = closed_state
        .lock()
        .unwrap()
        .clone()
        .expect("forward_closed");
    assert_eq!(closed.1, "interrupted");
    wait_for_active_tunnels(&dcfg, 0, Duration::from_secs(2)).await;

    // 5. `offrig sandbox forward` in `--no-daemon` direct mode works cleanly too!
    let direct_fwd_req =
        build_daemon_forward_request(&cfg, &layout, "local", &[], &[], false, false).unwrap();
    let (ready_tx2, ready_rx2) = tokio::sync::oneshot::channel();
    let closed_state2 = Arc::new(Mutex::new(None));
    let closed_for_sink2 = Arc::clone(&closed_state2);
    let (stop_tx2, stop_rx2) = mpsc::channel(4);
    let prov_direct = Arc::clone(&provider);
    let direct_fwd_task = tokio::spawn(async move {
        let mut sink = RecordingForwardSink {
            ready_tx: Some(ready_tx2),
            closed: closed_for_sink2,
        };
        execute_forward_core(
            prov_direct.as_ref(),
            None,
            direct_fwd_req,
            stop_rx2,
            &mut sink,
        )
        .await
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), ready_rx2)
        .await
        .expect("direct forward_ready")
        .unwrap();
    let mut cd = TcpStream::connect(("127.0.0.1", local_fwd_port))
        .await
        .unwrap();
    cd.write_all(b"direct").await.unwrap();
    let n = cd.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"remote:direct");
    stop_tx2.send(ForwardStopSignal::Interrupted).await.unwrap();
    direct_fwd_task.await.unwrap().unwrap();
    assert_eq!(
        closed_state2.lock().unwrap().as_ref().unwrap().1,
        "interrupted"
    );

    remote_srv_task.abort();
    local_srv_task.abort();
    let _ = stop_daemon(&dcfg).await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn m5_sandbox_reset_forwards_deps_secrets_for_build_and_incremental_update() {
    let tmp = TempDir::new("reset-deps-sec");
    let repo = tmp.path.join("repo");
    let state_root = tmp.path.join("fake-state");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Cargo.lock"), "v1\n").unwrap();

    // Configure `[deps]` using `[run].secrets` (`PKG_TOKEN` from a local file secret).
    let secret_file = tmp.path.join("pkg.secret");
    fs::write(&secret_file, "reset_deps_secret_value_777\n").unwrap();

    let user_cfg = tmp.path.join("user-offrig.toml");
    fs::write(
        &user_cfg,
        format!(
            "[rigs.local]\n\
             provider = \"local\"\n\
             [secrets.PKG_TOKEN]\n\
             file = \"{}\"\n",
            secret_file.display()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\n\
         lockfiles = [\"Cargo.lock\"]\n\
         command = \"test \\\"$PKG_TOKEN\\\" = \\\"reset_deps_secret_value_777\\\" && echo deps-ok > .deps-ran\"\n\
         [run]\n\
         secrets = [\"PKG_TOKEN\"]\n",
    )
    .unwrap();

    let env_map = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env_map.get(k).cloned()).unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let provider = FakeProvider::new(offrigd_bin(), state_root);

    // 1. Initial `sandbox reset`: no Deps Snapshot exists yet -> builds Layer-1 Deps Snapshot
    //    forwarding `PKG_TOKEN` via `RunStart.secrets` (fails if secret is missing!).
    let out1 = run_sandbox_with_config(
        &provider,
        &cfg,
        &layout,
        &SandboxCommand::Reset {
            rig: Some("local".to_string()),
        },
    )
    .await
    .expect("sandbox reset Layer-1 Deps build must forward [run].secrets");
    assert!(out1.contains("Reset Sandbox"));

    // 2. Change lockfile so closest Deps Snapshot matches -> `sandbox reset` forks from closest
    //    and runs `apply_incremental_deps_on_sandbox`, which MUST ALSO forward `PKG_TOKEN`!
    fs::write(repo.join("Cargo.lock"), "v2\n").unwrap();
    let out2 = run_sandbox_with_config(
        &provider,
        &cfg,
        &layout,
        &SandboxCommand::Reset {
            rig: Some("local".to_string()),
        },
    )
    .await
    .expect("sandbox reset incremental deps must forward [run].secrets");
    assert!(out2.contains("Reset Sandbox"));
}
