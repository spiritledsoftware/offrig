use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use offrig_protocol::{
    ClientHello, ClientInboundHandler, ErrorCode, ErrorFrame, GitCredentialRequest,
    GitCredentialResponse, HoldCapOutcome, MemoryGuardConfig, PROTOCOL_VERSION, ProtocolLimits,
    RunStart, RuntimePolicy, SecretMatch, SecretScanRequest, TcpReverseOpen, TcpTunnelResponder,
    WorkerSession,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep path short so Unix domain socket paths stay under macOS 104-byte SUN_LEN.
        let path = PathBuf::from(format!("/tmp/offrigd-m5-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn offrigd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_offrigd")
}

struct TestClientHandler {
    allowed_bind_id: u64,
    local_target_port: u16,
}

impl ClientInboundHandler for TestClientHandler {
    fn handle_git_credential(
        &self,
        req: GitCredentialRequest,
    ) -> Pin<Box<dyn Future<Output = GitCredentialResponse> + Send + '_>> {
        Box::pin(async move {
            if req.host.eq_ignore_ascii_case("github.com") {
                GitCredentialResponse::Found {
                    username: "x-access-token".to_string(),
                    password: "ghs_ephemeral_minted_token_987654".to_string(),
                }
            } else {
                GitCredentialResponse::NotFound
            }
        })
    }

    fn handle_tcp_reverse(
        &self,
        req: TcpReverseOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let allowed = self.allowed_bind_id;
        let port = self.local_target_port;
        Box::pin(async move {
            if req.bind_id != allowed {
                let _ = responder
                    .reject(ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        format!("unknown bind_id {}", req.bind_id),
                    ))
                    .await;
                return;
            }
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(mut local) => {
                    if let Ok(mut sub) = responder.accept().await {
                        let _ = tokio::io::copy_bidirectional(&mut sub, &mut local).await;
                    }
                }
                Err(err) => {
                    let _ = responder
                        .reject(ErrorFrame::new(ErrorCode::Internal, err.to_string()))
                        .await;
                }
            }
        })
    }
}

async fn spawn_supervisor(
    runtime_dir: &Path,
    scan_root: &Path,
    extra_args: &[&str],
    minute_ms: u64,
) -> Child {
    let mut cmd = Command::new(offrigd_bin());
    cmd.arg("supervisor")
        .arg("--runtime-dir")
        .arg(runtime_dir)
        .arg("--scan-root")
        .arg(scan_root)
        .args(extra_args)
        .env("OFFRIG_SUPERVISOR_MINUTE_MS", minute_ms.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd.spawn().expect("spawn supervisor");

    let sock = runtime_dir.join("supervisor.sock");
    let status = Command::new(offrigd_bin())
        .args(["wait-ready", "--socket"])
        .arg(&sock)
        .args(["--timeout-secs", "5"])
        .status()
        .await
        .expect("run wait-ready");
    assert!(status.success(), "wait-ready --socket should succeed");
    child
}

async fn spawn_worker_with_handler<H: ClientInboundHandler>(
    workspace: &Path,
    state_dir: &Path,
    runtime_dir: &Path,
    handler: Arc<H>,
) -> (Child, WorkerSession) {
    let mut child = Command::new(offrigd_bin())
        .arg("worker")
        .arg("--workspace")
        .arg(workspace)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--runtime-dir")
        .arg(runtime_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn offrigd worker");

    let child_in = child.stdin.take().unwrap();
    let child_out = child.stdout.take().unwrap();
    let io = tokio::io::join(child_out, child_in);

    let session = WorkerSession::connect_with_handler(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-m5-test".to_string(),
        },
        ProtocolLimits::default(),
        handler,
    )
    .await
    .expect("connect bidirectional worker session");

    (child, session)
}

#[tokio::test]
async fn probe_supervisor_distinguishes_live_from_stale_socket() {
    let tmp = TempDir::new("probe");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    fs::create_dir_all(&scan_root).unwrap();

    let sock = rt_dir.join("supervisor.sock");
    // Missing socket -> probe fails (exit != 0).
    let before = Command::new(offrigd_bin())
        .args(["probe-supervisor", "--socket"])
        .arg(&sock)
        .status()
        .await
        .unwrap();
    assert!(!before.success());

    // Live supervisor -> probe succeeds (exit 0).
    let mut sup = spawn_supervisor(&rt_dir, &scan_root, &[], 60_000).await;
    let live = Command::new(offrigd_bin())
        .args(["probe-supervisor", "--socket"])
        .arg(&sock)
        .status()
        .await
        .unwrap();
    assert!(live.success());

    // Kill supervisor abruptly so socket file stays stale on disk -> probe MUST fail!
    sup.kill().await.unwrap();
    let _ = sup.wait().await;
    let after = Command::new(offrigd_bin())
        .args(["probe-supervisor", "--socket"])
        .arg(&sock)
        .status()
        .await
        .unwrap();
    assert!(
        !after.success(),
        "stale supervisor.sock from killed/snapshotted process must fail probe"
    );
}

#[tokio::test]
async fn secrets_git_credential_callback_secret_scan_and_tcp_tunnels_e2e() {
    let tmp = TempDir::new("e2e");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    let ws = scan_root.join("workspace");
    let state = scan_root.join("var/lib/offrig");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(scan_root.join("tmp")).unwrap();

    let mut sup = spawn_supervisor(&rt_dir, &scan_root, &[], 60_000).await;

    // Local echo server on laptop side for -R reverse TCP test.
    let local_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = local_echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = local_echo.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await
                && n > 0
            {
                let mut reply = b"LOCAL:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&reply).await;
            }
        }
    });

    // Sandbox-side server for -p forward TCP test.
    let remote_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_port = remote_echo.local_addr().unwrap().port();
    let remote_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = remote_echo.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await
                && n > 0
            {
                let mut reply = b"REMOTE:".to_vec();
                reply.extend_from_slice(&buf[..n]);
                let _ = s.write_all(&reply).await;
            }
        }
    });

    let handler = Arc::new(TestClientHandler {
        allowed_bind_id: 77,
        local_target_port: local_port,
    });
    let (mut worker, session) = spawn_worker_with_handler(&ws, &state, &rt_dir, handler).await;

    // 1. Run with injected secret + git credentials enabled:
    //    - verifies secret arrives in env
    //    - invokes `git credential fill` which triggers `0x04` callback and registers `git:github.com` in supervisor RAM
    //    - writes both secret and minted git token to `<scan_root>/tmp/leak`
    let leak_path = scan_root.join("tmp/leak");
    let script = format!(
        "printf 'protocol=https\\nhost=github.com\\npath=org/repo.git\\n\\n' | git credential fill > '{0}'; \
         printf 'APP=%s\\n' \"$APP_SECRET\" >> '{0}'; \
         echo OK",
        leak_path.display()
    );
    let run = session
        .start_run(RunStart {
            run_id: 101,
            argv: vec!["sh".to_string(), "-c".to_string(), script],
            cwd: None,
            env: Vec::new(),
            secrets: vec![(
                "APP_SECRET".to_string(),
                "super_secret_app_value_123".to_string(),
            )],
            git_credentials_enabled: true,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let out = run.wait_with_output().await.unwrap();
    assert_eq!(
        out.complete.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "OK");

    // 2. SecretScan detects BOTH APP_SECRET and minted git:github.com token in /tmp/leak!
    let scan = session
        .secret_scan(SecretScanRequest {
            force_full_scan: false,
            extra_secrets: Vec::new(),
        })
        .await
        .unwrap();
    assert!(
        scan.full_scan,
        "first scan of Sandbox boot must be full scan"
    );
    assert_eq!(
        scan.matches,
        vec![
            SecretMatch {
                path: "/tmp/leak".to_string(),
                secret_name: "APP_SECRET".to_string(),
            },
            SecretMatch {
                path: "/tmp/leak".to_string(),
                secret_name: "git:github.com".to_string(),
            },
        ]
    );

    // Remove leak -> clean full scan -> subsequent scan is incremental (full_scan == false)!
    fs::remove_file(&leak_path).unwrap();
    let clean = session
        .secret_scan(SecretScanRequest::default())
        .await
        .unwrap();
    assert!(clean.matches.is_empty());
    assert!(clean.full_scan);

    let inc = session
        .secret_scan(SecretScanRequest::default())
        .await
        .unwrap();
    assert!(inc.matches.is_empty());
    assert!(
        !inc.full_scan,
        "second scan with unchanged secrets must be ctime-incremental"
    );

    // 3. 0x05 TcpForward connects to remote_port.
    let mut fwd = session.open_tcp_forward(remote_port).await.unwrap();
    fwd.write_all(b"hi-fwd").await.unwrap();
    fwd.flush().await.unwrap();
    let mut fwd_reply = Vec::new();
    fwd.read_to_end(&mut fwd_reply).await.unwrap();
    assert_eq!(fwd_reply, b"REMOTE:hi-fwd");

    // 4. 0x06 TcpReverse binds a Sandbox loopback port and tunnels back via bind_id 77.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_remote_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    session
        .reverse_forward_bind(77, free_remote_port)
        .await
        .unwrap();
    let mut rev_client = TcpStream::connect(("127.0.0.1", free_remote_port))
        .await
        .unwrap();
    rev_client.write_all(b"hi-rev").await.unwrap();
    rev_client.shutdown().await.unwrap();
    let mut rev_reply = Vec::new();
    rev_client.read_to_end(&mut rev_reply).await.unwrap();
    assert_eq!(rev_reply, b"LOCAL:hi-rev");
    session.reverse_forward_unbind(77).await.unwrap();

    let _ = echo_task.await;
    let _ = remote_task.await;
    session.close().await.unwrap();
    let _ = worker.wait().await;
    sup.kill().await.unwrap();
    let _ = sup.wait().await;
}

#[tokio::test]
async fn supervisor_idle_self_stop_and_hold_cap_expiry_pid1_vs_background() {
    // 1. PID-1 mode: warm idle worker connection does NOT prevent autonomous idle self-stop.
    let tmp = TempDir::new("idle");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    let ws = scan_root.join("ws");
    let state = scan_root.join("st");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();

    let mut sup = spawn_supervisor(
        &rt_dir,
        &scan_root,
        &["--idle-minutes", "2", "--hold-cap-minutes", "2"],
        150, // 1 "minute" = 150 ms -> 2 minutes = 300 ms
    )
    .await;

    let handler = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker, session) = spawn_worker_with_handler(&ws, &state, &rt_dir, handler).await;
    session.ping().await.unwrap();

    // Even with the warm yamux session open, supervisor MUST self-stop after ~300 ms!
    let status = tokio::time::timeout(Duration::from_secs(3), sup.wait())
        .await
        .expect("PID-1 supervisor must autonomously self-stop while warm yamux is idle")
        .unwrap();
    assert!(status.success());
    let _ = session.close().await;
    let _ = worker.wait().await;

    // 2. Background mode (Daytona): Hold cap expires and notifies AwaitHoldCap WITHOUT exiting supervisor!
    let tmp2 = TempDir::new("bg-hold");
    let rt_dir2 = tmp2.path.join("rt");
    let scan_root2 = tmp2.path.join("root");
    let ws2 = scan_root2.join("ws");
    let state2 = scan_root2.join("st");
    fs::create_dir_all(&ws2).unwrap();
    fs::create_dir_all(&state2).unwrap();

    let mut bg_sup = spawn_supervisor(
        &rt_dir2,
        &scan_root2,
        &[
            "--background",
            "--idle-minutes",
            "1",
            "--hold-cap-minutes",
            "2",
        ],
        150,
    )
    .await;

    let handler2 = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker2, session2) =
        spawn_worker_with_handler(&ws2, &state2, &rt_dir2, handler2).await;

    // Push dynamic policy via ConfigureRuntime and enter TunnelHeld.
    session2
        .configure_runtime(RuntimePolicy {
            idle_minutes: 1,
            hold_cap_minutes: 2,
            memory_guard: MemoryGuardConfig::default(),
        })
        .await
        .unwrap();
    session2.set_forward_tunnel_count(1).await.unwrap();

    let outcome = tokio::time::timeout(Duration::from_secs(3), session2.await_hold_cap())
        .await
        .expect("AwaitHoldCap should resolve on Hold cap expiry")
        .unwrap();
    assert_eq!(
        outcome,
        HoldCapOutcome::Expired {
            hold_cap_minutes: 2
        }
    );

    // Background supervisor must STILL be alive after Hold cap expiry!
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        bg_sup.try_wait().unwrap().is_none(),
        "Daytona --background supervisor must stay alive after Hold cap expiry"
    );

    session2.close().await.unwrap();
    let _ = worker2.wait().await;
    bg_sup.kill().await.unwrap();
    let _ = bg_sup.wait().await;
}

#[tokio::test]
async fn concurrent_workers_same_run_id_rotated_secrets_and_background_hold_cap_stream_teardown() {
    // 1. Two concurrent workers both running `run_id = 1` must not collide in supervisor
    //    `active_runs`, and rotating a secret value must NOT evict earlier values from SecretScan.
    let tmp = TempDir::new("cc-rot");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    let ws = scan_root.join("ws");
    let state = scan_root.join("st");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(scan_root.join("tmp")).unwrap();

    // PID-1 supervisor with short idle (2 * 150ms = 300ms): if worker 1 finishing run_id=1
    // erroneously cleared worker 2's active run_id=1, supervisor would idle-exit mid-Run!
    let mut sup = spawn_supervisor(
        &rt_dir,
        &scan_root,
        &["--idle-minutes", "2", "--hold-cap-minutes", "10"],
        150,
    )
    .await;

    let h1 = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let h2 = Arc::new(TestClientHandler {
        allowed_bind_id: 2,
        local_target_port: 1,
    });
    let (mut w1, s1) = spawn_worker_with_handler(&ws, &state, &rt_dir, h1).await;
    let (mut w2, s2) = spawn_worker_with_handler(&ws, &state, &rt_dir, h2).await;

    let leak_path = scan_root.join("tmp/rotated_leak");
    // Worker 2 runs for ~650ms with run_id = 1 and secret ROTATED_KEY = first_secret_value_abc.
    let run2 = s2
        .start_run(RunStart {
            run_id: 1,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                format!(
                    "printf '%s\\n' \"$ROTATED_KEY\" > '{}'; sleep 0.65",
                    leak_path.display()
                ),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: vec![(
                "ROTATED_KEY".to_string(),
                "first_secret_value_abc".to_string(),
            )],
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();

    // Worker 1 ALSO uses run_id = 1 with rotated ROTATED_KEY = second_secret_value_xyz and finishes immediately.
    let run1 = s1
        .start_run(RunStart {
            run_id: 1,
            argv: vec!["sh".to_string(), "-c".to_string(), "echo fast".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: vec![(
                "ROTATED_KEY".to_string(),
                "second_secret_value_xyz".to_string(),
            )],
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let out1 = run1.wait_with_output().await.unwrap();
    assert_eq!(out1.complete.exit_code, 0);

    // Wait past the 300ms idle threshold while run2 is still active; supervisor MUST stay alive!
    let out2 = run2.wait_with_output().await.unwrap();
    assert_eq!(out2.complete.exit_code, 0);
    assert!(
        sup.try_wait().unwrap().is_none(),
        "supervisor must remain in RunHeld while second worker's run_id=1 is still running"
    );

    // SecretScan must still detect `first_secret_value_abc` even after `ROTATED_KEY` was rotated!
    let scan = s1.secret_scan(SecretScanRequest::default()).await.unwrap();
    assert!(
        scan.matches
            .iter()
            .any(|m| m.path == "/tmp/rotated_leak" && m.secret_name == "ROTATED_KEY"),
        "earlier rotated secret value must remain in SecretRegistry, got {:?}",
        scan.matches
    );

    let _ = s1.close().await;
    let _ = s2.close().await;
    let _ = w1.wait().await;
    let _ = w2.wait().await;
    sup.kill().await.unwrap();
    let _ = sup.wait().await;

    // 2. Daytona `--background` Hold-cap expiry tears down active `0x05` forward TCP streams
    //    immediately without exiting supervisor.
    let tmp2 = TempDir::new("bg-fwd-drop");
    let rt_dir2 = tmp2.path.join("rt");
    let scan_root2 = tmp2.path.join("root");
    let ws2 = scan_root2.join("ws");
    let state2 = scan_root2.join("st");
    fs::create_dir_all(&ws2).unwrap();
    fs::create_dir_all(&state2).unwrap();

    let mut bg_sup = spawn_supervisor(
        &rt_dir2,
        &scan_root2,
        &[
            "--background",
            "--idle-minutes",
            "1",
            "--hold-cap-minutes",
            "2",
        ],
        150,
    )
    .await;

    // Hold-open Sandbox-side TCP server (keeps connection open until peer drops).
    let hold_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_port = hold_srv.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = hold_srv.accept().await {
            let mut buf = [0u8; 32];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let h3 = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut w3, s3) = spawn_worker_with_handler(&ws2, &state2, &rt_dir2, h3).await;
    s3.set_forward_tunnel_count(1).await.unwrap();

    let mut active_fwd = s3.open_tcp_forward(hold_port).await.unwrap();
    // Wait for Hold cap to expire and verify the open 0x05 stream is torn down (EOF).
    let mut eof_buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), active_fwd.read(&mut eof_buf))
        .await
        .expect("active 0x05 forward stream must be closed when Hold cap expires")
        .unwrap();
    assert_eq!(n, 0, "expected EOF on torn-down forward stream");

    // Supervisor stays alive in `--background` mode.
    assert!(bg_sup.try_wait().unwrap().is_none());

    srv_task.abort();
    let _ = s3.close().await;
    let _ = w3.wait().await;
    bg_sup.kill().await.unwrap();
    let _ = bg_sup.wait().await;
}

#[tokio::test]
async fn secret_scan_cli_exit_codes_clean_leak_error_and_never_prints_values() {
    let tmp = TempDir::new("scan-cli");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    let ws = scan_root.join("workspace");
    let state = scan_root.join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();

    let sock = rt_dir.join("supervisor.sock");

    // Bad CLI args -> exit 2.
    let bad = Command::new(offrigd_bin())
        .args(["secret-scan", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // Unreachable socket -> exit 1.
    let missing = Command::new(offrigd_bin())
        .args(["secret-scan", "--socket"])
        .arg(&sock)
        .arg("--json")
        .output()
        .await
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));

    let mut sup = spawn_supervisor(&rt_dir, &scan_root, &["--background"], 60_000).await;

    // Clean scan -> exit 0.
    let clean = Command::new(offrigd_bin())
        .args(["secret-scan", "--socket"])
        .arg(&sock)
        .args(["--json", "--timeout-secs", "10"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        clean.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let clean_json = String::from_utf8(clean.stdout).unwrap();
    assert!(clean_json.contains("\"clean\":true"), "clean={clean_json}");
    assert!(clean_json.contains("\"matches\":[]"), "clean={clean_json}");

    // Leak a secret via a real Run -> exit 10, JSON has path+secret_name and NEVER secret value!
    let secret_val = "cf_super_secret_token_never_echo_998877";
    let handler = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker, session) = spawn_worker_with_handler(&ws, &state, &rt_dir, handler).await;
    let leak_file = ws.join("leaked.txt");
    let run = session
        .start_run(RunStart {
            run_id: 1,
            argv: vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "printf '%s' \"$CF_TEST_SECRET\" > '{}'",
                    leak_file.display()
                ),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: vec![("CF_TEST_SECRET".into(), secret_val.into())],
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let run_out = run.wait_with_output().await.unwrap();
    assert_eq!(run_out.complete.exit_code, 0);

    let leaked = Command::new(offrigd_bin())
        .args(["secret-scan", "--socket"])
        .arg(&sock)
        .args(["--json", "--force-full", "--timeout-secs", "10"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        leaked.status.code(),
        Some(10),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&leaked.stdout),
        String::from_utf8_lossy(&leaked.stderr)
    );
    let leaked_stdout = String::from_utf8(leaked.stdout).unwrap();
    let leaked_stderr = String::from_utf8(leaked.stderr).unwrap();
    assert!(
        leaked_stdout.contains("\"clean\":false"),
        "stdout={leaked_stdout}"
    );
    assert!(
        leaked_stdout.contains("\"/workspace/leaked.txt\""),
        "stdout={leaked_stdout}"
    );
    assert!(
        leaked_stdout.contains("\"secret_name\":\"CF_TEST_SECRET\""),
        "stdout={leaked_stdout}"
    );
    assert!(
        !leaked_stdout.contains(secret_val) && !leaked_stderr.contains(secret_val),
        "secret value MUST NEVER appear in output"
    );

    // Timeout path -> bind a dummy Unix socket that accepts and never replies -> exit 11!
    let slow_sock = rt_dir.join("slow.sock");
    let slow_listener = tokio::net::UnixListener::bind(&slow_sock).unwrap();
    let slow_task = tokio::spawn(async move {
        let _accepted = slow_listener.accept().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let timed_out = Command::new(offrigd_bin())
        .args(["secret-scan", "--socket"])
        .arg(&slow_sock)
        .args(["--json", "--timeout-secs", "1"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        timed_out.status.code(),
        Some(11),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&timed_out.stdout),
        String::from_utf8_lossy(&timed_out.stderr)
    );
    let to_stdout = String::from_utf8(timed_out.stdout).unwrap();
    assert!(
        to_stdout.contains("\"error\":\"timeout\""),
        "to={to_stdout}"
    );
    slow_task.abort();

    let _ = session.close().await;
    let _ = worker.wait().await;
    sup.kill().await.unwrap();
    let _ = sup.wait().await;
}

#[tokio::test]
async fn pid1_hold_cap_grace_window_cancels_shutdown_when_new_run_starts() {
    let tmp = TempDir::new("grace-cancel");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    let ws = scan_root.join("ws");
    let state = scan_root.join("st");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();

    // PID-1 supervisor: hold_cap = 1 * 150ms = 150ms, idle = 4 * 150ms = 600ms.
    // Once Hold cap expires, the supervisor enters the 500ms shutdown grace window.
    let mut sup = spawn_supervisor(
        &rt_dir,
        &scan_root,
        &["--idle-minutes", "4", "--hold-cap-minutes", "1"],
        150,
    )
    .await;

    let handler = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker, session) = spawn_worker_with_handler(&ws, &state, &rt_dir, handler).await;
    session.set_forward_tunnel_count(1).await.unwrap();

    // Wait for Hold cap to expire and enter the 500ms shutdown grace window.
    let outcome = tokio::time::timeout(Duration::from_secs(3), session.await_hold_cap())
        .await
        .expect("AwaitHoldCap should resolve when Hold cap expires")
        .unwrap();
    assert_eq!(
        outcome,
        HoldCapOutcome::Expired {
            hold_cap_minutes: 1
        }
    );

    // Immediately start a new Run inside the 500ms grace window that runs longer than
    // the grace deadline (~800ms > 500ms). Pending shutdown MUST be cancelled!
    let run = session
        .start_run(RunStart {
            run_id: 1,
            argv: vec![
                "sh".into(),
                "-c".into(),
                "sleep 0.8; echo survived-grace".into(),
            ],
            cwd: None,
            env: vec![("GIT_TERMINAL_PROMPT".into(), "0".into())],
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();

    // Midway past the original 500ms grace deadline, supervisor MUST still be alive in RunHeld.
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(
        sup.try_wait().unwrap().is_none(),
        "PID-1 supervisor must cancel Hold-cap shutdown grace when a new Run starts"
    );

    let out = run.wait_with_output().await.unwrap();
    assert_eq!(out.complete.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "survived-grace\n");

    let _ = session.close().await;
    let _ = worker.wait().await;
    sup.kill().await.unwrap();
    let _ = sup.wait().await;

    // 2. Without a new Run during grace, PID-1 supervisor MUST still self-stop after the 500ms
    //    grace deadline even though the worker tears down tunnels upon receiving HoldCapExpired.
    let tmp2 = TempDir::new("grace-expire");
    let rt_dir2 = tmp2.path.join("rt");
    let scan_root2 = tmp2.path.join("root");
    let ws2 = scan_root2.join("ws");
    let state2 = scan_root2.join("st");
    fs::create_dir_all(&ws2).unwrap();
    fs::create_dir_all(&state2).unwrap();

    // Long idle_minutes (60 * 150ms = 9s) proves shutdown is driven by HoldCapGrace (~500ms),
    // not by resetting to Idle after tunnel teardown.
    let mut sup2 = spawn_supervisor(
        &rt_dir2,
        &scan_root2,
        &["--idle-minutes", "60", "--hold-cap-minutes", "1"],
        150,
    )
    .await;

    let handler2 = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker2, session2) =
        spawn_worker_with_handler(&ws2, &state2, &rt_dir2, handler2).await;
    session2.set_forward_tunnel_count(1).await.unwrap();

    let outcome2 = tokio::time::timeout(Duration::from_secs(3), session2.await_hold_cap())
        .await
        .expect("AwaitHoldCap should resolve when Hold cap expires")
        .unwrap();
    assert_eq!(
        outcome2,
        HoldCapOutcome::Expired {
            hold_cap_minutes: 1
        }
    );

    let status2 = tokio::time::timeout(Duration::from_secs(3), sup2.wait())
        .await
        .expect("PID-1 supervisor must self-stop after Hold-cap grace expires without a new Run")
        .unwrap();
    assert!(status2.success());

    let _ = session2.close().await;
    let _ = worker2.wait().await;
}

#[derive(serde::Serialize)]
struct RawEnvelope {
    id: u64,
    req: RawRequest,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_token: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RawRequest {
    Ping {
        require_dind: bool,
        client_ipc_version: u32,
    },
    WorkerHello {
        worker_pid: u32,
    },
    RegisterSecret {
        name: String,
        value: String,
    },
    SetTunnelHold {
        forward_count: u32,
        reverse_count: u32,
    },
    ConfigureRuntime(RuntimePolicy),
    SecretScan(SecretScanRequest),
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
#[allow(dead_code)]
enum RawFrame {
    Response { id: u64, resp: RawResponse },
    Push(serde::de::IgnoredAny),
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(dead_code)]
enum RawResponse {
    Pong {
        pid: u32,
        idle_minutes: u64,
        hold_cap_minutes: u64,
        forward_tunnels: u64,
        reverse_tunnels: u64,
        #[serde(default)]
        ipc_version: u32,
        #[serde(default)]
        fingerprint: String,
    },
    Ok,
    Error(ErrorFrame),
    #[serde(other)]
    Other,
}

async fn send_raw_ipc(
    stream: &mut tokio::net::UnixStream,
    id: u64,
    req: RawRequest,
    auth_token: Option<String>,
) -> RawResponse {
    let payload = rmp_serde::to_vec_named(&RawEnvelope {
        id,
        req,
        auth_token,
    })
    .unwrap();
    let len = u32::try_from(payload.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; resp_len];
    stream.read_exact(&mut buf).await.unwrap();
    match rmp_serde::from_slice::<RawFrame>(&buf).unwrap() {
        RawFrame::Response { resp, .. } => resp,
        RawFrame::Push(_) => panic!("unexpected push frame"),
    }
}

#[tokio::test]
async fn supervisor_ipc_rejects_unauthenticated_wrong_pid_and_oversized_extra_secrets() {
    let tmp = TempDir::new("ipc-auth");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    fs::create_dir_all(&scan_root).unwrap();

    let mut sup = spawn_supervisor(
        &rt_dir,
        &scan_root,
        &[
            "--background",
            "--idle-minutes",
            "5",
            "--hold-cap-minutes",
            "10",
        ],
        60_000,
    )
    .await;

    let sock = rt_dir.join("supervisor.sock");
    let token = fs::read_to_string(rt_dir.join("supervisor.token"))
        .expect("supervisor.token must be created")
        .trim()
        .to_string();
    assert!(!token.is_empty());

    let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();

    // 1. Read-only Ping succeeds without auth_token.
    match send_raw_ipc(
        &mut stream,
        1,
        RawRequest::Ping {
            require_dind: false,
            client_ipc_version: 2,
        },
        None,
    )
    .await
    {
        RawResponse::Pong {
            idle_minutes,
            hold_cap_minutes,
            forward_tunnels,
            reverse_tunnels,
            ipc_version,
            fingerprint,
            ..
        } => {
            assert_eq!(idle_minutes, 5);
            assert_eq!(hold_cap_minutes, 10);
            assert_eq!(forward_tunnels, 0);
            assert_eq!(reverse_tunnels, 0);
            assert_eq!(ipc_version, 2);
            assert!(!fingerprint.is_empty());
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    // 2. WorkerHello with spoofed worker_pid != own pid is rejected even with valid token.
    match send_raw_ipc(
        &mut stream,
        2,
        RawRequest::WorkerHello {
            worker_pid: std::process::id().wrapping_add(1),
        },
        Some(token.clone()),
    )
    .await
    {
        RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
        other => panic!("expected InvalidRequest for spoofed pid, got {other:?}"),
    }

    // 3. After 2 unauthenticated frames on one connection, supervisor closes the connection.
    let is_root = rustix::process::geteuid().as_raw() == 0;
    if !is_root {
        let mut eof_probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut eof_probe))
            .await
            .expect("supervisor must close connection after 2 unauthenticated frames")
            .unwrap();
        assert_eq!(n, 0, "expected EOF after 2 unauthenticated frames");

        // WorkerHello without auth_token is rejected.
        let mut s_no_tok = tokio::net::UnixStream::connect(&sock).await.unwrap();
        match send_raw_ipc(
            &mut s_no_tok,
            3,
            RawRequest::WorkerHello {
                worker_pid: std::process::id(),
            },
            None,
        )
        .await
        {
            RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest without token, got {other:?}"),
        }

        // 4. Unauthenticated state-mutating RPCs are rejected and leave supervisor state unchanged.
        match send_raw_ipc(
            &mut s_no_tok,
            4,
            RawRequest::ConfigureRuntime(RuntimePolicy {
                idle_minutes: 99,
                hold_cap_minutes: 99,
                memory_guard: MemoryGuardConfig::default(),
            }),
            None,
        )
        .await
        {
            RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest for ConfigureRuntime, got {other:?}"),
        }

        let mut s_mut2 = tokio::net::UnixStream::connect(&sock).await.unwrap();
        match send_raw_ipc(
            &mut s_mut2,
            5,
            RawRequest::SetTunnelHold {
                forward_count: 5,
                reverse_count: 3,
            },
            None,
        )
        .await
        {
            RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest for SetTunnelHold, got {other:?}"),
        }

        match send_raw_ipc(
            &mut s_mut2,
            6,
            RawRequest::RegisterSecret {
                name: "EVIL".into(),
                value: "evil_secret_value_12345".into(),
            },
            None,
        )
        .await
        {
            RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest for RegisterSecret, got {other:?}"),
        }

        let mut s_scan = tokio::net::UnixStream::connect(&sock).await.unwrap();
        match send_raw_ipc(
            &mut s_scan,
            7,
            RawRequest::SecretScan(SecretScanRequest::default()),
            None,
        )
        .await
        {
            RawResponse::Error(err) => assert_eq!(err.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest for unauth SecretScan, got {other:?}"),
        }

        // Verify supervisor state was NOT mutated by any unauthenticated call.
        match send_raw_ipc(
            &mut s_scan,
            8,
            RawRequest::Ping {
                require_dind: false,
                client_ipc_version: 2,
            },
            None,
        )
        .await
        {
            RawResponse::Pong {
                idle_minutes,
                hold_cap_minutes,
                forward_tunnels,
                reverse_tunnels,
                ..
            } => {
                assert_eq!(idle_minutes, 5);
                assert_eq!(hold_cap_minutes, 10);
                assert_eq!(forward_tunnels, 0);
                assert_eq!(reverse_tunnels, 0);
            }
            other => panic!("expected Pong, got {other:?}"),
        }
    }

    // 5. Valid WorkerHello authenticates connection; oversized extra_secrets (>256) returns LimitExceeded.
    let mut auth_stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    match send_raw_ipc(
        &mut auth_stream,
        9,
        RawRequest::WorkerHello {
            worker_pid: std::process::id(),
        },
        Some(token),
    )
    .await
    {
        RawResponse::Ok => {}
        other => panic!("expected Ok after valid WorkerHello, got {other:?}"),
    }

    let extra_secrets: Vec<(String, String)> = (0..257)
        .map(|i| (format!("K{i}"), format!("secret_value_0000{i}")))
        .collect();
    match send_raw_ipc(
        &mut auth_stream,
        10,
        RawRequest::SecretScan(SecretScanRequest {
            force_full_scan: false,
            extra_secrets,
        }),
        None,
    )
    .await
    {
        RawResponse::Error(err) => {
            assert_eq!(err.code, ErrorCode::LimitExceeded);
            assert!(
                err.message.contains("max_secret_scan_extra_secrets")
                    && err.message.contains("fixed internal limit"),
                "err={}",
                err.message
            );
        }
        other => panic!("expected LimitExceeded for >256 extra_secrets, got {other:?}"),
    }

    // 6. Unauthenticated sub-semaphore cap (16) + stop-supervisor fails loud (exit 1, not 0)
    //    + idle unauthenticated sockets are reaped after the 2s read timeout.
    if !is_root {
        let mut idle_conns = Vec::new();
        for _ in 0..16 {
            idle_conns.push(tokio::net::UnixStream::connect(&sock).await.unwrap());
        }
        let mut overflow = tokio::net::UnixStream::connect(&sock).await.unwrap();
        match send_raw_ipc(
            &mut overflow,
            11,
            RawRequest::Ping {
                require_dind: false,
                client_ipc_version: 2,
            },
            None,
        )
        .await
        {
            RawResponse::Error(err) => {
                assert_eq!(err.code, ErrorCode::LimitExceeded);
                assert!(
                    err.message.contains("max_unauth_supervisor_ipc_conns")
                        && err.message.contains("fixed internal limit"),
                    "err={}",
                    err.message
                );
            }
            other => panic!("expected LimitExceeded on 17th unauth conn, got {other:?}"),
        }

        // `stop-supervisor` must NOT treat `LimitExceeded` on a live socket as unreachable (exit 0).
        let stop_busy = Command::new(offrigd_bin())
            .args(["stop-supervisor", "--socket"])
            .arg(&sock)
            .args(["--timeout-secs", "2"])
            .output()
            .await
            .unwrap();
        assert_eq!(
            stop_busy.status.code(),
            Some(1),
            "stop-supervisor must exit 1 on live LimitExceeded socket, stderr={}",
            String::from_utf8_lossy(&stop_busy.stderr)
        );

        // Existing authenticated worker stream STILL works while unauth pool is saturated!
        match send_raw_ipc(
            &mut auth_stream,
            12,
            RawRequest::Ping {
                require_dind: false,
                client_ipc_version: 2,
            },
            None,
        )
        .await
        {
            RawResponse::Pong { .. } => {}
            other => panic!("authenticated connection must stay responsive, got {other:?}"),
        }

        // Wait past the 2s unauthenticated read timeout: idle connections are reaped by supervisor.
        tokio::time::sleep(Duration::from_millis(2300)).await;
        let mut recovered = tokio::net::UnixStream::connect(&sock).await.unwrap();
        match send_raw_ipc(
            &mut recovered,
            13,
            RawRequest::Ping {
                require_dind: false,
                client_ipc_version: 2,
            },
            None,
        )
        .await
        {
            RawResponse::Pong { .. } => {}
            other => panic!("expected Pong after idle unauth timeout reap, got {other:?}"),
        }
        drop(idle_conns);
    }

    sup.kill().await.unwrap();
    let _ = sup.wait().await;
}

#[tokio::test]
async fn worker_fails_closed_when_live_supervisor_socket_rejects_or_errors() {
    let tmp = TempDir::new("live-fail-closed");
    let rt_dir = tmp.path.join("rt");
    let ws = tmp.path.join("ws");
    let state = tmp.path.join("st");
    fs::create_dir_all(&rt_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();

    // Live listener that immediately replies with LimitExceeded (must NOT be treated as absent!).
    let sock = rt_dir.join("supervisor.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let busy_sup = tokio::spawn(async move {
        #[derive(serde::Serialize)]
        #[serde(tag = "frame", rename_all = "snake_case")]
        enum OutFrame {
            Response { id: u64, resp: OutResp },
        }
        #[derive(serde::Serialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum OutResp {
            Error(ErrorFrame),
        }
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut len_buf = [0u8; 4];
                if stream.read_exact(&mut len_buf).await.is_ok() {
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; len];
                    let _ = stream.read_exact(&mut buf).await;
                }
                let payload = rmp_serde::to_vec_named(&OutFrame::Response {
                    id: 1,
                    resp: OutResp::Error(ErrorFrame::new(
                        ErrorCode::LimitExceeded,
                        "max_unauth_supervisor_ipc_conns exceeded (16; fixed internal limit)",
                    )),
                })
                .unwrap();
                let out_len = u32::try_from(payload.len()).unwrap();
                let _ = stream.write_all(&out_len.to_be_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let out = Command::new(offrigd_bin())
        .arg("worker")
        .arg("--workspace")
        .arg(&ws)
        .arg("--state-dir")
        .arg(&state)
        .arg("--runtime-dir")
        .arg(&rt_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "worker must fail closed when live supervisor.sock returns LimitExceeded (never silently downgrade to supervisor=None)"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("failed connecting to supervisor"),
        "expected supervisor connect error on stderr, got: {stderr}"
    );
    busy_sup.abort();
}

#[tokio::test]
async fn register_secret_failure_fails_closed_for_runs_and_git_credentials() {
    #[derive(serde::Deserialize)]
    struct InboundEnvelope {
        id: u64,
        req: InboundRequest,
    }
    #[derive(serde::Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum InboundRequest {
        Ping {},
        WorkerHello {},
        RegisterSecret {},
        RunStarted {},
        RunFinished {},
        #[serde(other)]
        Other,
    }
    #[derive(serde::Serialize)]
    #[serde(tag = "frame", rename_all = "snake_case")]
    enum OutboundFrame {
        Response { id: u64, resp: OutboundResp },
    }
    #[derive(serde::Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum OutboundResp {
        Pong {
            pid: u32,
            started_marker_ns: u64,
            dind_ready: bool,
            dind_failed: Option<String>,
            runtime_dir: String,
            ipc_version: u32,
            fingerprint: String,
        },
        Ok,
        RunFinished {
            oom_events: Vec<offrig_protocol::OomEvent>,
        },
        Error(ErrorFrame),
    }

    let tmp = TempDir::new("fail-closed");
    let rt_dir = tmp.path.join("rt");
    let ws = tmp.path.join("ws");
    let state = tmp.path.join("st");
    fs::create_dir_all(&rt_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state).unwrap();

    fs::write(rt_dir.join("supervisor.token"), "fake-sup-token-1234").unwrap();
    let sock = rt_dir.join("supervisor.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let rt_dir_str = rt_dir.to_string_lossy().into_owned();

    let fake_sup = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rt_dir_str = rt_dir_str.clone();
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; len];
                    if stream.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let env: InboundEnvelope = rmp_serde::from_slice(&buf).unwrap();
                    let resp = match env.req {
                        InboundRequest::Ping {} => OutboundResp::Pong {
                            pid: std::process::id(),
                            started_marker_ns: 1,
                            dind_ready: false,
                            dind_failed: None,
                            runtime_dir: rt_dir_str.clone(),
                            ipc_version: 2,
                            fingerprint: "fake".to_string(),
                        },
                        InboundRequest::WorkerHello {} | InboundRequest::RunStarted {} => {
                            OutboundResp::Ok
                        }
                        InboundRequest::RunFinished {} => OutboundResp::RunFinished {
                            oom_events: Vec::new(),
                        },
                        InboundRequest::RegisterSecret {} => OutboundResp::Error(ErrorFrame::new(
                            ErrorCode::Internal,
                            "simulated register secret failure",
                        )),
                        InboundRequest::Other => OutboundResp::Ok,
                    };
                    let payload =
                        rmp_serde::to_vec_named(&OutboundFrame::Response { id: env.id, resp })
                            .unwrap();
                    let out_len = u32::try_from(payload.len()).unwrap();
                    if stream.write_all(&out_len.to_be_bytes()).await.is_err()
                        || stream.write_all(&payload).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let handler = Arc::new(TestClientHandler {
        allowed_bind_id: 1,
        local_target_port: 1,
    });
    let (mut worker, session) = spawn_worker_with_handler(&ws, &state, &rt_dir, handler).await;

    // Case 1: Run with secrets MUST abort before spawning child and never echo secret value.
    let marker = ws.join("must-not-exist");
    let secret_val = "fail_closed_run_secret_987654";
    let run_res = session
        .start_run(RunStart {
            run_id: 1,
            argv: vec![
                "sh".into(),
                "-c".into(),
                format!("touch '{}'; echo RAN", marker.display()),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: vec![("API_SECRET".into(), secret_val.into())],
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await;
    let err_str = match run_res {
        Err(err) => err.to_string(),
        Ok(run) => match run.wait_with_output().await {
            Err(err) => err.to_string(),
            Ok(out) => panic!("expected Run to fail closed, got {out:?}"),
        },
    };
    assert!(
        !marker.exists(),
        "child command must NOT execute when RegisterSecret fails"
    );
    assert!(
        !err_str.contains(secret_val),
        "error message must NEVER echo secret value: {err_str}"
    );

    // Case 2: 0x04 git-credential grant MUST fail closed without returning password to git.
    let git_run = session
        .start_run(RunStart {
            run_id: 2,
            argv: vec![
                "sh".into(),
                "-c".into(),
                "printf 'protocol=https\\nhost=github.com\\npath=org/repo.git\\n\\n' | git credential fill"
                    .into(),
            ],
            cwd: None,
            env: vec![("GIT_TERMINAL_PROMPT".into(), "0".into())],
            secrets: Vec::new(),
            git_credentials_enabled: true,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let git_out = git_run.wait_with_output().await.unwrap();
    let stdout = String::from_utf8_lossy(&git_out.stdout);
    let stderr = String::from_utf8_lossy(&git_out.stderr);
    assert_ne!(
        git_out.complete.exit_code, 0,
        "git credential fill must fail when supervisor rejects RegisterSecret"
    );
    assert!(
        !stdout.contains("ghs_ephemeral_minted_token_987654")
            && !stderr.contains("ghs_ephemeral_minted_token_987654"),
        "minted git token must NEVER be granted or echoed when RegisterSecret fails: stdout={stdout} stderr={stderr}"
    );

    let _ = session.close().await;
    let _ = worker.wait().await;
    fake_sup.abort();
}

#[tokio::test]
async fn versioned_probe_expect_fingerprint_and_stop_supervisor_pid_only() {
    let tmp = TempDir::new("ver-upgrade");
    let rt_dir = tmp.path.join("rt");
    let scan_root = tmp.path.join("root");
    fs::create_dir_all(&scan_root).unwrap();

    let mut sup = spawn_supervisor(&rt_dir, &scan_root, &["--background"], 60_000).await;
    let sock = rt_dir.join("supervisor.sock");

    // Spawn an unrelated sibling process that MUST survive `stop-supervisor`.
    let mut sibling = Command::new("sh")
        .args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn sibling process");

    let fp_out = Command::new(offrigd_bin())
        .arg("--fingerprint")
        .output()
        .await
        .unwrap();
    assert!(fp_out.status.success());
    let self_fp = String::from_utf8(fp_out.stdout).unwrap().trim().to_string();

    // `probe-supervisor --json` reports `ipc_version` and `fingerprint`.
    let probe_json = Command::new(offrigd_bin())
        .args(["probe-supervisor", "--socket"])
        .arg(&sock)
        .args(["--match-self", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(probe_json.status.code(), Some(0));
    let json_text = String::from_utf8(probe_json.stdout).unwrap();
    assert!(json_text.contains("\"ipc_version\":2"), "json={json_text}");
    assert!(
        json_text.contains(&format!("\"fingerprint\":\"{self_fp}\"")),
        "json={json_text}"
    );

    // `--expect-fingerprint` mismatch exits 3.
    let mismatch = Command::new(offrigd_bin())
        .args(["probe-supervisor", "--socket"])
        .arg(&sock)
        .args(["--expect-fingerprint", "99:deadbeef"])
        .status()
        .await
        .unwrap();
    assert_eq!(mismatch.code(), Some(3));

    // `stop-supervisor --if-stale` is a no-op when supervisor matches self.
    let noop_stop = Command::new(offrigd_bin())
        .args(["stop-supervisor", "--socket"])
        .arg(&sock)
        .args(["--if-stale", "--timeout-secs", "5"])
        .status()
        .await
        .unwrap();
    assert_eq!(noop_stop.code(), Some(0));
    assert!(
        sup.try_wait().unwrap().is_none(),
        "matching supervisor must stay alive on stop-supervisor --if-stale"
    );

    // `stop-supervisor` terminates ONLY the supervisor PID while sibling stays alive.
    let real_stop = Command::new(offrigd_bin())
        .args(["stop-supervisor", "--socket"])
        .arg(&sock)
        .args(["--timeout-secs", "5"])
        .status()
        .await
        .unwrap();
    assert_eq!(real_stop.code(), Some(0));

    let sup_status = tokio::time::timeout(Duration::from_secs(3), sup.wait())
        .await
        .expect("supervisor should exit cleanly after stop-supervisor")
        .unwrap();
    assert!(sup_status.success());
    assert!(
        sibling.try_wait().unwrap().is_none(),
        "sibling process must NOT be terminated by stop-supervisor"
    );
    assert!(
        !rt_dir.join("supervisor.token").exists(),
        "supervisor.token must be removed on clean shutdown"
    );

    let _ = sibling.kill().await;
    let _ = sibling.wait().await;
}
