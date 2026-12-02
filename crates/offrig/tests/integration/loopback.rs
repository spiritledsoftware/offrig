use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use offrig_protocol::{ClientHello, PROTOCOL_VERSION, ProtocolLimits, RunStart, WorkerSession};

fn offrig_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrig"))
}

fn offrigd_bin() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let bin = offrig_bin()
                .parent()
                .expect("offrig bin should have parent dir")
                .join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
            if bin.is_file() {
                return bin;
            }
            let status = Command::new(env!("CARGO"))
                .args(["build", "--quiet", "-p", "offrigd"])
                .status()
                .expect("failed to invoke cargo build -p offrigd");
            assert!(status.success(), "cargo build -p offrigd failed");
            assert!(bin.exists(), "offrigd binary missing at {}", bin.display());
            bin
        })
        .clone()
}

#[test]
fn offrigd_reports_protocol_version_and_offrig_reports_version() {
    let worker_out = Command::new(offrigd_bin())
        .arg("--protocol-version")
        .output()
        .expect("run offrigd --protocol-version");
    assert!(worker_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&worker_out.stdout).trim(),
        PROTOCOL_VERSION.to_string()
    );

    let cli_out = Command::new(offrig_bin())
        .arg("version")
        .output()
        .expect("run offrig version");
    assert!(cli_out.status.success());
    let text = String::from_utf8_lossy(&cli_out.stdout);
    assert!(text.contains("offrig"), "unexpected version output: {text}");
}

#[tokio::test]
async fn worker_session_roundtrip_over_real_offrigd_with_injected_preamble() {
    let worker = offrigd_bin();
    let mut child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg("printf 'MOTD noise before banner\\nOFFRIG\\0\\0partial'; exec \"$1\" worker")
        .arg("sh")
        .arg(&worker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn preamble-wrapped offrigd worker");

    let io = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());

    let session = WorkerSession::connect(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-test".to_string(),
        },
        ProtocolLimits::default(),
    )
    .await
    .expect("connect to real offrigd worker after discarding injected preamble");

    assert_eq!(session.server_hello().protocol_version, PROTOCOL_VERSION);
    assert_eq!(session.server_hello().arch, std::env::consts::ARCH);

    session.ping().await.expect("ping real offrigd");

    // Run with stdin, stdout, stderr, and non-zero exit code.
    let run = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "cat; echo err-line >&2; exit 42".to_string(),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: false,
            pty: None,
        })
        .await
        .expect("start_run");
    let (mut stdin, mut output) = run.split();
    stdin.write(b"piped payload\n").await.unwrap();
    stdin.close().await.unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    while let Some(ev) = output.next_event().await.unwrap() {
        match ev {
            offrig_protocol::RunEvent::Stdout(b) => stdout.extend_from_slice(&b),
            offrig_protocol::RunEvent::Stderr(b) => stderr.extend_from_slice(&b),
            offrig_protocol::RunEvent::OomEvent(_) => {}
            offrig_protocol::RunEvent::Complete(c) => exit_code = Some(c.exit_code),
        }
    }
    assert_eq!(stdout, b"piped payload\n");
    assert_eq!(stderr, b"err-line\n");
    assert_eq!(exit_code, Some(42));

    // Concurrent Ping + Run sanity check against real subprocess.
    let parallel = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo start; sleep 0.1; echo end".to_string(),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    session.ping().await.expect("ping during active Run");
    let summary = parallel.wait_with_output().await.unwrap();
    assert_eq!(summary.stdout, b"start\nend\n");
    assert_eq!(summary.complete.exit_code, 0);

    session.close().await.unwrap();
    let status = child.wait().await.unwrap();
    assert!(
        status.success(),
        "offrigd worker should exit cleanly: {status}"
    );
}

#[tokio::test]
async fn silent_child_is_killed_when_worker_session_closes() {
    let worker = offrigd_bin();
    let mut child = tokio::process::Command::new(&worker)
        .arg("worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn offrigd worker");

    let io = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
    let session = WorkerSession::connect(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-test".to_string(),
        },
        ProtocolLimits::default(),
    )
    .await
    .unwrap();

    let _silent_run = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["sleep".to_string(), "30".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();

    // Closing the session must abort the in-flight Run and let offrigd exit promptly.
    session.close().await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("offrigd should not hang on silent child after session close")
        .unwrap();
    assert!(status.success(), "offrigd exit status: {status}");
}

#[test]
fn offrig_loopback_cli_executes_roundtrip_and_preserves_exit_codes() {
    let worker = offrigd_bin();

    // Success + piped stdin + stdout + stderr + non-zero exit parity.
    let mut child = Command::new(offrig_bin())
        .args(["_loopback", "--worker"])
        .arg(&worker)
        .args(["--", "sh", "-c", "cat; echo warn >&2; exit 13"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn offrig _loopback");

    {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"loopback-stdin\n")
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(13));
    assert_eq!(out.stdout, b"loopback-stdin\n");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("warn"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Missing executable maps to exit code 127.
    let missing = Command::new(offrig_bin())
        .args(["_loopback", "--worker"])
        .arg(&worker)
        .args(["--", "definitely-not-a-real-offrig-binary-12345"])
        .stdin(Stdio::null())
        .output()
        .expect("run offrig _loopback with missing binary");
    assert_eq!(missing.status.code(), Some(127));
}

#[tokio::test]
async fn offrig_loopback_exits_promptly_when_stdin_stays_open() {
    let worker = offrigd_bin();

    // Keep child's stdin pipe open throughout the entire command; CLI must not hang on exit.
    let mut child = tokio::process::Command::new(offrig_bin())
        .args(["_loopback", "--worker"])
        .arg(&worker)
        .args(["--", "echo", "done"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn offrig _loopback with open stdin");

    let _keep_stdin_open = child.stdin.take().unwrap();
    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("offrig _loopback must not hang on exit when stdin remains open")
        .unwrap();
    assert!(status.success(), "unexpected exit status: {status}");
}
