use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::process::{Pid, Signal, kill_process};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ShortTempDir {
    path: PathBuf,
}

impl ShortTempDir {
    fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/offrigd-m4a-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn host_docker_supervisor_binary_proxies_sets_0660_wait_ready_and_unlinks_on_sigterm() {
    let tmp = ShortTempDir::new("host-proxy");
    let upstream_sock = tmp.path.join("upstream.sock");
    let listen_sock = tmp.path.join("docker.sock");
    let ready_file = tmp.path.join("host.ready");
    let failed_file = tmp.path.join("host.failed");

    let upstream_listener = UnixListener::bind(&upstream_sock).unwrap();
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = conn.read(&mut buf).await
                    && n > 0
                {
                    let _ = conn.write_all(b"UPSTREAM:").await;
                    let _ = conn.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let bin = env!("CARGO_BIN_EXE_offrigd");
    let mut sup = Command::new(bin)
        .args([
            "supervisor",
            "--host-docker",
            "--upstream-socket",
            upstream_sock.to_str().unwrap(),
            "--listen-socket",
            listen_sock.to_str().unwrap(),
            "--ready-file",
            ready_file.to_str().unwrap(),
            "--failed-file",
            failed_file.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // `offrigd wait-ready` returns exit 0 once proxy socket is ready.
    let wait_out = Command::new(bin)
        .args([
            "wait-ready",
            "--ready",
            ready_file.to_str().unwrap(),
            "--failed",
            failed_file.to_str().unwrap(),
            "--timeout-secs",
            "5",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        wait_out.status.success(),
        "wait-ready failed: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );

    // Check 0660 mode on proxy socket.
    let mode = fs::metadata(&listen_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    // Bidirectional forwarding through proxy socket.
    let mut client = UnixStream::connect(&listen_sock).await.unwrap();
    client.write_all(b"hello-docker").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"UPSTREAM:hello-docker");

    // SIGTERM exits 0 and unlinks both proxy socket and ready marker.
    let pid = Pid::from_raw(i32::try_from(sup.id().unwrap()).unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    let status = sup.wait().await.unwrap();
    assert!(status.success(), "supervisor exited with {status}");
    assert!(!listen_sock.exists(), "proxy socket should be unlinked");
    assert!(!ready_file.exists(), "ready marker should be unlinked");

    upstream_task.abort();
}
