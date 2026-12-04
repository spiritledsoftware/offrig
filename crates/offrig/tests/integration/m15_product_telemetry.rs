use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "offrig-telemetry-e2e-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn cli_subprocesses_spool_flush_disable_and_respect_offline_doctor() {
    let bin = env!("CARGO_BIN_EXE_offrig");
    let tmp = TempDir::new("e2e");
    let cfg_path = tmp.0.join("config.toml");
    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");

    let captured = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cap_srv = Arc::clone(&captured);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }
                let he = header_end.unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..he]).to_string();
                let body = String::from_utf8_lossy(&buf[he..]).to_string();
                let req_line = head.lines().next().unwrap_or("").to_string();
                cap.lock().unwrap().push((req_line, body));
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("HOME", &tmp.0)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("OFFRIG_CONFIG", &cfg_path)
            .env("OFFRIG_STATE_DIR", &state_dir)
            .env("OFFRIG_CACHE_DIR", &cache_dir)
            .env("OFFRIG_NO_UPDATE_NOTIFIER", "1")
            .env("OFFRIG_TELEMETRY", "1")
            .env("OFFRIG_TELEMETRY_POSTHOG_HOST", format!("http://{addr}"))
            .env("OFFRIG_TELEMETRY_POSTHOG_API_KEY", "phc_e2e_test_123456")
            .env("OFFRIG_NO_TELEMETRY_FLUSH", "1");
        c
    };

    // 1. `offrig doctor --offline --json`, `offrig telemetry status`, and `offrig telemetry preview`
    //    must not create state/cache dirs or send HTTP even when telemetry is active.
    let doc_out = base_cmd()
        .args(["doctor", "--offline", "--json"])
        .output()
        .await
        .unwrap();
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let ws = doc_json["workstation"].as_array().unwrap();
    assert!(ws.iter().any(|c| c["id"] == "telemetry"));
    assert!(!state_dir.exists());
    assert!(!cache_dir.exists());
    assert!(captured.lock().unwrap().is_empty());

    let status_out = base_cmd()
        .args(["telemetry", "status", "--json"])
        .output()
        .await
        .unwrap();
    assert!(status_out.status.success());
    assert!(
        !state_dir.exists(),
        "`telemetry status` must not create state dir"
    );
    assert!(
        !cache_dir.exists(),
        "`telemetry status` must not create cache dir"
    );

    let preview_out = base_cmd()
        .args(["telemetry", "preview", "--json"])
        .output()
        .await
        .unwrap();
    assert!(preview_out.status.success());
    assert!(
        !state_dir.exists(),
        "`telemetry preview` must not create state dir"
    );
    assert!(
        !cache_dir.exists(),
        "`telemetry preview` must not create cache dir"
    );

    let version_out = base_cmd().args(["--version"]).output().await.unwrap();
    assert!(version_out.status.success());
    assert!(!state_dir.exists(), "`--version` must not create state dir");
    assert!(!cache_dir.exists(), "`--version` must not create cache dir");
    assert!(captured.lock().unwrap().is_empty());

    // 2. Normal command (`offrig rig ls --json`) spools one `cli_command_completed` event.
    let rig_out = base_cmd()
        .args(["rig", "ls", "--json"])
        .output()
        .await
        .unwrap();
    assert!(
        rig_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rig_out.stderr)
    );
    assert!(state_dir.join("telemetry.json").exists());
    assert!(cache_dir.join("telemetry-queue.jsonl").exists());

    // 3. Explicit hidden `offrig telemetry --flush` delivers to loopback PostHog, prints nothing, exits 0.
    let flush_out = base_cmd()
        .args(["telemetry", "--flush"])
        .output()
        .await
        .unwrap();
    assert!(flush_out.status.success());
    assert!(flush_out.stdout.is_empty());
    assert!(flush_out.stderr.is_empty());
    assert!(!cache_dir.join("telemetry-queue.jsonl").exists());

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].0.starts_with("POST /batch/ "));
        let body: serde_json::Value = serde_json::from_str(&reqs[0].1).unwrap();
        assert_eq!(body["api_key"], "phc_e2e_test_123456");
        let ev = &body["batch"][0];
        assert_eq!(ev["event"], "cli_command_completed");
        assert_eq!(ev["properties"]["command"], "rig.ls");
        assert_eq!(ev["properties"]["$process_person_profile"], false);
        assert_eq!(ev["properties"]["$geoip_disable"], true);
    }

    // 4. `offrig telemetry reset-id --json` rotates ID, purges spool, and emits zero new events.
    let _ = base_cmd()
        .args(["rig", "ls", "--json"])
        .output()
        .await
        .unwrap();
    assert!(cache_dir.join("telemetry-queue.jsonl").exists());
    let reset_out = base_cmd()
        .args(["telemetry", "reset-id", "--json"])
        .output()
        .await
        .unwrap();
    assert!(reset_out.status.success());
    let reset_json: serde_json::Value = serde_json::from_slice(&reset_out.stdout).unwrap();
    assert_eq!(reset_json["purged_events"], 1);
    assert!(
        !cache_dir.join("telemetry-queue.jsonl").exists(),
        "`telemetry reset-id` must not re-populate the spool under the fresh ID"
    );

    // 5. `offrig telemetry disable --json` records zero telemetry for itself and purges queued events.
    let _ = base_cmd()
        .args(["rig", "ls", "--json"])
        .output()
        .await
        .unwrap();
    assert!(cache_dir.join("telemetry-queue.jsonl").exists());
    let dis_out = base_cmd()
        .args(["telemetry", "disable", "--json"])
        .output()
        .await
        .unwrap();
    assert!(dis_out.status.success());
    let dis_json: serde_json::Value = serde_json::from_slice(&dis_out.stdout).unwrap();
    assert_eq!(dis_json["purged_events"], 1);
    assert!(!cache_dir.join("telemetry-queue.jsonl").exists());

    server.abort();
}

#[tokio::test]
async fn telemetry_flush_honors_timeout_and_preserves_spool_on_stalled_server() {
    let bin = env!("CARGO_BIN_EXE_offrig");
    let tmp = TempDir::new("flush-timeout");
    let cfg_path = tmp.0.join("config.toml");
    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");

    // Loopback server that accepts TCP connections and intentionally stalls without replying.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stalled_server = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    let base_cmd = || {
        let mut c = Command::new(bin);
        c.env_clear()
            .env("HOME", &tmp.0)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("OFFRIG_CONFIG", &cfg_path)
            .env("OFFRIG_STATE_DIR", &state_dir)
            .env("OFFRIG_CACHE_DIR", &cache_dir)
            .env("OFFRIG_NO_UPDATE_NOTIFIER", "1")
            .env("OFFRIG_TELEMETRY", "1")
            .env("OFFRIG_TELEMETRY_POSTHOG_HOST", format!("http://{addr}"))
            .env("OFFRIG_TELEMETRY_POSTHOG_API_KEY", "phc_timeout_test_123")
            .env("OFFRIG_TELEMETRY_FLUSH_TIMEOUT_SECS", "1")
            .env("OFFRIG_NO_TELEMETRY_FLUSH", "1");
        c
    };

    // Spool one event first.
    let rig_out = base_cmd()
        .args(["rig", "ls", "--json"])
        .output()
        .await
        .unwrap();
    assert!(rig_out.status.success());
    assert!(cache_dir.join("telemetry-queue.jsonl").exists());

    // `--flush` must time out promptly (~1s, well under 5s), exit 0 silently, and preserve spool.
    let started = std::time::Instant::now();
    let flush_out = base_cmd()
        .args(["telemetry", "--flush"])
        .output()
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(flush_out.status.success());
    assert!(flush_out.stdout.is_empty());
    assert!(flush_out.stderr.is_empty());
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "flush took {elapsed:?}, expected ~1s timeout"
    );
    assert!(
        cache_dir.join("telemetry-queue.jsonl").exists(),
        "stalled flush must preserve queued event for retry"
    );

    stalled_server.abort();
}
