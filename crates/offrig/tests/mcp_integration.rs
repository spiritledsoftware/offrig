//! End-to-end protocol, `FakeProvider` + real Unix-socket `BoundDaemonServer` integration,
//! redaction/truncation/cancellation/exit-code-matrix, and compiled-binary subprocess smoke
//! tests for `offrig mcp` and `offrig skill` (`ADR-0021`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use offrig::daemon::client::query_daemon_status;
use offrig::daemon::pool::StaticProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::mcp::{
    ENV_MCP_MAX_FRAME_BYTES, ENV_MCP_MAX_OUTPUT_BYTES, McpServerConfig, OutputByteLimits, serve_mcp,
};
use offrig::progress::ProgressTiming;
use offrig::provider::fake::FakeProvider;
use offrig::provider::{Provider, SandboxFilter};
use offrig::secrets::encode_base64_standard;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "offrig-mcp-int-{label}-{}-{id}",
            std::process::id()
        ));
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

fn offrig_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrig"))
}

fn offrigd_bin() -> PathBuf {
    let exe = offrig_bin();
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
    panic!(
        "offrigd binary not found (run `cargo build -p offrigd` first); checked {} and {}",
        sibling.display(),
        direct.display()
    );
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

struct McpTestClient {
    writer: DuplexStream,
    lines: tokio::io::Lines<BufReader<DuplexStream>>,
    server_handle: tokio::task::JoinHandle<()>,
}

impl McpTestClient {
    fn spawn(cfg: McpServerConfig) -> Self {
        let (client_w, server_r) = tokio::io::duplex(256 * 1024);
        let (server_w, client_r) = tokio::io::duplex(256 * 1024);
        let server_handle = tokio::spawn(async move {
            serve_mcp(BufReader::new(server_r), server_w, cfg)
                .await
                .unwrap();
        });
        Self {
            writer: client_w,
            lines: BufReader::new(client_r).lines(),
            server_handle,
        }
    }

    async fn send_raw(&mut self, raw: &str) {
        self.writer.write_all(raw.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn send(&mut self, msg: &Value) {
        let mut s = serde_json::to_string(msg).unwrap();
        s.push('\n');
        self.send_raw(&s).await;
    }

    async fn recv(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(30), self.lines.next_line())
            .await
            .expect("timed out waiting for MCP frame")
            .unwrap()
            .expect("unexpected EOF from MCP server");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid JSON line `{line}`: {e}"))
    }

    async fn recv_response_collecting_notifications(&mut self) -> (Value, Vec<Value>) {
        let mut notes = Vec::new();
        loop {
            let frame = self.recv().await;
            if frame.get("method").is_some() && frame.get("id").is_none() {
                notes.push(frame);
                continue;
            }
            return (frame, notes);
        }
    }

    async fn initialize(&mut self, protocol_version: &str, with_roots: bool) -> Value {
        let caps = if with_roots {
            json!({ "roots": { "listChanged": true } })
        } else {
            json!({})
        };
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": caps,
                "clientInfo": { "name": "test-client", "version": "1.0" }
            }
        }))
        .await;
        let resp = self.recv().await;
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        resp
    }

    async fn shutdown(self) {
        drop(self.writer);
        tokio::time::timeout(Duration::from_secs(20), self.server_handle)
            .await
            .expect("MCP server did not exit cleanly on EOF")
            .unwrap();
    }
}

fn base_mcp_config(
    work_dir: &Path,
    user_cfg_path: PathBuf,
    fake: Arc<FakeProvider>,
    no_daemon: bool,
) -> McpServerConfig {
    McpServerConfig {
        default_cwd: Some(work_dir.to_path_buf()),
        default_rig: Some("local".to_string()),
        no_daemon,
        read_only: false,
        process_cwd: work_dir.to_path_buf(),
        max_frame_bytes: 16 * 1024 * 1024,
        output_limits: OutputByteLimits::from_lookup(|_| None).unwrap(),
        daemon_config: None,
        user_config_path: Some(user_cfg_path),
        env_overrides: Some(BTreeMap::new()),
        provider_factory: Arc::new(StaticProviderFactory::new(fake)),
        progress_timing: ProgressTiming {
            grace: Duration::ZERO,
            heartbeat: Duration::from_secs(30),
        },
        cancel_grace: Duration::from_millis(400),
    }
}

#[tokio::test]
async fn protocol_errors_frame_overflow_resync_read_only_and_roots_precedence() {
    let tmp = TempDir::new("proto");
    let wt_a = tmp.path().join("wt-a");
    let wt_b = tmp.path().join("wt-b");
    fs::create_dir_all(&wt_a).unwrap();
    fs::create_dir_all(&wt_b).unwrap();
    fs::write(wt_a.join("offrig.toml"), "[resources]\ncpu = 2\n").unwrap();
    fs::write(wt_b.join("offrig.toml"), "[resources]\ncpu = 4\n").unwrap();

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, "").unwrap();
    let fake = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("store")));
    let mut cfg = base_mcp_config(&wt_a, cfg_path, fake, true);
    cfg.default_cwd = None; // allow MCP roots/list to drive default cwd!
    cfg.max_frame_bytes = 1024;

    let mut client = McpTestClient::spawn(cfg);

    // Pre-init rejection (-32600).
    client
        .send(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["error"]["code"], -32600);

    // Malformed JSON (-32700).
    client.send_raw("{bad json\n").await;
    let r = client.recv().await;
    assert_eq!(r["error"]["code"], -32700);
    assert!(r["id"].is_null());

    // Frame overflow drains to `\n`, emits -32600 naming limit + env var, and resyncs next frame!
    let huge = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
        "x".repeat(1200)
    );
    client.send_raw(&huge).await;
    let ov = client.recv().await;
    assert_eq!(ov["error"]["code"], -32600);
    assert!(ov["id"].is_null());
    let ov_msg = ov["error"]["message"].as_str().unwrap();
    assert!(ov_msg.contains("mcp_max_frame_bytes"), "msg={ov_msg}");
    assert!(ov_msg.contains(ENV_MCP_MAX_FRAME_BYTES), "msg={ov_msg}");

    // Ping succeeds cleanly right after overflow (proving framing resync!).
    client
        .send(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        .await;
    let ping = client.recv().await;
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // Unknown method (-32601).
    client
        .send(&json!({"jsonrpc": "2.0", "id": 3, "method": "nonexistent/method"}))
        .await;
    let unk = client.recv().await;
    assert_eq!(unk["error"]["code"], -32601);

    // Initialize with roots capability -> server requests `roots/list`.
    let init = client.initialize("2025-11-25", true).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");

    let roots_req = client.recv().await;
    assert_eq!(roots_req["method"], "roots/list");
    // Return 2 roots -> omitting `cwd` must fail fast listing both roots!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": roots_req["id"],
            "result": {
                "roots": [
                    { "uri": format!("file://{}", wt_a.display()) },
                    { "uri": format!("file://{}", wt_b.display()) }
                ]
            }
        }))
        .await;

    // Give server a moment to store roots, then call `offrig_status` without `cwd`.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "offrig_status", "arguments": {} }
        }))
        .await;
    let multi_root_err = client.recv().await;
    assert_eq!(multi_root_err["result"]["isError"], true);
    let err_msg = multi_root_err["result"]["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(
        err_msg.contains("wt-a") && err_msg.contains("wt-b"),
        "err={err_msg}"
    );

    // Refresh roots to single root `wt-b` via `notifications/roots/list_changed`.
    client
        .send(&json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}))
        .await;
    let roots_req2 = client.recv().await;
    assert_eq!(roots_req2["method"], "roots/list");
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": roots_req2["id"],
            "result": {
                "roots": [{ "uri": format!("file://{}", wt_b.display()) }]
            }
        }))
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Now `offrig_status` without `cwd` resolves to `wt-b`, AND explicit `cwd` overrides it to `wt-a`!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "offrig_status", "arguments": {} }
        }))
        .await;
    let status_b = client.recv().await;
    assert_eq!(status_b["result"]["isError"], false);
    assert!(
        status_b["result"]["structuredContent"]["worktree"]["root"]
            .as_str()
            .unwrap()
            .ends_with("wt-b")
    );

    // Mutate `wt-b/offrig.toml` on disk and verify fresh per-call reload reflects the new package!
    fs::write(wt_b.join("offrig.toml"), "[env]\npackages = [\"jq\"]\n").unwrap();
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "offrig_status", "arguments": {} }
        }))
        .await;
    let status_b2 = client.recv().await;
    assert_eq!(
        status_b2["result"]["structuredContent"]["environment"]["packages"],
        json!(["jq"])
    );

    // Invalid params matrix (-32602).
    let invalid_calls = [
        json!({"name": "offrig_unknown", "arguments": {}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "isolated": true, "recreate": true}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "timeout_secs": 0}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "max_output_bytes": 99999999}}),
        json!({"name": "offrig_sandbox_resize", "arguments": {}}),
        json!({"name": "offrig_status", "arguments": {"unknown_field": 1}}),
    ];
    for (i, params) in invalid_calls.into_iter().enumerate() {
        client
            .send(&json!({
                "jsonrpc": "2.0",
                "id": 100 + i as i64,
                "method": "tools/call",
                "params": params
            }))
            .await;
        let resp = client.recv().await;
        assert_eq!(resp["error"]["code"], -32602, "case {i} resp={resp}");
    }

    client.shutdown().await;

    // `--read-only` restricts both `tools/list` (8 tools) and `tools/call` (-32602 on mutating tool).
    let fake_ro = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-ro"),
    ));
    let mut ro_cfg = base_mcp_config(&wt_a, tmp.path().join("config.toml"), fake_ro, true);
    ro_cfg.read_only = true;
    let mut ro_client = McpTestClient::spawn(ro_cfg);
    ro_client.initialize("2025-11-25", false).await;
    ro_client
        .send(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let ro_list = ro_client.recv().await;
    assert_eq!(ro_list["result"]["tools"].as_array().unwrap().len(), 8);

    ro_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "offrig_run", "arguments": { "cmd": ["echo", "hi"] } }
        }))
        .await;
    let ro_err = ro_client.recv().await;
    assert_eq!(ro_err["error"]["code"], -32602);
    assert!(
        ro_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--read-only")
    );
    ro_client.shutdown().await;
}

#[tokio::test]
async fn daemon_and_no_daemon_run_exit_matrix_writeback_redaction_truncation_and_invalidation() {
    let tmp = TempDir::new("e2e");
    let wt = tmp.path().join("worktree");
    fs::create_dir_all(&wt).unwrap();
    fs::write(wt.join("hello.txt"), "initial\n").unwrap();
    let noexec = wt.join("noexec.sh");
    fs::write(&noexec, "#!/bin/sh\necho nope\n").unwrap();
    fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();

    let secret_val = "sk_live_mcp_super_secret_987654";
    let secret_b64 = encode_base64_standard(secret_val.as_bytes());
    let user_cfg_path = tmp.path().join("config.toml");
    fs::write(
        &user_cfg_path,
        "[secrets.API_TOKEN]\nenv = \"TEST_API_TOKEN\"\n",
    )
    .unwrap();

    let fake = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("store")));
    let daemon_dir = tmp.path().join("daemon");
    fs::create_dir_all(&daemon_dir).unwrap();
    let daemon_cfg = make_daemon_config(&daemon_dir, "mcp-test-digest");

    let daemon_server = BoundDaemonServer::bind(
        daemon_cfg.clone(),
        Arc::new(StaticProviderFactory::new(
            Arc::clone(&fake) as Arc<dyn Provider>
        )),
    )
    .unwrap()
    .expect("bound daemon server");
    let daemon_handle = tokio::spawn(async move {
        let _ = daemon_server.serve().await;
    });

    let mut env_map = BTreeMap::new();
    env_map.insert("TEST_API_TOKEN".to_string(), secret_val.to_string());
    env_map.insert("HOST_PASS_VAR".to_string(), "passed-from-host".to_string());

    let mut cfg = base_mcp_config(&wt, user_cfg_path.clone(), Arc::clone(&fake), false);
    cfg.daemon_config = Some(daemon_cfg.clone());
    cfg.env_overrides = Some(env_map.clone());
    cfg.output_limits = OutputByteLimits::from_lookup(|_| Some("512".to_string())).unwrap();

    let mut client = McpTestClient::spawn(cfg);
    client.initialize("2025-11-25", false).await;

    // 1. Daemon-proxied `offrig_run`: exit 0, env + pass_env + secrets redaction (raw + base64) + report_file!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": [
                        "/bin/sh",
                        "-c",
                        format!(
                            "printf 'lit=%s pass=%s raw=%s b64=%s\\n' \"$LIT_VAR\" \"$HOST_PASS_VAR\" \"$API_TOKEN\" '{secret_b64}'; \
                             printf 'err_raw=%s\\n' \"$API_TOKEN\" >&2"
                        )
                    ],
                    "env": { "LIT_VAR": "lit-value" },
                    "pass_env": ["HOST_PASS_VAR"],
                    "secrets": ["API_TOKEN"],
                    "report_file": "run-report.json"
                },
                "_meta": { "progressToken": "p1" }
            }
        }))
        .await;
    let (res1, notes1) = client.recv_response_collecting_notifications().await;
    assert_eq!(res1["result"]["isError"], false, "res1={res1}");
    assert!(
        !notes1.is_empty(),
        "expected progress notifications during first cold Run"
    );
    // Verify progress is monotonically increasing.
    let mut prev_prog = 0u64;
    for n in &notes1 {
        let p = n["params"]["progress"].as_u64().unwrap();
        assert!(p > prev_prog);
        prev_prog = p;
    }

    let sc1 = &res1["result"]["structuredContent"];
    assert_eq!(sc1["exit_code"], 0);
    let out1 = sc1["stdout"].as_str().unwrap();
    let err1 = sc1["stderr"].as_str().unwrap();
    assert!(out1.contains("lit=lit-value"), "out1={out1}");
    assert!(out1.contains("pass=passed-from-host"), "out1={out1}");
    assert!(!out1.contains(secret_val), "raw secret leaked in stdout!");
    assert!(
        !out1.contains(&secret_b64),
        "base64 secret leaked in stdout!"
    );
    assert!(!err1.contains(secret_val), "raw secret leaked in stderr!");
    assert!(out1.contains("<redacted>"));
    // Verify `content[0].text` mirrors `structuredContent`.
    let text_json: Value =
        serde_json::from_str(res1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(&text_json, sc1);

    // Verify `report_file` written atomically relative to `cwd` and contains no secret.
    let rf_text = fs::read_to_string(wt.join("run-report.json")).unwrap();
    assert!(!rf_text.contains(secret_val));
    let rf_val: Value = serde_json::from_str(&rf_text).unwrap();
    assert_eq!(rf_val["exit_code"], 0);
    let _ = fs::remove_file(wt.join("run-report.json"));

    // Confirm Local daemon pooled the warm Worker session!
    let d_status = query_daemon_status(&daemon_cfg).await.unwrap();
    assert_eq!(d_status.pooled_sessions.len(), 1);

    // 2. Exit-code / `isError` matrix: 42 (isError=false), 137 SIGKILL (isError=false), 127 (isError=true), 126 (isError=true), timeout_secs (125 + run_timeout, isError=true).
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["/bin/sh", "-c", "exit 42"] }
            }
        }))
        .await;
    let (res_42, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_42["result"]["isError"], false);
    assert_eq!(res_42["result"]["structuredContent"]["exit_code"], 42);

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["/bin/sh", "-c", "kill -9 $$"] }
            }
        }))
        .await;
    let (res_137, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_137["result"]["isError"], false);
    assert_eq!(res_137["result"]["structuredContent"]["exit_code"], 137);

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["/nonexistent-offrig-mcp-cmd-xyz"] }
            }
        }))
        .await;
    let (res_127, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_127["result"]["isError"], true);
    assert_eq!(res_127["result"]["structuredContent"]["exit_code"], 127);

    // Non-executable file -> exit 126 (`isError: true`).
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["./noexec.sh"] }
            }
        }))
        .await;
    let (res_126, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_126["result"]["isError"], true);
    assert_eq!(res_126["result"]["structuredContent"]["exit_code"], 126);

    // `timeout_secs` expiry -> exit 125 + `error.code == "run_timeout"`, `isError: true`.
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["/bin/sleep", "10"], "timeout_secs": 1 }
            }
        }))
        .await;
    let (res_to, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_to["result"]["isError"], true);
    assert_eq!(res_to["result"]["structuredContent"]["exit_code"], 125);
    assert_eq!(
        res_to["result"]["structuredContent"]["error"]["code"],
        "run_timeout"
    );
    assert!(
        res_to["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("timeout_secs")
    );

    // 3. UTF-8-safe 25%/75% head+tail truncation test via `max_output_bytes`.
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/sh", "-c", "i=0; while [ $i -lt 80 ]; do printf 'HEAD_🚀_TAIL_'; i=$((i+1)); done"],
                    "max_output_bytes": 200
                }
            }
        }))
        .await;
    let (res_trunc, _) = client.recv_response_collecting_notifications().await;
    let sc_t = &res_trunc["result"]["structuredContent"];
    assert_eq!(sc_t["stdout_truncated"], true);
    assert_eq!(sc_t["max_output_bytes"], 200);
    assert!(sc_t["stdout_total_bytes"].as_u64().unwrap() > 200);
    let out_t = sc_t["stdout"].as_str().unwrap();
    assert!(out_t.contains(ENV_MCP_MAX_OUTPUT_BYTES), "out_t={out_t}");
    assert!(!out_t.contains('\u{FFFD}'));

    // 4. Write-back conflict (exit 124, isError: true) + recovery via `offrig_sync_pull`!
    // Spawn a remote edit that sleeps 250ms while we modify `hello.txt` locally.
    let wt_for_edit = wt.clone();
    let local_edit_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        fs::write(wt_for_edit.join("hello.txt"), "local-edit\n").unwrap();
    });
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/sh", "-c", "sleep 0.35; echo remote-edit > hello.txt"],
                    "conflict": "fail"
                }
            }
        }))
        .await;
    let (res_124, _) = client.recv_response_collecting_notifications().await;
    local_edit_task.await.unwrap();
    assert_eq!(res_124["result"]["isError"], true, "res_124={res_124}");
    assert_eq!(res_124["result"]["structuredContent"]["exit_code"], 124);
    assert_eq!(
        res_124["result"]["structuredContent"]["error"]["code"],
        "writeback_conflict"
    );

    // Recover via `offrig_sync_pull` with `conflict: "overwrite"`.
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "offrig_sync_pull",
                "arguments": { "conflict": "overwrite" }
            }
        }))
        .await;
    let (res_pull, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_pull["result"]["isError"], false, "res_pull={res_pull}");
    assert_eq!(
        fs::read_to_string(wt.join("hello.txt")).unwrap(),
        "remote-edit\n"
    );

    // 5. `offrig_snap_save` with `allow_secrets: false` (default) blocks leaked secret,
    //    while `allow_secrets: true` succeeds and populates `warnings`!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/sh", "-c", "echo \"token=$API_TOKEN\" > /tmp/leak.env; cp /tmp/leak.env .leak_secret"],
                    "secrets": ["API_TOKEN"],
                    "ro": true
                }
            }
        }))
        .await;
    let (res_plant, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_plant["result"]["isError"], false);

    // Put `API_TOKEN` into `[run].secrets` so `offrig_snap_save` scans for it!
    fs::write(wt.join("offrig.toml"), "[run]\nsecrets = [\"API_TOKEN\"]\n").unwrap();
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "offrig_snap_save",
                "arguments": { "name": "blocked-snap" }
            }
        }))
        .await;
    let (res_save_blocked, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(
        res_save_blocked["result"]["isError"], true,
        "expected secret scan to block snap save: {res_save_blocked}"
    );

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "offrig_snap_save",
                "arguments": { "name": "allowed-snap", "allow_secrets": true }
            }
        }))
        .await;
    let (res_save_ok, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(
        res_save_ok["result"]["isError"], false,
        "res_save_ok={res_save_ok}"
    );
    let save_warnings = res_save_ok["result"]["structuredContent"]["warnings"]
        .as_array()
        .unwrap();
    assert!(
        save_warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--allow-secrets")),
        "expected canonical --allow-secrets warning: {save_warnings:?}"
    );

    // 6. `offrig_sandbox_resize` invalidates Local daemon pooled session!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "offrig_sandbox_resize",
                "arguments": { "cpu": 4, "memory_mib": 2048 }
            }
        }))
        .await;
    let (res_resize, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_resize["result"]["isError"], false);
    assert_eq!(
        res_resize["result"]["structuredContent"]["sandbox"]["resources"]["cpu"],
        4
    );
    let d_status_after = query_daemon_status(&daemon_cfg).await.unwrap();
    assert_eq!(
        d_status_after.pooled_sessions.len(),
        0,
        "expected InvalidateSandbox to evict pooled session"
    );

    // 7. Concurrent non-interleaved tool execution + `notifications/cancelled` with `--isolated` cleanup!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/sh", "-c", "trap '' INT; sleep 10"],
                    "isolated": true
                }
            }
        }))
        .await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/echo", "fast-concurrent"],
                    "isolated": true
                }
            }
        }))
        .await;

    // Cancel id=20 while id=21 finishes concurrently!
    tokio::time::sleep(Duration::from_millis(250)).await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 20, "reason": "user cancelled" }
        }))
        .await;

    let (fast_resp, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(
        fast_resp["id"], 21,
        "cancelled id=20 must suppress its response; only id=21 should reply: {fast_resp}"
    );
    assert_eq!(fast_resp["result"]["isError"], false);
    assert!(
        fast_resp["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap()
            .contains("fast-concurrent")
    );

    // Wait briefly for forced_abort + `--isolated` cleanup, then verify zero ephemeral Sandboxes remain!
    tokio::time::sleep(Duration::from_millis(800)).await;
    let remaining = fake
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        remaining
            .iter()
            .all(|s| s.kind != offrig::provider::SandboxKind::Isolated),
        "isolated Sandbox must be cleaned up on cancellation: {remaining:?}"
    );

    client.shutdown().await;
    daemon_handle.abort();

    // 8. Verify `--no-daemon` in-process path for both `offrig_run` and `offrig_sync_pull`
    //    plus `offrig_snap_list` / `offrig_snap_inspect` / `offrig_snap_rollback` / `offrig_snap_rm`
    //    and `offrig_sandbox_list` / `offrig_sandbox_status` / `offrig_sandbox_stop` / `offrig_sandbox_reset` / `offrig_sandbox_rm`.
    let mut nod_cfg = base_mcp_config(&wt, user_cfg_path, Arc::clone(&fake), true);
    nod_cfg.env_overrides = Some(env_map);
    let mut nod_client = McpTestClient::spawn(nod_cfg);
    nod_client.initialize("2025-11-25", false).await;

    nod_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/sh", "-c", "echo no-daemon-ok > nd.txt; echo nd-stdout"],
                    "ro": true
                }
            }
        }))
        .await;
    let (res_nd, _) = nod_client.recv_response_collecting_notifications().await;
    assert_eq!(res_nd["result"]["isError"], false, "res_nd={res_nd}");
    assert!(
        res_nd["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap()
            .contains("nd-stdout")
    );
    assert!(
        !wt.join("nd.txt").exists(),
        "`ro: true` skips auto Write-back"
    );

    // Pull `nd.txt` back in-process via `--no-daemon` `offrig_sync_pull`!
    nod_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": { "name": "offrig_sync_pull", "arguments": {} }
        }))
        .await;
    let (res_nd_pull, _) = nod_client.recv_response_collecting_notifications().await;
    assert_eq!(
        res_nd_pull["result"]["isError"], false,
        "res_nd_pull={res_nd_pull}"
    );
    assert_eq!(
        fs::read_to_string(wt.join("nd.txt")).unwrap(),
        "no-daemon-ok\n"
    );

    // Exercise Snapshot & Sandbox management tools over MCP.
    for (id, tool, args) in [
        (32, "offrig_sandbox_list", json!({})),
        (33, "offrig_sandbox_status", json!({})),
        (34, "offrig_snap_list", json!({})),
        (
            35,
            "offrig_snap_inspect",
            json!({ "target": "allowed-snap" }),
        ),
        (36, "offrig_snap_prune", json!({ "dry_run": true })),
        (
            37,
            "offrig_snap_rollback",
            json!({ "name": "allowed-snap" }),
        ),
        (38, "offrig_sandbox_stop", json!({})),
        (39, "offrig_sandbox_reset", json!({})),
        (40, "offrig_sandbox_rm", json!({})),
        (41, "offrig_snap_rm", json!({ "target": "allowed-snap" })),
    ] {
        nod_client
            .send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }))
            .await;
        let (resp, _) = nod_client.recv_response_collecting_notifications().await;
        assert_eq!(
            resp["result"]["isError"], false,
            "tool `{tool}` failed: {resp}"
        );
        assert_eq!(resp["result"]["structuredContent"]["schema_version"], 1);
    }

    nod_client.shutdown().await;
}

#[test]
fn compiled_binary_smoke_test_mcp_and_skill_show() {
    let tmp = TempDir::new("smoke");
    let iso_home = tmp.path().join("home");
    fs::create_dir_all(&iso_home).unwrap();

    // 1. Compiled `offrig mcp --no-daemon` subprocess smoke test:
    //    initialize -> notifications/initialized -> tools/list -> offrig_rig_list -> offrig_doctor(offline=true) -> EOF.
    let mut child = Command::new(offrig_bin())
        .args(["mcp", "--no-daemon"])
        .current_dir(tmp.path())
        .env("HOME", &iso_home)
        .env("XDG_CONFIG_HOME", iso_home.join("cfg"))
        .env("XDG_DATA_HOME", iso_home.join("data"))
        .env("XDG_CACHE_HOME", iso_home.join("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn offrig mcp");

    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "smoke", "version": "1.0" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "offrig_rig_list", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "offrig_doctor", "arguments": { "offline": true } }
            }),
        ];
        for r in reqs {
            writeln!(stdin, "{}", serde_json::to_string(&r).unwrap()).unwrap();
        }
        stdin.flush().unwrap();
    }

    let output = child.wait_with_output().expect("wait offrig mcp");
    assert!(
        output.status.success(),
        "offrig mcp exited with {:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("stdout must be valid UTF-8");
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 JSON-RPC responses: {stdout_str}"
    );
    let mut responses: BTreeMap<i64, Value> = BTreeMap::new();
    for line in lines {
        let v: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON-RPC line on stdout `{line}`: {e}"));
        assert_eq!(v["jsonrpc"], "2.0");
        responses.insert(v["id"].as_i64().unwrap(), v);
    }
    assert_eq!(responses[&1]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        responses[&2]["result"]["tools"].as_array().unwrap().len(),
        19
    );
    assert_eq!(responses[&3]["result"]["isError"], false);
    assert_eq!(
        responses[&3]["result"]["structuredContent"]["schema_version"],
        1
    );
    assert_eq!(responses[&4]["result"]["isError"], false);
    assert_eq!(
        responses[&4]["result"]["structuredContent"]["schema_version"],
        1
    );
    assert_eq!(
        responses[&4]["result"]["structuredContent"]["offline"],
        true
    );

    // 2. Compiled `offrig skill show --json` smoke test.
    let skill_out = Command::new(offrig_bin())
        .args(["skill", "show", "--json"])
        .env("HOME", &iso_home)
        .output()
        .expect("run offrig skill show --json");
    assert!(skill_out.status.success());
    let skill_val: Value = serde_json::from_slice(&skill_out.stdout).unwrap();
    assert_eq!(skill_val["schema_version"], 1);
    assert_eq!(skill_val["name"], "offrig");
    assert_eq!(skill_val["files"].as_array().unwrap().len(), 2);
}
