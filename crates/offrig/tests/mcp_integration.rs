//! End-to-end protocol, `FakeProvider` + real Unix-socket `BoundDaemonServer` integration,
//! and redaction/truncation/cancellation/exit-code-matrix tests for `offrig mcp` (`ADR-0021`).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use common::{SocketTempDir, assert_unix_socket_path_fits, offrigd_bin};

use async_trait::async_trait;
use offrig::config::RigConfig;
use offrig::daemon::client::query_daemon_status;
use offrig::daemon::pool::{ProviderFactory, StaticProviderFactory};
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::error::OffrigError;
use offrig::mcp::{
    ENV_MCP_MAX_FRAME_BYTES, ENV_MCP_MAX_OUTPUT_BYTES, McpServerConfig, OutputByteLimits, serve_mcp,
};
use offrig::progress::ProgressTiming;
use offrig::provider::fake::FakeProvider;
use offrig::provider::{
    BaseSnapshotSpec, BoxedStream, ContainerRuntimeKind, CreateSandboxReq, Provider, ProviderError,
    ProviderRuntimeEnv, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotMeta, SnapshotRef,
    TargetArch,
};
use offrig::secrets::encode_base64_standard;
use offrig_protocol::{
    ErrorFrame, OomEvent, OomTrigger, PROTOCOL_VERSION, ProtocolLimits, RunComplete, RunResponder,
    RunStart, RunStdinReader, RuntimePolicy, ServerHello, SyncPlanRequest, SyncPlanResponse,
    WorkerHandler, WorkerServer,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

fn make_daemon_config(dir: &Path, digest: &str) -> DaemonConfig {
    let sock = dir.join("daemon.sock");
    assert_unix_socket_path_fits(&sock);
    DaemonConfig {
        paths: DaemonPaths::from_socket_path(sock),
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
    let tmp = SocketTempDir::new();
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

    // Refresh roots to single root `wt-b` via `notifications/roots/list_changed`, and immediately
    // pipeline `offrig_status` (no sleep!) to verify callers wait for the fresh `roots/list` reply.
    client
        .send(&json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}))
        .await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "offrig_status", "arguments": {} }
        }))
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
    let status_b = client.recv().await;
    assert_eq!(status_b["id"], 11);
    assert_eq!(status_b["result"]["isError"], false);
    assert!(
        status_b["result"]["structuredContent"]["worktree"]["root"]
            .as_str()
            .unwrap()
            .ends_with("wt-b")
    );

    // Explicit tool `cwd` overrides MCP `roots/list` (`wt-a` beats root `wt-b`)!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 110,
            "method": "tools/call",
            "params": {
                "name": "offrig_status",
                "arguments": { "cwd": wt_a.display().to_string() }
            }
        }))
        .await;
    let status_a_override = client.recv().await;
    assert_eq!(status_a_override["result"]["isError"], false);
    assert!(
        status_a_override["result"]["structuredContent"]["worktree"]["root"]
            .as_str()
            .unwrap()
            .ends_with("wt-a"),
        "explicit tool cwd must override MCP roots/list: {status_a_override}"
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

    // Invalid params (-32602): unknown tool and validation rule.
    let invalid_calls = [
        json!({"name": "offrig_unknown", "arguments": {}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "isolated": true, "recreate": true}}),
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

    // `--cwd` (`default_cwd`) beats MCP `roots/list`, and tool `cwd` still beats `--cwd`!
    let fake_cli_cwd = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-cli-cwd"),
    ));
    let mut cli_cwd_cfg =
        base_mcp_config(&wt_a, tmp.path().join("config.toml"), fake_cli_cwd, true);
    cli_cwd_cfg.default_cwd = Some(wt_a.clone());
    let mut cli_cwd_client = McpTestClient::spawn(cli_cwd_cfg);
    cli_cwd_client.initialize("2025-11-25", true).await;
    let roots_req_cli = cli_cwd_client.recv().await;
    assert_eq!(roots_req_cli["method"], "roots/list");
    cli_cwd_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": roots_req_cli["id"],
            "result": { "roots": [{ "uri": format!("file://{}", wt_b.display()) }] }
        }))
        .await;
    cli_cwd_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "offrig_status", "arguments": {} }
        }))
        .await;
    let cli_wins = cli_cwd_client.recv().await;
    assert_eq!(cli_wins["result"]["isError"], false);
    assert!(
        cli_wins["result"]["structuredContent"]["worktree"]["root"]
            .as_str()
            .unwrap()
            .ends_with("wt-a"),
        "--cwd must beat MCP roots/list: {cli_wins}"
    );
    cli_cwd_client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "offrig_status",
                "arguments": { "cwd": wt_b.display().to_string() }
            }
        }))
        .await;
    let tool_wins = cli_cwd_client.recv().await;
    assert_eq!(tool_wins["result"]["isError"], false);
    assert!(
        tool_wins["result"]["structuredContent"]["worktree"]["root"]
            .as_str()
            .unwrap()
            .ends_with("wt-b"),
        "tool cwd must beat --cwd: {tool_wins}"
    );
    cli_cwd_client.shutdown().await;

    // `--read-only` restricts both `tools/list` and `tools/call` (-32602 on mutating tool).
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
    let ro_tool_names: Vec<&str> = ro_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!ro_tool_names.contains(&"offrig_run"));
    assert!(ro_tool_names.contains(&"offrig_status"));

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

    // Unanswered `roots/list` on `stdin` EOF must exit cleanly.
    let fake_eof = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-eof"),
    ));
    let mut eof_cfg = base_mcp_config(&wt_a, tmp.path().join("config.toml"), fake_eof, true);
    eof_cfg.default_cwd = None;
    let mut eof_client = McpTestClient::spawn(eof_cfg);
    eof_client.initialize("2025-11-25", true).await;
    let _roots_req_unanswered = eof_client.recv().await;
    eof_client.shutdown().await;
}

#[tokio::test]
async fn daemon_and_no_daemon_run_exit_matrix_writeback_redaction_truncation_and_invalidation() {
    let tmp = SocketTempDir::new();
    let wt = tmp.path().join("worktree");
    fs::create_dir_all(&wt).unwrap();
    fs::write(wt.join("hello.txt"), "initial\n").unwrap();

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

    // 2. Exit-code / `isError` boundary: 42 (isError=false) and 127 (isError=true).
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
    let save_err_msg = res_save_blocked["result"]["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(
        save_err_msg.contains(".leak_secret") && save_err_msg.contains("API_TOKEN"),
        "expected secret-scan error to name `.leak_secret` and `API_TOKEN`, got: {save_err_msg}"
    );
    assert!(
        !save_err_msg.contains(secret_val),
        "secret-scan error must never leak raw secret value: {save_err_msg}"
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

    // Poll until forced_abort + `--isolated` cleanup finishes and zero ephemeral Sandboxes remain.
    let cleanup_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = fake
            .list_sandboxes(&SandboxFilter {
                include_ephemeral: true,
                ..Default::default()
            })
            .await
            .unwrap();
        if remaining
            .iter()
            .all(|s| s.kind != offrig::provider::SandboxKind::Isolated)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < cleanup_deadline,
            "isolated Sandbox must be cleaned up on cancellation: {remaining:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    client.shutdown().await;
    daemon_handle.abort();

    // 8. Verify `--no-daemon` in-process path for both `offrig_run` and `offrig_sync_pull`.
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

    nod_client.shutdown().await;
}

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

    fn handle_sync_plan(
        &self,
        _req: SyncPlanRequest,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>>
    {
        Box::pin(async { Ok(SyncPlanResponse::UpToDate) })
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

struct StubProvider {
    sandbox: SandboxInfo,
    snap: SnapshotRef,
}

#[async_trait]
impl Provider for StubProvider {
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

    async fn lookup_base_snapshot(
        &self,
        _spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        Ok(None)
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

    async fn delete_snapshot(&self, _id: &SnapshotId) -> Result<(), ProviderError> {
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

struct DaytonaKeyEchoErrorFactory;

#[async_trait]
impl ProviderFactory for DaytonaKeyEchoErrorFactory {
    async fn provider_for_rig(
        &self,
        _rig: &RigConfig,
        runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        let raw = runtime_env
            .daytona_api_key
            .as_ref()
            .map(|s| s.expose().to_string())
            .unwrap_or_default();
        let b64 = encode_base64_standard(raw.as_bytes());
        Err(OffrigError::Provider(ProviderError::Transport(format!(
            "daytona auth rejected key={raw} b64={b64}"
        ))))
    }
}

fn make_stub_sandbox(
    id: &str,
    name: &str,
    layout: &offrig::sync::WorktreeLayout,
    extra_labels: BTreeMap<String, String>,
) -> (SnapshotRef, SandboxInfo) {
    let snap = SnapshotRef {
        id: SnapshotId(format!("snap-{id}")),
        tag: format!("offrig-base-{id}"),
        env_hash: "abcd".to_string(),
        arch: TargetArch::X86_64,
    };
    let sandbox = SandboxInfo {
        id: SandboxId(id.to_string()),
        name: name.to_string(),
        kind: SandboxKind::Sandbox,
        state: SandboxState::Running,
        worktree_hash: layout.worktree_hash.clone(),
        worktree_path: Some(layout.root.to_string_lossy().into_owned()),
        repo_id: Some(layout.repo_id.clone()),
        env_hash: "abcd".to_string(),
        lock_hash: String::new(),
        applied_lock_hash: None,
        image: Some(snap.tag.clone()),
        image_id: Some(snap.id.0.clone()),
        arch: Some(TargetArch::X86_64),
        created_at: None,
        resources: ResourceSpec::default(),
        docker_mode: offrig::config::DockerMode::Off,
        labels: extra_labels,
    };
    (snap, sandbox)
}

#[tokio::test]
async fn redacts_secrets_across_truncation_cut_warnings_errors_and_provider_credentials() {
    let tmp = SocketTempDir::new();
    let wt = tmp.path().join("repo");
    fs::create_dir_all(&wt).unwrap();
    fs::write(wt.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();

    let run_secret = "sk_live_straddle_secret_998877665544332211";
    let provider_secret = "daytona_live_token_abcdef0123456789";
    let provider_secret_b64 = encode_base64_standard(provider_secret.as_bytes());

    let user_cfg_path = tmp.path().join("config.toml");
    fs::write(
        &user_cfg_path,
        "[secrets.API_TOKEN]\nenv = \"TEST_RUN_SECRET\"\n\
         [rigs.cloud]\nprovider = \"daytona\"\n",
    )
    .unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert("TEST_RUN_SECRET".to_string(), run_secret.to_string());
    env_map.insert("DAYTONA_API_KEY".to_string(), provider_secret.to_string());

    // 1. Secret straddling the 25%/75% truncation cut in `stdout` + `report_file` must never leak
    //    even a partial prefix/suffix of the secret.
    let fake = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("store")));
    let mut cfg1 = base_mcp_config(&wt, user_cfg_path.clone(), Arc::clone(&fake), true);
    cfg1.env_overrides = Some(env_map.clone());
    cfg1.output_limits = OutputByteLimits::from_lookup(|_| Some("512".to_string())).unwrap();

    let mut c1 = McpTestClient::spawn(cfg1);
    c1.initialize("2025-11-25", false).await;
    // With `max_output_bytes = 120`, head is ~30 bytes. Place `API_TOKEN` starting at byte 16 so
    // it straddles the 30-byte head boundary, then emit 240 trailing bytes.
    c1.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "offrig_run",
            "arguments": {
                "cmd": [
                    "/bin/sh",
                    "-c",
                    "printf '0123456789abcdef%s' \"$API_TOKEN\"; \
                     i=0; while [ $i -lt 30 ]; do printf 'ZZZZZZZZ'; i=$((i+1)); done"
                ],
                "secrets": ["API_TOKEN"],
                "max_output_bytes": 120,
                "report_file": "straddle-report.json"
            }
        }
    }))
    .await;
    let (res_cut, _) = c1.recv_response_collecting_notifications().await;
    let sc_cut = &res_cut["result"]["structuredContent"];
    assert_eq!(sc_cut["stdout_truncated"], true);
    let out_cut = sc_cut["stdout"].as_str().unwrap();
    assert!(out_cut.contains("<redacted>"), "out_cut={out_cut}");
    assert!(
        !out_cut.contains(run_secret),
        "full secret leaked: {out_cut}"
    );
    assert!(
        !out_cut.contains("sk_live_straddle") && !out_cut.contains("665544332211"),
        "partial secret straddling truncation cut leaked: {out_cut}"
    );
    let rf_str = fs::read_to_string(wt.join("straddle-report.json")).unwrap();
    assert!(!rf_str.contains(run_secret) && !rf_str.contains("sk_live_straddle"));
    c1.shutdown().await;

    // 2. Warning emitted via `ExecutionSink::warning` (from `LBL_LAST_STOP_WARNING`) containing
    //    the run secret must be redacted in `McpRunEnvelope.warnings`.
    let layout = offrig::sync::WorktreeLayout::discover(&wt).unwrap();
    let mut warn_labels = BTreeMap::new();
    warn_labels.insert(
        offrig::provider::LBL_LAST_STOP_WARNING.to_string(),
        format!("previous stop saw token={run_secret}"),
    );
    let (snap, warn_sandbox) =
        make_stub_sandbox("sb-warn-1", "offrig-warn-1", &layout, warn_labels);
    let warn_provider: Arc<dyn Provider> = Arc::new(StubProvider {
        sandbox: warn_sandbox,
        snap,
    });
    let mut cfg2 = base_mcp_config(&wt, user_cfg_path.clone(), Arc::clone(&fake), true);
    cfg2.env_overrides = Some(env_map.clone());
    cfg2.provider_factory = Arc::new(StaticProviderFactory::new(warn_provider));

    let mut c2 = McpTestClient::spawn(cfg2);
    c2.initialize("2025-11-25", false).await;
    c2.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "offrig_run",
            "arguments": {
                "cmd": ["node", "x.js"],
                "secrets": ["API_TOKEN"]
            }
        }
    }))
    .await;
    let (res_warn, _) = c2.recv_response_collecting_notifications().await;
    let warnings = res_warn["result"]["structuredContent"]["warnings"]
        .as_array()
        .unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("token=<redacted>")),
        "expected redacted warning in envelope: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .all(|w| !w.as_str().unwrap_or("").contains(run_secret)),
        "raw secret leaked in warnings: {warnings:?}"
    );
    c2.shutdown().await;

    // 3. Provider credentials (`DAYTONA_API_KEY` raw + base64) echoed inside `OffrigError` must be
    //    redacted from `error.message` on both `offrig_status` and `offrig_run`, AND `offrig_doctor`
    //    must never leak ambient Provider credentials.
    let mut cfg3 = base_mcp_config(&wt, user_cfg_path, fake, true);
    cfg3.default_rig = Some("cloud".to_string());
    cfg3.env_overrides = Some(env_map);
    cfg3.provider_factory = Arc::new(DaytonaKeyEchoErrorFactory);

    let mut c3 = McpTestClient::spawn(cfg3);
    c3.initialize("2025-11-25", false).await;
    for (id, name, args) in [
        (1, "offrig_status", json!({ "rig": "cloud" })),
        (
            2,
            "offrig_run",
            json!({
                "cmd": ["echo", "hi"],
                "rig": "cloud",
                "report_file": "early-err-report.json"
            }),
        ),
    ] {
        c3.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .await;
        let (resp, _) = c3.recv_response_collecting_notifications().await;
        assert_eq!(resp["result"]["isError"], true, "{name}: {resp}");
        let msg = resp["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap();
        assert!(msg.contains("<redacted>"), "{name} msg={msg}");
        assert!(
            !msg.contains(provider_secret),
            "{name} leaked raw key: {msg}"
        );
        assert!(
            !msg.contains(&provider_secret_b64),
            "{name} leaked b64 key: {msg}"
        );
    }
    let early_rf = fs::read_to_string(wt.join("early-err-report.json")).unwrap();
    assert!(early_rf.contains("<redacted>"), "early_rf={early_rf}");
    assert!(
        !early_rf.contains(provider_secret) && !early_rf.contains(&provider_secret_b64),
        "early report_file leaked provider credential: {early_rf}"
    );

    c3.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "offrig_doctor", "arguments": { "offline": true } }
    }))
    .await;
    let (res_doc, _) = c3.recv_response_collecting_notifications().await;
    assert_eq!(res_doc["result"]["isError"], false, "res_doc={res_doc}");
    let doc_text = serde_json::to_string(&res_doc).unwrap();
    assert!(!doc_text.contains(provider_secret));
    assert!(!doc_text.contains(&provider_secret_b64));
    c3.shutdown().await;

    // 4. Verify `offrig_doctor` honors `offrig mcp --rig <NAME>` (`default_rig`) when tool `rig` is omitted.
    let fake_doc = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-doc"),
    ));
    let mut cfg4 = base_mcp_config(&wt, tmp.path().join("config.toml"), fake_doc, true);
    cfg4.default_rig = Some("missing-default-rig".to_string());
    let mut c4 = McpTestClient::spawn(cfg4);
    c4.initialize("2025-11-25", false).await;
    c4.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "offrig_doctor", "arguments": { "offline": false } }
    }))
    .await;
    let (res_doc_rig, _) = c4.recv_response_collecting_notifications().await;
    assert_eq!(
        res_doc_rig["result"]["isError"], true,
        "res_doc_rig={res_doc_rig}"
    );
    assert!(
        res_doc_rig["result"]["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("missing-default-rig"),
        "expected offrig_doctor to honor --rig default_rig: {res_doc_rig}"
    );
    c4.shutdown().await;
}

#[tokio::test]
async fn redacts_secrets_from_dynamic_git_credentials_in_mcp_report_and_deps_tail() {
    let tmp = SocketTempDir::new();
    let wt = tmp.path().join("repo");
    fs::create_dir_all(&wt).unwrap();

    let minted_pw = "ghp_dynamic_0x04_minted_password_7766554433";
    let minted_pw_b64 = encode_base64_standard(minted_pw.as_bytes());

    let gitconfig_path = tmp.path().join("gitconfig");
    fs::write(
        &gitconfig_path,
        format!(
            "[credential]\n\thelper = \"!f() {{ printf 'username=x-access-token\\npassword={minted_pw}\\n'; }}; f\"\n"
        ),
    )
    .unwrap();

    let user_cfg_path = tmp.path().join("config.toml");
    fs::write(
        &user_cfg_path,
        "[git]\ncredential_hosts = [\"github.com\"]\n",
    )
    .unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env_map.insert(
        "GIT_CONFIG_GLOBAL".to_string(),
        gitconfig_path.display().to_string(),
    );

    // 1. Remote command fetches a 0x04 git credential and echoes it raw + base64 to stdout/stderr:
    //    MCP transcript and `--report-file` must redact both raw and base64 forms.
    fs::write(wt.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();
    let fake = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("store")));
    let mut cfg = base_mcp_config(&wt, user_cfg_path.clone(), Arc::clone(&fake), true);
    cfg.env_overrides = Some(env_map.clone());

    let mut client = McpTestClient::spawn(cfg);
    client.initialize("2025-11-25", false).await;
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
                        "set -eu; \
                         out=\"$(printf 'protocol=https\\nhost=github.com\\n\\n' | GIT_TERMINAL_PROMPT=0 git credential fill)\"; \
                         pass=\"$(printf '%s\\n' \"$out\" | sed -n 's/^password=//p')\"; \
                         b64=\"$(printf '%s' \"$pass\" | base64 | tr -d '\\r\\n')\"; \
                         printf 'RAW=%s B64=%s\\n' \"$pass\" \"$b64\"; \
                         printf 'ERR_RAW=%s ERR_B64=%s\\n' \"$pass\" \"$b64\" >&2"
                    ],
                    "report_file": "dyn-git-report.json"
                }
            }
        }))
        .await;
    let (resp, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(resp["result"]["isError"], false, "resp={resp}");
    let sc = &resp["result"]["structuredContent"];
    let stdout = sc["stdout"].as_str().unwrap();
    let stderr = sc["stderr"].as_str().unwrap();
    assert!(stdout.contains("RAW=<redacted>"), "stdout={stdout}");
    assert!(stdout.contains("B64=<redacted>"), "stdout={stdout}");
    assert!(stderr.contains("ERR_RAW=<redacted>"), "stderr={stderr}");
    assert!(stderr.contains("ERR_B64=<redacted>"), "stderr={stderr}");
    assert!(
        !stdout.contains(minted_pw)
            && !stdout.contains(&minted_pw_b64)
            && !stderr.contains(minted_pw)
            && !stderr.contains(&minted_pw_b64),
        "minted 0x04 git password leaked in MCP streams: stdout={stdout} stderr={stderr}"
    );
    let rf_text = fs::read_to_string(wt.join("dyn-git-report.json")).unwrap();
    assert!(
        !rf_text.contains(minted_pw) && !rf_text.contains(&minted_pw_b64),
        "minted 0x04 git password leaked in report_file: {rf_text}"
    );
    client.shutdown().await;

    // 2. Failing `[deps].command` fetches a 0x04 git credential and echoes raw + base64 before
    //    exiting non-zero: the deps failure tail in `error.message` and `--report-file` must
    //    redact both raw and base64 forms.
    let wt_deps = tmp.path().join("repo-deps");
    fs::create_dir_all(&wt_deps).unwrap();
    fs::write(wt_deps.join("Cargo.lock"), "v1\n").unwrap();
    fs::write(
        wt_deps.join("offrig.toml"),
        "[deps]\n\
         lockfiles = [\"Cargo.lock\"]\n\
         command = \"out=\\\"$(printf 'protocol=https\\\\nhost=github.com\\\\n\\\\n' | GIT_TERMINAL_PROMPT=0 git credential fill)\\\"; \
         pass=\\\"$(printf '%s\\\\n' \\\"$out\\\" | sed -n 's/^password=//p')\\\"; \
         b64=\\\"$(printf '%s' \\\"$pass\\\" | base64 | tr -d '\\\\r\\\\n')\\\"; \
         printf 'DEPS_RAW=%s DEPS_B64=%s\\\\n' \\\"$pass\\\" \\\"$b64\\\" >&2; exit 42\"\n",
    )
    .unwrap();

    let fake_deps = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-deps"),
    ));
    let mut cfg_deps = base_mcp_config(&wt_deps, user_cfg_path, fake_deps, true);
    cfg_deps.env_overrides = Some(env_map);

    let mut c_deps = McpTestClient::spawn(cfg_deps);
    c_deps.initialize("2025-11-25", false).await;
    c_deps
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["echo", "never-reached"],
                    "report_file": "deps-err-report.json"
                }
            }
        }))
        .await;
    let (deps_resp, _) = c_deps.recv_response_collecting_notifications().await;
    assert_eq!(
        deps_resp["result"]["isError"], true,
        "deps_resp={deps_resp}"
    );
    let err_msg = deps_resp["result"]["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(
        err_msg.contains("DEPS_RAW=<redacted>") && err_msg.contains("DEPS_B64=<redacted>"),
        "expected redacted deps failure tail: {err_msg}"
    );
    assert!(
        !err_msg.contains(minted_pw) && !err_msg.contains(&minted_pw_b64),
        "minted 0x04 git password leaked in deps failure tail: {err_msg}"
    );
    let deps_rf = fs::read_to_string(wt_deps.join("deps-err-report.json")).unwrap();
    assert!(
        !deps_rf.contains(minted_pw) && !deps_rf.contains(&minted_pw_b64),
        "minted 0x04 git password leaked in deps report_file: {deps_rf}"
    );
    c_deps.shutdown().await;
}
