//! End-to-end protocol, `FakeProvider` + real Unix-socket `BoundDaemonServer` integration,
//! redaction/truncation/cancellation/exit-code-matrix, and compiled-binary subprocess smoke
//! tests for `offrig mcp` and `offrig skill` (`ADR-0021`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::{TcpListener, TcpStream};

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

    // Invalid params matrix (-32602).
    let invalid_calls = [
        json!({"name": "offrig_unknown", "arguments": {}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "isolated": true, "recreate": true}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "timeout_secs": 0}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "max_output_bytes": 99999999}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "ports": [""]}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "reverse_ports": ["   "]}}),
        json!({"name": "offrig_run", "arguments": {"cmd": ["echo"], "pull": [""]}}),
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

    // Unanswered `roots/list` on `stdin` EOF must exit promptly (< 1s), not stall 5s.
    let fake_eof = Arc::new(FakeProvider::new(
        offrigd_bin(),
        tmp.path().join("store-eof"),
    ));
    let mut eof_cfg = base_mcp_config(&wt_a, tmp.path().join("config.toml"), fake_eof, true);
    eof_cfg.default_cwd = None;
    let mut eof_client = McpTestClient::spawn(eof_cfg);
    eof_client.initialize("2025-11-25", true).await;
    let _roots_req_unanswered = eof_client.recv().await;
    let shutdown_start = std::time::Instant::now();
    eof_client.shutdown().await;
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(2),
        "MCP server stalled on unanswered roots/list during stdin EOF ({:?})",
        shutdown_start.elapsed()
    );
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

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    {
        use std::io::Write;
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

    // Keep stdin open like a real MCP client until all 4 responses arrive (so slow runners
    // executing `ssh -V` in `offrig_doctor` do not race `EOF_PIPELINE_GRACE`), then close stdin.
    let mut responses: BTreeMap<i64, Value> = BTreeMap::new();
    let mut stdout_reader = std::io::BufReader::new(stdout);
    {
        use std::io::BufRead;
        for _ in 0..4 {
            let mut line = String::new();
            let n = stdout_reader
                .read_line(&mut line)
                .expect("read MCP response line");
            assert!(n > 0, "unexpected EOF after {} responses", responses.len());
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            let v: Value = serde_json::from_str(trimmed)
                .unwrap_or_else(|e| panic!("non-JSON-RPC line on stdout `{trimmed}`: {e}"));
            assert_eq!(v["jsonrpc"], "2.0");
            responses.insert(v["id"].as_i64().unwrap(), v);
        }
    }
    drop(stdin);
    {
        use std::io::BufRead;
        let mut trailing = String::new();
        let n = stdout_reader
            .read_line(&mut trailing)
            .expect("check trailing stdout");
        assert_eq!(n, 0, "unexpected trailing stdout after EOF: `{trailing}`");
    }

    let output = child.wait_with_output().expect("wait offrig mcp");
    assert!(
        output.status.success(),
        "offrig mcp exited with {:?}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(responses.len(), 4, "expected 4 JSON-RPC responses");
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

async fn reserve_distinct_free_ports<const N: usize>() -> [u16; N] {
    let mut listeners = Vec::with_capacity(N);
    let mut ports = [0u16; N];
    for slot in &mut ports {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        *slot = listener.local_addr().unwrap().port();
        listeners.push(listener);
    }
    drop(listeners);
    ports
}

#[tokio::test]
async fn ports_reverse_ports_and_no_ports_forwarding() {
    let tmp = TempDir::new("ports");
    let wt = tmp.path().join("worktree");
    fs::create_dir_all(&wt).unwrap();
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, "").unwrap();

    // Occupy a local port so `[run].ports` targeting it fails unless `no_ports: true` suppresses it.
    let busy_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let busy_port = busy_listener.local_addr().unwrap().port();
    fs::write(
        wt.join("offrig.toml"),
        format!("[run]\nports = [\"{busy_port}:19999\"]\n"),
    )
    .unwrap();

    let fake = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path().join("store")));
    let cfg = base_mcp_config(&wt, cfg_path, fake, true);
    let mut client = McpTestClient::spawn(cfg);
    client.initialize("2025-11-25", false).await;

    // 1. `no_ports: true` suppresses `[run].ports` so the occupied local port does not block the Run.
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/echo", "no-ports-ok"],
                    "no_ports": true
                }
            }
        }))
        .await;
    let (res_np, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_np["result"]["isError"], false, "res_np={res_np}");
    assert!(
        res_np["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap()
            .contains("no-ports-ok")
    );

    // 2. Without `no_ports`, `[run].ports` tries to bind `busy_port` and reports an error (`isError: true`).
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": ["/bin/echo", "should-fail-bind"]
                }
            }
        }))
        .await;
    let (res_busy, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(
        res_busy["result"]["isError"], true,
        "expected occupied port in [run].ports to fail without no_ports: {res_busy}"
    );
    drop(busy_listener);

    // Clear `[run].ports` for explicit `ports` and `reverse_ports` end-to-end tunnel checks.
    fs::write(wt.join("offrig.toml"), "").unwrap();

    // 3. Explicit `reverse_ports` (`remote_port:local_port`): local echo server reachable from inside Run.
    let local_srv = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let local_srv_port = local_srv.local_addr().unwrap().port();
    let [remote_rev_port] = reserve_distinct_free_ports::<1>().await;
    let srv_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = local_srv.accept().await {
            let _ = sock.write_all(b"reverse-tunnel-ok\n").await;
            let _ = sock.shutdown().await;
        }
    });

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": [
                        "/usr/bin/env",
                        "python3",
                        "-c",
                        format!(
                            "import socket, time\n\
                            for _ in range(40):\n\
                            \x20\x20try:\n\
                            \x20\x20\x20\x20s=socket.create_connection(('127.0.0.1', {remote_rev_port}), timeout=1)\n\
                            \x20\x20\x20\x20print(s.recv(64).decode().strip())\n\
                            \x20\x20\x20\x20s.close()\n\
                            \x20\x20\x20\x20break\n\
                            \x20\x20except OSError:\n\
                            \x20\x20\x20\x20time.sleep(0.05)\n"
                        )
                    ],
                    "reverse_ports": [format!("{remote_rev_port}:127.0.0.1:{local_srv_port}")]
                }
            }
        }))
        .await;
    let (res_rev, _) = client.recv_response_collecting_notifications().await;
    srv_task.abort();
    assert_eq!(res_rev["result"]["isError"], false, "res_rev={res_rev}");
    assert!(
        res_rev["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap()
            .contains("reverse-tunnel-ok"),
        "expected reverse tunnel payload: {res_rev}"
    );

    // 4. Explicit `ports` (`local_port:remote_port`): forward tunnel reaches listener inside Run.
    let [fwd_local_port, fwd_remote_port] = reserve_distinct_free_ports::<2>().await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": {
                    "cmd": [
                        "/usr/bin/env",
                        "python3",
                        "-c",
                        format!(
                            "import socket\n\
                             srv=socket.socket()\n\
                             srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
                             srv.bind(('127.0.0.1', {fwd_remote_port}))\n\
                             srv.listen(1)\n\
                             srv.settimeout(5)\n\
                             conn, _ = srv.accept()\n\
                             conn.sendall(b'forward-tunnel-ok\\n')\n\
                             conn.close()\n\
                             srv.close()\n"
                        )
                    ],
                    "ports": [format!("{fwd_local_port}:{fwd_remote_port}")]
                }
            }
        }))
        .await;

    let mut received = String::new();
    for _ in 0..80 {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", fwd_local_port)).await {
            let mut buf = Vec::new();
            if stream.read_to_end(&mut buf).await.is_ok() && !buf.is_empty() {
                received = String::from_utf8_lossy(&buf).into_owned();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (res_fwd, _) = client.recv_response_collecting_notifications().await;
    assert_eq!(res_fwd["result"]["isError"], false, "res_fwd={res_fwd}");
    assert_eq!(received.trim(), "forward-tunnel-ok");

    client.shutdown().await;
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
    fail_with: Option<String>,
    oom_mode: bool,
}

#[async_trait]
impl Provider for StubProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        if let Some(ref msg) = self.fail_with {
            return Err(ProviderError::Transport(msg.clone()));
        }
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
        if let Some(ref msg) = self.fail_with {
            return Err(ProviderError::Transport(msg.clone()));
        }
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
        if let Some(ref msg) = self.fail_with {
            return Err(ProviderError::Transport(msg.clone()));
        }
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
        if let Some(ref msg) = self.fail_with {
            return Err(ProviderError::Transport(msg.clone()));
        }
        Ok(vec![self.sandbox.clone()])
    }

    async fn open_worker_stream(&self, _id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        if let Some(ref msg) = self.fail_with {
            return Err(ProviderError::Transport(msg.clone()));
        }
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        assert!(
            self.oom_mode,
            "StubProvider only serves OomMockWorkerHandler"
        );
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

struct DynamicStubFactory {
    fail_echoing_daytona_key: bool,
    provider: Arc<dyn Provider>,
}

#[async_trait]
impl ProviderFactory for DynamicStubFactory {
    async fn provider_for_rig(
        &self,
        _rig: &RigConfig,
        runtime_env: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, OffrigError> {
        if self.fail_echoing_daytona_key {
            let raw = runtime_env
                .daytona_api_key
                .as_ref()
                .map(|s| s.expose().to_string())
                .unwrap_or_default();
            let b64 = encode_base64_standard(raw.as_bytes());
            return Err(OffrigError::Provider(ProviderError::Transport(format!(
                "daytona auth rejected key={raw} b64={b64}"
            ))));
        }
        Ok(Arc::clone(&self.provider))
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
async fn oom_intervention_reports_is_error_false_oom_events_and_writeback_skipped() {
    let tmp = TempDir::new("oom");
    let wt = tmp.path().join("repo");
    fs::create_dir_all(&wt).unwrap();
    fs::write(wt.join("offrig.toml"), "[deps]\nenabled = false\n").unwrap();
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, "").unwrap();

    let layout = offrig::sync::WorktreeLayout::discover(&wt).unwrap();
    let (snap, sandbox) = make_stub_sandbox("sb-oom-1", "offrig-oom-1", &layout, BTreeMap::new());
    let provider: Arc<dyn Provider> = Arc::new(StubProvider {
        sandbox,
        snap,
        fail_with: None,
        oom_mode: true,
    });
    let cfg = McpServerConfig {
        default_cwd: Some(wt.clone()),
        default_rig: Some("local".to_string()),
        no_daemon: true,
        read_only: false,
        process_cwd: wt.clone(),
        max_frame_bytes: 16 * 1024 * 1024,
        output_limits: OutputByteLimits::from_lookup(|_| None).unwrap(),
        daemon_config: None,
        user_config_path: Some(cfg_path),
        env_overrides: Some(BTreeMap::new()),
        provider_factory: Arc::new(StaticProviderFactory::new(provider)),
        progress_timing: ProgressTiming {
            grace: Duration::ZERO,
            heartbeat: Duration::from_secs(30),
        },
        cancel_grace: Duration::from_millis(400),
    };

    let mut client = McpTestClient::spawn(cfg);
    client.initialize("2025-11-25", false).await;
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "offrig_run",
                "arguments": { "cmd": ["node", "oom.js"] },
                "_meta": { "progressToken": "oom-tok" }
            }
        }))
        .await;
    let (resp, notes) = client.recv_response_collecting_notifications().await;
    assert_eq!(
        resp["result"]["isError"], false,
        "OOM exit 137 must keep isError: false: {resp}"
    );
    let sc = &resp["result"]["structuredContent"];
    assert_eq!(sc["exit_code"], 137);
    let events = sc["telemetry"]["oom_events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "expected 1 OOM event: {sc}");
    assert_eq!(events[0]["comm"], "node");
    assert_eq!(events[0]["trigger"], "hard");
    assert_eq!(sc["writeback"]["skipped_reason"], "oom_killed");
    assert!(
        notes.iter().any(|n| {
            n["params"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("memory_guard")
        }),
        "expected OOM diagnostic in progress notifications: {notes:?}"
    );
    client.shutdown().await;
}

#[tokio::test]
async fn redacts_secrets_across_truncation_cut_warnings_errors_and_provider_credentials() {
    let tmp = TempDir::new("redact-deep");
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
        sandbox: warn_sandbox.clone(),
        snap: snap.clone(),
        fail_with: None,
        oom_mode: true,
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
    let err_provider: Arc<dyn Provider> = Arc::new(StubProvider {
        sandbox: warn_sandbox,
        snap,
        fail_with: Some("unused".to_string()),
        oom_mode: false,
    });
    let mut cfg3 = base_mcp_config(&wt, user_cfg_path, fake, true);
    cfg3.default_rig = Some("cloud".to_string());
    cfg3.env_overrides = Some(env_map);
    cfg3.provider_factory = Arc::new(DynamicStubFactory {
        fail_echoing_daytona_key: true,
        provider: err_provider,
    });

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
