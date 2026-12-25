//! Offline MCP contract conformance tests (against vendored official MCP Draft 2020-12 /
//! Draft-07 wire schemas via dev-only `jsonschema`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use offrig::daemon::pool::StaticProviderFactory;
use offrig::mcp::{
    McpServerConfig, OutputByteLimits, all_tool_specs, list_tools_payload, serve_mcp,
};
use offrig::provider::fake::FakeProvider;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn fixture_schema(filename: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("mcp")
        .join(filename);
    let raw = fs::read_to_string(&p).unwrap_or_else(|err| {
        panic!(
            "failed reading vendored MCP schema `{}`: {err}",
            p.display()
        )
    });
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("invalid JSON in `{}`: {err}", p.display()))
}

/// Build a self-contained schema document targeting `#/$defs/<name>` (2025-11-25) or
/// `#/definitions/<name>` (2025-06-18) so `jsonschema::validator_for` runs 100% offline.
fn validator_for_def(root_schema: &Value, defs_key: &str, def_name: &str) -> jsonschema::Validator {
    let mut doc = root_schema.clone();
    let obj = doc.as_object_mut().expect("root schema is object");
    obj.insert("$ref".into(), json!(format!("#/{defs_key}/{def_name}")));
    jsonschema::validator_for(&doc)
        .unwrap_or_else(|err| panic!("failed compiling schema def `{def_name}`: {err}"))
}

fn assert_valid(validator: &jsonschema::Validator, instance: &Value, label: &str) {
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "MCP schema validation failed for `{label}`:\n  errors: {errors:#?}\n  payload: {instance}"
    );
}

#[test]
fn all_tool_input_schemas_compile_as_draft_2020_12() {
    for spec in all_tool_specs() {
        let mut schema = spec.input_schema;
        schema.as_object_mut().unwrap().insert(
            "$schema".into(),
            json!("https://json-schema.org/draft/2020-12/schema"),
        );
        jsonschema::validator_for(&schema).unwrap_or_else(|err| {
            panic!(
                "tool `{}` has invalid Draft 2020-12 inputSchema: {err}",
                spec.name
            )
        });
    }
}

#[tokio::test]
async fn emitted_server_wire_frames_conform_to_official_2025_11_25_and_2025_06_18_schemas() {
    let schema_25 = fixture_schema("schema-2025-11-25.json");
    let schema_06 = fixture_schema("schema-2025-06-18.json");

    let v25_msg = validator_for_def(&schema_25, "$defs", "JSONRPCMessage");
    let v25_init = validator_for_def(&schema_25, "$defs", "InitializeResult");
    let v25_list = validator_for_def(&schema_25, "$defs", "ListToolsResult");
    let v25_call = validator_for_def(&schema_25, "$defs", "CallToolResult");
    let v25_empty = validator_for_def(&schema_25, "$defs", "EmptyResult");
    let v25_err = validator_for_def(&schema_25, "$defs", "JSONRPCErrorResponse");
    let v25_prog = validator_for_def(&schema_25, "$defs", "ProgressNotification");
    let v25_roots_req = validator_for_def(&schema_25, "$defs", "ListRootsRequest");

    let v06_msg = validator_for_def(&schema_06, "definitions", "JSONRPCMessage");
    let v06_err = validator_for_def(&schema_06, "definitions", "JSONRPCError");
    let v06_init = validator_for_def(&schema_06, "definitions", "InitializeResult");
    let v06_list = validator_for_def(&schema_06, "definitions", "ListToolsResult");
    let v06_call = validator_for_def(&schema_06, "definitions", "CallToolResult");
    let v06_empty = validator_for_def(&schema_06, "definitions", "EmptyResult");
    let v06_prog = validator_for_def(&schema_06, "definitions", "ProgressNotification");
    let v06_roots_req = validator_for_def(&schema_06, "definitions", "ListRootsRequest");

    // Validate `tools/list` directly for both full and `--read-only` modes.
    assert_valid(
        &v25_list,
        &list_tools_payload(false),
        "2025-11-25 tools/list",
    );
    assert_valid(
        &v25_list,
        &list_tools_payload(true),
        "2025-11-25 tools/list --read-only",
    );
    assert_valid(
        &v06_list,
        &list_tools_payload(false),
        "2025-06-18 tools/list",
    );
    assert_valid(
        &v06_list,
        &list_tools_payload(true),
        "2025-06-18 tools/list --read-only",
    );

    // Drive real live in-memory MCP sessions over `tokio::io::duplex` for both `2025-11-25`
    // and negotiated `2025-06-18`, validating all 8 emitted server frame types against each
    // revision's official vendored schema.
    let tmp = std::env::temp_dir().join(format!("offrig-mcp-conf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let cfg_path = tmp.join("config.toml");
    fs::write(&cfg_path, "").unwrap();

    async fn send_json(w: &mut tokio::io::DuplexStream, v: &Value) {
        let mut s = serde_json::to_string(v).unwrap();
        s.push('\n');
        w.write_all(s.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    }

    async fn recv_json(lines: &mut tokio::io::Lines<BufReader<tokio::io::DuplexStream>>) -> Value {
        let line = lines.next_line().await.unwrap().expect("expected frame");
        serde_json::from_str(&line).unwrap()
    }

    let revisions = [
        (
            "2025-11-25",
            &v25_msg,
            &v25_err,
            &v25_init,
            &v25_list,
            &v25_call,
            &v25_empty,
            &v25_prog,
            &v25_roots_req,
        ),
        (
            "2025-06-18",
            &v06_msg,
            &v06_err,
            &v06_init,
            &v06_list,
            &v06_call,
            &v06_empty,
            &v06_prog,
            &v06_roots_req,
        ),
    ];

    for (rev, v_msg, v_err, v_init, v_list, v_call, v_empty, v_prog, v_roots_req) in revisions {
        let fake = Arc::new(FakeProvider::new(
            PathBuf::from("offrigd"),
            tmp.join(format!("fake-store-{rev}")),
        ));
        let server_cfg = McpServerConfig {
            default_cwd: Some(tmp.clone()),
            default_rig: Some("local".to_string()),
            no_daemon: true,
            read_only: false,
            process_cwd: tmp.clone(),
            max_frame_bytes: 16 * 1024 * 1024,
            output_limits: OutputByteLimits::from_lookup(|_| None).unwrap(),
            daemon_config: None,
            user_config_path: Some(cfg_path.clone()),
            env_overrides: Some(BTreeMap::new()),
            provider_factory: Arc::new(StaticProviderFactory::new(fake)),
            progress_timing: offrig::progress::ProgressTiming {
                grace: std::time::Duration::ZERO,
                heartbeat: std::time::Duration::from_secs(30),
            },
            cancel_grace: std::time::Duration::from_secs(1),
        };

        let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
        let (server_w, client_r) = tokio::io::duplex(64 * 1024);
        let mut client_lines = BufReader::new(client_r).lines();

        let server_handle = tokio::spawn(async move {
            serve_mcp(BufReader::new(server_r), server_w, server_cfg)
                .await
                .unwrap();
        });

        // 1. Pre-init tools/list -> JSONRPCError (-32600).
        send_json(
            &mut client_w,
            &json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}),
        )
        .await;
        let pre_init = recv_json(&mut client_lines).await;
        assert_valid(v_msg, &pre_init, &format!("{rev} pre-init JSONRPCMessage"));
        assert_valid(v_err, &pre_init, &format!("{rev} pre-init JSONRPCError"));
        assert_eq!(pre_init["error"]["code"], -32600);

        // 2. initialize (with roots capability so server emits ListRootsRequest).
        send_json(
            &mut client_w,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": rev,
                    "capabilities": { "roots": { "listChanged": true } },
                    "clientInfo": { "name": "conformance-test", "version": "1.0" }
                }
            }),
        )
        .await;
        let init_resp = recv_json(&mut client_lines).await;
        assert_eq!(init_resp["result"]["protocolVersion"], rev);
        assert_valid(v_msg, &init_resp, &format!("{rev} init JSONRPCMessage"));
        assert_valid(
            v_init,
            &init_resp["result"],
            &format!("{rev} InitializeResult"),
        );

        // 3. notifications/initialized -> server sends ListRootsRequest.
        send_json(
            &mut client_w,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
        let roots_req = recv_json(&mut client_lines).await;
        assert_valid(
            v_msg,
            &roots_req,
            &format!("{rev} roots/list JSONRPCMessage"),
        );
        assert_valid(v_roots_req, &roots_req, &format!("{rev} ListRootsRequest"));
        let roots_req_id = roots_req["id"].clone();
        send_json(
            &mut client_w,
            &json!({
                "jsonrpc": "2.0",
                "id": roots_req_id,
                "result": { "roots": [{ "uri": format!("file://{}", tmp.display()) }] }
            }),
        )
        .await;

        // 4. ping -> EmptyResult.
        send_json(
            &mut client_w,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        )
        .await;
        let ping_resp = recv_json(&mut client_lines).await;
        assert_valid(v_msg, &ping_resp, &format!("{rev} ping JSONRPCMessage"));
        assert_valid(v_empty, &ping_resp["result"], &format!("{rev} EmptyResult"));

        // 5. tools/list -> ListToolsResult.
        send_json(
            &mut client_w,
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        )
        .await;
        let list_resp = recv_json(&mut client_lines).await;
        assert_valid(
            v_msg,
            &list_resp,
            &format!("{rev} tools/list JSONRPCMessage"),
        );
        assert_valid(
            v_list,
            &list_resp["result"],
            &format!("{rev} ListToolsResult"),
        );

        // 6. tools/call success (`offrig_snap_build` with `_meta.progressToken` -> ProgressNotification + CallToolResult).
        send_json(
            &mut client_w,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "offrig_snap_build",
                    "arguments": { "target": "base" },
                    "_meta": { "progressToken": "tok-build-1" }
                }
            }),
        )
        .await;

        let mut saw_progress = false;
        let call_ok_resp = loop {
            let frame = recv_json(&mut client_lines).await;
            assert_valid(v_msg, &frame, &format!("{rev} streamed JSONRPCMessage"));
            if frame.get("method").and_then(Value::as_str) == Some("notifications/progress") {
                assert_valid(v_prog, &frame, &format!("{rev} ProgressNotification"));
                saw_progress = true;
                continue;
            }
            break frame;
        };
        assert!(
            saw_progress,
            "expected >= 1 ProgressNotification under {rev}; response was: {call_ok_resp}"
        );
        assert_valid(
            v_call,
            &call_ok_resp["result"],
            &format!("{rev} CallToolResult ok"),
        );
        assert_eq!(call_ok_resp["result"]["isError"], false);

        // 7. tools/call domain error (`offrig_snap_inspect` missing target -> CallToolResult with isError: true).
        send_json(
            &mut client_w,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "offrig_snap_inspect",
                    "arguments": { "target": "does-not-exist" }
                }
            }),
        )
        .await;
        let call_err_resp = recv_json(&mut client_lines).await;
        assert_valid(
            v_msg,
            &call_err_resp,
            &format!("{rev} call err JSONRPCMessage"),
        );
        assert_valid(
            v_call,
            &call_err_resp["result"],
            &format!("{rev} CallToolResult err"),
        );
        assert_eq!(call_err_resp["result"]["isError"], true);

        drop(client_w);
        server_handle.await.unwrap();
    }
    let _ = fs::remove_dir_all(&tmp);
}
