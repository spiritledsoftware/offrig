//! Offline MCP contract conformance tests (against vendored official MCP Draft 2020-12 /
//! Draft-07 wire schemas via dev-only `jsonschema`) plus Agent Skills parity, frontmatter,
//! line-cap, and canonical `GLOSSARY.md` vocabulary gates (`ADR-0021`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use offrig::commands::skill::{BUNDLED_SKILL_FILES, BUNDLED_SKILL_NAME, SKILL_BUNDLE_DIGEST};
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
fn all_19_tool_input_schemas_compile_and_pass_positive_negative_payload_matrix() {
    let specs = all_tool_specs();
    assert_eq!(specs.len(), 19);

    let mut validators: BTreeMap<&'static str, jsonschema::Validator> = BTreeMap::new();
    for spec in &specs {
        let mut schema = spec.input_schema.clone();
        schema.as_object_mut().unwrap().insert(
            "$schema".into(),
            json!("https://json-schema.org/draft/2020-12/schema"),
        );
        let v = jsonschema::validator_for(&schema).unwrap_or_else(|err| {
            panic!(
                "tool `{}` has invalid Draft 2020-12 inputSchema: {err}",
                spec.name
            )
        });
        validators.insert(spec.name, v);
    }

    // Positive & negative payload matrix covering every single one of the 19 tools.
    let matrix: &[(&str, Value, Vec<Value>)] = &[
        (
            "offrig_run",
            json!({
                "cmd": ["cargo", "test"],
                "cwd": "/tmp/repo",
                "rig": "local",
                "env": {"RUST_LOG": "debug"},
                "pass_env": ["HOME"],
                "secrets": ["NPM_TOKEN"],
                "ports": ["3000:3000"],
                "reverse_ports": ["8080:8080"],
                "no_ports": false,
                "isolated": false,
                "recreate": false,
                "ro": true,
                "pull": ["dist/**"],
                "conflict": "keep-local",
                "report_file": "report.json",
                "timeout_secs": 30,
                "max_output_bytes": 65536
            }),
            vec![
                json!({}),                                    // missing required cmd
                json!({"cmd": []}),                           // minItems: 1
                json!({"cmd": ["echo"], "timeout_secs": 0}),  // minimum: 1
                json!({"cmd": ["echo"], "unknown": true}),    // additionalProperties: false
                json!({"cmd": ["echo"], "env": {"A": null}}), // env values must be string
            ],
        ),
        (
            "offrig_sync_pull",
            json!({"cwd": "/tmp/repo", "conflict": "overwrite", "pull": ["out/**"]}),
            vec![
                json!({"conflict": "invalid"}),
                json!({"force": true}), // unknown field
            ],
        ),
        (
            "offrig_status",
            json!({"cwd": "/tmp/repo", "rig": "local"}),
            vec![json!({"extra": 1})],
        ),
        (
            "offrig_doctor",
            json!({"cwd": "/tmp/repo", "offline": true}),
            vec![json!({"offline": "yes"}), json!({"extra": 1})],
        ),
        ("offrig_rig_list", json!({}), vec![json!({"rig": "local"})]),
        (
            "offrig_rig_status",
            json!({"name": "local"}),
            vec![json!({"name": ""}), json!({"extra": true})],
        ),
        (
            "offrig_sandbox_list",
            json!({"all": true}),
            vec![json!({"all": "true"})],
        ),
        (
            "offrig_sandbox_status",
            json!({"target": "sb-1"}),
            vec![json!({"target": ""})],
        ),
        (
            "offrig_sandbox_resize",
            json!({"cpu": 4, "memory_mib": 4096, "disk_mib": 10240}),
            vec![
                json!({}),                 // anyOf requires >= 1 of cpu/memory_mib/disk_mib
                json!({"cpu": 0}),         // minimum: 1
                json!({"memory_mib": 32}), // minimum: 64
                json!({"memory": 2048}),   // rejected ambiguous unit
            ],
        ),
        (
            "offrig_sandbox_reset",
            json!({"cwd": "/tmp/repo"}),
            vec![json!({"all": true})],
        ),
        (
            "offrig_sandbox_stop",
            json!({"target": "sb-1"}),
            vec![json!({"all": true})], // bulk --all intentionally omitted
        ),
        (
            "offrig_sandbox_rm",
            json!({"target": "sb-1"}),
            vec![json!({"all": true})], // bulk --all intentionally omitted
        ),
        (
            "offrig_snap_list",
            json!({"kind": "saved", "all": false}),
            vec![json!({"kind": "invalid"})],
        ),
        (
            "offrig_snap_inspect",
            json!({"target": "snap-1"}),
            vec![json!({}), json!({"target": ""})],
        ),
        (
            "offrig_snap_build",
            json!({"target": "deps", "force": true, "no_cache": true}),
            vec![json!({"target": "saved"})],
        ),
        (
            "offrig_snap_save",
            json!({"name": "clean-state", "force": false, "allow_secrets": false}),
            vec![json!({}), json!({"name": ""})],
        ),
        (
            "offrig_snap_rollback",
            json!({"name": "clean-state"}),
            vec![json!({}), json!({"name": ""})],
        ),
        (
            "offrig_snap_prune",
            json!({"keep": 1, "older_than": "7d", "dry_run": true}),
            vec![json!({"keep": -1}), json!({"older_than": "d"})],
        ),
        (
            "offrig_snap_rm",
            json!({"target": "snap-1"}),
            vec![json!({}), json!({"target": ""})],
        ),
    ];

    assert_eq!(matrix.len(), 19, "matrix must cover all 19 tools");
    for (tool_name, valid_payload, invalid_payloads) in matrix {
        let v = validators
            .get(tool_name)
            .unwrap_or_else(|| panic!("missing validator for `{tool_name}`"));
        assert_valid(v, valid_payload, &format!("{tool_name} valid"));
        for (idx, bad) in invalid_payloads.iter().enumerate() {
            assert!(
                !v.is_valid(bad),
                "expected invalid payload #{idx} for `{tool_name}` to fail schema validation: {bad}"
            );
        }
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
    let v06_init = validator_for_def(&schema_06, "definitions", "InitializeResult");
    let v06_list = validator_for_def(&schema_06, "definitions", "ListToolsResult");
    let v06_call = validator_for_def(&schema_06, "definitions", "CallToolResult");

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

    // Drive a real live in-memory MCP session over `tokio::io::duplex` for 2025-11-25,
    // capturing InitializeResult, ListRootsRequest, ListToolsResult, EmptyResult (ping),
    // CallToolResult (success & isError: true), ProgressNotification, and JSONRPCErrorResponse.
    let tmp = std::env::temp_dir().join(format!("offrig-mcp-conf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let cfg_path = tmp.join("config.toml");
    fs::write(&cfg_path, "").unwrap();

    let fake = Arc::new(FakeProvider::new(
        PathBuf::from("offrigd"),
        tmp.join("fake-store"),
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
        user_config_path: Some(cfg_path),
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

    // 1. Pre-init tools/list -> JSONRPCErrorResponse (-32600).
    send_json(
        &mut client_w,
        &json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}),
    )
    .await;
    let pre_init = recv_json(&mut client_lines).await;
    assert_valid(&v25_msg, &pre_init, "pre-init JSONRPCMessage");
    assert_valid(&v25_err, &pre_init, "pre-init JSONRPCErrorResponse");
    assert_eq!(pre_init["error"]["code"], -32600);

    // 2. initialize (with roots capability so server emits ListRootsRequest).
    send_json(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": { "roots": { "listChanged": true } },
                "clientInfo": { "name": "conformance-test", "version": "1.0" }
            }
        }),
    )
    .await;
    let init_resp = recv_json(&mut client_lines).await;
    assert_valid(&v25_msg, &init_resp, "init JSONRPCMessage");
    assert_valid(
        &v25_init,
        &init_resp["result"],
        "2025-11-25 InitializeResult",
    );

    // 3. notifications/initialized -> server sends ListRootsRequest.
    send_json(
        &mut client_w,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    let roots_req = recv_json(&mut client_lines).await;
    assert_valid(&v25_msg, &roots_req, "roots/list JSONRPCMessage");
    assert_valid(&v25_roots_req, &roots_req, "2025-11-25 ListRootsRequest");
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
    assert_valid(&v25_msg, &ping_resp, "ping JSONRPCMessage");
    assert_valid(&v25_empty, &ping_resp["result"], "2025-11-25 EmptyResult");

    // 5. tools/list -> ListToolsResult.
    send_json(
        &mut client_w,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    )
    .await;
    let list_resp = recv_json(&mut client_lines).await;
    assert_valid(&v25_msg, &list_resp, "tools/list JSONRPCMessage");
    assert_valid(
        &v25_list,
        &list_resp["result"],
        "2025-11-25 ListToolsResult",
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
        assert_valid(&v25_msg, &frame, "streamed JSONRPCMessage");
        if frame.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            assert_valid(&v25_prog, &frame, "2025-11-25 ProgressNotification");
            saw_progress = true;
            continue;
        }
        break frame;
    };
    assert!(
        saw_progress,
        "expected >= 1 ProgressNotification; response was: {call_ok_resp}"
    );
    assert_valid(
        &v25_call,
        &call_ok_resp["result"],
        "2025-11-25 CallToolResult ok",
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
    assert_valid(&v25_msg, &call_err_resp, "call err JSONRPCMessage");
    assert_valid(
        &v25_call,
        &call_err_resp["result"],
        "2025-11-25 CallToolResult err",
    );
    assert_eq!(call_err_resp["result"]["isError"], true);

    drop(client_w);
    server_handle.await.unwrap();

    // Also verify negotiated `2025-06-18` InitializeResult + CallToolResult against schema-2025-06-18.json.
    let fake2 = Arc::new(FakeProvider::new(
        PathBuf::from("offrigd"),
        tmp.join("fake-store-2"),
    ));
    let server_cfg_06 = McpServerConfig {
        default_cwd: Some(tmp.clone()),
        default_rig: Some("local".to_string()),
        no_daemon: true,
        read_only: false,
        process_cwd: tmp.clone(),
        max_frame_bytes: 16 * 1024 * 1024,
        output_limits: OutputByteLimits::from_lookup(|_| None).unwrap(),
        daemon_config: None,
        user_config_path: Some(tmp.join("config.toml")),
        env_overrides: Some(BTreeMap::new()),
        provider_factory: Arc::new(StaticProviderFactory::new(fake2)),
        progress_timing: offrig::progress::ProgressTiming::default(),
        cancel_grace: std::time::Duration::from_secs(1),
    };
    let (mut cw2, sr2) = tokio::io::duplex(64 * 1024);
    let (sw2, cr2) = tokio::io::duplex(64 * 1024);
    let mut cl2 = BufReader::new(cr2).lines();
    let h2 = tokio::spawn(async move {
        serve_mcp(BufReader::new(sr2), sw2, server_cfg_06)
            .await
            .unwrap();
    });
    send_json(
        &mut cw2,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "older-client", "version": "1.0" }
            }
        }),
    )
    .await;
    let init06 = recv_json(&mut cl2).await;
    assert_eq!(init06["result"]["protocolVersion"], "2025-06-18");
    assert_valid(&v06_msg, &init06, "2025-06-18 init msg");
    assert_valid(&v06_init, &init06["result"], "2025-06-18 InitializeResult");

    send_json(
        &mut cw2,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "offrig_rig_list", "arguments": {} }
        }),
    )
    .await;
    let call06 = recv_json(&mut cl2).await;
    assert_valid(&v06_msg, &call06, "2025-06-18 call msg");
    assert_valid(&v06_call, &call06["result"], "2025-06-18 CallToolResult");

    drop(cw2);
    h2.await.unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn skill_bundle_parity_frontmatter_tool_names_and_glossary_vocabulary() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.join("..").join("..");
    let canonical_dir = repo_root.join("skills").join("offrig");
    let mirror_dir = manifest_dir.join("assets").join("skills").join("offrig");

    // 1. Byte-for-byte equality between skills/offrig/, crate assets mirror, and compiled bundle.
    assert_eq!(SKILL_BUNDLE_DIGEST.len(), 64);
    let mut combined_skill_text = String::new();
    for f in BUNDLED_SKILL_FILES {
        let canonical = fs::read_to_string(canonical_dir.join(f.path)).unwrap();
        let mirror = fs::read_to_string(mirror_dir.join(f.path)).unwrap();
        assert_eq!(canonical, mirror, "mirror drifted for {}", f.path);
        assert_eq!(
            canonical, f.content,
            "embedded bundle drifted for {}",
            f.path
        );
        combined_skill_text.push_str(&canonical);
        combined_skill_text.push('\n');
    }

    // 2. Agent Skills YAML frontmatter & line-cap conformance on SKILL.md.
    let skill_md = BUNDLED_SKILL_FILES
        .iter()
        .find(|f| f.path == "SKILL.md")
        .unwrap()
        .content;
    let line_count = skill_md.lines().count();
    assert!(
        line_count <= 180,
        "skills/offrig/SKILL.md must stay <= 180 lines (found {line_count})"
    );
    let rest = skill_md
        .strip_prefix("---\n")
        .expect("SKILL.md must begin with YAML frontmatter `---`");
    let (fm, _body) = rest
        .split_once("\n---\n")
        .expect("SKILL.md frontmatter must terminate with `---`");

    let mut fm_map: BTreeMap<&str, &str> = BTreeMap::new();
    for line in fm.lines() {
        if let Some((k, v)) = line.split_once(':') {
            fm_map.insert(k.trim(), v.trim());
        }
    }
    let name = *fm_map.get("name").expect("frontmatter missing `name`");
    assert_eq!(name, BUNDLED_SKILL_NAME);
    assert!(name.len() <= 64);
    assert!(
        name.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            && !name.starts_with('-')
            && !name.ends_with('-')
            && !name.contains("--"),
        "invalid Agent Skills name `{name}`"
    );
    let desc = *fm_map
        .get("description")
        .expect("frontmatter missing `description`");
    assert!(!desc.is_empty() && desc.len() <= 1024);
    assert_eq!(fm_map.get("license").copied(), Some("MIT"));
    let compat = *fm_map
        .get("compatibility")
        .expect("frontmatter missing `compatibility`");
    assert!(!compat.is_empty() && compat.len() <= 500);

    // 3. Exact bidirectional set equality between backticked `offrig_*` tool names in
    //    `skills/offrig/` and `offrig mcp` `tools/list`.
    let advertised_tools: BTreeSet<String> = all_tool_specs()
        .into_iter()
        .map(|s| s.name.to_string())
        .collect();
    let skill_tools = extract_backticked_offrig_tools(&combined_skill_text);
    assert_eq!(
        skill_tools, advertised_tools,
        "backticked `offrig_*` tool names in skills/offrig/ must exactly match `offrig mcp` tools/list"
    );

    // 4. Curated low-false-positive canonical GLOSSARY.md vocabulary check across MCP
    //    tool schemas and non-code skill prose.
    let avoided_terms = [
        "workspace",
        "checkpoint",
        "golden image",
        "reverse sync",
        "pull-back",
        "remote daemon",
        "client daemon",
        "base image",
        "manual snapshot",
        "imperative snapshot",
        "max uptime",
        "hard timeout",
    ];

    for f in BUNDLED_SKILL_FILES {
        let prose = strip_markdown_code(f.content).to_ascii_lowercase();
        for term in avoided_terms {
            assert!(
                !prose.contains(term),
                "avoided glossary synonym `{term}` found in non-code prose of skills/offrig/{}",
                f.path
            );
        }
    }

    for spec in all_tool_specs() {
        let mut texts = vec![spec.title.to_string(), spec.description.to_string()];
        collect_schema_descriptions(&spec.input_schema, &mut texts);
        for t in texts {
            let prose = strip_inline_code(&t).to_ascii_lowercase();
            for term in avoided_terms {
                assert!(
                    !prose.contains(term),
                    "avoided glossary synonym `{term}` found in MCP tool `{}` schema text: {t}",
                    spec.name
                );
            }
        }
    }
}

fn extract_backticked_offrig_tools(markdown: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let bytes = markdown.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i + 1;
            if let Some(rel_end) = bytes[start..].iter().position(|&b| b == b'`') {
                let token = &markdown[start..start + rel_end];
                if token.starts_with("offrig_")
                    && token.len() > "offrig_".len()
                    && token
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
                {
                    found.insert(token.to_string());
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    found
}

fn strip_markdown_code(markdown: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(&strip_inline_code(line));
            out.push('\n');
        }
    }
    out
}

fn strip_inline_code(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_code = false;
    for ch in text.chars() {
        if ch == '`' {
            in_code = !in_code;
            continue;
        }
        if !in_code {
            out.push(ch);
        }
    }
    out
}

fn collect_schema_descriptions(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            if let Some(desc) = map.get("description").and_then(Value::as_str) {
                out.push(desc.to_string());
            }
            for (_, v) in map {
                collect_schema_descriptions(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_schema_descriptions(item, out);
            }
        }
        _ => {}
    }
}
