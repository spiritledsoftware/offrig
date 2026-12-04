//! Deterministic offline contract tests for **SPI-1498** (`offrig rig deploy|upgrade|rotate-token|destroy`,
//! pure-Rust `OciMirror`, `ProcessWranglerRunner`, `rotate-token` edge settlement, resumable `destroy`,
//! and managed `rig status`/`doctor`/`rm`).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use offrig::cli::{ParsedCommand, RigCommand, RigProviderArg, parse_argv};
use offrig::commands::rig::{
    DoctorCheckStatus, diagnose_rig_with_state_dir, run_rig_lifecycle_with_deployer,
    run_rig_with_paths, run_rig_with_state_dir,
};
use offrig::config::rig_store::upsert_rig;
use offrig::config::{ResolvedConfig, RigConfig, RigProviderConfig, SecretSource};
use offrig::deploy::cloudflare::bundle::{GATEWAY_BUNDLE_DIGEST, GATEWAY_DOCKERFILE_DIGEST};
use offrig::deploy::cloudflare::oci_mirror::{OciMirror, ReqwestOciMirror};
use offrig::deploy::cloudflare::probe::{
    ActiveSandboxSummary, GatewayProbeOutcome, GatewayProber, ReqwestGatewayProber,
};
use offrig::deploy::cloudflare::wrangler::{
    ProcessWranglerRunner, RegistryCredentials, WorkerCollisionStatus, WranglerAccount,
    WranglerContainerApp, WranglerDeployOutput, WranglerInvocation, WranglerRunner, WranglerWhoami,
};
use offrig::deploy::cloudflare::{CloudflareDeployTimings, CloudflareGatewayDeployer};
use offrig::deploy::fake::{FakeGatewayProber, FakeOciMirror, FakePrompt, FakeWranglerRunner};
use offrig::deploy::{
    ImageSourceKind, MANAGED_GATEWAY_STATE_SCHEMA_VERSION, ManagedGatewayState,
    diagnose_managed_gateway, inspect_managed_gateway_status, load_gateway_state,
    managed_credential_path, pending_credential_path, save_gateway_state,
};
use offrig::error::OffrigError;
use offrig::progress::{NullProgressSink, ProgressEvent, ProgressPhase, ProgressSink};
use offrig::secrets::SecretValue;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TestSandboxDirs {
    root: PathBuf,
    config_path: PathBuf,
    state_dir: PathBuf,
}

impl TestSandboxDirs {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "offrig-cf-deploy-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        Self {
            root,
            config_path,
            state_dir,
        }
    }
}

impl Drop for TestSandboxDirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Default)]
struct RecordingSink {
    events: Vec<ProgressEvent>,
    warnings: Vec<String>,
}

#[async_trait]
impl ProgressSink for RecordingSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.events.push(event);
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }

    async fn oom_event(
        &mut self,
        _sandbox: &str,
        _event: &offrig_protocol::OomEvent,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
}

fn fast_timings() -> CloudflareDeployTimings {
    CloudflareDeployTimings {
        deploy_ready_timeout: Duration::from_secs(5),
        tls_timeout: Duration::from_secs(2),
        rotate_settle: Duration::from_secs(25),
        rotate_timeout: Duration::from_secs(90),
        rotate_probe_interval: Duration::from_secs(1),
        heartbeat: Duration::from_secs(30),
    }
}

fn sha256_digest(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("sha256:{hex}")
}

// ---------------------------------------------------------------------------
// 1. CLI parsing & `rig add` hint
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cli_parses_rig_lifecycle_verbs_and_hints_deploy_on_rig_add_missing_url() {
    let parsed = parse_argv([
        "offrig",
        "rig",
        "deploy",
        "cf-prod",
        "--provider",
        "cloudflare",
        "--custom-domain",
        "gw.example.com",
        "--default",
        "--json",
    ])
    .unwrap();
    assert!(matches!(
        parsed,
        ParsedCommand::Rig(RigCommand::Deploy {
            name,
            provider: RigProviderArg::Cloudflare,
            custom_domain: Some(_),
            default: true,
            json: true,
            ..
        }) if name == "cf-prod"
    ));

    // `--custom-domain` and `--route` are mutually exclusive.
    assert!(
        parse_argv([
            "offrig",
            "rig",
            "deploy",
            "cf",
            "--provider",
            "cloudflare",
            "--custom-domain",
            "a.example.com",
            "--route",
            "b.example.com/*",
        ])
        .is_err()
    );

    // `--base-image` and `--build-local` are mutually exclusive.
    assert!(
        parse_argv([
            "offrig",
            "rig",
            "upgrade",
            "cf",
            "--base-image",
            "ghcr.io/a/b@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--build-local",
        ])
        .is_err()
    );

    let destroy = parse_argv([
        "offrig",
        "rig",
        "destroy",
        "cf",
        "--container-app-id",
        "app-123",
        "--yes",
        "--json",
    ])
    .unwrap();
    assert!(matches!(
        destroy,
        ParsedCommand::Rig(RigCommand::Destroy {
            name,
            container_app_id: Some(ref cid),
            yes: true,
            json: true,
            ..
        }) if name == "cf" && cid == "app-123"
    ));

    // `rig add --provider cloudflare` without `--url` hints `offrig rig deploy`.
    let dirs = TestSandboxDirs::new("add-hint");
    let add_cmd = RigCommand::Add {
        name: "cf-new".to_string(),
        provider: RigProviderArg::Cloudflare,
        host: None,
        socket: None,
        allow_host_docker: false,
        idle_minutes: None,
        api_key_env: None,
        api_key_file: None,
        api_url: None,
        ssh_host: None,
        domain: None,
        sandbox_url: None,
        paused_retention_days: None,
        target: None,
        auto_stop_minutes: None,
        auto_archive_days: None,
        org: None,
        machine_type: None,
        no_env: None,
        url: None,
        token_env: None,
        token_file: None,
        cf_access_client_id_env: None,
        cf_access_client_id_file: None,
        cf_access_client_secret_env: None,
        cf_access_client_secret_file: None,
        default_disk_mib: None,
        app: None,
        modal_environment: None,
        profile: None,
        server_url: None,
        token_id_env: None,
        token_id_file: None,
        token_secret_env: None,
        token_secret_file: None,
        runtime: None,
        gpu: Vec::new(),
        region: Vec::new(),
        arch: None,
        snapshot_ttl_days: None,
        default: false,
        no_probe: true,
        force: false,
    };
    let err = run_rig_with_paths(&add_cmd, &dirs.config_path, None, "ssh", false)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), 125);
    assert!(
        err.to_string()
            .contains("offrig rig deploy cf-new --provider cloudflare"),
        "err={err}"
    );
}

// ---------------------------------------------------------------------------
// 2. Real shell-script fake `wrangler` subprocess contract (stdin, redaction, zero pagination flags)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn process_wrangler_runner_passes_env_stdin_redacts_secrets_and_never_sends_pagination_flags()
{
    use std::os::unix::fs::PermissionsExt;

    let dirs = TestSandboxDirs::new("proc-wrangler");
    let log_file = dirs.root.join("wrangler.log");
    let script_path = dirs.root.join("fake-wrangler.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
echo "ARGS:$*" >> "{log}"
echo "ACCT:${{CLOUDFLARE_ACCOUNT_ID:-}}" >> "{log}"
echo "CI:${{CI:-}}" >> "{log}"
if [ "$1" = "--version" ]; then
  echo "wrangler 4.170.0"
  exit 0
fi
if [ "$1" = "containers" ] && [ "$2" = "list" ]; then
  echo '[{{"id":"app-42","name":"offrig-gw-test-sandboxdo","state":"ready"}}]'
  exit 0
fi
if [ "$1" = "secret" ] && [ "$2" = "put" ]; then
  stdin_val="$(cat)"
  echo "STDIN_LEN:${{#stdin_val}}" >> "{log}"
  # Intentionally echo secret to stderr on failure to prove ProcessWranglerRunner redacts it!
  echo "simulated failure leaking ${{stdin_val}}" >&2
  exit 1
fi
if [ "$1" = "deploy" ]; then
  if [ -n "${{WRANGLER_OUTPUT_FILE_PATH:-}}" ]; then
    printf '%s\n' '{{"type":"deploy","version":1,"worker_name":"offrig-gw-test","version_id":"v-99","targets":["https://offrig-gw-test.acct.workers.dev"]}}' > "$WRANGLER_OUTPUT_FILE_PATH"
  fi
  exit 0
fi
exit 0
"#,
        log = log_file.display()
    );
    fs::write(&script_path, script).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let runner = ProcessWranglerRunner::with_invocation(WranglerInvocation {
        program: script_path,
        prefix_args: Vec::new(),
    });

    assert_eq!(runner.check_version().await.unwrap(), "4.170.0");

    // `containers list --json` must pass ZERO `--page` or `--per-page` flags.
    let apps = runner.containers_list("acct-999").await.unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, "app-42");

    // `secret put` pipes token via stdin ONLY (never argv) and redacts leaked stderr.
    let secret = SecretValue::new("super-secret-token-value-9876543210".to_string());
    let err = runner
        .secret_put("acct-999", "offrig-gw-test", "GATEWAY_TOKEN", &secret)
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(secret.expose()), "leaked: {err}");
    assert!(err.to_string().contains("<redacted>"), "err={err}");

    let logged = fs::read_to_string(&log_file).unwrap();
    assert!(logged.contains("ARGS:containers list --json"));
    assert!(!logged.contains("--page"));
    assert!(!logged.contains("--per-page"));
    assert!(logged.contains("ACCT:acct-999"));
    assert!(logged.contains("CI:true"));
    assert!(logged.contains(&format!("STDIN_LEN:{}", secret.expose().len())));
    assert!(!logged.contains(secret.expose()));
}

// ---------------------------------------------------------------------------
// 3. Auth & account resolution matrix
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_and_account_resolution_handles_headless_tty_login_and_multi_account_picker() {
    let dirs = TestSandboxDirs::new("auth-matrix");

    // (a) Unauthenticated in headless mode fails fast with exit 125 & minimum scopes.
    let unauth_wrangler = FakeWranglerRunner::default();
    let deployer = CloudflareGatewayDeployer::with_components(
        unauth_wrangler,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt {
            tty: false,
            ..Default::default()
        },
        fast_timings(),
    )
    .with_prebuilt_image_ref(None);

    let deploy_cmd = RigCommand::Deploy {
        name: "cf-headless".to_string(),
        provider: RigProviderArg::Cloudflare,
        default: false,
        worker_name: None,
        account_id: None,
        custom_domain: None,
        route: None,
        token_env: None,
        token_file: None,
        cf_access_client_id_env: None,
        cf_access_client_id_file: None,
        cf_access_client_secret_env: None,
        cf_access_client_secret_file: None,
        default_disk_mib: None,
        idle_minutes: None,
        base_image: None,
        build_local: true,
        force: false,
        non_interactive: true,
        json: true,
    };
    let mut sink = NullProgressSink;
    let err = run_rig_lifecycle_with_deployer(
        &deploy_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 125);
    assert!(
        err.to_string().contains("Workers Scripts: Edit"),
        "err={err}"
    );

    // (b) Multi-account headless fails 125; interactive TTY picks index 1 (`acct-2`).
    let multi_wrangler = FakeWranglerRunner::default();
    {
        let mut st = multi_wrangler.state.lock().unwrap();
        st.whoami_queue.push_back(WranglerWhoami {
            logged_in: false,
            auth_type: None,
            email: None,
            accounts: Vec::new(),
        });
        st.whoami_queue.push_back(WranglerWhoami {
            logged_in: true,
            auth_type: Some("oauth".to_string()),
            email: Some("dev@example.com".to_string()),
            accounts: vec![
                WranglerAccount {
                    id: "acct-1".to_string(),
                    name: "Work".to_string(),
                },
                WranglerAccount {
                    id: "acct-2".to_string(),
                    name: "Personal".to_string(),
                },
            ],
        });
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-tty".to_string()),
            version_id: Some("ver-tty".to_string()),
            targets: vec!["https://offrig-gw-tty.personal.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-tty".to_string(),
                name: "offrig-gw-tty-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }
    let tty_deployer = CloudflareGatewayDeployer::with_components(
        multi_wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(Some(
            "registry.cloudflare.com/acct-2/offrig-gw-tty-sandboxdo-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )),
        FakePrompt {
            tty: true,
            selected_index: 1,
            confirm_result: true,
        },
        fast_timings(),
    )
    .with_prebuilt_image_ref(None);

    let tty_cmd = RigCommand::Deploy {
        name: "tty".to_string(),
        provider: RigProviderArg::Cloudflare,
        default: false,
        worker_name: None,
        account_id: None,
        custom_domain: None,
        route: None,
        token_env: None,
        token_file: None,
        cf_access_client_id_env: None,
        cf_access_client_id_file: None,
        cf_access_client_secret_env: None,
        cf_access_client_secret_file: None,
        default_disk_mib: None,
        idle_minutes: None,
        base_image: None,
        build_local: true,
        force: false,
        non_interactive: false,
        json: false,
    };
    let mut rec_sink = RecordingSink::default();
    let out = run_rig_lifecycle_with_deployer(
        &tty_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &tty_deployer,
        &mut rec_sink,
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(multi_wrangler.state.lock().unwrap().login_calls, 1);
    let saved = load_gateway_state(&dirs.state_dir, "tty").unwrap().unwrap();
    assert_eq!(saved.account_id, "acct-2");
    assert_eq!(saved.container_app_id.as_deref(), Some("app-tty"));
    assert!(
        rec_sink
            .events
            .iter()
            .any(|e| e.phase() == ProgressPhase::DeployGateway)
    );
}

// ---------------------------------------------------------------------------
// 4. Live local TcpListener `ReqwestOciMirror` + Collision + Full Deploy + Custom Domain TLS timeout
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockUploadSession {
    data: Vec<u8>,
    first_chunk_len: Option<usize>,
    saw_short_final_chunk: bool,
}

#[derive(Default)]
struct MockDestRegistryState {
    blobs: HashMap<String, Vec<u8>>,
    uploads: HashMap<String, MockUploadSession>,
    manifests: HashMap<String, (String, Vec<u8>)>,
    patch_chunks: Vec<usize>,
    head_hits: usize,
    basic_auth_seen: bool,
}

async fn spawn_mock_source_registry(
    index_bytes: Vec<u8>,
    index_digest: String,
    manifest_bytes: Vec<u8>,
    manifest_digest: String,
    blobs: HashMap<String, Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = format!("127.0.0.1:{}", addr.port());
    let host_clone = host.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let index_bytes = index_bytes.clone();
            let index_digest = index_digest.clone();
            let manifest_bytes = manifest_bytes.clone();
            let manifest_digest = manifest_digest.clone();
            let blobs = blobs.clone();
            let realm = format!("http://{host_clone}/token");

            tokio::spawn(async move {
                let Some((method, path, headers, _body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                if path.starts_with("/token") {
                    let body = br#"{"token":"anon-ghcr-tok"}"#;
                    write_http_response(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/json")],
                        body,
                    )
                    .await;
                    return;
                }
                if headers.get("authorization").map(String::as_str) != Some("Bearer anon-ghcr-tok")
                {
                    let www = format!(
                        "Bearer realm=\"{realm}\",service=\"ghcr.io\",scope=\"repository:org/base:pull\""
                    );
                    write_http_response(
                        &mut stream,
                        401,
                        &[("WWW-Authenticate", www.as_str())],
                        b"unauthorized",
                    )
                    .await;
                    return;
                }
                if method == "GET" && path == format!("/v2/org/base/manifests/{index_digest}") {
                    write_http_response(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/vnd.oci.image.index.v1+json")],
                        &index_bytes,
                    )
                    .await;
                } else if method == "GET"
                    && path == format!("/v2/org/base/manifests/{manifest_digest}")
                {
                    write_http_response(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/vnd.oci.image.manifest.v1+json")],
                        &manifest_bytes,
                    )
                    .await;
                } else if let Some(digest) = path.strip_prefix("/v2/org/base/blobs/")
                    && let Some(data) = blobs.get(digest)
                {
                    write_http_response(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/octet-stream")],
                        data,
                    )
                    .await;
                } else {
                    write_http_response(&mut stream, 404, &[], b"not found").await;
                }
            });
        }
    });
    (host, handle)
}

async fn spawn_mock_dest_registry(
    min_chunk_bytes: usize,
) -> (
    String,
    Arc<Mutex<MockDestRegistryState>>,
    tokio::task::JoinHandle<()>,
) {
    spawn_mock_dest_registry_with_limits(min_chunk_bytes, None).await
}

async fn spawn_mock_dest_registry_with_limits(
    min_chunk_bytes: usize,
    max_chunk_bytes: Option<usize>,
) -> (
    String,
    Arc<Mutex<MockDestRegistryState>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let state = Arc::new(Mutex::new(MockDestRegistryState::default()));
    let state_clone = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        let mut next_upload_id = 1u64;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state_clone);
            let upload_seq = next_upload_id;
            next_upload_id += 1;
            tokio::spawn(async move {
                let Some((method, full_path, headers, body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                if headers
                    .get("authorization")
                    .is_some_and(|v| v.starts_with("Basic "))
                {
                    state.lock().unwrap().basic_auth_seen = true;
                } else {
                    write_http_response(&mut stream, 401, &[], b"need basic").await;
                    return;
                }

                let (path, query) = full_path.split_once('?').unwrap_or((&full_path, ""));

                if method == "HEAD" && path.contains("/blobs/sha256:") {
                    let digest = path.rsplit('/').next().unwrap();
                    let exists = state.lock().unwrap().blobs.contains_key(digest);
                    if exists {
                        state.lock().unwrap().head_hits += 1;
                        write_http_response(&mut stream, 200, &[], b"").await;
                    } else {
                        write_http_response(&mut stream, 404, &[], b"").await;
                    }
                    return;
                }

                if method == "POST" && path.ends_with("/blobs/uploads/") {
                    let uid = format!("up-{upload_seq}");
                    state
                        .lock()
                        .unwrap()
                        .uploads
                        .insert(uid.clone(), MockUploadSession::default());
                    let loc = format!("{path}{uid}");
                    let min_str = min_chunk_bytes.to_string();
                    let max_str = max_chunk_bytes.map(|m| m.to_string());
                    let mut resp_headers = vec![
                        ("Location", loc.as_str()),
                        ("oci-chunk-min-length", min_str.as_str()),
                    ];
                    if let Some(ref max_val) = max_str {
                        resp_headers.push(("oci-chunk-max-length", max_val.as_str()));
                    }
                    write_http_response(&mut stream, 202, &resp_headers, b"").await;
                    return;
                }

                if method == "PATCH" && path.contains("/blobs/uploads/") {
                    let uid = path.rsplit('/').next().unwrap().to_string();
                    // Enforce Cloudflare R2 multipart upload invariants:
                    // every non-final PATCH must equal the established part size `P`
                    // (`min_chunk_bytes <= P <= max_chunk_bytes`), and the final PATCH must
                    // satisfy `1 <= len <= P` with no further PATCHes after a short final chunk.
                    let range_err = {
                        let mut g = state.lock().unwrap();
                        let len = body.len();
                        let session = g.uploads.entry(uid).or_default();
                        let invalid = len == 0
                            || max_chunk_bytes.is_some_and(|max| len > max)
                            || session.saw_short_final_chunk
                            || match session.first_chunk_len {
                                Some(part_size) => {
                                    if len > part_size {
                                        true
                                    } else {
                                        if len < part_size {
                                            session.saw_short_final_chunk = true;
                                        }
                                        false
                                    }
                                }
                                None => {
                                    if len < min_chunk_bytes {
                                        session.saw_short_final_chunk = true;
                                    }
                                    session.first_chunk_len = Some(len);
                                    false
                                }
                            };
                        if !invalid {
                            session.data.extend_from_slice(&body);
                            g.patch_chunks.push(len);
                        }
                        invalid
                    };
                    if range_err {
                        write_http_response(
                            &mut stream,
                            416,
                            &[("Location", path)],
                            b"{\"errors\":[{\"code\":\"RANGE_ERROR\",\"message\":\"invalid chunk size for current upload state\"}]}",
                        )
                        .await;
                        return;
                    }
                    write_http_response(&mut stream, 202, &[("Location", path)], b"").await;
                    return;
                }

                if method == "DELETE" && path.contains("/blobs/uploads/") {
                    let uid = path.rsplit('/').next().unwrap().to_string();
                    state.lock().unwrap().uploads.remove(&uid);
                    write_http_response(&mut stream, 204, &[], b"").await;
                    return;
                }

                if method == "PUT" && path.contains("/blobs/uploads/") {
                    let uid = path.rsplit('/').next().unwrap().to_string();
                    let digest = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("digest="))
                        .unwrap_or("")
                        .replace("%3A", ":");
                    let mut assembled = state
                        .lock()
                        .unwrap()
                        .uploads
                        .remove(&uid)
                        .map(|s| s.data)
                        .unwrap_or_default();
                    assembled.extend_from_slice(&body);
                    assert_eq!(sha256_digest(&assembled), digest);
                    state.lock().unwrap().blobs.insert(digest, assembled);
                    write_http_response(&mut stream, 201, &[], b"").await;
                    return;
                }

                if method == "HEAD" && path.contains("/manifests/") {
                    let digest = path.rsplit('/').next().unwrap();
                    let exists = state.lock().unwrap().manifests.contains_key(digest);
                    write_http_response(&mut stream, if exists { 200 } else { 404 }, &[], b"")
                        .await;
                    return;
                }

                if method == "PUT" && path.contains("/manifests/") {
                    let digest = path.rsplit('/').next().unwrap().to_string();
                    let ct = headers
                        .get("content-type")
                        .cloned()
                        .unwrap_or_else(|| "application/vnd.oci.image.manifest.v1+json".into());
                    assert_eq!(sha256_digest(&body), digest);
                    state.lock().unwrap().manifests.insert(digest, (ct, body));
                    write_http_response(&mut stream, 201, &[], b"").await;
                    return;
                }

                write_http_response(&mut stream, 404, &[], b"not found").await;
            });
        }
    });
    (base_url, state, handle)
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&raw[..header_end - 4]);
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn reqwest_oci_mirror_unwraps_index_streams_chunks_verifies_sha256_and_dedups() {
    let config_bytes = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let config_digest = sha256_digest(&config_bytes);
    // 25 KiB layer with min_chunk=4 KiB, patch_chunk=8 KiB -> 3 x 8 KiB + 1 KiB final PATCH + empty PUT.
    let big_layer: Vec<u8> = (0..(25 * 1024)).map(|i| (i % 251) as u8).collect();
    let big_layer_digest = sha256_digest(&big_layer);

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len()
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": big_layer_digest,
            "size": big_layer.len()
        }]
    }))
    .unwrap();
    let manifest_digest = sha256_digest(&manifest_bytes);

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "size": 10,
                "platform": { "os": "unknown", "architecture": "unknown" },
                "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            }
        ]
    }))
    .unwrap();
    let index_digest = sha256_digest(&index_bytes);

    let mut blobs = HashMap::new();
    blobs.insert(config_digest.clone(), config_bytes);
    blobs.insert(big_layer_digest.clone(), big_layer);

    let (src_host, src_handle) = spawn_mock_source_registry(
        index_bytes,
        index_digest.clone(),
        manifest_bytes,
        manifest_digest.clone(),
        blobs,
    )
    .await;
    let (dest_base, dest_state, dest_handle) = spawn_mock_dest_registry(4 * 1024).await;

    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    wrangler.state.lock().unwrap().registry_credentials = Some(RegistryCredentials {
        account_id: acct.to_string(),
        registry_host: "registry.cloudflare.com".to_string(),
        username: "v1".to_string(),
        password: SecretValue::new("cf-temp-pass".to_string()),
    });

    let mirror = ReqwestOciMirror::for_local_test(dest_base, 4 * 1024, 8 * 1024);
    let src_ref = format!("{src_host}/org/base@{index_digest}");

    let first = mirror
        .mirror_to_cloudflare(&src_ref, acct, &wrangler)
        .await
        .unwrap();
    assert_eq!(first.blobs_uploaded, 2);
    assert_eq!(first.blobs_skipped, 0);
    assert_eq!(
        first.managed_image_ref,
        format!("registry.cloudflare.com/{acct}/offrig-gateway-base@{manifest_digest}")
    );
    {
        let g = dest_state.lock().unwrap();
        assert!(g.basic_auth_seen);
        assert!(g.manifests.contains_key(&manifest_digest));
        // Cloudflare R2 requires uniform non-final PATCH chunks of `patch_chunk` (8 KiB)
        // and a final PATCH <= `patch_chunk` (1 KiB).
        assert_eq!(
            g.patch_chunks,
            vec![8 * 1024, 8 * 1024, 8 * 1024, 1024],
            "chunks={:?}",
            g.patch_chunks
        );
    }

    // Second mirror run hits HEAD dedup for both blobs and skips upload.
    let second = mirror
        .mirror_to_cloudflare(&src_ref, acct, &wrangler)
        .await
        .unwrap();
    assert_eq!(second.blobs_uploaded, 0);
    assert_eq!(second.blobs_skipped, 2);
    assert_eq!(dest_state.lock().unwrap().head_hits, 2);

    src_handle.abort();
    dest_handle.abort();
}

#[tokio::test]
async fn reqwest_oci_mirror_handles_exact_multiple_and_max_chunk_length_clamping() {
    let config_bytes = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let config_digest = sha256_digest(&config_bytes);
    // Exact multiple of clamped 6 KiB chunk size (12 KiB) + non-multiple (15 KiB) -> [6K, 6K] and [6K, 6K, 3K].
    let exact_layer: Vec<u8> = (0..(12 * 1024)).map(|i| (i % 241) as u8).collect();
    let exact_digest = sha256_digest(&exact_layer);
    let tail_layer: Vec<u8> = (0..(15 * 1024)).map(|i| ((i * 7) % 239) as u8).collect();
    let tail_digest = sha256_digest(&tail_layer);

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_bytes.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": exact_digest,
                "size": exact_layer.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": tail_digest,
                "size": tail_layer.len()
            }
        ]
    }))
    .unwrap();
    let manifest_digest = sha256_digest(&manifest_bytes);

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest,
            "size": manifest_bytes.len(),
            "platform": { "os": "linux", "architecture": "amd64" }
        }]
    }))
    .unwrap();
    let index_digest = sha256_digest(&index_bytes);

    let mut blobs = HashMap::new();
    blobs.insert(config_digest.clone(), config_bytes);
    blobs.insert(exact_digest.clone(), exact_layer);
    blobs.insert(tail_digest.clone(), tail_layer);

    let (src_host, src_handle) = spawn_mock_source_registry(
        index_bytes,
        index_digest.clone(),
        manifest_bytes,
        manifest_digest.clone(),
        blobs,
    )
    .await;
    // Server advertises min=4 KiB, max=6 KiB while client prefers patch_chunk=8 KiB -> clamps to 6 KiB.
    let (dest_base, dest_state, dest_handle) =
        spawn_mock_dest_registry_with_limits(4 * 1024, Some(6 * 1024)).await;

    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    wrangler.state.lock().unwrap().registry_credentials = Some(RegistryCredentials {
        account_id: acct.to_string(),
        registry_host: "registry.cloudflare.com".to_string(),
        username: "v1".to_string(),
        password: SecretValue::new("cf-temp-pass".to_string()),
    });

    let mirror = ReqwestOciMirror::for_local_test(dest_base, 4 * 1024, 8 * 1024);
    let src_ref = format!("{src_host}/org/base@{index_digest}");

    let res = mirror
        .mirror_to_cloudflare(&src_ref, acct, &wrangler)
        .await
        .unwrap();
    assert_eq!(res.blobs_uploaded, 3);
    assert_eq!(
        dest_state.lock().unwrap().patch_chunks,
        vec![6 * 1024, 6 * 1024, 6 * 1024, 6 * 1024, 3 * 1024]
    );

    // Server advertising `oci-chunk-max-length` smaller than `min_chunk` must fail cleanly.
    let (bad_dest_base, _bad_state, bad_dest_handle) =
        spawn_mock_dest_registry_with_limits(4 * 1024, Some(2 * 1024)).await;
    let bad_mirror = ReqwestOciMirror::for_local_test(bad_dest_base, 4 * 1024, 8 * 1024);
    let err = bad_mirror
        .mirror_to_cloudflare(&src_ref, acct, &wrangler)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("oci-chunk-max-length"),
        "unexpected error: {err}"
    );

    bad_dest_handle.abort();
    src_handle.abort();
    dest_handle.abort();
}

#[tokio::test]
async fn collision_abort_full_deploy_custom_domain_tls_timeout_and_missing_container_warning() {
    let dirs = TestSandboxDirs::new("deploy-contract");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";

    // (a) Worker collision aborts with exit 125 before writing config or state.
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    wrangler.state.lock().unwrap().collision_status = Some(Ok(WorkerCollisionStatus::Exists));
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    );
    let cmd = RigCommand::Deploy {
        name: "prod".to_string(),
        provider: RigProviderArg::Cloudflare,
        default: true,
        worker_name: None,
        account_id: None,
        custom_domain: None,
        route: None,
        token_env: None,
        token_file: None,
        cf_access_client_id_env: None,
        cf_access_client_id_file: None,
        cf_access_client_secret_env: None,
        cf_access_client_secret_file: None,
        default_disk_mib: None,
        idle_minutes: None,
        base_image: None,
        build_local: false,
        force: false,
        non_interactive: true,
        json: true,
    };
    let mut sink = NullProgressSink;
    let err = run_rig_lifecycle_with_deployer(
        &cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 125);
    assert!(err.to_string().contains("already exists"));
    assert!(!dirs.config_path.exists());
    assert!(
        load_gateway_state(&dirs.state_dir, "prod")
            .unwrap()
            .is_none()
    );

    // (b) Happy-path deploy with missing container app from `containers list --json` still exits 0
    // with warning, writes `0600` credential, never puts raw token in config.toml or --json.
    let wrangler2 = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wrangler2.state.lock().unwrap();
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-prod".to_string()),
            version_id: Some("ver-100".to_string()),
            targets: vec!["https://offrig-gw-prod.acct.workers.dev".to_string()],
        }));
        // Empty containers list -> deploy still succeeds with warning + container_app_id = None.
        st.containers_list_results.push_back(Ok(Vec::new()));
    }
    let mirror2 = FakeOciMirror::default();
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let deployer2 = CloudflareGatewayDeployer::with_components(
        wrangler2.clone(),
        mirror2.clone(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let outcome = run_rig_lifecycle_with_deployer(
        &cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer2,
        &mut sink,
    )
    .await
    .unwrap();
    assert_eq!(outcome.exit_code, 0);
    let json_val: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
    assert_eq!(json_val["schema_version"], 1);
    assert_eq!(json_val["action"], "deploy");
    assert_eq!(json_val["image_source"], "oci_mirror");
    assert!(json_val["container_app_id"].is_null());
    assert_eq!(json_val["warnings"].as_array().unwrap().len(), 1);
    assert!(
        json_val["warnings"][0]
            .as_str()
            .unwrap()
            .contains("--container-app-id")
    );
    assert_eq!(wrangler2.state.lock().unwrap().containers_list_calls, 1);

    let cred_path = managed_credential_path(&dirs.state_dir, "prod");
    let raw_token = fs::read_to_string(&cred_path).unwrap().trim().to_string();
    assert_eq!(raw_token.len(), 64);
    assert!(!outcome.output.contains(&raw_token));
    let cfg_text = fs::read_to_string(&dirs.config_path).unwrap();
    assert!(!cfg_text.contains(&raw_token));
    assert!(cfg_text.contains("token = { file = "));

    // Deploy call used `--secrets-file` and did NOT stage Dockerfile under OciMirror.
    {
        let st = wrangler2.state.lock().unwrap();
        let dc = &st.deploy_calls[0];
        assert!(dc.had_secrets_file);
        assert!(!dc.had_dockerfile);
    }

    // (c) `--custom-domain` TLS timeout STILL commits state/config so live Gateway is never orphaned.
    let wrangler3 = FakeWranglerRunner::authenticated(acct, "Main");
    wrangler3
        .state
        .lock()
        .unwrap()
        .deploy_results
        .push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-tls".to_string()),
            version_id: Some("ver-tls".to_string()),
            targets: Vec::new(),
        }));
    let tls_prober = FakeGatewayProber::default();
    tls_prober
        .outcomes
        .lock()
        .unwrap()
        .push_back(GatewayProbeOutcome::NetworkOrTls(
            "TLS handshake pending".into(),
        ));
    let deployer3 = CloudflareGatewayDeployer::with_components(
        wrangler3.clone(),
        FakeOciMirror::default(),
        tls_prober,
        FakePrompt::default(),
        CloudflareDeployTimings {
            tls_timeout: Duration::from_millis(20),
            ..fast_timings()
        },
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let tls_cmd = RigCommand::Deploy {
        name: "tls-rig".to_string(),
        provider: RigProviderArg::Cloudflare,
        default: false,
        worker_name: Some("offrig-gw-tls".to_string()),
        account_id: None,
        custom_domain: Some("offrig.example.com".to_string()),
        route: None,
        token_env: None,
        token_file: None,
        cf_access_client_id_env: None,
        cf_access_client_id_file: None,
        cf_access_client_secret_env: None,
        cf_access_client_secret_file: None,
        default_disk_mib: None,
        idle_minutes: None,
        base_image: None,
        build_local: false,
        force: false,
        non_interactive: true,
        json: true,
    };
    let tls_err = run_rig_lifecycle_with_deployer(
        &tls_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer3,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(tls_err.exit_code(), 125);
    assert!(tls_err.to_string().contains("offrig rig doctor tls-rig"));
    // State AND config were still committed!
    let tls_state = load_gateway_state(&dirs.state_dir, "tls-rig")
        .unwrap()
        .unwrap();
    assert!(!tls_state.workers_dev);
    assert_eq!(tls_state.url, "https://offrig.example.com");
    let dc_tls = &wrangler3.state.lock().unwrap().deploy_calls[0];
    let wjson: serde_json::Value = serde_json::from_str(&dc_tls.wrangler_jsonc).unwrap();
    assert_eq!(wjson["workers_dev"], false);
}

// ---------------------------------------------------------------------------
// 5. Docker-less `rig upgrade` (no-op, Worker-only self-heal, Dockerfile change)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rig_upgrade_handles_noop_dockerless_worker_only_self_heal_and_dockerfile_change() {
    let dirs = TestSandboxDirs::new("upgrade");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "up");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    fs::write(&cred_path, "0123456789abcdef0123456789abcdef\n").unwrap();

    let rig = RigConfig {
        name: "up".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-up.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: cred_path.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    upsert_rig(&dirs.config_path, &rig, false, true).unwrap();

    let saved_ref = format!(
        "registry.cloudflare.com/{acct}/offrig-gateway-base@sha256:1111111111111111111111111111111111111111111111111111111111111111"
    );
    let mut state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "up".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: Some("Main".to_string()),
        worker_name: "offrig-gw-up".to_string(),
        url: "https://offrig-gw-up.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-up-sandboxdo".to_string(),
        container_app_id: None,
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v0".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: Some(saved_ref.clone()),
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let mirror = FakeOciMirror::default();
    let prober = FakeGatewayProber::always_ready(Some(&saved_ref));
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        mirror.clone(),
        prober,
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let upgrade_cmd = RigCommand::Upgrade {
        name: "up".to_string(),
        base_image: None,
        build_local: false,
        force: false,
        non_interactive: true,
        json: true,
    };
    let mut sink = NullProgressSink;

    // (a) Unchanged digests -> no-op.
    let noop = run_rig_lifecycle_with_deployer(
        &upgrade_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let noop_json: serde_json::Value = serde_json::from_str(&noop.output).unwrap();
    assert_eq!(noop_json["changed"], false);
    assert!(wrangler.state.lock().unwrap().deploy_calls.is_empty());

    // (b) Worker-only drift with `image_ref: None` -> self-heals via `/v1/probe`, zero Dockerfile,
    // zero `--secrets-file`, zero OCI calls, and opportunistically backfills `container_app_id`.
    state.gateway_worker_digest = "old-worker-digest".to_string();
    state.gateway_bundle_digest = "old-bundle-digest".to_string();
    state.image_ref = None;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    wrangler
        .state
        .lock()
        .unwrap()
        .containers_list_results
        .push_back(Ok(vec![WranglerContainerApp {
            id: "app-backfilled".to_string(),
            name: "offrig-gw-up-sandboxdo".to_string(),
            state: Some("ready".to_string()),
            image: None,
        }]));

    let worker_only = run_rig_lifecycle_with_deployer(
        &upgrade_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let wo_json: serde_json::Value = serde_json::from_str(&worker_only.output).unwrap();
    assert_eq!(wo_json["changed"], true);
    assert_eq!(wo_json["image_updated"], false);
    assert_eq!(wo_json["snapshots_invalidated"], false);
    assert!(mirror.calls.lock().unwrap().is_empty());
    {
        let st = wrangler.state.lock().unwrap();
        let dc = &st.deploy_calls[0];
        assert!(!dc.had_dockerfile);
        assert!(!dc.had_secrets_file);
    }
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "up")
            .unwrap()
            .unwrap()
            .container_app_id
            .as_deref(),
        Some("app-backfilled")
    );

    // (c) Dockerfile drift -> invokes OciMirror and sets `snapshots_invalidated: true`.
    let mut state2 = load_gateway_state(&dirs.state_dir, "up").unwrap().unwrap();
    state2.gateway_dockerfile_digest = "old-dockerfile-digest".to_string();
    state2.gateway_bundle_digest = "old-bundle-2".to_string();
    save_gateway_state(&dirs.state_dir, &state2).unwrap();

    let df_up = run_rig_lifecycle_with_deployer(
        &upgrade_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let df_json: serde_json::Value = serde_json::from_str(&df_up.output).unwrap();
    assert_eq!(df_json["image_updated"], true);
    assert_eq!(df_json["snapshots_invalidated"], true);
    assert_eq!(mirror.calls.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// 6. `rig rotate-token` 25s settle floor, isolate flapping, & `.pending` crash recovery
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn rig_rotate_token_enforces_25s_settle_floor_resets_on_401_and_recovers_pending() {
    let dirs = TestSandboxDirs::new("rotate-token");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "rot");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    let old_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fs::write(&cred_path, format!("{old_token}\n")).unwrap();

    let rig = RigConfig {
        name: "rot".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-rot.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: cred_path.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    upsert_rig(&dirs.config_path, &rig, false, true).unwrap();

    let state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "rot".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-rot".to_string(),
        url: "https://offrig-gw-rot.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-rot-sandboxdo".to_string(),
        container_app_id: Some("app-rot".to_string()),
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    // Simulate flapping: 200s at 0..26s, then 401 at t=27s (resets streak!), then clean 200s!
    let start_instant = tokio::time::Instant::now();
    let prober = FakeGatewayProber::default();
    let injected_flap = Arc::new(Mutex::new(false));
    let injected_flap_clone = Arc::clone(&injected_flap);
    *prober.hook.lock().unwrap() = Some(Box::new(move |_url, _tok| {
        let elapsed = start_instant.elapsed();
        let mut flapped = injected_flap_clone.lock().unwrap();
        if elapsed >= Duration::from_secs(27) && !*flapped {
            *flapped = true;
            return GatewayProbeOutcome::Unauthorized;
        }
        GatewayProbeOutcome::Ready {
            gateway_version: Some("1".to_string()),
            image_digest: None,
        }
    }));

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let rotate_cmd = RigCommand::RotateToken {
        name: "rot".to_string(),
        token_env: None,
        token_file: None,
        no_wait: false,
        non_interactive: true,
        json: true,
    };
    let mut sink = NullProgressSink;
    let out = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let val: serde_json::Value = serde_json::from_str(&out.output).unwrap();
    assert_eq!(val["converged"], true);
    assert_eq!(val["recovered_pending"], false);
    // Must have waited at least 25s settle floor + flap reset at 27s + 5 consecutive 1s probes (>= 32s)!
    assert!(
        val["convergence_ms"].as_u64().unwrap() >= 31_000,
        "convergence_ms={}",
        val["convergence_ms"]
    );
    let new_token = fs::read_to_string(&cred_path).unwrap().trim().to_string();
    assert_ne!(new_token, old_token);
    assert!(!pending_credential_path(&dirs.state_dir, "rot").exists());

    // Now test crash recovery: timeout leaves `.pending` intact; re-run promotes it cleanly!
    let pending_token = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let pending_path = pending_credential_path(&dirs.state_dir, "rot");
    fs::write(&pending_path, format!("{pending_token}\n")).unwrap();

    let rec_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let rec_prober = FakeGatewayProber::default();
    let expected_pending = pending_token.to_string();
    *rec_prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == expected_pending {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
        }
    }));
    let rec_deployer = CloudflareGatewayDeployer::with_components(
        rec_wrangler.clone(),
        FakeOciMirror::default(),
        rec_prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let rec_out = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &rec_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let rec_val: serde_json::Value = serde_json::from_str(&rec_out.output).unwrap();
    assert_eq!(rec_val["recovered_pending"], true);
    // Zero new `secret_put` calls during recovery!
    assert!(rec_wrangler.state.lock().unwrap().secret_puts.is_empty());
    assert_eq!(
        fs::read_to_string(&cred_path).unwrap().trim(),
        pending_token
    );
    assert!(!pending_path.exists());
}

// ---------------------------------------------------------------------------
// 7. Resumable `rig destroy`, `--container-app-id` escape hatch, & `rig rm` warning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rig_destroy_guards_fail_closed_missing_app_escape_hatch_and_resumable_teardown() {
    let dirs = TestSandboxDirs::new("destroy");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let user_token_file = dirs.root.join("user-owned.token");
    fs::write(
        &user_token_file,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n",
    )
    .unwrap();

    let rig = RigConfig {
        name: "dest".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-dest.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: user_token_file.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    upsert_rig(&dirs.config_path, &rig, true, true).unwrap();

    let state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "dest".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-dest".to_string(),
        url: "https://offrig-gw-dest.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-dest-sandboxdo".to_string(),
        container_app_id: None, // Simulates deploy where containers list omitted the app.
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: false, // User-owned file MUST NOT be deleted!
        managed_token_path: None,
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let prober = FakeGatewayProber::always_ready(None);
    *prober.sandboxes.lock().unwrap() = Ok(vec![ActiveSandboxSummary {
        id: "sb-1".to_string(),
        state: "running".to_string(),
    }]);
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        prober.clone(),
        FakePrompt::default(),
        fast_timings(),
    );
    let mut sink = NullProgressSink;

    // Guard: refuses active default_rig without --force.
    let err_def = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "dest".to_string(),
            container_app_id: None,
            yes: true,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_def.to_string().contains("default_rig"));

    // Guard: refuses headless without --yes.
    let err_yes = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "dest".to_string(),
            container_app_id: None,
            yes: false,
            force: true,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_yes.to_string().contains("--yes"));

    // Fail-closed when `container_app_id == None` and `containers list --json` omits app (even with --force!).
    wrangler
        .state
        .lock()
        .unwrap()
        .containers_list_results
        .push_back(Ok(Vec::new()));
    let err_missing = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "dest".to_string(),
            container_app_id: None,
            yes: true,
            force: true,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_missing.exit_code(), 125);
    assert!(err_missing.to_string().contains("--container-app-id <id>"));
    assert!(
        err_missing
            .to_string()
            .contains("wrangler delete offrig-gw-dest --force")
    );
    assert!(
        wrangler
            .state
            .lock()
            .unwrap()
            .delete_worker_calls
            .is_empty()
    );

    // Two-phase resumable crash/recovery via `--container-app-id app-escaped`:
    // Phase 1 deletes Worker & checkpoints `worker_deleted = true`; Phase 2 fails first!
    {
        let mut st = wrangler.state.lock().unwrap();
        st.containers_delete_results
            .push_back(Err("transient 502 deleting container".to_string()));
        st.containers_delete_results.push_back(Ok(false)); // APPLICATION_NOT_FOUND idempotent on retry!
    }
    let escape_cmd = RigCommand::Destroy {
        name: "dest".to_string(),
        container_app_id: Some("app-escaped".to_string()),
        yes: true,
        force: true,
        non_interactive: true,
        json: true,
    };
    let err_phase2 = run_rig_lifecycle_with_deployer(
        &escape_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_phase2.exit_code(), 125);
    let mid_state = load_gateway_state(&dirs.state_dir, "dest")
        .unwrap()
        .unwrap();
    assert!(mid_state.worker_deleted);
    assert_eq!(mid_state.container_app_id.as_deref(), Some("app-escaped"));

    // Retry skips Phase 1 (`delete_worker` still called only once!) and finishes Phase 2 + local cleanup.
    let final_out = run_rig_lifecycle_with_deployer(
        &escape_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let final_json: serde_json::Value = serde_json::from_str(&final_out.output).unwrap();
    assert_eq!(final_json["worker_deleted"], true);
    assert_eq!(final_json["container_app_deleted"], true);
    assert_eq!(final_json["config_removed"], true);
    assert_eq!(final_json["credential_removed"], false);
    assert_eq!(final_json["state_removed"], true);
    assert_eq!(final_json["cleared_default"], true);
    assert_eq!(wrangler.state.lock().unwrap().delete_worker_calls.len(), 1);
    assert!(user_token_file.exists());
    assert!(
        load_gateway_state(&dirs.state_dir, "dest")
            .unwrap()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// 8. `rig status`, `rig doctor` check #11 (`managed_gateway`), and unmanaged 10-check invariance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn managed_gateway_status_and_doctor_check_11_leave_unmanaged_rigs_at_10_checks() {
    let dirs = TestSandboxDirs::new("status-doctor");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "doc");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    fs::write(&cred_path, "dddddddddddddddddddddddddddddddd\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let rig = RigConfig {
        name: "doc".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-doc.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: cred_path.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };

    // Unmanaged Rig -> `diagnose_managed_gateway` returns None (keeps exact 10 checks!).
    assert!(diagnose_managed_gateway(&dirs.state_dir, &rig, None).is_none());
    let unmanaged_report = diagnose_rig_with_state_dir(
        &ResolvedConfig::default(),
        &RigConfig::implicit_local(),
        &offrig::provider::ProviderRuntimeEnv::with_docker_host(None),
        "ssh",
        Some(&dirs.state_dir),
    )
    .await
    .unwrap();
    assert_eq!(unmanaged_report.checks.len(), 10);

    // Managed up-to-date state -> Pass.
    let mut state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "doc".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-doc".to_string(),
        url: "https://offrig-gw-doc.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-doc-sandboxdo".to_string(),
        container_app_id: Some("app-doc".to_string()),
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: Some("registry.cloudflare.com/acct/repo@sha256:aaa".to_string()),
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    let pass = diagnose_managed_gateway(
        &dirs.state_dir,
        &rig,
        Some("registry.cloudflare.com/acct/repo@sha256:aaa"),
    )
    .unwrap();
    assert_eq!(pass.id, "managed_gateway");
    assert_eq!(pass.status, DoctorCheckStatus::Pass);

    // Live image mismatch + bundle drift -> Warn; `inspect_managed_gateway_status` reports drift.
    state.gateway_worker_digest = "stale".to_string();
    state.gateway_bundle_digest = "stale".to_string();
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let st_summary = inspect_managed_gateway_status(&dirs.state_dir, "doc").unwrap();
    assert!(st_summary.worker_drifted);
    assert!(!st_summary.dockerfile_drifted);
    let warn = diagnose_managed_gateway(
        &dirs.state_dir,
        &rig,
        Some("registry.cloudflare.com/acct/repo@sha256:bbb"),
    )
    .unwrap();
    assert_eq!(warn.status, DoctorCheckStatus::Warn);

    // Loose `0644` credential -> Fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o644)).unwrap();
        let fail_perm = diagnose_managed_gateway(&dirs.state_dir, &rig, None).unwrap();
        assert_eq!(fail_perm.status, DoctorCheckStatus::Fail);
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Half-destroyed (`worker_deleted: true`) -> Fail.
    state.worker_deleted = true;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let fail_half = diagnose_managed_gateway(&dirs.state_dir, &rig, None).unwrap();
    assert_eq!(fail_half.status, DoctorCheckStatus::Fail);
    assert!(
        fail_half
            .hint
            .unwrap()
            .contains("offrig rig destroy doc --yes")
    );
    assert!(
        inspect_managed_gateway_status(&dirs.state_dir, "doc")
            .unwrap()
            .worker_deleted
    );
}

// ---------------------------------------------------------------------------
// 9. ReqwestGatewayProber HTTP wire contract (`{"sandboxes": [...]}` + `?include_ephemeral=true`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reqwest_gateway_prober_parses_sandboxes_object_envelope_and_probe_statuses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = Arc::clone(&seen_paths);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let Some((_method, path, headers, _body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                seen.lock().unwrap().push(path.clone());
                let auth = headers.get("authorization").cloned().unwrap_or_default();
                if auth == "Bearer access-redirect-token" {
                    write_http_response(
                        &mut stream,
                        302,
                        &[(
                            "Location",
                            "https://team.cloudflareaccess.com/cdn-cgi/access/login?tok=access-redirect-token",
                        )],
                        b"",
                    )
                    .await;
                    return;
                }
                if auth != "Bearer live-valid-token-0123456789" {
                    write_http_response(&mut stream, 401, &[], b"unauthorized").await;
                    return;
                }
                if path == "/v1/probe" {
                    let body = br#"{"image_digest":"registry.cloudflare.com/acct/repo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
                    write_http_response(
                        &mut stream,
                        200,
                        &[
                            ("Content-Type", "application/json"),
                            ("x-offrig-gateway-version", "1"),
                        ],
                        body,
                    )
                    .await;
                } else if path == "/v1/sandboxes?include_ephemeral=true" {
                    let body = br#"{"sandboxes":[{"id":"sb-1","state":"running"},{"id":"sb-iso","state":"running"}]}"#;
                    write_http_response(
                        &mut stream,
                        200,
                        &[("Content-Type", "application/json")],
                        body,
                    )
                    .await;
                } else {
                    write_http_response(&mut stream, 404, &[], b"not found").await;
                }
            });
        }
    });

    let prober = ReqwestGatewayProber::new().unwrap();
    let good_tok = SecretValue::new("live-valid-token-0123456789".to_string());
    let ready = prober
        .probe(&base_url, &good_tok, None, None)
        .await
        .unwrap();
    assert!(matches!(
        ready,
        GatewayProbeOutcome::Ready {
            gateway_version: Some(ref v),
            image_digest: Some(_),
        } if v == "1"
    ));

    let sandboxes = prober
        .list_sandboxes(&base_url, &good_tok, None, None)
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 2);
    assert_eq!(sandboxes[1].id, "sb-iso");
    assert!(
        seen_paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/v1/sandboxes?include_ephemeral=true")
    );

    let bad_tok = SecretValue::new("wrong-token-0123456789".to_string());
    assert_eq!(
        prober.probe(&base_url, &bad_tok, None, None).await.unwrap(),
        GatewayProbeOutcome::Unauthorized
    );

    // Cloudflare Access redirect is detected AND secret in Location is redacted.
    let access_tok = SecretValue::new("access-redirect-token".to_string());
    let access = prober
        .probe(&base_url, &access_tok, None, None)
        .await
        .unwrap();
    match access {
        GatewayProbeOutcome::AccessDenied(msg) => {
            assert!(msg.contains("cloudflareaccess.com"));
            assert!(!msg.contains("access-redirect-token"));
        }
        other => panic!("expected AccessDenied, got {other:?}"),
    }

    handle.abort();
}

// ---------------------------------------------------------------------------
// 10. `rig rm` warning + Guard 4 active Sandbox / unresolvable-secret fail-closed + headless multi-account + saved account precedence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rig_rm_warns_preserves_state_guard4_blocks_active_sandboxes_and_saved_account_beats_env() {
    let dirs = TestSandboxDirs::new("rm-guard4-acct");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "rmtest");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    fs::write(
        &cred_path,
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n",
    )
    .unwrap();

    let rig = RigConfig {
        name: "rmtest".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-rmtest.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: cred_path.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    upsert_rig(&dirs.config_path, &rig, false, true).unwrap();

    let mut state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "rmtest".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-rmtest".to_string(),
        url: "https://offrig-gw-rmtest.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-rmtest-sandboxdo".to_string(),
        container_app_id: Some("app-rmtest".to_string()),
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: "old-bundle".to_string(),
        gateway_worker_digest: "old-worker".to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: Some(format!(
            "registry.cloudflare.com/{acct}/offrig-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )),
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    // Verify `saved_account_id` beats ambient `CLOUDFLARE_ACCOUNT_ID` on `upgrade`.
    let up_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let up_deployer = CloudflareGatewayDeployer::with_components(
        up_wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_env_overrides(HashMap::from([(
        "CLOUDFLARE_ACCOUNT_ID".to_string(),
        "wrong-other-account-id".to_string(),
    )]));
    let mut sink = NullProgressSink;
    run_rig_lifecycle_with_deployer(
        &RigCommand::Upgrade {
            name: "rmtest".to_string(),
            base_image: None,
            build_local: false,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &up_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    assert_eq!(
        up_wrangler.state.lock().unwrap().deploy_calls[0].account_id,
        acct
    );

    // `offrig rig rm rmtest` stays local, prints warning, and preserves state + credential.
    let rm_out = run_rig_with_state_dir(
        &RigCommand::Rm {
            name: "rmtest".to_string(),
            force: false,
        },
        &dirs.config_path,
        &offrig::provider::ProviderRuntimeEnv::with_docker_host(None),
        "ssh",
        false,
        Some(&dirs.state_dir),
    )
    .await
    .unwrap();
    assert_eq!(rm_out.exit_code, 0);
    assert!(
        rm_out
            .output
            .contains("Warning: managed Cloudflare Gateway")
    );
    assert!(rm_out.output.contains("offrig rig destroy rmtest"));
    assert!(
        load_gateway_state(&dirs.state_dir, "rmtest")
            .unwrap()
            .is_some()
    );
    assert!(cred_path.exists());

    // After `rig rm`, `rig destroy --yes` (without `--force`) STILL runs Guard 4 via managed token
    // and blocks when an active Sandbox exists!
    let dest_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let dest_prober = FakeGatewayProber::always_ready(None);
    *dest_prober.sandboxes.lock().unwrap() = Ok(vec![ActiveSandboxSummary {
        id: "sb-live".to_string(),
        state: "running".to_string(),
    }]);
    let dest_deployer = CloudflareGatewayDeployer::with_components(
        dest_wrangler.clone(),
        FakeOciMirror::default(),
        dest_prober.clone(),
        FakePrompt::default(),
        fast_timings(),
    );
    let err_active = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "rmtest".to_string(),
            container_app_id: None,
            yes: true,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &dest_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_active.exit_code(), 125);
    assert!(err_active.to_string().contains("active Sandbox"));

    // Once active Sandboxes are empty, `rig destroy --yes` completes cleanly even after `rig rm`!
    *dest_prober.sandboxes.lock().unwrap() = Ok(Vec::new());
    let done = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "rmtest".to_string(),
            container_app_id: None,
            yes: true,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &dest_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let done_val: serde_json::Value = serde_json::from_str(&done.output).unwrap();
    assert_eq!(done_val["config_removed"], false);
    assert_eq!(done_val["credential_removed"], true);
    assert_eq!(done_val["state_removed"], true);
    assert!(!cred_path.exists());

    // Headless multi-account deploy fails with exit 125 listing accounts.
    let multi = FakeWranglerRunner::default();
    multi
        .state
        .lock()
        .unwrap()
        .whoami_queue
        .push_back(WranglerWhoami {
            logged_in: true,
            auth_type: Some("oauth".to_string()),
            email: None,
            accounts: vec![
                WranglerAccount {
                    id: "acct-a".to_string(),
                    name: "Alpha".to_string(),
                },
                WranglerAccount {
                    id: "acct-b".to_string(),
                    name: "Beta".to_string(),
                },
            ],
        });
    let multi_deployer = CloudflareGatewayDeployer::with_components(
        multi,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt {
            tty: false,
            ..Default::default()
        },
        fast_timings(),
    )
    .with_env_overrides(HashMap::new());
    let err_multi = run_rig_lifecycle_with_deployer(
        &RigCommand::Deploy {
            name: "multi".to_string(),
            provider: RigProviderArg::Cloudflare,
            default: false,
            worker_name: None,
            account_id: None,
            custom_domain: None,
            route: None,
            token_env: None,
            token_file: None,
            cf_access_client_id_env: None,
            cf_access_client_id_file: None,
            cf_access_client_secret_env: None,
            cf_access_client_secret_file: None,
            default_disk_mib: None,
            idle_minutes: None,
            base_image: None,
            build_local: true,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &multi_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_multi.exit_code(), 125);
    assert!(
        err_multi
            .to_string()
            .contains("multiple Cloudflare accounts")
    );

    // Guard 4 fails closed when credentials cannot be resolved (`token_managed = false` after `rig rm`).
    state.rig_name = "unres".to_string();
    state.token_managed = false;
    state.managed_token_path = None;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let err_unres = run_rig_lifecycle_with_deployer(
        &RigCommand::Destroy {
            name: "unres".to_string(),
            container_app_id: None,
            yes: true,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &dest_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_unres.exit_code(), 125);
    assert!(
        err_unres
            .to_string()
            .contains("could not resolve credentials")
    );
}

// ---------------------------------------------------------------------------
// 11. External `rotate-token` `.pending` crash recovery + timeout preservation
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn rotate_token_timeout_preserves_pending_and_external_recovery_updates_config_toml() {
    let dirs = TestSandboxDirs::new("rot-ext");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let old_file = dirs.root.join("old.token");
    let new_file = dirs.root.join("new.token");
    let old_tok = "1111111111111111111111111111111111111111111111111111111111111111";
    let new_tok = "2222222222222222222222222222222222222222222222222222222222222222";
    fs::write(&old_file, format!("{old_tok}\n")).unwrap();
    fs::write(&new_file, format!("{new_tok}\n")).unwrap();

    let rig = RigConfig {
        name: "ext".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-ext.acct.workers.dev".to_string(),
            token: Some(SecretSource::File {
                path: old_file.to_string_lossy().into_owned(),
            }),
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    upsert_rig(&dirs.config_path, &rig, false, true).unwrap();

    let state = ManagedGatewayState {
        schema_version: MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        rig_name: "ext".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-ext".to_string(),
        url: "https://offrig-gw-ext.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-ext-sandboxdo".to_string(),
        container_app_id: Some("app-ext".to_string()),
        deployed_offrig_version: "0.1.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: false,
        managed_token_path: None,
        worker_deleted: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    // First attempt times out during settlement -> `.pending` MUST be preserved!
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let timeout_prober = FakeGatewayProber::default();
    timeout_prober
        .outcomes
        .lock()
        .unwrap()
        .push_back(GatewayProbeOutcome::Unauthorized);
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler,
        FakeOciMirror::default(),
        timeout_prober,
        FakePrompt::default(),
        CloudflareDeployTimings {
            rotate_settle: Duration::from_secs(2),
            rotate_timeout: Duration::from_secs(5),
            ..fast_timings()
        },
    );
    let mut sink = NullProgressSink;
    let err = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "ext".to_string(),
            token_env: None,
            token_file: Some(new_file.to_string_lossy().into_owned()),
            no_wait: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 125);
    assert!(pending_credential_path(&dirs.state_dir, "ext").exists());

    // Retry WITHOUT `--token-file` fails closed instead of silently dropping `.pending`!
    let rec_prober = FakeGatewayProber::default();
    let expected_new = new_tok.to_string();
    *rec_prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == expected_new {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
        }
    }));
    let rec_deployer = CloudflareGatewayDeployer::with_components(
        FakeWranglerRunner::authenticated(acct, "Main"),
        FakeOciMirror::default(),
        rec_prober,
        FakePrompt::default(),
        CloudflareDeployTimings {
            rotate_settle: Duration::from_secs(2),
            rotate_timeout: Duration::from_secs(15),
            ..fast_timings()
        },
    );
    let err_missing_src = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "ext".to_string(),
            token_env: None,
            token_file: None,
            no_wait: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &rec_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_missing_src.exit_code(), 125);
    assert!(pending_credential_path(&dirs.state_dir, "ext").exists());

    // Retry WITH `--token-file new.token` recovers `.pending` AND updates `config.toml`!
    let ok = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "ext".to_string(),
            token_env: None,
            token_file: Some(new_file.to_string_lossy().into_owned()),
            no_wait: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &rec_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let ok_val: serde_json::Value = serde_json::from_str(&ok.output).unwrap();
    assert_eq!(ok_val["recovered_pending"], true);
    assert!(!pending_credential_path(&dirs.state_dir, "ext").exists());
    let cfg_after = fs::read_to_string(&dirs.config_path).unwrap();
    assert!(cfg_after.contains("new.token"), "cfg={cfg_after}");
}

// ---------------------------------------------------------------------------
// 12. `ReqwestOciMirror` resilience: manifest 401 refresh, wrong arch rejection, SHA-256 mismatch
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reqwest_oci_mirror_rejects_wrong_arch_and_refreshes_401_on_manifest_put() {
    // (a) Wrong arch (`arm64`) is rejected before touching destination registry.
    let arm_cfg = br#"{"architecture":"arm64","os":"linux"}"#.to_vec();
    let arm_cfg_digest = sha256_digest(&arm_cfg);
    let arm_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": arm_cfg_digest, "size": arm_cfg.len() },
        "layers": []
    }))
    .unwrap();
    let arm_digest = sha256_digest(&arm_manifest);
    let mut arm_blobs = HashMap::new();
    arm_blobs.insert(arm_cfg_digest.clone(), arm_cfg);

    let (src_host, src_h) = spawn_mock_source_registry(
        Vec::new(),
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        arm_manifest,
        arm_digest.clone(),
        arm_blobs,
    )
    .await;
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let mirror = ReqwestOciMirror::for_local_test("http://127.0.0.1:9".into(), 4096, 8192);
    let err = mirror
        .mirror_to_cloudflare(
            &format!("{src_host}/org/base@{arm_digest}"),
            acct,
            &wrangler,
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("linux/arm64") && err.to_string().contains("linux/amd64"),
        "err={err}"
    );
    assert_eq!(wrangler.state.lock().unwrap().registry_credentials_calls, 0);
    src_h.abort();

    // (b) Step 4 manifest HEAD/PUT 401 triggers credential refresh and succeeds!
    let amd_cfg = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let amd_cfg_digest = sha256_digest(&amd_cfg);
    let amd_manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": amd_cfg_digest, "size": amd_cfg.len() },
        "layers": []
    }))
    .unwrap();
    let amd_digest = sha256_digest(&amd_manifest);
    let mut amd_blobs = HashMap::new();
    amd_blobs.insert(amd_cfg_digest.clone(), amd_cfg);
    let (src_host2, src_h2) = spawn_mock_source_registry(
        Vec::new(),
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        amd_manifest,
        amd_digest.clone(),
        amd_blobs,
    )
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let manifest_401_injected = Arc::new(Mutex::new(false));
    let m401_clone = Arc::clone(&manifest_401_injected);
    let dest_h = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let m401 = Arc::clone(&m401_clone);
            tokio::spawn(async move {
                let Some((method, path, _headers, _body)) = read_http_request(&mut stream).await
                else {
                    return;
                };
                if method == "HEAD" && path.contains("/blobs/") {
                    // Blob already present -> goes straight to Step 4 manifest HEAD/PUT.
                    write_http_response(&mut stream, 200, &[], b"").await;
                } else if method == "HEAD" && path.contains("/manifests/") {
                    let should_inject_401 = {
                        let mut injected = m401.lock().unwrap();
                        if !*injected {
                            *injected = true;
                            true
                        } else {
                            false
                        }
                    };
                    if should_inject_401 {
                        write_http_response(&mut stream, 401, &[], b"expired").await;
                    } else {
                        write_http_response(&mut stream, 404, &[], b"").await;
                    }
                } else if method == "PUT" && path.contains("/manifests/") {
                    write_http_response(&mut stream, 201, &[], b"").await;
                } else {
                    write_http_response(&mut stream, 404, &[], b"").await;
                }
            });
        }
    });

    let wrangler2 = FakeWranglerRunner::authenticated(acct, "Main");
    let mirror2 = ReqwestOciMirror::for_local_test(dest_url, 4096, 8192);
    let res = mirror2
        .mirror_to_cloudflare(
            &format!("{src_host2}/org/base@{amd_digest}"),
            acct,
            &wrangler2,
        )
        .await
        .unwrap();
    assert_eq!(res.blobs_skipped, 1);
    assert_eq!(
        wrangler2.state.lock().unwrap().registry_credentials_calls,
        2
    );

    src_h2.abort();
    dest_h.abort();
}
