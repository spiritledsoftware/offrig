//! Deterministic offline contract tests for **SPI-1498** (`offrig rig deploy|upgrade|rotate-token|destroy`,
//! pure-Rust `OciMirror`, `ProcessWranglerRunner`, `rotate-token` edge settlement, WAL crash recovery,
//! and resumable `destroy`).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use offrig::cli::{RigCommand, RigProviderArg};
use offrig::commands::rig::{
    DoctorCheckStatus, run_rig_lifecycle_with_deployer, run_rig_with_state_dir,
};
use offrig::config::rig_store::upsert_rig;
use offrig::config::{RigConfig, RigProviderConfig, SecretSource};
use offrig::deploy::cloudflare::bundle::{GATEWAY_BUNDLE_DIGEST, GATEWAY_DOCKERFILE_DIGEST};
use offrig::deploy::cloudflare::oci_mirror::{OciMirror, ReqwestOciMirror};
use offrig::deploy::cloudflare::probe::{
    GatewayProbeOutcome, GatewayProber, PendingTokenResolution, ReqwestGatewayProber,
    classify_pending_token_probes,
};
use offrig::deploy::cloudflare::wrangler::{
    ProcessWranglerRunner, RegistryCredentials, WorkerCollisionStatus, WranglerContainerApp,
    WranglerDeployOutput, WranglerInvocation, WranglerRunner,
};
use offrig::deploy::cloudflare::{CloudflareDeployTimings, CloudflareGatewayDeployer};
use offrig::deploy::fake::{FakeGatewayProber, FakeOciMirror, FakePrompt, FakeWranglerRunner};
use offrig::deploy::{
    ImageSourceKind, MANAGED_GATEWAY_STATE_SCHEMA_VERSION, ManagedGatewayLifecyclePhase,
    ManagedGatewayRecoveryState, ManagedGatewayState, PartialDeployReason,
    diagnose_managed_gateway, inspect_gateway_wal, inspect_managed_gateway_status,
    load_gateway_state, managed_credential_path, pending_credential_path, save_gateway_state,
};
use offrig::progress::NullProgressSink;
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
                    let resp_headers = vec![
                        ("Location", loc.as_str()),
                        ("oci-chunk-min-length", min_str.as_str()),
                    ];
                    write_http_response(&mut stream, 202, &resp_headers, b"").await;
                    return;
                }

                if method == "PATCH" && path.contains("/blobs/uploads/") {
                    let uid = path.rsplit('/').next().unwrap().to_string();
                    // Enforce Cloudflare R2 multipart upload invariants:
                    // every non-final PATCH must equal the established part size `P`
                    // (`min_chunk_bytes <= P`), and the final PATCH must
                    // satisfy `1 <= len <= P` with no further PATCHes after a short final chunk.
                    let range_err = {
                        let mut g = state.lock().unwrap();
                        let len = body.len();
                        let session = g.uploads.entry(uid).or_default();
                        let invalid = len == 0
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
        lifecycle_phase: ManagedGatewayLifecyclePhase::Active,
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
// 13. Explicit WAL recovery classification & dual-token probe resolution
// ---------------------------------------------------------------------------

#[test]
fn gateway_wal_classifies_four_file_states_legacy_json_and_dual_token_probes() {
    let dirs = TestSandboxDirs::new("wal-classify");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "wal");
    let pending_path = pending_credential_path(&dirs.state_dir, "wal");

    // 1. Absent when neither state nor `.token.pending` exists.
    let absent = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(absent.recovery_state(), ManagedGatewayRecoveryState::Absent);

    // 2. Orphaned `.token.pending` without metadata -> PartialDeploy(OrphanedPendingToken).
    fs::create_dir_all(pending_path.parent().unwrap()).unwrap();
    fs::write(&pending_path, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n").unwrap();
    let orphan = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        orphan.recovery_state(),
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::OrphanedPendingToken,
        }
    );
    fs::remove_file(&pending_path).unwrap();

    // 3. Legacy v1 JSON with `"worker_deleted": true` and no `lifecycle_phase` deserializes
    //    into `DestroyPendingContainer` and classifies as `PartialDestroy`.
    let state_path = offrig::deploy::gateway_state_path(&dirs.state_dir, "wal");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    let legacy_json = serde_json::json!({
        "schema_version": MANAGED_GATEWAY_STATE_SCHEMA_VERSION,
        "rig_name": "wal",
        "provider": "cloudflare",
        "account_id": acct,
        "worker_name": "offrig-gw-wal",
        "url": "https://offrig-gw-wal.acct.workers.dev",
        "workers_dev": true,
        "container_app_name": "offrig-gw-wal-sandboxdo",
        "container_app_id": "app-legacy-1",
        "deployed_offrig_version": "0.9.0",
        "gateway_bundle_digest": GATEWAY_BUNDLE_DIGEST,
        "gateway_worker_digest": offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST,
        "gateway_dockerfile_digest": GATEWAY_DOCKERFILE_DIGEST,
        "image_source": "oci_mirror",
        "token_managed": true,
        "managed_token_path": cred_path.to_string_lossy(),
        "worker_deleted": true,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-01T00:00:00Z"
    });
    fs::write(
        &state_path,
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_legacy = load_gateway_state(&dirs.state_dir, "wal").unwrap().unwrap();
    assert_eq!(
        loaded_legacy.lifecycle_phase,
        ManagedGatewayLifecyclePhase::DestroyPendingContainer
    );
    let partial_destroy =
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        partial_destroy.recovery_state(),
        ManagedGatewayRecoveryState::PartialDestroy {
            container_app_id: Some("app-legacy-1".to_string()),
        }
    );

    // 4. Active state without config.toml entry -> PartialDeploy(MissingRigConfig).
    let mut state = loaded_legacy;
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::Active;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    fs::write(&cred_path, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n").unwrap();
    let missing_cfg = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        missing_cfg.recovery_state(),
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::MissingRigConfig,
        }
    );

    // 5. Register rig in config.toml -> Clean!
    let rig = RigConfig {
        name: "wal".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: state.url.clone(),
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
    let clean = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(clean.recovery_state(), ManagedGatewayRecoveryState::Clean);

    // 6. Missing live managed credential -> PartialDeploy(MissingManagedToken).
    fs::remove_file(&cred_path).unwrap();
    let missing_tok = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        missing_tok.recovery_state(),
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::MissingManagedToken,
        }
    );
    fs::write(&cred_path, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n").unwrap();

    // 7. TlsPendingProvisioned phase -> TlsPendingProvisioned { domain }.
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::TlsPendingProvisioned;
    state.custom_domain = Some("gw.example.com".to_string());
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let tls_pending = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        tls_pending.recovery_state(),
        ManagedGatewayRecoveryState::TlsPendingProvisioned {
            domain: Some("gw.example.com".to_string()),
        }
    );

    // 8. Deploying phase -> PartialDeploy(InterruptedDeploy).
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::Deploying;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let interrupted_deploy =
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        interrupted_deploy.recovery_state(),
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::InterruptedDeploy,
        }
    );

    // 9. RotatingToken without pending file -> PendingTokenRotation { has_pending_file: false }.
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::RotatingToken;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    let rot_no_file = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        rot_no_file.recovery_state(),
        ManagedGatewayRecoveryState::PendingTokenRotation {
            has_pending_file: false,
        }
    );

    // 10. Legacy `.token.pending` present on Active state -> PendingTokenRotation { has_pending_file: true }.
    state.lifecycle_phase = ManagedGatewayLifecyclePhase::Active;
    save_gateway_state(&dirs.state_dir, &state).unwrap();
    fs::write(&pending_path, "cccccccccccccccccccccccccccccccc\n").unwrap();
    let rot_pending = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "wal").unwrap();
    assert_eq!(
        rot_pending.recovery_state(),
        ManagedGatewayRecoveryState::PendingTokenRotation {
            has_pending_file: true,
        }
    );

    // 11. Dual-token probe classification.
    let ready = GatewayProbeOutcome::Ready {
        gateway_version: Some("1".to_string()),
        image_digest: None,
    };
    assert_eq!(
        classify_pending_token_probes(&ready, &GatewayProbeOutcome::Unauthorized),
        PendingTokenResolution::PromotePending
    );
    assert_eq!(
        classify_pending_token_probes(&GatewayProbeOutcome::Unauthorized, &ready),
        PendingTokenResolution::DiscardStalePending
    );
    assert!(matches!(
        classify_pending_token_probes(
            &GatewayProbeOutcome::NetworkOrTls("tls reset".into()),
            &ready,
        ),
        PendingTokenResolution::Ambiguous { .. }
    ));
    assert!(matches!(
        classify_pending_token_probes(&ready, &ready),
        PendingTokenResolution::Ambiguous { .. }
    ));
}

// ---------------------------------------------------------------------------
// 15. Interrupted deploy WAL checkpoint, diagnostics, & clean resume
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interrupted_deploy_checkpoints_wal_blocks_upgrade_rotate_and_resumes_cleanly() {
    let dirs = TestSandboxDirs::new("deploy-interrupted");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wrangler.state.lock().unwrap();
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-int".to_string()),
            version_id: Some("ver-int-1".to_string()),
            targets: vec!["https://offrig-gw-int.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-int-1".to_string(),
                name: "offrig-gw-int-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }

    // First deploy fails during readiness polling -> checkpoints `Deploying` WAL + keeps `.pending`.
    let fail_prober = FakeGatewayProber::default();
    fail_prober
        .outcomes
        .lock()
        .unwrap()
        .push_back(GatewayProbeOutcome::Unauthorized);
    let deployer_fail = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        fail_prober,
        FakePrompt::default(),
        CloudflareDeployTimings {
            deploy_ready_timeout: Duration::from_millis(20),
            ..fast_timings()
        },
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let deploy_cmd = RigCommand::Deploy {
        name: "int".to_string(),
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
        build_local: false,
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
        &deployer_fail,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 125);
    assert!(
        err.to_string()
            .contains("offrig rig deploy int --provider cloudflare")
    );
    assert!(pending_credential_path(&dirs.state_dir, "int").exists());
    assert!(!managed_credential_path(&dirs.state_dir, "int").exists());
    assert!(!dirs.config_path.exists());

    let wal_mid = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "int").unwrap();
    assert_eq!(
        wal_mid.recovery_state(),
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::InterruptedDeploy,
        }
    );
    assert_eq!(
        inspect_managed_gateway_status(&dirs.state_dir, "int")
            .unwrap()
            .recovery_state,
        ManagedGatewayRecoveryState::PartialDeploy {
            reason: PartialDeployReason::InterruptedDeploy,
        }
    );

    let dummy_rig = RigConfig {
        name: "int".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-int.acct.workers.dev".to_string(),
            token: None,
            cf_access_client_id: None,
            cf_access_client_secret: None,
            default_disk_mib: None,
        },
        allow_host_docker: false,
        idle_minutes: None,
        hold_cap_minutes: None,
    };
    let doc_fail = diagnose_managed_gateway(&dirs.state_dir, &dummy_rig, None).unwrap();
    assert_eq!(doc_fail.status, DoctorCheckStatus::Fail);
    assert!(
        doc_fail
            .hint
            .unwrap()
            .contains("offrig rig deploy int --provider cloudflare")
    );

    // Real `rig doctor int --json` and `rig status int --json` surface unconfigured `InterruptedDeploy`
    // directly (even though `[rigs.int]` is NOT in `config.toml` yet!).
    let env_local = offrig::provider::ProviderRuntimeEnv::with_docker_host(None);
    let doc_cli = run_rig_with_state_dir(
        &RigCommand::Doctor {
            name: Some("int".to_string()),
            json: true,
        },
        &dirs.config_path,
        &env_local,
        "ssh",
        false,
        Some(&dirs.state_dir),
    )
    .await
    .unwrap();
    assert_eq!(doc_cli.exit_code, 125);
    let doc_json: serde_json::Value = serde_json::from_str(&doc_cli.output).unwrap();
    let gw_check = doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "managed_gateway")
        .unwrap();
    assert_eq!(gw_check["status"], "fail");
    assert!(
        gw_check["hint"]
            .as_str()
            .unwrap()
            .contains("offrig rig deploy int --provider cloudflare")
    );

    let status_cli = run_rig_with_state_dir(
        &RigCommand::Status {
            name: Some("int".to_string()),
            all: false,
            json: true,
        },
        &dirs.config_path,
        &env_local,
        "ssh",
        false,
        Some(&dirs.state_dir),
    )
    .await
    .unwrap();
    assert_eq!(status_cli.exit_code, 125);
    let status_json: serde_json::Value = serde_json::from_str(&status_cli.output).unwrap();
    assert_eq!(
        status_json["rigs"][0]["managed_gateway"]["recovery_state"]["kind"],
        "partial_deploy"
    );
    assert_eq!(
        status_json["rigs"][0]["managed_gateway"]["recovery_state"]["reason"],
        "interrupted_deploy"
    );

    // `upgrade` and `rotate-token` both refuse with deterministic partial-deploy guidance.
    let err_up = run_rig_lifecycle_with_deployer(
        &RigCommand::Upgrade {
            name: "int".to_string(),
            base_image: None,
            build_local: false,
            force: false,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_fail,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_up.to_string().contains("partial deploy"));

    let err_rot = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "int".to_string(),
            token_env: None,
            token_file: None,
            no_wait: true,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_fail,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_rot.to_string().contains("partial deploy"));

    // Resume `rig deploy` once Gateway becomes ready -> zero new `wrangler deploy` calls!
    let deployer_resume = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));
    let ok = run_rig_lifecycle_with_deployer(
        &deploy_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_resume,
        &mut sink,
    )
    .await
    .unwrap();
    assert_eq!(ok.exit_code, 0);
    assert_eq!(wrangler.state.lock().unwrap().deploy_calls.len(), 1);
    assert!(!pending_credential_path(&dirs.state_dir, "int").exists());
    assert!(managed_credential_path(&dirs.state_dir, "int").exists());
    assert!(dirs.config_path.exists());
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "int")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Clean
    );
}

// ---------------------------------------------------------------------------
// 16. Interrupted token-rotation recovery: discard stale pending, ambiguous fail-closed, & promote
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn interrupted_token_rotation_covers_discard_stale_ambiguous_and_promote_paths() {
    let dirs = TestSandboxDirs::new("rot-wal-paths");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "rot2");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    let initial_tok = "1111111111111111111111111111111111111111111111111111111111111111";
    fs::write(&cred_path, format!("{initial_tok}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let rig = RigConfig {
        name: "rot2".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-rot2.acct.workers.dev".to_string(),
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
        rig_name: "rot2".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-rot2".to_string(),
        url: "https://offrig-gw-rot2.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-rot2-sandboxdo".to_string(),
        container_app_id: Some("app-rot2".to_string()),
        deployed_offrig_version: "0.9.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        lifecycle_phase: ManagedGatewayLifecyclePhase::Active,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    // (a) `secret_put` fails -> WAL checkpoints `RotatingToken` + keeps `.token.pending`.
    let fail_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    fail_wrangler.state.lock().unwrap().secret_put_error = Some("transient API 503".into());
    let fail_deployer = CloudflareGatewayDeployer::with_components(
        fail_wrangler,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    );
    let rotate_cmd = RigCommand::RotateToken {
        name: "rot2".to_string(),
        token_env: None,
        token_file: None,
        no_wait: true,
        non_interactive: true,
        json: true,
    };
    let mut sink = NullProgressSink;
    let err_put = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &fail_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_put.exit_code(), 125);
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "rot2")
            .unwrap()
            .unwrap()
            .lifecycle_phase,
        ManagedGatewayLifecyclePhase::RotatingToken
    );
    let pending_path = pending_credential_path(&dirs.state_dir, "rot2");
    assert!(pending_path.exists());
    let stale_pending_tok = fs::read_to_string(&pending_path)
        .unwrap()
        .trim()
        .to_string();

    // Diagnostics & `rig upgrade` both report the pending rotation cleanly.
    let doc_warn = diagnose_managed_gateway(&dirs.state_dir, &rig, None).unwrap();
    assert_eq!(doc_warn.status, DoctorCheckStatus::Warn);
    assert!(
        doc_warn
            .hint
            .unwrap()
            .contains("offrig rig rotate-token rot2")
    );
    let err_up = run_rig_lifecycle_with_deployer(
        &RigCommand::Upgrade {
            name: "rot2".to_string(),
            base_image: None,
            build_local: false,
            force: true,
            non_interactive: true,
            json: true,
        },
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &fail_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_up.to_string().contains("offrig rig rotate-token rot2"));

    // (b) Ambiguous dual-token probe (network/TLS outage) fails closed & preserves `.pending`.
    let ambig_prober = FakeGatewayProber::default();
    ambig_prober
        .outcomes
        .lock()
        .unwrap()
        .push_back(GatewayProbeOutcome::NetworkOrTls("connection reset".into()));
    let ambig_deployer = CloudflareGatewayDeployer::with_components(
        FakeWranglerRunner::authenticated(acct, "Main"),
        FakeOciMirror::default(),
        ambig_prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let err_ambig = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &ambig_deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_ambig.exit_code(), 125);
    assert!(err_ambig.to_string().contains("ambiguous"));
    assert!(pending_path.exists());

    // (c) Discard path: live token still active (`200`), stale `.pending` rejected (`401`) ->
    //     discards stale `.pending`, issues fresh `secret_put`, promotes new token, commits `Active`!
    let discard_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let discard_prober = FakeGatewayProber::default();
    let live_expected = initial_tok.to_string();
    *discard_prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == live_expected {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
        }
    }));
    let discard_deployer = CloudflareGatewayDeployer::with_components(
        discard_wrangler.clone(),
        FakeOciMirror::default(),
        discard_prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let discard_out = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &discard_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let discard_json: serde_json::Value = serde_json::from_str(&discard_out.output).unwrap();
    assert_eq!(discard_json["recovered_pending"], false);
    assert_eq!(discard_wrangler.state.lock().unwrap().secret_puts.len(), 1);
    assert!(!pending_path.exists());
    let rotated_tok = fs::read_to_string(&cred_path).unwrap().trim().to_string();
    assert_ne!(rotated_tok, initial_tok);
    assert_ne!(rotated_tok, stale_pending_tok);
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "rot2")
            .unwrap()
            .unwrap()
            .lifecycle_phase,
        ManagedGatewayLifecyclePhase::Active
    );

    // (d) Promote path from explicit `RotatingToken` WAL checkpoint:
    //     pending token active (`200`), live rejected (`401`) -> promotes with 0 `secret_put` calls!
    let promoted_tok = "9999999999999999999999999999999999999999999999999999999999999999";
    fs::write(&pending_path, format!("{promoted_tok}\n")).unwrap();
    let mut mid_state = load_gateway_state(&dirs.state_dir, "rot2")
        .unwrap()
        .unwrap();
    mid_state.lifecycle_phase = ManagedGatewayLifecyclePhase::RotatingToken;
    save_gateway_state(&dirs.state_dir, &mid_state).unwrap();

    let promote_wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let promote_prober = FakeGatewayProber::default();
    let expected_promote = promoted_tok.to_string();
    *promote_prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == expected_promote {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
        }
    }));
    let promote_deployer = CloudflareGatewayDeployer::with_components(
        promote_wrangler.clone(),
        FakeOciMirror::default(),
        promote_prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let promote_out = run_rig_lifecycle_with_deployer(
        &rotate_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &promote_deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let promote_json: serde_json::Value = serde_json::from_str(&promote_out.output).unwrap();
    assert_eq!(promote_json["recovered_pending"], true);
    assert!(
        promote_wrangler
            .state
            .lock()
            .unwrap()
            .secret_puts
            .is_empty()
    );
    assert!(!pending_path.exists());
    assert_eq!(fs::read_to_string(&cred_path).unwrap().trim(), promoted_tok);
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "rot2")
            .unwrap()
            .unwrap()
            .lifecycle_phase,
        ManagedGatewayLifecyclePhase::Active
    );
}

// ---------------------------------------------------------------------------
// 17. Resumed two-phase destroy: blocks deploy/upgrade/rotate-token, skips Guard 4 & Phase 1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn partial_destroy_wal_blocks_other_lifecycle_verbs_and_resumes_phase2_without_force() {
    let dirs = TestSandboxDirs::new("destroy-wal");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "half");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    fs::write(
        &cred_path,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n",
    )
    .unwrap();

    let rig = RigConfig {
        name: "half".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://offrig-gw-half.acct.workers.dev".to_string(),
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
        rig_name: "half".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-half".to_string(),
        url: "https://offrig-gw-half.acct.workers.dev".to_string(),
        workers_dev: true,
        custom_domain: None,
        route: None,
        container_app_name: "offrig-gw-half-sandboxdo".to_string(),
        container_app_id: Some("app-half-1".to_string()),
        deployed_offrig_version: "0.9.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        lifecycle_phase: ManagedGatewayLifecyclePhase::Active,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wrangler.state.lock().unwrap();
        st.containers_delete_results
            .push_back(Err("503 container API unavailable".into()));
        st.containers_delete_results.push_back(Ok(true));
    }
    let prober = FakeGatewayProber::always_ready(None);
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        prober.clone(),
        FakePrompt::default(),
        fast_timings(),
    );
    let mut sink = NullProgressSink;

    let destroy_cmd = RigCommand::Destroy {
        name: "half".to_string(),
        container_app_id: None,
        yes: true,
        force: false,
        non_interactive: true,
        json: true,
    };

    // First attempt deletes Cloudflare Worker, checkpoints `DestroyPendingContainer`, then fails in Phase 2.
    let err_p2 = run_rig_lifecycle_with_deployer(
        &destroy_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(err_p2.exit_code(), 125);
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "half")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::PartialDestroy {
            container_app_id: Some("app-half-1".to_string()),
        }
    );

    // While in `PartialDestroy`, `deploy` (even `--force`), `upgrade`, and `rotate-token` refuse!
    let err_deploy = run_rig_lifecycle_with_deployer(
        &RigCommand::Deploy {
            name: "half".to_string(),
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
    assert!(
        err_deploy
            .to_string()
            .contains("offrig rig destroy half --yes")
    );

    let err_up = run_rig_lifecycle_with_deployer(
        &RigCommand::Upgrade {
            name: "half".to_string(),
            base_image: None,
            build_local: false,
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
    assert!(err_up.to_string().contains("offrig rig destroy half --yes"));

    let err_rot = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "half".to_string(),
            token_env: None,
            token_file: None,
            no_wait: true,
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
    assert!(
        err_rot
            .to_string()
            .contains("offrig rig destroy half --yes")
    );

    // Even when the deleted Cloudflare Worker is unreachable (list_sandboxes errors), resuming `destroy --yes`
    // WITHOUT `--force` skips Guard 4 & Phase 1 (even if this Rig is `default_rig`!) and finishes Phase 2 + local cleanup cleanly!
    upsert_rig(&dirs.config_path, &rig, true, true).unwrap();
    *prober.sandboxes.lock().unwrap() = Err("404 worker already deleted".into());
    let done = run_rig_lifecycle_with_deployer(
        &destroy_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    let done_json: serde_json::Value = serde_json::from_str(&done.output).unwrap();
    assert_eq!(done_json["worker_deleted"], true);
    assert_eq!(done_json["container_app_deleted"], true);
    assert_eq!(done_json["config_removed"], true);
    assert_eq!(done_json["cleared_default"], true);
    assert_eq!(done_json["credential_removed"], true);
    assert_eq!(done_json["state_removed"], true);
    assert_eq!(wrangler.state.lock().unwrap().delete_worker_calls.len(), 1);
    assert_eq!(
        wrangler.state.lock().unwrap().containers_delete_calls.len(),
        2
    );
    assert!(!cred_path.exists());
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "half")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Absent
    );
}

#[tokio::test]
async fn force_redeploy_post_deploy_failure_does_not_strand_pending_token_or_misclassify_wal() {
    let dirs = TestSandboxDirs::new("force-redeploy-post-deploy-err");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wrangler.state.lock().unwrap();
        // 1. Initial clean deploy succeeds.
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-redeploy".to_string()),
            version_id: Some("ver-1".to_string()),
            targets: vec!["https://offrig-gw-redeploy.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-redeploy-1".to_string(),
                name: "offrig-gw-redeploy-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
        // 2. Force redeploy: `wrangler deploy` succeeds, but omits targets -> `resolve_deployed_url` errors.
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-redeploy".to_string()),
            version_id: Some("ver-2".to_string()),
            targets: Vec::new(),
        }));
        // 3. Subsequent `deploy --force` succeeds (not blocked by PendingTokenRotation).
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-redeploy".to_string()),
            version_id: Some("ver-3".to_string()),
            targets: vec!["https://offrig-gw-redeploy.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-redeploy-1".to_string(),
                name: "offrig-gw-redeploy-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }

    let prober = FakeGatewayProber::default();
    {
        let mut outcomes = prober.outcomes.lock().unwrap();
        outcomes.push_back(GatewayProbeOutcome::Ready {
            gateway_version: Some("1".to_string()),
            image_digest: None,
        });
        outcomes.push_back(GatewayProbeOutcome::Ready {
            gateway_version: Some("1".to_string()),
            image_digest: None,
        });
    }

    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler,
        FakeOciMirror::default(),
        prober,
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let mut sink = NullProgressSink;
    let initial_cmd = RigCommand::Deploy {
        name: "redeploy".to_string(),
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
        build_local: false,
        force: false,
        non_interactive: true,
        json: true,
    };
    run_rig_lifecycle_with_deployer(
        &initial_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();

    let live_path = managed_credential_path(&dirs.state_dir, "redeploy");
    let pending_path = pending_credential_path(&dirs.state_dir, "redeploy");
    let original_token = std::fs::read_to_string(&live_path).unwrap();
    assert!(!pending_path.exists());
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "redeploy")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Clean
    );

    let force_cmd = RigCommand::Deploy {
        name: "redeploy".to_string(),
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
        build_local: false,
        force: true,
        non_interactive: true,
        json: true,
    };
    let err = run_rig_lifecycle_with_deployer(
        &force_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("URL") || err.to_string().contains("target"),
        "expected URL resolution error, got: {err}"
    );

    // Post-deploy failure must not strand `.token.pending` or misclassify the Active gateway.
    assert!(
        !pending_path.exists(),
        ".token.pending must not be stranded after post-deploy failure on Clean gateway"
    );
    assert_eq!(
        std::fs::read_to_string(&live_path).unwrap(),
        original_token,
        "live managed credential must remain intact"
    );
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "redeploy")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Clean
    );

    // Retry with valid target URL succeeds instead of being blocked by PendingTokenRotation.
    run_rig_lifecycle_with_deployer(
        &force_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    assert!(!pending_path.exists());
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "redeploy")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Clean
    );
}

#[tokio::test]
async fn rotate_token_no_wait_with_pending_token_preserves_tls_pending_provisioned() {
    let dirs = TestSandboxDirs::new("rot-tls-pending-no-wait");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let cred_path = managed_credential_path(&dirs.state_dir, "tlsrot");
    let pending_path = pending_credential_path(&dirs.state_dir, "tlsrot");
    fs::create_dir_all(cred_path.parent().unwrap()).unwrap();
    let initial_tok = "1111111111111111111111111111111111111111111111111111111111111111";
    let stale_pending_tok = "2222222222222222222222222222222222222222222222222222222222222222";
    fs::write(&cred_path, format!("{initial_tok}\n")).unwrap();
    fs::write(&pending_path, format!("{stale_pending_tok}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let rig = RigConfig {
        name: "tlsrot".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://gw.example.com".to_string(),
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
        rig_name: "tlsrot".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-tlsrot".to_string(),
        url: "https://gw.example.com".to_string(),
        workers_dev: false,
        custom_domain: Some("gw.example.com".to_string()),
        route: None,
        container_app_name: "offrig-gw-tlsrot-sandboxdo".to_string(),
        container_app_id: Some("app-tlsrot".to_string()),
        deployed_offrig_version: "0.9.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: true,
        managed_token_path: Some(cred_path.to_string_lossy().into_owned()),
        lifecycle_phase: ManagedGatewayLifecyclePhase::TlsPendingProvisioned,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "tlsrot")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::PendingTokenRotation {
            has_pending_file: true
        }
    );

    let prober = FakeGatewayProber::default();
    *prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == initial_tok {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
        }
    }));

    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler,
        FakeOciMirror::default(),
        prober,
        FakePrompt::default(),
        fast_timings(),
    );
    let mut sink = NullProgressSink;
    let out = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "tlsrot".to_string(),
            token_env: None,
            token_file: None,
            no_wait: true,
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
    .unwrap();

    let json: serde_json::Value = serde_json::from_str(&out.output).unwrap();
    assert_eq!(json["converged"], false);
    assert!(!pending_path.exists());
    assert_ne!(fs::read_to_string(&cred_path).unwrap().trim(), initial_tok);
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "tlsrot")
            .unwrap()
            .unwrap()
            .lifecycle_phase,
        ManagedGatewayLifecyclePhase::TlsPendingProvisioned
    );
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "tlsrot")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::TlsPendingProvisioned {
            domain: Some("gw.example.com".to_string())
        }
    );
}

#[tokio::test]
async fn external_token_rotate_token_discard_stale_pending_reports_no_rotation() {
    let dirs = TestSandboxDirs::new("ext-rot-discard-stale");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let ext_token_path = dirs.state_dir.join("external-gateway-token");
    let pending_path = pending_credential_path(&dirs.state_dir, "extrot");
    fs::create_dir_all(pending_path.parent().unwrap()).unwrap();
    let old_tok = "1111111111111111111111111111111111111111111111111111111111111111";
    let stale_pending_tok = "2222222222222222222222222222222222222222222222222222222222222222";
    fs::write(&ext_token_path, format!("{old_tok}\n")).unwrap();
    fs::write(&pending_path, format!("{stale_pending_tok}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_token_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let rig = RigConfig {
        name: "extrot".to_string(),
        provider: RigProviderConfig::Cloudflare {
            url: "https://gw.example.com".to_string(),
            token: Some(SecretSource::File {
                path: ext_token_path.to_string_lossy().into_owned(),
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
        rig_name: "extrot".to_string(),
        provider: "cloudflare".to_string(),
        account_id: acct.to_string(),
        account_name: None,
        worker_name: "offrig-gw-extrot".to_string(),
        url: "https://gw.example.com".to_string(),
        workers_dev: false,
        custom_domain: Some("gw.example.com".to_string()),
        route: None,
        container_app_name: "offrig-gw-extrot-sandboxdo".to_string(),
        container_app_id: Some("app-extrot".to_string()),
        deployed_offrig_version: "0.9.0".to_string(),
        worker_version_id: Some("v1".to_string()),
        gateway_bundle_digest: GATEWAY_BUNDLE_DIGEST.to_string(),
        gateway_worker_digest: offrig::deploy::cloudflare::bundle::GATEWAY_WORKER_DIGEST
            .to_string(),
        gateway_dockerfile_digest: GATEWAY_DOCKERFILE_DIGEST.to_string(),
        image_ref: None,
        image_source: ImageSourceKind::OciMirror,
        token_managed: false,
        managed_token_path: None,
        lifecycle_phase: ManagedGatewayLifecyclePhase::RotatingToken,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    };
    save_gateway_state(&dirs.state_dir, &state).unwrap();

    let prober = FakeGatewayProber::default();
    *prober.hook.lock().unwrap() = Some(Box::new(move |_url, tok| {
        if tok == old_tok {
            GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            }
        } else {
            GatewayProbeOutcome::Unauthorized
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

    let mut sink = NullProgressSink;
    let json_out = run_rig_lifecycle_with_deployer(
        &RigCommand::RotateToken {
            name: "extrot".to_string(),
            token_env: None,
            token_file: None,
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
    .unwrap();
    assert_eq!(json_out.exit_code, 0);
    assert!(!pending_path.exists());
    assert_eq!(fs::read_to_string(&ext_token_path).unwrap().trim(), old_tok);
    assert!(wrangler.state.lock().unwrap().secret_puts.is_empty());
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "extrot")
            .unwrap()
            .unwrap()
            .lifecycle_phase,
        ManagedGatewayLifecyclePhase::Active
    );

    let json: serde_json::Value = serde_json::from_str(&json_out.output).unwrap();
    assert_eq!(json["rotated"], false);
    assert_eq!(json["recovered_pending"], true);
    assert_eq!(json["converged"], false);
    assert_eq!(json["convergence_ms"], 0);
    let warnings = json["warnings"]
        .as_array()
        .expect("expected warnings array in JSON output");
    assert!(!warnings.is_empty());
    assert!(!json_out.output.contains(old_tok));
    assert!(!json_out.output.contains(stale_pending_tok));
}

// ---------------------------------------------------------------------------
// 14. Deploy WAL hardening (#221: P1-37, P1-38, P1-39)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SequencedWranglerRunner {
    inner: FakeWranglerRunner,
    collision_queue: Arc<Mutex<std::collections::VecDeque<Result<WorkerCollisionStatus, String>>>>,
    deploy_interrupted: Arc<Mutex<std::collections::VecDeque<bool>>>,
}

impl SequencedWranglerRunner {
    fn new(inner: FakeWranglerRunner) -> Self {
        Self {
            inner,
            collision_queue: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            deploy_interrupted: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        }
    }
}

#[async_trait::async_trait]
impl WranglerRunner for SequencedWranglerRunner {
    async fn check_version(&self) -> Result<String, offrig::error::OffrigError> {
        self.inner.check_version().await
    }

    async fn whoami(
        &self,
    ) -> Result<offrig::deploy::cloudflare::wrangler::WranglerWhoami, offrig::error::OffrigError>
    {
        self.inner.whoami().await
    }

    async fn login(&self) -> Result<(), offrig::error::OffrigError> {
        self.inner.login().await
    }

    async fn check_worker_exists(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<WorkerCollisionStatus, offrig::error::OffrigError> {
        if let Some(next) = self.collision_queue.lock().unwrap().pop_front() {
            return next.map_err(offrig::error::OffrigError::Config);
        }
        self.inner
            .check_worker_exists(account_id, worker_name)
            .await
    }

    async fn deploy(
        &self,
        account_id: &str,
        config_path: &std::path::Path,
        secrets_file: Option<&std::path::Path>,
        output_ndjson_path: &std::path::Path,
    ) -> Result<WranglerDeployOutput, offrig::error::OffrigError> {
        if self
            .deploy_interrupted
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(false)
        {
            return Err(offrig::error::OffrigError::Interrupted {
                signal: "SIGINT",
                exit_code: 130,
            });
        }
        self.inner
            .deploy(account_id, config_path, secrets_file, output_ndjson_path)
            .await
    }

    async fn secret_put(
        &self,
        account_id: &str,
        worker_name: &str,
        secret_name: &str,
        secret_value: &SecretValue,
    ) -> Result<(), offrig::error::OffrigError> {
        self.inner
            .secret_put(account_id, worker_name, secret_name, secret_value)
            .await
    }

    async fn containers_list(
        &self,
        account_id: &str,
    ) -> Result<Vec<WranglerContainerApp>, offrig::error::OffrigError> {
        self.inner.containers_list(account_id).await
    }

    async fn containers_delete(
        &self,
        account_id: &str,
        app_id: &str,
    ) -> Result<bool, offrig::error::OffrigError> {
        self.inner.containers_delete(account_id, app_id).await
    }

    async fn delete_worker(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<bool, offrig::error::OffrigError> {
        self.inner.delete_worker(account_id, worker_name).await
    }

    async fn registry_credentials(
        &self,
        account_id: &str,
        domain: &str,
        expiration_minutes: u32,
    ) -> Result<RegistryCredentials, offrig::error::OffrigError> {
        self.inner
            .registry_credentials(account_id, domain, expiration_minutes)
            .await
    }
}

fn base_deploy_cmd(name: &str, force: bool) -> RigCommand {
    RigCommand::Deploy {
        name: name.to_string(),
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
        build_local: false,
        force,
        non_interactive: true,
        json: true,
    }
}

#[tokio::test]
async fn p1_37_pre_deploy_wal_retention_cleanup_and_empty_url_resume_and_destroy() {
    let dirs = TestSandboxDirs::new("p1-37-wal");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // A. Fresh deploy fails in `wrangler deploy` and post-deploy check confirms Absent -> cleans up WAL & `.token.pending`.
    let inner_a = FakeWranglerRunner::authenticated(acct, "Main");
    inner_a
        .state
        .lock()
        .unwrap()
        .deploy_results
        .push_back(Err("simulated deploy failure before upload".to_string()));
    let wr_a = SequencedWranglerRunner::new(inner_a);
    {
        let mut q = wr_a.collision_queue.lock().unwrap();
        q.push_back(Ok(WorkerCollisionStatus::Absent)); // pre-deploy check
        q.push_back(Ok(WorkerCollisionStatus::Absent)); // post-failure probe
    }
    let deployer_a = CloudflareGatewayDeployer::with_components(
        wr_a,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));
    let mut sink = NullProgressSink;
    assert!(
        run_rig_lifecycle_with_deployer(
            &base_deploy_cmd("cleanfail", false),
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_a,
            &mut sink,
        )
        .await
        .is_err()
    );
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "cleanfail")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Absent
    );
    assert!(!pending_credential_path(&dirs.state_dir, "cleanfail").exists());

    // B. Fresh deploy fails AFTER Worker is created (post-failure check returns Exists) ->
    //    preserves `Deploying` WAL (empty URL) AND `.token.pending`; subsequent `deploy` (no --force)
    //    reuses `.token.pending` and recovers cleanly without hitting collision!
    let inner_b = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = inner_b.state.lock().unwrap();
        st.deploy_results
            .push_back(Err("wrangler crashed after uploading worker".to_string()));
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-resume".to_string()),
            version_id: Some("ver-resume".to_string()),
            targets: vec!["https://offrig-gw-resume.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-resume-1".to_string(),
                name: "offrig-gw-resume-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }
    let wr_b = SequencedWranglerRunner::new(inner_b.clone());
    {
        let mut q = wr_b.collision_queue.lock().unwrap();
        q.push_back(Ok(WorkerCollisionStatus::Absent)); // 1st deploy pre-check
        q.push_back(Ok(WorkerCollisionStatus::Exists)); // 1st deploy post-failure probe
        q.push_back(Ok(WorkerCollisionStatus::Exists)); // 2nd deploy resume pre-check (must be allowed without --force!)
    }
    let deployer_b = CloudflareGatewayDeployer::with_components(
        wr_b,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    assert!(
        run_rig_lifecycle_with_deployer(
            &base_deploy_cmd("resume", false),
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_b,
            &mut sink,
        )
        .await
        .is_err()
    );
    let mid_state = load_gateway_state(&dirs.state_dir, "resume")
        .unwrap()
        .expect("pre-deploy Deploying WAL must be preserved when Worker exists");
    assert_eq!(
        mid_state.lifecycle_phase,
        ManagedGatewayLifecyclePhase::Deploying
    );
    assert!(mid_state.url.is_empty());
    let saved_pending =
        fs::read_to_string(pending_credential_path(&dirs.state_dir, "resume")).unwrap();
    assert!(!saved_pending.trim().is_empty());

    // Resume without `--force` succeeds and promotes the exact same pending token.
    run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("resume", false),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_b,
        &mut sink,
    )
    .await
    .unwrap();
    assert!(!pending_credential_path(&dirs.state_dir, "resume").exists());
    assert_eq!(
        fs::read_to_string(managed_credential_path(&dirs.state_dir, "resume")).unwrap(),
        saved_pending
    );
    assert_eq!(
        inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "resume")
            .unwrap()
            .recovery_state(),
        ManagedGatewayRecoveryState::Clean
    );

    // C. External-token deploy whose post-failure probe errors preserves `Deploying` WAL,
    //    and `destroy --yes` (non-force) fails closed when Worker Exists, or skips delete_worker
    //    and cleans up local WAL when Worker is Absent.
    let ext_tok_path = dirs.root.join("ext.token");
    fs::write(
        &ext_tok_path,
        "external-token-value-123456789012345678901234567890\n",
    )
    .unwrap();
    let inner_c = FakeWranglerRunner::authenticated(acct, "Main");
    inner_c
        .state
        .lock()
        .unwrap()
        .deploy_results
        .push_back(Err("network timeout".to_string()));
    inner_c
        .state
        .lock()
        .unwrap()
        .containers_list_results
        .push_back(Ok(Vec::new()));
    let wr_c = SequencedWranglerRunner::new(inner_c.clone());
    {
        let mut q = wr_c.collision_queue.lock().unwrap();
        q.push_back(Ok(WorkerCollisionStatus::Absent)); // pre-deploy
        q.push_back(Err("cloudflare API unreachable".to_string())); // post-failure probe
        q.push_back(Ok(WorkerCollisionStatus::Exists)); // destroy Guard 4 (non-force -> refuse)
        q.push_back(Ok(WorkerCollisionStatus::Absent)); // destroy Guard 4 (Absent -> clean local WAL)
    }
    let deployer_c = CloudflareGatewayDeployer::with_components(
        wr_c,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let mut ext_cmd = base_deploy_cmd("extfail", false);
    if let RigCommand::Deploy {
        ref mut token_file, ..
    } = ext_cmd
    {
        *token_file = Some(ext_tok_path.to_string_lossy().into_owned());
    }
    assert!(
        run_rig_lifecycle_with_deployer(
            &ext_cmd,
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_c,
            &mut sink,
        )
        .await
        .is_err()
    );
    let ext_state = load_gateway_state(&dirs.state_dir, "extfail")
        .unwrap()
        .expect("external-token Deploying WAL must be preserved when absence probe errors");
    assert_eq!(
        ext_state.lifecycle_phase,
        ManagedGatewayLifecyclePhase::Deploying
    );
    assert!(ext_state.url.is_empty());
    assert!(!ext_state.token_managed);

    let destroy_non_force = RigCommand::Destroy {
        name: "extfail".to_string(),
        yes: true,
        force: false,
        container_app_id: None,
        non_interactive: true,
        json: true,
    };
    let err_exists = run_rig_lifecycle_with_deployer(
        &destroy_non_force,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_c,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(
        err_exists.to_string().contains("--yes --force"),
        "err={err_exists}"
    );

    let destroy_ok = run_rig_lifecycle_with_deployer(
        &destroy_non_force,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_c,
        &mut sink,
    )
    .await
    .unwrap();
    let destroy_json: serde_json::Value = serde_json::from_str(&destroy_ok.output).unwrap();
    assert_eq!(destroy_json["worker_deleted"], false);
    assert_eq!(destroy_json["state_removed"], true);
    assert!(inner_c.state.lock().unwrap().delete_worker_calls.is_empty());

    // D. Signal interruption (`OffrigError::Interrupted`) preserves `Deploying` WAL & `.token.pending`
    //    without rolling back even if remote Worker is absent.
    let inner_d = FakeWranglerRunner::authenticated(acct, "Main");
    let wr_d = SequencedWranglerRunner::new(inner_d);
    wr_d.collision_queue
        .lock()
        .unwrap()
        .push_back(Ok(WorkerCollisionStatus::Absent));
    wr_d.deploy_interrupted.lock().unwrap().push_back(true);
    let deployer_d = CloudflareGatewayDeployer::with_components(
        wr_d,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));
    let int_err = run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("sigint", false),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_d,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert_eq!(int_err.exit_code(), 130);
    assert!(
        load_gateway_state(&dirs.state_dir, "sigint")
            .unwrap()
            .is_some()
    );
    assert!(pending_credential_path(&dirs.state_dir, "sigint").exists());

    // E. Custom-domain deploy interrupted during `wrangler deploy` checkpoints `Deploying` with
    //    EMPTY `url` so subsequent `deploy` (no --force) re-runs `wrangler deploy` rather than
    //    skipping directly to readiness/TlsPendingProvisioned for an undeployed Worker.
    let inner_e = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = inner_e.state.lock().unwrap();
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-cdres".to_string()),
            version_id: Some("ver-cd".to_string()),
            targets: vec!["gw.example.com".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-cd-1".to_string(),
                name: "offrig-gw-cdres-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }
    let wr_e = SequencedWranglerRunner::new(inner_e.clone());
    wr_e.collision_queue
        .lock()
        .unwrap()
        .push_back(Ok(WorkerCollisionStatus::Absent));
    wr_e.collision_queue
        .lock()
        .unwrap()
        .push_back(Ok(WorkerCollisionStatus::Absent));
    wr_e.deploy_interrupted.lock().unwrap().push_back(true);
    let deployer_e = CloudflareGatewayDeployer::with_components(
        wr_e,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));
    let mut cd_cmd = base_deploy_cmd("cdres", false);
    if let RigCommand::Deploy {
        ref mut custom_domain,
        ..
    } = cd_cmd
    {
        *custom_domain = Some("gw.example.com".to_string());
    }
    assert_eq!(
        run_rig_lifecycle_with_deployer(
            &cd_cmd,
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_e,
            &mut sink,
        )
        .await
        .unwrap_err()
        .exit_code(),
        130
    );
    let cd_mid = load_gateway_state(&dirs.state_dir, "cdres")
        .unwrap()
        .expect("custom-domain pre-deploy WAL must persist");
    assert_eq!(
        cd_mid.lifecycle_phase,
        ManagedGatewayLifecyclePhase::Deploying
    );
    assert!(
        cd_mid.url.is_empty(),
        "pre-deploy WAL url must be empty until wrangler deploy succeeds, got {:?}",
        cd_mid.url
    );
    assert_eq!(cd_mid.custom_domain.as_deref(), Some("gw.example.com"));

    // Resuming without `--force` or `--custom-domain` re-runs `wrangler deploy` and preserves custom_domain!
    run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("cdres", false),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_e,
        &mut sink,
    )
    .await
    .unwrap();
    let cd_calls = inner_e.state.lock().unwrap().deploy_calls.clone();
    assert_eq!(
        cd_calls.len(),
        1,
        "resume must invoke wrangler deploy when pre-deploy WAL had empty url"
    );
    assert!(cd_calls[0].wrangler_jsonc.contains("gw.example.com"));
    assert_eq!(
        load_gateway_state(&dirs.state_dir, "cdres")
            .unwrap()
            .unwrap()
            .url,
        "https://gw.example.com"
    );
}

#[tokio::test]
async fn p1_38_deploy_force_preserves_saved_account_and_worker_name_and_rejects_mismatches() {
    let dirs = TestSandboxDirs::new("p1-38-mismatch");
    let acct_a = "4a76f86b5f2f8ed38206c6813459df1d";
    let acct_b = "99999999999999999999999999999999";
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let wrangler = FakeWranglerRunner::authenticated(acct_a, "Primary");
    {
        let mut st = wrangler.state.lock().unwrap();
        st.whoami_queue.front_mut().unwrap().accounts.push(
            offrig::deploy::cloudflare::wrangler::WranglerAccount {
                id: acct_b.to_string(),
                name: "Secondary".to_string(),
            },
        );
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("custom-gw-worker".to_string()),
            version_id: Some("ver-1".to_string()),
            targets: vec!["https://custom-gw-worker.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-custom-1".to_string(),
                name: "custom-gw-worker-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("custom-gw-worker".to_string()),
            version_id: Some("ver-2".to_string()),
            targets: vec!["https://custom-gw-worker.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-custom-1".to_string(),
                name: "custom-gw-worker-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }

    let mut env_a = HashMap::new();
    env_a.insert("CLOUDFLARE_ACCOUNT_ID".to_string(), acct_a.to_string());
    let deployer_init = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()))
    .with_env_overrides(env_a);

    let mut sink = NullProgressSink;
    let mut init_cmd = base_deploy_cmd("pinned", false);
    if let RigCommand::Deploy {
        ref mut worker_name,
        ref mut account_id,
        ..
    } = init_cmd
    {
        *worker_name = Some("custom-gw-worker".to_string());
        *account_id = Some(acct_a.to_string());
    }
    run_rig_lifecycle_with_deployer(
        &init_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_init,
        &mut sink,
    )
    .await
    .unwrap();

    // Even when ambient CLOUDFLARE_ACCOUNT_ID switches to acct_b, `deploy --force` omitting
    // `--account-id` and `--worker-name` inherits saved `acct_a` and `custom-gw-worker`.
    let mut env_b = HashMap::new();
    env_b.insert("CLOUDFLARE_ACCOUNT_ID".to_string(), acct_b.to_string());
    let deployer_redeploy = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()))
    .with_env_overrides(env_b);

    run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("pinned", true),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_redeploy,
        &mut sink,
    )
    .await
    .unwrap();
    let calls = wrangler.state.lock().unwrap().deploy_calls.clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].account_id, acct_a);
    assert!(calls[1].wrangler_jsonc.contains("custom-gw-worker"));

    // Explicit `--account-id` mismatch fails closed even with `--force`.
    let mut bad_acct_cmd = base_deploy_cmd("pinned", true);
    if let RigCommand::Deploy {
        ref mut account_id, ..
    } = bad_acct_cmd
    {
        *account_id = Some(acct_b.to_string());
    }
    let err_acct = run_rig_lifecycle_with_deployer(
        &bad_acct_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_redeploy,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(err_acct.to_string().contains(acct_a), "err={err_acct}");
    assert!(err_acct.to_string().contains(acct_b), "err={err_acct}");
    assert!(
        err_acct
            .to_string()
            .contains("offrig rig destroy pinned --yes"),
        "err={err_acct}"
    );

    // Explicit `--worker-name` mismatch fails closed even with `--force`.
    let mut bad_worker_cmd = base_deploy_cmd("pinned", true);
    if let RigCommand::Deploy {
        ref mut worker_name,
        ..
    } = bad_worker_cmd
    {
        *worker_name = Some("different-worker".to_string());
    }
    let err_worker = run_rig_lifecycle_with_deployer(
        &bad_worker_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_redeploy,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(
        err_worker.to_string().contains("custom-gw-worker"),
        "err={err_worker}"
    );
    assert!(
        err_worker
            .to_string()
            .contains("offrig rig destroy pinned --yes"),
        "err={err_worker}"
    );
    // Neither mismatch triggered an extra wrangler deploy call.
    assert_eq!(wrangler.state.lock().unwrap().deploy_calls.len(), 2);
}

#[tokio::test]
async fn p1_39_orphaned_pending_token_preserves_token_and_supports_force_destroy() {
    let dirs = TestSandboxDirs::new("p1-39-orphan");
    let acct = "4a76f86b5f2f8ed38206c6813459df1d";
    let prebuilt = "ghcr.io/spiritledsoftware/offrig-cloudflare-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. Seed OrphanedPendingToken and verify recovery hint mentions both deploy --force and destroy --yes --force.
    let orphan_tok = "orphan-token-secret-value-0123456789abcdef0123456789abcdef";
    let pending_path = pending_credential_path(&dirs.state_dir, "orphan");
    fs::create_dir_all(pending_path.parent().unwrap()).unwrap();
    fs::write(&pending_path, format!("{orphan_tok}\n")).unwrap();

    let wal = inspect_gateway_wal(&dirs.state_dir, Some(&dirs.config_path), "orphan").unwrap();
    let hint = wal.recovery_hint().expect("hint expected");
    assert!(
        hint.contains("offrig rig deploy orphan --provider cloudflare --force"),
        "hint={hint}"
    );
    assert!(
        hint.contains("offrig rig destroy orphan --yes --force"),
        "hint={hint}"
    );

    // 2. Existing Worker without `--force` fails closed AND preserves `.token.pending`.
    let wrangler = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wrangler.state.lock().unwrap();
        st.collision_status = Some(Ok(WorkerCollisionStatus::Exists));
        st.deploy_results
            .push_back(Err("simulated deploy error".to_string()));
        st.deploy_results.push_back(Ok(WranglerDeployOutput {
            worker_name: Some("offrig-gw-orphan".to_string()),
            version_id: Some("ver-orphan".to_string()),
            targets: vec!["https://offrig-gw-orphan.acct.workers.dev".to_string()],
        }));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-orphan-1".to_string(),
                name: "offrig-gw-orphan-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }
    let deployer = CloudflareGatewayDeployer::with_components(
        wrangler.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    )
    .with_prebuilt_image_ref(Some(prebuilt.to_string()));

    let mut sink = NullProgressSink;
    let err_collision = run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("orphan", false),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap_err();
    assert!(
        err_collision.to_string().contains("--force"),
        "err={err_collision}"
    );
    assert_eq!(
        fs::read_to_string(&pending_path).unwrap().trim(),
        orphan_tok
    );

    // 3. `deploy --force` fails in `wrangler deploy` -> `.token.pending` STILL survives!
    assert!(
        run_rig_lifecycle_with_deployer(
            &base_deploy_cmd("orphan", true),
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer,
            &mut sink,
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read_to_string(&pending_path).unwrap().trim(),
        orphan_tok
    );

    // 4. Subsequent `deploy --force` succeeds reusing and promoting `.token.pending`!
    run_rig_lifecycle_with_deployer(
        &base_deploy_cmd("orphan", true),
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer,
        &mut sink,
    )
    .await
    .unwrap();
    assert!(!pending_path.exists());
    assert_eq!(
        fs::read_to_string(managed_credential_path(&dirs.state_dir, "orphan"))
            .unwrap()
            .trim(),
        orphan_tok
    );

    // 5. OrphanedPendingToken `rig destroy --yes --force` flow:
    let pending_del = pending_credential_path(&dirs.state_dir, "orphandel");
    fs::write(&pending_del, format!("{orphan_tok}\n")).unwrap();
    let wr_del = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wr_del.state.lock().unwrap();
        st.collision_status = Some(Ok(WorkerCollisionStatus::Exists));
        st.containers_list_results
            .push_back(Err("containers API unavailable".to_string()));
        st.containers_list_results
            .push_back(Ok(vec![WranglerContainerApp {
                id: "app-orphandel-1".to_string(),
                name: "offrig-gw-orphandel-sandboxdo".to_string(),
                state: Some("ready".to_string()),
                image: None,
            }]));
    }
    let deployer_del = CloudflareGatewayDeployer::with_components(
        wr_del.clone(),
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    );

    // Without `--force`, destroy fails closed preserving `.token.pending`.
    assert!(
        run_rig_lifecycle_with_deployer(
            &RigCommand::Destroy {
                name: "orphandel".to_string(),
                yes: true,
                force: false,
                container_app_id: None,
                non_interactive: true,
                json: true,
            },
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_del,
            &mut sink,
        )
        .await
        .is_err()
    );
    assert!(pending_del.exists());

    // With `--yes --force`, when Worker exists and `containers_list` fails -> fail closed before deleting Worker!
    let destroy_force_cmd = RigCommand::Destroy {
        name: "orphandel".to_string(),
        yes: true,
        force: true,
        container_app_id: None,
        non_interactive: true,
        json: true,
    };
    assert!(
        run_rig_lifecycle_with_deployer(
            &destroy_force_cmd,
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_del,
            &mut sink,
        )
        .await
        .is_err()
    );
    assert!(wr_del.state.lock().unwrap().delete_worker_calls.is_empty());
    assert!(pending_del.exists());

    // Retry when `containers_list` succeeds -> deletes Worker + Container app, then scrubs `.token.pending`.
    let out = run_rig_lifecycle_with_deployer(
        &destroy_force_cmd,
        &dirs.config_path,
        &dirs.state_dir,
        false,
        &deployer_del,
        &mut sink,
    )
    .await
    .unwrap();
    let json: serde_json::Value = serde_json::from_str(&out.output).unwrap();
    assert_eq!(json["worker_deleted"], true);
    assert_eq!(json["container_app_deleted"], true);
    assert_eq!(json["credential_removed"], true);
    assert_eq!(json["state_removed"], false);
    assert!(!pending_del.exists());
    assert_eq!(wr_del.state.lock().unwrap().delete_worker_calls.len(), 1);
    assert_eq!(
        wr_del.state.lock().unwrap().containers_delete_calls.len(),
        1
    );

    // 6. OrphanedPendingToken `rig destroy --yes --force` when Worker is ALREADY Absent (e.g.
    //    retry after delete_worker succeeded and containers_delete failed) STILL fails closed if
    //    `containers_list` errors, preserving `.token.pending`!
    let pending_absent = pending_credential_path(&dirs.state_dir, "orphanabsent");
    fs::write(&pending_absent, format!("{orphan_tok}\n")).unwrap();
    let wr_absent = FakeWranglerRunner::authenticated(acct, "Main");
    {
        let mut st = wr_absent.state.lock().unwrap();
        st.collision_status = Some(Ok(WorkerCollisionStatus::Absent));
        st.containers_list_results
            .push_back(Err("containers API outage".to_string()));
    }
    let deployer_absent = CloudflareGatewayDeployer::with_components(
        wr_absent,
        FakeOciMirror::default(),
        FakeGatewayProber::always_ready(None),
        FakePrompt::default(),
        fast_timings(),
    );
    assert!(
        run_rig_lifecycle_with_deployer(
            &RigCommand::Destroy {
                name: "orphanabsent".to_string(),
                yes: true,
                force: true,
                container_app_id: None,
                non_interactive: true,
                json: true,
            },
            &dirs.config_path,
            &dirs.state_dir,
            false,
            &deployer_absent,
            &mut sink,
        )
        .await
        .is_err()
    );
    assert!(
        pending_absent.exists(),
        ".token.pending must survive when containers_list fails even if Worker is absent"
    );
}
