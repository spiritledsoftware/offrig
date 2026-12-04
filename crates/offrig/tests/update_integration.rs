//! End-to-end loopback HTTP, Local daemon handshake, skill drift, and passive cache
//! integration tests for `offrig update` (`ADR-0022`).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use offrig::cli::UpdateArgs;
use offrig::daemon::ipc::{
    DAEMON_IPC_VERSION, DaemonHello, DaemonWelcome, read_ipc_control, write_ipc_control,
};
use offrig::daemon::pool::ProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths, ENV_DAEMON_SOCK};
use offrig::provider::sidecar::sha256_hex;
use offrig::provider::{Provider, ProviderRuntimeEnv};
use offrig::update::notify::{
    UPDATE_CHECK_CACHE_FILENAME, read_cache_file, run_refresh_cache_with_source,
};
use offrig::update::source::{
    ENV_UPDATE_MAX_ARCHIVE_BYTES, ENV_UPDATE_MAX_EXTRACTED_BYTES, ENV_UPDATE_TIMEOUT_SECS,
    HttpReleaseSource, UpdateLimits, release_archive_name,
};
use offrig::update::{UpdateRuntime, run_update_with_env};
use offrig_protocol::ProtocolLimits;
use serde_json::Value;
use tar::EntryType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "offrig-update-e2e-{label}-{}-{n}",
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

fn fake_elf(machine: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf
}

fn build_release_archive(tag: &str, target: &str, bin_script: &[u8]) -> Vec<u8> {
    let root = format!("offrig-{tag}-{target}");
    let x86 = fake_elf(62);
    let arm = fake_elf(183);
    let manifest = format!(
        "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
        sha256_hex(&arm),
        sha256_hex(&x86)
    );
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (rel, data) in [
        ("bin/offrig", bin_script),
        ("libexec/offrigd-linux-x86_64", x86.as_slice()),
        ("libexec/offrigd-linux-aarch64", arm.as_slice()),
        ("libexec/offrigd.sha256", manifest.as_bytes()),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(EntryType::Regular);
        hdr.set_mode(0o755);
        hdr.set_size(data.len() as u64);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, format!("{root}/{rel}"), data)
            .unwrap();
    }
    let encoder = builder.into_inner().unwrap();
    encoder.finish().unwrap()
}

fn fake_offrig_script(version: &str, skill_outdated_path: Option<&str>) -> Vec<u8> {
    let skill_json = match skill_outdated_path {
        Some(path) => format!(
            r#"{{"schema_version":1,"name":"offrig","digest":"abc","files":[],"targets":[{{"agent":"agents","path":"{path}","state":"outdated_or_modified"}}]}}"#
        ),
        None => r#"{"schema_version":1,"name":"offrig","digest":"abc","files":[],"targets":[]}"#
            .to_string(),
    };
    format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"offrig {version} (protocol v1)\"\n  exit 0\nfi\nif [ \"$1\" = \"skill\" ] && [ \"$2\" = \"status\" ]; then\n  printf '%s\\n' '{skill_json}'\n  exit 0\nfi\nexit 0\n"
    )
    .into_bytes()
}

#[derive(Clone)]
struct HttpResponse {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            headers: vec![("Content-Length".to_string(), body.len().to_string())],
            body,
        }
    }

    fn redirect(location: impl Into<String>) -> Self {
        Self {
            status: "302 Found",
            headers: vec![
                ("Location".to_string(), location.into()),
                ("Content-Length".to_string(), "0".to_string()),
            ],
            body: Vec::new(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: "404 Not Found",
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        }
    }

    fn server_error() -> Self {
        Self {
            status: "500 Internal Server Error",
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            body: Vec::new(),
        }
    }
}

struct LoopbackServer {
    base_url: String,
    request_count: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl LoopbackServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> HttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let request_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&request_count);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    counter.fetch_add(1, Ordering::Relaxed);

                    let resp = handler(method, path);
                    let mut raw = format!("HTTP/1.1 {}\r\nConnection: close\r\n", resp.status);
                    for (k, v) in &resp.headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    let _ = sock.write_all(raw.as_bytes()).await;
                    if method != "HEAD" && !resp.body.is_empty() {
                        let _ = sock.write_all(&resp.body).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        Self {
            base_url: format!("http://{addr}/releases"),
            request_count,
            _task: task,
        }
    }
}

struct UnusedProviderFactory;

#[async_trait::async_trait]
impl ProviderFactory for UnusedProviderFactory {
    async fn provider_for_rig(
        &self,
        _: &offrig::config::RigConfig,
        _: &ProviderRuntimeEnv,
    ) -> Result<Arc<dyn Provider>, offrig::error::OffrigError> {
        unreachable!("daemon handshake test never invokes ProviderFactory")
    }
    async fn shutdown_all(&self) {}
}

fn setup_standalone_prefix(root: &Path, version: &str) -> (PathBuf, PathBuf) {
    let prefix = root.join("prefix");
    let bin = prefix.join("bin/offrig");
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    fs::write(&bin, fake_offrig_script(version, None)).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    (prefix, bin)
}

#[tokio::test]
async fn end_to_end_update_check_apply_fallback_daemon_stop_and_skill_hint() {
    let tmp = TempDir::new("e2e-full");
    let (prefix, bin) = setup_standalone_prefix(&tmp.0, "0.4.0");
    let cache_dir = tmp.0.join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let home_dir = tmp.0.join("home");
    fs::create_dir_all(&home_dir).unwrap();

    let target = "aarch64-apple-darwin";
    let archive_name = release_archive_name("v0.5.0", target);
    let outdated_skill_path = home_dir.join(".agents/skills/offrig");
    let new_script = fake_offrig_script("0.5.0", Some(&outdated_skill_path.display().to_string()));
    let archive_bytes = Arc::new(build_release_archive("v0.5.0", target, &new_script));
    let archive_sha = sha256_hex(&archive_bytes);
    let sums_body = format!("{archive_sha}  {archive_name}\n").into_bytes();

    // Serve `/releases/latest` -> 302 `/releases/tag/v0.5.0`,
    // return 404 on `.tar.gz.sha256` so strict fallback to `SHA256SUMS` is exercised!
    let archive_for_srv = Arc::clone(&archive_bytes);
    let archive_path = format!("/releases/download/v0.5.0/{archive_name}");
    let sha_path = format!("/releases/download/v0.5.0/{archive_name}.sha256");
    let srv = LoopbackServer::start(move |method, path| match (method, path) {
        ("HEAD", "/releases/latest") => HttpResponse::redirect("/releases/tag/v0.5.0"),
        ("GET", p) if p == sha_path => HttpResponse::not_found(),
        ("GET", "/releases/download/v0.5.0/SHA256SUMS") => HttpResponse::ok(sums_body.clone()),
        ("GET", p) if p == archive_path => HttpResponse::ok((*archive_for_srv).clone()),
        _ => HttpResponse::not_found(),
    })
    .await;

    // Start a real idle Local daemon on a test Unix socket with the OLD digest.
    let sock_dir = common::SocketTempDir::new();
    let sock_path = sock_dir.socket_path("daemon.sock");
    let daemon_cfg = DaemonConfig {
        paths: DaemonPaths::from_socket_path(sock_path.clone()),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(5),
        max_watches: 4,
        build_digest: "old-daemon-digest-040".to_string(),
    };
    let bound = BoundDaemonServer::bind(daemon_cfg.clone(), Arc::new(UnusedProviderFactory))
        .unwrap()
        .expect("bound test daemon");
    let daemon_task = tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let limits = UpdateLimits {
        base_url: srv.base_url.clone(),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    let runtime = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: limits.clone(),
        source: &source,
    };

    let mut env = BTreeMap::new();
    env.insert(
        "OFFRIG_CACHE_DIR".to_string(),
        cache_dir.display().to_string(),
    );
    env.insert("HOME".to_string(), home_dir.display().to_string());
    env.insert(ENV_DAEMON_SOCK.to_string(), sock_path.display().to_string());

    // 1. `--check --json` is read-only, detects update, and updates existing cache file.
    let check_out = run_update_with_env(
        &UpdateArgs {
            check: true,
            version: None,
            force: false,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    assert_eq!(check_out.exit_code, 0);
    let check_json: Value = serde_json::from_str(&check_out.stdout).unwrap();
    assert_eq!(check_json["schema_version"], 1);
    assert_eq!(check_json["status"], "update_available");
    assert_eq!(check_json["update_available"], true);
    assert_eq!(check_json["latest_version"], "0.5.0");
    assert!(
        !prefix.join("libexec").exists(),
        "--check must not create libexec"
    );
    let cached = read_cache_file(&cache_dir.join(UPDATE_CHECK_CACHE_FILENAME)).unwrap();
    assert_eq!(cached.latest_version.as_deref(), Some("0.5.0"));

    // 2. Apply update (`--json`): self-heals missing `libexec/`, verifies SHA256SUMS fallback,
    //    swaps all 4 files, stops idle Local daemon, and reports outdated skill hint!
    let apply_out = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: None,
            force: false,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    assert_eq!(apply_out.exit_code, 0);
    let apply_json: Value = serde_json::from_str(&apply_out.stdout).unwrap();
    assert_eq!(apply_json["status"], "updated");
    assert_eq!(apply_json["target_version"], "0.5.0");
    assert_eq!(apply_json["daemon_action"], "stopped");
    assert_eq!(
        apply_json["outdated_skills"][0],
        outdated_skill_path.display().to_string()
    );
    assert!(prefix.join("libexec/offrigd-linux-x86_64").is_file());
    assert!(prefix.join("libexec/offrigd-linux-aarch64").is_file());
    assert!(prefix.join("libexec/offrigd.sha256").is_file());

    // Confirm the idle Local daemon actually exited cleanly.
    tokio::time::timeout(Duration::from_secs(5), daemon_task)
        .await
        .expect("idle daemon should exit cleanly")
        .unwrap();
}

#[tokio::test]
async fn managed_origin_refuses_offline_while_check_exits_zero() {
    let tmp = TempDir::new("managed-origin");
    let brew_bin = tmp.0.join("opt/homebrew/Cellar/offrig/0.4.0/bin/offrig");
    fs::create_dir_all(brew_bin.parent().unwrap()).unwrap();
    fs::write(&brew_bin, b"bin").unwrap();

    let srv = LoopbackServer::start(|method, path| match (method, path) {
        ("HEAD", "/releases/latest") => HttpResponse::redirect("/releases/tag/v0.5.0"),
        _ => HttpResponse::not_found(),
    })
    .await;

    let limits = UpdateLimits {
        base_url: srv.base_url.clone(),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    let runtime = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &brew_bin,
        target_triple: Ok("aarch64-apple-darwin"),
        euid_is_root: false,
        limits,
        source: &source,
    };

    // Apply (even with --force) refuses offline with exit 125 and zero network calls.
    let refused = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: None,
            force: true,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        |_| None,
    )
    .await
    .unwrap();
    assert_eq!(refused.exit_code, 125);
    assert_eq!(srv.request_count.load(Ordering::Relaxed), 0);
    let json: Value = serde_json::from_str(&refused.stdout).unwrap();
    assert_eq!(json["status"], "refused_managed_install");
    assert_eq!(json["install_origin"], "homebrew");
    assert_eq!(json["remediation_command"], "brew upgrade offrig");
    assert_eq!(json["error"]["code"], "managed_installation");

    // `--check` succeeds with exit 0 and reports remediation command.
    let checked = run_update_with_env(
        &UpdateArgs {
            check: true,
            version: None,
            force: false,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        |_| None,
    )
    .await
    .unwrap();
    assert_eq!(checked.exit_code, 0);
    let check_json: Value = serde_json::from_str(&checked.stdout).unwrap();
    assert_eq!(check_json["status"], "update_available");
    assert_eq!(check_json["remediation_command"], "brew upgrade offrig");
}

#[tokio::test]
async fn semver_ahead_of_latest_refuses_implicit_downgrade_while_explicit_version_and_force_work() {
    let tmp = TempDir::new("semver");
    let (_, bin) = setup_standalone_prefix(&tmp.0, "0.6.0-rc.1");
    let cache = tmp.0.join("cache");
    fs::create_dir_all(&cache).unwrap();

    let target = "x86_64-unknown-linux-musl";
    let archive_050 = Arc::new(build_release_archive(
        "v0.5.0",
        target,
        &fake_offrig_script("0.5.0", None),
    ));
    let sha_050 = format!(
        "{}  {}\n",
        sha256_hex(&archive_050),
        release_archive_name("v0.5.0", target)
    )
    .into_bytes();

    let a_srv = Arc::clone(&archive_050);
    let a_path = format!(
        "/releases/download/v0.5.0/{}",
        release_archive_name("v0.5.0", target)
    );
    let s_path = format!("{a_path}.sha256");
    let srv = LoopbackServer::start(move |method, path| match (method, path) {
        ("HEAD", "/releases/latest") => HttpResponse::redirect("/releases/tag/v0.5.0"),
        ("GET", p) if p == s_path => HttpResponse::ok(sha_050.clone()),
        ("GET", p) if p == a_path => HttpResponse::ok((*a_srv).clone()),
        _ => HttpResponse::not_found(),
    })
    .await;

    let limits = UpdateLimits {
        base_url: srv.base_url.clone(),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    let runtime = UpdateRuntime {
        current_version: "0.6.0-rc.1",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: limits.clone(),
        source: &source,
    };
    let env_fn = |k: &str| match k {
        "OFFRIG_CACHE_DIR" => Some(cache.display().to_string()),
        _ => None,
    };

    // Bare update (even with --force) refuses implicit downgrade (`ahead_of_latest`, exit 0).
    let ahead = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: None,
            force: true,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        env_fn,
    )
    .await
    .unwrap();
    assert_eq!(ahead.exit_code, 0);
    let ahead_json: Value = serde_json::from_str(&ahead.stdout).unwrap();
    assert_eq!(ahead_json["status"], "ahead_of_latest");
    assert_eq!(ahead_json["update_available"], false);

    // Explicit `--version 0.5.0` downgrades without `--force`.
    let down = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: Some("0.5.0".to_string()),
            force: false,
            json: true,
            refresh_cache: false,
        },
        &runtime,
        env_fn,
    )
    .await
    .unwrap();
    assert_eq!(down.exit_code, 0);
    let down_json: Value = serde_json::from_str(&down.stdout).unwrap();
    assert_eq!(down_json["status"], "updated");
    assert_eq!(down_json["target_version"], "0.5.0");

    // Reinstall same version with `--force` -> `status: "reinstalled"`.
    let runtime_same = UpdateRuntime {
        current_version: "0.5.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits,
        source: &source,
    };
    let same = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: None,
            force: true,
            json: true,
            refresh_cache: false,
        },
        &runtime_same,
        env_fn,
    )
    .await
    .unwrap();
    assert_eq!(same.exit_code, 0);
    let same_json: Value = serde_json::from_str(&same.stdout).unwrap();
    assert_eq!(same_json["status"], "reinstalled");
}

#[tokio::test]
async fn rejects_no_stable_release_sha_mismatch_oversized_archive_and_non_404_checksum() {
    let tmp = TempDir::new("failures");
    let (_, bin) = setup_standalone_prefix(&tmp.0, "0.4.0");
    let cache = tmp.0.join("cache");
    let target = "x86_64-unknown-linux-musl";

    // 1. `/releases/latest` -> `/releases` (GitHub behavior when no stable release exists).
    let srv_no_stable = LoopbackServer::start(|_, _| HttpResponse::redirect("/releases")).await;
    let lim = UpdateLimits {
        base_url: srv_no_stable.base_url.clone(),
        ..UpdateLimits::default()
    };
    let src = HttpReleaseSource::new(lim.clone()).unwrap();
    let rt = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: lim,
        source: &src,
    };
    let err = run_update_with_env(
        &UpdateArgs {
            check: true,
            version: None,
            force: false,
            json: false,
            refresh_cache: false,
        },
        &rt,
        |_| None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("no stable release published"),
        "{err}"
    );

    // 2. Non-404 (500) on `.tar.gz.sha256` must NOT fall back to `SHA256SUMS`.
    let srv_500 = LoopbackServer::start(|_, path| {
        if path.ends_with(".sha256") {
            HttpResponse::server_error()
        } else {
            HttpResponse::ok(b"should not be fetched".to_vec())
        }
    })
    .await;
    let lim500 = UpdateLimits {
        base_url: srv_500.base_url.clone(),
        ..UpdateLimits::default()
    };
    let src500 = HttpReleaseSource::new(lim500.clone()).unwrap();
    let rt500 = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: lim500,
        source: &src500,
    };
    let err500 = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: Some("v0.5.0".to_string()),
            force: false,
            json: false,
            refresh_cache: false,
        },
        &rt500,
        |k| (k == "OFFRIG_CACHE_DIR").then(|| cache.display().to_string()),
    )
    .await
    .unwrap_err();
    assert!(err500.to_string().contains("500"), "{err500}");

    // 3. Archive SHA-256 mismatch + max_archive_bytes cap naming env var.
    let archive = Arc::new(build_release_archive(
        "v0.5.0",
        target,
        &fake_offrig_script("0.5.0", None),
    ));
    let wrong_sha = format!(
        "{}  {}\n",
        "0".repeat(64),
        release_archive_name("v0.5.0", target)
    )
    .into_bytes();
    let a_srv = Arc::clone(&archive);
    let srv_bad = LoopbackServer::start(move |_, path| {
        if path.ends_with(".sha256") {
            HttpResponse::ok(wrong_sha.clone())
        } else {
            HttpResponse::ok((*a_srv).clone())
        }
    })
    .await;

    let lim_bad = UpdateLimits {
        base_url: srv_bad.base_url.clone(),
        ..UpdateLimits::default()
    };
    let src_bad = HttpReleaseSource::new(lim_bad.clone()).unwrap();
    let rt_bad = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: lim_bad,
        source: &src_bad,
    };
    let sha_err = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: Some("v0.5.0".to_string()),
            force: false,
            json: false,
            refresh_cache: false,
        },
        &rt_bad,
        |k| (k == "OFFRIG_CACHE_DIR").then(|| cache.display().to_string()),
    )
    .await
    .unwrap_err();
    assert!(
        sha_err.to_string().contains("SHA-256 mismatch"),
        "{sha_err}"
    );

    let lim_tiny = UpdateLimits {
        base_url: srv_bad.base_url.clone(),
        max_archive_bytes: 32,
        ..UpdateLimits::default()
    };
    let src_tiny = HttpReleaseSource::new(lim_tiny.clone()).unwrap();
    let rt_tiny = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok(target),
        euid_is_root: false,
        limits: lim_tiny,
        source: &src_tiny,
    };
    let cap_err = run_update_with_env(
        &UpdateArgs {
            check: false,
            version: Some("v0.5.0".to_string()),
            force: false,
            json: false,
            refresh_cache: false,
        },
        &rt_tiny,
        |k| (k == "OFFRIG_CACHE_DIR").then(|| cache.display().to_string()),
    )
    .await
    .unwrap_err();
    assert!(
        cap_err.to_string().contains(ENV_UPDATE_MAX_ARCHIVE_BYTES),
        "{cap_err}"
    );
    let _ = ENV_UPDATE_MAX_EXTRACTED_BYTES;
}

#[tokio::test]
async fn busy_and_protocol_mismatch_daemons_never_fail_completed_update() {
    let tmp = TempDir::new("daemon-modes");
    let (_, bin) = setup_standalone_prefix(&tmp.0, "0.4.0");
    let cache = tmp.0.join("cache");
    let target = "aarch64-apple-darwin";
    let archive = Arc::new(build_release_archive(
        "v0.5.0",
        target,
        &fake_offrig_script("0.5.0", None),
    ));
    let sha = format!(
        "{}  {}\n",
        sha256_hex(&archive),
        release_archive_name("v0.5.0", target)
    )
    .into_bytes();

    let a_srv = Arc::clone(&archive);
    let srv = LoopbackServer::start(move |method, path| match (method, path) {
        ("HEAD", "/releases/latest") => HttpResponse::redirect("/releases/tag/v0.5.0"),
        ("GET", p) if p.ends_with(".sha256") => HttpResponse::ok(sha.clone()),
        _ => HttpResponse::ok((*a_srv).clone()),
    })
    .await;

    let sock_dir = common::SocketTempDir::new();
    for (label, welcome, expected_action) in [
        (
            "busy",
            DaemonWelcome::VersionMismatchBusy { active_runs: 2 },
            "busy_deferred",
        ),
        (
            "mismatch",
            DaemonWelcome::Error {
                code: "protocol_mismatch".to_string(),
                message: "v1 != v2".to_string(),
            },
            "restart_required",
        ),
    ] {
        let sock = sock_dir.socket_path(format!("{label}.sock"));
        let listener = UnixListener::bind(&sock).unwrap();
        let welcome_clone = welcome.clone();
        let fake_daemon = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let lim = ProtocolLimits::default();
                let hello: DaemonHello = read_ipc_control(&mut stream, &lim).await.unwrap();
                assert_eq!(hello.ipc_version, DAEMON_IPC_VERSION);
                assert!(!hello.allow_version_mismatch);
                write_ipc_control(&mut stream, &welcome_clone, &lim)
                    .await
                    .unwrap();
            }
        });

        let limits = UpdateLimits {
            base_url: srv.base_url.clone(),
            ..UpdateLimits::default()
        };
        let source = HttpReleaseSource::new(limits.clone()).unwrap();
        let runtime = UpdateRuntime {
            current_version: "0.4.0",
            raw_exe: &bin,
            target_triple: Ok(target),
            euid_is_root: false,
            limits,
            source: &source,
        };
        let out = run_update_with_env(
            &UpdateArgs {
                check: false,
                version: Some("v0.5.0".to_string()),
                force: false,
                json: true,
                refresh_cache: false,
            },
            &runtime,
            |k| match k {
                "OFFRIG_CACHE_DIR" => Some(cache.display().to_string()),
                k if k == ENV_DAEMON_SOCK => Some(sock.display().to_string()),
                _ => None,
            },
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 0);
        let json: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["daemon_action"], expected_action);
        assert!(!json["warnings"].as_array().unwrap().is_empty());
        fake_daemon.await.unwrap();
    }
}

#[tokio::test]
async fn refresh_cache_populates_cache_over_loopback_http() {
    let tmp = TempDir::new("refresh-http");
    let cache = tmp.0.join("cache");
    let srv = LoopbackServer::start(|method, path| match (method, path) {
        ("HEAD", "/releases/latest") => HttpResponse::redirect("/releases/tag/v0.7.0"),
        _ => HttpResponse::not_found(),
    })
    .await;

    let limits = UpdateLimits {
        base_url: srv.base_url.clone(),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    run_refresh_cache_with_source(&source, &limits, false, 1_750_000_000, |k| {
        (k == "OFFRIG_CACHE_DIR").then(|| cache.display().to_string())
    })
    .await;

    let saved = read_cache_file(&cache.join(UPDATE_CHECK_CACHE_FILENAME)).unwrap();
    assert_eq!(saved.base_url, srv.base_url);
    assert_eq!(saved.latest_version.as_deref(), Some("0.7.0"));
}

#[tokio::test]
async fn timeout_error_names_env_var_and_does_not_retry_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let _stall_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                // Intentionally stall beyond the 1s client timeout without replying.
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let tmp = TempDir::new("timeout");
    let (_, bin) = setup_standalone_prefix(&tmp.0, "0.4.0");
    let limits = UpdateLimits {
        base_url: format!("http://{addr}/releases"),
        timeout: Duration::from_secs(1),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    let runtime = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok("aarch64-apple-darwin"),
        euid_is_root: false,
        limits,
        source: &source,
    };

    let err = run_update_with_env(
        &UpdateArgs {
            check: true,
            version: None,
            force: false,
            json: false,
            refresh_cache: false,
        },
        &runtime,
        |_| None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains(ENV_UPDATE_TIMEOUT_SECS),
        "expected timeout error to name {ENV_UPDATE_TIMEOUT_SECS}, got: {err}"
    );
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        1,
        "timed-out request must not be retried"
    );
}

#[tokio::test]
async fn redirect_hop_diagnostics_redact_userinfo_and_query_tokens() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hop_location = format!("http://user:hopsecret@{addr}/hop2?sig=tokensecret");
    let _srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let loc = hop_location.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let raw = if path == "/releases/latest" {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = sock.write_all(raw.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let tmp = TempDir::new("redirect-redact");
    let (_, bin) = setup_standalone_prefix(&tmp.0, "0.4.0");
    let limits = UpdateLimits {
        base_url: format!("http://{addr}/releases"),
        ..UpdateLimits::default()
    };
    let source = HttpReleaseSource::new(limits.clone()).unwrap();
    let runtime = UpdateRuntime {
        current_version: "0.4.0",
        raw_exe: &bin,
        target_triple: Ok("aarch64-apple-darwin"),
        euid_is_root: false,
        limits,
        source: &source,
    };

    let err = run_update_with_env(
        &UpdateArgs {
            check: true,
            version: None,
            force: false,
            json: false,
            refresh_cache: false,
        },
        &runtime,
        |_| None,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("500"), "{msg}");
    assert!(
        !msg.contains("hopsecret") && !msg.contains("tokensecret"),
        "redirect diagnostic leaked secret: {msg}"
    );
}
