use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use offrig_protocol::{
    ClientHello, ErrorFrame, PROTOCOL_VERSION, ProtocolLimits, PtySpec, RemoteOnlyRules,
    RunComplete, RunResponder, RunSignalKind, RunStart, RunStdinReader, ServerHello, SyncBlobAck,
    SyncBlobReader, SyncBlobResponder, SyncBlobStart, SyncCompression, SyncEntry, SyncEntryKind,
    SyncPlanRequest, SyncPlanResponse, WorkerHandler, WorkerServer, WorkerSession,
    compute_manifest_digest, normalize_file_mode, validate_relative_cwd, validate_relative_path,
    validate_relative_symlink_target,
};

#[test]
fn remote_only_rules_match_all_builtin_patterns_and_ignore_deep_targets() {
    for path in [
        "node_modules",
        "node_modules/lodash/index.js",
        "apps/web/node_modules/react",
        ".pnpm-store/v3/files",
        "services/api/.venv/bin/python",
        "target",
        "target/debug/app",
        "crates/target/release/app",
        "apps/web/.turbo/cache",
        "apps/web/.next/static/chunk.js",
        ".nuxt/dist",
        ".svelte-kit/output",
        "pkg/.cache/foo",
        "src/__pycache__/mod.pyc",
        ".pytest_cache/v",
        ".mypy_cache/3.12",
        ".ruff_cache/x",
        ".gradle/caches",
        "infra/.terraform/providers",
        ".zig-cache/o",
        ".dart_tool/package_config.json",
        ".wrangler/state",
        ".parcel-cache/a",
        ".nx/cache",
        ".expo/web",
        ".tox/py312",
        ".nox/lint",
    ] {
        assert!(
            RemoteOnlyRules::is_remote_only(path),
            "expected `{path}` to be remote-only"
        );
    }

    for synced in [
        "src/main.rs",
        ".github/workflows/ci.yml",
        ".cargo/config.toml",
        "a/b/target/file.txt",
        "docs/target.md",
        "my_node_modules/index.js",
    ] {
        assert!(
            !RemoteOnlyRules::is_remote_only(synced),
            "expected `{synced}` NOT to be remote-only"
        );
    }
}

#[test]
fn path_and_symlink_validation_jails_workspace_and_blocks_git() {
    assert!(validate_relative_path("src/main.rs").is_ok());
    assert!(validate_relative_path(".github/workflows/ci.yml").is_ok());
    assert!(validate_relative_path(".gitignore").is_ok());

    for bad in [
        "",
        "/etc/passwd",
        "src/",
        "../outside",
        "a/../../outside",
        "a//b",
        "./a",
        "a/./b",
        ".git",
        ".git/config",
        "foo\0bar",
        "a\\b",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }

    assert!(validate_relative_symlink_target("a/b/link", "../c/file").is_ok());
    assert!(validate_relative_symlink_target("a/link", "sibling").is_ok());
    assert!(validate_relative_symlink_target("a/link", "/etc/passwd").is_err());
    assert!(validate_relative_symlink_target("a/link", "../../escape").is_err());
    assert!(validate_relative_symlink_target("a/link", "../.git/HEAD").is_err());

    assert!(validate_relative_cwd("").is_ok());
    assert!(validate_relative_cwd(".").is_ok());
    assert!(validate_relative_cwd("crates/offrig").is_ok());
    assert!(validate_relative_cwd("/workspace").is_err());
    assert!(validate_relative_cwd("../escape").is_err());
}

#[test]
fn manifest_digest_is_order_independent_and_normalizes_modes() {
    assert_eq!(normalize_file_mode(0o600), 0o644);
    assert_eq!(normalize_file_mode(0o664), 0o644);
    assert_eq!(normalize_file_mode(0o700), 0o755);
    assert_eq!(normalize_file_mode(0o755), 0o755);

    let a = SyncEntry {
        path: "src/a.rs".to_string(),
        kind: SyncEntryKind::File {
            mode: 0o644,
            size: 3,
            blake3: [1u8; 32],
        },
    };
    let b = SyncEntry {
        path: "bin/run.sh".to_string(),
        kind: SyncEntryKind::File {
            mode: 0o755,
            size: 10,
            blake3: [2u8; 32],
        },
    };
    let c = SyncEntry {
        path: "link".to_string(),
        kind: SyncEntryKind::Symlink {
            target: "src/a.rs".to_string(),
        },
    };

    let d1 = compute_manifest_digest(&[a.clone(), b.clone(), c.clone()]);
    let d2 = compute_manifest_digest(&[c, a, b]);
    assert_eq!(d1, d2);
}

#[derive(Default)]
struct RecordedControl {
    signals: Vec<(u64, RunSignalKind)>,
    resizes: Vec<(u64, u16, u16)>,
    blob_bytes: Vec<u8>,
}

struct M1TestHandler {
    recorded: Arc<Mutex<RecordedControl>>,
}

impl WorkerHandler for M1TestHandler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: "0.1.0-m1".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pid: 99,
            manifest_digest: Some([7u8; 32]),
            started_marker_ns: 1,
        }
    }

    fn supports_sync_blob(&self) -> bool {
        true
    }

    fn handle_sync_plan(
        &self,
        req: SyncPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            match req {
                SyncPlanRequest::CheckDigest { manifest_digest }
                    if manifest_digest == [7u8; 32] =>
                {
                    Ok(SyncPlanResponse::UpToDate)
                }
                SyncPlanRequest::CheckDigest { .. } => Ok(SyncPlanResponse::NeedFullManifest),
                SyncPlanRequest::FullManifest { entries, .. } => Ok(SyncPlanResponse::NeedBlobs {
                    sync_id: 42,
                    paths: entries.into_iter().map(|e| e.path).collect(),
                }),
            }
        })
    }

    fn handle_sync_blob(
        &self,
        start: SyncBlobStart,
        mut reader: SyncBlobReader,
        responder: SyncBlobResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            assert_eq!(start.sync_id, 42);
            assert_eq!(start.compression, SyncCompression::Zstd);
            let mut all = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = reader.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
            }
            recorded.lock().unwrap().blob_bytes = all;
            let _ = responder
                .finish(SyncBlobAck {
                    files_written: 1,
                    files_deleted: 0,
                    chmodded: 0,
                    symlinks_updated: 0,
                    manifest_digest: [9u8; 32],
                })
                .await;
        })
    }

    fn handle_run_signal(
        &self,
        run_id: u64,
        signal: RunSignalKind,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            recorded.lock().unwrap().signals.push((run_id, signal));
            Ok(())
        })
    }

    fn handle_run_resize_pty(
        &self,
        run_id: u64,
        cols: u16,
        rows: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            recorded.lock().unwrap().resizes.push((run_id, cols, rows));
            Ok(())
        })
    }

    fn handle_run(
        &self,
        req: RunStart,
        _stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            assert_eq!(
                req.pty,
                Some(PtySpec {
                    cols: 120,
                    rows: 40
                })
            );
            let _ = responder
                .finish(RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: Some(12_345_678),
                    cpu_ms: Some(42),
                })
                .await;
        })
    }
}

#[tokio::test]
async fn m1_sync_plan_sync_blob_signal_resize_and_pty_telemetry_roundtrip() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let recorded = Arc::new(Mutex::new(RecordedControl::default()));
    let handler = Arc::new(M1TestHandler {
        recorded: Arc::clone(&recorded),
    });
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let session = WorkerSession::connect(
        client_io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-m1".to_string(),
        },
        limits,
    )
    .await
    .unwrap();

    assert_eq!(session.server_hello().manifest_digest, Some([7u8; 32]));
    assert_eq!(
        session
            .sync_plan(SyncPlanRequest::CheckDigest {
                manifest_digest: [7u8; 32]
            })
            .await
            .unwrap(),
        SyncPlanResponse::UpToDate
    );

    let plan = session
        .sync_plan(SyncPlanRequest::FullManifest {
            manifest_digest: [9u8; 32],
            entries: vec![SyncEntry {
                path: "hello.txt".to_string(),
                kind: SyncEntryKind::File {
                    mode: 0o644,
                    size: 5,
                    blake3: [3u8; 32],
                },
            }],
        })
        .await
        .unwrap();
    assert_eq!(
        plan,
        SyncPlanResponse::NeedBlobs {
            sync_id: 42,
            paths: vec!["hello.txt".to_string()],
        }
    );

    let mut blob = session
        .open_sync_blob(SyncBlobStart {
            sync_id: 42,
            compression: SyncCompression::Zstd,
        })
        .await
        .unwrap();
    blob.write_all(b"compressed-payload").await.unwrap();
    let ack = blob.finish().await.unwrap();
    assert_eq!(ack.files_written, 1);
    assert_eq!(ack.manifest_digest, [9u8; 32]);

    session.send_signal(7, RunSignalKind::Int).await.unwrap();
    session.resize_pty(7, 132, 50).await.unwrap();

    let run = session
        .start_run(RunStart {
            run_id: 7,
            argv: vec!["true".to_string()],
            cwd: Some("crates/offrig".to_string()),
            env: Vec::new(),
            stdin_closed: false,
            pty: Some(PtySpec {
                cols: 120,
                rows: 40,
            }),
        })
        .await
        .unwrap();
    let summary = run.wait_with_output().await.unwrap();
    assert_eq!(summary.complete.peak_memory_bytes, Some(12_345_678));
    assert_eq!(summary.complete.cpu_ms, Some(42));

    {
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.blob_bytes, b"compressed-payload");
        assert_eq!(rec.signals, vec![(7, RunSignalKind::Int)]);
        assert_eq!(rec.resizes, vec![(7, 132, 50)]);
    }

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}
