use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use offrig_protocol::{
    ClientHello, DEFAULT_MAX_WRITEBACK_ENTRIES, ENV_MAX_WRITEBACK_ENTRIES, ErrorFrame, GlobRuleSet,
    PROTOCOL_VERSION, ProtocolLimits, RemoteOnlyMatch, RemoteOnlyRules, RunComplete, RunResponder,
    RunStart, RunStdinReader, ServerHello, SyncBlobAck, SyncBlobDirection, SyncBlobPullEvent,
    SyncBlobReader, SyncBlobResponder, SyncBlobStart, SyncCompression, SyncEntryKind,
    SyncPlanRequest, SyncPlanResponse, SyncScope, WorkerHandler, WorkerServer, WorkerSession,
    WritebackChange, WritebackChangeKind, WritebackCommitEntry, WritebackCommitRequest,
    WritebackCommitResponse, WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse,
    validate_git_relative_path, validate_relative_path, validate_relative_symlink_target,
    validate_safe_relative_path,
};

#[test]
fn remote_only_classify_distinguishes_all_four_states() {
    let rules = RemoteOnlyRules::new(&[
        "dist/".to_string(),
        "!node_modules/vendored/**".to_string(),
        "target/explicit/**".to_string(),
    ])
    .unwrap();

    assert_eq!(rules.classify("src/lib.rs", false), RemoteOnlyMatch::Synced);
    assert_eq!(
        rules.classify("node_modules/lodash/index.js", false),
        RemoteOnlyMatch::BuiltinRemoteOnly
    );
    assert_eq!(
        rules.classify("node_modules/vendored/index.js", false),
        RemoteOnlyMatch::ExplicitNegated
    );
    assert_eq!(
        rules.classify("dist/bundle.js", false),
        RemoteOnlyMatch::ExplicitRemoteOnly
    );
    assert_eq!(
        rules.classify("target/debug/app", false),
        RemoteOnlyMatch::BuiltinRemoteOnly
    );
    assert_eq!(
        rules.classify("target/explicit/bin", false),
        RemoteOnlyMatch::ExplicitRemoteOnly
    );
}

#[test]
fn glob_rule_set_handles_negation_pruning_and_prefix_roots() {
    let rules = GlobRuleSet::new(&[
        "dist/**".to_string(),
        "dist/sub/file.txt".to_string(),
        "!dist/ignore.tmp".to_string(),
        "assets/generated/*.png".to_string(),
    ])
    .unwrap();

    assert!(rules.matches_file("dist/app.js"));
    assert!(!rules.matches_file("dist/ignore.tmp"));
    assert!(rules.matches_file("assets/generated/logo.png"));
    assert!(!rules.matches_file("src/main.rs"));
    assert!(!rules.should_prune_dir("dist"));
    assert!(rules.can_match_descendant_of("dist"));
    assert!(rules.can_match_descendant_of("assets"));
    assert!(!rules.can_match_descendant_of("src"));
    assert_eq!(
        rules.positive_prefix_roots(),
        vec!["assets/generated".to_string(), "dist".to_string()]
    );

    let unanchored = GlobRuleSet::new(&["*.env".to_string(), "dist/**".to_string()]).unwrap();
    assert_eq!(unanchored.positive_prefix_roots(), vec!["".to_string()]);
}

#[test]
fn nested_git_segments_are_rejected_and_git_scope_paths_are_strictly_jailed() {
    // Workspace sync rejects `.git` at any depth (including nested submodules).
    for bad in [
        ".git",
        ".git/HEAD",
        "vendor/sub/.git",
        "vendor/sub/.git/config",
        "a/b/.git/index",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected workspace path `{bad}` to be rejected"
        );
    }
    assert!(validate_relative_symlink_target("vendor/link", "sub/.git").is_err());
    assert!(validate_relative_path("vendor/sub/src/lib.rs").is_ok());

    // Safe relative path permits `.git/...` for explicit `--pull`.
    assert!(validate_safe_relative_path(".git/HEAD").is_ok());
    assert!(validate_safe_relative_path("../escape").is_err());

    // Git scope validator accepts synthesized metadata/objects and blocks unsafe subtrees.
    for good in [
        ".git/HEAD",
        ".git/index",
        ".git/MERGE_HEAD",
        ".git/config",
        ".git/packed-refs",
        ".git/shallow",
        ".git/info/exclude",
        ".git/refs/heads/main",
        ".git/objects/ab/cdef1234",
        ".git/objects/pack/pack-abc.idx",
        ".git/objects/info/packs",
    ] {
        assert!(
            validate_git_relative_path(good).is_ok(),
            "expected git path `{good}` to be accepted"
        );
    }
    for bad in [
        ".git",
        "src/main.rs",
        ".git/hooks/pre-commit",
        ".git/logs/HEAD",
        ".git/worktrees/wt1/HEAD",
        ".git/modules/sub/HEAD",
        ".git/objects/info/alternates",
        ".git/objects/info/http-alternates",
        ".git/gitdir",
        ".git/commondir",
        ".git/config.worktree",
        ".git/../secret",
    ] {
        assert!(
            validate_git_relative_path(bad).is_err(),
            "expected git path `{bad}` to be rejected"
        );
    }
}

#[test]
fn protocol_limits_parses_max_writeback_entries() {
    assert_eq!(
        ProtocolLimits::default().max_writeback_entries,
        DEFAULT_MAX_WRITEBACK_ENTRIES
    );
    let values = HashMap::from([(ENV_MAX_WRITEBACK_ENTRIES, "1234".to_string())]);
    let parsed = ProtocolLimits::from_lookup(|k| {
        values.get(k).cloned().ok_or(std::env::VarError::NotPresent)
    })
    .unwrap();
    assert_eq!(parsed.max_writeback_entries, 1234);

    let zero_err = ProtocolLimits::from_lookup(|k| {
        if k == ENV_MAX_WRITEBACK_ENTRIES {
            Ok("0".to_string())
        } else {
            Err(std::env::VarError::NotPresent)
        }
    })
    .unwrap_err();
    assert!(zero_err.to_string().contains(ENV_MAX_WRITEBACK_ENTRIES));
}

#[derive(Default)]
struct M3Recorded {
    cleared_git: bool,
    pulled_paths: Vec<String>,
    committed: Vec<WritebackCommitEntry>,
}

struct M3Handler {
    recorded: Arc<Mutex<M3Recorded>>,
}

impl WorkerHandler for M3Handler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: "0.1.0-m3".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pid: 333,
            manifest_digest: Some([1u8; 32]),
            started_marker_ns: 10,
            applied_lock_hash: None,
            git_manifest_digest: Some([2u8; 32]),
        }
    }

    fn supports_sync_blob(&self) -> bool {
        true
    }

    fn handle_sync_plan(
        &self,
        req: SyncPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SyncPlanResponse, ErrorFrame>> + Send + '_>> {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            match req {
                SyncPlanRequest::ClearGit => {
                    recorded.lock().unwrap().cleared_git = true;
                    Ok(SyncPlanResponse::Applied {
                        deleted: 1,
                        chmodded: 0,
                        symlinks_updated: 0,
                    })
                }
                SyncPlanRequest::CheckDigest {
                    scope: SyncScope::Git,
                    manifest_digest,
                    ..
                } if manifest_digest == [2u8; 32] => Ok(SyncPlanResponse::UpToDate),
                _ => Ok(SyncPlanResponse::NeedFullManifest),
            }
        })
    }

    fn handle_sync_blob(
        &self,
        start: SyncBlobStart,
        _reader: SyncBlobReader,
        mut responder: SyncBlobResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            assert_eq!(start.direction, SyncBlobDirection::Pull);
            recorded.lock().unwrap().pulled_paths = start.pull_paths;
            let _ = responder.send_pull_data(b"chunk-1").await;
            let _ = responder.send_pull_data(b"chunk-2").await;
            let _ = responder
                .finish(SyncBlobAck {
                    files_written: 1,
                    files_deleted: 0,
                    chmodded: 0,
                    symlinks_updated: 0,
                    manifest_digest: [0u8; 32],
                })
                .await;
        })
    }

    fn handle_writeback_plan(
        &self,
        req: WritebackPlanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackPlanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            assert!(req.include_synced_scope);
            Ok(WritebackPlanResponse {
                changes: vec![WritebackChange {
                    path: "src/lib.rs".to_string(),
                    in_synced_scope: true,
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: 12,
                        blake3: Some([9u8; 32]),
                    },
                    synced_base: Some(SyncEntryKind::File {
                        mode: 0o644,
                        size: 10,
                        blake3: [8u8; 32],
                    }),
                }],
            })
        })
    }

    fn handle_writeback_hash_paths(
        &self,
        paths: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WritebackHashEntry>, ErrorFrame>> + Send + '_>>
    {
        Box::pin(async move {
            Ok(paths
                .into_iter()
                .map(|path| WritebackHashEntry {
                    path,
                    mode: 0o644,
                    size: 5,
                    blake3: [4u8; 32],
                })
                .collect())
        })
    }

    fn handle_writeback_commit(
        &self,
        req: WritebackCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<WritebackCommitResponse, ErrorFrame>> + Send + '_>>
    {
        let recorded = Arc::clone(&self.recorded);
        Box::pin(async move {
            recorded.lock().unwrap().committed = req.applied;
            Ok(WritebackCommitResponse {
                manifest_digest: Some([5u8; 32]),
            })
        })
    }

    fn handle_run(
        &self,
        _req: RunStart,
        _stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = responder
                .finish(RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                })
                .await;
        })
    }
}

#[tokio::test]
async fn m3_git_scope_writeback_rpcs_pull_stream_and_session_lifecycle() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let recorded = Arc::new(Mutex::new(M3Recorded::default()));
    let handler = Arc::new(M3Handler {
        recorded: Arc::clone(&recorded),
    });
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let session = Arc::new(
        WorkerSession::connect(
            client_io,
            ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "0.1.0-m3".to_string(),
            },
            limits,
        )
        .await
        .unwrap(),
    );

    assert!(!session.is_closed());
    assert_eq!(session.server_hello().git_manifest_digest, Some([2u8; 32]));

    // Git scope CheckDigest + ClearGit.
    assert_eq!(
        session
            .sync_plan(SyncPlanRequest::CheckDigest {
                manifest_digest: [2u8; 32],
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                scope: SyncScope::Git,
            })
            .await
            .unwrap(),
        SyncPlanResponse::UpToDate
    );
    session.sync_plan(SyncPlanRequest::ClearGit).await.unwrap();
    assert!(recorded.lock().unwrap().cleared_git);

    // 3-phase Write-back RPCs + Pull stream.
    let plan = session
        .writeback_plan(WritebackPlanRequest {
            include_synced_scope: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(plan.changes.len(), 1);
    assert_eq!(plan.changes[0].path, "src/lib.rs");

    let hashed = session
        .writeback_hash_paths(vec!["new.txt".to_string()])
        .await
        .unwrap();
    assert_eq!(hashed.len(), 1);
    assert_eq!(hashed[0].blake3, [4u8; 32]);

    let mut pull = session
        .open_sync_blob_pull(SyncBlobStart {
            sync_id: 0,
            compression: SyncCompression::Zstd,
            scope: SyncScope::Workspace,
            direction: SyncBlobDirection::Pull,
            pull_paths: vec!["src/lib.rs".to_string()],
        })
        .await
        .unwrap();
    let mut payload = Vec::new();
    let mut ack = None;
    while let Some(ev) = pull.next_event().await.unwrap() {
        match ev {
            SyncBlobPullEvent::Data(chunk) => payload.extend_from_slice(&chunk),
            SyncBlobPullEvent::Ack(a) => {
                ack = Some(a);
                break;
            }
        }
    }
    assert_eq!(payload, b"chunk-1chunk-2");
    assert_eq!(ack.unwrap().files_written, 1);

    let commit = session
        .writeback_commit(WritebackCommitRequest {
            applied: vec![WritebackCommitEntry {
                path: "src/lib.rs".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: 12,
                    blake3: Some([9u8; 32]),
                },
            }],
            remote_only: Vec::new(),
            sync_include: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(commit.manifest_digest, Some([5u8; 32]));
    assert_eq!(recorded.lock().unwrap().pulled_paths, vec!["src/lib.rs"]);
    assert_eq!(recorded.lock().unwrap().committed.len(), 1);

    // Shutdown through `&Arc<WorkerSession>` flips lock-free `is_closed()`.
    session.shutdown().await.unwrap();
    server_task.await.unwrap().unwrap();
    // Allow driver task to drop its ClosedGuard.
    tokio::task::yield_now().await;
    assert!(session.is_closed());
}
