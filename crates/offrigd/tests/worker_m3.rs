use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig_protocol::{
    BlobFileHeader, ClientHello, ENV_MAX_WRITEBACK_ENTRIES, ErrorCode, PROTOCOL_VERSION,
    ProtocolError, ProtocolLimits, SyncBlobDirection, SyncBlobPullEvent, SyncBlobStart,
    SyncCompression, SyncEntry, SyncEntryKind, SyncPlanRequest, SyncPlanResponse, SyncScope,
    WorkerSession, WritebackChangeKind, WritebackCommitEntry, WritebackCommitRequest,
    WritebackPlanRequest, compute_manifest_digest,
};
use tokio::process::{Child, Command};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrigd-m3-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn offrigd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrigd"))
}

async fn spawn_worker(
    workspace: &Path,
    state_dir: &Path,
    extra_env: &[(&str, &str)],
) -> (Child, WorkerSession) {
    let mut cmd = Command::new(offrigd_bin());
    cmd.args([
        "worker",
        "--workspace",
        workspace.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit())
    .kill_on_drop(true);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let io = tokio::io::join(stdout, stdin);

    let session = WorkerSession::connect(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-m3-test".to_string(),
        },
        ProtocolLimits::default(),
    )
    .await
    .unwrap();
    (child, session)
}

fn build_zstd_blob_stream(files: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    for (path, mode, data) in files {
        let hash = *blake3::hash(data).as_bytes();
        let header = BlobFileHeader {
            path: (*path).to_string(),
            mode: *mode,
            uncompressed_len: data.len() as u64,
            blake3: hash,
        };
        let header_bytes = rmp_serde::to_vec_named(&header).unwrap();
        let len = u32::try_from(header_bytes.len()).unwrap();
        encoder.write_all(&len.to_be_bytes()).unwrap();
        encoder.write_all(&header_bytes).unwrap();
        encoder.write_all(data).unwrap();
    }
    encoder.write_all(&0u32.to_be_bytes()).unwrap();
    encoder.finish().unwrap()
}

fn decode_zstd_blob_stream(compressed: &[u8]) -> Vec<(BlobFileHeader, Vec<u8>)> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed).unwrap();
    let mut out = Vec::new();
    loop {
        let mut len_buf = [0u8; 4];
        decoder.read_exact(&mut len_buf).unwrap();
        let header_len = u32::from_be_bytes(len_buf) as usize;
        if header_len == 0 {
            break;
        }
        let mut header_bytes = vec![0u8; header_len];
        decoder.read_exact(&mut header_bytes).unwrap();
        let header: BlobFileHeader = rmp_serde::from_slice(&header_bytes).unwrap();
        let mut data = vec![0u8; usize::try_from(header.uncompressed_len).unwrap()];
        decoder.read_exact(&mut data).unwrap();
        assert_eq!(*blake3::hash(&data).as_bytes(), header.blake3);
        out.push((header, data));
    }
    out
}

async fn push_files(
    session: &WorkerSession,
    scope: SyncScope,
    files: &[(&str, u32, &[u8])],
    remote_only: Vec<String>,
    sync_include: Vec<String>,
    clean_untracked_git_objects: bool,
) -> [u8; 32] {
    let entries: Vec<SyncEntry> = files
        .iter()
        .map(|(path, mode, data)| SyncEntry {
            path: (*path).to_string(),
            kind: SyncEntryKind::File {
                mode: *mode,
                size: data.len() as u64,
                blake3: *blake3::hash(data).as_bytes(),
            },
        })
        .collect();
    let digest = compute_manifest_digest(&entries);
    match session
        .sync_plan(SyncPlanRequest::FullManifest {
            manifest_digest: digest,
            entries,
            remote_only,
            sync_include,
            scope,
            clean_untracked_git_objects,
        })
        .await
        .unwrap()
    {
        SyncPlanResponse::NeedBlobs { sync_id, paths } => {
            let to_send: Vec<(&str, u32, &[u8])> = paths
                .iter()
                .map(|p| *files.iter().find(|(fp, _, _)| fp == p).unwrap())
                .collect();
            let stream = build_zstd_blob_stream(&to_send);
            let mut writer = session
                .open_sync_blob(SyncBlobStart {
                    sync_id,
                    compression: SyncCompression::Zstd,
                    scope,
                    direction: SyncBlobDirection::Push,
                    pull_paths: Vec::new(),
                })
                .await
                .unwrap();
            writer.write_all(&stream).await.unwrap();
            let ack = writer.finish().await.unwrap();
            assert_eq!(ack.manifest_digest, digest);
        }
        SyncPlanResponse::Applied { .. } | SyncPlanResponse::UpToDate => {}
        SyncPlanResponse::NeedFullManifest => panic!("unexpected NeedFullManifest"),
    }
    digest
}

#[tokio::test]
async fn remote_only_override_allows_deletion_and_snapshot_prep_strips_git() {
    let ws = TempDir::new("override-ws");
    let st = TempDir::new("override-st");
    let (_child, session) = spawn_worker(ws.path(), st.path(), &[]).await;

    // Seed an untracked remote-only file that must survive everything.
    fs::create_dir_all(ws.path().join("node_modules/lodash")).unwrap();
    fs::write(ws.path().join("node_modules/lodash/index.js"), b"lodash").unwrap();
    fs::create_dir_all(ws.path().join("dist")).unwrap();
    fs::write(ws.path().join("dist/out.js"), b"explicit-remote-only").unwrap();

    // Push a git-tracked file inside built-in `node_modules/` plus normal source file.
    push_files(
        &session,
        SyncScope::Workspace,
        &[
            ("src/app.rs", 0o644, b"fn main() {}"),
            ("node_modules/vendored.js", 0o644, b"tracked"),
        ],
        vec!["dist/".to_string()],
        Vec::new(),
        false,
    )
    .await;
    assert!(ws.path().join("node_modules/vendored.js").exists());

    // Push a synthesized `.git/HEAD` under isolated `SyncScope::Git`.
    let git_digest = push_files(
        &session,
        SyncScope::Git,
        &[(".git/HEAD", 0o644, b"ref: refs/heads/main\n")],
        Vec::new(),
        Vec::new(),
        false,
    )
    .await;
    assert_eq!(
        fs::read_to_string(ws.path().join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );

    // Next Workspace push removes `node_modules/vendored.js` (e.g. `git rm`):
    // `remote_only_override` deletes it while preserving untracked `node_modules/lodash/index.js`
    // and `.git/HEAD`!
    push_files(
        &session,
        SyncScope::Workspace,
        &[("src/app.rs", 0o644, b"fn main() {}")],
        vec!["dist/".to_string()],
        Vec::new(),
        false,
    )
    .await;
    assert!(!ws.path().join("node_modules/vendored.js").exists());
    assert!(ws.path().join("node_modules/lodash/index.js").exists());
    assert!(ws.path().join(".git/HEAD").exists());
    assert_eq!(
        session
            .sync_plan(SyncPlanRequest::CheckDigest {
                manifest_digest: git_digest,
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                scope: SyncScope::Git,
            })
            .await
            .unwrap(),
        SyncPlanResponse::UpToDate
    );

    // Re-add an override file and run SnapshotPrep: must strip src/app.rs, override file,
    // `/workspace/.git`, and `git-state.bin`, while preserving untracked `node_modules/lodash`
    // and explicit `dist/out.js`.
    push_files(
        &session,
        SyncScope::Workspace,
        &[
            ("src/app.rs", 0o644, b"fn main() {}"),
            ("node_modules/vendored.js", 0o644, b"tracked"),
        ],
        vec!["dist/".to_string()],
        Vec::new(),
        false,
    )
    .await;
    let prep = session
        .snapshot_prep_with_include(vec!["dist/".to_string()], Vec::new())
        .await
        .unwrap();
    assert!(prep.files_removed >= 3);
    assert!(!ws.path().join("src/app.rs").exists());
    assert!(!ws.path().join("node_modules/vendored.js").exists());
    assert!(!ws.path().join(".git").exists());
    assert!(!st.path().join("git-state.bin").exists());
    assert!(ws.path().join("node_modules/lodash/index.js").exists());
    assert!(ws.path().join("dist/out.js").exists());

    session.close().await.unwrap();
}

#[tokio::test]
async fn git_scope_clears_stale_objects_and_supports_clear_git_and_server_hello_digest() {
    let ws = TempDir::new("git-ws");
    let st = TempDir::new("git-st");
    let (_child1, session1) = spawn_worker(ws.path(), st.path(), &[]).await;

    // Seed workspace and git view with objects.
    push_files(
        &session1,
        SyncScope::Workspace,
        &[("src/lib.rs", 0o644, b"pub fn x() {}")],
        Vec::new(),
        Vec::new(),
        false,
    )
    .await;
    let git_digest = push_files(
        &session1,
        SyncScope::Git,
        &[
            (".git/HEAD", 0o644, b"ref: refs/heads/main\n"),
            (".git/objects/aa/bbcc", 0o644, b"obj"),
        ],
        Vec::new(),
        Vec::new(),
        false,
    )
    .await;
    assert!(ws.path().join(".git/objects/aa/bbcc").exists());
    session1.close().await.unwrap();

    // New Worker session advertises `git_manifest_digest` in ServerHello.
    let (_child2, session2) = spawn_worker(ws.path(), st.path(), &[]).await;
    assert_eq!(
        session2.server_hello().git_manifest_digest,
        Some(git_digest)
    );

    // Metadata-only fallback with `clean_untracked_git_objects = true` strips `.git/objects/`.
    fs::write(ws.path().join(".git/objects/extra-obj"), b"stale").unwrap();
    push_files(
        &session2,
        SyncScope::Git,
        &[(".git/HEAD", 0o644, b"ref: refs/heads/main\n")],
        Vec::new(),
        Vec::new(),
        true,
    )
    .await;
    assert!(!ws.path().join(".git/objects").exists());
    assert!(ws.path().join(".git/HEAD").exists());
    assert!(ws.path().join("src/lib.rs").exists());

    // `ClearGit` removes `/workspace/.git` and `git-state.bin` cleanly.
    session2.sync_plan(SyncPlanRequest::ClearGit).await.unwrap();
    assert!(!ws.path().join(".git").exists());
    assert!(!st.path().join("git-state.bin").exists());
    assert!(ws.path().join("src/lib.rs").exists());

    session2.close().await.unwrap();
}

#[tokio::test]
async fn writeback_three_phase_handles_pass_a_pass_b_pull_commit_and_toctou_zeroed_mtime() {
    let ws = TempDir::new("wb-ws");
    let st = TempDir::new("wb-st");
    let (_child, session) = spawn_worker(ws.path(), st.path(), &[]).await;

    let orig_digest = push_files(
        &session,
        SyncScope::Workspace,
        &[
            ("a.txt", 0o644, b"alpha-v1"),
            ("keep.txt", 0o644, b"unchanged"),
            ("gone.txt", 0o644, b"to-delete"),
            ("run.sh", 0o644, b"#!/bin/sh\necho hi\n"),
        ],
        Vec::new(),
        Vec::new(),
        false,
    )
    .await;

    // Simulate remote mutations during a Run:
    // - modify `a.txt`
    // - chmod `run.sh` to 0755
    // - delete `gone.txt`
    // - create new synced file `new.txt` and symlink `link.txt -> a.txt`
    // - create remote-only `target/debug/out` and gitignored `ignored/tmp.log`
    fs::write(ws.path().join("a.txt"), b"alpha-v2").unwrap();
    fs::set_permissions(ws.path().join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(ws.path().join("gone.txt")).unwrap();
    fs::write(ws.path().join("new.txt"), b"brand-new").unwrap();
    symlink("a.txt", ws.path().join("link.txt")).unwrap();
    fs::create_dir_all(ws.path().join("target/debug")).unwrap();
    fs::write(ws.path().join("target/debug/out"), b"artifact").unwrap();
    fs::create_dir_all(ws.path().join("ignored")).unwrap();
    fs::write(ws.path().join("ignored/tmp.log"), b"log").unwrap();

    // Phase 1: WritebackPlan with `extra_prune_rules: ["ignored/"]` and `--pull target/debug/out`.
    let plan = session
        .writeback_plan(WritebackPlanRequest {
            remote_only: Vec::new(),
            sync_include: Vec::new(),
            pull_globs: vec!["target/debug/out".to_string()],
            include_synced_scope: true,
            extra_prune_rules: vec!["ignored/".to_string()],
        })
        .await
        .unwrap();

    let paths: Vec<&str> = plan.changes.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "a.txt",
            "gone.txt",
            "link.txt",
            "new.txt",
            "run.sh",
            "target/debug/out"
        ]
    );
    // Pass A (`a.txt`) has `blake3: Some(...)` and `synced_base: Some(...)`.
    let a_change = plan.changes.iter().find(|c| c.path == "a.txt").unwrap();
    assert!(a_change.in_synced_scope);
    assert!(a_change.synced_base.is_some());
    assert!(matches!(
        a_change.kind,
        WritebackChangeKind::UpsertFile {
            blake3: Some(_),
            ..
        }
    ));
    // Pass B (`new.txt`, `target/debug/out`) uses lazy `blake3: None`.
    let new_change = plan.changes.iter().find(|c| c.path == "new.txt").unwrap();
    assert!(new_change.in_synced_scope);
    assert!(matches!(
        new_change.kind,
        WritebackChangeKind::UpsertFile { blake3: None, .. }
    ));
    let pull_change = plan
        .changes
        .iter()
        .find(|c| c.path == "target/debug/out")
        .unwrap();
    assert!(!pull_change.in_synced_scope);

    // Targeted hash lookup works for lazy Pass B collision disambiguation.
    let hashed = session
        .writeback_hash_paths(vec!["new.txt".to_string()])
        .await
        .unwrap();
    assert_eq!(hashed.len(), 1);
    assert_eq!(hashed[0].blake3, *blake3::hash(b"brand-new").as_bytes());

    // Empty WritebackCommit (simulating conflict abort) leaves sync-state.bin untouched.
    let empty_commit = session
        .writeback_commit(WritebackCommitRequest::default())
        .await
        .unwrap();
    assert_eq!(empty_commit.manifest_digest, Some(orig_digest));

    // Phase 2: Pull requested blobs over `0x02 SyncBlob(Direction::Pull)`.
    let mut pull = session
        .open_sync_blob_pull(SyncBlobStart {
            sync_id: 0,
            compression: SyncCompression::Zstd,
            scope: SyncScope::Workspace,
            direction: SyncBlobDirection::Pull,
            pull_paths: vec![
                "a.txt".to_string(),
                "new.txt".to_string(),
                "target/debug/out".to_string(),
            ],
        })
        .await
        .unwrap();
    let mut compressed = Vec::new();
    let mut ack = None;
    while let Some(ev) = pull.next_event().await.unwrap() {
        match ev {
            SyncBlobPullEvent::Data(chunk) => compressed.extend_from_slice(&chunk),
            SyncBlobPullEvent::Ack(a) => {
                ack = Some(a);
                break;
            }
        }
    }
    assert_eq!(ack.unwrap().files_written, 3);
    let pulled = decode_zstd_blob_stream(&compressed);
    assert_eq!(pulled.len(), 3);
    assert_eq!(pulled[0].0.path, "a.txt");
    assert_eq!(pulled[0].1, b"alpha-v2");
    assert_eq!(pulled[1].0.path, "new.txt");
    assert_eq!(pulled[1].1, b"brand-new");
    assert_eq!(pulled[2].0.path, "target/debug/out");
    assert_eq!(pulled[2].1, b"artifact");

    // Simulate a concurrent Run mutating `a.txt` on disk BEFORE Phase 3 Commit!
    fs::write(ws.path().join("a.txt"), b"alpha-v3").unwrap();

    // Phase 3: Commit the synced-scope applied paths (including `a.txt` at v2).
    let commit = session
        .writeback_commit(WritebackCommitRequest {
            applied: vec![
                WritebackCommitEntry {
                    path: "a.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: 8,
                        blake3: Some(*blake3::hash(b"alpha-v2").as_bytes()),
                    },
                },
                WritebackCommitEntry {
                    path: "new.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: 9,
                        blake3: Some(*blake3::hash(b"brand-new").as_bytes()),
                    },
                },
                WritebackCommitEntry {
                    path: "gone.txt".to_string(),
                    kind: WritebackChangeKind::Delete,
                },
                WritebackCommitEntry {
                    path: "run.sh".to_string(),
                    kind: WritebackChangeKind::Chmod { mode: 0o755 },
                },
                WritebackCommitEntry {
                    path: "link.txt".to_string(),
                    kind: WritebackChangeKind::UpsertSymlink {
                        target: "a.txt".to_string(),
                    },
                },
            ],
            remote_only: Vec::new(),
            sync_include: Vec::new(),
        })
        .await
        .unwrap();
    assert!(commit.manifest_digest.is_some());

    // Because `a.txt` mutated concurrently to `alpha-v3`, WritebackCommit recorded zeroed
    // mtime so the next WritebackPlan MUST still see `a.txt` (`alpha-v3`), while `new.txt`,
    // `gone.txt`, `run.sh`, and `link.txt` are now clean!
    let next_plan = session
        .writeback_plan(WritebackPlanRequest {
            include_synced_scope: true,
            extra_prune_rules: vec!["ignored/".to_string()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(next_plan.changes.len(), 1);
    assert_eq!(next_plan.changes[0].path, "a.txt");
    assert_eq!(
        next_plan.changes[0].kind,
        WritebackChangeKind::UpsertFile {
            mode: 0o644,
            size: 8,
            blake3: Some(*blake3::hash(b"alpha-v3").as_bytes()),
        }
    );

    session.close().await.unwrap();
}

#[tokio::test]
async fn writeback_plan_enforces_max_writeback_entries_naming_limit_and_largest_dir() {
    let ws = TempDir::new("wb-limit-ws");
    let st = TempDir::new("wb-limit-st");
    let (_child, session) =
        spawn_worker(ws.path(), st.path(), &[(ENV_MAX_WRITEBACK_ENTRIES, "3")]).await;

    fs::create_dir_all(ws.path().join("biggen")).unwrap();
    for i in 0..5 {
        fs::write(ws.path().join(format!("biggen/f{i}.txt")), b"x").unwrap();
    }

    let err = session
        .writeback_plan(WritebackPlanRequest {
            include_synced_scope: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(matches!(
        err,
        ProtocolError::Remote {
            code: ErrorCode::LimitExceeded,
            ..
        }
    ));
    assert!(msg.contains("max_writeback_entries"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_WRITEBACK_ENTRIES), "msg={msg}");
    assert!(msg.contains("biggen"), "msg={msg}");

    session.close().await.unwrap();
}
