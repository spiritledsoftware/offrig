use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use offrig_protocol::{
    BlobFileHeader, ClientHello, ErrorCode, PROTOCOL_VERSION, ProtocolError, ProtocolLimits,
    PtySpec, RunEvent, RunSignalKind, RunStart, SyncBlobDirection, SyncBlobStart, SyncCompression,
    SyncEntry, SyncEntryKind, SyncPlanRequest, SyncPlanResponse, SyncScope, WorkerSession,
    compute_manifest_digest,
};
use rustix::process::{Pid, Signal, kill_process};
use tokio::process::{Child, Command};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrigd-m1-test-{label}-{}-{id}",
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

async fn spawn_worker(workspace: &Path, state_dir: &Path) -> (Child, WorkerSession) {
    let mut child = Command::new(offrigd_bin())
        .args([
            "worker",
            "--workspace",
            workspace.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let io = tokio::io::join(stdout, stdin);

    let session = WorkerSession::connect(
        io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "0.1.0-test".to_string(),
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

#[tokio::test]
async fn supervisor_exits_cleanly_on_sigterm() {
    let mut child = Command::new(offrigd_bin())
        .arg("supervisor")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();

    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("supervisor must exit promptly on SIGTERM")
        .unwrap();
    assert!(status.success(), "expected exit 0, got {status:?}");
}

/// Retry briefly on Linux `ETXTBSY` (`ExecutableFileBusy`), which can occur when a parallel test
/// thread calls `fork()` while `fs::copy` held a writable descriptor on the target binary.
fn output_retrying_etxtbsy(cmd: &mut std::process::Command) -> std::process::Output {
    const MAX_ATTEMPTS: usize = 20;
    let mut attempt = 0;
    loop {
        match cmd.output() {
            Ok(out) => return out,
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("failed running {cmd:?}: {err}"),
        }
    }
}

#[test]
fn fingerprint_and_atomic_replace_work() {
    let tmp = TempDir::new("replace");
    let copy_path = tmp.path().join("offrigd.tmp");
    let dest_path = tmp.path().join("offrigd");
    fs::copy(offrigd_bin(), &copy_path).unwrap();
    fs::write(&dest_path, b"old-binary").unwrap();

    let mut fp_cmd = std::process::Command::new(&copy_path);
    fp_cmd.arg("--fingerprint");
    let fp_out = output_retrying_etxtbsy(&mut fp_cmd);
    assert!(fp_out.status.success());
    let fp = String::from_utf8(fp_out.stdout).unwrap();
    let fp = fp.trim();
    assert!(fp.starts_with(&format!("{PROTOCOL_VERSION}:")));
    assert_eq!(fp.split(':').nth(1).unwrap().len(), 64);

    let mut rep_cmd = std::process::Command::new(&copy_path);
    rep_cmd.args(["--replace", dest_path.to_str().unwrap()]);
    let rep_out = output_retrying_etxtbsy(&mut rep_cmd);
    assert!(rep_out.status.success(), "{:?}", rep_out);
    assert!(!copy_path.exists());
    assert!(dest_path.exists());
    assert_eq!(
        fs::metadata(&dest_path).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[tokio::test]
async fn pty_run_allocates_tty_resizes_and_drains_output() {
    let tmp = TempDir::new("pty");
    let ws = tmp.path().join("ws");
    let st = tmp.path().join("state");
    fs::create_dir_all(&ws).unwrap();

    let (mut child, session) = spawn_worker(&ws, &st).await;

    let handle = session
        .start_run(RunStart {
            run_id: 11,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "test -t 0 && test -t 1 && stty size; read line; stty size; echo DONE:$line"
                    .to_string(),
            ],
            cwd: None,
            env: vec![("TERM".to_string(), "xterm-256color".to_string())],
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: false,
            pty: Some(PtySpec { cols: 90, rows: 30 }),
        })
        .await
        .unwrap();

    let (mut stdin, mut output) = handle.split();
    let mut captured = String::new();
    let mut resized = false;

    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), output.next_event())
        .await
        .expect("pty event timeout")
        .unwrap()
    {
        match ev {
            RunEvent::Stdout(chunk) => {
                captured.push_str(&String::from_utf8_lossy(&chunk));
                if !resized && captured.contains("30 90") {
                    resized = true;
                    session.resize_pty(11, 120, 45).await.unwrap();
                    stdin.write(b"ok\n").await.unwrap();
                }
            }
            RunEvent::Stderr(_) | RunEvent::OomEvent(_) => {}
            RunEvent::Complete(c) => {
                assert_eq!(c.exit_code, 0);
                break;
            }
        }
    }

    assert!(captured.contains("30 90"), "captured={captured:?}");
    assert!(captured.contains("45 120"), "captured={captured:?}");
    assert!(captured.contains("DONE:ok"), "captured={captured:?}");

    session.close().await.unwrap();
    let _ = child.wait().await;
}

#[tokio::test]
async fn run_signal_terminates_entire_process_group_including_grandchildren() {
    let tmp = TempDir::new("signal");
    let ws = tmp.path().join("ws");
    let st = tmp.path().join("state");
    fs::create_dir_all(&ws).unwrap();

    let (mut child, session) = spawn_worker(&ws, &st).await;
    let pid_file = ws.join("grandchild.pid");

    let handle = session
        .start_run(RunStart {
            run_id: 21,
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                format!(
                    "sleep 30 & echo $! > {}; echo READY; wait",
                    pid_file.display()
                ),
            ],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();

    let (_stdin, mut output) = handle.split();
    let mut buf = String::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), output.next_event())
            .await
            .unwrap()
            .unwrap()
        {
            Some(RunEvent::Stdout(chunk)) => {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                if buf.contains("READY") {
                    break;
                }
            }
            other => panic!("unexpected event before READY: {other:?}"),
        }
    }

    let gc_pid_raw: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    session.send_signal(21, RunSignalKind::Term).await.unwrap();

    let complete = loop {
        match tokio::time::timeout(Duration::from_secs(5), output.next_event())
            .await
            .unwrap()
            .unwrap()
        {
            Some(RunEvent::Complete(c)) => break c,
            Some(_) => continue,
            None => panic!("stream ended without RunComplete"),
        }
    };
    assert_ne!(complete.exit_code, 0);

    // Wait briefly and verify grandchild process is also gone.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let gc_pid = Pid::from_raw(gc_pid_raw).unwrap();
    assert!(
        rustix::process::test_kill_process(gc_pid).is_err(),
        "grandchild {gc_pid_raw} should be terminated with its process group"
    );

    session.close().await.unwrap();
    let _ = child.wait().await;
}

#[tokio::test]
async fn relative_cwd_is_jailed_inside_workspace() {
    let tmp = TempDir::new("cwd");
    let ws = tmp.path().join("ws");
    let st = tmp.path().join("state");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, ws.join("escape-link")).unwrap();

    let (mut child, session) = spawn_worker(&ws, &st).await;

    // Valid subdir succeeds.
    let ok_run = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["pwd".to_string()],
            cwd: Some("sub".to_string()),
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let out = ok_run.wait_with_output().await.unwrap();
    assert_eq!(out.complete.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .ends_with("/sub")
    );

    // Parent escape and symlink escape both fail with InvalidPath.
    for bad in ["../outside", "/etc", "escape-link"] {
        let run = session
            .start_run(RunStart {
                run_id: 0,
                argv: vec!["pwd".to_string()],
                cwd: Some(bad.to_string()),
                env: Vec::new(),
                secrets: Vec::new(),
                git_credentials_enabled: false,
                stdin_closed: true,
                pty: None,
            })
            .await
            .unwrap();
        let err = run.wait_with_output().await.unwrap_err();
        assert!(
            matches!(
                err,
                ProtocolError::Remote {
                    code: ErrorCode::InvalidPath,
                    ..
                }
            ),
            "expected InvalidPath for `{bad}`, got {err:?}"
        );
    }

    session.close().await.unwrap();
    let _ = child.wait().await;
}

#[tokio::test]
async fn sync_plan_blob_fastpath_drift_recovery_and_remote_only_protection() {
    let tmp = TempDir::new("sync");
    let ws = tmp.path().join("ws");
    let st = tmp.path().join("state");
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::write(ws.join("node_modules/pkg/index.js"), b"keep-me").unwrap();
    fs::write(ws.join("remote-artifact.txt"), b"build-output").unwrap();

    let hello_data = b"hello world\n";
    let script_data = b"#!/bin/sh\necho hi\n";
    let entries_v1 = vec![
        SyncEntry {
            path: "bin/run.sh".to_string(),
            kind: SyncEntryKind::File {
                mode: 0o755,
                size: script_data.len() as u64,
                blake3: *blake3::hash(script_data).as_bytes(),
            },
        },
        SyncEntry {
            path: "src/hello.txt".to_string(),
            kind: SyncEntryKind::File {
                mode: 0o644,
                size: hello_data.len() as u64,
                blake3: *blake3::hash(hello_data).as_bytes(),
            },
        },
        SyncEntry {
            path: "src/link.txt".to_string(),
            kind: SyncEntryKind::Symlink {
                target: "hello.txt".to_string(),
            },
        },
    ];
    let digest_v1 = compute_manifest_digest(&entries_v1);

    // Session 1: initial push via SyncPlan + SyncBlob.
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(session.server_hello().manifest_digest, None);

        let resp = session
            .sync_plan(SyncPlanRequest::FullManifest {
                manifest_digest: digest_v1,
                entries: entries_v1.clone(),
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                scope: SyncScope::Workspace,
                clean_untracked_git_objects: false,
            })
            .await
            .unwrap();
        let (sync_id, paths) = match resp {
            SyncPlanResponse::NeedBlobs { sync_id, paths } => (sync_id, paths),
            other => panic!("expected NeedBlobs, got {other:?}"),
        };
        assert_eq!(paths, vec!["bin/run.sh", "src/hello.txt"]);

        let compressed = build_zstd_blob_stream(&[
            ("bin/run.sh", 0o755, script_data),
            ("src/hello.txt", 0o644, hello_data),
        ]);
        let mut writer = session
            .open_sync_blob(SyncBlobStart {
                sync_id,
                compression: SyncCompression::Zstd,
                scope: SyncScope::Workspace,
                direction: SyncBlobDirection::Push,
                pull_paths: Vec::new(),
            })
            .await
            .unwrap();
        writer.write_all(&compressed).await.unwrap();
        let ack = writer.finish().await.unwrap();
        assert_eq!(ack.files_written, 2);
        assert_eq!(ack.symlinks_updated, 1);
        assert_eq!(ack.manifest_digest, digest_v1);

        session.close().await.unwrap();
        let _ = child.wait().await;
    }

    assert_eq!(fs::read(ws.join("src/hello.txt")).unwrap(), hello_data);
    assert_eq!(
        fs::metadata(ws.join("bin/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        fs::read_link(ws.join("src/link.txt")).unwrap(),
        PathBuf::from("hello.txt")
    );

    // Session 2 (fresh worker process): 1-RTT CheckDigest fast-path hits UpToDate!
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(session.server_hello().manifest_digest, Some(digest_v1));
        assert_eq!(
            session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: digest_v1,
                    remote_only: Vec::new(),
                    sync_include: Vec::new(),
                    scope: SyncScope::Workspace,
                })
                .await
                .unwrap(),
            SyncPlanResponse::UpToDate
        );
        session.close().await.unwrap();
        let _ = child.wait().await;
    }

    // Mutate a synced file remotely on disk -> CheckDigest must detect drift and ask for FullManifest!
    fs::write(ws.join("src/hello.txt"), b"drifted-remotely").unwrap();
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(
            session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: digest_v1,
                    remote_only: Vec::new(),
                    sync_include: Vec::new(),
                    scope: SyncScope::Workspace,
                })
                .await
                .unwrap(),
            SyncPlanResponse::NeedFullManifest
        );
        // Deleting bin/run.sh from manifest while leaving src/hello.txt untouched only uploads src/hello.txt
        // and deletes bin/run.sh (pruning empty bin/) while preserving node_modules and remote-artifact.txt.
        let entries_v2 = vec![entries_v1[1].clone()];
        let digest_v2 = compute_manifest_digest(&entries_v2);
        let resp = session
            .sync_plan(SyncPlanRequest::FullManifest {
                manifest_digest: digest_v2,
                entries: entries_v2,
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                scope: SyncScope::Workspace,
                clean_untracked_git_objects: false,
            })
            .await
            .unwrap();
        let (sync_id, paths) = match resp {
            SyncPlanResponse::NeedBlobs { sync_id, paths } => (sync_id, paths),
            other => panic!("expected NeedBlobs, got {other:?}"),
        };
        assert_eq!(paths, vec!["src/hello.txt"]);

        let compressed = build_zstd_blob_stream(&[("src/hello.txt", 0o644, hello_data)]);
        let mut writer = session
            .open_sync_blob(SyncBlobStart {
                sync_id,
                compression: SyncCompression::Zstd,
                scope: SyncScope::Workspace,
                direction: SyncBlobDirection::Push,
                pull_paths: Vec::new(),
            })
            .await
            .unwrap();
        writer.write_all(&compressed).await.unwrap();
        let ack = writer.finish().await.unwrap();
        assert_eq!(ack.files_written, 1);
        assert_eq!(ack.files_deleted, 2); // bin/run.sh + src/link.txt

        session.close().await.unwrap();
        let _ = child.wait().await;
    }

    assert!(!ws.join("bin/run.sh").exists());
    assert!(
        !ws.join("bin").exists(),
        "empty parent dir should be pruned"
    );
    assert!(ws.join("node_modules/pkg/index.js").exists());
    assert!(ws.join("remote-artifact.txt").exists());

    // Mode-only chmod change (0o644 -> 0o755 with unchanged content) applies inline
    // without uploading blobs, updates disk permissions, and passes subsequent CheckDigest.
    let entries_v3 = vec![SyncEntry {
        path: "src/hello.txt".to_string(),
        kind: SyncEntryKind::File {
            mode: 0o755,
            size: hello_data.len() as u64,
            blake3: *blake3::hash(hello_data).as_bytes(),
        },
    }];
    let digest_v3 = compute_manifest_digest(&entries_v3);
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        let resp = session
            .sync_plan(SyncPlanRequest::FullManifest {
                manifest_digest: digest_v3,
                entries: entries_v3,
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                scope: SyncScope::Workspace,
                clean_untracked_git_objects: false,
            })
            .await
            .unwrap();
        assert_eq!(
            resp,
            SyncPlanResponse::Applied {
                deleted: 0,
                chmodded: 1,
                symlinks_updated: 0,
            }
        );
        assert_eq!(
            fs::metadata(ws.join("src/hello.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: digest_v3,
                    remote_only: Vec::new(),
                    sync_include: Vec::new(),
                    scope: SyncScope::Workspace,
                })
                .await
                .unwrap(),
            SyncPlanResponse::UpToDate
        );
        session.close().await.unwrap();
        let _ = child.wait().await;
    }
}

#[tokio::test]
async fn m2_check_digest_invalidates_on_remote_only_change_snapshot_prep_and_record_lock_hash() {
    let tmp = TempDir::new("m2-worker");
    let ws = tmp.path().join("ws");
    let st = tmp.path().join("state");
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::write(ws.join("node_modules/pkg/index.js"), b"dep").unwrap();
    fs::create_dir_all(ws.join("dist")).unwrap();
    fs::write(ws.join("dist/out.js"), b"generated").unwrap();

    let src_bytes = b"fn main() {}\n";
    let entries = vec![SyncEntry {
        path: "src/main.rs".to_string(),
        kind: SyncEntryKind::File {
            mode: 0o644,
            size: src_bytes.len() as u64,
            blake3: *blake3::hash(src_bytes).as_bytes(),
        },
    }];
    let digest = compute_manifest_digest(&entries);
    let rules_v1 = vec!["dist/".to_string()];

    // Sync initial files with configured remote_only rules + record lock hash.
    let lock_hash = "c".repeat(64);
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(session.server_hello().applied_lock_hash, None);

        let SyncPlanResponse::NeedBlobs { sync_id, .. } = session
            .sync_plan(SyncPlanRequest::FullManifest {
                manifest_digest: digest,
                entries: entries.clone(),
                remote_only: rules_v1.clone(),
                sync_include: Vec::new(),
                scope: SyncScope::Workspace,
                clean_untracked_git_objects: false,
            })
            .await
            .unwrap()
        else {
            panic!("expected NeedBlobs");
        };
        let blob = build_zstd_blob_stream(&[("src/main.rs", 0o644, src_bytes)]);
        let mut writer = session
            .open_sync_blob(SyncBlobStart {
                sync_id,
                compression: SyncCompression::Zstd,
                scope: SyncScope::Workspace,
                direction: SyncBlobDirection::Push,
                pull_paths: Vec::new(),
            })
            .await
            .unwrap();
        writer.write_all(&blob).await.unwrap();
        let _ = writer.finish().await.unwrap();

        // CheckDigest with same rules hits UpToDate, while changed rules return NeedFullManifest.
        assert_eq!(
            session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: digest,
                    remote_only: rules_v1.clone(),
                    sync_include: Vec::new(),
                    scope: SyncScope::Workspace,
                })
                .await
                .unwrap(),
            SyncPlanResponse::UpToDate
        );
        assert_eq!(
            session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: digest,
                    remote_only: vec!["dist/".to_string(), "extra/".to_string()],
                    sync_include: Vec::new(),
                    scope: SyncScope::Workspace,
                })
                .await
                .unwrap(),
            SyncPlanResponse::NeedFullManifest
        );

        // RecordLockHash rejects invalid hash and persists valid 64-hex hash.
        assert!(
            session
                .record_lock_hash("not-hex".to_string())
                .await
                .is_err()
        );
        session.record_lock_hash(lock_hash.clone()).await.unwrap();

        session.close().await.unwrap();
        let _ = child.wait().await;
    }

    // Fresh Worker advertises applied_lock_hash in ServerHello, then SnapshotPrep strips
    // synced source + sync-state.bin + applied-lock-hash while preserving remote-only dirs.
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(
            session.server_hello().applied_lock_hash.as_deref(),
            Some(lock_hash.as_str())
        );

        let prep = session.snapshot_prep(rules_v1).await.unwrap();
        assert_eq!(prep.files_removed, 1);
        assert_eq!(prep.dirs_pruned, 1);

        session.close().await.unwrap();
        let _ = child.wait().await;
    }

    assert!(!ws.join("src/main.rs").exists());
    assert!(!ws.join("src").exists());
    assert!(ws.join("node_modules/pkg/index.js").exists());
    assert!(ws.join("dist/out.js").exists());
    assert!(!st.join("sync-state.bin").exists());
    assert!(!st.join("applied-lock-hash").exists());

    // After SnapshotPrep, a fresh Worker reports neither manifest_digest nor applied_lock_hash.
    {
        let (mut child, session) = spawn_worker(&ws, &st).await;
        assert_eq!(session.server_hello().manifest_digest, None);
        assert_eq!(session.server_hello().applied_lock_hash, None);
        session.close().await.unwrap();
        let _ = child.wait().await;
    }
}
