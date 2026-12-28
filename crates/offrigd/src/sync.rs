use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use offrig_protocol::{
    BlobFileHeader, ENV_MAX_FRAME_BYTES, ENV_MAX_WRITEBACK_ENTRIES, ErrorCode, ErrorFrame,
    GlobRuleSet, ProtocolError, ProtocolLimits, RemoteOnlyMatch, RemoteOnlyRules,
    SnapshotPrepSummary, SyncBlobAck, SyncBlobDirection, SyncBlobReader, SyncBlobResponder,
    SyncBlobStart, SyncCompression, SyncEntry, SyncEntryKind, SyncPlanRequest, SyncPlanResponse,
    SyncScope, WritebackChange, WritebackChangeKind, WritebackCommitRequest,
    WritebackCommitResponse, WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse,
    compute_manifest_digest, decode_msgpack_bounded, normalize_file_mode, read_exact_bounded_sync,
    validate_git_relative_path, validate_relative_path, validate_relative_symlink_target,
    validate_safe_relative_path, validate_safe_symlink_target,
};
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

const SYNC_STATE_VERSION: u32 = 1;
const SYNC_STATE_FILE: &str = "sync-state.bin";
const GIT_STATE_FILE: &str = "git-state.bin";
const SYNC_LOCK_FILE: &str = "sync.lock";
const APPLIED_LOCK_HASH_FILE: &str = "applied-lock-hash";
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyncStateFile {
    version: u32,
    manifest_digest: [u8; 32],
    #[serde(default)]
    remote_only: Vec<String>,
    #[serde(default)]
    sync_include: Vec<String>,
    entries: BTreeMap<String, RecordedEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RecordedEntry {
    File {
        mode: u32,
        size: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        blake3: [u8; 32],
        #[serde(default)]
        remote_only_override: bool,
    },
    Symlink {
        target: String,
        #[serde(default)]
        remote_only_override: bool,
    },
}

impl RecordedEntry {
    fn remote_only_override(&self) -> bool {
        match self {
            Self::File {
                remote_only_override,
                ..
            }
            | Self::Symlink {
                remote_only_override,
                ..
            } => *remote_only_override,
        }
    }

    fn to_sync_entry_kind(&self) -> SyncEntryKind {
        match self {
            Self::File {
                mode, size, blake3, ..
            } => SyncEntryKind::File {
                mode: *mode,
                size: *size,
                blake3: *blake3,
            },
            Self::Symlink { target, .. } => SyncEntryKind::Symlink {
                target: target.clone(),
            },
        }
    }
}

struct StagedSyncPlan {
    scope: SyncScope,
    manifest_digest: [u8; 32],
    remote_only: Vec<String>,
    sync_include: Vec<String>,
    rules: RemoteOnlyRules,
    expected_entries: BTreeMap<String, SyncEntryKind>,
    needed_blobs: Vec<String>,
    chmod_updates: Vec<(String, u32)>,
    symlink_updates: Vec<(String, String)>,
    deletions: Vec<String>,
    clean_untracked_git_objects: bool,
}

struct SyncLockGuard {
    _file: File,
}

impl Drop for SyncLockGuard {
    fn drop(&mut self) {
        let _ = flock(&self._file, FlockOperation::Unlock);
    }
}

pub(crate) struct SyncManager {
    workspace_root: PathBuf,
    state_dir: PathBuf,
    next_sync_id: AtomicU64,
    nonce: AtomicU64,
    staged: Mutex<HashMap<u64, StagedSyncPlan>>,
}

impl SyncManager {
    pub(crate) fn new(workspace_root: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            workspace_root,
            state_dir,
            next_sync_id: AtomicU64::new(1),
            nonce: AtomicU64::new(1),
            staged: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub(crate) fn current_manifest_digest(&self) -> Option<[u8; 32]> {
        self.load_state(SyncScope::Workspace)
            .map(|s| s.manifest_digest)
    }

    pub(crate) fn current_git_manifest_digest(&self) -> Option<[u8; 32]> {
        self.load_state(SyncScope::Git).map(|s| s.manifest_digest)
    }

    pub(crate) fn current_applied_lock_hash(&self) -> Option<String> {
        let path = self.state_dir.join(APPLIED_LOCK_HASH_FILE);
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        is_valid_sha256_or_blake3_hex(trimmed).then(|| trimmed.to_string())
    }

    pub(crate) fn handle_snapshot_prep(
        &self,
        remote_only: Vec<String>,
        sync_include: Vec<String>,
    ) -> Result<SnapshotPrepSummary, ErrorFrame> {
        let rules = RemoteOnlyRules::new(&remote_only)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let include_rules = GlobRuleSet::new(&sync_include)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let _lock = self.acquire_lock()?;

        let mut files_removed = 0u64;
        let mut dirs_pruned = 0u64;

        if let Some(state) = self.load_state(SyncScope::Workspace) {
            for (path, recorded) in &state.entries {
                let classification = rules.classify(path, false);
                let should_strip = !classification.is_remote_only()
                    || (recorded.remote_only_override()
                        && classification != RemoteOnlyMatch::ExplicitRemoteOnly)
                    || include_rules.matches_file(path);
                if !should_strip {
                    continue;
                }
                let dest = match self.verify_no_symlink_ancestors(path, SyncScope::Workspace) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                match fs::symlink_metadata(&dest) {
                    Ok(meta) => {
                        if meta.file_type().is_dir() {
                            if fs::remove_dir(&dest).is_ok() {
                                dirs_pruned += 1;
                            }
                        } else {
                            fs::remove_file(&dest).map_err(|err| {
                                ErrorFrame::new(
                                    ErrorCode::SyncFailed,
                                    format!("SnapshotPrep failed deleting `{path}`: {err}"),
                                )
                            })?;
                            files_removed += 1;
                        }
                        dirs_pruned += self.prune_empty_ancestors(&dest, &rules);
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("SnapshotPrep failed inspecting `{path}`: {err}"),
                        ));
                    }
                }
            }
        }

        // Strip any synthesized `.git/` view so Deps Snapshots never bake repository metadata.
        files_removed += self.remove_workspace_git_dir()?;

        // Remove sync-state.bin, git-state.bin, and applied-lock-hash so the committed Deps
        // Snapshot starts clean and never carries stale sync bookkeeping from the builder.
        for file_name in [SYNC_STATE_FILE, GIT_STATE_FILE, APPLIED_LOCK_HASH_FILE] {
            let p = self.state_dir.join(file_name);
            if let Err(err) = fs::remove_file(&p)
                && err.kind() != io::ErrorKind::NotFound
            {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("SnapshotPrep failed removing `{}`: {err}", p.display()),
                ));
            }
        }

        Ok(SnapshotPrepSummary {
            files_removed,
            dirs_pruned,
        })
    }

    fn remove_workspace_git_dir(&self) -> Result<u64, ErrorFrame> {
        let git_path = self.workspace_root.join(".git");
        match fs::symlink_metadata(&git_path) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&git_path).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing `/workspace/.git`: {err}"),
                        )
                    })?;
                } else {
                    fs::remove_file(&git_path).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing `/workspace/.git`: {err}"),
                        )
                    })?;
                }
                Ok(1)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed inspecting `/workspace/.git`: {err}"),
            )),
        }
    }

    fn remove_workspace_git_objects_dir(&self) -> Result<(), ErrorFrame> {
        let git_path = self.workspace_root.join(".git");
        let Ok(git_meta) = fs::symlink_metadata(&git_path) else {
            return Ok(());
        };
        if !git_meta.file_type().is_dir() {
            return Ok(());
        }
        let objects_path = git_path.join("objects");
        match fs::symlink_metadata(&objects_path) {
            Ok(meta) => {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&objects_path).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing `/workspace/.git/objects`: {err}"),
                        )
                    })?;
                } else {
                    fs::remove_file(&objects_path).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing `/workspace/.git/objects`: {err}"),
                        )
                    })?;
                }
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed inspecting `/workspace/.git/objects`: {err}"),
            )),
        }
    }

    pub(crate) fn handle_record_lock_hash(&self, lock_hash: String) -> Result<(), ErrorFrame> {
        if !is_valid_sha256_or_blake3_hex(&lock_hash) {
            return Err(ErrorFrame::new(
                ErrorCode::InvalidRequest,
                format!("invalid lock_hash `{lock_hash}` (expected 64 lowercase hex characters)"),
            ));
        }
        let _lock = self.acquire_lock()?;
        fs::create_dir_all(&self.state_dir).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!(
                    "failed creating state dir `{}`: {err}",
                    self.state_dir.display()
                ),
            )
        })?;
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let tmp = self.state_dir.join(format!(
            ".applied-lock-hash.tmp.{}.{nonce}",
            std::process::id()
        ));
        let dest = self.state_dir.join(APPLIED_LOCK_HASH_FILE);
        fs::write(&tmp, format!("{lock_hash}\n")).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed writing temp applied-lock-hash: {err}"),
            )
        })?;
        fs::rename(&tmp, &dest).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed persisting applied-lock-hash: {err}"),
            )
        })?;
        Ok(())
    }

    pub(crate) fn handle_sync_plan(
        &self,
        req: SyncPlanRequest,
    ) -> Result<SyncPlanResponse, ErrorFrame> {
        let _lock = self.acquire_lock()?;
        match req {
            SyncPlanRequest::ClearGit => {
                let deleted = self.remove_workspace_git_dir()?;
                let p = self.state_dir.join(GIT_STATE_FILE);
                if let Err(err) = fs::remove_file(&p)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed removing `{}`: {err}", p.display()),
                    ));
                }
                Ok(SyncPlanResponse::Applied {
                    deleted,
                    chmodded: 0,
                    symlinks_updated: 0,
                })
            }
            SyncPlanRequest::CheckDigest {
                manifest_digest,
                remote_only,
                sync_include,
                scope,
            } => {
                if scope == SyncScope::Workspace {
                    RemoteOnlyRules::new(&remote_only)
                        .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
                    GlobRuleSet::new(&sync_include)
                        .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
                }
                let Some(state) = self.load_state(scope) else {
                    return Ok(SyncPlanResponse::NeedFullManifest);
                };
                if state.manifest_digest != manifest_digest {
                    return Ok(SyncPlanResponse::NeedFullManifest);
                }
                if scope == SyncScope::Workspace
                    && (state.remote_only != remote_only || state.sync_include != sync_include)
                {
                    return Ok(SyncPlanResponse::NeedFullManifest);
                }
                if self.verify_state_on_disk(&state) {
                    Ok(SyncPlanResponse::UpToDate)
                } else {
                    Ok(SyncPlanResponse::NeedFullManifest)
                }
            }
            SyncPlanRequest::FullManifest {
                manifest_digest,
                entries,
                remote_only,
                sync_include,
                scope,
                clean_untracked_git_objects,
            } => self.plan_full_manifest(
                scope,
                manifest_digest,
                entries,
                remote_only,
                sync_include,
                clean_untracked_git_objects,
            ),
        }
    }

    pub(crate) async fn handle_sync_blob(
        self: Arc<Self>,
        start: SyncBlobStart,
        mut reader: SyncBlobReader,
        responder: SyncBlobResponder,
        limits: ProtocolLimits,
    ) {
        if start.compression != SyncCompression::Zstd {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("unsupported sync compression {:?}", start.compression),
                ))
                .await;
            return;
        }

        if start.direction == SyncBlobDirection::Pull {
            self.handle_sync_blob_pull(start.pull_paths, responder)
                .await;
            return;
        }

        let staged = {
            let mut guard = self.staged.lock().expect("staged sync mutex poisoned");
            guard.remove(&start.sync_id)
        };
        let Some(staged) = staged else {
            let _ = responder
                .fail(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    format!("unknown or already-consumed sync_id {}", start.sync_id),
                ))
                .await;
            return;
        };

        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>(STREAM_CHANNEL_CAPACITY);
        let pump_task = tokio::spawn(async move {
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string())).await;
                        break;
                    }
                }
            }
        });

        let mgr = Arc::clone(&self);
        let apply_result =
            tokio::task::spawn_blocking(move || mgr.apply_blob_stream(staged, rx, &limits)).await;
        pump_task.abort();

        match apply_result {
            Ok(Ok(ack)) => {
                let _ = responder.finish(ack).await;
            }
            Ok(Err(err)) => {
                let _ = responder.fail(err).await;
            }
            Err(join_err) => {
                let _ = responder
                    .fail(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("sync apply task failed: {join_err}"),
                    ))
                    .await;
            }
        }
    }

    async fn handle_sync_blob_pull(
        self: Arc<Self>,
        pull_paths: Vec<String>,
        mut responder: SyncBlobResponder,
    ) {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_CAPACITY);
        let mgr = Arc::clone(&self);
        let encode_task =
            tokio::task::spawn_blocking(move || mgr.stream_pull_blobs(&pull_paths, tx));

        let mut stream_err = false;
        while let Some(chunk) = rx.recv().await {
            if responder.send_pull_data(&chunk).await.is_err() {
                stream_err = true;
                break;
            }
        }

        if stream_err {
            encode_task.abort();
            return;
        }

        match encode_task.await {
            Ok(Ok(files_written)) => {
                let _ = responder
                    .finish(SyncBlobAck {
                        files_written,
                        files_deleted: 0,
                        chmodded: 0,
                        symlinks_updated: 0,
                        manifest_digest: [0u8; 32],
                    })
                    .await;
            }
            Ok(Err(err)) => {
                let _ = responder.fail(err).await;
            }
            Err(join_err) => {
                let _ = responder
                    .fail(ErrorFrame::new(
                        ErrorCode::Internal,
                        format!("sync pull task failed: {join_err}"),
                    ))
                    .await;
            }
        }
    }

    fn stream_pull_blobs(
        &self,
        pull_paths: &[String],
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<u64, ErrorFrame> {
        let _lock = self.acquire_lock()?;
        let chan_writer = ChannelWriter::new(tx);
        let mut encoder = zstd::stream::write::Encoder::new(chan_writer, 3).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed initializing zstd encoder for pull: {err}"),
            )
        })?;

        let mut files_written = 0u64;
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        for rel_path in pull_paths {
            let full = self.verify_no_symlink_ancestors_safe(rel_path)?;
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(OFlags::NOFOLLOW.bits() as i32)
                .open(&full)
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed opening `{rel_path}` for pull: {err}"),
                    )
                })?;
            let meta = file.metadata().map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed stating `{rel_path}` for pull: {err}"),
                )
            })?;
            if !meta.file_type().is_file() {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("pull target `{rel_path}` is not a regular file"),
                ));
            }

            // Pass 1: hash open fd to get exact byte length + BLAKE3 without TOCTOU swaps.
            let mut hasher = blake3::Hasher::new();
            let mut total_len = 0u64;
            loop {
                let n = file.read(&mut buf).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed reading `{rel_path}` for pull hash: {err}"),
                    )
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                total_len += n as u64;
            }
            let hash = *hasher.finalize().as_bytes();
            file.seek(SeekFrom::Start(0)).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed rewinding `{rel_path}` for pull: {err}"),
                )
            })?;

            let header = BlobFileHeader {
                path: rel_path.clone(),
                mode: normalize_file_mode(meta.mode()),
                uncompressed_len: total_len,
                blake3: hash,
            };
            let header_bytes = rmp_serde::to_vec_named(&header).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::Internal,
                    format!("failed encoding pull BlobFileHeader: {err}"),
                )
            })?;
            let header_len = u32::try_from(header_bytes.len()).map_err(|_| {
                ErrorFrame::new(ErrorCode::SyncFailed, "pull BlobFileHeader exceeds u32")
            })?;
            encoder
                .write_all(&header_len.to_be_bytes())
                .and_then(|()| encoder.write_all(&header_bytes))
                .map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed writing pull header for `{rel_path}`: {err}"),
                    )
                })?;

            // Pass 2: stream exact `total_len` bytes from the same open fd.
            let mut remaining = total_len;
            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = file.read(&mut buf[..to_read]).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed streaming `{rel_path}` for pull: {err}"),
                    )
                })?;
                if n == 0 {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("file `{rel_path}` shrank while streaming pull"),
                    ));
                }
                encoder.write_all(&buf[..n]).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed encoding pull payload for `{rel_path}`: {err}"),
                    )
                })?;
                remaining -= n as u64;
            }
            files_written += 1;
        }

        encoder.write_all(&0u32.to_be_bytes()).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed writing pull terminator: {err}"),
            )
        })?;
        let mut inner = encoder.finish().map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed finishing zstd pull stream: {err}"),
            )
        })?;
        inner.flush().map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed flushing pull channel: {err}"),
            )
        })?;
        Ok(files_written)
    }

    pub(crate) fn handle_writeback_plan(
        &self,
        req: WritebackPlanRequest,
        limits: &ProtocolLimits,
    ) -> Result<WritebackPlanResponse, ErrorFrame> {
        let remote_only = RemoteOnlyRules::new(&req.remote_only)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let sync_include = GlobRuleSet::new(&req.sync_include)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let pull_globs = GlobRuleSet::new(&req.pull_globs)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let extra_prune = GlobRuleSet::new(&req.extra_prune_rules)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;

        if !req.include_synced_scope && pull_globs.is_empty() {
            return Ok(WritebackPlanResponse {
                changes: Vec::new(),
            });
        }

        let _lock = self.acquire_lock()?;
        let state = self.load_state(SyncScope::Workspace);
        let synced_entries = state
            .as_ref()
            .map(|s| &s.entries)
            .cloned()
            .unwrap_or_default();

        let mut changes = Vec::new();

        // Pass A: iterate latest committed `sync-state.bin` (`S`).
        // Skipping `D(p) == S(p)` guarantees edits committed by concurrent Runs are never
        // falsely attributed to this Run.
        for (path, rec) in &synced_entries {
            let eligible = req.include_synced_scope || pull_globs.matches_file(path);
            if !eligible {
                continue;
            }
            let full = self.workspace_root.join(path);
            let synced_base = Some(rec.to_sync_entry_kind());
            match self.stat_without_symlink_ancestors(path) {
                Ok(None) => {
                    changes.push(WritebackChange {
                        path: path.clone(),
                        in_synced_scope: true,
                        kind: WritebackChangeKind::Delete,
                        synced_base,
                    });
                }
                Err(err) => {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("WritebackPlan failed stating `{path}`: {err}"),
                    ));
                }
                Ok(Some(meta)) => {
                    if meta.file_type().is_file() {
                        let actual_mode = normalize_file_mode(meta.mode());
                        let actual_size = meta.len();
                        match rec {
                            RecordedEntry::File {
                                mode,
                                size,
                                mtime_sec,
                                mtime_nsec,
                                blake3,
                                ..
                            } => {
                                if actual_size == *size
                                    && *mtime_sec != 0
                                    && meta.mtime() == *mtime_sec
                                    && meta.mtime_nsec() == *mtime_nsec
                                {
                                    if actual_mode != *mode {
                                        changes.push(WritebackChange {
                                            path: path.clone(),
                                            in_synced_scope: true,
                                            kind: WritebackChangeKind::Chmod { mode: actual_mode },
                                            synced_base,
                                        });
                                    }
                                } else {
                                    let actual_hash = hash_file_blake3(&full).map_err(|err| {
                                        ErrorFrame::new(
                                            ErrorCode::SyncFailed,
                                            format!("WritebackPlan failed hashing `{path}`: {err}"),
                                        )
                                    })?;
                                    if &actual_hash == blake3 {
                                        if actual_mode != *mode {
                                            changes.push(WritebackChange {
                                                path: path.clone(),
                                                in_synced_scope: true,
                                                kind: WritebackChangeKind::Chmod {
                                                    mode: actual_mode,
                                                },
                                                synced_base,
                                            });
                                        }
                                    } else {
                                        changes.push(WritebackChange {
                                            path: path.clone(),
                                            in_synced_scope: true,
                                            kind: WritebackChangeKind::UpsertFile {
                                                mode: actual_mode,
                                                size: actual_size,
                                                blake3: Some(actual_hash),
                                            },
                                            synced_base,
                                        });
                                    }
                                }
                            }
                            RecordedEntry::Symlink { .. } => {
                                let actual_hash = hash_file_blake3(&full).map_err(|err| {
                                    ErrorFrame::new(
                                        ErrorCode::SyncFailed,
                                        format!("WritebackPlan failed hashing `{path}`: {err}"),
                                    )
                                })?;
                                changes.push(WritebackChange {
                                    path: path.clone(),
                                    in_synced_scope: true,
                                    kind: WritebackChangeKind::UpsertFile {
                                        mode: actual_mode,
                                        size: actual_size,
                                        blake3: Some(actual_hash),
                                    },
                                    synced_base,
                                });
                            }
                        }
                    } else if meta.file_type().is_symlink() {
                        let Ok(target_os) = fs::read_link(&full) else {
                            continue;
                        };
                        let Some(target) = target_os.to_str().map(str::to_owned) else {
                            continue;
                        };
                        if let RecordedEntry::Symlink { target: prev, .. } = rec
                            && prev == &target
                        {
                            continue;
                        }
                        if validate_relative_symlink_target(path, &target).is_ok() {
                            changes.push(WritebackChange {
                                path: path.clone(),
                                in_synced_scope: true,
                                kind: WritebackChangeKind::UpsertSymlink { target },
                                synced_base,
                            });
                        }
                    } else if meta.file_type().is_dir() {
                        // A previously synced file/symlink was replaced by a directory;
                        // delete the old file entry (Pass B will pick up children inside it).
                        changes.push(WritebackChange {
                            path: path.clone(),
                            in_synced_scope: true,
                            kind: WritebackChangeKind::Delete,
                            synced_base,
                        });
                    }
                }
            }
        }

        // Pass B: walk `/workspace` for newly-created files/symlinks not in `S`, using lazy
        // `blake3: None` hashing and enforcing `limits.max_writeback_entries`.
        let mut pass_b_count = 0usize;
        let mut dir_counts: HashMap<String, usize> = HashMap::new();
        let mut stack: Vec<(PathBuf, String)> = vec![(self.workspace_root.clone(), String::new())];

        while let Some((dir_abs, dir_rel)) = stack.pop() {
            let Ok(read_dir) = fs::read_dir(&dir_abs) else {
                continue;
            };
            let mut entries: Vec<(String, PathBuf)> = Vec::new();
            for entry in read_dir.flatten() {
                let name_os = entry.file_name();
                let Some(name) = name_os.to_str() else {
                    continue;
                };
                if name.starts_with(".offrig-sync-tmp.") {
                    continue;
                }
                let rel = if dir_rel.is_empty() {
                    name.to_string()
                } else {
                    format!("{dir_rel}/{name}")
                };
                entries.push((rel, entry.path()));
            }
            // Sort descending before pushing onto LIFO stack so traversal is ascending.
            entries.sort_by(|a, b| b.0.cmp(&a.0));

            for (rel, abs) in entries {
                let Ok(meta) = fs::symlink_metadata(&abs) else {
                    continue;
                };
                if meta.file_type().is_dir() {
                    let has_git_seg = rel.split('/').any(|s| s == ".git");
                    if has_git_seg {
                        if pull_globs.can_match_descendant_of(&rel) {
                            stack.push((abs, rel));
                        }
                        continue;
                    }
                    if !req.include_synced_scope {
                        if pull_globs.can_match_descendant_of(&rel) {
                            stack.push((abs, rel));
                        }
                        continue;
                    }
                    let wanted_by_override = sync_include.can_match_descendant_of(&rel)
                        || pull_globs.can_match_descendant_of(&rel);
                    if !wanted_by_override
                        && (remote_only.should_prune_dir(&rel)
                            || extra_prune.should_prune_dir(&rel))
                    {
                        continue;
                    }
                    stack.push((abs, rel));
                } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
                    if synced_entries.contains_key(&rel) {
                        continue;
                    }
                    let has_git_seg = rel.split('/').any(|s| s == ".git");
                    let in_synced_scope = req.include_synced_scope
                        && !has_git_seg
                        && (sync_include.matches_file(&rel)
                            || (!remote_only.is_remote_only(&rel)
                                && !extra_prune.matches_file(&rel)));
                    let in_pull_globs = pull_globs.matches_file(&rel);
                    if !in_synced_scope && !in_pull_globs {
                        continue;
                    }

                    let kind = if meta.file_type().is_file() {
                        WritebackChangeKind::UpsertFile {
                            mode: normalize_file_mode(meta.mode()),
                            size: meta.len(),
                            blake3: None,
                        }
                    } else {
                        let Ok(target_os) = fs::read_link(&abs) else {
                            continue;
                        };
                        let Some(target) = target_os.to_str().map(str::to_owned) else {
                            continue;
                        };
                        let valid = if in_synced_scope {
                            validate_relative_symlink_target(&rel, &target).is_ok()
                        } else {
                            validate_safe_symlink_target(&rel, &target).is_ok()
                        };
                        if !valid {
                            continue;
                        }
                        WritebackChangeKind::UpsertSymlink { target }
                    };

                    pass_b_count += 1;
                    let top_dir = rel
                        .split_once('/')
                        .map(|(head, _)| head.to_string())
                        .unwrap_or_else(|| ".".to_string());
                    *dir_counts.entry(top_dir).or_insert(0) += 1;

                    if pass_b_count > limits.max_writeback_entries {
                        let (largest_dir, largest_count) = dir_counts
                            .iter()
                            .max_by_key(|(_, count)| *count)
                            .map(|(d, c)| (d.as_str(), *c))
                            .unwrap_or((".", pass_b_count));
                        return Err(ErrorFrame::new(
                            ErrorCode::LimitExceeded,
                            format!(
                                "max_writeback_entries limit exceeded ({pass_b_count} > {}); \
                                 raise it via {ENV_MAX_WRITEBACK_ENTRIES} (largest directory: \
                                 `{largest_dir}` with {largest_count} entries; add generated \
                                 trees to `sync.remote_only` or `.gitignore`)",
                                limits.max_writeback_entries
                            ),
                        ));
                    }

                    changes.push(WritebackChange {
                        path: rel,
                        in_synced_scope,
                        kind,
                        synced_base: None,
                    });
                }
            }
        }

        changes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(WritebackPlanResponse { changes })
    }

    pub(crate) fn handle_writeback_hash_paths(
        &self,
        paths: Vec<String>,
    ) -> Result<Vec<WritebackHashEntry>, ErrorFrame> {
        let _lock = self.acquire_lock()?;
        let mut entries = Vec::with_capacity(paths.len());
        for rel_path in paths {
            let full = self.verify_no_symlink_ancestors_safe(&rel_path)?;
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let blake3 = hash_file_blake3(&full).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("WritebackHashPaths failed hashing `{rel_path}`: {err}"),
                )
            })?;
            entries.push(WritebackHashEntry {
                path: rel_path,
                mode: normalize_file_mode(meta.mode()),
                size: meta.len(),
                blake3,
            });
        }
        Ok(entries)
    }

    pub(crate) fn handle_writeback_commit(
        &self,
        req: WritebackCommitRequest,
    ) -> Result<WritebackCommitResponse, ErrorFrame> {
        let _lock = self.acquire_lock()?;
        if req.applied.is_empty() {
            return Ok(WritebackCommitResponse {
                manifest_digest: self
                    .load_state(SyncScope::Workspace)
                    .map(|s| s.manifest_digest),
            });
        }

        let rules = RemoteOnlyRules::new(&req.remote_only)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let mut state = self
            .load_state(SyncScope::Workspace)
            .unwrap_or_else(|| SyncStateFile {
                version: SYNC_STATE_VERSION,
                manifest_digest: [0u8; 32],
                remote_only: req.remote_only.clone(),
                sync_include: req.sync_include.clone(),
                entries: BTreeMap::new(),
            });

        for entry in req.applied {
            validate_relative_path(&entry.path)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            let remote_only_override = rules.is_remote_only(&entry.path);
            let full = self.workspace_root.join(&entry.path);
            match entry.kind {
                WritebackChangeKind::Delete => {
                    state.entries.remove(&entry.path);
                }
                WritebackChangeKind::UpsertFile {
                    mode,
                    size,
                    blake3: Some(hash),
                } => {
                    let norm_mode = normalize_file_mode(mode);
                    let (mtime_sec, mtime_nsec) = match fs::symlink_metadata(&full) {
                        Ok(meta)
                            if meta.file_type().is_file()
                                && meta.len() == size
                                && normalize_file_mode(meta.mode()) == norm_mode
                                && hash_file_blake3(&full).ok() == Some(hash) =>
                        {
                            (meta.mtime(), meta.mtime_nsec())
                        }
                        // Disk mutated concurrently between Plan and Commit: record zeroed
                        // mtime so the next Plan/CheckDigest re-hashes and never swallows
                        // the newer concurrent edit.
                        _ => (0, 0),
                    };
                    state.entries.insert(
                        entry.path,
                        RecordedEntry::File {
                            mode: norm_mode,
                            size,
                            mtime_sec,
                            mtime_nsec,
                            blake3: hash,
                            remote_only_override,
                        },
                    );
                }
                WritebackChangeKind::UpsertFile { blake3: None, .. } => {
                    return Err(ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "WritebackCommit for `{}` requires verified blake3 digest",
                            entry.path
                        ),
                    ));
                }
                WritebackChangeKind::Chmod { mode } => {
                    let norm_mode = normalize_file_mode(mode);
                    if let Some(RecordedEntry::File {
                        mode: rec_mode,
                        size,
                        mtime_sec,
                        mtime_nsec,
                        blake3,
                        ..
                    }) = state.entries.get_mut(&entry.path)
                    {
                        *rec_mode = norm_mode;
                        let matches_disk = fs::symlink_metadata(&full).ok().is_some_and(|meta| {
                            meta.file_type().is_file()
                                && meta.len() == *size
                                && normalize_file_mode(meta.mode()) == norm_mode
                                && hash_file_blake3(&full).ok() == Some(*blake3)
                        });
                        if matches_disk {
                            if let Ok(meta) = fs::symlink_metadata(&full) {
                                *mtime_sec = meta.mtime();
                                *mtime_nsec = meta.mtime_nsec();
                            }
                        } else {
                            *mtime_sec = 0;
                            *mtime_nsec = 0;
                        }
                    }
                }
                WritebackChangeKind::UpsertSymlink { target } => {
                    validate_relative_symlink_target(&entry.path, &target)
                        .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
                    state.entries.insert(
                        entry.path,
                        RecordedEntry::Symlink {
                            target,
                            remote_only_override,
                        },
                    );
                }
            }
        }

        let manifest_entries: Vec<SyncEntry> = state
            .entries
            .iter()
            .map(|(path, rec)| SyncEntry {
                path: path.clone(),
                kind: rec.to_sync_entry_kind(),
            })
            .collect();
        state.manifest_digest = compute_manifest_digest(&manifest_entries);
        self.save_state(SyncScope::Workspace, &state)?;

        Ok(WritebackCommitResponse {
            manifest_digest: Some(state.manifest_digest),
        })
    }

    fn plan_full_manifest(
        &self,
        scope: SyncScope,
        manifest_digest: [u8; 32],
        entries: Vec<SyncEntry>,
        remote_only: Vec<String>,
        sync_include: Vec<String>,
        clean_untracked_git_objects: bool,
    ) -> Result<SyncPlanResponse, ErrorFrame> {
        let rules = if scope == SyncScope::Workspace {
            RemoteOnlyRules::new(&remote_only)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?
        } else {
            RemoteOnlyRules::builtin()
        };
        if scope == SyncScope::Workspace {
            GlobRuleSet::new(&sync_include)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        }
        let mut incoming = BTreeMap::new();
        for entry in entries {
            validate_scoped_path(&entry.path, scope)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            if let SyncEntryKind::Symlink { ref target } = entry.kind {
                if scope == SyncScope::Git {
                    return Err(ErrorFrame::new(
                        ErrorCode::InvalidPath,
                        format!("git scope entry `{}` must be a regular file", entry.path),
                    ));
                }
                validate_relative_symlink_target(&entry.path, target)
                    .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            }
            if incoming.insert(entry.path.clone(), entry.kind).is_some() {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    format!("duplicate manifest path `{}`", entry.path),
                ));
            }
        }

        let prev_state = self.load_state(scope);
        let prev_entries = prev_state
            .as_ref()
            .map(|s| &s.entries)
            .cloned()
            .unwrap_or_default();

        let mut needed_blobs = Vec::new();
        let mut chmod_updates = Vec::new();
        let mut symlink_updates = Vec::new();

        for (path, kind) in &incoming {
            match kind {
                SyncEntryKind::File { mode, size, blake3 } => {
                    let norm_mode = normalize_file_mode(*mode);
                    match self.check_disk_file(
                        path,
                        prev_entries.get(path),
                        norm_mode,
                        *size,
                        blake3,
                    ) {
                        DiskFileState::MatchesExact => {}
                        DiskFileState::MatchesContentDifferentMode => {
                            chmod_updates.push((path.clone(), norm_mode));
                        }
                        DiskFileState::NeedsUpload => {
                            needed_blobs.push(path.clone());
                        }
                    }
                }
                SyncEntryKind::Symlink { target } => {
                    if !self.symlink_matches_disk(path, target) {
                        symlink_updates.push((path.clone(), target.clone()));
                    }
                }
            }
        }

        // Only delete paths that were previously synced in this scope.
        // In Workspace scope, allow deleting previously-synced override files inside built-in
        // Remote-only paths (e.g. `git rm` of a tracked file), while never deleting explicit
        // `sync.remote_only` user exclusions.
        let mut deletions = Vec::new();
        for (prev_path, prev_entry) in &prev_entries {
            if incoming.contains_key(prev_path) {
                continue;
            }
            if scope == SyncScope::Git {
                deletions.push(prev_path.clone());
            } else {
                let cls = rules.classify(prev_path, false);
                let allow_delete = !cls.is_remote_only()
                    || (prev_entry.remote_only_override()
                        && cls != RemoteOnlyMatch::ExplicitRemoteOnly);
                if allow_delete {
                    deletions.push(prev_path.clone());
                }
            }
        }

        if needed_blobs.is_empty() {
            if scope == SyncScope::Git && clean_untracked_git_objects {
                self.remove_workspace_git_objects_dir()?;
            }
            let (deleted, chmodded, symlinks_updated) = self.apply_metadata_and_deletions(
                scope,
                &chmod_updates,
                &symlink_updates,
                &deletions,
                &rules,
            )?;
            let new_state = self.build_recorded_state(
                scope,
                manifest_digest,
                remote_only,
                sync_include,
                &rules,
                &incoming,
            )?;
            self.save_state(scope, &new_state)?;
            return Ok(SyncPlanResponse::Applied {
                deleted,
                chmodded,
                symlinks_updated,
            });
        }

        let sync_id = self.next_sync_id.fetch_add(1, Ordering::Relaxed);
        let plan = StagedSyncPlan {
            scope,
            manifest_digest,
            remote_only,
            sync_include,
            rules,
            expected_entries: incoming,
            needed_blobs: needed_blobs.clone(),
            chmod_updates,
            symlink_updates,
            deletions,
            clean_untracked_git_objects,
        };
        self.staged
            .lock()
            .expect("staged sync mutex poisoned")
            .insert(sync_id, plan);

        Ok(SyncPlanResponse::NeedBlobs {
            sync_id,
            paths: needed_blobs,
        })
    }

    fn apply_blob_stream(
        &self,
        staged: StagedSyncPlan,
        rx: mpsc::Receiver<Result<Vec<u8>, String>>,
        limits: &ProtocolLimits,
    ) -> Result<SyncBlobAck, ErrorFrame> {
        // Hold the Sandbox sync lock across blob writes, metadata/deletions, and state
        // persistence so concurrent Runs never interleave partial sync states (ADR-0004).
        let _lock = self.acquire_lock()?;
        let chan_reader = ChannelReader::new(rx);
        let mut decoder = zstd::stream::read::Decoder::new(chan_reader).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed to initialize zstd decoder: {err}"),
            )
        })?;

        let mut expected_iter = staged.needed_blobs.iter();
        let mut files_written = 0u64;

        loop {
            let mut len_buf = [0u8; 4];
            decoder.read_exact(&mut len_buf).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed reading sync blob record header length: {err}"),
                )
            })?;
            let header_len = u32::from_be_bytes(len_buf) as usize;
            if header_len == 0 {
                break;
            }
            let header_bytes = read_exact_bounded_sync(
                &mut decoder,
                header_len,
                limits.max_frame_bytes,
                "max_frame_bytes",
                ENV_MAX_FRAME_BYTES,
            )
            .map_err(|err| match err {
                ProtocolError::LimitExceeded { .. } => err.to_error_frame(),
                other => ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed reading BlobFileHeader: {other}"),
                ),
            })?;
            let header: BlobFileHeader =
                decode_msgpack_bounded(&header_bytes, limits).map_err(|err| match err {
                    ProtocolError::LimitExceeded { .. } => err.to_error_frame(),
                    other => ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        format!("malformed BlobFileHeader: {other}"),
                    ),
                })?;

            validate_scoped_path(&header.path, staged.scope)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;

            let Some(expected_path) = expected_iter.next() else {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!(
                        "unexpected extra blob `{}` beyond planned file list",
                        header.path
                    ),
                ));
            };
            if expected_path != &header.path {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!(
                        "sync blob order mismatch: expected `{expected_path}`, got `{}`",
                        header.path
                    ),
                ));
            }

            let Some(SyncEntryKind::File {
                mode: expected_mode,
                size: expected_size,
                blake3: expected_hash,
            }) = staged.expected_entries.get(&header.path)
            else {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("blob `{}` is not a planned regular file", header.path),
                ));
            };

            if header.uncompressed_len != *expected_size || header.blake3 != *expected_hash {
                return Err(ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!(
                        "blob `{}` metadata does not match staged SyncPlan",
                        header.path
                    ),
                ));
            }

            let norm_mode = normalize_file_mode(*expected_mode);
            self.write_blob_file_atomically(
                staged.scope,
                &mut decoder,
                &header.path,
                norm_mode,
                header.uncompressed_len,
                &header.blake3,
            )?;
            files_written += 1;
        }

        if let Some(missing) = expected_iter.next() {
            return Err(ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("sync blob stream ended before receiving planned file `{missing}`"),
            ));
        }

        if staged.scope == SyncScope::Git && staged.clean_untracked_git_objects {
            self.remove_workspace_git_objects_dir()?;
        }

        let (files_deleted, chmodded, symlinks_updated) = self.apply_metadata_and_deletions(
            staged.scope,
            &staged.chmod_updates,
            &staged.symlink_updates,
            &staged.deletions,
            &staged.rules,
        )?;
        let new_state = self.build_recorded_state(
            staged.scope,
            staged.manifest_digest,
            staged.remote_only,
            staged.sync_include,
            &staged.rules,
            &staged.expected_entries,
        )?;
        self.save_state(staged.scope, &new_state)?;

        Ok(SyncBlobAck {
            files_written,
            files_deleted,
            chmodded,
            symlinks_updated,
            manifest_digest: staged.manifest_digest,
        })
    }

    fn write_blob_file_atomically<R: Read>(
        &self,
        scope: SyncScope,
        reader: &mut R,
        rel_path: &str,
        mode: u32,
        expected_len: u64,
        expected_hash: &[u8; 32],
    ) -> Result<(), ErrorFrame> {
        let dest = self.ensure_safe_parent_dirs(rel_path, scope)?;
        let parent = dest.parent().expect("relative path has parent");
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".offrig-sync-tmp.{}.{nonce}", std::process::id());
        let temp_path = parent.join(temp_name);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&temp_path)
            .map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed creating temp file for `{rel_path}`: {err}"),
                )
            })?;

        let write_res: Result<[u8; 32], ErrorFrame> = (|| {
            let mut hasher = blake3::Hasher::new();
            let mut remaining = expected_len;
            let mut buf = [0u8; STREAM_CHUNK_BYTES];
            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = reader.read(&mut buf[..to_read]).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed reading payload for `{rel_path}`: {err}"),
                    )
                })?;
                if n == 0 {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("unexpected EOF while streaming `{rel_path}`"),
                    ));
                }
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n]).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed writing `{rel_path}`: {err}"),
                    )
                })?;
                remaining -= n as u64;
            }
            file.flush().map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed flushing `{rel_path}`: {err}"),
                )
            })?;
            Ok(*hasher.finalize().as_bytes())
        })();

        let actual_hash = match write_res {
            Ok(h) => h,
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(&temp_path);
                return Err(err);
            }
        };

        if &actual_hash != expected_hash {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("BLAKE3 digest mismatch while writing `{rel_path}`"),
            ));
        }

        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let _ = fs::remove_file(&temp_path);
            return Err(ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed setting mode on `{rel_path}`: {err}"),
            ));
        }
        drop(file);

        // If an existing directory occupies the exact destination, remove it first.
        if let Ok(meta) = fs::symlink_metadata(&dest)
            && meta.file_type().is_dir()
        {
            fs::remove_dir_all(&dest).map_err(|err| {
                let _ = fs::remove_file(&temp_path);
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed replacing directory at `{rel_path}`: {err}"),
                )
            })?;
        }

        fs::rename(&temp_path, &dest).map_err(|err| {
            let _ = fs::remove_file(&temp_path);
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed atomically renaming `{rel_path}`: {err}"),
            )
        })?;
        Ok(())
    }

    fn apply_metadata_and_deletions(
        &self,
        scope: SyncScope,
        chmod_updates: &[(String, u32)],
        symlink_updates: &[(String, String)],
        deletions: &[String],
        rules: &RemoteOnlyRules,
    ) -> Result<(u64, u64, u64), ErrorFrame> {
        let mut chmodded = 0u64;
        for (path, mode) in chmod_updates {
            let dest = self.verify_no_symlink_ancestors(path, scope)?;
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_file()
            {
                fs::set_permissions(&dest, fs::Permissions::from_mode(*mode)).map_err(|err| {
                    ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed chmod `{path}`: {err}"),
                    )
                })?;
                chmodded += 1;
            }
        }

        let mut symlinks_updated = 0u64;
        for (path, target) in symlink_updates {
            if scope == SyncScope::Git {
                return Err(ErrorFrame::new(
                    ErrorCode::InvalidPath,
                    format!("git scope entry `{path}` must not be a symlink"),
                ));
            }
            validate_relative_symlink_target(path, target)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            let dest = self.ensure_safe_parent_dirs(path, scope)?;
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&dest).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing directory before symlink `{path}`: {err}"),
                        )
                    })?;
                } else {
                    fs::remove_file(&dest).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed removing file before symlink `{path}`: {err}"),
                        )
                    })?;
                }
            }
            symlink(target, &dest).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed creating symlink `{path}` -> `{target}`: {err}"),
                )
            })?;
            symlinks_updated += 1;
        }

        let mut deleted = 0u64;
        for path in deletions {
            if scope == SyncScope::Workspace
                && rules.classify(path, false) == RemoteOnlyMatch::ExplicitRemoteOnly
            {
                continue;
            }
            let dest = match self.verify_no_symlink_ancestors(path, scope) {
                Ok(p) => p,
                Err(_) => continue,
            };
            match fs::symlink_metadata(&dest) {
                Ok(meta) => {
                    if meta.file_type().is_dir() {
                        let _ = fs::remove_dir(&dest);
                    } else {
                        fs::remove_file(&dest).map_err(|err| {
                            ErrorFrame::new(
                                ErrorCode::SyncFailed,
                                format!("failed deleting `{path}`: {err}"),
                            )
                        })?;
                        deleted += 1;
                    }
                    let _ = self.prune_empty_ancestors(&dest, rules);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed inspecting `{path}` for deletion: {err}"),
                    ));
                }
            }
        }

        Ok((deleted, chmodded, symlinks_updated))
    }

    fn verify_no_symlink_ancestors(
        &self,
        rel_path: &str,
        scope: SyncScope,
    ) -> Result<PathBuf, ErrorFrame> {
        validate_scoped_path(rel_path, scope)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
        self.walk_ancestors_validated(rel_path, false)
    }

    fn verify_no_symlink_ancestors_safe(&self, rel_path: &str) -> Result<PathBuf, ErrorFrame> {
        validate_safe_relative_path(rel_path)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
        self.walk_ancestors_validated(rel_path, false)
    }

    fn ensure_safe_parent_dirs(
        &self,
        rel_path: &str,
        scope: SyncScope,
    ) -> Result<PathBuf, ErrorFrame> {
        validate_scoped_path(rel_path, scope)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
        self.walk_ancestors_validated(rel_path, true)
    }

    /// Stat `rel_path` without following intermediate symlink ancestors under `workspace_root`.
    /// Returns `Ok(None)` if `rel_path` is absent or any ancestor component is missing,
    /// a symlink, or otherwise not a real directory.
    fn stat_without_symlink_ancestors(&self, rel_path: &str) -> io::Result<Option<fs::Metadata>> {
        let mut cur = self.workspace_root.clone();
        let mut parts = rel_path.split('/').peekable();
        while let Some(component) = parts.next() {
            cur.push(component);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if parts.peek().is_none() {
                        return Ok(Some(meta));
                    }
                    if !meta.file_type().is_dir() {
                        return Ok(None);
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    fn walk_ancestors_validated(
        &self,
        rel_path: &str,
        create_missing: bool,
    ) -> Result<PathBuf, ErrorFrame> {
        if create_missing {
            fs::create_dir_all(&self.workspace_root).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed creating Worktree root: {err}"),
                )
            })?;
        }
        let mut cur = self.workspace_root.clone();
        let parts: Vec<&str> = rel_path.split('/').collect();
        for component in &parts[..parts.len().saturating_sub(1)] {
            cur.push(component);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(ErrorFrame::new(
                            ErrorCode::InvalidPath,
                            format!("refusing to traverse symlink ancestor in `{rel_path}`"),
                        ));
                    }
                    if !meta.file_type().is_dir() {
                        if !create_missing {
                            return Err(ErrorFrame::new(
                                ErrorCode::SyncFailed,
                                format!("ancestor of `{rel_path}` is not a directory"),
                            ));
                        }
                        fs::remove_file(&cur).map_err(|err| {
                            ErrorFrame::new(
                                ErrorCode::SyncFailed,
                                format!("failed replacing file with dir for `{rel_path}`: {err}"),
                            )
                        })?;
                        fs::create_dir(&cur).map_err(|err| {
                            ErrorFrame::new(
                                ErrorCode::SyncFailed,
                                format!("failed creating parent dir for `{rel_path}`: {err}"),
                            )
                        })?;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if create_missing {
                        fs::create_dir(&cur).map_err(|err| {
                            ErrorFrame::new(
                                ErrorCode::SyncFailed,
                                format!("failed creating parent dir for `{rel_path}`: {err}"),
                            )
                        })?;
                    }
                }
                Err(err) => {
                    return Err(ErrorFrame::new(
                        ErrorCode::SyncFailed,
                        format!("failed checking ancestor of `{rel_path}`: {err}"),
                    ));
                }
            }
        }
        cur.push(parts[parts.len() - 1]);
        Ok(cur)
    }

    fn prune_empty_ancestors(&self, deleted_path: &Path, rules: &RemoteOnlyRules) -> u64 {
        let mut pruned = 0u64;
        let mut cur = deleted_path.parent();
        while let Some(dir) = cur {
            if dir == self.workspace_root || !dir.starts_with(&self.workspace_root) {
                break;
            }
            if let Ok(rel) = dir.strip_prefix(&self.workspace_root)
                && let Some(rel_str) = rel.to_str()
                && rules.is_remote_only_dir(rel_str)
            {
                break;
            }
            if fs::remove_dir(dir).is_err() {
                break;
            }
            pruned += 1;
            cur = dir.parent();
        }
        pruned
    }

    fn verify_state_on_disk(&self, state: &SyncStateFile) -> bool {
        for (path, recorded) in &state.entries {
            let full = self.workspace_root.join(path);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                return false;
            };
            match recorded {
                RecordedEntry::File {
                    mode,
                    size,
                    mtime_sec,
                    mtime_nsec,
                    ..
                } => {
                    if !meta.file_type().is_file() {
                        return false;
                    }
                    if meta.len() != *size
                        || normalize_file_mode(meta.mode()) != *mode
                        || meta.mtime() != *mtime_sec
                        || meta.mtime_nsec() != *mtime_nsec
                    {
                        return false;
                    }
                }
                RecordedEntry::Symlink { target, .. } => {
                    if !meta.file_type().is_symlink() {
                        return false;
                    }
                    let Ok(actual) = fs::read_link(&full) else {
                        return false;
                    };
                    if actual.to_str() != Some(target.as_str()) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn check_disk_file(
        &self,
        rel_path: &str,
        prev: Option<&RecordedEntry>,
        expected_mode: u32,
        expected_size: u64,
        expected_hash: &[u8; 32],
    ) -> DiskFileState {
        let full = self.workspace_root.join(rel_path);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            return DiskFileState::NeedsUpload;
        };
        if !meta.file_type().is_file() || meta.len() != expected_size {
            return DiskFileState::NeedsUpload;
        }
        let actual_mode = normalize_file_mode(meta.mode());
        if let Some(RecordedEntry::File {
            size,
            mtime_sec,
            mtime_nsec,
            blake3,
            ..
        }) = prev
            && *size == expected_size
            && *mtime_sec == meta.mtime()
            && *mtime_nsec == meta.mtime_nsec()
            && blake3 == expected_hash
        {
            if actual_mode == expected_mode {
                return DiskFileState::MatchesExact;
            }
            return DiskFileState::MatchesContentDifferentMode;
        }

        // Disk file exists with matching size but no fresh stat match: re-hash to avoid redundant upload.
        match hash_file_blake3(&full) {
            Ok(actual_hash) if &actual_hash == expected_hash => {
                if actual_mode == expected_mode {
                    DiskFileState::MatchesExact
                } else {
                    DiskFileState::MatchesContentDifferentMode
                }
            }
            _ => DiskFileState::NeedsUpload,
        }
    }

    fn symlink_matches_disk(&self, rel_path: &str, expected_target: &str) -> bool {
        let full = self.workspace_root.join(rel_path);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            return false;
        };
        if !meta.file_type().is_symlink() {
            return false;
        }
        fs::read_link(&full)
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .as_deref()
            == Some(expected_target)
    }

    fn build_recorded_state(
        &self,
        scope: SyncScope,
        manifest_digest: [u8; 32],
        remote_only: Vec<String>,
        sync_include: Vec<String>,
        rules: &RemoteOnlyRules,
        incoming: &BTreeMap<String, SyncEntryKind>,
    ) -> Result<SyncStateFile, ErrorFrame> {
        let mut entries = BTreeMap::new();
        for (path, kind) in incoming {
            let remote_only_override = scope == SyncScope::Workspace && rules.is_remote_only(path);
            match kind {
                SyncEntryKind::File { mode, size, blake3 } => {
                    let full = self.workspace_root.join(path);
                    let meta = fs::symlink_metadata(&full).map_err(|err| {
                        ErrorFrame::new(
                            ErrorCode::SyncFailed,
                            format!("failed stating synced file `{path}`: {err}"),
                        )
                    })?;
                    entries.insert(
                        path.clone(),
                        RecordedEntry::File {
                            mode: normalize_file_mode(*mode),
                            size: *size,
                            mtime_sec: meta.mtime(),
                            mtime_nsec: meta.mtime_nsec(),
                            blake3: *blake3,
                            remote_only_override,
                        },
                    );
                }
                SyncEntryKind::Symlink { target } => {
                    entries.insert(
                        path.clone(),
                        RecordedEntry::Symlink {
                            target: target.clone(),
                            remote_only_override,
                        },
                    );
                }
            }
        }
        Ok(SyncStateFile {
            version: SYNC_STATE_VERSION,
            manifest_digest,
            remote_only,
            sync_include,
            entries,
        })
    }

    fn state_file_name(scope: SyncScope) -> &'static str {
        match scope {
            SyncScope::Workspace => SYNC_STATE_FILE,
            SyncScope::Git => GIT_STATE_FILE,
        }
    }

    fn load_state(&self, scope: SyncScope) -> Option<SyncStateFile> {
        let path = self.state_dir.join(Self::state_file_name(scope));
        let bytes = fs::read(path).ok()?;
        let state: SyncStateFile = rmp_serde::from_slice(&bytes).ok()?;
        (state.version == SYNC_STATE_VERSION).then_some(state)
    }

    fn save_state(&self, scope: SyncScope, state: &SyncStateFile) -> Result<(), ErrorFrame> {
        fs::create_dir_all(&self.state_dir).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!(
                    "failed creating state dir `{}`: {err}",
                    self.state_dir.display()
                ),
            )
        })?;
        let bytes = rmp_serde::to_vec_named(state).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::Internal,
                format!("failed encoding sync state: {err}"),
            )
        })?;
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let file_name = Self::state_file_name(scope);
        let tmp = self
            .state_dir
            .join(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));
        let dest = self.state_dir.join(file_name);
        fs::write(&tmp, &bytes).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed writing temp sync state: {err}"),
            )
        })?;
        fs::rename(&tmp, &dest).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed persisting sync state: {err}"),
            )
        })?;
        Ok(())
    }

    fn acquire_lock(&self) -> Result<SyncLockGuard, ErrorFrame> {
        fs::create_dir_all(&self.state_dir).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!(
                    "failed creating state dir `{}`: {err}",
                    self.state_dir.display()
                ),
            )
        })?;
        let lock_path = self.state_dir.join(SYNC_LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed opening `{}`: {err}", lock_path.display()),
                )
            })?;
        flock(&file, FlockOperation::LockExclusive).map_err(|err| {
            ErrorFrame::new(
                ErrorCode::SyncFailed,
                format!("failed locking `{}`: {err}", lock_path.display()),
            )
        })?;
        Ok(SyncLockGuard { _file: file })
    }
}

enum DiskFileState {
    MatchesExact,
    MatchesContentDifferentMode,
    NeedsUpload,
}

fn validate_scoped_path(path: &str, scope: SyncScope) -> Result<(), String> {
    match scope {
        SyncScope::Workspace => validate_relative_path(path),
        SyncScope::Git => validate_git_relative_path(path),
    }
}

/// Blocking `Write` adapter pushing compressed pull chunks into a bounded Tokio channel.
struct ChannelWriter {
    tx: mpsc::Sender<Vec<u8>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(STREAM_CHUNK_BYTES),
        }
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= STREAM_CHUNK_BYTES {
            let chunk: Vec<u8> = self.buf.drain(..STREAM_CHUNK_BYTES).collect();
            self.tx
                .blocking_send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pull receiver dropped"))?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .blocking_send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pull receiver dropped"))?;
        }
        Ok(())
    }
}

fn is_valid_sha256_or_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash_file_blake3(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Resolve the **Worker**'s state directory (explicit `--state-dir`, else `/var/lib/offrig`,
/// falling back to `/tmp/offrig-state` when `/var/lib/offrig` is not writable).
pub(crate) fn resolve_state_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    let preferred = PathBuf::from("/var/lib/offrig");
    if is_dir_writable(&preferred) {
        return preferred;
    }
    PathBuf::from("/tmp/offrig-state")
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".offrig-probe.{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Blocking `Read` adapter fed by a bounded Tokio `mpsc` channel for O(1)-memory
/// streaming `zstd` decompression inside `spawn_blocking`.
struct ChannelReader {
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Vec<u8>, String>>) -> Self {
        Self {
            rx,
            current: Vec::new(),
            offset: 0,
            eof: false,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(msg)) => {
                    self.eof = true;
                    return Err(io::Error::other(msg));
                }
                None => {
                    self.eof = true;
                    return Ok(0);
                }
            }
        }
        let available = &self.current[self.offset..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.offset += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "offrigd-sync-test-{label}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn recorded_file(bytes: &[u8]) -> RecordedEntry {
        RecordedEntry::File {
            mode: 0o644,
            size: bytes.len() as u64,
            mtime_sec: 0,
            mtime_nsec: 0,
            blake3: *blake3::hash(bytes).as_bytes(),
            remote_only_override: false,
        }
    }

    #[test]
    fn writeback_plan_handles_enotdir_when_dir_replaced_with_file_or_symlink() {
        let root = TempDirGuard::new("enotdir");
        let workspace = root.0.join("workspace");
        let state_dir = root.0.join("state");
        let external_dir = root.0.join("external");
        fs::create_dir_all(workspace.join("a/nested")).expect("create a/nested");
        fs::create_dir_all(workspace.join("b")).expect("create b");
        fs::create_dir_all(workspace.join("c")).expect("create c");
        fs::create_dir_all(workspace.join("d")).expect("create d");
        fs::create_dir_all(workspace.join("e")).expect("create e");
        fs::create_dir_all(workspace.join("other_dir")).expect("create other_dir");
        fs::create_dir_all(&external_dir).expect("create external dir");
        fs::write(workspace.join("target.txt"), b"target").expect("write target.txt");
        fs::write(workspace.join("other_dir/v"), b"same-content").expect("write other_dir/v");
        fs::write(external_dir.join("w"), b"outside").expect("write external/w");

        let hash_target = *blake3::hash(b"target").as_bytes();
        let target_meta = fs::symlink_metadata(workspace.join("target.txt")).expect("stat target");

        let mut entries = BTreeMap::new();
        entries.insert("a/x".to_string(), recorded_file(b"hello"));
        entries.insert("a/nested/y".to_string(), recorded_file(b"world"));
        entries.insert("b/z".to_string(), recorded_file(b"other"));
        entries.insert("c/w".to_string(), recorded_file(b"inside"));
        entries.insert("d/loop".to_string(), recorded_file(b"cycle"));
        entries.insert("e/v".to_string(), recorded_file(b"same-content"));
        entries.insert(
            "target.txt".to_string(),
            RecordedEntry::File {
                mode: normalize_file_mode(target_meta.mode()),
                size: target_meta.len(),
                mtime_sec: target_meta.mtime(),
                mtime_nsec: target_meta.mtime_nsec(),
                blake3: hash_target,
                remote_only_override: false,
            },
        );

        let sync = SyncManager::new(workspace.clone(), state_dir);
        sync.save_state(
            SyncScope::Workspace,
            &SyncStateFile {
                version: SYNC_STATE_VERSION,
                manifest_digest: [0u8; 32],
                remote_only: Vec::new(),
                sync_include: Vec::new(),
                entries,
            },
        )
        .expect("save sync state");

        // Replace directories with:
        // - `a`: regular file (ENOTDIR)
        // - `b`: symlink to regular file (ENOTDIR)
        // - `c`: symlink to external directory containing `w` (must not follow symlink ancestor)
        // - `d`: cyclic symlink `d -> d` (must not fail with ELOOP)
        // - `e`: symlink to in-workspace directory containing matching `v` (must still delete `e/v`)
        fs::remove_dir_all(workspace.join("a")).expect("remove dir a");
        fs::write(workspace.join("a"), b"now-a-file").expect("write file a");
        fs::remove_dir_all(workspace.join("b")).expect("remove dir b");
        symlink("target.txt", workspace.join("b")).expect("create symlink b");
        fs::remove_dir_all(workspace.join("c")).expect("remove dir c");
        symlink(&external_dir, workspace.join("c")).expect("create symlink c");
        fs::remove_dir_all(workspace.join("d")).expect("remove dir d");
        symlink("d", workspace.join("d")).expect("create cyclic symlink d");
        fs::remove_dir_all(workspace.join("e")).expect("remove dir e");
        symlink("other_dir", workspace.join("e")).expect("create in-workspace dir symlink e");

        let plan = sync
            .handle_writeback_plan(
                WritebackPlanRequest {
                    include_synced_scope: true,
                    remote_only: Vec::new(),
                    sync_include: Vec::new(),
                    pull_globs: Vec::new(),
                    extra_prune_rules: Vec::new(),
                },
                &ProtocolLimits::default(),
            )
            .expect(
                "WritebackPlan should treat non-dir and symlink-ancestor descendants as deleted",
            );

        let by_path: HashMap<&str, &WritebackChangeKind> = plan
            .changes
            .iter()
            .map(|c| (c.path.as_str(), &c.kind))
            .collect();

        assert_eq!(by_path.get("a/x"), Some(&&WritebackChangeKind::Delete));
        assert_eq!(
            by_path.get("a/nested/y"),
            Some(&&WritebackChangeKind::Delete)
        );
        assert_eq!(by_path.get("b/z"), Some(&&WritebackChangeKind::Delete));
        assert_eq!(by_path.get("c/w"), Some(&&WritebackChangeKind::Delete));
        assert_eq!(by_path.get("d/loop"), Some(&&WritebackChangeKind::Delete));
        assert_eq!(by_path.get("e/v"), Some(&&WritebackChangeKind::Delete));
        assert!(matches!(
            by_path.get("a"),
            Some(WritebackChangeKind::UpsertFile { size: 10, .. })
        ));
        assert_eq!(
            by_path.get("b"),
            Some(&&WritebackChangeKind::UpsertSymlink {
                target: "target.txt".to_string(),
            })
        );
        // External symlink target is intentionally skipped by Pass B.
        assert_eq!(by_path.get("c"), None);
        assert_eq!(
            by_path.get("d"),
            Some(&&WritebackChangeKind::UpsertSymlink {
                target: "d".to_string(),
            })
        );
        assert_eq!(
            by_path.get("e"),
            Some(&&WritebackChangeKind::UpsertSymlink {
                target: "other_dir".to_string(),
            })
        );
    }
}
