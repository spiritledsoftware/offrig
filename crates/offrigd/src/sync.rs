use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use offrig_protocol::{
    BlobFileHeader, ErrorCode, ErrorFrame, ProtocolLimits, RemoteOnlyRules, SnapshotPrepSummary,
    SyncBlobAck, SyncBlobReader, SyncBlobResponder, SyncBlobStart, SyncCompression, SyncEntry,
    SyncEntryKind, SyncPlanRequest, SyncPlanResponse, normalize_file_mode, validate_relative_path,
    validate_relative_symlink_target,
};
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

const SYNC_STATE_VERSION: u32 = 1;
const SYNC_STATE_FILE: &str = "sync-state.bin";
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
    },
    Symlink {
        target: String,
    },
}

struct StagedSyncPlan {
    manifest_digest: [u8; 32],
    remote_only: Vec<String>,
    rules: RemoteOnlyRules,
    expected_entries: BTreeMap<String, SyncEntryKind>,
    needed_blobs: Vec<String>,
    chmod_updates: Vec<(String, u32)>,
    symlink_updates: Vec<(String, String)>,
    deletions: Vec<String>,
}

struct SyncLockGuard {
    _file: File,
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
        self.load_state().map(|s| s.manifest_digest)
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
    ) -> Result<SnapshotPrepSummary, ErrorFrame> {
        let rules = RemoteOnlyRules::new(&remote_only)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let _lock = self.acquire_lock()?;

        let mut files_removed = 0u64;
        let mut dirs_pruned = 0u64;

        if let Some(state) = self.load_state() {
            for path in state.entries.keys() {
                if rules.is_remote_only(path) {
                    continue;
                }
                let dest = match self.verify_no_symlink_ancestors(path) {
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

        // Remove sync-state.bin and applied-lock-hash so the committed Deps Snapshot
        // starts clean and never carries stale sync bookkeeping from the builder.
        for file_name in [SYNC_STATE_FILE, APPLIED_LOCK_HASH_FILE] {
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
            SyncPlanRequest::CheckDigest {
                manifest_digest,
                remote_only,
            } => {
                RemoteOnlyRules::new(&remote_only)
                    .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
                let Some(state) = self.load_state() else {
                    return Ok(SyncPlanResponse::NeedFullManifest);
                };
                if state.manifest_digest != manifest_digest || state.remote_only != remote_only {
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
            } => self.plan_full_manifest(manifest_digest, entries, remote_only),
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

    fn plan_full_manifest(
        &self,
        manifest_digest: [u8; 32],
        entries: Vec<SyncEntry>,
        remote_only: Vec<String>,
    ) -> Result<SyncPlanResponse, ErrorFrame> {
        let rules = RemoteOnlyRules::new(&remote_only)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidRequest, msg))?;
        let mut incoming = BTreeMap::new();
        for entry in entries {
            validate_relative_path(&entry.path)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            if let SyncEntryKind::Symlink { ref target } = entry.kind {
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

        let prev_state = self.load_state();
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

        // Only delete paths that were previously synced from the local Worktree,
        // and never delete built-in or configured Remote-only paths.
        let mut deletions = Vec::new();
        for prev_path in prev_entries.keys() {
            if !incoming.contains_key(prev_path) && !rules.is_remote_only(prev_path) {
                deletions.push(prev_path.clone());
            }
        }

        if needed_blobs.is_empty() {
            let (deleted, chmodded, symlinks_updated) = self.apply_metadata_and_deletions(
                &chmod_updates,
                &symlink_updates,
                &deletions,
                &rules,
            )?;
            let new_state = self.build_recorded_state(manifest_digest, remote_only, &incoming)?;
            self.save_state(&new_state)?;
            return Ok(SyncPlanResponse::Applied {
                deleted,
                chmodded,
                symlinks_updated,
            });
        }

        let sync_id = self.next_sync_id.fetch_add(1, Ordering::Relaxed);
        let plan = StagedSyncPlan {
            manifest_digest,
            remote_only,
            rules,
            expected_entries: incoming,
            needed_blobs: needed_blobs.clone(),
            chmod_updates,
            symlink_updates,
            deletions,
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
            if header_len > limits.max_frame_bytes {
                return Err(ErrorFrame::new(
                    ErrorCode::LimitExceeded,
                    format!(
                        "max_frame_bytes limit exceeded ({header_len} > {}); raise it via {}",
                        limits.max_frame_bytes,
                        offrig_protocol::ENV_MAX_FRAME_BYTES
                    ),
                ));
            }
            let mut header_bytes = vec![0u8; header_len];
            decoder.read_exact(&mut header_bytes).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::SyncFailed,
                    format!("failed reading BlobFileHeader: {err}"),
                )
            })?;
            let header: BlobFileHeader = rmp_serde::from_slice(&header_bytes).map_err(|err| {
                ErrorFrame::new(
                    ErrorCode::InvalidRequest,
                    format!("malformed BlobFileHeader: {err}"),
                )
            })?;

            validate_relative_path(&header.path)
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

        let (files_deleted, chmodded, symlinks_updated) = self.apply_metadata_and_deletions(
            &staged.chmod_updates,
            &staged.symlink_updates,
            &staged.deletions,
            &staged.rules,
        )?;
        let new_state = self.build_recorded_state(
            staged.manifest_digest,
            staged.remote_only,
            &staged.expected_entries,
        )?;
        self.save_state(&new_state)?;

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
        reader: &mut R,
        rel_path: &str,
        mode: u32,
        expected_len: u64,
        expected_hash: &[u8; 32],
    ) -> Result<(), ErrorFrame> {
        let dest = self.ensure_safe_parent_dirs(rel_path)?;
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
        chmod_updates: &[(String, u32)],
        symlink_updates: &[(String, String)],
        deletions: &[String],
        rules: &RemoteOnlyRules,
    ) -> Result<(u64, u64, u64), ErrorFrame> {
        let mut chmodded = 0u64;
        for (path, mode) in chmod_updates {
            let dest = self.verify_no_symlink_ancestors(path)?;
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
            validate_relative_symlink_target(path, target)
                .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
            let dest = self.ensure_safe_parent_dirs(path)?;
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
            if rules.is_remote_only(path) {
                continue;
            }
            let dest = match self.verify_no_symlink_ancestors(path) {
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

    fn verify_no_symlink_ancestors(&self, rel_path: &str) -> Result<PathBuf, ErrorFrame> {
        self.walk_ancestors(rel_path, false)
    }

    fn ensure_safe_parent_dirs(&self, rel_path: &str) -> Result<PathBuf, ErrorFrame> {
        self.walk_ancestors(rel_path, true)
    }

    fn walk_ancestors(&self, rel_path: &str, create_missing: bool) -> Result<PathBuf, ErrorFrame> {
        validate_relative_path(rel_path)
            .map_err(|msg| ErrorFrame::new(ErrorCode::InvalidPath, msg))?;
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
                RecordedEntry::Symlink { target } => {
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
        manifest_digest: [u8; 32],
        remote_only: Vec<String>,
        incoming: &BTreeMap<String, SyncEntryKind>,
    ) -> Result<SyncStateFile, ErrorFrame> {
        let mut entries = BTreeMap::new();
        for (path, kind) in incoming {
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
                        },
                    );
                }
                SyncEntryKind::Symlink { target } => {
                    entries.insert(
                        path.clone(),
                        RecordedEntry::Symlink {
                            target: target.clone(),
                        },
                    );
                }
            }
        }
        Ok(SyncStateFile {
            version: SYNC_STATE_VERSION,
            manifest_digest,
            remote_only,
            entries,
        })
    }

    fn load_state(&self) -> Option<SyncStateFile> {
        let path = self.state_dir.join(SYNC_STATE_FILE);
        let bytes = fs::read(path).ok()?;
        let state: SyncStateFile = rmp_serde::from_slice(&bytes).ok()?;
        (state.version == SYNC_STATE_VERSION).then_some(state)
    }

    fn save_state(&self, state: &SyncStateFile) -> Result<(), ErrorFrame> {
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
        let tmp = self
            .state_dir
            .join(format!(".sync-state.tmp.{}.{nonce}", std::process::id()));
        let dest = self.state_dir.join(SYNC_STATE_FILE);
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
