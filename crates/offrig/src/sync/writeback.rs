//! Client-side smart **Write-back** engine with atomic exit-`124` conflict protection,
//! same-filesystem staged apply, pre-commit TOCTOU re-stat, `--ro`, `--pull <glob>`,
//! `--conflict`, and `offrig sync pull` (`ADR-0004`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use offrig_protocol::{
    BlobFileHeader, ENV_MAX_FRAME_BYTES, GlobRuleSet, ProtocolLimits, SyncBlobDirection,
    SyncBlobPullEvent, SyncBlobStart, SyncCompression, SyncEntryKind, SyncScope, WorkerSession,
    WritebackChange, WritebackChangeKind, WritebackCommitEntry, WritebackCommitRequest,
    WritebackPlanRequest, decode_msgpack_bounded, normalize_file_mode, read_exact_bounded_sync,
    validate_relative_path, validate_relative_symlink_target, validate_safe_relative_path,
    validate_safe_symlink_target,
};

use crate::config::SyncConflictPolicy;
use crate::error::OffrigError;
use crate::sync::ignore_matcher::{WorktreeIgnoreMatcher, collect_extra_prune_rules};
use crate::sync::index::{FileStatTuple, WatchedWorktreeIndex, WritebackIndexHook};
use crate::telemetry::WritebackStats;

const STAGE_NONCE_START: u64 = 1;
const HASH_BUF_BYTES: usize = 64 * 1024;
static STAGE_NONCE: AtomicU64 = AtomicU64::new(STAGE_NONCE_START);

/// Options controlling one **Write-back** pass (for `Run`, `shell`, or `sync pull`).
#[derive(Debug, Clone)]
pub struct WritebackOptions {
    pub ro: bool,
    pub pull_globs: Vec<String>,
    pub conflict_policy: SyncConflictPolicy,
    pub remote_only: Vec<String>,
    pub sync_include: Vec<String>,
    pub remote_exit_code: Option<i32>,
}

/// Outcome of executing smart **Write-back**.
#[derive(Debug)]
pub enum WritebackOutcome {
    /// Completed cleanly (or skipped / `KeepLocal` partial apply).
    Completed {
        stats: WritebackStats,
        new_remote_digest: Option<[u8; 32]>,
    },
    /// Aborted atomically under `--conflict=fail` with zero live local mutations (exit `124`).
    Conflict {
        stats: WritebackStats,
        error: OffrigError,
    },
}

/// Build a skipped `WritebackStats` record when **Write-back** is intentionally bypassed
/// (e.g. `--ro`, remote signal kill, OOM, transport disconnect).
pub fn skipped_writeback_stats(
    policy: SyncConflictPolicy,
    reason: impl Into<String>,
    remote_exit_code: Option<i32>,
) -> WritebackStats {
    WritebackStats {
        files_written: 0,
        files_deleted: 0,
        bytes_transferred: 0,
        duration_ms: 0,
        policy: policy.as_str().to_string(),
        skipped_reason: Some(reason.into()),
        conflicts: Vec::new(),
        remote_exit_code,
    }
}

/// Execute the 3-phase smart **Write-back** flow against `session`.
///
/// - `pre_run_manifest`: `Some(B)` for normal synced **Runs**; `None` for `offrig sync pull`
///   and `offrig shell --no-sync` (which treat `B := S`).
/// - `watched_index`: when running inside the **Local daemon**, acquires the index lock
///   around TOCTOU re-stat + local atomic commit and records 2 s stat-matched self-event
///   suppressions.
pub async fn run_writeback(
    session: &WorkerSession,
    worktree_root: &Path,
    opts: &WritebackOptions,
    pre_run_manifest: Option<&BTreeMap<String, SyncEntryKind>>,
    watched_index: Option<&WatchedWorktreeIndex>,
) -> Result<WritebackOutcome, OffrigError> {
    let started = Instant::now();
    let policy_str = opts.conflict_policy.as_str().to_string();

    if opts.ro && opts.pull_globs.is_empty() {
        return Ok(WritebackOutcome::Completed {
            stats: skipped_writeback_stats(
                opts.conflict_policy,
                "read_only",
                opts.remote_exit_code,
            ),
            new_remote_digest: None,
        });
    }

    let include_synced_scope = !opts.ro;
    let extra_prune_rules = if include_synced_scope {
        collect_extra_prune_rules(worktree_root)
    } else {
        Vec::new()
    };

    // Phase 1: stateless WritebackPlan on offrigd.
    let plan = session
        .writeback_plan(WritebackPlanRequest {
            remote_only: opts.remote_only.clone(),
            sync_include: opts.sync_include.clone(),
            pull_globs: opts.pull_globs.clone(),
            include_synced_scope,
            extra_prune_rules,
        })
        .await?;

    if plan.changes.is_empty() {
        return Ok(WritebackOutcome::Completed {
            stats: WritebackStats {
                files_written: 0,
                files_deleted: 0,
                bytes_transferred: 0,
                duration_ms: elapsed_ms(started),
                policy: policy_str,
                skipped_reason: None,
                conflicts: Vec::new(),
                remote_exit_code: None,
            },
            new_remote_digest: None,
        });
    }

    // Filter newly-created Pass B entries through sound top-down WorktreeIgnoreMatcher
    // and validate every path/symlink client-side before touching disk or downloading blobs.
    let include_rules = GlobRuleSet::new(&opts.sync_include)
        .map_err(|msg| OffrigError::Config(format!("invalid sync.include rule: {msg}")))?;
    let pull_rules = GlobRuleSet::new(&opts.pull_globs)
        .map_err(|msg| OffrigError::Cli(format!("invalid --pull glob: {msg}")))?;
    let mut ign_matcher = WorktreeIgnoreMatcher::new(worktree_root);

    let mut filtered: Vec<WritebackChange> = Vec::with_capacity(plan.changes.len());
    for mut change in plan.changes {
        // Newly-created Pass B files (`synced_base.is_none()`) in synced scope must pass
        // top-down `.gitignore`/`.offrigignore` unless matched by `sync.include`.
        if change.in_synced_scope
            && change.synced_base.is_none()
            && !include_rules.matches_file(&change.path)
            && ign_matcher.is_ignored(&change.path, false)
        {
            if pull_rules.matches_file(&change.path) {
                change.in_synced_scope = false;
            } else {
                continue;
            }
        }

        // Strict client-side path & symlink jailing.
        if change.in_synced_scope {
            validate_relative_path(&change.path).map_err(|msg| {
                OffrigError::Sync(format!("Worker returned invalid Write-back path: {msg}"))
            })?;
            if let WritebackChangeKind::UpsertSymlink { ref target } = change.kind {
                validate_relative_symlink_target(&change.path, target).map_err(|msg| {
                    OffrigError::Sync(format!("Worker returned invalid Write-back symlink: {msg}"))
                })?;
            }
        } else {
            validate_safe_relative_path(&change.path).map_err(|msg| {
                OffrigError::Sync(format!("Worker returned invalid --pull path: {msg}"))
            })?;
            if let WritebackChangeKind::UpsertSymlink { ref target } = change.kind {
                validate_safe_symlink_target(&change.path, target).map_err(|msg| {
                    OffrigError::Sync(format!("Worker returned invalid --pull symlink: {msg}"))
                })?;
            }
        }
        filtered.push(change);
    }

    if filtered.is_empty() {
        return Ok(WritebackOutcome::Completed {
            stats: WritebackStats {
                files_written: 0,
                files_deleted: 0,
                bytes_transferred: 0,
                duration_ms: elapsed_ms(started),
                policy: policy_str,
                skipped_reason: None,
                conflicts: Vec::new(),
                remote_exit_code: None,
            },
            new_remote_digest: None,
        });
    }

    // Collect planned deletes so an `UpsertFile`/`UpsertSymlink` replacing a deleted
    // local symlink ancestor can be inspected without traversing the symlink target.
    let empty_deletes: HashSet<String> = HashSet::new();
    let planned_deletes: HashSet<String> = filtered
        .iter()
        .filter(|c| matches!(c.kind, WritebackChangeKind::Delete))
        .map(|c| c.path.clone())
        .collect();

    // Snapshot local state for every candidate path, and find rare Pass B same-(size, mode)
    // collisions requiring targeted `WritebackHashPaths`.
    let mut local_snapshots: HashMap<String, LocalState> = HashMap::with_capacity(filtered.len());
    let mut hash_needed_paths: Vec<String> = Vec::new();
    for change in &filtered {
        let exempt = if is_symlink_ancestor_replacement_candidate(&change.kind) {
            &planned_deletes
        } else {
            &empty_deletes
        };
        let state = inspect_local_state(worktree_root, &change.path, exempt)?;
        if change.in_synced_scope
            && let WritebackChangeKind::UpsertFile {
                mode,
                size,
                blake3: None,
            } = change.kind
            && let LocalState::File { stat, .. } = &state
            && stat.size == size
            && stat.normalized_mode == normalize_file_mode(mode)
        {
            hash_needed_paths.push(change.path.clone());
        }
        local_snapshots.insert(change.path.clone(), state);
    }

    if !hash_needed_paths.is_empty() {
        let hashed = session.writeback_hash_paths(hash_needed_paths).await?;
        let hash_map: HashMap<String, [u8; 32]> =
            hashed.into_iter().map(|e| (e.path, e.blake3)).collect();
        for change in &mut filtered {
            if let WritebackChangeKind::UpsertFile { ref mut blake3, .. } = change.kind
                && blake3.is_none()
                && let Some(h) = hash_map.get(&change.path)
            {
                *blake3 = Some(*h);
            }
        }
    }

    // Evaluate conflict guard & AlreadyConverged for each change.
    // Evaluate `Delete` changes first so `approved_deletes` only contains deletes that
    // will actually run in Phase A — a skipped `Delete("a")` under `KeepLocal` must not
    // allow `UpsertFile("a/x")` to overwrite local file `a`.
    let mut to_apply: Vec<WritebackChange> = Vec::new();
    let mut converged_commits: Vec<WritebackCommitEntry> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut approved_deletes: HashSet<String> = HashSet::new();

    let (delete_changes, non_delete_changes): (Vec<WritebackChange>, Vec<WritebackChange>) =
        filtered
            .into_iter()
            .partition(|c| matches!(c.kind, WritebackChangeKind::Delete));

    for change in delete_changes.into_iter().chain(non_delete_changes) {
        let local = local_snapshots
            .get(&change.path)
            .expect("local state inspected");

        // 1. Check AlreadyConverged first (zero local mutation, no conflict).
        if is_already_converged(worktree_root, &change, local)? {
            if change.in_synced_scope {
                converged_commits.push(WritebackCommitEntry {
                    path: change.path,
                    kind: change.kind,
                });
            }
            continue;
        }

        // 2. Non-synced `--pull` paths overwrite directly without conflict gating.
        if !change.in_synced_scope {
            if matches!(change.kind, WritebackChangeKind::Delete) {
                approved_deletes.insert(change.path.clone());
            }
            to_apply.push(change);
            continue;
        }

        // 3. Synced-scope conflict check: require `local == B && local == S` and no file<->dir collision.
        let baseline_b = match pre_run_manifest {
            Some(m) => m.get(&change.path),
            None => change.synced_base.as_ref(),
        };
        let synced_s = change.synced_base.as_ref();

        let has_dir_collision =
            has_local_file_dir_collision(worktree_root, &change, local, &approved_deletes);
        let clean_against_b =
            local_matches_expected(worktree_root, &change.path, local, baseline_b)?;
        let clean_against_s = local_matches_expected(worktree_root, &change.path, local, synced_s)?;

        if !has_dir_collision && clean_against_b && clean_against_s {
            if matches!(change.kind, WritebackChangeKind::Delete) {
                approved_deletes.insert(change.path.clone());
            }
            to_apply.push(change);
        } else {
            match opts.conflict_policy {
                SyncConflictPolicy::Fail => conflicts.push(change.path),
                SyncConflictPolicy::KeepLocal => conflicts.push(change.path),
                SyncConflictPolicy::Overwrite => {
                    if matches!(change.kind, WritebackChangeKind::Delete) {
                        approved_deletes.insert(change.path.clone());
                    }
                    to_apply.push(change);
                }
            }
        }
    }

    if opts.conflict_policy == SyncConflictPolicy::Fail && !conflicts.is_empty() {
        conflicts.sort();
        let _ = session
            .writeback_commit(WritebackCommitRequest::default())
            .await;
        let stats = WritebackStats {
            files_written: 0,
            files_deleted: 0,
            bytes_transferred: 0,
            duration_ms: elapsed_ms(started),
            policy: policy_str,
            skipped_reason: None,
            conflicts: conflicts.clone(),
            remote_exit_code: opts.remote_exit_code,
        };
        return Ok(WritebackOutcome::Conflict {
            stats,
            error: OffrigError::WritebackConflict {
                paths: conflicts,
                remote_exit_code: opts.remote_exit_code,
            },
        });
    }

    // Re-verify symlink ancestors against only the `approved_deletes` that will actually
    // execute in Phase A (e.g., a `--pull` upsert under a symlink whose synced `Delete`
    // was skipped under `KeepLocal` must still be refused before pulling blobs).
    for change in &to_apply {
        let exempt = if is_symlink_ancestor_replacement_candidate(&change.kind) {
            &approved_deletes
        } else {
            &empty_deletes
        };
        verify_no_local_symlink_ancestors(worktree_root, &change.path, exempt)?;
    }

    // Phase 2: Pull required file blobs into a same-filesystem RAII staging directory.
    let pull_paths: Vec<String> = to_apply
        .iter()
        .filter(|c| matches!(c.kind, WritebackChangeKind::UpsertFile { .. }))
        .map(|c| c.path.clone())
        .collect();

    let staging = StagingDirGuard::create(worktree_root)?;
    let mut staged_files: HashMap<String, StagedFile> = HashMap::new();
    let mut bytes_transferred = 0u64;

    if !pull_paths.is_empty() {
        let mut pull_reader = session
            .open_sync_blob_pull(SyncBlobStart {
                sync_id: 0,
                compression: SyncCompression::Zstd,
                scope: SyncScope::Workspace,
                direction: SyncBlobDirection::Pull,
                pull_paths: pull_paths.clone(),
            })
            .await?;

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(16);
        let stage_dir_owned = staging.path().to_path_buf();
        let expected_paths = pull_paths.clone();
        let pull_limits = session.limits().clone();
        let decode_task = tokio::task::spawn_blocking(move || {
            decode_and_stage_pull_stream(&stage_dir_owned, &expected_paths, &pull_limits, rx)
        });

        let mut received_ack = false;
        while let Some(ev) = pull_reader.next_event().await? {
            match ev {
                SyncBlobPullEvent::Data(chunk) => {
                    bytes_transferred += chunk.len() as u64;
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                SyncBlobPullEvent::Ack(_ack) => {
                    received_ack = true;
                    break;
                }
            }
        }
        drop(tx);

        staged_files = decode_task
            .await
            .map_err(|err| OffrigError::Sync(format!("writeback decode task failed: {err}")))?
            .map_err(OffrigError::Sync)?;

        if !received_ack {
            return Err(OffrigError::Sync(
                "Write-back pull stream terminated without SyncBlobAck".to_string(),
            ));
        }
    }

    // Pre-commit TOCTOU re-stat + Atomic local commit (holding index_lock when in daemon).
    let commit_res = apply_staged_changes_atomically(
        worktree_root,
        opts.conflict_policy,
        &to_apply,
        &local_snapshots,
        &staged_files,
        watched_index,
    )?;

    match commit_res {
        LocalCommitResult::ToctouConflict(mut toctou_conflicts) => {
            toctou_conflicts.sort();
            let _ = session
                .writeback_commit(WritebackCommitRequest::default())
                .await;
            let stats = WritebackStats {
                files_written: 0,
                files_deleted: 0,
                bytes_transferred,
                duration_ms: elapsed_ms(started),
                policy: policy_str,
                skipped_reason: None,
                conflicts: toctou_conflicts.clone(),
                remote_exit_code: opts.remote_exit_code,
            };
            Ok(WritebackOutcome::Conflict {
                stats,
                error: OffrigError::WritebackConflict {
                    paths: toctou_conflicts,
                    remote_exit_code: opts.remote_exit_code,
                },
            })
        }
        LocalCommitResult::Committed {
            files_written,
            files_deleted,
            mut applied_commits,
            skipped_toctou_conflicts,
        } => {
            conflicts.extend(skipped_toctou_conflicts);
            conflicts.sort();
            applied_commits.extend(converged_commits);

            // Phase 3: Commit applied + AlreadyConverged synced-scope paths to offrigd.
            let commit_resp = session
                .writeback_commit(WritebackCommitRequest {
                    applied: applied_commits,
                    remote_only: opts.remote_only.clone(),
                    sync_include: opts.sync_include.clone(),
                })
                .await?;

            Ok(WritebackOutcome::Completed {
                stats: WritebackStats {
                    files_written,
                    files_deleted,
                    bytes_transferred,
                    duration_ms: elapsed_ms(started),
                    policy: policy_str,
                    skipped_reason: None,
                    conflicts,
                    remote_exit_code: None,
                },
                new_remote_digest: commit_resp.manifest_digest,
            })
        }
    }
}

#[derive(Debug, Clone)]
enum LocalState {
    Missing,
    Directory,
    File { stat: FileStatTuple },
    Symlink { target: String },
}

fn inspect_local_state(
    worktree_root: &Path,
    rel_path: &str,
    exempt_deletes: &HashSet<String>,
) -> Result<LocalState, OffrigError> {
    let mut cur = worktree_root.to_path_buf();
    let mut cur_rel = String::new();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    if exempt_deletes.contains(cur_rel.as_str()) {
                        // Phase A removes this symlink before creating parent dirs;
                        // stop walking without following its target and treat the nested
                        // path as locally missing.
                        return Ok(LocalState::Missing);
                    }
                    return Err(OffrigError::Sync(format!(
                        "refusing to traverse local symlink ancestor in `{rel_path}`"
                    )));
                }
                if !ft.is_dir() {
                    return Ok(LocalState::Missing);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(LocalState::Missing);
            }
            Err(err) => return Err(OffrigError::Io(err)),
        }
    }

    if let Some(last) = parts.last() {
        cur.push(last);
    }
    match fs::symlink_metadata(&cur) {
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(LocalState::Missing)
        }
        Err(err) => Err(OffrigError::Io(err)),
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_dir() {
                Ok(LocalState::Directory)
            } else if ft.is_symlink() {
                let target = fs::read_link(&cur)?
                    .to_str()
                    .map(str::to_owned)
                    .unwrap_or_default();
                Ok(LocalState::Symlink { target })
            } else if ft.is_file() {
                Ok(LocalState::File {
                    stat: FileStatTuple::from_metadata(&meta),
                })
            } else {
                Ok(LocalState::Missing)
            }
        }
    }
}

fn is_already_converged(
    worktree_root: &Path,
    change: &WritebackChange,
    local: &LocalState,
) -> Result<bool, OffrigError> {
    match (&change.kind, local) {
        (WritebackChangeKind::Delete, LocalState::Missing) => Ok(true),
        (
            WritebackChangeKind::UpsertSymlink { target },
            LocalState::Symlink { target: local_t },
        ) => Ok(target == local_t),
        (WritebackChangeKind::Chmod { mode }, LocalState::File { stat }) => {
            if stat.normalized_mode != normalize_file_mode(*mode) {
                return Ok(false);
            }
            // Only converged if content also matches the synced_base file!
            if let Some(SyncEntryKind::File { size, blake3, .. }) = &change.synced_base {
                if stat.size != *size {
                    return Ok(false);
                }
                let actual = hash_file(&worktree_root.join(&change.path))?;
                Ok(&actual == blake3)
            } else {
                Ok(false)
            }
        }
        (
            WritebackChangeKind::UpsertFile {
                mode,
                size,
                blake3: Some(remote_hash),
            },
            LocalState::File { stat },
        ) => {
            if stat.size != *size || stat.normalized_mode != normalize_file_mode(*mode) {
                return Ok(false);
            }
            let actual = hash_file(&worktree_root.join(&change.path))?;
            Ok(&actual == remote_hash)
        }
        _ => Ok(false),
    }
}

fn local_matches_expected(
    worktree_root: &Path,
    rel_path: &str,
    local: &LocalState,
    expected: Option<&SyncEntryKind>,
) -> Result<bool, OffrigError> {
    match (local, expected) {
        (LocalState::Missing, None) => Ok(true),
        (LocalState::File { stat }, Some(SyncEntryKind::File { mode, size, blake3 })) => {
            if stat.size != *size || stat.normalized_mode != normalize_file_mode(*mode) {
                return Ok(false);
            }
            let actual = hash_file(&worktree_root.join(rel_path))?;
            Ok(&actual == blake3)
        }
        (
            LocalState::Symlink { target: local_t },
            Some(SyncEntryKind::Symlink { target: exp_t }),
        ) => Ok(local_t == exp_t),
        _ => Ok(false),
    }
}

fn has_local_file_dir_collision(
    worktree_root: &Path,
    change: &WritebackChange,
    local: &LocalState,
    approved_deletes: &HashSet<String>,
) -> bool {
    // Target itself is a local directory when writing a file or symlink.
    if matches!(
        change.kind,
        WritebackChangeKind::UpsertFile { .. } | WritebackChangeKind::UpsertSymlink { .. }
    ) && matches!(local, LocalState::Directory)
    {
        return true;
    }

    // Any ancestor component of the target is a local non-directory not being deleted in this plan.
    if matches!(
        change.kind,
        WritebackChangeKind::UpsertFile { .. } | WritebackChangeKind::UpsertSymlink { .. }
    ) {
        let parts: Vec<&str> = change.path.split('/').collect();
        let mut cur_rel = String::new();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            match fs::symlink_metadata(worktree_root.join(&cur_rel)) {
                Ok(meta) if !meta.file_type().is_dir() => {
                    if approved_deletes.contains(cur_rel.as_str()) {
                        // Phase A removes this non-dir (file or symlink) before creating
                        // parent dirs; stop walking so we never traverse a symlink target.
                        break;
                    }
                    return true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    false
}

fn is_symlink_ancestor_replacement_candidate(kind: &WritebackChangeKind) -> bool {
    matches!(
        kind,
        WritebackChangeKind::UpsertFile { .. } | WritebackChangeKind::UpsertSymlink { .. }
    )
}

fn verify_no_local_symlink_ancestors(
    worktree_root: &Path,
    rel_path: &str,
    exempt_deletes: &HashSet<String>,
) -> Result<(), OffrigError> {
    let mut cur = worktree_root.to_path_buf();
    let mut cur_rel = String::new();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if exempt_deletes.contains(cur_rel.as_str()) {
                    // Phase A removes this symlink before creating parent dirs;
                    // stop walking immediately so we never traverse its target.
                    return Ok(());
                }
                return Err(OffrigError::Sync(format!(
                    "refusing to traverse local symlink ancestor in `{rel_path}`"
                )));
            }
            Ok(meta) if !meta.file_type().is_dir() => return Ok(()),
            Err(_) => return Ok(()),
            Ok(_) => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Same-FS staging directory & pull decoder
// ---------------------------------------------------------------------------

struct StagingDirGuard {
    dir: PathBuf,
}

impl StagingDirGuard {
    fn create(worktree_root: &Path) -> Result<Self, OffrigError> {
        let nonce = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir = worktree_root.join(format!(
            ".offrig-writeback-stage.{}.{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct StagedFile {
    temp_path: PathBuf,
    mode: u32,
    size: u64,
    blake3: [u8; 32],
}

struct PullChannelReader {
    rx: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl Read for PullChannelReader {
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
        let avail = &self.current[self.offset..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.offset += n;
        Ok(n)
    }
}

fn decode_and_stage_pull_stream(
    stage_dir: &Path,
    expected_paths: &[String],
    limits: &ProtocolLimits,
    rx: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
) -> Result<HashMap<String, StagedFile>, String> {
    let reader = PullChannelReader {
        rx,
        current: Vec::new(),
        offset: 0,
        eof: false,
    };
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(|err| format!("failed initializing pull zstd decoder: {err}"))?;

    let mut staged = HashMap::with_capacity(expected_paths.len());
    let mut expected_iter = expected_paths.iter();
    let mut buf = [0u8; HASH_BUF_BYTES];

    loop {
        let mut len_buf = [0u8; 4];
        decoder
            .read_exact(&mut len_buf)
            .map_err(|err| format!("failed reading pull header length: {err}"))?;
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
        .map_err(|err| format!("failed reading pull BlobFileHeader: {err}"))?;
        let header: BlobFileHeader = decode_msgpack_bounded(&header_bytes, limits)
            .map_err(|err| format!("malformed pull BlobFileHeader: {err}"))?;

        let Some(expected_path) = expected_iter.next() else {
            return Err(format!(
                "Worker sent unexpected extra pull blob `{}`",
                header.path
            ));
        };
        if expected_path != &header.path {
            return Err(format!(
                "pull blob order mismatch: expected `{expected_path}`, got `{}`",
                header.path
            ));
        }

        let idx = staged.len();
        let temp_path = stage_dir.join(format!("blob-{idx}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|err| format!("failed creating staged file for `{}`: {err}", header.path))?;

        let mut hasher = blake3::Hasher::new();
        let mut remaining = header.uncompressed_len;
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = decoder
                .read(&mut buf[..to_read])
                .map_err(|err| format!("failed reading pull data for `{}`: {err}", header.path))?;
            if n == 0 {
                return Err(format!(
                    "unexpected EOF in pull stream for `{}`",
                    header.path
                ));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|err| format!("failed writing staged `{}`: {err}", header.path))?;
            remaining -= n as u64;
        }
        file.flush()
            .map_err(|err| format!("failed flushing staged `{}`: {err}", header.path))?;

        let actual_hash = *hasher.finalize().as_bytes();
        if actual_hash != header.blake3 {
            return Err(format!(
                "BLAKE3 digest mismatch on pulled blob `{}`",
                header.path
            ));
        }
        let norm_mode = normalize_file_mode(header.mode);
        file.set_permissions(fs::Permissions::from_mode(norm_mode))
            .map_err(|err| format!("failed chmod staged `{}`: {err}", header.path))?;
        drop(file);

        staged.insert(
            header.path,
            StagedFile {
                temp_path,
                mode: norm_mode,
                size: header.uncompressed_len,
                blake3: actual_hash,
            },
        );
    }

    if let Some(missing) = expected_iter.next() {
        return Err(format!(
            "pull stream ended before receiving planned file `{missing}`"
        ));
    }
    Ok(staged)
}

// ---------------------------------------------------------------------------
// Pre-commit TOCTOU re-stat + atomic local commit
// ---------------------------------------------------------------------------

enum LocalCommitResult {
    ToctouConflict(Vec<String>),
    Committed {
        files_written: u64,
        files_deleted: u64,
        applied_commits: Vec<WritebackCommitEntry>,
        skipped_toctou_conflicts: Vec<String>,
    },
}

fn apply_staged_changes_atomically(
    worktree_root: &Path,
    policy: SyncConflictPolicy,
    changes: &[WritebackChange],
    precheck: &HashMap<String, LocalState>,
    staged_files: &HashMap<String, StagedFile>,
    watched_index: Option<&WatchedWorktreeIndex>,
) -> Result<LocalCommitResult, OffrigError> {
    let run_inner =
        |mut hook: Option<&mut WritebackIndexHook<'_>>| -> Result<LocalCommitResult, OffrigError> {
            // 1. Pre-commit TOCTOU re-stat check before mutating any live file!
            // Check `Delete` changes first so `active_deletes` reflects only deletes that
            // will actually execute in Phase A, catching concurrent local file/dir collisions.
            let mut toctou_conflicts = Vec::new();
            let mut active_changes: Vec<&WritebackChange> = Vec::with_capacity(changes.len());
            let empty_deletes: HashSet<String> = HashSet::new();
            let mut active_deletes: HashSet<String> = HashSet::new();

            for change in changes
                .iter()
                .filter(|c| matches!(c.kind, WritebackChangeKind::Delete))
                .chain(
                    changes
                        .iter()
                        .filter(|c| !matches!(c.kind, WritebackChangeKind::Delete)),
                )
            {
                let exempt = if is_symlink_ancestor_replacement_candidate(&change.kind) {
                    &active_deletes
                } else {
                    &empty_deletes
                };
                if change.in_synced_scope && policy != SyncConflictPolicy::Overwrite {
                    let now_state = match inspect_local_state(worktree_root, &change.path, exempt) {
                        Ok(state) => state,
                        Err(_)
                            if is_symlink_ancestor_replacement_candidate(&change.kind)
                                && has_conflicted_ancestor(&change.path, &toctou_conflicts) =>
                        {
                            toctou_conflicts.push(change.path.clone());
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    let prev = precheck.get(&change.path).expect("precheck entry exists");
                    let has_dir_collision = has_local_file_dir_collision(
                        worktree_root,
                        change,
                        &now_state,
                        &active_deletes,
                    );
                    if !local_state_unchanged(prev, &now_state) || has_dir_collision {
                        toctou_conflicts.push(change.path.clone());
                        continue;
                    }
                } else {
                    verify_no_local_symlink_ancestors(worktree_root, &change.path, exempt)?;
                }
                if matches!(change.kind, WritebackChangeKind::Delete) {
                    active_deletes.insert(change.path.clone());
                }
                active_changes.push(change);
            }

            if policy == SyncConflictPolicy::Fail && !toctou_conflicts.is_empty() {
                return Ok(LocalCommitResult::ToctouConflict(toctou_conflicts));
            }

            let mut files_written = 0u64;
            let mut files_deleted = 0u64;
            let mut applied_commits = Vec::new();

            // Phase A: Deletes first (so file->dir replacements succeed cleanly).
            for change in &active_changes {
                if !matches!(change.kind, WritebackChangeKind::Delete) {
                    continue;
                }
                verify_no_local_symlink_ancestors(worktree_root, &change.path, &empty_deletes)?;
                let dest = worktree_root.join(&change.path);
                match fs::symlink_metadata(&dest) {
                    Ok(meta) if !meta.file_type().is_dir() => {
                        fs::remove_file(&dest)?;
                        files_deleted += 1;
                        prune_empty_local_ancestors(worktree_root, &dest);
                    }
                    _ => {}
                }
                if let Some(h) = hook.as_deref_mut() {
                    h.record_deleted(&change.path, change.in_synced_scope);
                }
                if change.in_synced_scope {
                    applied_commits.push(WritebackCommitEntry {
                        path: change.path.clone(),
                        kind: WritebackChangeKind::Delete,
                    });
                }
            }

            // Phase B: File renames from same-FS staging dir.
            for change in &active_changes {
                let WritebackChangeKind::UpsertFile { .. } = change.kind else {
                    continue;
                };
                let staged = staged_files.get(&change.path).ok_or_else(|| {
                    OffrigError::Sync(format!("missing staged blob `{}`", change.path))
                })?;
                let dest =
                    ensure_local_parent_dirs(worktree_root, &change.path, hook.as_deref_mut())?;
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_dir()
                {
                    fs::remove_dir_all(&dest)?;
                }
                fs::rename(&staged.temp_path, &dest)?;
                files_written += 1;
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    let stat = FileStatTuple::from_metadata(&meta);
                    if let Some(h) = hook.as_deref_mut() {
                        h.record_file_written(
                            &change.path,
                            stat,
                            staged.blake3,
                            change.in_synced_scope,
                        );
                    }
                }
                if change.in_synced_scope {
                    applied_commits.push(WritebackCommitEntry {
                        path: change.path.clone(),
                        kind: WritebackChangeKind::UpsertFile {
                            mode: staged.mode,
                            size: staged.size,
                            blake3: Some(staged.blake3),
                        },
                    });
                }
            }

            // Phase C: Atomic symlink updates (temp symlink in parent + rename).
            for change in &active_changes {
                let WritebackChangeKind::UpsertSymlink { ref target } = change.kind else {
                    continue;
                };
                let dest =
                    ensure_local_parent_dirs(worktree_root, &change.path, hook.as_deref_mut())?;
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_dir()
                {
                    fs::remove_dir_all(&dest)?;
                }
                let parent = dest.parent().unwrap_or(worktree_root);
                let nonce = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
                let tmp_link =
                    parent.join(format!(".offrig-link-tmp.{}.{nonce}", std::process::id()));
                symlink(target, &tmp_link)?;
                if let Err(err) = fs::rename(&tmp_link, &dest) {
                    let _ = fs::remove_file(&tmp_link);
                    return Err(OffrigError::Io(err));
                }
                files_written += 1;
                if let Some(h) = hook.as_deref_mut() {
                    h.record_symlink_written(&change.path, target, change.in_synced_scope);
                }
                if change.in_synced_scope {
                    applied_commits.push(WritebackCommitEntry {
                        path: change.path.clone(),
                        kind: WritebackChangeKind::UpsertSymlink {
                            target: target.clone(),
                        },
                    });
                }
            }

            // Phase D: Mode-only chmod updates.
            for change in &active_changes {
                let WritebackChangeKind::Chmod { mode } = change.kind else {
                    continue;
                };
                verify_no_local_symlink_ancestors(worktree_root, &change.path, &empty_deletes)?;
                let dest = worktree_root.join(&change.path);
                let norm_mode = normalize_file_mode(mode);
                if let Ok(meta) = fs::symlink_metadata(&dest)
                    && meta.file_type().is_file()
                {
                    fs::set_permissions(&dest, fs::Permissions::from_mode(norm_mode))?;
                    files_written += 1;
                    if let Ok(updated_meta) = fs::symlink_metadata(&dest)
                        && let Ok(hash) = hash_file(&dest)
                        && let Some(h) = hook.as_deref_mut()
                    {
                        h.record_file_written(
                            &change.path,
                            FileStatTuple::from_metadata(&updated_meta),
                            hash,
                            change.in_synced_scope,
                        );
                    }
                }
                if change.in_synced_scope {
                    applied_commits.push(WritebackCommitEntry {
                        path: change.path.clone(),
                        kind: WritebackChangeKind::Chmod { mode: norm_mode },
                    });
                }
            }

            Ok(LocalCommitResult::Committed {
                files_written,
                files_deleted,
                applied_commits,
                skipped_toctou_conflicts: toctou_conflicts,
            })
        };

    if let Some(idx) = watched_index {
        idx.with_writeback_lock(|hook| run_inner(Some(hook)))
    } else {
        run_inner(None)
    }
}

fn has_conflicted_ancestor(rel_path: &str, conflicts: &[String]) -> bool {
    let mut cur = String::new();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        if conflicts.iter().any(|c| c == &cur) {
            return true;
        }
    }
    false
}

fn local_state_unchanged(prev: &LocalState, now: &LocalState) -> bool {
    match (prev, now) {
        (LocalState::Missing, LocalState::Missing) => true,
        (LocalState::Directory, LocalState::Directory) => true,
        (LocalState::File { stat: a }, LocalState::File { stat: b }) => a == b,
        (LocalState::Symlink { target: a }, LocalState::Symlink { target: b }) => a == b,
        _ => false,
    }
}

fn ensure_local_parent_dirs(
    worktree_root: &Path,
    rel_path: &str,
    mut hook: Option<&mut WritebackIndexHook<'_>>,
) -> Result<PathBuf, OffrigError> {
    let mut cur = worktree_root.to_path_buf();
    let mut cur_rel = String::new();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OffrigError::Sync(format!(
                        "refusing to traverse symlink ancestor in `{rel_path}`"
                    )));
                }
                if !meta.file_type().is_dir() {
                    fs::remove_file(&cur)?;
                    if let Some(h) = hook.as_deref_mut() {
                        h.record_deleted(&cur_rel, true);
                    }
                    fs::create_dir(&cur)?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(err) => return Err(OffrigError::Io(err)),
        }
    }
    if let Some(last) = parts.last() {
        cur.push(last);
    }
    Ok(cur)
}

fn prune_empty_local_ancestors(worktree_root: &Path, deleted_path: &Path) {
    let mut cur = deleted_path.parent();
    while let Some(dir) = cur {
        if dir == worktree_root || !dir.starts_with(worktree_root) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn hash_file(path: &Path) -> Result<[u8; 32], OffrigError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    use offrig_protocol::{
        ClientHello, ErrorCode, ErrorFrame, PROTOCOL_VERSION, ProtocolLimits, RunResponder,
        RunStart, RunStdinReader, ServerHello, SyncBlobAck, SyncBlobReader, SyncBlobResponder,
        WorkerHandler, WorkerServer, WritebackCommitResponse, WritebackPlanResponse,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempWorktree {
        path: PathBuf,
    }

    impl TempWorktree {
        fn new(label: &str) -> Self {
            let id = TEST_DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-wb-test-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp worktree");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempWorktree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FakeWritebackWorker {
        changes: Vec<WritebackChange>,
        blobs: HashMap<String, (u32, Vec<u8>)>,
    }

    impl WorkerHandler for FakeWritebackWorker {
        fn server_hello(&self) -> ServerHello {
            ServerHello {
                protocol_version: PROTOCOL_VERSION,
                worker_version: "test".to_string(),
                arch: "test".to_string(),
                pid: 1,
                manifest_digest: None,
                started_marker_ns: 0,
                applied_lock_hash: None,
                git_manifest_digest: None,
            }
        }

        fn supports_sync_blob(&self) -> bool {
            true
        }

        fn handle_run(
            &self,
            _start: RunStart,
            _stdin: RunStdinReader,
            _responder: RunResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }

        fn handle_writeback_plan(
            &self,
            _req: WritebackPlanRequest,
        ) -> Pin<Box<dyn Future<Output = Result<WritebackPlanResponse, ErrorFrame>> + Send + '_>>
        {
            let changes = self.changes.clone();
            Box::pin(async move { Ok(WritebackPlanResponse { changes }) })
        }

        fn handle_sync_blob(
            &self,
            start: SyncBlobStart,
            _reader: SyncBlobReader,
            mut responder: SyncBlobResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            let blobs = self.blobs.clone();
            Box::pin(async move {
                let mut encoder = match zstd::stream::write::Encoder::new(Vec::new(), 1) {
                    Ok(enc) => enc,
                    Err(err) => {
                        let _ = responder
                            .fail(ErrorFrame::new(ErrorCode::Internal, err.to_string()))
                            .await;
                        return;
                    }
                };
                for path in &start.pull_paths {
                    let Some((mode, bytes)) = blobs.get(path) else {
                        let _ = responder
                            .fail(ErrorFrame::new(
                                ErrorCode::Internal,
                                format!("missing test blob `{path}`"),
                            ))
                            .await;
                        return;
                    };
                    let header = BlobFileHeader {
                        path: path.clone(),
                        mode: *mode,
                        uncompressed_len: bytes.len() as u64,
                        blake3: *blake3::hash(bytes).as_bytes(),
                    };
                    let header_bytes = rmp_serde::to_vec_named(&header).expect("encode header");
                    encoder
                        .write_all(&(header_bytes.len() as u32).to_be_bytes())
                        .expect("write header len");
                    encoder.write_all(&header_bytes).expect("write header");
                    encoder.write_all(bytes).expect("write blob");
                }
                encoder.write_all(&0u32.to_be_bytes()).expect("write eof");
                let compressed = encoder.finish().expect("finish zstd");
                let _ = responder.send_pull_data(&compressed).await;
                let _ = responder
                    .finish(SyncBlobAck {
                        files_written: start.pull_paths.len() as u64,
                        files_deleted: 0,
                        chmodded: 0,
                        symlinks_updated: 0,
                        manifest_digest: [0u8; 32],
                    })
                    .await;
            })
        }

        fn handle_writeback_commit(
            &self,
            _req: WritebackCommitRequest,
        ) -> Pin<Box<dyn Future<Output = Result<WritebackCommitResponse, ErrorFrame>> + Send + '_>>
        {
            Box::pin(async move {
                Ok(WritebackCommitResponse {
                    manifest_digest: Some([1u8; 32]),
                })
            })
        }
    }

    async fn connect_fake_worker(
        changes: Vec<WritebackChange>,
        blobs: HashMap<String, (u32, Vec<u8>)>,
    ) -> (WorkerSession, tokio::task::JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let handler = Arc::new(FakeWritebackWorker { changes, blobs });
        let server_task = tokio::spawn(async move {
            let _ = WorkerServer::serve(server_io, handler, ProtocolLimits::default()).await;
        });
        let session = WorkerSession::connect(
            client_io,
            ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "test".to_string(),
            },
            ProtocolLimits::default(),
        )
        .await
        .expect("connect fake worker");
        (session, server_task)
    }

    fn writeback_opts(policy: SyncConflictPolicy) -> WritebackOptions {
        WritebackOptions {
            ro: false,
            pull_globs: Vec::new(),
            conflict_policy: policy,
            remote_only: Vec::new(),
            sync_include: Vec::new(),
            remote_exit_code: Some(0),
        }
    }

    #[tokio::test]
    async fn writeback_clean_file_to_dir_replacement_succeeds() {
        let wt = TempWorktree::new("file-to-dir-clean");
        let old_bytes = b"old-file-content".to_vec();
        fs::write(wt.path().join("a"), &old_bytes).expect("write local file a");
        let old_base = SyncEntryKind::File {
            mode: 0o644,
            size: old_bytes.len() as u64,
            blake3: *blake3::hash(&old_bytes).as_bytes(),
        };

        let new_bytes = b"new-nested-content".to_vec();
        let changes = vec![
            WritebackChange {
                path: "a".to_string(),
                kind: WritebackChangeKind::Delete,
                in_synced_scope: true,
                synced_base: Some(old_base.clone()),
            },
            WritebackChange {
                path: "a/x".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: new_bytes.len() as u64,
                    blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            },
        ];
        let mut blobs = HashMap::new();
        blobs.insert("a/x".to_string(), (0o644, new_bytes.clone()));

        let mut pre_run = BTreeMap::new();
        pre_run.insert("a".to_string(), old_base);

        let (session, server) = connect_fake_worker(changes, blobs).await;
        let outcome = run_writeback(
            &session,
            wt.path(),
            &writeback_opts(SyncConflictPolicy::Fail),
            Some(&pre_run),
            None,
        )
        .await
        .expect("clean file->dir replacement must not fail with ENOTDIR");

        match outcome {
            WritebackOutcome::Completed { stats, .. } => {
                assert_eq!(stats.files_deleted, 1);
                assert_eq!(stats.files_written, 1);
                assert!(stats.conflicts.is_empty());
            }
            WritebackOutcome::Conflict { error, .. } => {
                panic!("unexpected conflict on clean file->dir replacement: {error}");
            }
        }
        assert!(wt.path().join("a").is_dir());
        assert_eq!(fs::read(wt.path().join("a/x")).unwrap(), new_bytes);

        drop(session);
        let _ = server.await;
    }

    #[tokio::test]
    async fn writeback_untracked_local_file_vs_remote_nested_file_conflicts_cleanly() {
        let new_bytes = b"remote-nested".to_vec();
        let make_plan = || {
            let changes = vec![WritebackChange {
                path: "a/x".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: new_bytes.len() as u64,
                    blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            }];
            let mut blobs = HashMap::new();
            blobs.insert("a/x".to_string(), (0o644, new_bytes.clone()));
            (changes, blobs)
        };

        // 1. Fail: must return WritebackOutcome::Conflict (not ENOTDIR I/O error) and preserve `a`.
        {
            let wt = TempWorktree::new("file-dir-conflict-fail");
            fs::write(wt.path().join("a"), b"untracked-local").expect("write local a");
            let (changes, blobs) = make_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect("Fail policy must return Ok(Conflict), not Io(ENOTDIR)");

            match outcome {
                WritebackOutcome::Conflict { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["a/x"]);
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Completed { .. } => {
                    panic!("expected Conflict under Fail policy");
                }
            }
            assert_eq!(fs::read(wt.path().join("a")).unwrap(), b"untracked-local");
            drop(session);
            let _ = server.await;
        }

        // 2. KeepLocal: must preserve local `a` and report `a/x` as a conflict.
        {
            let wt = TempWorktree::new("file-dir-conflict-keep");
            fs::write(wt.path().join("a"), b"untracked-local").expect("write local a");
            let (changes, blobs) = make_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::KeepLocal),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect("KeepLocal must not fail with ENOTDIR");

            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["a/x"]);
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Conflict { error, .. } => {
                    panic!("KeepLocal should complete with skipped conflict: {error}");
                }
            }
            assert_eq!(fs::read(wt.path().join("a")).unwrap(), b"untracked-local");
            drop(session);
            let _ = server.await;
        }

        // 3. Overwrite: must replace local file `a` with dir `a/` and write `a/x`, and evict
        // stale file `a` from `WatchedWorktreeIndex` so its cached manifest stays consistent.
        {
            let wt = TempWorktree::new("file-dir-conflict-overwrite");
            fs::write(wt.path().join("a"), b"untracked-local").expect("write local a");
            let watched = WatchedWorktreeIndex::new(
                wt.path().to_path_buf(),
                "test-file-dir-overwrite".to_string(),
                None,
            );
            let (before_manifest, _) = watched
                .flush_and_manifest(&[], &[])
                .expect("initial watched index scan");
            assert!(before_manifest.entries.iter().any(|e| e.path == "a"));

            let (changes, blobs) = make_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Overwrite),
                Some(&BTreeMap::new()),
                Some(&watched),
            )
            .await
            .expect("Overwrite must not fail with ENOTDIR");

            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.files_written, 1);
                    assert!(stats.conflicts.is_empty());
                }
                WritebackOutcome::Conflict { error, .. } => {
                    panic!("Overwrite should not conflict: {error}");
                }
            }
            assert!(wt.path().join("a").is_dir());
            assert_eq!(fs::read(wt.path().join("a/x")).unwrap(), new_bytes);
            let (after_manifest, _) = watched
                .flush_and_manifest(&[], &[])
                .expect("post-writeback watched manifest");
            assert!(
                !after_manifest.entries.iter().any(|e| e.path == "a"),
                "stale file `a` must be evicted from WatchedWorktreeIndex"
            );
            assert!(after_manifest.entries.iter().any(|e| e.path == "a/x"));
            drop(session);
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn writeback_keep_local_preserves_modified_file_on_remote_file_to_dir_replacement() {
        let wt = TempWorktree::new("file-to-dir-keep-local-modified");
        let old_bytes = b"synced-v1".to_vec();
        let local_modified = b"locally-edited-v2".to_vec();
        fs::write(wt.path().join("a"), &local_modified).expect("write locally modified a");
        let old_base = SyncEntryKind::File {
            mode: 0o644,
            size: old_bytes.len() as u64,
            blake3: *blake3::hash(&old_bytes).as_bytes(),
        };

        let new_bytes = b"remote-replacement".to_vec();
        let changes = vec![
            WritebackChange {
                path: "a".to_string(),
                kind: WritebackChangeKind::Delete,
                in_synced_scope: true,
                synced_base: Some(old_base.clone()),
            },
            WritebackChange {
                path: "a/x".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: new_bytes.len() as u64,
                    blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            },
        ];
        let mut blobs = HashMap::new();
        blobs.insert("a/x".to_string(), (0o644, new_bytes));

        let mut pre_run = BTreeMap::new();
        pre_run.insert("a".to_string(), old_base);

        let (session, server) = connect_fake_worker(changes, blobs).await;
        let outcome = run_writeback(
            &session,
            wt.path(),
            &writeback_opts(SyncConflictPolicy::KeepLocal),
            Some(&pre_run),
            None,
        )
        .await
        .expect("KeepLocal must not fail with ENOTDIR");

        match outcome {
            WritebackOutcome::Completed { stats, .. } => {
                assert_eq!(stats.files_written, 0);
                assert_eq!(stats.files_deleted, 0);
                assert_eq!(stats.conflicts, vec!["a", "a/x"]);
            }
            WritebackOutcome::Conflict { error, .. } => {
                panic!("KeepLocal should complete without aborting: {error}");
            }
        }
        assert!(wt.path().join("a").is_file());
        assert_eq!(fs::read(wt.path().join("a")).unwrap(), local_modified);

        drop(session);
        let _ = server.await;
    }

    #[test]
    fn inspect_local_state_refuses_symlink_ancestors_without_following() {
        let wt = TempWorktree::new("symlink-ancestor");
        let outside = TempWorktree::new("symlink-outside");
        fs::write(outside.path().join("secret"), b"nope").expect("write outside file");

        let empty = HashSet::new();
        symlink(outside.path(), wt.path().join("escape")).expect("create dir symlink");
        let err = inspect_local_state(wt.path(), "escape/secret", &empty)
            .expect_err("must refuse symlink ancestor pointing to dir");
        assert!(
            matches!(err, OffrigError::Sync(_)),
            "expected OffrigError::Sync, got {err:?}"
        );

        symlink("loop", wt.path().join("loop")).expect("create cyclic symlink");
        let err = inspect_local_state(wt.path(), "loop/x", &empty)
            .expect_err("must refuse cyclic symlink ancestor");
        assert!(
            matches!(err, OffrigError::Sync(_)),
            "expected OffrigError::Sync, got {err:?}"
        );
    }

    #[tokio::test]
    async fn writeback_clean_symlink_to_dir_replacement_succeeds() {
        let wt = TempWorktree::new("symlink-to-dir-clean");
        let target_dir = wt.path().join("b");
        fs::create_dir(&target_dir).expect("create target dir b");
        fs::write(target_dir.join("sentinel"), b"untouched").expect("write sentinel");
        // Verify `WorktreeIgnoreMatcher` never follows symlink `a -> b` to read `b/.gitignore`.
        fs::write(target_dir.join(".gitignore"), b"*\n").expect("write target gitignore");
        symlink("b", wt.path().join("a")).expect("create local symlink a -> b");

        let old_base = SyncEntryKind::Symlink {
            target: "b".to_string(),
        };
        let new_bytes = b"replaced-dir-file".to_vec();
        let changes = vec![
            WritebackChange {
                path: "a".to_string(),
                kind: WritebackChangeKind::Delete,
                in_synced_scope: true,
                synced_base: Some(old_base.clone()),
            },
            WritebackChange {
                path: "a/sub/x".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: new_bytes.len() as u64,
                    blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            },
        ];
        let mut blobs = HashMap::new();
        blobs.insert("a/sub/x".to_string(), (0o644, new_bytes.clone()));

        let mut pre_run = BTreeMap::new();
        pre_run.insert("a".to_string(), old_base);

        let (session, server) = connect_fake_worker(changes, blobs).await;
        let outcome = run_writeback(
            &session,
            wt.path(),
            &writeback_opts(SyncConflictPolicy::Fail),
            Some(&pre_run),
            None,
        )
        .await
        .expect("clean symlink->dir replacement must succeed");

        match outcome {
            WritebackOutcome::Completed { stats, .. } => {
                assert_eq!(stats.files_deleted, 1);
                assert_eq!(stats.files_written, 1);
                assert!(stats.conflicts.is_empty());
            }
            WritebackOutcome::Conflict { error, .. } => {
                panic!("unexpected conflict on clean symlink->dir replacement: {error}");
            }
        }
        let a_meta = fs::symlink_metadata(wt.path().join("a")).expect("stat replaced a");
        assert!(a_meta.file_type().is_dir(), "`a` must be a real directory");
        assert_eq!(fs::read(wt.path().join("a/sub/x")).unwrap(), new_bytes);
        assert!(
            !target_dir.join("sub").exists(),
            "old symlink target `b` must never be traversed or mutated"
        );
        assert_eq!(fs::read(target_dir.join("sentinel")).unwrap(), b"untouched");

        drop(session);
        let _ = server.await;
    }

    #[tokio::test]
    async fn writeback_unapproved_local_symlink_ancestor_is_refused_without_following() {
        let new_bytes = b"should-never-escape".to_vec();

        // 1. Untracked local symlink `a -> outside` (no Delete("a") in plan):
        // must be refused under both Fail and Overwrite without touching `outside`.
        for policy in [SyncConflictPolicy::Fail, SyncConflictPolicy::Overwrite] {
            let wt = TempWorktree::new("untracked-symlink-ancestor");
            let outside = TempWorktree::new("untracked-symlink-outside");
            symlink(outside.path(), wt.path().join("a")).expect("create untracked symlink a");

            let changes = vec![WritebackChange {
                path: "a/x".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: new_bytes.len() as u64,
                    blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            }];
            let mut blobs = HashMap::new();
            blobs.insert("a/x".to_string(), (0o644, new_bytes.clone()));

            let (session, server) = connect_fake_worker(changes, blobs).await;
            let err = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(policy),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect_err("unplanned local symlink ancestor must be refused");
            assert!(
                matches!(err, OffrigError::Sync(ref msg) if msg.contains("symlink ancestor")),
                "expected symlink ancestor error for {policy:?}, got {err:?}"
            );
            assert!(!outside.path().join("x").exists());
            assert!(
                fs::symlink_metadata(wt.path().join("a"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );

            drop(session);
            let _ = server.await;
        }

        // 2. Locally modified symlink `a -> outside` (synced base was `a -> b`) with
        // Delete("a") + UpsertFile("a/x"): Fail and KeepLocal must preserve local `a`
        // and never follow it into `outside`.
        let old_base = SyncEntryKind::Symlink {
            target: "b".to_string(),
        };
        let make_modified_plan = || {
            let changes = vec![
                WritebackChange {
                    path: "a".to_string(),
                    kind: WritebackChangeKind::Delete,
                    in_synced_scope: true,
                    synced_base: Some(old_base.clone()),
                },
                WritebackChange {
                    path: "a/x".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: new_bytes.len() as u64,
                        blake3: Some(*blake3::hash(&new_bytes).as_bytes()),
                    },
                    in_synced_scope: true,
                    synced_base: None,
                },
            ];
            let mut blobs = HashMap::new();
            blobs.insert("a/x".to_string(), (0o644, new_bytes.clone()));
            let mut pre_run = BTreeMap::new();
            pre_run.insert("a".to_string(), old_base.clone());
            (changes, blobs, pre_run)
        };

        // 2a. Fail: returns Conflict and preserves local symlink `a -> outside`.
        {
            let wt = TempWorktree::new("modified-symlink-fail");
            let outside = TempWorktree::new("modified-symlink-outside-fail");
            symlink(outside.path(), wt.path().join("a")).expect("create modified symlink a");
            let (changes, blobs, pre_run) = make_modified_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&pre_run),
                None,
            )
            .await
            .expect("modified symlink under Fail must return Ok(Conflict)");
            match outcome {
                WritebackOutcome::Conflict { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["a", "a/x"]);
                    assert_eq!(stats.files_written, 0);
                    assert_eq!(stats.files_deleted, 0);
                }
                WritebackOutcome::Completed { .. } => panic!("expected Conflict under Fail"),
            }
            assert!(!outside.path().join("x").exists());
            assert_eq!(fs::read_link(wt.path().join("a")).unwrap(), outside.path());
            drop(session);
            let _ = server.await;
        }

        // 2b. KeepLocal: preserves local symlink `a -> outside` and reports conflicts.
        {
            let wt = TempWorktree::new("modified-symlink-keep");
            let outside = TempWorktree::new("modified-symlink-outside-keep");
            symlink(outside.path(), wt.path().join("a")).expect("create modified symlink a");
            let (changes, blobs, pre_run) = make_modified_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::KeepLocal),
                Some(&pre_run),
                None,
            )
            .await
            .expect("modified symlink under KeepLocal must complete cleanly");
            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["a", "a/x"]);
                    assert_eq!(stats.files_written, 0);
                    assert_eq!(stats.files_deleted, 0);
                }
                WritebackOutcome::Conflict { error, .. } => {
                    panic!("KeepLocal should complete without aborting: {error}");
                }
            }
            assert!(!outside.path().join("x").exists());
            assert_eq!(fs::read_link(wt.path().join("a")).unwrap(), outside.path());
            drop(session);
            let _ = server.await;
        }
    }

    #[test]
    fn pull_stream_rejects_oversized_blob_header_without_allocating() {
        let wt = TempWorktree::new("pull-oversized-header");
        let compressed = zstd::stream::encode_all(&u32::MAX.to_be_bytes()[..], 1)
            .expect("compress oversized header length");
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.blocking_send(Ok(compressed)).expect("send compressed");
        drop(tx);

        let err = match decode_and_stage_pull_stream(
            wt.path(),
            &["a.txt".to_string()],
            &ProtocolLimits::default(),
            rx,
        ) {
            Ok(_) => panic!("oversized pull BlobFileHeader must fail immediately"),
            Err(err) => err,
        };
        assert!(err.contains("max_frame_bytes"), "err={err}");
        assert!(err.contains(ENV_MAX_FRAME_BYTES), "err={err}");
    }
}
