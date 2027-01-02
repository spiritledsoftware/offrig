//! Client-side smart **Write-back** engine with atomic exit-`124` conflict protection,
//! same-filesystem staged apply, pre-commit TOCTOU re-stat, `--ro`, `--pull <glob>`,
//! `--conflict`, and `offrig sync pull` (`ADR-0004`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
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
use crate::sync::ignore_matcher::{
    WorktreeIgnoreMatcher, collect_extra_prune_rules_with_remote_only,
};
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
    Box::pin(run_writeback_inner(
        session,
        worktree_root,
        opts,
        pre_run_manifest,
        watched_index,
    ))
    .await
}

async fn run_writeback_inner(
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
        collect_extra_prune_rules_with_remote_only(worktree_root, &opts.remote_only)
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

    // Collect planned deletes (including their `(dev, ino)` on disk) so an
    // `UpsertFile`/`UpsertSymlink` replacing a deleted local file or symlink ancestor
    // — including case/NFC-NFD aliases like `Delete("foo")` + `UpsertFile("FOO/bar.txt")` —
    // can be inspected without traversing the symlink target.
    let empty_deletes = DeleteSet::default();
    let mut planned_deletes = DeleteSet::default();

    // Snapshot local state for every candidate path, inspecting `Delete` changes first so
    // `planned_deletes` carries every deleted entry's exact `(dev, ino)` before non-delete
    // upserts inspect their ancestors.
    let mut dir_cache = DirEntryCache::default();
    let mut local_snapshots: HashMap<String, LocalState> = HashMap::with_capacity(filtered.len());
    let mut hash_needed_paths: Vec<String> = Vec::new();
    for change in filtered
        .iter()
        .filter(|c| matches!(c.kind, WritebackChangeKind::Delete))
    {
        let state =
            inspect_local_state(worktree_root, &change.path, &empty_deletes, &mut dir_cache)?;
        let dev_ino = if state.exact_name_match() {
            state.dev_ino()
        } else {
            None
        };
        planned_deletes.insert(change.path.clone(), dev_ino);
        local_snapshots.insert(change.path.clone(), state);
    }
    for change in filtered
        .iter()
        .filter(|c| !matches!(c.kind, WritebackChangeKind::Delete))
    {
        let exempt = if is_symlink_ancestor_replacement_candidate(&change.kind) {
            &planned_deletes
        } else {
            &empty_deletes
        };
        let state = inspect_local_state(worktree_root, &change.path, exempt, &mut dir_cache)?;
        if change.in_synced_scope
            && let WritebackChangeKind::UpsertFile {
                mode,
                size,
                blake3: None,
            } = change.kind
            && let LocalState::File {
                stat,
                exact_name_match: true,
            } = &state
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

    // Evaluate conflict guard, AlreadyConverged, paired APFS renames, and colliding
    // dual-case/NFC-NFD creates synchronously so temporary maps do not bloat the async future.
    let PlannedWriteback {
        to_apply,
        converged_commits,
        mut conflicts,
        paired_rename_delete,
        approved_deletes,
    } = plan_writeback_changes(
        worktree_root,
        opts.conflict_policy,
        filtered,
        &local_snapshots,
        pre_run_manifest,
    )?;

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
    drop(approved_deletes);
    drop(planned_deletes);
    drop(dir_cache);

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
        &staging,
        opts.conflict_policy,
        &to_apply,
        &local_snapshots,
        &paired_rename_delete,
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

#[derive(Default)]
struct DeleteSet {
    paths: HashSet<String>,
    inodes: HashMap<(u64, u64), String>,
}

impl DeleteSet {
    fn insert(&mut self, path: String, dev_ino: Option<(u64, u64)>) {
        if let Some(key) = dev_ino {
            self.inodes.insert(key, path.clone());
        }
        self.paths.insert(path);
    }

    fn remove(&mut self, path: &str) {
        self.paths.remove(path);
        self.inodes.retain(|_, p| p != path);
    }

    fn contains_path(&self, path: &str) -> bool {
        self.paths.contains(path)
    }

    fn contains_path_or_inode(&self, rel: &str, meta: &fs::Metadata) -> bool {
        self.paths.contains(rel) || self.inodes.contains_key(&(meta.dev(), meta.ino()))
    }
}

struct PlannedWriteback {
    to_apply: Vec<WritebackChange>,
    converged_commits: Vec<WritebackCommitEntry>,
    conflicts: Vec<String>,
    paired_rename_delete: HashMap<String, String>,
    approved_deletes: DeleteSet,
}

fn plan_writeback_changes(
    worktree_root: &Path,
    conflict_policy: SyncConflictPolicy,
    filtered: Vec<WritebackChange>,
    local_snapshots: &HashMap<String, LocalState>,
    pre_run_manifest: Option<&BTreeMap<String, SyncEntryKind>>,
) -> Result<PlannedWriteback, OffrigError> {
    // Evaluate `Delete` changes first so `approved_deletes` only contains deletes that
    // will actually run in Phase A — a skipped `Delete("a")` under `KeepLocal` must not
    // allow `UpsertFile("a/x")` to overwrite local file `a`, nor allow an aliased
    // case/NFC-NFD rename `UpsertFile("FOO.txt")` or `UpsertFile("FOO/bar.txt")` to
    // clobber `foo.txt` / `foo`.
    let mut to_apply: Vec<WritebackChange> = Vec::new();
    let mut converged_commits: Vec<WritebackCommitEntry> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut approved_deletes = DeleteSet::default();

    let (delete_changes, non_delete_changes): (Vec<WritebackChange>, Vec<WritebackChange>) =
        filtered
            .into_iter()
            .partition(|c| matches!(c.kind, WritebackChangeKind::Delete));

    // Pair case/NFC-NFD-aliased `Delete` + `UpsertFile`/`UpsertSymlink` via `(dev, ino)`
    // (both direct leaf aliases like `foo.txt` -> `FOO.txt` AND ancestor replacements like
    // `Delete("foo")` + `UpsertFile("FOO/bar.txt")`) so clean renames on APFS succeed under
    // `--conflict=fail` and `--conflict=keep-local` while keeping conflict/TOCTOU handling
    // coupled in both directions.
    let mut delete_by_inode: HashMap<(u64, u64), String> = HashMap::new();
    for change in &delete_changes {
        let local = local_snapshots
            .get(&change.path)
            .expect("local state inspected");
        if local.exact_name_match()
            && let Some(dev_ino) = local.dev_ino()
        {
            delete_by_inode.insert(dev_ino, change.path.clone());
        }
    }

    let mut paired_rename_delete: HashMap<String, String> = HashMap::new();
    let mut paired_rename_upserts: HashMap<String, Vec<String>> = HashMap::new();
    for change in &non_delete_changes {
        if !is_upsert_kind(&change.kind) {
            continue;
        }
        let local = local_snapshots
            .get(&change.path)
            .expect("local state inspected");
        if !local.exact_name_match()
            && let Some(dev_ino) = local.dev_ino()
            && let Some(d_path) = delete_by_inode.get(&dev_ino)
            && d_path != &change.path
        {
            paired_rename_delete.insert(change.path.clone(), d_path.clone());
            paired_rename_upserts
                .entry(d_path.clone())
                .or_default()
                .push(change.path.clone());
            continue;
        }
        // Also pair aliased non-directory ancestors (`Delete("foo")` + `UpsertFile("FOO/bar.txt")`).
        let parts: Vec<&str> = change.path.split('/').collect();
        let mut cur_rel = String::new();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            match fs::symlink_metadata(worktree_root.join(&cur_rel)) {
                Ok(meta) if !meta.file_type().is_dir() => {
                    if let Some(d_path) = delete_by_inode.get(&(meta.dev(), meta.ino()))
                        && d_path != &cur_rel
                    {
                        paired_rename_delete.insert(change.path.clone(), d_path.clone());
                        paired_rename_upserts
                            .entry(d_path.clone())
                            .or_default()
                            .push(change.path.clone());
                    }
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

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

        // If this upsert is paired with an aliased delete on a case/NFC-NFD-insensitive
        // filesystem, require that delete to have been approved first; otherwise conflict
        // so we never overwrite an unapproved local file.
        let paired_delete = paired_rename_delete.get(&change.path).cloned();
        if let Some(ref d_path) = paired_delete
            && !approved_deletes.contains_path(d_path)
        {
            push_unique(&mut conflicts, change.path);
            continue;
        }
        let effective_local = if paired_delete.is_some() {
            &LocalState::Missing
        } else {
            local
        };

        // 2. Non-synced `--pull` paths overwrite exact-name regular files directly, EXCEPT
        //    they must gate on local file<->dir collisions AND differently-cased/normalized
        //    on-disk aliases unless `--conflict=overwrite`.
        if !change.in_synced_scope {
            let has_dir_collision = has_local_file_dir_collision(
                worktree_root,
                &change,
                effective_local,
                &approved_deletes,
            );
            let has_alias_collision =
                is_upsert_kind(&change.kind) && !effective_local.exact_name_match();
            if (has_dir_collision || has_alias_collision)
                && conflict_policy != SyncConflictPolicy::Overwrite
            {
                push_unique(&mut conflicts, change.path);
                if let Some(ref d_path) = paired_delete {
                    retract_paired_delete(
                        d_path,
                        &paired_rename_upserts,
                        &mut approved_deletes,
                        &mut to_apply,
                        &mut conflicts,
                    );
                }
                continue;
            }
            if matches!(change.kind, WritebackChangeKind::Delete) {
                let dev_ino = if local.exact_name_match() {
                    local.dev_ino()
                } else {
                    None
                };
                approved_deletes.insert(change.path.clone(), dev_ino);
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

        let has_dir_collision = has_local_file_dir_collision(
            worktree_root,
            &change,
            effective_local,
            &approved_deletes,
        );
        let clean_against_b =
            local_matches_expected(worktree_root, &change.path, effective_local, baseline_b)?;
        let clean_against_s =
            local_matches_expected(worktree_root, &change.path, effective_local, synced_s)?;

        if !has_dir_collision && clean_against_b && clean_against_s {
            if matches!(change.kind, WritebackChangeKind::Delete) {
                let dev_ino = if local.exact_name_match() {
                    local.dev_ino()
                } else {
                    None
                };
                approved_deletes.insert(change.path.clone(), dev_ino);
            }
            to_apply.push(change);
        } else {
            match conflict_policy {
                SyncConflictPolicy::Fail | SyncConflictPolicy::KeepLocal => {
                    push_unique(&mut conflicts, change.path);
                    if let Some(ref d_path) = paired_delete {
                        retract_paired_delete(
                            d_path,
                            &paired_rename_upserts,
                            &mut approved_deletes,
                            &mut to_apply,
                            &mut conflicts,
                        );
                    }
                }
                SyncConflictPolicy::Overwrite => {
                    if matches!(change.kind, WritebackChangeKind::Delete) {
                        let dev_ino = if local.exact_name_match() {
                            local.dev_ino()
                        } else {
                            None
                        };
                        approved_deletes.insert(change.path.clone(), dev_ino);
                    }
                    to_apply.push(change);
                }
            }
        }
    }

    // Kernel-authoritative dual-case / NFC-NFD collision guard across upserts in this plan.
    let to_apply_upserts: HashSet<String> = to_apply
        .iter()
        .filter(|c| is_upsert_kind(&c.kind))
        .map(|c| c.path.clone())
        .collect();
    let mut candidate_upsert_paths: Vec<String> = to_apply_upserts.iter().cloned().collect();
    for entry in &converged_commits {
        if is_upsert_kind(&entry.kind) && !to_apply_upserts.contains(&entry.path) {
            candidate_upsert_paths.push(entry.path.clone());
        }
    }
    let colliding_groups = detect_colliding_upsert_groups(worktree_root, &candidate_upsert_paths)?;
    for group in colliding_groups {
        if !group.iter().any(|p| to_apply_upserts.contains(p)) {
            continue;
        }
        match conflict_policy {
            SyncConflictPolicy::Overwrite => {
                return Err(OffrigError::Sync(format!(
                    "cannot apply colliding Write-back paths on this case/normalization-insensitive filesystem: {}",
                    group.join(", ")
                )));
            }
            SyncConflictPolicy::Fail | SyncConflictPolicy::KeepLocal => {
                let group_set: HashSet<&str> = group.iter().map(String::as_str).collect();
                to_apply
                    .retain(|c| !(is_upsert_kind(&c.kind) && group_set.contains(c.path.as_str())));
                converged_commits
                    .retain(|c| !(is_upsert_kind(&c.kind) && group_set.contains(c.path.as_str())));
                for path in &group {
                    push_unique(&mut conflicts, path.clone());
                    if let Some(d_path) = paired_rename_delete.get(path) {
                        retract_paired_delete(
                            d_path,
                            &paired_rename_upserts,
                            &mut approved_deletes,
                            &mut to_apply,
                            &mut conflicts,
                        );
                    }
                }
            }
        }
    }

    Ok(PlannedWriteback {
        to_apply,
        converged_commits,
        conflicts,
        paired_rename_delete,
        approved_deletes,
    })
}

#[derive(Default)]
struct DirEntryCache {
    entries: HashMap<PathBuf, HashSet<OsString>>,
}

impl DirEntryCache {
    fn ensure_loaded(&mut self, dir: &Path) -> Result<bool, OffrigError> {
        if self.entries.contains_key(dir) {
            return Ok(true);
        }
        let mut names = HashSet::new();
        match fs::read_dir(dir) {
            Ok(rd) => {
                for item in rd {
                    let entry = item?;
                    names.insert(entry.file_name());
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(OffrigError::Io(err)),
        }
        self.entries.insert(dir.to_path_buf(), names);
        Ok(true)
    }

    fn contains_exact(&mut self, dir: &Path, name: &OsStr) -> Result<bool, OffrigError> {
        if !self.ensure_loaded(dir)? {
            return Ok(false);
        }
        Ok(self.entries.get(dir).is_some_and(|set| set.contains(name)))
    }

    fn find_entry_by_inode(
        &mut self,
        dir: &Path,
        target_dev_ino: (u64, u64),
    ) -> Result<Option<OsString>, OffrigError> {
        if !self.ensure_loaded(dir)? {
            return Ok(None);
        }
        let Some(names) = self.entries.get(dir) else {
            return Ok(None);
        };
        for name in names {
            if let Ok(meta) = fs::symlink_metadata(dir.join(name))
                && (meta.dev(), meta.ino()) == target_dev_ino
            {
                return Ok(Some(name.clone()));
            }
        }
        Ok(None)
    }

    fn invalidate(&mut self, dir: &Path) {
        self.entries.remove(dir);
    }
}

fn resolve_exact_on_disk_rel_path(
    worktree_root: &Path,
    rel_path: &str,
    dir_cache: &mut DirEntryCache,
) -> Result<Option<String>, OffrigError> {
    let mut cur_dir = worktree_root.to_path_buf();
    let mut actual_rel = String::new();
    for seg in rel_path.split('/') {
        let exact_seg = if dir_cache.contains_exact(&cur_dir, OsStr::new(seg))? {
            seg.to_string()
        } else {
            let meta = match fs::symlink_metadata(cur_dir.join(seg)) {
                Ok(m) => m,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(OffrigError::Io(err)),
            };
            let Some(matched_name) =
                dir_cache.find_entry_by_inode(&cur_dir, (meta.dev(), meta.ino()))?
            else {
                return Ok(None);
            };
            let Some(utf8) = matched_name.to_str() else {
                return Ok(None);
            };
            utf8.to_string()
        };
        if !actual_rel.is_empty() {
            actual_rel.push('/');
        }
        actual_rel.push_str(&exact_seg);
        cur_dir.push(&exact_seg);
    }
    Ok(Some(actual_rel))
}

fn is_exact_on_disk_path(
    worktree_root: &Path,
    rel_path: &str,
    dir_cache: &mut DirEntryCache,
) -> Result<bool, OffrigError> {
    let mut cur = worktree_root.to_path_buf();
    for seg in rel_path.split('/') {
        if !dir_cache.contains_exact(&cur, OsStr::new(seg))? {
            return Ok(false);
        }
        cur.push(seg);
    }
    Ok(true)
}

#[derive(Debug, Clone)]
enum LocalState {
    Missing,
    Directory {
        exact_name_match: bool,
    },
    File {
        stat: FileStatTuple,
        exact_name_match: bool,
    },
    Symlink {
        target: String,
        dev_ino: (u64, u64),
        exact_name_match: bool,
    },
}

impl LocalState {
    fn exact_name_match(&self) -> bool {
        match self {
            Self::Missing => true,
            Self::Directory { exact_name_match }
            | Self::File {
                exact_name_match, ..
            }
            | Self::Symlink {
                exact_name_match, ..
            } => *exact_name_match,
        }
    }

    fn dev_ino(&self) -> Option<(u64, u64)> {
        match self {
            Self::File { stat, .. } => Some((stat.dev, stat.ino)),
            Self::Symlink { dev_ino, .. } => Some(*dev_ino),
            Self::Missing | Self::Directory { .. } => None,
        }
    }
}

fn is_upsert_kind(kind: &WritebackChangeKind) -> bool {
    matches!(
        kind,
        WritebackChangeKind::UpsertFile { .. } | WritebackChangeKind::UpsertSymlink { .. }
    )
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

fn retract_paired_delete(
    d_path: &str,
    paired_rename_upserts: &HashMap<String, Vec<String>>,
    approved_deletes: &mut DeleteSet,
    to_apply: &mut Vec<WritebackChange>,
    conflicts: &mut Vec<String>,
) {
    approved_deletes.remove(d_path);
    let mut retracted_delete = false;
    to_apply.retain(|c| {
        if matches!(c.kind, WritebackChangeKind::Delete) && c.path == d_path {
            retracted_delete = true;
            false
        } else {
            true
        }
    });
    if retracted_delete {
        push_unique(conflicts, d_path.to_string());
    }
    if let Some(upserts) = paired_rename_upserts.get(d_path) {
        for u_path in upserts {
            let mut retracted_upsert = false;
            to_apply.retain(|c| {
                if is_upsert_kind(&c.kind) && &c.path == u_path {
                    retracted_upsert = true;
                    false
                } else {
                    true
                }
            });
            if retracted_upsert {
                push_unique(conflicts, u_path.clone());
            }
        }
    }
}

fn has_potential_ascii_collision(paths: &[String]) -> bool {
    let mut lower_counts: HashMap<String, usize> = HashMap::with_capacity(paths.len());
    for p in paths {
        let lower = p.to_ascii_lowercase();
        let entry = lower_counts.entry(lower).or_insert(0);
        *entry += 1;
        if *entry >= 2 {
            return true;
        }
    }
    for p in paths {
        let lower = p.to_ascii_lowercase();
        let mut cur = lower.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if lower_counts.contains_key(parent) {
                return true;
            }
            cur = parent;
        }
    }
    false
}

fn detect_colliding_upsert_groups(
    worktree_root: &Path,
    candidate_paths: &[String],
) -> Result<Vec<Vec<String>>, OffrigError> {
    if candidate_paths.len() < 2 {
        return Ok(Vec::new());
    }

    let mut unique_paths: Vec<String> = candidate_paths.to_vec();
    unique_paths.sort();
    unique_paths.dedup();
    if unique_paths.len() < 2 {
        return Ok(Vec::new());
    }

    // Group across ALL depths by case-folded first segment (or put all paths into one
    // probe bucket if any path has a non-ASCII first segment so Unicode case-folding like
    // `k` <-> `K` and NFC <-> NFD equivalence across depths are never missed). Clean
    // non-colliding ASCII runs still perform zero filesystem syscalls.
    let mut probe_buckets: Vec<Vec<String>> = Vec::new();
    let any_non_ascii_first = unique_paths
        .iter()
        .any(|p| !p.split('/').next().unwrap_or("").is_ascii());
    if any_non_ascii_first {
        probe_buckets.push(unique_paths);
    } else {
        let mut by_first_seg: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in unique_paths {
            let first = path.split('/').next().unwrap_or("").to_ascii_lowercase();
            by_first_seg.entry(first).or_default().push(path);
        }
        for bucket in by_first_seg.into_values() {
            if bucket.len() < 2 {
                continue;
            }
            if bucket.iter().any(|p| !p.is_ascii()) || has_potential_ascii_collision(&bucket) {
                probe_buckets.push(bucket);
            }
        }
    }

    if probe_buckets.is_empty() {
        return Ok(Vec::new());
    }

    let probe_guard = StagingDirGuard::create(worktree_root)?;
    let mut colliding_groups: Vec<Vec<String>> = Vec::new();
    for (bucket_idx, mut bucket) in probe_buckets.into_iter().enumerate() {
        // Probe shallowest paths first so a file like `foo` is created before `FOO/bar.txt`
        // attempts to create parent dir `FOO`.
        bucket.sort_by(|a, b| {
            let da = a.bytes().filter(|&ch| ch == b'/').count();
            let db = b.bytes().filter(|&ch| ch == b'/').count();
            da.cmp(&db).then_with(|| a.cmp(b))
        });

        let bucket_dir = probe_guard.path().join(format!("probe-{bucket_idx}"));
        fs::create_dir(&bucket_dir)?;
        let mut file_inode_owners: HashMap<(u64, u64), Vec<String>> = HashMap::new();
        let mut dir_inode_owners: HashMap<(u64, u64), Vec<String>> = HashMap::new();

        for rel_path in bucket {
            let parts: Vec<&str> = rel_path.split('/').collect();
            let mut cur = bucket_dir.clone();
            let mut hit_file_ancestor: Option<(u64, u64)> = None;

            for seg in &parts[..parts.len().saturating_sub(1)] {
                cur.push(seg);
                match fs::create_dir(&cur) {
                    Ok(()) => {
                        let meta = fs::symlink_metadata(&cur)?;
                        dir_inode_owners
                            .entry((meta.dev(), meta.ino()))
                            .or_default()
                            .push(rel_path.clone());
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur)?;
                        let dev_ino = (meta.dev(), meta.ino());
                        if meta.file_type().is_dir() {
                            dir_inode_owners
                                .entry(dev_ino)
                                .or_default()
                                .push(rel_path.clone());
                        } else {
                            // Cross-depth collision: parent segment resolved to an earlier
                            // probed file (e.g. `foo` vs `FOO/bar.txt`).
                            hit_file_ancestor = Some(dev_ino);
                            break;
                        }
                    }
                    Err(err) => return Err(OffrigError::Io(err)),
                }
            }

            if let Some(dev_ino) = hit_file_ancestor {
                file_inode_owners.entry(dev_ino).or_default().push(rel_path);
                continue;
            }

            if let Some(last) = parts.last() {
                cur.push(last);
            }
            match OpenOptions::new().write(true).create_new(true).open(&cur) {
                Ok(file) => {
                    let meta = file.metadata()?;
                    file_inode_owners
                        .entry((meta.dev(), meta.ino()))
                        .or_default()
                        .push(rel_path);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                    ) =>
                {
                    let meta = fs::symlink_metadata(&cur)?;
                    let dev_ino = (meta.dev(), meta.ino());
                    if meta.file_type().is_dir() {
                        let owners = file_inode_owners.entry(dev_ino).or_default();
                        if let Some(dir_paths) = dir_inode_owners.get(&dev_ino) {
                            for dp in dir_paths {
                                push_unique(owners, dp.clone());
                            }
                        }
                        push_unique(owners, rel_path);
                    } else {
                        let owners = file_inode_owners.entry(dev_ino).or_default();
                        push_unique(owners, rel_path);
                    }
                }
                Err(err) => return Err(OffrigError::Io(err)),
            }
        }

        for mut group in file_inode_owners.into_values() {
            if group.len() >= 2 {
                group.sort();
                group.dedup();
                colliding_groups.push(group);
            }
        }
    }
    colliding_groups.sort();
    Ok(colliding_groups)
}

fn inspect_local_state(
    worktree_root: &Path,
    rel_path: &str,
    exempt_deletes: &DeleteSet,
    dir_cache: &mut DirEntryCache,
) -> Result<LocalState, OffrigError> {
    let mut cur = worktree_root.to_path_buf();
    let mut cur_rel = String::new();
    let mut exact_ancestors = true;
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        let parent = cur.clone();
        cur.push(seg);
        if !cur_rel.is_empty() {
            cur_rel.push('/');
        }
        cur_rel.push_str(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    if exempt_deletes.contains_path_or_inode(cur_rel.as_str(), &meta) {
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
                if exact_ancestors {
                    exact_ancestors = dir_cache.contains_exact(&parent, OsStr::new(seg))?;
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

    let parent = cur.clone();
    let last = parts.last().copied().unwrap_or("");
    if !last.is_empty() {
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
            let exact_name_match =
                exact_ancestors && dir_cache.contains_exact(&parent, OsStr::new(last))?;
            let ft = meta.file_type();
            if ft.is_dir() {
                Ok(LocalState::Directory { exact_name_match })
            } else if ft.is_symlink() {
                let target = fs::read_link(&cur)?
                    .to_str()
                    .map(str::to_owned)
                    .unwrap_or_default();
                Ok(LocalState::Symlink {
                    target,
                    dev_ino: (meta.dev(), meta.ino()),
                    exact_name_match,
                })
            } else if ft.is_file() {
                Ok(LocalState::File {
                    stat: FileStatTuple::from_metadata(&meta),
                    exact_name_match,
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
    if matches!(change.kind, WritebackChangeKind::Delete) {
        // On case/normalization-insensitive filesystems, a Delete for `foo.txt` when only
        // `FOO.txt` exists (`!exact_name_match`) means `foo.txt` is already absent and must
        // never delete `FOO.txt`.
        return Ok(matches!(local, LocalState::Missing) || !local.exact_name_match());
    }
    // Critical APFS guard: an UpsertFile / UpsertSymlink / Chmod whose on-disk match is a
    // differently-cased or differently-normalized alias is NOT converged!
    if !local.exact_name_match() {
        return Ok(false);
    }
    match (&change.kind, local) {
        (
            WritebackChangeKind::UpsertSymlink { target },
            LocalState::Symlink {
                target: local_t, ..
            },
        ) => Ok(target == local_t),
        (WritebackChangeKind::Chmod { mode }, LocalState::File { stat, .. }) => {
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
            LocalState::File { stat, .. },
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
    if !local.exact_name_match() {
        return Ok(false);
    }
    match (local, expected) {
        (LocalState::Missing, None) => Ok(true),
        (LocalState::File { stat, .. }, Some(SyncEntryKind::File { mode, size, blake3 })) => {
            if stat.size != *size || stat.normalized_mode != normalize_file_mode(*mode) {
                return Ok(false);
            }
            let actual = hash_file(&worktree_root.join(rel_path))?;
            Ok(&actual == blake3)
        }
        (
            LocalState::Symlink {
                target: local_t, ..
            },
            Some(SyncEntryKind::Symlink { target: exp_t }),
        ) => Ok(local_t == exp_t),
        _ => Ok(false),
    }
}

fn has_local_file_dir_collision(
    worktree_root: &Path,
    change: &WritebackChange,
    local: &LocalState,
    approved_deletes: &DeleteSet,
) -> bool {
    // Target itself is a local directory when writing a file or symlink.
    if matches!(
        change.kind,
        WritebackChangeKind::UpsertFile { .. } | WritebackChangeKind::UpsertSymlink { .. }
    ) && matches!(local, LocalState::Directory { .. })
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
                    if approved_deletes.contains_path_or_inode(cur_rel.as_str(), &meta) {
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
    exempt_deletes: &DeleteSet,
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
                if exempt_deletes.contains_path_or_inode(cur_rel.as_str(), &meta) {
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

enum RollbackOp {
    RestoreMoved { target: PathBuf, backup: PathBuf },
    RemoveCreatedFile { target: PathBuf },
    RemoveCreatedDir { dir: PathBuf },
    RecreatePrunedDir { dir: PathBuf, mode: u32 },
    RestorePermissions { target: PathBuf, old_mode: u32 },
}

struct RollbackJournal {
    backups_dir: PathBuf,
    backups_created: bool,
    next_backup_id: u64,
    ops: Vec<RollbackOp>,
}

impl RollbackJournal {
    fn new(staging: &StagingDirGuard) -> Self {
        Self {
            backups_dir: staging.path().join("backups"),
            backups_created: false,
            next_backup_id: 0,
            ops: Vec::new(),
        }
    }

    fn move_to_backup(&mut self, target: &Path) -> Result<(), OffrigError> {
        if !self.backups_created {
            fs::create_dir(&self.backups_dir)?;
            self.backups_created = true;
        }
        let id = self.next_backup_id;
        self.next_backup_id += 1;
        let backup = self.backups_dir.join(format!("b-{id}"));
        fs::rename(target, &backup)?;
        self.ops.push(RollbackOp::RestoreMoved {
            target: target.to_path_buf(),
            backup,
        });
        Ok(())
    }

    fn record_created_file(&mut self, target: PathBuf) {
        self.ops.push(RollbackOp::RemoveCreatedFile { target });
    }

    fn record_created_dir(&mut self, dir: PathBuf) {
        self.ops.push(RollbackOp::RemoveCreatedDir { dir });
    }

    fn record_pruned_dir(&mut self, dir: PathBuf, mode: u32) {
        self.ops.push(RollbackOp::RecreatePrunedDir { dir, mode });
    }

    fn record_permissions(&mut self, target: PathBuf, old_mode: u32) {
        self.ops
            .push(RollbackOp::RestorePermissions { target, old_mode });
    }

    fn rollback(self) -> Vec<String> {
        let mut errs = Vec::new();
        for op in self.ops.into_iter().rev() {
            match op {
                RollbackOp::RestorePermissions { target, old_mode } => {
                    if let Err(err) =
                        fs::set_permissions(&target, fs::Permissions::from_mode(old_mode))
                    {
                        errs.push(format!(
                            "restore permissions on `{}`: {err}",
                            target.display()
                        ));
                    }
                }
                RollbackOp::RemoveCreatedFile { target } => {
                    if let Err(err) = fs::remove_file(&target)
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        errs.push(format!("remove created `{}`: {err}", target.display()));
                    }
                }
                RollbackOp::RemoveCreatedDir { dir } => {
                    if let Err(err) = fs::remove_dir(&dir)
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        errs.push(format!("remove created dir `{}`: {err}", dir.display()));
                    }
                }
                RollbackOp::RecreatePrunedDir { dir, mode } => {
                    if let Err(err) = fs::create_dir_all(&dir) {
                        errs.push(format!("recreate pruned dir `{}`: {err}", dir.display()));
                    } else if let Err(err) =
                        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))
                    {
                        errs.push(format!(
                            "restore pruned dir mode `{}`: {err}",
                            dir.display()
                        ));
                    }
                }
                RollbackOp::RestoreMoved { target, backup } => {
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if meta.file_type().is_dir() {
                            let _ = fs::remove_dir_all(&target);
                        } else {
                            let _ = fs::remove_file(&target);
                        }
                    }
                    if let Some(parent) = target.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Err(err) = fs::rename(&backup, &target) {
                        errs.push(format!("restore `{}` from backup: {err}", target.display()));
                    }
                }
            }
        }
        errs
    }
}

enum PendingIndexMutation {
    Deleted {
        path: String,
        in_synced_scope: bool,
    },
    FileWritten {
        path: String,
        stat: FileStatTuple,
        blake3: [u8; 32],
        in_synced_scope: bool,
    },
    SymlinkWritten {
        path: String,
        target: String,
        in_synced_scope: bool,
    },
}

struct AppliedPhasesOutcome {
    files_written: u64,
    files_deleted: u64,
    applied_commits: Vec<WritebackCommitEntry>,
    pending_mutations: Vec<PendingIndexMutation>,
}

#[allow(clippy::too_many_arguments)]
fn apply_staged_changes_atomically(
    worktree_root: &Path,
    staging: &StagingDirGuard,
    policy: SyncConflictPolicy,
    changes: &[WritebackChange],
    precheck: &HashMap<String, LocalState>,
    paired_rename_delete: &HashMap<String, String>,
    staged_files: &HashMap<String, StagedFile>,
    watched_index: Option<&WatchedWorktreeIndex>,
) -> Result<LocalCommitResult, OffrigError> {
    let run_inner =
        |mut hook: Option<&mut WritebackIndexHook<'_>>| -> Result<LocalCommitResult, OffrigError> {
            // 1. Pre-commit TOCTOU re-stat check before mutating any live file!
            // Check `Delete` changes first so `active_deletes` reflects only deletes that
            // will actually execute in Phase A, catching concurrent local file/dir collisions
            // and paired case/NFC-NFD rename conflicts.
            let mut dir_cache = DirEntryCache::default();
            let mut toctou_conflicts = Vec::new();
            let mut active_changes: Vec<&WritebackChange> = Vec::with_capacity(changes.len());
            let empty_deletes = DeleteSet::default();
            let mut active_deletes = DeleteSet::default();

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
                let paired_delete = paired_rename_delete.get(&change.path);
                if let Some(d_path) = paired_delete
                    && !active_deletes.contains_path(d_path)
                {
                    push_unique(&mut toctou_conflicts, change.path.clone());
                    continue;
                }
                let mut delete_dev_ino: Option<(u64, u64)> = None;
                if policy != SyncConflictPolicy::Overwrite {
                    let now_state = match inspect_local_state(
                        worktree_root,
                        &change.path,
                        exempt,
                        &mut dir_cache,
                    ) {
                        Ok(state) => state,
                        Err(_)
                            if is_symlink_ancestor_replacement_candidate(&change.kind)
                                && has_conflicted_ancestor(&change.path, &toctou_conflicts) =>
                        {
                            push_unique(&mut toctou_conflicts, change.path.clone());
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    let effective_now = if paired_delete.is_some() {
                        &LocalState::Missing
                    } else {
                        &now_state
                    };
                    let has_dir_collision = has_local_file_dir_collision(
                        worktree_root,
                        change,
                        effective_now,
                        &active_deletes,
                    );
                    if change.in_synced_scope {
                        let prev = precheck.get(&change.path).expect("precheck entry exists");
                        if !local_state_unchanged(prev, &now_state) || has_dir_collision {
                            push_unique(&mut toctou_conflicts, change.path.clone());
                            continue;
                        }
                    } else {
                        let has_alias_collision =
                            is_upsert_kind(&change.kind) && !effective_now.exact_name_match();
                        if has_dir_collision || has_alias_collision {
                            push_unique(&mut toctou_conflicts, change.path.clone());
                            continue;
                        }
                    }
                    if matches!(change.kind, WritebackChangeKind::Delete)
                        && now_state.exact_name_match()
                    {
                        delete_dev_ino = now_state.dev_ino();
                    }
                } else {
                    verify_no_local_symlink_ancestors(worktree_root, &change.path, exempt)?;
                    if matches!(change.kind, WritebackChangeKind::Delete)
                        && is_exact_on_disk_path(worktree_root, &change.path, &mut dir_cache)?
                        && let Ok(meta) = fs::symlink_metadata(worktree_root.join(&change.path))
                        && !meta.file_type().is_dir()
                    {
                        delete_dev_ino = Some((meta.dev(), meta.ino()));
                    }
                }
                if matches!(change.kind, WritebackChangeKind::Delete) {
                    active_deletes.insert(change.path.clone(), delete_dev_ino);
                }
                active_changes.push(change);
            }

            // Couple TOCTOU conflicts in the reverse direction for paired renames:
            // if an upsert conflicted, retract its paired delete so `KeepLocal` never
            // deletes the old-case file without writing the new-case file.
            let mut retracted_deletes: HashSet<String> = HashSet::new();
            for conflict_path in &toctou_conflicts {
                if let Some(d_path) = paired_rename_delete.get(conflict_path) {
                    retracted_deletes.insert(d_path.clone());
                }
            }
            if !retracted_deletes.is_empty() {
                for d_path in &retracted_deletes {
                    active_deletes.remove(d_path);
                    push_unique(&mut toctou_conflicts, d_path.clone());
                }
                active_changes.retain(|c| {
                    if matches!(c.kind, WritebackChangeKind::Delete)
                        && retracted_deletes.contains(&c.path)
                    {
                        return false;
                    }
                    if let Some(d_path) = paired_rename_delete.get(&c.path)
                        && retracted_deletes.contains(d_path)
                    {
                        push_unique(&mut toctou_conflicts, c.path.clone());
                        return false;
                    }
                    true
                });
            }

            if policy == SyncConflictPolicy::Fail && !toctou_conflicts.is_empty() {
                return Ok(LocalCommitResult::ToctouConflict(toctou_conflicts));
            }

            let allow_replace_collisions = policy == SyncConflictPolicy::Overwrite;
            let mut journal = RollbackJournal::new(staging);

            let apply_res = apply_phases(
                worktree_root,
                allow_replace_collisions,
                &active_changes,
                staged_files,
                &mut journal,
            );

            let outcome = match apply_res {
                Ok(outcome) => outcome,
                Err(apply_err) => {
                    let rollback_errs = journal.rollback();
                    if rollback_errs.is_empty() {
                        return Err(apply_err);
                    }
                    return Err(OffrigError::Sync(format!(
                        "{apply_err}; rollback errors: {}",
                        rollback_errs.join("; ")
                    )));
                }
            };

            // Apply queued index mutations ONLY after Phases A-D complete cleanly.
            if let Some(h) = hook.as_deref_mut() {
                for mutation in outcome.pending_mutations {
                    match mutation {
                        PendingIndexMutation::Deleted {
                            path,
                            in_synced_scope,
                        } => h.record_deleted(&path, in_synced_scope),
                        PendingIndexMutation::FileWritten {
                            path,
                            stat,
                            blake3,
                            in_synced_scope,
                        } => h.record_file_written(&path, stat, blake3, in_synced_scope),
                        PendingIndexMutation::SymlinkWritten {
                            path,
                            target,
                            in_synced_scope,
                        } => h.record_symlink_written(&path, &target, in_synced_scope),
                    }
                }
            }

            Ok(LocalCommitResult::Committed {
                files_written: outcome.files_written,
                files_deleted: outcome.files_deleted,
                applied_commits: outcome.applied_commits,
                skipped_toctou_conflicts: toctou_conflicts,
            })
        };

    if let Some(idx) = watched_index {
        idx.with_writeback_lock(|hook| run_inner(Some(hook)))
    } else {
        run_inner(None)
    }
}

fn backup_existing_dest_for_upsert(
    worktree_root: &Path,
    rel_path: &str,
    dest: &Path,
    allow_replace_collisions: bool,
    journal: &mut RollbackJournal,
    pending_mutations: &mut Vec<PendingIndexMutation>,
    dir_cache: &mut DirEntryCache,
) -> Result<(), OffrigError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_dir() && !allow_replace_collisions {
                return Err(OffrigError::Sync(format!(
                    "refusing to replace local directory `{rel_path}` without `--conflict=overwrite`"
                )));
            }
            let actual_rel = resolve_exact_on_disk_rel_path(worktree_root, rel_path, dir_cache)?;
            let is_alias = actual_rel.as_deref().is_some_and(|a| a != rel_path);
            if is_alias && !allow_replace_collisions {
                return Err(OffrigError::Sync(format!(
                    "refusing to replace aliased local path `{}` with `{rel_path}` without `--conflict=overwrite`",
                    actual_rel.as_deref().unwrap_or(rel_path)
                )));
            }
            let backup_target = actual_rel
                .as_deref()
                .map(|a| worktree_root.join(a))
                .unwrap_or_else(|| dest.to_path_buf());
            journal.move_to_backup(&backup_target)?;
            if let Some(parent) = backup_target.parent() {
                dir_cache.invalidate(parent);
            }
            if is_alias && let Some(actual) = actual_rel {
                pending_mutations.push(PendingIndexMutation::Deleted {
                    path: actual,
                    in_synced_scope: true,
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(OffrigError::Io(err)),
    }
}

fn apply_phases(
    worktree_root: &Path,
    allow_replace_collisions: bool,
    active_changes: &[&WritebackChange],
    staged_files: &HashMap<String, StagedFile>,
    journal: &mut RollbackJournal,
) -> Result<AppliedPhasesOutcome, OffrigError> {
    let empty_deletes = DeleteSet::default();
    let mut phase_cache = DirEntryCache::default();
    let mut files_written = 0u64;
    let mut files_deleted = 0u64;
    let mut applied_commits = Vec::new();
    let mut pending_mutations = Vec::new();

    // Phase A: Deletes first (so file->dir and case/NFC-NFD replacements succeed cleanly).
    for change in active_changes {
        if !matches!(change.kind, WritebackChangeKind::Delete) {
            continue;
        }
        verify_no_local_symlink_ancestors(worktree_root, &change.path, &empty_deletes)?;
        let dest = worktree_root.join(&change.path);
        if is_exact_on_disk_path(worktree_root, &change.path, &mut phase_cache)?
            && let Ok(meta) = fs::symlink_metadata(&dest)
            && !meta.file_type().is_dir()
        {
            journal.move_to_backup(&dest)?;
            if let Some(parent) = dest.parent() {
                phase_cache.invalidate(parent);
            }
            files_deleted += 1;
            prune_empty_local_ancestors(worktree_root, &dest, journal, &mut phase_cache);
        }
        pending_mutations.push(PendingIndexMutation::Deleted {
            path: change.path.clone(),
            in_synced_scope: change.in_synced_scope,
        });
        if change.in_synced_scope {
            applied_commits.push(WritebackCommitEntry {
                path: change.path.clone(),
                kind: WritebackChangeKind::Delete,
            });
        }
    }

    // Phase B: File renames from same-FS staging dir.
    for change in active_changes {
        let WritebackChangeKind::UpsertFile { .. } = change.kind else {
            continue;
        };
        let staged = staged_files
            .get(&change.path)
            .ok_or_else(|| OffrigError::Sync(format!("missing staged blob `{}`", change.path)))?;
        let dest = ensure_local_parent_dirs(
            worktree_root,
            &change.path,
            allow_replace_collisions,
            journal,
            &mut pending_mutations,
            &mut phase_cache,
        )?;
        backup_existing_dest_for_upsert(
            worktree_root,
            &change.path,
            &dest,
            allow_replace_collisions,
            journal,
            &mut pending_mutations,
            &mut phase_cache,
        )?;
        fs::rename(&staged.temp_path, &dest)?;
        if let Some(parent) = dest.parent() {
            phase_cache.invalidate(parent);
        }
        journal.record_created_file(dest.clone());
        files_written += 1;
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            let stat = FileStatTuple::from_metadata(&meta);
            pending_mutations.push(PendingIndexMutation::FileWritten {
                path: change.path.clone(),
                stat,
                blake3: staged.blake3,
                in_synced_scope: change.in_synced_scope,
            });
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
    for change in active_changes {
        let WritebackChangeKind::UpsertSymlink { ref target } = change.kind else {
            continue;
        };
        let dest = ensure_local_parent_dirs(
            worktree_root,
            &change.path,
            allow_replace_collisions,
            journal,
            &mut pending_mutations,
            &mut phase_cache,
        )?;
        backup_existing_dest_for_upsert(
            worktree_root,
            &change.path,
            &dest,
            allow_replace_collisions,
            journal,
            &mut pending_mutations,
            &mut phase_cache,
        )?;
        let parent = dest.parent().unwrap_or(worktree_root);
        let nonce = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_link = parent.join(format!(".offrig-link-tmp.{}.{nonce}", std::process::id()));
        symlink(target, &tmp_link)?;
        if let Err(err) = fs::rename(&tmp_link, &dest) {
            let _ = fs::remove_file(&tmp_link);
            return Err(OffrigError::Io(err));
        }
        phase_cache.invalidate(parent);
        journal.record_created_file(dest.clone());
        files_written += 1;
        pending_mutations.push(PendingIndexMutation::SymlinkWritten {
            path: change.path.clone(),
            target: target.clone(),
            in_synced_scope: change.in_synced_scope,
        });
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
    for change in active_changes {
        let WritebackChangeKind::Chmod { mode } = change.kind else {
            continue;
        };
        verify_no_local_symlink_ancestors(worktree_root, &change.path, &empty_deletes)?;
        let dest = worktree_root.join(&change.path);
        let norm_mode = normalize_file_mode(mode);
        if is_exact_on_disk_path(worktree_root, &change.path, &mut phase_cache)?
            && let Ok(meta) = fs::symlink_metadata(&dest)
            && meta.file_type().is_file()
        {
            let old_mode = meta.permissions().mode() & 0o7777;
            fs::set_permissions(&dest, fs::Permissions::from_mode(norm_mode))?;
            journal.record_permissions(dest.clone(), old_mode);
            files_written += 1;
            if let Ok(updated_meta) = fs::symlink_metadata(&dest)
                && let Ok(hash) = hash_file(&dest)
            {
                pending_mutations.push(PendingIndexMutation::FileWritten {
                    path: change.path.clone(),
                    stat: FileStatTuple::from_metadata(&updated_meta),
                    blake3: hash,
                    in_synced_scope: change.in_synced_scope,
                });
            }
            if change.in_synced_scope {
                applied_commits.push(WritebackCommitEntry {
                    path: change.path.clone(),
                    kind: WritebackChangeKind::Chmod { mode: norm_mode },
                });
            }
        }
    }

    Ok(AppliedPhasesOutcome {
        files_written,
        files_deleted,
        applied_commits,
        pending_mutations,
    })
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
        (
            LocalState::Directory {
                exact_name_match: a,
            },
            LocalState::Directory {
                exact_name_match: b,
            },
        ) => a == b,
        (
            LocalState::File {
                stat: a,
                exact_name_match: ea,
            },
            LocalState::File {
                stat: b,
                exact_name_match: eb,
            },
        ) => a == b && ea == eb,
        (
            LocalState::Symlink {
                target: a,
                dev_ino: da,
                exact_name_match: ea,
            },
            LocalState::Symlink {
                target: b,
                dev_ino: db,
                exact_name_match: eb,
            },
        ) => a == b && da == db && ea == eb,
        _ => false,
    }
}

fn ensure_local_parent_dirs(
    worktree_root: &Path,
    rel_path: &str,
    allow_replace_collisions: bool,
    journal: &mut RollbackJournal,
    pending_mutations: &mut Vec<PendingIndexMutation>,
    dir_cache: &mut DirEntryCache,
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
                    if !allow_replace_collisions {
                        return Err(OffrigError::Sync(format!(
                            "refusing to replace non-directory local ancestor `{cur_rel}` for `{rel_path}` without `--conflict=overwrite`"
                        )));
                    }
                    let actual_rel =
                        resolve_exact_on_disk_rel_path(worktree_root, &cur_rel, dir_cache)?
                            .unwrap_or_else(|| cur_rel.clone());
                    let backup_target = worktree_root.join(&actual_rel);
                    journal.move_to_backup(&backup_target)?;
                    if let Some(parent) = backup_target.parent() {
                        dir_cache.invalidate(parent);
                    }
                    pending_mutations.push(PendingIndexMutation::Deleted {
                        path: actual_rel,
                        in_synced_scope: true,
                    });
                    fs::create_dir(&cur)?;
                    if let Some(parent) = cur.parent() {
                        dir_cache.invalidate(parent);
                    }
                    journal.record_created_dir(cur.clone());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                if let Some(parent) = cur.parent() {
                    dir_cache.invalidate(parent);
                }
                journal.record_created_dir(cur.clone());
            }
            Err(err) => return Err(OffrigError::Io(err)),
        }
    }
    if let Some(last) = parts.last() {
        cur.push(last);
    }
    Ok(cur)
}

fn prune_empty_local_ancestors(
    worktree_root: &Path,
    deleted_path: &Path,
    journal: &mut RollbackJournal,
    dir_cache: &mut DirEntryCache,
) {
    let mut cur = deleted_path.parent();
    while let Some(dir) = cur {
        if dir == worktree_root || !dir.starts_with(worktree_root) {
            break;
        }
        let mode = fs::symlink_metadata(dir)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o755);
        if fs::remove_dir(dir).is_err() {
            break;
        }
        journal.record_pruned_dir(dir.to_path_buf(), mode);
        if let Some(parent) = dir.parent() {
            dir_cache.invalidate(parent);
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

        let empty = DeleteSet::default();
        let mut dir_cache = DirEntryCache::default();
        symlink(outside.path(), wt.path().join("escape")).expect("create dir symlink");
        let err = inspect_local_state(wt.path(), "escape/secret", &empty, &mut dir_cache)
            .expect_err("must refuse symlink ancestor pointing to dir");
        assert!(
            matches!(err, OffrigError::Sync(_)),
            "expected OffrigError::Sync, got {err:?}"
        );

        symlink("loop", wt.path().join("loop")).expect("create cyclic symlink");
        let err = inspect_local_state(wt.path(), "loop/x", &empty, &mut dir_cache)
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

    fn read_exact_dir_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|n| !n.starts_with(".offrig-"))
            .collect();
        names.sort();
        names
    }

    fn fs_is_case_insensitive(dir: &Path) -> bool {
        let probe = dir.join(".case-probe-a");
        fs::write(&probe, b"").expect("create case probe");
        let aliased = fs::symlink_metadata(dir.join(".CASE-PROBE-A")).is_ok();
        let _ = fs::remove_file(&probe);
        aliased
    }

    #[tokio::test]
    async fn writeback_apfs_case_and_nfc_nfd_renames_preserve_data_and_couple_conflicts() {
        // 1. Clean case-only rename with UNCHANGED content AND with MODIFIED content,
        //    under both Fail and KeepLocal -> exact casing on disk, zero data loss.
        for (policy, modified_content) in [
            (SyncConflictPolicy::Fail, false),
            (SyncConflictPolicy::Fail, true),
            (SyncConflictPolicy::KeepLocal, false),
        ] {
            let wt = TempWorktree::new("apfs-case-rename");
            let old_bytes = b"same-content".to_vec();
            let new_bytes = if modified_content {
                b"updated-content".to_vec()
            } else {
                old_bytes.clone()
            };
            fs::write(wt.path().join("foo.txt"), &old_bytes).unwrap();
            let old_base = SyncEntryKind::File {
                mode: 0o644,
                size: old_bytes.len() as u64,
                blake3: *blake3::hash(&old_bytes).as_bytes(),
            };
            let changes = vec![
                WritebackChange {
                    path: "foo.txt".to_string(),
                    kind: WritebackChangeKind::Delete,
                    in_synced_scope: true,
                    synced_base: Some(old_base.clone()),
                },
                WritebackChange {
                    path: "FOO.txt".to_string(),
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
            blobs.insert("FOO.txt".to_string(), (0o644, new_bytes.clone()));
            let mut pre_run = BTreeMap::new();
            pre_run.insert("foo.txt".to_string(), old_base);

            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(policy),
                Some(&pre_run),
                None,
            )
            .await
            .expect("clean case-only rename must succeed");
            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.files_deleted, 1);
                    assert_eq!(stats.files_written, 1);
                    assert!(stats.conflicts.is_empty());
                }
                WritebackOutcome::Conflict { error, .. } => {
                    panic!("unexpected conflict on clean case-only rename ({policy:?}): {error}");
                }
            }
            assert_eq!(read_exact_dir_names(wt.path()), vec!["FOO.txt"]);
            assert_eq!(fs::read(wt.path().join("FOO.txt")).unwrap(), new_bytes);
            drop(session);
            let _ = server.await;
        }

        // 2. NFC <-> NFD rename with unchanged content succeeds with exact target normalization.
        {
            let wt = TempWorktree::new("apfs-nfc-nfd-rename");
            let nfd_name = "cafe\u{0301}.txt";
            let nfc_name = "caf\u{00e9}.txt";
            let bytes = b"unicode-content".to_vec();
            fs::write(wt.path().join(nfd_name), &bytes).unwrap();
            let old_base = SyncEntryKind::File {
                mode: 0o644,
                size: bytes.len() as u64,
                blake3: *blake3::hash(&bytes).as_bytes(),
            };
            let changes = vec![
                WritebackChange {
                    path: nfd_name.to_string(),
                    kind: WritebackChangeKind::Delete,
                    in_synced_scope: true,
                    synced_base: Some(old_base.clone()),
                },
                WritebackChange {
                    path: nfc_name.to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: bytes.len() as u64,
                        blake3: Some(*blake3::hash(&bytes).as_bytes()),
                    },
                    in_synced_scope: true,
                    synced_base: None,
                },
            ];
            let mut blobs = HashMap::new();
            blobs.insert(nfc_name.to_string(), (0o644, bytes.clone()));
            let mut pre_run = BTreeMap::new();
            pre_run.insert(nfd_name.to_string(), old_base);

            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&pre_run),
                None,
            )
            .await
            .expect("NFC/NFD rename must succeed");
            assert!(matches!(outcome, WritebackOutcome::Completed { .. }));
            assert_eq!(read_exact_dir_names(wt.path()), vec![nfc_name]);
            assert_eq!(fs::read(wt.path().join(nfc_name)).unwrap(), bytes);
            drop(session);
            let _ = server.await;
        }

        // 3. Locally modified `foo.txt` with remote `mv foo.txt FOO.txt` under KeepLocal:
        //    MUST skip BOTH Delete("foo.txt") and UpsertFile("FOO.txt"), preserving local edit.
        {
            let wt = TempWorktree::new("apfs-case-rename-keep-local-modified");
            let synced_bytes = b"v1-synced".to_vec();
            let local_edit = b"v2-local-edit".to_vec();
            let remote_bytes = b"v2-remote".to_vec();
            fs::write(wt.path().join("foo.txt"), &local_edit).unwrap();
            let old_base = SyncEntryKind::File {
                mode: 0o644,
                size: synced_bytes.len() as u64,
                blake3: *blake3::hash(&synced_bytes).as_bytes(),
            };
            let changes = vec![
                WritebackChange {
                    path: "foo.txt".to_string(),
                    kind: WritebackChangeKind::Delete,
                    in_synced_scope: true,
                    synced_base: Some(old_base.clone()),
                },
                WritebackChange {
                    path: "FOO.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: remote_bytes.len() as u64,
                        blake3: Some(*blake3::hash(&remote_bytes).as_bytes()),
                    },
                    in_synced_scope: true,
                    synced_base: None,
                },
            ];
            let mut blobs = HashMap::new();
            blobs.insert("FOO.txt".to_string(), (0o644, remote_bytes.clone()));
            let mut pre_run = BTreeMap::new();
            pre_run.insert("foo.txt".to_string(), old_base);

            let case_insensitive = fs_is_case_insensitive(wt.path());
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::KeepLocal),
                Some(&pre_run),
                None,
            )
            .await
            .expect("KeepLocal must complete without error");
            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.files_deleted, 0);
                    if case_insensitive {
                        assert_eq!(stats.files_written, 0);
                        assert_eq!(stats.conflicts, vec!["FOO.txt", "foo.txt"]);
                    } else {
                        assert_eq!(stats.files_written, 1);
                        assert_eq!(stats.conflicts, vec!["foo.txt"]);
                    }
                }
                WritebackOutcome::Conflict { error, .. } => {
                    panic!("KeepLocal should not abort: {error}");
                }
            }
            if case_insensitive {
                assert_eq!(read_exact_dir_names(wt.path()), vec!["foo.txt"]);
            } else {
                assert_eq!(read_exact_dir_names(wt.path()), vec!["FOO.txt", "foo.txt"]);
                assert_eq!(fs::read(wt.path().join("FOO.txt")).unwrap(), remote_bytes);
            }
            assert_eq!(fs::read(wt.path().join("foo.txt")).unwrap(), local_edit);
            drop(session);
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn writeback_dual_case_creates_detected_by_kernel_probe() {
        let wt = TempWorktree::new("dual-case-create");
        if !fs_is_case_insensitive(wt.path()) {
            return;
        }
        let make_plan = || {
            let b1 = b"lower".to_vec();
            let b2 = b"upper".to_vec();
            let changes = vec![
                WritebackChange {
                    path: "a.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: b1.len() as u64,
                        blake3: Some(*blake3::hash(&b1).as_bytes()),
                    },
                    in_synced_scope: true,
                    synced_base: None,
                },
                WritebackChange {
                    path: "A.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: b2.len() as u64,
                        blake3: Some(*blake3::hash(&b2).as_bytes()),
                    },
                    in_synced_scope: true,
                    synced_base: None,
                },
            ];
            let mut blobs = HashMap::new();
            blobs.insert("a.txt".to_string(), (0o644, b1));
            blobs.insert("A.txt".to_string(), (0o644, b2));
            (changes, blobs)
        };

        // 1. Fail -> WritebackOutcome::Conflict (exit 124) with zero disk mutations.
        {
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
            .expect("Fail returns Ok(Conflict)");
            match outcome {
                WritebackOutcome::Conflict { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["A.txt", "a.txt"]);
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Completed { .. } => panic!("expected Conflict under Fail"),
            }
            assert!(read_exact_dir_names(wt.path()).is_empty());
            drop(session);
            let _ = server.await;
        }

        // 2. Overwrite -> returns Err (never silent clobber).
        {
            let (changes, blobs) = make_plan();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let err = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Overwrite),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect_err("Overwrite must refuse colliding dual-case creates");
            assert!(
                matches!(err, OffrigError::Sync(ref msg) if msg.contains("colliding")),
                "unexpected err: {err:?}"
            );
            assert!(read_exact_dir_names(wt.path()).is_empty());
            drop(session);
            let _ = server.await;
        }

        // 3. Unicode NFC + NFD dual-create (`café.txt` + `cafe\u{0301}.txt`) AND
        //    cross-depth case collision (`foo` + `FOO/bar.txt`) under Fail and Overwrite.
        for (label, p1, p2) in [
            ("nfc-nfd", "caf\u{00e9}.txt", "cafe\u{0301}.txt"),
            ("cross-depth", "foo", "FOO/bar.txt"),
        ] {
            let wt_case = TempWorktree::new(label);
            let make_pair = || {
                let b1 = b"first".to_vec();
                let b2 = b"second".to_vec();
                let changes = vec![
                    WritebackChange {
                        path: p1.to_string(),
                        kind: WritebackChangeKind::UpsertFile {
                            mode: 0o644,
                            size: b1.len() as u64,
                            blake3: Some(*blake3::hash(&b1).as_bytes()),
                        },
                        in_synced_scope: true,
                        synced_base: None,
                    },
                    WritebackChange {
                        path: p2.to_string(),
                        kind: WritebackChangeKind::UpsertFile {
                            mode: 0o644,
                            size: b2.len() as u64,
                            blake3: Some(*blake3::hash(&b2).as_bytes()),
                        },
                        in_synced_scope: true,
                        synced_base: None,
                    },
                ];
                let mut blobs = HashMap::new();
                blobs.insert(p1.to_string(), (0o644, b1));
                blobs.insert(p2.to_string(), (0o644, b2));
                (changes, blobs)
            };

            let mut expected = vec![p1.to_string(), p2.to_string()];
            expected.sort();

            let (changes, blobs) = make_pair();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt_case.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect("Fail returns Ok(Conflict)");
            match outcome {
                WritebackOutcome::Conflict { stats, .. } => {
                    assert_eq!(stats.conflicts, expected, "case={label}");
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Completed { .. } => {
                    panic!("expected Conflict for {label} under Fail");
                }
            }
            assert!(read_exact_dir_names(wt_case.path()).is_empty());
            drop(session);
            let _ = server.await;

            let (changes, blobs) = make_pair();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let err = run_writeback(
                &session,
                wt_case.path(),
                &writeback_opts(SyncConflictPolicy::Overwrite),
                Some(&BTreeMap::new()),
                None,
            )
            .await
            .expect_err("Overwrite must refuse colliding paths");
            assert!(
                matches!(err, OffrigError::Sync(ref msg) if msg.contains("colliding")),
                "unexpected err for {label}: {err:?}"
            );
            assert!(read_exact_dir_names(wt_case.path()).is_empty());
            drop(session);
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn writeback_apfs_pull_alias_and_aliased_ancestor_delete_replacement() {
        let wt_probe = TempWorktree::new("apfs-probe");
        if !fs_is_case_insensitive(wt_probe.path()) {
            return;
        }

        // 1. `--pull FOO.txt` aliasing local `foo.txt`:
        //    - Fail/KeepLocal must report conflict and preserve `foo.txt`.
        //    - Overwrite replaces `foo.txt` with `FOO.txt` and evicts stale `foo.txt` from index.
        {
            let wt = TempWorktree::new("pull-alias-apfs");
            fs::write(wt.path().join("foo.txt"), b"local-synced-foo").unwrap();
            let watched = WatchedWorktreeIndex::new(
                wt.path().to_path_buf(),
                "test-pull-alias".to_string(),
                None,
            );
            let (before, _) = watched.flush_and_manifest(&[], &[]).unwrap();
            assert!(before.entries.iter().any(|e| e.path == "foo.txt"));

            let make_pull = || {
                let bytes = b"pulled-FOO".to_vec();
                let changes = vec![WritebackChange {
                    path: "FOO.txt".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: bytes.len() as u64,
                        blake3: Some(*blake3::hash(&bytes).as_bytes()),
                    },
                    in_synced_scope: false,
                    synced_base: None,
                }];
                let mut blobs = HashMap::new();
                blobs.insert("FOO.txt".to_string(), (0o644, bytes));
                (changes, blobs)
            };

            let (changes, blobs) = make_pull();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&BTreeMap::new()),
                Some(&watched),
            )
            .await
            .expect("Fail returns Ok(Conflict)");
            assert!(matches!(
                outcome,
                WritebackOutcome::Conflict { ref stats, .. } if stats.conflicts == vec!["FOO.txt"]
            ));
            assert_eq!(read_exact_dir_names(wt.path()), vec!["foo.txt"]);
            assert_eq!(
                fs::read(wt.path().join("foo.txt")).unwrap(),
                b"local-synced-foo"
            );
            drop(session);
            let _ = server.await;

            let (changes, blobs) = make_pull();
            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Overwrite),
                Some(&BTreeMap::new()),
                Some(&watched),
            )
            .await
            .expect("Overwrite replaces aliased pull file");
            assert!(matches!(outcome, WritebackOutcome::Completed { .. }));
            assert_eq!(read_exact_dir_names(wt.path()), vec!["FOO.txt"]);
            assert_eq!(fs::read(wt.path().join("FOO.txt")).unwrap(), b"pulled-FOO");
            let (after, _) = watched.flush_and_manifest(&[], &[]).unwrap();
            assert!(
                !after.entries.iter().any(|e| e.path == "foo.txt"),
                "stale `foo.txt` must be evicted from WatchedWorktreeIndex"
            );
            drop(session);
            let _ = server.await;
        }

        // 2. `Delete("foo")` (symlink) + `UpsertFile("FOO/bar.txt")`:
        //    succeeds when clean without traversing symlink, and skips both under KeepLocal
        //    if `foo` was modified locally.
        {
            let wt = TempWorktree::new("aliased-ancestor-clean");
            let target_dir = wt.path().join("target_dir");
            fs::create_dir(&target_dir).unwrap();
            symlink("target_dir", wt.path().join("foo")).unwrap();
            let old_base = SyncEntryKind::Symlink {
                target: "target_dir".to_string(),
            };
            let new_bytes = b"nested-under-FOO".to_vec();
            let changes = vec![
                WritebackChange {
                    path: "foo".to_string(),
                    kind: WritebackChangeKind::Delete,
                    in_synced_scope: true,
                    synced_base: Some(old_base.clone()),
                },
                WritebackChange {
                    path: "FOO/bar.txt".to_string(),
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
            blobs.insert("FOO/bar.txt".to_string(), (0o644, new_bytes.clone()));
            let mut pre_run = BTreeMap::new();
            pre_run.insert("foo".to_string(), old_base);

            let (session, server) = connect_fake_worker(changes, blobs).await;
            let outcome = run_writeback(
                &session,
                wt.path(),
                &writeback_opts(SyncConflictPolicy::Fail),
                Some(&pre_run),
                None,
            )
            .await
            .expect("clean aliased symlink->dir replacement must succeed");
            assert!(matches!(outcome, WritebackOutcome::Completed { .. }));
            assert!(wt.path().join("FOO").is_dir());
            assert!(read_exact_dir_names(wt.path()).contains(&"FOO".to_string()));
            assert_eq!(fs::read(wt.path().join("FOO/bar.txt")).unwrap(), new_bytes);
            assert!(!target_dir.join("bar.txt").exists());
            drop(session);
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn writeback_pull_file_dir_collision_gated_under_fail_and_keep_local() {
        let wt = TempWorktree::new("pull-file-dir-collision");
        fs::write(wt.path().join("dist"), b"local-file-dist").unwrap();
        fs::create_dir_all(wt.path().join("out")).unwrap();
        fs::write(wt.path().join("out/keep.txt"), b"local-dir-content").unwrap();

        let make_plan = || {
            let b1 = b"pulled-js".to_vec();
            let b2 = b"pulled-out-file".to_vec();
            let changes = vec![
                WritebackChange {
                    path: "dist/out.js".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: b1.len() as u64,
                        blake3: Some(*blake3::hash(&b1).as_bytes()),
                    },
                    in_synced_scope: false,
                    synced_base: None,
                },
                WritebackChange {
                    path: "out".to_string(),
                    kind: WritebackChangeKind::UpsertFile {
                        mode: 0o644,
                        size: b2.len() as u64,
                        blake3: Some(*blake3::hash(&b2).as_bytes()),
                    },
                    in_synced_scope: false,
                    synced_base: None,
                },
            ];
            let mut blobs = HashMap::new();
            blobs.insert("dist/out.js".to_string(), (0o644, b1));
            blobs.insert("out".to_string(), (0o644, b2));
            (changes, blobs)
        };

        // Fail -> aborts with WritebackOutcome::Conflict and preserves local `dist` and `out/`.
        {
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
            .expect("Fail must return Ok(Conflict)");
            match outcome {
                WritebackOutcome::Conflict { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["dist/out.js", "out"]);
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Completed { .. } => panic!("expected Conflict under Fail"),
            }
            assert_eq!(
                fs::read(wt.path().join("dist")).unwrap(),
                b"local-file-dist"
            );
            assert_eq!(
                fs::read(wt.path().join("out/keep.txt")).unwrap(),
                b"local-dir-content"
            );
            drop(session);
            let _ = server.await;
        }

        // KeepLocal -> skips both collisions and preserves local `dist` and `out/`.
        {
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
            .expect("KeepLocal must complete cleanly");
            match outcome {
                WritebackOutcome::Completed { stats, .. } => {
                    assert_eq!(stats.conflicts, vec!["dist/out.js", "out"]);
                    assert_eq!(stats.files_written, 0);
                }
                WritebackOutcome::Conflict { error, .. } => panic!("unexpected Conflict: {error}"),
            }
            assert_eq!(
                fs::read(wt.path().join("dist")).unwrap(),
                b"local-file-dist"
            );
            assert_eq!(
                fs::read(wt.path().join("out/keep.txt")).unwrap(),
                b"local-dir-content"
            );
            drop(session);
            let _ = server.await;
        }
    }

    #[test]
    fn phases_a_to_d_rollback_journal_restores_disk_and_leaves_index_unchanged() {
        let wt = TempWorktree::new("rollback-journal");
        fs::create_dir_all(wt.path().join("old_dir")).unwrap();
        fs::write(wt.path().join("old_dir/old.txt"), b"original-old").unwrap();
        fs::write(wt.path().join("existing.txt"), b"original-existing").unwrap();
        fs::write(wt.path().join("chmod_me.txt"), b"chmod-target").unwrap();
        fs::set_permissions(
            wt.path().join("chmod_me.txt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        let watched = WatchedWorktreeIndex::new(
            wt.path().to_path_buf(),
            "test-rollback-journal".to_string(),
            None,
        );
        let (before_manifest, _) = watched
            .flush_and_manifest(&[], &[])
            .expect("initial watched index");

        let staging = StagingDirGuard::create(wt.path()).unwrap();
        let staged_existing = staging.path().join("blob-existing.tmp");
        fs::write(&staged_existing, b"overwritten-existing").unwrap();
        let staged_new = staging.path().join("blob-new.tmp");
        fs::write(&staged_new, b"brand-new-file").unwrap();

        let mut staged_files = HashMap::new();
        staged_files.insert(
            "existing.txt".to_string(),
            StagedFile {
                temp_path: staged_existing,
                mode: 0o644,
                size: 20,
                blake3: *blake3::hash(b"overwritten-existing").as_bytes(),
            },
        );
        staged_files.insert(
            "new/file.txt".to_string(),
            StagedFile {
                temp_path: staged_new,
                mode: 0o644,
                size: 14,
                blake3: *blake3::hash(b"brand-new-file").as_bytes(),
            },
        );

        let changes = vec![
            WritebackChange {
                path: "old_dir/old.txt".to_string(),
                kind: WritebackChangeKind::Delete,
                in_synced_scope: true,
                synced_base: None,
            },
            WritebackChange {
                path: "existing.txt".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: 20,
                    blake3: Some(*blake3::hash(b"overwritten-existing").as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            },
            WritebackChange {
                path: "new/file.txt".to_string(),
                kind: WritebackChangeKind::UpsertFile {
                    mode: 0o644,
                    size: 14,
                    blake3: Some(*blake3::hash(b"brand-new-file").as_bytes()),
                },
                in_synced_scope: true,
                synced_base: None,
            },
            // Phase C creates a symlink `created_link -> existing.txt`.
            WritebackChange {
                path: "created_link".to_string(),
                kind: WritebackChangeKind::UpsertSymlink {
                    target: "existing.txt".to_string(),
                },
                in_synced_scope: true,
                synced_base: None,
            },
            // Phase D chmods `chmod_me.txt` from 0o644 to 0o755...
            WritebackChange {
                path: "chmod_me.txt".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
            // ...then fails in Phase D because `created_link` is now a symlink ancestor!
            WritebackChange {
                path: "created_link/fail.txt".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
        ];

        let mut dir_cache = DirEntryCache::default();
        let empty = DeleteSet::default();
        let mut precheck = HashMap::new();
        for c in &changes {
            precheck.insert(
                c.path.clone(),
                inspect_local_state(wt.path(), &c.path, &empty, &mut dir_cache).unwrap(),
            );
        }

        let err = apply_staged_changes_atomically(
            wt.path(),
            &staging,
            SyncConflictPolicy::Overwrite,
            &changes,
            &precheck,
            &HashMap::new(),
            &staged_files,
            Some(&watched),
        )
        .err()
        .expect("Phase D symlink ancestor must trigger full Phases A-D rollback");
        assert!(matches!(err, OffrigError::Sync(ref msg) if msg.contains("symlink ancestor")));

        // Verify disk is completely restored across Phases A, B, C, and D!
        assert_eq!(
            fs::read(wt.path().join("old_dir/old.txt")).unwrap(),
            b"original-old"
        );
        assert_eq!(
            fs::read(wt.path().join("existing.txt")).unwrap(),
            b"original-existing"
        );
        assert!(!wt.path().join("new/file.txt").exists());
        assert!(!wt.path().join("new").exists());
        assert!(fs::symlink_metadata(wt.path().join("created_link")).is_err());
        assert_eq!(
            fs::symlink_metadata(wt.path().join("chmod_me.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "Phase D chmod must be rolled back to original mode"
        );

        // Verify WatchedWorktreeIndex was NOT mutated (deferred index commit).
        let (after_manifest, _) = watched
            .flush_and_manifest(&[], &[])
            .expect("post-rollback watched index");
        assert_eq!(after_manifest.entries, before_manifest.entries);
        assert_eq!(after_manifest.digest, before_manifest.digest);
    }

    #[test]
    fn phase_d_chmod_requires_exact_on_disk_path_and_skips_commit_when_not_applied() {
        let wt = TempWorktree::new("phase-d-chmod-exact");
        let staging = StagingDirGuard::create(wt.path()).unwrap();

        fs::write(wt.path().join("exact.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(
            wt.path().join("exact.sh"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // Case-aliased sibling on APFS (missing on case-sensitive FS): `foo.sh` must never chmod `FOO.sh`.
        fs::write(wt.path().join("FOO.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(wt.path().join("FOO.sh"), fs::Permissions::from_mode(0o644)).unwrap();

        symlink("exact.sh", wt.path().join("link.sh")).unwrap();

        let changes = vec![
            WritebackChange {
                path: "exact.sh".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
            WritebackChange {
                path: "foo.sh".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
            WritebackChange {
                path: "missing.sh".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
            WritebackChange {
                path: "link.sh".to_string(),
                kind: WritebackChangeKind::Chmod { mode: 0o755 },
                in_synced_scope: true,
                synced_base: None,
            },
        ];

        let outcome = apply_staged_changes_atomically(
            wt.path(),
            &staging,
            SyncConflictPolicy::Overwrite,
            &changes,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            None,
        )
        .expect("phase D apply succeeds");

        let LocalCommitResult::Committed {
            files_written,
            applied_commits,
            ..
        } = outcome
        else {
            panic!("expected Committed outcome");
        };

        assert_eq!(
            files_written, 1,
            "only exact regular file should be chmodded"
        );
        assert_eq!(
            fs::symlink_metadata(wt.path().join("exact.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(wt.path().join("FOO.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "case-aliased sibling must never be chmodded via Phase D"
        );
        let committed_paths: Vec<&str> = applied_commits.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(
            committed_paths,
            vec!["exact.sh"],
            "skipped Chmod entries must not be committed"
        );
    }
}
