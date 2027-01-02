//! Persisted BLAKE3 **Worktree** index (`OFFIDX\x00\x01`), cached `git ls-files`
//! tracked precedence, jailed `sync.include` walking, and `notify` (`FSEvents`/`inotify`)
//! live watcher with 2 s stat-matched **Write-back** echo suppression.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ignore::WalkBuilder;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use offrig_protocol::{
    GlobRuleSet, RemoteOnlyMatch, RemoteOnlyRules, SyncEntry, SyncEntryKind,
    compute_manifest_digest, normalize_file_mode, validate_relative_path,
    validate_relative_symlink_target,
};
use serde::{Deserialize, Serialize};

use crate::error::OffrigError;
use crate::sync::git_view::{GitDirs, discover_git_dirs};
use crate::sync::ignore_matcher::WorktreeIgnoreMatcher;
use crate::sync::writeback::{
    DirEntryCache, is_exact_on_disk_path, resolve_exact_on_disk_rel_path,
};
use crate::sync::{LocalManifest, path_to_posix};

const INDEX_MAGIC: [u8; 8] = *b"OFFIDX\x00\x01";
const HASH_BUF_BYTES: usize = 64 * 1024;
const WATCH_EVENT_CAPACITY: usize = 4096;
const GIT_LS_FILES_TIMEOUT: Duration = Duration::from_secs(10);
const WRITEBACK_SUPPRESSION_TTL: Duration = Duration::from_secs(2);
pub const ENV_OFFRIG_CACHE_DIR: &str = "OFFRIG_CACHE_DIR";

/// Complete POSIX stat fingerprint used to validate cached BLAKE3 digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatTuple {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub ino: u64,
    pub dev: u64,
    pub normalized_mode: u32,
}

impl FileStatTuple {
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            ino: meta.ino(),
            dev: meta.dev(),
            normalized_mode: normalize_file_mode(meta.mode()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CachedIndexEntry {
    File {
        stat: FileStatTuple,
        blake3: [u8; 32],
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedWorktreeIndex {
    saved_at_sec: i64,
    entries: BTreeMap<String, CachedIndexEntry>,
}

/// Integrity-checked persisted BLAKE3 stat cache (`<cache_dir>/index/<worktree_hash>.bin`).
#[derive(Debug, Default, Clone)]
pub struct WorktreeHashCache {
    saved_at_sec: i64,
    entries: BTreeMap<String, CachedIndexEntry>,
    dirty: bool,
}

impl WorktreeHashCache {
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        if bytes.len() < 40 || bytes[..8] != INDEX_MAGIC {
            return Self::default();
        }
        let expected_hash = &bytes[8..40];
        let body = &bytes[40..];
        if blake3::hash(body).as_bytes() != expected_hash {
            return Self::default();
        }
        match rmp_serde::from_slice::<PersistedWorktreeIndex>(body) {
            Ok(parsed) => Self {
                saved_at_sec: parsed.saved_at_sec,
                entries: parsed.entries,
                dirty: false,
            },
            Err(_) => Self::default(),
        }
    }

    pub fn save_if_dirty(&mut self, path: &Path) {
        if !self.dirty {
            return;
        }
        let Some(parent) = path.parent() else {
            return;
        };
        if ensure_private_dir(parent).is_err() {
            return;
        }
        let now_sec = current_unix_sec();
        let persisted = PersistedWorktreeIndex {
            saved_at_sec: now_sec,
            entries: self.entries.clone(),
        };
        let Ok(body) = rmp_serde::to_vec_named(&persisted) else {
            return;
        };
        let hash = blake3::hash(&body);
        let mut raw = Vec::with_capacity(40 + body.len());
        raw.extend_from_slice(&INDEX_MAGIC);
        raw.extend_from_slice(hash.as_bytes());
        raw.extend_from_slice(&body);

        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("index.bin"),
            std::process::id()
        ));
        let write_ok = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(&raw)?;
                f.flush()
            })
            .is_ok();
        if write_ok && fs::rename(&tmp, path).is_ok() {
            self.saved_at_sec = now_sec;
            self.dirty = false;
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    /// Look up a cached BLAKE3 digest if the full stat tuple matches AND passes the
    /// git-style racy-clean guard (`mtime_sec < saved_at_sec`).
    pub fn lookup_file(&self, rel_path: &str, stat: &FileStatTuple) -> Option<[u8; 32]> {
        if stat.mtime_sec >= self.saved_at_sec {
            return None;
        }
        match self.entries.get(rel_path) {
            Some(CachedIndexEntry::File {
                stat: cached,
                blake3,
            }) if cached == stat => Some(*blake3),
            _ => None,
        }
    }

    pub fn insert_file(&mut self, rel_path: String, stat: FileStatTuple, blake3: [u8; 32]) {
        self.entries
            .insert(rel_path, CachedIndexEntry::File { stat, blake3 });
        self.dirty = true;
    }

    pub fn insert_symlink(&mut self, rel_path: String, target: String) {
        self.entries
            .insert(rel_path, CachedIndexEntry::Symlink { target });
        self.dirty = true;
    }

    pub fn remove(&mut self, rel_path: &str) -> bool {
        if self.entries.remove(rel_path).is_some() {
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn remove_descendants(&mut self, rel_path: &str) -> bool {
        let prefix = format!("{rel_path}/");
        let before = self.entries.len();
        self.entries.retain(|k, _| !k.starts_with(&prefix));
        let removed = self.entries.len() != before;
        if removed {
            self.dirty = true;
        }
        removed
    }

    pub fn retain_paths(&mut self, valid: &BTreeSet<String>) {
        let before = self.entries.len();
        self.entries.retain(|k, _| valid.contains(k));
        if self.entries.len() != before {
            self.dirty = true;
        }
    }
}

/// Resolve the persisted index directory:
/// `OFFRIG_CACHE_DIR/index` → `$XDG_CACHE_HOME/offrig/index` → `~/.cache/offrig/index`.
pub fn resolve_index_cache_dir() -> Option<PathBuf> {
    resolve_index_cache_dir_with_env(|k| std::env::var(k).ok())
}

pub fn resolve_index_cache_dir_with_env<F>(mut lookup: F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(dir) = lookup(ENV_OFFRIG_CACHE_DIR)
        && !dir.trim().is_empty()
    {
        return Some(PathBuf::from(dir).join("index"));
    }
    if let Some(xdg) = lookup("XDG_CACHE_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Some(p.join("offrig").join("index"));
        }
    }
    lookup("HOME").filter(|h| !h.is_empty()).map(|home| {
        PathBuf::from(home)
            .join(".cache")
            .join("offrig")
            .join("index")
    })
}

pub fn index_cache_path(worktree_hash: &str) -> Option<PathBuf> {
    resolve_index_cache_dir().map(|d| d.join(format!("{worktree_hash}.bin")))
}

pub fn git_cache_path(worktree_hash: &str) -> Option<PathBuf> {
    resolve_index_cache_dir().map(|d| d.join(format!("{worktree_hash}.git.bin")))
}

/// Ensure a user-owned, non-symlink `0700` directory exists.
pub fn ensure_private_dir(dir: &Path) -> Result<(), OffrigError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(OffrigError::Sync(format!(
                "refusing to use symlinked cache/runtime directory `{}`",
                dir.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(OffrigError::Sync(format!(
                "expected directory at `{}`",
                dir.display()
            )));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(OffrigError::Sync(format!(
            "refusing to use symlinked directory `{}`",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        let uid = rustix::process::getuid().as_raw();
        if meta.uid() != uid {
            return Err(OffrigError::Sync(format!(
                "directory `{}` is owned by uid {}, expected {uid}",
                dir.display(),
                meta.uid()
            )));
        }
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Cached `git ls-files -z --cached` tracked-file set
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GitIndexStat {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
    dev: u64,
}

impl GitIndexStat {
    fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        Some(Self {
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            ino: meta.ino(),
            dev: meta.dev(),
        })
    }
}

/// Caches `git -C <worktree_root> ls-files -z --cached` keyed on `<git_dir>/index` stat.
#[derive(Debug, Default)]
pub struct GitTrackedCache {
    last_stat: Option<GitIndexStat>,
    tracked: BTreeSet<String>,
}

impl GitTrackedCache {
    pub fn tracked_files(&mut self, worktree_root: &Path) -> &BTreeSet<String> {
        let Some(dirs) = discover_git_dirs(worktree_root) else {
            self.last_stat = None;
            self.tracked.clear();
            return &self.tracked;
        };
        let index_path = dirs.git_dir.join("index");
        let stat = GitIndexStat::from_path(&index_path);
        if stat.is_some() && stat == self.last_stat {
            return &self.tracked;
        }
        self.last_stat = stat;
        self.tracked = run_git_ls_files_cached(worktree_root);
        &self.tracked
    }

    pub fn invalidate(&mut self) {
        self.last_stat = None;
    }
}

fn run_git_ls_files_cached(worktree_root: &Path) -> BTreeSet<String> {
    let Ok(mut child) = Command::new("git")
        .arg("-C")
        .arg(worktree_root)
        .args(["ls-files", "-z", "--cached"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("OFFRIG_SHIM", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return BTreeSet::new();
    };

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return BTreeSet::new();
    };

    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + GIT_LS_FILES_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break None,
        }
    };

    let raw = reader.join().unwrap_or_default();
    let Some(st) = status else {
        return BTreeSet::new();
    };
    if !st.success() {
        return BTreeSet::new();
    }

    let mut tracked = BTreeSet::new();
    for slice in raw.split(|&b| b == 0) {
        if slice.is_empty() {
            continue;
        }
        if let Ok(path) = std::str::from_utf8(slice) {
            tracked.insert(path.to_string());
        }
    }
    tracked
}

// ---------------------------------------------------------------------------
// Unified Worktree scanner (remote_only + git-tracked + sync.include + .offrigignore)
// ---------------------------------------------------------------------------

/// Scan `worktree_root` applying:
/// - `.gitignore`, `.git/info/exclude`, global gitignore, and `.offrigignore`
/// - built-in + configured `sync.remote_only` rules with O(1) directory pruning
/// - git-tracked precedence over built-in **Remote-only paths** (unless explicitly excluded)
/// - jailed `sync.include` globs (with `!` negation across layers)
/// - persisted BLAKE3 stat cache reuse
pub fn scan_worktree_with_cache(
    worktree_root: &Path,
    remote_only_patterns: &[String],
    sync_include_patterns: &[String],
    hash_cache: &mut WorktreeHashCache,
    git_tracked_cache: &mut GitTrackedCache,
) -> Result<LocalManifest, OffrigError> {
    let canonical_root = fs::canonicalize(worktree_root)?;
    let remote_only = RemoteOnlyRules::new(remote_only_patterns)
        .map_err(|msg| OffrigError::Config(format!("invalid sync.remote_only rule: {msg}")))?;
    let include_rules = GlobRuleSet::new(sync_include_patterns)
        .map_err(|msg| OffrigError::Config(format!("invalid sync.include rule: {msg}")))?;

    let mut entries_map: BTreeMap<String, SyncEntryKind> = BTreeMap::new();
    let mut skipped_symlinks = Vec::new();

    // Pass 1: standard `ignore` walk honoring `.gitignore` + `.offrigignore`, pruning `.git`
    // at any depth and `remote_only.should_prune_dir`.
    let mut builder = WalkBuilder::new(&canonical_root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .add_custom_ignore_filename(".offrigignore");

    let root_for_filter = canonical_root.clone();
    let ro_for_filter = remote_only.clone();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let Ok(rel) = entry.path().strip_prefix(&root_for_filter) else {
            return false;
        };
        let rel_posix = path_to_posix(rel);
        if has_git_segment(&rel_posix) || is_writeback_temp_path(&rel_posix) {
            return false;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        if is_dir {
            !ro_for_filter.should_prune_dir(&rel_posix)
        } else {
            !ro_for_filter.is_remote_only(&rel_posix)
        }
    });

    for result in builder.build() {
        let dent = result.map_err(|err| OffrigError::Sync(err.to_string()))?;
        if dent.depth() == 0 {
            continue;
        }
        let path = dent.path();
        let rel = path
            .strip_prefix(&canonical_root)
            .map_err(|err| OffrigError::Sync(err.to_string()))?;
        let rel_posix = path_to_posix(rel);
        if is_writeback_temp_path(&rel_posix)
            || remote_only.is_remote_only(&rel_posix)
            || validate_relative_path(&rel_posix).is_err()
        {
            continue;
        }
        collect_entry(
            &canonical_root,
            path,
            &rel_posix,
            hash_cache,
            &mut entries_map,
            &mut skipped_symlinks,
            false,
        )?;
    }

    // Pass 2: git-tracked precedence over built-in Remote-only paths and `.gitignore` (`git add -f`).
    // Explicit user `sync.remote_only` rules still win over git-tracked files.
    let tracked = git_tracked_cache.tracked_files(&canonical_root).clone();
    for rel_posix in &tracked {
        if entries_map.contains_key(rel_posix) {
            continue;
        }
        if is_writeback_temp_path(rel_posix) || validate_relative_path(rel_posix).is_err() {
            continue;
        }
        if remote_only.classify(rel_posix, false) == RemoteOnlyMatch::ExplicitRemoteOnly {
            continue;
        }
        let Ok(abs) = resolve_jailed_path(&canonical_root, rel_posix) else {
            continue;
        };
        if fs::symlink_metadata(&abs).is_err() {
            continue;
        }
        collect_entry(
            &canonical_root,
            &abs,
            rel_posix,
            hash_cache,
            &mut entries_map,
            &mut skipped_symlinks,
            false,
        )?;
    }

    // Pass 3: jailed `sync.include` globs walking only literal positive prefixes with
    // `git_ignore(false)` and enforcing strict Worktree jailing.
    if !include_rules.is_empty() {
        for prefix in include_rules.positive_prefix_roots() {
            let start = if prefix.is_empty() {
                canonical_root.clone()
            } else {
                match resolve_jailed_path(&canonical_root, &prefix) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            };
            let Ok(start_meta) = fs::symlink_metadata(&start) else {
                continue;
            };
            if start_meta.file_type().is_file() || start_meta.file_type().is_symlink() {
                if !prefix.is_empty()
                    && validate_relative_path(&prefix).is_ok()
                    && include_rules.matches_file(&prefix)
                {
                    collect_entry(
                        &canonical_root,
                        &start,
                        &prefix,
                        hash_cache,
                        &mut entries_map,
                        &mut skipped_symlinks,
                        true,
                    )?;
                }
                continue;
            }
            if !start_meta.file_type().is_dir() {
                continue;
            }

            let mut inc_walk = WalkBuilder::new(&start);
            inc_walk
                .hidden(false)
                .git_ignore(false)
                .git_global(false)
                .git_exclude(false)
                .parents(false)
                .follow_links(false);

            let root_for_inc = canonical_root.clone();
            let rules_for_inc = include_rules.clone();
            inc_walk.filter_entry(move |entry| {
                let Ok(rel) = entry.path().strip_prefix(&root_for_inc) else {
                    return false;
                };
                if rel.as_os_str().is_empty() {
                    return true;
                }
                let rel_posix = path_to_posix(rel);
                if has_git_segment(&rel_posix) || is_writeback_temp_path(&rel_posix) {
                    return false;
                }
                let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
                if is_dir {
                    rules_for_inc.can_match_descendant_of(&rel_posix)
                } else {
                    true
                }
            });

            for result in inc_walk.build() {
                let Ok(dent) = result else {
                    continue;
                };
                let abs = dent.path();
                let Ok(rel) = abs.strip_prefix(&canonical_root) else {
                    continue;
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                let rel_posix = path_to_posix(rel);
                if is_writeback_temp_path(&rel_posix)
                    || validate_relative_path(&rel_posix).is_err()
                    || !include_rules.matches_file(&rel_posix)
                {
                    continue;
                }
                if resolve_jailed_path(&canonical_root, &rel_posix).is_err() {
                    continue;
                }
                collect_entry(
                    &canonical_root,
                    abs,
                    &rel_posix,
                    hash_cache,
                    &mut entries_map,
                    &mut skipped_symlinks,
                    true,
                )?;
            }
        }
    }

    let valid_paths: BTreeSet<String> = entries_map.keys().cloned().collect();
    hash_cache.retain_paths(&valid_paths);

    let entries: Vec<SyncEntry> = entries_map
        .into_iter()
        .map(|(path, kind)| SyncEntry { path, kind })
        .collect();
    let digest = compute_manifest_digest(&entries);
    Ok(LocalManifest {
        digest,
        entries,
        skipped_symlinks,
    })
}

fn collect_entry(
    canonical_root: &Path,
    abs: &Path,
    rel_posix: &str,
    hash_cache: &mut WorktreeHashCache,
    entries_map: &mut BTreeMap<String, SyncEntryKind>,
    skipped_symlinks: &mut Vec<String>,
    strict_symlink_jail: bool,
) -> Result<(), OffrigError> {
    let meta = fs::symlink_metadata(abs)?;
    let ft = meta.file_type();
    if ft.is_dir() {
        return Ok(());
    }
    if ft.is_symlink() {
        let raw_target = fs::read_link(abs)?;
        let Some(target_str) = raw_target.to_str() else {
            skipped_symlinks.push(format!("{rel_posix} (non-UTF-8 symlink target)"));
            return Ok(());
        };
        if validate_relative_symlink_target(rel_posix, target_str).is_err() {
            skipped_symlinks.push(format!("{rel_posix} -> {target_str}"));
            return Ok(());
        }
        // Reject chained symlinks resolving outside `canonical_root` when strict jailing applies.
        if strict_symlink_jail
            && let Ok(canon_target) = fs::canonicalize(abs)
            && !canon_target.starts_with(canonical_root)
        {
            skipped_symlinks.push(format!("{rel_posix} -> {target_str} (chained escape)"));
            return Ok(());
        }
        hash_cache.insert_symlink(rel_posix.to_string(), target_str.to_string());
        entries_map.insert(
            rel_posix.to_string(),
            SyncEntryKind::Symlink {
                target: target_str.to_string(),
            },
        );
    } else if ft.is_file() {
        let stat = FileStatTuple::from_metadata(&meta);
        let blake3 = if let Some(hit) = hash_cache.lookup_file(rel_posix, &stat) {
            hit
        } else {
            let (actual_size, digest) = hash_file_blake3(abs)?;
            let mut updated_stat = stat;
            updated_stat.size = actual_size;
            hash_cache.insert_file(rel_posix.to_string(), updated_stat, digest);
            digest
        };
        entries_map.insert(
            rel_posix.to_string(),
            SyncEntryKind::File {
                mode: stat.normalized_mode,
                size: stat.size,
                blake3,
            },
        );
    }
    Ok(())
}

/// Verify no ancestor directory component of `rel_path` inside `canonical_root` is a symlink.
fn resolve_jailed_path(canonical_root: &Path, rel_path: &str) -> Result<PathBuf, OffrigError> {
    let mut cur = canonical_root.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OffrigError::Sync(format!(
                "path `{rel_path}` traverses non-directory or symlink ancestor"
            )));
        }
    }
    if let Some(last) = parts.last() {
        cur.push(last);
    }
    Ok(cur)
}

fn has_git_segment(rel_posix: &str) -> bool {
    rel_posix.split('/').any(|s| s == ".git")
}

/// Returns `true` if `rel_posix` is or lives inside an internal **Write-back** same-FS
/// staging directory (`.offrig-writeback-stage.*`) or atomic symlink temp file
/// (`.offrig-link-tmp.*`). These transient artifacts are always invisible to scans and
/// filesystem watches so concurrent **Runs** never push them and their create/delete
/// events never defeat echo suppression.
pub(crate) fn is_writeback_temp_path(rel_posix: &str) -> bool {
    rel_posix.split('/').any(|seg| {
        seg.starts_with(".offrig-writeback-stage.") || seg.starts_with(".offrig-link-tmp.")
    })
}

fn hash_file_blake3(path: &Path) -> Result<(u64, [u8; 32]), OffrigError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; HASH_BUF_BYTES];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, *hasher.finalize().as_bytes()))
}

fn current_unix_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Live `notify` watcher + in-memory Worktree index for the Local daemon
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncConfigKey {
    remote_only: Vec<String>,
    sync_include: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SuppressedWritebackEntry {
    File(FileStatTuple),
    Symlink(String),
    Deleted,
}

trait WorktreeWatcher: Send {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()>;
}

impl WorktreeWatcher for RecommendedWatcher {
    fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()> {
        Watcher::watch(self, path, recursive_mode)
    }
}

type WatcherFactory = Box<
    dyn FnMut(
            mpsc::SyncSender<notify::Result<Event>>,
            Arc<AtomicBool>,
        ) -> notify::Result<Box<dyn WorktreeWatcher>>
        + Send,
>;

fn default_watcher_factory(
    tx: mpsc::SyncSender<notify::Result<Event>>,
    overflow: Arc<AtomicBool>,
) -> notify::Result<Box<dyn WorktreeWatcher>> {
    let watcher = notify::recommended_watcher(move |res| {
        if let Err(TrySendError::Full(_)) = tx.try_send(res) {
            overflow.store(true, Ordering::Release);
        }
    })?;
    Ok(Box::new(watcher))
}

#[derive(Debug, Clone)]
enum RescanState {
    Clean(Arc<LocalManifest>),
    RescanPending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DegradedWarningState {
    Pending(String),
    Emitted,
}

impl DegradedWarningState {
    fn take_pending(&mut self) -> Option<String> {
        match std::mem::replace(self, Self::Emitted) {
            Self::Pending(warning) => Some(warning),
            Self::Emitted => None,
        }
    }
}

/// Explicit operational state machine for a watched **Worktree** index.
///
/// Structurally enforces mode invariants at compile time:
/// - `Uninitialized` owns no watcher handle, event channel, overflow flag, config key,
///   cached manifest, rescan state, or degraded warning.
/// - `Watching` always pairs its live watcher handle, bounded event channel, overflow flag,
///   config key, and rescan state (plus per-directory watch set on non-macOS), and cannot
///   hold a degraded warning. Within `Watching`, `RescanState::Clean` always owns a valid
///   `Arc<LocalManifest>`, whereas `RescanState::RescanPending` never holds a stale manifest.
/// - `DegradedPolling` holds no watcher handle, event channel, overflow flag, cached manifest,
///   or rescan state, and owns the explicit one-shot warning state.
enum WatcherMode {
    Uninitialized,
    Watching {
        /// Held for its RAII lifetime on macOS (`FSEvents` recursive watch); also mutated
        /// by `maybe_watch_new_dir` on non-macOS (`inotify` per-directory watches).
        #[cfg_attr(target_os = "macos", allow(dead_code))]
        watcher: Box<dyn WorktreeWatcher>,
        event_rx: Receiver<notify::Result<Event>>,
        overflow_rescan: Arc<AtomicBool>,
        config_key: SyncConfigKey,
        rescan_state: RescanState,
        #[cfg(not(target_os = "macos"))]
        watched_dirs: BTreeMap<PathBuf, (u64, u64)>,
    },
    DegradedPolling {
        config_key: SyncConfigKey,
        warning_state: DegradedWarningState,
    },
}

impl WatcherMode {
    fn is_degraded_polling(&self) -> bool {
        matches!(self, Self::DegradedPolling { .. })
    }

    fn config_key(&self) -> Option<&SyncConfigKey> {
        match self {
            Self::Uninitialized => None,
            Self::Watching { config_key, .. } | Self::DegradedPolling { config_key, .. } => {
                Some(config_key)
            }
        }
    }

    fn mark_rescan_pending(&mut self) {
        if let Self::Watching { rescan_state, .. } = self {
            *rescan_state = RescanState::RescanPending;
        }
    }

    fn take_degraded_warning(&mut self) -> Option<String> {
        match self {
            Self::DegradedPolling { warning_state, .. } => warning_state.take_pending(),
            Self::Uninitialized | Self::Watching { .. } => None,
        }
    }
}

fn max_files_watch_warning() -> String {
    #[cfg(target_os = "macos")]
    {
        "FSEvents watch limit reached (`MaxFilesWatch`); falling back to stat-cached polling for \
         this Worktree (raise `ulimit -n` or lower `OFFRIG_DAEMON_MAX_WATCHES`)"
            .to_string()
    }
    #[cfg(not(target_os = "macos"))]
    {
        "inotify watch limit reached (`MaxFilesWatch`); falling back to stat-cached polling for \
         this Worktree (raise `fs.inotify.max_user_watches`)"
            .to_string()
    }
}

#[cfg(target_os = "macos")]
fn watch_auxiliary_dir(watcher: &mut dyn WorktreeWatcher, path: &Path) -> notify::Result<()> {
    match watcher.watch(path, RecursiveMode::NonRecursive) {
        Err(err) if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) => Err(err),
        Ok(()) | Err(_) => Ok(()),
    }
}

#[cfg(any(not(target_os = "macos"), test))]
fn dir_dev_ino(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_dir() {
        Some((meta.dev(), meta.ino()))
    } else {
        None
    }
}

#[cfg(any(not(target_os = "macos"), test))]
fn should_watch_subdir(rel: &str, rules: &RemoteOnlyRules) -> bool {
    if is_writeback_temp_path(rel) {
        return false;
    }
    if rel == ".git/objects" || rel.starts_with(".git/objects/") {
        return false;
    }
    if has_git_segment(rel) && rel != ".git" && rel != ".git/info" && !rel.starts_with(".git/refs")
    {
        return false;
    }
    if !has_git_segment(rel) && rules.should_prune_dir(rel) {
        return false;
    }
    true
}

#[cfg(any(not(target_os = "macos"), test))]
fn collect_subtree_watch_dirs(
    root_abs: &Path,
    root_rel: &str,
    rules: &RemoteOnlyRules,
    desired: &mut BTreeMap<PathBuf, (u64, u64)>,
) {
    if !root_rel.is_empty() && !should_watch_subdir(root_rel, rules) {
        return;
    }
    let mut stack = vec![(root_abs.to_path_buf(), root_rel.to_string())];
    while let Some((dir_abs, dir_rel)) = stack.pop() {
        let Some(dev_ino) = dir_dev_ino(&dir_abs) else {
            continue;
        };
        desired.insert(dir_abs.clone(), dev_ino);
        let Ok(rd) = fs::read_dir(&dir_abs) else {
            continue;
        };
        for item in rd.flatten() {
            let Ok(ft) = item.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = if dir_rel.is_empty() {
                name
            } else {
                format!("{dir_rel}/{name}")
            };
            if !should_watch_subdir(&rel, rules) {
                continue;
            }
            stack.push((item.path(), rel));
        }
    }
}

#[cfg(any(not(target_os = "macos"), test))]
fn collect_non_recursive_watch_dirs(
    worktree_root: &Path,
    remote_only: &[String],
    git_dirs: Option<&GitDirs>,
) -> BTreeMap<PathBuf, (u64, u64)> {
    let mut desired = BTreeMap::new();
    let rules = RemoteOnlyRules::new(remote_only).unwrap_or_else(|_| RemoteOnlyRules::builtin());
    collect_subtree_watch_dirs(worktree_root, "", &rules, &mut desired);
    if let Some(dirs) = git_dirs
        && dirs.is_linked_worktree
    {
        for aux in [
            dirs.git_dir.clone(),
            dirs.common_dir.clone(),
            dirs.common_dir.join("refs"),
            dirs.common_dir.join("info"),
        ] {
            if let Some(dev_ino) = dir_dev_ino(&aux) {
                desired.insert(aux, dev_ino);
            }
        }
    }
    desired
}

#[cfg(any(not(target_os = "macos"), test))]
fn reconcile_non_recursive_watches(
    watcher: &mut dyn WorktreeWatcher,
    watched_dirs: &mut BTreeMap<PathBuf, (u64, u64)>,
    desired_dirs: &BTreeMap<PathBuf, (u64, u64)>,
) -> notify::Result<()> {
    watched_dirs.retain(|p, _| desired_dirs.contains_key(p));
    for (path, &dev_ino) in desired_dirs {
        if watched_dirs.get(path) == Some(&dev_ino) {
            continue;
        }
        match watcher.watch(path, RecursiveMode::NonRecursive) {
            Ok(()) => {
                watched_dirs.insert(path.clone(), dev_ino);
            }
            Err(err) if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) => {
                return Err(err);
            }
            Err(err)
                if matches!(err.kind, notify::ErrorKind::PathNotFound)
                    || matches!(
                        &err.kind,
                        notify::ErrorKind::Io(io_err)
                            if matches!(
                                io_err.kind(),
                                std::io::ErrorKind::NotFound
                                    | std::io::ErrorKind::PermissionDenied
                            )
                    ) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn watch_error_warning(err: &notify::Error) -> String {
    if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) {
        max_files_watch_warning()
    } else {
        format!("filesystem watcher unavailable ({err}); falling back to stat-cached polling")
    }
}

struct WatchedState {
    worktree_root: PathBuf,
    worktree_hash: String,
    cache_path: Option<PathBuf>,
    git_dirs: Option<GitDirs>,
    hash_cache: WorktreeHashCache,
    git_tracked: GitTrackedCache,
    entries: BTreeMap<String, SyncEntryKind>,
    mode: WatcherMode,
    watcher_factory: WatcherFactory,
    writeback_suppressions: HashMap<String, (SuppressedWritebackEntry, Instant)>,
    last_used_at: Instant,
}

/// Live `notify`-watched **Worktree** index owned by the **Local daemon**.
///
/// Supports `< 5 ms` unchanged fast-path manifest lookups, synchronous zero-debounce
/// event draining on **Run** start, platform-specific macOS (`FSEvents` recursive) /
/// Linux (`inotify` per-dir non-recursive with `MaxFilesWatch` → `DegradedPolling`),
/// and 2 s stat-matched **Write-back** echo suppression.
pub struct WatchedWorktreeIndex {
    inner: Mutex<WatchedState>,
}

/// Status snapshot reported by `offrig daemon status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchedWorktreeStatus {
    pub worktree_root: String,
    pub worktree_hash: String,
    pub files_indexed: usize,
    pub degraded_polling: bool,
    pub idle_secs: u64,
}

impl WatchedWorktreeIndex {
    pub fn new(worktree_root: PathBuf, worktree_hash: String, cache_path: Option<PathBuf>) -> Self {
        Self::with_watcher_factory(
            worktree_root,
            worktree_hash,
            cache_path,
            Box::new(default_watcher_factory),
        )
    }

    fn with_watcher_factory(
        worktree_root: PathBuf,
        worktree_hash: String,
        cache_path: Option<PathBuf>,
        watcher_factory: WatcherFactory,
    ) -> Self {
        let hash_cache = cache_path
            .as_deref()
            .map(WorktreeHashCache::load)
            .unwrap_or_default();
        let git_dirs = discover_git_dirs(&worktree_root);
        let state = WatchedState {
            worktree_root,
            worktree_hash,
            cache_path,
            git_dirs,
            hash_cache,
            git_tracked: GitTrackedCache::default(),
            entries: BTreeMap::new(),
            mode: WatcherMode::Uninitialized,
            watcher_factory,
            writeback_suppressions: HashMap::new(),
            last_used_at: Instant::now(),
        };
        Self {
            inner: Mutex::new(state),
        }
    }

    pub fn last_used_at(&self) -> Instant {
        self.inner.lock().expect("index mutex").last_used_at
    }

    pub fn touch(&self) {
        self.inner.lock().expect("index mutex").last_used_at = Instant::now();
    }

    pub fn status(&self) -> WatchedWorktreeStatus {
        let guard = self.inner.lock().expect("index mutex");
        WatchedWorktreeStatus {
            worktree_root: guard.worktree_root.to_string_lossy().into_owned(),
            worktree_hash: guard.worktree_hash.clone(),
            files_indexed: guard.entries.len(),
            degraded_polling: guard.mode.is_degraded_polling(),
            idle_secs: guard.last_used_at.elapsed().as_secs(),
        }
    }

    /// Synchronously drain any pending watcher events (zero debounce delay) and return
    /// an up-to-date `Arc<LocalManifest>` plus any one-shot watcher warnings.
    pub fn flush_and_manifest(
        &self,
        remote_only: &[String],
        sync_include: &[String],
    ) -> Result<(Arc<LocalManifest>, Vec<String>), OffrigError> {
        let mut guard = self.inner.lock().expect("index mutex");
        guard.last_used_at = Instant::now();

        let key = SyncConfigKey {
            remote_only: remote_only.to_vec(),
            sync_include: sync_include.to_vec(),
        };
        guard.reconcile_config_and_mode(key);
        guard.drain_and_apply_events()?;

        let manifest = match &guard.mode {
            WatcherMode::Uninitialized => {
                unreachable!("reconcile_config_and_mode always transitions out of Uninitialized")
            }
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(manifest),
                ..
            } => Arc::clone(manifest),
            WatcherMode::Watching {
                rescan_state: RescanState::RescanPending,
                ..
            }
            | WatcherMode::DegradedPolling { .. } => guard.full_rescan()?,
        };

        let warnings = guard.mode.take_degraded_warning().into_iter().collect();
        Ok((manifest, warnings))
    }

    /// Execute a local **Write-back** commit closure while holding the index lock,
    /// allowing the applier to update the in-memory index and record 2 s stat-matched
    /// self-event suppressions atomically.
    pub fn with_writeback_lock<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut WritebackIndexHook<'_>) -> R,
    {
        let mut guard = self.inner.lock().expect("index mutex");
        let mut hook = WritebackIndexHook {
            state: &mut guard,
            mutated: false,
        };
        let res = f(&mut hook);
        if hook.mutated {
            hook.state.rebuild_cached_manifest();
            if let Some(ref p) = hook.state.cache_path.clone() {
                hook.state.hash_cache.save_if_dirty(p);
            }
        }
        res
    }

    /// Background idle event coalescing step (called periodically by daemon timer).
    /// Does NOT touch `last_used_at` so watcher chatter never resets idle TTL.
    pub fn coalesce_idle_events(&self) {
        let mut guard = self.inner.lock().expect("index mutex");
        if matches!(guard.mode, WatcherMode::Watching { .. }) {
            let _ = guard.drain_and_apply_events();
        }
    }
}

/// Hook passed into local **Write-back** commit under `WatchedWorktreeIndex` lock.
pub struct WritebackIndexHook<'a> {
    state: &'a mut WatchedState,
    mutated: bool,
}

impl<'a> WritebackIndexHook<'a> {
    pub fn record_file_written(
        &mut self,
        rel_path: &str,
        stat: FileStatTuple,
        blake3: [u8; 32],
        in_synced_scope: bool,
    ) {
        self.state.writeback_suppressions.insert(
            rel_path.to_string(),
            (
                SuppressedWritebackEntry::File(stat),
                Instant::now() + WRITEBACK_SUPPRESSION_TTL,
            ),
        );
        if self.state.prune_descendants(rel_path) {
            self.mutated = true;
        }
        if self.state.prune_ancestors(rel_path) {
            self.mutated = true;
        }
        if in_synced_scope {
            self.state
                .hash_cache
                .insert_file(rel_path.to_string(), stat, blake3);
            self.state.entries.insert(
                rel_path.to_string(),
                SyncEntryKind::File {
                    mode: stat.normalized_mode,
                    size: stat.size,
                    blake3,
                },
            );
            self.mutated = true;
        }
    }

    pub fn record_symlink_written(&mut self, rel_path: &str, target: &str, in_synced_scope: bool) {
        self.state.writeback_suppressions.insert(
            rel_path.to_string(),
            (
                SuppressedWritebackEntry::Symlink(target.to_string()),
                Instant::now() + WRITEBACK_SUPPRESSION_TTL,
            ),
        );
        if self.state.prune_descendants(rel_path) {
            self.mutated = true;
        }
        if self.state.prune_ancestors(rel_path) {
            self.mutated = true;
        }
        if in_synced_scope {
            self.state
                .hash_cache
                .insert_symlink(rel_path.to_string(), target.to_string());
            self.state.entries.insert(
                rel_path.to_string(),
                SyncEntryKind::Symlink {
                    target: target.to_string(),
                },
            );
            self.mutated = true;
        }
    }

    pub fn record_deleted(&mut self, rel_path: &str, in_synced_scope: bool) {
        self.state.writeback_suppressions.insert(
            rel_path.to_string(),
            (
                SuppressedWritebackEntry::Deleted,
                Instant::now() + WRITEBACK_SUPPRESSION_TTL,
            ),
        );
        if self.state.prune_descendants(rel_path) {
            self.mutated = true;
        }
        if in_synced_scope {
            self.state.hash_cache.remove(rel_path);
            self.state.entries.remove(rel_path);
            self.mutated = true;
        }
    }
}

impl WatchedState {
    fn prune_descendants(&mut self, rel_path: &str) -> bool {
        let prefix = format!("{rel_path}/");
        let entries_before = self.entries.len();
        self.entries.retain(|k, _| !k.starts_with(&prefix));
        let removed_entries = self.entries.len() != entries_before;
        let removed_cache = self.hash_cache.remove_descendants(rel_path);
        removed_entries || removed_cache
    }

    fn prune_ancestors(&mut self, rel_path: &str) -> bool {
        let mut removed = false;
        let mut cur = rel_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if self.entries.remove(parent).is_some() {
                removed = true;
            }
            if self.hash_cache.remove(parent) {
                removed = true;
            }
            cur = parent;
        }
        removed
    }

    fn reconcile_config_and_mode(&mut self, key: SyncConfigKey) {
        // Reconfiguring sync rules resets mode state cleanly: drop any prior watcher
        // handle, event channel, watched_dirs, cached manifest, and degraded state before
        // initializing the new configuration.
        if self.mode.config_key() != Some(&key) {
            if !matches!(self.mode, WatcherMode::Uninitialized) {
                self.entries.clear();
            }
            self.mode = WatcherMode::Uninitialized;
        }
        if matches!(self.mode, WatcherMode::Uninitialized) {
            self.start_watcher(key);
        }
    }

    fn start_watcher(&mut self, key: SyncConfigKey) {
        let (tx, rx) = mpsc::sync_channel::<notify::Result<Event>>(WATCH_EVENT_CAPACITY);
        let overflow_rescan = Arc::new(AtomicBool::new(false));
        let mut watcher = match (self.watcher_factory)(tx, Arc::clone(&overflow_rescan)) {
            Ok(w) => w,
            Err(err) => {
                self.enter_degraded_polling(key, watch_error_warning(&err));
                return;
            }
        };

        #[cfg(target_os = "macos")]
        if let Err(err) = self.register_platform_watches(watcher.as_mut(), &key.remote_only) {
            drop(watcher);
            self.enter_degraded_polling(key, watch_error_warning(&err));
            return;
        }

        #[cfg(not(target_os = "macos"))]
        let watched_dirs = match self.register_platform_watches(watcher.as_mut(), &key.remote_only)
        {
            Ok(dirs) => dirs,
            Err(err) => {
                drop(watcher);
                self.enter_degraded_polling(key, watch_error_warning(&err));
                return;
            }
        };

        self.mode = WatcherMode::Watching {
            watcher,
            event_rx: rx,
            overflow_rescan,
            config_key: key,
            rescan_state: RescanState::RescanPending,
            #[cfg(not(target_os = "macos"))]
            watched_dirs,
        };
    }

    #[cfg(target_os = "macos")]
    fn register_platform_watches(
        &self,
        watcher: &mut dyn WorktreeWatcher,
        _remote_only: &[String],
    ) -> notify::Result<()> {
        watcher.watch(&self.worktree_root, RecursiveMode::Recursive)?;
        if let Some(ref dirs) = self.git_dirs
            && dirs.is_linked_worktree
        {
            watch_auxiliary_dir(watcher, &dirs.git_dir)?;
            watch_auxiliary_dir(watcher, &dirs.common_dir)?;
            let refs_dir = dirs.common_dir.join("refs");
            if refs_dir.is_dir() {
                watch_auxiliary_dir(watcher, &refs_dir)?;
            }
            let info_dir = dirs.common_dir.join("info");
            if info_dir.is_dir() {
                watch_auxiliary_dir(watcher, &info_dir)?;
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn register_platform_watches(
        &self,
        watcher: &mut dyn WorktreeWatcher,
        remote_only: &[String],
    ) -> notify::Result<BTreeMap<PathBuf, (u64, u64)>> {
        let mut watched_dirs = BTreeMap::new();
        let desired_dirs = collect_non_recursive_watch_dirs(
            &self.worktree_root,
            remote_only,
            self.git_dirs.as_ref(),
        );
        reconcile_non_recursive_watches(watcher, &mut watched_dirs, &desired_dirs)?;
        Ok(watched_dirs)
    }

    fn enter_degraded_polling(&mut self, config_key: SyncConfigKey, warning: String) {
        self.mode = WatcherMode::DegradedPolling {
            config_key,
            warning_state: DegradedWarningState::Pending(warning),
        };
    }

    fn full_rescan(&mut self) -> Result<Arc<LocalManifest>, OffrigError> {
        let cfg = self
            .mode
            .config_key()
            .expect("full_rescan requires Watching or DegradedPolling mode")
            .clone();
        let manifest = scan_worktree_with_cache(
            &self.worktree_root,
            &cfg.remote_only,
            &cfg.sync_include,
            &mut self.hash_cache,
            &mut self.git_tracked,
        )?;
        self.entries = manifest
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.kind.clone()))
            .collect();
        let arc_manifest = Arc::new(manifest);
        #[cfg(not(target_os = "macos"))]
        let mut degrade_warning: Option<String> = None;
        if let WatcherMode::Watching {
            rescan_state,
            #[cfg(not(target_os = "macos"))]
            watcher,
            #[cfg(not(target_os = "macos"))]
            watched_dirs,
            ..
        } = &mut self.mode
        {
            *rescan_state = RescanState::Clean(Arc::clone(&arc_manifest));
            #[cfg(not(target_os = "macos"))]
            {
                let desired_dirs = collect_non_recursive_watch_dirs(
                    &self.worktree_root,
                    &cfg.remote_only,
                    self.git_dirs.as_ref(),
                );
                if let Err(err) =
                    reconcile_non_recursive_watches(watcher.as_mut(), watched_dirs, &desired_dirs)
                {
                    degrade_warning = Some(watch_error_warning(&err));
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        if let Some(warning) = degrade_warning {
            self.enter_degraded_polling(cfg, warning);
        }
        if let Some(ref p) = self.cache_path.clone() {
            self.hash_cache.save_if_dirty(p);
        }
        Ok(arc_manifest)
    }

    fn rebuild_cached_manifest(&mut self) {
        if !matches!(
            self.mode,
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(_),
                ..
            }
        ) {
            return;
        }
        let entries: Vec<SyncEntry> = self
            .entries
            .iter()
            .map(|(path, kind)| SyncEntry {
                path: path.clone(),
                kind: kind.clone(),
            })
            .collect();
        let digest = compute_manifest_digest(&entries);
        if let WatcherMode::Watching {
            rescan_state: RescanState::Clean(manifest),
            ..
        } = &mut self.mode
        {
            *manifest = Arc::new(LocalManifest {
                digest,
                entries,
                skipped_symlinks: Vec::new(),
            });
        }
    }

    fn drain_and_apply_events(&mut self) -> Result<(), OffrigError> {
        let now = Instant::now();
        self.writeback_suppressions.retain(|_, (_, exp)| *exp > now);

        let (config_key, drained, disconnected, already_rescan_pending) = match &mut self.mode {
            WatcherMode::Uninitialized | WatcherMode::DegradedPolling { .. } => return Ok(()),
            WatcherMode::Watching {
                event_rx,
                overflow_rescan,
                config_key,
                rescan_state,
                ..
            } => {
                if overflow_rescan.swap(false, Ordering::AcqRel) {
                    *rescan_state = RescanState::RescanPending;
                }

                let mut drained = Vec::new();
                let mut disconnected = false;
                loop {
                    match event_rx.try_recv() {
                        Ok(ev) => drained.push(ev),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }

                (
                    config_key.clone(),
                    drained,
                    disconnected,
                    matches!(*rescan_state, RescanState::RescanPending),
                )
            }
        };

        // Handle fatal watcher errors first (even if a rescan was already pending) so
        // `MaxFilesWatch` or a disconnected channel always degrades and drops the watcher.
        for res in &drained {
            if let Err(err) = res
                && matches!(err.kind, notify::ErrorKind::MaxFilesWatch)
            {
                self.enter_degraded_polling(config_key, max_files_watch_warning());
                return Ok(());
            }
        }
        if disconnected {
            self.enter_degraded_polling(
                config_key,
                "filesystem watcher event channel disconnected; falling back to stat-cached \
                 polling for this Worktree"
                    .to_string(),
            );
            return Ok(());
        }

        if drained.is_empty() {
            return Ok(());
        }
        if already_rescan_pending {
            for res in &drained {
                if let Ok(ev) = res
                    && ev.paths.iter().any(|p| self.is_rescan_trigger_path(p))
                {
                    self.git_tracked.invalidate();
                    break;
                }
            }
            return Ok(());
        }

        let mut dir_cache = DirEntryCache::default();
        let mut dirty_paths: BTreeSet<String> = BTreeSet::new();
        for res in drained {
            let ev = match res {
                Ok(e) => e,
                Err(_) => {
                    self.mode.mark_rescan_pending();
                    return Ok(());
                }
            };
            if ev.need_rescan() {
                self.mode.mark_rescan_pending();
                return Ok(());
            }
            for abs_path in ev.paths {
                if self.is_rescan_trigger_path(&abs_path) {
                    self.git_tracked.invalidate();
                    self.mode.mark_rescan_pending();
                    return Ok(());
                }
                let Ok(rel) = abs_path.strip_prefix(&self.worktree_root) else {
                    continue;
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                let rel_posix = path_to_posix(rel);
                if has_git_segment(&rel_posix)
                    || is_writeback_temp_path(&rel_posix)
                    || validate_relative_path(&rel_posix).is_err()
                {
                    continue;
                }
                // Resolve exact directory-entry names without descending through symlinked
                // ancestors before calling `symlink_metadata`, so case-insensitive or
                // NFC/NFD-normalizing filesystems (e.g., APFS) cannot alias a deleted path
                // and symlinked directories cannot escape the Worktree.
                let resolved = match resolve_exact_on_disk_rel_path(
                    &self.worktree_root,
                    &rel_posix,
                    &mut dir_cache,
                ) {
                    Ok(r) => r,
                    Err(_) => {
                        self.mode.mark_rescan_pending();
                        return Ok(());
                    }
                };
                match resolved {
                    Some(actual_rel) if actual_rel == rel_posix => {
                        let exact_abs = self.worktree_root.join(&actual_rel);
                        // Directory creation/deletion/rename can affect nested entries; rescan cleanly.
                        match fs::symlink_metadata(&exact_abs) {
                            Ok(meta) if meta.file_type().is_dir() => {
                                #[cfg(not(target_os = "macos"))]
                                self.maybe_watch_new_dir(&exact_abs, &actual_rel);
                                self.mode.mark_rescan_pending();
                                return Ok(());
                            }
                            Ok(meta)
                                if meta.file_type().is_file() || meta.file_type().is_symlink() =>
                            {
                                if self.is_writeback_suppressed_meta(
                                    &actual_rel,
                                    &exact_abs,
                                    &meta,
                                    now,
                                ) {
                                    continue;
                                }
                                dirty_paths.insert(actual_rel);
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                let prefix = format!("{rel_posix}/");
                                if self.entries.keys().any(|k| k.starts_with(&prefix)) {
                                    self.mode.mark_rescan_pending();
                                    return Ok(());
                                }
                                if let Some((SuppressedWritebackEntry::Deleted, exp)) =
                                    self.writeback_suppressions.get(&rel_posix)
                                    && *exp > now
                                {
                                    continue;
                                }
                                dirty_paths.insert(rel_posix);
                            }
                            _ => {
                                let prefix = format!("{rel_posix}/");
                                if self.entries.keys().any(|k| k.starts_with(&prefix)) {
                                    self.mode.mark_rescan_pending();
                                    return Ok(());
                                }
                                dirty_paths.insert(rel_posix);
                            }
                        }
                    }
                    Some(actual_rel) => {
                        let prefix = format!("{rel_posix}/");
                        if self.entries.keys().any(|k| k.starts_with(&prefix)) {
                            self.mode.mark_rescan_pending();
                            return Ok(());
                        }
                        if let Some((SuppressedWritebackEntry::Deleted, exp)) =
                            self.writeback_suppressions.get(&rel_posix)
                            && *exp > now
                        {
                            continue;
                        }
                        dirty_paths.insert(rel_posix);
                        let actual_abs = self.worktree_root.join(&actual_rel);
                        if let Ok(meta) = fs::symlink_metadata(&actual_abs) {
                            if meta.file_type().is_dir() {
                                #[cfg(not(target_os = "macos"))]
                                self.maybe_watch_new_dir(&actual_abs, &actual_rel);
                                self.mode.mark_rescan_pending();
                                return Ok(());
                            }
                            if !self.is_writeback_suppressed_meta(
                                &actual_rel,
                                &actual_abs,
                                &meta,
                                now,
                            ) {
                                dirty_paths.insert(actual_rel);
                            }
                        }
                    }
                    None => {
                        let prefix = format!("{rel_posix}/");
                        if self.entries.keys().any(|k| k.starts_with(&prefix)) {
                            self.mode.mark_rescan_pending();
                            return Ok(());
                        }
                        if let Some((SuppressedWritebackEntry::Deleted, exp)) =
                            self.writeback_suppressions.get(&rel_posix)
                            && *exp > now
                        {
                            continue;
                        }
                        dirty_paths.insert(rel_posix);
                    }
                }
            }
        }

        if dirty_paths.is_empty() {
            return Ok(());
        }

        // Incremental update for exact dirty file paths.
        let ro_rules = RemoteOnlyRules::new(&config_key.remote_only)
            .map_err(|msg| OffrigError::Config(format!("invalid sync.remote_only rule: {msg}")))?;
        let inc_rules = GlobRuleSet::new(&config_key.sync_include)
            .map_err(|msg| OffrigError::Config(format!("invalid sync.include rule: {msg}")))?;
        let mut ign_matcher = WorktreeIgnoreMatcher::new(&self.worktree_root);
        let tracked = self.git_tracked.tracked_files(&self.worktree_root).clone();
        let canonical_root = fs::canonicalize(&self.worktree_root)?;
        let mut skipped = Vec::new();

        for rel_posix in dirty_paths {
            if is_writeback_temp_path(&rel_posix) || validate_relative_path(&rel_posix).is_err() {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                continue;
            }
            // Enforce strict Worktree symlink-ancestor jailing on the incremental watch path
            // identically to full scans (ADR-0005).
            let Ok(abs) = resolve_jailed_path(&canonical_root, &rel_posix) else {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                self.prune_descendants(&rel_posix);
                continue;
            };
            let exact_exists =
                match is_exact_on_disk_path(&self.worktree_root, &rel_posix, &mut dir_cache) {
                    Ok(exists) => exists,
                    Err(_) => {
                        self.mode.mark_rescan_pending();
                        return Ok(());
                    }
                };
            if !exact_exists {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                self.prune_descendants(&rel_posix);
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                self.prune_descendants(&rel_posix);
                continue;
            };
            if meta.file_type().is_dir() {
                #[cfg(not(target_os = "macos"))]
                self.maybe_watch_new_dir(&self.worktree_root.join(&rel_posix), &rel_posix);
                self.mode.mark_rescan_pending();
                return Ok(());
            }
            self.prune_descendants(&rel_posix);
            self.prune_ancestors(&rel_posix);
            let cls = ro_rules.classify(&rel_posix, false);
            let included_by_config = inc_rules.matches_file(&rel_posix);
            let included_by_git =
                tracked.contains(&rel_posix) && cls != RemoteOnlyMatch::ExplicitRemoteOnly;
            let included_default =
                !cls.is_remote_only() && !ign_matcher.is_ignored(&rel_posix, false);

            if !(included_by_config || included_by_git || included_default) {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                continue;
            }

            collect_entry(
                &canonical_root,
                &abs,
                &rel_posix,
                &mut self.hash_cache,
                &mut self.entries,
                &mut skipped,
                included_by_config,
            )?;
        }

        self.rebuild_cached_manifest();
        if let Some(ref p) = self.cache_path.clone() {
            self.hash_cache.save_if_dirty(p);
        }
        Ok(())
    }

    fn is_writeback_suppressed_meta(
        &self,
        rel_posix: &str,
        abs_path: &Path,
        meta: &fs::Metadata,
        now: Instant,
    ) -> bool {
        if meta.file_type().is_file() {
            matches!(
                self.writeback_suppressions.get(rel_posix),
                Some((SuppressedWritebackEntry::File(suppressed_stat), exp))
                    if *exp > now && *suppressed_stat == FileStatTuple::from_metadata(meta)
            )
        } else if meta.file_type().is_symlink()
            && let Some((SuppressedWritebackEntry::Symlink(suppressed_target), exp)) =
                self.writeback_suppressions.get(rel_posix)
            && *exp > now
            && let Ok(target) = fs::read_link(abs_path)
            && let Some(target_str) = target.to_str()
        {
            suppressed_target == target_str
        } else {
            false
        }
    }

    fn is_rescan_trigger_path(&self, abs_path: &Path) -> bool {
        if let Some(name) = abs_path.file_name().and_then(|n| n.to_str())
            && matches!(
                name,
                ".gitignore"
                    | ".offrigignore"
                    | "offrig.toml"
                    | "offrig.local.toml"
                    | "config.toml"
            )
        {
            return true;
        }
        if let Some(ref dirs) = self.git_dirs
            && (abs_path == dirs.git_dir.join("index")
                || abs_path == dirs.common_dir.join("info")
                || abs_path == dirs.common_dir.join("info/exclude"))
        {
            return true;
        }
        false
    }

    #[cfg(not(target_os = "macos"))]
    fn maybe_watch_new_dir(&mut self, abs_path: &Path, rel_posix: &str) {
        if is_writeback_temp_path(rel_posix) {
            return;
        }
        let degraded_config = match &mut self.mode {
            WatcherMode::Watching {
                watcher,
                config_key,
                watched_dirs,
                ..
            } => {
                let rules = RemoteOnlyRules::new(&config_key.remote_only)
                    .unwrap_or_else(|_| RemoteOnlyRules::builtin());
                let mut subtree = BTreeMap::new();
                collect_subtree_watch_dirs(abs_path, rel_posix, &rules, &mut subtree);
                let mut hit_limit = false;
                for (path, dev_ino) in subtree {
                    if watched_dirs.get(&path) == Some(&dev_ino) {
                        continue;
                    }
                    match watcher.watch(&path, RecursiveMode::NonRecursive) {
                        Ok(()) => {
                            watched_dirs.insert(path, dev_ino);
                        }
                        Err(err) if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) => {
                            hit_limit = true;
                            break;
                        }
                        Err(_) => {}
                    }
                }
                hit_limit.then(|| config_key.clone())
            }
            WatcherMode::Uninitialized | WatcherMode::DegradedPolling { .. } => None,
        };
        if let Some(config_key) = degraded_config {
            self.enter_degraded_polling(config_key, max_files_watch_warning());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::EventKind;
    use std::sync::atomic::AtomicUsize;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-sync-index-test-{}-{}-{n}",
                std::process::id(),
                label
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FakeWatcherHandle {
        dropped: Arc<AtomicBool>,
    }

    impl WorktreeWatcher for FakeWatcherHandle {
        fn watch(&mut self, _path: &Path, _recursive_mode: RecursiveMode) -> notify::Result<()> {
            Ok(())
        }
    }

    impl Drop for FakeWatcherHandle {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    struct FakeWatcherControl {
        tx: Option<mpsc::SyncSender<notify::Result<Event>>>,
        overflow: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl FakeWatcherControl {
        fn send(
            &self,
            item: notify::Result<Event>,
        ) -> Result<(), mpsc::SendError<notify::Result<Event>>> {
            self.tx
                .as_ref()
                .expect("sender still held by test")
                .send(item)
        }
    }

    enum FakeFactoryOutcome {
        Ok,
        FactoryError(notify::ErrorKind),
    }

    fn make_scripted_watcher_factory(
        controls: Arc<Mutex<Vec<FakeWatcherControl>>>,
        factory_calls: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<std::collections::VecDeque<FakeFactoryOutcome>>>,
    ) -> WatcherFactory {
        Box::new(move |tx, overflow| {
            factory_calls.fetch_add(1, Ordering::AcqRel);
            let outcome = outcomes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(FakeFactoryOutcome::Ok);
            match outcome {
                FakeFactoryOutcome::FactoryError(kind) => Err(notify::Error::new(kind)),
                FakeFactoryOutcome::Ok => {
                    let dropped = Arc::new(AtomicBool::new(false));
                    controls.lock().unwrap().push(FakeWatcherControl {
                        tx: Some(tx),
                        overflow,
                        dropped: Arc::clone(&dropped),
                    });
                    Ok(Box::new(FakeWatcherHandle { dropped }))
                }
            }
        })
    }

    fn make_fake_watcher_factory(
        controls: Arc<Mutex<Vec<FakeWatcherControl>>>,
        factory_calls: Arc<AtomicUsize>,
    ) -> WatcherFactory {
        make_scripted_watcher_factory(
            controls,
            factory_calls,
            Arc::new(Mutex::new(std::collections::VecDeque::new())),
        )
    }

    #[test]
    fn watching_mode_fast_path_reuses_cached_manifest_and_handles_incremental_and_rescan_states() {
        let tmp = TestTempDir::new("watching");
        let file_a = tmp.path().join("a.txt");
        fs::write(&file_a, b"v1").unwrap();

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            tmp.path().to_path_buf(),
            "wt-watching".to_string(),
            None,
            make_fake_watcher_factory(Arc::clone(&controls), Arc::clone(&factory_calls)),
        );

        let (m1, w1) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert_eq!(factory_calls.load(Ordering::Acquire), 1);
        assert!(!idx.status().degraded_polling);
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(_),
                ..
            }
        ));

        // Unchanged fast path returns the exact same cached Arc<LocalManifest>.
        let (m2, w2) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w2.is_empty());
        assert!(Arc::ptr_eq(&m1, &m2));

        // Incremental edit via idle coalescing updates manifest without touching last_used_at.
        let before_idle = idx.last_used_at();
        fs::write(&file_a, b"v2-updated").unwrap();
        let ev = Event::new(EventKind::Any).add_path(file_a.clone());
        controls.lock().unwrap()[0].send(Ok(ev)).unwrap();
        idx.coalesce_idle_events();
        assert_eq!(idx.last_used_at(), before_idle);

        let (m3, w3) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w3.is_empty());
        assert!(!Arc::ptr_eq(&m2, &m3));
        assert_ne!(m2.digest, m3.digest);

        // Overflow flag triggers RescanPending while staying in Watching, then returns to Clean.
        let file_b = tmp.path().join("b.txt");
        fs::write(&file_b, b"new-file").unwrap();
        controls.lock().unwrap()[0]
            .overflow
            .store(true, Ordering::Release);
        idx.coalesce_idle_events();
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::RescanPending,
                ..
            }
        ));

        let (m4, w4) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w4.is_empty());
        assert!(m4.entries.iter().any(|e| e.path == "b.txt"));
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(_),
                ..
            }
        ));

        // Generic (non-MaxFilesWatch) watcher error marks RescanPending without degrading.
        controls.lock().unwrap()[0]
            .send(Err(notify::Error::generic("transient watcher hiccup")))
            .unwrap();
        idx.coalesce_idle_events();
        assert!(!idx.status().degraded_polling);
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::RescanPending,
                ..
            }
        ));
        let (_m5, w5) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w5.is_empty());
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(_),
                ..
            }
        ));
    }

    #[test]
    fn watching_to_degraded_polling_on_max_files_watch_drops_resources_and_warns_once() {
        let tmp = TestTempDir::new("degrade-max-files");
        let file_a = tmp.path().join("a.txt");
        fs::write(&file_a, b"v1").unwrap();

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            tmp.path().to_path_buf(),
            "wt-degrade-max".to_string(),
            None,
            make_fake_watcher_factory(Arc::clone(&controls), Arc::clone(&factory_calls)),
        );

        let (_m1, w1) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert!(!controls.lock().unwrap()[0].dropped.load(Ordering::Acquire));

        // Mark overflow so RescanPending is active, then deliver MaxFilesWatch:
        // fatal watcher error must still degrade and drop watcher resources cleanly.
        {
            let lock = controls.lock().unwrap();
            lock[0].overflow.store(true, Ordering::Release);
            lock[0]
                .send(Err(notify::Error::new(notify::ErrorKind::MaxFilesWatch)))
                .unwrap();
        }
        idx.coalesce_idle_events();

        // Watcher handle and event receiver are dropped immediately on transition, while
        // the one-shot warning remains Pending until the next flush_and_manifest.
        {
            let lock = controls.lock().unwrap();
            assert!(lock[0].dropped.load(Ordering::Acquire));
            assert!(
                lock[0].send(Ok(Event::new(EventKind::Any))).is_err(),
                "event_rx must be dropped when entering DegradedPolling"
            );
        }
        assert!(idx.status().degraded_polling);
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::DegradedPolling {
                warning_state: DegradedWarningState::Pending(_),
                ..
            }
        ));

        // Idle coalescing in DegradedPolling does not consume the pending warning.
        idx.coalesce_idle_events();
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::DegradedPolling {
                warning_state: DegradedWarningState::Pending(_),
                ..
            }
        ));

        // Next manifest flush surfaces the warning once and marks it Emitted.
        fs::write(tmp.path().join("b.txt"), b"added-after-degrade").unwrap();
        let (m2, w2) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert_eq!(w2.len(), 1);
        assert!(w2[0].contains("MaxFilesWatch"));
        #[cfg(target_os = "macos")]
        {
            assert!(w2[0].contains("ulimit -n"));
            assert!(w2[0].contains("OFFRIG_DAEMON_MAX_WATCHES"));
        }
        #[cfg(not(target_os = "macos"))]
        assert!(w2[0].contains("fs.inotify.max_user_watches"));
        assert!(m2.entries.iter().any(|e| e.path == "b.txt"));
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::DegradedPolling {
                warning_state: DegradedWarningState::Emitted,
                ..
            }
        ));

        // Following flush emits no warning and continues polling.
        fs::write(tmp.path().join("c.txt"), b"third").unwrap();
        let (m3, w3) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w3.is_empty());
        assert!(m3.entries.iter().any(|e| e.path == "c.txt"));
    }

    #[test]
    fn reconfiguring_sync_rules_resets_mode_state_cleanly() {
        let tmp = TestTempDir::new("reconfigure");
        fs::write(tmp.path().join("keep.txt"), b"keep").unwrap();
        fs::create_dir_all(tmp.path().join("scratch")).unwrap();
        fs::write(tmp.path().join("scratch/temp.txt"), b"temp").unwrap();

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(std::collections::VecDeque::from([
            FakeFactoryOutcome::Ok,
            FakeFactoryOutcome::FactoryError(notify::ErrorKind::Generic("unavailable".into())),
            FakeFactoryOutcome::Ok,
        ])));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            tmp.path().to_path_buf(),
            "wt-reconfig".to_string(),
            None,
            make_scripted_watcher_factory(
                Arc::clone(&controls),
                Arc::clone(&factory_calls),
                Arc::clone(&outcomes),
            ),
        );

        // 1. Initial config starts Watching (watcher #0).
        let (m1, w1) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert_eq!(factory_calls.load(Ordering::Acquire), 1);
        assert!(m1.entries.iter().any(|e| e.path == "scratch/temp.txt"));
        assert!(!controls.lock().unwrap()[0].dropped.load(Ordering::Acquire));

        // 2. Reconfiguring drops watcher #0 cleanly and initializes the new config.
        //    Factory fails here -> enters DegradedPolling with a fresh one-shot warning.
        let remote_only = vec!["scratch/**".to_string()];
        let (m2, w2) = idx.flush_and_manifest(&remote_only, &[]).unwrap();
        assert_eq!(factory_calls.load(Ordering::Acquire), 2);
        assert!(controls.lock().unwrap()[0].dropped.load(Ordering::Acquire));
        assert!(idx.status().degraded_polling);
        assert_eq!(w2.len(), 1);
        assert!(!m2.entries.iter().any(|e| e.path == "scratch/temp.txt"));

        // 3. Reconfiguring again resets out of DegradedPolling and recovers into Watching.
        let sync_include = vec!["scratch/temp.txt".to_string()];
        let (m3, w3) = idx.flush_and_manifest(&remote_only, &sync_include).unwrap();
        assert_eq!(factory_calls.load(Ordering::Acquire), 3);
        assert!(w3.is_empty());
        assert!(!idx.status().degraded_polling);
        assert!(m3.entries.iter().any(|e| e.path == "scratch/temp.txt"));
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Watching {
                rescan_state: RescanState::Clean(_),
                ..
            }
        ));
    }

    #[test]
    fn writeback_echo_suppression_and_stat_cache_persistence_behave_identically_across_modes() {
        let tmp = TestTempDir::new("wb-modes");
        let cache_dir = TestTempDir::new("wb-modes-cache");
        let cache_path = cache_dir.path().join("wt-wb.bin");

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            tmp.path().to_path_buf(),
            "wt-wb".to_string(),
            Some(cache_path.clone()),
            make_fake_watcher_factory(Arc::clone(&controls), Arc::clone(&factory_calls)),
        );

        // --- Mode 1: Uninitialized ---
        let init_file = tmp.path().join("init.txt");
        fs::write(&init_file, b"from-uninit-wb").unwrap();
        let init_stat = FileStatTuple::from_metadata(&fs::symlink_metadata(&init_file).unwrap());
        let init_hash = *blake3::hash(b"from-uninit-wb").as_bytes();
        idx.with_writeback_lock(|hook| {
            hook.record_file_written("init.txt", init_stat, init_hash, true);
        });
        assert!(matches!(
            idx.inner.lock().unwrap().mode,
            WatcherMode::Uninitialized
        ));
        let persisted_uninit = WorktreeHashCache::load(&cache_path);
        assert!(matches!(
            persisted_uninit.entries.get("init.txt"),
            Some(CachedIndexEntry::File { stat, blake3 }) if *stat == init_stat && *blake3 == init_hash
        ));

        // Transition Uninitialized -> Watching(Clean).
        let (m1, w1) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert!(m1.entries.iter().any(|e| e.path == "init.txt"));

        // --- Mode 2: Watching ---
        let wb_file = tmp.path().join("wb.txt");
        fs::write(&wb_file, b"writeback-v1").unwrap();
        let wb_stat = FileStatTuple::from_metadata(&fs::symlink_metadata(&wb_file).unwrap());
        let wb_hash = *blake3::hash(b"writeback-v1").as_bytes();

        let wb_link = tmp.path().join("wb_link");
        std::os::unix::fs::symlink("wb.txt", &wb_link).unwrap();

        fs::remove_file(&init_file).unwrap();

        idx.with_writeback_lock(|hook| {
            hook.record_file_written("wb.txt", wb_stat, wb_hash, true);
            hook.record_symlink_written("wb_link", "wb.txt", true);
            hook.record_deleted("init.txt", true);
        });

        let persisted_watching = WorktreeHashCache::load(&cache_path);
        assert!(persisted_watching.entries.contains_key("wb.txt"));
        assert!(matches!(
            persisted_watching.entries.get("wb_link"),
            Some(CachedIndexEntry::Symlink { target }) if target == "wb.txt"
        ));
        assert!(!persisted_watching.entries.contains_key("init.txt"));

        // Flush captures the writeback-updated cached manifest.
        let (m2, w2) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w2.is_empty());
        assert!(m2.entries.iter().any(|e| e.path == "wb.txt"));
        assert!(m2.entries.iter().any(|e| e.path == "wb_link"));
        assert!(!m2.entries.iter().any(|e| e.path == "init.txt"));

        // Self-echo watcher events for file, symlink, and deletion must be suppressed,
        // preserving the exact cached Arc<LocalManifest>.
        {
            let lock = controls.lock().unwrap();
            lock[0]
                .send(Ok(Event::new(EventKind::Any)
                    .add_path(wb_file.clone())
                    .add_path(wb_link.clone())
                    .add_path(init_file.clone())))
                .unwrap();
        }
        let (m3, w3) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w3.is_empty());
        assert!(
            Arc::ptr_eq(&m2, &m3),
            "stat-matched writeback echo events must be suppressed without rebuilding manifest"
        );

        // A real subsequent edit (changed content/stat) must NOT be suppressed.
        fs::write(&wb_file, b"user-edit-after-writeback").unwrap();
        controls.lock().unwrap()[0]
            .send(Ok(Event::new(EventKind::Any).add_path(wb_file.clone())))
            .unwrap();
        let (m4, w4) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w4.is_empty());
        assert!(!Arc::ptr_eq(&m3, &m4));
        assert_ne!(m3.digest, m4.digest);

        // --- Mode 3: DegradedPolling ---
        controls.lock().unwrap()[0]
            .send(Err(notify::Error::new(notify::ErrorKind::MaxFilesWatch)))
            .unwrap();
        let (_m_deg, w_deg) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert_eq!(w_deg.len(), 1);
        assert!(idx.status().degraded_polling);

        let deg_file = tmp.path().join("degraded.txt");
        fs::write(&deg_file, b"degraded-wb").unwrap();
        let deg_stat = FileStatTuple::from_metadata(&fs::symlink_metadata(&deg_file).unwrap());
        let deg_hash = *blake3::hash(b"degraded-wb").as_bytes();
        fs::remove_file(&wb_link).unwrap();

        idx.with_writeback_lock(|hook| {
            hook.record_file_written("degraded.txt", deg_stat, deg_hash, true);
            hook.record_deleted("wb_link", true);
        });

        let persisted_degraded = WorktreeHashCache::load(&cache_path);
        assert!(matches!(
            persisted_degraded.entries.get("degraded.txt"),
            Some(CachedIndexEntry::File { stat, blake3 }) if *stat == deg_stat && *blake3 == deg_hash
        ));
        assert!(!persisted_degraded.entries.contains_key("wb_link"));

        let (m5, w5) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w5.is_empty());
        assert!(m5.entries.iter().any(|e| {
            e.path == "degraded.txt"
                && matches!(e.kind, SyncEntryKind::File { blake3, .. } if blake3 == deg_hash)
        }));
        assert!(!m5.entries.iter().any(|e| e.path == "wb_link"));

        // Reconfiguring back to Watching within the suppression TTL still suppresses
        // the echo for `degraded.txt` recorded while in DegradedPolling.
        let (m6, w6) = idx
            .flush_and_manifest(&["unused-rule/**".to_string()], &[])
            .unwrap();
        assert!(w6.is_empty());
        assert!(!idx.status().degraded_polling);
        controls.lock().unwrap()[1]
            .send(Ok(Event::new(EventKind::Any).add_path(deg_file.clone())))
            .unwrap();
        let (m7, w7) = idx
            .flush_and_manifest(&["unused-rule/**".to_string()], &[])
            .unwrap();
        assert!(w7.is_empty());
        assert!(
            Arc::ptr_eq(&m6, &m7),
            "writeback suppression recorded in DegradedPolling must still suppress echo after recovery"
        );
    }

    #[test]
    fn dir_to_file_and_symlink_replacements_prune_stale_descendants_without_affecting_siblings() {
        let tmp = TestTempDir::new("dir-to-file-prune");
        let cache_dir = TestTempDir::new("dir-to-file-prune-cache");
        let cache_path = cache_dir.path().join("wt-prune.bin");

        for (dir, file) in [
            ("a", "a/x.txt"),
            ("ab", "ab/y.txt"),
            ("b", "b/x.txt"),
            ("c", "c/x.txt"),
            ("d", "d/x.txt"),
            ("de", "de/y.txt"),
            ("e", "e/x.txt"),
        ] {
            fs::create_dir_all(tmp.path().join(dir)).unwrap();
            fs::write(tmp.path().join(file), b"initial").unwrap();
        }
        fs::write(tmp.path().join("f"), b"file-before-dir").unwrap();
        fs::write(tmp.path().join("target.txt"), b"symlink-target").unwrap();

        let remote_only = vec!["c".to_string()];
        let sync_include = vec!["c/x.txt".to_string()];

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            tmp.path().to_path_buf(),
            "wt-prune".to_string(),
            Some(cache_path.clone()),
            make_fake_watcher_factory(Arc::clone(&controls), Arc::clone(&factory_calls)),
        );

        let (m0, w0) = idx.flush_and_manifest(&remote_only, &sync_include).unwrap();
        assert!(w0.is_empty());
        let initial_paths: Vec<&str> = m0.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(initial_paths.contains(&"a/x.txt"));
        assert!(initial_paths.contains(&"ab/y.txt"));
        assert!(initial_paths.contains(&"b/x.txt"));
        assert!(initial_paths.contains(&"c/x.txt"));
        assert!(initial_paths.contains(&"d/x.txt"));
        assert!(initial_paths.contains(&"de/y.txt"));
        assert!(initial_paths.contains(&"e/x.txt"));
        assert!(initial_paths.contains(&"f"));

        // 1. Writeback path: dir -> file (synced), dir -> symlink (synced),
        //    and dir -> file (non-synced: `in_synced_scope == false`).
        let path_a = tmp.path().join("a");
        fs::remove_dir_all(&path_a).unwrap();
        fs::write(&path_a, b"file-a").unwrap();
        let stat_a = FileStatTuple::from_metadata(&fs::symlink_metadata(&path_a).unwrap());
        let hash_a = *blake3::hash(b"file-a").as_bytes();

        let path_b = tmp.path().join("b");
        fs::remove_dir_all(&path_b).unwrap();
        std::os::unix::fs::symlink("target.txt", &path_b).unwrap();

        let path_c = tmp.path().join("c");
        fs::remove_dir_all(&path_c).unwrap();
        fs::write(&path_c, b"ignored-file-c").unwrap();
        let stat_c = FileStatTuple::from_metadata(&fs::symlink_metadata(&path_c).unwrap());
        let hash_c = *blake3::hash(b"ignored-file-c").as_bytes();

        idx.with_writeback_lock(|hook| {
            hook.record_file_written("a", stat_a, hash_a, true);
            hook.record_symlink_written("b", "target.txt", true);
        });
        // Run `in_synced_scope == false` in its own lock invocation to prove it sets
        // `hook.mutated = true` and rebuilds the cached manifest independently.
        idx.with_writeback_lock(|hook| {
            hook.record_file_written("c", stat_c, hash_c, false);
        });

        let (m1, w1) = idx.flush_and_manifest(&remote_only, &sync_include).unwrap();
        assert!(w1.is_empty());
        let wb_paths: Vec<&str> = m1.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(wb_paths.contains(&"a"));
        assert!(!wb_paths.contains(&"a/x.txt"));
        assert!(wb_paths.contains(&"ab/y.txt"));
        assert!(wb_paths.contains(&"b"));
        assert!(!wb_paths.contains(&"b/x.txt"));
        assert!(!wb_paths.contains(&"c"));
        assert!(!wb_paths.contains(&"c/x.txt"));

        let persisted_wb = WorktreeHashCache::load(&cache_path);
        assert!(persisted_wb.entries.contains_key("a"));
        assert!(!persisted_wb.entries.contains_key("a/x.txt"));
        assert!(persisted_wb.entries.contains_key("ab/y.txt"));
        assert!(persisted_wb.entries.contains_key("b"));
        assert!(!persisted_wb.entries.contains_key("b/x.txt"));
        assert!(!persisted_wb.entries.contains_key("c/x.txt"));

        // 2. Watcher event path: dir -> file (`d`), dir -> symlink (`e`),
        //    and reverse file -> dir (`f` -> `f/x.txt` with event only on `f/x.txt`).
        let path_d = tmp.path().join("d");
        fs::remove_dir_all(&path_d).unwrap();
        fs::write(&path_d, b"file-d").unwrap();

        let path_e = tmp.path().join("e");
        fs::remove_dir_all(&path_e).unwrap();
        std::os::unix::fs::symlink("target.txt", &path_e).unwrap();

        let path_f = tmp.path().join("f");
        fs::remove_file(&path_f).unwrap();
        fs::create_dir(&path_f).unwrap();
        let path_fx = path_f.join("x.txt");
        fs::write(&path_fx, b"nested-f").unwrap();

        controls.lock().unwrap()[0]
            .send(Ok(Event::new(EventKind::Any)
                .add_path(path_d)
                .add_path(path_e)
                .add_path(path_fx)))
            .unwrap();

        let (m2, w2) = idx.flush_and_manifest(&remote_only, &sync_include).unwrap();
        assert!(w2.is_empty());

        let mut fresh_cache = WorktreeHashCache::default();
        let mut fresh_git = GitTrackedCache::default();
        let fresh = scan_worktree_with_cache(
            tmp.path(),
            &remote_only,
            &sync_include,
            &mut fresh_cache,
            &mut fresh_git,
        )
        .unwrap();

        assert_eq!(m2.entries, fresh.entries);
        assert_eq!(m2.digest, fresh.digest);

        let persisted_final = WorktreeHashCache::load(&cache_path);
        assert!(!persisted_final.entries.contains_key("d/x.txt"));
        assert!(persisted_final.entries.contains_key("de/y.txt"));
        assert!(!persisted_final.entries.contains_key("e/x.txt"));
        assert!(!persisted_final.entries.contains_key("f"));
        assert!(persisted_final.entries.contains_key("f/x.txt"));
    }

    #[test]
    fn linked_worktree_auxiliary_max_files_watch_degrades_instead_of_dropping_git_watch() {
        struct FailOnAuxiliaryWatcher {
            fail_path: PathBuf,
            dropped: Arc<AtomicBool>,
        }

        impl WorktreeWatcher for FailOnAuxiliaryWatcher {
            fn watch(&mut self, path: &Path, _recursive_mode: RecursiveMode) -> notify::Result<()> {
                if path == self.fail_path {
                    Err(notify::Error::new(notify::ErrorKind::MaxFilesWatch))
                } else {
                    Ok(())
                }
            }
        }

        impl Drop for FailOnAuxiliaryWatcher {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        let tmp = TestTempDir::new("aux-limit");
        let common_dir = tmp.path().join("repo.git");
        let git_dir = common_dir.join("worktrees").join("wt1");
        let wt_root = tmp.path().join("wt1");
        fs::create_dir_all(common_dir.join("refs")).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&wt_root).unwrap();
        fs::write(git_dir.join("commondir"), b"../..\n").unwrap();
        fs::write(
            wt_root.join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();
        fs::write(wt_root.join("a.txt"), b"hello").unwrap();

        let canonical_git_dir = fs::canonicalize(&git_dir).unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_clone = Arc::clone(&dropped);
        let factory: WatcherFactory = Box::new(move |_tx, _overflow| {
            Ok(Box::new(FailOnAuxiliaryWatcher {
                fail_path: canonical_git_dir.clone(),
                dropped: Arc::clone(&dropped_clone),
            }))
        });

        let idx = WatchedWorktreeIndex::with_watcher_factory(
            wt_root,
            "wt-aux-limit".into(),
            None,
            factory,
        );
        let (manifest, warnings) = idx.flush_and_manifest(&[], &[]).unwrap();

        assert!(dropped.load(Ordering::Acquire));
        assert!(idx.status().degraded_polling);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("MaxFilesWatch"));
        assert!(manifest.entries.iter().any(|e| e.path == "a.txt"));
    }

    #[test]
    fn non_recursive_watch_reconciliation_handles_nested_recreate_and_git_info_dirs() {
        struct RecordingWatcher {
            watched: Vec<PathBuf>,
            fail_on: Option<(PathBuf, notify::ErrorKind)>,
        }

        impl WorktreeWatcher for RecordingWatcher {
            fn watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> notify::Result<()> {
                assert_eq!(recursive_mode, RecursiveMode::NonRecursive);
                if let Some((ref fail_path, ref kind)) = self.fail_on
                    && fail_path == path
                {
                    return Err(match kind {
                        notify::ErrorKind::MaxFilesWatch => {
                            notify::Error::new(notify::ErrorKind::MaxFilesWatch)
                        }
                        notify::ErrorKind::Io(io_err) => {
                            notify::Error::io(std::io::Error::from(io_err.kind()))
                        }
                        _ => notify::Error::generic("scripted watch error"),
                    });
                }
                self.watched.push(path.to_path_buf());
                Ok(())
            }
        }

        // 1. Standard repo: `.git/info`, multi-level `a/b/c`, and `rm -rf a && mkdir a` inode churn.
        let tmp = TestTempDir::new("reconcile-std");
        fs::create_dir_all(tmp.path().join(".git/info")).unwrap();
        fs::create_dir_all(tmp.path().join(".git/objects")).unwrap();
        fs::create_dir_all(tmp.path().join("a/b/c")).unwrap();

        let git_dirs = discover_git_dirs(tmp.path());
        let mut watched_dirs = BTreeMap::new();
        let mut watcher = RecordingWatcher {
            watched: Vec::new(),
            fail_on: None,
        };

        let desired1 = collect_non_recursive_watch_dirs(tmp.path(), &[], git_dirs.as_ref());
        assert!(desired1.contains_key(&tmp.path().join(".git/info")));
        assert!(!desired1.contains_key(&tmp.path().join(".git/objects")));
        assert!(desired1.contains_key(&tmp.path().join("a")));
        assert!(desired1.contains_key(&tmp.path().join("a/b")));
        assert!(desired1.contains_key(&tmp.path().join("a/b/c")));

        reconcile_non_recursive_watches(&mut watcher, &mut watched_dirs, &desired1).unwrap();
        assert_eq!(watched_dirs.len(), desired1.len());

        // Reconciling again with no changes issues zero extra watch calls.
        watcher.watched.clear();
        reconcile_non_recursive_watches(&mut watcher, &mut watched_dirs, &desired1).unwrap();
        assert!(watcher.watched.is_empty());

        // Replace `a` with a fresh inode (`rm -rf a && mkdir a`) while holding an extra
        // dir to guarantee a distinct inode even on filesystems that recycle immediately.
        let old_a_ino = watched_dirs[&tmp.path().join("a")];
        let old_b = tmp.path().join("a/b");
        let old_c = tmp.path().join("a/b/c");
        fs::remove_dir_all(tmp.path().join("a")).unwrap();
        let decoy = tmp.path().join("decoy");
        fs::create_dir(&decoy).unwrap();
        fs::create_dir(tmp.path().join("a")).unwrap();
        let new_a_ino = dir_dev_ino(&tmp.path().join("a")).unwrap();
        if new_a_ino == old_a_ino {
            // Fallback in case inode happened to match: create a second decoy and recreate.
            fs::remove_dir(tmp.path().join("a")).unwrap();
            fs::create_dir(tmp.path().join("decoy2")).unwrap();
            fs::create_dir(tmp.path().join("a")).unwrap();
        }
        let desired2 = collect_non_recursive_watch_dirs(tmp.path(), &[], git_dirs.as_ref());
        assert_ne!(desired2[&tmp.path().join("a")], old_a_ino);

        watcher.watched.clear();
        reconcile_non_recursive_watches(&mut watcher, &mut watched_dirs, &desired2).unwrap();
        assert!(!watched_dirs.contains_key(&old_b));
        assert!(!watched_dirs.contains_key(&old_c));
        assert!(watcher.watched.contains(&tmp.path().join("a")));
        assert_eq!(
            watched_dirs[&tmp.path().join("a")],
            desired2[&tmp.path().join("a")]
        );

        // Per-dir PermissionDenied is skipped so remaining directories still get watched.
        let mut perm_watcher = RecordingWatcher {
            watched: Vec::new(),
            fail_on: Some((
                tmp.path().join("a"),
                notify::ErrorKind::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            )),
        };
        let mut perm_watched = BTreeMap::new();
        reconcile_non_recursive_watches(&mut perm_watcher, &mut perm_watched, &desired2)
            .expect("PermissionDenied on one dir must not abort remaining watches");
        assert!(!perm_watched.contains_key(&tmp.path().join("a")));
        assert!(perm_watched.contains_key(&tmp.path().join(".git/info")));

        // 2. Linked worktree: watches `common_dir/info` and propagates `MaxFilesWatch`.
        let linked = TestTempDir::new("reconcile-linked");
        let common_dir = linked.path().join("repo.git");
        let git_dir = common_dir.join("worktrees").join("wt1");
        let wt_root = linked.path().join("wt1");
        fs::create_dir_all(common_dir.join("refs")).unwrap();
        fs::create_dir_all(common_dir.join("info")).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&wt_root).unwrap();
        fs::write(git_dir.join("commondir"), b"../..\n").unwrap();
        fs::write(
            wt_root.join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();

        let linked_git = discover_git_dirs(&wt_root).expect("linked git dirs");
        let canonical_info = fs::canonicalize(common_dir.join("info")).unwrap();
        let desired_linked = collect_non_recursive_watch_dirs(&wt_root, &[], Some(&linked_git));
        assert!(desired_linked.contains_key(&canonical_info));

        let mut limit_watcher = RecordingWatcher {
            watched: Vec::new(),
            fail_on: Some((canonical_info, notify::ErrorKind::MaxFilesWatch)),
        };
        let mut linked_watched = BTreeMap::new();
        let err = reconcile_non_recursive_watches(
            &mut limit_watcher,
            &mut linked_watched,
            &desired_linked,
        )
        .expect_err("MaxFilesWatch must propagate");
        assert!(matches!(err.kind, notify::ErrorKind::MaxFilesWatch));
    }

    #[test]
    fn watched_index_handles_case_alias_suppressed_writeback_and_unsuppressed_rename() {
        let probe_dir = TestTempDir::new("case-probe");
        let probe = probe_dir.path().join(".case-probe-a");
        fs::write(&probe, b"").expect("create case probe");
        if fs::symlink_metadata(probe_dir.path().join(".CASE-PROBE-A")).is_err() {
            return;
        }

        // 1. Suppressed write-back replacement `foo.txt` -> `FOO.txt` (`in_synced_scope: false`)
        //    followed by a stale `<wt>/foo.txt` event must not re-insert `foo.txt` or rescan.
        let tmp1 = TestTempDir::new("case-alias-suppressed");
        let foo1 = tmp1.path().join("foo.txt");
        fs::write(&foo1, b"old-lower").unwrap();
        let controls1 = Arc::new(Mutex::new(Vec::new()));
        let factory_calls1 = Arc::new(AtomicUsize::new(0));
        let idx1 = WatchedWorktreeIndex::with_watcher_factory(
            tmp1.path().to_path_buf(),
            "wt-case-suppressed".to_string(),
            None,
            make_fake_watcher_factory(Arc::clone(&controls1), Arc::clone(&factory_calls1)),
        );
        let (m0, w0) = idx1.flush_and_manifest(&[], &[]).unwrap();
        assert!(w0.is_empty());
        assert!(m0.entries.iter().any(|e| e.path == "foo.txt"));

        let upper1 = tmp1.path().join("FOO.txt");
        fs::remove_file(&foo1).unwrap();
        fs::write(&upper1, b"new-upper").unwrap();
        let upper1_stat = FileStatTuple::from_metadata(&fs::symlink_metadata(&upper1).unwrap());
        let upper1_hash = *blake3::hash(b"new-upper").as_bytes();
        idx1.with_writeback_lock(|hook| {
            hook.record_deleted("foo.txt", true);
            hook.record_file_written("FOO.txt", upper1_stat, upper1_hash, false);
        });
        controls1.lock().unwrap()[0]
            .send(Ok(Event::new(EventKind::Any).add_path(foo1)))
            .unwrap();
        let (m1, w1) = idx1.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert!(
            !m1.entries.iter().any(|e| e.path == "foo.txt"),
            "suppressed writeback delete must not re-insert phantom foo.txt"
        );
        assert!(
            !m1.entries.iter().any(|e| e.path == "FOO.txt"),
            "suppressed case-alias event must not trigger a rescan"
        );

        // 2. Unsuppressed local rename `foo.txt` -> `FOO.txt` with a single watcher event for
        //    `<wt>/foo.txt` must evict `foo.txt` and index `FOO.txt`.
        let tmp2 = TestTempDir::new("case-alias-rename");
        let foo2 = tmp2.path().join("foo.txt");
        fs::write(&foo2, b"renamed-content").unwrap();
        let controls2 = Arc::new(Mutex::new(Vec::new()));
        let factory_calls2 = Arc::new(AtomicUsize::new(0));
        let idx2 = WatchedWorktreeIndex::with_watcher_factory(
            tmp2.path().to_path_buf(),
            "wt-case-rename".to_string(),
            None,
            make_fake_watcher_factory(Arc::clone(&controls2), Arc::clone(&factory_calls2)),
        );
        let (m2_init, w2_init) = idx2.flush_and_manifest(&[], &[]).unwrap();
        assert!(w2_init.is_empty());
        assert!(m2_init.entries.iter().any(|e| e.path == "foo.txt"));

        let upper2 = tmp2.path().join("FOO.txt");
        fs::rename(&foo2, &upper2).unwrap();
        controls2.lock().unwrap()[0]
            .send(Ok(Event::new(EventKind::Any).add_path(foo2)))
            .unwrap();
        let (m2, w2) = idx2.flush_and_manifest(&[], &[]).unwrap();
        assert!(w2.is_empty());
        assert!(
            !m2.entries.iter().any(|e| e.path == "foo.txt"),
            "unsuppressed case rename must evict foo.txt"
        );
        assert!(
            m2.entries.iter().any(|e| e.path == "FOO.txt"),
            "unsuppressed case rename must index FOO.txt"
        );
    }

    #[test]
    fn watched_index_does_not_traverse_symlink_ancestor_on_watcher_event() {
        let tmp = TestTempDir::new("symlink-ancestor-event");
        let wt = tmp.path().join("wt");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(wt.join("local.txt"), b"local").unwrap();
        fs::write(outside.join("outside.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, wt.join("symlink_dir")).unwrap();
        std::os::unix::fs::symlink("local.txt", wt.join("in_wt_link")).unwrap();

        let mut dir_cache = DirEntryCache::default();
        assert_eq!(
            resolve_exact_on_disk_rel_path(&wt, "symlink_dir/outside.txt", &mut dir_cache).unwrap(),
            None,
            "must not descend through symlinked ancestor directory"
        );
        assert!(
            !is_exact_on_disk_path(&wt, "symlink_dir/outside.txt", &mut dir_cache).unwrap(),
            "must not treat path beneath symlinked ancestor as exact on-disk path"
        );
        assert_eq!(
            resolve_exact_on_disk_rel_path(&wt, "in_wt_link", &mut dir_cache).unwrap(),
            Some("in_wt_link".to_string()),
            "final-segment symlinks must still resolve"
        );

        let controls = Arc::new(Mutex::new(Vec::new()));
        let factory_calls = Arc::new(AtomicUsize::new(0));
        let idx = WatchedWorktreeIndex::with_watcher_factory(
            wt.clone(),
            "wt-symlink-ancestor".to_string(),
            None,
            make_fake_watcher_factory(Arc::clone(&controls), Arc::clone(&factory_calls)),
        );
        let (m0, w0) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w0.is_empty());
        assert!(m0.entries.iter().any(|e| e.path == "local.txt"));

        controls.lock().unwrap()[0]
            .send(Ok(
                Event::new(EventKind::Any).add_path(wt.join("symlink_dir/outside.txt"))
            ))
            .unwrap();
        let (m1, w1) = idx.flush_and_manifest(&[], &[]).unwrap();
        assert!(w1.is_empty());
        assert!(
            !m1.entries.iter().any(|e| e.path.contains("outside.txt")),
            "watcher event under symlinked outside directory must not index outside.txt"
        );
    }
}
