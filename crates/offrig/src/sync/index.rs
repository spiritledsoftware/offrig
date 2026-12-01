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

    pub fn remove(&mut self, rel_path: &str) {
        if self.entries.remove(rel_path).is_some() {
            self.dirty = true;
        }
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

struct WatchedState {
    worktree_root: PathBuf,
    worktree_hash: String,
    cache_path: Option<PathBuf>,
    git_dirs: Option<GitDirs>,
    hash_cache: WorktreeHashCache,
    git_tracked: GitTrackedCache,
    config_key: Option<SyncConfigKey>,
    entries: BTreeMap<String, SyncEntryKind>,
    cached_manifest: Option<Arc<LocalManifest>>,
    watcher: Option<RecommendedWatcher>,
    event_rx: Option<Receiver<notify::Result<Event>>>,
    overflow_rescan: Arc<AtomicBool>,
    needs_full_rescan: bool,
    degraded_polling: bool,
    degraded_warning_pending: Option<String>,
    #[cfg(not(target_os = "macos"))]
    watched_dirs: BTreeSet<PathBuf>,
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
            config_key: None,
            entries: BTreeMap::new(),
            cached_manifest: None,
            watcher: None,
            event_rx: None,
            overflow_rescan: Arc::new(AtomicBool::new(false)),
            needs_full_rescan: true,
            degraded_polling: false,
            degraded_warning_pending: None,
            #[cfg(not(target_os = "macos"))]
            watched_dirs: BTreeSet::new(),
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
            degraded_polling: guard.degraded_polling,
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
        guard.ensure_watcher_started(remote_only);

        let key = SyncConfigKey {
            remote_only: remote_only.to_vec(),
            sync_include: sync_include.to_vec(),
        };
        if guard.config_key.as_ref() != Some(&key) {
            guard.config_key = Some(key);
            guard.needs_full_rescan = true;
        }

        guard.drain_and_apply_events(remote_only, sync_include)?;

        let mut warnings = Vec::new();
        if let Some(w) = guard.degraded_warning_pending.take() {
            warnings.push(w);
        }

        if guard.degraded_polling || guard.needs_full_rescan || guard.cached_manifest.is_none() {
            guard.full_rescan(remote_only, sync_include)?;
        }

        let manifest = Arc::clone(
            guard
                .cached_manifest
                .as_ref()
                .expect("manifest populated after rescan"),
        );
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
        let Some(cfg) = guard.config_key.clone() else {
            return;
        };
        let _ = guard.drain_and_apply_events(&cfg.remote_only, &cfg.sync_include);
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
        if in_synced_scope {
            self.state.hash_cache.remove(rel_path);
            self.state.entries.remove(rel_path);
            self.mutated = true;
        }
    }
}

impl WatchedState {
    fn ensure_watcher_started(&mut self, remote_only: &[String]) {
        if self.watcher.is_some() || self.degraded_polling {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<notify::Result<Event>>(WATCH_EVENT_CAPACITY);
        let overflow = Arc::clone(&self.overflow_rescan);
        let Ok(mut watcher) = notify::recommended_watcher(move |res| {
            if let Err(TrySendError::Full(_)) = tx.try_send(res) {
                overflow.store(true, Ordering::Release);
            }
        }) else {
            self.enter_degraded_polling("failed to initialize filesystem watcher".to_string());
            return;
        };

        if let Err(err) = self.register_platform_watches(&mut watcher, remote_only) {
            if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) {
                self.enter_degraded_polling(
                    "inotify watch limit reached (`MaxFilesWatch`); falling back to stat-cached \
                     polling for this Worktree (raise `fs.inotify.max_user_watches`)"
                        .to_string(),
                );
            } else {
                self.enter_degraded_polling(format!(
                    "filesystem watcher unavailable ({err}); falling back to stat-cached polling"
                ));
            }
            return;
        }

        self.watcher = Some(watcher);
        self.event_rx = Some(rx);
    }

    #[cfg(target_os = "macos")]
    fn register_platform_watches(
        &mut self,
        watcher: &mut RecommendedWatcher,
        _remote_only: &[String],
    ) -> notify::Result<()> {
        watcher.watch(&self.worktree_root, RecursiveMode::Recursive)?;
        if let Some(ref dirs) = self.git_dirs
            && dirs.is_linked_worktree
        {
            let _ = watcher.watch(&dirs.git_dir, RecursiveMode::NonRecursive);
            let _ = watcher.watch(&dirs.common_dir, RecursiveMode::NonRecursive);
            let refs_dir = dirs.common_dir.join("refs");
            if refs_dir.is_dir() {
                let _ = watcher.watch(&refs_dir, RecursiveMode::NonRecursive);
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    fn register_platform_watches(
        &mut self,
        watcher: &mut RecommendedWatcher,
        remote_only: &[String],
    ) -> notify::Result<()> {
        let rules =
            RemoteOnlyRules::new(remote_only).unwrap_or_else(|_| RemoteOnlyRules::builtin());
        let mut stack = vec![(self.worktree_root.clone(), String::new())];
        while let Some((dir_abs, dir_rel)) = stack.pop() {
            watcher.watch(&dir_abs, RecursiveMode::NonRecursive)?;
            self.watched_dirs.insert(dir_abs.clone());
            let Ok(rd) = fs::read_dir(&dir_abs) else {
                continue;
            };
            for item in rd.flatten() {
                let Ok(ft) = item.file_type() else {
                    continue;
                };
                if !ft.is_dir() {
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
                if is_writeback_temp_path(&rel) {
                    continue;
                }
                if rel == ".git/objects" || rel.starts_with(".git/objects/") {
                    continue;
                }
                if has_git_segment(&rel) && rel != ".git" && !rel.starts_with(".git/refs") {
                    continue;
                }
                if !has_git_segment(&rel) && rules.should_prune_dir(&rel) {
                    continue;
                }
                stack.push((item.path(), rel));
            }
        }
        if let Some(ref dirs) = self.git_dirs
            && dirs.is_linked_worktree
        {
            let _ = watcher.watch(&dirs.git_dir, RecursiveMode::NonRecursive);
            let _ = watcher.watch(&dirs.common_dir, RecursiveMode::NonRecursive);
        }
        Ok(())
    }

    fn enter_degraded_polling(&mut self, warning: String) {
        self.watcher = None;
        self.event_rx = None;
        self.degraded_polling = true;
        self.needs_full_rescan = true;
        self.degraded_warning_pending = Some(warning);
    }

    fn full_rescan(
        &mut self,
        remote_only: &[String],
        sync_include: &[String],
    ) -> Result<(), OffrigError> {
        let manifest = scan_worktree_with_cache(
            &self.worktree_root,
            remote_only,
            sync_include,
            &mut self.hash_cache,
            &mut self.git_tracked,
        )?;
        self.entries = manifest
            .entries
            .iter()
            .map(|e| (e.path.clone(), e.kind.clone()))
            .collect();
        self.cached_manifest = Some(Arc::new(manifest));
        self.needs_full_rescan = false;
        if let Some(ref p) = self.cache_path.clone() {
            self.hash_cache.save_if_dirty(p);
        }
        Ok(())
    }

    fn rebuild_cached_manifest(&mut self) {
        let entries: Vec<SyncEntry> = self
            .entries
            .iter()
            .map(|(path, kind)| SyncEntry {
                path: path.clone(),
                kind: kind.clone(),
            })
            .collect();
        let digest = compute_manifest_digest(&entries);
        self.cached_manifest = Some(Arc::new(LocalManifest {
            digest,
            entries,
            skipped_symlinks: Vec::new(),
        }));
    }

    fn drain_and_apply_events(
        &mut self,
        remote_only: &[String],
        sync_include: &[String],
    ) -> Result<(), OffrigError> {
        if self.overflow_rescan.swap(false, Ordering::AcqRel) {
            self.needs_full_rescan = true;
        }

        let now = Instant::now();
        self.writeback_suppressions.retain(|_, (_, exp)| *exp > now);

        let mut drained = Vec::new();
        if let Some(ref rx) = self.event_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => drained.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.needs_full_rescan = true;
                        break;
                    }
                }
            }
        }

        if drained.is_empty() || self.needs_full_rescan || self.degraded_polling {
            return Ok(());
        }

        let mut dirty_paths: BTreeSet<String> = BTreeSet::new();
        for res in drained {
            let ev = match res {
                Ok(e) => e,
                Err(err) => {
                    if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) {
                        self.enter_degraded_polling(
                            "inotify watch limit reached (`MaxFilesWatch`); falling back to \
                             stat-cached polling (raise `fs.inotify.max_user_watches`)"
                                .to_string(),
                        );
                    } else {
                        self.needs_full_rescan = true;
                    }
                    return Ok(());
                }
            };
            if ev.need_rescan() {
                self.needs_full_rescan = true;
                return Ok(());
            }
            for abs_path in ev.paths {
                if self.is_rescan_trigger_path(&abs_path) {
                    self.git_tracked.invalidate();
                    self.needs_full_rescan = true;
                    return Ok(());
                }
                let Ok(rel) = abs_path.strip_prefix(&self.worktree_root) else {
                    continue;
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                let rel_posix = path_to_posix(rel);
                if has_git_segment(&rel_posix) || is_writeback_temp_path(&rel_posix) {
                    continue;
                }
                // Directory creation/deletion/rename can affect nested entries; rescan cleanly.
                match fs::symlink_metadata(&abs_path) {
                    Ok(meta) if meta.file_type().is_dir() => {
                        #[cfg(not(target_os = "macos"))]
                        self.maybe_watch_new_dir(&abs_path, &rel_posix, remote_only);
                        self.needs_full_rescan = true;
                        return Ok(());
                    }
                    Ok(meta) if meta.file_type().is_file() => {
                        let stat = FileStatTuple::from_metadata(&meta);
                        if let Some((SuppressedWritebackEntry::File(suppressed_stat), exp)) =
                            self.writeback_suppressions.get(&rel_posix)
                            && *exp > now
                            && *suppressed_stat == stat
                        {
                            continue;
                        }
                        dirty_paths.insert(rel_posix);
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if let Ok(target) = fs::read_link(&abs_path)
                            && let Some(target_str) = target.to_str()
                            && let Some((SuppressedWritebackEntry::Symlink(suppressed_target), exp)) =
                                self.writeback_suppressions.get(&rel_posix)
                            && *exp > now
                            && suppressed_target == target_str
                        {
                            continue;
                        }
                        dirty_paths.insert(rel_posix);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let prefix = format!("{rel_posix}/");
                        if self.entries.keys().any(|k| k.starts_with(&prefix)) {
                            self.needs_full_rescan = true;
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
                            self.needs_full_rescan = true;
                            return Ok(());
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
        let ro_rules = RemoteOnlyRules::new(remote_only)
            .map_err(|msg| OffrigError::Config(format!("invalid sync.remote_only rule: {msg}")))?;
        let inc_rules = GlobRuleSet::new(sync_include)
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
                continue;
            };
            if fs::symlink_metadata(&abs).is_err() {
                self.entries.remove(&rel_posix);
                self.hash_cache.remove(&rel_posix);
                continue;
            }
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
                || abs_path == dirs.common_dir.join("info/exclude"))
        {
            return true;
        }
        false
    }

    #[cfg(not(target_os = "macos"))]
    fn maybe_watch_new_dir(&mut self, abs_path: &Path, rel_posix: &str, remote_only: &[String]) {
        if self.watched_dirs.contains(abs_path) || is_writeback_temp_path(rel_posix) {
            return;
        }
        let rules =
            RemoteOnlyRules::new(remote_only).unwrap_or_else(|_| RemoteOnlyRules::builtin());
        if rules.should_prune_dir(rel_posix) {
            return;
        }
        if let Some(ref mut w) = self.watcher {
            match w.watch(abs_path, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    self.watched_dirs.insert(abs_path.to_path_buf());
                }
                Err(err) if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) => {
                    self.enter_degraded_polling(
                        "inotify watch limit reached (`MaxFilesWatch`); falling back to \
                         stat-cached polling (raise `fs.inotify.max_user_watches`)"
                            .to_string(),
                    );
                }
                Err(_) => {}
            }
        }
    }
}
