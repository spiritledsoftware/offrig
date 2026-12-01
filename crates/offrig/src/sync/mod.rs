pub mod git_view;
pub mod ignore_matcher;
pub mod index;
pub mod writeback;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use offrig_protocol::{
    BlobFileHeader, RemoteOnlyRules, SyncBlobDirection, SyncBlobStart, SyncCompression, SyncEntry,
    SyncEntryKind, SyncPlanRequest, SyncPlanResponse, SyncScope, WorkerSession,
};
use serde::{Deserialize, Serialize};

use crate::config::SyncGitMode;
use crate::error::OffrigError;
use crate::sync::git_view::{
    GitObjectHashCache, discover_git_dirs, parse_config_value, push_git_view, synthesize_git_view,
};
use crate::sync::index::{
    GitTrackedCache, WatchedWorktreeIndex, WorktreeHashCache, git_cache_path, index_cache_path,
    scan_worktree_with_cache,
};
use crate::sync::writeback::{WritebackOptions, WritebackOutcome, run_writeback};

const HASH_BUF_BYTES: usize = 64 * 1024;
const ZSTD_LEVEL: i32 = 3;
const REPO_ORIGIN_DOMAIN_PREFIX: &[u8] = b"offrig-repo-v1\0origin\0";
const REPO_COMMON_DIR_DOMAIN_PREFIX: &[u8] = b"offrig-repo-v1\0git-common-dir\0";

/// Resolved local **Worktree** identity, shared repository identity (`ADR-0009`),
/// and relative `cwd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeLayout {
    pub root: PathBuf,
    pub relative_cwd: Option<String>,
    pub worktree_hash: String,
    pub repo_slug: String,
    pub repo_id: String,
}

impl WorktreeLayout {
    /// Resolve the enclosing git **Worktree** root (if any, supporting both `.git`
    /// directories and linked worktree `.git` files), else treat `cwd` as a standalone
    /// non-git **Worktree**.
    pub fn discover(cwd: &Path) -> Result<Self, OffrigError> {
        let canonical_cwd = fs::canonicalize(cwd)?;
        let root = find_git_worktree_root(&canonical_cwd).unwrap_or_else(|| canonical_cwd.clone());
        Self::from_canonical_paths(canonical_cwd, root)
    }

    /// Construct a [`WorktreeLayout`] anchored at an explicit enclosing **Worktree** `root`
    /// (for non-git directories with an ancestor `offrig.toml` / `offrig.local.toml`),
    /// computing `worktree_hash`, `repo_slug`, `repo_id`, and `relative_cwd` from `root`.
    pub fn discover_with_root(cwd: &Path, root: &Path) -> Result<Self, OffrigError> {
        let canonical_cwd = fs::canonicalize(cwd)?;
        let canonical_root = fs::canonicalize(root)?;
        Self::from_canonical_paths(canonical_cwd, canonical_root)
    }

    fn from_canonical_paths(canonical_cwd: PathBuf, root: PathBuf) -> Result<Self, OffrigError> {
        let rel = canonical_cwd.strip_prefix(&root).ok().and_then(|p| {
            if p.as_os_str().is_empty() {
                None
            } else {
                Some(path_to_posix(p))
            }
        });
        let root_str = root.to_string_lossy();
        let worktree_hash = blake3::hash(root_str.as_bytes()).to_hex().to_string();
        let repo_slug = sanitize_slug(
            root.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("worktree"),
        );
        let repo_id = resolve_repo_id(&root, &repo_slug, &worktree_hash);

        Ok(Self {
            root,
            relative_cwd: rel,
            worktree_hash,
            repo_slug,
            repo_id,
        })
    }
}

fn find_git_worktree_root(start: &Path) -> Option<PathBuf> {
    for anc in start.ancestors() {
        let dot_git = anc.join(".git");
        if dot_git.exists() {
            return Some(anc.to_path_buf());
        }
    }
    None
}

/// Resolve the shared repository identity (`<slug>-<12hex>`, `ADR-0009`) purely from
/// the filesystem without spawning `git`:
/// 1. Normalized `[remote "origin"] url`
/// 2. Canonical `git-common-dir`
/// 3. `worktree_hash` fallback for non-git directories
fn resolve_repo_id(worktree_root: &Path, fallback_slug: &str, worktree_hash: &str) -> String {
    if let Some(common_dir) = resolve_git_common_dir(worktree_root) {
        if let Some(origin_url) = read_git_origin_url(&common_dir)
            && let Some(normalized) = normalize_git_remote_url(&origin_url)
        {
            let slug = origin_slug(&normalized).unwrap_or_else(|| fallback_slug.to_string());
            let mut hasher = blake3::Hasher::new();
            hasher.update(REPO_ORIGIN_DOMAIN_PREFIX);
            hasher.update(normalized.as_bytes());
            let hex = hasher.finalize().to_hex();
            return format!("{slug}-{}", &hex[..12]);
        }

        let slug = common_dir
            .parent()
            .filter(|_| common_dir.file_name().and_then(|n| n.to_str()) == Some(".git"))
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(sanitize_slug)
            .unwrap_or_else(|| fallback_slug.to_string());
        let mut hasher = blake3::Hasher::new();
        hasher.update(REPO_COMMON_DIR_DOMAIN_PREFIX);
        hasher.update(common_dir.to_string_lossy().as_bytes());
        let hex = hasher.finalize().to_hex();
        return format!("{slug}-{}", &hex[..12]);
    }

    format!(
        "{fallback_slug}-{}",
        &worktree_hash[..worktree_hash.len().min(12)]
    )
}

fn resolve_git_common_dir(worktree_root: &Path) -> Option<PathBuf> {
    discover_git_dirs(worktree_root).map(|dirs| dirs.common_dir)
}

fn read_git_origin_url(common_dir: &Path) -> Option<String> {
    let config_path = common_dir.join("config");
    let content = fs::read_to_string(config_path).ok()?;
    parse_git_config_origin_url(&content)
}

/// Pure-Rust parser extracting `[remote "origin"] url = ...` from a `.git/config` file.
pub fn parse_git_config_origin_url(content: &str) -> Option<String> {
    let mut in_origin_section = false;
    let mut found: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[')
            && let Some(end) = line.find(']')
        {
            let header = line[1..end].trim();
            in_origin_section = is_origin_remote_header(header);
            continue;
        }
        if !in_origin_section {
            continue;
        }
        if let Some((key, val)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            let cleaned = parse_config_value(val);
            if !cleaned.is_empty() {
                found = Some(cleaned);
            }
        }
    }
    found
}

fn is_origin_remote_header(header: &str) -> bool {
    let mut parts = header.splitn(2, char::is_whitespace);
    let Some(section) = parts.next() else {
        return false;
    };
    if !section.eq_ignore_ascii_case("remote") {
        return false;
    }
    let Some(rest) = parts.next() else {
        return false;
    };
    let trimmed = rest.trim();
    trimmed == "\"origin\""
}

/// Normalize a git remote URL for cross-worktree / cross-clone repository identity (`ADR-0009`).
///
/// Strips embedded credentials, scheme/SCP syntax differences, default ports,
/// leading/trailing slashes, and a single trailing `.git`; lowercases the host
/// while preserving path case.
pub fn normalize_git_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = strip_scheme_ci(trimmed, "file://") {
        let path_part = if let Some(after_local) = strip_prefix_ci(rest, "localhost/") {
            after_local
        } else {
            rest
        };
        let norm_path = normalize_remote_path(path_part);
        if norm_path.is_empty() {
            return None;
        }
        return Some(format!("file/{norm_path}"));
    }

    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = trimmed[..scheme_pos].to_ascii_lowercase();
        let rest = &trimmed[scheme_pos + 3..];
        let (authority, raw_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx + 1..]),
            None => (rest, ""),
        };
        let hostport = match authority.rsplit_once('@') {
            Some((_creds, hp)) => hp,
            None => authority,
        };
        let (host, port) = split_host_port(hostport);
        let host_lower = host.to_ascii_lowercase();
        if host_lower.is_empty() {
            return None;
        }
        let port_kept = port.filter(|p| !is_default_port(&scheme, p));
        let norm_path = normalize_remote_path(raw_path);
        return match (port_kept, norm_path.is_empty()) {
            (Some(p), true) => Some(format!("{host_lower}:{p}")),
            (Some(p), false) => Some(format!("{host_lower}:{p}/{norm_path}")),
            (None, true) => Some(host_lower),
            (None, false) => Some(format!("{host_lower}/{norm_path}")),
        };
    }

    // SCP-like syntax: `[user@]host:path` (colon before any slash).
    if let Some(colon_pos) = trimmed.find(':') {
        let before_colon = &trimmed[..colon_pos];
        if !before_colon.contains('/') && !before_colon.is_empty() {
            let host = match before_colon.rsplit_once('@') {
                Some((_creds, h)) => h,
                None => before_colon,
            };
            let host_lower = host.to_ascii_lowercase();
            if host_lower.is_empty() {
                return None;
            }
            let norm_path = normalize_remote_path(&trimmed[colon_pos + 1..]);
            return if norm_path.is_empty() {
                Some(host_lower)
            } else {
                Some(format!("{host_lower}/{norm_path}"))
            };
        }
    }

    // Plain local filesystem path remote.
    let norm_path = normalize_remote_path(trimmed);
    if norm_path.is_empty() {
        None
    } else {
        Some(format!("file/{norm_path}"))
    }
}

fn strip_scheme_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    strip_prefix_ci(s, prefix)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn split_host_port(hostport: &str) -> (&str, Option<&str>) {
    if hostport.starts_with('[')
        && let Some(end_bracket) = hostport.find(']')
    {
        let host = &hostport[..=end_bracket];
        let rest = &hostport[end_bracket + 1..];
        if let Some(port) = rest.strip_prefix(':')
            && !port.is_empty()
        {
            return (host, Some(port));
        }
        return (host, None);
    }
    if let Some((h, p)) = hostport.rsplit_once(':')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        return (h, Some(p));
    }
    (hostport, None)
}

fn is_default_port(scheme: &str, port: &str) -> bool {
    matches!(
        (scheme, port),
        ("http", "80") | ("https", "443") | ("ssh", "22") | ("git", "9418")
    )
}

fn normalize_remote_path(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    let stripped = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    stripped.trim_matches('/').to_string()
}

fn origin_slug(normalized: &str) -> Option<String> {
    let last = normalized.rsplit('/').next()?;
    if last.is_empty() {
        None
    } else {
        Some(sanitize_slug(last))
    }
}

/// Sanitize a **Worktree** or repository name into a Docker-safe slug (`[a-z0-9-]`, max 24 chars).
pub fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 24 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "worktree".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Filter seam providing the configured `sync.remote_only` and `sync.include`
/// patterns for `SyncEngine` and propagation to `offrigd`.
pub trait SyncFilter: Send + Sync {
    fn remote_only_patterns(&self) -> &[String] {
        &[]
    }

    fn sync_include_patterns(&self) -> &[String] {
        &[]
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultM1SyncFilter;

impl SyncFilter for DefaultM1SyncFilter {}

/// Configured **Worktree** sync filter carrying validated layered `sync.remote_only`
/// and jailed `sync.include` patterns.
#[derive(Debug, Clone)]
pub struct ConfiguredSyncFilter {
    patterns: Vec<String>,
    include_patterns: Vec<String>,
}

impl ConfiguredSyncFilter {
    pub fn new(patterns: Vec<String>) -> Result<Self, OffrigError> {
        Self::with_include(patterns, Vec::new())
    }

    pub fn with_include(
        patterns: Vec<String>,
        include_patterns: Vec<String>,
    ) -> Result<Self, OffrigError> {
        let _ = RemoteOnlyRules::new(&patterns)
            .map_err(|msg| OffrigError::Config(format!("invalid sync.remote_only rule: {msg}")))?;
        Ok(Self {
            patterns,
            include_patterns,
        })
    }
}

impl SyncFilter for ConfiguredSyncFilter {
    fn remote_only_patterns(&self) -> &[String] {
        &self.patterns
    }

    fn sync_include_patterns(&self) -> &[String] {
        &self.include_patterns
    }
}

/// Telemetry stats returned for every delta push phase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStats {
    pub files_checked: u64,
    pub files_uploaded: u64,
    pub files_deleted: u64,
    pub bytes_transferred: u64,
    pub duration_ms: u64,
    pub fast_path: bool,
}

/// Result of scanning a local **Worktree**.
#[derive(Debug, Clone)]
pub struct LocalManifest {
    pub digest: [u8; 32],
    pub entries: Vec<SyncEntry>,
    pub skipped_symlinks: Vec<String>,
}

impl LocalManifest {
    pub fn to_entry_map(&self) -> BTreeMap<String, SyncEntryKind> {
        self.entries
            .iter()
            .map(|e| (e.path.clone(), e.kind.clone()))
            .collect()
    }
}

/// Deep sync seam (`docs/architecture/overview.md`) owning local **Worktree** scanning
/// (watched **Local daemon** index or `--no-daemon` parallel walk), delta push,
/// read-only `.git/` view synthesis/push, and guarded **Write-back**.
pub struct SyncEngine {
    filter: Arc<dyn SyncFilter>,
    watched_index: Option<Arc<WatchedWorktreeIndex>>,
    git_cache: Option<Arc<StdMutex<GitObjectHashCache>>>,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self {
            filter: Arc::new(DefaultM1SyncFilter),
            watched_index: None,
            git_cache: None,
        }
    }
}

impl SyncEngine {
    pub fn with_filter(filter: Arc<dyn SyncFilter>) -> Self {
        Self {
            filter,
            watched_index: None,
            git_cache: None,
        }
    }

    pub fn from_remote_only(patterns: Vec<String>) -> Result<Self, OffrigError> {
        Ok(Self::with_filter(Arc::new(ConfiguredSyncFilter::new(
            patterns,
        )?)))
    }

    pub fn from_sync_config(
        remote_only: Vec<String>,
        sync_include: Vec<String>,
    ) -> Result<Self, OffrigError> {
        Ok(Self::with_filter(Arc::new(
            ConfiguredSyncFilter::with_include(remote_only, sync_include)?,
        )))
    }

    /// Attach a **Local daemon** live watched index so `scan_worktree` uses the `< 5 ms`
    /// flushed-watch fast path and `apply_writeback` updates/suppresses echoes atomically.
    pub fn with_watched_index(mut self, watched_index: Option<Arc<WatchedWorktreeIndex>>) -> Self {
        self.watched_index = watched_index;
        self
    }

    /// Attach a **Local daemon** shared `.git/objects` BLAKE3 cache.
    pub fn with_git_cache(mut self, git_cache: Option<Arc<StdMutex<GitObjectHashCache>>>) -> Self {
        self.git_cache = git_cache;
        self
    }

    /// Scan `worktree_root` via the attached live watched index (when running in the
    /// **Local daemon**) or a blocking parallel walk with persisted BLAKE3 stat cache
    /// (`--no-daemon`).
    pub async fn scan_worktree(
        &self,
        worktree_root: &Path,
    ) -> Result<(Arc<LocalManifest>, Vec<String>), OffrigError> {
        if let Some(ref idx) = self.watched_index {
            return idx.flush_and_manifest(
                self.filter.remote_only_patterns(),
                self.filter.sync_include_patterns(),
            );
        }
        let root = worktree_root.to_path_buf();
        let filter = Arc::clone(&self.filter);
        let manifest =
            tokio::task::spawn_blocking(move || SyncEngine::with_filter(filter).scan(&root))
                .await
                .map_err(|err| OffrigError::Sync(format!("local scan task failed: {err}")))??;
        Ok((Arc::new(manifest), Vec::new()))
    }

    /// Synthesize and push the isolated read-only `.git/` view onto `session`, reusing the
    /// attached daemon `GitObjectHashCache` or loading/saving the on-disk cache.
    pub async fn sync_git_view(
        &self,
        session: &WorkerSession,
        worktree_root: &Path,
        worktree_hash: &str,
        mode: SyncGitMode,
        max_bytes: u64,
        known_git_digest: Option<[u8; 32]>,
    ) -> Result<(Option<[u8; 32]>, Vec<String>), OffrigError> {
        let root = worktree_root.to_path_buf();
        let wt_hash = worktree_hash.to_string();
        let git_plan = if let Some(ref cache_arc) = self.git_cache {
            let cache_arc = Arc::clone(cache_arc);
            tokio::task::spawn_blocking(move || {
                let mut guard = cache_arc.lock().expect("git cache mutex");
                let plan = synthesize_git_view(&root, mode, max_bytes, &mut guard);
                if let Some(cache_file) = git_cache_path(&wt_hash) {
                    guard.save_if_dirty(&cache_file);
                }
                plan
            })
            .await
            .map_err(|err| OffrigError::Sync(format!("git view task failed: {err}")))??
        } else {
            tokio::task::spawn_blocking(move || {
                let cache_file = git_cache_path(&wt_hash);
                let mut cache = cache_file
                    .as_deref()
                    .map(GitObjectHashCache::load)
                    .unwrap_or_default();
                let plan = synthesize_git_view(&root, mode, max_bytes, &mut cache);
                if let Some(p) = cache_file {
                    cache.save_if_dirty(&p);
                }
                plan
            })
            .await
            .map_err(|err| OffrigError::Sync(format!("git view task failed: {err}")))??
        };
        push_git_view(session, git_plan, known_git_digest).await
    }

    /// Run the 3-phase conflict-guarded **Write-back** protocol against `session`,
    /// coordinating with the attached watched index (when present) for TOCTOU re-stat
    /// and 2 s self-event echo suppression.
    pub async fn apply_writeback(
        &self,
        session: &WorkerSession,
        worktree_root: &Path,
        options: &WritebackOptions,
        pre_run_manifest: Option<&BTreeMap<String, SyncEntryKind>>,
    ) -> Result<WritebackOutcome, OffrigError> {
        run_writeback(
            session,
            worktree_root,
            options,
            pre_run_manifest,
            self.watched_index.as_deref(),
        )
        .await
    }

    /// Walk `worktree_root` honoring `.gitignore`, `.offrigignore`, `.git/info/exclude`,
    /// global gitignore, git-tracked precedence over built-in **Remote-only paths**, and
    /// jailed `sync.include` globs, reusing the persisted BLAKE3 stat cache.
    pub fn scan(&self, worktree_root: &Path) -> Result<LocalManifest, OffrigError> {
        let canonical = fs::canonicalize(worktree_root)?;
        let wt_hash = blake3::hash(canonical.to_string_lossy().as_bytes())
            .to_hex()
            .to_string();
        let cache_file = index_cache_path(&wt_hash);
        let mut hash_cache = cache_file
            .as_deref()
            .map(WorktreeHashCache::load)
            .unwrap_or_default();
        let mut git_tracked = GitTrackedCache::default();
        let manifest = scan_worktree_with_cache(
            &canonical,
            self.filter.remote_only_patterns(),
            self.filter.sync_include_patterns(),
            &mut hash_cache,
            &mut git_tracked,
        )?;
        if let Some(ref p) = cache_file {
            hash_cache.save_if_dirty(p);
        }
        Ok(manifest)
    }

    /// Push local **Worktree** deltas onto `session`, scanning locally first.
    pub async fn push(
        &self,
        session: &WorkerSession,
        worktree_root: &Path,
    ) -> Result<(SyncStats, Vec<String>), OffrigError> {
        let started = Instant::now();
        let root = worktree_root.to_path_buf();
        let filter = Arc::clone(&self.filter);
        let manifest =
            tokio::task::spawn_blocking(move || SyncEngine::with_filter(filter).scan(&root))
                .await
                .map_err(|err| OffrigError::Sync(format!("local scan task failed: {err}")))??;
        let (stats, skipped, _) = self
            .push_manifest(session, worktree_root, &manifest, None, started)
            .await?;
        Ok((stats, skipped))
    }

    /// Push an already-built `LocalManifest` (e.g. from the **Local daemon**'s live watcher)
    /// onto `session`, returning `(SyncStats, skipped_symlinks, committed_digest)`.
    pub async fn push_manifest(
        &self,
        session: &WorkerSession,
        worktree_root: &Path,
        manifest: &LocalManifest,
        known_remote_digest: Option<[u8; 32]>,
        started: Instant,
    ) -> Result<(SyncStats, Vec<String>, [u8; 32]), OffrigError> {
        let remote_only = self.filter.remote_only_patterns().to_vec();
        let sync_include = self.filter.sync_include_patterns().to_vec();
        let files_checked = manifest.entries.len() as u64;
        let skipped = manifest.skipped_symlinks.clone();

        // 1-RTT unchanged fast-path when Worker advertised (or pooled session tracked)
        // the same manifest digest.
        let remote_hint = known_remote_digest.or(session.server_hello().manifest_digest);
        if remote_hint == Some(manifest.digest) {
            match session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: manifest.digest,
                    remote_only: remote_only.clone(),
                    sync_include: sync_include.clone(),
                    scope: SyncScope::Workspace,
                })
                .await?
            {
                SyncPlanResponse::UpToDate => {
                    return Ok((
                        SyncStats {
                            files_checked,
                            files_uploaded: 0,
                            files_deleted: 0,
                            bytes_transferred: 0,
                            duration_ms: elapsed_ms(started),
                            fast_path: true,
                        },
                        skipped,
                        manifest.digest,
                    ));
                }
                SyncPlanResponse::NeedFullManifest => {}
                other => {
                    return Err(OffrigError::Sync(format!(
                        "unexpected SyncPlan response to CheckDigest: {other:?}"
                    )));
                }
            }
        }

        let plan_resp = session
            .sync_plan(SyncPlanRequest::FullManifest {
                manifest_digest: manifest.digest,
                entries: manifest.entries.clone(),
                remote_only,
                sync_include,
                scope: SyncScope::Workspace,
                clean_untracked_git_objects: false,
            })
            .await?;

        match plan_resp {
            SyncPlanResponse::UpToDate => Ok((
                SyncStats {
                    files_checked,
                    files_uploaded: 0,
                    files_deleted: 0,
                    bytes_transferred: 0,
                    duration_ms: elapsed_ms(started),
                    fast_path: true,
                },
                skipped,
                manifest.digest,
            )),
            SyncPlanResponse::Applied { deleted, .. } => Ok((
                SyncStats {
                    files_checked,
                    files_uploaded: 0,
                    files_deleted: deleted,
                    bytes_transferred: 0,
                    duration_ms: elapsed_ms(started),
                    fast_path: false,
                },
                skipped,
                manifest.digest,
            )),
            SyncPlanResponse::NeedBlobs { sync_id, paths } => {
                let entry_map = manifest.to_entry_map();
                let worktree_owned = worktree_root.to_path_buf();
                let mut blob_writer = session
                    .open_sync_blob(SyncBlobStart {
                        sync_id,
                        compression: SyncCompression::Zstd,
                        scope: SyncScope::Workspace,
                        direction: SyncBlobDirection::Push,
                        pull_paths: Vec::new(),
                    })
                    .await?;

                let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(16);
                let encode_task = tokio::task::spawn_blocking(move || {
                    encode_blobs_zstd(&worktree_owned, &paths, &entry_map, tx)
                });

                let mut bytes_transferred = 0u64;
                while let Some(chunk_res) = rx.recv().await {
                    let chunk = chunk_res.map_err(OffrigError::Sync)?;
                    bytes_transferred += chunk.len() as u64;
                    blob_writer.write_all(&chunk).await?;
                }

                encode_task
                    .await
                    .map_err(|err| OffrigError::Sync(format!("zstd encode task failed: {err}")))?
                    .map_err(OffrigError::Sync)?;

                let ack = blob_writer.finish().await?;
                Ok((
                    SyncStats {
                        files_checked,
                        files_uploaded: ack.files_written,
                        files_deleted: ack.files_deleted,
                        bytes_transferred,
                        duration_ms: elapsed_ms(started),
                        fast_path: false,
                    },
                    skipped,
                    ack.manifest_digest,
                ))
            }
            SyncPlanResponse::NeedFullManifest => Err(OffrigError::Sync(
                "Worker returned NeedFullManifest in reply to FullManifest".to_string(),
            )),
        }
    }
}

fn encode_blobs_zstd(
    worktree_root: &Path,
    paths: &[String],
    entries: &BTreeMap<String, SyncEntryKind>,
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
) -> Result<(), String> {
    let sink = ChannelWriter::new(tx);
    let mut encoder = zstd::stream::write::Encoder::new(sink, ZSTD_LEVEL)
        .map_err(|err| format!("failed creating zstd encoder: {err}"))?;

    let mut buf = vec![0u8; HASH_BUF_BYTES];
    for path in paths {
        let Some(SyncEntryKind::File { mode, size, blake3 }) = entries.get(path) else {
            return Err(format!("planned blob `{path}` missing from local manifest"));
        };
        let header = BlobFileHeader {
            path: path.clone(),
            mode: *mode,
            uncompressed_len: *size,
            blake3: *blake3,
        };
        let header_bytes = rmp_serde::to_vec_named(&header)
            .map_err(|err| format!("failed encoding BlobFileHeader for `{path}`: {err}"))?;
        let header_len = u32::try_from(header_bytes.len())
            .map_err(|_| format!("BlobFileHeader for `{path}` too large"))?;
        encoder
            .write_all(&header_len.to_be_bytes())
            .map_err(|err| err.to_string())?;
        encoder
            .write_all(&header_bytes)
            .map_err(|err| err.to_string())?;

        let full = worktree_root.join(path);
        let mut file = File::open(&full)
            .map_err(|err| format!("failed opening `{}`: {err}", full.display()))?;
        let mut remaining = *size;
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = file
                .read(&mut buf[..to_read])
                .map_err(|err| format!("failed reading `{}`: {err}", full.display()))?;
            if n == 0 {
                return Err(format!(
                    "file `{path}` shrank while streaming (expected {size} bytes)"
                ));
            }
            encoder
                .write_all(&buf[..n])
                .map_err(|err| err.to_string())?;
            remaining -= n as u64;
        }
    }

    // End-of-stream marker.
    encoder
        .write_all(&0u32.to_be_bytes())
        .map_err(|err| err.to_string())?;
    let mut sink = encoder.finish().map_err(|err| err.to_string())?;
    sink.flush().map_err(|err| err.to_string())?;
    Ok(())
}

pub(crate) struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    pub(crate) fn new(tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(HASH_BUF_BYTES),
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(HASH_BUF_BYTES));
        self.tx
            .blocking_send(Ok(chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "sync blob stream closed"))
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= HASH_BUF_BYTES {
            self.flush_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

pub(crate) fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect::<Vec<_>>()
        .join("/")
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "offrig-sync-unit-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn normalizes_origin_urls_stripping_creds_schemes_ports_and_dot_git() {
        let expected = Some("github.com/Org/MyRepo".to_string());
        assert_eq!(
            normalize_git_remote_url("https://github.com/Org/MyRepo.git"),
            expected
        );
        assert_eq!(
            normalize_git_remote_url("https://user:ghp_secret@GITHUB.COM:443/Org/MyRepo/"),
            expected
        );
        assert_eq!(
            normalize_git_remote_url("ssh://git@github.com:22/Org/MyRepo.git"),
            expected
        );
        assert_eq!(
            normalize_git_remote_url("git@github.com:Org/MyRepo.git"),
            expected
        );
        assert_eq!(
            normalize_git_remote_url("git://github.com:9418/Org/MyRepo"),
            expected
        );

        // Non-default port is preserved and path case is preserved.
        assert_eq!(
            normalize_git_remote_url("ssh://git@git.example.com:2222/Team/App.git"),
            Some("git.example.com:2222/Team/App".to_string())
        );
        assert_eq!(
            normalize_git_remote_url("https://user:p@ss@host.dev/Org/Repo.git"),
            Some("host.dev/Org/Repo".to_string())
        );
        assert_eq!(
            normalize_git_remote_url("file:///srv/repos/Demo.git"),
            Some("file/srv/repos/Demo".to_string())
        );
    }

    #[test]
    fn linked_git_worktrees_share_repo_id_with_and_without_origin() {
        let base = temp_dir("linked-wt");
        let main_wt = base.join("primary-dir");
        let linked_wt = base.join("feature-branch-dir");
        fs::create_dir_all(main_wt.join(".git/worktrees/feat")).unwrap();
        fs::create_dir_all(&linked_wt).unwrap();
        fs::write(main_wt.join(".git/worktrees/feat/commondir"), "../..\n").unwrap();
        fs::write(
            linked_wt.join(".git"),
            format!(
                "gitdir: {}\n",
                main_wt.join(".git/worktrees/feat").display()
            ),
        )
        .unwrap();

        // Without origin: both worktrees share git-common-dir repo_id, with distinct worktree_hash.
        let l1 = WorktreeLayout::discover(&main_wt).unwrap();
        let l2 = WorktreeLayout::discover(&linked_wt).unwrap();
        assert_eq!(l1.repo_id, l2.repo_id);
        assert_ne!(l1.worktree_hash, l2.worktree_hash);
        assert_ne!(l1.repo_slug, l2.repo_slug);

        // With origin: both share the origin-derived repo_id (matching a separate clone).
        fs::write(
            main_wt.join(".git/config"),
            "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:Org/SharedApp.git\n",
        )
        .unwrap();
        let l1_origin = WorktreeLayout::discover(&main_wt).unwrap();
        let l2_origin = WorktreeLayout::discover(&linked_wt).unwrap();
        assert_eq!(l1_origin.repo_id, l2_origin.repo_id);
        assert!(l1_origin.repo_id.starts_with("sharedapp-"));
        assert_ne!(l1_origin.repo_id, l1.repo_id);

        // Non-git directory degrades to worktree_hash.
        let plain = base.join("plain-dir");
        fs::create_dir_all(&plain).unwrap();
        let lp = WorktreeLayout::discover(&plain).unwrap();
        assert_eq!(lp.repo_id, format!("plain-dir-{}", &lp.worktree_hash[..12]));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn configured_sync_filter_honors_negation_inside_builtin_remote_only_dir() {
        let base = temp_dir("filter-neg");
        fs::create_dir_all(base.join("node_modules/local-pkg")).unwrap();
        fs::create_dir_all(base.join("node_modules/other-pkg")).unwrap();
        fs::write(base.join("node_modules/local-pkg/index.js"), b"local").unwrap();
        fs::write(base.join("node_modules/other-pkg/index.js"), b"other").unwrap();
        fs::write(base.join("src.rs"), b"fn main(){}").unwrap();

        let engine =
            SyncEngine::from_remote_only(vec!["!node_modules/local-pkg/**".to_string()]).unwrap();
        let manifest = engine.scan(&base).unwrap();
        let paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["node_modules/local-pkg/index.js", "src.rs"]);

        let _ = fs::remove_dir_all(&base);
    }
}
