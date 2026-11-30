use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use ignore::WalkBuilder;
use offrig_protocol::{
    BlobFileHeader, RemoteOnlyRules, SyncBlobStart, SyncCompression, SyncEntry, SyncEntryKind,
    SyncPlanRequest, SyncPlanResponse, WorkerSession, compute_manifest_digest, normalize_file_mode,
    validate_relative_path, validate_relative_symlink_target,
};
use serde::Serialize;

use crate::error::OffrigError;

const HASH_BUF_BYTES: usize = 64 * 1024;
const ZSTD_LEVEL: i32 = 3;
const REPO_ORIGIN_DOMAIN_PREFIX: &[u8] = b"offrig-repo-v1\0origin\0";
const REPO_COMMON_DIR_DOMAIN_PREFIX: &[u8] = b"offrig-repo-v1\0git-common-dir\0";

/// Resolved local **Worktree** identity, shared repository identity (`ADR-0009`),
/// and relative `cwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    let dot_git = worktree_root.join(".git");
    let meta = fs::metadata(&dot_git).ok()?;
    let git_dir = if meta.is_dir() {
        fs::canonicalize(&dot_git).ok()?
    } else if meta.is_file() {
        let content = fs::read_to_string(&dot_git).ok()?;
        let line = content.lines().next()?.trim();
        let raw_dir = line.strip_prefix("gitdir:")?.trim();
        if raw_dir.is_empty() {
            return None;
        }
        let path = PathBuf::from(raw_dir);
        let resolved = if path.is_absolute() {
            path
        } else {
            worktree_root.join(path)
        };
        fs::canonicalize(&resolved).ok()?
    } else {
        return None;
    };

    let commondir_file = git_dir.join("commondir");
    if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let resolved = if p.is_absolute() { p } else { git_dir.join(p) };
            if let Ok(canon) = fs::canonicalize(&resolved) {
                return Some(canon);
            }
        }
    }
    Some(git_dir)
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
            let cleaned = parse_git_config_value(val);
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

fn parse_git_config_value(raw: &str) -> String {
    let s = raw.trim();
    let mut out = String::with_capacity(s.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && (ch == '#' || ch == ';') {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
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

/// Filter seam controlling which paths are excluded during local **Worktree** walks
/// and which configured `sync.remote_only` rules are propagated to `offrigd`.
pub trait SyncFilter: Send + Sync {
    fn is_excluded(&self, rel_path: &str, is_dir: bool) -> bool;

    fn should_prune_dir(&self, rel_path: &str) -> bool {
        self.is_excluded(rel_path, true)
    }

    fn remote_only_patterns(&self) -> &[String] {
        &[]
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultM1SyncFilter;

impl SyncFilter for DefaultM1SyncFilter {
    fn is_excluded(&self, rel_path: &str, _is_dir: bool) -> bool {
        if rel_path == ".git" || rel_path.starts_with(".git/") {
            return true;
        }
        RemoteOnlyRules::is_builtin_remote_only(rel_path)
    }
}

/// Configured **Worktree** sync filter combining `.git/` exclusion, built-in
/// **Remote-only paths**, and layered `sync.remote_only` patterns.
#[derive(Debug, Clone)]
pub struct ConfiguredSyncFilter {
    patterns: Vec<String>,
    rules: RemoteOnlyRules,
}

impl ConfiguredSyncFilter {
    pub fn new(patterns: Vec<String>) -> Result<Self, OffrigError> {
        let rules = RemoteOnlyRules::new(&patterns)
            .map_err(|msg| OffrigError::Config(format!("invalid sync.remote_only rule: {msg}")))?;
        Ok(Self { patterns, rules })
    }
}

impl SyncFilter for ConfiguredSyncFilter {
    fn is_excluded(&self, rel_path: &str, is_dir: bool) -> bool {
        if rel_path == ".git" || rel_path.starts_with(".git/") {
            return true;
        }
        if is_dir {
            self.rules.is_remote_only_dir(rel_path)
        } else {
            self.rules.is_remote_only(rel_path)
        }
    }

    fn should_prune_dir(&self, rel_path: &str) -> bool {
        if rel_path == ".git" || rel_path.starts_with(".git/") {
            return true;
        }
        self.rules.should_prune_dir(rel_path)
    }

    fn remote_only_patterns(&self) -> &[String] {
        &self.patterns
    }
}

/// Telemetry stats returned for every delta push phase.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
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

/// Stateless one-shot delta push engine (`ignore` + BLAKE3 + `zstd`).
pub struct SyncEngine {
    filter: Arc<dyn SyncFilter>,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self {
            filter: Arc::new(DefaultM1SyncFilter),
        }
    }
}

impl SyncEngine {
    pub fn with_filter(filter: Arc<dyn SyncFilter>) -> Self {
        Self { filter }
    }

    pub fn from_remote_only(patterns: Vec<String>) -> Result<Self, OffrigError> {
        Ok(Self::with_filter(Arc::new(ConfiguredSyncFilter::new(
            patterns,
        )?)))
    }

    /// Walk `worktree_root` honoring `.gitignore` / `.git/info/exclude` / global gitignore
    /// (with `.hidden(false)` so dotfiles like `.github/` are synced), pruning `.git/` and
    /// `SyncFilter` exclusions, normalizing file modes, and computing `manifest_digest`.
    pub fn scan(&self, worktree_root: &Path) -> Result<LocalManifest, OffrigError> {
        let root = worktree_root.to_path_buf();
        let filter = Arc::clone(&self.filter);

        let mut builder = WalkBuilder::new(&root);
        builder
            .hidden(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .parents(true)
            .follow_links(false);

        let root_for_filter = root.clone();
        builder.filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let Ok(rel) = entry.path().strip_prefix(&root_for_filter) else {
                return false;
            };
            let rel_posix = path_to_posix(rel);
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            if is_dir {
                !filter.should_prune_dir(&rel_posix)
            } else {
                !filter.is_excluded(&rel_posix, false)
            }
        });

        let mut entries = Vec::new();
        let mut skipped_symlinks = Vec::new();

        for result in builder.build() {
            let dent = result.map_err(|err| OffrigError::Sync(err.to_string()))?;
            if dent.depth() == 0 {
                continue;
            }
            let path = dent.path();
            let rel = path
                .strip_prefix(&root)
                .map_err(|err| OffrigError::Sync(err.to_string()))?;
            let rel_posix = path_to_posix(rel);

            let meta = fs::symlink_metadata(path)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                continue;
            }

            if self.filter.is_excluded(&rel_posix, false) {
                continue;
            }

            if validate_relative_path(&rel_posix).is_err() {
                continue;
            }

            if ft.is_symlink() {
                let raw_target = fs::read_link(path)?;
                let Some(target_str) = raw_target.to_str() else {
                    skipped_symlinks.push(format!("{rel_posix} (non-UTF-8 symlink target)"));
                    continue;
                };
                if validate_relative_symlink_target(&rel_posix, target_str).is_err() {
                    skipped_symlinks.push(format!("{rel_posix} -> {target_str}"));
                    continue;
                }
                entries.push(SyncEntry {
                    path: rel_posix,
                    kind: SyncEntryKind::Symlink {
                        target: target_str.to_string(),
                    },
                });
            } else if ft.is_file() {
                let mode = normalize_file_mode(meta.permissions().mode());
                let (size, blake3) = hash_file(path)?;
                entries.push(SyncEntry {
                    path: rel_posix,
                    kind: SyncEntryKind::File { mode, size, blake3 },
                });
            }
        }

        entries.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let digest = compute_manifest_digest(&entries);
        Ok(LocalManifest {
            digest,
            entries,
            skipped_symlinks,
        })
    }

    /// Push local **Worktree** deltas onto `session`, returning sync telemetry stats
    /// plus any skipped-symlink warning lines for the caller to report if desired.
    pub async fn push(
        &self,
        session: &WorkerSession,
        worktree_root: &Path,
    ) -> Result<(SyncStats, Vec<String>), OffrigError> {
        let started = Instant::now();
        let root = worktree_root.to_path_buf();
        let filter = Arc::clone(&self.filter);
        let remote_only = self.filter.remote_only_patterns().to_vec();
        let manifest =
            tokio::task::spawn_blocking(move || SyncEngine::with_filter(filter).scan(&root))
                .await
                .map_err(|err| OffrigError::Sync(format!("local scan task failed: {err}")))??;

        let files_checked = manifest.entries.len() as u64;
        let skipped = manifest.skipped_symlinks;

        // 1-RTT unchanged fast-path when Worker advertised the same manifest digest.
        if session.server_hello().manifest_digest == Some(manifest.digest) {
            match session
                .sync_plan(SyncPlanRequest::CheckDigest {
                    manifest_digest: manifest.digest,
                    remote_only: remote_only.clone(),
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
            )),
            SyncPlanResponse::NeedBlobs { sync_id, paths } => {
                let entry_map: BTreeMap<String, SyncEntryKind> = manifest
                    .entries
                    .into_iter()
                    .map(|e| (e.path, e.kind))
                    .collect();

                let worktree_owned = worktree_root.to_path_buf();
                let mut blob_writer = session
                    .open_sync_blob(SyncBlobStart {
                        sync_id,
                        compression: SyncCompression::Zstd,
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

struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>) -> Self {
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

fn hash_file(path: &Path) -> io::Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut total = 0u64;
    let mut buf = [0u8; HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, *hasher.finalize().as_bytes()))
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
