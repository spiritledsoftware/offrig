//! Synthesized read-only `.git/` view for normal repositories and linked worktrees (`ADR-0004`).
//!
//! Reads host `.git` metadata and objects, strips credentials and host-path hooks/filters
//! from `.git/config` via a strict allowlist, downgrades `core.repositoryformatversion` per
//! Git's `repository-version.adoc`, caches immutable object BLAKE3 digests, and pushes via
//! isolated `SyncScope::Git`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use offrig_protocol::{
    BlobFileHeader, SyncBlobDirection, SyncBlobStart, SyncCompression, SyncEntry, SyncEntryKind,
    SyncPlanRequest, SyncPlanResponse, SyncScope, WorkerSession, compute_manifest_digest,
    validate_git_relative_path,
};
use serde::{Deserialize, Serialize};

use crate::config::SyncGitMode;
use crate::error::OffrigError;

const GIT_CACHE_MAGIC: [u8; 8] = *b"OFFGIT\x00\x01";
const HASH_BUF_BYTES: usize = 64 * 1024;
const ZSTD_LEVEL: i32 = 3;

/// Discovered host `.git` directories for a normal repo or linked git worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDirs {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_linked_worktree: bool,
}

/// Discover host `git_dir` and `common_dir` for `worktree_root` without spawning `git`.
pub fn discover_git_dirs(worktree_root: &Path) -> Option<GitDirs> {
    let dot_git = worktree_root.join(".git");
    let meta = fs::metadata(&dot_git).ok()?;
    let (git_dir, is_linked_worktree) = if meta.is_dir() {
        (fs::canonicalize(&dot_git).ok()?, false)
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
        (fs::canonicalize(&resolved).ok()?, true)
    } else {
        return None;
    };

    let commondir_file = git_dir.join("commondir");
    let common_dir = if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let resolved = if p.is_absolute() { p } else { git_dir.join(p) };
            fs::canonicalize(&resolved).unwrap_or_else(|_| git_dir.clone())
        } else {
            git_dir.clone()
        }
    } else {
        git_dir.clone()
    };

    Some(GitDirs {
        git_dir,
        common_dir,
        is_linked_worktree,
    })
}

/// Result of sanitizing a host `.git/config` through the strict allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitConfigSanitizeResult {
    Sanitized(String),
    Skip { reason: String },
}

/// Strict allowlist sanitizer for `.git/config`.
///
/// Emits only safe `[core]`, `[remote "<name>"]` (with credentials stripped and local/file
/// remotes dropped), `[branch "<name>"]`, `[user]` (`name`/`email` only), and `[extensions]`
/// (`objectFormat = sha256` only). Per Git's `repository-version.adoc`, sets
/// `core.repositoryformatversion = 1` iff any `[extensions]` key remains, else downgrades to `0`;
/// returns `Skip` on `version >= 2`, `extensions.refStorage = reftable`, or unknown v1 extensions.
pub fn sanitize_git_config(raw: &str) -> GitConfigSanitizeResult {
    let mut repo_format_version: u32 = 0;
    let mut core_entries: Vec<(String, String)> = Vec::new();
    let mut remotes: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut branches: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut user_entries: Vec<(String, String)> = Vec::new();
    let mut kept_extensions: Vec<(String, String)> = Vec::new();
    let mut unknown_extensions: Vec<String> = Vec::new();
    let mut ref_storage: Option<String> = None;

    #[derive(Clone)]
    enum Section {
        Ignored,
        Core,
        Extensions,
        User,
        Remote(String),
        Branch(String),
    }

    let mut current = Section::Ignored;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[')
            && let Some(end) = line.find(']')
        {
            let header = line[1..end].trim();
            current = match parse_section_header(header) {
                Some(("core", None)) => Section::Core,
                Some(("extensions", None)) => Section::Extensions,
                Some(("user", None)) => Section::User,
                Some(("remote", Some(name))) => Section::Remote(name),
                Some(("branch", Some(name))) => Section::Branch(name),
                _ => Section::Ignored,
            };
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key_lower = raw_key.trim().to_ascii_lowercase();
        let val = parse_config_value(raw_val);

        match &current {
            Section::Ignored => {}
            Section::Core => match key_lower.as_str() {
                "repositoryformatversion" => {
                    if let Ok(v) = val.parse::<u32>() {
                        repo_format_version = v;
                    }
                }
                "filemode" | "logallrefupdates" | "symlinks" | "ignorecase"
                | "precomposeunicode" | "autocrlf" | "eol" | "safecrlf" | "quotepath"
                | "sparsecheckout" | "sparsecheckoutcone" => {
                    upsert_kv(&mut core_entries, key_lower, val);
                }
                // Always force `bare = false` in synthesized worktree `.git/config`.
                // Drop host-path/exec keys (`hooksPath`, `fsmonitor`, `sshCommand`, `worktree`, etc.).
                _ => {}
            },
            Section::Extensions => match key_lower.as_str() {
                "worktreeconfig" | "relativeworktrees" => {
                    // Stripped because synthesized `.git/` is a standalone self-contained tree.
                }
                "objectformat" => {
                    let lower_val = val.to_ascii_lowercase();
                    if lower_val == "sha256" {
                        upsert_kv(&mut kept_extensions, "objectFormat".to_string(), lower_val);
                    } else if lower_val != "sha1" {
                        unknown_extensions.push(format!("objectFormat={val}"));
                    }
                }
                "refstorage" => {
                    ref_storage = Some(val.to_ascii_lowercase());
                }
                other => {
                    unknown_extensions.push(other.to_string());
                }
            },
            Section::User => match key_lower.as_str() {
                "name" | "email" => {
                    upsert_kv(&mut user_entries, key_lower, val);
                }
                _ => {}
            },
            Section::Remote(name) => match key_lower.as_str() {
                "url" | "pushurl" => {
                    if let Some(clean_url) = sanitize_remote_url(&val) {
                        let list = remotes.entry(name.clone()).or_default();
                        upsert_kv(list, key_lower, clean_url);
                    }
                }
                "fetch" | "tagopt" => {
                    let list = remotes.entry(name.clone()).or_default();
                    list.push((key_lower, val));
                }
                _ => {}
            },
            Section::Branch(name) => match key_lower.as_str() {
                "remote" | "merge" | "rebase" => {
                    let list = branches.entry(name.clone()).or_default();
                    upsert_kv(list, key_lower, val);
                }
                _ => {}
            },
        }
    }

    if repo_format_version >= 2 {
        return GitConfigSanitizeResult::Skip {
            reason: format!(
                "unsupported `core.repositoryformatversion = {repo_format_version}` (>= 2)"
            ),
        };
    }

    if let Some(storage) = &ref_storage
        && storage != "files"
    {
        return GitConfigSanitizeResult::Skip {
            reason: format!(
                "unsupported git extension `extensions.refStorage = {storage}` \
                 (only `files` ref storage is supported for read-only `.git/` synthesis)"
            ),
        };
    }

    if repo_format_version == 1 && !unknown_extensions.is_empty() {
        return GitConfigSanitizeResult::Skip {
            reason: format!(
                "unsupported git v1 extension(s): {}",
                unknown_extensions.join(", ")
            ),
        };
    }

    let emitted_version = if kept_extensions.is_empty() { 0 } else { 1 };
    let mut out = String::new();
    out.push_str("[core]\n");
    out.push_str(&format!("\trepositoryformatversion = {emitted_version}\n"));
    out.push_str("\tbare = false\n");
    for (k, v) in &core_entries {
        out.push_str(&format!("\t{k} = {v}\n"));
    }

    if !kept_extensions.is_empty() {
        out.push_str("[extensions]\n");
        for (k, v) in &kept_extensions {
            out.push_str(&format!("\t{k} = {v}\n"));
        }
    }

    if !user_entries.is_empty() {
        out.push_str("[user]\n");
        for (k, v) in &user_entries {
            out.push_str(&format!("\t{k} = {v}\n"));
        }
    }

    for (name, kvs) in &remotes {
        if kvs.is_empty() {
            continue;
        }
        out.push_str(&format!("[remote \"{}\"]\n", escape_subsection(name)));
        for (k, v) in kvs {
            out.push_str(&format!("\t{k} = {v}\n"));
        }
    }

    for (name, kvs) in &branches {
        if kvs.is_empty() {
            continue;
        }
        out.push_str(&format!("[branch \"{}\"]\n", escape_subsection(name)));
        for (k, v) in kvs {
            out.push_str(&format!("\t{k} = {v}\n"));
        }
    }

    GitConfigSanitizeResult::Sanitized(out)
}

fn upsert_kv(list: &mut Vec<(String, String)>, key: String, val: String) {
    if let Some(existing) = list.iter_mut().find(|(k, _)| k == &key) {
        existing.1 = val;
    } else {
        list.push((key, val));
    }
}

fn escape_subsection(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_section_header(header: &str) -> Option<(&str, Option<String>)> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut split = trimmed.splitn(2, char::is_whitespace);
    let section = split.next()?.trim();
    let subsection = split.next().map(|raw| {
        let s = raw.trim();
        let inner = s
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .unwrap_or(s);
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        out
    });

    // Return canonical lowercase static section name for allowlisted sections.
    let canonical = if section.eq_ignore_ascii_case("core") {
        "core"
    } else if section.eq_ignore_ascii_case("extensions") {
        "extensions"
    } else if section.eq_ignore_ascii_case("user") {
        "user"
    } else if section.eq_ignore_ascii_case("remote") {
        "remote"
    } else if section.eq_ignore_ascii_case("branch") {
        "branch"
    } else {
        return None;
    };
    Some((canonical, subsection))
}

pub(crate) fn parse_config_value(raw: &str) -> String {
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

/// Sanitize a git remote URL:
/// - Allowlists only `http://`, `https://`, `ssh://`, `git+ssh://`, `ssh+git://`, `git://`,
///   and SCP-like `[user@]host:path`.
/// - Drops `file://`, local filesystem paths, Git remote-helper syntax (`<helper>::<arg>` or
///   unknown `<scheme>://`), control characters, SSH percent-encoding in authority, and
///   leading-`-` SSH option-injection hosts/users/paths.
/// - Strips `userinfo@` completely on `http://`, `https://`, and `git://`.
/// - Strips `:password` while keeping `username@` on `ssh://`, `git+ssh://`, and `ssh+git://`.
pub fn sanitize_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }

    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = trimmed[..scheme_pos].to_ascii_lowercase();
        let is_ssh_scheme = matches!(scheme.as_str(), "ssh" | "git+ssh" | "ssh+git");
        let is_http_scheme = matches!(scheme.as_str(), "http" | "https");
        if !is_ssh_scheme && !is_http_scheme && scheme.as_str() != "git" {
            return None;
        }
        let rest = &trimmed[scheme_pos + 3..];
        // Only http/https terminate authority on `?` and `#` (RFC 3986 / curl);
        // Git's `connect.c` (`parse_connect_url`) splits authority strictly on `/`
        // for `ssh://`, `git+ssh://`, `ssh+git://`, and `git://`.
        let authority_end = if is_http_scheme {
            rest.find(['/', '?', '#'])
        } else {
            rest.find('/')
        };
        let (authority, path_suffix) = match authority_end {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let (user_opt, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => {
                if is_ssh_scheme {
                    (sanitize_ssh_userinfo(userinfo)?, hostport)
                } else {
                    // Strip all embedded `userinfo@` credentials for http/https/git.
                    (None, hostport)
                }
            }
            None => (None, authority),
        };
        if !is_safe_url_hostport(hostport, is_ssh_scheme) {
            return None;
        }
        let sanitized_authority = match user_opt {
            Some(user) => format!("{user}@{hostport}"),
            None => hostport.to_string(),
        };
        return Some(format!("{scheme}://{sanitized_authority}{path_suffix}"));
    }

    // SCP-like syntax: `[user@]host:path` (colon before any slash, never `<helper>::<arg>`).
    let (user_opt, host, path) = parse_scp_remote(trimmed)?;
    let sanitized_prefix = match user_opt {
        Some(user) => format!("{user}@{host}"),
        None => host.to_string(),
    };
    Some(format!("{sanitized_prefix}:{path}"))
}

fn sanitize_ssh_userinfo(userinfo: &str) -> Option<Option<&str>> {
    // Reject `%` (Git percent-decodes SSH authority) and `@` (prevents multi-`@` parser
    // confusion) anywhere in `userinfo` before stripping `:password`.
    if userinfo.contains('%') || userinfo.contains('@') {
        return None;
    }
    let user = userinfo.split_once(':').map_or(userinfo, |(u, _)| u);
    if user.is_empty() {
        return Some(None);
    }
    if !is_safe_ssh_user(user) {
        return None;
    }
    Some(Some(user))
}

fn is_safe_url_hostport(hostport: &str, is_ssh_scheme: bool) -> bool {
    if hostport.is_empty() || (is_ssh_scheme && hostport.contains('%')) {
        return false;
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        if !is_valid_ipv6_literal(inner, !is_ssh_scheme) {
            return false;
        }
        return match after {
            "" => true,
            _ => after.strip_prefix(':').is_some_and(is_valid_port),
        };
    }

    let (host, port_opt) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.is_empty()
        || host.starts_with('-')
        || host.chars().any(|c| {
            c.is_whitespace()
                || c.is_ascii_control()
                || matches!(c, '/' | '\\' | ':' | '@' | '[' | ']' | '?' | '#')
        })
    {
        return false;
    }
    port_opt.is_none_or(is_valid_port)
}

fn is_valid_ipv6_literal(inner: &str, allow_zone: bool) -> bool {
    if allow_zone && let Some((addr, zone)) = inner.split_once('%') {
        return addr.parse::<std::net::Ipv6Addr>().is_ok()
            && !zone.is_empty()
            && zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    }
    inner.parse::<std::net::Ipv6Addr>().is_ok()
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_safe_ssh_user(user: &str) -> bool {
    !user.is_empty()
        && !user.starts_with('-')
        && !user.chars().any(|c| {
            c.is_whitespace()
                || c.is_ascii_control()
                || matches!(c, '/' | '\\' | '@' | '%' | '[' | ']' | '?' | '#')
        })
}

fn is_safe_scp_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('-')
        && !host.chars().any(|c| {
            c.is_whitespace()
                || c.is_ascii_control()
                || matches!(c, '/' | '\\' | ':' | '@' | '[' | ']' | '?' | '#' | '%')
        })
}

fn is_safe_scp_path(path: &str) -> bool {
    !path.is_empty() && !path.starts_with(':') && !path.starts_with('-') && !path.contains("@[")
}

fn parse_scp_remote(s: &str) -> Option<(Option<&str>, &str, &str)> {
    if s.starts_with('/')
        || s.starts_with('.')
        || s.contains('\\')
        || s.chars().any(char::is_whitespace)
    {
        return None;
    }

    let slash_pos = s.find('/').unwrap_or(s.len());
    let before_slash = &s[..slash_pos];
    if before_slash.starts_with(':') {
        return None;
    }

    // Bracketed IPv6 SCP-like form: `[user@][ipv6]:path`.
    // Only treat as bracketed IPv6 when `[` starts the host (at index 0 or immediately after
    // `user@` with no intervening `:`), avoiding host corruption on `host:foo@[::1]:bar`.
    let bracketed = if s.starts_with('[') {
        Some((None, s))
    } else if let Some(at_pos) = before_slash.find("@[") {
        let before_at = &s[..at_pos];
        if !before_at.contains(':') {
            Some((Some(before_at), &s[at_pos + 1..]))
        } else {
            None
        }
    } else {
        None
    };

    if let Some((userinfo, host_and_path)) = bracketed {
        let user_opt = match userinfo {
            Some(ui) => sanitize_ssh_userinfo(ui)?,
            None => None,
        };
        let close_bracket = host_and_path.find("]:")?;
        let host = &host_and_path[..=close_bracket];
        let inner = &host[1..host.len() - 1];
        if !is_valid_ipv6_literal(inner, false) {
            return None;
        }
        let path = &host_and_path[close_bracket + 2..];
        if !is_safe_scp_path(path) {
            return None;
        }
        return Some((user_opt, host, path));
    }

    // Unbracketed SCP-like form: `[user@]host:path`.
    let colon_pos = before_slash.find(':')?;
    let before_colon = &s[..colon_pos];
    let after_colon_before_slash = &before_slash[colon_pos + 1..];
    let path = &s[colon_pos + 1..];

    // Reject Git remote-helper syntax (`<helper>::<arg>`) and empty/leading-`-` paths.
    if !is_safe_scp_path(path) {
        return None;
    }

    let (user_opt, host) = if let Some((userinfo, host)) = before_colon.rsplit_once('@') {
        (sanitize_ssh_userinfo(userinfo)?, host)
    } else {
        // Without `user@` before the first `:`, an `@` before the first `/` (or `...@...:...`
        // across the path) indicates an ambiguous or credential-bearing form like
        // `git:ghp_secret@github.com/org/repo.git` or `github.com:foo@bar:baz`.
        if after_colon_before_slash.contains('@')
            || path
                .split_once('@')
                .is_some_and(|(_, after_at)| after_at.contains(':'))
        {
            return None;
        }
        (None, before_colon)
    };

    if !is_safe_scp_host(host) {
        return None;
    }

    Some((user_opt, host, path))
}

// ---------------------------------------------------------------------------
// Immutable git-object BLAKE3 hash cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedGitObj {
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ino: u64,
    blake3: [u8; 32],
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedGitCache {
    entries: HashMap<String, CachedGitObj>,
    #[serde(default)]
    warned_git_max_bytes: Option<u64>,
}

/// In-memory + disk-persisted BLAKE3 cache for immutable `.git/` files/objects.
#[derive(Debug, Default)]
pub struct GitObjectHashCache {
    entries: HashMap<String, CachedGitObj>,
    warned_git_max_bytes: Option<u64>,
    dirty: bool,
}

impl GitObjectHashCache {
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        if bytes.len() < 40 || bytes[..8] != GIT_CACHE_MAGIC {
            return Self::default();
        }
        let expected_hash = &bytes[8..40];
        let body = &bytes[40..];
        if blake3::hash(body).as_bytes() != expected_hash {
            return Self::default();
        }
        match rmp_serde::from_slice::<PersistedGitCache>(body) {
            Ok(parsed) => Self {
                entries: parsed.entries,
                warned_git_max_bytes: parsed.warned_git_max_bytes,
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
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        let persisted = PersistedGitCache {
            entries: self.entries.clone(),
            warned_git_max_bytes: self.warned_git_max_bytes,
        };
        let Ok(body) = rmp_serde::to_vec_named(&persisted) else {
            return;
        };
        let hash = blake3::hash(&body);
        let mut raw = Vec::with_capacity(40 + body.len());
        raw.extend_from_slice(&GIT_CACHE_MAGIC);
        raw.extend_from_slice(hash.as_bytes());
        raw.extend_from_slice(&body);

        let tmp = parent.join(format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("git.bin"),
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
            self.dirty = false;
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn set_warned_git_max_bytes(&mut self, warned: Option<u64>) {
        if self.warned_git_max_bytes != warned {
            self.warned_git_max_bytes = warned;
            self.dirty = true;
        }
    }

    fn hash_cached(&mut self, rel_path: &str, full: &Path) -> Result<(u64, [u8; 32]), OffrigError> {
        let meta = fs::metadata(full)?;
        let size = meta.len();
        let mtime_sec = meta.mtime();
        let mtime_nsec = meta.mtime_nsec();
        let ino = meta.ino();
        if let Some(hit) = self.entries.get(rel_path)
            && hit.size == size
            && hit.mtime_sec == mtime_sec
            && hit.mtime_nsec == mtime_nsec
            && hit.ino == ino
        {
            return Ok((size, hit.blake3));
        }

        let mut file = File::open(full)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; HASH_BUF_BYTES];
        let mut actual_size = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            actual_size += n as u64;
        }
        let digest = *hasher.finalize().as_bytes();
        self.entries.insert(
            rel_path.to_string(),
            CachedGitObj {
                size: actual_size,
                mtime_sec,
                mtime_nsec,
                ino,
                blake3: digest,
            },
        );
        self.dirty = true;
        Ok((actual_size, digest))
    }
}

// ---------------------------------------------------------------------------
// Synthesized `.git/` manifest builder & pusher
// ---------------------------------------------------------------------------

/// Planned `.git/` view action for a **Run**.
#[derive(Debug)]
pub enum GitViewPlan {
    Off,
    Skip {
        warnings: Vec<String>,
    },
    Ready {
        entries: Vec<SyncEntry>,
        digest: [u8; 32],
        in_memory_blobs: BTreeMap<String, Vec<u8>>,
        file_sources: BTreeMap<String, PathBuf>,
        clean_untracked_git_objects: bool,
        warnings: Vec<String>,
    },
}

/// Synthesize a self-contained read-only `.git/` manifest for `worktree_root`.
pub fn synthesize_git_view(
    worktree_root: &Path,
    mode: SyncGitMode,
    git_max_bytes: u64,
    cache: &mut GitObjectHashCache,
) -> Result<GitViewPlan, OffrigError> {
    if mode == SyncGitMode::Off {
        cache.set_warned_git_max_bytes(None);
        return Ok(GitViewPlan::Off);
    }

    let Some(dirs) = discover_git_dirs(worktree_root) else {
        cache.set_warned_git_max_bytes(None);
        return Ok(GitViewPlan::Skip {
            warnings: Vec::new(),
        });
    };

    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let mut in_memory_blobs = BTreeMap::new();
    let mut file_sources = BTreeMap::new();

    // Sanitize `.git/config` first so unsupported repository format versions abort early.
    let config_path = dirs.common_dir.join("config");
    let raw_config = match fs::read_to_string(&config_path) {
        Ok(c) => c,
        Err(_) => {
            cache.set_warned_git_max_bytes(None);
            return Ok(GitViewPlan::Skip { warnings });
        }
    };
    let sanitized_config = match sanitize_git_config(&raw_config) {
        GitConfigSanitizeResult::Sanitized(s) => s,
        GitConfigSanitizeResult::Skip { reason } => {
            cache.set_warned_git_max_bytes(None);
            warnings.push(format!("skipping read-only `.git/` synthesis: {reason}"));
            return Ok(GitViewPlan::Skip { warnings });
        }
    };
    let cfg_bytes = sanitized_config.into_bytes();
    let cfg_hash = *blake3::hash(&cfg_bytes).as_bytes();
    entries.push(SyncEntry {
        path: ".git/config".to_string(),
        kind: SyncEntryKind::File {
            mode: 0o644,
            size: cfg_bytes.len() as u64,
            blake3: cfg_hash,
        },
    });
    in_memory_blobs.insert(".git/config".to_string(), cfg_bytes);

    // Worktree-specific metadata from `git_dir` (omitting `gitdir`, `commondir`, `config.worktree`).
    for name in ["HEAD", "index", "MERGE_HEAD"] {
        let abs = dirs.git_dir.join(name);
        add_git_file(
            &abs,
            &format!(".git/{name}"),
            &mut entries,
            &mut file_sources,
            cache,
        )?;
    }

    // Shared repository metadata from `common_dir`.
    for rel_sub in ["packed-refs", "shallow", "info/exclude"] {
        let abs = dirs.common_dir.join(rel_sub);
        add_git_file(
            &abs,
            &format!(".git/{rel_sub}"),
            &mut entries,
            &mut file_sources,
            cache,
        )?;
    }

    // Shared refs (`refs/heads/**`, `refs/tags/**`, `refs/remotes/**`).
    for ref_ns in ["heads", "tags", "remotes"] {
        let ref_root = dirs.common_dir.join("refs").join(ref_ns);
        if ref_root.is_dir() {
            walk_git_subdir(
                &ref_root,
                &format!(".git/refs/{ref_ns}"),
                &mut entries,
                &mut file_sources,
                cache,
            )?;
        }
    }

    // Objects (`objects/[0-9a-f][0-9a-f]/*`, `objects/pack/*`, `objects/info/{packs,commit-graph*}`).
    let objects_root = dirs.common_dir.join("objects");
    let mut clean_untracked_git_objects = false;
    if objects_root.is_dir() {
        let object_files = collect_git_object_files(&objects_root);
        let include_objects = match mode {
            SyncGitMode::Full => {
                cache.set_warned_git_max_bytes(None);
                true
            }
            SyncGitMode::Auto => {
                let mut total = 0u64;
                let mut exceeded = false;
                for (_, abs, len) in &object_files {
                    total = total.saturating_add(*len);
                    if total > git_max_bytes {
                        let _ = abs;
                        exceeded = true;
                        break;
                    }
                }
                if exceeded {
                    if cache.warned_git_max_bytes != Some(git_max_bytes) {
                        warnings.push(format!(
                            "`.git/objects` exceeds `sync.git_max_bytes` ({git_max_bytes} bytes); \
                             syncing metadata-only `.git/` view (raise `sync.git_max_bytes` or set \
                             `sync.git = \"full\"` in `offrig.toml`, `offrig.local.toml`, or \
                             `[defaults.sync]` in `~/.config/offrig/config.toml`)"
                        ));
                        cache.set_warned_git_max_bytes(Some(git_max_bytes));
                    }
                    clean_untracked_git_objects = true;
                    false
                } else {
                    cache.set_warned_git_max_bytes(None);
                    true
                }
            }
            SyncGitMode::Off => {
                cache.set_warned_git_max_bytes(None);
                false
            }
        };

        if include_objects {
            for (rel_path, abs, _) in object_files {
                if validate_git_relative_path(&rel_path).is_err() {
                    continue;
                }
                let (size, blake3) = cache.hash_cached(&rel_path, &abs)?;
                entries.push(SyncEntry {
                    path: rel_path.clone(),
                    kind: SyncEntryKind::File {
                        mode: 0o644,
                        size,
                        blake3,
                    },
                });
                file_sources.insert(rel_path, abs);
            }
        }
    } else {
        cache.set_warned_git_max_bytes(None);
    }

    entries.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let digest = compute_manifest_digest(&entries);

    Ok(GitViewPlan::Ready {
        entries,
        digest,
        in_memory_blobs,
        file_sources,
        clean_untracked_git_objects,
        warnings,
    })
}

fn add_git_file(
    abs: &Path,
    rel_path: &str,
    entries: &mut Vec<SyncEntry>,
    file_sources: &mut BTreeMap<String, PathBuf>,
    cache: &mut GitObjectHashCache,
) -> Result<(), OffrigError> {
    if validate_git_relative_path(rel_path).is_err() {
        return Ok(());
    }
    let Ok(meta) = fs::symlink_metadata(abs) else {
        return Ok(());
    };
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let (size, blake3) = cache.hash_cached(rel_path, abs)?;
    entries.push(SyncEntry {
        path: rel_path.to_string(),
        kind: SyncEntryKind::File {
            mode: 0o644,
            size,
            blake3,
        },
    });
    file_sources.insert(rel_path.to_string(), abs.to_path_buf());
    Ok(())
}

fn walk_git_subdir(
    dir_abs: &Path,
    rel_prefix: &str,
    entries: &mut Vec<SyncEntry>,
    file_sources: &mut BTreeMap<String, PathBuf>,
    cache: &mut GitObjectHashCache,
) -> Result<(), OffrigError> {
    let mut stack = vec![(dir_abs.to_path_buf(), rel_prefix.to_string())];
    while let Some((cur_abs, cur_rel)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur_abs) else {
            continue;
        };
        for item in rd.flatten() {
            let name_os = item.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let abs = item.path();
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            let rel = format!("{cur_rel}/{name}");
            if meta.file_type().is_dir() {
                stack.push((abs, rel));
            } else if meta.file_type().is_file() {
                add_git_file(&abs, &rel, entries, file_sources, cache)?;
            }
        }
    }
    Ok(())
}

fn collect_git_object_files(objects_root: &Path) -> Vec<(String, PathBuf, u64)> {
    let mut files = Vec::new();
    let Ok(rd) = fs::read_dir(objects_root) else {
        return files;
    };
    for entry in rd.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        if name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            if let Ok(sub_rd) = fs::read_dir(&path) {
                for obj in sub_rd.flatten() {
                    let Some(obj_name) = obj.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let obj_path = obj.path();
                    if let Ok(m) = fs::symlink_metadata(&obj_path)
                        && m.file_type().is_file()
                    {
                        files.push((format!(".git/objects/{name}/{obj_name}"), obj_path, m.len()));
                    }
                }
            }
        } else if name == "pack" {
            if let Ok(pack_rd) = fs::read_dir(&path) {
                for item in pack_rd.flatten() {
                    let Some(fname) = item.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    let keep = fname == "multi-pack-index"
                        || fname.ends_with(".pack")
                        || fname.ends_with(".idx")
                        || fname.ends_with(".rev")
                        || fname.ends_with(".bitmap")
                        || fname.ends_with(".midx");
                    if !keep {
                        continue;
                    }
                    let p = item.path();
                    if let Ok(m) = fs::symlink_metadata(&p)
                        && m.file_type().is_file()
                    {
                        files.push((format!(".git/objects/pack/{fname}"), p, m.len()));
                    }
                }
            }
        } else if name == "info"
            && let Ok(info_rd) = fs::read_dir(&path)
        {
            for item in info_rd.flatten() {
                let Some(fname) = item.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if fname == "packs" || fname.starts_with("commit-graph") {
                    let p = item.path();
                    if let Ok(m) = fs::symlink_metadata(&p)
                        && m.file_type().is_file()
                    {
                        files.push((format!(".git/objects/info/{fname}"), p, m.len()));
                    }
                }
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

/// Push a synthesized [`GitViewPlan`] onto `session` over isolated `SyncScope::Git`.
pub async fn push_git_view(
    session: &WorkerSession,
    plan: GitViewPlan,
    known_remote_git_digest: Option<[u8; 32]>,
) -> Result<(Option<[u8; 32]>, Vec<String>), OffrigError> {
    match plan {
        GitViewPlan::Off => {
            session.sync_plan(SyncPlanRequest::ClearGit).await?;
            Ok((None, Vec::new()))
        }
        GitViewPlan::Skip { warnings } => Ok((known_remote_git_digest, warnings)),
        GitViewPlan::Ready {
            entries,
            digest,
            in_memory_blobs,
            file_sources,
            clean_untracked_git_objects,
            warnings,
        } => {
            let remote_hint =
                known_remote_git_digest.or(session.server_hello().git_manifest_digest);
            if remote_hint == Some(digest) && !clean_untracked_git_objects {
                match session
                    .sync_plan(SyncPlanRequest::CheckDigest {
                        manifest_digest: digest,
                        remote_only: Vec::new(),
                        sync_include: Vec::new(),
                        scope: SyncScope::Git,
                    })
                    .await?
                {
                    SyncPlanResponse::UpToDate => return Ok((Some(digest), warnings)),
                    SyncPlanResponse::NeedFullManifest => {}
                    other => {
                        return Err(OffrigError::Sync(format!(
                            "unexpected SyncPlan response to Git CheckDigest: {other:?}"
                        )));
                    }
                }
            }

            let resp = session
                .sync_plan(SyncPlanRequest::FullManifest {
                    manifest_digest: digest,
                    entries: entries.clone(),
                    remote_only: Vec::new(),
                    sync_include: Vec::new(),
                    scope: SyncScope::Git,
                    clean_untracked_git_objects,
                })
                .await?;

            match resp {
                SyncPlanResponse::UpToDate | SyncPlanResponse::Applied { .. } => {
                    Ok((Some(digest), warnings))
                }
                SyncPlanResponse::NeedBlobs { sync_id, paths } => {
                    let entry_map: BTreeMap<String, SyncEntryKind> =
                        entries.into_iter().map(|e| (e.path, e.kind)).collect();
                    let mut writer = session
                        .open_sync_blob(SyncBlobStart {
                            sync_id,
                            compression: SyncCompression::Zstd,
                            scope: SyncScope::Git,
                            direction: SyncBlobDirection::Push,
                            pull_paths: Vec::new(),
                        })
                        .await?;

                    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(16);
                    let encode_task = tokio::task::spawn_blocking(move || {
                        encode_git_blobs_zstd(
                            &paths,
                            &entry_map,
                            &in_memory_blobs,
                            &file_sources,
                            tx,
                        )
                    });

                    while let Some(chunk_res) = rx.recv().await {
                        let chunk = chunk_res.map_err(OffrigError::Sync)?;
                        writer.write_all(&chunk).await?;
                    }
                    encode_task
                        .await
                        .map_err(|err| OffrigError::Sync(format!("git zstd task failed: {err}")))?
                        .map_err(OffrigError::Sync)?;

                    let _ack = writer.finish().await?;
                    Ok((Some(digest), warnings))
                }
                SyncPlanResponse::NeedFullManifest => Err(OffrigError::Sync(
                    "Worker returned NeedFullManifest in reply to Git FullManifest".to_string(),
                )),
            }
        }
    }
}

fn encode_git_blobs_zstd(
    paths: &[String],
    entries: &BTreeMap<String, SyncEntryKind>,
    in_memory_blobs: &BTreeMap<String, Vec<u8>>,
    file_sources: &BTreeMap<String, PathBuf>,
    tx: tokio::sync::mpsc::Sender<Result<Vec<u8>, String>>,
) -> Result<(), String> {
    let sink = crate::sync::ChannelWriter::new(tx);
    let mut encoder = zstd::stream::write::Encoder::new(sink, ZSTD_LEVEL)
        .map_err(|err| format!("failed creating git zstd encoder: {err}"))?;

    let mut buf = vec![0u8; HASH_BUF_BYTES];
    for path in paths {
        let Some(SyncEntryKind::File { mode, size, blake3 }) = entries.get(path) else {
            return Err(format!("planned git blob `{path}` missing from manifest"));
        };
        let header = BlobFileHeader {
            path: path.clone(),
            mode: *mode,
            uncompressed_len: *size,
            blake3: *blake3,
        };
        let header_bytes = rmp_serde::to_vec_named(&header)
            .map_err(|err| format!("failed encoding git BlobFileHeader: {err}"))?;
        let header_len = u32::try_from(header_bytes.len())
            .map_err(|_| format!("git BlobFileHeader for `{path}` too large"))?;
        encoder
            .write_all(&header_len.to_be_bytes())
            .and_then(|()| encoder.write_all(&header_bytes))
            .map_err(|err| err.to_string())?;

        if let Some(bytes) = in_memory_blobs.get(path) {
            encoder.write_all(bytes).map_err(|err| err.to_string())?;
        } else if let Some(abs) = file_sources.get(path) {
            let mut file = File::open(abs)
                .map_err(|err| format!("failed opening git file `{}`: {err}", abs.display()))?;
            let mut remaining = *size;
            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = file
                    .read(&mut buf[..to_read])
                    .map_err(|err| format!("failed reading `{}`: {err}", abs.display()))?;
                if n == 0 {
                    return Err(format!("git file `{path}` shrank while streaming"));
                }
                encoder
                    .write_all(&buf[..n])
                    .map_err(|err| err.to_string())?;
                remaining -= n as u64;
            }
        } else {
            return Err(format!("git file source missing for `{path}`"));
        }
    }

    encoder
        .write_all(&0u32.to_be_bytes())
        .map_err(|err| err.to_string())?;
    let mut sink = encoder.finish().map_err(|err| err.to_string())?;
    sink.flush().map_err(|err| err.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_git_config_strips_credentials_hooks_and_downgrades_version() {
        let raw = r#"
[core]
    repositoryformatversion = 1
    filemode = true
    bare = true
    hooksPath = /evil/hooks
    fsmonitor = /usr/local/bin/watchman
    sshCommand = ssh -i /Users/me/.ssh/id_ed25519
    worktree = /Users/me/src/repo
[extensions]
    worktreeConfig = true
    relativeWorktrees = true
[credential]
    helper = osxkeychain
[http "https://github.com"]
    extraheader = AUTHORIZATION: basic secret
[includeIf "gitdir:~/work/"]
    path = ~/.gitconfig-work
[filter "lfs"]
    clean = git-lfs clean -- %f
[user]
    name = Jane Doe
    email = jane@example.com
    signingKey = ABCDEF1234
[remote "origin"]
    url = https://ghp_secret_token@github.com/org/repo.git
    fetch = +refs/heads/*:refs/remotes/origin/*
[remote "sshbox"]
    url = ssh://git:supersecret@example.com:2222/team/repo.git
[remote "localbackup"]
    url = file:///Users/me/backups/repo.git
[remote "exthelper"]
    url = ext::sh -c id
[url "ext::sh -c id"]
    insteadOf = https://github.com/
[branch "main"]
    remote = origin
    merge = refs/heads/main
"#;
        let GitConfigSanitizeResult::Sanitized(out) = sanitize_git_config(raw) else {
            panic!("expected sanitized config");
        };
        assert!(out.contains("repositoryformatversion = 0"), "out={out}");
        assert!(out.contains("bare = false"), "out={out}");
        assert!(out.contains("filemode = true"), "out={out}");
        assert!(out.contains("https://github.com/org/repo.git"), "out={out}");
        assert!(
            out.contains("ssh://git@example.com:2222/team/repo.git"),
            "out={out}"
        );
        assert!(out.contains("name = Jane Doe"), "out={out}");
        assert!(out.contains("email = jane@example.com"), "out={out}");
        assert!(out.contains("[branch \"main\"]"), "out={out}");
        for forbidden in [
            "ghp_secret_token",
            "supersecret",
            "hooksPath",
            "fsmonitor",
            "sshCommand",
            "worktree",
            "credential",
            "extraheader",
            "includeIf",
            "filter",
            "signingKey",
            "file://",
            "localbackup",
            "ext::",
            "exthelper",
            "insteadOf",
            "[extensions]",
        ] {
            assert!(!out.contains(forbidden), "leaked `{forbidden}` in:\n{out}");
        }
    }

    #[test]
    fn sanitize_git_config_keeps_sha256_v1_and_skips_reftable_or_unknown_extensions() {
        let sha256_cfg = r#"
[core]
    repositoryformatversion = 1
[extensions]
    objectFormat = sha256
    worktreeConfig = true
"#;
        let GitConfigSanitizeResult::Sanitized(out) = sanitize_git_config(sha256_cfg) else {
            panic!("sha256 should sanitize");
        };
        assert!(out.contains("repositoryformatversion = 1"), "out={out}");
        assert!(out.contains("objectFormat = sha256"), "out={out}");

        let reftable_cfg = r#"
[core]
    repositoryformatversion = 1
[extensions]
    refStorage = reftable
"#;
        assert!(matches!(
            sanitize_git_config(reftable_cfg),
            GitConfigSanitizeResult::Skip { .. }
        ));

        let unknown_ext = r#"
[core]
    repositoryformatversion = 1
[extensions]
    preciousObjects = true
"#;
        assert!(matches!(
            sanitize_git_config(unknown_ext),
            GitConfigSanitizeResult::Skip { .. }
        ));

        let v2_cfg = "[core]\n\trepositoryformatversion = 2\n";
        assert!(matches!(
            sanitize_git_config(v2_cfg),
            GitConfigSanitizeResult::Skip { .. }
        ));
    }

    #[test]
    fn sanitize_remote_url_rejects_remote_helpers_and_option_injection() {
        for rejected in [
            "ext::sh -c id",
            "EXT::sh -c id",
            "fd::1",
            "ext::https://example.com/repo",
            "http::https://github.com/org/repo.git",
            "git@ext::sh -c id",
            "custom-helper::arg",
            "custom://example.com/org/repo.git",
            "-oProxyCommand=id:repo",
            "git@-oProxyCommand=id:repo",
            "-oProxyCommand=id@github.com:org/repo.git",
            "git@github.com:-oProxyCommand=id",
            "[::1]:-oProxyCommand=id",
            "ssh://-oProxyCommand=id/repo",
            "ssh://-oProxyCommand=id@github.com/repo",
            "ssh://[-oProxyCommand=id]/repo",
            "ssh://git@[-oProxyCommand=id]:22/repo",
            "ssh://git@github.com:-oProxyCommand=id/repo",
            "ssh://[::1]:-oProxyCommand=id/repo",
            "ssh://%2doProxyCommand=id/repo",
            "ssh://git@%2doProxyCommand=id/repo",
            "ssh://git%3asupersecret@github.com/org/repo.git",
            "ssh://git%20-oProxyCommand=id@github.com/repo",
            "ssh://git%0a@github.com/repo",
            "ssh://foo@-oProxyCommand=id@github.com/repo",
            "ssh://git@github.com:22?%0a/repo",
            "ssh://github.com?%20-oProxyCommand=id/repo",
            "ssh://a?foo:supersecret@github.com/org/repo.git",
            "ssh://a#foo:supersecret@github.com/org/repo.git",
            "git+ssh://a?foo:supersecret@github.com/org/repo.git",
            "ssh://a?@[-oProxyCommand=id]/repo",
            "ssh://[::1]?%0a/repo",
            "git@github.com:org/foo@[-x]:bar",
            "git@github.com:org/foo@[evil.com]:-oProxyCommand=id",
            "[::1]:org/foo@[evil.com]:-oProxyCommand=id",
            "foo@-oProxyCommand=id@github.com:org/repo.git",
            "git:ghp_secret@github.com/org/repo.git",
            "https:ghp_secret@github.com/org/repo.git",
            "git:sec/ret@github.com:org/repo.git",
            "git:secret@github.com:org/repo.git",
            "https://github.com/org/repo\n[core]",
            "https://:443/repo",
            "ssh://:22/repo",
            "https://[]/repo",
            "https://[::1/repo",
            "https://github.com\\evil/repo",
            "ext::foo@[::1]:org/repo.git",
            "[::1]::org/repo.git",
            "[:::]:repo",
            "file:///tmp/repo.git",
            "/local/path/repo.git",
        ] {
            assert_eq!(
                sanitize_remote_url(rejected),
                None,
                "expected `{rejected}` to be rejected"
            );
        }

        for (input, expected) in [
            ("git@github.com:org/repo.git", "git@github.com:org/repo.git"),
            ("github.com:org/repo.git", "github.com:org/repo.git"),
            ("git@github.com:foo@bar:baz", "git@github.com:foo@bar:baz"),
            (
                "git@github.com:org::sub/repo",
                "git@github.com:org::sub/repo",
            ),
            ("[::1]:org/repo.git", "[::1]:org/repo.git"),
            ("git@[::1]:org/repo.git", "git@[::1]:org/repo.git"),
            (
                "https://github.com/org/repo.git",
                "https://github.com/org/repo.git",
            ),
            (
                "https://github.com?email=alice@example.com",
                "https://github.com?email=alice@example.com",
            ),
            (
                "https://token@evil.com?x=@github.com/repo",
                "https://evil.com?x=@github.com/repo",
            ),
            (
                "https://token@github.com/org/repo.git",
                "https://github.com/org/repo.git",
            ),
            (
                "ssh://git@github.com/org/repo.git",
                "ssh://git@github.com/org/repo.git",
            ),
            (
                "git+ssh://git@github.com/org/repo.git",
                "git+ssh://git@github.com/org/repo.git",
            ),
            (
                "ssh+git://git@github.com/org/repo.git",
                "ssh+git://git@github.com/org/repo.git",
            ),
            (
                "git+ssh://git:supersecret@github.com:2222/org/repo.git",
                "git+ssh://git@github.com:2222/org/repo.git",
            ),
            (
                "git://github.com/org/repo.git",
                "git://github.com/org/repo.git",
            ),
            (
                "git://a?user:supersecret@github.com/org/repo.git",
                "git://github.com/org/repo.git",
            ),
        ] {
            assert_eq!(
                sanitize_remote_url(input).as_deref(),
                Some(expected),
                "unexpected sanitization for `{input}`"
            );
        }
    }

    fn temp_git_worktree(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "offrig-git-view-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let git = root.join(".git");
        fs::create_dir_all(git.join("objects").join("pack")).unwrap();
        fs::write(
            git.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git.join("objects").join("pack").join("big.pack"),
            vec![0u8; 32],
        )
        .unwrap();
        root
    }

    fn warnings_and_clean(plan: GitViewPlan) -> (Vec<String>, bool) {
        match plan {
            GitViewPlan::Ready {
                warnings,
                clean_untracked_git_objects,
                ..
            } => (warnings, clean_untracked_git_objects),
            other => panic!("expected Ready plan, got {other:?}"),
        }
    }

    #[test]
    fn git_max_bytes_warning_throttles_persists_and_resets() {
        let root = temp_git_worktree("throttle");
        let cache_path = root.join("git.bin");

        let mut cache = GitObjectHashCache::default();
        let (warnings, clean) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 8, &mut cache).unwrap(),
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("sync.git_max_bytes"));
        assert!(clean);
        assert_eq!(cache.warned_git_max_bytes, Some(8));
        assert!(cache.dirty);

        cache.save_if_dirty(&cache_path);
        let mut cache = GitObjectHashCache::load(&cache_path);
        assert_eq!(cache.warned_git_max_bytes, Some(8));
        assert!(!cache.dirty);

        let (warnings, clean) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 8, &mut cache).unwrap(),
        );
        assert!(warnings.is_empty());
        assert!(clean);
        assert!(!cache.dirty);

        // A new limit that is still exceeded warns once with the new value.
        let (warnings, clean) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 16, &mut cache).unwrap(),
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("(16 bytes)"));
        assert!(clean);
        assert_eq!(cache.warned_git_max_bytes, Some(16));

        // Dropping under the limit clears the persisted warning state.
        let (warnings, clean) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 1024, &mut cache).unwrap(),
        );
        assert!(warnings.is_empty());
        assert!(!clean);
        assert_eq!(cache.warned_git_max_bytes, None);
        assert!(cache.dirty);

        // Re-exceeding after a reset warns again.
        let (warnings, _) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 8, &mut cache).unwrap(),
        );
        assert_eq!(warnings.len(), 1);
        assert_eq!(cache.warned_git_max_bytes, Some(8));

        // Full and Off modes also reset the warning state.
        let (warnings, _) = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Full, 8, &mut cache).unwrap(),
        );
        assert!(warnings.is_empty());
        assert_eq!(cache.warned_git_max_bytes, None);

        let _ = warnings_and_clean(
            synthesize_git_view(&root, SyncGitMode::Auto, 8, &mut cache).unwrap(),
        );
        assert_eq!(cache.warned_git_max_bytes, Some(8));
        assert!(matches!(
            synthesize_git_view(&root, SyncGitMode::Off, 8, &mut cache).unwrap(),
            GitViewPlan::Off
        ));
        assert_eq!(cache.warned_git_max_bytes, None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn git_cache_load_is_backward_compatible_without_warned_field() {
        #[derive(Serialize)]
        struct OldPersistedGitCache {
            entries: HashMap<String, CachedGitObj>,
        }

        let root = temp_git_worktree("compat");
        let cache_path = root.join("git.bin");
        let old = OldPersistedGitCache {
            entries: HashMap::new(),
        };
        let body = rmp_serde::to_vec_named(&old).unwrap();
        let hash = blake3::hash(&body);
        let mut raw = Vec::with_capacity(40 + body.len());
        raw.extend_from_slice(&GIT_CACHE_MAGIC);
        raw.extend_from_slice(hash.as_bytes());
        raw.extend_from_slice(&body);
        fs::write(&cache_path, raw).unwrap();

        let cache = GitObjectHashCache::load(&cache_path);
        assert!(cache.entries.is_empty());
        assert_eq!(cache.warned_git_max_bytes, None);

        let _ = fs::remove_dir_all(&root);
    }
}
