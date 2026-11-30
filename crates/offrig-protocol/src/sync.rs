//! Wire types, canonical manifest hashing, and path jailing helpers for
//! stateless delta push (`0x01` `SyncPlan` + `0x02` `SyncBlob`).

use serde::{Deserialize, Serialize};

const MANIFEST_DOMAIN_PREFIX: &[u8] = b"offrig-manifest-v1\0";

/// Kind and metadata of one synced entry inside a **Worktree**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncEntryKind {
    File {
        mode: u32,
        size: u64,
        blake3: [u8; 32],
    },
    Symlink {
        target: String,
    },
}

/// One synced file or relative symlink in a **Worktree** manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEntry {
    pub path: String,
    #[serde(flatten)]
    pub kind: SyncEntryKind,
}

/// Normalize POSIX file modes across macOS/Linux into Git's executable-bit model.
pub fn normalize_file_mode(raw_mode: u32) -> u32 {
    if (raw_mode & 0o111) != 0 {
        0o755
    } else {
        0o644
    }
}

/// Validate that a synced relative path stays strictly jailed inside `/workspace`
/// and never touches `.git`.
pub fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("path must not be empty".to_string());
    }
    if path.contains('\0') {
        return Err("path must not contain NUL bytes".to_string());
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(format!(
            "path `{path}` must be relative without leading/trailing `/`"
        ));
    }
    if path.contains('\\') {
        return Err(format!("path `{path}` must use POSIX `/` separators"));
    }
    let mut parts = path.split('/');
    if let Some(first) = parts.next() {
        if first == ".git" {
            return Err(format!("path `{path}` must not target `.git`"));
        }
        validate_path_segment(path, first)?;
    }
    for seg in parts {
        validate_path_segment(path, seg)?;
    }
    Ok(())
}

fn validate_path_segment(full: &str, seg: &str) -> Result<(), String> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(format!("path `{full}` contains invalid segment `{seg}`"));
    }
    Ok(())
}

/// Validate a relative symlink target anchored at `link_path` so resolving it
/// stays strictly inside `/workspace` and never enters `.git`.
pub fn validate_relative_symlink_target(link_path: &str, target: &str) -> Result<(), String> {
    validate_relative_path(link_path)?;
    if target.is_empty() {
        return Err(format!("symlink `{link_path}` has an empty target"));
    }
    if target.contains('\0') {
        return Err(format!("symlink `{link_path}` target contains NUL byte"));
    }
    if target.starts_with('/') {
        return Err(format!(
            "symlink `{link_path}` target `{target}` must be relative"
        ));
    }
    if target.contains('\\') {
        return Err(format!(
            "symlink `{link_path}` target `{target}` must use POSIX `/` separators"
        ));
    }

    let mut stack: Vec<&str> = link_path.split('/').collect();
    // Anchor relative to the symlink's parent directory.
    stack.pop();

    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!(
                        "symlink `{link_path}` -> `{target}` escapes Worktree root"
                    ));
                }
            }
            other => stack.push(other),
        }
    }

    if stack.first().copied() == Some(".git") {
        return Err(format!(
            "symlink `{link_path}` -> `{target}` targets `.git`"
        ));
    }
    Ok(())
}

/// Validate a relative `cwd` passed in `RunStart.cwd`.
///
/// Empty string or `"."` denotes the **Worktree** root (`/workspace`); otherwise
/// must be a clean relative POSIX path without `..`, leading `/`, or NUL bytes.
pub fn validate_relative_cwd(cwd: &str) -> Result<(), String> {
    if cwd.is_empty() || cwd == "." {
        return Ok(());
    }
    if cwd.contains('\0') {
        return Err("cwd must not contain NUL bytes".to_string());
    }
    if cwd.starts_with('/') || cwd.contains('\\') {
        return Err(format!("cwd `{cwd}` must be a relative POSIX path"));
    }
    for seg in cwd.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("cwd `{cwd}` contains invalid segment `{seg}`"));
        }
    }
    Ok(())
}

/// Compute the deterministic, domain-separated BLAKE3 digest for a manifest.
///
/// Entries are sorted by UTF-8 path bytes before hashing so caller ordering
/// never affects the digest.
pub fn compute_manifest_digest(entries: &[SyncEntry]) -> [u8; 32] {
    let mut sorted: Vec<&SyncEntry> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

    let mut hasher = blake3::Hasher::new();
    hasher.update(MANIFEST_DOMAIN_PREFIX);
    for entry in sorted {
        let path_bytes = entry.path.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).unwrap_or(u32::MAX);
        match &entry.kind {
            SyncEntryKind::File { mode, size, blake3 } => {
                hasher.update(b"F");
                hasher.update(&path_len.to_be_bytes());
                hasher.update(path_bytes);
                hasher.update(&mode.to_be_bytes());
                hasher.update(&size.to_be_bytes());
                hasher.update(blake3);
            }
            SyncEntryKind::Symlink { target } => {
                let target_bytes = target.as_bytes();
                let target_len = u32::try_from(target_bytes.len()).unwrap_or(u32::MAX);
                hasher.update(b"L");
                hasher.update(&path_len.to_be_bytes());
                hasher.update(path_bytes);
                hasher.update(&target_len.to_be_bytes());
                hasher.update(target_bytes);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

/// Request sent over `0x01` Control RPC to plan or fast-path a delta push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SyncPlanRequest {
    /// 1-RTT fast-path check when `ServerHello.manifest_digest` matched local.
    CheckDigest {
        manifest_digest: [u8; 32],
        #[serde(default)]
        remote_only: Vec<String>,
    },
    /// Full manifest diff request when digest missed or remote drifted.
    FullManifest {
        manifest_digest: [u8; 32],
        entries: Vec<SyncEntry>,
        #[serde(default)]
        remote_only: Vec<String>,
    },
}

/// Summary returned by `offrigd` after `ControlRequest::SnapshotPrep`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPrepSummary {
    pub files_removed: u64,
    pub dirs_pruned: u64,
}

/// Response returned by `offrigd` for `ControlRequest::SyncPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SyncPlanResponse {
    /// Recorded remote state matches `manifest_digest` on disk; zero transfers needed.
    UpToDate,
    /// Remote files drifted or no state matched; client must send `FullManifest`.
    NeedFullManifest,
    /// Zero file blobs were needed; deletions, chmods, and symlinks were applied inline.
    Applied {
        deleted: u64,
        chmodded: u64,
        symlinks_updated: u64,
    },
    /// Client must open a `0x02` `SyncBlob` substream uploading `paths` in order.
    NeedBlobs { sync_id: u64, paths: Vec<String> },
}

/// Compression codec wrapping records inside a `0x02` `SyncBlob` substream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncCompression {
    Zstd,
}

/// Initial MessagePack header on a `0x02` `SyncBlob` substream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBlobStart {
    pub sync_id: u64,
    pub compression: SyncCompression,
}

/// Per-file header inside the compressed `0x02` `SyncBlob` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobFileHeader {
    pub path: String,
    pub mode: u32,
    pub uncompressed_len: u64,
    pub blake3: [u8; 32],
}

/// Terminal MessagePack acknowledgement written by `offrigd` on `0x02`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBlobAck {
    pub files_written: u64,
    pub files_deleted: u64,
    pub chmodded: u64,
    pub symlinks_updated: u64,
    pub manifest_digest: [u8; 32],
}
