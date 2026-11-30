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

/// Resolved local **Worktree** identity and relative `cwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeLayout {
    pub root: PathBuf,
    pub relative_cwd: Option<String>,
    pub worktree_hash: String,
    pub repo_slug: String,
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

        Ok(Self {
            root,
            relative_cwd: rel,
            worktree_hash,
            repo_slug,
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

/// Sanitize a **Worktree** basename into a Docker-safe slug (`[a-z0-9-]`, max 24 chars).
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
/// (M1 honors built-in **Remote-only paths**; M2/M3 layer config overrides behind this seam).
pub trait SyncFilter: Send + Sync {
    fn is_excluded(&self, rel_path: &str) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultM1SyncFilter;

impl SyncFilter for DefaultM1SyncFilter {
    fn is_excluded(&self, rel_path: &str) -> bool {
        if rel_path == ".git" || rel_path.starts_with(".git/") {
            return true;
        }
        RemoteOnlyRules::is_remote_only(rel_path)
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
            !filter.is_excluded(&rel_posix)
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
            if self.filter.is_excluded(&rel_posix) {
                continue;
            }

            let meta = fs::symlink_metadata(path)?;
            let ft = meta.file_type();
            if ft.is_dir() {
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

fn path_to_posix(path: &Path) -> String {
    path.components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect::<Vec<_>>()
        .join("/")
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
