//! Verified release archive extraction, per-prefix `flock` serialization, sidecar-first
//! atomic swap with reverse-order rollback, idle-only **Local daemon** handshake, and
//! best-effort bundled skill drift check (`ADR-0015`, `ADR-0022`).

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use flate2::read::GzDecoder;
use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};

use crate::daemon::client::{DaemonUpdateOutcome, stop_idle_daemon_for_update};
use crate::daemon::{DaemonPaths, compute_binary_build_digest};
use crate::error::OffrigError;
use crate::flock::FlockGuard;
use crate::provider::TargetArch;
use crate::provider::sidecar::{
    SIDECAR_MANIFEST_FILENAME, parse_sha256_manifest, resolve_cache_root, sha256_hex,
    sidecar_filename, verify_linux_elf_bytes,
};
use crate::update::source::ENV_UPDATE_MAX_EXTRACTED_BYTES;

static NONCE: AtomicU64 = AtomicU64::new(1);
const SMOKE_TEST_TIMEOUT: Duration = Duration::from_secs(5);
const SKILL_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Non-blocking exclusive per-prefix update lock guard (`<lock_dir>/update-<blake3_16>.lock`).
pub struct UpdateLockGuard {
    _file: FlockGuard,
    pub path: PathBuf,
}

impl UpdateLockGuard {
    pub fn try_acquire<F>(
        canonical_prefix: &Path,
        euid_is_root: bool,
        mut env_lookup: F,
    ) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let lock_dir = resolve_lock_dir(euid_is_root, &mut env_lookup)?;
        ensure_private_dir_euid(&lock_dir)?;

        let hash = blake3::hash(canonical_prefix.as_os_str().as_encoded_bytes())
            .to_hex()
            .to_string();
        let lock_path = lock_dir.join(format!("update-{}.lock", &hash[..16]));

        match try_acquire_nonblocking_lock(&lock_path)? {
            Some(file) => Ok(Self {
                _file: file,
                path: lock_path,
            }),
            None => Err(OffrigError::Cli(format!(
                "another `offrig update` is already running for `{}` (lock `{}`)",
                canonical_prefix.display(),
                lock_path.display()
            ))),
        }
    }
}

/// Shared cache-root resolver for update lockfiles and passive notifier state.
pub(crate) fn resolve_cache_root_from_lookup<F>(env_lookup: &mut F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    let cache_override = env_lookup("OFFRIG_CACHE_DIR").map(PathBuf::from);
    let xdg_cache = env_lookup("XDG_CACHE_HOME").map(PathBuf::from);
    let home = env_lookup("HOME").map(PathBuf::from);
    resolve_cache_root(
        cache_override.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
    )
}

/// Returns `true` when running as root (`euid == 0`) against a `SUDO_USER` session or a
/// non-root-owned directory (used for both cache and XDG state directories).
pub(crate) fn violates_sudo_dir_boundary<F>(
    dir: &Path,
    euid_is_root: bool,
    env_lookup: &mut F,
) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    if !euid_is_root {
        return false;
    }
    if env_lookup("SUDO_USER").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    fs::metadata(dir).ok().is_some_and(|m| m.uid() != 0)
}

/// Open a symlink-checked `0o600` lockfile and acquire a non-blocking exclusive `flock`.
/// Returns `Ok(None)` when another process already holds the lock.
pub(crate) fn try_acquire_nonblocking_lock(
    lock_path: &Path,
) -> Result<Option<FlockGuard>, OffrigError> {
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(OffrigError::Sync(format!(
            "refusing to open symlinked lock file `{}`",
            lock_path.display()
        )));
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .map_err(|err| {
            OffrigError::Sync(format!(
                "failed opening lock file `{}`: {err}",
                lock_path.display()
            ))
        })?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));

    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(FlockGuard::from_locked_file(file))),
        Err(err) if err == Errno::WOULDBLOCK || err == Errno::AGAIN => Ok(None),
        Err(err) => Err(OffrigError::Sync(format!(
            "failed acquiring lock `{}`: {err}",
            lock_path.display()
        ))),
    }
}

fn resolve_lock_dir<F>(euid_is_root: bool, env_lookup: &mut F) -> Result<PathBuf, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(cache_root) = resolve_cache_root_from_lookup(env_lookup)
        && !violates_sudo_dir_boundary(&cache_root, euid_is_root, env_lookup)
    {
        return Ok(cache_root);
    }

    let euid = rustix::process::geteuid().as_raw();
    Ok(std::env::temp_dir().join(format!("offrig-update-{euid}")))
}

/// Ensure `dir` exists as a non-symlink `0700` directory owned by `geteuid()`.
pub(crate) fn ensure_private_dir_euid(dir: &Path) -> Result<(), OffrigError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(OffrigError::Sync(format!(
                "refusing to use symlinked directory `{}`",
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
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(OffrigError::Sync(format!(
            "directory `{}` is owned by uid {}, expected {euid}",
            dir.display(),
            meta.uid()
        )));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Verify `archive_path`'s SHA-256 against `manifest_content` for `archive_name`.
pub fn verify_archive_sha256(
    archive_path: &Path,
    archive_name: &str,
    manifest_name: &str,
    manifest_content: &str,
) -> Result<String, OffrigError> {
    let entries = parse_sha256_manifest(Path::new(manifest_name), manifest_content)
        .map_err(|err| OffrigError::Sync(err.to_string()))?;
    let expected = entries.get(archive_name).ok_or_else(|| {
        OffrigError::Sync(format!(
            "checksum manifest `{manifest_name}` does not contain an entry for `{archive_name}`"
        ))
    })?;

    let mut file = File::open(archive_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut actual = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(actual, "{b:02x}");
    }
    if actual != *expected {
        return Err(OffrigError::Sync(format!(
            "SHA-256 mismatch for `{archive_name}` against `{manifest_name}` (expected {expected}, got {actual})"
        )));
    }
    Ok(actual)
}

/// Verified extracted payload ready for same-directory staging and atomic swap.
pub struct ExtractedRelease {
    _temp_dir: PrivateTempDir,
    pub bin_offrig: PathBuf,
    pub offrigd_x86_64: PathBuf,
    pub offrigd_aarch64: PathBuf,
    pub offrigd_sha256: PathBuf,
}

/// Atomically created private `0o700` temporary directory owned by `geteuid()` (prevents
/// shared-`/tmp` TOCTOU tampering between download, SHA-256 verification, and extraction).
pub(crate) struct PrivateTempDir(pub(crate) PathBuf);

impl PrivateTempDir {
    pub(crate) fn new(label: &str) -> Result<Self, OffrigError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let euid = rustix::process::geteuid().as_raw();
        for _ in 0..64 {
            let n = NONCE.fetch_add(1, Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = base.join(format!("offrig-{label}-{euid}-{pid}-{n}-{stamp:x}"));
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    ensure_private_dir_euid(&dir)?;
                    return Ok(Self(dir));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(OffrigError::Io(err)),
            }
        }
        Err(OffrigError::Sync(format!(
            "failed creating private temporary directory for `{label}` after 64 attempts"
        )))
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct LimitedReader<R> {
    inner: R,
    read_bytes: u64,
    limit: u64,
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!(
                    "decompressed release archive exceeded max extracted size of {} bytes (configure `{ENV_UPDATE_MAX_EXTRACTED_BYTES}`)",
                    self.limit
                ),
            ));
        }
        Ok(n)
    }
}

/// Extract and validate a verified `.tar.gz` release archive:
/// - enforces `max_extracted_bytes` on the decompressed tar stream (mitigating gzip bombs),
/// - rejects symlinks, hardlinks, special files, absolute paths, and `..` traversal,
/// - extracts only `bin/offrig`, `libexec/offrigd-linux-{x86_64,aarch64}`, and
///   `libexec/offrigd.sha256`,
/// - validates both Linux `offrigd` sidecars against `libexec/offrigd.sha256` and ELF headers.
pub fn extract_and_verify_release(
    archive_path: &Path,
    expected_root_dir: &str,
    max_extracted_bytes: u64,
) -> Result<ExtractedRelease, OffrigError> {
    let temp_dir = PrivateTempDir::new("update-extract")?;
    let file = File::open(archive_path)?;
    let gz = GzDecoder::new(file);
    let limited = LimitedReader {
        inner: gz,
        read_bytes: 0,
        limit: max_extracted_bytes,
    };
    let mut archive = Archive::new(limited);

    let mut extracted = BTreeSet::new();
    let entries = archive.entries().map_err(|err| {
        OffrigError::Sync(format!("failed reading release archive entries: {err}"))
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            OffrigError::Sync(format!("failed reading release archive entry: {err}"))
        })?;
        let entry_type = entry.header().entry_type();
        match entry_type {
            EntryType::Regular | EntryType::Directory => {}
            other => {
                return Err(OffrigError::Sync(format!(
                    "refusing release archive containing disallowed entry type `{other:?}`"
                )));
            }
        }

        let rel_path = entry.path().map_err(|err| {
            OffrigError::Sync(format!("invalid path inside release archive: {err}"))
        })?;
        let normalized = normalize_archive_entry_path(&rel_path, expected_root_dir)?;

        if entry_type == EntryType::Directory {
            continue;
        }

        let Some(rel_key) = normalized else {
            continue;
        };

        let target_rel = match rel_key.as_str() {
            "bin/offrig"
            | "libexec/offrigd-linux-x86_64"
            | "libexec/offrigd-linux-aarch64"
            | "libexec/offrigd.sha256" => rel_key,
            _ => continue,
        };

        if !extracted.insert(target_rel.clone()) {
            return Err(OffrigError::Sync(format!(
                "release archive contains duplicate entry `{target_rel}`"
            )));
        }

        let dest = temp_dir.0.join(&target_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&dest)?;
        io::copy(&mut entry, &mut out).map_err(|err| {
            OffrigError::Sync(format!(
                "failed extracting `{target_rel}` from release archive: {err}"
            ))
        })?;
        out.flush()?;
    }

    let required = [
        "bin/offrig",
        "libexec/offrigd-linux-x86_64",
        "libexec/offrigd-linux-aarch64",
        "libexec/offrigd.sha256",
    ];
    for req in required {
        if !extracted.contains(req) {
            return Err(OffrigError::Sync(format!(
                "release archive is missing required file `{req}`"
            )));
        }
    }

    let bin_offrig = temp_dir.0.join("bin/offrig");
    let offrigd_x86_64 = temp_dir.0.join("libexec/offrigd-linux-x86_64");
    let offrigd_aarch64 = temp_dir.0.join("libexec/offrigd-linux-aarch64");
    let offrigd_sha256 = temp_dir.0.join("libexec/offrigd.sha256");

    // Verify both extracted Linux Worker sidecars against `libexec/offrigd.sha256` AND ELF headers.
    let manifest_text = fs::read_to_string(&offrigd_sha256).map_err(|err| {
        OffrigError::Sync(format!(
            "failed reading extracted `libexec/offrigd.sha256`: {err}"
        ))
    })?;
    let manifest_entries = parse_sha256_manifest(&offrigd_sha256, &manifest_text)
        .map_err(|err| OffrigError::Sync(err.to_string()))?;

    for (arch, path) in [
        (TargetArch::X86_64, &offrigd_x86_64),
        (TargetArch::Aarch64, &offrigd_aarch64),
    ] {
        let fname = sidecar_filename(arch);
        let expected = manifest_entries.get(&fname).ok_or_else(|| {
            OffrigError::Sync(format!(
                "extracted `libexec/offrigd.sha256` is missing entry for `{fname}`"
            ))
        })?;
        let bytes = fs::read(path)?;
        let actual = sha256_hex(&bytes);
        if actual != *expected {
            return Err(OffrigError::Sync(format!(
                "SHA-256 mismatch for extracted `{fname}` (expected {expected}, got {actual})"
            )));
        }
        verify_linux_elf_bytes(path, &bytes, arch)
            .map_err(|err| OffrigError::Sync(err.to_string()))?;
    }

    Ok(ExtractedRelease {
        _temp_dir: temp_dir,
        bin_offrig,
        offrigd_x86_64,
        offrigd_aarch64,
        offrigd_sha256,
    })
}

fn normalize_archive_entry_path(
    path: &Path,
    expected_root_dir: &str,
) -> Result<Option<String>, OffrigError> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    OffrigError::Sync(format!(
                        "release archive contains non-UTF-8 path `{}`",
                        path.display()
                    ))
                })?;
                if s.contains('\0') {
                    return Err(OffrigError::Sync(
                        "release archive contains path with NUL byte".to_string(),
                    ));
                }
                parts.push(s.to_string());
            }
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                return Err(OffrigError::Sync(format!(
                    "refusing release archive entry with unsafe path traversal `{}`",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let slice = if parts[0] == expected_root_dir {
        &parts[1..]
    } else {
        &parts[..]
    };
    if slice.is_empty() {
        return Ok(None);
    }
    Ok(Some(slice.join("/")))
}

/// Stage all 4 files into same-directory hidden temp files, smoke-test the staged `offrig` binary,
/// snapshot existing targets, and commit atomic renames in ADR-0015 sidecar-first order with
/// reverse-order rollback on mid-swap failure.
pub async fn stage_and_swap_release(
    prefix: &Path,
    extracted: &ExtractedRelease,
    target_version: &str,
) -> Result<(), OffrigError> {
    stage_and_swap_release_with_renamer(prefix, extracted, target_version, |from, to| {
        fs::rename(from, to)
    })
    .await
}

struct SwapItem {
    src: PathBuf,
    staged: PathBuf,
    target: PathBuf,
    backup: PathBuf,
    mode: u32,
    had_backup: bool,
}

fn rollback_committed_items(items: &[SwapItem], committed_count: usize) -> Vec<String> {
    let mut rollback_errors = Vec::new();
    for prev in items[..committed_count].iter().rev() {
        if prev.had_backup {
            if let Err(rb_err) = fs::rename(&prev.backup, &prev.target) {
                rollback_errors.push(format!("{}: {rb_err}", prev.target.display()));
            }
        } else if let Err(rm_err) = fs::remove_file(&prev.target)
            && rm_err.kind() != io::ErrorKind::NotFound
        {
            rollback_errors.push(format!("{}: {rm_err}", prev.target.display()));
        }
    }
    for cleanup in items {
        let _ = fs::remove_file(&cleanup.staged);
        let _ = fs::remove_file(&cleanup.backup);
    }
    rollback_errors
}

fn format_rollback_suffix(rollback_errors: &[String]) -> String {
    if rollback_errors.is_empty() {
        "rolled back previous files cleanly".to_string()
    } else {
        format!(
            "rollback encountered errors: {}",
            rollback_errors.join("; ")
        )
    }
}

pub async fn stage_and_swap_release_with_renamer<R>(
    prefix: &Path,
    extracted: &ExtractedRelease,
    target_version: &str,
    mut renamer: R,
) -> Result<(), OffrigError>
where
    R: FnMut(&Path, &Path) -> io::Result<()>,
{
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec");

    if !libexec_dir.exists() {
        fs::create_dir_all(&libexec_dir)?;
        fs::set_permissions(&libexec_dir, fs::Permissions::from_mode(0o755))?;
    }

    let pid = std::process::id();
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);

    // ADR-0015 commit order: x86_64 sidecar -> aarch64 sidecar -> offrigd.sha256 -> bin/offrig.
    let mut items = vec![
        SwapItem {
            src: extracted.offrigd_x86_64.clone(),
            staged: libexec_dir.join(format!(".offrigd-linux-x86_64.new.{pid}.{nonce}")),
            target: libexec_dir.join("offrigd-linux-x86_64"),
            backup: libexec_dir.join(format!(".offrigd-linux-x86_64.offrig-bak.{pid}.{nonce}")),
            mode: 0o755,
            had_backup: false,
        },
        SwapItem {
            src: extracted.offrigd_aarch64.clone(),
            staged: libexec_dir.join(format!(".offrigd-linux-aarch64.new.{pid}.{nonce}")),
            target: libexec_dir.join("offrigd-linux-aarch64"),
            backup: libexec_dir.join(format!(".offrigd-linux-aarch64.offrig-bak.{pid}.{nonce}")),
            mode: 0o755,
            had_backup: false,
        },
        SwapItem {
            src: extracted.offrigd_sha256.clone(),
            staged: libexec_dir.join(format!(".offrigd.sha256.new.{pid}.{nonce}")),
            target: libexec_dir.join(SIDECAR_MANIFEST_FILENAME),
            backup: libexec_dir.join(format!(".offrigd.sha256.offrig-bak.{pid}.{nonce}")),
            mode: 0o644,
            had_backup: false,
        },
        SwapItem {
            src: extracted.bin_offrig.clone(),
            staged: bin_dir.join(format!(".offrig.new.{pid}.{nonce}")),
            target: bin_dir.join("offrig"),
            backup: bin_dir.join(format!(".offrig.offrig-bak.{pid}.{nonce}")),
            mode: 0o755,
            had_backup: false,
        },
    ];

    // Stage all 4 files with fresh inodes (mandatory on macOS Apple Silicon to avoid CS_KILL).
    let stage_result: Result<(), OffrigError> = (|| {
        for item in &items {
            stage_file_fresh(&item.src, &item.staged, item.mode)?;
        }
        Ok(())
    })();
    if let Err(err) = stage_result {
        for item in &items {
            let _ = fs::remove_file(&item.staged);
        }
        return Err(err);
    }

    // Pre-swap smoke test on `<prefix>/bin/.offrig.new.<pid>.<nonce> --version`.
    if let Err(err) = smoke_test_offrig_binary(&items[3].staged, target_version).await {
        for item in &items {
            let _ = fs::remove_file(&item.staged);
        }
        return Err(err);
    }

    // Snapshot pre-existing targets to same-directory backups (`hard_link` with `copy` fallback).
    let backup_result: Result<(), OffrigError> = (|| {
        for item in &mut items {
            if item.target.exists() {
                backup_existing_file(&item.target, &item.backup)?;
                item.had_backup = true;
            }
        }
        Ok(())
    })();
    if let Err(err) = backup_result {
        for item in &items {
            let _ = fs::remove_file(&item.staged);
            let _ = fs::remove_file(&item.backup);
        }
        return Err(err);
    }

    // Commit atomic renames in sidecar-first order; roll back in reverse order on any error.
    for (committed, item) in items.iter().enumerate() {
        if let Err(rename_err) = renamer(&item.staged, &item.target) {
            let rollback_errors = rollback_committed_items(&items, committed);
            sync_dir_best_effort(&libexec_dir);
            sync_dir_best_effort(&bin_dir);
            let suffix = format_rollback_suffix(&rollback_errors);
            return Err(OffrigError::Sync(format!(
                "atomic swap failed committing `{}`: {rename_err} ({suffix})",
                item.target.display()
            )));
        }
    }

    sync_dir_best_effort(&libexec_dir);
    sync_dir_best_effort(&bin_dir);

    // Post-swap smoke test on final `<prefix>/bin/offrig --version` BEFORE removing backups so
    // any post-swap failure rolls back all 4 files cleanly in reverse order.
    if let Err(smoke_err) = smoke_test_offrig_binary(&items[3].target, target_version).await {
        let rollback_errors = rollback_committed_items(&items, items.len());
        sync_dir_best_effort(&libexec_dir);
        sync_dir_best_effort(&bin_dir);
        let suffix = format_rollback_suffix(&rollback_errors);
        return Err(OffrigError::Sync(format!(
            "post-swap smoke test failed: {smoke_err} ({suffix})"
        )));
    }

    // Cleanup backups and fsync parent dirs best-effort only after post-swap smoke test succeeds.
    for item in &items {
        if item.had_backup {
            let _ = fs::remove_file(&item.backup);
        }
    }
    sync_dir_best_effort(&libexec_dir);
    sync_dir_best_effort(&bin_dir);
    Ok(())
}

fn stage_file_fresh(src: &Path, dst: &Path, mode: u32) -> Result<(), OffrigError> {
    let mut input = File::open(src)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dst)?;
    io::copy(&mut input, &mut output)?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    output.sync_all()?;
    Ok(())
}

fn backup_existing_file(target: &Path, backup: &Path) -> Result<(), OffrigError> {
    if fs::hard_link(target, backup).is_ok() {
        return Ok(());
    }
    fs::copy(target, backup)?;
    if let Ok(meta) = fs::metadata(target) {
        let _ = fs::set_permissions(backup, meta.permissions());
    }
    Ok(())
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Spawn `<bin> --version` (`stdin` null, `kill_on_drop(true)`, 5s timeout) and assert exit `0`
/// and stdout beginning with `offrig <target_version>` (exact or space-delimited prefix).
pub async fn smoke_test_offrig_binary(
    bin_path: &Path,
    target_version: &str,
) -> Result<(), OffrigError> {
    let output = tokio::time::timeout(SMOKE_TEST_TIMEOUT, async {
        // On Linux, a sibling thread calling `fork()` while `stage_file_fresh` held a writable
        // descriptor to `bin_path` can transiently hold that descriptor until `execve()`, causing
        // `ETXTBSY` (`ExecutableFileBusy`). Retry briefly within `SMOKE_TEST_TIMEOUT`.
        const MAX_ETXTBSY_ATTEMPTS: usize = 20;
        let mut attempt = 0;
        loop {
            let mut cmd = tokio::process::Command::new(bin_path);
            cmd.arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            match cmd.output().await {
                Ok(out) => return Ok(out),
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && attempt + 1 < MAX_ETXTBSY_ATTEMPTS =>
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .map_err(|_| {
        OffrigError::Sync(format!(
            "smoke test `{} --version` timed out after {}s",
            bin_path.display(),
            SMOKE_TEST_TIMEOUT.as_secs()
        ))
    })?
    .map_err(|err| {
        OffrigError::Sync(format!(
            "failed executing smoke test `{} --version`: {err}",
            bin_path.display()
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OffrigError::Sync(format!(
            "smoke test `{} --version` failed with status {}: {}",
            bin_path.display(),
            output.status,
            stderr.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or("").trim();
    let expected_prefix = format!("offrig {target_version}");
    let matches = first_line == expected_prefix
        || first_line
            .strip_prefix(&expected_prefix)
            .is_some_and(|rest| rest.starts_with(char::is_whitespace));
    if !matches {
        return Err(OffrigError::Sync(format!(
            "smoke test `{} --version` output `{first_line}` did not match expected prefix `{expected_prefix}`",
            bin_path.display()
        )));
    }
    Ok(())
}

/// Post-swap idle-only **Local daemon** handshake (`ADR-0011`, `ADR-0022`).
/// Skips non-root user sockets when running under `sudo` (`euid == 0 && SUDO_USER` set).
pub async fn notify_local_daemon_after_update<F>(
    new_bin_path: &Path,
    euid_is_root: bool,
    mut env_lookup: F,
) -> DaemonUpdateOutcome
where
    F: FnMut(&str) -> Option<String>,
{
    let sudo_user_set = env_lookup("SUDO_USER").is_some_and(|v| !v.trim().is_empty());
    let paths = match DaemonPaths::resolve_with_env(&mut env_lookup) {
        Ok(p) => p,
        Err(_) => return DaemonUpdateOutcome::NotRunning,
    };

    if euid_is_root && sudo_user_set {
        match fs::metadata(&paths.socket_path) {
            Ok(meta) if meta.uid() != 0 => {
                return DaemonUpdateOutcome::RestartRequired {
                    detail: "skipped non-root Local daemon socket under sudo; run `offrig daemon stop` as your user".to_string(),
                };
            }
            Ok(_) => {
                // Root-owned daemon socket: proceed with the normal idle-only handshake.
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return DaemonUpdateOutcome::NotRunning;
            }
            Err(err) => {
                return DaemonUpdateOutcome::RestartRequired {
                    detail: format!("failed inspecting Local daemon socket under sudo: {err}"),
                };
            }
        }
    }

    let new_digest = match compute_binary_build_digest(new_bin_path) {
        Ok(d) => d,
        Err(err) => {
            return DaemonUpdateOutcome::RestartRequired {
                detail: format!("failed computing new binary digest: {err}"),
            };
        }
    };

    stop_idle_daemon_for_update(&paths, &new_digest).await
}

#[derive(Debug, Deserialize)]
struct SkillStatusResponse {
    #[serde(default)]
    targets: Vec<SkillStatusTarget>,
}

#[derive(Debug, Deserialize)]
struct SkillStatusTarget {
    path: String,
    state: String,
}

/// Best-effort check for outdated bundled coding-agent skills using the newly installed binary.
/// Never mutates user agent directories and silently ignores errors (e.g. downgrades to pre-`skill` releases).
pub async fn check_outdated_skills(
    new_bin_path: &Path,
    home_override: Option<&Path>,
) -> Vec<String> {
    let mut cmd = tokio::process::Command::new(new_bin_path);
    cmd.args([
        "skill", "status", "--agent", "agents", "--agent", "claude", "--agent", "codex", "--agent",
        "cursor", "--json",
    ])
    .env("OFFRIG_NO_UPDATE_NOTIFIER", "1")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);

    if let Some(home) = home_override {
        cmd.env("HOME", home);
    }

    let Ok(Ok(output)) = tokio::time::timeout(SKILL_STATUS_TIMEOUT, cmd.output()).await else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_slice::<SkillStatusResponse>(&output.stdout) else {
        return Vec::new();
    };
    parsed
        .targets
        .into_iter()
        .filter(|t| t.state == "outdated_or_modified")
        .map(|t| t.path)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn fake_elf(machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    fn build_tar_gz(entries: &[(&str, EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, kind, data, link_target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_mode(0o755);
            header.set_size(if *kind == EntryType::Regular {
                data.len() as u64
            } else {
                0
            });
            if let Some(target) = link_target {
                builder.append_link(&mut header, path, target).unwrap();
            } else {
                header.set_cksum();
                builder.append_data(&mut header, path, *data).unwrap();
            }
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    fn valid_release_archive(root_dir: &str, bin_script: &[u8]) -> Vec<u8> {
        let x86 = fake_elf(62);
        let arm = fake_elf(183);
        let manifest = format!(
            "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
            sha256_hex(&arm),
            sha256_hex(&x86)
        );
        build_tar_gz(&[
            (
                &format!("{root_dir}/bin/offrig"),
                EntryType::Regular,
                bin_script,
                None,
            ),
            (
                &format!("{root_dir}/libexec/offrigd-linux-x86_64"),
                EntryType::Regular,
                &x86,
                None,
            ),
            (
                &format!("{root_dir}/libexec/offrigd-linux-aarch64"),
                EntryType::Regular,
                &arm,
                None,
            ),
            (
                &format!("{root_dir}/libexec/offrigd.sha256"),
                EntryType::Regular,
                manifest.as_bytes(),
                None,
            ),
            (
                &format!("{root_dir}/README.md"),
                EntryType::Regular,
                b"readme",
                None,
            ),
        ])
    }

    fn build_raw_single_entry_tar_gz(raw_name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..raw_name.len()].copy_from_slice(raw_name);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0'; // regular file
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut tar_bytes = Vec::new();
        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_bytes.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
        tar_bytes.extend_from_slice(&[0u8; 1024]);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn rejects_symlink_traversal_gzip_bomb_bad_sidecar_elf_and_sidecar_sha_mismatch() {
        let tmp = PrivateTempDir::new("test-reject").unwrap();

        // 1. Symlink entry rejected.
        let sym_tgz = tmp.0.join("sym.tar.gz");
        fs::write(
            &sym_tgz,
            build_tar_gz(&[(
                "offrig-v0.5.0-x/bin/offrig",
                EntryType::Symlink,
                b"",
                Some("/etc/passwd"),
            )]),
        )
        .unwrap();
        let err = extract_and_verify_release(&sym_tgz, "offrig-v0.5.0-x", 10 * 1024 * 1024)
            .err()
            .unwrap();
        assert!(err.to_string().contains("disallowed entry type"), "{err}");

        // 1b. Parent-dir (`..`) and absolute path traversal entries rejected.
        for raw_name in [b"../evil".as_slice(), b"/etc/passwd".as_slice()] {
            let trav_tgz = tmp.0.join("trav.tar.gz");
            fs::write(&trav_tgz, build_raw_single_entry_tar_gz(raw_name, b"nope")).unwrap();
            let err = extract_and_verify_release(&trav_tgz, "offrig-v0.5.0-x", 10 * 1024 * 1024)
                .err()
                .unwrap();
            assert!(
                err.to_string().contains("unsafe path traversal"),
                "expected traversal rejection for {:?}, got: {err}",
                String::from_utf8_lossy(raw_name)
            );
        }

        // 2. Gzip-bomb / max_extracted_bytes enforced and names env var.
        let big_zeros = vec![0u8; 200_000];
        let bomb_tgz = tmp.0.join("bomb.tar.gz");
        fs::write(
            &bomb_tgz,
            build_tar_gz(&[(
                "offrig-v0.5.0-x/bin/offrig",
                EntryType::Regular,
                &big_zeros,
                None,
            )]),
        )
        .unwrap();
        let err = extract_and_verify_release(&bomb_tgz, "offrig-v0.5.0-x", 32_768)
            .err()
            .unwrap();
        assert!(
            err.to_string().contains(ENV_UPDATE_MAX_EXTRACTED_BYTES),
            "{err}"
        );

        // 3. Bad sidecar ELF rejected.
        let not_elf = b"#!/bin/sh\necho nope\n".to_vec();
        let arm = fake_elf(183);
        let manifest = format!(
            "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
            sha256_hex(&arm),
            sha256_hex(&not_elf)
        );
        let bad_elf_tgz = tmp.0.join("bad-elf.tar.gz");
        fs::write(
            &bad_elf_tgz,
            build_tar_gz(&[
                (
                    "offrig-v0.5.0-x/bin/offrig",
                    EntryType::Regular,
                    b"bin",
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd-linux-x86_64",
                    EntryType::Regular,
                    &not_elf,
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd-linux-aarch64",
                    EntryType::Regular,
                    &arm,
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd.sha256",
                    EntryType::Regular,
                    manifest.as_bytes(),
                    None,
                ),
            ]),
        )
        .unwrap();
        let err = extract_and_verify_release(&bad_elf_tgz, "offrig-v0.5.0-x", 10 * 1024 * 1024)
            .err()
            .unwrap();
        assert!(err.to_string().contains("not a Linux ELF"), "{err}");

        // 4. Sidecar `offrigd.sha256` digest mismatch rejected even for valid ELFs.
        let x86 = fake_elf(62);
        let bad_manifest = format!(
            "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
            sha256_hex(&arm),
            "0".repeat(64)
        );
        let bad_sha_tgz = tmp.0.join("bad-sha.tar.gz");
        fs::write(
            &bad_sha_tgz,
            build_tar_gz(&[
                (
                    "offrig-v0.5.0-x/bin/offrig",
                    EntryType::Regular,
                    b"bin",
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd-linux-x86_64",
                    EntryType::Regular,
                    &x86,
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd-linux-aarch64",
                    EntryType::Regular,
                    &arm,
                    None,
                ),
                (
                    "offrig-v0.5.0-x/libexec/offrigd.sha256",
                    EntryType::Regular,
                    bad_manifest.as_bytes(),
                    None,
                ),
            ]),
        )
        .unwrap();
        let err = extract_and_verify_release(&bad_sha_tgz, "offrig-v0.5.0-x", 10 * 1024 * 1024)
            .err()
            .unwrap();
        assert!(err.to_string().contains("SHA-256 mismatch"), "{err}");
    }

    #[tokio::test]
    async fn atomic_swap_aborts_on_pre_swap_smoke_failure_and_rolls_back_on_mid_swap_failure() {
        let tmp = PrivateTempDir::new("test-swap").unwrap();
        let prefix = tmp.0.join("prefix");
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::create_dir_all(prefix.join("libexec")).unwrap();

        let old_bin = b"#!/bin/sh\necho 'offrig 0.4.0 (protocol v1)'\n";
        let wrong_ver_bin = b"#!/bin/sh\necho 'offrig 9.9.9 (protocol v1)'\n";
        let new_bin = b"#!/bin/sh\necho 'offrig 0.5.0 (protocol v1)'\n";
        fs::write(prefix.join("bin/offrig"), old_bin).unwrap();
        fs::set_permissions(prefix.join("bin/offrig"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(prefix.join("libexec/offrigd-linux-x86_64"), b"old-x86").unwrap();
        fs::write(prefix.join("libexec/offrigd-linux-aarch64"), b"old-arm").unwrap();
        fs::write(prefix.join("libexec/offrigd.sha256"), b"old-manifest").unwrap();

        // Pre-swap smoke failure aborts before any rename, leaving all original files intact.
        let bad_archive = tmp.0.join("bad-ver.tar.gz");
        fs::write(
            &bad_archive,
            valid_release_archive("offrig-v0.5.0-test", wrong_ver_bin),
        )
        .unwrap();
        let bad_extracted =
            extract_and_verify_release(&bad_archive, "offrig-v0.5.0-test", 10 * 1024 * 1024)
                .unwrap();
        let smoke_err = stage_and_swap_release(&prefix, &bad_extracted, "0.5.0")
            .await
            .unwrap_err();
        assert!(
            smoke_err
                .to_string()
                .contains("did not match expected prefix"),
            "{smoke_err}"
        );
        assert_eq!(fs::read(prefix.join("bin/offrig")).unwrap(), old_bin);
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-x86_64")).unwrap(),
            b"old-x86"
        );

        let archive_bytes = valid_release_archive("offrig-v0.5.0-test", new_bin);
        let archive_path = tmp.0.join("release.tar.gz");
        fs::write(&archive_path, &archive_bytes).unwrap();

        // Inject failure on 4th rename (`bin/offrig`) -> verify all 3 sidecar files roll back!
        let extracted =
            extract_and_verify_release(&archive_path, "offrig-v0.5.0-test", 10 * 1024 * 1024)
                .unwrap();
        let mut step = 0usize;
        let err = stage_and_swap_release_with_renamer(&prefix, &extracted, "0.5.0", |from, to| {
            step += 1;
            if step == 4 {
                return Err(io::Error::other("injected swap failure"));
            }
            fs::rename(from, to)
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("rolled back"), "{err}");
        assert_eq!(fs::read(prefix.join("bin/offrig")).unwrap(), old_bin);
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-x86_64")).unwrap(),
            b"old-x86"
        );
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-aarch64")).unwrap(),
            b"old-arm"
        );
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd.sha256")).unwrap(),
            b"old-manifest"
        );

        // Now run normal swap -> succeeds and updates all 4 files cleanly.
        let extracted2 =
            extract_and_verify_release(&archive_path, "offrig-v0.5.0-test", 10 * 1024 * 1024)
                .unwrap();
        stage_and_swap_release(&prefix, &extracted2, "0.5.0")
            .await
            .unwrap();
        assert_eq!(fs::read(prefix.join("bin/offrig")).unwrap(), new_bin);
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-x86_64")).unwrap(),
            fake_elf(62)
        );
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-aarch64")).unwrap(),
            fake_elf(183)
        );
    }

    #[tokio::test]
    async fn post_swap_smoke_failure_rolls_back_all_four_files_and_cleans_backups() {
        let tmp = PrivateTempDir::new("test-post-swap-rollback").unwrap();
        let prefix = tmp.0.join("prefix");
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::create_dir_all(prefix.join("libexec")).unwrap();

        let old_bin = b"#!/bin/sh\necho 'offrig 0.4.0 (protocol v1)'\n";
        fs::write(prefix.join("bin/offrig"), old_bin).unwrap();
        fs::set_permissions(prefix.join("bin/offrig"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(prefix.join("libexec/offrigd-linux-x86_64"), b"old-x86").unwrap();
        fs::write(prefix.join("libexec/offrigd-linux-aarch64"), b"old-arm").unwrap();
        fs::write(prefix.join("libexec/offrigd.sha256"), b"old-manifest").unwrap();

        // Passes pre-swap smoke test when invoked via `.offrig.new.*`, fails post-swap as `offrig`.
        let flaky_bin = br#"#!/bin/sh
case "$(basename "$0")" in
  .offrig.new.*) echo 'offrig 0.5.0 (protocol v1)'; exit 0 ;;
  *) echo 'post-swap boom' >&2; exit 1 ;;
esac
"#;
        let archive_path = tmp.0.join("flaky.tar.gz");
        fs::write(
            &archive_path,
            valid_release_archive("offrig-v0.5.0-test", flaky_bin),
        )
        .unwrap();
        let extracted =
            extract_and_verify_release(&archive_path, "offrig-v0.5.0-test", 10 * 1024 * 1024)
                .unwrap();

        let err = stage_and_swap_release(&prefix, &extracted, "0.5.0")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("rolled back"),
            "expected rollback message, got: {err}"
        );

        assert_eq!(fs::read(prefix.join("bin/offrig")).unwrap(), old_bin);
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-x86_64")).unwrap(),
            b"old-x86"
        );
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd-linux-aarch64")).unwrap(),
            b"old-arm"
        );
        assert_eq!(
            fs::read(prefix.join("libexec/offrigd.sha256")).unwrap(),
            b"old-manifest"
        );

        for dir in [prefix.join("bin"), prefix.join("libexec")] {
            for entry in fs::read_dir(&dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.contains(".offrig-bak") && !name.contains(".new."),
                    "leftover temp/backup file `{name}` in `{}`",
                    dir.display()
                );
            }
        }
    }
}
