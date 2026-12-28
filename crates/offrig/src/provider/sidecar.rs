use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use offrig_protocol::PROTOCOL_VERSION;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::provider::{ProviderError, TargetArch};

pub const ENV_WORKER_BIN: &str = "OFFRIG_WORKER_BIN";
pub const ENV_CACHE_DIR: &str = "OFFRIG_CACHE_DIR";
pub const SIDECAR_MANIFEST_FILENAME: &str = "offrigd.sha256";

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// Whether a resolved `offrigd` sidecar was verified against a sibling `offrigd.sha256` manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarChecksumStatus {
    Verified,
    Unverified,
}

/// Which search location provided the resolved `offrigd` sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarOrigin {
    EnvOverride,
    Libexec,
    Sibling,
    Cache,
    CargoTarget,
}

impl SidecarOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnvOverride => "env_override",
            Self::Libexec => "libexec",
            Self::Sibling => "sibling",
            Self::Cache => "cache",
            Self::CargoTarget => "cargo_target",
        }
    }
}

/// Typed failure returned by [`WorkerSidecarLocator::locate_detailed`] so callers such as
/// `offrig doctor` can distinguish missing dev sidecars (`warn`) from checksum or binary
/// integrity failures (`fail`).
#[derive(Debug, Clone, Error)]
pub enum SidecarLocateError {
    #[error("{0}")]
    Missing(String),

    #[error("{0}")]
    ChecksumFailure(String),

    #[error("{0}")]
    InvalidBinary(String),
}

impl From<SidecarLocateError> for ProviderError {
    fn from(err: SidecarLocateError) -> Self {
        Self::WorkerSidecar(err.to_string())
    }
}

/// Validated static Linux `offrigd` **Worker** binary ready for **Sandbox** upload.
#[derive(Debug, Clone)]
pub struct WorkerSidecar {
    pub path: PathBuf,
    pub arch: TargetArch,
    pub fingerprint: String,
    pub sha256: String,
    pub checksum_status: SidecarChecksumStatus,
    pub origin: SidecarOrigin,
    pub bytes: Vec<u8>,
}

/// Canonical packaged filename for an `offrigd` sidecar (`offrigd-linux-x86_64` or
/// `offrigd-linux-aarch64`).
pub fn sidecar_filename(arch: TargetArch) -> String {
    format!("offrigd-linux-{}", arch.as_str())
}

/// Compute lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Parse a GNU `sha256sum`-format `offrigd.sha256` manifest (`<64-hex>  <filename>` or
/// `<64-hex> *<filename>`), failing closed on any syntax error, path traversal, or
/// conflicting duplicate entry.
pub fn parse_sha256_manifest(
    path: &Path,
    content: &str,
) -> Result<BTreeMap<String, String>, SidecarLocateError> {
    let mut entries = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.len() < 67 {
            return Err(SidecarLocateError::ChecksumFailure(format!(
                "malformed SHA-256 manifest `{}`:{line_no}: expected `<64-hex>  <filename>`",
                path.display()
            )));
        }
        let (digest_part, rest) = line.split_at(64);
        if !digest_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SidecarLocateError::ChecksumFailure(format!(
                "malformed SHA-256 manifest `{}`:{line_no}: invalid SHA-256 hex digest",
                path.display()
            )));
        }
        let filename_raw = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(|| {
                SidecarLocateError::ChecksumFailure(format!(
                    "malformed SHA-256 manifest `{}`:{line_no}: expected two spaces or ` *` after digest",
                    path.display()
                ))
            })?;
        let filename = filename_raw.strip_prefix("./").unwrap_or(filename_raw);
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains('\0')
            || filename == "."
            || filename == ".."
        {
            return Err(SidecarLocateError::ChecksumFailure(format!(
                "malformed SHA-256 manifest `{}`:{line_no}: invalid filename `{filename_raw}`",
                path.display()
            )));
        }
        let digest = digest_part.to_ascii_lowercase();
        if let Some(prev) = entries.insert(filename.to_string(), digest.clone())
            && prev != digest
        {
            return Err(SidecarLocateError::ChecksumFailure(format!(
                "malformed SHA-256 manifest `{}`:{line_no}: conflicting duplicate entry for `{filename}`",
                path.display()
            )));
        }
    }
    if entries.is_empty() {
        return Err(SidecarLocateError::ChecksumFailure(format!(
            "SHA-256 manifest `{}` contains no checksum entries",
            path.display()
        )));
    }
    Ok(entries)
}

/// Search environment inputs for [`WorkerSidecarLocator::locate_detailed_in`].
#[derive(Debug, Default, Clone)]
pub struct SidecarSearchEnv<'a> {
    pub env_override: Option<PathBuf>,
    pub current_exe: Option<&'a Path>,
    pub current_dir: Option<&'a Path>,
    pub cache_dir_override: Option<&'a Path>,
    pub xdg_cache_home: Option<&'a Path>,
    pub home_dir: Option<&'a Path>,
}

/// Locates and validates the static Linux `offrigd` sidecar for a **Rig**'s target architecture.
#[derive(Debug, Default, Clone)]
pub struct WorkerSidecarLocator;

impl WorkerSidecarLocator {
    pub fn locate(&self, arch: TargetArch) -> Result<WorkerSidecar, ProviderError> {
        self.locate_detailed(arch).map_err(ProviderError::from)
    }

    pub fn locate_detailed(&self, arch: TargetArch) -> Result<WorkerSidecar, SidecarLocateError> {
        let env_override = std::env::var_os(ENV_WORKER_BIN).map(PathBuf::from);
        let current_exe = std::env::current_exe().ok();
        let cache_dir_override = std::env::var_os(ENV_CACHE_DIR).map(PathBuf::from);
        let xdg_cache_home = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
        let home_dir = std::env::var_os("HOME").map(PathBuf::from);
        self.locate_detailed_in(
            arch,
            &SidecarSearchEnv {
                env_override,
                current_exe: current_exe.as_deref(),
                current_dir: None,
                cache_dir_override: cache_dir_override.as_deref(),
                xdg_cache_home: xdg_cache_home.as_deref(),
                home_dir: home_dir.as_deref(),
            },
        )
    }

    pub fn locate_with(
        &self,
        arch: TargetArch,
        env_override: Option<PathBuf>,
        current_exe: Option<&Path>,
        current_dir: Option<&Path>,
        home_dir: Option<&Path>,
    ) -> Result<WorkerSidecar, ProviderError> {
        self.locate_detailed_in(
            arch,
            &SidecarSearchEnv {
                env_override,
                current_exe,
                current_dir,
                cache_dir_override: None,
                xdg_cache_home: None,
                home_dir,
            },
        )
        .map_err(ProviderError::from)
    }

    pub fn locate_detailed_in(
        &self,
        arch: TargetArch,
        env: &SidecarSearchEnv<'_>,
    ) -> Result<WorkerSidecar, SidecarLocateError> {
        let env_override = env.env_override.as_ref();
        let current_exe = env.current_exe;
        let cache_dir_override = env.cache_dir_override;
        let xdg_cache_home = env.xdg_cache_home;
        let home_dir = env.home_dir;
        if let Some(explicit) = env_override {
            if !explicit.is_file() {
                return Err(SidecarLocateError::InvalidBinary(format!(
                    "{ENV_WORKER_BIN}={} does not exist or is not a file",
                    explicit.display()
                )));
            }
            return load_verify_candidate(explicit, arch, SidecarOrigin::EnvOverride);
        }

        let filename = sidecar_filename(arch);
        let arch_str = arch.as_str();
        let triple = arch.musl_triple();
        let version = env!("CARGO_PKG_VERSION");

        let canonical_exe = current_exe.and_then(|p| fs::canonicalize(p).ok());
        let mut candidates: Vec<(PathBuf, SidecarOrigin)> = Vec::new();

        // 1. Canonical `../libexec/offrigd-linux-<arch>` relative to `current_exe()`
        //    (e.g., Homebrew `/opt/homebrew/bin/offrig` -> `../Cellar/offrig/<ver>/libexec/`).
        if let Some(ref canon) = canonical_exe
            && let Some(libexec) = libexec_dir_for_exe(canon)
        {
            push_unique(
                &mut candidates,
                libexec.join(&filename),
                SidecarOrigin::Libexec,
            );
        }

        // 2. Raw `../libexec/offrigd-linux-<arch>` relative to `current_exe()`.
        if let Some(exe) = current_exe
            && let Some(libexec) = libexec_dir_for_exe(exe)
        {
            push_unique(
                &mut candidates,
                libexec.join(&filename),
                SidecarOrigin::Libexec,
            );
        }

        // 3. Canonical & raw sibling `offrigd-linux-<arch>` beside `offrig`.
        if let Some(ref canon) = canonical_exe
            && let Some(dir) = canon.parent()
        {
            push_unique(&mut candidates, dir.join(&filename), SidecarOrigin::Sibling);
        }
        if let Some(exe) = current_exe
            && let Some(dir) = exe.parent()
        {
            push_unique(&mut candidates, dir.join(&filename), SidecarOrigin::Sibling);
        }

        // 4. Versioned cache (`$OFFRIG_CACHE_DIR` -> `$XDG_CACHE_HOME/offrig` -> `$HOME/.cache/offrig`).
        if let Some(cache_root) = resolve_cache_root(cache_dir_override, xdg_cache_home, home_dir) {
            push_unique(
                &mut candidates,
                cache_root.join("workers").join(version).join(&filename),
                SidecarOrigin::Cache,
            );
        }

        // 5. Dev-mode Cargo `target/<arch>-unknown-linux-musl/{release,debug}/offrigd`
        //    (searching ancestors of canonical_exe and current_exe only — never `current_dir`,
        //    so untrusted repositories cannot supply a trojanized `target/` sidecar).
        for root in find_target_dirs(canonical_exe.as_deref(), current_exe) {
            push_unique(
                &mut candidates,
                root.join(triple).join("release/offrigd"),
                SidecarOrigin::CargoTarget,
            );
            push_unique(
                &mut candidates,
                root.join(triple).join("debug/offrigd"),
                SidecarOrigin::CargoTarget,
            );
            if cfg!(target_os = "linux") && host_arch_matches(arch) {
                push_unique(
                    &mut candidates,
                    root.join("release/offrigd"),
                    SidecarOrigin::CargoTarget,
                );
                push_unique(
                    &mut candidates,
                    root.join("debug/offrigd"),
                    SidecarOrigin::CargoTarget,
                );
            }
        }

        // 6. Linux same-arch sibling `offrigd`.
        if cfg!(target_os = "linux") && host_arch_matches(arch) {
            if let Some(ref canon) = canonical_exe
                && let Some(dir) = canon.parent()
            {
                push_unique(&mut candidates, dir.join("offrigd"), SidecarOrigin::Sibling);
            }
            if let Some(exe) = current_exe
                && let Some(dir) = exe.parent()
            {
                push_unique(&mut candidates, dir.join("offrigd"), SidecarOrigin::Sibling);
            }
        }

        let mut invalid_notes = Vec::new();
        for (candidate, origin) in &candidates {
            if !candidate.is_file() {
                // Fail closed when `../libexec/offrigd.sha256` exists and lists this
                // sidecar while the binary itself is missing (ADR-0015).
                if *origin == SidecarOrigin::Libexec
                    && let Some(parent) = candidate.parent()
                {
                    let manifest_path = parent.join(SIDECAR_MANIFEST_FILENAME);
                    if manifest_path.exists() {
                        let content = fs::read_to_string(&manifest_path).map_err(|err| {
                            SidecarLocateError::ChecksumFailure(format!(
                                "failed reading SHA-256 manifest `{}`: {err}",
                                manifest_path.display()
                            ))
                        })?;
                        let entries = parse_sha256_manifest(&manifest_path, &content)?;
                        if entries.contains_key(&filename) {
                            return Err(SidecarLocateError::ChecksumFailure(format!(
                                "SHA-256 manifest `{}` lists `{filename}` but `{}` is missing \
                                 (refusing to fall back to unverified caches)",
                                manifest_path.display(),
                                candidate.display()
                            )));
                        }
                    }
                }
                continue;
            }

            match load_verify_candidate(candidate, arch, *origin) {
                Ok(sidecar) => return Ok(sidecar),
                // Checksum failures always fail closed and never fall through.
                Err(err @ SidecarLocateError::ChecksumFailure(_)) => return Err(err),
                Err(err) => invalid_notes.push(format!("{}: {err}", candidate.display())),
            }
        }

        let mut msg = format!(
            "no valid Linux {arch_str} `offrigd` Worker binary found.\n\
             Build one with:\n  cargo zigbuild --release -p offrigd --target {triple}\n\
             Or point {ENV_WORKER_BIN} to a compiled Linux {arch_str} `offrigd` binary."
        );
        if !invalid_notes.is_empty() {
            msg.push_str("\nRejected candidates:\n  ");
            msg.push_str(&invalid_notes.join("\n  "));
        }
        Err(SidecarLocateError::Missing(msg))
    }
}

fn push_unique(list: &mut Vec<(PathBuf, SidecarOrigin)>, path: PathBuf, origin: SidecarOrigin) {
    if !list.iter().any(|(existing, _)| existing == &path) {
        list.push((path, origin));
    }
}

fn libexec_dir_for_exe(exe: &Path) -> Option<PathBuf> {
    let bin_dir = exe.parent()?;
    let prefix = bin_dir.parent()?;
    Some(prefix.join("libexec"))
}

/// Resolve the user-local `offrig` cache root:
/// `$OFFRIG_CACHE_DIR` → absolute `$XDG_CACHE_HOME/offrig` → `$HOME/.cache/offrig`.
pub fn resolve_cache_root(
    cache_dir_override: Option<&Path>,
    xdg_cache_home: Option<&Path>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(explicit) = cache_dir_override
        && !explicit.as_os_str().is_empty()
    {
        return Some(explicit.to_path_buf());
    }
    if let Some(xdg) = xdg_cache_home
        && xdg.is_absolute()
    {
        return Some(xdg.join("offrig"));
    }
    if let Some(home) = home_dir
        && !home.as_os_str().is_empty()
    {
        return Some(home.join(".cache").join("offrig"));
    }
    None
}

fn host_arch_matches(arch: TargetArch) -> bool {
    TargetArch::parse(std::env::consts::ARCH) == Some(arch)
}

fn find_target_dirs(canonical_exe: Option<&Path>, current_exe: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for start in [canonical_exe, current_exe].into_iter().flatten() {
        for anc in start.ancestors() {
            let candidate = if anc.file_name().and_then(|n| n.to_str()) == Some("target") {
                anc.to_path_buf()
            } else {
                anc.join("target")
            };
            if candidate.is_dir() && !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
    }
    dirs
}

fn load_verify_candidate(
    path: &Path,
    expected_arch: TargetArch,
    origin: SidecarOrigin,
) -> Result<WorkerSidecar, SidecarLocateError> {
    let manifest_path = path.parent().map(|dir| dir.join(SIDECAR_MANIFEST_FILENAME));
    let expected_sha = if let Some(ref mpath) = manifest_path
        && mpath.exists()
    {
        let content = fs::read_to_string(mpath).map_err(|err| {
            SidecarLocateError::ChecksumFailure(format!(
                "failed reading SHA-256 manifest `{}`: {err}",
                mpath.display()
            ))
        })?;
        let entries = parse_sha256_manifest(mpath, &content)?;
        let fname = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            SidecarLocateError::ChecksumFailure(format!(
                "sidecar path `{}` has no valid UTF-8 filename for manifest lookup",
                path.display()
            ))
        })?;
        let expected = entries.get(fname).cloned().ok_or_else(|| {
            SidecarLocateError::ChecksumFailure(format!(
                "SHA-256 manifest `{}` does not contain an entry for `{fname}`",
                mpath.display()
            ))
        })?;
        Some((mpath.clone(), expected))
    } else {
        None
    };

    let bytes = fs::read(path).map_err(|err| {
        SidecarLocateError::InvalidBinary(format!("failed reading `{}`: {err}", path.display()))
    })?;
    let actual_sha = sha256_hex(&bytes);

    let checksum_status = if let Some((mpath, expected)) = expected_sha {
        if actual_sha != expected {
            return Err(SidecarLocateError::ChecksumFailure(format!(
                "SHA-256 mismatch for `{}` against `{}` (expected {expected}, got {actual_sha})",
                path.display(),
                mpath.display()
            )));
        }
        SidecarChecksumStatus::Verified
    } else {
        SidecarChecksumStatus::Unverified
    };

    verify_linux_elf_bytes(path, &bytes, expected_arch)?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    Ok(WorkerSidecar {
        path: path.to_path_buf(),
        arch: expected_arch,
        fingerprint: format!("{PROTOCOL_VERSION}:{hash}"),
        sha256: actual_sha,
        checksum_status,
        origin,
        bytes,
    })
}

pub fn verify_linux_elf_bytes(
    path: &Path,
    bytes: &[u8],
    expected_arch: TargetArch,
) -> Result<(), SidecarLocateError> {
    if bytes.len() < 20 {
        return Err(SidecarLocateError::InvalidBinary(format!(
            "failed reading ELF header from `{}`: file too short ({} bytes)",
            path.display(),
            bytes.len()
        )));
    }
    let header = &bytes[..20];
    if header[0..4] != ELF_MAGIC {
        return Err(SidecarLocateError::InvalidBinary(format!(
            "`{}` is not a Linux ELF binary (wrong magic header; refusing to upload host/non-ELF binary)",
            path.display()
        )));
    }
    if header[4] != ELF_CLASS_64 || header[5] != ELF_DATA_LSB {
        return Err(SidecarLocateError::InvalidBinary(format!(
            "`{}` is not a 64-bit little-endian ELF binary",
            path.display()
        )));
    }
    let machine = u16::from_le_bytes([header[18], header[19]]);
    let actual_arch = match machine {
        EM_X86_64 => Some(TargetArch::X86_64),
        EM_AARCH64 => Some(TargetArch::Aarch64),
        _ => None,
    };
    if actual_arch != Some(expected_arch) {
        return Err(SidecarLocateError::InvalidBinary(format!(
            "`{}` has ELF architecture {:?} (e_machine=0x{machine:04x}), expected Linux {}",
            path.display(),
            actual_arch.map(TargetArch::as_str).unwrap_or("unknown"),
            expected_arch.as_str()
        )));
    }
    Ok(())
}

/// Validate that `path` is a 64-bit little-endian Linux ELF binary matching `expected_arch`
/// and return its bytes, SHA-256 digest, and `<PROTOCOL_VERSION>:<blake3>` fingerprint.
pub fn load_and_verify_linux_elf(
    path: &Path,
    expected_arch: TargetArch,
) -> Result<WorkerSidecar, ProviderError> {
    // Validate ELF header first before reading arbitrarily large invalid files.
    let mut header = [0u8; 20];
    let mut file = File::open(path).map_err(|err| {
        ProviderError::WorkerSidecar(format!("failed opening `{}`: {err}", path.display()))
    })?;
    file.read_exact(&mut header).map_err(|err| {
        ProviderError::WorkerSidecar(format!(
            "failed reading ELF header from `{}`: {err}",
            path.display()
        ))
    })?;
    verify_linux_elf_bytes(path, &header, expected_arch).map_err(ProviderError::from)?;
    load_verify_candidate(path, expected_arch, SidecarOrigin::EnvOverride)
        .map_err(ProviderError::from)
}

/// Build a minimal tar archive placing `bytes` at `archive_path` (`root:root`, `0755`).
pub fn pack_worker_archive(archive_path: &str, bytes: &[u8]) -> Result<Vec<u8>, ProviderError> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    builder
        .append_data(&mut header, archive_path, bytes)
        .map_err(|err| ProviderError::WorkerSidecar(format!("failed packing worker tar: {err}")))?;
    builder
        .into_inner()
        .map_err(|err| ProviderError::WorkerSidecar(format!("failed finalizing worker tar: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir()
                .join(format!("offrig-sidecar-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fake_elf(machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELF_CLASS_64;
        buf[5] = ELF_DATA_LSB;
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf
    }

    #[test]
    fn verifies_elf_architecture_and_rejects_macho_or_wrong_arch() {
        let dir = TempDir::new("elf");

        let arm_bin = dir.0.join("offrigd-linux-aarch64");
        fs::write(&arm_bin, fake_elf(EM_AARCH64)).unwrap();
        let ok = load_and_verify_linux_elf(&arm_bin, TargetArch::Aarch64).unwrap();
        assert!(ok.fingerprint.starts_with(&format!("{PROTOCOL_VERSION}:")));
        assert_eq!(ok.sha256.len(), 64);
        assert_eq!(ok.checksum_status, SidecarChecksumStatus::Unverified);

        let wrong_arch = load_and_verify_linux_elf(&arm_bin, TargetArch::X86_64).unwrap_err();
        assert!(wrong_arch.to_string().contains("expected Linux x86_64"));

        let macho_bin = dir.0.join("macho");
        fs::write(
            &macho_bin,
            [
                0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .unwrap();
        let not_elf = load_and_verify_linux_elf(&macho_bin, TargetArch::Aarch64).unwrap_err();
        assert!(not_elf.to_string().contains("not a Linux ELF binary"));
    }

    #[test]
    fn resolves_canonical_libexec_through_homebrew_symlink_and_verifies_sha256() {
        let tmp = TempDir::new("homebrew-libexec");
        let cellar_bin = tmp.0.join("Cellar/offrig/0.1.0/bin");
        let cellar_libexec = tmp.0.join("Cellar/offrig/0.1.0/libexec");
        let brew_bin = tmp.0.join("bin");
        fs::create_dir_all(&cellar_bin).unwrap();
        fs::create_dir_all(&cellar_libexec).unwrap();
        fs::create_dir_all(&brew_bin).unwrap();

        let real_exe = cellar_bin.join("offrig");
        fs::write(&real_exe, b"fake-cli").unwrap();
        let link_exe = brew_bin.join("offrig");
        symlink(&real_exe, &link_exe).unwrap();

        let arm_bytes = fake_elf(EM_AARCH64);
        let x86_bytes = fake_elf(EM_X86_64);
        fs::write(cellar_libexec.join("offrigd-linux-aarch64"), &arm_bytes).unwrap();
        fs::write(cellar_libexec.join("offrigd-linux-x86_64"), &x86_bytes).unwrap();
        let manifest = format!(
            "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
            sha256_hex(&arm_bytes),
            sha256_hex(&x86_bytes)
        );
        fs::write(cellar_libexec.join(SIDECAR_MANIFEST_FILENAME), manifest).unwrap();

        let locator = WorkerSidecarLocator;
        let sc = locator
            .locate_detailed_in(
                TargetArch::X86_64,
                &SidecarSearchEnv {
                    current_exe: Some(&link_exe),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(sc.origin, SidecarOrigin::Libexec);
        assert_eq!(sc.checksum_status, SidecarChecksumStatus::Verified);
        assert_eq!(sc.sha256, sha256_hex(&x86_bytes));
        assert_eq!(
            fs::canonicalize(&sc.path).unwrap(),
            fs::canonicalize(cellar_libexec.join("offrigd-linux-x86_64")).unwrap()
        );
    }

    #[test]
    fn checksum_mismatch_fails_closed_without_falling_through_to_cache() {
        let tmp = TempDir::new("checksum-fail-closed");
        let bin_dir = tmp.0.join("prefix/bin");
        let libexec = tmp.0.join("prefix/libexec");
        let cache_dir = tmp.0.join("cache");
        let cache_workers = cache_dir.join("workers").join(env!("CARGO_PKG_VERSION"));
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&libexec).unwrap();
        fs::create_dir_all(&cache_workers).unwrap();

        let exe = bin_dir.join("offrig");
        fs::write(&exe, b"cli").unwrap();
        let bytes = fake_elf(EM_X86_64);
        fs::write(libexec.join("offrigd-linux-x86_64"), &bytes).unwrap();
        fs::write(
            libexec.join(SIDECAR_MANIFEST_FILENAME),
            format!("{}  offrigd-linux-x86_64\n", "0".repeat(64)),
        )
        .unwrap();
        // Plant a valid unverified fallback in cache to prove we do NOT fall through.
        fs::write(cache_workers.join("offrigd-linux-x86_64"), &bytes).unwrap();

        let err = WorkerSidecarLocator
            .locate_detailed_in(
                TargetArch::X86_64,
                &SidecarSearchEnv {
                    current_exe: Some(&exe),
                    cache_dir_override: Some(&cache_dir),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, SidecarLocateError::ChecksumFailure(_)),
            "{err:?}"
        );
        assert!(err.to_string().contains("SHA-256 mismatch"), "{err}");
    }

    #[test]
    fn missing_libexec_binary_listed_in_manifest_fails_closed() {
        let tmp = TempDir::new("missing-manifest-entry");
        let bin_dir = tmp.0.join("prefix/bin");
        let libexec = tmp.0.join("prefix/libexec");
        let cache_dir = tmp.0.join("cache");
        let cache_workers = cache_dir.join("workers").join(env!("CARGO_PKG_VERSION"));
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&libexec).unwrap();
        fs::create_dir_all(&cache_workers).unwrap();

        let exe = bin_dir.join("offrig");
        fs::write(&exe, b"cli").unwrap();
        let bytes = fake_elf(EM_AARCH64);
        fs::write(
            libexec.join(SIDECAR_MANIFEST_FILENAME),
            format!("{}  offrigd-linux-aarch64\n", sha256_hex(&bytes)),
        )
        .unwrap();
        // Valid fallback in cache must NOT mask a missing listed libexec binary.
        fs::write(cache_workers.join("offrigd-linux-aarch64"), &bytes).unwrap();

        let err = WorkerSidecarLocator
            .locate_detailed_in(
                TargetArch::Aarch64,
                &SidecarSearchEnv {
                    current_exe: Some(&exe),
                    cache_dir_override: Some(&cache_dir),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, SidecarLocateError::ChecksumFailure(_)),
            "{err:?}"
        );
        assert!(err.to_string().contains("is missing"), "{err}");
    }

    #[test]
    fn rejects_malformed_or_missing_entry_in_manifest() {
        let tmp = TempDir::new("bad-manifest");
        let mpath = tmp.0.join(SIDECAR_MANIFEST_FILENAME);
        assert!(parse_sha256_manifest(&mpath, "not-a-hash  offrigd-linux-x86_64\n").is_err());
        assert!(parse_sha256_manifest(&mpath, "").is_err());
        assert!(
            parse_sha256_manifest(&mpath, &format!("{}  ../escape\n", "a".repeat(64))).is_err()
        );
        let parsed = parse_sha256_manifest(
            &mpath,
            &format!("{} *./offrigd-linux-x86_64\n", "A".repeat(64)),
        )
        .unwrap();
        assert_eq!(parsed["offrigd-linux-x86_64"], "a".repeat(64));
    }

    #[test]
    fn never_searches_current_dir_target_while_preserving_current_exe_target_lookup() {
        let tmp = TempDir::new("p1-08-no-cwd-target");
        let untrusted_repo = tmp.0.join("untrusted-repo");
        let untrusted_sub = untrusted_repo.join("nested");
        let untrusted_target = untrusted_repo.join("target/x86_64-unknown-linux-musl/release");
        let install_bin = tmp.0.join("install/bin");
        fs::create_dir_all(&untrusted_sub).unwrap();
        fs::create_dir_all(&untrusted_target).unwrap();
        fs::create_dir_all(&install_bin).unwrap();

        let installed_exe = install_bin.join("offrig");
        fs::write(&installed_exe, b"cli").unwrap();
        let bytes = fake_elf(EM_X86_64);
        fs::write(untrusted_target.join("offrigd"), &bytes).unwrap();

        // Untrusted repo's `target/.../offrigd` must never be loaded via `current_dir`.
        let err = WorkerSidecarLocator
            .locate_detailed_in(
                TargetArch::X86_64,
                &SidecarSearchEnv {
                    current_exe: Some(&installed_exe),
                    current_dir: Some(&untrusted_sub),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err, SidecarLocateError::Missing(_)), "{err:?}");

        // Dev-mode lookup relative to `current_exe` ancestors continues to work.
        let dev_ws = tmp.0.join("dev-workspace");
        let dev_exe_dir = dev_ws.join("target/debug");
        let dev_sidecar_dir = dev_ws.join("target/x86_64-unknown-linux-musl/release");
        fs::create_dir_all(&dev_exe_dir).unwrap();
        fs::create_dir_all(&dev_sidecar_dir).unwrap();
        let dev_exe = dev_exe_dir.join("offrig");
        fs::write(&dev_exe, b"dev-cli").unwrap();
        let dev_sidecar = dev_sidecar_dir.join("offrigd");
        fs::write(&dev_sidecar, &bytes).unwrap();

        let found = WorkerSidecarLocator
            .locate_detailed_in(
                TargetArch::X86_64,
                &SidecarSearchEnv {
                    current_exe: Some(&dev_exe),
                    current_dir: Some(&untrusted_sub),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(found.origin, SidecarOrigin::CargoTarget);
        assert_eq!(
            fs::canonicalize(&found.path).unwrap(),
            fs::canonicalize(&dev_sidecar).unwrap()
        );
    }
}
