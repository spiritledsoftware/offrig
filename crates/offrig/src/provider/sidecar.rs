use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use offrig_protocol::PROTOCOL_VERSION;

use crate::provider::{ProviderError, TargetArch};

pub const ENV_WORKER_BIN: &str = "OFFRIG_WORKER_BIN";

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// Validated static Linux `offrigd` **Worker** binary ready for **Sandbox** upload.
#[derive(Debug, Clone)]
pub struct WorkerSidecar {
    pub path: PathBuf,
    pub arch: TargetArch,
    pub fingerprint: String,
    pub bytes: Vec<u8>,
}

/// Locates and validates the static Linux `offrigd` sidecar for a **Rig**'s target architecture.
#[derive(Debug, Default, Clone)]
pub struct WorkerSidecarLocator;

impl WorkerSidecarLocator {
    pub fn locate(&self, arch: TargetArch) -> Result<WorkerSidecar, ProviderError> {
        let env_override = std::env::var_os(ENV_WORKER_BIN).map(PathBuf::from);
        let current_exe = std::env::current_exe().ok();
        let current_dir = std::env::current_dir().ok();
        let home_dir = std::env::var_os("HOME").map(PathBuf::from);
        self.locate_with(
            arch,
            env_override,
            current_exe.as_deref(),
            current_dir.as_deref(),
            home_dir.as_deref(),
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
        if let Some(explicit) = env_override {
            if !explicit.is_file() {
                return Err(ProviderError::WorkerSidecar(format!(
                    "{ENV_WORKER_BIN}={} does not exist or is not a file",
                    explicit.display()
                )));
            }
            return load_and_verify_linux_elf(&explicit, arch);
        }

        let mut candidates: Vec<PathBuf> = Vec::new();
        let arch_str = arch.as_str();
        let triple = arch.musl_triple();
        let version = env!("CARGO_PKG_VERSION");

        // 1. Sibling `offrigd-linux-<arch>` beside `offrig`.
        if let Some(exe) = current_exe
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join(format!("offrigd-linux-{arch_str}")));
        }

        // 2. Versioned cache `~/.cache/offrig/workers/<version>/offrigd-linux-<arch>`.
        if let Some(home) = home_dir {
            candidates.push(
                home.join(".cache/offrig/workers")
                    .join(version)
                    .join(format!("offrigd-linux-{arch_str}")),
            );
        }

        // 3. Dev-mode Cargo `target/<arch>-unknown-linux-musl/{release,debug}/offrigd`
        //    (searching ancestors of current_exe and current_dir).
        for root in find_target_dirs(current_exe, current_dir) {
            candidates.push(root.join(triple).join("release/offrigd"));
            candidates.push(root.join(triple).join("debug/offrigd"));
            if cfg!(target_os = "linux") && host_arch_matches(arch) {
                candidates.push(root.join("release/offrigd"));
                candidates.push(root.join("debug/offrigd"));
            }
        }

        if cfg!(target_os = "linux")
            && host_arch_matches(arch)
            && let Some(exe) = current_exe
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("offrigd"));
        }

        let mut invalid_notes = Vec::new();
        for candidate in &candidates {
            if !candidate.is_file() {
                continue;
            }
            match load_and_verify_linux_elf(candidate, arch) {
                Ok(sidecar) => return Ok(sidecar),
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
        Err(ProviderError::WorkerSidecar(msg))
    }
}

fn host_arch_matches(arch: TargetArch) -> bool {
    TargetArch::parse(std::env::consts::ARCH) == Some(arch)
}

fn find_target_dirs(current_exe: Option<&Path>, current_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for start in [current_exe, current_dir].into_iter().flatten() {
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

/// Validate that `path` is a 64-bit little-endian Linux ELF binary matching `expected_arch`
/// and return its bytes + `<PROTOCOL_VERSION>:<blake3>` fingerprint.
pub fn load_and_verify_linux_elf(
    path: &Path,
    expected_arch: TargetArch,
) -> Result<WorkerSidecar, ProviderError> {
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

    if header[0..4] != ELF_MAGIC {
        return Err(ProviderError::WorkerSidecar(format!(
            "`{}` is not a Linux ELF binary (wrong magic header; refusing to upload host/non-ELF binary)",
            path.display()
        )));
    }
    if header[4] != ELF_CLASS_64 || header[5] != ELF_DATA_LSB {
        return Err(ProviderError::WorkerSidecar(format!(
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
        return Err(ProviderError::WorkerSidecar(format!(
            "`{}` has ELF architecture {:?} (e_machine=0x{machine:04x}), expected Linux {}",
            path.display(),
            actual_arch.map(TargetArch::as_str).unwrap_or("unknown"),
            expected_arch.as_str()
        )));
    }

    let bytes = fs::read(path).map_err(|err| {
        ProviderError::WorkerSidecar(format!("failed reading `{}`: {err}", path.display()))
    })?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    Ok(WorkerSidecar {
        path: path.to_path_buf(),
        arch: expected_arch,
        fingerprint: format!("{PROTOCOL_VERSION}:{hash}"),
        bytes,
    })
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
        let dir = std::env::temp_dir().join(format!("offrig-sidecar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let arm_bin = dir.join("offrigd-linux-aarch64");
        fs::write(&arm_bin, fake_elf(EM_AARCH64)).unwrap();
        let ok = load_and_verify_linux_elf(&arm_bin, TargetArch::Aarch64).unwrap();
        assert!(ok.fingerprint.starts_with(&format!("{PROTOCOL_VERSION}:")));

        let wrong_arch = load_and_verify_linux_elf(&arm_bin, TargetArch::X86_64).unwrap_err();
        assert!(wrong_arch.to_string().contains("expected Linux x86_64"));

        let macho_bin = dir.join("macho");
        fs::write(
            &macho_bin,
            [
                0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .unwrap();
        let not_elf = load_and_verify_linux_elf(&macho_bin, TargetArch::Aarch64).unwrap_err();
        assert!(not_elf.to_string().contains("not a Linux ELF binary"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_sidecar_error_names_zigbuild_command() {
        let locator = WorkerSidecarLocator;
        let err = locator
            .locate_with(TargetArch::X86_64, None, None, None, None)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("cargo zigbuild --release -p offrigd --target x86_64-unknown-linux-musl"),
            "unexpected error: {err}"
        );
    }
}
