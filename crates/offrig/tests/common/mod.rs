#![allow(dead_code)]

pub mod provider_conformance;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// macOS `sockaddr_un.sun_path` is 104 bytes including the trailing NUL terminator,
/// leaving at most 103 path bytes.
pub const MACOS_MAX_SUN_PATH_BYTES: usize = 103;

static SOCKET_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OffrigdBuildLayout {
    pub(crate) expected_bin: PathBuf,
    pub(crate) target_dir: PathBuf,
    pub(crate) profile: String,
    pub(crate) target_triple: Option<String>,
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn looks_like_target_triple(name: &str, host_arch: &str, host_os: &str) -> bool {
    let mut parts = name.split('-');
    let Some(arch) = parts.next() else {
        return false;
    };
    if arch != host_arch {
        return false;
    }
    let rest: Vec<&str> = parts.filter(|p| !p.is_empty()).collect();
    if rest.len() < 2 {
        return false;
    }
    let expected_os_token = match host_os {
        "macos" => "darwin",
        other => other,
    };
    rest.contains(&expected_os_token)
}

pub(crate) fn resolve_offrigd_build_layout(
    offrig_exe: &Path,
    env_target_dir: Option<&Path>,
    workspace_root: &Path,
    current_dir: Option<&Path>,
) -> OffrigdBuildLayout {
    resolve_offrigd_build_layout_for_host(
        offrig_exe,
        env_target_dir,
        workspace_root,
        current_dir,
        std::env::consts::ARCH,
        std::env::consts::OS,
    )
}

pub(crate) fn resolve_offrigd_build_layout_for_host(
    offrig_exe: &Path,
    env_target_dir: Option<&Path>,
    workspace_root: &Path,
    current_dir: Option<&Path>,
    host_arch: &str,
    host_os: &str,
) -> OffrigdBuildLayout {
    let profile_dir = offrig_exe
        .parent()
        .expect("CARGO_BIN_EXE_offrig must have a parent profile directory");
    let profile = profile_dir
        .file_name()
        .and_then(|s| s.to_str())
        .expect("profile directory name must be valid UTF-8")
        .to_string();
    let expected_bin = profile_dir.join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));

    let parent1 = profile_dir
        .parent()
        .expect("profile directory must have a parent target directory");

    let mut env_candidates: Vec<PathBuf> = Vec::new();
    if let Some(raw_td) = env_target_dir {
        if raw_td.is_absolute() {
            env_candidates.push(raw_td.to_path_buf());
        } else {
            if let Some(cwd) = current_dir {
                env_candidates.push(cwd.join(raw_td));
            }
            env_candidates.push(workspace_root.join(raw_td));
        }
    }

    let (target_dir, target_triple) = if env_candidates
        .iter()
        .any(|c| paths_refer_to_same_dir(parent1, c))
    {
        (parent1.to_path_buf(), None)
    } else if let Some(parent2) = parent1.parent().filter(|p2| {
        env_candidates
            .iter()
            .any(|c| paths_refer_to_same_dir(p2, c))
    }) {
        let triple = parent1
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned);
        (parent2.to_path_buf(), triple)
    } else if let Some((parent2, triple)) = parent1.parent().and_then(|p2| {
        let name = parent1.file_name().and_then(|s| s.to_str())?;
        looks_like_target_triple(name, host_arch, host_os).then(|| (p2, name.to_string()))
    }) {
        (parent2.to_path_buf(), Some(triple))
    } else {
        (parent1.to_path_buf(), None)
    };

    OffrigdBuildLayout {
        expected_bin,
        target_dir,
        profile,
        target_triple,
    }
}

/// Ensures the host `offrigd` Worker binary is built and up to date beside
/// `CARGO_BIN_EXE_offrig`, returning its path.
///
/// Guarded by a process-wide `OnceLock` so parallel tests within one test binary
/// serialize cleanly and never race on Cargo's build directory. Runs `cargo build`
/// once per test binary invocation so clean worktrees, custom `CARGO_TARGET_DIR`
/// values (absolute or relative), and edits to `crates/offrigd/` always yield a
/// fresh binary.
pub fn offrigd_bin() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let offrig_exe = PathBuf::from(env!("CARGO_BIN_EXE_offrig"));
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let workspace_root = manifest_dir
                .parent()
                .and_then(Path::parent)
                .expect("crates/offrig must live two levels under workspace root");
            let env_target_dir = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from);
            let current_dir = std::env::current_dir().ok();
            let layout = resolve_offrigd_build_layout(
                &offrig_exe,
                env_target_dir.as_deref(),
                workspace_root,
                current_dir.as_deref(),
            );

            let mut cmd = Command::new(env!("CARGO"));
            cmd.args([
                "build", "--locked", "--quiet", "-p", "offrigd", "--bin", "offrigd",
            ])
            .current_dir(workspace_root)
            .env("CARGO_TARGET_DIR", &layout.target_dir);

            match layout.profile.as_str() {
                "debug" => {}
                "release" => {
                    cmd.arg("--release");
                }
                other => {
                    cmd.args(["--profile", other]);
                }
            }
            if let Some(triple) = &layout.target_triple {
                cmd.args(["--target", triple]);
            }

            let output = cmd
                .output()
                .expect("failed to invoke cargo build --locked -p offrigd --bin offrigd");
            assert!(
                output.status.success(),
                "cargo build --locked -p offrigd --bin offrigd failed (status={:?}, target_dir={}):\nstdout:\n{}\nstderr:\n{}",
                output.status.code(),
                layout.target_dir.display(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            assert!(
                layout.expected_bin.is_file(),
                "expected host offrigd binary at {} after cargo build",
                layout.expected_bin.display()
            );
            layout.expected_bin
        })
        .clone()
}

/// Asserts that `path` fits within macOS's 104-byte `SUN_LEN` (`sun_path` max 103 bytes
/// plus NUL terminator). Enforced on all platforms so Linux-only test runs still catch
/// macOS socket path overflows.
pub fn assert_unix_socket_path_fits(path: &Path) {
    let bytes = path.as_os_str().as_encoded_bytes().len();
    assert!(
        bytes <= MACOS_MAX_SUN_PATH_BYTES,
        "Unix socket path {} is {bytes} bytes, exceeding MACOS_MAX_SUN_PATH_BYTES ({MACOS_MAX_SUN_PATH_BYTES} bytes, macOS 104-byte SUN_LEN cap); use common::SocketTempDir or shorten the socket path",
        path.display()
    );
}

/// Compact RAII temporary directory anchored under `/tmp` on Unix (`< 30`-byte base path)
/// so Unix domain socket paths stay comfortably under macOS's 104-byte `SUN_LEN` cap.
pub struct SocketTempDir {
    path: PathBuf,
}

impl SocketTempDir {
    pub fn new() -> Self {
        let seq = SOCKET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();

        let path = base.join(format!("or-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .unwrap_or_else(|e| panic!("failed to create socket temp dir {}: {e}", path.display()));
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Joins `rel` onto this directory, validates it fits within `MACOS_MAX_SUN_PATH_BYTES`,
    /// and returns the resulting socket path.
    pub fn socket_path(&self, rel: impl AsRef<Path>) -> PathBuf {
        let sock = self.path.join(rel);
        assert_unix_socket_path_fits(&sock);
        sock
    }
}

impl Default for SocketTempDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SocketTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
