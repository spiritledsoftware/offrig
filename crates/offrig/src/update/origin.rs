//! Install-origin classification and prefix ownership/writability guardrails (`ADR-0022`).

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::OffrigError;
use crate::provider::sidecar::SIDECAR_MANIFEST_FILENAME;

static PROBE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Classified installation manager or layout owning the running `offrig` executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOrigin {
    Standalone,
    Homebrew,
    Nix,
    Mise,
    Asdf,
    Aqua,
    CargoTarget,
    Cargo,
    SystemPackage,
    UnsupportedLayout,
}

impl InstallOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Homebrew => "homebrew",
            Self::Nix => "nix",
            Self::Mise => "mise",
            Self::Asdf => "asdf",
            Self::Aqua => "aqua",
            Self::CargoTarget => "cargo_target",
            Self::Cargo => "cargo",
            Self::SystemPackage => "system_package",
            Self::UnsupportedLayout => "unsupported_layout",
        }
    }

    /// Concrete remediation CLI command when a single canonical manager command exists.
    pub fn remediation_command(self) -> Option<&'static str> {
        match self {
            Self::Homebrew => Some("brew upgrade offrig"),
            Self::Mise => Some("mise upgrade offrig"),
            Self::Aqua => Some("aqua update"),
            Self::CargoTarget => Some("cargo build --release -p offrig"),
            Self::Cargo => Some("cargo install --locked offrig"),
            Self::Standalone
            | Self::Nix
            | Self::Asdf
            | Self::SystemPackage
            | Self::UnsupportedLayout => None,
        }
    }

    /// Human-readable guidance phrase for refusals and passive update notices.
    pub fn update_instruction(self) -> String {
        match self {
            Self::Standalone => "run 'offrig update'".to_string(),
            Self::Homebrew | Self::Mise | Self::Aqua | Self::Cargo | Self::CargoTarget => {
                let cmd = self
                    .remediation_command()
                    .expect("manager origin has remediation command");
                format!("run '{cmd}'")
            }
            Self::Nix => "update via Nix".to_string(),
            Self::Asdf => "update via asdf".to_string(),
            Self::SystemPackage => "update via your package manager".to_string(),
            Self::UnsupportedLayout => "reinstall via https://offrig.dev/install.sh".to_string(),
        }
    }

    pub fn is_standalone(self) -> bool {
        self == Self::Standalone
    }
}

/// Canonicalized executable path, classified origin, and `<prefix>` (when `<prefix>/bin/offrig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedInstall {
    pub origin: InstallOrigin,
    pub canonical_exe: PathBuf,
    pub prefix: Option<PathBuf>,
}

/// Classify `raw_exe` using canonicalized paths and canonicalized manager-root environment
/// variables (`Path::starts_with` / `Path::components`).
pub fn detect_install_origin_with_env<F>(raw_exe: &Path, mut env_lookup: F) -> DetectedInstall
where
    F: FnMut(&str) -> Option<String>,
{
    let canonical_exe = fs::canonicalize(raw_exe).unwrap_or_else(|_| raw_exe.to_path_buf());
    let home = non_empty_path(&mut env_lookup, "HOME");
    let xdg_data_home =
        non_empty_path(&mut env_lookup, "XDG_DATA_HOME").filter(|p| p.is_absolute());

    // 1. Homebrew (`*/Cellar/offrig/*`, `$HOMEBREW_CELLAR/offrig/*`).
    let is_homebrew = has_component_pair(&canonical_exe, "Cellar", "offrig")
        || non_empty_path(&mut env_lookup, "HOMEBREW_CELLAR")
            .map(|c| canon_or_raw(c.join("offrig")))
            .is_some_and(|root| canonical_exe.starts_with(&root));
    if is_homebrew {
        return DetectedInstall {
            origin: InstallOrigin::Homebrew,
            canonical_exe,
            prefix: None,
        };
    }

    // 2. Nix store (`/nix/store/*`).
    if canonical_exe.starts_with(Path::new("/nix/store")) {
        return DetectedInstall {
            origin: InstallOrigin::Nix,
            canonical_exe,
            prefix: None,
        };
    }

    // 3. mise (`*/mise/installs/*`, `$MISE_DATA_DIR/installs/*`, `$MISE_INSTALLS_DIR/*`).
    let mut mise_roots = Vec::new();
    if let Some(d) = non_empty_path(&mut env_lookup, "MISE_INSTALLS_DIR") {
        mise_roots.push(canon_or_raw(d));
    }
    if let Some(d) = non_empty_path(&mut env_lookup, "MISE_DATA_DIR") {
        mise_roots.push(canon_or_raw(d.join("installs")));
    }
    if let Some(ref xdg) = xdg_data_home {
        mise_roots.push(canon_or_raw(xdg.join("mise").join("installs")));
    }
    if let Some(ref h) = home {
        mise_roots.push(canon_or_raw(h.join(".local/share/mise/installs")));
    }
    if has_component_pair(&canonical_exe, "mise", "installs")
        || mise_roots.iter().any(|r| canonical_exe.starts_with(r))
    {
        return DetectedInstall {
            origin: InstallOrigin::Mise,
            canonical_exe,
            prefix: None,
        };
    }

    // 4. asdf (`*/.asdf/installs/*`, `$ASDF_DATA_DIR/installs/*`).
    let mut asdf_roots = Vec::new();
    if let Some(d) = non_empty_path(&mut env_lookup, "ASDF_DATA_DIR") {
        asdf_roots.push(canon_or_raw(d.join("installs")));
    }
    if let Some(ref h) = home {
        asdf_roots.push(canon_or_raw(h.join(".asdf/installs")));
    }
    if has_component_pair(&canonical_exe, ".asdf", "installs")
        || asdf_roots.iter().any(|r| canonical_exe.starts_with(r))
    {
        return DetectedInstall {
            origin: InstallOrigin::Asdf,
            canonical_exe,
            prefix: None,
        };
    }

    // 5. aqua (`*/aquaproj-aqua/pkgs/*`, `*/aqua/pkgs/*`, `$AQUA_ROOT_DIR/pkgs/*`).
    let mut aqua_roots = Vec::new();
    if let Some(d) = non_empty_path(&mut env_lookup, "AQUA_ROOT_DIR") {
        aqua_roots.push(canon_or_raw(d.join("pkgs")));
    }
    if let Some(ref xdg) = xdg_data_home {
        aqua_roots.push(canon_or_raw(xdg.join("aquaproj-aqua").join("pkgs")));
    }
    if let Some(ref h) = home {
        aqua_roots.push(canon_or_raw(h.join(".local/share/aquaproj-aqua/pkgs")));
    }
    if has_component_pair(&canonical_exe, "aquaproj-aqua", "pkgs")
        || has_component_pair(&canonical_exe, "aqua", "pkgs")
        || aqua_roots.iter().any(|r| canonical_exe.starts_with(r))
    {
        return DetectedInstall {
            origin: InstallOrigin::Aqua,
            canonical_exe,
            prefix: None,
        };
    }

    // 6. Cargo dev build (`.../target/(<triple>/)?(debug|release)/offrig` with `CACHEDIR.TAG`
    //    or ancestor `Cargo.toml`).
    if is_cargo_target_binary(&canonical_exe) {
        return DetectedInstall {
            origin: InstallOrigin::CargoTarget,
            canonical_exe,
            prefix: None,
        };
    }

    // 7. `cargo install` (`$CARGO_HOME/bin` / `~/.cargo/bin` lacking `../libexec/offrigd.sha256`).
    let mut cargo_bins = Vec::new();
    if let Some(c) = non_empty_path(&mut env_lookup, "CARGO_HOME") {
        cargo_bins.push(canon_or_raw(c.join("bin")));
    }
    if let Some(ref h) = home {
        cargo_bins.push(canon_or_raw(h.join(".cargo/bin")));
    }
    if let Some(cbin) = cargo_bins
        .iter()
        .find(|cbin| canonical_exe.parent() == Some(cbin.as_path()))
    {
        let has_libexec_manifest = cbin.parent().is_some_and(|prefix| {
            prefix
                .join("libexec")
                .join(SIDECAR_MANIFEST_FILENAME)
                .is_file()
        });
        if !has_libexec_manifest {
            return DetectedInstall {
                origin: InstallOrigin::Cargo,
                canonical_exe,
                prefix: None,
            };
        }
    }

    // 8. System package directories (`/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/opt/local/bin`).
    if let Some(parent) = canonical_exe.parent() {
        let system_dirs = [
            Path::new("/bin"),
            Path::new("/usr/bin"),
            Path::new("/sbin"),
            Path::new("/usr/sbin"),
            Path::new("/opt/local/bin"),
        ];
        let is_system = system_dirs
            .iter()
            .any(|sys| parent == *sys || fs::canonicalize(sys).ok().as_deref() == Some(parent));
        if is_system {
            return DetectedInstall {
                origin: InstallOrigin::SystemPackage,
                canonical_exe,
                prefix: None,
            };
        }
    }

    // 9. Standalone (`<prefix>/bin/offrig`) vs `unsupported_layout`.
    if let Some(bin_dir) = canonical_exe.parent()
        && bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin")
        && let Some(prefix) = bin_dir.parent()
        && !prefix.as_os_str().is_empty()
    {
        let prefix = prefix.to_path_buf();
        return DetectedInstall {
            origin: InstallOrigin::Standalone,
            canonical_exe,
            prefix: Some(prefix),
        };
    }

    DetectedInstall {
        origin: InstallOrigin::UnsupportedLayout,
        canonical_exe,
        prefix: None,
    }
}

/// Pre-check ownership and writability of a `standalone` `<prefix>` before downloading.
///
/// - Refuses `sudo offrig update` (`euid == 0`) against non-root-owned `<prefix>/bin`,
///   `<prefix>/bin/offrig`, or existing `<prefix>/libexec` so user prefixes are never chowned to root.
/// - Probes writability of `<prefix>/bin` and `<prefix>/libexec` (or `<prefix>` when `libexec/`
///   does not yet exist so partial manual installs can self-heal).
pub fn precheck_standalone_prefix(
    prefix: &Path,
    canonical_exe: &Path,
    euid_is_root: bool,
) -> Result<(), OffrigError> {
    let bin_dir = prefix.join("bin");
    let libexec_dir = prefix.join("libexec");

    if euid_is_root {
        check_root_owned(&bin_dir, "bin directory")?;
        check_root_owned(canonical_exe, "executable")?;
        if libexec_dir.exists() {
            check_root_owned(&libexec_dir, "libexec directory")?;
        }
    }

    probe_dir_writable(&bin_dir)?;
    if libexec_dir.exists() {
        let meta = fs::symlink_metadata(&libexec_dir).map_err(|err| {
            OffrigError::Cli(format!(
                "failed inspecting `{}`: {err}",
                libexec_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(OffrigError::Cli(format!(
                "`{}` exists but is not a regular directory; cannot install Worker sidecars",
                libexec_dir.display()
            )));
        }
        probe_dir_writable(&libexec_dir)?;
    } else {
        probe_dir_writable(prefix)?;
    }

    Ok(())
}

fn check_root_owned(path: &Path, label: &str) -> Result<(), OffrigError> {
    let meta = fs::metadata(path).map_err(|err| {
        OffrigError::Cli(format!(
            "failed inspecting {label} `{}`: {err}",
            path.display()
        ))
    })?;
    if meta.uid() != 0 {
        return Err(OffrigError::Cli(format!(
            "refusing to run `offrig update` as root against non-root-owned {label} `{}` \
             (owned by uid {}); re-run `offrig update` without `sudo`",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

fn probe_dir_writable(dir: &Path) -> Result<(), OffrigError> {
    let nonce = PROBE_NONCE.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".offrig.writecheck.{}.{nonce}", std::process::id()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|err| {
            OffrigError::Cli(format!(
                "install directory `{}` is not writable: {err} (check directory permissions or re-run with appropriate privileges)",
                dir.display()
            ))
        })?;
    drop(file);
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn non_empty_path<F>(env_lookup: &mut F, key: &str) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    env_lookup(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn canon_or_raw(path: PathBuf) -> PathBuf {
    fs::canonicalize(&path).unwrap_or(path)
}

fn has_component_pair(path: &Path, first: &str, second: &str) -> bool {
    let mut prev_matches = false;
    for comp in path.components() {
        match comp {
            Component::Normal(name) => {
                if prev_matches && name == second {
                    return true;
                }
                prev_matches = name == first;
            }
            _ => {
                prev_matches = false;
            }
        }
    }
    false
}

fn is_cargo_target_binary(canonical_exe: &Path) -> bool {
    let Some(profile_dir) = canonical_exe.parent() else {
        return false;
    };
    let Some(profile_name) = profile_dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if profile_name != "debug" && profile_name != "release" {
        return false;
    }

    let mut target_dir = None;
    if let Some(parent) = profile_dir.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("target") {
            target_dir = Some(parent);
        } else if let Some(grandparent) = parent.parent()
            && grandparent.file_name().and_then(|n| n.to_str()) == Some("target")
        {
            target_dir = Some(grandparent);
        }
    }

    let Some(tdir) = target_dir else {
        return false;
    };

    if tdir.join("CACHEDIR.TAG").is_file() {
        return true;
    }
    tdir.ancestors()
        .skip(1)
        .any(|anc| anc.join("Cargo.toml").is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::{PermissionsExt, symlink};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "offrig-update-origin-{label}-{}-{n}",
                std::process::id()
            ));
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

    fn touch(path: &Path) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, b"bin").unwrap();
    }

    #[test]
    fn classifies_all_ten_install_origins_with_canonicalized_paths() {
        let root = TempDir::new("origins");
        let empty: BTreeMap<String, String> = BTreeMap::new();

        // 1. Homebrew via symlinked /bin/offrig -> ../Cellar/offrig/0.4.0/bin/offrig
        let brew_real = root.0.join("opt/homebrew/Cellar/offrig/0.4.0/bin/offrig");
        let brew_link = root.0.join("opt/homebrew/bin/offrig");
        touch(&brew_real);
        fs::create_dir_all(brew_link.parent().unwrap()).unwrap();
        symlink(&brew_real, &brew_link).unwrap();
        let det = detect_install_origin_with_env(&brew_link, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Homebrew);
        assert_eq!(
            det.origin.remediation_command(),
            Some("brew upgrade offrig")
        );

        // 1b. Homebrew via custom HOMEBREW_CELLAR env var
        let custom_cellar = root.0.join("my-cellar");
        let brew_custom = custom_cellar.join("offrig/0.4.0/bin/offrig");
        touch(&brew_custom);
        let mut brew_env = BTreeMap::new();
        brew_env.insert(
            "HOMEBREW_CELLAR".to_string(),
            custom_cellar.display().to_string(),
        );
        let det = detect_install_origin_with_env(&brew_custom, |k| brew_env.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Homebrew);

        // 2. Nix store
        let det = detect_install_origin_with_env(
            Path::new("/nix/store/abc123-offrig-0.4.0/bin/offrig"),
            |k| empty.get(k).cloned(),
        );
        assert_eq!(det.origin, InstallOrigin::Nix);
        assert_eq!(det.origin.remediation_command(), None);

        // 3. mise (path pattern and MISE_INSTALLS_DIR)
        let mise_bin = root.0.join("share/mise/installs/offrig/0.4.0/bin/offrig");
        touch(&mise_bin);
        let det = detect_install_origin_with_env(&mise_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Mise);
        assert_eq!(
            det.origin.remediation_command(),
            Some("mise upgrade offrig")
        );

        let custom_mise = root.0.join("custom-mise-dir");
        let mise_env_bin = custom_mise.join("offrig/0.4.0/bin/offrig");
        touch(&mise_env_bin);
        let mut mise_env = BTreeMap::new();
        mise_env.insert(
            "MISE_INSTALLS_DIR".to_string(),
            custom_mise.display().to_string(),
        );
        let det = detect_install_origin_with_env(&mise_env_bin, |k| mise_env.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Mise);

        // 4. asdf
        let asdf_bin = root.0.join("home/.asdf/installs/offrig/0.4.0/bin/offrig");
        touch(&asdf_bin);
        let det = detect_install_origin_with_env(&asdf_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Asdf);

        // 5. aqua
        let aqua_bin = root
            .0
            .join("share/aquaproj-aqua/pkgs/github_release/offrig/offrig");
        touch(&aqua_bin);
        let det = detect_install_origin_with_env(&aqua_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Aqua);
        assert_eq!(det.origin.remediation_command(), Some("aqua update"));

        // 6. cargo_target (with CACHEDIR.TAG and with triple subdir)
        let target_bin = root.0.join("repo/target/debug/offrig");
        touch(&target_bin);
        fs::write(root.0.join("repo/target/CACHEDIR.TAG"), b"Signature").unwrap();
        let det = detect_install_origin_with_env(&target_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::CargoTarget);

        let cross_target_bin = root
            .0
            .join("repo2/target/aarch64-apple-darwin/release/offrig");
        touch(&cross_target_bin);
        fs::write(root.0.join("repo2/Cargo.toml"), b"[workspace]").unwrap();
        let det = detect_install_origin_with_env(&cross_target_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::CargoTarget);

        // 7. cargo install (lacking ../libexec/offrigd.sha256)
        let cargo_home = root.0.join("cargo-home");
        let cargo_bin = cargo_home.join("bin/offrig");
        touch(&cargo_bin);
        let mut cargo_env = BTreeMap::new();
        cargo_env.insert("CARGO_HOME".to_string(), cargo_home.display().to_string());
        let det = detect_install_origin_with_env(&cargo_bin, |k| cargo_env.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Cargo);
        assert_eq!(
            det.origin.remediation_command(),
            Some("cargo install --locked offrig")
        );

        // 7b. `~/.cargo/bin/offrig` still detected as `cargo` even when `CARGO_HOME` points elsewhere.
        let fake_home = root.0.join("user-home");
        let default_cargo_bin = fake_home.join(".cargo/bin/offrig");
        touch(&default_cargo_bin);
        let mut alt_cargo_env = BTreeMap::new();
        alt_cargo_env.insert("HOME".to_string(), fake_home.display().to_string());
        alt_cargo_env.insert("CARGO_HOME".to_string(), cargo_home.display().to_string());
        let det =
            detect_install_origin_with_env(&default_cargo_bin, |k| alt_cargo_env.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Cargo);

        // 7c. If ../libexec/offrigd.sha256 exists under $CARGO_HOME, it's standalone!
        touch(&cargo_home.join("libexec/offrigd.sha256"));
        let det = detect_install_origin_with_env(&cargo_bin, |k| cargo_env.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Standalone);

        // 8. system_package
        for sys in [
            "/bin/offrig",
            "/usr/bin/offrig",
            "/sbin/offrig",
            "/usr/sbin/offrig",
            "/opt/local/bin/offrig",
        ] {
            let det = detect_install_origin_with_env(Path::new(sys), |k| empty.get(k).cloned());
            assert_eq!(det.origin, InstallOrigin::SystemPackage, "failed for {sys}");
        }

        // 9. unsupported_layout (parent not named `bin`)
        let odd_bin = root.0.join("custom-dir/offrig");
        touch(&odd_bin);
        let det = detect_install_origin_with_env(&odd_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::UnsupportedLayout);
        assert_eq!(det.prefix, None);

        // 10. standalone (<prefix>/bin/offrig)
        let standalone_prefix = root.0.join("local");
        let standalone_bin = standalone_prefix.join("bin/offrig");
        touch(&standalone_bin);
        let det = detect_install_origin_with_env(&standalone_bin, |k| empty.get(k).cloned());
        assert_eq!(det.origin, InstallOrigin::Standalone);
        assert_eq!(
            det.prefix,
            Some(fs::canonicalize(&standalone_prefix).unwrap())
        );
    }

    #[test]
    fn precheck_refuses_sudo_on_non_root_prefix_and_handles_missing_libexec() {
        let root = TempDir::new("precheck");
        let prefix = root.0.join("user-prefix");
        let bin = prefix.join("bin/offrig");
        touch(&bin);

        // Non-root user against writable prefix without libexec/ succeeds (self-heal allowed).
        precheck_standalone_prefix(&prefix, &bin, false).unwrap();

        // Simulated `sudo` (euid_is_root = true) against non-root-owned prefix fails closed.
        // Skip only if tests themselves are running as uid 0.
        if rustix::process::geteuid().as_raw() != 0 {
            let err = precheck_standalone_prefix(&prefix, &bin, true).unwrap_err();
            assert!(err.to_string().contains("without `sudo`"), "{err}");
            assert_eq!(err.exit_code(), 125);
        }

        // Non-writable bin/ fails fast before download (skip if running as root).
        if rustix::process::geteuid().as_raw() != 0 {
            let ro_bin_dir = prefix.join("bin");
            fs::set_permissions(&ro_bin_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let err = precheck_standalone_prefix(&prefix, &bin, false).unwrap_err();
            fs::set_permissions(&ro_bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(err.to_string().contains("not writable"), "{err}");
        }
    }
}
