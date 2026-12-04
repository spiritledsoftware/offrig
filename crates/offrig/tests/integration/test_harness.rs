use std::fs;
use std::path::Path;

use crate::common::{
    MACOS_MAX_SUN_PATH_BYTES, SocketTempDir, assert_unix_socket_path_fits, offrigd_bin,
    resolve_offrigd_build_layout_for_host,
};

#[test]
fn socket_path_guard_accepts_exact_limit_and_rejects_overflow() {
    let at_limit = format!("/{}", "a".repeat(MACOS_MAX_SUN_PATH_BYTES - 1));
    assert_eq!(at_limit.len(), MACOS_MAX_SUN_PATH_BYTES);
    assert_unix_socket_path_fits(Path::new(&at_limit));

    let over_limit = format!("/{}", "a".repeat(MACOS_MAX_SUN_PATH_BYTES));
    assert_eq!(over_limit.len(), MACOS_MAX_SUN_PATH_BYTES + 1);
    let err = std::panic::catch_unwind(|| assert_unix_socket_path_fits(Path::new(&over_limit)))
        .expect_err("expected 104-byte path to panic");
    let msg = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(
        msg.contains("MACOS_MAX_SUN_PATH_BYTES") && msg.contains("104 bytes"),
        "panic message must name the limit and actual byte count, got: {msg}"
    );
}

#[test]
fn socket_temp_dir_is_compact_and_cleans_up_on_drop() {
    let created_path = {
        let tmp = SocketTempDir::new();
        let path = tmp.path().to_path_buf();
        assert!(
            path.is_dir(),
            "expected temp dir to exist at {}",
            path.display()
        );
        #[cfg(unix)]
        {
            assert!(
                path.starts_with("/tmp"),
                "expected Unix SocketTempDir under /tmp, got {}",
                path.display()
            );
            let byte_len = path.as_os_str().as_encoded_bytes().len();
            assert!(
                byte_len < 30,
                "expected compact <30-byte base path, got {byte_len} bytes: {}",
                path.display()
            );
        }
        let sock = tmp.socket_path("client-idle-backoff/daemon1/daemon.sock");
        assert!(
            sock.as_os_str().as_encoded_bytes().len() <= MACOS_MAX_SUN_PATH_BYTES,
            "descriptive socket path should fit within limit: {}",
            sock.display()
        );
        path
    };
    assert!(
        !created_path.exists(),
        "SocketTempDir must clean up on drop: {}",
        created_path.display()
    );
}

#[test]
fn offrigd_layout_handles_profiles_preexisting_target_dirs_and_target_triples() {
    let tmp = SocketTempDir::new();
    let workspace = tmp.path().join("ws");
    let target_root = workspace.join("target");
    let nested_preexisting = target_root.join("sub");
    let mktemp_target = tmp.path().join("preexisting-mktemp");
    fs::create_dir_all(&nested_preexisting).unwrap();
    fs::create_dir_all(&mktemp_target).unwrap();
    // Parent `target/` has CACHEDIR.TAG, while pre-existing `target/sub` and `mktemp_target` do not.
    fs::write(
        target_root.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();

    let exe_name = format!("offrig{}", std::env::consts::EXE_SUFFIX);
    let worker_name = format!("offrigd{}", std::env::consts::EXE_SUFFIX);

    let debug_layout = resolve_offrigd_build_layout_for_host(
        &target_root.join("debug").join(&exe_name),
        None,
        &workspace,
        Some(&workspace),
        "aarch64",
        "macos",
    );
    assert_eq!(debug_layout.target_dir, target_root);
    assert_eq!(debug_layout.profile, "debug");
    assert_eq!(debug_layout.target_triple, None);
    assert_eq!(
        debug_layout.expected_bin,
        target_root.join("debug").join(&worker_name)
    );

    let release_layout = resolve_offrigd_build_layout_for_host(
        &target_root.join("release").join(&exe_name),
        None,
        &workspace,
        Some(&workspace),
        "aarch64",
        "macos",
    );
    assert_eq!(release_layout.target_dir, target_root);
    assert_eq!(release_layout.profile, "release");
    assert_eq!(release_layout.target_triple, None);

    // Pre-existing nested `CARGO_TARGET_DIR=target/sub` must NOT be misclassified as `--target sub`.
    let nested_layout = resolve_offrigd_build_layout_for_host(
        &nested_preexisting.join("debug").join(&exe_name),
        Some(Path::new("target/sub")),
        &workspace,
        Some(&workspace),
        "aarch64",
        "macos",
    );
    assert_eq!(nested_layout.target_dir, nested_preexisting);
    assert_eq!(nested_layout.profile, "debug");
    assert_eq!(nested_layout.target_triple, None);

    // Pre-existing nested dir even without CARGO_TARGET_DIR env (e.g. `.cargo/config.toml`)
    // must still not be misclassified as a target triple.
    let nested_config_layout = resolve_offrigd_build_layout_for_host(
        &nested_preexisting.join("debug").join(&exe_name),
        None,
        &workspace,
        Some(&workspace),
        "aarch64",
        "macos",
    );
    assert_eq!(nested_config_layout.target_dir, nested_preexisting);
    assert_eq!(nested_config_layout.target_triple, None);

    // Pre-existing `CARGO_TARGET_DIR=$(mktemp -d)` with `--target <triple>` (no CACHEDIR.TAG)
    // must extract `target_dir` and `target_triple` accurately.
    let mktemp_triple_layout = resolve_offrigd_build_layout_for_host(
        &mktemp_target
            .join("aarch64-apple-darwin")
            .join("custom-prof")
            .join(&exe_name),
        Some(&mktemp_target),
        &workspace,
        Some(&workspace),
        "aarch64",
        "macos",
    );
    assert_eq!(mktemp_triple_layout.target_dir, mktemp_target);
    assert_eq!(mktemp_triple_layout.profile, "custom-prof");
    assert_eq!(
        mktemp_triple_layout.target_triple.as_deref(),
        Some("aarch64-apple-darwin")
    );
    assert_eq!(
        mktemp_triple_layout.expected_bin,
        mktemp_target
            .join("aarch64-apple-darwin")
            .join("custom-prof")
            .join(&worker_name)
    );

    // Unset CARGO_TARGET_DIR (e.g. `.cargo/config.toml` `build.target-dir` + `build.target`)
    // without CACHEDIR.TAG still recognizes a host target triple.
    let config_triple_layout = resolve_offrigd_build_layout_for_host(
        &mktemp_target
            .join("x86_64-unknown-linux-gnu")
            .join("debug")
            .join(&exe_name),
        None,
        &workspace,
        Some(&workspace),
        "x86_64",
        "linux",
    );
    assert_eq!(config_triple_layout.target_dir, mktemp_target);
    assert_eq!(
        config_triple_layout.target_triple.as_deref(),
        Some("x86_64-unknown-linux-gnu")
    );
}

#[test]
fn offrigd_bin_builds_sibling_worker_beside_offrig() {
    let bin = offrigd_bin();
    assert!(bin.is_file(), "expected offrigd at {}", bin.display());
    let offrig_exe = Path::new(env!("CARGO_BIN_EXE_offrig"));
    assert_eq!(
        bin.parent(),
        offrig_exe.parent(),
        "offrigd must resolve beside CARGO_BIN_EXE_offrig"
    );
}
