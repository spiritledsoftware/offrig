use std::fs;
use std::path::Path;

use crate::common::{
    MACOS_MAX_SUN_PATH_BYTES, SocketTempDir, assert_unix_socket_path_fits, offrigd_bin,
    resolve_offrigd_build_layout,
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
fn offrigd_layout_handles_profiles_and_target_triples() {
    let tmp = SocketTempDir::new();
    let target_root = tmp.path().join("custom-target");
    fs::create_dir_all(&target_root).unwrap();
    fs::write(
        target_root.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();

    let exe_name = format!("offrig{}", std::env::consts::EXE_SUFFIX);
    let worker_name = format!("offrigd{}", std::env::consts::EXE_SUFFIX);

    let debug_layout = resolve_offrigd_build_layout(&target_root.join("debug").join(&exe_name));
    assert_eq!(debug_layout.target_dir, target_root);
    assert_eq!(debug_layout.profile, "debug");
    assert_eq!(debug_layout.target_triple, None);
    assert_eq!(
        debug_layout.expected_bin,
        target_root.join("debug").join(&worker_name)
    );

    let release_layout = resolve_offrigd_build_layout(&target_root.join("release").join(&exe_name));
    assert_eq!(release_layout.target_dir, target_root);
    assert_eq!(release_layout.profile, "release");
    assert_eq!(release_layout.target_triple, None);

    let triple_layout = resolve_offrigd_build_layout(
        &target_root
            .join("aarch64-apple-darwin")
            .join("custom-prof")
            .join(&exe_name),
    );
    assert_eq!(triple_layout.target_dir, target_root);
    assert_eq!(triple_layout.profile, "custom-prof");
    assert_eq!(
        triple_layout.target_triple.as_deref(),
        Some("aarch64-apple-darwin")
    );
    assert_eq!(
        triple_layout.expected_bin,
        target_root
            .join("aarch64-apple-darwin")
            .join("custom-prof")
            .join(&worker_name)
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
