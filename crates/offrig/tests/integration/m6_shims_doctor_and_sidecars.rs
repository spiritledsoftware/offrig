use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common::SocketTempDir;
use offrig::provider::sidecar::{SIDECAR_MANIFEST_FILENAME, sha256_hex};
use offrig::shim::{ShimSlotGuard, SlotAcquireOutcome};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("offrig-m6-e2e-{label}-{}-{n}", std::process::id()));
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

fn offrig_bin() -> &'static str {
    env!("CARGO_BIN_EXE_offrig")
}

fn fake_elf(machine: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf
}

fn write_exec(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Retry briefly on Linux `ETXTBSY` (`ExecutableFileBusy`) when a parallel test's `fork()`
/// transiently duplicates the writable descriptor opened while copying a staged binary.
fn output_retrying_etxtbsy(cmd: &mut Command) -> std::process::Output {
    const MAX_ATTEMPTS: usize = 20;
    let mut attempt = 0;
    loop {
        match cmd.output() {
            Ok(out) => return out,
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt + 1 < MAX_ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => panic!("failed running {cmd:?}: {err}"),
        }
    }
}

#[test]
fn shim_wrapper_end_to_end_passthrough_bypass_adr0005_and_pre_start_fallback() {
    let tmp = TempDir::new("shim-e2e");
    let home = tmp.0.join("home");
    let shim_dir = tmp.0.join("shims with spaces");
    let real_bin = tmp.0.join("realbin");
    let cache_dir = tmp.0.join("cache");
    let cfg_dir = home.join(".config/offrig");
    let outside_dir = tmp.0.join("outside");
    let repo_dir = tmp.0.join("repo");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&real_bin).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Real local tool echoing its argv verbatim.
    write_exec(
        &real_bin.join("mytool"),
        "#!/bin/sh\nprintf 'LOCAL:%s\\n' \"$*\"\n",
    );
    // Non-executable tool to test exit 126.
    let noexec = real_bin.join("noexectool");
    fs::write(&noexec, "#!/bin/sh\necho nope\n").unwrap();
    fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();

    // Install shims via CLI.
    let install = Command::new(offrig_bin())
        .args(["shim", "install", "mytool", "noexectool", "ghosttool"])
        .env("HOME", &home)
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let combined_path = format!(
        "{}:{}:/usr/bin:/bin",
        shim_dir.display(),
        real_bin.display()
    );
    let shim_mytool = shim_dir.join("mytool");

    // 1. Outside any offrig.toml repo -> transparent passthrough preserving `--help` and `--json`.
    let out = Command::new(&shim_mytool)
        .args(["--help", "--json", "arg with spaces"])
        .current_dir(&outside_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "LOCAL:--help --json arg with spaces"
    );

    // 2. Inside a repo with `offrig.toml` + `OFFRIG_IN_SANDBOX=1` -> fast-path POSIX bypass
    //    even if OFFRIG_BIN is broken and OFFRIG_SHIM=always.
    fs::write(repo_dir.join("offrig.toml"), "[env]\n").unwrap();
    let sandbox_out = Command::new(&shim_mytool)
        .args(["--in-sandbox"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", "/nonexistent/offrig")
        .env("OFFRIG_IN_SANDBOX", "1")
        .env("OFFRIG_SHIM", "always")
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", &combined_path)
        .output()
        .unwrap();
    assert!(sandbox_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&sandbox_out.stdout).trim(),
        "LOCAL:--in-sandbox"
    );

    // 3. Inside an `offrig.toml` repo with implicit `local` Rig in `auto` mode -> stays local.
    let local_rig_out = Command::new(&shim_mytool)
        .args(["local-auto"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("OFFRIG_CACHE_DIR", &cache_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert!(local_rig_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&local_rig_out.stdout).trim(),
        "LOCAL:local-auto"
    );

    // 4. Exit code 126 (permission denied) and 127 (not found) preserved on local passthrough.
    let perm_out = Command::new(shim_dir.join("noexectool"))
        .current_dir(&outside_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert_eq!(perm_out.status.code(), Some(126));

    let miss_out = Command::new(shim_dir.join("ghosttool"))
        .current_dir(&outside_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(127));

    // 5. Checked-in `offrig.toml` containing `[shim]` fails exit 125 citing ADR-0005 (no fallback).
    fs::write(repo_dir.join("offrig.toml"), "[shim]\nmode = \"always\"\n").unwrap();
    let adr_out = Command::new(&shim_mytool)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert_eq!(adr_out.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&adr_out.stderr).contains("ADR-0005"),
        "stderr={}",
        String::from_utf8_lossy(&adr_out.stderr)
    );

    // 6. Remote SSH Rig unreachable pre-RunStarted:
    //    - `auto` spills when slot 0 is held (max_local_concurrent = 1), hits SSH failure before
    //      RunStarted, warns on stderr, and falls back locally bypassing the slot cap.
    //    - `always` fails with exit 125 without falling back.
    fs::write(repo_dir.join("offrig.toml"), "[env]\n").unwrap();
    let failing_ssh = tmp.0.join("failing-ssh.sh");
    write_exec(
        &failing_ssh,
        "#!/bin/sh\necho 'ssh: connect to host unreachable.invalid: Connection refused' >&2\nexit 255\n",
    );
    let user_cfg = cfg_dir.join("config.toml");
    fs::write(
        &user_cfg,
        r#"
default_rig = "deadbox"

[rigs.deadbox]
provider = "ssh"
host = "dev@unreachable.invalid"

[shim]
mode = "auto"

[shim.routing]
max_local_concurrent = 1
max_load_ratio = 100.0
min_free_memory_percent = 0
"#,
    )
    .unwrap();

    let slots_dir = cache_dir.join("shim-slots");
    let held_slot = match ShimSlotGuard::try_acquire(&slots_dir, 1) {
        SlotAcquireOutcome::Acquired(g) => g,
        other => panic!("expected to hold slot 0, got {other:?}"),
    };
    let sock_dir = SocketTempDir::new();
    let daemon_sock = sock_dir.socket_path("daemon.sock");

    let fallback_out = Command::new(&shim_mytool)
        .args(["fallback-ok"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_CONFIG", &user_cfg)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SSH_BIN", &failing_ssh)
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("OFFRIG_CACHE_DIR", &cache_dir)
        .env("OFFRIG_DAEMON_SOCK", &daemon_sock)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert!(
        fallback_out.status.success(),
        "expected auto pre-start fallback to succeed; stderr={}",
        String::from_utf8_lossy(&fallback_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&fallback_out.stdout).trim(),
        "LOCAL:fallback-ok"
    );
    let fb_stderr = String::from_utf8_lossy(&fallback_out.stderr);
    assert!(
        fb_stderr.contains("max_local_concurrent"),
        "expected routing notice naming limit: {fb_stderr}"
    );
    assert!(
        fb_stderr.contains("falling back locally"),
        "expected fallback warning: {fb_stderr}"
    );

    // Under `OFFRIG_SHIM=always`, remote unavailability must NOT fall back locally.
    let always_out = Command::new(&shim_mytool)
        .args(["no-fallback"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_CONFIG", &user_cfg)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SSH_BIN", &failing_ssh)
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("OFFRIG_CACHE_DIR", &cache_dir)
        .env("OFFRIG_DAEMON_SOCK", &daemon_sock)
        .env("OFFRIG_SHIM", "always")
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .output()
        .unwrap();
    assert_eq!(always_out.status.code(), Some(125));
    assert!(always_out.stdout.is_empty());

    drop(held_slot);

    // Clean up any auto-started test daemon on our isolated socket.
    let _ = Command::new(offrig_bin())
        .args(["daemon", "stop"])
        .env("OFFRIG_DAEMON_SOCK", &daemon_sock)
        .output();
}

#[test]
fn shim_env_snippet_is_idempotent_under_posix_sh_with_spaces() {
    let tmp = TempDir::new("shim-env");
    let shim_dir = tmp.0.join("dir with 'quote' and space");
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            &format!(
                "PATH=/usr/bin:/bin; eval \"$({} shim env --shell sh)\"; eval \"$({} shim env --shell sh)\"; printf '%s' \"$PATH\"",
                offrig_bin(),
                offrig_bin()
            ),
        ])
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let final_path = String::from_utf8_lossy(&out.stdout);
    let expected = format!("{}:/usr/bin:/bin", shim_dir.display());
    assert_eq!(final_path, expected);
}

#[test]
fn packaged_libexec_layout_passes_doctor_offline_and_fails_closed_on_tamper() {
    let tmp = TempDir::new("doctor-packaged");
    let prefix = tmp.0.join("pkg");
    let bin_dir = prefix.join("bin");
    let libexec = prefix.join("libexec");
    let isolated_home = tmp.0.join("empty-home");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&libexec).unwrap();
    fs::create_dir_all(&isolated_home).unwrap();

    // Symlink bin/offrig -> actual built binary; wait: canonicalize(bin/offrig) would resolve to
    // target/debug/offrig, so copy the binary into prefix/bin/offrig just like a release tarball!
    let staged_exe = bin_dir.join("offrig");
    fs::copy(offrig_bin(), &staged_exe).unwrap();
    fs::set_permissions(&staged_exe, fs::Permissions::from_mode(0o755)).unwrap();

    // Also create a Homebrew-style symlink pointing to prefix/bin/offrig.
    let brew_bin = tmp.0.join("brew-bin");
    fs::create_dir_all(&brew_bin).unwrap();
    let brew_link = brew_bin.join("offrig");
    symlink(&staged_exe, &brew_link).unwrap();

    let arm = fake_elf(183);
    let x86 = fake_elf(62);
    fs::write(libexec.join("offrigd-linux-aarch64"), &arm).unwrap();
    fs::write(libexec.join("offrigd-linux-x86_64"), &x86).unwrap();
    fs::write(
        libexec.join(SIDECAR_MANIFEST_FILENAME),
        format!(
            "{}  offrigd-linux-aarch64\n{}  offrigd-linux-x86_64\n",
            sha256_hex(&arm),
            sha256_hex(&x86)
        ),
    )
    .unwrap();

    let mut ok_cmd = Command::new(&brew_link);
    ok_cmd
        .args(["doctor", "--offline", "--json"])
        .current_dir(&isolated_home)
        .env("HOME", &isolated_home)
        .env("XDG_CONFIG_HOME", isolated_home.join("xdg-cfg"))
        .env("XDG_DATA_HOME", isolated_home.join("xdg-data"))
        .env("XDG_CACHE_HOME", isolated_home.join("xdg-cache"))
        .env_remove("OFFRIG_CONFIG")
        .env_remove("OFFRIG_WORKER_BIN")
        .env_remove("OFFRIG_SHIM")
        .env_remove("OFFRIG_SHIM_DIR")
        .env_remove("OFFRIG_SHIM_QUIET")
        .env_remove("OFFRIG_DAEMON_SOCK");
    let ok_out = output_retrying_etxtbsy(&mut ok_cmd);
    assert!(
        ok_out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["ok"], true);
    assert_eq!(v["offline"], true);
    assert_eq!(v["fail"], 0);
    let sidecars_chk = v["workstation"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "worker_sidecars")
        .unwrap();
    assert_eq!(sidecars_chk["status"], "pass");
    assert!(
        sidecars_chk["detail"]
            .as_str()
            .unwrap()
            .contains("verified")
    );

    // Tamper with one byte of x86_64 sidecar -> doctor must fail closed with exit 125.
    let mut tampered = x86.clone();
    tampered[63] ^= 0xff;
    fs::write(libexec.join("offrigd-linux-x86_64"), &tampered).unwrap();

    let bad_out = Command::new(&brew_link)
        .args(["doctor", "--offline", "--json"])
        .current_dir(&isolated_home)
        .env("HOME", &isolated_home)
        .env("XDG_CONFIG_HOME", isolated_home.join("xdg-cfg"))
        .env("XDG_DATA_HOME", isolated_home.join("xdg-data"))
        .env("XDG_CACHE_HOME", isolated_home.join("xdg-cache"))
        .env_remove("OFFRIG_CONFIG")
        .env_remove("OFFRIG_WORKER_BIN")
        .env_remove("OFFRIG_SHIM")
        .env_remove("OFFRIG_SHIM_DIR")
        .env_remove("OFFRIG_SHIM_QUIET")
        .env_remove("OFFRIG_DAEMON_SOCK")
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(125));
    let bv: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bv["ok"], false);
    let bad_chk = bv["workstation"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "worker_sidecars")
        .unwrap();
    assert_eq!(bad_chk["status"], "fail");
    assert!(
        bad_chk["detail"]
            .as_str()
            .unwrap()
            .contains("SHA-256 mismatch")
    );
}

#[test]
fn slotted_local_execution_keeps_cloexec_so_background_daemon_cannot_leak_slot() {
    let tmp = TempDir::new("cloexec-slot");
    let home = tmp.0.join("home");
    let shim_dir = tmp.0.join("shims");
    let real_bin = tmp.0.join("realbin");
    let cache_dir = tmp.0.join("cache");
    let cfg_dir = home.join(".config/offrig");
    let repo_dir = tmp.0.join("repo");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&real_bin).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let pid_file = tmp.0.join("bg.pid");
    // Tool spawns a detached background process (like a build daemon) and exits immediately.
    write_exec(
        &real_bin.join("spawner"),
        &format!(
            "#!/bin/sh\nsleep 15 </dev/null >/dev/null 2>&1 &\necho $! > '{}'\nexit 0\n",
            pid_file.display()
        ),
    );

    let install = Command::new(offrig_bin())
        .args(["shim", "install", "spawner"])
        .env("HOME", &home)
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .output()
        .unwrap();
    assert!(install.status.success());

    // Configure a remote Rig with generous load/RAM thresholds so `auto` chooses slotted local run.
    let user_cfg = cfg_dir.join("config.toml");
    fs::write(
        &user_cfg,
        r#"
default_rig = "remote"

[rigs.remote]
provider = "ssh"
host = "dev@unreachable.invalid"

[shim]
mode = "auto"

[shim.routing]
max_local_concurrent = 1
max_load_ratio = 100.0
min_free_memory_percent = 0
"#,
    )
    .unwrap();
    fs::write(repo_dir.join("offrig.toml"), "[env]\n").unwrap();

    let combined_path = format!(
        "{}:{}:/usr/bin:/bin",
        shim_dir.display(),
        real_bin.display()
    );
    let run = Command::new(shim_dir.join("spawner"))
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("OFFRIG_CONFIG", &user_cfg)
        .env("OFFRIG_BIN", offrig_bin())
        .env("OFFRIG_SHIM_DIR", &shim_dir)
        .env("OFFRIG_CACHE_DIR", &cache_dir)
        .env("PATH", &combined_path)
        .env_remove("OFFRIG_IN_SANDBOX")
        .env_remove("OFFRIG_SHIM")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );

    // Immediately after foreground exit, slot 0 MUST be free even while the background child lives.
    let slots_dir = cache_dir.join("shim-slots");
    let acquired = ShimSlotGuard::try_acquire(&slots_dir, 1);
    let bg_pid_str = fs::read_to_string(&pid_file).unwrap_or_default();
    if let Ok(bg_pid) = bg_pid_str.trim().parse::<i32>()
        && let Some(pid) = rustix::process::Pid::from_raw(bg_pid)
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    }
    assert!(
        matches!(acquired, SlotAcquireOutcome::Acquired(_)),
        "background daemon leaked flock slot despite O_CLOEXEC: {acquired:?}"
    );
}
