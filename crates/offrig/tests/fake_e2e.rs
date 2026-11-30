use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig::cli::{JsonMode, RunArgs};
use offrig::provider::fake::FakeProvider;
use offrig::provider::{Provider, SandboxFilter};
use offrig::runner::{RunIoConfig, run_with_provider};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrig-fake-e2e-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn offrig_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_offrig"))
}

fn offrigd_bin() -> PathBuf {
    let exe = offrig_bin();
    let target_debug = exe.parent().unwrap().parent().unwrap();
    let direct = target_debug.join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
    if direct.is_file() {
        return direct;
    }
    let sibling = exe
        .parent()
        .unwrap()
        .join(format!("offrigd{}", std::env::consts::EXE_SUFFIX));
    if sibling.is_file() {
        return sibling;
    }
    panic!(
        "offrigd binary not found beside test binary (run `cargo build -p offrigd` first); checked {} and {}",
        direct.display(),
        sibling.display()
    );
}

fn base_run_args() -> RunArgs {
    RunArgs {
        rig: "local".to_string(),
        env: Vec::new(),
        json: None,
        report_file: None,
        tty: false,
        no_tty: true,
        no_daemon: true,
    }
}

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

#[tokio::test]
async fn fake_provider_e2e_sync_fastpath_cwd_env_json_report_and_exit_codes() {
    let tmp = TempDir::new("main");
    let repo = tmp.path().join("my-repo");
    let fake_root = tmp.path().join("sandboxes");
    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"do-not-sync").unwrap();

    // Set up a mock git Worktree with .gitignore, dotfiles, subdirs, executable script, and symlinks.
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join("packages/app")).unwrap();
    fs::write(repo.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(repo.join("ignored.log"), b"ignored").unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), b"name: CI\n").unwrap();
    fs::write(repo.join("packages/app/hello.txt"), b"hello-from-local").unwrap();
    fs::write(
        repo.join("packages/app/noexec.sh"),
        b"#!/bin/sh\necho nope\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.join("packages/app/noexec.sh"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    symlink("hello.txt", repo.join("packages/app/link.txt")).unwrap();
    symlink(&outside, repo.join("escape-abs")).unwrap();
    symlink("../secret.txt", repo.join("escape-rel")).unwrap();

    let provider = FakeProvider::new(offrigd_bin(), fake_root);

    // Run 1 from subdir `packages/app` with --json and --report-file + -e FOO=bar.
    let report_path = tmp.path().join("report1.json");
    let mut args = base_run_args();
    args.json = Some(JsonMode::Summary);
    args.report_file = Some(report_path.clone());
    args.env = vec!["FOO=bar".to_string(), "UNSET_VAR_OFFRIG_TEST".to_string()];

    let res1 = run_with_provider(
        &provider,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat hello.txt; echo; echo FOO=$FOO; test -f ../../.github/workflows/ci.yml && echo DOTFILE=ok; test ! -f ../../ignored.log && echo IGNORED=ok; test ! -e ../../escape-abs && test ! -e ../../escape-rel && echo ESCAPE=blocked; basename $(pwd)".to_string(),
        ],
        &repo.join("packages/app"),
        non_interactive_io(),
    )
    .await
    .unwrap();

    assert_eq!(res1.exit_code, 0);
    assert_eq!(res1.report.schema_version, 1);
    assert_eq!(res1.report.rig, "local");
    let stdout1 = res1.report.stdout.as_deref().unwrap();
    assert!(stdout1.contains("hello-from-local"), "stdout={stdout1}");
    assert!(stdout1.contains("FOO=bar"), "stdout={stdout1}");
    assert!(stdout1.contains("DOTFILE=ok"), "stdout={stdout1}");
    assert!(stdout1.contains("IGNORED=ok"), "stdout={stdout1}");
    assert!(stdout1.contains("ESCAPE=blocked"), "stdout={stdout1}");
    assert!(stdout1.contains("app"), "stdout={stdout1}");
    assert!(!res1.report.sync.as_ref().unwrap().fast_path);
    assert!(res1.report.sync.as_ref().unwrap().files_uploaded >= 3);

    // Verify --report-file omits stdout/stderr and wrote valid schema_version 1 JSON.
    let report_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(report_json["schema_version"], 1);
    assert_eq!(report_json["exit_code"], 0);
    assert!(report_json.get("stdout").is_none());
    assert!(report_json.get("stderr").is_none());
    assert!(report_json["writeback"].is_null());

    // Pre-populate a remote-only `node_modules` file inside the Sandbox workspace.
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter::default())
        .await
        .unwrap();
    assert_eq!(sandboxes.len(), 1);
    let sb_ws = provider.workspace_dir(&sandboxes[0].id).unwrap();
    fs::create_dir_all(sb_ws.join("node_modules/pkg")).unwrap();
    fs::write(sb_ws.join("node_modules/pkg/index.js"), b"keep").unwrap();

    // Run 2 with no local changes hits 1-RTT fast-path!
    let mut args2 = base_run_args();
    args2.json = Some(JsonMode::Summary);
    let res2 = run_with_provider(
        &provider,
        &args2,
        &["sh".to_string(), "-c".to_string(), "exit 42".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res2.exit_code, 42);
    assert!(res2.report.sync.as_ref().unwrap().fast_path);
    assert_eq!(res2.report.sync.as_ref().unwrap().files_uploaded, 0);
    assert_eq!(res2.report.sync.as_ref().unwrap().bytes_transferred, 0);

    // Delete local file and verify remote deletion happens without touching node_modules.
    fs::remove_file(repo.join("packages/app/hello.txt")).unwrap();
    let res3 = run_with_provider(
        &provider,
        &args2,
        &["true".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res3.exit_code, 0);
    assert_eq!(res3.report.sync.as_ref().unwrap().files_deleted, 1);
    assert!(!sb_ws.join("packages/app/hello.txt").exists());
    assert!(sb_ws.join("node_modules/pkg/index.js").exists());

    // Missing command returns exit 127 + structured JSON error envelope.
    let report_127 = tmp.path().join("report127.json");
    let mut args_127 = base_run_args();
    args_127.json = Some(JsonMode::Summary);
    args_127.report_file = Some(report_127.clone());
    let res_127 = run_with_provider(
        &provider,
        &args_127,
        &["definitely-not-a-real-binary-offrig-m1".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res_127.exit_code, 127);
    assert_eq!(
        res_127.report.error.as_ref().unwrap().code,
        "command_not_found"
    );
    let rep127: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_127).unwrap()).unwrap();
    assert_eq!(rep127["exit_code"], 127);
    assert_eq!(rep127["error"]["code"], "command_not_found");

    // Non-executable script returns exit 126.
    let res_126 = run_with_provider(
        &provider,
        &args2,
        &["./packages/app/noexec.sh".to_string()],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res_126.exit_code, 126);
    assert_eq!(
        res_126.report.error.as_ref().unwrap().code,
        "command_not_executable"
    );
}

#[tokio::test]
async fn fake_provider_pty_mode_allocates_tty_and_forwards_term() {
    let tmp = TempDir::new("pty");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let provider = FakeProvider::new(offrigd_bin(), tmp.path().join("sb"));

    let mut args = base_run_args();
    args.tty = true;
    args.no_tty = false;
    let res = run_with_provider(
        &provider,
        &args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test -t 0 && test -t 1 && test -n \"$TERM\"".to_string(),
        ],
        &repo,
        non_interactive_io(),
    )
    .await
    .unwrap();
    assert_eq!(res.exit_code, 0);
}

#[test]
fn cli_binary_reserved_subcommands_and_json_error_envelopes() {
    // `offrig version`
    let ver = StdCommand::new(offrig_bin())
        .arg("version")
        .output()
        .unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("protocol v1"));

    // Unimplemented reserved subcommand fails exit 125 with hint.
    let status = StdCommand::new(offrig_bin())
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&status.stderr).contains("offrig -- status"),
        "stderr={}",
        String::from_utf8_lossy(&status.stderr)
    );

    // Unknown Rig under `--json` still emits valid JSON on stdout with exit 125.
    let bad_rig = StdCommand::new(offrig_bin())
        .args(["--json", "--rig", "nonexistent", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad_rig.status.code(), Some(125));
    let parsed: serde_json::Value =
        serde_json::from_slice(&bad_rig.stdout).expect("stdout must be valid JSON on error");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["exit_code"], 125);
    assert_eq!(parsed["rig"], "nonexistent");
    assert_eq!(parsed["error"]["code"], "config_error");

    // Unknown Rig under `--json=stream` emits a valid NDJSON `error` event.
    let bad_stream = StdCommand::new(offrig_bin())
        .args(["--json=stream", "--rig", "nonexistent", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert_eq!(bad_stream.status.code(), Some(125));
    let line = String::from_utf8(bad_stream.stdout).unwrap();
    let parsed_ev: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(parsed_ev["type"], "error");
    assert_eq!(parsed_ev["exit_code"], 125);
}
