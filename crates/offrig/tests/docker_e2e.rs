//! Real-Docker E2E tests for M1 (`SPI-1470`).
//!
//! Marked `#[ignore]` so default `cargo test --workspace` stays green on hosts
//! without Docker (such as macOS GitHub Actions runners). Run locally or in CI with:
//! `OFFRIG_WORKER_BIN=target/<arch>-unknown-linux-musl/release/offrigd \
//!  cargo test --locked -p offrig --test docker_e2e -- --ignored --test-threads=1`

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig::cli::{JsonMode, RunArgs};
use offrig::provider::docker::{DockerProvider, LocalDockerTransport};
use offrig::provider::{Provider, SandboxFilter, SandboxId};
use offrig::runner::{RunIoConfig, run_with_provider};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrig-docker-e2e-{label}-{}-{id}",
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

fn non_interactive_io() -> RunIoConfig {
    RunIoConfig {
        stdin_is_tty: false,
        stdout_is_tty: false,
        forward_local_stdin: false,
    }
}

fn json_run_args() -> RunArgs {
    RunArgs {
        rig: "local".to_string(),
        env: Vec::new(),
        json: Some(JsonMode::Summary),
        report_file: None,
        tty: false,
        no_tty: true,
        no_daemon: true,
    }
}

#[tokio::test]
#[ignore = "requires Docker daemon and linux-musl offrigd"]
async fn docker_local_rig_end_to_end_m1() {
    let tmp = TempDir::new("m1");
    let repo = tmp.path().join("demo-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".github")).unwrap();
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join(".gitignore"), "ignored.tmp\n").unwrap();
    fs::write(repo.join("ignored.tmp"), b"skip").unwrap();
    fs::write(repo.join(".github/note.txt"), b"dotfile").unwrap();
    fs::write(repo.join("sub/hello.txt"), b"hello-docker").unwrap();
    symlink("hello.txt", repo.join("sub/link.txt")).unwrap();

    let transport = Arc::new(
        LocalDockerTransport::discover()
            .await
            .expect("local Docker required"),
    );
    let provider = DockerProvider::new(transport).unwrap();
    let caps = provider.probe().await.unwrap();

    // Track created Sandbox so we always clean up at the end.
    let mut created_sandbox: Option<SandboxId> = None;

    let result: Result<(), String> = async {
        // 1. First Run builds/reuses curated Base Snapshot, creates persistent Sandbox,
        //    injects offrigd pre-start, runs PID 1 `offrigd supervisor`, syncs source,
        //    and executes as non-root `ubuntu` (UID 1000) with passwordless sudo & mise.
        let report_path = tmp.path().join("report.json");
        let mut args = json_run_args();
        args.report_file = Some(report_path.clone());
        args.env = vec!["OFFRIG_TEST_VAR=hello".to_string()];

        let r1 = run_with_provider(
            &provider,
            &args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                concat!(
                    "echo UID=$(id -u); ",
                    "echo USER=$(id -un); ",
                    "echo PID1=$(tr '\\0' ' ' < /proc/1/cmdline); ",
                    "echo IN_SB=$OFFRIG_IN_SANDBOX; ",
                    "echo ENV=$OFFRIG_TEST_VAR; ",
                    "echo CWD=$(pwd); ",
                    "echo FILE=$(cat hello.txt); ",
                    "echo LINK=$(cat link.txt); ",
                    "echo DOT=$(cat ../.github/note.txt); ",
                    "sudo -n true && echo SUDO=ok; ",
                    "mise --version >/dev/null && echo MISE=ok; ",
                    "mkdir -p /workspace/node_modules/pkg && echo keep > /workspace/node_modules/pkg/a.js"
                )
                .to_string(),
            ],
            &repo.join("sub"),
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 1 failed: {e}"))?;

        let sandboxes = provider
            .list_sandboxes(&SandboxFilter::default())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(sb) = sandboxes
            .iter()
            .find(|s| s.labels.get("dev.offrig.repo").map(String::as_str) == Some("demo-repo"))
        {
            created_sandbox = Some(sb.id.clone());
            assert_eq!(sb.arch, Some(caps.arch));
        }

        assert_eq!(r1.exit_code, 0, "stderr={:?}", r1.report.stderr);
        let out1 = r1.report.stdout.as_deref().unwrap_or("");
        assert!(out1.contains("UID=1000"), "out1={out1}");
        assert!(out1.contains("USER=ubuntu"), "out1={out1}");
        assert!(out1.contains("offrigd supervisor"), "out1={out1}");
        assert!(out1.contains("IN_SB=1"), "out1={out1}");
        assert!(out1.contains("ENV=hello"), "out1={out1}");
        assert!(out1.contains("CWD=/workspace/sub"), "out1={out1}");
        assert!(out1.contains("FILE=hello-docker"), "out1={out1}");
        assert!(out1.contains("LINK=hello-docker"), "out1={out1}");
        assert!(out1.contains("DOT=dotfile"), "out1={out1}");
        assert!(out1.contains("SUDO=ok"), "out1={out1}");
        assert!(out1.contains("MISE=ok"), "out1={out1}");

        // Verify --report-file wrote schema_version 1 without stdout/stderr.
        let report_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(report_val["schema_version"], 1);
        assert!(report_val.get("stdout").is_none());

        // 2. Second Run reuses persistent Sandbox and hits 1-RTT fast-path!
        let r2 = run_with_provider(
            &provider,
            &json_run_args(),
            &["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 2 failed: {e}"))?;
        assert_eq!(r2.exit_code, 7);
        assert!(r2.report.sync.as_ref().unwrap().fast_path);
        assert_eq!(r2.report.sync.as_ref().unwrap().files_uploaded, 0);

        // 3. Delete local file and confirm remote deletion protects /workspace/node_modules.
        fs::remove_file(repo.join("sub/hello.txt")).unwrap();
        let r3 = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test ! -e /workspace/sub/hello.txt && cat /workspace/node_modules/pkg/a.js"
                    .to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 3 failed: {e}"))?;
        assert_eq!(r3.exit_code, 0);
        assert_eq!(r3.report.stdout.as_deref().unwrap().trim(), "keep");

        // 4. Atomic `offrigd` hot-upgrade while PID 1 `offrigd supervisor` is running:
        //    replace `/usr/local/lib/offrig/offrigd` with a 1-byte-extended valid ELF copy
        //    so `--fingerprint` mismatches; next Run must hot-upgrade via `--replace`
        //    without ETXTBSY while PID 1 keeps running.
        let r_mutate = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "sudo cp /usr/local/lib/offrig/offrigd /usr/local/lib/offrig/offrigd.alt && \
                 printf '\\0' | sudo tee -a /usr/local/lib/offrig/offrigd.alt >/dev/null && \
                 sudo chmod 0755 /usr/local/lib/offrig/offrigd.alt && \
                 sudo mv /usr/local/lib/offrig/offrigd.alt /usr/local/lib/offrig/offrigd"
                    .to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("hot-upgrade setup Run failed: {e}"))?;
        assert_eq!(r_mutate.exit_code, 0);

        let r_upgraded = run_with_provider(
            &provider,
            &json_run_args(),
            &[
                "sh".to_string(),
                "-c".to_string(),
                "echo UPGRADED=ok; tr '\\0' ' ' < /proc/1/cmdline".to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("hot-upgrade Run failed: {e}"))?;
        assert_eq!(r_upgraded.exit_code, 0);
        let out_up = r_upgraded.report.stdout.as_deref().unwrap_or("");
        assert!(out_up.contains("UPGRADED=ok"), "out_up={out_up}");
        assert!(out_up.contains("offrigd supervisor"), "out_up={out_up}");

        // 5. PTY mode inside Docker allocates a real TTY.
        let pty_args = RunArgs {
            rig: "local".to_string(),
            env: Vec::new(),
            json: None,
            report_file: None,
            tty: true,
            no_tty: false,
            no_daemon: true,
        };
        let r4 = run_with_provider(
            &provider,
            &pty_args,
            &[
                "sh".to_string(),
                "-c".to_string(),
                "test -t 0 && test -t 1".to_string(),
            ],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 4 (PTY) failed: {e}"))?;
        assert_eq!(r4.exit_code, 0);

        // 6. Missing command returns exit 127 + JSON error envelope.
        let r5 = run_with_provider(
            &provider,
            &json_run_args(),
            &["no-such-binary-offrig-docker-test".to_string()],
            &repo,
            non_interactive_io(),
        )
        .await
        .map_err(|e| format!("Run 5 failed: {e}"))?;
        assert_eq!(r5.exit_code, 127);
        assert_eq!(
            r5.report.error.as_ref().unwrap().code,
            "command_not_found"
        );

        Ok(())
    }
    .await;

    if let Some(sb_id) = created_sandbox {
        let _ = provider.delete_sandbox(&sb_id).await;
    }

    result.unwrap();
}
