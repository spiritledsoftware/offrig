//! End-to-end & contract tests for SPI-1491:
//! - Cold phase ordering (`BuildBaseSnapshot`, `BuildDepsSnapshot`, `CaptureDepsSnapshot`,
//!   `CreateSandbox`, `StartSandbox`, `UnarchiveSandbox`, `UpdateDepsIncremental`,
//!   `CaptureSavedSnapshot`)
//! - Warm cached quietness (zero progress events on cached Base/Deps + warm Sandbox)
//! - Grace-gating & periodic heartbeats (`BootstrapWorker`, `SyncWorktree`, `BuildBaseSnapshot`)
//! - `DaemonEvent::Progress` Unix-socket IPC round-trip and `suppress_progress` decoupling
//!   (`--json`, `--json=stream`, `--report-file`, `[shim].quiet`)
//! - `Provider::lookup_base_snapshot` upfront validation ordering, `force_rebuild`, and
//!   Daytona non-`active` handling
//! - `SnapshotStore` OOM/warning routing through `ProgressSink` and raw `[deps].command`
//!   output suppression with redacted 8-line failure tail

use std::fs;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use offrig::cli::{JsonMode, RunArgs, SandboxCommand, SnapBuildTarget, SnapCommand};
use offrig::commands::{run_sandbox_with_progress, run_snap_with_progress};
use offrig::config::{DockerMode, ResolvedConfig, SyncConflictPolicy};
use offrig::daemon::client::{DaemonConnectOutcome, connect_or_start_with_spawner, stop_daemon};
use offrig::daemon::ipc::{
    DAEMON_IPC_VERSION, DaemonEvent, DaemonRequest, DaemonSyncPullRequest, IPC_KIND_CONTROL,
    read_ipc_envelope, write_ipc_control,
};
use offrig::daemon::pool::StaticProviderFactory;
use offrig::daemon::server::BoundDaemonServer;
use offrig::daemon::{DaemonConfig, DaemonPaths};
use offrig::error::OffrigError;
use offrig::progress::{
    ProgressEvent, ProgressPhase, ProgressSink, ProgressTiming, render_progress_event,
};
use offrig::provider::daytona::{DaytonaProvider, DaytonaProviderConfig};
use offrig::provider::fake::FakeProvider;
use offrig::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, BoxedStream, CreateSandboxReq, Provider, ProviderError,
    ProviderRuntimeEnv, ResourceSpec, RigCapabilities, SandboxFilter, SandboxId, SandboxInfo,
    SandboxKind, SandboxState, SnapshotFilter, SnapshotId, SnapshotInfo, SnapshotMeta, SnapshotRef,
    TargetArch,
};
use offrig::runner::{
    ExecutionSink, ForwardSink, ForwardStopSignal, RunIoConfig, build_daemon_forward_request,
    build_daemon_run_request, execute_run_core_with_timing, forward_via_daemon_stream_with_sink,
};
use offrig::secrets::SecretValue;
use offrig::snapshot::{
    DepsPlan, SnapshotStore, plan_base_snapshot, resolve_deps_plan,
    run_deps_command_on_session_with_events, scan_sandbox_before_save_with_progress,
};
use offrig::sync::{SyncStats, WorktreeLayout};
use offrig::telemetry::WritebackStats;
use offrig::tunnels::{ForwardPortSpec, ReversePortSpec};
use offrig_protocol::{
    ClientHello, ErrorFrame, OomEvent, OomTrigger, PROTOCOL_VERSION, ProtocolLimits, RunComplete,
    RunResponder, RunStart, RunStdinReader, SecretScanRequest, SecretScanResponse, ServerHello,
    WorkerHandler, WorkerServer, WorkerSession,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/tmp/offrig-p1491-{prefix}-{}-{ts}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn offrigd_bin() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let bin = target_dir.join("debug").join("offrigd");
    if bin.is_file() {
        return bin;
    }
    let status = std::process::Command::new("cargo")
        .args(["build", "--quiet", "-p", "offrigd", "--bin", "offrigd"])
        .current_dir(workspace_root)
        .status()
        .expect("build offrigd");
    assert!(status.success(), "cargo build -p offrigd failed");
    assert!(bin.exists(), "expected offrigd at {}", bin.display());
    bin
}

fn default_run_args() -> RunArgs {
    RunArgs {
        rig: Some("local".to_string()),
        env: Vec::new(),
        secret: Vec::new(),
        port: Vec::new(),
        reverse_port: Vec::new(),
        no_ports: false,
        json: None,
        report_file: None,
        tty: false,
        no_tty: true,
        isolated: false,
        recreate: false,
        ro: false,
        pull: Vec::new(),
        conflict: None,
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

#[derive(Default)]
struct RecordingExecutionSink {
    progress: Vec<ProgressEvent>,
    warnings: Vec<String>,
    ooms: Vec<(String, OomEvent)>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    run_started_count: usize,
}

#[async_trait]
impl ExecutionSink for RecordingExecutionSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.progress.push(event);
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }

    async fn sync_complete(
        &mut self,
        _sandbox: &str,
        _stats: &SyncStats,
    ) -> Result<(), OffrigError> {
        Ok(())
    }

    async fn run_started(&mut self, _run_id: u64, _sandbox: &str) -> Result<(), OffrigError> {
        self.run_started_count += 1;
        Ok(())
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.ooms.push((sandbox.to_string(), event.clone()));
        Ok(())
    }

    async fn stdout(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stdout.extend_from_slice(bytes);
        Ok(())
    }

    async fn stderr(&mut self, bytes: &[u8]) -> Result<(), OffrigError> {
        self.stderr.extend_from_slice(bytes);
        Ok(())
    }

    async fn writeback_complete(
        &mut self,
        _sandbox: &str,
        _stats: &WritebackStats,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
}

#[derive(Default)]
struct RecordingProgressSink {
    progress: Vec<ProgressEvent>,
    warnings: Vec<String>,
    ooms: Vec<(String, OomEvent)>,
}

#[async_trait]
impl ProgressSink for RecordingProgressSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.progress.push(event);
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.ooms.push((sandbox.to_string(), event.clone()));
        Ok(())
    }
}

fn phase_sequence(events: &[ProgressEvent]) -> Vec<(ProgressPhase, &'static str)> {
    events
        .iter()
        .map(|ev| match ev {
            ProgressEvent::PhaseStarted { phase, .. } => (*phase, "started"),
            ProgressEvent::PhaseHeartbeat { phase, .. } => (*phase, "heartbeat"),
            ProgressEvent::PhaseCompleted { phase, .. } => (*phase, "completed"),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Cold phases, warm quietness, wakeup (`StartSandbox`/`UnarchiveSandbox`),
//    `--isolated`, `--recreate`, and Closest / `auto_update` incremental deps
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cold_run_phases_warm_quietness_wakeup_and_incremental_deps() {
    let tmp = TempDir::new("cold-warm");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Cargo.lock"), b"version = 3\n# v1\n").unwrap();
    fs::write(
        repo.join("offrig.toml"),
        r#"[deps]
lockfiles = ["Cargo.lock"]
command = "echo NOISY_DEPS_STDOUT && echo NOISY_DEPS_STDERR >&2 && mkdir -p .deps && echo v1 > .deps/marker"
"#,
    )
    .unwrap();

    let prov = FakeProvider::new(offrigd_bin(), tmp.path.join("fake"));
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load(&layout.root).unwrap();

    // 1. Cold Run: Base -> Deps build -> Deps capture -> CreateSandbox; fast worker/sync stay silent.
    let req1 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &[
            "sh".to_string(),
            "-c".to_string(),
            "cat .deps/marker".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx1, rx1) = mpsc::channel(4);
    let mut sink1 = RecordingExecutionSink::default();
    let res1 = execute_run_core_with_timing(
        &prov,
        None,
        req1,
        rx1,
        None,
        None,
        ProgressTiming::default(),
        &mut sink1,
    )
    .await
    .expect("cold run");
    assert_eq!(res1.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&sink1.stdout).trim(), "v1");
    assert!(
        !String::from_utf8_lossy(&sink1.stderr).contains("NOISY_DEPS"),
        "raw deps output must not leak into stderr"
    );
    assert_eq!(
        phase_sequence(&sink1.progress),
        vec![
            (ProgressPhase::BuildBaseSnapshot, "started"),
            (ProgressPhase::BuildBaseSnapshot, "completed"),
            (ProgressPhase::BuildDepsSnapshot, "started"),
            (ProgressPhase::BuildDepsSnapshot, "completed"),
            (ProgressPhase::CaptureDepsSnapshot, "started"),
            (ProgressPhase::CaptureDepsSnapshot, "completed"),
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
        ]
    );

    // 2. Warm Run on cached Base/Deps + running Sandbox: ZERO progress events!
    let req2 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &["sh".to_string(), "-c".to_string(), "echo warm".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx2, rx2) = mpsc::channel(4);
    let mut sink2 = RecordingExecutionSink::default();
    let res2 = execute_run_core_with_timing(
        &prov,
        None,
        req2,
        rx2,
        None,
        None,
        ProgressTiming::default(),
        &mut sink2,
    )
    .await
    .expect("warm run");
    assert_eq!(res2.exit_code, 0);
    assert!(
        sink2.progress.is_empty(),
        "warm cached run must emit zero progress events, got: {:?}",
        sink2.progress
    );

    // 3. Stopped Sandbox -> StartSandbox only.
    let sbs = prov
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let sb_id = sbs[0].id.clone();
    prov.stop_sandbox(&sb_id).await.unwrap();

    let req3 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo started".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx3, rx3) = mpsc::channel(4);
    let mut sink3 = RecordingExecutionSink::default();
    execute_run_core_with_timing(
        &prov,
        None,
        req3,
        rx3,
        None,
        None,
        ProgressTiming::default(),
        &mut sink3,
    )
    .await
    .expect("start stopped sandbox");
    assert_eq!(
        phase_sequence(&sink3.progress),
        vec![
            (ProgressPhase::StartSandbox, "started"),
            (ProgressPhase::StartSandbox, "completed"),
        ]
    );

    // 4. Archived Sandbox -> UnarchiveSandbox only.
    prov.set_sandbox_state(&sb_id, SandboxState::Archived);
    let req4 = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo unarchived".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx4, rx4) = mpsc::channel(4);
    let mut sink4 = RecordingExecutionSink::default();
    execute_run_core_with_timing(
        &prov,
        None,
        req4,
        rx4,
        None,
        None,
        ProgressTiming::default(),
        &mut sink4,
    )
    .await
    .expect("unarchive sandbox");
    assert_eq!(
        phase_sequence(&sink4.progress),
        vec![
            (ProgressPhase::UnarchiveSandbox, "started"),
            (ProgressPhase::UnarchiveSandbox, "completed"),
        ]
    );
    assert!(render_progress_event(&sink4.progress[0]).contains("unarchiving Sandbox"));

    // 5. `--isolated` on cached Base/Deps -> CreateSandbox only.
    let mut iso_args = default_run_args();
    iso_args.isolated = true;
    let req5 = build_daemon_run_request(
        &cfg,
        &layout,
        &iso_args,
        &["sh".to_string(), "-c".to_string(), "echo iso".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx5, rx5) = mpsc::channel(4);
    let mut sink5 = RecordingExecutionSink::default();
    execute_run_core_with_timing(
        &prov,
        None,
        req5,
        rx5,
        None,
        None,
        ProgressTiming::default(),
        &mut sink5,
    )
    .await
    .expect("isolated run");
    assert_eq!(
        phase_sequence(&sink5.progress),
        vec![
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
        ]
    );

    // 6. Change lockfile -> Closest Deps Snapshot fallback on `--recreate`:
    //    canonical Sandbox warning (no "Layer 2") + CreateSandbox + UpdateDepsIncremental.
    fs::write(repo.join("Cargo.lock"), b"version = 3\n# v2\n").unwrap();
    let mut recreate_args = default_run_args();
    recreate_args.recreate = true;
    let req6 = build_daemon_run_request(
        &cfg,
        &layout,
        &recreate_args,
        &[
            "sh".to_string(),
            "-c".to_string(),
            "echo recreated".to_string(),
        ],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx6, rx6) = mpsc::channel(4);
    let mut sink6 = RecordingExecutionSink::default();
    execute_run_core_with_timing(
        &prov,
        None,
        req6,
        rx6,
        None,
        None,
        ProgressTiming::default(),
        &mut sink6,
    )
    .await
    .expect("recreate closest fallback");
    assert!(
        sink6.warnings.iter().any(|w| {
            w.contains("closest Deps Snapshot") && w.contains("Sandbox") && !w.contains("Layer 2")
        }),
        "expected canonical closest-Deps notice with Sandbox (no Layer 2), got: {:?}",
        sink6.warnings
    );
    assert_eq!(
        phase_sequence(&sink6.progress),
        vec![
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
            (ProgressPhase::UpdateDepsIncremental, "started"),
            (ProgressPhase::UpdateDepsIncremental, "completed"),
        ]
    );

    // 7. Lockfile changes again with `auto_update = true` on warm Sandbox -> UpdateDepsIncremental,
    //    with zero misused `sink.warning` lifecycle notices.
    fs::write(repo.join("Cargo.lock"), b"version = 3\n# v3\n").unwrap();
    let mut cfg_auto = cfg.clone();
    cfg_auto.deps.auto_update = true;
    let req7 = build_daemon_run_request(
        &cfg_auto,
        &layout,
        &default_run_args(),
        &["sh".to_string(), "-c".to_string(), "echo auto".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    let (_tx7, rx7) = mpsc::channel(4);
    let mut sink7 = RecordingExecutionSink::default();
    execute_run_core_with_timing(
        &prov,
        None,
        req7,
        rx7,
        None,
        None,
        ProgressTiming::default(),
        &mut sink7,
    )
    .await
    .expect("auto_update incremental deps");
    assert!(
        sink7.warnings.is_empty(),
        "incremental auto_update should use ProgressEvent, not warning: {:?}",
        sink7.warnings
    );
    assert_eq!(
        phase_sequence(&sink7.progress),
        vec![
            (ProgressPhase::UpdateDepsIncremental, "started"),
            (ProgressPhase::UpdateDepsIncremental, "completed"),
        ]
    );
}

// ---------------------------------------------------------------------------
// 2. Grace gating + periodic heartbeats with delaying Provider
// ---------------------------------------------------------------------------

struct DelayingProvider {
    inner: FakeProvider,
    base_build_delay: Duration,
    open_worker_delay: Duration,
}

#[async_trait]
impl Provider for DelayingProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        self.inner.probe().await
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        self.inner.lookup_base_snapshot(spec).await
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        if !self.base_build_delay.is_zero() {
            tokio::time::sleep(self.base_build_delay).await;
        }
        self.inner.ensure_base_snapshot(spec).await
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        self.inner.capture_snapshot(sandbox_id, meta).await
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        self.inner.list_snapshots(filter).await
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        self.inner.delete_snapshot(id).await
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        self.inner.create_sandbox(req).await
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.start_sandbox(id).await
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.stop_sandbox(id).await
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.delete_sandbox(id).await
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        self.inner.resize_sandbox(id, resources).await
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        self.inner.list_sandboxes(filter).await
    }

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        if !self.open_worker_delay.is_zero() {
            tokio::time::sleep(self.open_worker_delay).await;
        }
        self.inner.open_worker_stream(id).await
    }
}

#[tokio::test]
async fn grace_gated_worker_bootstrap_and_base_build_heartbeats_fire_deterministically() {
    let tmp = TempDir::new("heartbeats");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("hello.txt"), b"hi").unwrap();

    let prov = DelayingProvider {
        inner: FakeProvider::new(offrigd_bin(), tmp.path.join("fake")),
        base_build_delay: Duration::from_millis(95),
        open_worker_delay: Duration::from_millis(95),
    };
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load(&layout.root).unwrap();
    let req = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &["sh".to_string(), "-c".to_string(), "echo ok".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();

    let timing = ProgressTiming {
        grace: Duration::from_millis(25),
        heartbeat: Duration::from_millis(35),
    };
    let (_tx, rx) = mpsc::channel(4);
    let mut sink = RecordingExecutionSink::default();
    let res = execute_run_core_with_timing(&prov, None, req, rx, None, None, timing, &mut sink)
        .await
        .expect("delayed run");
    assert_eq!(res.exit_code, 0);

    let base_events: Vec<&ProgressEvent> = sink
        .progress
        .iter()
        .filter(|e| e.phase() == ProgressPhase::BuildBaseSnapshot)
        .collect();
    assert!(
        matches!(
            base_events.first(),
            Some(ProgressEvent::PhaseStarted { .. })
        ),
        "BuildBaseSnapshot must start immediately: {base_events:?}"
    );
    assert!(
        base_events
            .iter()
            .any(|e| matches!(e, ProgressEvent::PhaseHeartbeat { .. })),
        "BuildBaseSnapshot must emit heartbeat when exceeding heartbeat interval: {base_events:?}"
    );
    assert!(
        matches!(
            base_events.last(),
            Some(ProgressEvent::PhaseCompleted { .. })
        ),
        "BuildBaseSnapshot must emit completion: {base_events:?}"
    );

    let worker_events: Vec<&ProgressEvent> = sink
        .progress
        .iter()
        .filter(|e| e.phase() == ProgressPhase::BootstrapWorker)
        .collect();
    assert!(
        matches!(
            worker_events.first(),
            Some(ProgressEvent::PhaseStarted { .. })
        ),
        "slow BootstrapWorker must fire after grace: {worker_events:?}"
    );
    assert!(
        worker_events
            .iter()
            .any(|e| matches!(e, ProgressEvent::PhaseHeartbeat { .. })),
        "slow BootstrapWorker must emit heartbeat: {worker_events:?}"
    );
    assert!(
        matches!(
            worker_events.last(),
            Some(ProgressEvent::PhaseCompleted { .. })
        ),
        "slow BootstrapWorker must emit completion: {worker_events:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. DaemonEvent::Progress IPC round-trip & suppress_progress decoupling
// ---------------------------------------------------------------------------

struct RecordingForwardSink {
    progress: Vec<ProgressEvent>,
    warnings: Vec<String>,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

#[async_trait]
impl ForwardSink for RecordingForwardSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.progress.push(event);
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message);
        Ok(())
    }

    async fn ready(
        &mut self,
        _sandbox: &str,
        _hold_cap_minutes: u64,
        _forwards: &[ForwardPortSpec],
        _reverses: &[ReversePortSpec],
    ) -> Result<(), OffrigError> {
        if let Some(tx) = self.ready_tx.take() {
            let _ = tx.send(());
        }
        Ok(())
    }

    async fn closed(
        &mut self,
        _sandbox: &str,
        _reason: &str,
        _hold_cap_minutes: Option<u64>,
    ) -> Result<(), OffrigError> {
        Ok(())
    }
}

#[tokio::test]
async fn daemon_ipc_roundtrips_progress_events_and_decouples_suppress_progress() {
    assert_eq!(DAEMON_IPC_VERSION, 1);

    // 1. Direct MessagePack round-trip of `DaemonEvent::Progress`.
    let sample = DaemonEvent::Progress {
        event: ProgressEvent::PhaseHeartbeat {
            phase: ProgressPhase::BuildBaseSnapshot,
            detail: Some("deadbeef1234".to_string()),
            elapsed_ms: 30_000,
        },
    };
    let encoded = rmp_serde::to_vec_named(&sample).unwrap();
    let decoded: DaemonEvent = rmp_serde::from_slice(&encoded).unwrap();
    match decoded {
        DaemonEvent::Progress { event } => {
            assert_eq!(
                event,
                ProgressEvent::PhaseHeartbeat {
                    phase: ProgressPhase::BuildBaseSnapshot,
                    detail: Some("deadbeef1234".to_string()),
                    elapsed_ms: 30_000,
                }
            );
        }
        other => panic!("unexpected decoded event: {other:?}"),
    }

    // 2. Verify `suppress_progress` decoupling across `--json`, `--json=stream`,
    //    `--report-file`, and `[shim].quiet`.
    let tmp = TempDir::new("daemon-ipc");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Cargo.lock"), b"version = 3\n").unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[deps]\nlockfiles = [\"Cargo.lock\"]\ncommand = \"mkdir -p .deps\"\n",
    )
    .unwrap();
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load(&layout.root).unwrap();

    let mut report_args = default_run_args();
    report_args.report_file = Some(tmp.path.join("report.json"));
    let report_req = build_daemon_run_request(
        &cfg,
        &layout,
        &report_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    assert!(!report_req.quiet);
    assert!(
        !report_req.suppress_progress,
        "--report-file without --json must continue emitting stderr progress"
    );

    let mut json_summary_args = default_run_args();
    json_summary_args.json = Some(JsonMode::Summary);
    let summary_req = build_daemon_run_request(
        &cfg,
        &layout,
        &json_summary_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    assert!(summary_req.quiet);
    assert!(summary_req.suppress_progress);

    let mut json_stream_args = default_run_args();
    json_stream_args.json = Some(JsonMode::Stream);
    let stream_req = build_daemon_run_request(
        &cfg,
        &layout,
        &json_stream_args,
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    assert!(stream_req.quiet);
    assert!(stream_req.suppress_progress);

    // Quiet shim sets `suppress_progress = true` while keeping `quiet = false`.
    let mut shim_req = build_daemon_run_request(
        &cfg,
        &layout,
        &default_run_args(),
        &["true".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    shim_req.suppress_progress = true;
    let shim_bytes = rmp_serde::to_vec_named(&shim_req).unwrap();
    let shim_rt: offrig::daemon::ipc::DaemonRunRequest =
        rmp_serde::from_slice(&shim_bytes).unwrap();
    assert!(!shim_rt.quiet);
    assert!(shim_rt.suppress_progress);

    // 3. Real Unix-socket `BoundDaemonServer` round-trip for cold Run, warm Run,
    //    `sync pull` wakeup, and `sandbox forward` unarchive!
    let prov = Arc::new(FakeProvider::new(offrigd_bin(), tmp.path.join("fake")));
    let dcfg = DaemonConfig {
        paths: DaemonPaths {
            socket_path: tmp.path.join("daemon.sock"),
            pid_path: tmp.path.join("daemon.pid"),
            lock_path: tmp.path.join("daemon.lock"),
        },
        build_digest: "test-progress-1491".to_string(),
        idle_timeout: Duration::from_secs(60),
        start_timeout: Duration::from_secs(5),
        max_watches: 8,
    };
    let server = BoundDaemonServer::bind(
        dcfg.clone(),
        Arc::new(StaticProviderFactory::new(
            Arc::clone(&prov) as Arc<dyn Provider>
        )),
    )
    .unwrap()
    .expect("bind daemon");
    let srv_task = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let limits = ProtocolLimits::default();
    let connect = || async {
        match connect_or_start_with_spawner(&dcfg, false, |_| Ok(()))
            .await
            .unwrap()
        {
            DaemonConnectOutcome::Connected { stream, .. } => stream,
            DaemonConnectOutcome::FallbackBusy { active_runs } => {
                panic!("unexpected FallbackBusy({active_runs})")
            }
        }
    };

    // 3a. Cold Run over Unix socket receives DaemonEvent::Progress before RunStarted.
    let mut stream = connect().await;
    let mut run_args = default_run_args();
    run_args.no_daemon = false;
    let cold_req = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["sh".to_string(), "-c".to_string(), "echo hello".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    write_ipc_control(
        &mut stream,
        &DaemonRequest::Run(Box::new(cold_req)),
        &limits,
    )
    .await
    .unwrap();
    let mut cold_progress = Vec::new();
    let mut saw_started = false;
    while let Some((kind, payload)) = read_ipc_envelope(&mut stream, &limits).await.unwrap() {
        if kind != IPC_KIND_CONTROL {
            continue;
        }
        match rmp_serde::from_slice::<DaemonEvent>(&payload).unwrap() {
            DaemonEvent::Progress { event } => {
                assert!(
                    !saw_started,
                    "pre-run progress must arrive before RunStarted"
                );
                cold_progress.push(event);
            }
            DaemonEvent::RunStarted { .. } => saw_started = true,
            DaemonEvent::RunFinished { exit_code, .. } => {
                assert_eq!(exit_code, 0);
                break;
            }
            DaemonEvent::Error { message, .. } => panic!("daemon run error: {message}"),
            _ => {}
        }
    }
    assert!(saw_started);
    assert_eq!(
        phase_sequence(&cold_progress),
        vec![
            (ProgressPhase::BuildBaseSnapshot, "started"),
            (ProgressPhase::BuildBaseSnapshot, "completed"),
            (ProgressPhase::BuildDepsSnapshot, "started"),
            (ProgressPhase::BuildDepsSnapshot, "completed"),
            (ProgressPhase::CaptureDepsSnapshot, "started"),
            (ProgressPhase::CaptureDepsSnapshot, "completed"),
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
        ]
    );

    // 3b. Warm pooled Run over daemon socket emits ZERO Progress events!
    let mut stream2 = connect().await;
    let warm_req = build_daemon_run_request(
        &cfg,
        &layout,
        &run_args,
        &["sh".to_string(), "-c".to_string(), "echo warm2".to_string()],
        non_interactive_io(),
        false,
    )
    .unwrap();
    write_ipc_control(
        &mut stream2,
        &DaemonRequest::Run(Box::new(warm_req)),
        &limits,
    )
    .await
    .unwrap();
    let mut warm_progress = Vec::new();
    while let Some((kind, payload)) = read_ipc_envelope(&mut stream2, &limits).await.unwrap() {
        if kind != IPC_KIND_CONTROL {
            continue;
        }
        match rmp_serde::from_slice::<DaemonEvent>(&payload).unwrap() {
            DaemonEvent::Progress { event } => warm_progress.push(event),
            DaemonEvent::RunFinished { exit_code, .. } => {
                assert_eq!(exit_code, 0);
                break;
            }
            DaemonEvent::Error { message, .. } => panic!("warm daemon error: {message}"),
            _ => {}
        }
    }
    assert!(
        warm_progress.is_empty(),
        "warm pooled daemon run must emit zero progress events, got: {warm_progress:?}"
    );

    // 3c. Stopped Sandbox + `DaemonRequest::SyncPull` streams `StartSandbox` progress.
    let sb = prov
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    prov.stop_sandbox(&sb.id).await.unwrap();

    let mut pull_stream = connect().await;
    let pull_req = DaemonSyncPullRequest {
        layout: layout.clone(),
        config: cfg.clone(),
        rig: "local".to_string(),
        provider_env: ProviderRuntimeEnv::default(),
        pull_globs: Vec::new(),
        conflict_policy: SyncConflictPolicy::Fail,
        quiet: false,
    };
    write_ipc_control(
        &mut pull_stream,
        &DaemonRequest::SyncPull(Box::new(pull_req)),
        &limits,
    )
    .await
    .unwrap();
    let mut pull_progress = Vec::new();
    while let Some((kind, payload)) = read_ipc_envelope(&mut pull_stream, &limits).await.unwrap() {
        if kind != IPC_KIND_CONTROL {
            continue;
        }
        match rmp_serde::from_slice::<DaemonEvent>(&payload).unwrap() {
            DaemonEvent::Progress { event } => pull_progress.push(event),
            DaemonEvent::SyncPullFinished { .. } => break,
            DaemonEvent::Error { message, .. } => panic!("sync pull error: {message}"),
            _ => {}
        }
    }
    assert_eq!(
        phase_sequence(&pull_progress),
        vec![
            (ProgressPhase::StartSandbox, "started"),
            (ProgressPhase::StartSandbox, "completed"),
        ]
    );

    // 3d. Archived Sandbox + `forward_via_daemon_stream_with_sink` delivers `UnarchiveSandbox`
    //     on `ForwardSink::progress` (NOT `ForwardSink::warning`)!
    prov.set_sandbox_state(&sb.id, SandboxState::Archived);
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);
    let fwd_req = build_daemon_forward_request(
        &cfg,
        &layout,
        "local",
        &[format!("{local_port}:18080")],
        &[],
        true,
        false,
    )
    .unwrap();
    let fwd_stream = connect().await;
    let (stop_tx, stop_rx) = mpsc::channel::<ForwardStopSignal>(2);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut fwd_sink = RecordingForwardSink {
        progress: Vec::new(),
        warnings: Vec::new(),
        ready_tx: Some(ready_tx),
    };
    let stopper = tokio::spawn(async move {
        let _ = ready_rx.await;
        let _ = stop_tx.send(ForwardStopSignal::Interrupted).await;
    });
    forward_via_daemon_stream_with_sink(fwd_stream, fwd_req, stop_rx, &mut fwd_sink)
        .await
        .expect("forward via daemon");
    let _ = stopper.await;

    assert!(
        fwd_sink.warnings.is_empty(),
        "forward unarchive must not misuse warning(): {:?}",
        fwd_sink.warnings
    );
    assert_eq!(
        phase_sequence(&fwd_sink.progress),
        vec![
            (ProgressPhase::UnarchiveSandbox, "started"),
            (ProgressPhase::UnarchiveSandbox, "completed"),
        ]
    );

    let _ = stop_daemon(&dcfg).await;
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 4. `DaytonaProvider::lookup_base_snapshot` upfront validation, `force_rebuild`,
//    and non-`active` state handling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daytona_lookup_base_snapshot_validates_upfront_and_handles_states() {
    let snapshot_state = Arc::new(Mutex::new("active".to_string()));
    let snapshot_get_count = Arc::new(AtomicU64::new(0));
    let snapshot_post_count = Arc::new(AtomicU64::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_clone = Arc::clone(&snapshot_state);
    let get_clone = Arc::clone(&snapshot_get_count);
    let post_clone = Arc::clone(&snapshot_post_count);

    let server_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&st_clone);
            let gets = Arc::clone(&get_clone);
            let posts = Arc::clone(&post_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let (status, body) = if method == "GET" && path == "/regions" {
                    (
                        "200 OK",
                        r#"[{"id":"us","name":"us","sshGatewayUrl":"ssh.example.test:22"}]"#
                            .to_string(),
                    )
                } else if method == "GET" && path.starts_with("/sandbox") {
                    ("200 OK", r#"{"items":[],"nextCursor":null}"#.to_string())
                } else if method == "GET" && path.starts_with("/snapshots/") {
                    gets.fetch_add(1, Ordering::SeqCst);
                    let name = path.trim_start_matches("/snapshots/");
                    let cur = st.lock().unwrap().clone();
                    if cur == "missing" {
                        ("404 Not Found", r#"{"message":"not found"}"#.to_string())
                    } else {
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"snap-1","name":"{name}","state":"{cur}","cpu":2,"mem":4,"disk":10}}"#
                            ),
                        )
                    }
                } else if method == "POST" && path == "/snapshots" {
                    posts.fetch_add(1, Ordering::SeqCst);
                    *st.lock().unwrap() = "active".to_string();
                    (
                        "201 Created",
                        r#"{"id":"snap-2","state":"active"}"#.to_string(),
                    )
                } else if method == "DELETE" && path.starts_with("/snapshots/") {
                    *st.lock().unwrap() = "missing".to_string();
                    ("204 No Content", String::new())
                } else {
                    ("404 Not Found", r#"{"message":"unhandled"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let prov = DaytonaProvider::new(DaytonaProviderConfig {
        rig_name: "cloud".to_string(),
        api_url: format!("http://{addr}"),
        api_key: SecretValue::new("dtn_test_key".to_string()),
        api_key_descriptor: "env:DAYTONA_API_KEY".to_string(),
        target: Some("us".to_string()),
        auto_stop_minutes: None,
        auto_archive_days: None,
        ssh_bin: None,
        worker_bin: None,
    })
    .unwrap();

    let base_spec =
        |docker_mode: DockerMode, resources: ResourceSpec, force_rebuild: bool| BaseSnapshotSpec {
            arch: TargetArch::X86_64,
            env_hash: "abcdef0123456789abcdef0123456789".to_string(),
            build: BaseSnapshotBuild::CuratedDerived {
                base_dockerfile: "FROM ubuntu:24.04\n".to_string(),
                base_env_hash: "000000000000".to_string(),
                docker_mode,
                packages: Vec::new(),
                mise_files: Vec::new(),
                setup: None,
            },
            force_rebuild,
            no_cache: false,
            resources,
        };

    // 1. DockerMode::Host rejected BEFORE cache lookup (zero GET /snapshots calls).
    let host_err = prov
        .lookup_base_snapshot(&base_spec(DockerMode::Host, ResourceSpec::default(), false))
        .await
        .unwrap_err();
    assert!(host_err.to_string().contains("host"));
    assert_eq!(snapshot_get_count.load(Ordering::SeqCst), 0);

    // 2. Invalid resources rejected via `probe()` + `validate_resource_spec` BEFORE cache lookup,
    //    even when `force_rebuild = true`.
    let bad_res_err = prov
        .lookup_base_snapshot(&base_spec(
            DockerMode::Off,
            ResourceSpec {
                cpu: Some(0),
                memory_mib: None,
                disk_mib: None,
            },
            true,
        ))
        .await
        .unwrap_err();
    assert!(matches!(bad_res_err, ProviderError::InvalidResource(_)));
    assert_eq!(snapshot_get_count.load(Ordering::SeqCst), 0);

    // 3. `force_rebuild = true` returns `Ok(None)` without returning the cached `active` snapshot.
    let forced = prov
        .lookup_base_snapshot(&base_spec(DockerMode::Off, ResourceSpec::default(), true))
        .await
        .unwrap();
    assert!(forced.is_none());
    assert_eq!(snapshot_get_count.load(Ordering::SeqCst), 0);

    // 4. `state = "building"` returns `Ok(None)` so `SnapshotStore` emits `BuildBaseSnapshot`
    //    while waiting for it to become active.
    *snapshot_state.lock().unwrap() = "building".to_string();
    let building = prov
        .lookup_base_snapshot(&base_spec(DockerMode::Off, ResourceSpec::default(), false))
        .await
        .unwrap();
    assert!(building.is_none());
    assert_eq!(snapshot_get_count.load(Ordering::SeqCst), 1);

    // 5. `state = "active"` returns `Ok(Some(SnapshotRef))` and `SnapshotStore::ensure_base_with_progress`
    //    emits ZERO `BuildBaseSnapshot` events and does NOT POST `/snapshots`!
    *snapshot_state.lock().unwrap() = "active".to_string();
    let store = SnapshotStore::new(&prov);
    let mut psink = RecordingProgressSink::default();
    let hit = store
        .ensure_base_with_progress(
            &base_spec(DockerMode::Off, ResourceSpec::default(), false),
            &mut psink,
        )
        .await
        .unwrap();
    assert_eq!(hit.id.0, "snap-1");
    assert!(psink.progress.is_empty());
    assert_eq!(snapshot_post_count.load(Ordering::SeqCst), 0);

    server_task.abort();
}

// ---------------------------------------------------------------------------
// 5. `SnapshotStore` OOM/warning routing, raw `[deps].command` suppression with
//    redacted 8-line failure tail, and management commands (`snap`/`sandbox`)
// ---------------------------------------------------------------------------

struct MockDepsWorkerHandler {
    emit_oom: bool,
    files_skipped_large: u64,
}

impl WorkerHandler for MockDepsWorkerHandler {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: "test".to_string(),
            arch: "x86_64".to_string(),
            pid: 1,
            started_marker_ns: 0,
            manifest_digest: None,
            git_manifest_digest: None,
            applied_lock_hash: None,
        }
    }

    fn handle_run(
        &self,
        req: RunStart,
        _stdin: RunStdinReader,
        mut responder: RunResponder,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        let emit_oom = self.emit_oom;
        Box::pin(async move {
            let _ = responder
                .send_stdout(b"NOISY_DEPS_LINE_1\nNOISY_DEPS_LINE_2\n")
                .await;
            let _ = responder.send_stderr(b"NOISY_DEPS_ERR\n").await;
            let mut ooms = Vec::new();
            if emit_oom {
                let ev = OomEvent {
                    pid: 4242,
                    comm: "rustc".to_string(),
                    rss_bytes: 512 * 1024 * 1024,
                    used_bytes: 900 * 1024 * 1024,
                    limit_bytes: 1024 * 1024 * 1024,
                    signal: 9,
                    trigger: OomTrigger::Hard,
                    threshold_key: "resources.memory_guard_hard_pct".to_string(),
                    timestamp: "2026-12-01T12:00:00Z".to_string(),
                    run_id: Some(req.run_id),
                };
                let _ = responder.send_oom_event(&ev).await;
                ooms.push(ev);
            }
            let _ = responder
                .finish(RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: ooms,
                })
                .await;
        })
    }

    fn handle_secret_scan(
        &self,
        _req: SecretScanRequest,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<SecretScanResponse, ErrorFrame>> + Send + '_>,
    > {
        let skipped = self.files_skipped_large;
        Box::pin(async move {
            Ok(SecretScanResponse {
                matches: Vec::new(),
                files_scanned: 10,
                files_skipped_large: skipped,
                full_scan: false,
            })
        })
    }
}

struct MockScanProvider {
    inner: FakeProvider,
    files_skipped_large: u64,
}

#[async_trait]
impl Provider for MockScanProvider {
    async fn probe(&self) -> Result<RigCapabilities, ProviderError> {
        self.inner.probe().await
    }

    async fn lookup_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<Option<SnapshotRef>, ProviderError> {
        self.inner.lookup_base_snapshot(spec).await
    }

    async fn ensure_base_snapshot(
        &self,
        spec: &BaseSnapshotSpec,
    ) -> Result<SnapshotRef, ProviderError> {
        self.inner.ensure_base_snapshot(spec).await
    }

    async fn capture_snapshot(
        &self,
        sandbox_id: &SandboxId,
        meta: &SnapshotMeta,
    ) -> Result<SnapshotRef, ProviderError> {
        self.inner.capture_snapshot(sandbox_id, meta).await
    }

    async fn list_snapshots(
        &self,
        filter: &SnapshotFilter,
    ) -> Result<Vec<SnapshotInfo>, ProviderError> {
        self.inner.list_snapshots(filter).await
    }

    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<(), ProviderError> {
        self.inner.delete_snapshot(id).await
    }

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError> {
        self.inner.create_sandbox(req).await
    }

    async fn start_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.start_sandbox(id).await
    }

    async fn stop_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.stop_sandbox(id).await
    }

    async fn delete_sandbox(&self, id: &SandboxId) -> Result<(), ProviderError> {
        self.inner.delete_sandbox(id).await
    }

    async fn resize_sandbox(
        &self,
        id: &SandboxId,
        resources: &ResourceSpec,
    ) -> Result<SandboxInfo, ProviderError> {
        self.inner.resize_sandbox(id, resources).await
    }

    async fn list_sandboxes(
        &self,
        filter: &SandboxFilter,
    ) -> Result<Vec<SandboxInfo>, ProviderError> {
        self.inner.list_sandboxes(filter).await
    }

    async fn open_worker_stream(&self, _id: &SandboxId) -> Result<BoxedStream, ProviderError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let skipped = self.files_skipped_large;
        tokio::spawn(async move {
            let _ = WorkerServer::serve(
                server_io,
                Arc::new(MockDepsWorkerHandler {
                    emit_oom: false,
                    files_skipped_large: skipped,
                }),
                ProtocolLimits::default(),
            )
            .await;
        });
        Ok(Box::pin(client_io))
    }
}

#[tokio::test]
async fn snapshot_store_routes_oom_warnings_and_redacts_failed_deps_tail() {
    // 1. OOM events from `[deps].command` route through `PhaseSideEvent::Oom` -> `ProgressSink::oom_event`.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = WorkerServer::serve(
            server_io,
            Arc::new(MockDepsWorkerHandler {
                emit_oom: true,
                files_skipped_large: 0,
            }),
            ProtocolLimits::default(),
        )
        .await;
    });
    let session = WorkerSession::connect(
        client_io,
        ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_string(),
        },
        ProtocolLimits::default(),
    )
    .await
    .unwrap();
    let mut psink = RecordingProgressSink::default();
    offrig::progress::run_phase_with_heartbeat_and_events(
        &mut psink,
        ProgressPhase::BuildDepsSnapshot,
        None,
        Duration::ZERO,
        Duration::from_secs(30),
        |side_tx| async move {
            run_deps_command_on_session_with_events(
                &session,
                0,
                "cargo fetch",
                Vec::new(),
                Vec::new(),
                false,
                "builder-oom",
                Some(&side_tx),
            )
            .await
        },
    )
    .await
    .unwrap();
    assert_eq!(psink.ooms.len(), 1);
    assert_eq!(psink.ooms[0].0, "builder-oom");
    assert_eq!(psink.ooms[0].1.comm, "rustc");

    // 2. Failing `[deps].command` omits `PhaseCompleted` + `CaptureDepsSnapshot`,
    //    and preserves the redacted 8-line failure tail.
    let tmp = TempDir::new("deps-fail");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Cargo.lock"), b"version = 3\n").unwrap();
    fs::write(
        repo.join("offrig.toml"),
        r#"[deps]
lockfiles = ["Cargo.lock"]
command = "for i in 1 2 3 4 5 6 7 8 9 10; do echo line-$i-$MY_SECRET; done; exit 17"
"#,
    )
    .unwrap();

    let prov = FakeProvider::new(offrigd_bin(), tmp.path.join("fake"));
    let layout = WorktreeLayout::discover(&repo).unwrap();
    let cfg = ResolvedConfig::load(&layout.root).unwrap();
    let caps = prov.probe().await.unwrap();
    let base_spec = plan_base_snapshot(&layout.root, &cfg, caps.arch, false, false).unwrap();
    let store = SnapshotStore::new(&prov);
    let mut fail_sink = RecordingProgressSink::default();
    let base_ref = store
        .ensure_base_with_progress(&base_spec, &mut fail_sink)
        .await
        .unwrap();
    let deps_plan =
        resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_ref.env_hash).unwrap();
    assert!(matches!(deps_plan, DepsPlan::Active { .. }));

    let secret_val = "super_secret_token_999";
    let err = store
        .build_deps_snapshot_with_progress(
            &layout,
            &cfg,
            &base_ref,
            &deps_plan,
            None,
            Some(&[(
                "MY_SECRET".to_string(),
                SecretValue::new(secret_val.to_string()),
            )]),
            None,
            false,
            &mut fail_sink,
        )
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("exit code 17"), "unexpected error: {msg}");
    assert!(
        !msg.contains(secret_val),
        "secret must be redacted from failure tail: {msg}"
    );
    assert!(
        msg.contains("line-10-<redacted>"),
        "missing tail line: {msg}"
    );
    assert!(
        !msg.contains("line-1-"),
        "tail should only keep the last 8 lines: {msg}"
    );
    assert_eq!(
        phase_sequence(&fail_sink.progress),
        vec![
            (ProgressPhase::BuildBaseSnapshot, "started"),
            (ProgressPhase::BuildBaseSnapshot, "completed"),
            (ProgressPhase::BuildDepsSnapshot, "started"),
        ]
    );

    // 3. `scan_sandbox_before_save_with_progress` routes `--allow-secrets` and
    //    `files_skipped_large` warnings + `StartSandbox` wakeup through `ProgressSink`.
    let mock_scan_prov = MockScanProvider {
        inner: FakeProvider::new(offrigd_bin(), tmp.path.join("fake-scan")),
        files_skipped_large: 3,
    };
    let base2 = mock_scan_prov
        .ensure_base_snapshot(&base_spec)
        .await
        .unwrap();
    let sb = mock_scan_prov
        .create_sandbox(&CreateSandboxReq {
            kind: SandboxKind::Sandbox,
            snapshot: base2,
            worktree_hash: layout.worktree_hash.clone(),
            worktree_path: layout.root.to_string_lossy().into_owned(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
            lock_hash: String::new(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: false,
            runtime_policy: None,
        })
        .await
        .unwrap();
    mock_scan_prov.stop_sandbox(&sb.id).await.unwrap();
    let stopped_sb = mock_scan_prov
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();

    let mut allow_sink = RecordingProgressSink::default();
    let woke_allow = scan_sandbox_before_save_with_progress(
        &mock_scan_prov,
        &stopped_sb,
        &cfg,
        true,
        ProgressTiming::default(),
        &mut allow_sink,
    )
    .await
    .unwrap();
    assert!(!woke_allow);
    assert!(
        allow_sink
            .warnings
            .iter()
            .any(|w| w.contains("--allow-secrets")),
        "expected --allow-secrets warning via ProgressSink: {:?}",
        allow_sink.warnings
    );

    let mut scan_sink = RecordingProgressSink::default();
    let woke_scan = scan_sandbox_before_save_with_progress(
        &mock_scan_prov,
        &stopped_sb,
        &cfg,
        false,
        ProgressTiming::default(),
        &mut scan_sink,
    )
    .await
    .unwrap();
    assert!(woke_scan);
    assert_eq!(
        phase_sequence(&scan_sink.progress),
        vec![
            (ProgressPhase::StartSandbox, "started"),
            (ProgressPhase::StartSandbox, "completed"),
        ]
    );
    assert!(
        scan_sink
            .warnings
            .iter()
            .any(|w| w.contains("skipped 3 file(s)")),
        "expected files_skipped_large warning via ProgressSink: {:?}",
        scan_sink.warnings
    );

    // 4. Direct management commands (`snap build`, `snap save`, `snap rollback`, `sandbox reset`)
    //    route their lifecycle phases through `ProgressSink`.
    let repo2 = tmp.path.join("repo-mgmt");
    fs::create_dir_all(&repo2).unwrap();
    fs::write(repo2.join("Cargo.lock"), b"version = 3\n").unwrap();
    fs::write(
        repo2.join("offrig.toml"),
        "[deps]\nlockfiles = [\"Cargo.lock\"]\ncommand = \"mkdir -p .deps\"\n",
    )
    .unwrap();
    let layout2 = WorktreeLayout::discover(&repo2).unwrap();
    let cfg2 = ResolvedConfig::load(&layout2.root).unwrap();
    let mgmt_prov = FakeProvider::new(offrigd_bin(), tmp.path.join("fake-mgmt"));

    let mut build_sink = RecordingProgressSink::default();
    run_snap_with_progress(
        &mgmt_prov,
        &cfg2,
        &layout2,
        &SnapCommand::Build {
            target: SnapBuildTarget::All,
            force: false,
            no_cache: false,
            rig: Some("local".to_string()),
        },
        ProgressTiming::default(),
        &mut build_sink,
    )
    .await
    .unwrap();
    assert_eq!(
        phase_sequence(&build_sink.progress),
        vec![
            (ProgressPhase::BuildBaseSnapshot, "started"),
            (ProgressPhase::BuildBaseSnapshot, "completed"),
            (ProgressPhase::BuildDepsSnapshot, "started"),
            (ProgressPhase::BuildDepsSnapshot, "completed"),
            (ProgressPhase::CaptureDepsSnapshot, "started"),
            (ProgressPhase::CaptureDepsSnapshot, "completed"),
        ]
    );

    let mut reset_sink = RecordingProgressSink::default();
    run_sandbox_with_progress(
        &mgmt_prov,
        &cfg2,
        &layout2,
        &SandboxCommand::Reset {
            rig: Some("local".to_string()),
        },
        ProgressTiming::default(),
        &mut reset_sink,
    )
    .await
    .unwrap();
    assert_eq!(
        phase_sequence(&reset_sink.progress),
        vec![
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
        ]
    );

    let mut save_sink = RecordingProgressSink::default();
    run_snap_with_progress(
        &mgmt_prov,
        &cfg2,
        &layout2,
        &SnapCommand::Save {
            name: "chk1".to_string(),
            force: false,
            allow_secrets: false,
            rig: Some("local".to_string()),
        },
        ProgressTiming::default(),
        &mut save_sink,
    )
    .await
    .unwrap();
    assert_eq!(
        phase_sequence(&save_sink.progress),
        vec![
            (ProgressPhase::CaptureSavedSnapshot, "started"),
            (ProgressPhase::CaptureSavedSnapshot, "completed"),
        ]
    );

    let mut rb_sink = RecordingProgressSink::default();
    run_snap_with_progress(
        &mgmt_prov,
        &cfg2,
        &layout2,
        &SnapCommand::Rollback {
            name: "chk1".to_string(),
            rig: Some("local".to_string()),
        },
        ProgressTiming::default(),
        &mut rb_sink,
    )
    .await
    .unwrap();
    assert_eq!(
        phase_sequence(&rb_sink.progress),
        vec![
            (ProgressPhase::CreateSandbox, "started"),
            (ProgressPhase::CreateSandbox, "completed"),
        ]
    );
}

#[tokio::test]
async fn fake_provider_lookup_base_snapshot_validates_resources_before_cache_hit_and_force_rebuild()
{
    let tmp = TempDir::new("fake-lookup-validate");
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let prov = FakeProvider::new(offrigd_bin(), tmp.path.join("fake"));
    let caps = prov.probe().await.unwrap();

    // Build and cache a valid Base Snapshot first.
    let cfg = ResolvedConfig::load(&repo).unwrap();
    let valid_spec = plan_base_snapshot(&repo, &cfg, caps.arch, false, false).unwrap();
    let cached = prov.ensure_base_snapshot(&valid_spec).await.unwrap();
    assert_eq!(
        prov.lookup_base_snapshot(&valid_spec)
            .await
            .unwrap()
            .map(|r| r.tag),
        Some(cached.tag.clone())
    );

    // `force_rebuild = true` with valid resources returns `Ok(None)`.
    let mut force_spec = valid_spec.clone();
    force_spec.force_rebuild = true;
    assert!(
        prov.lookup_base_snapshot(&force_spec)
            .await
            .unwrap()
            .is_none()
    );

    // Invalid resources (exceeding probed `max_cpu`) must fail BEFORE returning the cache hit
    // and BEFORE `force_rebuild` short-circuits.
    let mut invalid_spec = valid_spec.clone();
    invalid_spec.resources = ResourceSpec {
        cpu: Some(caps.max_cpu.unwrap_or(16) + 1),
        ..Default::default()
    };
    let err = prov
        .lookup_base_snapshot(&invalid_spec)
        .await
        .expect_err("cached lookup must still validate resources upfront");
    assert!(
        err.to_string().contains("cpu"),
        "expected resource validation error, got: {err}"
    );

    invalid_spec.force_rebuild = true;
    let force_err = prov
        .lookup_base_snapshot(&invalid_spec)
        .await
        .expect_err("force_rebuild lookup must still validate resources upfront");
    assert!(
        force_err.to_string().contains("cpu"),
        "expected resource validation error on force_rebuild, got: {force_err}"
    );
}

#[test]
fn management_json_sinks_suppress_stderr_progress() {
    use offrig::progress::StderrProgressSink;
    use offrig::runner::LocalForwardSink;

    assert!(StderrProgressSink::new(true).is_quiet());
    assert!(!StderrProgressSink::new(false).is_quiet());
    assert!(!LocalForwardSink::new("local", true).should_emit_progress());
    assert!(LocalForwardSink::new("local", false).should_emit_progress());
}
