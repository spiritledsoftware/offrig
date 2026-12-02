//! Structured stderr phase progress, heartbeat combinator, and `ProgressSink` seam.
//!
//! Emits canonical glossary phase lines on stderr during cold **Base Snapshot** /
//! **Deps Snapshot** builds, **Sandbox** creation/wakeup, and slow **Worker** / **Worktree**
//! sync phases while remaining silent on fast/warm runs and when suppressed (`--json` or
//! quiet **Shims**).

use std::time::Duration;

use async_trait::async_trait;
use offrig_protocol::OomEvent;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::error::OffrigError;
use crate::telemetry::format_oom_diagnostic;

/// Default grace period before grace-gated phases (`BootstrapWorker`, `SyncWorktree`)
/// emit `PhaseStarted`.
pub const DEFAULT_PROGRESS_GRACE: Duration = Duration::from_secs(2);

/// Default interval between `PhaseHeartbeat` events once a phase has started.
pub const DEFAULT_PROGRESS_HEARTBEAT: Duration = Duration::from_secs(30);

/// Timing policy for grace-gated phases and periodic heartbeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressTiming {
    pub grace: Duration,
    pub heartbeat: Duration,
}

impl Default for ProgressTiming {
    fn default() -> Self {
        Self {
            grace: DEFAULT_PROGRESS_GRACE,
            heartbeat: DEFAULT_PROGRESS_HEARTBEAT,
        }
    }
}

/// Canonical lifecycle phases that may emit stderr progress events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressPhase {
    BuildBaseSnapshot,
    BuildDepsSnapshot,
    CaptureDepsSnapshot,
    UpdateDepsIncremental,
    CreateSandbox,
    StartSandbox,
    UnarchiveSandbox,
    CaptureSavedSnapshot,
    BootstrapWorker,
    SyncWorktree,
    AuthenticateCloudflare,
    MirrorGatewayImage,
    DeployGateway,
    WaitGatewayReady,
    WaitCustomDomainTls,
    RotateGatewayToken,
    DestroyGateway,
}

/// Structured lifecycle progress event transported locally or across `daemon.sock` (`0x01`).
///
/// Intentionally omits a failure variant because errors already surface through
/// `OffrigError` / stderr error reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProgressEvent {
    PhaseStarted {
        phase: ProgressPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    PhaseHeartbeat {
        phase: ProgressPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        elapsed_ms: u64,
    },
    PhaseCompleted {
        phase: ProgressPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        elapsed_ms: u64,
    },
}

impl ProgressEvent {
    pub fn phase(&self) -> ProgressPhase {
        match self {
            Self::PhaseStarted { phase, .. }
            | Self::PhaseHeartbeat { phase, .. }
            | Self::PhaseCompleted { phase, .. } => *phase,
        }
    }
}

/// Narrow sink for phase progress, warnings, and OOM diagnostics shared across
/// `SnapshotStore`, `runner`, and direct management commands.
#[async_trait]
pub trait ProgressSink: Send {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError>;
    async fn warning(&mut self, message: String) -> Result<(), OffrigError>;
    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError>;
}

/// CLI `ProgressSink` rendering canonical lines directly to `stderr` unless suppressed.
#[derive(Debug, Clone, Copy)]
pub struct StderrProgressSink {
    quiet: bool,
}

impl StderrProgressSink {
    pub fn new(quiet: bool) -> Self {
        Self { quiet }
    }

    pub fn is_quiet(&self) -> bool {
        self.quiet
    }
}

#[async_trait]
impl ProgressSink for StderrProgressSink {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        if !self.quiet {
            eprintln!("{}", render_progress_event(&event));
        }
        Ok(())
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        if !self.quiet {
            eprintln!("offrig: warning: {message}");
        }
        Ok(())
    }

    async fn oom_event(&mut self, _sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        if !self.quiet {
            eprintln!("{}", format_oom_diagnostic(event));
        }
        Ok(())
    }
}

/// No-op `ProgressSink` used by backwards-compatible helpers or silent callers.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullProgressSink;

#[async_trait]
impl ProgressSink for NullProgressSink {
    async fn progress(&mut self, _event: ProgressEvent) -> Result<(), OffrigError> {
        Ok(())
    }

    async fn warning(&mut self, _message: String) -> Result<(), OffrigError> {
        Ok(())
    }

    async fn oom_event(&mut self, _sandbox: &str, _event: &OomEvent) -> Result<(), OffrigError> {
        Ok(())
    }
}

/// Side-band events emitted by long-running phase futures (such as `[deps].command`)
/// while `run_phase_with_heartbeat_and_events` holds exclusive mutable access to `ProgressSink`.
#[derive(Debug, Clone)]
pub enum PhaseSideEvent {
    Warning(String),
    Oom { sandbox: String, event: OomEvent },
}

/// Format heartbeat elapsed time using integer rounding:
/// `total_secs = (elapsed_ms + 500) / 1000`.
/// - `< 60`: `{s}s` (e.g. `30s`)
/// - `>= 60`: `{m}m {s:02}s` (e.g. `1m 00s`, `1m 30s`)
pub fn format_heartbeat_elapsed(elapsed_ms: u64) -> String {
    let total_secs = elapsed_ms.saturating_add(500) / 1000;
    if total_secs < 60 {
        format!("{total_secs}s")
    } else {
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        format!("{mins}m {secs:02}s")
    }
}

/// Format phase completion elapsed time using integer rounding to tenths of a second:
/// `tenths = (elapsed_ms + 50) / 100`.
/// - `< 600`: `{s}.{t}s` (e.g. `42.1s`)
/// - `>= 600`: `{m}m {s:02}.{t}s` (e.g. `1m 00.0s`, `1m 24.2s`)
pub fn format_completed_elapsed(elapsed_ms: u64) -> String {
    let tenths = elapsed_ms.saturating_add(50) / 100;
    if tenths < 600 {
        let secs = tenths / 10;
        let t = tenths % 10;
        format!("{secs}.{t}s")
    } else {
        let mins = tenths / 600;
        let rem = tenths % 600;
        let secs = rem / 10;
        let t = rem % 10;
        format!("{mins}m {secs:02}.{t}s")
    }
}

/// Centralized CLI stderr renderer using canonical glossary vocabulary.
pub fn render_progress_event(event: &ProgressEvent) -> String {
    match event {
        ProgressEvent::PhaseStarted { phase, detail } => match phase {
            ProgressPhase::BuildBaseSnapshot => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: building Base Snapshot ({d})..."),
                None => "offrig: building Base Snapshot...".to_string(),
            },
            ProgressPhase::BuildDepsSnapshot => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: building Deps Snapshot for {d}..."),
                None => "offrig: building Deps Snapshot...".to_string(),
            },
            ProgressPhase::CaptureDepsSnapshot => "offrig: capturing Deps Snapshot...".to_string(),
            ProgressPhase::UpdateDepsIncremental => {
                match detail.as_deref().filter(|s| !s.is_empty()) {
                    Some(d) => format!("offrig: updating dependencies in Sandbox `{d}`..."),
                    None => "offrig: updating dependencies in Sandbox...".to_string(),
                }
            }
            ProgressPhase::CreateSandbox => "offrig: creating Sandbox...".to_string(),
            ProgressPhase::StartSandbox => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: starting Sandbox `{d}`..."),
                None => "offrig: starting Sandbox...".to_string(),
            },
            ProgressPhase::UnarchiveSandbox => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: unarchiving Sandbox `{d}`..."),
                None => "offrig: unarchiving Sandbox...".to_string(),
            },
            ProgressPhase::CaptureSavedSnapshot => {
                match detail.as_deref().filter(|s| !s.is_empty()) {
                    Some(d) => format!("offrig: capturing Saved Snapshot `{d}`..."),
                    None => "offrig: capturing Saved Snapshot...".to_string(),
                }
            }
            ProgressPhase::BootstrapWorker => "offrig: connecting to Worker...".to_string(),
            ProgressPhase::SyncWorktree => "offrig: syncing Worktree...".to_string(),
            ProgressPhase::AuthenticateCloudflare => {
                "offrig: authenticating with Cloudflare...".to_string()
            }
            ProgressPhase::MirrorGatewayImage => {
                "offrig: mirroring Cloudflare Gateway image to Cloudflare Registry...".to_string()
            }
            ProgressPhase::DeployGateway => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: deploying Cloudflare Gateway `{d}`..."),
                None => "offrig: deploying Cloudflare Gateway...".to_string(),
            },
            ProgressPhase::WaitGatewayReady => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: waiting for Cloudflare Gateway `{d}`..."),
                None => "offrig: waiting for Cloudflare Gateway...".to_string(),
            },
            ProgressPhase::WaitCustomDomainTls => {
                match detail.as_deref().filter(|s| !s.is_empty()) {
                    Some(d) => format!("offrig: waiting for TLS certificate on `{d}`..."),
                    None => "offrig: waiting for custom domain TLS certificate...".to_string(),
                }
            }
            ProgressPhase::RotateGatewayToken => {
                "offrig: rotating Cloudflare Gateway token...".to_string()
            }
            ProgressPhase::DestroyGateway => match detail.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => format!("offrig: destroying Cloudflare Gateway `{d}`..."),
                None => "offrig: destroying Cloudflare Gateway...".to_string(),
            },
        },
        ProgressEvent::PhaseHeartbeat {
            phase, elapsed_ms, ..
        } => {
            let elapsed = format_heartbeat_elapsed(*elapsed_ms);
            match phase {
                ProgressPhase::BuildBaseSnapshot => {
                    format!("offrig: still building Base Snapshot ({elapsed})...")
                }
                ProgressPhase::BuildDepsSnapshot => {
                    format!("offrig: still installing dependencies ({elapsed})...")
                }
                ProgressPhase::CaptureDepsSnapshot => {
                    format!("offrig: still capturing Deps Snapshot ({elapsed})...")
                }
                ProgressPhase::UpdateDepsIncremental => {
                    format!("offrig: still updating dependencies ({elapsed})...")
                }
                ProgressPhase::CreateSandbox => {
                    format!("offrig: still creating Sandbox ({elapsed})...")
                }
                ProgressPhase::StartSandbox => {
                    format!("offrig: still starting Sandbox ({elapsed})...")
                }
                ProgressPhase::UnarchiveSandbox => {
                    format!("offrig: still unarchiving Sandbox ({elapsed})...")
                }
                ProgressPhase::CaptureSavedSnapshot => {
                    format!("offrig: still capturing Saved Snapshot ({elapsed})...")
                }
                ProgressPhase::BootstrapWorker => {
                    format!("offrig: still connecting to Worker ({elapsed})...")
                }
                ProgressPhase::SyncWorktree => {
                    format!("offrig: still syncing Worktree ({elapsed})...")
                }
                ProgressPhase::AuthenticateCloudflare => {
                    format!("offrig: still authenticating with Cloudflare ({elapsed})...")
                }
                ProgressPhase::MirrorGatewayImage => {
                    format!("offrig: still mirroring Cloudflare Gateway image ({elapsed})...")
                }
                ProgressPhase::DeployGateway => {
                    format!("offrig: still deploying Cloudflare Gateway ({elapsed})...")
                }
                ProgressPhase::WaitGatewayReady => {
                    format!("offrig: still waiting for Cloudflare Gateway ({elapsed})...")
                }
                ProgressPhase::WaitCustomDomainTls => {
                    format!("offrig: still waiting for TLS certificate ({elapsed})...")
                }
                ProgressPhase::RotateGatewayToken => {
                    format!("offrig: still waiting for edge token propagation ({elapsed})...")
                }
                ProgressPhase::DestroyGateway => {
                    format!("offrig: still destroying Cloudflare Gateway ({elapsed})...")
                }
            }
        }
        ProgressEvent::PhaseCompleted {
            phase, elapsed_ms, ..
        } => {
            let elapsed = format_completed_elapsed(*elapsed_ms);
            match phase {
                ProgressPhase::BuildBaseSnapshot => {
                    format!("offrig: Base Snapshot ready ({elapsed})")
                }
                ProgressPhase::BuildDepsSnapshot => {
                    format!("offrig: dependencies installed ({elapsed})")
                }
                ProgressPhase::CaptureDepsSnapshot => {
                    format!("offrig: Deps Snapshot ready ({elapsed})")
                }
                ProgressPhase::UpdateDepsIncremental => {
                    format!("offrig: dependencies updated ({elapsed})")
                }
                ProgressPhase::CreateSandbox => format!("offrig: Sandbox ready ({elapsed})"),
                ProgressPhase::StartSandbox => format!("offrig: Sandbox started ({elapsed})"),
                ProgressPhase::UnarchiveSandbox => {
                    format!("offrig: Sandbox unarchived ({elapsed})")
                }
                ProgressPhase::CaptureSavedSnapshot => {
                    format!("offrig: Saved Snapshot ready ({elapsed})")
                }
                ProgressPhase::BootstrapWorker => format!("offrig: Worker connected ({elapsed})"),
                ProgressPhase::SyncWorktree => format!("offrig: Worktree synced ({elapsed})"),
                ProgressPhase::AuthenticateCloudflare => {
                    format!("offrig: Cloudflare authentication verified ({elapsed})")
                }
                ProgressPhase::MirrorGatewayImage => {
                    format!("offrig: Cloudflare Gateway image mirrored ({elapsed})")
                }
                ProgressPhase::DeployGateway => {
                    format!("offrig: Cloudflare Gateway deployed ({elapsed})")
                }
                ProgressPhase::WaitGatewayReady => {
                    format!("offrig: Cloudflare Gateway ready ({elapsed})")
                }
                ProgressPhase::WaitCustomDomainTls => {
                    format!("offrig: custom domain TLS ready ({elapsed})")
                }
                ProgressPhase::RotateGatewayToken => {
                    format!("offrig: Cloudflare Gateway token rotated ({elapsed})")
                }
                ProgressPhase::DestroyGateway => {
                    format!("offrig: Cloudflare Gateway destroyed ({elapsed})")
                }
            }
        }
    }
}

/// Run an async phase future with optional grace-gating and periodic heartbeats.
///
/// - When `grace == Duration::ZERO`, emits `PhaseStarted` immediately before polling `fut`.
/// - When `grace > Duration::ZERO`, stays silent if `fut` completes before `grace`; if `fut`
///   is still running at `grace`, emits `PhaseStarted` and schedules `PhaseHeartbeat` ticks at
///   multiples of `heartbeat` from phase start strictly after `grace`.
/// - Emits `PhaseCompleted` iff `PhaseStarted` was emitted and `fut` returned `Ok(_)`.
pub async fn run_phase_with_heartbeat<T, F>(
    sink: &mut dyn ProgressSink,
    phase: ProgressPhase,
    detail: Option<String>,
    grace: Duration,
    heartbeat: Duration,
    fut: F,
) -> Result<T, OffrigError>
where
    F: std::future::Future<Output = Result<T, OffrigError>>,
{
    run_phase_with_heartbeat_and_events(sink, phase, detail, grace, heartbeat, |_tx| fut).await
}

/// Same as [`run_phase_with_heartbeat`], additionally multiplexing side-band warnings and OOM
/// diagnostics produced by `build_fut` onto `sink` while the phase is in flight.
pub async fn run_phase_with_heartbeat_and_events<T, F, B>(
    sink: &mut dyn ProgressSink,
    phase: ProgressPhase,
    detail: Option<String>,
    grace: Duration,
    heartbeat: Duration,
    build_fut: B,
) -> Result<T, OffrigError>
where
    B: FnOnce(mpsc::UnboundedSender<PhaseSideEvent>) -> F,
    F: std::future::Future<Output = Result<T, OffrigError>>,
{
    let phase_start = Instant::now();
    let heartbeat = heartbeat.max(Duration::from_millis(1));
    let (side_tx, mut side_rx) = mpsc::unbounded_channel::<PhaseSideEvent>();
    let fut = build_fut(side_tx);
    tokio::pin!(fut);

    let mut next_hb_mult: u64;

    if grace.is_zero() {
        sink.progress(ProgressEvent::PhaseStarted {
            phase,
            detail: detail.clone(),
        })
        .await?;
        next_hb_mult = 1;
    } else {
        let grace_deadline = phase_start + grace;
        let grace_sleep = tokio::time::sleep_until(grace_deadline);
        tokio::pin!(grace_sleep);

        loop {
            tokio::select! {
                biased;
                res = &mut fut => {
                    drain_side_events(sink, &mut side_rx).await?;
                    return res;
                }
                Some(side) = side_rx.recv() => {
                    emit_side_event(sink, side).await?;
                }
                _ = &mut grace_sleep => {
                    sink.progress(ProgressEvent::PhaseStarted {
                        phase,
                        detail: detail.clone(),
                    })
                    .await?;
                    break;
                }
            }
        }

        // Schedule first heartbeat at the smallest positive multiple of `heartbeat` strictly > `grace`.
        let grace_ns = grace.as_nanos();
        let hb_ns = heartbeat.as_nanos().max(1);
        next_hb_mult = u64::try_from((grace_ns / hb_ns).saturating_add(1)).unwrap_or(u64::MAX);
    }

    loop {
        let next_deadline = phase_start + mul_duration(heartbeat, next_hb_mult);
        let hb_sleep = tokio::time::sleep_until(next_deadline);
        tokio::pin!(hb_sleep);

        let completed = loop {
            tokio::select! {
                biased;
                res = &mut fut => break Some(res),
                Some(side) = side_rx.recv() => {
                    emit_side_event(sink, side).await?;
                }
                _ = &mut hb_sleep => break None,
            }
        };

        if let Some(res) = completed {
            drain_side_events(sink, &mut side_rx).await?;
            if res.is_ok() {
                sink.progress(ProgressEvent::PhaseCompleted {
                    phase,
                    detail,
                    elapsed_ms: elapsed_ms(phase_start),
                })
                .await?;
            }
            return res;
        }

        sink.progress(ProgressEvent::PhaseHeartbeat {
            phase,
            detail: detail.clone(),
            elapsed_ms: elapsed_ms(phase_start),
        })
        .await?;

        // Advance to the next heartbeat multiple strictly in the future to avoid burst ticks
        // after clock pauses or scheduler hiccups.
        next_hb_mult = next_hb_mult.saturating_add(1);
        let now = Instant::now();
        while phase_start + mul_duration(heartbeat, next_hb_mult) <= now {
            next_hb_mult = next_hb_mult.saturating_add(1);
            if next_hb_mult == u64::MAX {
                break;
            }
        }
    }
}

fn mul_duration(unit: Duration, mult: u64) -> Duration {
    let mult_u32 = u32::try_from(mult).unwrap_or(u32::MAX);
    unit.saturating_mul(mult_u32)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn emit_side_event(
    sink: &mut dyn ProgressSink,
    side: PhaseSideEvent,
) -> Result<(), OffrigError> {
    match side {
        PhaseSideEvent::Warning(msg) => sink.warning(msg).await,
        PhaseSideEvent::Oom { sandbox, event } => sink.oom_event(&sandbox, &event).await,
    }
}

async fn drain_side_events(
    sink: &mut dyn ProgressSink,
    rx: &mut mpsc::UnboundedReceiver<PhaseSideEvent>,
) -> Result<(), OffrigError> {
    while let Ok(side) = rx.try_recv() {
        emit_side_event(sink, side).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingSink {
        events: Vec<ProgressEvent>,
        warnings: Vec<String>,
        ooms: Vec<(String, OomEvent)>,
    }

    #[async_trait]
    impl ProgressSink for RecordingSink {
        async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
            self.events.push(event);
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

    #[test]
    fn elapsed_formatting_handles_rounding_and_minute_boundaries() {
        // Heartbeat integer rounding: (elapsed_ms + 500) / 1000
        assert_eq!(format_heartbeat_elapsed(0), "0s");
        assert_eq!(format_heartbeat_elapsed(29_499), "29s");
        assert_eq!(format_heartbeat_elapsed(29_500), "30s");
        assert_eq!(format_heartbeat_elapsed(30_000), "30s");
        assert_eq!(format_heartbeat_elapsed(59_499), "59s");
        assert_eq!(format_heartbeat_elapsed(59_500), "1m 00s");
        assert_eq!(format_heartbeat_elapsed(59_960), "1m 00s");
        assert_eq!(format_heartbeat_elapsed(60_000), "1m 00s");
        assert_eq!(format_heartbeat_elapsed(90_000), "1m 30s");

        // Completion integer rounding: (elapsed_ms + 50) / 100
        assert_eq!(format_completed_elapsed(0), "0.0s");
        assert_eq!(format_completed_elapsed(29_900), "29.9s");
        assert_eq!(format_completed_elapsed(42_100), "42.1s");
        assert_eq!(format_completed_elapsed(59_949), "59.9s");
        assert_eq!(format_completed_elapsed(59_950), "1m 00.0s");
        assert_eq!(format_completed_elapsed(59_960), "1m 00.0s");
        assert_eq!(format_completed_elapsed(60_000), "1m 00.0s");
        assert_eq!(format_completed_elapsed(84_200), "1m 24.2s");
        assert_eq!(format_completed_elapsed(90_000), "1m 30.0s");
    }

    #[test]
    fn rendered_progress_uses_canonical_glossary_terms() {
        let cases = [
            (
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::BuildBaseSnapshot,
                    detail: Some("abcdef012345".to_string()),
                },
                "offrig: building Base Snapshot (abcdef012345)...",
            ),
            (
                ProgressEvent::PhaseHeartbeat {
                    phase: ProgressPhase::BuildBaseSnapshot,
                    detail: None,
                    elapsed_ms: 30_000,
                },
                "offrig: still building Base Snapshot (30s)...",
            ),
            (
                ProgressEvent::PhaseCompleted {
                    phase: ProgressPhase::BuildBaseSnapshot,
                    detail: None,
                    elapsed_ms: 42_100,
                },
                "offrig: Base Snapshot ready (42.1s)",
            ),
            (
                ProgressEvent::PhaseCompleted {
                    phase: ProgressPhase::BuildDepsSnapshot,
                    detail: None,
                    elapsed_ms: 84_200,
                },
                "offrig: dependencies installed (1m 24.2s)",
            ),
            (
                ProgressEvent::PhaseCompleted {
                    phase: ProgressPhase::CaptureDepsSnapshot,
                    detail: None,
                    elapsed_ms: 59_960,
                },
                "offrig: Deps Snapshot ready (1m 00.0s)",
            ),
            (
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::UnarchiveSandbox,
                    detail: Some("offrig-demo-123".to_string()),
                },
                "offrig: unarchiving Sandbox `offrig-demo-123`...",
            ),
            (
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::CaptureSavedSnapshot,
                    detail: Some("checkpoint-1".to_string()),
                },
                "offrig: capturing Saved Snapshot `checkpoint-1`...",
            ),
            (
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::BootstrapWorker,
                    detail: None,
                },
                "offrig: connecting to Worker...",
            ),
            (
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::SyncWorktree,
                    detail: None,
                },
                "offrig: syncing Worktree...",
            ),
        ];

        for (ev, expected) in cases {
            let rendered = render_progress_event(&ev);
            assert_eq!(rendered, expected);
            assert!(!rendered.contains("Layer 2"));
            assert!(!rendered.contains("container"));
            assert!(!rendered.contains("workspace"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_phase_emits_start_heartbeats_and_completion() {
        let mut sink = RecordingSink::default();
        let val = run_phase_with_heartbeat(
            &mut sink,
            ProgressPhase::BuildBaseSnapshot,
            Some("deadbeef1234".to_string()),
            Duration::ZERO,
            Duration::from_secs(30),
            async {
                tokio::time::sleep(Duration::from_secs(65)).await;
                Ok::<_, OffrigError>(42u32)
            },
        )
        .await
        .unwrap();
        assert_eq!(val, 42);
        assert_eq!(sink.events.len(), 4);
        assert_eq!(
            sink.events[0],
            ProgressEvent::PhaseStarted {
                phase: ProgressPhase::BuildBaseSnapshot,
                detail: Some("deadbeef1234".to_string()),
            }
        );
        assert_eq!(
            sink.events[1],
            ProgressEvent::PhaseHeartbeat {
                phase: ProgressPhase::BuildBaseSnapshot,
                detail: Some("deadbeef1234".to_string()),
                elapsed_ms: 30_000,
            }
        );
        assert_eq!(
            sink.events[2],
            ProgressEvent::PhaseHeartbeat {
                phase: ProgressPhase::BuildBaseSnapshot,
                detail: Some("deadbeef1234".to_string()),
                elapsed_ms: 60_000,
            }
        );
        assert_eq!(
            sink.events[3],
            ProgressEvent::PhaseCompleted {
                phase: ProgressPhase::BuildBaseSnapshot,
                detail: Some("deadbeef1234".to_string()),
                elapsed_ms: 65_000,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_phase_omits_completed_on_error() {
        let mut sink = RecordingSink::default();
        let err = run_phase_with_heartbeat(
            &mut sink,
            ProgressPhase::BuildDepsSnapshot,
            None,
            Duration::ZERO,
            Duration::from_secs(30),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Err::<(), OffrigError>(OffrigError::Config("boom".to_string()))
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("boom"));
        assert_eq!(
            sink.events,
            vec![ProgressEvent::PhaseStarted {
                phase: ProgressPhase::BuildDepsSnapshot,
                detail: None,
            }]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn grace_gated_phase_is_silent_when_fast() {
        let mut sink = RecordingSink::default();
        let out = run_phase_with_heartbeat(
            &mut sink,
            ProgressPhase::SyncWorktree,
            None,
            Duration::from_secs(2),
            Duration::from_secs(30),
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok::<_, OffrigError>("ok")
            },
        )
        .await
        .unwrap();
        assert_eq!(out, "ok");
        assert!(sink.events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn grace_gated_phase_fires_at_grace_and_heartbeats_at_multiples() {
        let mut sink = RecordingSink::default();
        run_phase_with_heartbeat(
            &mut sink,
            ProgressPhase::BootstrapWorker,
            None,
            Duration::from_secs(2),
            Duration::from_secs(30),
            async {
                tokio::time::sleep(Duration::from_secs(62)).await;
                Ok::<_, OffrigError>(())
            },
        )
        .await
        .unwrap();

        assert_eq!(
            sink.events,
            vec![
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::BootstrapWorker,
                    detail: None,
                },
                ProgressEvent::PhaseHeartbeat {
                    phase: ProgressPhase::BootstrapWorker,
                    detail: None,
                    elapsed_ms: 30_000,
                },
                ProgressEvent::PhaseHeartbeat {
                    phase: ProgressPhase::BootstrapWorker,
                    detail: None,
                    elapsed_ms: 60_000,
                },
                ProgressEvent::PhaseCompleted {
                    phase: ProgressPhase::BootstrapWorker,
                    detail: None,
                    elapsed_ms: 62_000,
                },
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn grace_gte_heartbeat_clamps_first_heartbeat_strictly_after_grace() {
        let mut sink = RecordingSink::default();
        run_phase_with_heartbeat(
            &mut sink,
            ProgressPhase::SyncWorktree,
            None,
            Duration::from_millis(50),
            Duration::from_millis(50),
            async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok::<_, OffrigError>(())
            },
        )
        .await
        .unwrap();

        assert_eq!(
            sink.events,
            vec![
                ProgressEvent::PhaseStarted {
                    phase: ProgressPhase::SyncWorktree,
                    detail: None,
                },
                ProgressEvent::PhaseHeartbeat {
                    phase: ProgressPhase::SyncWorktree,
                    detail: None,
                    elapsed_ms: 100,
                },
                ProgressEvent::PhaseCompleted {
                    phase: ProgressPhase::SyncWorktree,
                    detail: None,
                    elapsed_ms: 120,
                },
            ]
        );
    }
}
