//! Management subcommands (`snap`, `sandbox`, `rig`, `doctor`, `init`, `status`) and their
//! `schema_version: 1` JSON envelopes.

pub mod doctor;
pub mod rig;
pub mod skill;

use std::fs;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use offrig_protocol::OomEvent;
use serde::Serialize;
use time::OffsetDateTime;

use crate::cli::{InitArgs, SandboxCommand, SnapBuildTarget, SnapCommand, SnapKindArg, StatusArgs};
use crate::config::{BaseImageSource, DockerMode, LoadedConfigLayers, ResolvedConfig};
use crate::daemon::DaemonConfig;
use crate::daemon::client::{best_effort_invalidate_sandbox, best_effort_invalidate_sandbox_at};
use crate::error::OffrigError;
use crate::progress::{
    ProgressEvent, ProgressPhase, ProgressSink, ProgressTiming, StderrProgressSink,
    run_phase_with_heartbeat,
};
use crate::provider::{
    CreateSandboxReq, Provider, ProviderError, ResourceSpec, SandboxFilter, SandboxInfo,
    SandboxKind, SnapshotFilter, SnapshotInfo, SnapshotKind, SnapshotMeta, SnapshotRef, TargetArch,
    hash_prefix_matches,
};
use crate::secrets::{LocalSecretResolver, SecretResolver};
use crate::snapshot::{
    DepsPlan, DepsPlanSource, DepsSnapshotLookup, SnapshotStore,
    apply_incremental_deps_on_sandbox_with_progress, detect_mise_files, detect_root_lockfiles,
    ensure_deps_snapshot_safe_for_provider, ensure_saved_snapshot_allowed_for_provider,
    ensure_snapshot_not_in_use, parse_older_than, plan_base_snapshot, plan_prune,
    resolve_deps_plan, resolve_local_deps_auth_with_resolver, resolve_snapshot_target,
    scan_sandbox_before_save_with_progress_and_resolver, snapshot_info_to_ref,
    validate_saved_snapshot_name,
};
use crate::sync::WorktreeLayout;
use crate::telemetry::{ReportError, TELEMETRY_SCHEMA_VERSION};

/// Controls how mutating Snapshot/Sandbox commands invalidate pooled **Local daemon** sessions.
#[derive(Clone, Copy)]
pub enum DaemonInvalidation<'a> {
    /// Resolve `DaemonConfig::from_env()` (default CLI behavior).
    DefaultEnv,
    /// Invalidate against an explicit `DaemonConfig` (e.g. MCP isolated daemon config).
    Explicit(&'a DaemonConfig),
    /// Skip daemon invalidation (e.g. isolated `--no-daemon` test configurations).
    Skip,
}

async fn invalidate_daemon_sandbox(
    mode: DaemonInvalidation<'_>,
    rig: &str,
    sandbox_id: Option<&str>,
    worktree_hash: Option<&str>,
) {
    match mode {
        DaemonInvalidation::DefaultEnv => {
            best_effort_invalidate_sandbox(rig, sandbox_id, worktree_hash).await;
        }
        DaemonInvalidation::Explicit(cfg) => {
            best_effort_invalidate_sandbox_at(
                &cfg.paths,
                &cfg.build_digest,
                rig,
                sandbox_id,
                worktree_hash,
            )
            .await;
        }
        DaemonInvalidation::Skip => {}
    }
}

/// Generic `schema_version: 1` error envelope for management commands invoked with `--json`.
#[derive(Debug, Clone, Serialize)]
pub struct CommandErrorEnvelope {
    pub schema_version: u32,
    pub exit_code: i32,
    pub error: ReportError,
}

pub fn emit_management_error(json: bool, err: &OffrigError) {
    if json {
        let env = CommandErrorEnvelope {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            exit_code: i32::from(err.exit_code()),
            error: ReportError {
                code: err.error_code().to_string(),
                message: err.to_string(),
            },
        };
        if let Ok(text) = serde_json::to_string_pretty(&env) {
            println!("{text}");
            return;
        }
    }
    eprintln!("offrig: {err}");
}

// ---------------------------------------------------------------------------
// JSON envelope types (`schema_version: 1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SnapListEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub snapshots: Vec<SnapshotInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapInspectEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub snapshot: SnapshotInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapPruneEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub dry_run: bool,
    pub keep: usize,
    pub older_than: Option<String>,
    pub deleted: Vec<SnapshotInfo>,
    pub kept_count: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltSnapshotSummary {
    pub id: String,
    pub tag: String,
    pub env_hash: String,
    pub arch: TargetArch,
    pub virtual_only: bool,
}

impl BuiltSnapshotSummary {
    fn from_ref(snap: &SnapshotRef, virtual_only: bool) -> Self {
        Self {
            id: snap.id.0.clone(),
            tag: snap.tag.clone(),
            env_hash: snap.env_hash.clone(),
            arch: snap.arch,
            virtual_only,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapBuildEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_snapshot: Option<BuiltSnapshotSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deps_snapshot: Option<BuiltSnapshotSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapSaveEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub name: String,
    pub snapshot: BuiltSnapshotSummary,
    pub allow_secrets: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapRollbackEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandbox: SandboxInfo,
    pub snapshot: SnapshotInfo,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapRmEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub deleted: SnapshotInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxListEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandboxes: Vec<SandboxInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxStatusEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandbox: SandboxInfo,
    pub effective_lock_hash: Option<String>,
    pub env_drifted: Option<bool>,
    pub lock_drifted: Option<bool>,
    pub docker_drifted: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxStopEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub stopped: Vec<SandboxInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxRmEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub removed: Vec<SandboxInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxResetEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandbox: SandboxInfo,
    pub parent_snapshot_tag: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxResizeEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub sandbox: SandboxInfo,
}

/// Internal `ProgressSink` wrapper that forwards all events to `inner` while recording
/// emitted warning messages into `warnings` for structured `schema_version: 1` envelopes.
struct WarningTeeSink<'a> {
    inner: &'a mut dyn ProgressSink,
    warnings: Vec<String>,
}

impl<'a> WarningTeeSink<'a> {
    fn new(inner: &'a mut dyn ProgressSink) -> Self {
        Self {
            inner,
            warnings: Vec::new(),
        }
    }
}

#[async_trait]
impl ProgressSink for WarningTeeSink<'_> {
    async fn progress(&mut self, event: ProgressEvent) -> Result<(), OffrigError> {
        self.inner.progress(event).await
    }

    async fn warning(&mut self, message: String) -> Result<(), OffrigError> {
        self.warnings.push(message.clone());
        self.inner.warning(message).await
    }

    async fn oom_event(&mut self, sandbox: &str, event: &OomEvent) -> Result<(), OffrigError> {
        self.inner.oom_event(sandbox, event).await
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusWorktreeSummary {
    pub root: String,
    pub relative_cwd: Option<String>,
    pub worktree_hash: String,
    pub repo_id: String,
    pub repo_slug: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusEnvironmentSummary {
    pub env_hash: String,
    pub source: BaseImageSource,
    pub docker: DockerMode,
    pub base_snapshot_cached: bool,
    pub base_snapshot_tag: Option<String>,
    pub packages: Vec<String>,
    pub mise_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusDepsSummary {
    pub status: String,
    pub source: Option<DepsPlanSource>,
    pub lock_hash: Option<String>,
    pub lockfiles: Vec<String>,
    pub command: Option<String>,
    pub auto_update: bool,
    pub matched_snapshot_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusDriftSummary {
    pub env_drifted: bool,
    pub lock_drifted: bool,
    pub docker_drifted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusEnvelope {
    pub schema_version: u32,
    pub rig: String,
    pub arch: TargetArch,
    pub worktree: StatusWorktreeSummary,
    pub config_layers: LoadedConfigLayers,
    pub environment: StatusEnvironmentSummary,
    pub deps: StatusDepsSummary,
    pub sandbox: Option<SandboxInfo>,
    pub drift: StatusDriftSummary,
}

// ---------------------------------------------------------------------------
// `offrig init`
// ---------------------------------------------------------------------------

/// Generate starter `offrig.toml` content matching detected `mise`/lockfiles (0, 1, or N).
pub fn render_init_toml(worktree_root: &Path) -> Result<String, OffrigError> {
    let mise_files = detect_mise_files(worktree_root)?;
    let detected = detect_root_lockfiles(worktree_root);

    let mut out = String::from("# offrig.toml — repository Environment configuration\n");
    if !mise_files.is_empty() {
        let names: Vec<&str> = mise_files.iter().map(|(p, _)| p.as_str()).collect();
        out.push_str(&format!(
            "# Detected mise toolchain file(s) installed in Layer 0: {}\n",
            names.join(", ")
        ));
    }
    out.push_str("\n[env]\n");
    out.push_str(
        "# Omit `image` and `dockerfile` to use offrig's curated Ubuntu 24.04 + mise base.\n",
    );
    out.push_str("# packages = [\"libpq-dev\"]\n");
    out.push_str("# setup = \"\"\n");

    out.push_str("\n[deps]\n");
    if let Some(cmd) = detected.command {
        let lfs: Vec<String> = detected
            .lockfiles
            .iter()
            .map(|f| toml_quote_string(f))
            .collect();
        out.push_str(&format!("lockfiles = [{}]\n", lfs.join(", ")));
        out.push_str(&format!("command = {}\n", toml_quote_string(&cmd)));
        out.push_str("auto_update = false\n");
    } else {
        out.push_str(
            "# No root lockfiles detected; uncomment to configure Layer-1 Deps Snapshots,\n",
        );
        out.push_str(
            "# or keep enabled = true for automatic detection once a lockfile is added.\n",
        );
        out.push_str("enabled = true\n");
        out.push_str("# lockfiles = [\"pnpm-lock.yaml\"]\n");
        out.push_str("# command = \"CI=1 pnpm install --frozen-lockfile\"\n");
    }

    out.push_str("\n[sync]\n");
    out.push_str("# remote_only = [\"dist/\"]\n");

    out.push_str("\n[resources]\n");
    out.push_str("# cpu = 4\n");
    out.push_str("# memory_mib = 8192\n");

    out.push_str("\n[run.env]\n");
    out.push_str("# RUST_LOG = true\n");
    out.push_str("# CI = \"1\"\n");

    Ok(out)
}

fn toml_quote_string(raw: &str) -> String {
    serde_json::to_string(raw).unwrap_or_else(|_| format!("\"{raw}\""))
}

pub fn run_init(args: &InitArgs, cwd: &Path) -> Result<String, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let content = render_init_toml(&layout.root)?;

    if args.stdout {
        return Ok(content);
    }

    let dest = layout.root.join("offrig.toml");
    if dest.exists() && !args.force {
        return Err(OffrigError::Cli(format!(
            "`{}` already exists (pass `--force` to overwrite or `--stdout` to print)",
            dest.display()
        )));
    }
    fs::write(&dest, &content)?;
    Ok(format!("Wrote `{}`\n", dest.display()))
}

// ---------------------------------------------------------------------------
// `offrig status`
// ---------------------------------------------------------------------------

pub async fn run_status(
    provider: &dyn Provider,
    args: &StatusArgs,
    cwd: &Path,
) -> Result<String, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    run_status_with_config(provider, &cfg, &layout, args).await
}

pub async fn execute_status_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cli_rig: Option<&str>,
) -> Result<StatusEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;

    let caps = provider.probe().await?;
    let mise_files: Vec<String> = detect_mise_files(&layout.root)?
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    let base_spec = plan_base_snapshot(&layout.root, cfg, caps.arch, false, false)?;
    let base_snaps = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Base),
            env_hash: Some(base_spec.env_hash.clone()),
            arch: Some(caps.arch),
            resources: Some(cfg.resources.to_resource_spec()),
            ..Default::default()
        })
        .await?;
    let base_hit = base_snaps.into_iter().next();

    let deps_plan = resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_spec.env_hash)?;
    let store = SnapshotStore::new(provider);
    let (deps_status, deps_source, lock_hash, lockfiles, deps_cmd, matched_tag) = match &deps_plan {
        DepsPlan::Disabled => ("disabled".to_string(), None, None, Vec::new(), None, None),
        DepsPlan::None => ("n/a".to_string(), None, None, Vec::new(), None, None),
        DepsPlan::Active {
            lockfiles,
            command,
            lock_hash,
            source,
            ..
        } => {
            let lookup = store
                .lookup_deps_for_resources(
                    caps.arch,
                    &base_spec.env_hash,
                    &layout.repo_id,
                    lock_hash,
                    Some(cfg.resources.to_resource_spec()),
                )
                .await?;
            let (st, tag) = match lookup {
                DepsSnapshotLookup::Exact(s) => ("exact".to_string(), Some(s.tag)),
                DepsSnapshotLookup::Closest(s) => ("closest".to_string(), Some(s.tag)),
                DepsSnapshotLookup::Missing => ("miss".to_string(), None),
            };
            (
                st,
                Some(*source),
                Some(lock_hash.clone()),
                lockfiles.clone(),
                Some(command.clone()),
                tag,
            )
        }
    };

    let sandbox = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?
        .into_iter()
        .next();

    let env_drifted = sandbox.as_ref().is_some_and(|sb| {
        !sb.env_hash.is_empty() && !hash_prefix_matches(&sb.env_hash, &base_spec.env_hash)
    });
    let lock_drifted = match (&sandbox, &lock_hash) {
        (Some(sb), Some(target)) => !sb
            .effective_lock_hash()
            .is_some_and(|h| hash_prefix_matches(h, target.as_str())),
        _ => false,
    };
    let docker_drifted = sandbox
        .as_ref()
        .is_some_and(|sb| sb.docker_mode != cfg.run.docker);

    Ok(StatusEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        arch: caps.arch,
        worktree: StatusWorktreeSummary {
            root: layout.root.to_string_lossy().into_owned(),
            relative_cwd: layout.relative_cwd.clone(),
            worktree_hash: layout.worktree_hash.clone(),
            repo_id: layout.repo_id.clone(),
            repo_slug: layout.repo_slug.clone(),
        },
        config_layers: cfg.layers.clone(),
        environment: StatusEnvironmentSummary {
            env_hash: base_spec.env_hash.clone(),
            source: cfg.env.source.clone(),
            docker: cfg.run.docker,
            base_snapshot_cached: base_hit.is_some(),
            base_snapshot_tag: base_hit.map(|s| s.tag),
            packages: cfg.env.packages.clone(),
            mise_files,
        },
        deps: StatusDepsSummary {
            status: deps_status,
            source: deps_source,
            lock_hash,
            lockfiles,
            command: deps_cmd,
            auto_update: cfg.deps.auto_update,
            matched_snapshot_tag: matched_tag,
        },
        sandbox,
        drift: StatusDriftSummary {
            env_drifted,
            lock_drifted,
            docker_drifted,
        },
    })
}

pub async fn run_status_with_config(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    args: &StatusArgs,
) -> Result<String, OffrigError> {
    let envelope = execute_status_envelope(provider, cfg, layout, args.rig.as_deref()).await?;

    if args.json {
        return Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(&envelope)
                .map_err(|e| OffrigError::ReportFile(e.to_string()))?
        ));
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Rig:         {} ({})\n",
        envelope.rig,
        envelope.arch.as_str()
    ));
    out.push_str(&format!(
        "Worktree:    {} (repo: {})\n",
        envelope.worktree.root, envelope.worktree.repo_id
    ));
    let mut layer_paths = Vec::new();
    if let Some(ref p) = envelope.config_layers.user_global {
        layer_paths.push(p.display().to_string());
    }
    if let Some(ref p) = envelope.config_layers.repo {
        layer_paths.push(p.display().to_string());
    }
    if let Some(ref p) = envelope.config_layers.local_override {
        layer_paths.push(p.display().to_string());
    }
    out.push_str(&format!(
        "Config:      {}\n",
        if layer_paths.is_empty() {
            "(defaults only)".to_string()
        } else {
            layer_paths.join(", ")
        }
    ));
    out.push_str(&format!(
        "Environment: {} ({})\n",
        short_hash(&envelope.environment.env_hash),
        if envelope.environment.base_snapshot_cached {
            "base cached"
        } else {
            "base miss"
        }
    ));
    out.push_str(&format!(
        "Deps:        {}{}\n",
        envelope.deps.status,
        envelope
            .deps
            .lock_hash
            .as_deref()
            .map(|h| format!(" ({})", short_hash(h)))
            .unwrap_or_default()
    ));
    match &envelope.sandbox {
        Some(sb) => {
            out.push_str(&format!(
                "Sandbox:     {} [{}]\n",
                sb.name,
                sb.state.as_str()
            ));
            if envelope.drift.env_drifted
                || envelope.drift.lock_drifted
                || envelope.drift.docker_drifted
            {
                let mut flags = Vec::new();
                if envelope.drift.env_drifted {
                    flags.push("env");
                }
                if envelope.drift.lock_drifted {
                    flags.push("lockfile");
                }
                if envelope.drift.docker_drifted {
                    flags.push("docker");
                }
                out.push_str(&format!("Drift:       {}\n", flags.join(", ")));
            }
        }
        None => out.push_str("Sandbox:     none\n"),
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `offrig snap`
// ---------------------------------------------------------------------------

pub async fn run_snap(
    provider: &dyn Provider,
    cmd: &SnapCommand,
    cwd: &Path,
) -> Result<String, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    run_snap_with_config(provider, &cfg, &layout, cmd).await
}

pub async fn run_snap_with_config(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cmd: &SnapCommand,
) -> Result<String, OffrigError> {
    let wants_json = matches!(
        cmd,
        SnapCommand::Ls { json: true, .. }
            | SnapCommand::Inspect { json: true, .. }
            | SnapCommand::Prune { json: true, .. }
    );
    let mut sink = StderrProgressSink::new(wants_json);
    run_snap_with_progress(
        provider,
        cfg,
        layout,
        cmd,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
}

pub async fn execute_snap_list_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    kind: Option<SnapKindArg>,
    all: bool,
    cli_rig: Option<&str>,
) -> Result<SnapListEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let filter_kind = kind.map(|k| match k {
        SnapKindArg::Base => SnapshotKind::Base,
        SnapKindArg::Deps => SnapshotKind::Deps,
        SnapKindArg::Saved => SnapshotKind::Saved,
    });
    let mut snaps = provider
        .list_snapshots(&SnapshotFilter {
            kind: filter_kind,
            include_intermediate: false,
            ..Default::default()
        })
        .await?;
    if !all {
        snaps.retain(|s| match s.kind {
            SnapshotKind::Base => true,
            SnapshotKind::Deps | SnapshotKind::Saved => s
                .repo
                .as_deref()
                .is_none_or(|r| crate::provider::repo_id_matches(r, &layout.repo_id)),
            SnapshotKind::BaseIntermediate => false,
        });
    }
    snaps.sort_by(|a, b| {
        crate::snapshot::compare_created_at_desc(a.created_at.as_deref(), b.created_at.as_deref())
            .then_with(|| a.tag.cmp(&b.tag))
    });
    Ok(SnapListEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        snapshots: snaps,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_build_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: SnapBuildTarget,
    force: bool,
    no_cache: bool,
    cli_rig: Option<&str>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapBuildEnvelope, OffrigError> {
    let resolver = LocalSecretResolver::new();
    execute_snap_build_envelope_with_resolver(
        provider, cfg, layout, target, force, no_cache, cli_rig, &resolver, false, timing, sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_build_envelope_with_resolver(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: SnapBuildTarget,
    force: bool,
    no_cache: bool,
    cli_rig: Option<&str>,
    resolver: &dyn SecretResolver,
    non_interactive_git: bool,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapBuildEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.validate_run_activation_with_cli(&rig, cli_rig)?;
    let mut tee = WarningTeeSink::new(sink);

    let caps = provider.probe().await?;
    let store = SnapshotStore::with_timing(provider, timing);
    if !caps.supports_shared_snapshots && target == SnapBuildTarget::Deps {
        return Err(OffrigError::Provider(ProviderError::Unsupported {
            provider: caps.runtime_kind.as_str(),
            operation: "shared Deps Snapshots (dependencies are applied per-Sandbox on first Run)"
                .into(),
        }));
    }
    let base_force = force && matches!(target, SnapBuildTarget::Base | SnapBuildTarget::All);
    let base_spec = plan_base_snapshot(&layout.root, cfg, caps.arch, base_force, no_cache)?;
    let deps_plan = if caps.supports_shared_snapshots
        && matches!(target, SnapBuildTarget::Deps | SnapBuildTarget::All)
    {
        let plan = resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_spec.env_hash)?;
        for w in plan.warnings() {
            tee.warning(w.to_string()).await?;
        }
        if target == SnapBuildTarget::Deps && matches!(plan, DepsPlan::Disabled | DepsPlan::None) {
            return Err(OffrigError::Config(
                "cannot build Deps Snapshot: `[deps]` is disabled or no lockfiles were detected"
                    .to_string(),
            ));
        }
        Some(plan)
    } else {
        None
    };

    let base_ref = store
        .ensure_base_with_progress(&base_spec, &mut tee)
        .await?;

    let base_snapshot = matches!(target, SnapBuildTarget::Base | SnapBuildTarget::All)
        .then(|| BuiltSnapshotSummary::from_ref(&base_ref, !caps.supports_shared_snapshots));

    if !caps.supports_shared_snapshots && target == SnapBuildTarget::All {
        tee.warning(format!(
            "skipping shared Deps Snapshot (Provider `{}` applies `[deps]` per-Sandbox on first Run)",
            caps.runtime_kind.as_str()
        ))
        .await?;
    }

    let mut deps_snapshot = None;
    if let Some(deps_plan) = deps_plan {
        match &deps_plan {
            DepsPlan::Active { lock_hash, .. } => {
                let existing = if force {
                    None
                } else {
                    match store
                        .lookup_deps_for_resources(
                            caps.arch,
                            &base_ref.env_hash,
                            &layout.repo_id,
                            lock_hash,
                            Some(cfg.resources.to_resource_spec()),
                        )
                        .await?
                    {
                        DepsSnapshotLookup::Exact(s) => Some(snapshot_info_to_ref(&s, caps.arch)),
                        _ => None,
                    }
                };
                let deps_ref = match existing {
                    Some(hit) => hit,
                    None => {
                        ensure_deps_snapshot_safe_for_provider(provider, cfg, None, false)?;
                        let (resolved_secrets, git_provider) =
                            resolve_local_deps_auth_with_resolver(
                                cfg,
                                non_interactive_git,
                                resolver,
                            )
                            .await?;
                        store
                            .build_deps_snapshot_with_progress(
                                layout,
                                cfg,
                                &base_ref,
                                &deps_plan,
                                None,
                                Some(&resolved_secrets),
                                git_provider,
                                false,
                                &mut tee,
                            )
                            .await?
                    }
                };
                deps_snapshot = Some(BuiltSnapshotSummary::from_ref(&deps_ref, false));
            }
            DepsPlan::Disabled | DepsPlan::None => {
                tee.warning(
                    "skipping Deps Snapshot (no lockfiles detected or `[deps]` disabled)"
                        .to_string(),
                )
                .await?;
            }
        }
    }

    let target_str = match target {
        SnapBuildTarget::Base => "base",
        SnapBuildTarget::Deps => "deps",
        SnapBuildTarget::All => "all",
    };

    Ok(SnapBuildEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        target: target_str.to_string(),
        base_snapshot,
        deps_snapshot,
        warnings: tee.warnings,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_save_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    name: &str,
    force: bool,
    allow_secrets: bool,
    cli_rig: Option<&str>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapSaveEnvelope, OffrigError> {
    let resolver = LocalSecretResolver::new();
    execute_snap_save_envelope_with_resolver(
        provider,
        cfg,
        layout,
        name,
        force,
        allow_secrets,
        cli_rig,
        &resolver,
        timing,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_save_envelope_with_resolver(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    name: &str,
    force: bool,
    allow_secrets: bool,
    cli_rig: Option<&str>,
    resolver: &dyn SecretResolver,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapSaveEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let mut tee = WarningTeeSink::new(sink);

    validate_saved_snapshot_name(name)?;
    provider.validate_saved_snapshot_name(name)?;
    ensure_saved_snapshot_allowed_for_provider(provider, allow_secrets)?;
    let existing = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await?;
    if !force && existing.iter().any(|s| s.name.as_deref() == Some(name)) {
        return Err(OffrigError::Cli(format!(
            "Saved Snapshot `{name}` already exists (pass `--force` to overwrite)"
        )));
    }

    let sb = find_current_worktree_sandbox(provider, layout).await?;
    let woke_for_scan = scan_sandbox_before_save_with_progress_and_resolver(
        provider,
        &sb,
        cfg,
        allow_secrets,
        resolver,
        timing,
        &mut tee,
    )
    .await?;

    let capture_res = async {
        let caps = provider.probe().await?;
        let arch = sb.arch.unwrap_or(caps.arch);
        let meta = SnapshotMeta {
            kind: SnapshotKind::Saved,
            name: Some(name.to_string()),
            env_hash: sb.env_hash.clone(),
            repo: sb.repo_id.clone().or_else(|| Some(layout.repo_id.clone())),
            lock_hash: sb.effective_lock_hash().map(str::to_owned),
            arch,
            source_sandbox: Some(sb.name.clone()),
        };
        run_phase_with_heartbeat(
            &mut tee,
            ProgressPhase::CaptureSavedSnapshot,
            Some(name.to_string()),
            Duration::ZERO,
            timing.heartbeat,
            async {
                provider
                    .capture_snapshot(&sb.id, &meta)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await
    }
    .await;

    if woke_for_scan {
        let _ = provider.stop_sandbox(&sb.id).await;
    }

    let captured = capture_res?;
    Ok(SnapSaveEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        name: name.to_string(),
        snapshot: BuiltSnapshotSummary::from_ref(&captured, false),
        allow_secrets,
        warnings: tee.warnings,
    })
}

pub async fn execute_snap_inspect_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    target: &str,
    cli_rig: Option<&str>,
) -> Result<SnapInspectEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let snaps = provider
        .list_snapshots(&SnapshotFilter {
            include_intermediate: false,
            ..Default::default()
        })
        .await?;
    let found = resolve_snapshot_target(&snaps, target)?;
    Ok(SnapInspectEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        snapshot: found,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_rollback_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    name: &str,
    cli_rig: Option<&str>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapRollbackEnvelope, OffrigError> {
    execute_snap_rollback_envelope_with_invalidation(
        provider,
        cfg,
        layout,
        name,
        cli_rig,
        DaemonInvalidation::DefaultEnv,
        timing,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_snap_rollback_envelope_with_invalidation(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    name: &str,
    cli_rig: Option<&str>,
    invalidation: DaemonInvalidation<'_>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SnapRollbackEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let rig_cfg = cfg.validate_run_activation_with_cli(&rig, cli_rig)?;
    let mut tee = WarningTeeSink::new(sink);

    validate_saved_snapshot_name(name)?;
    let snaps = provider
        .list_snapshots(&SnapshotFilter {
            kind: Some(SnapshotKind::Saved),
            ..Default::default()
        })
        .await?;
    let saved = snaps
        .into_iter()
        .find(|s| s.name.as_deref() == Some(name))
        .ok_or_else(|| OffrigError::Provider(ProviderError::SnapshotNotFound(name.to_string())))?;

    let caps = provider.probe().await?;
    let snap_ref = snapshot_info_to_ref(&saved, caps.arch);

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?;
    for old in &existing {
        invalidate_daemon_sandbox(
            invalidation,
            &rig,
            Some(&old.id.0),
            Some(&layout.worktree_hash),
        )
        .await;
    }
    let primary_idx = existing
        .iter()
        .position(|sb| {
            saved
                .source_sandbox
                .as_deref()
                .is_some_and(|src| src == sb.id.0 || src == sb.name)
        })
        .unwrap_or(0);
    let mut primary_id: Option<crate::provider::SandboxId> = None;
    let mut extras = Vec::new();
    for (idx, old) in existing.into_iter().enumerate() {
        if idx == primary_idx {
            primary_id = Some(old.id);
        } else {
            extras.push(old);
        }
    }

    let create_req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: snap_ref,
        worktree_hash: layout.worktree_hash.clone(),
        worktree_path: layout.root.to_string_lossy().into_owned(),
        repo_id: layout.repo_id.clone(),
        repo_slug: layout.repo_slug.clone(),
        lock_hash: saved.lock_hash.clone().unwrap_or_default(),
        resources: cfg.resources.to_resource_spec(),
        docker_mode: cfg.run.docker,
        allow_host_docker: rig_cfg.allow_host_docker,
        quiet_warnings: false,
        runtime_policy: Some(cfg.effective_runtime_policy(&rig_cfg)),
    };
    let created = run_phase_with_heartbeat(
        &mut tee,
        ProgressPhase::CreateSandbox,
        None,
        Duration::ZERO,
        timing.heartbeat,
        async {
            provider
                .rollback_sandbox(primary_id.as_ref(), &saved, &create_req)
                .await
                .map_err(OffrigError::from)
        },
    )
    .await?;
    for extra in extras {
        if let Some(msg) = provider.delete_sandbox_warning(&extra) {
            tee.warning(msg).await?;
        }
        provider.delete_sandbox(&extra.id).await?;
    }
    Ok(SnapRollbackEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        sandbox: created,
        snapshot: saved,
        warnings: tee.warnings,
    })
}

pub async fn execute_snap_prune_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    keep: usize,
    older_than: Option<&str>,
    dry_run: bool,
    cli_rig: Option<&str>,
) -> Result<SnapPruneEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let parsed_age = older_than.map(parse_older_than).transpose()?;
    let caps = provider.probe().await?;
    let current_env_hash = plan_base_snapshot(&layout.root, cfg, caps.arch, false, false)
        .ok()
        .map(|spec| spec.env_hash);

    let snapshots = provider
        .list_snapshots(&SnapshotFilter {
            include_intermediate: true,
            ..Default::default()
        })
        .await?;
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await?;

    let plan = plan_prune(
        &snapshots,
        &sandboxes,
        keep,
        parsed_age,
        current_env_hash.as_deref(),
        OffsetDateTime::now_utc(),
    );

    let mut deleted = Vec::new();
    let mut reclaimed_bytes = 0u64;
    for snap in plan.to_delete {
        if !dry_run {
            provider.delete_snapshot(&snap.id).await?;
        }
        reclaimed_bytes = reclaimed_bytes.saturating_add(snap.size_bytes.unwrap_or(0));
        deleted.push(snap);
    }

    Ok(SnapPruneEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        dry_run,
        keep,
        older_than: older_than.map(str::to_owned),
        deleted,
        kept_count: plan.kept.len(),
        reclaimed_bytes,
    })
}

pub async fn execute_snap_rm_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    target: &str,
    cli_rig: Option<&str>,
) -> Result<SnapRmEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let snaps = provider
        .list_snapshots(&SnapshotFilter {
            include_intermediate: false,
            ..Default::default()
        })
        .await?;
    let found = resolve_snapshot_target(&snaps, target)?;
    ensure_snapshot_not_in_use(provider, &found).await?;
    provider.delete_snapshot(&found.id).await?;
    Ok(SnapRmEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        deleted: found,
    })
}

/// Same as [`run_snap_with_config`], accepting an explicit [`ProgressTiming`] and [`ProgressSink`].
pub async fn run_snap_with_progress(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cmd: &SnapCommand,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<String, OffrigError> {
    match cmd {
        SnapCommand::Ls {
            kind,
            all,
            json,
            rig,
        } => {
            let env =
                execute_snap_list_envelope(provider, cfg, layout, *kind, *all, rig.as_deref())
                    .await?;
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            if env.snapshots.is_empty() {
                return Ok("No Snapshots found.\n".to_string());
            }
            let mut out = format!("{:<8} {:<44} {:<10} {:<14}\n", "KIND", "TAG", "ARCH", "ID");
            for s in env.snapshots {
                out.push_str(&format!(
                    "{:<8} {:<44} {:<10} {:<14}\n",
                    s.kind.as_label(),
                    s.tag,
                    s.arch.map(|a| a.as_str()).unwrap_or("-"),
                    short_id(&s.id.0)
                ));
            }
            Ok(out)
        }

        SnapCommand::Build {
            target,
            force,
            no_cache,
            rig,
        } => {
            let env = execute_snap_build_envelope(
                provider,
                cfg,
                layout,
                *target,
                *force,
                *no_cache,
                rig.as_deref(),
                timing,
                sink,
            )
            .await?;
            let mut out = String::new();
            if let Some(ref base) = env.base_snapshot {
                if base.virtual_only {
                    out.push_str(&format!(
                        "Base Snapshot: {} ({}) [virtual; applied per-Sandbox on creation]\n",
                        base.tag,
                        short_id(&base.id)
                    ));
                } else {
                    out.push_str(&format!(
                        "Base Snapshot: {} ({})\n",
                        base.tag,
                        short_id(&base.id)
                    ));
                }
            }
            if let Some(ref deps) = env.deps_snapshot {
                out.push_str(&format!(
                    "Deps Snapshot: {} ({})\n",
                    deps.tag,
                    short_id(&deps.id)
                ));
            }
            Ok(out)
        }

        SnapCommand::Save {
            name,
            force,
            allow_secrets,
            rig,
        } => {
            let env = execute_snap_save_envelope(
                provider,
                cfg,
                layout,
                name,
                *force,
                *allow_secrets,
                rig.as_deref(),
                timing,
                sink,
            )
            .await?;
            Ok(format!(
                "Saved Snapshot `{}` ({})\n",
                env.snapshot.tag,
                short_id(&env.snapshot.id)
            ))
        }

        SnapCommand::Inspect { target, json, rig } => {
            let env = execute_snap_inspect_envelope(provider, cfg, target, rig.as_deref()).await?;
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            let found = env.snapshot;
            let mut out = String::new();
            out.push_str(&format!("ID:          {}\n", found.id.0));
            out.push_str(&format!("Tag:         {}\n", found.tag));
            out.push_str(&format!("Kind:        {}\n", found.kind.as_label()));
            if let Some(ref name) = found.name {
                out.push_str(&format!("Name:        {name}\n"));
            }
            if let Some(ref repo) = found.repo {
                out.push_str(&format!("Repo:        {repo}\n"));
            }
            if !found.env_hash.is_empty() {
                out.push_str(&format!("Env hash:    {}\n", found.env_hash));
            }
            if let Some(ref lh) = found.lock_hash {
                out.push_str(&format!("Lock hash:   {lh}\n"));
            }
            if let Some(arch) = found.arch {
                out.push_str(&format!("Arch:        {}\n", arch.as_str()));
            }
            if let Some(ref created) = found.created_at {
                out.push_str(&format!("Created at:  {created}\n"));
            }
            if let Some(ref src) = found.source_sandbox {
                out.push_str(&format!("Source:      {src}\n"));
            }
            Ok(out)
        }

        SnapCommand::Rollback { name, rig } => {
            let env = execute_snap_rollback_envelope(
                provider,
                cfg,
                layout,
                name,
                rig.as_deref(),
                timing,
                sink,
            )
            .await?;
            Ok(format!(
                "Rolled back Sandbox `{}` to Saved Snapshot `{}`\n",
                env.sandbox.name, env.snapshot.tag
            ))
        }

        SnapCommand::Prune {
            keep,
            older_than,
            dry_run,
            json,
            rig,
        } => {
            let env = execute_snap_prune_envelope(
                provider,
                cfg,
                layout,
                *keep,
                older_than.as_deref(),
                *dry_run,
                rig.as_deref(),
            )
            .await?;
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            if env.deleted.is_empty() {
                return Ok("Nothing to prune.\n".to_string());
            }
            let verb = if env.dry_run { "Would prune" } else { "Pruned" };
            let mut out = format!("{verb} {} Snapshot(s):\n", env.deleted.len());
            for s in &env.deleted {
                out.push_str(&format!("  {} ({})\n", s.tag, short_id(&s.id.0)));
            }
            Ok(out)
        }

        SnapCommand::Rm { target, rig } => {
            let env = execute_snap_rm_envelope(provider, cfg, target, rig.as_deref()).await?;
            Ok(format!(
                "Deleted Snapshot `{}` ({})\n",
                env.deleted.tag,
                short_id(&env.deleted.id.0)
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// `offrig sandbox`
// ---------------------------------------------------------------------------

pub async fn run_sandbox(
    provider: &dyn Provider,
    cmd: &SandboxCommand,
    cwd: &Path,
) -> Result<String, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    run_sandbox_with_config(provider, &cfg, &layout, cmd).await
}

pub async fn run_sandbox_with_config(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cmd: &SandboxCommand,
) -> Result<String, OffrigError> {
    let wants_json = matches!(
        cmd,
        SandboxCommand::Ls { json: true, .. }
            | SandboxCommand::Status { json: true, .. }
            | SandboxCommand::Forward { json: true, .. }
    );
    let mut sink = StderrProgressSink::new(wants_json);
    run_sandbox_with_progress(
        provider,
        cfg,
        layout,
        cmd,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
}

pub async fn execute_sandbox_list_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    all: bool,
    cli_rig: Option<&str>,
) -> Result<SandboxListEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter {
            kind: None,
            worktree_hash: None,
            repo_id: (!all).then(|| layout.repo_id.clone()),
            include_ephemeral: all,
        })
        .await?;
    Ok(SandboxListEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        sandboxes,
    })
}

pub async fn execute_sandbox_status_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    cli_rig: Option<&str>,
) -> Result<SandboxStatusEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let sb = resolve_sandbox_target(provider, layout, target).await?;
    let (env_drifted, lock_drifted, docker_drifted) = if !sb.worktree_hash.is_empty()
        && hash_prefix_matches(&sb.worktree_hash, &layout.worktree_hash)
    {
        let caps = provider.probe().await?;
        let base_spec = plan_base_snapshot(&layout.root, cfg, caps.arch, false, false)?;
        let deps_plan = resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_spec.env_hash)?;
        let ed = !sb.env_hash.is_empty() && !hash_prefix_matches(&sb.env_hash, &base_spec.env_hash);
        let ld = deps_plan.lock_hash().is_some_and(|h| {
            !sb.effective_lock_hash()
                .is_some_and(|applied| hash_prefix_matches(applied, h))
        });
        let dd = sb.docker_mode != cfg.run.docker;
        (Some(ed), Some(ld), Some(dd))
    } else {
        (None, None, None)
    };
    let effective_lock_hash = sb.effective_lock_hash().map(str::to_owned);
    Ok(SandboxStatusEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        sandbox: sb,
        effective_lock_hash,
        env_drifted,
        lock_drifted,
        docker_drifted,
    })
}

pub async fn execute_sandbox_stop_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    all: bool,
    cli_rig: Option<&str>,
) -> Result<SandboxStopEnvelope, OffrigError> {
    execute_sandbox_stop_envelope_with_invalidation(
        provider,
        cfg,
        layout,
        target,
        all,
        cli_rig,
        DaemonInvalidation::DefaultEnv,
    )
    .await
}

pub async fn execute_sandbox_stop_envelope_with_invalidation(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    all: bool,
    cli_rig: Option<&str>,
    invalidation: DaemonInvalidation<'_>,
) -> Result<SandboxStopEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    if all {
        let sandboxes = provider
            .list_sandboxes(&SandboxFilter {
                kind: Some(SandboxKind::Sandbox),
                ..Default::default()
            })
            .await?;
        let mut stopped = Vec::with_capacity(sandboxes.len());
        for sb in sandboxes {
            invalidate_daemon_sandbox(invalidation, &rig, Some(&sb.id.0), None).await;
            provider.stop_sandbox(&sb.id).await?;
            stopped.push(sb);
        }
        return Ok(SandboxStopEnvelope {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            rig,
            stopped,
        });
    }
    let sb = resolve_sandbox_target(provider, layout, target).await?;
    invalidate_daemon_sandbox(invalidation, &rig, Some(&sb.id.0), None).await;
    provider.stop_sandbox(&sb.id).await?;
    Ok(SandboxStopEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        stopped: vec![sb],
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_sandbox_rm_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    all: bool,
    cli_rig: Option<&str>,
    sink: &mut dyn ProgressSink,
) -> Result<SandboxRmEnvelope, OffrigError> {
    execute_sandbox_rm_envelope_with_invalidation(
        provider,
        cfg,
        layout,
        target,
        all,
        cli_rig,
        DaemonInvalidation::DefaultEnv,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_sandbox_rm_envelope_with_invalidation(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    all: bool,
    cli_rig: Option<&str>,
    invalidation: DaemonInvalidation<'_>,
    sink: &mut dyn ProgressSink,
) -> Result<SandboxRmEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    let mut tee = WarningTeeSink::new(sink);
    if all {
        let sandboxes = provider
            .list_sandboxes(&SandboxFilter {
                kind: Some(SandboxKind::Sandbox),
                ..Default::default()
            })
            .await?;
        let mut removed = Vec::with_capacity(sandboxes.len());
        for sb in sandboxes {
            if let Some(msg) = provider.delete_sandbox_warning(&sb) {
                tee.warning(msg).await?;
            }
            invalidate_daemon_sandbox(invalidation, &rig, Some(&sb.id.0), None).await;
            provider.delete_sandbox(&sb.id).await?;
            removed.push(sb);
        }
        return Ok(SandboxRmEnvelope {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            rig,
            removed,
            warnings: tee.warnings,
        });
    }
    let sb = resolve_sandbox_target(provider, layout, target).await?;
    if let Some(msg) = provider.delete_sandbox_warning(&sb) {
        tee.warning(msg).await?;
    }
    invalidate_daemon_sandbox(invalidation, &rig, Some(&sb.id.0), None).await;
    provider.delete_sandbox(&sb.id).await?;
    Ok(SandboxRmEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        removed: vec![sb],
        warnings: tee.warnings,
    })
}

pub async fn execute_sandbox_reset_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cli_rig: Option<&str>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SandboxResetEnvelope, OffrigError> {
    let resolver = LocalSecretResolver::new();
    execute_sandbox_reset_envelope_with_options(
        provider,
        cfg,
        layout,
        cli_rig,
        &resolver,
        false,
        DaemonInvalidation::DefaultEnv,
        timing,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_sandbox_reset_envelope_with_options(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cli_rig: Option<&str>,
    resolver: &dyn SecretResolver,
    non_interactive_git: bool,
    invalidation: DaemonInvalidation<'_>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<SandboxResetEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let rig_cfg = cfg.validate_run_activation_with_cli(&rig, cli_rig)?;
    let mut tee = WarningTeeSink::new(sink);

    let caps = provider.probe().await?;
    let store = SnapshotStore::with_timing(provider, timing);
    let base_spec = plan_base_snapshot(&layout.root, cfg, caps.arch, false, false)?;
    let base_ref = store
        .ensure_base_with_progress(&base_spec, &mut tee)
        .await?;
    let deps_plan = resolve_deps_plan(&layout.root, &cfg.deps, caps.arch, &base_ref.env_hash)?;
    for w in deps_plan.warnings() {
        tee.warning(w.to_string()).await?;
    }

    let (deps_secrets, deps_git_provider) =
        if matches!(deps_plan, DepsPlan::Active { .. }) && !provider.snapshots_capture_memory() {
            resolve_local_deps_auth_with_resolver(cfg, non_interactive_git, resolver).await?
        } else {
            (Vec::new(), None)
        };

    // Build/ensure target Snapshots BEFORE deleting the old persistent Sandbox.
    let parent = store
        .resolve_parent_for_new_sandbox_with_progress(
            layout,
            cfg,
            &base_ref,
            &deps_plan,
            None,
            Some(&deps_secrets),
            deps_git_provider.clone(),
            false,
            &mut tee,
        )
        .await?;

    let existing = provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?;
    for old in existing {
        if let Some(msg) = provider.delete_sandbox_warning(&old) {
            tee.warning(msg).await?;
        }
        invalidate_daemon_sandbox(
            invalidation,
            &rig,
            Some(&old.id.0),
            Some(&layout.worktree_hash),
        )
        .await;
        provider.delete_sandbox(&old.id).await?;
    }

    let parent_tag = parent.snapshot.tag.clone();
    let create_req = CreateSandboxReq {
        kind: SandboxKind::Sandbox,
        snapshot: parent.snapshot,
        worktree_hash: layout.worktree_hash.clone(),
        worktree_path: layout.root.to_string_lossy().into_owned(),
        repo_id: layout.repo_id.clone(),
        repo_slug: layout.repo_slug.clone(),
        lock_hash: parent.initial_lock_hash,
        resources: cfg.resources.to_resource_spec(),
        docker_mode: cfg.run.docker,
        allow_host_docker: rig_cfg.allow_host_docker,
        quiet_warnings: false,
        runtime_policy: Some(cfg.effective_runtime_policy(&rig_cfg)),
    };
    let created = run_phase_with_heartbeat(
        &mut tee,
        ProgressPhase::CreateSandbox,
        None,
        Duration::ZERO,
        timing.heartbeat,
        async {
            let created = provider.create_sandbox(&create_req).await?;
            provider.start_sandbox(&created.id).await?;
            Ok(created)
        },
    )
    .await?;

    if parent.needs_incremental_deps
        && let DepsPlan::Active {
            command, lock_hash, ..
        } = &deps_plan
    {
        apply_incremental_deps_on_sandbox_with_progress(
            provider,
            &created.id,
            &created.name,
            layout,
            cfg,
            command,
            lock_hash,
            Some(&deps_secrets),
            deps_git_provider,
            timing,
            &mut tee,
        )
        .await?;
    }

    Ok(SandboxResetEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        sandbox: created,
        parent_snapshot_tag: parent_tag,
        warnings: tee.warnings,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_sandbox_resize_envelope(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    cpu: Option<u32>,
    memory_mib: Option<u64>,
    disk_mib: Option<u64>,
    cli_rig: Option<&str>,
) -> Result<SandboxResizeEnvelope, OffrigError> {
    execute_sandbox_resize_envelope_with_invalidation(
        provider,
        cfg,
        layout,
        target,
        cpu,
        memory_mib,
        disk_mib,
        cli_rig,
        DaemonInvalidation::DefaultEnv,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_sandbox_resize_envelope_with_invalidation(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    target: Option<&str>,
    cpu: Option<u32>,
    memory_mib: Option<u64>,
    disk_mib: Option<u64>,
    cli_rig: Option<&str>,
    invalidation: DaemonInvalidation<'_>,
) -> Result<SandboxResizeEnvelope, OffrigError> {
    let rig = cfg.effective_rig(cli_rig);
    let _rig_cfg = cfg.resolve_active_rig(&rig)?;
    if cpu.is_none() && memory_mib.is_none() && disk_mib.is_none() {
        return Err(OffrigError::Cli(
            "specify at least one of `--cpu`, `--memory`, or `--disk`".to_string(),
        ));
    }
    let sb = resolve_sandbox_target(provider, layout, target).await?;
    let updated = provider
        .resize_sandbox(
            &sb.id,
            &ResourceSpec {
                cpu,
                memory_mib,
                disk_mib,
            },
        )
        .await?;
    invalidate_daemon_sandbox(invalidation, &rig, Some(&sb.id.0), None).await;
    Ok(SandboxResizeEnvelope {
        schema_version: TELEMETRY_SCHEMA_VERSION,
        rig,
        sandbox: updated,
    })
}

/// Same as [`run_sandbox_with_config`], accepting an explicit [`ProgressTiming`] and [`ProgressSink`].
pub async fn run_sandbox_with_progress(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    layout: &WorktreeLayout,
    cmd: &SandboxCommand,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<String, OffrigError> {
    match cmd {
        SandboxCommand::Ls { all, json, rig } => {
            let env =
                execute_sandbox_list_envelope(provider, cfg, layout, *all, rig.as_deref()).await?;
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            if env.sandboxes.is_empty() {
                return Ok(empty_sandbox_ls_message(*all).to_string());
            }
            let mut out = format!(
                "{:<32} {:<10} {:<10} {:<14}\n",
                "NAME", "STATE", "KIND", "WORKTREE"
            );
            for sb in env.sandboxes {
                out.push_str(&format!(
                    "{:<32} {:<10} {:<10} {}\n",
                    sb.name,
                    sb.state.as_str(),
                    sb.kind.as_label(),
                    sb.worktree_path.as_deref().unwrap_or("-")
                ));
            }
            Ok(out)
        }

        SandboxCommand::Status { target, json, rig } => {
            let env = execute_sandbox_status_envelope(
                provider,
                cfg,
                layout,
                target.as_deref(),
                rig.as_deref(),
            )
            .await?;
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            let sb = env.sandbox;
            let mut out = String::new();
            out.push_str(&format!("Name:        {}\n", sb.name));
            out.push_str(&format!("ID:          {}\n", sb.id.0));
            out.push_str(&format!("State:       {}\n", sb.state.as_str()));
            if let Some(ref img) = sb.image {
                out.push_str(&format!("Image:       {img}\n"));
            }
            if let Some(ref wt) = sb.worktree_path {
                out.push_str(&format!("Worktree:    {wt}\n"));
            }
            if !sb.env_hash.is_empty() {
                out.push_str(&format!("Env hash:    {}\n", sb.env_hash));
            }
            if let Some(ref lh) = env.effective_lock_hash {
                out.push_str(&format!("Lock hash:   {lh}\n"));
            }
            if sb.resources.cpu.is_some()
                || sb.resources.memory_mib.is_some()
                || sb.resources.disk_mib.is_some()
            {
                let mut res_line = format!(
                    "Resources:   cpu={} memory_mib={}",
                    sb.resources
                        .cpu
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sb.resources
                        .memory_mib
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "-".to_string())
                );
                if let Some(disk) = sb.resources.disk_mib {
                    res_line.push_str(&format!(" disk_mib={disk}"));
                }
                res_line.push('\n');
                out.push_str(&res_line);
            }
            if let Some(warn) = sb
                .labels
                .get(crate::provider::LBL_LAST_STOP_WARNING)
                .filter(|w| !w.trim().is_empty())
            {
                out.push_str(&format!("Warning:     {warn}\n"));
            }
            Ok(out)
        }

        SandboxCommand::Stop { target, all, rig } => {
            let env = execute_sandbox_stop_envelope(
                provider,
                cfg,
                layout,
                target.as_deref(),
                *all,
                rig.as_deref(),
            )
            .await?;
            if *all {
                return Ok(format!("Stopped {} Sandbox(es).\n", env.stopped.len()));
            }
            Ok(format!("Stopped Sandbox `{}`\n", env.stopped[0].name))
        }

        SandboxCommand::Rm { target, all, rig } => {
            let env = execute_sandbox_rm_envelope(
                provider,
                cfg,
                layout,
                target.as_deref(),
                *all,
                rig.as_deref(),
                sink,
            )
            .await?;
            if *all {
                return Ok(format!("Removed {} Sandbox(es).\n", env.removed.len()));
            }
            Ok(format!("Removed Sandbox `{}`\n", env.removed[0].name))
        }

        SandboxCommand::Reset { rig } => {
            let env =
                execute_sandbox_reset_envelope(provider, cfg, layout, rig.as_deref(), timing, sink)
                    .await?;
            Ok(format!(
                "Reset Sandbox `{}` from `{}`\n",
                env.sandbox.name, env.parent_snapshot_tag
            ))
        }

        SandboxCommand::Resize {
            target,
            cpu,
            memory,
            disk,
            rig,
        } => {
            let env = execute_sandbox_resize_envelope(
                provider,
                cfg,
                layout,
                target.as_deref(),
                *cpu,
                *memory,
                *disk,
                rig.as_deref(),
            )
            .await?;
            let updated = env.sandbox;
            Ok(format!(
                "Resized Sandbox `{}` (cpu={}, memory_mib={})\n",
                updated.name,
                updated
                    .resources
                    .cpu
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                updated
                    .resources
                    .memory_mib
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ))
        }

        SandboxCommand::Forward {
            port,
            reverse_port,
            no_ports,
            json,
            rig,
            ..
        } => {
            let cli_rig = rig.as_deref();
            let effective_rig = cfg.effective_rig(cli_rig);
            let _rig_cfg = cfg.resolve_active_rig(&effective_rig)?;
            crate::runner::forward_with_provider(
                provider,
                cfg,
                layout,
                &effective_rig,
                cli_rig,
                port,
                reverse_port,
                *no_ports,
                *json,
            )
            .await?;
            Ok(String::new())
        }
    }
}

async fn find_current_worktree_sandbox(
    provider: &dyn Provider,
    layout: &WorktreeLayout,
) -> Result<SandboxInfo, OffrigError> {
    provider
        .list_sandboxes(&SandboxFilter {
            kind: Some(SandboxKind::Sandbox),
            worktree_hash: Some(layout.worktree_hash.clone()),
            repo_id: None,
            include_ephemeral: false,
        })
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            OffrigError::Provider(ProviderError::SandboxNotFound(format!(
                "no persistent Sandbox exists for Worktree `{}`",
                layout.root.display()
            )))
        })
}

async fn resolve_sandbox_target(
    provider: &dyn Provider,
    layout: &WorktreeLayout,
    target: Option<&str>,
) -> Result<SandboxInfo, OffrigError> {
    let Some(raw) = target else {
        return find_current_worktree_sandbox(provider, layout).await;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OffrigError::Cli(
            "Sandbox target must not be empty".to_string(),
        ));
    }

    let sandboxes = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await?;

    if let Some(by_name) = sandboxes.iter().find(|s| s.name == trimmed) {
        return Ok(by_name.clone());
    }
    if let Some(by_id) = sandboxes.iter().find(|s| s.id.0 == trimmed) {
        return Ok(by_id.clone());
    }
    if trimmed.len() >= 4 {
        let matches: Vec<&SandboxInfo> = sandboxes
            .iter()
            .filter(|s| s.id.0.starts_with(trimmed))
            .collect();
        match matches.len() {
            1 => return Ok(matches[0].clone()),
            n if n > 1 => {
                let names: Vec<&str> = matches.iter().map(|s| s.name.as_str()).collect();
                return Err(OffrigError::Cli(format!(
                    "Sandbox target `{trimmed}` is ambiguous ({n} matches: {})",
                    names.join(", ")
                )));
            }
            _ => {}
        }
    }

    Err(OffrigError::Provider(ProviderError::SandboxNotFound(
        trimmed.to_string(),
    )))
}

fn empty_sandbox_ls_message(all: bool) -> &'static str {
    if all {
        "No Sandboxes found.\n"
    } else {
        "No Sandboxes found for this repo. Run `offrig sandbox ls --all` to list all Sandboxes on the Rig.\n"
    }
}

fn short_hash(h: &str) -> &str {
    &h[..h.len().min(12)]
}

fn short_id(id: &str) -> &str {
    let bare = id.strip_prefix("sha256:").unwrap_or(id);
    &bare[..bare.len().min(12)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_ls_empty_repo_hint_suggests_all_flag() {
        let repo_scoped = empty_sandbox_ls_message(false);
        assert!(repo_scoped.contains("offrig sandbox ls --all"));
        assert_eq!(empty_sandbox_ls_message(true), "No Sandboxes found.\n");
    }
}
