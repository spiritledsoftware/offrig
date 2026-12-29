//! Layer-0/1/Saved **Snapshot** planning, zero-config `mise`/lockfile detection,
//! Layer-1 builder orchestration (`SnapshotPrep`), target resolution, and prune planning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use offrig_protocol::{
    ClientHello, OomEvent, PROTOCOL_VERSION, ProtocolLimits, RunEvent, RunStart, SecretMatch,
    SecretScanRequest, WorkerSession,
};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::config::{BaseImageSource, DockerMode, ResolvedConfig, ResolvedDepsConfig};
use crate::error::OffrigError;
use crate::git_cred::{
    DynamicSecretCollector, GitCredentialProvider, LocalGitCredentialProvider,
    RecordingGitCredentialProvider, wrap_git_credential_provider_with_tainter,
};
use crate::progress::{
    NullProgressSink, PhaseSideEvent, ProgressPhase, ProgressSink, ProgressTiming,
    StderrProgressSink, run_phase_with_heartbeat, run_phase_with_heartbeat_and_events,
};
use crate::provider::base_image::{
    CURATED_UBUNTU_2404_DOCKERFILE, compute_base_env_hash, compute_custom_dockerfile_hash,
    compute_env_v2_hash,
};
use crate::provider::{
    BaseSnapshotBuild, BaseSnapshotSpec, CreateSandboxReq, Provider, SandboxFilter, SandboxId,
    SandboxInfo, SandboxKind, SandboxState, SnapshotFilter, SnapshotInfo, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch,
};
use crate::secrets::SecretResolver;
use crate::secrets::{
    LocalSecretResolver, SecretValue, redact_secrets_with_base64, resolve_named_secrets,
};
use crate::sync::{SyncEngine, WorktreeLayout};
use crate::tunnels::{SessionClientInboundHandler, TunnelManager};

const DEPS_HASH_DOMAIN_PREFIX: &[u8] = b"offrig-deps-v1\0";
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// All `mise` toolchain files inspected at the **Worktree** root in deterministic order.
pub const MISE_ROOT_FILES: &[&str] = &[
    ".tool-versions",
    ".config/mise.toml",
    ".mise.toml",
    "mise.toml",
];

/// JS/TS lockfiles in strict mutual-exclusion priority order.
const JS_LOCKFILES: &[(&str, &str)] = &[
    ("pnpm-lock.yaml", "CI=1 pnpm install --frozen-lockfile"),
    ("bun.lock", "bun install --frozen-lockfile"),
    ("bun.lockb", "bun install --frozen-lockfile"),
    ("package-lock.json", "npm ci"),
];

/// Non-JS ecosystem lockfiles in canonical polyglot order.
const OTHER_LOCKFILES: &[(&str, &str)] = &[
    ("uv.lock", "uv sync --frozen"),
    ("Cargo.lock", "cargo fetch --locked"),
    ("go.sum", "go mod download"),
];

/// Source of an active `[deps]` plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DepsPlanSource {
    Configured,
    AutoDetected,
}

/// Resolved dependency installation plan for a **Worktree**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepsPlan {
    Disabled,
    None,
    Active {
        lockfiles: Vec<String>,
        command: String,
        lock_hash: String,
        source: DepsPlanSource,
        warnings: Vec<String>,
    },
}

impl DepsPlan {
    pub fn lock_hash(&self) -> Option<&str> {
        match self {
            Self::Active { lock_hash, .. } => Some(lock_hash.as_str()),
            Self::Disabled | Self::None => None,
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            Self::Active { warnings, .. } => warnings,
            Self::Disabled | Self::None => &[],
        }
    }
}

/// Detected root lockfiles + warnings before config overrides are merged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectedRootDeps {
    pub lockfiles: Vec<String>,
    pub command: Option<String>,
    pub warnings: Vec<String>,
}

/// Collect all present `mise` toolchain files at `worktree_root` in canonical order.
pub fn detect_mise_files(worktree_root: &Path) -> Result<Vec<(String, Vec<u8>)>, OffrigError> {
    let mut found = Vec::new();
    for &rel in MISE_ROOT_FILES {
        let full = worktree_root.join(rel);
        if full.is_file() {
            let bytes = fs::read(&full)?;
            found.push((rel.to_string(), bytes));
        }
    }
    Ok(found)
}

/// Scan direct children of `worktree_root` across the 4 ecosystem slots in canonical order.
pub fn detect_root_lockfiles(worktree_root: &Path) -> DetectedRootDeps {
    let mut lockfiles = Vec::new();
    let mut commands = Vec::new();
    let mut warnings = Vec::new();

    // Slot 1: JS/TS (mutually exclusive priority).
    let mut found_js: Vec<(&str, &str)> = Vec::new();
    for &(file, cmd) in JS_LOCKFILES {
        if worktree_root.join(file).is_file() {
            found_js.push((file, cmd));
        }
    }
    if let Some(&(chosen_file, chosen_cmd)) = found_js.first() {
        lockfiles.push(chosen_file.to_string());
        commands.push(chosen_cmd);
        // Count distinct managers (`bun.lock` and `bun.lockb` are both bun).
        let managers: Vec<&str> = found_js
            .iter()
            .map(|(f, _)| js_manager_name(f))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if managers.len() > 1 {
            let names: Vec<&str> = found_js.iter().map(|(f, _)| *f).collect();
            warnings.push(format!(
                "multiple JS lockfiles found at Worktree root ({}); using `{chosen_file}` \
                 (pin `[deps]` in `offrig.toml` to choose explicitly)",
                names.join(", ")
            ));
        }
    }

    // Slots 2–4: Python, Rust, Go.
    for &(file, cmd) in OTHER_LOCKFILES {
        if worktree_root.join(file).is_file() {
            lockfiles.push(file.to_string());
            commands.push(cmd);
        }
    }

    let command = (!commands.is_empty()).then(|| commands.join(" && "));
    DetectedRootDeps {
        lockfiles,
        command,
        warnings,
    }
}

fn js_manager_name(lockfile: &str) -> &'static str {
    match lockfile {
        "pnpm-lock.yaml" => "pnpm",
        "bun.lock" | "bun.lockb" => "bun",
        "package-lock.json" => "npm",
        _ => "js",
    }
}

fn known_lockfile_slot_and_cmd(file: &str) -> Option<(usize, &'static str)> {
    for &(lf, cmd) in JS_LOCKFILES {
        if file == lf {
            return Some((0, cmd));
        }
    }
    for (idx, &(lf, cmd)) in OTHER_LOCKFILES.iter().enumerate() {
        if file == lf {
            return Some((idx + 1, cmd));
        }
    }
    None
}

/// Resolve the final `[deps]` plan combining explicit config and zero-config detection,
/// and compute its deterministic `lock_hash`.
pub fn resolve_deps_plan(
    worktree_root: &Path,
    deps_cfg: &ResolvedDepsConfig,
    arch: TargetArch,
    env_hash: &str,
) -> Result<DepsPlan, OffrigError> {
    if !deps_cfg.enabled {
        return Ok(DepsPlan::Disabled);
    }

    let detected = detect_root_lockfiles(worktree_root);
    let (lockfiles, command, source, warnings) = match (&deps_cfg.lockfiles, &deps_cfg.command) {
        (Some(lfs), Some(cmd)) => (
            lfs.clone(),
            cmd.clone(),
            DepsPlanSource::Configured,
            Vec::new(),
        ),
        (None, Some(cmd)) => {
            if detected.lockfiles.is_empty() {
                return Err(OffrigError::Config(
                    "`[deps].command` is set but no recognized lockfiles exist at the Worktree root; \
                     set `[deps].lockfiles = [...]` explicitly or set `[deps] enabled = false`"
                        .to_string(),
                ));
            }
            (
                detected.lockfiles,
                cmd.clone(),
                DepsPlanSource::Configured,
                detected.warnings,
            )
        }
        (Some(lfs), None) => {
            let inferred_cmd = infer_command_from_configured_lockfiles(lfs)?;
            (
                lfs.clone(),
                inferred_cmd,
                DepsPlanSource::Configured,
                Vec::new(),
            )
        }
        (None, None) => match detected.command {
            Some(cmd) => (
                detected.lockfiles,
                cmd,
                DepsPlanSource::AutoDetected,
                detected.warnings,
            ),
            None => return Ok(DepsPlan::None),
        },
    };

    let lock_hash = compute_lock_hash(worktree_root, arch, env_hash, &command, &lockfiles)?;
    Ok(DepsPlan::Active {
        lockfiles,
        command,
        lock_hash,
        source,
        warnings,
    })
}

fn infer_command_from_configured_lockfiles(lockfiles: &[String]) -> Result<String, OffrigError> {
    let mut slot_cmds: BTreeMap<usize, &'static str> = BTreeMap::new();
    let mut js_managers: BTreeSet<&'static str> = BTreeSet::new();
    for lf in lockfiles {
        let Some((slot, cmd)) = known_lockfile_slot_and_cmd(lf) else {
            return Err(OffrigError::Config(format!(
                "cannot infer `[deps].command` for custom lockfile `{lf}`; \
                 specify `[deps].command` in `offrig.toml`"
            )));
        };
        if slot == 0 {
            js_managers.insert(js_manager_name(lf));
            if js_managers.len() > 1 {
                return Err(OffrigError::Config(
                    "`[deps].lockfiles` lists multiple JS package managers without `[deps].command`; \
                     specify `[deps].command` explicitly"
                        .to_string(),
                ));
            }
        }
        slot_cmds.entry(slot).or_insert(cmd);
    }
    Ok(slot_cmds.into_values().collect::<Vec<_>>().join(" && "))
}

/// Compute `BLAKE3("offrig-deps-v1\0" || arch || env_hash || command || sorted (rel_path, blake3))`,
/// rejecting missing or Worktree-escaping lockfiles.
pub fn compute_lock_hash(
    worktree_root: &Path,
    arch: TargetArch,
    env_hash: &str,
    command: &str,
    lockfiles: &[String],
) -> Result<String, OffrigError> {
    if lockfiles.is_empty() {
        return Err(OffrigError::Config(
            "`deps.lockfiles` matched zero files".to_string(),
        ));
    }
    let canonical_root = fs::canonicalize(worktree_root)?;
    let mut hashed_files: Vec<(String, [u8; 32])> = Vec::with_capacity(lockfiles.len());

    for rel in lockfiles {
        let full = worktree_root.join(rel);
        if !full.is_file() {
            return Err(OffrigError::Config(format!(
                "configured lockfile `{rel}` does not exist in Worktree `{}`",
                worktree_root.display()
            )));
        }
        let canon = fs::canonicalize(&full)?;
        if !canon.starts_with(&canonical_root) {
            return Err(OffrigError::Config(format!(
                "configured lockfile `{rel}` escapes the Worktree root"
            )));
        }
        let bytes = fs::read(&canon)?;
        let digest = *blake3::hash(&bytes).as_bytes();
        hashed_files.push((rel.clone(), digest));
    }
    hashed_files.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    hashed_files.dedup_by(|a, b| a.0 == b.0);

    let mut hasher = blake3::Hasher::new();
    hasher.update(DEPS_HASH_DOMAIN_PREFIX);
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(env_hash.as_bytes());
    hasher.update(b"\0");
    hasher.update(command.as_bytes());
    hasher.update(b"\0");
    for (rel, digest) in hashed_files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&digest);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Plan the Layer-0 **Base Snapshot** spec (`ADR-0010`, `ADR-0012`) for a **Worktree**.
pub fn plan_base_snapshot(
    worktree_root: &Path,
    cfg: &ResolvedConfig,
    arch: TargetArch,
    force_rebuild: bool,
    no_cache: bool,
) -> Result<BaseSnapshotSpec, OffrigError> {
    let mise_files = detect_mise_files(worktree_root)?;
    let packages = cfg.env.packages.clone();
    let setup = cfg.env.setup.clone();
    let docker_mode = cfg.run.docker;
    let resources = cfg.resources.to_resource_spec();

    match &cfg.env.source {
        BaseImageSource::Curated => {
            let base_env_hash = compute_base_env_hash(arch, CURATED_UBUNTU_2404_DOCKERFILE);
            if packages.is_empty()
                && mise_files.is_empty()
                && setup.is_none()
                && docker_mode == DockerMode::Off
            {
                Ok(BaseSnapshotSpec {
                    arch,
                    env_hash: base_env_hash,
                    build: BaseSnapshotBuild::CuratedDefault {
                        dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                    },
                    force_rebuild,
                    no_cache,
                    resources,
                })
            } else {
                let env_hash = compute_env_v2_hash(
                    arch,
                    "curated-derived",
                    &base_env_hash,
                    docker_mode,
                    &packages,
                    &mise_files,
                    setup.as_deref(),
                );
                Ok(BaseSnapshotSpec {
                    arch,
                    env_hash,
                    build: BaseSnapshotBuild::CuratedDerived {
                        base_dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
                        base_env_hash,
                        docker_mode,
                        packages,
                        mise_files,
                        setup,
                    },
                    force_rebuild,
                    no_cache,
                    resources,
                })
            }
        }
        BaseImageSource::Image { image } => {
            let env_hash = compute_env_v2_hash(
                arch,
                "custom-image",
                image,
                docker_mode,
                &packages,
                &mise_files,
                setup.as_deref(),
            );
            Ok(BaseSnapshotSpec {
                arch,
                env_hash,
                build: BaseSnapshotBuild::CustomImage {
                    image: image.clone(),
                    docker_mode,
                    packages,
                    mise_files,
                    setup,
                },
                force_rebuild,
                no_cache,
                resources,
            })
        }
        BaseImageSource::Dockerfile { dockerfile } => {
            let raw_hash = compute_custom_dockerfile_hash(worktree_root, dockerfile, arch)?;
            let env_hash = compute_env_v2_hash(
                arch,
                "custom-dockerfile",
                &raw_hash,
                docker_mode,
                &packages,
                &mise_files,
                setup.as_deref(),
            );
            Ok(BaseSnapshotSpec {
                arch,
                env_hash,
                build: BaseSnapshotBuild::CustomDockerfile {
                    worktree_root: worktree_root.to_path_buf(),
                    dockerfile_rel_path: dockerfile.clone(),
                    raw_hash,
                    docker_mode,
                    packages,
                    mise_files,
                    setup,
                },
                force_rebuild,
                no_cache,
                resources,
            })
        }
    }
}

/// Lookup result when resolving a Layer-1 **Deps Snapshot** for `(arch, env_hash, repo)`.
#[derive(Debug, Clone)]
pub enum DepsSnapshotLookup {
    Exact(SnapshotInfo),
    Closest(SnapshotInfo),
    Missing,
}

/// Resolved parent Snapshot from which a new Layer-2 **Sandbox** should fork.
#[derive(Debug, Clone)]
pub struct NewSandboxParent {
    pub snapshot: SnapshotRef,
    pub initial_lock_hash: String,
    pub needs_incremental_deps: bool,
}

/// Internal `SnapshotStore` facade over `&dyn Provider` handling 3-layer resolution,
/// builder orchestration (`SnapshotPrep`), Saved Snapshot validation, and prune planning.
pub struct SnapshotStore<'a> {
    provider: &'a dyn Provider,
    timing: ProgressTiming,
}

/// Enforce the `ADR-0005` / `ADR-0014` memory+disk **Snapshot** trust boundary before
/// resolving secrets or spawning a Layer-1 **Deps Snapshot** builder VM (`ADR-0024`).
///
/// When `provider.snapshots_capture_memory()` is `true` (e.g. InstaVM), shared **Deps Snapshots**
/// capture full guest RAM alongside disk with no filesystem-only mode, so any secret or git
/// credential ever staged into builder RAM would be baked into the shared **Snapshot**.
pub fn ensure_deps_snapshot_safe_for_provider(
    provider: &dyn Provider,
    cfg: &ResolvedConfig,
    deps_secrets: Option<&[(String, SecretValue)]>,
    has_git_provider: bool,
) -> Result<(), OffrigError> {
    if !provider.snapshots_capture_memory() {
        return Ok(());
    }
    let mut causes = Vec::new();
    if !cfg.run.secrets.is_empty() {
        causes.push(format!("`[run].secrets` ({})", cfg.run.secrets.join(", ")));
    }
    if !cfg.git.credential_hosts.is_empty() {
        causes.push(format!(
            "`[git].credential_hosts` ({})",
            cfg.git.credential_hosts.join(", ")
        ));
    }
    if let Some(resolved) = deps_secrets
        && !resolved.is_empty()
        && cfg.run.secrets.is_empty()
    {
        causes.push(format!("resolved deps secrets ({})", resolved.len()));
    }
    if has_git_provider && cfg.git.credential_hosts.is_empty() {
        causes.push("ephemeral git credential provider".to_string());
    }
    if causes.is_empty() {
        return Ok(());
    }
    Err(OffrigError::Config(format!(
        "refusing to build a shared Layer-1 Deps Snapshot on a Rig whose Provider captures full VM \
         memory + disk snapshots (such as InstaVM; ADR-0005 / ADR-0014) while secrets or git \
         credentials are configured: {}. Secrets staged into builder RAM would be persisted in the \
         shared Snapshot. Build Deps Snapshots secret-free (remove `[run].secrets` / \
         `[git].credential_hosts` for the build or pass per-Run `--secret` at Run time) or target \
         a filesystem-only Snapshot Provider.",
        causes.join("; ")
    )))
}

/// Fail-fast memory+disk **Saved Snapshot** guard (`ADR-0005` / `ADR-0014` / `ADR-0024`):
/// refuses `offrig snap save` (CLI and MCP) unless `--allow-secrets` is explicitly passed on
/// **Providers** where [`Provider::snapshots_capture_memory`] is `true`.
pub fn ensure_saved_snapshot_allowed_for_provider(
    provider: &dyn Provider,
    allow_secrets: bool,
) -> Result<(), OffrigError> {
    if provider.snapshots_capture_memory() && !allow_secrets {
        return Err(OffrigError::Config(
            "Saved Snapshots on this Rig capture full VM memory + disk (including any secrets \
             ever staged into guest RAM; ADR-0005 / ADR-0014). Pass `--allow-secrets` (or \
             `allow_secrets: true` via MCP) to acknowledge memory+disk capture and skip the \
             pre-snapshot secret scan."
                .to_string(),
        ));
    }
    Ok(())
}

/// Resolve CLI-local `[run].secrets` and `LocalGitCredentialProvider` for Deps Snapshot
/// builds or Layer-2 incremental deps updates triggered directly by the CLI (e.g. `snap build`
/// or `sandbox reset`). Never call from the **Local daemon**.
pub async fn resolve_local_deps_auth(
    cfg: &ResolvedConfig,
    quiet: bool,
) -> Result<
    (
        Vec<(String, SecretValue)>,
        Option<Arc<dyn GitCredentialProvider>>,
    ),
    OffrigError,
> {
    let resolver = LocalSecretResolver::new();
    resolve_local_deps_auth_with_resolver(cfg, quiet, &resolver).await
}

/// Injectable variant of [`resolve_local_deps_auth`] accepting an explicit [`SecretResolver`].
pub async fn resolve_local_deps_auth_with_resolver(
    cfg: &ResolvedConfig,
    quiet: bool,
    resolver: &dyn SecretResolver,
) -> Result<
    (
        Vec<(String, SecretValue)>,
        Option<Arc<dyn GitCredentialProvider>>,
    ),
    OffrigError,
> {
    let resolved_secrets = if cfg.run.secrets.is_empty() {
        Vec::new()
    } else {
        resolve_named_secrets(resolver, &cfg.secrets, &cfg.run.secrets).await?
    };
    let git_provider: Option<Arc<dyn GitCredentialProvider>> =
        if cfg.git.credential_hosts.is_empty() {
            None
        } else {
            let non_interactive = quiet || !std::io::IsTerminal::is_terminal(&std::io::stdin());
            Some(Arc::new(LocalGitCredentialProvider::new(
                &cfg.git.credential_hosts,
                non_interactive,
            )))
        };
    Ok((resolved_secrets, git_provider))
}

impl<'a> SnapshotStore<'a> {
    pub fn new(provider: &'a dyn Provider) -> Self {
        Self::with_timing(provider, ProgressTiming::default())
    }

    pub fn with_timing(provider: &'a dyn Provider, timing: ProgressTiming) -> Self {
        Self { provider, timing }
    }

    pub fn timing(&self) -> ProgressTiming {
        self.timing
    }

    pub async fn ensure_base(&self, spec: &BaseSnapshotSpec) -> Result<SnapshotRef, OffrigError> {
        let mut sink = NullProgressSink;
        self.ensure_base_with_progress(spec, &mut sink).await
    }

    /// Resolve a **Base Snapshot**, returning a cached hit silently via `lookup_base_snapshot`
    /// or emitting `BuildBaseSnapshot` phase progress + heartbeats during a cold build.
    pub async fn ensure_base_with_progress(
        &self,
        spec: &BaseSnapshotSpec,
        sink: &mut dyn ProgressSink,
    ) -> Result<SnapshotRef, OffrigError> {
        if let Some(hit) = self.provider.lookup_base_snapshot(spec).await? {
            return Ok(hit);
        }
        let detail = Some(spec.env_hash[..spec.env_hash.len().min(12)].to_string());
        run_phase_with_heartbeat(
            sink,
            ProgressPhase::BuildBaseSnapshot,
            detail,
            Duration::ZERO,
            self.timing.heartbeat,
            async {
                self.provider
                    .ensure_base_snapshot(spec)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await
    }

    /// Look up existing Layer-1 **Deps Snapshots** for `(arch, env_hash, repo_id)` without
    /// resource filtering (used when resources are provider-independent).
    pub async fn lookup_deps(
        &self,
        arch: TargetArch,
        env_hash: &str,
        repo_id: &str,
        target_lock_hash: &str,
    ) -> Result<DepsSnapshotLookup, OffrigError> {
        self.lookup_deps_for_resources(arch, env_hash, repo_id, target_lock_hash, None)
            .await
    }

    /// Look up existing Layer-1 **Deps Snapshots** for `(arch, env_hash, repo_id)` with
    /// optional resource profile filtering (`ADR-0013` for hosted-sandbox **Providers**).
    pub async fn lookup_deps_for_resources(
        &self,
        arch: TargetArch,
        env_hash: &str,
        repo_id: &str,
        target_lock_hash: &str,
        resources: Option<crate::provider::ResourceSpec>,
    ) -> Result<DepsSnapshotLookup, OffrigError> {
        let mut snaps = self
            .provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Deps),
                env_hash: Some(env_hash.to_string()),
                repo: Some(repo_id.to_string()),
                lock_hash: None,
                arch: Some(arch),
                include_intermediate: false,
                resources,
            })
            .await?;

        // Sort newest first (parsed RFC3339 `created_at` desc, tie-break `id` desc).
        snaps.sort_by(|a, b| {
            compare_created_at_desc(a.created_at.as_deref(), b.created_at.as_deref())
                .then_with(|| b.id.0.cmp(&a.id.0))
        });

        if let Some(exact) = snaps.iter().find(|s| {
            s.lock_hash
                .as_deref()
                .is_some_and(|h| crate::provider::hash_prefix_matches(h, target_lock_hash))
        }) {
            return Ok(DepsSnapshotLookup::Exact(exact.clone()));
        }
        if let Some(closest) = snaps.into_iter().next() {
            return Ok(DepsSnapshotLookup::Closest(closest));
        }
        Ok(DepsSnapshotLookup::Missing)
    }

    /// Resolve the parent Layer-1 or Layer-0 Snapshot for creating a brand-new Sandbox
    /// (persistent, `--recreate`, or `--isolated`), auto-building the initial Layer-1
    /// **Deps Snapshot** when `[deps]` is active and none exists yet.
    pub async fn resolve_parent_for_new_sandbox(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        quiet: bool,
    ) -> Result<NewSandboxParent, OffrigError> {
        let (resolved_secrets, git_provider) = if matches!(deps_plan, DepsPlan::Active { .. })
            && !self.provider.snapshots_capture_memory()
        {
            resolve_local_deps_auth(cfg, quiet).await?
        } else {
            (Vec::new(), None)
        };
        self.resolve_parent_for_new_sandbox_full(
            layout,
            cfg,
            base_ref,
            deps_plan,
            None,
            Some(&resolved_secrets),
            git_provider,
            quiet,
        )
        .await
    }

    /// Like [`Self::resolve_parent_for_new_sandbox`], using pre-resolved `deps_env`
    /// evaluated in the CLI process so the **Local daemon** never reads ambient env vars.
    pub async fn resolve_parent_for_new_sandbox_with_env(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        deps_env: Option<&[(String, String)]>,
        quiet: bool,
    ) -> Result<NewSandboxParent, OffrigError> {
        self.resolve_parent_for_new_sandbox_full(
            layout, cfg, base_ref, deps_plan, deps_env, None, None, quiet,
        )
        .await
    }

    /// Full Layer-1 parent resolution carrying CLI-resolved `deps_secrets` and an optional
    /// `GitCredentialProvider` (e.g. CLI-proxied over `daemon.sock` for private deps).
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_parent_for_new_sandbox_full(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        deps_env: Option<&[(String, String)]>,
        deps_secrets: Option<&[(String, SecretValue)]>,
        git_provider: Option<Arc<dyn GitCredentialProvider>>,
        quiet: bool,
    ) -> Result<NewSandboxParent, OffrigError> {
        let mut sink = StderrProgressSink::new(quiet);
        self.resolve_parent_for_new_sandbox_with_progress(
            layout,
            cfg,
            base_ref,
            deps_plan,
            deps_env,
            deps_secrets,
            git_provider,
            quiet,
            &mut sink,
        )
        .await
    }

    /// Full **Deps Snapshot** parent resolution routing closest-Deps warnings, `BuildDepsSnapshot` /
    /// `CaptureDepsSnapshot` phases, secret-scan warnings, and OOM diagnostics through `sink`.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_parent_for_new_sandbox_with_progress(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        deps_env: Option<&[(String, String)]>,
        deps_secrets: Option<&[(String, SecretValue)]>,
        git_provider: Option<Arc<dyn GitCredentialProvider>>,
        quiet_provider_warnings: bool,
        sink: &mut dyn ProgressSink,
    ) -> Result<NewSandboxParent, OffrigError> {
        let DepsPlan::Active { lock_hash, .. } = deps_plan else {
            return Ok(NewSandboxParent {
                snapshot: base_ref.clone(),
                initial_lock_hash: String::new(),
                needs_incremental_deps: false,
            });
        };

        if !self.provider.supports_shared_snapshots() {
            return Ok(NewSandboxParent {
                snapshot: base_ref.clone(),
                initial_lock_hash: String::new(),
                needs_incremental_deps: true,
            });
        }

        match self
            .lookup_deps_for_resources(
                base_ref.arch,
                &base_ref.env_hash,
                &layout.repo_id,
                lock_hash,
                Some(cfg.resources.to_resource_spec()),
            )
            .await?
        {
            DepsSnapshotLookup::Exact(snap) => Ok(NewSandboxParent {
                snapshot: snapshot_info_to_ref(&snap, base_ref.arch),
                initial_lock_hash: lock_hash.clone(),
                needs_incremental_deps: false,
            }),
            DepsSnapshotLookup::Closest(snap) => {
                sink.warning(format!(
                    "forking from closest Deps Snapshot `{}` (incremental dependency update will run in Sandbox)",
                    snap.tag
                ))
                .await?;
                let prev_lock = snap.lock_hash.clone().unwrap_or_default();
                Ok(NewSandboxParent {
                    snapshot: snapshot_info_to_ref(&snap, base_ref.arch),
                    initial_lock_hash: prev_lock,
                    needs_incremental_deps: true,
                })
            }
            DepsSnapshotLookup::Missing => {
                let built = self
                    .build_deps_snapshot_with_progress(
                        layout,
                        cfg,
                        base_ref,
                        deps_plan,
                        deps_env,
                        deps_secrets,
                        git_provider,
                        quiet_provider_warnings,
                        sink,
                    )
                    .await?;
                Ok(NewSandboxParent {
                    snapshot: built,
                    initial_lock_hash: lock_hash.clone(),
                    needs_incremental_deps: false,
                })
            }
        }
    }

    /// Spin up an ephemeral `SandboxKind::Builder`, sync the normal **Worktree**,
    /// execute `[deps].command`, invoke `0x01` `SnapshotPrep` + `SecretScan` (no bypass),
    /// commit the Layer-1 **Deps Snapshot**, and unconditionally delete the builder.
    pub async fn build_deps_snapshot(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        quiet: bool,
    ) -> Result<SnapshotRef, OffrigError> {
        let mut sink = StderrProgressSink::new(quiet);
        ensure_deps_snapshot_safe_for_provider(self.provider, cfg, None, false)?;
        let (resolved_secrets, git_provider) = resolve_local_deps_auth(cfg, quiet).await?;
        self.build_deps_snapshot_with_progress(
            layout,
            cfg,
            base_ref,
            deps_plan,
            None,
            Some(&resolved_secrets),
            git_provider,
            quiet,
            &mut sink,
        )
        .await
    }

    /// Same as [`Self::build_deps_snapshot`], accepting pre-resolved env/secrets/git auth and
    /// emitting `BuildDepsSnapshot` + `CaptureDepsSnapshot` phases, warnings, and OOM diagnostics
    /// through `sink`.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_deps_snapshot_with_progress(
        &self,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        deps_plan: &DepsPlan,
        deps_env: Option<&[(String, String)]>,
        deps_secrets: Option<&[(String, SecretValue)]>,
        git_provider: Option<Arc<dyn GitCredentialProvider>>,
        quiet_provider_warnings: bool,
        sink: &mut dyn ProgressSink,
    ) -> Result<SnapshotRef, OffrigError> {
        let DepsPlan::Active {
            command, lock_hash, ..
        } = deps_plan
        else {
            return Err(OffrigError::Config(
                "cannot build a Deps Snapshot: no `[deps]` command is active for this Worktree"
                    .to_string(),
            ));
        };

        ensure_deps_snapshot_safe_for_provider(
            self.provider,
            cfg,
            deps_secrets,
            git_provider.is_some(),
        )?;

        let builder_id_slot: Arc<StdMutex<Option<SandboxId>>> = Arc::new(StdMutex::new(None));
        let build_result = self
            .execute_builder_pipeline(
                Arc::clone(&builder_id_slot),
                layout,
                cfg,
                base_ref,
                command,
                lock_hash,
                deps_env,
                deps_secrets,
                git_provider,
                quiet_provider_warnings,
                sink,
            )
            .await;

        // Unconditional cleanup with bounded timeout even on error or signal interruption.
        let created_builder_id = builder_id_slot.lock().ok().and_then(|mut g| g.take());
        if let Some(builder_id) = created_builder_id {
            let _ =
                tokio::time::timeout(CLEANUP_TIMEOUT, self.provider.delete_sandbox(&builder_id))
                    .await;
        }

        build_result
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_builder_pipeline(
        &self,
        builder_id_slot: Arc<StdMutex<Option<SandboxId>>>,
        layout: &WorktreeLayout,
        cfg: &ResolvedConfig,
        base_ref: &SnapshotRef,
        command: &str,
        lock_hash: &str,
        deps_env: Option<&[(String, String)]>,
        deps_secrets: Option<&[(String, SecretValue)]>,
        git_provider: Option<Arc<dyn GitCredentialProvider>>,
        quiet_provider_warnings: bool,
        sink: &mut dyn ProgressSink,
    ) -> Result<SnapshotRef, OffrigError> {
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;

        let detail = Some(format!(
            "`{}` ({})",
            layout.repo_id,
            &lock_hash[..lock_hash.len().min(12)]
        ));
        let heartbeat = self.timing.heartbeat;
        let (builder_id_tx, builder_id_rx) = tokio::sync::oneshot::channel::<SandboxId>();

        let work = async {
            let mut builder_id_tx = Some(builder_id_tx);
            let builder_id = run_phase_with_heartbeat_and_events(
                sink,
                ProgressPhase::BuildDepsSnapshot,
                detail,
                Duration::ZERO,
                heartbeat,
                move |side_tx| async move {
                    let builder = self
                        .provider
                        .create_sandbox(&CreateSandboxReq {
                            kind: SandboxKind::Builder,
                            snapshot: base_ref.clone(),
                            worktree_hash: layout.worktree_hash.clone(),
                            worktree_path: layout.root.to_string_lossy().into_owned(),
                            repo_id: layout.repo_id.clone(),
                            repo_slug: layout.repo_slug.clone(),
                            lock_hash: lock_hash.to_string(),
                            resources: cfg.resources.to_resource_spec(),
                            docker_mode: DockerMode::Off,
                            allow_host_docker: false,
                            quiet_warnings: quiet_provider_warnings,
                            runtime_policy: None,
                        })
                        .await?;
                    let builder_id = builder.id.clone();
                    let builder_name = builder.name.clone();
                    if let Ok(mut guard) = builder_id_slot.lock() {
                        *guard = Some(builder_id.clone());
                    }
                    if let Some(tx) = builder_id_tx.take() {
                        let _ = tx.send(builder_id.clone());
                    }

                    self.provider.start_sandbox(&builder_id).await?;
                    let stream = self.provider.open_worker_stream(&builder_id).await?;
                    let limits = ProtocolLimits::from_env()?;
                    let client_hello = ClientHello {
                        protocol_version: PROTOCOL_VERSION,
                        client_version: env!("CARGO_PKG_VERSION").to_string(),
                    };
                    let dyn_secrets = DynamicSecretCollector::new();
                    let session = if let Some(git_prov) = git_provider {
                        let recording_prov = wrap_git_credential_provider_with_tainter(
                            RecordingGitCredentialProvider::new(git_prov, Arc::clone(&dyn_secrets)),
                            self.provider,
                            &builder_id,
                        );
                        let handler = SessionClientInboundHandler::new(
                            format!("builder:{}", builder_id.0),
                            recording_prov,
                            TunnelManager::new(),
                        );
                        WorkerSession::connect_with_handler(stream, client_hello, limits, handler)
                            .await?
                    } else {
                        WorkerSession::connect(stream, client_hello, limits).await?
                    };

                    let sync_engine = SyncEngine::from_sync_config(
                        cfg.sync.remote_only.clone(),
                        cfg.sync.include.clone(),
                    )?;
                    let _ = sync_engine.push(&session, &layout.root).await?;

                    let env = match deps_env {
                        Some(resolved) => resolved.to_vec(),
                        None => cfg.resolve_run_env(&[], |k| std::env::var(k).ok())?,
                    };
                    let secrets_wire: Vec<(String, String)> = deps_secrets
                        .unwrap_or(&[])
                        .iter()
                        .map(|(k, v)| (k.clone(), v.expose().to_string()))
                        .collect();
                    if !secrets_wire.is_empty()
                        && let Some(tainter) = self.provider.secret_session_tainter()
                    {
                        tainter.taint_session(&builder_id).await?;
                    }
                    let git_enabled = !cfg.git.credential_hosts.is_empty();
                    run_deps_command_on_session_with_dynamic_secrets(
                        &session,
                        0,
                        command,
                        env,
                        secrets_wire.clone(),
                        git_enabled,
                        &builder_name,
                        Some(&side_tx),
                        Some(&dyn_secrets),
                    )
                    .await?;

                    // Run SnapshotPrep first (preserving `<runtime_dir>`), then mandatory pre-snapshot SecretScan.
                    let _prep = session
                        .snapshot_prep_with_include(
                            cfg.sync.remote_only.clone(),
                            cfg.sync.include.clone(),
                        )
                        .await?;
                    let scan = session
                        .secret_scan(SecretScanRequest {
                            force_full_scan: false,
                            extra_secrets: secrets_wire,
                        })
                        .await?;
                    if scan.files_skipped_large > 0 {
                        let _ = side_tx.send(PhaseSideEvent::Warning(format!(
                            "pre-snapshot secret scan skipped {} file(s) exceeding max file size \
                             (adjust via `OFFRIG_SECRET_SCAN_MAX_FILE_BYTES`)",
                            scan.files_skipped_large
                        )));
                    }
                    if !scan.matches.is_empty() {
                        let _ = session.close().await;
                        return Err(format_secret_scan_error(&scan.matches, false));
                    }
                    let _ = session.close().await;
                    Ok(builder_id)
                },
            )
            .await?;

            let captured = run_phase_with_heartbeat(
                sink,
                ProgressPhase::CaptureDepsSnapshot,
                None,
                Duration::ZERO,
                heartbeat,
                async {
                    self.provider
                        .capture_snapshot(
                            &builder_id,
                            &SnapshotMeta {
                                kind: SnapshotKind::Deps,
                                name: None,
                                env_hash: base_ref.env_hash.clone(),
                                repo: Some(layout.repo_id.clone()),
                                lock_hash: Some(lock_hash.to_string()),
                                arch: base_ref.arch,
                                source_sandbox: None,
                            },
                        )
                        .await
                        .map_err(OffrigError::from)
                },
            )
            .await?;
            Ok(captured)
        };

        let work = crate::provider::run_with_deferred_lease_refresh(
            self.provider,
            builder_id_rx,
            quiet_provider_warnings,
            work,
        );

        tokio::select! {
            res = work => res,
            _ = sigint.recv() => Err(OffrigError::Interrupted { signal: "SIGINT", exit_code: 130 }),
            _ = sigterm.recv() => Err(OffrigError::Interrupted { signal: "SIGTERM", exit_code: 143 }),
        }
    }
}

/// Format a pre-snapshot secret scan rejection naming ONLY `{ path, secret_name }` (never values).
pub fn format_secret_scan_error(matches: &[SecretMatch], is_saved_snap: bool) -> OffrigError {
    let mut sorted: Vec<&SecretMatch> = matches.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut lines = Vec::with_capacity(sorted.len() + 2);
    lines.push(format!(
        "pre-snapshot secret scan blocked Snapshot capture ({} match(es) detected):",
        sorted.len()
    ));
    for m in sorted {
        lines.push(format!("  {} (secret: {})", m.path, m.secret_name));
    }
    if is_saved_snap {
        lines.push(
            "remove the leaked file(s) inside the Sandbox or pass `--allow-secrets` to override."
                .to_string(),
        );
    } else {
        lines.push(
            "remove the leaked file(s) or fix `[deps].command` (Deps Snapshots cannot bypass secret scanning)."
                .to_string(),
        );
    }
    OffrigError::Config(lines.join("\n"))
}

/// Run pre-snapshot secret scan on a persistent **Sandbox** before `offrig snap save`.
///
/// Returns `Ok(true)` if a stopped/Archived Sandbox was woken solely for scanning and
/// should be re-stopped after `capture_snapshot` completes.
pub async fn scan_sandbox_before_save(
    provider: &dyn Provider,
    sb: &SandboxInfo,
    cfg: &ResolvedConfig,
    allow_secrets: bool,
    quiet: bool,
) -> Result<bool, OffrigError> {
    let mut sink = StderrProgressSink::new(quiet);
    scan_sandbox_before_save_with_progress(
        provider,
        sb,
        cfg,
        allow_secrets,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
}

/// Same as [`scan_sandbox_before_save`], routing wake progress, `--allow-secrets` warning,
/// and `files_skipped_large` warnings through `sink`.
pub async fn scan_sandbox_before_save_with_progress(
    provider: &dyn Provider,
    sb: &SandboxInfo,
    cfg: &ResolvedConfig,
    allow_secrets: bool,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<bool, OffrigError> {
    let resolver = LocalSecretResolver::new();
    scan_sandbox_before_save_with_progress_and_resolver(
        provider,
        sb,
        cfg,
        allow_secrets,
        &resolver,
        timing,
        sink,
    )
    .await
}

/// Same as [`scan_sandbox_before_save_with_progress`], accepting an injectable [`SecretResolver`].
pub async fn scan_sandbox_before_save_with_progress_and_resolver(
    provider: &dyn Provider,
    sb: &SandboxInfo,
    cfg: &ResolvedConfig,
    allow_secrets: bool,
    resolver: &dyn SecretResolver,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<bool, OffrigError> {
    if provider.snapshots_capture_memory() {
        ensure_saved_snapshot_allowed_for_provider(provider, allow_secrets)?;
        sink.warning(
            "`--allow-secrets` passed on a memory+disk Snapshot Provider; skipping pre-snapshot \
             secret scan — full VM memory (RAM) and disk will be captured in the Saved Snapshot"
                .to_string(),
        )
        .await?;
        return Ok(false);
    }

    if allow_secrets {
        sink.warning("`--allow-secrets` passed; skipping pre-snapshot secret scan".to_string())
            .await?;
        return Ok(false);
    }

    let extra_secrets: Vec<(String, String)> = if cfg.run.secrets.is_empty() {
        Vec::new()
    } else {
        resolve_named_secrets(resolver, &cfg.secrets, &cfg.run.secrets)
            .await?
            .into_iter()
            .map(|(k, v)| (k, v.expose().to_string()))
            .collect()
    };

    let initially_running = sb.state == SandboxState::Running;
    if !initially_running {
        let wake_phase = if sb.state == SandboxState::Archived {
            ProgressPhase::UnarchiveSandbox
        } else {
            ProgressPhase::StartSandbox
        };
        run_phase_with_heartbeat(
            sink,
            wake_phase,
            Some(sb.name.clone()),
            Duration::ZERO,
            timing.heartbeat,
            async {
                provider
                    .start_sandbox(&sb.id)
                    .await
                    .map_err(OffrigError::from)
            },
        )
        .await?;
    }

    let session_res = run_phase_with_heartbeat(
        sink,
        ProgressPhase::BootstrapWorker,
        None,
        timing.grace,
        timing.heartbeat,
        async {
            let stream = provider.open_worker_stream(&sb.id).await?;
            let session = WorkerSession::connect(
                stream,
                ClientHello {
                    protocol_version: PROTOCOL_VERSION,
                    client_version: env!("CARGO_PKG_VERSION").to_string(),
                },
                ProtocolLimits::from_env()?,
            )
            .await?;
            Ok(session)
        },
    )
    .await;

    async fn stop_woken_sandbox_discarding(provider: &dyn Provider, id: &SandboxId) {
        if let Some(tainter) = provider.secret_session_tainter() {
            let _ = tainter.discard_stop_session(id).await;
        } else {
            let _ = provider.stop_sandbox(id).await;
        }
    }

    let session = match session_res {
        Ok(s) => s,
        Err(err) => {
            if !initially_running {
                stop_woken_sandbox_discarding(provider, &sb.id).await;
            }
            return Err(err);
        }
    };

    let scan_res = async {
        if !extra_secrets.is_empty()
            && let Some(tainter) = provider.secret_session_tainter()
        {
            tainter.taint_session(&sb.id).await?;
        }
        let resp = session
            .secret_scan(SecretScanRequest {
                force_full_scan: !initially_running,
                extra_secrets,
            })
            .await?;
        let _ = session.close().await;
        Ok::<_, OffrigError>(resp)
    }
    .await;

    let scan = match scan_res {
        Ok(resp) => resp,
        Err(err) => {
            if !initially_running {
                stop_woken_sandbox_discarding(provider, &sb.id).await;
            }
            return Err(err);
        }
    };

    if scan.files_skipped_large > 0 {
        sink.warning(format!(
            "pre-snapshot secret scan skipped {} file(s) exceeding max file size \
             (adjust via `OFFRIG_SECRET_SCAN_MAX_FILE_BYTES`)",
            scan.files_skipped_large
        ))
        .await?;
    }
    if !scan.matches.is_empty() {
        if !initially_running {
            stop_woken_sandbox_discarding(provider, &sb.id).await;
        }
        return Err(format_secret_scan_error(&scan.matches, true));
    }

    Ok(!initially_running)
}

/// Run `[deps].command` inside an already-open `WorkerSession` (used by both Layer-1
/// builders and incremental Sandbox updates), failing fast if exit code != 0.
///
/// Raw command stdout/stderr are intentionally suppressed (relying on phase progress,
/// heartbeats, and the redacted 8-line failure tail on non-zero exit).
pub async fn run_deps_command_on_session(
    session: &WorkerSession,
    command: &str,
    env: Vec<(String, String)>,
    quiet: bool,
) -> Result<(), OffrigError> {
    run_deps_command_on_session_with_secrets(session, command, env, Vec::new(), false, quiet).await
}

pub async fn run_deps_command_on_session_with_secrets(
    session: &WorkerSession,
    command: &str,
    env: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    git_credentials_enabled: bool,
    quiet: bool,
) -> Result<(), OffrigError> {
    run_deps_command_on_session_with_run_id(
        session,
        0,
        command,
        env,
        secrets,
        git_credentials_enabled,
        quiet,
    )
    .await
}

pub async fn run_deps_command_on_session_with_run_id(
    session: &WorkerSession,
    run_id: u64,
    command: &str,
    env: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    git_credentials_enabled: bool,
    _quiet: bool,
) -> Result<(), OffrigError> {
    run_deps_command_on_session_with_events(
        session,
        run_id,
        command,
        env,
        secrets,
        git_credentials_enabled,
        "",
        None,
    )
    .await
}

/// Run `[deps].command` inside an already-open `WorkerSession`, suppressing raw stdout/stderr,
/// capturing a redacted 8-line tail on failure, and forwarding `OomEvent`s via `side_tx`.
#[allow(clippy::too_many_arguments)]
pub async fn run_deps_command_on_session_with_events(
    session: &WorkerSession,
    run_id: u64,
    command: &str,
    env: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    git_credentials_enabled: bool,
    sandbox_name: &str,
    side_tx: Option<&mpsc::UnboundedSender<PhaseSideEvent>>,
) -> Result<(), OffrigError> {
    run_deps_command_on_session_with_dynamic_secrets(
        session,
        run_id,
        command,
        env,
        secrets,
        git_credentials_enabled,
        sandbox_name,
        side_tx,
        None,
    )
    .await
}

/// Same as [`run_deps_command_on_session_with_events`], additionally redacting any dynamically
/// minted `0x04` git credentials recorded in `dynamic_secrets` from failure output tails.
#[allow(clippy::too_many_arguments)]
pub async fn run_deps_command_on_session_with_dynamic_secrets(
    session: &WorkerSession,
    run_id: u64,
    command: &str,
    env: Vec<(String, String)>,
    secrets: Vec<(String, String)>,
    git_credentials_enabled: bool,
    sandbox_name: &str,
    side_tx: Option<&mpsc::UnboundedSender<PhaseSideEvent>>,
    dynamic_secrets: Option<&DynamicSecretCollector>,
) -> Result<(), OffrigError> {
    let mut secret_vals: Vec<String> = secrets.iter().map(|(_, v)| v.clone()).collect();
    let handle = session
        .start_run(RunStart {
            run_id,
            argv: vec!["sh".to_string(), "-c".to_string(), command.to_string()],
            cwd: None,
            env,
            secrets,
            git_credentials_enabled,
            stdin_closed: true,
            pty: None,
        })
        .await?;
    let (_stdin, mut output) = handle.split();
    let mut captured_err = Vec::new();
    let mut seen_ooms: Vec<OomEvent> = Vec::new();
    let mut complete = None;
    while let Some(ev) = output.next_event().await? {
        match ev {
            RunEvent::Stdout(bytes) | RunEvent::Stderr(bytes) => {
                captured_err.extend_from_slice(&bytes);
            }
            RunEvent::OomEvent(oom) => {
                if let Some(tx) = side_tx {
                    let _ = tx.send(PhaseSideEvent::Oom {
                        sandbox: sandbox_name.to_string(),
                        event: oom.clone(),
                    });
                }
                seen_ooms.push(oom);
            }
            RunEvent::Complete(c) => {
                complete = Some(c);
                break;
            }
        }
    }
    let Some(c) = complete else {
        return Err(OffrigError::Sync(
            "deps command substream closed without completion".to_string(),
        ));
    };
    if let Some(tx) = side_tx {
        for oom in c.oom_events {
            let already_seen = seen_ooms.iter().any(|seen| {
                seen.pid == oom.pid && seen.signal == oom.signal && seen.timestamp == oom.timestamp
            });
            if !already_seen {
                let _ = tx.send(PhaseSideEvent::Oom {
                    sandbox: sandbox_name.to_string(),
                    event: oom,
                });
            }
        }
    }
    if c.exit_code != 0 {
        let tail = String::from_utf8_lossy(&captured_err);
        let snippet = tail
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        if let Some(dyn_col) = dynamic_secrets {
            dyn_col.extend_into(&mut secret_vals);
        }
        let refs: Vec<&str> = secret_vals.iter().map(String::as_str).collect();
        let clean_snippet = redact_secrets_with_base64(&snippet, &refs);
        return Err(OffrigError::Config(format!(
            "`[deps].command` (`{command}`) failed with exit code {}{}",
            c.exit_code,
            if clean_snippet.is_empty() {
                String::new()
            } else {
                format!(":\n{clean_snippet}")
            }
        )));
    }
    Ok(())
}

pub fn snapshot_info_to_ref(info: &SnapshotInfo, fallback_arch: TargetArch) -> SnapshotRef {
    SnapshotRef {
        id: info.id.clone(),
        tag: info.tag.clone(),
        env_hash: info.env_hash.clone(),
        arch: info.arch.unwrap_or(fallback_arch),
    }
}

/// Validate a **Saved Snapshot** name against `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
pub fn validate_saved_snapshot_name(name: &str) -> Result<(), OffrigError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(OffrigError::Cli(format!(
            "invalid Saved Snapshot name `{name}`: must be 1..=64 characters matching `[A-Za-z0-9][A-Za-z0-9._-]*`"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(OffrigError::Cli(format!(
            "invalid Saved Snapshot name `{name}`: must start with `[A-Za-z0-9]` and contain only `[A-Za-z0-9._-]`"
        )));
    }
    Ok(())
}

fn normalize_snapshot_id(id: &str) -> &str {
    id.strip_prefix("sha256:").unwrap_or(id)
}

fn parse_created_at(raw: Option<&str>) -> Option<OffsetDateTime> {
    raw.and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
}

/// Compare two optional RFC3339 `created_at` timestamps newest-first.
///
/// Valid RFC3339 timestamps are compared as UTC instants (handling timezone offsets and
/// varying fractional-second precisions) and always sort ahead of missing or unparseable
/// values. Equal UTC instants return `Ordering::Equal` so callers' tie-breakers (e.g.
/// `id` or `tag`) apply; two missing/unparseable values fall back deterministically to
/// descending raw string order.
pub(crate) fn compare_created_at_desc(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
    match (parse_created_at(a), parse_created_at(b)) {
        (Some(ta), Some(tb)) => tb.cmp(&ta),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.cmp(&a),
    }
}

fn sandbox_references_snapshot(sb: &SandboxInfo, snap: &SnapshotInfo) -> bool {
    let snap_id = normalize_snapshot_id(&snap.id.0);
    let snap_tag = normalize_snapshot_id(&snap.tag);
    [sb.image.as_deref(), sb.image_id.as_deref()]
        .into_iter()
        .flatten()
        .map(normalize_snapshot_id)
        .filter(|r| !r.is_empty())
        .any(|r| r == snap_id || r == snap_tag)
}

/// Resolve a Snapshot target argument in strict priority order:
/// 1. Saved Snapshot name (`<target>`)
/// 2. Exact tag
/// 3. Exact ID (with or without `sha256:` prefix)
/// 4. Unique ≥4-character ID prefix (with or without `sha256:`)
pub fn resolve_snapshot_target(
    snapshots: &[SnapshotInfo],
    target: &str,
) -> Result<SnapshotInfo, OffrigError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(OffrigError::Cli(
            "Snapshot target must not be empty".to_string(),
        ));
    }

    if let Some(saved) = snapshots
        .iter()
        .find(|s| s.kind == SnapshotKind::Saved && s.name.as_deref() == Some(trimmed))
    {
        return Ok(saved.clone());
    }

    if let Some(by_tag) = snapshots.iter().find(|s| s.tag == trimmed) {
        return Ok(by_tag.clone());
    }

    let target_bare = normalize_snapshot_id(trimmed);
    if let Some(by_id) = snapshots.iter().find(|s| {
        let id_bare = normalize_snapshot_id(&s.id.0);
        s.id.0 == trimmed || id_bare == target_bare
    }) {
        return Ok(by_id.clone());
    }

    if target_bare.len() >= 4 {
        let matches: Vec<&SnapshotInfo> = snapshots
            .iter()
            .filter(|s| {
                let id_bare = normalize_snapshot_id(&s.id.0);
                s.id.0.starts_with(trimmed) || id_bare.starts_with(target_bare)
            })
            .collect();
        match matches.len() {
            1 => return Ok(matches[0].clone()),
            n if n > 1 => {
                let ids: Vec<&str> = matches.iter().map(|s| s.tag.as_str()).collect();
                return Err(OffrigError::Cli(format!(
                    "Snapshot target `{trimmed}` is ambiguous ({n} matches: {})",
                    ids.join(", ")
                )));
            }
            _ => {}
        }
    }

    Err(OffrigError::Provider(
        crate::provider::ProviderError::SnapshotNotFound(trimmed.to_string()),
    ))
}

const MAX_OLDER_THAN_DAYS: i64 = 365_000;
const MAX_OLDER_THAN_SECS: i64 = MAX_OLDER_THAN_DAYS * 86_400;

/// Parse `--older-than <pos_int><m|h|d|w>` into a `time::Duration`.
pub fn parse_older_than(raw: &str) -> Result<time::Duration, OffrigError> {
    let trimmed = raw.trim();
    let (num_str, unit_secs): (&str, i64) = if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400)
    } else if let Some(s) = trimmed.strip_suffix('w') {
        (s, 604_800)
    } else {
        return Err(OffrigError::Cli(format!(
            "invalid `--older-than` duration `{raw}` (expected `<positive_int><m|h|d|w>`, e.g. `7d`, `24h`)"
        )));
    };
    if num_str.is_empty() {
        return Err(OffrigError::Cli(format!(
            "invalid `--older-than` duration `{raw}` (expected `<positive_int><m|h|d|w>`, e.g. `7d`, `24h`)"
        )));
    }
    let val: i64 = num_str.parse().map_err(|err: std::num::ParseIntError| {
        if *err.kind() == std::num::IntErrorKind::PosOverflow {
            OffrigError::Cli(format!(
                "`--older-than` duration `{raw}` exceeds maximum supported duration ({MAX_OLDER_THAN_DAYS}d; fixed internal limit)"
            ))
        } else {
            OffrigError::Cli(format!(
                "invalid `--older-than` duration `{raw}` (expected `<positive_int><m|h|d|w>`)"
            ))
        }
    })?;
    if val <= 0 {
        return Err(OffrigError::Cli(format!(
            "`--older-than` duration `{raw}` must be greater than zero"
        )));
    }
    let total_secs = val
        .checked_mul(unit_secs)
        .filter(|&secs| secs <= MAX_OLDER_THAN_SECS)
        .ok_or_else(|| {
            OffrigError::Cli(format!(
                "`--older-than` duration `{raw}` exceeds maximum supported duration ({MAX_OLDER_THAN_DAYS}d; fixed internal limit)"
            ))
        })?;
    Ok(time::Duration::seconds(total_secs))
}

/// Result of planning a `offrig snap prune` operation.
#[derive(Debug, Clone, Default)]
pub struct PrunePlan {
    pub to_delete: Vec<SnapshotInfo>,
    pub kept: Vec<SnapshotInfo>,
}

/// Compute which Snapshots to prune while preserving all invariants:
/// - Saved Snapshots are NEVER pruned (even with `--keep 0`).
/// - Any Snapshot referenced by any active Sandbox is NEVER pruned.
/// - Top `keep_per_repo` newest Deps Snapshots per `(repo, arch)` are kept.
/// - Parent Base Snapshots matching `env_hash` of any kept Deps, any Saved,
///   any active Sandbox, or `current_env_hash` are kept.
/// - Unreferenced `BaseIntermediate` images are pruned.
pub fn plan_prune(
    snapshots: &[SnapshotInfo],
    sandboxes: &[SandboxInfo],
    keep_per_repo: usize,
    older_than: Option<time::Duration>,
    current_env_hash: Option<&str>,
    now: OffsetDateTime,
) -> PrunePlan {
    let cutoff: Option<Option<OffsetDateTime>> = older_than.map(|d| now.checked_sub(d));

    let active_refs: BTreeSet<&str> = sandboxes
        .iter()
        .flat_map(|sb| {
            sb.image
                .as_deref()
                .into_iter()
                .chain(sb.image_id.as_deref())
        })
        .map(normalize_snapshot_id)
        .filter(|r| !r.is_empty())
        .collect();

    let is_in_use = |s: &SnapshotInfo| -> bool {
        let id = normalize_snapshot_id(&s.id.0);
        let tag = normalize_snapshot_id(&s.tag);
        (!id.is_empty() && active_refs.contains(id))
            || (!tag.is_empty() && active_refs.contains(tag))
    };

    let passes_age_filter = |s: &SnapshotInfo| -> bool {
        match cutoff {
            None => true,
            Some(None) => false,
            Some(Some(cut)) => parse_created_at(s.created_at.as_deref()).is_some_and(|ts| ts < cut),
        }
    };

    let mut protected_ids: BTreeSet<String> = BTreeSet::new();
    let mut protected_env_hashes: BTreeSet<String> = BTreeSet::new();

    if let Some(cur) = current_env_hash
        && !cur.is_empty()
    {
        protected_env_hashes.insert(cur.to_string());
    }
    for sb in sandboxes {
        if !sb.env_hash.is_empty() {
            protected_env_hashes.insert(sb.env_hash.clone());
        }
    }

    // 1. Always protect named Saved Snapshots and anything actively referenced by a Sandbox.
    for s in snapshots {
        if (s.kind == SnapshotKind::Saved && s.name.is_some()) || is_in_use(s) {
            protected_ids.insert(s.id.0.clone());
            if !s.env_hash.is_empty() {
                protected_env_hashes.insert(s.env_hash.clone());
            }
        }
    }

    // 2. Group Deps Snapshots by `(repo, arch)` and protect the newest `keep_per_repo`.
    let mut deps_groups: BTreeMap<(String, String), Vec<&SnapshotInfo>> = BTreeMap::new();
    for s in snapshots {
        if s.kind == SnapshotKind::Deps {
            let key = (
                s.repo.clone().unwrap_or_default(),
                s.arch.map(|a| a.as_str().to_string()).unwrap_or_default(),
            );
            deps_groups.entry(key).or_default().push(s);
        }
    }
    for mut group in deps_groups.into_values() {
        group.sort_by(|a, b| {
            compare_created_at_desc(a.created_at.as_deref(), b.created_at.as_deref())
                .then_with(|| b.id.0.cmp(&a.id.0))
        });
        for s in group.into_iter().take(keep_per_repo) {
            protected_ids.insert(s.id.0.clone());
            if !s.env_hash.is_empty() {
                protected_env_hashes.insert(s.env_hash.clone());
            }
        }
    }

    // 2a. Any Deps Snapshot kept by `--older-than` (newer than the cutoff) also protects its
    //     parent Base Snapshot (and transitively any parent BaseIntermediate).
    for s in snapshots {
        if s.kind == SnapshotKind::Deps && !passes_age_filter(s) {
            protected_ids.insert(s.id.0.clone());
            if !s.env_hash.is_empty() {
                protected_env_hashes.insert(s.env_hash.clone());
            }
        }
    }

    let is_env_hash_protected = |env_hash: &str, protected: &BTreeSet<String>| -> bool {
        !env_hash.is_empty()
            && protected
                .iter()
                .any(|p| crate::provider::hash_prefix_matches(p, env_hash))
    };

    // 2b. Propagate protection from kept/protected Base Snapshots to their parent Base or
    //     BaseIntermediate Snapshots (e.g. CuratedDerived -> CuratedDefault,
    //     CustomDockerfile wrapper -> BaseIntermediate) so parent layers are never pruned
    //     while a child Base Snapshot is kept.
    loop {
        let mut added = false;
        for s in snapshots {
            if s.kind == SnapshotKind::Base {
                let base_kept = protected_ids.contains(&s.id.0)
                    || is_env_hash_protected(&s.env_hash, &protected_env_hashes)
                    || !passes_age_filter(s);
                if base_kept
                    && let Some(parent_hash) = s.parent_env_hash.as_deref()
                    && !parent_hash.is_empty()
                    && protected_env_hashes.insert(parent_hash.to_string())
                {
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }

    // 3. Classify every Snapshot.
    let mut to_delete = Vec::new();
    let mut kept = Vec::new();

    for s in snapshots {
        let should_keep = match s.kind {
            SnapshotKind::Saved => {
                s.name.is_some() || protected_ids.contains(&s.id.0) || !passes_age_filter(s)
            }
            SnapshotKind::Deps => protected_ids.contains(&s.id.0) || !passes_age_filter(s),
            SnapshotKind::Base => {
                protected_ids.contains(&s.id.0)
                    || is_env_hash_protected(&s.env_hash, &protected_env_hashes)
                    || !passes_age_filter(s)
            }
            SnapshotKind::BaseIntermediate => {
                protected_ids.contains(&s.id.0)
                    || is_env_hash_protected(&s.env_hash, &protected_env_hashes)
                    || !passes_age_filter(s)
            }
        };

        if should_keep {
            kept.push(s.clone());
        } else {
            to_delete.push(s.clone());
        }
    }

    // Delete leaf Snapshots before derived Base, root Base, and BaseIntermediate to avoid
    // parent-in-use conflicts during sequential deletion.
    to_delete.sort_by_key(|s| match s.kind {
        SnapshotKind::Saved | SnapshotKind::Deps => 0u8,
        SnapshotKind::Base if s.parent_env_hash.is_some() => 1u8,
        SnapshotKind::Base => 2u8,
        SnapshotKind::BaseIntermediate => 3u8,
    });

    PrunePlan { to_delete, kept }
}

/// Open a `WorkerSession`, sync the Worktree, run `[deps].command` (forwarding CLI-resolved
/// `[run].secrets` and git credential callbacks), and record `applied-lock-hash` on a newly
/// forked Sandbox (`sandbox reset` / closest-snapshot fallback).
#[allow(clippy::too_many_arguments)]
pub async fn apply_incremental_deps_on_sandbox(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
    layout: &WorktreeLayout,
    cfg: &ResolvedConfig,
    command: &str,
    lock_hash: &str,
    deps_secrets: Option<&[(String, SecretValue)]>,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    quiet: bool,
) -> Result<(), OffrigError> {
    let mut sink = StderrProgressSink::new(quiet);
    apply_incremental_deps_on_sandbox_with_progress(
        provider,
        sandbox_id,
        &sandbox_id.0,
        layout,
        cfg,
        command,
        lock_hash,
        deps_secrets,
        git_provider,
        ProgressTiming::default(),
        &mut sink,
    )
    .await
}

/// Same as [`apply_incremental_deps_on_sandbox`], routing `BootstrapWorker`, `SyncWorktree`,
/// `UpdateDepsIncremental`, and OOM diagnostics through `sink`.
#[allow(clippy::too_many_arguments)]
pub async fn apply_incremental_deps_on_sandbox_with_progress(
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
    sandbox_name: &str,
    layout: &WorktreeLayout,
    cfg: &ResolvedConfig,
    command: &str,
    lock_hash: &str,
    deps_secrets: Option<&[(String, SecretValue)]>,
    git_provider: Option<Arc<dyn GitCredentialProvider>>,
    timing: ProgressTiming,
    sink: &mut dyn ProgressSink,
) -> Result<(), OffrigError> {
    let dyn_secrets = DynamicSecretCollector::new();
    let session = run_phase_with_heartbeat(
        sink,
        ProgressPhase::BootstrapWorker,
        None,
        timing.grace,
        timing.heartbeat,
        async {
            let stream = provider.open_worker_stream(sandbox_id).await?;
            let limits = ProtocolLimits::from_env()?;
            let client_hello = ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: env!("CARGO_PKG_VERSION").to_string(),
            };
            let session = if let Some(git_prov) = git_provider {
                let recording_prov = wrap_git_credential_provider_with_tainter(
                    RecordingGitCredentialProvider::new(git_prov, Arc::clone(&dyn_secrets)),
                    provider,
                    sandbox_id,
                );
                let handler = SessionClientInboundHandler::new(
                    format!("incremental:{}", sandbox_id.0),
                    recording_prov,
                    TunnelManager::new(),
                );
                WorkerSession::connect_with_handler(stream, client_hello, limits, handler).await?
            } else {
                WorkerSession::connect(stream, client_hello, limits).await?
            };
            Ok(session)
        },
    )
    .await?;

    let sync_engine =
        SyncEngine::from_sync_config(cfg.sync.remote_only.clone(), cfg.sync.include.clone())?;
    run_phase_with_heartbeat(
        sink,
        ProgressPhase::SyncWorktree,
        None,
        timing.grace,
        timing.heartbeat,
        async {
            let _ = sync_engine.push(&session, &layout.root).await?;
            Ok(())
        },
    )
    .await?;

    let env = cfg.resolve_run_env(&[], |k| std::env::var(k).ok())?;
    let secrets_wire: Vec<(String, String)> = deps_secrets
        .unwrap_or(&[])
        .iter()
        .map(|(k, v)| (k.clone(), v.expose().to_string()))
        .collect();
    if !secrets_wire.is_empty()
        && let Some(tainter) = provider.secret_session_tainter()
    {
        tainter.taint_session(sandbox_id).await?;
    }
    let git_enabled = !cfg.git.credential_hosts.is_empty();
    let sb_name_owned = sandbox_name.to_string();
    let deps_res = run_phase_with_heartbeat_and_events(
        sink,
        ProgressPhase::UpdateDepsIncremental,
        Some(sb_name_owned.clone()),
        Duration::ZERO,
        timing.heartbeat,
        |side_tx| {
            let session = &session;
            let dyn_secrets = Arc::clone(&dyn_secrets);
            async move {
                run_deps_command_on_session_with_dynamic_secrets(
                    session,
                    0,
                    command,
                    env,
                    secrets_wire,
                    git_enabled,
                    &sb_name_owned,
                    Some(&side_tx),
                    Some(&dyn_secrets),
                )
                .await?;
                session.record_lock_hash(lock_hash.to_string()).await?;
                Ok(())
            }
        },
    )
    .await;
    let _ = session.close().await;
    deps_res
}

/// Ensure a snapshot is not referenced by any existing Sandbox (helper for `snap rm`).
pub async fn ensure_snapshot_not_in_use(
    provider: &dyn Provider,
    snap: &SnapshotInfo,
) -> Result<(), OffrigError> {
    let sandboxes = provider
        .list_sandboxes(&SandboxFilter {
            include_ephemeral: true,
            ..Default::default()
        })
        .await?;
    if let Some(sb) = sandboxes
        .iter()
        .find(|sb| sandbox_references_snapshot(sb, snap))
    {
        return Err(OffrigError::Provider(
            crate::provider::ProviderError::SnapshotInUse(format!(
                "{} (used by Sandbox `{}`)",
                snap.tag, sb.name
            )),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{ResourceSpec, SandboxState, SnapshotId};

    #[test]
    fn prune_keep_zero_protects_saved_active_sandbox_and_parent_bases() {
        let now = OffsetDateTime::parse("2026-11-30T12:00:00Z", &Rfc3339).unwrap();
        let mk = |id: &str,
                  tag: &str,
                  kind: SnapshotKind,
                  env: &str,
                  repo: Option<&str>,
                  created: &str| {
            SnapshotInfo {
                id: SnapshotId(id.to_string()),
                tag: tag.to_string(),
                kind,
                name: (kind == SnapshotKind::Saved)
                    .then(|| tag.trim_start_matches("offrig/saved:").to_string()),
                env_hash: env.to_string(),
                parent_env_hash: None,
                repo: repo.map(str::to_owned),
                lock_hash: (kind == SnapshotKind::Deps).then(|| format!("lock-{id}")),
                arch: Some(TargetArch::X86_64),
                created_at: Some(created.to_string()),
                size_bytes: Some(100),
                source_sandbox: None,
                labels: BTreeMap::new(),
            }
        };

        let snaps = vec![
            mk(
                "b1",
                "offrig/base:x86_64-111",
                SnapshotKind::Base,
                "env-saved",
                None,
                "2026-11-01T00:00:00Z",
            ),
            mk(
                "b2",
                "offrig/base:x86_64-222",
                SnapshotKind::Base,
                "env-orphan",
                None,
                "2026-11-01T00:00:00Z",
            ),
            mk(
                "r1",
                "offrig/base-raw:x86_64-333",
                SnapshotKind::BaseIntermediate,
                "raw",
                None,
                "2026-11-01T00:00:00Z",
            ),
            mk(
                "d1",
                "offrig/deps:repo-x86_64-a",
                SnapshotKind::Deps,
                "env-orphan",
                Some("repo"),
                "2026-11-02T00:00:00Z",
            ),
            mk(
                "d2",
                "offrig/deps:repo-x86_64-b",
                SnapshotKind::Deps,
                "env-active",
                Some("repo"),
                "2026-11-03T00:00:00Z",
            ),
            mk(
                "s1",
                "offrig/saved:checkpoint",
                SnapshotKind::Saved,
                "env-saved",
                Some("repo"),
                "2026-11-01T00:00:00Z",
            ),
        ];
        let sandboxes = vec![SandboxInfo {
            id: SandboxId("sb1".to_string()),
            name: "offrig-repo-1".to_string(),
            kind: SandboxKind::Sandbox,
            state: SandboxState::Stopped,
            env_hash: "env-active".to_string(),
            lock_hash: "lock-d2".to_string(),
            applied_lock_hash: None,
            worktree_hash: "wt".to_string(),
            worktree_path: None,
            repo_id: Some("repo".to_string()),
            image: Some("offrig/deps:repo-x86_64-b".to_string()),
            image_id: Some("d2".to_string()),
            arch: Some(TargetArch::X86_64),
            created_at: None,
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            labels: BTreeMap::new(),
        }];

        let plan = plan_prune(&snaps, &sandboxes, 0, None, None, now);
        let del_ids: Vec<&str> = plan.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        let keep_ids: Vec<&str> = plan.kept.iter().map(|s| s.id.0.as_str()).collect();

        // d1 (orphan deps), b2 (orphan base), r1 (intermediate) are pruned.
        assert_eq!(del_ids, vec!["d1", "b2", "r1"]);
        // s1 (saved), b1 (saved's parent base), d2 (active sandbox image) are protected!
        assert!(keep_ids.contains(&"s1"));
        assert!(keep_ids.contains(&"b1"));
        assert!(keep_ids.contains(&"d2"));

        // Verify a kept child Base protects its parent BaseIntermediate (via `parent_env_hash`).
        let mut child_base = mk(
            "b-child",
            "offrig/base:x86_64-child",
            SnapshotKind::Base,
            "env-cur",
            None,
            "2026-11-01T00:00:00Z",
        );
        child_base.parent_env_hash = Some("raw-parent".to_string());
        let raw_parent = mk(
            "r-parent",
            "offrig/base-raw:x86_64-parent",
            SnapshotKind::BaseIntermediate,
            "raw-parent",
            None,
            "2026-11-01T00:00:00Z",
        );
        let raw_orphan = mk(
            "r-orphan",
            "offrig/base-raw:x86_64-orphan",
            SnapshotKind::BaseIntermediate,
            "raw-orphan",
            None,
            "2026-11-01T00:00:00Z",
        );
        let plan2 = plan_prune(
            &[child_base.clone(), raw_parent.clone(), raw_orphan.clone()],
            &[],
            0,
            None,
            Some("env-cur"),
            now,
        );
        let del2: Vec<&str> = plan2.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(del2, vec!["r-orphan"]);

        // Verify an age-kept Deps Snapshot (`--keep 0 --older-than 7d`) also protects its older
        // parent Base and transitive BaseIntermediate.
        let recent_deps = mk(
            "d-recent",
            "offrig/deps:repo-x86_64-recent",
            SnapshotKind::Deps,
            "env-cur",
            Some("repo"),
            "2026-11-29T12:00:00Z",
        );
        let plan3 = plan_prune(
            &[child_base.clone(), raw_parent, raw_orphan, recent_deps],
            &[],
            0,
            Some(time::Duration::days(7)),
            None,
            now,
        );
        let del3: Vec<&str> = plan3.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(del3, vec!["r-orphan"]);

        // Verify CuratedDerived Base (parent_env_hash: Some) is deleted BEFORE its parent
        // CuratedDefault Base (parent_env_hash: None), and untagged superseded Saved images
        // are pruned first.
        let parent_base = mk(
            "b-root",
            "offrig/base:x86_64-root",
            SnapshotKind::Base,
            "raw-parent",
            None,
            "2026-11-01T00:00:00Z",
        );
        let mut untagged_saved = mk(
            "s-dangling",
            "sha256:dangling",
            SnapshotKind::Saved,
            "env-cur",
            Some("repo"),
            "2026-11-01T00:00:00Z",
        );
        untagged_saved.name = None;
        let plan4 = plan_prune(
            &[parent_base, child_base, untagged_saved],
            &[],
            0,
            None,
            None,
            now,
        );
        let del4: Vec<&str> = plan4.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(del4, vec!["s-dangling", "b-child", "b-root"]);
    }

    #[test]
    fn plan_prune_protects_in_use_snapshots_across_sha256_prefix_mismatch() {
        let now = OffsetDateTime::parse("2026-11-30T12:00:00Z", &Rfc3339).unwrap();
        let mk_deps = |id: &str, tag: &str, created: &str| SnapshotInfo {
            id: SnapshotId(id.to_string()),
            tag: tag.to_string(),
            kind: SnapshotKind::Deps,
            name: None,
            env_hash: "env-1".to_string(),
            parent_env_hash: None,
            repo: Some("repo".to_string()),
            lock_hash: Some(format!("lock-{id}")),
            arch: Some(TargetArch::X86_64),
            created_at: Some(created.to_string()),
            size_bytes: Some(100),
            source_sandbox: None,
            labels: BTreeMap::new(),
        };
        let mk_sandbox = |id: &str, image: Option<&str>, image_id: Option<&str>| SandboxInfo {
            id: SandboxId(id.to_string()),
            name: format!("offrig-repo-{id}"),
            kind: SandboxKind::Sandbox,
            state: SandboxState::Running,
            env_hash: "env-1".to_string(),
            lock_hash: "lock".to_string(),
            applied_lock_hash: None,
            worktree_hash: format!("wt-{id}"),
            worktree_path: None,
            repo_id: Some("repo".to_string()),
            image: image.map(str::to_owned),
            image_id: image_id.map(str::to_owned),
            arch: Some(TargetArch::X86_64),
            created_at: None,
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            labels: BTreeMap::new(),
        };

        let snaps = vec![
            mk_deps("snap1", "offrig/deps:repo-1", "2026-11-01T00:00:00Z"),
            mk_deps("sha256:snap2", "offrig/deps:repo-2", "2026-11-02T00:00:00Z"),
            mk_deps("snap4", "offrig/deps:repo-4", "2026-11-03T00:00:00Z"),
            mk_deps(
                "snap-orphan",
                "offrig/deps:repo-orphan",
                "2026-11-04T00:00:00Z",
            ),
            mk_deps("sha256:snap3", "offrig/deps:repo-3", "2026-11-10T00:00:00Z"),
        ];
        let sandboxes = vec![
            // Snapshot bare ID, sandbox image_id has `sha256:` prefix.
            mk_sandbox("sb1", None, Some("sha256:snap1")),
            // Snapshot has `sha256:` prefix, sandbox image_id is bare.
            mk_sandbox("sb2", None, Some("snap2")),
            // Snapshot bare ID, sandbox `image` holds `sha256:`-prefixed ID.
            mk_sandbox("sb4", Some("sha256:snap4"), None),
        ];

        let plan = plan_prune(&snaps, &sandboxes, 1, None, None, now);
        let del_ids: Vec<&str> = plan.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        let keep_ids: Vec<&str> = plan.kept.iter().map(|s| s.id.0.as_str()).collect();

        assert_eq!(del_ids, vec!["snap-orphan"]);
        assert!(keep_ids.contains(&"snap1"));
        assert!(keep_ids.contains(&"sha256:snap2"));
        assert!(keep_ids.contains(&"snap4"));
        assert!(keep_ids.contains(&"sha256:snap3"));
    }

    #[test]
    fn plan_prune_sorts_deps_by_parsed_rfc3339_instant() {
        let now = OffsetDateTime::parse("2026-06-02T00:00:00Z", &Rfc3339).unwrap();
        let mk_deps = |id: &str, created_at: Option<&str>| SnapshotInfo {
            id: SnapshotId(id.to_string()),
            tag: format!("offrig/deps:repo-{id}"),
            kind: SnapshotKind::Deps,
            name: None,
            env_hash: "env-1".to_string(),
            parent_env_hash: None,
            repo: Some("repo".to_string()),
            lock_hash: Some(format!("lock-{id}")),
            arch: Some(TargetArch::X86_64),
            created_at: created_at.map(str::to_owned),
            size_bytes: Some(100),
            source_sandbox: None,
            labels: BTreeMap::new(),
        };

        // Timezone offset case: 10:00Z (10:00 UTC) is newer than 11:30+02:00 (09:30 UTC),
        // even though "11:30" > "10:00" lexicographically.
        let tz_snaps = vec![
            mk_deps("sha256:snap1", Some("2026-06-01T10:00:00Z")),
            mk_deps("snap2", Some("2026-06-01T11:30:00+02:00")),
        ];
        let tz_plan = plan_prune(&tz_snaps, &[], 1, None, None, now);
        let tz_kept: Vec<&str> = tz_plan.kept.iter().map(|s| s.id.0.as_str()).collect();
        let tz_del: Vec<&str> = tz_plan.to_delete.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(tz_kept, vec!["sha256:snap1"]);
        assert_eq!(tz_del, vec!["snap2"]);

        // Fractional seconds ('.' < 'Z' in ASCII) and missing/unparseable timestamps ('n' > '2').
        let edge_snaps = vec![
            mk_deps("snap-whole", Some("2026-06-01T10:00:00Z")),
            mk_deps("snap-frac", Some("2026-06-01T10:00:00.5Z")),
            mk_deps("snap-none", None),
            mk_deps("snap-bad", Some("not-a-timestamp")),
        ];
        let edge_plan = plan_prune(&edge_snaps, &[], 1, None, None, now);
        let edge_kept: Vec<&str> = edge_plan.kept.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(edge_kept, vec!["snap-frac"]);

        let edge_plan2 = plan_prune(&edge_snaps, &[], 2, None, None, now);
        let edge_kept2: Vec<&str> = edge_plan2.kept.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(edge_kept2, vec!["snap-whole", "snap-frac"]);

        // Equal UTC instants with different timezone encodings must fall through to id desc
        // tie-breaker rather than breaking ties by raw timestamp string ("12:00+02:00" > "10:00Z").
        let equal_snaps = vec![
            mk_deps("snap-z", Some("2026-06-01T10:00:00Z")),
            mk_deps("snap-a", Some("2026-06-01T12:00:00+02:00")),
        ];
        let equal_plan = plan_prune(&equal_snaps, &[], 1, None, None, now);
        let equal_kept: Vec<&str> = equal_plan.kept.iter().map(|s| s.id.0.as_str()).collect();
        assert_eq!(equal_kept, vec!["snap-z"]);
    }

    #[test]
    fn parse_older_than_and_plan_prune_reject_utf8_and_overflow_without_panicking() {
        for bad in [
            "🔥",
            "7é",
            "999999999999999w",
            "9999999999d",
            "-5d",
            "0h",
            "",
            "d",
        ] {
            let err = parse_older_than(bad).expect_err(&format!("expected Err for `{bad}`"));
            assert!(
                matches!(err, OffrigError::Cli(_)),
                "expected Cli error for `{bad}`, got {err:?}"
            );
        }
        let overflow_msg = parse_older_than("999999999999999w")
            .unwrap_err()
            .to_string();
        assert!(overflow_msg.contains("365000d"), "msg={overflow_msg}");
        assert_eq!(parse_older_than("7d").unwrap(), time::Duration::days(7));

        let now = OffsetDateTime::parse("2026-06-02T00:00:00Z", &Rfc3339).unwrap();
        let snap = SnapshotInfo {
            id: SnapshotId("snap1".to_string()),
            tag: "offrig/deps:repo-1".to_string(),
            kind: SnapshotKind::Deps,
            name: None,
            env_hash: "env-1".to_string(),
            parent_env_hash: None,
            repo: Some("repo".to_string()),
            lock_hash: Some("lock-1".to_string()),
            arch: Some(TargetArch::X86_64),
            created_at: Some("2026-06-01T00:00:00Z".to_string()),
            size_bytes: Some(100),
            source_sandbox: None,
            labels: BTreeMap::new(),
        };
        let plan = plan_prune(&[snap], &[], 0, Some(time::Duration::MAX), None, now);
        assert!(plan.to_delete.is_empty());
        assert_eq!(plan.kept.len(), 1);
    }
}
