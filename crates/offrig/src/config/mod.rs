//! Strict 3-layer configuration loader (`~/.config/offrig/config.toml` ←
//! `<worktree>/offrig.toml` ← `<worktree>/offrig.local.toml`), ADR-0005 trust
//! boundary enforcement, and M3–M5 activation guards.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use offrig_protocol::RemoteOnlyRules;
use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::cli::resolve_env_flags;
use crate::error::OffrigError;
use crate::provider::ResourceSpec;

pub const ENV_OFFRIG_CONFIG: &str = "OFFRIG_CONFIG";
pub const DEFAULT_GIT_MAX_BYTES: u64 = 104_857_600;
pub const MIN_MEMORY_MIB: u64 = 64;

/// Which of the 3 configuration layers were discovered on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoadedConfigLayers {
    pub user_global: Option<PathBuf>,
    pub repo: Option<PathBuf>,
    pub local_override: Option<PathBuf>,
}

/// Source for the Layer-0 **Base Snapshot**.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaseImageSource {
    #[default]
    Curated,
    Image {
        image: String,
    },
    Dockerfile {
        dockerfile: String,
    },
}

/// Resolved `[env]` section after merging all layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResolvedEnvConfig {
    pub source: BaseImageSource,
    pub packages: Vec<String>,
    pub setup: Option<String>,
}

/// Resolved `[deps]` section after merging all layers (before zero-config auto-detection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedDepsConfig {
    pub enabled: bool,
    pub auto_update: bool,
    pub lockfiles: Option<Vec<String>>,
    pub command: Option<String>,
}

impl Default for ResolvedDepsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_update: false,
            lockfiles: None,
            command: None,
        }
    }
}

/// Resolved `[sync].git` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncGitMode {
    #[default]
    Auto,
    Full,
    Off,
}

/// Resolved `[sync]` section after merging all layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedSyncConfig {
    pub remote_only: Vec<String>,
    pub include: Vec<String>,
    pub git: SyncGitMode,
    pub git_max_bytes: u64,
}

impl Default for ResolvedSyncConfig {
    fn default() -> Self {
        Self {
            remote_only: Vec::new(),
            include: Vec::new(),
            git: SyncGitMode::Auto,
            git_max_bytes: DEFAULT_GIT_MAX_BYTES,
        }
    }
}

/// Resolved `[resources]` section after merging all layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResolvedResourcesConfig {
    pub cpu: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub idle_minutes: Option<u64>,
}

impl ResolvedResourcesConfig {
    pub fn to_resource_spec(&self) -> ResourceSpec {
        ResourceSpec {
            cpu: self.cpu,
            memory_mib: self.memory_mib,
            disk_mib: self.disk_mib,
        }
    }
}

/// Resolved `[run].docker` mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerMode {
    #[default]
    Off,
    Dind,
    Host,
}

/// One parsed `[run].ports` mapping (`local:remote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct PortMapping {
    pub local: u16,
    pub remote: u16,
}

/// One resolved `[run.env]` map directive after `false`-drop merging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvDirective {
    Passthrough,
    Literal { value: String },
}

/// Resolved `[run]` section after merging all layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ResolvedRunConfig {
    pub docker: DockerMode,
    pub secrets: Vec<String>,
    pub ports: Vec<PortMapping>,
    pub env: BTreeMap<String, EnvDirective>,
}

/// Fully merged and validated configuration for a **Worktree**.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub layers: LoadedConfigLayers,
    pub default_rig: Option<String>,
    pub repo_rig: Option<String>,
    pub local_rig: Option<String>,
    pub env: ResolvedEnvConfig,
    pub deps: ResolvedDepsConfig,
    pub sync: ResolvedSyncConfig,
    pub resources: ResolvedResourcesConfig,
    pub run: ResolvedRunConfig,
    pub configured_rigs: BTreeMap<String, String>,
    pub configured_secrets: Vec<String>,
    pub git_credential_hosts: Vec<String>,
}

impl ResolvedConfig {
    /// Load and merge the 3 configuration layers using process environment variables.
    pub fn load(worktree_root: &Path) -> Result<Self, OffrigError> {
        Self::load_with_env(worktree_root, |k| std::env::var(k).ok())
    }

    /// Load and merge the 3 configuration layers with a custom environment lookup
    /// (enabling deterministic unit and integration tests without mutating process env).
    pub fn load_with_env<F>(worktree_root: &Path, mut env_lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let user_path = resolve_user_config_path(&mut env_lookup)?;
        let repo_path = worktree_root.join("offrig.toml");
        let local_path = worktree_root.join("offrig.local.toml");

        let mut merger = ConfigLayerMerger::default();

        if let Some((path, required)) = user_path {
            let content = read_config_file(&path, required)?;
            if let Some(src) = content {
                let parsed: UserConfigFile = parse_toml_spanned(&path, &src)?;
                validate_user_config(&path, &src, &parsed)?;
                merger.layers.user_global = Some(path.clone());
                merger.apply_user(&path, &src, parsed)?;
            }
        }

        if let Some(src) = read_config_file(&repo_path, false)? {
            let parsed: RepoConfigFile = parse_toml_spanned(&repo_path, &src)?;
            validate_repo_config(&repo_path, &src, &parsed)?;
            merger.layers.repo = Some(repo_path.clone());
            merger.apply_repo(&repo_path, &src, parsed)?;
        }

        if let Some(src) = read_config_file(&local_path, false)? {
            let parsed: LocalRepoConfigFile = parse_toml_spanned(&local_path, &src)?;
            validate_local_repo_config(&local_path, &src, &parsed)?;
            merger.layers.local_override = Some(local_path.clone());
            merger.apply_local_repo(&local_path, &src, parsed)?;
        }

        merger.finish()
    }

    /// Resolve effective **Rig** name in strict precedence order:
    /// CLI `--rig` → `offrig.local.toml` → `offrig.toml` → `config.toml default_rig` → `"local"`.
    pub fn effective_rig(&self, cli_rig: Option<&str>) -> String {
        cli_rig
            .map(str::to_owned)
            .or_else(|| self.local_rig.clone())
            .or_else(|| self.repo_rig.clone())
            .or_else(|| self.default_rig.clone())
            .unwrap_or_else(|| "local".to_string())
    }

    /// Enforce forward-compatible M3–M5 activation guards: fail fast (exit `125`)
    /// naming the unimplemented milestone only when a Run / shell / build actively uses it.
    pub fn validate_m2_activation(&self, effective_rig: &str) -> Result<(), OffrigError> {
        if effective_rig != "local" {
            return Err(OffrigError::Config(format!(
                "Rig `{effective_rig}` is not supported in M2 (only `--rig local` is implemented; \
                 ssh and daytona Rigs land in M4)"
            )));
        }
        if !self.sync.include.is_empty() {
            return Err(OffrigError::Config(
                "`sync.include` is configured in this repository but is not implemented yet \
                 (planned in M3)"
                    .to_string(),
            ));
        }
        if !self.run.secrets.is_empty() {
            return Err(OffrigError::Config(
                "`run.secrets` is configured in this repository but secret injection is not \
                 implemented yet (planned in M5)"
                    .to_string(),
            ));
        }
        if !self.run.ports.is_empty() {
            return Err(OffrigError::Config(
                "`run.ports` is configured in this repository but port forwarding is not \
                 implemented yet (planned in M5)"
                    .to_string(),
            ));
        }
        if self.run.docker != DockerMode::Off {
            let mode = match self.run.docker {
                DockerMode::Off => "off",
                DockerMode::Dind => "dind",
                DockerMode::Host => "host",
            };
            return Err(OffrigError::Config(format!(
                "`run.docker = \"{mode}\"` is not implemented yet (nested Docker lands in M4)"
            )));
        }
        Ok(())
    }

    /// Resolve the final remote environment variables from `[run.env]` overlaid by CLI `-e` flags.
    pub fn resolve_run_env<F>(
        &self,
        cli_env_flags: &[String],
        mut lookup: F,
    ) -> Result<Vec<(String, String)>, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut ordered: Vec<(String, String)> = Vec::new();
        for (key, directive) in &self.run.env {
            let resolved = match directive {
                EnvDirective::Passthrough => lookup(key),
                EnvDirective::Literal { value } => Some(value.clone()),
            };
            if let Some(val) = resolved {
                ordered.push((key.clone(), val));
            }
        }

        let cli_pairs = resolve_env_flags(cli_env_flags, lookup)?;
        for (key, val) in cli_pairs {
            if let Some(existing) = ordered.iter_mut().find(|(k, _)| k == &key) {
                existing.1 = val;
            } else {
                ordered.push((key, val));
            }
        }
        Ok(ordered)
    }
}

// ---------------------------------------------------------------------------
// Raw per-layer Serde structs (`#[serde(deny_unknown_fields)]` everywhere)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserConfigFile {
    default_rig: Option<Spanned<String>>,
    #[serde(default)]
    rigs: BTreeMap<String, Spanned<RigConfigFile>>,
    defaults: Option<DefaultsSection>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<SecretDefFile>>,
    git: Option<GitConfigFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RigConfigFile {
    provider: Spanned<String>,
    #[allow(dead_code)]
    allow_host_docker: Option<bool>,
    #[allow(dead_code)]
    host: Option<String>,
    #[allow(dead_code)]
    socket: Option<String>,
    #[allow(dead_code)]
    idle_minutes: Option<u64>,
    api_key: Option<Spanned<SecretDefFile>>,
    #[allow(dead_code)]
    auto_stop_minutes: Option<u64>,
    #[allow(dead_code)]
    auto_archive_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretDefFile {
    env: Option<Spanned<String>>,
    file: Option<Spanned<String>>,
    cmd: Option<Spanned<Vec<String>>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitConfigFile {
    #[serde(default)]
    credential_hosts: Vec<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultsSection {
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RunSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoConfigFile {
    rig: Option<Spanned<String>>,
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RepoRunSection>,
    // ADR-0005 trust-boundary sentinels (rejected with pinpoint file:line:col diagnostics)
    secrets: Option<Spanned<toml::Value>>,
    rigs: Option<Spanned<toml::Value>>,
    git: Option<Spanned<toml::Value>>,
    allow_host_docker: Option<Spanned<toml::Value>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRepoConfigFile {
    rig: Option<Spanned<String>>,
    env: Option<EnvSection>,
    deps: Option<DepsSection>,
    sync: Option<SyncSection>,
    resources: Option<ResourcesSection>,
    run: Option<RunSection>,
    #[serde(default)]
    secrets: BTreeMap<String, Spanned<SecretDefFile>>,
    git: Option<GitConfigFile>,
    // Sentinel: `[rigs.*]` belongs only in user-global config.toml
    rigs: Option<Spanned<toml::Value>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvSection {
    image: Option<Spanned<String>>,
    dockerfile: Option<Spanned<String>>,
    packages: Option<Vec<Spanned<String>>>,
    setup: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DepsSection {
    enabled: Option<Spanned<bool>>,
    auto_update: Option<Spanned<bool>>,
    lockfiles: Option<Spanned<Vec<Spanned<String>>>>,
    command: Option<Spanned<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncSection {
    remote_only: Option<Vec<Spanned<String>>>,
    include: Option<Vec<Spanned<String>>>,
    git: Option<Spanned<String>>,
    git_max_bytes: Option<Spanned<u64>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourcesSection {
    cpu: Option<Spanned<u32>>,
    memory_mib: Option<Spanned<u64>>,
    disk_mib: Option<Spanned<u64>>,
    idle_minutes: Option<Spanned<u64>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EnvEntryValue {
    Bool(bool),
    Literal(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PortSpecInput {
    Number(u16),
    Spec(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunSection {
    docker: Option<Spanned<String>>,
    secrets: Option<Vec<Spanned<String>>>,
    ports: Option<Vec<Spanned<PortSpecInput>>>,
    env: Option<BTreeMap<String, Spanned<EnvEntryValue>>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoRunSection {
    docker: Option<Spanned<String>>,
    secrets: Option<Vec<Spanned<String>>>,
    ports: Option<Vec<Spanned<PortSpecInput>>>,
    env: Option<BTreeMap<String, Spanned<EnvEntryValue>>>,
    // ADR-0005 trust-boundary sentinel
    allow_host_docker: Option<Spanned<toml::Value>>,
}

impl From<RepoRunSection> for RunSection {
    fn from(r: RepoRunSection) -> Self {
        Self {
            docker: r.docker,
            secrets: r.secrets,
            ports: r.ports,
            env: r.env,
        }
    }
}

// ---------------------------------------------------------------------------
// Layer discovery & parsing helpers
// ---------------------------------------------------------------------------

fn resolve_user_config_path<F>(env_lookup: &mut F) -> Result<Option<(PathBuf, bool)>, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = env_lookup(ENV_OFFRIG_CONFIG) {
        let trimmed = explicit.trim();
        if trimmed.is_empty() {
            return Err(OffrigError::Config(format!(
                "{ENV_OFFRIG_CONFIG} is set but empty; unset it or point it to a config file"
            )));
        }
        let path = PathBuf::from(trimmed);
        if !path.exists() {
            return Err(OffrigError::Config(format!(
                "{ENV_OFFRIG_CONFIG} points to `{}` which does not exist",
                path.display()
            )));
        }
        return Ok(Some((path, true)));
    }

    if let Some(xdg) = env_lookup("XDG_CONFIG_HOME") {
        let p = PathBuf::from(&xdg);
        if p.is_absolute() {
            return Ok(Some((p.join("offrig").join("config.toml"), false)));
        }
    }

    if let Some(home) = env_lookup("HOME")
        && !home.is_empty()
    {
        return Ok(Some((
            PathBuf::from(home)
                .join(".config")
                .join("offrig")
                .join("config.toml"),
            false,
        )));
    }

    Ok(None)
}

fn read_config_file(path: &Path, required: bool) -> Result<Option<String>, OffrigError> {
    match fs::metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(OffrigError::Config(format!(
                    "{}:1:1: expected a configuration file, found a directory",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if required {
                return Err(OffrigError::Config(format!(
                    "configuration file `{}` does not exist",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(OffrigError::Config(format!(
                "failed inspecting configuration file `{}`: {err}",
                path.display()
            )));
        }
    }

    let bytes = fs::read(path).map_err(|err| {
        OffrigError::Config(format!(
            "failed reading configuration file `{}`: {err}",
            path.display()
        ))
    })?;
    let text = String::from_utf8(bytes).map_err(|err| {
        OffrigError::Config(format!(
            "{}:1:1: configuration file is not valid UTF-8: {err}",
            path.display()
        ))
    })?;
    Ok(Some(text))
}

fn parse_toml_spanned<T: for<'de> Deserialize<'de>>(
    path: &Path,
    src: &str,
) -> Result<T, OffrigError> {
    toml::from_str::<T>(src).map_err(|err| {
        let (line, col) = err
            .span()
            .map(|span| byte_offset_to_line_col(src, span.start))
            .unwrap_or((1, 1));
        OffrigError::Config(format!(
            "{}:{line}:{col}: {}",
            path.display(),
            err.message()
        ))
    })
}

fn spanned_error(path: &Path, src: &str, offset: usize, message: impl AsRef<str>) -> OffrigError {
    let (line, col) = byte_offset_to_line_col(src, offset);
    OffrigError::Config(format!(
        "{}:{line}:{col}: {}",
        path.display(),
        message.as_ref()
    ))
}

/// Convert a 0-based byte offset into 1-based `(line, col)` coordinates.
pub fn byte_offset_to_line_col(src: &str, byte_idx: usize) -> (usize, usize) {
    let clamped = byte_idx.min(src.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in src.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

// ---------------------------------------------------------------------------
// Per-layer security & semantic validation
// ---------------------------------------------------------------------------

fn validate_user_config(path: &Path, src: &str, cfg: &UserConfigFile) -> Result<(), OffrigError> {
    if let Some(rig) = &cfg.default_rig
        && rig.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            rig.span().start,
            "`default_rig` must not be empty",
        ));
    }
    for (name, rig) in &cfg.rigs {
        if name.trim().is_empty() {
            return Err(spanned_error(
                path,
                src,
                rig.span().start,
                "Rig name must not be empty",
            ));
        }
        let provider = rig.get_ref().provider.get_ref().as_str();
        if !matches!(provider, "local" | "ssh" | "daytona") {
            return Err(spanned_error(
                path,
                src,
                rig.get_ref().provider.span().start,
                format!(
                    "unknown provider `{provider}` for Rig `{name}` (expected \"local\", \"ssh\", or \"daytona\")"
                ),
            ));
        }
        if let Some(api_key) = &rig.get_ref().api_key {
            validate_secret_def(path, src, &format!("rigs.{name}.api_key"), api_key)?;
        }
    }
    for (name, def) in &cfg.secrets {
        validate_secret_name(path, src, def.span().start, name)?;
        validate_secret_def(path, src, &format!("secrets.{name}"), def)?;
    }
    if let Some(git) = &cfg.git {
        for host in &git.credential_hosts {
            if host.get_ref().trim().is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    host.span().start,
                    "`git.credential_hosts` entries must not be empty",
                ));
            }
        }
    }
    Ok(())
}

fn validate_repo_config(path: &Path, src: &str, cfg: &RepoConfigFile) -> Result<(), OffrigError> {
    if let Some(s) = &cfg.secrets {
        return Err(spanned_error(
            path,
            src,
            s.span().start,
            "`[secrets.*]` definitions are forbidden in checked-in `offrig.toml` (ADR-0005); \
             define secret resolvers in `~/.config/offrig/config.toml` or gitignored `offrig.local.toml` \
             and reference names via `[run] secrets = [...]`",
        ));
    }
    if let Some(r) = &cfg.rigs {
        return Err(spanned_error(
            path,
            src,
            r.span().start,
            "`[rigs.*]` definitions are forbidden in checked-in `offrig.toml` (ADR-0005); \
             define Rigs in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(g) = &cfg.git {
        return Err(spanned_error(
            path,
            src,
            g.span().start,
            "`[git]` credential host opt-ins are forbidden in checked-in `offrig.toml` (ADR-0005); \
             configure `[git] credential_hosts` in `~/.config/offrig/config.toml` or `offrig.local.toml`",
        ));
    }
    if let Some(a) = &cfg.allow_host_docker {
        return Err(spanned_error(
            path,
            src,
            a.span().start,
            "`allow_host_docker` is forbidden in checked-in `offrig.toml` (ADR-0005); \
             enable it under `[rigs.<name>]` in `~/.config/offrig/config.toml`",
        ));
    }
    if let Some(run) = &cfg.run
        && let Some(a) = &run.allow_host_docker
    {
        return Err(spanned_error(
            path,
            src,
            a.span().start,
            "`allow_host_docker` is forbidden in checked-in `offrig.toml` (ADR-0005); \
             enable it under `[rigs.<name>]` in `~/.config/offrig/config.toml`",
        ));
    }
    Ok(())
}

fn validate_local_repo_config(
    path: &Path,
    src: &str,
    cfg: &LocalRepoConfigFile,
) -> Result<(), OffrigError> {
    if let Some(r) = &cfg.rigs {
        return Err(spanned_error(
            path,
            src,
            r.span().start,
            "`[rigs.*]` definitions are not allowed in `offrig.local.toml`; \
             define Rigs in `~/.config/offrig/config.toml`",
        ));
    }
    for (name, def) in &cfg.secrets {
        validate_secret_name(path, src, def.span().start, name)?;
        validate_secret_def(path, src, &format!("secrets.{name}"), def)?;
    }
    if let Some(git) = &cfg.git {
        for host in &git.credential_hosts {
            if host.get_ref().trim().is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    host.span().start,
                    "`git.credential_hosts` entries must not be empty",
                ));
            }
        }
    }
    Ok(())
}

fn validate_secret_name(
    path: &Path,
    src: &str,
    offset: usize,
    name: &str,
) -> Result<(), OffrigError> {
    if name.is_empty() || name.contains('=') || name.contains('\0') || name.contains('!') {
        return Err(spanned_error(
            path,
            src,
            offset,
            format!("invalid secret name `{name}`"),
        ));
    }
    Ok(())
}

fn validate_secret_def(
    path: &Path,
    src: &str,
    label: &str,
    def: &Spanned<SecretDefFile>,
) -> Result<(), OffrigError> {
    let inner = def.get_ref();
    let count = usize::from(inner.env.is_some())
        + usize::from(inner.file.is_some())
        + usize::from(inner.cmd.is_some());
    if count != 1 {
        return Err(spanned_error(
            path,
            src,
            def.span().start,
            format!("`{label}` must specify exactly one of `env`, `file`, or `cmd`"),
        ));
    }
    if let Some(env_var) = &inner.env
        && env_var.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            env_var.span().start,
            format!("`{label}.env` must not be empty"),
        ));
    }
    if let Some(file) = &inner.file
        && file.get_ref().trim().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            file.span().start,
            format!("`{label}.file` must not be empty"),
        ));
    }
    if let Some(cmd) = &inner.cmd
        && cmd.get_ref().is_empty()
    {
        return Err(spanned_error(
            path,
            src,
            cmd.span().start,
            format!("`{label}.cmd` must contain at least one executable argument"),
        ));
    }
    Ok(())
}

/// Validate a single system package name (`^[a-z0-9][a-z0-9+.\-]+(:[a-z0-9-]+)?(=[A-Za-z0-9.+:~-]+)?$`),
/// preventing shell/Dockerfile injection.
pub fn is_valid_package_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }

    let (before_ver, version) = match token.split_once('=') {
        Some((l, r)) => (l, Some(r)),
        None => (token, None),
    };
    let (pkg_name, arch_qual) = match before_ver.split_once(':') {
        Some((l, r)) => (l, Some(r)),
        None => (before_ver, None),
    };

    if pkg_name.len() < 2 {
        return false;
    }
    if !pkg_name.as_bytes()[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-'))
    {
        return false;
    }

    if let Some(arch) = arch_qual
        && (arch.is_empty()
            || !arch
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')))
    {
        return false;
    }

    if let Some(ver) = version
        && (ver.is_empty()
            || !ver
                .bytes()
                .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b':' | b'~' | b'-')))
    {
        return false;
    }

    true
}

fn validate_worktree_relative_path(raw: &str, field_name: &str) -> Result<(), String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(format!("`{field_name}` entry must not be empty"));
    }
    if raw.contains('\0') {
        return Err(format!("`{field_name}` entry must not contain NUL bytes"));
    }
    if raw.starts_with('/') {
        return Err(format!(
            "`{field_name}` entry `{raw}` must be relative to the Worktree root (no leading `/`)"
        ));
    }
    if raw.contains('\\') {
        return Err(format!(
            "`{field_name}` entry `{raw}` must use POSIX `/` separators"
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("`{field_name}` entry `{raw}` has an empty path"));
    }
    for (idx, seg) in trimmed.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "`{field_name}` entry `{raw}` escapes or contains invalid segment `{seg}`"
            ));
        }
        if idx == 0 && seg == ".git" {
            return Err(format!(
                "`{field_name}` entry `{raw}` must not target `.git`"
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Layer merger
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ConfigLayerMerger {
    layers: LoadedConfigLayers,
    default_rig: Option<String>,
    repo_rig: Option<String>,
    local_rig: Option<String>,
    env_source: BaseImageSource,
    packages: Vec<String>,
    setup: Option<String>,
    deps_enabled: bool,
    deps_enabled_set: bool,
    deps_auto_update: bool,
    deps_lockfiles: Option<(PathBuf, usize, usize, Vec<String>)>,
    deps_command: Option<(PathBuf, usize, usize, String)>,
    sync_remote_only: Vec<String>,
    sync_include: Vec<String>,
    sync_git: SyncGitMode,
    sync_git_max_bytes: Option<u64>,
    resources: ResolvedResourcesConfig,
    run_docker: DockerMode,
    run_secrets: Vec<String>,
    run_ports: Vec<PortMapping>,
    run_env: BTreeMap<String, EnvDirective>,
    configured_rigs: BTreeMap<String, String>,
    configured_secrets: Vec<String>,
    git_credential_hosts: Vec<String>,
}

impl ConfigLayerMerger {
    fn apply_user(
        &mut self,
        path: &Path,
        src: &str,
        cfg: UserConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.default_rig {
            self.default_rig = Some(rig.into_inner());
        }
        for (name, rig) in cfg.rigs {
            self.configured_rigs
                .insert(name, rig.into_inner().provider.into_inner());
        }
        for name in cfg.secrets.keys() {
            if !self.configured_secrets.contains(name) {
                self.configured_secrets.push(name.clone());
            }
        }
        if let Some(git) = cfg.git {
            for host in git.credential_hosts {
                let h = host.into_inner();
                if !self.git_credential_hosts.contains(&h) {
                    self.git_credential_hosts.push(h);
                }
            }
        }
        if let Some(defaults) = cfg.defaults {
            self.apply_sections(
                path,
                src,
                defaults.env,
                defaults.deps,
                defaults.sync,
                defaults.resources,
                defaults.run,
            )?;
        }
        Ok(())
    }

    fn apply_repo(
        &mut self,
        path: &Path,
        src: &str,
        cfg: RepoConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.rig {
            let val = rig.get_ref().trim();
            if val.is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    rig.span().start,
                    "`rig` must not be empty",
                ));
            }
            self.repo_rig = Some(val.to_string());
        }
        self.apply_sections(
            path,
            src,
            cfg.env,
            cfg.deps,
            cfg.sync,
            cfg.resources,
            cfg.run.map(Into::into),
        )
    }

    fn apply_local_repo(
        &mut self,
        path: &Path,
        src: &str,
        cfg: LocalRepoConfigFile,
    ) -> Result<(), OffrigError> {
        if let Some(rig) = cfg.rig {
            let val = rig.get_ref().trim();
            if val.is_empty() {
                return Err(spanned_error(
                    path,
                    src,
                    rig.span().start,
                    "`rig` must not be empty",
                ));
            }
            self.local_rig = Some(val.to_string());
        }
        for name in cfg.secrets.keys() {
            if !self.configured_secrets.contains(name) {
                self.configured_secrets.push(name.clone());
            }
        }
        if let Some(git) = cfg.git {
            for host in git.credential_hosts {
                let h = host.into_inner();
                if !self.git_credential_hosts.contains(&h) {
                    self.git_credential_hosts.push(h);
                }
            }
        }
        self.apply_sections(
            path,
            src,
            cfg.env,
            cfg.deps,
            cfg.sync,
            cfg.resources,
            cfg.run,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_sections(
        &mut self,
        path: &Path,
        src: &str,
        env: Option<EnvSection>,
        deps: Option<DepsSection>,
        sync: Option<SyncSection>,
        resources: Option<ResourcesSection>,
        run: Option<RunSection>,
    ) -> Result<(), OffrigError> {
        if let Some(env) = env {
            self.apply_env(path, src, env)?;
        }
        if let Some(deps) = deps {
            self.apply_deps(path, src, deps)?;
        }
        if let Some(sync) = sync {
            self.apply_sync(path, src, sync)?;
        }
        if let Some(resources) = resources {
            self.apply_resources(path, src, resources)?;
        }
        if let Some(run) = run {
            self.apply_run(path, src, run)?;
        }
        Ok(())
    }

    fn apply_env(&mut self, path: &Path, src: &str, env: EnvSection) -> Result<(), OffrigError> {
        if let (Some(_img), Some(df)) = (&env.image, &env.dockerfile) {
            return Err(spanned_error(
                path,
                src,
                df.span().start,
                "`env.image` and `env.dockerfile` are mutually exclusive",
            ));
        }
        if let Some(img) = env.image {
            let trimmed = img.get_ref().trim();
            if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
                return Err(spanned_error(
                    path,
                    src,
                    img.span().start,
                    "`env.image` must be a non-empty single-line OCI image reference",
                ));
            }
            self.env_source = BaseImageSource::Image {
                image: trimmed.to_string(),
            };
        }
        if let Some(df) = env.dockerfile {
            let raw = df.get_ref().trim();
            validate_worktree_relative_path(raw, "env.dockerfile")
                .map_err(|msg| spanned_error(path, src, df.span().start, msg))?;
            self.env_source = BaseImageSource::Dockerfile {
                dockerfile: raw.to_string(),
            };
        }
        if let Some(pkgs) = env.packages {
            for item in pkgs {
                let raw = item.get_ref().as_str();
                let (negated, token) = match raw.strip_prefix('!') {
                    Some(t) => (true, t),
                    None => (false, raw),
                };
                if !is_valid_package_token(token) {
                    return Err(spanned_error(
                        path,
                        src,
                        item.span().start,
                        format!(
                            "invalid package token `{raw}` in `env.packages` \
                             (expected Debian/Alpine/RPM package name `[a-z0-9][a-z0-9+.-]+`)"
                        ),
                    ));
                }
                if negated {
                    self.packages.retain(|p| p != token);
                } else if !self.packages.iter().any(|p| p == token) {
                    self.packages.push(token.to_string());
                }
            }
        }
        if let Some(setup) = env.setup {
            let val = setup.get_ref().trim();
            if val.is_empty() {
                self.setup = None;
            } else {
                self.setup = Some(setup.into_inner());
            }
        }
        Ok(())
    }

    fn apply_deps(&mut self, path: &Path, src: &str, deps: DepsSection) -> Result<(), OffrigError> {
        if let Some(enabled) = deps.enabled {
            self.deps_enabled = *enabled.get_ref();
            self.deps_enabled_set = true;
        }
        if let Some(auto_update) = deps.auto_update {
            self.deps_auto_update = *auto_update.get_ref();
        }
        if let Some(lockfiles) = deps.lockfiles {
            let (line, col) = byte_offset_to_line_col(src, lockfiles.span().start);
            let mut validated = Vec::new();
            for entry in lockfiles.into_inner() {
                let raw = entry.get_ref().as_str();
                validate_worktree_relative_path(raw, "deps.lockfiles")
                    .map_err(|msg| spanned_error(path, src, entry.span().start, msg))?;
                if !validated.iter().any(|p| p == raw) {
                    validated.push(raw.to_string());
                }
            }
            self.deps_lockfiles = Some((path.to_path_buf(), line, col, validated));
        }
        if let Some(command) = deps.command {
            let (line, col) = byte_offset_to_line_col(src, command.span().start);
            self.deps_command = Some((path.to_path_buf(), line, col, command.into_inner()));
        }
        Ok(())
    }

    fn apply_sync(&mut self, path: &Path, src: &str, sync: SyncSection) -> Result<(), OffrigError> {
        if let Some(remote_only) = sync.remote_only {
            for item in remote_only {
                let raw = item.get_ref().as_str();
                RemoteOnlyRules::validate_pattern(raw)
                    .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
                // Concatenate in layer order without string cancellation so `!` negation
                // evaluates against both built-ins and prior layers cleanly.
                self.sync_remote_only.push(raw.to_string());
            }
        }
        if let Some(include) = sync.include {
            for item in include {
                let raw = item.get_ref().as_str();
                let (negated, body) = match raw.strip_prefix('!') {
                    Some(t) => (true, t),
                    None => (false, raw),
                };
                // Validate BEFORE `!` cancellation so checked-in `offrig.toml` can never
                // reference escaping or `.git` paths even if later negated.
                validate_worktree_relative_path(body, "sync.include")
                    .map_err(|msg| spanned_error(path, src, item.span().start, msg))?;
                if negated {
                    self.sync_include.retain(|p| p != body);
                } else if !self.sync_include.iter().any(|p| p == body) {
                    self.sync_include.push(body.to_string());
                }
            }
        }
        if let Some(git) = sync.git {
            self.sync_git = match git.get_ref().as_str() {
                "auto" => SyncGitMode::Auto,
                "full" => SyncGitMode::Full,
                "off" => SyncGitMode::Off,
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        git.span().start,
                        format!(
                            "invalid `sync.git` value `{other}` (expected \"auto\", \"full\", or \"off\")"
                        ),
                    ));
                }
            };
        }
        if let Some(max_bytes) = sync.git_max_bytes {
            self.sync_git_max_bytes = Some(*max_bytes.get_ref());
        }
        Ok(())
    }

    fn apply_resources(
        &mut self,
        path: &Path,
        src: &str,
        resources: ResourcesSection,
    ) -> Result<(), OffrigError> {
        if let Some(cpu) = resources.cpu {
            if *cpu.get_ref() < 1 {
                return Err(spanned_error(
                    path,
                    src,
                    cpu.span().start,
                    "`resources.cpu` must be at least 1",
                ));
            }
            self.resources.cpu = Some(*cpu.get_ref());
        }
        if let Some(mem) = resources.memory_mib {
            if *mem.get_ref() < MIN_MEMORY_MIB {
                return Err(spanned_error(
                    path,
                    src,
                    mem.span().start,
                    format!("`resources.memory_mib` must be at least {MIN_MEMORY_MIB} MiB"),
                ));
            }
            self.resources.memory_mib = Some(*mem.get_ref());
        }
        if let Some(disk) = resources.disk_mib {
            if *disk.get_ref() == 0 {
                return Err(spanned_error(
                    path,
                    src,
                    disk.span().start,
                    "`resources.disk_mib` must be greater than zero",
                ));
            }
            self.resources.disk_mib = Some(*disk.get_ref());
        }
        if let Some(idle) = resources.idle_minutes {
            self.resources.idle_minutes = Some(*idle.get_ref());
        }
        Ok(())
    }

    fn apply_run(&mut self, path: &Path, src: &str, run: RunSection) -> Result<(), OffrigError> {
        if let Some(docker) = run.docker {
            self.run_docker = match docker.get_ref().as_str() {
                "off" => DockerMode::Off,
                "dind" => DockerMode::Dind,
                "host" => DockerMode::Host,
                other => {
                    return Err(spanned_error(
                        path,
                        src,
                        docker.span().start,
                        format!(
                            "invalid `run.docker` value `{other}` (expected \"off\", \"dind\", or \"host\")"
                        ),
                    ));
                }
            };
        }
        if let Some(secrets) = run.secrets {
            for item in secrets {
                let raw = item.get_ref().as_str();
                let (negated, name) = match raw.strip_prefix('!') {
                    Some(t) => (true, t),
                    None => (false, raw),
                };
                validate_secret_name(path, src, item.span().start, name)?;
                if negated {
                    self.run_secrets.retain(|s| s != name);
                } else if !self.run_secrets.iter().any(|s| s == name) {
                    self.run_secrets.push(name.to_string());
                }
            }
        }
        if let Some(ports) = run.ports {
            for item in ports {
                let offset = item.span().start;
                match item.into_inner() {
                    PortSpecInput::Number(p) => {
                        if p == 0 {
                            return Err(spanned_error(
                                path,
                                src,
                                offset,
                                "`run.ports` port number must be in 1..=65535",
                            ));
                        }
                        let mapping = PortMapping {
                            local: p,
                            remote: p,
                        };
                        if !self.run_ports.contains(&mapping) {
                            self.run_ports.push(mapping);
                        }
                    }
                    PortSpecInput::Spec(spec) => {
                        apply_port_spec_str(&mut self.run_ports, &spec)
                            .map_err(|msg| spanned_error(path, src, offset, msg))?;
                    }
                }
            }
        }
        if let Some(env_map) = run.env {
            for (key, val) in env_map {
                if key.is_empty() || key.contains('=') || key.contains('\0') {
                    return Err(spanned_error(
                        path,
                        src,
                        val.span().start,
                        format!("invalid environment variable name `{key}` in `[run.env]`"),
                    ));
                }
                let offset = val.span().start;
                match val.into_inner() {
                    EnvEntryValue::Bool(true) => {
                        self.run_env.insert(key, EnvDirective::Passthrough);
                    }
                    EnvEntryValue::Bool(false) => {
                        self.run_env.remove(&key);
                    }
                    EnvEntryValue::Literal(lit) => {
                        if lit.contains('\0') {
                            return Err(spanned_error(
                                path,
                                src,
                                offset,
                                format!("`run.env.{key}` must not contain NUL bytes"),
                            ));
                        }
                        self.run_env
                            .insert(key, EnvDirective::Literal { value: lit });
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<ResolvedConfig, OffrigError> {
        self.packages.sort();
        self.packages.dedup();

        let deps_enabled = if self.deps_enabled_set {
            self.deps_enabled
        } else {
            true
        };

        let deps_lockfiles = match self.deps_lockfiles {
            Some((path, line, col, list)) => {
                if deps_enabled && list.is_empty() {
                    return Err(OffrigError::Config(format!(
                        "{}:{line}:{col}: `deps.lockfiles` cannot be empty when `[deps]` is enabled \
                         (use `[deps] enabled = false` to disable dependency Snapshots)",
                        path.display()
                    )));
                }
                Some(list)
            }
            None => None,
        };

        let deps_command = match self.deps_command {
            Some((path, line, col, cmd)) => {
                if deps_enabled && cmd.trim().is_empty() {
                    return Err(OffrigError::Config(format!(
                        "{}:{line}:{col}: `deps.command` cannot be empty when `[deps]` is enabled \
                         (use `[deps] enabled = false` to disable dependency Snapshots)",
                        path.display()
                    )));
                }
                Some(cmd)
            }
            None => None,
        };

        Ok(ResolvedConfig {
            layers: self.layers,
            default_rig: self.default_rig,
            repo_rig: self.repo_rig,
            local_rig: self.local_rig,
            env: ResolvedEnvConfig {
                source: self.env_source,
                packages: self.packages,
                setup: self.setup,
            },
            deps: ResolvedDepsConfig {
                enabled: deps_enabled,
                auto_update: self.deps_auto_update,
                lockfiles: deps_lockfiles,
                command: deps_command,
            },
            sync: ResolvedSyncConfig {
                remote_only: self.sync_remote_only,
                include: self.sync_include,
                git: self.sync_git,
                git_max_bytes: self.sync_git_max_bytes.unwrap_or(DEFAULT_GIT_MAX_BYTES),
            },
            resources: self.resources,
            run: ResolvedRunConfig {
                docker: self.run_docker,
                secrets: self.run_secrets,
                ports: self.run_ports,
                env: self.run_env,
            },
            configured_rigs: self.configured_rigs,
            configured_secrets: self.configured_secrets,
            git_credential_hosts: self.git_credential_hosts,
        })
    }
}

fn parse_port_u16(raw: &str) -> Result<u16, String> {
    let p: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port `{raw}` in `run.ports` (expected 1..=65535)"))?;
    if p == 0 {
        return Err("`run.ports` port number must be in 1..=65535".to_string());
    }
    Ok(p)
}

fn apply_port_spec_str(ports: &mut Vec<PortMapping>, raw: &str) -> Result<(), String> {
    let (negated, body) = match raw.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if body.is_empty() {
        return Err(format!("invalid port specification `{raw}` in `run.ports`"));
    }

    if let Some((left, right)) = body.split_once(':') {
        let local = parse_port_u16(left)?;
        let remote = parse_port_u16(right)?;
        let mapping = PortMapping { local, remote };
        if negated {
            ports.retain(|m| *m != mapping);
        } else if !ports.contains(&mapping) {
            ports.push(mapping);
        }
    } else {
        let p = parse_port_u16(body)?;
        if negated {
            ports.retain(|m| m.remote != p);
        } else {
            let mapping = PortMapping {
                local: p,
                remote: p,
            };
            if !ports.contains(&mapping) {
                ports.push(mapping);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-cfg-unit-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn user_config_lookup_order_offrig_config_xdg_and_home() {
        let tmp = TempDir::new("lookup");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();

        // Explicit missing OFFRIG_CONFIG fails fast naming OFFRIG_CONFIG and path.
        let missing = tmp.path.join("missing.toml");
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, missing.to_string_lossy().into_owned())]);
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains(ENV_OFFRIG_CONFIG));
        assert!(err.to_string().contains("missing.toml"));

        // OFFRIG_CONFIG=/dev/null gives clean isolated empty config.
        let env_null = HashMap::from([(ENV_OFFRIG_CONFIG, "/dev/null".to_string())]);
        let cfg_null = ResolvedConfig::load_with_env(&repo, |k| env_null.get(k).cloned()).unwrap();
        assert_eq!(cfg_null.effective_rig(None), "local");

        // Implicit missing HOME/.config/offrig/config.toml is absent (not an error).
        let empty_home = tmp.path.join("empty-home");
        fs::create_dir_all(&empty_home).unwrap();
        let env_empty_home = HashMap::from([("HOME", empty_home.to_string_lossy().into_owned())]);
        let cfg_empty =
            ResolvedConfig::load_with_env(&repo, |k| env_empty_home.get(k).cloned()).unwrap();
        assert_eq!(cfg_empty.layers.user_global, None);
        assert_eq!(cfg_empty.effective_rig(None), "local");

        // Absolute XDG_CONFIG_HOME overrides HOME/.config.
        let xdg = tmp.path.join("xdg");
        let home = tmp.path.join("home");
        fs::create_dir_all(xdg.join("offrig")).unwrap();
        fs::create_dir_all(home.join(".config/offrig")).unwrap();
        fs::write(
            xdg.join("offrig/config.toml"),
            "default_rig = \"xdg-rig\"\n",
        )
        .unwrap();
        fs::write(
            home.join(".config/offrig/config.toml"),
            "default_rig = \"home-rig\"\n",
        )
        .unwrap();

        let env_xdg = HashMap::from([
            ("XDG_CONFIG_HOME", xdg.to_string_lossy().into_owned()),
            ("HOME", home.to_string_lossy().into_owned()),
        ]);
        let cfg_xdg = ResolvedConfig::load_with_env(&repo, |k| env_xdg.get(k).cloned()).unwrap();
        assert_eq!(cfg_xdg.default_rig.as_deref(), Some("xdg-rig"));

        // Relative XDG_CONFIG_HOME is ignored per XDG spec, falling back to HOME/.config.
        let env_rel_xdg = HashMap::from([
            ("XDG_CONFIG_HOME", "relative/xdg".to_string()),
            ("HOME", home.to_string_lossy().into_owned()),
        ]);
        let cfg_home =
            ResolvedConfig::load_with_env(&repo, |k| env_rel_xdg.get(k).cloned()).unwrap();
        assert_eq!(cfg_home.default_rig.as_deref(), Some("home-rig"));
    }

    #[test]
    fn enforces_unknown_keys_and_adr_0005_trust_boundary_with_file_line_col() {
        let tmp = TempDir::new("adr0005");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, "/dev/null".to_string())]);

        // Unknown key reports exact line:col.
        fs::write(repo.join("offrig.toml"), "[env]\nunknown_key = 1\n").unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("offrig.toml:2:1:"), "msg={msg}");

        // Checked-in [secrets.*] rejected.
        fs::write(
            repo.join("offrig.toml"),
            "\n[secrets.NPM_TOKEN]\ncmd = [\"op\", \"read\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");
        assert!(err.to_string().contains("ADR-0005"), "err={err}");

        // Checked-in [rigs.*] rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[rigs.local]\nprovider = \"local\"\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:1:"), "err={err}");

        // Checked-in [run] allow_host_docker rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[run]\nallow_host_docker = true\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // Escaping sync.include rejected BEFORE `!` cancellation.
        fs::write(
            repo.join("offrig.toml"),
            "[sync]\ninclude = [\"../secret\", \"!../secret\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // Shell injection in env.packages rejected.
        fs::write(
            repo.join("offrig.toml"),
            "[env]\npackages = [\"curl; rm -rf /\"]\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("offrig.toml:2:"), "err={err}");

        // offrig.local.toml rejects [rigs.*] while allowing [secrets.*].
        fs::write(repo.join("offrig.toml"), "").unwrap();
        fs::write(
            repo.join("offrig.local.toml"),
            "[rigs.box]\nprovider = \"ssh\"\n",
        )
        .unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(
            err.to_string().contains("offrig.local.toml:1:"),
            "err={err}"
        );
    }

    #[test]
    fn merges_three_layers_scalars_lists_negation_env_map_ports_and_activation_guards() {
        let tmp = TempDir::new("merge");
        let user_cfg = tmp.path.join("config.toml");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();

        fs::write(
            &user_cfg,
            r#"
default_rig = "daytona"

[rigs.local]
provider = "local"
allow_host_docker = true

[rigs.daytona]
provider = "daytona"
api_key = { env = "DAYTONA_API_KEY" }

[secrets.NPM_TOKEN]
env = "NPM_TOKEN"

[git]
credential_hosts = ["github.com"]

[defaults.env]
packages = ["ripgrep", "jq"]

[defaults.sync]
remote_only = ["dist/"]

[defaults.resources]
cpu = 2
memory_mib = 2048

[defaults.run]
ports = [3000, "8080:80"]

[defaults.run.env]
RUST_LOG = true
CI = "1"
DROP_ME = "from-global"
"#,
        )
        .unwrap();

        fs::write(
            repo.join("offrig.toml"),
            r#"
rig = "local"

[env]
packages = ["!jq", "libpq-dev"]
setup = "echo setup"

[deps]
enabled = false

[sync]
remote_only = ["!dist/keep.js", "**/.cache-extra"]

[resources]
cpu = 4

[run]
ports = ["!3000", "9000:9000"]

[run.env]
DROP_ME = false
CI = "repo"
APP_ENV = "test"
"#,
        )
        .unwrap();

        fs::write(
            repo.join("offrig.local.toml"),
            r#"
[resources]
memory_mib = 4096

[run]
ports = ["!8080:80", "!9000"]

[run.env]
LOCAL_ONLY = true
"#,
        )
        .unwrap();

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
        let resolved = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();

        assert_eq!(resolved.effective_rig(None), "local");
        assert_eq!(resolved.effective_rig(Some("homelab")), "homelab");
        assert_eq!(resolved.env.packages, vec!["libpq-dev", "ripgrep"]);
        assert_eq!(resolved.env.setup.as_deref(), Some("echo setup"));
        assert!(!resolved.deps.enabled);
        assert_eq!(
            resolved.sync.remote_only,
            vec!["dist/", "!dist/keep.js", "**/.cache-extra"]
        );
        assert_eq!(resolved.resources.cpu, Some(4));
        assert_eq!(resolved.resources.memory_mib, Some(4096));
        assert!(resolved.run.ports.is_empty());

        // Inactive M3-M5 definitions in user config pass activation for `local` Rig.
        resolved.validate_m2_activation("local").unwrap();

        // Non-local Rig fails fast.
        assert!(resolved.validate_m2_activation("daytona").is_err());

        // Resolve [run.env] overlaid by CLI -e flags.
        let proc_env = HashMap::from([
            ("RUST_LOG", "debug".to_string()),
            ("LOCAL_ONLY", "yes".to_string()),
        ]);
        let final_env = resolved
            .resolve_run_env(&["CI=cli".to_string()], |k| proc_env.get(k).cloned())
            .unwrap();
        assert_eq!(
            final_env,
            vec![
                ("APP_ENV".to_string(), "test".to_string()),
                ("CI".to_string(), "cli".to_string()),
                ("LOCAL_ONLY".to_string(), "yes".to_string()),
                ("RUST_LOG".to_string(), "debug".to_string()),
            ]
        );
    }

    #[test]
    fn rejects_empty_deps_when_enabled_but_allows_when_disabled() {
        let tmp = TempDir::new("deps-empty");
        let repo = tmp.path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, "/dev/null".to_string())]);

        fs::write(repo.join("offrig.toml"), "[deps]\ncommand = \"   \"\n").unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("deps.command"));

        fs::write(repo.join("offrig.toml"), "[deps]\nlockfiles = []\n").unwrap();
        let err = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains("deps.lockfiles"));

        fs::write(
            repo.join("offrig.toml"),
            "[deps]\nenabled = false\ncommand = \"\"\nlockfiles = []\n",
        )
        .unwrap();
        let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();
        assert!(!cfg.deps.enabled);
    }
}
