//! Comment-preserving, atomic `toml_edit` persistence for user-global
//! `~/.config/offrig/config.toml` (`offrig rig add|rm|default`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{FlockOperation, flock};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value, value};

use crate::config::{
    ResolvedTelemetryConfig, RigConfig, RigProviderConfig, SecretSource, validate_rig_name,
    validate_user_config_text,
};
use crate::error::OffrigError;
use crate::flock::FlockGuard;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Outcome returned by [`upsert_rig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertRigOutcome {
    pub path: PathBuf,
    pub replaced_existing: bool,
    pub default_set: bool,
}

/// Outcome returned by [`remove_rig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveRigOutcome {
    pub path: PathBuf,
    pub reverted_local_to_implicit: bool,
    pub cleared_default: bool,
}

/// Outcome returned by [`set_default_rig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDefaultOutcome {
    pub path: PathBuf,
    pub previous_default: Option<String>,
}

/// Insert or replace `[rigs.<name>]` in `config_path`, preserving existing comments
/// and formatting via `toml_edit`, validating the rendered document, and persisting atomically.
pub fn upsert_rig(
    config_path: &Path,
    rig: &RigConfig,
    set_default: bool,
    force: bool,
) -> Result<UpsertRigOutcome, OffrigError> {
    validate_rig_name(&rig.name).map_err(OffrigError::Config)?;

    edit_config_locked(config_path, |doc| {
        let already_exists = doc
            .get("rigs")
            .and_then(Item::as_table_like)
            .is_some_and(|rigs| rigs.contains_key(&rig.name));

        if already_exists && !force {
            return Err(OffrigError::Config(format!(
                "Rig `{}` already exists in `{}` (pass `--force` to overwrite)",
                rig.name,
                config_path.display()
            )));
        }

        if !doc.contains_key("rigs") {
            let mut rigs_table = Table::new();
            rigs_table.set_implicit(true);
            doc["rigs"] = Item::Table(rigs_table);
        }
        let rigs_table = doc["rigs"].as_table_mut().ok_or_else(|| {
            OffrigError::Config(format!(
                "`{}`: expected `[rigs]` to be a TOML table",
                config_path.display()
            ))
        })?;
        rigs_table.set_implicit(true);

        let rig_table = build_rig_table(rig);
        rigs_table.insert(&rig.name, Item::Table(rig_table));

        if set_default {
            doc["default_rig"] = value(rig.name.as_str());
        }

        Ok(UpsertRigOutcome {
            path: config_path.to_path_buf(),
            replaced_existing: already_exists,
            default_set: set_default,
        })
    })
}

/// Remove `[rigs.<name>]` from `config_path`.
///
/// - Refuses removing implicit `local` when `[rigs.local]` is not present.
/// - For explicit `[rigs.local]`, removes the override (reverting `local` to implicit defaults).
/// - Refuses removing the active `default_rig` unless `force` is `true` (in which case
///   `default_rig` is cleared, reverting the default back to `local`).
pub fn remove_rig(
    config_path: &Path,
    name: &str,
    force: bool,
) -> Result<RemoveRigOutcome, OffrigError> {
    validate_rig_name(name).map_err(OffrigError::Config)?;

    edit_config_locked(config_path, |doc| {
        let exists = doc
            .get("rigs")
            .and_then(Item::as_table_like)
            .is_some_and(|rigs| rigs.contains_key(name));

        if !exists {
            if name == "local" {
                return Err(OffrigError::Config(
                    "Rig `local` is built-in (implicit) and has no explicit `[rigs.local]` override to remove"
                        .to_string(),
                ));
            }
            return Err(OffrigError::Config(format!(
                "Rig `{name}` is not configured in `{}`",
                config_path.display()
            )));
        }

        let current_default = doc
            .get("default_rig")
            .and_then(Item::as_str)
            .map(str::to_owned);

        let mut cleared_default = false;
        if current_default.as_deref() == Some(name) {
            if !force {
                return Err(OffrigError::Config(format!(
                    "Rig `{name}` is currently the active `default_rig` (pass `--force` to remove it \
                     and reset `default_rig` to `local`, or run `offrig rig default <other>` first)"
                )));
            }
            doc.remove("default_rig");
            cleared_default = true;
        }

        if let Some(rigs_table) = doc.get_mut("rigs").and_then(Item::as_table_like_mut) {
            rigs_table.remove(name);
        }

        Ok(RemoveRigOutcome {
            path: config_path.to_path_buf(),
            reverted_local_to_implicit: name == "local",
            cleared_default,
        })
    })
}

/// Set `default_rig = "<name>"` in `config_path` after verifying `<name>` is configured or `"local"`.
pub fn set_default_rig(config_path: &Path, name: &str) -> Result<SetDefaultOutcome, OffrigError> {
    validate_rig_name(name).map_err(OffrigError::Config)?;

    edit_config_locked(config_path, |doc| {
        let exists = doc
            .get("rigs")
            .and_then(Item::as_table_like)
            .is_some_and(|rigs| rigs.contains_key(name));

        if name != "local" && !exists {
            return Err(OffrigError::Config(format!(
                "cannot set default Rig to unknown Rig `{name}` (run `offrig rig ls` or `offrig rig add {name} ...` first)"
            )));
        }

        let previous_default = doc
            .get("default_rig")
            .and_then(Item::as_str)
            .map(str::to_owned);

        doc["default_rig"] = value(name);

        Ok(SetDefaultOutcome {
            path: config_path.to_path_buf(),
            previous_default,
        })
    })
}

/// Target channel selector for [`set_telemetry_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryChannelScope {
    All,
    UsageOnly,
    ErrorsOnly,
}

/// Atomically update `[telemetry]` in user-global `config_path` via comment-preserving `toml_edit`,
/// preserving symlinks, collapsing to `enabled = false` when disabling the last active channel,
/// and validating the rendered document before writing (`ADR-0023`).
pub fn set_telemetry_config(
    config_path: &Path,
    enable: bool,
    scope: TelemetryChannelScope,
) -> Result<ResolvedTelemetryConfig, OffrigError> {
    edit_config_locked(config_path, |doc| {
        let current = {
            let existing_table = doc.get("telemetry").and_then(Item::as_table_like);
            ResolvedTelemetryConfig::from_raw(
                existing_table
                    .and_then(|t| t.get("enabled"))
                    .and_then(Item::as_bool),
                existing_table
                    .and_then(|t| t.get("usage"))
                    .and_then(Item::as_bool),
                existing_table
                    .and_then(|t| t.get("errors"))
                    .and_then(Item::as_bool),
            )
        };

        let next = match (enable, scope) {
            (true, TelemetryChannelScope::All) => ResolvedTelemetryConfig {
                enabled: true,
                usage: true,
                errors: true,
            },
            (true, TelemetryChannelScope::UsageOnly) => ResolvedTelemetryConfig {
                enabled: true,
                usage: true,
                errors: false,
            },
            (true, TelemetryChannelScope::ErrorsOnly) => ResolvedTelemetryConfig {
                enabled: true,
                usage: false,
                errors: true,
            },
            (false, TelemetryChannelScope::All) => ResolvedTelemetryConfig {
                enabled: false,
                usage: false,
                errors: false,
            },
            (false, TelemetryChannelScope::UsageOnly) => {
                let errors = current.errors;
                ResolvedTelemetryConfig {
                    enabled: errors,
                    usage: false,
                    errors,
                }
            }
            (false, TelemetryChannelScope::ErrorsOnly) => {
                let usage = current.usage;
                ResolvedTelemetryConfig {
                    enabled: usage,
                    usage,
                    errors: false,
                }
            }
        };

        if !doc.contains_key("telemetry") {
            doc["telemetry"] = Item::Table(Table::new());
        }
        let table = doc["telemetry"].as_table_mut().ok_or_else(|| {
            OffrigError::Config(format!(
                "`{}`: expected `[telemetry]` to be a TOML table",
                config_path.display()
            ))
        })?;

        if !next.enabled {
            table["enabled"] = value(false);
            table.remove("usage");
            table.remove("errors");
        } else {
            table["enabled"] = value(true);
            table["usage"] = value(next.usage);
            table["errors"] = value(next.errors);
        }

        Ok(next)
    })
}

fn build_rig_table(rig: &RigConfig) -> Table {
    let mut table = Table::new();
    match &rig.provider {
        RigProviderConfig::Local { socket } => {
            table["provider"] = value("local");
            if let Some(sock) = socket {
                table["socket"] = value(sock.as_str());
            }
            if rig.allow_host_docker {
                table["allow_host_docker"] = value(true);
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Ssh { host, socket } => {
            table["provider"] = value("ssh");
            table["host"] = value(host.as_str());
            if let Some(sock) = socket {
                table["socket"] = value(sock.as_str());
            }
            if rig.allow_host_docker {
                table["allow_host_docker"] = value(true);
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Daytona {
            api_key,
            api_url,
            target,
            auto_stop_minutes,
            auto_archive_days,
        } => {
            table["provider"] = value("daytona");
            if let Some(key) = api_key {
                table["api_key"] = Item::Value(Value::InlineTable(secret_source_inline_table(key)));
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(t) = target {
                table["target"] = value(t.as_str());
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
            if let Some(auto_stop) = auto_stop_minutes {
                table["auto_stop_minutes"] = value(i64::try_from(*auto_stop).unwrap_or(i64::MAX));
            }
            if let Some(auto_archive) = auto_archive_days {
                table["auto_archive_days"] =
                    value(i64::try_from(*auto_archive).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Boat {
            api_key,
            api_url,
            org,
            machine_type,
            no_env,
        } => {
            table["provider"] = value("boat");
            if let Some(key) = api_key {
                table["api_key"] = Item::Value(Value::InlineTable(secret_source_inline_table(key)));
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(o) = org {
                table["org"] = value(o.as_str());
            }
            if let Some(mt) = machine_type {
                table["machine_type"] = value(mt.as_str());
            }
            if !*no_env {
                table["no_env"] = value(false);
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Cloudflare {
            url,
            token,
            cf_access_client_id,
            cf_access_client_secret,
            default_disk_mib,
        } => {
            table["provider"] = value("cloudflare");
            table["url"] = value(url.as_str());
            if let Some(tok) = token {
                table["token"] = Item::Value(Value::InlineTable(secret_source_inline_table(tok)));
            }
            if let Some(id) = cf_access_client_id {
                table["cf_access_client_id"] =
                    Item::Value(Value::InlineTable(secret_source_inline_table(id)));
            }
            if let Some(sec) = cf_access_client_secret {
                table["cf_access_client_secret"] =
                    Item::Value(Value::InlineTable(secret_source_inline_table(sec)));
            }
            if let Some(disk) = default_disk_mib {
                table["default_disk_mib"] = value(i64::try_from(*disk).unwrap_or(i64::MAX));
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Modal {
            app,
            modal_environment,
            profile,
            server_url,
            token_id,
            token_secret,
            runtime,
            gpu,
            regions,
            arch,
            snapshot_ttl_days,
        } => {
            table["provider"] = value("modal");
            if let Some(a) = app {
                table["app"] = value(a.as_str());
            }
            if let Some(env_name) = modal_environment {
                table["modal_environment"] = value(env_name.as_str());
            }
            if let Some(p) = profile {
                table["profile"] = value(p.as_str());
            }
            if let Some(url) = server_url {
                table["server_url"] = value(url.as_str());
            }
            if let Some(id) = token_id {
                table["token_id"] = Item::Value(Value::InlineTable(secret_source_inline_table(id)));
            }
            if let Some(sec) = token_secret {
                table["token_secret"] =
                    Item::Value(Value::InlineTable(secret_source_inline_table(sec)));
            }
            if *runtime != crate::config::ModalRuntime::Gvisor {
                table["runtime"] = value(runtime.as_str());
            }
            if gpu.len() == 1 {
                table["gpu"] = value(gpu[0].as_str());
            } else if gpu.len() > 1 {
                let mut arr = Array::new();
                for g in gpu {
                    arr.push(g.as_str());
                }
                table["gpu"] = Item::Value(Value::Array(arr));
            }
            if !regions.is_empty() {
                let mut arr = Array::new();
                for r in regions {
                    arr.push(r.as_str());
                }
                table["regions"] = Item::Value(Value::Array(arr));
            }
            if let Some(a) = arch {
                table["arch"] = value(a.as_str());
            }
            if let Some(ttl) = snapshot_ttl_days {
                table["snapshot_ttl_days"] = value(i64::try_from(*ttl).unwrap_or(i64::MAX));
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::E2b {
            api_key,
            domain,
            api_url,
            sandbox_url,
            paused_retention_days,
        } => {
            table["provider"] = value("e2b");
            if let Some(key) = api_key {
                table["api_key"] = Item::Value(Value::InlineTable(secret_source_inline_table(key)));
            }
            if let Some(dom) = domain {
                table["domain"] = value(dom.as_str());
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(sb_url) = sandbox_url {
                table["sandbox_url"] = value(sb_url.as_str());
            }
            if let Some(days) = paused_retention_days {
                table["paused_retention_days"] = value(i64::try_from(*days).unwrap_or(i64::MAX));
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Sprites { token, api_url } => {
            table["provider"] = value("sprites");
            if let Some(tok) = token {
                table["token"] = Item::Value(Value::InlineTable(secret_source_inline_table(tok)));
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::InstaVm {
            api_key,
            api_url,
            ssh_host,
        } => {
            table["provider"] = value("instavm");
            if let Some(key) = api_key {
                table["api_key"] = Item::Value(Value::InlineTable(secret_source_inline_table(key)));
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(host) = ssh_host {
                table["ssh_host"] = value(host.as_str());
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
        RigProviderConfig::Vercel {
            project,
            team,
            token,
            region,
            arch,
            base_image,
            snapshot_expiration_days,
            api_url,
        } => {
            table["provider"] = value("vercel");
            table["project"] = value(project.as_str());
            if let Some(t) = team {
                table["team"] = value(t.as_str());
            }
            if let Some(tok) = token {
                table["token"] = Item::Value(Value::InlineTable(secret_source_inline_table(tok)));
            }
            if let Some(r) = region {
                table["region"] = value(r.as_str());
            }
            if let Some(a) = arch {
                table["arch"] = value(a.as_str());
            }
            if let Some(img) = base_image {
                table["base_image"] = value(img.as_str());
            }
            if let Some(days) = snapshot_expiration_days {
                table["snapshot_expiration_days"] = value(i64::try_from(*days).unwrap_or(i64::MAX));
            }
            if let Some(url) = api_url {
                table["api_url"] = value(url.as_str());
            }
            if let Some(idle) = rig.idle_minutes {
                table["idle_minutes"] = value(i64::try_from(idle).unwrap_or(i64::MAX));
            }
        }
    }
    if let Some(hold_cap) = rig.hold_cap_minutes {
        table["hold_cap_minutes"] = value(i64::try_from(hold_cap).unwrap_or(i64::MAX));
    }
    table
}

fn secret_source_inline_table(src: &SecretSource) -> InlineTable {
    let mut tbl = InlineTable::new();
    match src {
        SecretSource::Env { var } => {
            tbl.insert("env", Value::from(var.as_str()));
        }
        SecretSource::File { path } => {
            tbl.insert("file", Value::from(path.as_str()));
        }
        SecretSource::Cmd { argv } => {
            let mut arr = Array::new();
            for arg in argv {
                arr.push(arg.as_str());
            }
            tbl.insert("cmd", Value::Array(arr));
        }
    }
    tbl
}

fn load_document_for_edit(target: &Path, display_path: &Path) -> Result<DocumentMut, OffrigError> {
    match fs::metadata(target) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(OffrigError::Config(format!(
                    "{}:1:1: expected a configuration file, found a directory",
                    display_path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DocumentMut::new());
        }
        Err(err) => {
            return Err(OffrigError::Config(format!(
                "failed inspecting configuration file `{}`: {err}",
                display_path.display()
            )));
        }
    }

    let content = fs::read_to_string(target).map_err(|err| {
        OffrigError::Config(format!(
            "failed reading configuration file `{}`: {err}",
            display_path.display()
        ))
    })?;
    let doc = content.parse::<DocumentMut>().map_err(|err| {
        OffrigError::Config(format!(
            "failed parsing configuration file `{}`: {err}",
            display_path.display()
        ))
    })?;
    Ok(doc)
}

/// Resolve the write destination, preserving symlinks by writing alongside the
/// canonical target rather than replacing the symlink itself.
fn resolve_write_target(path: &Path) -> Result<PathBuf, OffrigError> {
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current).map_err(|err| {
                    OffrigError::Config(format!(
                        "failed reading symlink `{}`: {err}",
                        current.display()
                    ))
                })?;
                current = if target.is_absolute() {
                    target
                } else {
                    current
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(target)
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(current),
            Err(err) => {
                return Err(OffrigError::Config(format!(
                    "failed inspecting `{}`: {err}",
                    current.display()
                )));
            }
        }
    }
    Err(OffrigError::Config(format!(
        "symlink loop while resolving configuration path `{}`",
        path.display()
    )))
}

/// Serialize a read-modify-write cycle on `config_path` behind an exclusive advisory
/// `flock` on the adjacent `<resolved_target>.lock` file so concurrent mutations cannot
/// lose updates across atomic `rename()` replacements.
fn edit_config_locked<T, F>(config_path: &Path, edit: F) -> Result<T, OffrigError>
where
    F: FnOnce(&mut DocumentMut) -> Result<T, OffrigError>,
{
    let target = resolve_write_target(config_path)?;
    if let Ok(meta) = fs::metadata(&target)
        && meta.is_dir()
    {
        return Err(OffrigError::Config(format!(
            "{}:1:1: expected a configuration file, found a directory",
            config_path.display()
        )));
    }

    let _lock = acquire_config_lock(&target)?;
    let mut doc = load_document_for_edit(&target, config_path)?;
    let outcome = edit(&mut doc)?;

    let rendered = doc.to_string();
    validate_user_config_text(config_path, &rendered)?;
    write_config_atomically(&target, rendered.as_bytes())?;

    Ok(outcome)
}

fn lock_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_config_lock(target: &Path) -> Result<FlockGuard, OffrigError> {
    let parent = target.parent().ok_or_else(|| {
        OffrigError::Config(format!(
            "configuration path `{}` has no parent directory",
            target.display()
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        ensure_private_dir(parent)?;
    }

    let lock_path = lock_path_for(target);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(OffrigError::Config(format!(
            "refusing to open symlinked configuration lock file `{}`",
            lock_path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = opts.open(&lock_path).map_err(|err| {
        OffrigError::Config(format!(
            "failed opening configuration lock file `{}`: {err}",
            lock_path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }

    loop {
        match flock(&file, FlockOperation::LockExclusive) {
            Ok(()) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => {
                return Err(OffrigError::Config(format!(
                    "failed acquiring configuration lock `{}`: {err}",
                    lock_path.display()
                )));
            }
        }
    }

    Ok(FlockGuard::from_locked_file(file))
}

fn write_config_atomically(target: &Path, bytes: &[u8]) -> Result<(), OffrigError> {
    let parent = target.parent().ok_or_else(|| {
        OffrigError::Config(format!(
            "configuration path `{}` has no parent directory",
            target.display()
        ))
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        ensure_private_dir(parent)?;
        parent
    };

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.toml");

    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        match open_private_new_file(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(OffrigError::Config(format!(
                    "failed creating temporary config file `{}`: {err}",
                    candidate.display()
                )));
            }
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| {
        OffrigError::Config(format!(
            "could not allocate unique temporary file in `{}`",
            parent.display()
        ))
    })?;
    let mut file = tmp_file.expect("file created alongside path");

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::Config(format!(
            "failed writing temporary config file `{}`: {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::Config(format!(
            "failed replacing configuration file `{}`: {err}",
            target.display()
        )));
    }

    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), OffrigError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|err| {
            OffrigError::Config(format!(
                "failed creating configuration directory `{}`: {err}",
                dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn open_private_new_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use crate::config::{ENV_OFFRIG_CONFIG, ResolvedConfig};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "offrig-rig-store-{label}-{}-{id}",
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
    fn preserves_comments_formatting_and_writes_0600_atomically() {
        let tmp = TempDir::new("comments");
        let cfg_path = tmp.path.join("nested").join("config.toml");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        let initial = "\
# User global offrig config
default_rig = \"local\"

# Keep this comment intact
[defaults.resources]
cpu = 4 # inline comment
";
        fs::write(&cfg_path, initial).unwrap();

        let ssh_rig = RigConfig {
            name: "homelab".to_string(),
            provider: RigProviderConfig::Ssh {
                host: "dev@homelab.ts.net".to_string(),
                socket: Some("/run/user/1000/podman/podman.sock".to_string()),
            },
            allow_host_docker: true,
            idle_minutes: Some(30),
            hold_cap_minutes: None,
        };

        let out = upsert_rig(&cfg_path, &ssh_rig, true, false).unwrap();
        assert!(!out.replaced_existing);
        assert!(out.default_set);

        let after = fs::read_to_string(&cfg_path).unwrap();
        assert!(
            after.contains("# User global offrig config"),
            "after={after}"
        );
        assert!(
            after.contains("# Keep this comment intact"),
            "after={after}"
        );
        assert!(after.contains("cpu = 4 # inline comment"), "after={after}");
        assert!(after.contains("default_rig = \"homelab\""), "after={after}");
        assert!(after.contains("[rigs.homelab]"), "after={after}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Round-trip through strict ResolvedConfig loader.
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
        let loaded = ResolvedConfig::load_user_only_with_env(|k| env.get(k).cloned()).unwrap();
        assert_eq!(loaded.default_rig.as_deref(), Some("homelab"));
        assert_eq!(loaded.resolve_rig("homelab").unwrap(), ssh_rig);

        // Duplicate add without --force fails; with --force succeeds.
        assert!(upsert_rig(&cfg_path, &ssh_rig, false, false).is_err());
        let out2 = upsert_rig(&cfg_path, &ssh_rig, false, true).unwrap();
        assert!(out2.replaced_existing);

        // Removing active default refuses without --force, clears with --force.
        assert!(remove_rig(&cfg_path, "homelab", false).is_err());
        let rm_out = remove_rig(&cfg_path, "homelab", true).unwrap();
        assert!(rm_out.cleared_default);
        assert!(!rm_out.reverted_local_to_implicit);
        let after_rm = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_rm.contains("# Keep this comment intact"));
        assert!(!after_rm.contains("[rigs.homelab]"));
        assert!(!after_rm.contains("default_rig"));
    }

    #[cfg(unix)]
    #[test]
    fn preserves_symlink_by_writing_canonical_target() {
        let tmp = TempDir::new("symlink");
        let real_path = tmp.path.join("real-config.toml");
        let link_path = tmp.path.join("config.toml");
        fs::write(&real_path, "# real file\n").unwrap();
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

        set_default_rig(&link_path, "local").unwrap();

        assert!(
            fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let real_contents = fs::read_to_string(&real_path).unwrap();
        assert!(real_contents.contains("# real file"));
        assert!(real_contents.contains("default_rig = \"local\""));
    }

    #[test]
    fn concurrent_mutations_preserve_all_updates() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let tmp = TempDir::new("concurrent");
        let cfg_path = tmp.path.join("config.toml");

        let ephemeral = RigConfig {
            name: "ephemeral".to_string(),
            provider: RigProviderConfig::Ssh {
                host: "dev@ephemeral.example".to_string(),
                socket: None,
            },
            allow_host_docker: false,
            idle_minutes: None,
            hold_cap_minutes: None,
        };
        upsert_rig(&cfg_path, &ephemeral, false, false).unwrap();

        const UPSERT_THREADS: usize = 12;
        let barrier = Arc::new(Barrier::new(UPSERT_THREADS + 3));
        let mut handles = Vec::with_capacity(UPSERT_THREADS + 3);

        for i in 0..UPSERT_THREADS {
            let path = cfg_path.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let rig = RigConfig {
                    name: format!("rig-{i}"),
                    provider: RigProviderConfig::Ssh {
                        host: format!("dev@rig-{i}.example"),
                        socket: None,
                    },
                    allow_host_docker: false,
                    idle_minutes: Some(15),
                    hold_cap_minutes: None,
                };
                barrier.wait();
                upsert_rig(&path, &rig, false, false).unwrap();
            }));
        }

        {
            let path = cfg_path.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                remove_rig(&path, "ephemeral", false).unwrap();
            }));
        }

        {
            let path = cfg_path.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                set_telemetry_config(&path, true, TelemetryChannelScope::ErrorsOnly).unwrap();
            }));
        }

        {
            let path = cfg_path.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                set_default_rig(&path, "local").unwrap();
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
        let loaded = ResolvedConfig::load_user_only_with_env(|k| env.get(k).cloned()).unwrap();

        for i in 0..UPSERT_THREADS {
            let name = format!("rig-{i}");
            assert!(
                loaded.resolve_rig(&name).is_ok(),
                "lost concurrent upsert for `{name}`"
            );
        }
        assert!(
            loaded.resolve_rig("ephemeral").is_err(),
            "lost concurrent remove_rig for `ephemeral`"
        );
        assert_eq!(
            loaded.default_rig.as_deref(),
            Some("local"),
            "lost concurrent set_default_rig"
        );
        assert_eq!(
            loaded.telemetry,
            ResolvedTelemetryConfig {
                enabled: true,
                usage: false,
                errors: true,
            },
            "lost concurrent set_telemetry_config"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(cfg_mode, 0o600);
            let lock_mode = fs::metadata(lock_path_for(&cfg_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(lock_mode, 0o600);
        }
    }

    #[test]
    fn upsert_rig_round_trips_and_clears_hold_cap_minutes() {
        let tmp = TempDir::new("hold-cap");
        let cfg_path = tmp.path.join("config.toml");
        let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
        let load = || ResolvedConfig::load_user_only_with_env(|k| env.get(k).cloned()).unwrap();

        let mut rig = RigConfig {
            name: "alpha".to_string(),
            provider: RigProviderConfig::Local { socket: None },
            allow_host_docker: false,
            idle_minutes: Some(30),
            hold_cap_minutes: Some(60),
        };
        upsert_rig(&cfg_path, &rig, false, true).unwrap();
        assert_eq!(
            load().resolve_rig("alpha").unwrap().hold_cap_minutes,
            Some(60)
        );

        // Explicit `0` (inherit `idle_minutes`) also round-trips.
        rig.hold_cap_minutes = Some(0);
        upsert_rig(&cfg_path, &rig, false, true).unwrap();
        assert_eq!(
            load().resolve_rig("alpha").unwrap().hold_cap_minutes,
            Some(0)
        );

        // Values exceeding TOML's signed 64-bit integer range saturate to `i64::MAX`
        // rather than wrapping negative and failing config validation.
        rig.hold_cap_minutes = Some(u64::MAX);
        upsert_rig(&cfg_path, &rig, false, true).unwrap();
        assert_eq!(
            load().resolve_rig("alpha").unwrap().hold_cap_minutes,
            Some(i64::MAX as u64)
        );

        // Overwriting with `None` removes `hold_cap_minutes` from the table.
        rig.hold_cap_minutes = None;
        upsert_rig(&cfg_path, &rig, false, true).unwrap();
        assert_eq!(load().resolve_rig("alpha").unwrap().hold_cap_minutes, None);
        let raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw.contains("hold_cap_minutes"), "raw={raw}");
    }

    #[test]
    fn remove_rig_removes_entries_from_inline_rigs_table() {
        let tmp = TempDir::new("inline-rigs");
        let cfg_path = tmp.path.join("config.toml");
        fs::write(
            &cfg_path,
            "rigs = { alpha = { provider = \"local\" }, beta = { provider = \"local\" } }\n",
        )
        .unwrap();

        let env = HashMap::from([(ENV_OFFRIG_CONFIG, cfg_path.to_string_lossy().into_owned())]);
        let load = || ResolvedConfig::load_user_only_with_env(|k| env.get(k).cloned()).unwrap();

        let before = load();
        assert!(before.resolve_rig("alpha").is_ok());
        assert!(before.resolve_rig("beta").is_ok());

        remove_rig(&cfg_path, "alpha", false).unwrap();
        let after_first = load();
        assert!(
            after_first.resolve_rig("alpha").is_err(),
            "alpha should be removed from inline rigs table"
        );
        assert!(
            after_first.resolve_rig("beta").is_ok(),
            "beta should remain intact in inline rigs table"
        );

        remove_rig(&cfg_path, "beta", false).unwrap();
        let after_last = load();
        assert!(
            after_last.resolve_rig("beta").is_err(),
            "removing the last rig from inline rigs table should leave a valid config with no rigs"
        );
    }
}
