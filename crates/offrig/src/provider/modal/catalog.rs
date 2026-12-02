//! Hybrid cross-laptop inventory for `ModalProvider` (`ADR-0003`, `ADR-0018`):
//!
//! - **Base**, **Deps**, and **Saved Snapshots** are encoded reversibly into Modal Named
//!   Image tags (`offrig-base:...`, `offrig-deps-...`, `offrig-saved-...`, enforcing
//!   Modal's 64-char name + 64-char tag limits and `1..=51` char Saved Snapshot names).
//! - Persistent **Sandboxes** use stable logical IDs (`offrig-sb-<worktree12>`) stored as
//!   one JSON file per **Sandbox** (`sandboxes/<id>.json`, `schema_version = 1`) in an
//!   unmounted Modal Volume v2 (`offrig-state-<app>`, never mounted into any Sandbox).
//! - Ephemeral `Isolated` and `Builder` **Sandboxes** use 9 compact live Sandbox tags
//!   (`<= 169` bytes <= Modal's 10-tag / 512-byte cap) with zero Volume I/O.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::config::{DockerMode, ModalRuntime};
use crate::provider::modal::proto::{
    ModalSandboxInfo, SandboxStatus, SandboxTag, TERMINATION_REASON_APP_STOPPED,
    TERMINATION_REASON_EXITED, TERMINATION_REASON_FAILED, TERMINATION_REASON_IDLE_TIMEOUT,
    TERMINATION_REASON_MEMORY_CONTENTION, TERMINATION_REASON_MEMORY_LIMIT,
    TERMINATION_REASON_MEMORY_THRASHING, TERMINATION_REASON_PLATFORM_ERROR,
    TERMINATION_REASON_PREEMPTED, TERMINATION_REASON_SCHEDULING_TIMEOUT,
    TERMINATION_REASON_SECURITY_POLICY, TERMINATION_REASON_SPEND_LIMIT,
    TERMINATION_REASON_START_FAILED, TERMINATION_REASON_TIMEOUT,
    TERMINATION_REASON_USER_TERMINATED,
};
use crate::provider::{
    LBL_LAST_STOP_WARNING, ProviderError, ResourceSpec, SandboxId, SandboxInfo, SandboxKind,
    SandboxState, SnapshotId, SnapshotInfo, SnapshotKind, TargetArch, repo_id_hash8,
};

pub const CATALOG_SCHEMA_VERSION: u32 = 1;
pub const MODAL_TAG_PREFIX: &str = "offrig-";
pub const MAX_MODAL_SAVED_SNAPSHOT_NAME_LEN: usize = 51;

pub const TAG_MANAGED: &str = "offrig.managed";
pub const TAG_KIND: &str = "offrig.kind";
pub const TAG_WORKTREE: &str = "offrig.wt";
pub const TAG_ENV: &str = "offrig.env";
pub const TAG_LOCK: &str = "offrig.lock";
pub const TAG_REPO: &str = "offrig.repo";
pub const TAG_ARCH: &str = "offrig.arch";
pub const TAG_DOCKER: &str = "offrig.dkr";
pub const TAG_RUNTIME: &str = "offrig.rt";

pub fn modal_arch_token(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "amd64",
        TargetArch::Aarch64 => "arm64",
    }
}

pub fn modal_platform_str(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86_64 => "linux/amd64",
        TargetArch::Aarch64 => "linux/arm64",
    }
}

pub fn parse_modal_arch_token(raw: &str) -> Option<TargetArch> {
    match raw {
        "amd64" | "x86_64" => Some(TargetArch::X86_64),
        "arm64" | "aarch64" => Some(TargetArch::Aarch64),
        _ => None,
    }
}

fn short12(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

fn short8(hash: &str) -> &str {
    &hash[..hash.len().min(8)]
}

/// Validate a user-chosen `offrig snap save <name>` name for Modal's 64-char Named Image
/// name limit (`offrig-saved-` takes 13 chars, leaving 51 chars; `ADR-0018`, `#39`).
pub fn validate_modal_saved_snapshot_name(name: &str) -> Result<(), ProviderError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MODAL_SAVED_SNAPSHOT_NAME_LEN {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for ModalProvider: must be 1..={MAX_MODAL_SAVED_SNAPSHOT_NAME_LEN} \
             characters (Modal Named Image names are capped at 64 characters including the `offrig-saved-` prefix)"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for ModalProvider: must start with an ASCII letter or digit"
        )));
    }
    if name.contains("..") {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for ModalProvider: must not contain `..`"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(ProviderError::Other(format!(
            "invalid Saved Snapshot name `{name}` for ModalProvider: only ASCII letters, digits, `.`, `_`, and `-` are allowed"
        )));
    }
    Ok(())
}

/// Format Modal Named Image tag for a Layer-0 **Base Snapshot**: `offrig-base:<arch>-<env12>`.
pub fn modal_base_snapshot_tag(arch: TargetArch, env_hash: &str) -> String {
    format!(
        "offrig-base:{}-{}",
        modal_arch_token(arch),
        short12(env_hash)
    )
}

/// Format Modal Named Image tag for a Layer-1 **Deps Snapshot**:
/// `offrig-deps-<repo8>:<arch>-<env12>-<lock12>`.
pub fn modal_deps_snapshot_tag(
    repo_id: &str,
    arch: TargetArch,
    env_hash: &str,
    lock_hash: &str,
) -> String {
    let repo8 = repo_id_hash8(repo_id);
    format!(
        "offrig-deps-{repo8}:{}-{}-{}",
        modal_arch_token(arch),
        short12(env_hash),
        short12(lock_hash)
    )
}

/// Format Modal Named Image tag for a **Saved Snapshot**:
/// `offrig-saved-<name>:<arch>-<env12|none>-<lock12|none>-<repo8|none>`.
pub fn modal_saved_snapshot_tag(
    name: &str,
    arch: TargetArch,
    env_hash: &str,
    lock_hash: Option<&str>,
    repo_id: Option<&str>,
) -> String {
    let env_part = if env_hash.is_empty() {
        "none"
    } else {
        short12(env_hash)
    };
    let lock_part = lock_hash
        .filter(|s| !s.is_empty())
        .map(short12)
        .unwrap_or("none");
    let repo_part = repo_id
        .filter(|s| !s.is_empty())
        .map(|r| {
            r.strip_prefix("hash:")
                .map(str::to_string)
                .unwrap_or_else(|| repo_id_hash8(r))
        })
        .unwrap_or_else(|| "none".to_string());
    format!(
        "offrig-saved-{name}:{}-{env_part}-{lock_part}-{repo_part}",
        modal_arch_token(arch)
    )
}

/// Format a Named Image tag for `ImageNameDeleteRequest.tag` (`"[environment/]name[:tag]"`).
///
/// Unlike `ImagePublish`/`ImageGetByTag`/`ImageListTags`, `ImageNameDeleteRequest` carries no
/// separate `environment_name` field (`modal_proto/api.proto:3507-3511`), so non-default
/// `modal_environment` values must be prefixed as `<env>/<tag>`.
pub fn qualify_image_delete_tag(env_name: &str, tag: &str) -> String {
    let env_trimmed = env_name.trim();
    if env_trimmed.is_empty() || tag.contains('/') {
        tag.to_string()
    } else {
        format!("{env_trimmed}/{tag}")
    }
}

/// Parse a Modal Named Image `<name>:<tag>` into a [`SnapshotInfo`].
///
/// Returns `None` for any non-`offrig` or unrecognized tag so user-owned Named Images in
/// the same Modal Environment are completely ignored (`ADR-0003`, `ADR-0018`).
pub fn parse_modal_snapshot_tag(full_tag: &str, image_id: &str) -> Option<SnapshotInfo> {
    parse_modal_snapshot_tag_with_ts(full_tag, image_id, 0.0)
}

/// Like [`parse_modal_snapshot_tag`], also populating `created_at` from `ImageListTagsItem`'s
/// UNIX epoch timestamp (`created_at` / `updated_at`) when positive.
pub fn parse_modal_snapshot_tag_with_ts(
    full_tag: &str,
    image_id: &str,
    created_at_secs: f64,
) -> Option<SnapshotInfo> {
    let created_at = epoch_secs_to_rfc3339(created_at_secs);
    let (name_part, tag_part) = full_tag.split_once(':')?;
    let mut labels = BTreeMap::new();
    labels.insert("dev.offrig.managed".to_string(), "true".to_string());

    if name_part == "offrig-base" {
        let (arch_tok, env12) = tag_part.split_once('-')?;
        let arch = parse_modal_arch_token(arch_tok)?;
        if env12.is_empty() {
            return None;
        }
        labels.insert("dev.offrig.kind".into(), "base".into());
        labels.insert("dev.offrig.env_hash".into(), env12.to_string());
        labels.insert("dev.offrig.arch".into(), arch.as_str().to_string());
        return Some(SnapshotInfo {
            id: SnapshotId(image_id.to_string()),
            tag: full_tag.to_string(),
            kind: SnapshotKind::Base,
            name: None,
            env_hash: env12.to_string(),
            parent_env_hash: None,
            repo: None,
            lock_hash: None,
            arch: Some(arch),
            created_at,
            size_bytes: None,
            source_sandbox: None,
            labels,
        });
    }

    if let Some(repo8) = name_part.strip_prefix("offrig-deps-") {
        if repo8.len() != 8 {
            return None;
        }
        let parts: Vec<&str> = tag_part.splitn(3, '-').collect();
        if parts.len() != 3 {
            return None;
        }
        let arch = parse_modal_arch_token(parts[0])?;
        let env12 = parts[1];
        let lock12 = parts[2];
        if env12.is_empty() || lock12.is_empty() {
            return None;
        }
        let repo_tok = format!("hash:{repo8}");
        labels.insert("dev.offrig.kind".into(), "deps".into());
        labels.insert("dev.offrig.env_hash".into(), env12.to_string());
        labels.insert("dev.offrig.lock_hash".into(), lock12.to_string());
        labels.insert("dev.offrig.repo".into(), repo_tok.clone());
        labels.insert("dev.offrig.arch".into(), arch.as_str().to_string());
        return Some(SnapshotInfo {
            id: SnapshotId(image_id.to_string()),
            tag: full_tag.to_string(),
            kind: SnapshotKind::Deps,
            name: None,
            env_hash: env12.to_string(),
            parent_env_hash: None,
            repo: Some(repo_tok),
            lock_hash: Some(lock12.to_string()),
            arch: Some(arch),
            created_at,
            size_bytes: None,
            source_sandbox: None,
            labels,
        });
    }

    if let Some(saved_name) = name_part.strip_prefix("offrig-saved-") {
        if saved_name.is_empty() {
            return None;
        }
        let parts: Vec<&str> = tag_part.splitn(4, '-').collect();
        if parts.len() != 4 {
            return None;
        }
        let arch = parse_modal_arch_token(parts[0])?;
        let env_hash = if parts[1] == "none" {
            String::new()
        } else {
            parts[1].to_string()
        };
        let lock_hash = (parts[2] != "none").then(|| parts[2].to_string());
        let repo = (parts[3] != "none").then(|| format!("hash:{}", parts[3]));
        labels.insert("dev.offrig.kind".into(), "saved".into());
        labels.insert("dev.offrig.name".into(), saved_name.to_string());
        if !env_hash.is_empty() {
            labels.insert("dev.offrig.env_hash".into(), env_hash.clone());
        }
        if let Some(ref lh) = lock_hash {
            labels.insert("dev.offrig.lock_hash".into(), lh.clone());
        }
        if let Some(ref r) = repo {
            labels.insert("dev.offrig.repo".into(), r.clone());
        }
        labels.insert("dev.offrig.arch".into(), arch.as_str().to_string());
        return Some(SnapshotInfo {
            id: SnapshotId(image_id.to_string()),
            tag: full_tag.to_string(),
            kind: SnapshotKind::Saved,
            name: Some(saved_name.to_string()),
            env_hash,
            parent_env_hash: None,
            repo,
            lock_hash,
            arch: Some(arch),
            created_at,
            size_bytes: None,
            source_sandbox: None,
            labels,
        });
    }

    None
}

// ---------------------------------------------------------------------------
// Stable logical SandboxIds & compact live Sandbox tags (`<= 169` B <= 512 B)
// ---------------------------------------------------------------------------

pub fn modal_state_volume_name(app: &str) -> String {
    format!("offrig-state-{app}")
}

pub fn persistent_sandbox_id(worktree_hash: &str) -> SandboxId {
    SandboxId(format!("offrig-sb-{}", short12(worktree_hash)))
}

pub fn ephemeral_sandbox_id(kind: SandboxKind, worktree_hash: &str, rand_hex: &str) -> SandboxId {
    match kind {
        SandboxKind::Sandbox => persistent_sandbox_id(worktree_hash),
        SandboxKind::Isolated => SandboxId(format!(
            "offrig-iso-{}-{}",
            short8(worktree_hash),
            short8(rand_hex)
        )),
        SandboxKind::Builder => SandboxId(format!("offrig-bld-{}", short12(rand_hex))),
    }
}

pub fn sandbox_catalog_path(logical_id: &str) -> String {
    format!("sandboxes/{logical_id}.json")
}

/// Build the 9 compact live Modal Sandbox tags (<= 169 bytes total, well under Modal's
/// 10-tag / 512-byte limit).
#[allow(clippy::too_many_arguments)]
pub fn build_live_sandbox_tags(
    kind: SandboxKind,
    worktree_hash: &str,
    env_hash: &str,
    lock_hash: &str,
    repo_id: &str,
    arch: TargetArch,
    docker_mode: DockerMode,
    runtime: ModalRuntime,
) -> Vec<SandboxTag> {
    let repo8 = if repo_id.is_empty() {
        String::new()
    } else if let Some(h) = repo_id.strip_prefix("hash:") {
        h.to_string()
    } else {
        repo_id_hash8(repo_id)
    };
    vec![
        SandboxTag {
            tag_name: TAG_MANAGED.into(),
            tag_value: "1".into(),
        },
        SandboxTag {
            tag_name: TAG_KIND.into(),
            tag_value: kind.as_label().into(),
        },
        SandboxTag {
            tag_name: TAG_WORKTREE.into(),
            tag_value: short12(worktree_hash).into(),
        },
        SandboxTag {
            tag_name: TAG_ENV.into(),
            tag_value: short12(env_hash).into(),
        },
        SandboxTag {
            tag_name: TAG_LOCK.into(),
            tag_value: short12(lock_hash).into(),
        },
        SandboxTag {
            tag_name: TAG_REPO.into(),
            tag_value: repo8,
        },
        SandboxTag {
            tag_name: TAG_ARCH.into(),
            tag_value: modal_arch_token(arch).into(),
        },
        SandboxTag {
            tag_name: TAG_DOCKER.into(),
            tag_value: docker_mode.as_str().into(),
        },
        SandboxTag {
            tag_name: TAG_RUNTIME.into(),
            tag_value: runtime.as_str().into(),
        },
    ]
}

pub fn tags_to_map(tags: &[SandboxTag]) -> BTreeMap<String, String> {
    tags.iter()
        .map(|t| (t.tag_name.clone(), t.tag_value.clone()))
        .collect()
}

pub fn is_managed_live_sandbox(tags: &BTreeMap<String, String>) -> bool {
    tags.get(TAG_MANAGED).map(String::as_str) == Some("1")
}

// ---------------------------------------------------------------------------
// Unmounted Volume v2 per-Sandbox JSON catalog record (`schema_version = 1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogResources {
    #[serde(default)]
    pub cpu: Option<u32>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
}

impl From<&ResourceSpec> for CatalogResources {
    fn from(spec: &ResourceSpec) -> Self {
        Self {
            cpu: spec.cpu,
            memory_mib: spec.memory_mib,
        }
    }
}

impl CatalogResources {
    pub fn to_resource_spec(&self) -> ResourceSpec {
        ResourceSpec {
            cpu: self.cpu,
            memory_mib: self.memory_mib,
            disk_mib: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCatalogRecord {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub state: String,
    #[serde(default)]
    pub modal_sandbox_id: Option<String>,
    #[serde(default)]
    pub env_hash: String,
    #[serde(default)]
    pub lock_hash: String,
    #[serde(default)]
    pub applied_lock_hash: Option<String>,
    #[serde(default)]
    pub worktree_hash: String,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub repo_slug: Option<String>,
    #[serde(default)]
    pub source_snapshot_id: String,
    #[serde(default)]
    pub source_snapshot_tag: String,
    #[serde(default)]
    pub latest_image_id: String,
    #[serde(default)]
    pub is_private_layer2_image: bool,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub docker_mode: String,
    #[serde(default)]
    pub resources: CatalogResources,
    #[serde(default)]
    pub idle_minutes: u64,
    #[serde(default)]
    pub hold_cap_minutes: u64,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub last_stop_warning: Option<String>,
}

impl SandboxCatalogRecord {
    pub fn to_sandbox_info(&self, live_running: bool) -> SandboxInfo {
        let mut labels = BTreeMap::new();
        labels.insert("dev.offrig.managed".into(), "true".into());
        labels.insert("dev.offrig.kind".into(), "sandbox".into());
        labels.insert("dev.offrig.modal.runtime".into(), self.runtime.clone());
        if let Some(ref mid) = self.modal_sandbox_id {
            labels.insert("dev.offrig.modal.sandbox_id".into(), mid.clone());
        }
        if let Some(ref warn) = self.last_stop_warning
            && !warn.trim().is_empty()
        {
            labels.insert(LBL_LAST_STOP_WARNING.into(), warn.clone());
        }
        let state = if live_running {
            SandboxState::Running
        } else {
            match self.state.as_str() {
                "running" => SandboxState::Running,
                "created" => SandboxState::Created,
                _ => SandboxState::Stopped,
            }
        };
        SandboxInfo {
            id: SandboxId(self.id.clone()),
            name: self.name.clone(),
            kind: SandboxKind::Sandbox,
            state,
            env_hash: self.env_hash.clone(),
            lock_hash: self.lock_hash.clone(),
            applied_lock_hash: self.applied_lock_hash.clone(),
            worktree_hash: self.worktree_hash.clone(),
            worktree_path: self.worktree_path.clone(),
            repo_id: self.repo_id.clone(),
            image: (!self.source_snapshot_tag.is_empty()).then(|| self.source_snapshot_tag.clone()),
            image_id: (!self.latest_image_id.is_empty()).then(|| self.latest_image_id.clone()),
            arch: parse_modal_arch_token(&self.arch),
            created_at: self.created_at.clone(),
            resources: self.resources.to_resource_spec(),
            docker_mode: DockerMode::from_label(&self.docker_mode).unwrap_or(DockerMode::Off),
            labels,
        }
    }
}

/// Convert a live Modal Sandbox entry (from `SandboxListV2`/`SandboxList`) into an `offrig`
/// [`SandboxInfo`] for ephemeral (`Isolated`/`Builder`) or uncataloged Sandboxes.
pub fn live_modal_sandbox_to_info(live: &ModalSandboxInfo) -> Option<SandboxInfo> {
    let tags = tags_to_map(&live.tags);
    if !is_managed_live_sandbox(&tags) {
        return None;
    }
    let kind = tags
        .get(TAG_KIND)
        .and_then(|s| SandboxKind::from_label(s))
        .unwrap_or(SandboxKind::Sandbox);
    let logical_id = if live.name.is_empty() {
        live.id.clone()
    } else {
        live.name.clone()
    };
    let state = match live.status.as_ref() {
        Some(st) if st.is_terminal => SandboxState::Stopped,
        Some(st) if st.is_running => SandboxState::Running,
        _ => SandboxState::Running,
    };
    let mut resources = ResourceSpec::default();
    if let Some(ref ri) = live.resource_info {
        if let Some(ref cpu) = ri.milli_cpu
            && !cpu.is_default
            && cpu.value > 0
        {
            resources.cpu = Some(cpu.value / 1000);
        }
        if let Some(ref mem) = ri.memory_mb
            && !mem.is_default
            && mem.value > 0
        {
            resources.memory_mib = Some(u64::from(mem.value));
        }
    }
    let created_at = epoch_secs_to_rfc3339(live.created_at);
    let mut labels = BTreeMap::new();
    labels.insert("dev.offrig.managed".into(), "true".into());
    labels.insert("dev.offrig.kind".into(), kind.as_label().into());
    labels.insert("dev.offrig.modal.sandbox_id".into(), live.id.clone());
    if let Some(rt) = tags.get(TAG_RUNTIME) {
        labels.insert("dev.offrig.modal.runtime".into(), rt.clone());
    }
    let repo_id = tags
        .get(TAG_REPO)
        .filter(|s| !s.is_empty())
        .map(|h| format!("hash:{h}"));

    Some(SandboxInfo {
        id: SandboxId(logical_id.clone()),
        name: logical_id,
        kind,
        state,
        env_hash: tags.get(TAG_ENV).cloned().unwrap_or_default(),
        lock_hash: tags.get(TAG_LOCK).cloned().unwrap_or_default(),
        applied_lock_hash: None,
        worktree_hash: tags.get(TAG_WORKTREE).cloned().unwrap_or_default(),
        worktree_path: None,
        repo_id,
        image: None,
        image_id: (!live.image_id.is_empty()).then(|| live.image_id.clone()),
        arch: tags.get(TAG_ARCH).and_then(|a| parse_modal_arch_token(a)),
        created_at,
        resources,
        docker_mode: tags
            .get(TAG_DOCKER)
            .and_then(|d| DockerMode::from_label(d))
            .unwrap_or(DockerMode::Off),
        labels,
    })
}

/// Format an actionable sticky `dev.offrig.last_stop_warning` message from Modal's
/// `SandboxGetStatus` termination reason when a Sandbox stopped unattended (e.g. laptop
/// slept, OOM, 24h timeout, GPU preemption; `ADR-0018`).
pub fn describe_unattended_termination(status: Option<&SandboxStatus>) -> String {
    let Some(st) = status else {
        return "previous Modal Sandbox terminated unattended without saving Layer-2 state; \
                resumed from last clean Snapshot"
            .to_string();
    };
    let reason = match st.termination_reason {
        TERMINATION_REASON_IDLE_TIMEOUT => {
            "Modal idle_timeout terminated the Sandbox unattended (laptop offline or daemon stopped)"
        }
        TERMINATION_REASON_EXITED => {
            "in-Sandbox offrigd supervisor self-stopped the Sandbox unattended (idle timeout or Hold cap)"
        }
        TERMINATION_REASON_TIMEOUT => {
            "Modal 24-hour Sandbox lifetime timeout terminated the Sandbox unattended"
        }
        TERMINATION_REASON_MEMORY_LIMIT
        | TERMINATION_REASON_MEMORY_CONTENTION
        | TERMINATION_REASON_MEMORY_THRASHING => {
            "Modal terminated the Sandbox due to memory limit / OOM"
        }
        TERMINATION_REASON_PREEMPTED => {
            "Modal preempted the GPU Sandbox before an orderly stop snapshot could run"
        }
        TERMINATION_REASON_USER_TERMINATED => "Modal Sandbox was terminated externally via Modal",
        TERMINATION_REASON_APP_STOPPED => "Modal App was stopped externally",
        TERMINATION_REASON_SPEND_LIMIT => {
            "Modal terminated the Sandbox due to workspace spend limit"
        }
        TERMINATION_REASON_FAILED
        | TERMINATION_REASON_START_FAILED
        | TERMINATION_REASON_PLATFORM_ERROR
        | TERMINATION_REASON_SECURITY_POLICY
        | TERMINATION_REASON_SCHEDULING_TIMEOUT => "Modal Sandbox terminated abnormally",
        _ => "Modal Sandbox terminated unattended",
    };
    let detail = st
        .message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match detail {
        Some(msg) => format!(
            "{reason} ({msg}); unsnapshotted Layer-2 edits were not saved (resuming from last clean Snapshot)"
        ),
        None => format!(
            "{reason}; unsnapshotted Layer-2 edits were not saved (resuming from last clean Snapshot)"
        ),
    }
}

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub fn epoch_secs_to_rfc3339(epoch_secs: f64) -> Option<String> {
    if !epoch_secs.is_finite() || epoch_secs <= 0.0 {
        return None;
    }
    let dt = OffsetDateTime::from_unix_timestamp(epoch_secs as i64).ok()?;
    dt.format(&Rfc3339).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{hash_prefix_matches, repo_id_matches};

    #[test]
    fn named_image_tags_roundtrip_and_ignore_foreign_tags() {
        let env_full = "a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890";
        let lock_full = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let base_tag = modal_base_snapshot_tag(TargetArch::X86_64, env_full);
        assert_eq!(base_tag, "offrig-base:amd64-a1b2c3d4e5f6");
        let parsed_base = parse_modal_snapshot_tag(&base_tag, "im-base1").unwrap();
        assert_eq!(parsed_base.kind, SnapshotKind::Base);
        assert_eq!(parsed_base.arch, Some(TargetArch::X86_64));
        assert!(hash_prefix_matches(&parsed_base.env_hash, env_full));

        let deps_tag =
            modal_deps_snapshot_tag("github-acme-web", TargetArch::Aarch64, env_full, lock_full);
        let parsed_deps = parse_modal_snapshot_tag(&deps_tag, "im-deps1").unwrap();
        assert_eq!(parsed_deps.kind, SnapshotKind::Deps);
        assert_eq!(parsed_deps.arch, Some(TargetArch::Aarch64));
        assert!(repo_id_matches(
            parsed_deps.repo.as_deref().unwrap(),
            "github-acme-web"
        ));
        assert!(hash_prefix_matches(
            parsed_deps.lock_hash.as_deref().unwrap(),
            lock_full
        ));

        let saved_tag = modal_saved_snapshot_tag(
            "checkpoint-v1",
            TargetArch::X86_64,
            env_full,
            Some(lock_full),
            Some("github-acme-web"),
        );
        let parsed_saved = parse_modal_snapshot_tag(&saved_tag, "im-saved1").unwrap();
        assert_eq!(parsed_saved.kind, SnapshotKind::Saved);
        assert_eq!(parsed_saved.name.as_deref(), Some("checkpoint-v1"));
        assert!(repo_id_matches(
            parsed_saved.repo.as_deref().unwrap(),
            "github-acme-web"
        ));

        // Non-offrig Named Images are ignored cleanly.
        assert!(parse_modal_snapshot_tag("my-ml-image:latest", "im-other").is_none());
        assert!(parse_modal_snapshot_tag("offrig-unknown:foo", "im-other").is_none());
    }

    #[test]
    fn saved_snapshot_name_validation_enforces_51_char_modal_cap() {
        assert!(validate_modal_saved_snapshot_name("ok_snap-1.0").is_ok());
        assert!(validate_modal_saved_snapshot_name(&"a".repeat(51)).is_ok());
        let too_long = validate_modal_saved_snapshot_name(&"a".repeat(52)).unwrap_err();
        assert!(too_long.to_string().contains("51"));
        assert!(too_long.to_string().contains("64"));
        assert!(validate_modal_saved_snapshot_name("").is_err());
        assert!(validate_modal_saved_snapshot_name("../escape").is_err());
        assert!(validate_modal_saved_snapshot_name("-leading-dash").is_err());
    }

    #[test]
    fn live_sandbox_tags_stay_within_modal_10_tag_and_512_byte_cap() {
        let tags = build_live_sandbox_tags(
            SandboxKind::Isolated,
            "0123456789abcdef0123456789abcdef",
            "abcdef0123456789abcdef0123456789",
            "fedcba9876543210fedcba9876543210",
            "github-acme-monorepo",
            TargetArch::X86_64,
            DockerMode::Dind,
            ModalRuntime::Vm,
        );
        assert!(tags.len() <= 10, "tag count {}", tags.len());
        let total_bytes: usize = tags
            .iter()
            .map(|t| t.tag_name.len() + t.tag_value.len())
            .sum();
        // Well under Modal's 512-byte combined tag cap (`ADR-0018`).
        assert!(total_bytes <= 169, "total tag bytes = {total_bytes}");
    }

    #[test]
    fn qualify_image_delete_tag_prefixes_environment_once_and_parses_timestamps() {
        assert_eq!(
            qualify_image_delete_tag("main", "offrig-base:amd64-abcdef123456"),
            "main/offrig-base:amd64-abcdef123456"
        );
        assert_eq!(
            qualify_image_delete_tag("main", "main/offrig-base:amd64-abcdef123456"),
            "main/offrig-base:amd64-abcdef123456"
        );
        assert_eq!(
            qualify_image_delete_tag("", "offrig-base:amd64-abcdef123456"),
            "offrig-base:amd64-abcdef123456"
        );

        let info = parse_modal_snapshot_tag_with_ts(
            "offrig-base:amd64-abcdef123456",
            "im-1",
            1_700_000_000.0,
        )
        .unwrap();
        assert_eq!(info.created_at.as_deref(), Some("2023-11-14T22:13:20Z"));
    }
}
