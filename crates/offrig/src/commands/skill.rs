//! Bundled `offrig` coding-agent skill (`skills/offrig/`) and `offrig skill <install|remove|show|status>` CLI (`ADR-0021`).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::cli::{SkillAgentArg, SkillCommand};
use crate::error::OffrigError;
use crate::sync::WorktreeLayout;
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

include!(concat!(env!("OUT_DIR"), "/skill_bundle.rs"));

/// Canonical Agent Skills identifier (must match parent directory name `offrig/`).
pub const BUNDLED_SKILL_NAME: &str = "offrig";

static SKILL_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Single embedded file entry in the bundled `offrig` skill.
#[derive(Debug, Clone, Copy)]
pub struct BundledSkillFile {
    pub path: &'static str,
    pub blake3: &'static str,
    pub content: &'static str,
}

/// Complete sorted manifest of embedded files in the bundled `offrig` skill.
pub const BUNDLED_SKILL_FILES: &[BundledSkillFile] = &[
    BundledSkillFile {
        path: "SKILL.md",
        blake3: SKILL_MD_BLAKE3,
        content: SKILL_MD,
    },
    BundledSkillFile {
        path: "references/troubleshooting-and-config.md",
        blake3: SKILL_REF_TROUBLESHOOTING_BLAKE3,
        content: SKILL_REF_TROUBLESHOOTING_MD,
    },
];

// ---------------------------------------------------------------------------
// JSON envelopes (`schema_version: 1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SkillFileDigestEntry {
    pub path: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillFileContentEntry {
    pub path: String,
    pub blake3: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillTargetEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub path: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillInstallEnvelope {
    pub schema_version: u32,
    pub name: String,
    pub digest: String,
    pub targets: Vec<SkillTargetEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillRemoveEnvelope {
    pub schema_version: u32,
    pub name: String,
    pub digest: String,
    pub targets: Vec<SkillTargetEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillShowEnvelope {
    pub schema_version: u32,
    pub name: String,
    pub digest: String,
    pub files: Vec<SkillFileContentEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillStatusEnvelope {
    pub schema_version: u32,
    pub name: String,
    pub digest: String,
    pub files: Vec<SkillFileDigestEntry>,
    pub targets: Vec<SkillTargetEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkillInstallState {
    Installed,
    Updated,
    UpToDate,
}

impl SkillInstallState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Updated => "updated",
            Self::UpToDate => "up_to_date",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkillRemoveState {
    Removed,
    NotInstalled,
}

impl SkillRemoveState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::NotInstalled => "not_installed",
        }
    }
}

// ---------------------------------------------------------------------------
// Entrypoints
// ---------------------------------------------------------------------------

/// Execute `offrig skill <install|remove|show|status>` using process `cwd` and `$HOME`.
pub fn run_skill(cmd: &SkillCommand) -> Result<String, OffrigError> {
    let cwd = std::env::current_dir()?;
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    run_skill_with_paths(cmd, &cwd, home.as_deref())
}

/// Fully injectable `offrig skill` entrypoint for deterministic tests.
pub fn run_skill_with_paths(
    cmd: &SkillCommand,
    cwd: &Path,
    home: Option<&Path>,
) -> Result<String, OffrigError> {
    match cmd {
        SkillCommand::Install {
            agent,
            project,
            dir,
            force,
            json,
        } => {
            let targets = resolve_skill_targets(agent, *project, dir.as_deref(), cwd, home)?;
            let mut results = Vec::with_capacity(targets.len());
            let mut states = Vec::with_capacity(targets.len());
            for target in targets {
                let state = install_skill_at(&target.skill_dir, *force)?;
                states.push(state);
                results.push(SkillTargetEntry {
                    agent: target.agent.map(|a| a.as_str().to_string()),
                    path: target.skill_dir.display().to_string(),
                    state: state.as_str().to_string(),
                });
            }
            let env = SkillInstallEnvelope {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                name: BUNDLED_SKILL_NAME.to_string(),
                digest: SKILL_BUNDLE_DIGEST.to_string(),
                targets: results,
            };
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            let mut out = String::new();
            for (t, state) in env.targets.iter().zip(states) {
                match state {
                    SkillInstallState::UpToDate => {
                        out.push_str(&format!(
                            "Skill `{}` is already up to date at `{}`\n",
                            BUNDLED_SKILL_NAME, t.path
                        ));
                    }
                    SkillInstallState::Updated => {
                        out.push_str(&format!(
                            "Updated skill `{}` at `{}`\n",
                            BUNDLED_SKILL_NAME, t.path
                        ));
                    }
                    SkillInstallState::Installed => {
                        out.push_str(&format!(
                            "Installed skill `{}` at `{}`\n",
                            BUNDLED_SKILL_NAME, t.path
                        ));
                    }
                }
            }
            Ok(out)
        }

        SkillCommand::Remove {
            agent,
            project,
            dir,
            force,
            json,
        } => {
            let targets = resolve_skill_targets(agent, *project, dir.as_deref(), cwd, home)?;
            let mut results = Vec::with_capacity(targets.len());
            let mut states = Vec::with_capacity(targets.len());
            for target in targets {
                let state = remove_skill_at(&target.skill_dir, *force)?;
                states.push(state);
                results.push(SkillTargetEntry {
                    agent: target.agent.map(|a| a.as_str().to_string()),
                    path: target.skill_dir.display().to_string(),
                    state: state.as_str().to_string(),
                });
            }
            let env = SkillRemoveEnvelope {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                name: BUNDLED_SKILL_NAME.to_string(),
                digest: SKILL_BUNDLE_DIGEST.to_string(),
                targets: results,
            };
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            let mut out = String::new();
            for (t, state) in env.targets.iter().zip(states) {
                match state {
                    SkillRemoveState::NotInstalled => {
                        out.push_str(&format!(
                            "Skill `{}` is not installed at `{}`\n",
                            BUNDLED_SKILL_NAME, t.path
                        ));
                    }
                    SkillRemoveState::Removed => {
                        out.push_str(&format!(
                            "Removed skill `{}` from `{}`\n",
                            BUNDLED_SKILL_NAME, t.path
                        ));
                    }
                }
            }
            Ok(out)
        }

        SkillCommand::Show { file, json } => {
            let selected_files: Vec<&BundledSkillFile> = if let Some(rel) = file {
                let Some(found) = BUNDLED_SKILL_FILES.iter().find(|f| f.path == rel.as_str())
                else {
                    let available: Vec<&str> = BUNDLED_SKILL_FILES.iter().map(|f| f.path).collect();
                    return Err(OffrigError::Cli(format!(
                        "unknown bundled skill file `{rel}`; available files: {}",
                        available.join(", ")
                    )));
                };
                vec![found]
            } else {
                BUNDLED_SKILL_FILES.iter().collect()
            };

            if *json {
                let env = SkillShowEnvelope {
                    schema_version: TELEMETRY_SCHEMA_VERSION,
                    name: BUNDLED_SKILL_NAME.to_string(),
                    digest: SKILL_BUNDLE_DIGEST.to_string(),
                    files: selected_files
                        .into_iter()
                        .map(|f| SkillFileContentEntry {
                            path: f.path.to_string(),
                            blake3: f.blake3.to_string(),
                            content: f.content.to_string(),
                        })
                        .collect(),
                };
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }

            let target = selected_files[0];
            Ok(target.content.to_string())
        }

        SkillCommand::Status {
            agent,
            project,
            dir,
            json,
        } => {
            let targets = resolve_skill_targets(agent, *project, dir.as_deref(), cwd, home)?;
            let target_entries: Vec<SkillTargetEntry> = targets
                .into_iter()
                .map(|t| {
                    let state = inspect_skill_dir_state(&t.skill_dir);
                    SkillTargetEntry {
                        agent: t.agent.map(|a| a.as_str().to_string()),
                        path: t.skill_dir.display().to_string(),
                        state: state.as_str().to_string(),
                    }
                })
                .collect();
            let env = SkillStatusEnvelope {
                schema_version: TELEMETRY_SCHEMA_VERSION,
                name: BUNDLED_SKILL_NAME.to_string(),
                digest: SKILL_BUNDLE_DIGEST.to_string(),
                files: BUNDLED_SKILL_FILES
                    .iter()
                    .map(|f| SkillFileDigestEntry {
                        path: f.path.to_string(),
                        blake3: f.blake3.to_string(),
                    })
                    .collect(),
                targets: target_entries,
            };
            if *json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string_pretty(&env)
                        .map_err(|e| OffrigError::ReportFile(e.to_string()))?
                ));
            }
            let mut out = format!(
                "Skill:   {} (digest: {})\n",
                env.name,
                &env.digest[..env.digest.len().min(12)]
            );
            for t in &env.targets {
                let label = t.agent.as_deref().unwrap_or("custom");
                out.push_str(&format!("  {:<8} {:<22} {}\n", label, t.state, t.path));
            }
            Ok(out)
        }
    }
}

// ---------------------------------------------------------------------------
// Target resolution & atomic 0644 filesystem operations
// ---------------------------------------------------------------------------

struct ResolvedSkillTarget {
    agent: Option<SkillAgentArg>,
    skill_dir: PathBuf,
}

fn resolve_skill_targets(
    agents: &[SkillAgentArg],
    project: bool,
    dir: Option<&Path>,
    cwd: &Path,
    home: Option<&Path>,
) -> Result<Vec<ResolvedSkillTarget>, OffrigError> {
    if let Some(custom_dir) = dir {
        if custom_dir.as_os_str().is_empty() {
            return Err(OffrigError::Cli("`--dir` must not be empty".to_string()));
        }
        let parent = if custom_dir.is_absolute() {
            custom_dir.to_path_buf()
        } else {
            cwd.join(custom_dir)
        };
        return Ok(vec![ResolvedSkillTarget {
            agent: None,
            skill_dir: parent.join(BUNDLED_SKILL_NAME),
        }]);
    }

    let base_dir = if project {
        WorktreeLayout::discover(cwd)
            .map(|l| l.root)
            .unwrap_or_else(|_| cwd.to_path_buf())
    } else {
        let Some(h) = home else {
            return Err(OffrigError::Config(
                "cannot resolve default skill directory because `HOME` is not set (pass `--dir <SKILLS_DIR>` or `--project`)"
                    .to_string(),
            ));
        };
        h.to_path_buf()
    };

    let mut unique_agents: Vec<SkillAgentArg> = Vec::new();
    if agents.is_empty() {
        unique_agents.push(SkillAgentArg::Agents);
    } else {
        for &a in agents {
            if !unique_agents.contains(&a) {
                unique_agents.push(a);
            }
        }
    }

    Ok(unique_agents
        .into_iter()
        .map(|a| ResolvedSkillTarget {
            agent: Some(a),
            skill_dir: base_dir
                .join(a.dot_dir())
                .join("skills")
                .join(BUNDLED_SKILL_NAME),
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstalledDirState {
    NotInstalled,
    Installed,
    OutdatedOrModified,
}

impl InstalledDirState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::Installed => "installed",
            Self::OutdatedOrModified => "outdated_or_modified",
        }
    }
}

fn inspect_skill_dir_state(skill_dir: &Path) -> InstalledDirState {
    let meta = match fs::symlink_metadata(skill_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return InstalledDirState::NotInstalled;
        }
        Err(_) => return InstalledDirState::OutdatedOrModified,
    };
    if !meta.is_dir() {
        return InstalledDirState::OutdatedOrModified;
    }

    let expected: BTreeSet<&str> = BUNDLED_SKILL_FILES.iter().map(|f| f.path).collect();
    let mut actual_files = BTreeSet::new();
    if collect_relative_entries(skill_dir, skill_dir, &mut actual_files).is_err() {
        return InstalledDirState::OutdatedOrModified;
    }

    if actual_files.len() != expected.len()
        || !actual_files.iter().all(|p| expected.contains(p.as_str()))
    {
        return InstalledDirState::OutdatedOrModified;
    }

    for f in BUNDLED_SKILL_FILES {
        let p = skill_dir.join(f.path);
        let Ok(bytes) = fs::read(&p) else {
            return InstalledDirState::OutdatedOrModified;
        };
        let digest = blake3::hash(&bytes).to_hex();
        if digest.as_str() != f.blake3 {
            return InstalledDirState::OutdatedOrModified;
        }
    }

    InstalledDirState::Installed
}

fn collect_relative_entries(
    root: &Path,
    dir: &Path,
    files: &mut BTreeSet<String>,
) -> Result<(), OffrigError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(OffrigError::Cli(format!(
                "unexpected symlink `{}` inside skill directory",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_relative_entries(root, &path, files)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| OffrigError::Sync(e.to_string()))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            files.insert(rel_str);
        } else {
            return Err(OffrigError::Cli(format!(
                "unexpected special file `{}` inside skill directory",
                path.display()
            )));
        }
    }
    Ok(())
}

fn install_skill_at(skill_dir: &Path, force: bool) -> Result<SkillInstallState, OffrigError> {
    let prev_state = inspect_skill_dir_state(skill_dir);
    match prev_state {
        InstalledDirState::Installed => return Ok(SkillInstallState::UpToDate),
        InstalledDirState::OutdatedOrModified if !force => {
            return Err(OffrigError::Cli(format!(
                "skill directory `{}` already exists with outdated or modified files \
                 (pass `--force` to overwrite)",
                skill_dir.display()
            )));
        }
        InstalledDirState::OutdatedOrModified => {
            // `--force`: clean out stale files or non-dir entry before installing atomically.
            let meta = fs::symlink_metadata(skill_dir)?;
            if meta.is_dir() {
                fs::remove_dir_all(skill_dir)?;
            } else {
                fs::remove_file(skill_dir)?;
            }
        }
        InstalledDirState::NotInstalled => {}
    }

    fs::create_dir_all(skill_dir)?;
    for f in BUNDLED_SKILL_FILES {
        let dest = skill_dir.join(f.path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        write_file_atomic_0644(&dest, f.content.as_bytes())?;
    }

    Ok(if prev_state == InstalledDirState::OutdatedOrModified {
        SkillInstallState::Updated
    } else {
        SkillInstallState::Installed
    })
}

fn remove_skill_at(skill_dir: &Path, force: bool) -> Result<SkillRemoveState, OffrigError> {
    match inspect_skill_dir_state(skill_dir) {
        InstalledDirState::NotInstalled => return Ok(SkillRemoveState::NotInstalled),
        InstalledDirState::OutdatedOrModified if !force => {
            return Err(OffrigError::Cli(format!(
                "refusing to remove `{}` because it contains modified or extra files \
                 (pass `--force` to remove anyway)",
                skill_dir.display()
            )));
        }
        InstalledDirState::Installed | InstalledDirState::OutdatedOrModified => {}
    }

    let meta = fs::symlink_metadata(skill_dir)?;
    if meta.is_dir() {
        fs::remove_dir_all(skill_dir)?;
    } else {
        fs::remove_file(skill_dir)?;
    }
    Ok(SkillRemoveState::Removed)
}

fn write_file_atomic_0644(dest: &Path, bytes: &[u8]) -> Result<(), OffrigError> {
    let parent = dest
        .parent()
        .ok_or_else(|| OffrigError::Cli(format!("invalid destination `{}`", dest.display())))?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("skill.md");
    let nonce = SKILL_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.offrig-tmp.{}.{nonce}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(OffrigError::Io(err));
    }

    fs::rename(&tmp_path, dest).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        OffrigError::Io(err)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_skill_matches_workspace_skills_offrig_byte_for_byte() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_skill = manifest_dir
            .join("..")
            .join("..")
            .join("skills")
            .join("offrig");
        if !workspace_skill.exists() {
            // Packaged crates.io tarball outside monorepo.
            return;
        }
        for f in BUNDLED_SKILL_FILES {
            let live = fs::read_to_string(workspace_skill.join(f.path)).unwrap_or_else(|e| {
                panic!("missing canonical skills/offrig/{}: {e}", f.path);
            });
            assert_eq!(
                f.content, live,
                "crates/offrig/assets/skills/offrig/{} drifted from skills/offrig/{}",
                f.path, f.path
            );
            assert_eq!(blake3::hash(live.as_bytes()).to_hex().as_str(), f.blake3);
        }
        assert_eq!(SKILL_BUNDLE_DIGEST.len(), 64);
    }
}
