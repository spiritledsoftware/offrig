//! Narrow `WranglerRunner` seam, subprocess implementation (`OFFRIG_WRANGLER_BIN` → `PATH` → `npx`),
//! and pure JSON/NDJSON parsers for `wrangler >= 4.169.1`.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::error::OffrigError;
use crate::secrets::{SecretValue, redact_secrets};

pub const ENV_OFFRIG_WRANGLER_BIN: &str = "OFFRIG_WRANGLER_BIN";
pub const MIN_WRANGLER_VERSION: (u64, u64, u64) = (4, 169, 1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WranglerAccount {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WranglerWhoami {
    pub logged_in: bool,
    pub auth_type: Option<String>,
    pub email: Option<String>,
    pub accounts: Vec<WranglerAccount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WranglerDeployOutput {
    pub worker_name: Option<String>,
    pub version_id: Option<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WranglerContainerApp {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryCredentials {
    pub account_id: String,
    pub registry_host: String,
    pub username: String,
    pub password: SecretValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCollisionStatus {
    Absent,
    Exists,
}

#[async_trait]
pub trait WranglerRunner: Send + Sync {
    async fn check_version(&self) -> Result<String, OffrigError>;
    async fn whoami(&self) -> Result<WranglerWhoami, OffrigError>;
    async fn login(&self) -> Result<(), OffrigError>;
    async fn check_worker_exists(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<WorkerCollisionStatus, OffrigError>;
    async fn deploy(
        &self,
        account_id: &str,
        config_path: &Path,
        secrets_file: Option<&Path>,
        output_ndjson_path: &Path,
    ) -> Result<WranglerDeployOutput, OffrigError>;
    async fn secret_put(
        &self,
        account_id: &str,
        worker_name: &str,
        secret_name: &str,
        secret_value: &SecretValue,
    ) -> Result<(), OffrigError>;
    async fn containers_list(
        &self,
        account_id: &str,
    ) -> Result<Vec<WranglerContainerApp>, OffrigError>;
    async fn containers_delete(&self, account_id: &str, app_id: &str) -> Result<bool, OffrigError>;
    async fn delete_worker(&self, account_id: &str, worker_name: &str)
    -> Result<bool, OffrigError>;
    async fn registry_credentials(
        &self,
        account_id: &str,
        domain: &str,
        expiration_minutes: u32,
    ) -> Result<RegistryCredentials, OffrigError>;
}

/// Resolved invocation command for `wrangler` (either direct executable or `npx --yes wrangler@...`).
#[derive(Debug, Clone)]
pub struct WranglerInvocation {
    pub program: PathBuf,
    pub prefix_args: Vec<String>,
}

impl WranglerInvocation {
    pub fn resolve() -> Result<Self, OffrigError> {
        if let Ok(explicit) = std::env::var(ENV_OFFRIG_WRANGLER_BIN) {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return Ok(Self {
                    program: PathBuf::from(trimmed),
                    prefix_args: Vec::new(),
                });
            }
        }
        if let Some(found) = find_on_path("wrangler") {
            return Ok(Self {
                program: found,
                prefix_args: Vec::new(),
            });
        }
        if let Some(npx) = find_on_path("npx") {
            return Ok(Self {
                program: npx,
                prefix_args: vec![
                    "--yes".to_string(),
                    format!(
                        "wrangler@^{}.{}.{}",
                        MIN_WRANGLER_VERSION.0, MIN_WRANGLER_VERSION.1, MIN_WRANGLER_VERSION.2
                    ),
                ],
            });
        }
        Err(OffrigError::Config(format!(
            "`wrangler` (>= {}.{}.{}) is required for Cloudflare Gateway provisioning, \
             but neither `wrangler` nor `npx` was found on PATH \
             (install via `npm install -g wrangler` or set `{ENV_OFFRIG_WRANGLER_BIN}`)",
            MIN_WRANGLER_VERSION.0, MIN_WRANGLER_VERSION.1, MIN_WRANGLER_VERSION.2
        )))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessWranglerRunner {
    explicit: Option<WranglerInvocation>,
}

impl ProcessWranglerRunner {
    pub fn new() -> Self {
        Self { explicit: None }
    }

    pub fn with_invocation(invocation: WranglerInvocation) -> Self {
        Self {
            explicit: Some(invocation),
        }
    }

    fn invocation(&self) -> Result<WranglerInvocation, OffrigError> {
        match &self.explicit {
            Some(inv) => Ok(inv.clone()),
            None => WranglerInvocation::resolve(),
        }
    }

    fn build_command(
        &self,
        args: &[&str],
        account_id: Option<&str>,
        output_ndjson_path: Option<&Path>,
        ci_mode: bool,
    ) -> Result<Command, OffrigError> {
        let inv = self.invocation()?;
        let mut cmd = Command::new(&inv.program);
        cmd.args(&inv.prefix_args);
        cmd.args(args);
        if let Some(acct) = account_id {
            cmd.env("CLOUDFLARE_ACCOUNT_ID", acct);
        }
        if let Some(out) = output_ndjson_path {
            cmd.env("WRANGLER_OUTPUT_FILE_PATH", out);
        }
        if ci_mode {
            cmd.env("CI", "true");
        }
        Ok(cmd)
    }

    async fn run_captured(
        &self,
        args: &[&str],
        account_id: Option<&str>,
        output_ndjson_path: Option<&Path>,
        stdin_bytes: Option<&[u8]>,
        secrets_to_redact: &[&str],
    ) -> Result<CapturedOutput, OffrigError> {
        let mut cmd = self.build_command(args, account_id, output_ndjson_path, true)?;
        cmd.kill_on_drop(true);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().map_err(|err| {
            OffrigError::Config(format!(
                "failed launching `wrangler {}`: {err}",
                args.join(" ")
            ))
        })?;

        if let Some(bytes) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            let write_res = async {
                stdin.write_all(bytes).await?;
                stdin.shutdown().await?;
                Ok::<(), std::io::Error>(())
            }
            .await;
            if let Err(err) = write_res {
                let _ = child.kill().await;
                return Err(OffrigError::Config(format!(
                    "failed writing stdin to `wrangler {}`: {err}",
                    args.join(" ")
                )));
            }
        }

        let output = child.wait_with_output().await.map_err(|err| {
            OffrigError::Config(format!(
                "failed awaiting `wrangler {}`: {err}",
                args.join(" ")
            ))
        })?;

        let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let api_token_env = std::env::var("CLOUDFLARE_API_TOKEN")
            .ok()
            .filter(|v| !v.is_empty());
        let mut all_secrets: Vec<&str> = secrets_to_redact.to_vec();
        if let Some(ref tok) = api_token_env {
            all_secrets.push(tok.as_str());
        }
        if !all_secrets.is_empty() {
            stdout = redact_secrets(&stdout, &all_secrets);
            stderr = redact_secrets(&stderr, &all_secrets);
        }
        Ok(CapturedOutput {
            success: output.status.success(),
            code: output.status.code(),
            stdout,
            stderr,
        })
    }
}

struct CapturedOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[async_trait]
impl WranglerRunner for ProcessWranglerRunner {
    async fn check_version(&self) -> Result<String, OffrigError> {
        let out = self
            .run_captured(&["--version"], None, None, None, &[])
            .await?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if !out.success {
            return Err(OffrigError::Config(format!(
                "`wrangler --version` failed (exit {:?}): {}",
                out.code,
                combined.trim()
            )));
        }
        let ver_str = parse_wrangler_version(&combined)?;
        Ok(ver_str)
    }

    async fn whoami(&self) -> Result<WranglerWhoami, OffrigError> {
        let out = self
            .run_captured(&["whoami", "--json"], None, None, None, &[])
            .await?;
        if !out.success {
            return Ok(WranglerWhoami {
                logged_in: false,
                auth_type: None,
                email: None,
                accounts: Vec::new(),
            });
        }
        parse_whoami_json(&out.stdout)
    }

    async fn login(&self) -> Result<(), OffrigError> {
        let mut cmd = self.build_command(&["login"], None, None, false)?;
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = cmd.status().await.map_err(|err| {
            OffrigError::Config(format!("failed launching `wrangler login`: {err}"))
        })?;
        if !status.success() {
            return Err(OffrigError::Config(format!(
                "`wrangler login` exited with status {:?}",
                status.code()
            )));
        }
        Ok(())
    }

    async fn check_worker_exists(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<WorkerCollisionStatus, OffrigError> {
        let out = self
            .run_captured(
                &["deployments", "list", "--name", worker_name, "--json"],
                Some(account_id),
                None,
                None,
                &[],
            )
            .await?;
        classify_deployments_list(out.success, &out.stdout, &out.stderr, worker_name)
    }

    async fn deploy(
        &self,
        account_id: &str,
        config_path: &Path,
        secrets_file: Option<&Path>,
        output_ndjson_path: &Path,
    ) -> Result<WranglerDeployOutput, OffrigError> {
        let cfg_str = config_path.to_string_lossy().into_owned();
        let secrets_str = secrets_file.map(|p| p.to_string_lossy().into_owned());
        let mut args: Vec<&str> = vec!["deploy", "--config", &cfg_str];
        if let Some(ref sec) = secrets_str {
            args.push("--secrets-file");
            args.push(sec);
        }

        let out = self
            .run_captured(&args, Some(account_id), Some(output_ndjson_path), None, &[])
            .await?;
        if !out.success {
            let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
            return Err(OffrigError::Config(format!(
                "`wrangler deploy` failed (exit {:?}): {detail}",
                out.code
            )));
        }

        let ndjson = std::fs::read_to_string(output_ndjson_path).unwrap_or_default();
        parse_deploy_ndjson(&ndjson, &out.stdout, &out.stderr)
    }

    async fn secret_put(
        &self,
        account_id: &str,
        worker_name: &str,
        secret_name: &str,
        secret_value: &SecretValue,
    ) -> Result<(), OffrigError> {
        let secrets = [secret_value.expose()];
        let out = self
            .run_captured(
                &["secret", "put", secret_name, "--name", worker_name],
                Some(account_id),
                None,
                Some(secret_value.expose().as_bytes()),
                &secrets,
            )
            .await?;
        if !out.success {
            let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
            return Err(OffrigError::Config(format!(
                "`wrangler secret put {secret_name}` failed (exit {:?}): {detail}",
                out.code
            )));
        }
        Ok(())
    }

    async fn containers_list(
        &self,
        account_id: &str,
    ) -> Result<Vec<WranglerContainerApp>, OffrigError> {
        // Per R6.4: wrangler 4.170.0 `containers list --json` has no `--page` flag and ignores
        // `--per-page` in JSON mode; invoke once with zero pagination flags.
        let out = self
            .run_captured(
                &["containers", "list", "--json"],
                Some(account_id),
                None,
                None,
                &[],
            )
            .await?;
        if !out.success {
            let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
            return Err(OffrigError::Config(format!(
                "`wrangler containers list --json` failed (exit {:?}): {detail}",
                out.code
            )));
        }
        parse_containers_list_json(&out.stdout)
    }

    async fn containers_delete(&self, account_id: &str, app_id: &str) -> Result<bool, OffrigError> {
        // Per R6.2: `wrangler containers delete <ID>` has no `--force` flag; CI=true + /dev/null
        // stdin bypasses confirmation, and `APPLICATION_NOT_FOUND` indicates already deleted.
        let out = self
            .run_captured(
                &["containers", "delete", app_id],
                Some(account_id),
                None,
                None,
                &[],
            )
            .await?;
        if out.success {
            return Ok(true);
        }
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if combined.contains("APPLICATION_NOT_FOUND") {
            return Ok(false);
        }
        let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
        Err(OffrigError::Config(format!(
            "`wrangler containers delete {app_id}` failed (exit {:?}): {detail}",
            out.code
        )))
    }

    async fn delete_worker(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<bool, OffrigError> {
        let out = self
            .run_captured(
                &["delete", worker_name, "--force"],
                Some(account_id),
                None,
                None,
                &[],
            )
            .await?;
        if out.success {
            return Ok(true);
        }
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if is_worker_not_found_error(&combined) {
            return Ok(false);
        }
        let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
        Err(OffrigError::Config(format!(
            "`wrangler delete {worker_name} --force` failed (exit {:?}): {detail}",
            out.code
        )))
    }

    async fn registry_credentials(
        &self,
        account_id: &str,
        domain: &str,
        expiration_minutes: u32,
    ) -> Result<RegistryCredentials, OffrigError> {
        let exp = expiration_minutes.to_string();
        let out = self
            .run_captured(
                &[
                    "containers",
                    "registries",
                    "credentials",
                    domain,
                    "--push",
                    "--pull",
                    "--json",
                    "--expiration-minutes",
                    &exp,
                ],
                Some(account_id),
                None,
                None,
                &[],
            )
            .await?;
        if !out.success {
            let detail = summarize_wrangler_error(&out.stdout, &out.stderr);
            return Err(OffrigError::Config(format!(
                "`wrangler containers registries credentials {domain}` failed (exit {:?}): {detail}",
                out.code
            )));
        }
        parse_registry_credentials_json(&out.stdout)
    }
}

// ---------------------------------------------------------------------------
// Pure parsers (tested deterministically without spawning wrangler)
// ---------------------------------------------------------------------------

pub fn parse_wrangler_version(raw: &str) -> Result<String, OffrigError> {
    let mut found: Option<(u64, u64, u64, String)> = None;
    for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ')') {
        let cleaned = token.trim_start_matches('v').trim_start_matches('(');
        let base = cleaned.split('-').next().unwrap_or(cleaned);
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() == 3
            && let (Ok(maj), Ok(min), Ok(pat)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            )
        {
            found = Some((maj, min, pat, cleaned.to_string()));
            break;
        }
    }
    let Some((maj, min, pat, ver_str)) = found else {
        return Err(OffrigError::Config(format!(
            "could not parse `wrangler --version` output: `{}`",
            raw.trim()
        )));
    };
    if (maj, min, pat) < MIN_WRANGLER_VERSION {
        return Err(OffrigError::Config(format!(
            "wrangler {ver_str} is too old: Cloudflare Containers deployment requires \
             wrangler >= {}.{}.{} (upgrade with `npm install -g wrangler@latest`)",
            MIN_WRANGLER_VERSION.0, MIN_WRANGLER_VERSION.1, MIN_WRANGLER_VERSION.2
        )));
    }
    Ok(ver_str)
}

#[derive(Debug, Deserialize)]
struct WhoamiJsonDto {
    #[serde(rename = "loggedIn", default)]
    logged_in: bool,
    #[serde(rename = "authType", default)]
    auth_type: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    accounts: Vec<WhoamiAccountDto>,
}

#[derive(Debug, Deserialize)]
struct WhoamiAccountDto {
    id: String,
    #[serde(default)]
    name: String,
}

pub fn parse_whoami_json(raw: &str) -> Result<WranglerWhoami, OffrigError> {
    let json_slice = extract_json_object(raw).unwrap_or(raw);
    let dto: WhoamiJsonDto = serde_json::from_str(json_slice).map_err(|err| {
        OffrigError::Config(format!("failed parsing `wrangler whoami --json`: {err}"))
    })?;
    Ok(WranglerWhoami {
        logged_in: dto.logged_in,
        auth_type: dto.auth_type,
        email: dto.email,
        accounts: dto
            .accounts
            .into_iter()
            .map(|a| WranglerAccount {
                id: a.id,
                name: a.name,
            })
            .collect(),
    })
}

pub fn is_worker_not_found_error(text: &str) -> bool {
    text.contains("code: 10007")
        || text.contains("\"code\":10007")
        || text.contains("\"code\": 10007")
        || text.contains("This Worker does not exist")
}

pub fn classify_deployments_list(
    success: bool,
    stdout: &str,
    stderr: &str,
    worker_name: &str,
) -> Result<WorkerCollisionStatus, OffrigError> {
    if success {
        return Ok(WorkerCollisionStatus::Exists);
    }
    let combined = format!("{stdout}\n{stderr}");
    if is_worker_not_found_error(&combined) {
        return Ok(WorkerCollisionStatus::Absent);
    }
    Err(OffrigError::Config(format!(
        "pre-deploy Cloudflare Worker collision check failed for `{worker_name}`: {}",
        summarize_wrangler_error(stdout, stderr)
    )))
}

#[derive(Debug, Deserialize)]
struct DeployNdjsonEvent {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    worker_name: Option<String>,
    #[serde(default)]
    version_id: Option<String>,
    #[serde(default)]
    targets: Vec<String>,
}

pub fn parse_deploy_ndjson(
    ndjson: &str,
    stdout: &str,
    stderr: &str,
) -> Result<WranglerDeployOutput, OffrigError> {
    let mut last_deploy: Option<WranglerDeployOutput> = None;
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<DeployNdjsonEvent>(trimmed)
            && ev.kind == "deploy"
        {
            last_deploy = Some(WranglerDeployOutput {
                worker_name: ev.worker_name,
                version_id: ev.version_id,
                targets: ev.targets,
            });
        }
    }
    if let Some(out) = last_deploy {
        return Ok(out);
    }
    // Fallback if a minimal fake/older wrapper didn't write NDJSON: extract https://*.workers.dev from stdout.
    let mut targets = Vec::new();
    for token in stdout.split_whitespace().chain(stderr.split_whitespace()) {
        if token.starts_with("https://") && token.contains(".workers.dev") {
            targets.push(token.trim_end_matches(['.', ',', ')']).to_string());
        }
    }
    Ok(WranglerDeployOutput {
        worker_name: None,
        version_id: None,
        targets,
    })
}

pub fn parse_containers_list_json(raw: &str) -> Result<Vec<WranglerContainerApp>, OffrigError> {
    let json_slice = extract_json_array(raw).unwrap_or(raw);
    serde_json::from_str(json_slice).map_err(|err| {
        OffrigError::Config(format!(
            "failed parsing `wrangler containers list --json`: {err}"
        ))
    })
}

#[derive(Debug, Deserialize)]
struct RegistryCredentialsDto {
    account_id: String,
    registry_host: String,
    username: String,
    password: String,
}

pub fn parse_registry_credentials_json(raw: &str) -> Result<RegistryCredentials, OffrigError> {
    let json_slice = extract_json_object(raw).unwrap_or(raw);
    let dto: RegistryCredentialsDto = serde_json::from_str(json_slice).map_err(|err| {
        OffrigError::Config(format!(
            "failed parsing `wrangler containers registries credentials --json`: {err}"
        ))
    })?;
    Ok(RegistryCredentials {
        account_id: dto.account_id,
        registry_host: dto.registry_host,
        username: dto.username,
        password: SecretValue::new(dto.password),
    })
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    (end >= start).then_some(&raw[start..=end])
}

fn extract_json_array(raw: &str) -> Option<&str> {
    let start = raw.find('[')?;
    let end = raw.rfind(']')?;
    (end >= start).then_some(&raw[start..=end])
}

fn summarize_wrangler_error(stdout: &str, stderr: &str) -> String {
    let err = stderr.trim();
    if !err.is_empty() {
        return truncate_tail(err, 600);
    }
    let out = stdout.trim();
    if !out.is_empty() {
        return truncate_tail(out, 600);
    }
    "no output captured".to_string()
}

fn truncate_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut start = text.len() - max_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &text[start..])
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wrangler_versions_and_enforces_minimum() {
        assert_eq!(
            parse_wrangler_version(" ⛅️ wrangler 4.170.0\n").unwrap(),
            "4.170.0"
        );
        assert_eq!(parse_wrangler_version("4.169.1").unwrap(), "4.169.1");
        assert!(parse_wrangler_version("4.169.0").is_err());
        assert!(parse_wrangler_version("3.99.0").is_err());
    }

    #[test]
    fn parses_whoami_and_collision_and_deploy_ndjson() {
        let whoami = parse_whoami_json(
            r#"{"loggedIn":true,"authType":"oauth","email":"dev@example.com","accounts":[{"id":"acct1","name":"Personal"}]}"#,
        )
        .unwrap();
        assert!(whoami.logged_in);
        assert_eq!(whoami.accounts.len(), 1);
        assert_eq!(whoami.accounts[0].id, "acct1");

        assert_eq!(
            classify_deployments_list(true, "[]", "", "gw").unwrap(),
            WorkerCollisionStatus::Exists
        );
        assert_eq!(
            classify_deployments_list(
                false,
                "",
                "This Worker does not exist on your account. [code: 10007]",
                "gw"
            )
            .unwrap(),
            WorkerCollisionStatus::Absent
        );
        assert!(classify_deployments_list(false, "", "500 internal error", "gw").is_err());

        let ndjson = r#"{"type":"wrangler-session","version":1}
{"type":"deploy","version":1,"worker_name":"offrig-gw-prod","version_id":"ver-123","targets":["https://offrig-gw-prod.acct.workers.dev"]}
"#;
        let parsed = parse_deploy_ndjson(ndjson, "", "").unwrap();
        assert_eq!(parsed.worker_name.as_deref(), Some("offrig-gw-prod"));
        assert_eq!(parsed.version_id.as_deref(), Some("ver-123"));
        assert_eq!(
            parsed.targets,
            vec!["https://offrig-gw-prod.acct.workers.dev".to_string()]
        );
    }

    #[test]
    fn parses_containers_list_and_registry_credentials() {
        let apps = parse_containers_list_json(
            r#"[{"id":"app-1","name":"offrig-gw-prod-sandboxdo","state":"ready","image":"registry.cloudflare.com/acct/repo@sha256:0123"}]"#,
        )
        .unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, "app-1");

        let creds = parse_registry_credentials_json(
            r#"{"account_id":"acct1","registry_host":"registry.cloudflare.com","username":"v1","password":"secret-password"}"#,
        )
        .unwrap();
        assert_eq!(creds.account_id, "acct1");
        assert_eq!(creds.username, "v1");
        assert_eq!(creds.password.expose(), "secret-password");
    }
}
