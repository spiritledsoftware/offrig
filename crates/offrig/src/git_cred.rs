//! CLI-local ephemeral git credential provider (`0x04` callback) and **Local daemon**
//! routing bridge (`ADR-0005`, `ADR-0011`, `ADR-0014`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use offrig_protocol::{GitCredentialRequest, GitCredentialResponse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};

use crate::config::normalize_credential_host;
use crate::provider::{Provider, SandboxId, SecretSessionTainter};
use crate::secrets::SecretValue;

pub const ENV_GIT_CRED_TIMEOUT_SECS: &str = "OFFRIG_GIT_CRED_TIMEOUT_SECS";
pub const DEFAULT_GIT_CRED_TIMEOUT_SECS: u64 = 30;
const MAX_GIT_CRED_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_DYNAMIC_SECRETS: usize = 256;

/// Thread-safe per-Run collector for dynamically minted `0x04` git credentials so host
/// stream redactors, reports, errors, and telemetry scrubbers redact them immediately.
#[derive(Debug, Default)]
pub struct DynamicSecretCollector {
    values: Mutex<Vec<SecretValue>>,
    generation: AtomicU64,
}

impl DynamicSecretCollector {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record(&self, value: &str) {
        if value.is_empty() {
            return;
        }
        let mut list = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if list.iter().any(|s| s.expose() == value) || list.len() >= MAX_DYNAMIC_SECRETS {
            return;
        }
        list.push(SecretValue::new(value.to_string()));
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn snapshot_strings(&self) -> Vec<String> {
        let list = self.values.lock().unwrap_or_else(|e| e.into_inner());
        list.iter().map(|s| s.expose().to_string()).collect()
    }

    pub fn extend_into(&self, target: &mut Vec<String>) {
        let list = self.values.lock().unwrap_or_else(|e| e.into_inner());
        target.extend(list.iter().map(|s| s.expose().to_string()));
    }
}

/// Recording wrapper around any [`GitCredentialProvider`] that records minted `Found`
/// passwords into a [`DynamicSecretCollector`] synchronously before returning them.
pub struct RecordingGitCredentialProvider {
    inner: Arc<dyn GitCredentialProvider>,
    collector: Arc<DynamicSecretCollector>,
}

impl RecordingGitCredentialProvider {
    pub fn new(
        inner: Arc<dyn GitCredentialProvider>,
        collector: Arc<DynamicSecretCollector>,
    ) -> Arc<Self> {
        Arc::new(Self { inner, collector })
    }
}

#[async_trait]
impl GitCredentialProvider for RecordingGitCredentialProvider {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        let resp = self.inner.fill(req).await;
        if let GitCredentialResponse::Found { ref password, .. } = resp {
            self.collector.record(password);
        }
        resp
    }
}

/// Fail-closed wrapper around any [`GitCredentialProvider`] that synchronously invokes
/// [`SecretSessionTainter::taint_session`] before returning a `0x04`
/// [`GitCredentialResponse::Found`] credential to the **Sandbox** Worker (`ADR-0025`).
///
/// If tainting fails, credential delivery is blocked (`GitCredentialResponse::Error`) so
/// unattended timeouts/stops can never auto-snapshot an un-scanned credential.
pub struct SecretTaintingGitCredentialProvider {
    inner: Arc<dyn GitCredentialProvider>,
    tainter: Arc<dyn SecretSessionTainter>,
    sandbox_id: SandboxId,
}

impl SecretTaintingGitCredentialProvider {
    pub fn new(
        inner: Arc<dyn GitCredentialProvider>,
        tainter: Arc<dyn SecretSessionTainter>,
        sandbox_id: SandboxId,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            tainter,
            sandbox_id,
        })
    }
}

#[async_trait]
impl GitCredentialProvider for SecretTaintingGitCredentialProvider {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        let resp = self.inner.fill(req).await;
        if matches!(resp, GitCredentialResponse::Found { .. })
            && let Err(err) = self.tainter.taint_session(&self.sandbox_id).await
        {
            return GitCredentialResponse::Error {
                message: format!(
                    "failed tainting Sandbox `{}` session before delivering git credential: {err}",
                    self.sandbox_id.0
                ),
            };
        }
        resp
    }
}

/// Wrap `inner` in [`SecretTaintingGitCredentialProvider`] when `provider` supplies a
/// [`SecretSessionTainter`]; otherwise return `inner` unchanged.
pub fn wrap_git_credential_provider_with_tainter(
    inner: Arc<dyn GitCredentialProvider>,
    provider: &dyn Provider,
    sandbox_id: &SandboxId,
) -> Arc<dyn GitCredentialProvider> {
    match provider.secret_session_tainter() {
        Some(tainter) => {
            SecretTaintingGitCredentialProvider::new(inner, tainter, sandbox_id.clone())
        }
        None => inner,
    }
}

/// Injectable seam for answering Worker-initiated `0x04` `GitCredential` lookups.
#[async_trait]
pub trait GitCredentialProvider: Send + Sync {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse;
}

/// Default CLI-local provider executing `git credential fill` fresh per lookup for hosts
/// explicitly listed in user-local `[git].credential_hosts`.
#[derive(Debug, Clone)]
pub struct LocalGitCredentialProvider {
    allowed_hosts: BTreeSet<String>,
    non_interactive: bool,
    timeout: Duration,
    git_bin: String,
    env_overrides: Option<BTreeMap<String, String>>,
}

impl LocalGitCredentialProvider {
    pub fn new(credential_hosts: &[String], non_interactive: bool) -> Self {
        let allowed_hosts: BTreeSet<String> = credential_hosts
            .iter()
            .filter_map(|h| normalize_credential_host(h).ok())
            .collect();
        let timeout_secs = std::env::var(ENV_GIT_CRED_TIMEOUT_SECS)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_GIT_CRED_TIMEOUT_SECS);
        Self {
            allowed_hosts,
            non_interactive,
            timeout: Duration::from_secs(timeout_secs),
            git_bin: "git".to_string(),
            env_overrides: None,
        }
    }

    pub fn with_git_bin_and_timeout(
        mut self,
        git_bin: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        self.git_bin = git_bin.into();
        self.timeout = timeout;
        self
    }

    pub fn with_env_overrides(mut self, env: BTreeMap<String, String>) -> Self {
        self.env_overrides = Some(env);
        self
    }

    pub fn is_host_allowed(&self, raw_host: &str) -> bool {
        normalize_credential_host(raw_host)
            .map(|h| self.allowed_hosts.contains(&h))
            .unwrap_or(false)
    }
}

#[async_trait]
impl GitCredentialProvider for LocalGitCredentialProvider {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        if let Err(err) = req.validate() {
            return GitCredentialResponse::Error {
                message: err.to_string(),
            };
        }
        if !self.is_host_allowed(&req.host) {
            return GitCredentialResponse::NotFound;
        }

        let mut input = format!("protocol={}\nhost={}\n", req.protocol, req.host);
        if let Some(ref path) = req.path
            && !path.is_empty()
        {
            input.push_str(&format!("path={path}\n"));
        }
        if let Some(ref username) = req.username
            && !username.is_empty()
        {
            input.push_str(&format!("username={username}\n"));
        }
        input.push('\n');

        let mut cmd = Command::new(&self.git_bin);
        if let Some(ref env_map) = self.env_overrides {
            cmd.envs(env_map);
        }
        cmd.args(["credential", "fill"])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if self.non_interactive {
            cmd.env("GCM_INTERACTIVE", "never");
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                return GitCredentialResponse::Error {
                    message: format!("failed spawning `{}` credential fill: {err}", self.git_bin),
                };
            }
        };

        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");

        let fut = async move {
            let _ = stdin.write_all(input.as_bytes()).await;
            let _ = stdin.shutdown().await;
            drop(stdin);

            let out_fut = async {
                let mut buf = Vec::new();
                let mut lim = (&mut stdout).take((MAX_GIT_CRED_OUTPUT_BYTES + 1) as u64);
                lim.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, std::io::Error>(buf)
            };
            let err_fut = async {
                let mut buf = Vec::new();
                let mut lim = (&mut stderr).take(1024);
                lim.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, std::io::Error>(buf)
            };
            let (out_res, err_res, status_res) = tokio::join!(out_fut, err_fut, child.wait());
            Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
        };

        let (stdout_bytes, _stderr_bytes, status) = match tokio::time::timeout(self.timeout, fut)
            .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                return GitCredentialResponse::Error {
                    message: format!("failed reading `git credential fill` output: {err}"),
                };
            }
            Err(_) => {
                return GitCredentialResponse::Error {
                    message: format!(
                        "git_credential_timeout exceeded after {}s while fetching credentials for `{}` (raise via `{ENV_GIT_CRED_TIMEOUT_SECS}`)",
                        self.timeout.as_secs(),
                        req.host
                    ),
                };
            }
        };

        if !status.success() {
            return GitCredentialResponse::NotFound;
        }
        if stdout_bytes.len() > MAX_GIT_CRED_OUTPUT_BYTES {
            return GitCredentialResponse::Error {
                message: format!(
                    "max_git_cred_output_bytes ({MAX_GIT_CRED_OUTPUT_BYTES} bytes, fixed safety cap) exceeded by `git credential fill` output"
                ),
            };
        }
        let Ok(text) = std::str::from_utf8(&stdout_bytes) else {
            return GitCredentialResponse::Error {
                message: "git credential output was not valid UTF-8".to_string(),
            };
        };

        let mut username: Option<String> = None;
        let mut password: Option<String> = None;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "username" if !v.is_empty() => username = Some(v.to_string()),
                    "password" if !v.is_empty() => password = Some(v.to_string()),
                    _ => {}
                }
            }
        }

        match (username, password) {
            (Some(username), Some(password)) => {
                let resp = GitCredentialResponse::Found { username, password };
                match resp.validate() {
                    Ok(()) => resp,
                    Err(err) => GitCredentialResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            _ => GitCredentialResponse::NotFound,
        }
    }
}

/// Outbound callback envelope routed from the **Local daemon** back to the originating CLI
/// process over `daemon.sock` (`ADR-0014`).
pub type GitCredCallbackSender =
    mpsc::Sender<(GitCredentialRequest, oneshot::Sender<GitCredentialResponse>)>;

/// Routes Worker-initiated `0x04` `GitCredentialRequest`s for a dedicated per-request
/// session (such as an ephemeral Layer-1 Deps builder) directly over a CLI callback channel.
pub struct ChannelGitCredentialProvider {
    sender: GitCredCallbackSender,
}

impl ChannelGitCredentialProvider {
    pub fn new(sender: GitCredCallbackSender) -> Arc<Self> {
        Arc::new(Self { sender })
    }
}

#[async_trait]
impl GitCredentialProvider for ChannelGitCredentialProvider {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.sender.send((req, reply_tx)).await.is_err() {
            return GitCredentialResponse::NotFound;
        }
        reply_rx.await.unwrap_or(GitCredentialResponse::NotFound)
    }
}

/// Routes Worker-initiated `0x04` `GitCredentialRequest`s inside the **Local daemon** by
/// `run_id` back to the originating CLI process (preserving caller env/Keychain context).
#[derive(Default)]
pub struct DaemonGitCredentialBridge {
    routes: Mutex<HashMap<u64, GitCredCallbackSender>>,
}

impl DaemonGitCredentialBridge {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register_run(
        self: &Arc<Self>,
        run_id: u64,
        sender: GitCredCallbackSender,
    ) -> GitCredRouteGuard {
        if let Ok(mut map) = self.routes.lock() {
            map.insert(run_id, sender);
        }
        GitCredRouteGuard {
            bridge: Arc::clone(self),
            run_id,
        }
    }
}

pub struct GitCredRouteGuard {
    bridge: Arc<DaemonGitCredentialBridge>,
    run_id: u64,
}

impl Drop for GitCredRouteGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.bridge.routes.lock() {
            map.remove(&self.run_id);
        }
    }
}

#[async_trait]
impl GitCredentialProvider for DaemonGitCredentialBridge {
    async fn fill(&self, req: GitCredentialRequest) -> GitCredentialResponse {
        let sender = self
            .routes
            .lock()
            .ok()
            .and_then(|map| map.get(&req.run_id).cloned());
        let Some(tx) = sender else {
            return GitCredentialResponse::NotFound;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx.send((req, reply_tx)).await.is_err() {
            return GitCredentialResponse::NotFound;
        }
        reply_rx.await.unwrap_or(GitCredentialResponse::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_provider_enforces_exact_normalized_host_allowlist() {
        let prov = LocalGitCredentialProvider::new(
            &[
                "GitHub.com:443".to_string(),
                "gitlab.internal:8443".to_string(),
            ],
            true,
        );
        assert!(prov.is_host_allowed("github.com"));
        assert!(prov.is_host_allowed("GITHUB.COM:443"));
        assert!(prov.is_host_allowed("gitlab.internal:8443"));
        assert!(!prov.is_host_allowed("evil.github.com"));
        assert!(!prov.is_host_allowed("gitlab.internal"));

        // Disallowed host returns NotFound without executing git.
        let resp = prov
            .fill(GitCredentialRequest {
                run_id: 1,
                protocol: "https".to_string(),
                host: "evil.example.com".to_string(),
                path: None,
                username: None,
            })
            .await;
        assert_eq!(resp, GitCredentialResponse::NotFound);
    }

    #[tokio::test]
    async fn daemon_bridge_routes_by_run_id_and_cleans_up_on_drop() {
        let bridge = DaemonGitCredentialBridge::new();
        let (tx, mut rx) = mpsc::channel(4);
        let guard = bridge.register_run(42, tx);

        let responder = tokio::spawn(async move {
            if let Some((req, reply)) = rx.recv().await {
                assert_eq!(req.run_id, 42);
                let _ = reply.send(GitCredentialResponse::Found {
                    username: "bot".to_string(),
                    password: "secret_token_value".to_string(),
                });
            }
        });

        let resp = bridge
            .fill(GitCredentialRequest {
                run_id: 42,
                protocol: "https".to_string(),
                host: "github.com".to_string(),
                path: None,
                username: None,
            })
            .await;
        assert!(matches!(resp, GitCredentialResponse::Found { .. }));
        responder.await.unwrap();

        drop(guard);
        let after = bridge
            .fill(GitCredentialRequest {
                run_id: 42,
                protocol: "https".to_string(),
                host: "github.com".to_string(),
                path: None,
                username: None,
            })
            .await;
        assert_eq!(after, GitCredentialResponse::NotFound);
    }
}
