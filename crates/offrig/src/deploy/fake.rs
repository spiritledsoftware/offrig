//! Deterministic in-memory fakes for `WranglerRunner`, `OciMirror`, `GatewayProber`,
//! and `InteractivePrompt` used by offline unit and contract tests.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::deploy::InteractivePrompt;
use crate::deploy::cloudflare::oci_mirror::{MirroredImage, OciMirror};
use crate::deploy::cloudflare::probe::{ActiveSandboxSummary, GatewayProbeOutcome, GatewayProber};
use crate::deploy::cloudflare::wrangler::{
    RegistryCredentials, WorkerCollisionStatus, WranglerAccount, WranglerContainerApp,
    WranglerDeployOutput, WranglerRunner, WranglerWhoami,
};
use crate::error::OffrigError;
use crate::secrets::SecretValue;

#[derive(Debug, Clone)]
pub struct RecordedDeployCall {
    pub account_id: String,
    pub wrangler_jsonc: String,
    pub had_dockerfile: bool,
    pub had_secrets_file: bool,
    pub secrets_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecordedSecretPut {
    pub account_id: String,
    pub worker_name: String,
    pub secret_name: String,
    pub secret_len: usize,
}

#[derive(Default)]
pub struct FakeWranglerState {
    pub version: String,
    pub whoami_queue: VecDeque<WranglerWhoami>,
    pub login_calls: usize,
    pub login_error: Option<String>,
    pub collision_status: Option<Result<WorkerCollisionStatus, String>>,
    pub deploy_results: VecDeque<Result<WranglerDeployOutput, String>>,
    pub deploy_calls: Vec<RecordedDeployCall>,
    pub secret_put_error: Option<String>,
    pub secret_puts: Vec<RecordedSecretPut>,
    pub containers_list_results: VecDeque<Result<Vec<WranglerContainerApp>, String>>,
    pub containers_list_calls: usize,
    pub containers_delete_results: VecDeque<Result<bool, String>>,
    pub containers_delete_calls: Vec<(String, String)>,
    pub delete_worker_results: VecDeque<Result<bool, String>>,
    pub delete_worker_calls: Vec<(String, String)>,
    pub registry_credentials: Option<RegistryCredentials>,
    pub registry_credentials_calls: usize,
}

#[derive(Clone, Default)]
pub struct FakeWranglerRunner {
    pub state: Arc<Mutex<FakeWranglerState>>,
}

impl FakeWranglerRunner {
    pub fn authenticated(account_id: &str, account_name: &str) -> Self {
        let state = FakeWranglerState {
            version: "4.170.0".to_string(),
            whoami_queue: VecDeque::from([WranglerWhoami {
                logged_in: true,
                auth_type: Some("oauth".to_string()),
                email: Some("dev@example.com".to_string()),
                accounts: vec![WranglerAccount {
                    id: account_id.to_string(),
                    name: account_name.to_string(),
                }],
            }]),
            collision_status: Some(Ok(WorkerCollisionStatus::Absent)),
            ..Default::default()
        };
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }
}

#[async_trait]
impl WranglerRunner for FakeWranglerRunner {
    async fn check_version(&self) -> Result<String, OffrigError> {
        let g = self.state.lock().unwrap();
        if g.version.is_empty() {
            Ok("4.170.0".to_string())
        } else {
            Ok(g.version.clone())
        }
    }

    async fn whoami(&self) -> Result<WranglerWhoami, OffrigError> {
        let mut g = self.state.lock().unwrap();
        if g.whoami_queue.len() > 1 {
            Ok(g.whoami_queue.pop_front().unwrap())
        } else if let Some(front) = g.whoami_queue.front() {
            Ok(front.clone())
        } else {
            Ok(WranglerWhoami {
                logged_in: false,
                auth_type: None,
                email: None,
                accounts: Vec::new(),
            })
        }
    }

    async fn login(&self) -> Result<(), OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.login_calls += 1;
        if let Some(ref err) = g.login_error {
            return Err(OffrigError::Config(err.clone()));
        }
        Ok(())
    }

    async fn check_worker_exists(
        &self,
        _account_id: &str,
        _worker_name: &str,
    ) -> Result<WorkerCollisionStatus, OffrigError> {
        let g = self.state.lock().unwrap();
        match &g.collision_status {
            Some(Ok(st)) => Ok(st.clone()),
            Some(Err(msg)) => Err(OffrigError::Config(msg.clone())),
            None => Ok(WorkerCollisionStatus::Absent),
        }
    }

    async fn deploy(
        &self,
        account_id: &str,
        config_path: &Path,
        secrets_file: Option<&Path>,
        _output_ndjson_path: &Path,
    ) -> Result<WranglerDeployOutput, OffrigError> {
        let wrangler_jsonc = std::fs::read_to_string(config_path).unwrap_or_default();
        let had_dockerfile = config_path
            .parent()
            .is_some_and(|p| p.join("Dockerfile").exists());
        let secrets_json = secrets_file.and_then(|p| std::fs::read_to_string(p).ok());
        let mut g = self.state.lock().unwrap();
        g.deploy_calls.push(RecordedDeployCall {
            account_id: account_id.to_string(),
            wrangler_jsonc,
            had_dockerfile,
            had_secrets_file: secrets_file.is_some(),
            secrets_json,
        });
        match g.deploy_results.pop_front() {
            Some(Ok(out)) => Ok(out),
            Some(Err(msg)) => Err(OffrigError::Config(msg)),
            None => Ok(WranglerDeployOutput {
                worker_name: Some("offrig-gw-test".to_string()),
                version_id: Some("ver-1".to_string()),
                targets: vec!["https://offrig-gw-test.acct.workers.dev".to_string()],
            }),
        }
    }

    async fn secret_put(
        &self,
        account_id: &str,
        worker_name: &str,
        secret_name: &str,
        secret_value: &SecretValue,
    ) -> Result<(), OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.secret_puts.push(RecordedSecretPut {
            account_id: account_id.to_string(),
            worker_name: worker_name.to_string(),
            secret_name: secret_name.to_string(),
            secret_len: secret_value.expose().len(),
        });
        if let Some(ref err) = g.secret_put_error {
            return Err(OffrigError::Config(err.clone()));
        }
        Ok(())
    }

    async fn containers_list(
        &self,
        _account_id: &str,
    ) -> Result<Vec<WranglerContainerApp>, OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.containers_list_calls += 1;
        match g.containers_list_results.pop_front() {
            Some(Ok(apps)) => Ok(apps),
            Some(Err(msg)) => Err(OffrigError::Config(msg)),
            None => Ok(Vec::new()),
        }
    }

    async fn containers_delete(&self, account_id: &str, app_id: &str) -> Result<bool, OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.containers_delete_calls
            .push((account_id.to_string(), app_id.to_string()));
        match g.containers_delete_results.pop_front() {
            Some(Ok(b)) => Ok(b),
            Some(Err(msg)) => Err(OffrigError::Config(msg)),
            None => Ok(true),
        }
    }

    async fn delete_worker(
        &self,
        account_id: &str,
        worker_name: &str,
    ) -> Result<bool, OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.delete_worker_calls
            .push((account_id.to_string(), worker_name.to_string()));
        match g.delete_worker_results.pop_front() {
            Some(Ok(b)) => Ok(b),
            Some(Err(msg)) => Err(OffrigError::Config(msg)),
            None => Ok(true),
        }
    }

    async fn registry_credentials(
        &self,
        account_id: &str,
        domain: &str,
        _expiration_minutes: u32,
    ) -> Result<RegistryCredentials, OffrigError> {
        let mut g = self.state.lock().unwrap();
        g.registry_credentials_calls += 1;
        if let Some(ref c) = g.registry_credentials {
            return Ok(c.clone());
        }
        Ok(RegistryCredentials {
            account_id: account_id.to_string(),
            registry_host: domain.to_string(),
            username: "v1".to_string(),
            password: SecretValue::new("fake-registry-pass".to_string()),
        })
    }
}

#[derive(Clone, Default)]
pub struct FakeOciMirror {
    pub calls: Arc<Mutex<Vec<(String, String)>>>,
    pub result: Arc<Mutex<Option<Result<MirroredImage, String>>>>,
}

#[async_trait]
impl OciMirror for FakeOciMirror {
    async fn mirror_to_cloudflare(
        &self,
        source_image_ref: &str,
        account_id: &str,
        _wrangler: &dyn WranglerRunner,
    ) -> Result<MirroredImage, OffrigError> {
        self.calls
            .lock()
            .unwrap()
            .push((source_image_ref.to_string(), account_id.to_string()));
        if let Some(ref res) = *self.result.lock().unwrap() {
            return match res {
                Ok(img) => Ok(img.clone()),
                Err(msg) => Err(OffrigError::Config(msg.clone())),
            };
        }
        let digest = source_image_ref
            .split_once('@')
            .map(|(_, d)| d.to_string())
            .unwrap_or_else(|| {
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string()
            });
        Ok(MirroredImage {
            managed_image_ref: format!(
                "registry.cloudflare.com/{account_id}/offrig-gateway-base@{digest}"
            ),
            manifest_digest: digest,
            blobs_uploaded: 2,
            blobs_skipped: 0,
        })
    }
}

type ProbeHook = Box<dyn Fn(&str, &str) -> GatewayProbeOutcome + Send + Sync>;

#[derive(Clone)]
pub struct FakeGatewayProber {
    pub outcomes: Arc<Mutex<VecDeque<GatewayProbeOutcome>>>,
    pub hook: Arc<Mutex<Option<ProbeHook>>>,
    pub probe_calls: Arc<Mutex<Vec<(String, String)>>>,
    pub sandboxes: Arc<Mutex<Result<Vec<ActiveSandboxSummary>, String>>>,
}

impl Default for FakeGatewayProber {
    fn default() -> Self {
        Self {
            outcomes: Arc::new(Mutex::new(VecDeque::new())),
            hook: Arc::new(Mutex::new(None)),
            probe_calls: Arc::new(Mutex::new(Vec::new())),
            sandboxes: Arc::new(Mutex::new(Ok(Vec::new()))),
        }
    }
}

impl FakeGatewayProber {
    pub fn always_ready(image_digest: Option<&str>) -> Self {
        let p = Self::default();
        p.outcomes
            .lock()
            .unwrap()
            .push_back(GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: image_digest.map(str::to_owned),
            });
        p
    }
}

#[async_trait]
impl GatewayProber for FakeGatewayProber {
    async fn probe(
        &self,
        base_url: &str,
        token: &SecretValue,
        _cf_access_id: Option<&SecretValue>,
        _cf_access_secret: Option<&SecretValue>,
    ) -> Result<GatewayProbeOutcome, OffrigError> {
        self.probe_calls
            .lock()
            .unwrap()
            .push((base_url.to_string(), token.expose().to_string()));
        if let Some(ref hook) = *self.hook.lock().unwrap() {
            return Ok(hook(base_url, token.expose()));
        }
        let mut q = self.outcomes.lock().unwrap();
        if q.len() > 1 {
            Ok(q.pop_front().unwrap())
        } else if let Some(front) = q.front() {
            Ok(front.clone())
        } else {
            Ok(GatewayProbeOutcome::Ready {
                gateway_version: Some("1".to_string()),
                image_digest: None,
            })
        }
    }

    async fn list_sandboxes(
        &self,
        _base_url: &str,
        _token: &SecretValue,
        _cf_access_id: Option<&SecretValue>,
        _cf_access_secret: Option<&SecretValue>,
    ) -> Result<Vec<ActiveSandboxSummary>, OffrigError> {
        match &*self.sandboxes.lock().unwrap() {
            Ok(list) => Ok(list.clone()),
            Err(msg) => Err(OffrigError::Config(msg.clone())),
        }
    }
}

#[derive(Clone)]
pub struct FakePrompt {
    pub tty: bool,
    pub selected_index: usize,
    pub confirm_result: bool,
}

impl Default for FakePrompt {
    fn default() -> Self {
        Self {
            tty: false,
            selected_index: 0,
            confirm_result: true,
        }
    }
}

#[async_trait]
impl InteractivePrompt for FakePrompt {
    fn is_tty(&self) -> bool {
        self.tty
    }

    async fn select_option(&self, _prompt: &str, options: &[String]) -> Result<usize, OffrigError> {
        if self.selected_index >= options.len() {
            return Err(OffrigError::Cli("fake selection out of range".into()));
        }
        Ok(self.selected_index)
    }

    async fn confirm_typed(&self, _prompt: &str, _expected: &str) -> Result<bool, OffrigError> {
        Ok(self.confirm_result)
    }
}
