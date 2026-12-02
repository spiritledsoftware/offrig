//! Narrow `GatewayProber` seam and fresh-connection (`pool_max_idle_per_host(0)`) HTTP client
//! for post-deploy readiness, custom-domain TLS wait, `rotate-token` multi-isolate convergence,
//! and active Sandbox listing during `rig destroy`.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, StatusCode, redirect};
use serde::Deserialize;

use crate::error::OffrigError;
use crate::provider::http_client_builder;
use crate::secrets::{SecretValue, redact_secrets};

const HEADER_GATEWAY_VERSION: &str = "x-offrig-gateway-version";
const HEADER_CF_ACCESS_CLIENT_ID: &str = "CF-Access-Client-Id";
const HEADER_CF_ACCESS_CLIENT_SECRET: &str = "CF-Access-Client-Secret";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayProbeOutcome {
    Ready {
        gateway_version: Option<String>,
        image_digest: Option<String>,
    },
    Unauthorized,
    NotConfigured,
    AccessDenied(String),
    NotFound,
    TransientHttp(u16, String),
    NetworkOrTls(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSandboxSummary {
    pub id: String,
    pub state: String,
}

#[async_trait]
pub trait GatewayProber: Send + Sync {
    async fn probe(
        &self,
        base_url: &str,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
    ) -> Result<GatewayProbeOutcome, OffrigError>;

    async fn list_sandboxes(
        &self,
        base_url: &str,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
    ) -> Result<Vec<ActiveSandboxSummary>, OffrigError>;
}

/// Fresh-connection HTTP prober (`pool_max_idle_per_host(0)`) so every probe opens a new
/// TCP/TLS connection and fans out across Cloudflare edge isolates rather than pinning to one
/// HTTP/2 stream during `rotate-token` propagation.
#[derive(Debug, Clone)]
pub struct ReqwestGatewayProber {
    client: Client,
}

impl ReqwestGatewayProber {
    pub fn new() -> Result<Self, OffrigError> {
        let client = http_client_builder()
            .pool_max_idle_per_host(0)
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|err| {
                OffrigError::Config(format!("failed building Gateway probe HTTP client: {err}"))
            })?;
        Ok(Self { client })
    }

    fn apply_headers(
        mut req: reqwest::RequestBuilder,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
    ) -> reqwest::RequestBuilder {
        req = req.bearer_auth(token.expose());
        if let (Some(id), Some(sec)) = (cf_access_id, cf_access_secret) {
            req = req
                .header(HEADER_CF_ACCESS_CLIENT_ID, id.expose())
                .header(HEADER_CF_ACCESS_CLIENT_SECRET, sec.expose());
        }
        req
    }
}

#[derive(Debug, Deserialize)]
struct ProbeBodyDto {
    #[serde(default)]
    image_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SandboxesListDto {
    #[serde(default)]
    sandboxes: Vec<SandboxDto>,
}

#[derive(Debug, Deserialize)]
struct SandboxDto {
    id: String,
    #[serde(default)]
    state: String,
}

#[async_trait]
impl GatewayProber for ReqwestGatewayProber {
    async fn probe(
        &self,
        base_url: &str,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
    ) -> Result<GatewayProbeOutcome, OffrigError> {
        let url = format!("{}/v1/probe", base_url.trim_end_matches('/'));
        let req = Self::apply_headers(self.client.get(&url), token, cf_access_id, cf_access_secret);

        let mut secret_refs = vec![token.expose()];
        if let Some(id) = cf_access_id {
            secret_refs.push(id.expose());
        }
        if let Some(sec) = cf_access_secret {
            secret_refs.push(sec.expose());
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return Ok(GatewayProbeOutcome::NetworkOrTls(redact_secrets(
                    &err.to_string(),
                    &secret_refs,
                )));
            }
        };

        let status = resp.status();
        if status.is_redirection() {
            let loc = redact_secrets(
                resp.headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
                &secret_refs,
            );
            if loc.contains("cloudflareaccess.com") {
                return Ok(GatewayProbeOutcome::AccessDenied(format!(
                    "Cloudflare Access intercepted `/v1/probe` (redirect to `{loc}`)"
                )));
            }
            return Ok(GatewayProbeOutcome::TransientHttp(
                status.as_u16(),
                format!("redirect to `{loc}`"),
            ));
        }

        match status {
            StatusCode::OK => {
                let gateway_version = resp
                    .headers()
                    .get(HEADER_GATEWAY_VERSION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body = resp.json::<ProbeBodyDto>().await.ok();
                Ok(GatewayProbeOutcome::Ready {
                    gateway_version,
                    image_digest: body.and_then(|b| b.image_digest),
                })
            }
            StatusCode::UNAUTHORIZED => Ok(GatewayProbeOutcome::Unauthorized),
            StatusCode::SERVICE_UNAVAILABLE => Ok(GatewayProbeOutcome::NotConfigured),
            StatusCode::FORBIDDEN => {
                let text = resp.text().await.unwrap_or_default();
                Ok(GatewayProbeOutcome::AccessDenied(redact_secrets(
                    &format!("HTTP 403 Forbidden: {}", text.trim()),
                    &secret_refs,
                )))
            }
            StatusCode::NOT_FOUND => Ok(GatewayProbeOutcome::NotFound),
            other => {
                let text = resp.text().await.unwrap_or_default();
                Ok(GatewayProbeOutcome::TransientHttp(
                    other.as_u16(),
                    redact_secrets(text.trim(), &secret_refs),
                ))
            }
        }
    }

    async fn list_sandboxes(
        &self,
        base_url: &str,
        token: &SecretValue,
        cf_access_id: Option<&SecretValue>,
        cf_access_secret: Option<&SecretValue>,
    ) -> Result<Vec<ActiveSandboxSummary>, OffrigError> {
        let url = format!(
            "{}/v1/sandboxes?include_ephemeral=true",
            base_url.trim_end_matches('/')
        );
        let req = Self::apply_headers(self.client.get(&url), token, cf_access_id, cf_access_secret);

        let mut secret_refs = vec![token.expose()];
        if let Some(id) = cf_access_id {
            secret_refs.push(id.expose());
        }
        if let Some(sec) = cf_access_secret {
            secret_refs.push(sec.expose());
        }

        let resp = req.send().await.map_err(|err| {
            OffrigError::Config(redact_secrets(
                &format!("failed listing Sandboxes from `{url}`: {err}"),
                &secret_refs,
            ))
        })?;
        if !resp.status().is_success() {
            let st = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OffrigError::Config(redact_secrets(
                &format!("`GET {url}` returned HTTP {st}: {}", body.trim()),
                &secret_refs,
            )));
        }
        let dto: SandboxesListDto = resp.json().await.map_err(|err| {
            OffrigError::Config(format!("failed parsing `/v1/sandboxes` JSON: {err}"))
        })?;
        Ok(dto
            .sandboxes
            .into_iter()
            .map(|d| ActiveSandboxSummary {
                id: d.id,
                state: d.state,
            })
            .collect())
    }
}
