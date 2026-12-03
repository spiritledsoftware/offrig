//! Narrow `TelemetrySink` seam with `HttpTelemetrySink` (direct HTTP over `reqwest` + `rustls`
//! `ring`, zero redirects, `X-Sentry-Rate-Limits` / `Retry-After` parsing) and `FakeTelemetrySink`
//! (`ADR-0023`).

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::HeaderMap;

use crate::product_telemetry::consent::{PostHogEndpoint, SentryEndpoint};
use crate::product_telemetry::events::{PostHogBatchPayload, SentryEnvelopeBytes};
use crate::provider::http_client_builder;

pub const DEFAULT_RATE_LIMIT_BACKOFF_SECS: u64 = 60;

/// Delivery classification returned by [`TelemetrySink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkOutcome {
    Sent,
    Retryable { retry_after_secs: Option<u64> },
    PermanentFailure,
}

/// Narrow transport seam for PostHog batch ingestion and Sentry Envelope submission.
#[async_trait]
pub trait TelemetrySink: Send + Sync {
    async fn send_posthog_batch(&self, payload: &PostHogBatchPayload) -> SinkOutcome;
    async fn send_sentry_envelope(&self, envelope: &SentryEnvelopeBytes) -> SinkOutcome;
}

/// Direct HTTP implementation using `crate::provider::http_client_builder()` with redirects
/// strictly disabled (`reqwest::redirect::Policy::none()`) so ingest keys never cross redirects.
pub struct HttpTelemetrySink {
    client: reqwest::Client,
    posthog: Option<PostHogEndpoint>,
    sentry: Option<SentryEndpoint>,
}

impl HttpTelemetrySink {
    pub fn new(
        posthog: Option<PostHogEndpoint>,
        sentry: Option<SentryEndpoint>,
        timeout: Duration,
    ) -> Result<Self, reqwest::Error> {
        let client = http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()?;
        Ok(Self {
            client,
            posthog,
            sentry,
        })
    }
}

#[async_trait]
impl TelemetrySink for HttpTelemetrySink {
    async fn send_posthog_batch(&self, payload: &PostHogBatchPayload) -> SinkOutcome {
        let Some(ref ep) = self.posthog else {
            return SinkOutcome::PermanentFailure;
        };
        let url = format!("{}/batch/", ep.host.trim_end_matches('/'));
        let ua = format!("offrig/{}", env!("CARGO_PKG_VERSION"));
        match self
            .client
            .post(&url)
            .header(reqwest::header::USER_AGENT, ua)
            .json(payload)
            .send()
            .await
        {
            Ok(resp) => classify_http_status(resp.status(), resp.headers(), false),
            Err(_) => SinkOutcome::Retryable {
                retry_after_secs: None,
            },
        }
    }

    async fn send_sentry_envelope(&self, envelope: &SentryEnvelopeBytes) -> SinkOutcome {
        let Some(ref ep) = self.sentry else {
            return SinkOutcome::PermanentFailure;
        };
        let ua = format!("offrig/{}", env!("CARGO_PKG_VERSION"));
        let auth = format!(
            "Sentry sentry_version=7, sentry_key={}, sentry_client=offrig/{}",
            ep.public_key,
            env!("CARGO_PKG_VERSION")
        );
        match self
            .client
            .post(&ep.envelope_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-sentry-envelope",
            )
            .header("X-Sentry-Auth", auth)
            .header(reqwest::header::USER_AGENT, ua)
            .body(envelope.bytes.clone())
            .send()
            .await
        {
            Ok(resp) => classify_http_status(resp.status(), resp.headers(), true),
            Err(_) => SinkOutcome::Retryable {
                retry_after_secs: None,
            },
        }
    }
}

/// Map HTTP status and rate-limit headers into [`SinkOutcome`]:
/// - `2xx` → `Sent`
/// - `429` → `Retryable { retry_after_secs }` (`X-Sentry-Rate-Limits` → `Retry-After` → `60s`)
/// - `5xx` → `Retryable { retry_after_secs: None }`
/// - `3xx` (redirects refused) or other `4xx` → `PermanentFailure`
pub fn classify_http_status(
    status: reqwest::StatusCode,
    headers: &HeaderMap,
    is_sentry: bool,
) -> SinkOutcome {
    if status.is_success() {
        return SinkOutcome::Sent;
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let retry_after = if is_sentry {
            parse_sentry_rate_limits_header(headers)
                .or_else(|| parse_retry_after_seconds(headers))
                .unwrap_or(DEFAULT_RATE_LIMIT_BACKOFF_SECS)
        } else {
            parse_retry_after_seconds(headers).unwrap_or(DEFAULT_RATE_LIMIT_BACKOFF_SECS)
        };
        return SinkOutcome::Retryable {
            retry_after_secs: Some(retry_after),
        };
    }
    if status.is_server_error() {
        return SinkOutcome::Retryable {
            retry_after_secs: None,
        };
    }
    SinkOutcome::PermanentFailure
}

/// Parse Sentry's `X-Sentry-Rate-Limits: <retry_after>:<categories>:<scope>:<reason_code>:<namespaces>`
/// returning the maximum backoff in seconds applying to `error`, `default`, or global (`""`) categories.
pub fn parse_sentry_rate_limits_header(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get("x-sentry-rate-limits")?.to_str().ok()?;
    parse_sentry_rate_limits_str(raw)
}

pub fn parse_sentry_rate_limits_str(raw: &str) -> Option<u64> {
    let mut max_secs: Option<u64> = None;
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(secs_str) = parts.next() else {
            continue;
        };
        let Ok(secs) = secs_str.trim().parse::<u64>() else {
            continue;
        };
        let categories = parts.next().unwrap_or("").trim();
        let applies = categories.is_empty()
            || categories.split(';').any(|cat| {
                let c = cat.trim();
                c.is_empty() || c.eq_ignore_ascii_case("error") || c.eq_ignore_ascii_case("default")
            });
        if applies && secs > 0 {
            max_secs = Some(max_secs.map_or(secs, |cur| cur.max(secs)));
        }
    }
    max_secs
}

fn parse_retry_after_seconds(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let secs = raw.trim().parse::<u64>().ok()?;
    (secs > 0).then_some(secs)
}

/// Deterministic in-memory test adapter for [`TelemetrySink`].
pub struct FakeTelemetrySink {
    pub posthog_outcome: Mutex<SinkOutcome>,
    pub sentry_outcome: Mutex<SinkOutcome>,
    pub posthog_batches: Mutex<Vec<PostHogBatchPayload>>,
    pub sentry_envelopes: Mutex<Vec<SentryEnvelopeBytes>>,
}

impl FakeTelemetrySink {
    pub fn new(posthog_outcome: SinkOutcome, sentry_outcome: SinkOutcome) -> Self {
        Self {
            posthog_outcome: Mutex::new(posthog_outcome),
            sentry_outcome: Mutex::new(sentry_outcome),
            posthog_batches: Mutex::new(Vec::new()),
            sentry_envelopes: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl TelemetrySink for FakeTelemetrySink {
    async fn send_posthog_batch(&self, payload: &PostHogBatchPayload) -> SinkOutcome {
        self.posthog_batches.lock().unwrap().push(payload.clone());
        *self.posthog_outcome.lock().unwrap()
    }

    async fn send_sentry_envelope(&self, envelope: &SentryEnvelopeBytes) -> SinkOutcome {
        self.sentry_envelopes.lock().unwrap().push(envelope.clone());
        *self.sentry_outcome.lock().unwrap()
    }
}
