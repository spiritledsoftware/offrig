//! Release source seam (`ReleaseSource` trait + `HttpReleaseSource`), URL/limit validation,
//! redirect hardening, and SemVer tag normalization (`ADR-0022`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::Url;
use semver::Version;

use crate::error::OffrigError;

pub const DEFAULT_UPDATE_BASE_URL: &str = "https://github.com/spiritledsoftware/offrig/releases";
pub const ENV_UPDATE_BASE_URL: &str = "OFFRIG_UPDATE_BASE_URL";
pub const ENV_UPDATE_TIMEOUT_SECS: &str = "OFFRIG_UPDATE_TIMEOUT_SECS";
pub const ENV_UPDATE_MAX_ARCHIVE_BYTES: &str = "OFFRIG_UPDATE_MAX_ARCHIVE_BYTES";
pub const ENV_UPDATE_MAX_EXTRACTED_BYTES: &str = "OFFRIG_UPDATE_MAX_EXTRACTED_BYTES";
pub const ENV_UPDATE_MAX_CHECKSUM_BYTES: &str = "OFFRIG_UPDATE_MAX_CHECKSUM_BYTES";
pub const ENV_UPDATE_CHECK_INTERVAL_SECS: &str = "OFFRIG_UPDATE_CHECK_INTERVAL_SECS";

pub const DEFAULT_UPDATE_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_UPDATE_MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_UPDATE_MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_UPDATE_MAX_CHECKSUM_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_UPDATE_CHECK_INTERVAL_SECS: u64 = 86_400;

const MAX_DISCOVERY_REDIRECTS: usize = 5;
const MAX_DOWNLOAD_REDIRECTS: usize = 10;
const MAX_TRANSIENT_RETRIES: usize = 2;

/// Validated update URL and resource bounds resolved strictly from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateLimits {
    pub base_url: String,
    pub timeout: Duration,
    pub max_archive_bytes: u64,
    pub max_extracted_bytes: u64,
    pub max_checksum_bytes: u64,
    pub check_interval_secs: u64,
}

impl Default for UpdateLimits {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_UPDATE_BASE_URL.to_string(),
            timeout: Duration::from_secs(DEFAULT_UPDATE_TIMEOUT_SECS),
            max_archive_bytes: DEFAULT_UPDATE_MAX_ARCHIVE_BYTES,
            max_extracted_bytes: DEFAULT_UPDATE_MAX_EXTRACTED_BYTES,
            max_checksum_bytes: DEFAULT_UPDATE_MAX_CHECKSUM_BYTES,
            check_interval_secs: DEFAULT_UPDATE_CHECK_INTERVAL_SECS,
        }
    }
}

impl UpdateLimits {
    pub fn from_env() -> Result<Self, OffrigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, OffrigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let base_url = match lookup(ENV_UPDATE_BASE_URL)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => validate_update_base_url(&raw)?,
            None => DEFAULT_UPDATE_BASE_URL.to_string(),
        };

        let timeout_secs = parse_positive_u64_env(
            &mut lookup,
            ENV_UPDATE_TIMEOUT_SECS,
            DEFAULT_UPDATE_TIMEOUT_SECS,
        )?;
        let max_archive_bytes = parse_positive_u64_env(
            &mut lookup,
            ENV_UPDATE_MAX_ARCHIVE_BYTES,
            DEFAULT_UPDATE_MAX_ARCHIVE_BYTES,
        )?;
        let max_extracted_bytes = parse_positive_u64_env(
            &mut lookup,
            ENV_UPDATE_MAX_EXTRACTED_BYTES,
            DEFAULT_UPDATE_MAX_EXTRACTED_BYTES,
        )?;
        let max_checksum_bytes = parse_positive_u64_env(
            &mut lookup,
            ENV_UPDATE_MAX_CHECKSUM_BYTES,
            DEFAULT_UPDATE_MAX_CHECKSUM_BYTES,
        )?;
        let check_interval_secs = parse_nonneg_u64_env(
            &mut lookup,
            ENV_UPDATE_CHECK_INTERVAL_SECS,
            DEFAULT_UPDATE_CHECK_INTERVAL_SECS,
        )?;

        Ok(Self {
            base_url,
            timeout: Duration::from_secs(timeout_secs),
            max_archive_bytes,
            max_extracted_bytes,
            max_checksum_bytes,
            check_interval_secs,
        })
    }
}

fn parse_positive_u64_env<F>(
    lookup: &mut F,
    var: &'static str,
    default: u64,
) -> Result<u64, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let val = parse_nonneg_u64_env(lookup, var, default)?;
    if val == 0 {
        return Err(OffrigError::Config(format!(
            "invalid {var}=0: value must be greater than zero"
        )));
    }
    Ok(val)
}

fn parse_nonneg_u64_env<F>(
    lookup: &mut F,
    var: &'static str,
    default: u64,
) -> Result<u64, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let Some(raw) = lookup(var) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    trimmed.parse::<u64>().map_err(|err| {
        OffrigError::Config(format!("invalid environment variable {var}={raw:?}: {err}"))
    })
}

/// Strip embedded userinfo, query parameters, and fragments from a URL before including it in
/// CLI/JSON diagnostics so credentials and pre-signed CDN query tokens are never leaked.
fn redact_url_for_display(url: &Url) -> String {
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.set_query(None);
    clean.set_fragment(None);
    clean.to_string()
}

fn redact_url_str_for_display(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(parsed) => redact_url_for_display(&parsed),
        Err(_) => raw
            .split(['?', '#'])
            .next()
            .unwrap_or("<redacted>")
            .to_string(),
    }
}

/// Validate `OFFRIG_UPDATE_BASE_URL` (`https://` or loopback `http://127.0.0.1` / `[::1]` / `localhost`;
/// rejects `file://`, credentials, query/fragment, and whitespace/control characters).
pub fn validate_update_base_url(raw: &str) -> Result<String, OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OffrigError::Config(format!(
            "invalid {ENV_UPDATE_BASE_URL}: URL must be non-empty without whitespace or control characters"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| OffrigError::Config(format!("invalid {ENV_UPDATE_BASE_URL}: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OffrigError::Config(format!(
            "invalid {ENV_UPDATE_BASE_URL}: must not contain embedded userinfo credentials"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OffrigError::Config(format!(
            "invalid {ENV_UPDATE_BASE_URL}: must not contain query or fragment components"
        )));
    }
    validate_url_scheme_and_host(&parsed, ENV_UPDATE_BASE_URL, false)?;
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn validate_url_scheme_and_host(
    url: &Url,
    context: &str,
    require_https: bool,
) -> Result<(), OffrigError> {
    let safe_url = redact_url_for_display(url);
    let host = url.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(OffrigError::Config(format!(
            "invalid {context} `{safe_url}`: missing host"
        )));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            if require_https {
                return Err(OffrigError::Sync(format!(
                    "refusing HTTPS-to-HTTP redirect downgrade to `{safe_url}`"
                )));
            }
            if !is_loopback_host(host) {
                return Err(OffrigError::Config(format!(
                    "invalid {context} `{safe_url}`: `http://` is only allowed for loopback hosts (`127.0.0.1`, `[::1]`, `localhost`); use `https://`"
                )));
            }
            Ok(())
        }
        other => Err(OffrigError::Config(format!(
            "invalid {context} `{safe_url}`: unsupported URL scheme `{other}` (expected `https://` or loopback `http://`)"
        ))),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    clean == "127.0.0.1" || clean == "::1" || clean == "localhost"
}

/// Normalize and strictly validate a release tag (`vX.Y.Z` or bare `X.Y.Z` -> `("vX.Y.Z", Version)`).
/// Rejects `+build` metadata, whitespace, path separators, and traversal characters.
pub fn normalize_release_tag(raw: &str) -> Result<(String, Version), OffrigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OffrigError::Cli(
            "release version tag must not be empty".to_string(),
        ));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\0')
        || trimmed.contains('+')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(OffrigError::Cli(format!(
            "invalid release version `{raw}`: expected SemVer `vX.Y.Z` or `X.Y.Z` without build metadata or path characters"
        )));
    }
    let body = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let version = Version::parse(body).map_err(|err| {
        OffrigError::Cli(format!(
            "invalid release version `{raw}`: {err} (expected SemVer `vX.Y.Z` or `X.Y.Z`)"
        ))
    })?;
    if !version.build.is_empty() {
        return Err(OffrigError::Cli(format!(
            "invalid release version `{raw}`: `+build` metadata is not permitted in release tags"
        )));
    }
    Ok((format!("v{version}"), version))
}

/// Map the current host OS and architecture to one of the 4 published release archive triples.
pub fn current_target_triple() -> Result<&'static str, OffrigError> {
    target_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn target_triple_for(os: &str, arch: &str) -> Result<&'static str, OffrigError> {
    match (os, arch) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        _ => Err(OffrigError::Cli(format!(
            "no prebuilt release archive is published for platform `{os}/{arch}`; \
             install or update from source with `cargo install --locked offrig`"
        ))),
    }
}

/// Canonical release archive filename (`offrig-<tag>-<target>.tar.gz`).
pub fn release_archive_name(tag: &str, target_triple: &str) -> String {
    format!("offrig-{tag}-{target_triple}.tar.gz")
}

/// Narrow seam for discovering release tags and downloading checksum manifests and archives.
#[async_trait]
pub trait ReleaseSource: Send + Sync {
    /// Discover the latest stable release tag (normalized `vX.Y.Z`) without fetching HTML.
    async fn resolve_latest_tag(&self) -> Result<String, OffrigError>;

    /// Fetch the SHA-256 manifest for `archive_name`, trying `<archive_name>.sha256` first and
    /// falling back to `SHA256SUMS` strictly on HTTP `404`.
    async fn fetch_checksum_manifest(
        &self,
        tag: &str,
        archive_name: &str,
    ) -> Result<(String, String), OffrigError>;

    /// Stream `<archive_name>` for `tag` directly to `dest`, enforcing `max_archive_bytes`.
    async fn download_archive_to(
        &self,
        tag: &str,
        archive_name: &str,
        dest: &Path,
    ) -> Result<u64, OffrigError>;
}

/// Production HTTP release source backed by `reqwest` (`rustls` + `ring`), never reading or
/// forwarding `GITHUB_TOKEN` or `GH_TOKEN`.
pub struct HttpReleaseSource {
    limits: UpdateLimits,
    discovery_client: reqwest::Client,
    download_client: reqwest::Client,
}

impl HttpReleaseSource {
    pub fn new(limits: UpdateLimits) -> Result<Self, OffrigError> {
        let user_agent = format!("offrig/{}", env!("CARGO_PKG_VERSION"));

        let discovery_client = crate::provider::http_client_builder()
            .user_agent(&user_agent)
            .connect_timeout(limits.timeout)
            .timeout(limits.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| OffrigError::Sync(format!("failed building HTTP client: {err}")))?;

        let download_client = crate::provider::http_client_builder()
            .user_agent(&user_agent)
            .connect_timeout(limits.timeout)
            .timeout(limits.timeout)
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= MAX_DOWNLOAD_REDIRECTS {
                    return attempt.error(format!(
                        "too many HTTP redirects (exceeded max {MAX_DOWNLOAD_REDIRECTS} hops)"
                    ));
                }
                let prev_had_https = attempt.previous().iter().any(|u| u.scheme() == "https");
                if let Err(err) =
                    validate_url_scheme_and_host(attempt.url(), "redirect target", prev_had_https)
                {
                    return attempt.error(err.to_string());
                }
                attempt.follow()
            }))
            .build()
            .map_err(|err| OffrigError::Sync(format!("failed building HTTP client: {err}")))?;

        Ok(Self {
            limits,
            discovery_client,
            download_client,
        })
    }

    async fn send_with_retries(
        &self,
        client: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::Response, OffrigError> {
        let safe_url = redact_url_str_for_display(url);
        let mut last_err = None;
        for attempt in 0..=MAX_TRANSIENT_RETRIES {
            match client.request(method.clone(), url).send().await {
                Ok(resp) => {
                    if is_transient_status(resp.status()) && attempt < MAX_TRANSIENT_RETRIES {
                        last_err = Some(format!("HTTP {} from `{safe_url}`", resp.status()));
                        tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if err.is_timeout() {
                        return Err(format_timeout_error(
                            "HTTP request",
                            &safe_url,
                            self.limits.timeout,
                        ));
                    }
                    let retryable = err.is_connect() || err.is_body();
                    let safe_err = err.without_url();
                    if retryable && attempt < MAX_TRANSIENT_RETRIES {
                        last_err = Some(safe_err.to_string());
                        tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1))).await;
                        continue;
                    }
                    return Err(OffrigError::Sync(format!(
                        "HTTP request to `{safe_url}` failed: {safe_err}"
                    )));
                }
            }
        }
        Err(OffrigError::Sync(format!(
            "HTTP request to `{safe_url}` failed after retries: {}",
            last_err.unwrap_or_else(|| "unknown error".to_string())
        )))
    }

    async fn stream_bounded_into<W: Write>(
        &self,
        mut resp: reqwest::Response,
        url: &str,
        label: &str,
        limit: u64,
        limit_env: &'static str,
        sink: &mut W,
    ) -> Result<u64, OffrigError> {
        let safe_url = redact_url_str_for_display(url);
        if let Some(len) = resp.content_length()
            && len > limit
        {
            return Err(OffrigError::Sync(format!(
                "{label} from `{safe_url}` ({len} bytes) exceeds limit of {limit} bytes (configure `{limit_env}`)"
            )));
        }
        let mut written = 0u64;
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            if err.is_timeout() {
                format_timeout_error(
                    &format!("streaming {label}"),
                    &safe_url,
                    self.limits.timeout,
                )
            } else {
                OffrigError::Sync(format!(
                    "failed streaming {label} from `{safe_url}`: {}",
                    err.without_url()
                ))
            }
        })? {
            written = written.saturating_add(chunk.len() as u64);
            if written > limit {
                return Err(OffrigError::Sync(format!(
                    "{label} from `{safe_url}` exceeded limit of {limit} bytes while streaming (configure `{limit_env}`)"
                )));
            }
            sink.write_all(&chunk).map_err(|err| {
                OffrigError::Sync(format!("failed writing {label} from `{safe_url}`: {err}"))
            })?;
        }
        sink.flush()?;
        Ok(written)
    }

    async fn read_bounded_text(
        &self,
        resp: reqwest::Response,
        url: &str,
        limit: u64,
        limit_env: &'static str,
    ) -> Result<String, OffrigError> {
        let safe_url = redact_url_str_for_display(url);
        let mut buf = Vec::new();
        self.stream_bounded_into(resp, url, "checksum manifest", limit, limit_env, &mut buf)
            .await?;
        String::from_utf8(buf).map_err(|err| {
            OffrigError::Sync(format!(
                "checksum manifest from `{safe_url}` is not valid UTF-8: {err}"
            ))
        })
    }
}

fn format_timeout_error(action: &str, url: &str, timeout: Duration) -> OffrigError {
    OffrigError::Sync(format!(
        "{action} for `{url}` timed out after {}s (configure `{ENV_UPDATE_TIMEOUT_SECS}`)",
        timeout.as_secs()
    ))
}

fn is_transient_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    )
}

/// Extract `<tag>` from a `/releases/tag/<tag>` or `/tag/<tag>` redirect path.
fn extract_tag_from_path(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let (_, after) = trimmed.rsplit_once("/tag/")?;
    if after.is_empty() || after.contains('/') {
        return None;
    }
    Some(after)
}

#[async_trait]
impl ReleaseSource for HttpReleaseSource {
    async fn resolve_latest_tag(&self) -> Result<String, OffrigError> {
        let mut current = Url::parse(&format!("{}/latest", self.limits.base_url))
            .map_err(|err| OffrigError::Config(format!("invalid release discovery URL: {err}")))?;
        let mut saw_https = current.scheme() == "https";

        for _hop in 0..MAX_DISCOVERY_REDIRECTS {
            let safe_current = redact_url_for_display(&current);
            let resp = self
                .send_with_retries(
                    &self.discovery_client,
                    reqwest::Method::HEAD,
                    current.as_str(),
                )
                .await?;

            if !resp.status().is_redirection() {
                if resp.status() == StatusCode::NOT_FOUND {
                    return Err(OffrigError::Sync(
                        "no stable release published (use --version <TAG> to install a specific prerelease)"
                            .to_string(),
                    ));
                }
                return Err(OffrigError::Sync(format!(
                    "unexpected HTTP {} from `{safe_current}` while discovering latest release",
                    resp.status()
                )));
            }

            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    OffrigError::Sync(format!(
                        "redirect HTTP {} from `{safe_current}` missing Location header",
                        resp.status()
                    ))
                })?;

            let next = current.join(location).map_err(|err| {
                OffrigError::Sync(format!(
                    "invalid redirect Location from `{safe_current}`: {err}"
                ))
            })?;
            validate_url_scheme_and_host(&next, "redirect target", saw_https)?;
            if next.scheme() == "https" {
                saw_https = true;
            }

            if let Some(raw_tag) = extract_tag_from_path(next.path()) {
                let (normalized, _) = normalize_release_tag(raw_tag)?;
                return Ok(normalized);
            }

            // Live-verified GitHub behavior: repos with no stable release redirect
            // `/releases/latest` -> `/<owner>/<repo>/releases`.
            if next.path().trim_end_matches('/').ends_with("/releases") {
                return Err(OffrigError::Sync(
                    "no stable release published (use --version <TAG> to install a specific prerelease)"
                        .to_string(),
                ));
            }

            current = next;
        }

        Err(OffrigError::Sync(format!(
            "latest-release discovery exceeded max {MAX_DISCOVERY_REDIRECTS} redirect hops without reaching `/tag/<tag>`"
        )))
    }

    async fn fetch_checksum_manifest(
        &self,
        tag: &str,
        archive_name: &str,
    ) -> Result<(String, String), OffrigError> {
        let per_asset_name = format!("{archive_name}.sha256");
        let per_asset_url = format!("{}/download/{tag}/{per_asset_name}", self.limits.base_url);
        let resp = self
            .send_with_retries(&self.download_client, reqwest::Method::GET, &per_asset_url)
            .await?;

        if resp.status().is_success() {
            let body = self
                .read_bounded_text(
                    resp,
                    &per_asset_url,
                    self.limits.max_checksum_bytes,
                    ENV_UPDATE_MAX_CHECKSUM_BYTES,
                )
                .await?;
            return Ok((per_asset_name, body));
        }

        if resp.status() != StatusCode::NOT_FOUND {
            return Err(OffrigError::Sync(format!(
                "failed fetching checksum `{per_asset_url}`: HTTP {}",
                resp.status()
            )));
        }

        // Strict HTTP 404 fallback to aggregate `SHA256SUMS`.
        let sums_url = format!("{}/download/{tag}/SHA256SUMS", self.limits.base_url);
        let sums_resp = self
            .send_with_retries(&self.download_client, reqwest::Method::GET, &sums_url)
            .await?;
        if !sums_resp.status().is_success() {
            return Err(OffrigError::Sync(format!(
                "failed fetching fallback checksum manifest `{sums_url}`: HTTP {}",
                sums_resp.status()
            )));
        }
        let body = self
            .read_bounded_text(
                sums_resp,
                &sums_url,
                self.limits.max_checksum_bytes,
                ENV_UPDATE_MAX_CHECKSUM_BYTES,
            )
            .await?;
        Ok(("SHA256SUMS".to_string(), body))
    }

    async fn download_archive_to(
        &self,
        tag: &str,
        archive_name: &str,
        dest: &Path,
    ) -> Result<u64, OffrigError> {
        let url = format!("{}/download/{tag}/{archive_name}", self.limits.base_url);
        let resp = self
            .send_with_retries(&self.download_client, reqwest::Method::GET, &url)
            .await?;

        if !resp.status().is_success() {
            return Err(OffrigError::Sync(format!(
                "failed downloading release archive `{url}`: HTTP {}",
                resp.status()
            )));
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(|err| {
                OffrigError::Sync(format!(
                    "failed creating temporary archive `{}`: {err}",
                    dest.display()
                ))
            })?;
        match self
            .stream_bounded_into(
                resp,
                &url,
                &format!("release archive `{archive_name}`"),
                self.limits.max_archive_bytes,
                ENV_UPDATE_MAX_ARCHIVE_BYTES,
                &mut file,
            )
            .await
        {
            Ok(written) => Ok(written),
            Err(err) => {
                drop(file);
                let _ = fs::remove_file(dest);
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn validates_release_tags_and_rejects_build_metadata_or_traversal() {
        assert_eq!(
            normalize_release_tag("0.5.0").unwrap(),
            ("v0.5.0".to_string(), Version::new(0, 5, 0))
        );
        assert_eq!(
            normalize_release_tag("v0.5.0-rc.1").unwrap(),
            (
                "v0.5.0-rc.1".to_string(),
                Version::parse("0.5.0-rc.1").unwrap()
            )
        );
        for bad in [
            "",
            "v0.5.0+build.1",
            "0.5.0+abc",
            "../v0.5.0",
            "v0.5.0/evil",
            "v0.5.0?x=1",
            "v0.5.0#frag",
            "latest",
        ] {
            assert!(
                normalize_release_tag(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn validates_base_url_and_limits_from_env() {
        assert_eq!(
            validate_update_base_url("https://github.com/spiritledsoftware/offrig/releases/")
                .unwrap(),
            "https://github.com/spiritledsoftware/offrig/releases"
        );
        assert_eq!(
            validate_update_base_url("http://127.0.0.1:8080/releases").unwrap(),
            "http://127.0.0.1:8080/releases"
        );
        assert_eq!(
            validate_update_base_url("http://[::1]:8080/releases").unwrap(),
            "http://[::1]:8080/releases"
        );
        assert_eq!(
            validate_update_base_url("http://localhost:9000/releases").unwrap(),
            "http://localhost:9000/releases"
        );

        for bad in [
            "file:///tmp/releases",
            "http://example.com/releases",
            "https://user:pass@github.com/releases",
            "http://user:supersecret@example.com/releases",
            "https://github.com/releases?foo=bar",
            "https://github.com/releases#frag",
        ] {
            let err = validate_update_base_url(bad).unwrap_err();
            assert!(
                !err.to_string().contains("supersecret") && !err.to_string().contains("pass"),
                "URL validation error leaked credentials for `{bad}`: {err}"
            );
        }

        let mut env = BTreeMap::new();
        env.insert(ENV_UPDATE_MAX_ARCHIVE_BYTES.to_string(), "0".to_string());
        let err = UpdateLimits::from_lookup(|k| env.get(k).cloned()).unwrap_err();
        assert!(err.to_string().contains(ENV_UPDATE_MAX_ARCHIVE_BYTES));

        let mut env2 = BTreeMap::new();
        env2.insert(ENV_UPDATE_CHECK_INTERVAL_SECS.to_string(), "0".to_string());
        let lim = UpdateLimits::from_lookup(|k| env2.get(k).cloned()).unwrap();
        assert_eq!(lim.check_interval_secs, 0);
    }

    #[test]
    fn maps_supported_targets_and_rejects_unsupported() {
        assert_eq!(
            target_triple_for("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert_eq!(
            target_triple_for("macos", "x86_64").unwrap(),
            "x86_64-apple-darwin"
        );
        assert_eq!(
            target_triple_for("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            target_triple_for("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-musl"
        );
        let err = target_triple_for("freebsd", "x86_64").unwrap_err();
        assert!(err.to_string().contains("cargo install --locked offrig"));
    }
}
