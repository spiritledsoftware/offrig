//! Pure-Rust OCI Distribution v2 image mirror (`ghcr.io` -> `registry.cloudflare.com`)
//! using bounded-memory fixed-chunk streaming (8 MiB chunks) and on-the-fly SHA-256 verification.

use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use futures_util::StreamExt;
use reqwest::{Client, StatusCode, Url, header};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::deploy::cloudflare::wrangler::{RegistryCredentials, WranglerRunner};
use crate::error::OffrigError;
use crate::provider::http_client_builder;
use crate::secrets::{SecretValue, redact_secrets};

pub const CLOUDFLARE_MANAGED_REGISTRY_HOST: &str = "registry.cloudflare.com";
pub const CLOUDFLARE_MIRROR_REPO_NAME: &str = "offrig-gateway-base";

const DEFAULT_MIN_CHUNK_BYTES: usize = 5 * 1024 * 1024;
const MAX_MIN_CHUNK_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_PATCH_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const BLOB_RETRY_ATTEMPTS: usize = 3;
const MAX_SOURCE_REDIRECTS: usize = 5;

const ACCEPT_MANIFEST_HEADER: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json";

const MEDIA_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MEDIA_DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const MEDIA_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// Result returned after mirroring a digest-pinned OCI image into Cloudflare's managed registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirroredImage {
    pub managed_image_ref: String,
    pub manifest_digest: String,
    pub blobs_uploaded: usize,
    pub blobs_skipped: usize,
}

#[async_trait]
pub trait OciMirror: Send + Sync {
    async fn mirror_to_cloudflare(
        &self,
        source_image_ref: &str,
        account_id: &str,
        wrangler: &dyn WranglerRunner,
    ) -> Result<MirroredImage, OffrigError>;
}

/// Parsed digest-pinned OCI reference (`<registry>/<repo>@sha256:<64-hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOciRef {
    pub registry: String,
    pub repository: String,
    pub digest: String,
}

impl ParsedOciRef {
    pub fn parse(raw: &str) -> Result<Self, OffrigError> {
        let trimmed = raw.trim();
        let Some((name_part, digest_hex)) = trimmed.split_once("@sha256:") else {
            return Err(OffrigError::Config(format!(
                "invalid OCI image reference `{raw}`: expected `<registry>/<repository>@sha256:<64 lowercase hex>`"
            )));
        };
        if digest_hex.len() != 64
            || !digest_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(OffrigError::Config(format!(
                "invalid OCI image digest in `{raw}`: expected 64 lowercase hex characters"
            )));
        }
        let Some((registry, repository)) = name_part.split_once('/') else {
            return Err(OffrigError::Config(format!(
                "invalid OCI image reference `{raw}`: missing `<registry>/<repository>`"
            )));
        };
        if registry.is_empty()
            || repository.is_empty()
            || name_part
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '?' | '#' | '\\'))
            || repository
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(OffrigError::Config(format!(
                "invalid OCI image reference `{raw}`"
            )));
        }
        Ok(Self {
            registry: registry.to_string(),
            repository: repository.to_string(),
            digest: format!("sha256:{digest_hex}"),
        })
    }
}

pub fn is_valid_sha256_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a Cloudflare managed registry digest-pinned ref (per R3.2):
/// `^registry\.cloudflare\.com/<account_id>/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$`.
pub fn is_valid_cloudflare_managed_image_ref(image_ref: &str, account_id: &str) -> bool {
    let prefix = format!("{CLOUDFLARE_MANAGED_REGISTRY_HOST}/{account_id}/");
    let Some(rest) = image_ref.strip_prefix(&prefix) else {
        return false;
    };
    let Some((repo, hex)) = rest.split_once("@sha256:") else {
        return false;
    };
    if repo.is_empty()
        || repo
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !repo
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone)]
pub struct ReqwestOciMirror {
    source_scheme: String,
    dest_base_url: Option<String>,
    min_chunk_floor: usize,
    patch_chunk_size: usize,
}

impl Default for ReqwestOciMirror {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestOciMirror {
    pub fn new() -> Self {
        Self {
            source_scheme: "https".to_string(),
            dest_base_url: None,
            min_chunk_floor: DEFAULT_MIN_CHUNK_BYTES,
            patch_chunk_size: DEFAULT_PATCH_CHUNK_BYTES,
        }
    }

    /// Configure local HTTP endpoints and smaller chunk sizes for deterministic contract tests.
    pub fn for_local_test(
        dest_base_url: String,
        min_chunk_floor: usize,
        patch_chunk_size: usize,
    ) -> Self {
        Self {
            source_scheme: "http".to_string(),
            dest_base_url: Some(dest_base_url.trim_end_matches('/').to_string()),
            min_chunk_floor,
            patch_chunk_size,
        }
    }

    fn build_http_client(&self) -> Result<Client, OffrigError> {
        http_client_builder()
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(120))
            .build()
            .map_err(|err| OffrigError::Config(format!("failed building OCI HTTP client: {err}")))
    }

    fn source_base_url(&self, registry: &str) -> String {
        format!(
            "{}://{}",
            self.source_scheme,
            registry.trim_end_matches('/')
        )
    }

    fn dest_base_url(&self, creds: &RegistryCredentials) -> String {
        self.dest_base_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", creds.registry_host.trim_end_matches('/')))
    }

    async fn source_get_with_bearer(
        &self,
        client: &Client,
        url: &str,
        accept: Option<&str>,
        bearer: &mut Option<SecretValue>,
    ) -> Result<reqwest::Response, OffrigError> {
        let initial_url = Url::parse(url)
            .map_err(|err| OffrigError::Config(format!("invalid OCI source URL `{url}`: {err}")))?;

        'auth_attempt: for attempt in 0..2 {
            let mut current_url = initial_url.clone();
            let mut send_auth = true;

            for hop in 0..=MAX_SOURCE_REDIRECTS {
                let mut req = client.get(current_url.clone());
                if let Some(a) = accept {
                    req = req.header(header::ACCEPT, a);
                }
                if send_auth && let Some(tok) = bearer.as_ref() {
                    req = req.bearer_auth(tok.expose());
                }
                let resp = req.send().await.map_err(|err| {
                    OffrigError::Config(format!(
                        "OCI source request failed for `{current_url}`: {err}"
                    ))
                })?;

                if resp.status() == StatusCode::UNAUTHORIZED
                    && attempt == 0
                    && hop == 0
                    && let Some(www) = resp
                        .headers()
                        .get(header::WWW_AUTHENTICATE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                    && let Some(token) =
                        fetch_anonymous_bearer_token(client, &www, &self.source_scheme).await?
                {
                    *bearer = Some(token);
                    continue 'auth_attempt;
                }

                if matches!(
                    resp.status(),
                    StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::SEE_OTHER
                        | StatusCode::TEMPORARY_REDIRECT
                        | StatusCode::PERMANENT_REDIRECT
                ) {
                    if hop == MAX_SOURCE_REDIRECTS {
                        return Err(OffrigError::Config(format!(
                            "OCI source redirect limit exceeded (max_oci_source_redirects={MAX_SOURCE_REDIRECTS}; fixed safety cap) for `{url}`"
                        )));
                    }
                    let location = resp
                        .headers()
                        .get(header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            OffrigError::Config(format!(
                                "OCI source redirect HTTP {} missing valid `Location` header for `{current_url}`",
                                resp.status().as_u16()
                            ))
                        })?;
                    let next_url = current_url.join(location).map_err(|err| {
                        OffrigError::Config(format!(
                            "invalid OCI source redirect `Location` `{location}`: {err}"
                        ))
                    })?;
                    if next_url.scheme() != self.source_scheme {
                        return Err(OffrigError::Config(format!(
                            "refusing OCI source redirect to scheme `{}` (expected `{}`)",
                            next_url.scheme(),
                            self.source_scheme
                        )));
                    }
                    if next_url.origin() != current_url.origin() {
                        send_auth = false;
                    }
                    current_url = next_url;
                    continue;
                }

                return Ok(resp);
            }
        }
        Err(OffrigError::Config(format!(
            "OCI source registry rejected authentication for `{url}`"
        )))
    }

    async fn fetch_verified_manifest(
        &self,
        client: &Client,
        src: &ParsedOciRef,
        digest: &str,
        bearer: &mut Option<SecretValue>,
    ) -> Result<(String, Vec<u8>), OffrigError> {
        if !is_valid_sha256_digest(digest) {
            return Err(OffrigError::Config(format!(
                "invalid OCI manifest digest `{digest}`"
            )));
        }
        let url = format!(
            "{}/v2/{}/manifests/{digest}",
            self.source_base_url(&src.registry),
            src.repository
        );
        let mut last_err = None;
        for _attempt in 0..BLOB_RETRY_ATTEMPTS {
            let resp = match self
                .source_get_with_bearer(client, &url, Some(ACCEPT_MANIFEST_HEADER), bearer)
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            let status = resp.status();
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(MEDIA_OCI_MANIFEST)
                .split(';')
                .next()
                .unwrap_or(MEDIA_OCI_MANIFEST)
                .trim()
                .to_string();
            if status.is_server_error() {
                last_err = Some(OffrigError::Config(format!(
                    "failed fetching OCI manifest `{}` (HTTP {})",
                    url,
                    status.as_u16()
                )));
                continue;
            }
            if !status.is_success() {
                return Err(OffrigError::Config(format!(
                    "failed fetching OCI manifest `{}` (HTTP {})",
                    url,
                    status.as_u16()
                )));
            }
            let body = read_bounded_bytes(resp, MAX_MANIFEST_BYTES, "OCI manifest").await?;
            let actual_digest = sha256_digest(&body);
            if actual_digest != digest {
                return Err(OffrigError::Config(format!(
                    "OCI manifest digest mismatch for `{}`: expected `{digest}`, got `{actual_digest}`",
                    src.repository
                )));
            }
            return Ok((content_type, body));
        }
        Err(last_err.unwrap_or_else(|| {
            OffrigError::Config(format!("failed fetching OCI manifest `{url}`"))
        }))
    }

    async fn verify_config_platform(
        &self,
        client: &Client,
        src: &ParsedOciRef,
        config_digest: &str,
        bearer: &mut Option<SecretValue>,
    ) -> Result<(), OffrigError> {
        if !is_valid_sha256_digest(config_digest) {
            return Err(OffrigError::Config(format!(
                "invalid OCI config digest `{config_digest}`"
            )));
        }
        let url = format!(
            "{}/v2/{}/blobs/{config_digest}",
            self.source_base_url(&src.registry),
            src.repository
        );
        let mut last_err = None;
        for _attempt in 0..BLOB_RETRY_ATTEMPTS {
            let resp = match self
                .source_get_with_bearer(client, &url, None, bearer)
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            if resp.status().is_server_error() {
                last_err = Some(OffrigError::Config(format!(
                    "failed fetching OCI config blob `{config_digest}` (HTTP {})",
                    resp.status().as_u16()
                )));
                continue;
            }
            if !resp.status().is_success() {
                return Err(OffrigError::Config(format!(
                    "failed fetching OCI config blob `{config_digest}` (HTTP {})",
                    resp.status().as_u16()
                )));
            }
            let body = read_bounded_bytes(resp, MAX_CONFIG_BYTES, "OCI image config").await?;
            let actual = sha256_digest(&body);
            if actual != config_digest {
                return Err(OffrigError::Config(format!(
                    "OCI config blob digest mismatch: expected `{config_digest}`, got `{actual}`"
                )));
            }
            let cfg: ImageConfigDto = serde_json::from_slice(&body).map_err(|err| {
                OffrigError::Config(format!("failed parsing OCI image config JSON: {err}"))
            })?;
            if cfg.os.as_deref() != Some("linux") || cfg.architecture.as_deref() != Some("amd64") {
                return Err(OffrigError::Config(format!(
                    "base image platform must be `linux/amd64`, got `{}/{}`",
                    cfg.os.as_deref().unwrap_or("unknown"),
                    cfg.architecture.as_deref().unwrap_or("unknown")
                )));
            }
            return Ok(());
        }
        Err(last_err.unwrap_or_else(|| {
            OffrigError::Config(format!("failed fetching OCI config blob `{config_digest}`"))
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn mirror_single_blob(
        &self,
        client: &Client,
        src: &ParsedOciRef,
        source_bearer: &mut Option<SecretValue>,
        dest_repo: &str,
        account_id: &str,
        wrangler: &dyn WranglerRunner,
        creds: &mut RegistryCredentials,
        desc: &OciDescriptor,
    ) -> Result<bool, OffrigError> {
        let mut refreshed_creds = false;
        let mut last_err: Option<OffrigError> = None;

        for _attempt in 0..BLOB_RETRY_ATTEMPTS {
            let dest_base = self.dest_base_url(creds);
            let head_url = format!("{dest_base}/v2/{dest_repo}/blobs/{}", desc.digest);
            let head_resp = client
                .head(&head_url)
                .basic_auth(&creds.username, Some(creds.password.expose()))
                .send()
                .await;

            match head_resp {
                Ok(r) if r.status().is_success() => return Ok(false),
                Ok(r) if r.status() == StatusCode::UNAUTHORIZED && !refreshed_creds => {
                    *creds = wrangler
                        .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                        .await?;
                    refreshed_creds = true;
                    continue;
                }
                Ok(r) if r.status() == StatusCode::NOT_FOUND => {}
                Ok(r) if r.status().is_server_error() => {
                    last_err = Some(OffrigError::Config(format!(
                        "Cloudflare registry HEAD `{}` returned HTTP {}",
                        desc.digest,
                        r.status().as_u16()
                    )));
                    continue;
                }
                Ok(r) => {
                    return Err(OffrigError::Config(format!(
                        "Cloudflare registry HEAD `{}` failed with HTTP {}",
                        desc.digest,
                        r.status().as_u16()
                    )));
                }
                Err(err) => {
                    last_err = Some(OffrigError::Config(format!(
                        "Cloudflare registry HEAD `{}` transport error: {err}",
                        desc.digest
                    )));
                    continue;
                }
            }

            // Start upload session on destination registry.
            let start_url = format!("{dest_base}/v2/{dest_repo}/blobs/uploads/");
            let start_resp = match client
                .post(&start_url)
                .basic_auth(&creds.username, Some(creds.password.expose()))
                .header(header::CONTENT_LENGTH, "0")
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    last_err = Some(OffrigError::Config(format!(
                        "Cloudflare registry POST upload session failed: {err}"
                    )));
                    continue;
                }
            };

            if start_resp.status() == StatusCode::UNAUTHORIZED && !refreshed_creds {
                *creds = wrangler
                    .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                    .await?;
                refreshed_creds = true;
                continue;
            }
            if start_resp.status() != StatusCode::ACCEPTED {
                let st = start_resp.status().as_u16();
                let err = OffrigError::Config(format!(
                    "Cloudflare registry POST `{start_url}` returned HTTP {st} (expected 202)"
                ));
                if start_resp.status().is_server_error() {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }

            let min_chunk_hdr = start_resp
                .headers()
                .get("oci-chunk-min-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok());
            if let Some(m) = min_chunk_hdr
                && m > MAX_MIN_CHUNK_BYTES
            {
                return Err(OffrigError::Config(format!(
                    "Cloudflare registry `oci-chunk-min-length` ({m} bytes) exceeds 64 MiB safety cap ({MAX_MIN_CHUNK_BYTES} bytes)"
                )));
            }
            let min_chunk = min_chunk_hdr
                .unwrap_or(self.min_chunk_floor)
                .max(self.min_chunk_floor);
            let max_chunk_hdr = start_resp
                .headers()
                .get("oci-chunk-max-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok());
            if let Some(max_len) = max_chunk_hdr
                && max_len < min_chunk
            {
                return Err(OffrigError::Config(format!(
                    "Cloudflare registry `oci-chunk-max-length` ({max_len} bytes) is smaller than required minimum chunk size ({min_chunk} bytes)"
                )));
            }
            let patch_chunk = match max_chunk_hdr {
                Some(max_len) => self.patch_chunk_size.max(min_chunk).min(max_len),
                None => self.patch_chunk_size.max(min_chunk),
            };

            let location = start_resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    OffrigError::Config(
                        "Cloudflare registry upload session missing `Location` header".into(),
                    )
                })?;
            let base_parsed = Url::parse(&dest_base).map_err(|err| {
                OffrigError::Config(format!(
                    "invalid destination registry URL `{dest_base}`: {err}"
                ))
            })?;
            let mut upload_url = join_same_origin_url(&base_parsed, location)?;

            // Open source blob stream.
            let src_blob_url = format!(
                "{}/v2/{}/blobs/{}",
                self.source_base_url(&src.registry),
                src.repository,
                desc.digest
            );
            let src_resp = match self
                .source_get_with_bearer(client, &src_blob_url, None, source_bearer)
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    let _ = abort_upload(client, &upload_url, creds).await;
                    last_err = Some(err);
                    continue;
                }
            };
            if !src_resp.status().is_success() {
                let st = src_resp.status().as_u16();
                let err = OffrigError::Config(format!(
                    "source OCI blob `{}` returned HTTP {st}",
                    desc.digest
                ));
                let _ = abort_upload(client, &upload_url, creds).await;
                if src_resp.status().is_server_error() {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }

            let mut stream = src_resp.bytes_stream();
            let mut hasher = Sha256::new();
            let mut buf = BytesMut::with_capacity(patch_chunk);
            let mut total_bytes: u64 = 0;
            let mut uploaded_offset: u64 = 0;
            let mut retry_blob = false;

            while let Some(chunk_res) = stream.next().await {
                let chunk = match chunk_res {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = abort_upload(client, &upload_url, creds).await;
                        last_err = Some(OffrigError::Config(format!(
                            "stream error reading OCI blob `{}`: {err}",
                            desc.digest
                        )));
                        retry_blob = true;
                        break;
                    }
                };
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                if total_bytes > desc.size {
                    let _ = abort_upload(client, &upload_url, creds).await;
                    return Err(OffrigError::Config(format!(
                        "OCI blob `{}` exceeded declared size ({total_bytes} > {} bytes)",
                        desc.digest, desc.size
                    )));
                }
                hasher.update(&chunk);
                buf.extend_from_slice(&chunk);

                while buf.len() >= patch_chunk {
                    let to_send = buf.split_to(patch_chunk).freeze();
                    let end = uploaded_offset + to_send.len() as u64 - 1;
                    let patch_resp = client
                        .patch(upload_url.clone())
                        .basic_auth(&creds.username, Some(creds.password.expose()))
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .header(header::CONTENT_LENGTH, to_send.len().to_string())
                        .header(header::CONTENT_RANGE, format!("{uploaded_offset}-{end}"))
                        .body(to_send)
                        .send()
                        .await;
                    match patch_resp {
                        Ok(r) if r.status() == StatusCode::ACCEPTED => {
                            if let Some(loc) = r
                                .headers()
                                .get(header::LOCATION)
                                .and_then(|v| v.to_str().ok())
                            {
                                upload_url = join_same_origin_url(&base_parsed, loc)?;
                            }
                            uploaded_offset = end + 1;
                        }
                        Ok(r) if r.status() == StatusCode::UNAUTHORIZED && !refreshed_creds => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            *creds = wrangler
                                .registry_credentials(
                                    account_id,
                                    CLOUDFLARE_MANAGED_REGISTRY_HOST,
                                    15,
                                )
                                .await?;
                            refreshed_creds = true;
                            retry_blob = true;
                            break;
                        }
                        Ok(r) if r.status().is_server_error() => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            last_err = Some(OffrigError::Config(format!(
                                "Cloudflare registry PATCH failed with HTTP {}",
                                r.status().as_u16()
                            )));
                            retry_blob = true;
                            break;
                        }
                        Ok(r) => {
                            let st = r.status().as_u16();
                            let _ = abort_upload(client, &upload_url, creds).await;
                            return Err(OffrigError::Config(format!(
                                "Cloudflare registry PATCH `{}` failed with HTTP {st}",
                                desc.digest
                            )));
                        }
                        Err(err) => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            last_err = Some(OffrigError::Config(format!(
                                "Cloudflare registry PATCH transport error: {err}"
                            )));
                            retry_blob = true;
                            break;
                        }
                    }
                }
                if retry_blob {
                    break;
                }
            }

            if retry_blob {
                continue;
            }

            // Verify exact size and SHA-256 BEFORE finalizing upload.
            if total_bytes != desc.size {
                let _ = abort_upload(client, &upload_url, creds).await;
                return Err(OffrigError::Config(format!(
                    "OCI blob `{}` truncated: expected {} bytes, got {total_bytes}",
                    desc.digest, desc.size
                )));
            }
            let actual_digest = format!("sha256:{}", crate::deploy::hex_lower(&hasher.finalize()));
            if actual_digest != desc.digest {
                let _ = abort_upload(client, &upload_url, creds).await;
                return Err(OffrigError::Config(format!(
                    "OCI blob SHA-256 mismatch: expected `{}`, got `{actual_digest}`",
                    desc.digest
                )));
            }

            // Commit either monolithically (offset == 0) or final PATCH + empty PUT (offset > 0).
            if uploaded_offset == 0 {
                let remaining = buf.freeze();
                let mut put_url = upload_url.clone();
                put_url
                    .query_pairs_mut()
                    .append_pair("digest", &desc.digest);
                let put_resp = client
                    .put(put_url)
                    .basic_auth(&creds.username, Some(creds.password.expose()))
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CONTENT_LENGTH, remaining.len().to_string())
                    .body(remaining)
                    .send()
                    .await;
                match put_resp {
                    Ok(r) if r.status().is_success() => return Ok(true),
                    Ok(r) if r.status() == StatusCode::UNAUTHORIZED && !refreshed_creds => {
                        *creds = wrangler
                            .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                            .await?;
                        refreshed_creds = true;
                        continue;
                    }
                    Ok(r) if r.status().is_server_error() => {
                        last_err = Some(OffrigError::Config(format!(
                            "Cloudflare registry monolithic PUT failed with HTTP {}",
                            r.status().as_u16()
                        )));
                        continue;
                    }
                    Ok(r) => {
                        return Err(OffrigError::Config(format!(
                            "Cloudflare registry monolithic PUT `{}` failed with HTTP {}",
                            desc.digest,
                            r.status().as_u16()
                        )));
                    }
                    Err(err) => {
                        last_err = Some(OffrigError::Config(format!(
                            "Cloudflare registry monolithic PUT transport error: {err}"
                        )));
                        continue;
                    }
                }
            } else {
                // Cloudflare R2 requires uniform non-final chunks of `patch_chunk` and a final
                // chunk <= `patch_chunk`; here `buf.len()` is guaranteed in `[0, patch_chunk)`.
                let tail = buf.freeze();
                if !tail.is_empty() {
                    let end = uploaded_offset + tail.len() as u64 - 1;
                    let patch_resp = client
                        .patch(upload_url.clone())
                        .basic_auth(&creds.username, Some(creds.password.expose()))
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .header(header::CONTENT_LENGTH, tail.len().to_string())
                        .header(header::CONTENT_RANGE, format!("{uploaded_offset}-{end}"))
                        .body(tail)
                        .send()
                        .await;
                    match patch_resp {
                        Ok(r) if r.status() == StatusCode::ACCEPTED => {
                            if let Some(loc) = r
                                .headers()
                                .get(header::LOCATION)
                                .and_then(|v| v.to_str().ok())
                            {
                                upload_url = join_same_origin_url(&base_parsed, loc)?;
                            }
                        }
                        Ok(r) if r.status() == StatusCode::UNAUTHORIZED && !refreshed_creds => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            *creds = wrangler
                                .registry_credentials(
                                    account_id,
                                    CLOUDFLARE_MANAGED_REGISTRY_HOST,
                                    15,
                                )
                                .await?;
                            refreshed_creds = true;
                            continue;
                        }
                        Ok(r) if r.status().is_server_error() => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            last_err = Some(OffrigError::Config(format!(
                                "Cloudflare registry final PATCH failed with HTTP {}",
                                r.status().as_u16()
                            )));
                            continue;
                        }
                        Ok(r) => {
                            let st = r.status().as_u16();
                            let _ = abort_upload(client, &upload_url, creds).await;
                            return Err(OffrigError::Config(format!(
                                "Cloudflare registry final PATCH `{}` failed with HTTP {st}",
                                desc.digest
                            )));
                        }
                        Err(err) => {
                            let _ = abort_upload(client, &upload_url, creds).await;
                            last_err = Some(OffrigError::Config(format!(
                                "Cloudflare registry final PATCH transport error: {err}"
                            )));
                            continue;
                        }
                    }
                }

                let mut fin_url = upload_url.clone();
                fin_url
                    .query_pairs_mut()
                    .append_pair("digest", &desc.digest);
                let fin_resp = client
                    .put(fin_url)
                    .basic_auth(&creds.username, Some(creds.password.expose()))
                    .header(header::CONTENT_LENGTH, "0")
                    .send()
                    .await;
                match fin_resp {
                    Ok(r) if r.status().is_success() => return Ok(true),
                    Ok(r) if r.status() == StatusCode::UNAUTHORIZED && !refreshed_creds => {
                        *creds = wrangler
                            .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                            .await?;
                        refreshed_creds = true;
                        continue;
                    }
                    Ok(r) if r.status().is_server_error() => {
                        last_err = Some(OffrigError::Config(format!(
                            "Cloudflare registry final PUT failed with HTTP {}",
                            r.status().as_u16()
                        )));
                        continue;
                    }
                    Ok(r) => {
                        return Err(OffrigError::Config(format!(
                            "Cloudflare registry final PUT `{}` failed with HTTP {}",
                            desc.digest,
                            r.status().as_u16()
                        )));
                    }
                    Err(err) => {
                        last_err = Some(OffrigError::Config(format!(
                            "Cloudflare registry final PUT transport error: {err}"
                        )));
                        continue;
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            OffrigError::Config(format!(
                "failed mirroring OCI blob `{}` after {BLOB_RETRY_ATTEMPTS} attempts",
                desc.digest
            ))
        }))
    }
}

#[async_trait]
impl OciMirror for ReqwestOciMirror {
    async fn mirror_to_cloudflare(
        &self,
        source_image_ref: &str,
        account_id: &str,
        wrangler: &dyn WranglerRunner,
    ) -> Result<MirroredImage, OffrigError> {
        let src = ParsedOciRef::parse(source_image_ref)?;
        let client = self.build_http_client()?;
        let mut source_bearer: Option<SecretValue> = None;

        // 1. Fetch & verify source manifest (unwrapping OCI Image Index / Docker Manifest List if needed).
        let (mut manifest_media_type, mut manifest_bytes) = self
            .fetch_verified_manifest(&client, &src, &src.digest, &mut source_bearer)
            .await?;
        let mut target_manifest_digest = src.digest.clone();

        if is_manifest_index(&manifest_media_type, &manifest_bytes) {
            let index: OciIndexDto = serde_json::from_slice(&manifest_bytes).map_err(|err| {
                OffrigError::Config(format!("failed parsing OCI Image Index JSON: {err}"))
            })?;
            let child = index
                .manifests
                .into_iter()
                .find(|m| {
                    let is_attestation = m
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get("vnd.docker.reference.type"))
                        .is_some_and(|v| v == "attestation-manifest");
                    !is_attestation
                        && m.platform.as_ref().is_some_and(|p| {
                            p.os.as_deref() == Some("linux")
                                && p.architecture.as_deref() == Some("amd64")
                        })
                })
                .ok_or_else(|| {
                    OffrigError::Config(format!(
                        "OCI Image Index `{source_image_ref}` does not contain a `linux/amd64` manifest"
                    ))
                })?;
            target_manifest_digest = child.digest.clone();
            let (child_ct, child_bytes) = self
                .fetch_verified_manifest(&client, &src, &child.digest, &mut source_bearer)
                .await?;
            manifest_media_type = child_ct;
            manifest_bytes = child_bytes;
        }

        let manifest: OciManifestDto = serde_json::from_slice(&manifest_bytes).map_err(|err| {
            OffrigError::Config(format!("failed parsing OCI image manifest JSON: {err}"))
        })?;
        self.verify_config_platform(&client, &src, &manifest.config.digest, &mut source_bearer)
            .await?;

        // 2. Mint temporary Cloudflare managed registry credentials.
        let mut creds = wrangler
            .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
            .await?;

        let dest_repo = format!("{account_id}/{CLOUDFLARE_MIRROR_REPO_NAME}");

        // 3. Mirror unique [config, ...layers] sequentially with HEAD dedup + fixed-chunk streaming.
        let mut seen = HashSet::new();
        let mut descriptors = Vec::with_capacity(1 + manifest.layers.len());
        if seen.insert(manifest.config.digest.clone()) {
            descriptors.push(manifest.config.clone());
        }
        for layer in &manifest.layers {
            if seen.insert(layer.digest.clone()) {
                descriptors.push(layer.clone());
            }
        }

        let mut blobs_uploaded = 0usize;
        let mut blobs_skipped = 0usize;
        for desc in &descriptors {
            if !is_valid_sha256_digest(&desc.digest) {
                return Err(OffrigError::Config(format!(
                    "invalid OCI descriptor digest `{}`",
                    desc.digest
                )));
            }
            let res = self
                .mirror_single_blob(
                    &client,
                    &src,
                    &mut source_bearer,
                    &dest_repo,
                    account_id,
                    wrangler,
                    &mut creds,
                    desc,
                )
                .await;
            let uploaded = res.map_err(|err| {
                let mut secret_refs = vec![creds.password.expose()];
                if let Some(ref b) = source_bearer {
                    secret_refs.push(b.expose());
                }
                err.redact_with(&secret_refs)
            })?;
            if uploaded {
                blobs_uploaded += 1;
            } else {
                blobs_skipped += 1;
            }
        }

        // 4. HEAD then digest-only PUT manifest preserving exact bytes & media type,
        // with 401 credential refresh and transient 5xx/network retries.
        let mut manifest_refreshed_creds = false;
        let mut manifest_err: Option<OffrigError> = None;
        let mut manifest_done = false;
        for _attempt in 0..BLOB_RETRY_ATTEMPTS {
            let dest_base = self.dest_base_url(&creds);
            let manifest_url =
                format!("{dest_base}/v2/{dest_repo}/manifests/{target_manifest_digest}");

            let head_m = match client
                .head(&manifest_url)
                .basic_auth(&creds.username, Some(creds.password.expose()))
                .header(header::ACCEPT, &manifest_media_type)
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    manifest_err = Some(OffrigError::Config(redact_secrets(
                        &format!("Cloudflare registry HEAD manifest failed: {err}"),
                        &[creds.password.expose()],
                    )));
                    continue;
                }
            };

            if head_m.status().is_success() {
                manifest_done = true;
                break;
            }
            if head_m.status() == StatusCode::UNAUTHORIZED && !manifest_refreshed_creds {
                creds = wrangler
                    .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                    .await?;
                manifest_refreshed_creds = true;
                continue;
            }
            if head_m.status().is_server_error() {
                manifest_err = Some(OffrigError::Config(format!(
                    "Cloudflare registry HEAD manifest `{target_manifest_digest}` returned HTTP {}",
                    head_m.status().as_u16()
                )));
                continue;
            }

            let put_m = match client
                .put(&manifest_url)
                .basic_auth(&creds.username, Some(creds.password.expose()))
                .header(header::CONTENT_TYPE, &manifest_media_type)
                .body(manifest_bytes.clone())
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    manifest_err = Some(OffrigError::Config(redact_secrets(
                        &format!("Cloudflare registry PUT manifest failed: {err}"),
                        &[creds.password.expose()],
                    )));
                    continue;
                }
            };
            if put_m.status().is_success() {
                manifest_done = true;
                break;
            }
            if put_m.status() == StatusCode::UNAUTHORIZED && !manifest_refreshed_creds {
                creds = wrangler
                    .registry_credentials(account_id, CLOUDFLARE_MANAGED_REGISTRY_HOST, 15)
                    .await?;
                manifest_refreshed_creds = true;
                continue;
            }
            if put_m.status().is_server_error() {
                manifest_err = Some(OffrigError::Config(format!(
                    "Cloudflare registry PUT manifest `{target_manifest_digest}` returned HTTP {}",
                    put_m.status().as_u16()
                )));
                continue;
            }
            return Err(OffrigError::Config(format!(
                "Cloudflare registry PUT manifest `{target_manifest_digest}` failed with HTTP {}",
                put_m.status().as_u16()
            )));
        }
        if !manifest_done {
            return Err(manifest_err.unwrap_or_else(|| {
                OffrigError::Config(format!(
                    "Cloudflare registry PUT manifest `{target_manifest_digest}` failed after {BLOB_RETRY_ATTEMPTS} attempts"
                ))
            }));
        }

        let managed_image_ref =
            format!("{CLOUDFLARE_MANAGED_REGISTRY_HOST}/{dest_repo}@{target_manifest_digest}");
        Ok(MirroredImage {
            managed_image_ref,
            manifest_digest: target_manifest_digest,
            blobs_uploaded,
            blobs_skipped,
        })
    }
}

async fn abort_upload(client: &Client, upload_url: &Url, creds: &RegistryCredentials) {
    let _ = client
        .delete(upload_url.clone())
        .basic_auth(&creds.username, Some(creds.password.expose()))
        .send()
        .await;
}

async fn read_bounded_bytes(
    resp: reqwest::Response,
    limit: usize,
    label: &str,
) -> Result<Vec<u8>, OffrigError> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|err| OffrigError::Config(format!("failed reading {label} body: {err}")))?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(OffrigError::Config(format!(
                "{label} exceeds safety limit of {limit} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", crate::deploy::hex_lower(&hasher.finalize()))
}

fn is_manifest_index(content_type: &str, body: &[u8]) -> bool {
    if content_type == MEDIA_OCI_INDEX || content_type == MEDIA_DOCKER_LIST {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("manifests").and_then(|m| m.as_array()).map(|_| true))
        .unwrap_or(false)
}

fn join_same_origin_url(base: &Url, location: &str) -> Result<Url, OffrigError> {
    let joined = base.join(location).map_err(|err| {
        OffrigError::Config(format!("invalid registry Location `{location}`: {err}"))
    })?;
    if joined.origin() != base.origin() {
        return Err(OffrigError::Config(format!(
            "refusing cross-origin registry upload redirect from `{}` to `{}`",
            base.origin().ascii_serialization(),
            joined.origin().ascii_serialization()
        )));
    }
    Ok(joined)
}

/// Exchange an anonymous OCI `WWW-Authenticate: Bearer realm=...,service=...,scope=...` challenge.
async fn fetch_anonymous_bearer_token(
    client: &Client,
    www_authenticate: &str,
    expected_scheme: &str,
) -> Result<Option<SecretValue>, OffrigError> {
    let trimmed = www_authenticate.trim();
    let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    else {
        return Ok(None);
    };

    let mut realm: Option<String> = None;
    let mut service: Option<String> = None;
    let mut scope: Option<String> = None;
    for part in split_auth_params(rest) {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_string();
            match key.as_str() {
                "realm" => realm = Some(val),
                "service" => service = Some(val),
                "scope" => scope = Some(val),
                _ => {}
            }
        }
    }
    let Some(realm) = realm else {
        return Ok(None);
    };

    let mut url = Url::parse(&realm)
        .map_err(|err| OffrigError::Config(format!("invalid OCI auth realm `{realm}`: {err}")))?;
    if url.scheme() != expected_scheme {
        return Err(OffrigError::Config(format!(
            "refusing OCI auth realm `{realm}` with scheme `{}` (expected `{expected_scheme}`)",
            url.scheme()
        )));
    }
    {
        let mut qp = url.query_pairs_mut();
        if let Some(svc) = service {
            qp.append_pair("service", &svc);
        }
        if let Some(sc) = scope {
            qp.append_pair("scope", &sc);
        }
    }

    let resp = client.get(url).send().await.map_err(|err| {
        OffrigError::Config(format!("OCI anonymous token exchange failed: {err}"))
    })?;
    if !resp.status().is_success() {
        return Err(OffrigError::Config(format!(
            "OCI anonymous token exchange returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let dto: TokenExchangeDto = resp.json().await.map_err(|err| {
        OffrigError::Config(format!("failed parsing OCI token response JSON: {err}"))
    })?;
    let tok = dto.token.or(dto.access_token).ok_or_else(|| {
        OffrigError::Config("OCI token exchange response missing `token` field".into())
    })?;
    Ok(Some(SecretValue::new(tok)))
}

fn split_auth_params(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (i, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(input[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < input.len() {
        out.push(input[start..].trim());
    }
    out
}

#[derive(Debug, Deserialize)]
struct TokenExchangeDto {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OciIndexDto {
    #[serde(default)]
    manifests: Vec<OciIndexEntry>,
}

#[derive(Debug, Deserialize)]
struct OciIndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
    #[serde(default)]
    annotations: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OciManifestDto {
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Deserialize)]
struct OciDescriptor {
    digest: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct ImageConfigDto {
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn read_http_head(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn source_get_with_bearer_follows_same_scheme_307_and_strips_auth_cross_origin() {
        // CDN target server on a distinct origin (distinct port).
        let cdn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdn_addr = cdn_listener.local_addr().unwrap();
        let cdn_seen_req: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let cdn_seen_clone = Arc::clone(&cdn_seen_req);
        let cdn_task = tokio::spawn(async move {
            let (mut sock, _) = cdn_listener.accept().await.unwrap();
            let req = read_http_head(&mut sock).await;
            *cdn_seen_clone.lock().unwrap() = Some(req);
            let body = b"blob-payload-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
        });

        // Source registry returning 307 to CDN target.
        let src_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let src_addr = src_listener.local_addr().unwrap();
        let src_seen_req: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let src_seen_clone = Arc::clone(&src_seen_req);
        let src_task = tokio::spawn(async move {
            let (mut sock, _) = src_listener.accept().await.unwrap();
            let req = read_http_head(&mut sock).await;
            *src_seen_clone.lock().unwrap() = Some(req);
            let loc = format!("http://{cdn_addr}/signed-blob?sig=1");
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let mirror = ReqwestOciMirror::for_local_test(format!("http://{src_addr}"), 1024, 2048);
        let client = mirror.build_http_client().unwrap();
        let mut bearer = Some(SecretValue::new("oci_source_bearer_secret_42".to_string()));
        let url = format!("http://{src_addr}/v2/org/repo/blobs/sha256:abc");

        let resp = mirror
            .source_get_with_bearer(&client, &url, None, &mut bearer)
            .await
            .expect("307 cross-origin same-scheme blob redirect should succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"blob-payload-ok");

        src_task.await.unwrap();
        cdn_task.await.unwrap();

        let src_req = src_seen_req.lock().unwrap().clone().unwrap();
        assert!(
            src_req
                .to_ascii_lowercase()
                .contains("authorization: bearer oci_source_bearer_secret_42"),
            "source registry should receive bearer auth: {src_req}"
        );
        let cdn_req = cdn_seen_req.lock().unwrap().clone().unwrap();
        assert!(
            !cdn_req.to_ascii_lowercase().contains("authorization:")
                && !cdn_req.contains("oci_source_bearer_secret_42"),
            "cross-origin CDN redirect MUST NOT receive Authorization header: {cdn_req}"
        );

        // Scheme mismatch (e.g., HTTPS -> HTTP downgrade or unexpected scheme) is refused.
        let downgrade_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let downgrade_addr = downgrade_listener.local_addr().unwrap();
        let downgrade_task = tokio::spawn(async move {
            let (mut sock, _) = downgrade_listener.accept().await.unwrap();
            let _ = read_http_head(&mut sock).await;
            let resp = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://127.0.0.1/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        let downgrade_err = mirror
            .source_get_with_bearer(
                &client,
                &format!("http://{downgrade_addr}/v2/org/repo/blobs/sha256:def"),
                None,
                &mut bearer,
            )
            .await
            .unwrap_err();
        assert!(
            downgrade_err
                .to_string()
                .contains("refusing OCI source redirect to scheme"),
            "expected scheme refusal, got: {downgrade_err}"
        );
        downgrade_task.await.unwrap();
    }
}
