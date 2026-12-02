//! Modal 3-tier pair credential resolution (`SecretSource` → `MODAL_TOKEN_*` →
//! `~/.modal.toml`), config validation, GPU spec parsing, and secret/URL redaction
//! (`ADR-0005`, `ADR-0018`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::{
    DEFAULT_MODAL_SERVER_URL, ENV_MODAL_CONFIG_PATH, ENV_MODAL_ENVIRONMENT, ENV_MODAL_SERVER_URL,
    MAX_MODAL_APP_LEN, SecretSource, normalize_modal_server_url, validate_modal_environment,
};
use crate::error::OffrigError;
use crate::provider::modal::proto::GpuConfig;
use crate::provider::{ProviderError, ProviderRuntimeEnv};
use crate::secrets::{
    DEFAULT_MODAL_TOKEN_ID_ENV, DEFAULT_MODAL_TOKEN_SECRET_ENV, LocalSecretResolver,
    SecretResolver, SecretValue, redact_secrets,
};

/// Resolved Modal credentials and effective endpoint/environment settings.
#[derive(Debug, Clone)]
pub struct ResolvedModalAuth {
    pub token_id: SecretValue,
    pub token_secret: SecretValue,
    pub token_id_descriptor: String,
    pub token_secret_descriptor: String,
    pub server_url: String,
    pub modal_environment: Option<String>,
}

/// Raw profile entry parsed from `~/.modal.toml`.
#[derive(Debug, Default, Deserialize)]
struct ModalTomlProfile {
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default)]
    token_secret: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    server_url: Option<String>,
    #[serde(default)]
    active: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedModalTomlProfile {
    pub profile_name: String,
    pub token_id: Option<String>,
    pub token_secret: Option<String>,
    pub environment: Option<String>,
    pub server_url: Option<String>,
}

/// Validate a Modal App name (`1..=51` chars `[A-Za-z0-9._-]` so `offrig-state-<app>` <= 64
/// chars, starting with `[A-Za-z0-9]`, and not matching Modal's reserved `ap-<22>` pattern).
pub fn validate_modal_app_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MODAL_APP_LEN {
        return Err(format!(
            "`app` `{trimmed}` must be 1..={MAX_MODAL_APP_LEN} characters \
             (leaves room for `offrig-state-<app>` under Modal's 64-character Volume name cap)"
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "`app` `{trimmed}` must start with an ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "`app` `{trimmed}` may only contain ASCII letters, digits, `-`, `_`, and `.`"
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("ap-")
        && rest.len() == 22
        && rest.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(format!(
            "`app` `{trimmed}` matches Modal's reserved App ID pattern (`ap-<22 chars>`)"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a Modal `~/.modal.toml` profile name.
pub fn validate_modal_profile(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`profile` must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("`profile` must be at most 128 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("`profile` must not contain whitespace or control characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate a Modal scheduler placement region identifier (e.g. `us-east`, `eu-west`).
pub fn validate_modal_region(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!(
            "invalid Modal region `{trimmed}` (must be 1..=64 ASCII characters)"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid Modal region `{trimmed}` (only ASCII letters, digits, `-`, and `_` are allowed)"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate and parse a Modal GPU specifier (`<TYPE>[:<COUNT>]`, e.g. `L4`, `A100-80GB:2`, `H100!`,
/// `B200+`) into Modal's protobuf [`GpuConfig`] (`modal-client/go/app.go:349-372`).
pub fn parse_modal_gpu_config(raw: &str) -> Result<GpuConfig, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("`gpu` entry must not be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid Modal GPU `{trimmed}`: must not contain whitespace or control characters"
        ));
    }
    let (gpu_type, count) = match trimmed.split_once(':') {
        Some((ty, cnt_str)) => {
            if cnt_str.contains(':') {
                return Err(format!(
                    "invalid Modal GPU `{trimmed}`: expected `<TYPE>` or `<TYPE>:<COUNT>`"
                ));
            }
            let parsed = cnt_str.parse::<u32>().map_err(|_| {
                format!(
                    "invalid Modal GPU count `{cnt_str}` in `{trimmed}`: must be a positive integer (1..=8)"
                )
            })?;
            if !(1..=8).contains(&parsed) {
                return Err(format!(
                    "invalid Modal GPU count `{parsed}` in `{trimmed}`: must be between 1 and 8"
                ));
            }
            (ty, parsed)
        }
        None => (trimmed, 1u32),
    };
    if gpu_type.is_empty() || gpu_type.len() > 64 {
        return Err(format!(
            "invalid Modal GPU type `{gpu_type}` in `{trimmed}`"
        ));
    }
    if !gpu_type
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'!' | b'+'))
    {
        return Err(format!(
            "invalid Modal GPU type `{gpu_type}` in `{trimmed}`"
        ));
    }
    Ok(GpuConfig {
        r#type: 0,
        count,
        gpu_type: gpu_type.to_ascii_uppercase(),
    })
}

/// Extract the bare hostname (without scheme, port, or path) used for Modal's required
/// `x-modal-host` gRPC metadata header.
pub fn extract_modal_host(server_url: &str) -> Result<String, ProviderError> {
    let rest = server_url
        .strip_prefix("https://")
        .or_else(|| server_url.strip_prefix("http://"))
        .ok_or_else(|| {
            ProviderError::Transport(format!("invalid Modal server_url `{server_url}`"))
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(ProviderError::Transport(format!(
            "Modal server_url `{server_url}` has an empty host"
        )));
    }
    Ok(host.to_string())
}

/// Strip query strings (`?...`) from any `http://` or `https://` URLs embedded in `text`
/// so presigned S3/R2 storage signatures can never leak into errors or logs.
pub fn strip_presigned_url_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest
        .find("https://")
        .into_iter()
        .chain(rest.find("http://"))
        .min()
    {
        out.push_str(&rest[..idx]);
        let after_scheme = &rest[idx..];
        let url_end = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',' | ';')
            })
            .unwrap_or(after_scheme.len());
        let url_slice = &after_scheme[..url_end];
        if let Some(q_idx) = url_slice.find('?') {
            out.push_str(&url_slice[..q_idx]);
            out.push_str("?<redacted>");
        } else {
            out.push_str(url_slice);
        }
        rest = &after_scheme[url_end..];
    }
    out.push_str(rest);
    out
}

/// Scrub exact secrets, Modal token prefixes (`ak-`/`as-`), bearer JWTs, and presigned URL
/// query strings from error or diagnostic text (`ADR-0005`, `ADR-0018`).
pub fn redact_modal_text(text: &str, extra_secrets: &[&str]) -> String {
    let mut out = redact_secrets(text, extra_secrets);
    out = strip_presigned_url_queries(&out);
    out = redact_prefixed_tokens(&out, "ak-");
    out = redact_prefixed_tokens(&out, "as-");
    out = redact_bearer_jwts(&out);
    out
}

fn redact_prefixed_tokens(text: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        let boundary_ok = idx == 0
            || !rest.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[idx - 1] != b'_';
        let after = &rest[idx + prefix.len()..];
        let tok_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if boundary_ok && tok_len >= 12 {
            out.push_str(&rest[..idx]);
            out.push_str("<redacted>");
            rest = &after[tok_len..];
        } else {
            out.push_str(&rest[..idx + prefix.len()]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn redact_bearer_jwts(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("eyJ") {
        let after = &rest[idx..];
        let end = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.'))
            .count();
        let candidate = &after[..end];
        let dot_count = candidate.bytes().filter(|&b| b == b'.').count();
        if dot_count == 2 && candidate.len() >= 30 {
            out.push_str(&rest[..idx]);
            out.push_str("<redacted-jwt>");
            rest = &after[end..];
        } else {
            out.push_str(&rest[..idx + 3]);
            rest = &rest[idx + 3..];
        }
    }
    out.push_str(rest);
    out
}

/// Locate `~/.modal.toml` honoring `MODAL_CONFIG_PATH` override before `$HOME/.modal.toml`.
pub fn resolve_modal_config_path<F>(mut env_lookup: F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = env_lookup(ENV_MODAL_CONFIG_PATH) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    env_lookup("HOME")
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".modal.toml"))
}

/// Parse `~/.modal.toml` and select one profile by explicit `profile_override` → `MODAL_PROFILE`
/// → single `active = true` profile.
pub fn load_modal_toml_profile(
    path: &Path,
    profile_override: Option<&str>,
) -> Result<Option<ParsedModalTomlProfile>, OffrigError> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(wanted) = profile_override {
                return Err(OffrigError::Config(format!(
                    "Modal profile `{wanted}` requested, but `{}` does not exist \
                     (run `modal setup` or configure `MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET`)",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(OffrigError::Config(format!(
                "failed reading Modal config `{}`: {err}",
                path.display()
            )));
        }
    };

    let table: BTreeMap<String, toml::Value> = toml::from_str(&raw).map_err(|err| {
        OffrigError::Config(format!(
            "failed parsing Modal config `{}`: {}",
            path.display(),
            err.message()
        ))
    })?;

    let mut profiles: BTreeMap<String, ModalTomlProfile> = BTreeMap::new();
    for (name, val) in table {
        if val.is_table() {
            let prof: ModalTomlProfile = val.try_into().map_err(|err: toml::de::Error| {
                OffrigError::Config(format!(
                    "invalid profile `[{name}]` in `{}`: {}",
                    path.display(),
                    err.message()
                ))
            })?;
            profiles.insert(name, prof);
        }
    }

    if let Some(wanted) = profile_override {
        let Some(prof) = profiles.remove(wanted) else {
            return Err(OffrigError::Config(format!(
                "Modal profile `{wanted}` was not found in `{}`",
                path.display()
            )));
        };
        return Ok(Some(ParsedModalTomlProfile {
            profile_name: wanted.to_string(),
            token_id: prof.token_id.filter(|s| !s.trim().is_empty()),
            token_secret: prof.token_secret.filter(|s| !s.trim().is_empty()),
            environment: prof.environment.filter(|s| !s.trim().is_empty()),
            server_url: prof.server_url.filter(|s| !s.trim().is_empty()),
        }));
    }

    let active_names: Vec<String> = profiles
        .iter()
        .filter(|(_, p)| p.active)
        .map(|(k, _)| k.clone())
        .collect();
    match active_names.len() {
        0 => Ok(None),
        1 => {
            let name = active_names[0].clone();
            let prof = profiles.remove(&name).expect("active profile exists");
            Ok(Some(ParsedModalTomlProfile {
                profile_name: name,
                token_id: prof.token_id.filter(|s| !s.trim().is_empty()),
                token_secret: prof.token_secret.filter(|s| !s.trim().is_empty()),
                environment: prof.environment.filter(|s| !s.trim().is_empty()),
                server_url: prof.server_url.filter(|s| !s.trim().is_empty()),
            }))
        }
        _ => Err(OffrigError::Config(format!(
            "multiple active profiles ({}) in `{}`; set `[rigs.<name>].profile` or `MODAL_PROFILE`",
            active_names.join(", "),
            path.display()
        ))),
    }
}

/// Inputs for 3-tier Modal auth + endpoint resolution.
pub struct ModalAuthInput<'a> {
    pub rig_name: &'a str,
    pub server_url: Option<&'a str>,
    pub modal_environment: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub token_id_source: Option<&'a SecretSource>,
    pub token_secret_source: Option<&'a SecretSource>,
}

/// Resolve Modal credentials as a strict pair plus effective `(server_url, modal_environment)`
/// using the 3-tier CLI-side fallback (`ADR-0018`):
///
/// 1. Explicit `[rigs.<name>].token_id` + `token_secret` (`SecretSource`)
/// 2. `MODAL_TOKEN_ID` + `MODAL_TOKEN_SECRET` environment variables
/// 3. `~/.modal.toml` (`$MODAL_CONFIG_PATH` → `$HOME/.modal.toml`, profile `[rigs.<name>].profile`
///    → `MODAL_PROFILE` → single `active = true` profile)
pub async fn resolve_modal_auth(
    input: &ModalAuthInput<'_>,
    runtime_env: &ProviderRuntimeEnv,
    resolver: &LocalSecretResolver,
) -> Result<ResolvedModalAuth, OffrigError> {
    resolve_modal_auth_with_env(input, runtime_env, resolver, |k| std::env::var(k).ok()).await
}

/// Deterministic testable variant of [`resolve_modal_auth`] accepting an env lookup closure.
pub async fn resolve_modal_auth_with_env<F>(
    input: &ModalAuthInput<'_>,
    runtime_env: &ProviderRuntimeEnv,
    resolver: &LocalSecretResolver,
    mut env_lookup: F,
) -> Result<ResolvedModalAuth, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let effective_profile = input
        .profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            runtime_env
                .modal_profile_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let pre_resolved_pair =
        runtime_env.modal_token_id.is_some() && runtime_env.modal_token_secret.is_some();

    let load_toml = |env_lookup: &mut F| -> Result<Option<ParsedModalTomlProfile>, OffrigError> {
        let config_path = runtime_env
            .modal_config_path_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_modal_config_path(env_lookup));
        match config_path.as_deref() {
            Some(p) => load_modal_toml_profile(p, effective_profile),
            None => Ok(None),
        }
    };

    // Resolve credentials strictly as a pair (Tier 1 -> Tier 2 -> Tier 3 `~/.modal.toml`).
    // Only require `~/.modal.toml` to parse cleanly when falling back to Tier 3 so an unrelated
    // or multi-active `~/.modal.toml` never breaks explicit Tier 1 / Tier 2 credentials.
    let mut toml_profile: Option<ParsedModalTomlProfile> = None;
    let mut toml_loaded = false;
    let (token_id, token_secret, token_id_descriptor, token_secret_descriptor) = if let (
        Some(id),
        Some(sec),
    ) = (
        runtime_env.modal_token_id.as_ref(),
        runtime_env.modal_token_secret.as_ref(),
    ) {
        let (id_desc, sec_desc) = describe_modal_credential_sources(
            input.token_id_source,
            input.token_secret_source,
            effective_profile,
        );
        (id.clone(), sec.clone(), id_desc, sec_desc)
    } else {
        match (input.token_id_source, input.token_secret_source) {
            (Some(id_src), Some(sec_src)) => {
                let id = resolver
                    .resolve(&format!("rigs.{}.token_id", input.rig_name), id_src)
                    .await?;
                let sec = resolver
                    .resolve(&format!("rigs.{}.token_secret", input.rig_name), sec_src)
                    .await?;
                (id, sec, id_src.descriptor(), sec_src.descriptor())
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(OffrigError::Config(format!(
                    "Rig `{}` must configure both `token_id` and `token_secret` as a pair",
                    input.rig_name
                )));
            }
            (None, None) => {
                let env_id =
                    env_lookup(DEFAULT_MODAL_TOKEN_ID_ENV).filter(|s| !s.trim().is_empty());
                let env_sec =
                    env_lookup(DEFAULT_MODAL_TOKEN_SECRET_ENV).filter(|s| !s.trim().is_empty());
                match (env_id, env_sec) {
                    (Some(id), Some(sec)) => (
                        SecretValue::new(id),
                        SecretValue::new(sec),
                        format!("env:{DEFAULT_MODAL_TOKEN_ID_ENV}"),
                        format!("env:{DEFAULT_MODAL_TOKEN_SECRET_ENV}"),
                    ),
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(OffrigError::Config(format!(
                            "incomplete Modal environment credentials: both `{DEFAULT_MODAL_TOKEN_ID_ENV}` \
                                 and `{DEFAULT_MODAL_TOKEN_SECRET_ENV}` must be set together"
                        )));
                    }
                    (None, None) => {
                        toml_profile = load_toml(&mut env_lookup)?;
                        toml_loaded = true;
                        if let Some(ref prof) = toml_profile
                            && let (Some(id), Some(sec)) =
                                (prof.token_id.as_ref(), prof.token_secret.as_ref())
                        {
                            let desc = format!("modal.toml:{}", prof.profile_name);
                            (
                                SecretValue::new(id.clone()),
                                SecretValue::new(sec.clone()),
                                desc.clone(),
                                desc,
                            )
                        } else {
                            return Err(OffrigError::Config(format!(
                                "Modal credentials not found for Rig `{}`: configure `[rigs.{}].token_id` \
                                     and `token_secret`, export `{DEFAULT_MODAL_TOKEN_ID_ENV}` and \
                                     `{DEFAULT_MODAL_TOKEN_SECRET_ENV}`, or run `modal setup` to populate `~/.modal.toml`",
                                input.rig_name, input.rig_name
                            )));
                        }
                    }
                }
            }
        }
    };

    // If Tier 1/2 resolved credentials (not pre-resolved daemon IPC) and server_url or
    // modal_environment is still unset, best-effort consult `~/.modal.toml` for non-secret defaults.
    let explicit_server = input
        .server_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            runtime_env
                .modal_server_url_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let explicit_env = input
        .modal_environment
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            runtime_env
                .modal_environment_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if !pre_resolved_pair
        && !toml_loaded
        && (explicit_server.is_none() || explicit_env.is_none())
        && let Ok(p) = load_toml(&mut env_lookup)
    {
        toml_profile = p;
    }

    // Resolve server_url: Rig config -> MODAL_SERVER_URL -> ~/.modal.toml -> default.
    let raw_server_url = input
        .server_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            runtime_env
                .modal_server_url_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            toml_profile
                .as_ref()
                .and_then(|p| p.server_url.as_deref())
                .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_MODAL_SERVER_URL.to_string());
    let server_url = normalize_modal_server_url(&raw_server_url).map_err(|msg| {
        OffrigError::Config(format!(
            "invalid Modal `server_url` ({ENV_MODAL_SERVER_URL} / Rig `{}`): {msg}",
            input.rig_name
        ))
    })?;

    // Resolve modal_environment: Rig config -> MODAL_ENVIRONMENT -> ~/.modal.toml -> None (workspace default).
    let raw_env = input
        .modal_environment
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            runtime_env
                .modal_environment_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| toml_profile.as_ref().and_then(|p| p.environment.clone()));
    let modal_environment = match raw_env {
        Some(raw) => Some(validate_modal_environment(&raw).map_err(|msg| {
            OffrigError::Config(format!(
                "invalid Modal environment ({ENV_MODAL_ENVIRONMENT} / Rig `{}`): {msg}",
                input.rig_name
            ))
        })?),
        None => None,
    };

    Ok(ResolvedModalAuth {
        token_id,
        token_secret,
        token_id_descriptor,
        token_secret_descriptor,
        server_url,
        modal_environment,
    })
}

/// Non-secret credential descriptor pair for `endpoint_summary` / `endpoint_fingerprint` / `rig ls`.
pub fn describe_modal_credential_sources(
    token_id: Option<&SecretSource>,
    token_secret: Option<&SecretSource>,
    profile: Option<&str>,
) -> (String, String) {
    match (token_id, token_secret) {
        (Some(id), Some(sec)) => (id.descriptor(), sec.descriptor()),
        _ => {
            if let Some(p) = profile {
                let d = format!("env:{DEFAULT_MODAL_TOKEN_ID_ENV}/modal.toml:{p}");
                let s = format!("env:{DEFAULT_MODAL_TOKEN_SECRET_ENV}/modal.toml:{p}");
                (d, s)
            } else {
                (
                    format!("env:{DEFAULT_MODAL_TOKEN_ID_ENV}/modal.toml"),
                    format!("env:{DEFAULT_MODAL_TOKEN_SECRET_ENV}/modal.toml"),
                )
            }
        }
    }
}

/// Resolve non-secret effective `(server_url, modal_environment, profile)` for `endpoint_fingerprint`.
pub fn resolve_modal_non_secret_endpoint(
    server_url: Option<&str>,
    modal_environment: Option<&str>,
    profile: Option<&str>,
    runtime_env: &ProviderRuntimeEnv,
) -> (String, Option<String>, Option<String>) {
    let eff_url = server_url
        .or(runtime_env.modal_server_url_env.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| normalize_modal_server_url(s).ok())
        .unwrap_or_else(|| DEFAULT_MODAL_SERVER_URL.to_string());
    let eff_env = modal_environment
        .or(runtime_env.modal_environment_env.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let eff_profile = profile
        .or(runtime_env.modal_profile_env.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (eff_url, eff_env, eff_profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_spec_parser_handles_counts_variants_and_rejects_bad_input() {
        let l4 = parse_modal_gpu_config("l4").unwrap();
        assert_eq!(l4.gpu_type, "L4");
        assert_eq!(l4.count, 1);

        let a100 = parse_modal_gpu_config("A100-80GB:2").unwrap();
        assert_eq!(a100.gpu_type, "A100-80GB");
        assert_eq!(a100.count, 2);

        let h100_bang = parse_modal_gpu_config("H100!").unwrap();
        assert_eq!(h100_bang.gpu_type, "H100!");
        assert_eq!(h100_bang.count, 1);

        let b200_plus = parse_modal_gpu_config("B200+:4").unwrap();
        assert_eq!(b200_plus.gpu_type, "B200+");
        assert_eq!(b200_plus.count, 4);

        assert!(parse_modal_gpu_config("").is_err());
        assert!(parse_modal_gpu_config("L4:0").is_err());
        assert!(parse_modal_gpu_config("L4:9").is_err());
        assert!(parse_modal_gpu_config("L4:abc").is_err());
        assert!(parse_modal_gpu_config("L4 2").is_err());
    }

    #[test]
    fn app_name_enforces_51_char_cap_and_rejects_reserved_ap_id() {
        assert_eq!(validate_modal_app_name("offrig").unwrap(), "offrig");
        let max_ok = "a".repeat(51);
        assert_eq!(validate_modal_app_name(&max_ok).unwrap(), max_ok);
        assert!(validate_modal_app_name(&"a".repeat(52)).is_err());
        assert!(validate_modal_app_name("ap-0123456789abcdefghijkl").is_err());
        assert!(validate_modal_app_name("-bad").is_err());
    }

    #[test]
    fn redacts_tokens_jwts_and_presigned_url_queries() {
        let raw = "PUT https://r2.example.com/obj/1?X-Amz-Signature=deadbeef&Expires=99 failed with ak-0123456789ABCDEF as-SECRET0123456789 and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890";
        let cleaned = redact_modal_text(raw, &["my-custom-secret-999"]);
        assert!(!cleaned.contains("deadbeef"), "cleaned={cleaned}");
        assert!(
            !cleaned.contains("ak-0123456789ABCDEF"),
            "cleaned={cleaned}"
        );
        assert!(
            !cleaned.contains("as-SECRET0123456789"),
            "cleaned={cleaned}"
        );
        assert!(
            !cleaned.contains("eyJhbGciOiJIUzI1NiJ9"),
            "cleaned={cleaned}"
        );
        assert!(cleaned.contains("https://r2.example.com/obj/1?<redacted>"));
    }

    #[tokio::test]
    async fn three_tier_modal_auth_resolution_and_modal_toml_fallback() {
        let dir =
            std::env::temp_dir().join(format!("offrig-modal-auth-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join(".modal.toml");
        fs::write(
            &toml_path,
            r#"
[personal]
token_id = "ak-toml-id-1234567890"
token_secret = "as-toml-sec-1234567890"
environment = "dev"
server_url = "https://api.modal.com:443"
active = true

[work]
token_id = "ak-work-id-1234567890"
token_secret = "as-work-sec-1234567890"
environment = "prod"
"#,
        )
        .unwrap();

        let resolver = LocalSecretResolver::with_env_and_home(BTreeMap::new(), Some(dir.clone()));
        let rt_env = ProviderRuntimeEnv {
            modal_config_path_env: Some(toml_path.to_string_lossy().into_owned()),
            ..Default::default()
        };

        // Tier 3: active ~/.modal.toml profile
        let input = ModalAuthInput {
            rig_name: "modal",
            server_url: None,
            modal_environment: None,
            profile: None,
            token_id_source: None,
            token_secret_source: None,
        };
        let auth = resolve_modal_auth_with_env(&input, &rt_env, &resolver, |_| None)
            .await
            .unwrap();
        assert_eq!(auth.token_id.expose(), "ak-toml-id-1234567890");
        assert_eq!(auth.token_secret.expose(), "as-toml-sec-1234567890");
        assert_eq!(auth.modal_environment.as_deref(), Some("dev"));

        // Tier 3 explicit profile selection
        let work_input = ModalAuthInput {
            profile: Some("work"),
            ..input
        };
        let work_auth = resolve_modal_auth_with_env(&work_input, &rt_env, &resolver, |_| None)
            .await
            .unwrap();
        assert_eq!(work_auth.token_id.expose(), "ak-work-id-1234567890");
        assert_eq!(work_auth.modal_environment.as_deref(), Some("prod"));

        // Tier 2: MODAL_TOKEN_* env pair overrides ~/.modal.toml
        let env_auth = resolve_modal_auth_with_env(&input, &rt_env, &resolver, |k| match k {
            "MODAL_TOKEN_ID" => Some("ak-env-id-1234567890".into()),
            "MODAL_TOKEN_SECRET" => Some("as-env-sec-1234567890".into()),
            _ => None,
        })
        .await
        .unwrap();
        assert_eq!(env_auth.token_id.expose(), "ak-env-id-1234567890");

        // Half-pair env fails fast instead of silently mixing tiers
        let half_err = resolve_modal_auth_with_env(&input, &rt_env, &resolver, |k| match k {
            "MODAL_TOKEN_ID" => Some("ak-only-id-1234567890".into()),
            _ => None,
        })
        .await
        .unwrap_err();
        assert!(half_err.to_string().contains("MODAL_TOKEN_SECRET"));

        // Tier 1: explicit SecretSource pair overrides env
        let mut rmap = BTreeMap::new();
        rmap.insert("CUSTOM_ID".into(), "ak-custom-id-123456".into());
        rmap.insert("CUSTOM_SEC".into(), "as-custom-sec-123456".into());
        let custom_resolver = LocalSecretResolver::with_env_and_home(rmap, Some(dir.clone()));
        let id_src = SecretSource::Env {
            var: "CUSTOM_ID".into(),
        };
        let sec_src = SecretSource::Env {
            var: "CUSTOM_SEC".into(),
        };
        let tier1_input = ModalAuthInput {
            token_id_source: Some(&id_src),
            token_secret_source: Some(&sec_src),
            ..input
        };
        let t1 = resolve_modal_auth_with_env(&tier1_input, &rt_env, &custom_resolver, |_| None)
            .await
            .unwrap();
        assert_eq!(t1.token_id.expose(), "ak-custom-id-123456");
        assert_eq!(t1.token_id_descriptor, "env:CUSTOM_ID");

        // Lazy ~/.modal.toml: Tier 2 env pair succeeds even when ~/.modal.toml has multiple active profiles.
        let bad_toml = dir.join("multi-active.toml");
        fs::write(
            &bad_toml,
            "[a]\ntoken_id = \"ak-a\"\ntoken_secret = \"as-a\"\nactive = true\n\
             [b]\ntoken_id = \"ak-b\"\ntoken_secret = \"as-b\"\nactive = true\n",
        )
        .unwrap();
        let bad_rt_env = ProviderRuntimeEnv {
            modal_config_path_env: Some(bad_toml.to_string_lossy().into_owned()),
            ..ProviderRuntimeEnv::default()
        };
        let lazy_auth = resolve_modal_auth_with_env(&input, &bad_rt_env, &resolver, |k| match k {
            "MODAL_TOKEN_ID" => Some("ak-env-lazy-123456".into()),
            "MODAL_TOKEN_SECRET" => Some("as-env-lazy-123456".into()),
            _ => None,
        })
        .await
        .unwrap();
        assert_eq!(lazy_auth.token_id.expose(), "ak-env-lazy-123456");

        let _ = fs::remove_dir_all(&dir);
    }
}
