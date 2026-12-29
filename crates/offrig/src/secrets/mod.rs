//! Local-only `SecretResolver` seam (`docs/architecture/overview.md`, `ADR-0005`).
//!
//! Resolves `SecretSource` definitions (`env`, `file`, `cmd`) parsed strictly from
//! user-local `~/.config/offrig/config.toml` into memory-only [`SecretValue`]s whose
//! `Debug` and `Display` representations never reveal the secret.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::config::SecretSource;
use crate::error::OffrigError;
use crate::git_cred::DynamicSecretCollector;

/// Default Daytona API key environment variable when `[rigs.<name>].api_key` is omitted.
pub const DEFAULT_DAYTONA_API_KEY_ENV: &str = "DAYTONA_API_KEY";
/// Default Cloudflare Gateway bearer token environment variable when `[rigs.<name>].token` is omitted.
pub const DEFAULT_CLOUDFLARE_TOKEN_ENV: &str = "OFFRIG_CLOUDFLARE_TOKEN";

/// Default boat.dev API key environment variable when `[rigs.<name>].api_key` is omitted.
pub const DEFAULT_BOAT_API_KEY_ENV: &str = "BOAT_API_KEY";

/// Default Modal token ID environment variable when `[rigs.<name>].token_id` is omitted.
pub const DEFAULT_MODAL_TOKEN_ID_ENV: &str = "MODAL_TOKEN_ID";
/// Default Modal token secret environment variable when `[rigs.<name>].token_secret` is omitted.
pub const DEFAULT_MODAL_TOKEN_SECRET_ENV: &str = "MODAL_TOKEN_SECRET";
/// Default Fly Sprites API token environment variable when `[rigs.<name>].token` is omitted.
pub const DEFAULT_SPRITES_TOKEN_ENV: &str = "SPRITES_TOKEN";

/// Default E2B API key environment variable when `[rigs.<name>].api_key` is omitted.
pub const DEFAULT_E2B_API_KEY_ENV: &str = "E2B_API_KEY";

/// Default InstaVM API key environment variable when `[rigs.<name>].api_key` is omitted.
pub const DEFAULT_INSTAVM_API_KEY_ENV: &str = "INSTAVM_API_KEY";

/// Default Vercel Sandbox bearer token environment variables when `[rigs.<name>].token` is omitted.
pub const DEFAULT_VERCEL_TOKEN_ENV: &str = "OFFRIG_VERCEL_TOKEN";
pub const FALLBACK_VERCEL_TOKEN_ENV: &str = "VERCEL_TOKEN";
pub const FALLBACK_VERCEL_OIDC_TOKEN_ENV: &str = "VERCEL_OIDC_TOKEN";

/// Default maximum secret payload size in bytes (`64 KiB`).
pub const DEFAULT_MAX_SECRET_BYTES: usize = 64 * 1024;
/// Environment variable overriding [`DEFAULT_MAX_SECRET_BYTES`].
pub const ENV_MAX_SECRET_BYTES: &str = "OFFRIG_MAX_SECRET_BYTES";

/// Default timeout in seconds for `SecretSource::Cmd` subprocess resolvers (`30 s` so
/// biometric / keychain / 1Password prompts have time to complete).
pub const DEFAULT_SECRET_CMD_TIMEOUT_SECS: u64 = 30;
/// Environment variable overriding [`DEFAULT_SECRET_CMD_TIMEOUT_SECS`].
pub const ENV_SECRET_CMD_TIMEOUT_SECS: &str = "OFFRIG_SECRET_CMD_TIMEOUT_SECS";

const MAX_STDERR_BYTES: usize = 512;
const MIN_REDACT_LEN: usize = 4;

/// Memory-only wrapper for a resolved secret value.
///
/// `Debug` and `Display` always emit `"<redacted>"` so accidental formatting into
/// logs, errors, or tracing spans cannot leak secret material. Does NOT implement
/// `serde::Serialize` globally so secrets cannot be accidentally written into JSON
/// reports, logs, or config files; only the `0600` Local daemon IPC field uses
/// [`ipc_option_serde`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

/// Crate-private serde adapter used exclusively for passing memory-only credentials
/// across the `0600` **Local daemon** Unix socket (`ProviderRuntimeEnv`).
pub(crate) mod ipc_option_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::SecretValue;

    pub fn serialize<S>(val: &Option<SecretValue>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(s) => serializer.serialize_some(s.expose()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretValue>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        Ok(opt.map(SecretValue::new))
    }
}

/// Crate-private serde adapter used exclusively for passing CLI-resolved named secrets
/// (`[run].secrets` + `--secret`) across the `0600` **Local daemon** Unix socket.
///
/// Leaves [`SecretValue`] un-`Serialize`able globally so accidental serialization into
/// JSON reports, status envelopes, or logs fails to compile (`ADR-0005`, `ADR-0014`).
pub(crate) mod ipc_secret_vec_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::SecretValue;

    pub fn serialize<S>(vals: &[(String, SecretValue)], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let pairs: Vec<(&str, &str)> = vals.iter().map(|(k, v)| (k.as_str(), v.expose())).collect();
        pairs.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<(String, SecretValue)>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Vec::<(String, String)>::deserialize(deserializer)?;
        Ok(raw
            .into_iter()
            .map(|(k, v)| (k, SecretValue::new(v)))
            .collect())
    }
}

/// Resolve each distinct requested secret name **once** in the CLI process using `resolver`.
///
/// Fails fast naming the missing secret and both user-local config files if any requested
/// secret has no resolver definition in `[secrets.*]`.
pub async fn resolve_named_secrets(
    resolver: &dyn SecretResolver,
    defs: &BTreeMap<String, SecretSource>,
    names: &[String],
) -> Result<Vec<(String, SecretValue)>, OffrigError> {
    let mut resolved = Vec::with_capacity(names.len());
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        if !seen.insert(name.as_str()) {
            continue;
        }
        let Some(source) = defs.get(name) else {
            return Err(OffrigError::Config(format!(
                "secret `{name}` is requested but has no local resolver definition; \
                 define `[secrets.{name}]` (with `env`, `file`, or `cmd`) in \
                 `~/.config/offrig/config.toml` or gitignored `offrig.local.toml`"
            )));
        };
        let value = resolver.resolve(name, source).await?;
        resolved.push((name.clone(), value));
    }
    Ok(resolved)
}

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Encode `bytes` as standard RFC 4648 base64 (`+`, `/`, `=` padding) with zero extra deps.
pub fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Single-pass span-merging redaction across pre-filtered needles.
///
/// Each non-empty needle is matched non-overlappingly against the original `text` via
/// `str::match_indices`, strictly overlapping spans across needles are merged, and
/// replacements are emitted in a single pass so inserted `"<redacted>"` markers are never
/// re-scanned.
fn redact_needles_single_pass<S: AsRef<str>>(text: &str, needles: &[S]) -> String {
    if needles.is_empty() {
        return text.to_string();
    }

    let mut spans: Vec<(usize, usize)> = Vec::new();
    for needle in needles {
        let needle = needle.as_ref();
        if needle.is_empty() {
            continue;
        }
        for (start, matched) in text.match_indices(needle) {
            spans.push((start, start + matched.len()));
        }
    }
    spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut span_iter = spans.into_iter();
    let Some((mut cur_start, mut cur_end)) = span_iter.next() else {
        return text.to_string();
    };

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in span_iter {
        if start < cur_end {
            cur_end = cur_end.max(end);
        } else {
            out.push_str(&text[cursor..cur_start]);
            out.push_str("<redacted>");
            cursor = cur_end;
            cur_start = start;
            cur_end = end;
        }
    }
    out.push_str(&text[cursor..cur_start]);
    out.push_str("<redacted>");
    out.push_str(&text[cur_end..]);
    out
}

/// Redact every non-empty secret (of length `>= 4`) from `text`, replacing occurrences
/// with `"<redacted>"`.
///
/// Each deduplicated needle (sorted longest-first) is matched non-overlappingly against
/// the original `text` via `str::match_indices`, and strictly overlapping spans across
/// needles are merged in a single pass so shorter prefixes, infixes, or partial overlaps
/// never leak remaining secret bytes and inserted `"<redacted>"` markers are never
/// re-scanned.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut needles: Vec<&str> = secrets
        .iter()
        .copied()
        .filter(|s| s.len() >= MIN_REDACT_LEN)
        .collect();
    if needles.is_empty() {
        return text.to_string();
    }
    needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    needles.dedup();
    redact_needles_single_pass(text, &needles)
}

/// Build the deduplicated, longest-first list of redaction needles (raw + standard padded,
/// unpadded, and trailing-LF RFC 4648 base64) for secrets of length `>= 4`.
pub fn build_redaction_needles(secrets: &[&str]) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::with_capacity(secrets.len() * 5);
    for secret in secrets {
        if secret.len() < MIN_REDACT_LEN {
            continue;
        }
        candidates.push((*secret).to_string());
        let b64 = encode_base64_standard(secret.as_bytes());
        let unpadded = b64.trim_end_matches('=').to_string();
        let mut with_lf = Vec::with_capacity(secret.len() + 1);
        with_lf.extend_from_slice(secret.as_bytes());
        with_lf.push(b'\n');
        let b64_lf = encode_base64_standard(&with_lf);
        let unpadded_lf = b64_lf.trim_end_matches('=').to_string();
        candidates.push(b64);
        if unpadded.len() >= MIN_REDACT_LEN {
            candidates.push(unpadded);
        }
        candidates.push(b64_lf);
        if unpadded_lf.len() >= MIN_REDACT_LEN {
            candidates.push(unpadded_lf);
        }
    }
    // Replace longest needles first so shorter prefixes (e.g. unpadded base64) never
    // partially consume longer forms (e.g. padded or trailing-LF base64).
    candidates.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    candidates.dedup();
    candidates
}

/// Redact every secret (of length `>= 4`) in both raw form and RFC 4648 base64 forms
/// (standard padded, unpadded, and trailing-LF `echo "$SECRET" | base64` form).
///
/// Each derived needle is matched non-overlappingly against the original `text` via
/// `str::match_indices`, and strictly overlapping spans across needles are merged in a
/// single pass so inserted `"<redacted>"` markers are never re-scanned.
pub fn redact_secrets_with_base64(text: &str, secrets: &[&str]) -> String {
    let candidates = build_redaction_needles(secrets);
    redact_needles_single_pass(text, &candidates)
}

/// Streaming byte redactor supporting both static secrets and dynamically minted `0x04`
/// git credentials via [`DynamicSecretCollector`].
///
/// Matches raw and RFC 4648 base64 needles longest-first across arbitrary chunk boundaries
/// without re-scanning emitted `<redacted>` markers, and performs zero buffering when no
/// needles are active.
#[derive(Debug)]
pub struct StreamingSecretRedactor {
    static_secrets: Vec<SecretValue>,
    dynamic: Option<Arc<DynamicSecretCollector>>,
    seen_gen: u64,
    needles: Vec<Vec<u8>>,
    max_needle_len: usize,
    pending: Vec<u8>,
}

impl StreamingSecretRedactor {
    pub fn new(secrets: &[&str], dynamic: Option<Arc<DynamicSecretCollector>>) -> Self {
        let static_secrets: Vec<SecretValue> = secrets
            .iter()
            .filter(|s| s.len() >= MIN_REDACT_LEN)
            .map(|s| SecretValue::new((*s).to_string()))
            .collect();
        let seen_gen = dynamic.as_ref().map_or(0, |d| d.generation());
        let needles = Self::compile_needles(&static_secrets, dynamic.as_deref());
        let max_needle_len = needles.iter().map(Vec::len).max().unwrap_or(0);
        Self {
            static_secrets,
            dynamic,
            seen_gen,
            needles,
            max_needle_len,
            pending: Vec::new(),
        }
    }

    fn compile_needles(
        static_secrets: &[SecretValue],
        dynamic: Option<&DynamicSecretCollector>,
    ) -> Vec<Vec<u8>> {
        let mut owned: Vec<String> = static_secrets
            .iter()
            .map(|s| s.expose().to_string())
            .collect();
        if let Some(col) = dynamic {
            col.extend_into(&mut owned);
        }
        if owned.is_empty() {
            return Vec::new();
        }
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        build_redaction_needles(&refs)
            .into_iter()
            .map(String::into_bytes)
            .collect()
    }

    fn refresh_if_needed(&mut self) {
        let Some(ref col) = self.dynamic else {
            return;
        };
        let current_gen = col.generation();
        if current_gen == self.seen_gen {
            return;
        }
        self.seen_gen = current_gen;
        self.needles = Self::compile_needles(&self.static_secrets, Some(col.as_ref()));
        self.max_needle_len = self.needles.iter().map(Vec::len).max().unwrap_or(0);
    }

    pub fn push(&mut self, bytes: &[u8], mut emit: impl FnMut(&[u8])) {
        if bytes.is_empty() {
            return;
        }
        self.refresh_if_needed();
        if self.needles.is_empty() {
            if !self.pending.is_empty() {
                let leftover = std::mem::take(&mut self.pending);
                emit(&leftover);
            }
            emit(bytes);
            return;
        }
        self.pending.extend_from_slice(bytes);
        self.drain_safe(false, &mut emit);
    }

    pub fn finish(&mut self, mut emit: impl FnMut(&[u8])) {
        self.refresh_if_needed();
        if !self.pending.is_empty() {
            if self.needles.is_empty() {
                let leftover = std::mem::take(&mut self.pending);
                emit(&leftover);
            } else {
                self.drain_safe(true, &mut emit);
                debug_assert!(self.pending.is_empty());
            }
        }
    }

    fn drain_safe(&mut self, flush_all: bool, emit: &mut impl FnMut(&[u8])) {
        const REPLACEMENT: &[u8] = b"<redacted>";
        let min_remaining = if flush_all { 1 } else { self.max_needle_len };
        let mut pos = 0usize;
        let mut plain_start = 0usize;

        while self.pending.len().saturating_sub(pos) >= min_remaining {
            let tail = &self.pending[pos..];
            // `self.needles` is sorted longest-first, and while `!flush_all` at least
            // `max_needle_len` bytes remain in `pending`, so the first matching needle is
            // guaranteed to be the longest match across chunk boundaries. Replacements are
            // emitted directly so `<redacted>` is never re-scanned.
            if let Some(needle) = self
                .needles
                .iter()
                .find(|n| !n.is_empty() && tail.starts_with(n.as_slice()))
            {
                if pos > plain_start {
                    emit(&self.pending[plain_start..pos]);
                }
                emit(REPLACEMENT);
                pos += needle.len();
                plain_start = pos;
            } else {
                pos += 1;
            }
        }
        if pos > plain_start {
            emit(&self.pending[plain_start..pos]);
        }
        if pos > 0 {
            self.pending.drain(..pos);
        }
    }
}

/// Seam for resolving user-local [`SecretSource`] descriptors into memory-only
/// [`SecretValue`]s (`M4b` Rig API keys; extended in `M5` for `[secrets.*]`).
#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve(&self, name: &str, source: &SecretSource) -> Result<SecretValue, OffrigError>;
}

/// Default local adapter resolving `env`, `file`, and `cmd` sources.
#[derive(Debug, Clone, Default)]
pub struct LocalSecretResolver {
    env_override: Option<BTreeMap<String, String>>,
    home_override: Option<PathBuf>,
    max_bytes_override: Option<usize>,
    cmd_timeout_override: Option<Duration>,
}

impl LocalSecretResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a deterministic resolver for tests without mutating process env.
    pub fn with_env_and_home(env: BTreeMap<String, String>, home: Option<PathBuf>) -> Self {
        Self {
            env_override: Some(env),
            home_override: home,
            max_bytes_override: None,
            cmd_timeout_override: None,
        }
    }

    pub fn with_limits(mut self, max_bytes: Option<usize>, cmd_timeout: Option<Duration>) -> Self {
        self.max_bytes_override = max_bytes;
        self.cmd_timeout_override = cmd_timeout;
        self
    }

    fn get_env(&self, key: &str) -> Option<String> {
        if let Some(ref map) = self.env_override {
            map.get(key).cloned()
        } else {
            std::env::var(key).ok()
        }
    }

    fn home_dir(&self) -> Option<PathBuf> {
        if let Some(ref home) = self.home_override {
            Some(home.clone())
        } else {
            self.get_env("HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        }
    }

    fn max_secret_bytes(&self) -> Result<usize, OffrigError> {
        if let Some(v) = self.max_bytes_override {
            return Ok(v);
        }
        match self.get_env(ENV_MAX_SECRET_BYTES) {
            None => Ok(DEFAULT_MAX_SECRET_BYTES),
            Some(raw) if raw.trim().is_empty() => Ok(DEFAULT_MAX_SECRET_BYTES),
            Some(raw) => match raw.trim().parse::<usize>() {
                Ok(n) if n > 0 => Ok(n),
                _ => Err(OffrigError::Config(format!(
                    "invalid environment variable {ENV_MAX_SECRET_BYTES}={raw:?}: \
                     must be a positive integer byte count"
                ))),
            },
        }
    }

    fn cmd_timeout(&self) -> Result<Duration, OffrigError> {
        if let Some(d) = self.cmd_timeout_override {
            return Ok(d);
        }
        match self.get_env(ENV_SECRET_CMD_TIMEOUT_SECS) {
            None => Ok(Duration::from_secs(DEFAULT_SECRET_CMD_TIMEOUT_SECS)),
            Some(raw) if raw.trim().is_empty() => {
                Ok(Duration::from_secs(DEFAULT_SECRET_CMD_TIMEOUT_SECS))
            }
            Some(raw) => match raw.trim().parse::<u64>() {
                Ok(secs) if secs > 0 => Ok(Duration::from_secs(secs)),
                _ => Err(OffrigError::Config(format!(
                    "invalid environment variable {ENV_SECRET_CMD_TIMEOUT_SECS}={raw:?}: \
                     must be a positive integer number of seconds"
                ))),
            },
        }
    }
}

/// Resolve the default [`SecretSource`] for a Daytona **Rig**'s `api_key`.
pub fn effective_daytona_api_key_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_DAYTONA_API_KEY_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] for a `boat.dev` **Rig**'s `api_key`.
pub fn effective_boat_api_key_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_BOAT_API_KEY_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] for a Cloudflare **Rig**'s Gateway bearer `token`.
pub fn effective_cloudflare_token_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_CLOUDFLARE_TOKEN_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] for an E2B **Rig**'s `api_key`.
pub fn effective_e2b_api_key_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_E2B_API_KEY_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] for a Fly Sprites **Rig**'s bearer `token`.
pub fn effective_sprites_token_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_SPRITES_TOKEN_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] for an InstaVM **Rig**'s `api_key`.
pub fn effective_instavm_api_key_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_INSTAVM_API_KEY_ENV.to_string(),
    })
}

/// Resolve the default [`SecretSource`] descriptor for a Vercel Sandbox **Rig**'s bearer `token`.
pub fn effective_vercel_token_source(configured: Option<&SecretSource>) -> SecretSource {
    configured.cloned().unwrap_or_else(|| SecretSource::Env {
        var: DEFAULT_VERCEL_TOKEN_ENV.to_string(),
    })
}

/// Resolve the active [`SecretSource`] for a Vercel Sandbox **Rig**'s bearer `token` honoring
/// the fallback order `OFFRIG_VERCEL_TOKEN` → `VERCEL_TOKEN` → `VERCEL_OIDC_TOKEN` when
/// `[rigs.<name>].token` is omitted.
pub fn resolve_effective_vercel_token_source<F>(
    configured: Option<&SecretSource>,
    mut env_lookup: F,
) -> SecretSource
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(src) = configured {
        return src.clone();
    }
    for var in [
        DEFAULT_VERCEL_TOKEN_ENV,
        FALLBACK_VERCEL_TOKEN_ENV,
        FALLBACK_VERCEL_OIDC_TOKEN_ENV,
    ] {
        if env_lookup(var).is_some_and(|v| !v.trim().is_empty()) {
            return SecretSource::Env {
                var: var.to_string(),
            };
        }
    }
    SecretSource::Env {
        var: DEFAULT_VERCEL_TOKEN_ENV.to_string(),
    }
}

fn expand_tilde(path: &str, home: Option<&Path>) -> Result<PathBuf, OffrigError> {
    if path == "~" {
        let Some(home) = home else {
            return Err(OffrigError::Config(
                "cannot expand `~` in secret file path because `HOME` is not set".to_string(),
            ));
        };
        return Ok(home.to_path_buf());
    }
    if let Some(rest) = path.strip_prefix("~/") {
        let Some(home) = home else {
            return Err(OffrigError::Config(format!(
                "cannot expand `{path}` because `HOME` is not set"
            )));
        };
        return Ok(home.join(rest));
    }
    if path.starts_with('~') {
        return Err(OffrigError::Config(format!(
            "secret file path `{path}` uses `~user` expansion, which is not supported \
             (use `~/...` or an absolute path)"
        )));
    }
    Ok(PathBuf::from(path))
}

fn validate_secret_bytes(
    name: &str,
    source: &SecretSource,
    bytes: Vec<u8>,
    max_bytes: usize,
    trim_trailing_newlines: bool,
) -> Result<SecretValue, OffrigError> {
    if bytes.len() > max_bytes {
        return Err(OffrigError::Config(format!(
            "secret `{name}` from `{}` exceeded max_secret_bytes ({max_bytes} bytes); \
             raise it via {ENV_MAX_SECRET_BYTES}",
            source.descriptor()
        )));
    }
    if bytes.contains(&0) {
        return Err(OffrigError::Config(format!(
            "secret `{name}` from `{}` contains NUL bytes",
            source.descriptor()
        )));
    }
    let raw = String::from_utf8(bytes).map_err(|_| {
        OffrigError::Config(format!(
            "secret `{name}` from `{}` is not valid UTF-8",
            source.descriptor()
        ))
    })?;
    let cleaned = if trim_trailing_newlines {
        raw.trim_end_matches(['\r', '\n']).to_string()
    } else {
        raw
    };
    if cleaned.trim().is_empty() {
        return Err(OffrigError::Config(format!(
            "secret `{name}` from `{}` resolved to an empty value",
            source.descriptor()
        )));
    }
    Ok(SecretValue::new(cleaned))
}

#[async_trait]
impl SecretResolver for LocalSecretResolver {
    async fn resolve(&self, name: &str, source: &SecretSource) -> Result<SecretValue, OffrigError> {
        let max_bytes = self.max_secret_bytes()?;
        match source {
            SecretSource::Env { var } => {
                let Some(val) = self.get_env(var) else {
                    return Err(OffrigError::Config(format!(
                        "secret `{name}` could not be resolved: environment variable `{var}` \
                         (source `{}`) is not set (export `{var}` or configure it in \
                         `~/.config/offrig/config.toml`)",
                        source.descriptor()
                    )));
                };
                validate_secret_bytes(name, source, val.into_bytes(), max_bytes, false)
            }
            SecretSource::File { path } => {
                let resolved_path = expand_tilde(path, self.home_dir().as_deref())?;
                let file = tokio::fs::File::open(&resolved_path).await.map_err(|err| {
                    OffrigError::Config(format!(
                        "failed to read secret `{name}` from `{}` (`{}`): {err}",
                        source.descriptor(),
                        resolved_path.display()
                    ))
                })?;
                let mut limited = file.take((max_bytes as u64).saturating_add(1));
                let mut buf = Vec::new();
                limited.read_to_end(&mut buf).await.map_err(|err| {
                    OffrigError::Config(format!(
                        "failed reading secret `{name}` from `{}` (`{}`): {err}",
                        source.descriptor(),
                        resolved_path.display()
                    ))
                })?;
                validate_secret_bytes(name, source, buf, max_bytes, true)
            }
            SecretSource::Cmd { argv } => {
                let Some((prog, args)) = argv.split_first() else {
                    return Err(OffrigError::Config(format!(
                        "secret `{name}` command resolver (`{}`) must have a non-empty argv",
                        source.descriptor()
                    )));
                };
                let timeout = self.cmd_timeout()?;
                let mut cmd = Command::new(prog);
                cmd.args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                if let Some(ref env_map) = self.env_override {
                    cmd.env_clear().envs(env_map);
                }
                let mut child = cmd.spawn().map_err(|err| {
                    OffrigError::Config(format!(
                        "failed spawning secret `{name}` resolver `{}`: {err}",
                        source.descriptor()
                    ))
                })?;

                let mut stdout = child.stdout.take().expect("stdout piped");
                let mut stderr = child.stderr.take().expect("stderr piped");
                let cap = max_bytes.saturating_add(1);

                let run_fut = async {
                    let stdout_task = async {
                        let mut buf = Vec::new();
                        let mut limited = (&mut stdout).take(cap as u64);
                        limited.read_to_end(&mut buf).await?;
                        // Drain remaining stdout so the child does not block on SIGPIPE
                        // while we check size cap, capped at 1 MiB.
                        if buf.len() > max_bytes {
                            let mut sink = tokio::io::sink();
                            let _ =
                                tokio::io::copy(&mut (&mut stdout).take(1024 * 1024), &mut sink)
                                    .await;
                        }
                        Ok::<Vec<u8>, std::io::Error>(buf)
                    };
                    let stderr_task = async {
                        let mut buf = Vec::new();
                        let mut limited = (&mut stderr).take((MAX_STDERR_BYTES + 1) as u64);
                        limited.read_to_end(&mut buf).await?;
                        Ok::<Vec<u8>, std::io::Error>(buf)
                    };
                    let (out_res, err_res, status_res) =
                        tokio::join!(stdout_task, stderr_task, child.wait());
                    Ok::<_, std::io::Error>((out_res?, err_res?, status_res?))
                };

                let (stdout_bytes, stderr_bytes, status) =
                    match tokio::time::timeout(timeout, run_fut).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(err)) => {
                            return Err(OffrigError::Config(format!(
                                "failed reading output of secret `{name}` resolver `{}`: {err}",
                                source.descriptor()
                            )));
                        }
                        Err(_) => {
                            let _ = child.kill().await;
                            return Err(OffrigError::Config(format!(
                                "secret_cmd_timeout exceeded after {}s while resolving secret \
                                 `{name}` via `{}`; raise it via {ENV_SECRET_CMD_TIMEOUT_SECS}",
                                timeout.as_secs(),
                                source.descriptor()
                            )));
                        }
                    };

                if !status.success() {
                    let code = status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string());
                    let err_tail = String::from_utf8_lossy(
                        &stderr_bytes[..stderr_bytes.len().min(MAX_STDERR_BYTES)],
                    )
                    .trim()
                    .to_string();
                    let detail = if err_tail.is_empty() {
                        String::new()
                    } else {
                        format!(": {err_tail}")
                    };
                    return Err(OffrigError::Config(format!(
                        "secret `{name}` resolver `{}` failed with exit status {code}{detail}",
                        source.descriptor()
                    )));
                }

                validate_secret_bytes(name, source, stdout_bytes, max_bytes, true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_value_debug_and_display_redact() {
        let s = SecretValue::new("dtn_super_secret_token_12345".to_string());
        assert_eq!(format!("{s:?}"), "<redacted>");
        assert_eq!(format!("{s}"), "<redacted>");
        assert_eq!(s.expose(), "dtn_super_secret_token_12345");
        assert_eq!(
            redact_secrets(
                "auth failed for dtn_super_secret_token_12345 here",
                &[s.expose()]
            ),
            "auth failed for <redacted> here"
        );
        // Short strings (< 4 chars) are not aggressively replaced.
        assert_eq!(redact_secrets("abc def", &["abc"]), "abc def");

        // RFC 4648 base64 encoding + redaction (padded, unpadded, and trailing-LF).
        assert_eq!(encode_base64_standard(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64_standard(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64_standard(b"foob"), "Zm9vYg==");
        let secret = "sk_live_secret_token_99";
        let b64 = encode_base64_standard(secret.as_bytes());
        let b64_unpadded = b64.trim_end_matches('=');
        let b64_lf = encode_base64_standard(format!("{secret}\n").as_bytes());
        let mixed = format!("raw={secret} b64={b64} nopad={b64_unpadded} lf={b64_lf}");
        let cleaned = redact_secrets_with_base64(&mixed, &[secret]);
        assert!(!cleaned.contains(secret));
        assert!(!cleaned.contains(&b64));
        assert!(!cleaned.contains(b64_unpadded));
        assert!(!cleaned.contains(&b64_lf));
        assert_eq!(
            cleaned,
            "raw=<redacted> b64=<redacted> nopad=<redacted> lf=<redacted>"
        );
    }

    #[test]
    fn redact_secrets_handles_overlapping_needles_without_leaking_suffixes() {
        // Shorter prefix before longer secret must not leak the suffix.
        assert_eq!(
            redact_secrets("auth=tok_supersecret", &["tok_", "tok_supersecret"]),
            "auth=<redacted>"
        );
        // Shorter infix before longer secret must not leak surrounding parts.
        assert_eq!(
            redact_secrets("x=my_secret_value", &["secret", "my_secret_value"]),
            "x=<redacted>"
        );
        // Partially overlapping secrets merge into one redacted span instead of leaking the tail.
        assert_eq!(redact_secrets("abcdef", &["abcd", "cdef"]), "<redacted>");
        // Empty and duplicate needles are ignored cleanly.
        assert_eq!(
            redact_secrets(
                "auth=tok_supersecret",
                &["", "tok_", "tok_supersecret", "tok_"]
            ),
            "auth=<redacted>"
        );
        // Touching non-overlapping secrets remain separate redactions.
        assert_eq!(
            redact_secrets("aaaabbbb", &["aaaa", "bbbb"]),
            "<redacted><redacted>"
        );
        // A secret that is a substring of "<redacted>" must not corrupt inserted markers.
        assert_eq!(
            redact_secrets("auth=tok_supersecret", &["redact", "tok_supersecret"]),
            "auth=<redacted>"
        );
    }

    #[test]
    fn redact_secrets_with_base64_single_pass_preserves_redacted_markers() {
        let secret = "my_real_secret_value";
        let b64 = encode_base64_standard(secret.as_bytes());
        let b64_unpadded = b64.trim_end_matches('=');
        let b64_lf = encode_base64_standard(format!("{secret}\n").as_bytes());

        // Secrets that are substrings of "<redacted>" must not corrupt inserted markers.
        assert_eq!(
            redact_secrets_with_base64("val=my_real_secret_value", &[secret, "edac"]),
            "val=<redacted>"
        );
        assert_eq!(
            redact_secrets_with_base64("val=my_real_secret_value", &[secret, "redacted"]),
            "val=<redacted>"
        );

        // Raw, base64-derived, and marker-substring secrets all redact cleanly in one pass.
        let mixed = format!("raw={secret} b64={b64} nopad={b64_unpadded} lf={b64_lf} sub=edac");
        assert_eq!(
            redact_secrets_with_base64(&mixed, &[secret, "edac", "redacted"]),
            "raw=<redacted> b64=<redacted> nopad=<redacted> lf=<redacted> sub=<redacted>"
        );
    }

    #[tokio::test]
    async fn resolves_file_with_tilde_expansion_trims_newlines_and_enforces_cap() {
        let td = std::env::temp_dir().join(format!("offrig-secret-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&td);
        std::fs::create_dir_all(&td).unwrap();

        let key_file = td.join("daytona.key");
        std::fs::write(&key_file, "line1\nline2\r\n").unwrap();

        let resolver = LocalSecretResolver::with_env_and_home(BTreeMap::new(), Some(td.clone()))
            .with_limits(Some(64), None);

        // Tilde expansion + trailing CR/LF stripped while preserving internal newline.
        let val = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::File {
                    path: "~/daytona.key".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(val.expose(), "line1\nline2");

        // Reject ~otheruser expansion.
        let other_user = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::File {
                    path: "~otheruser/key".into(),
                },
            )
            .await
            .unwrap_err();
        assert!(other_user.to_string().contains("~user"));

        // Reject oversized file before reading unbounded data.
        let big_file = td.join("big.key");
        std::fs::write(&big_file, vec![b'a'; 65]).unwrap();
        let big_err = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::File {
                    path: big_file.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap_err();
        assert!(big_err.to_string().contains("max_secret_bytes"));
        assert!(big_err.to_string().contains(ENV_MAX_SECRET_BYTES));

        // Reject NUL bytes.
        let nul_file = td.join("nul.key");
        std::fs::write(&nul_file, b"abc\0def").unwrap();
        let nul_err = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::File {
                    path: nul_file.to_string_lossy().into_owned(),
                },
            )
            .await
            .unwrap_err();
        assert!(nul_err.to_string().contains("NUL"));

        let _ = std::fs::remove_dir_all(&td);
    }

    #[tokio::test]
    async fn resolves_cmd_directly_enforces_timeout_and_hides_stdout_on_failure() {
        let resolver =
            LocalSecretResolver::new().with_limits(Some(1024), Some(Duration::from_secs(1)));

        // Direct argv exec (no shell interpolation: `; echo pwned` is printed literally, not executed).
        let val = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::Cmd {
                    argv: vec!["/bin/echo".into(), "tok_$(whoami)".into()],
                },
            )
            .await
            .unwrap();
        assert_eq!(val.expose(), "tok_$(whoami)");

        // Failure includes stderr only, never stdout.
        let fail_err = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::Cmd {
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "echo LEAKED_STDOUT; echo safe-stderr >&2; exit 7".into(),
                    ],
                },
            )
            .await
            .unwrap_err();
        let msg = fail_err.to_string();
        assert!(msg.contains("exit status 7"), "msg={msg}");
        assert!(msg.contains("safe-stderr"), "msg={msg}");
        assert!(!msg.contains("LEAKED_STDOUT"), "stdout leaked: {msg}");

        // Timeout names limit and env var.
        let to_err = resolver
            .resolve(
                "daytona.api_key",
                &SecretSource::Cmd {
                    argv: vec!["/bin/sleep".into(), "5".into()],
                },
            )
            .await
            .unwrap_err();
        let to_msg = to_err.to_string();
        assert!(to_msg.contains("secret_cmd_timeout"), "msg={to_msg}");
        assert!(to_msg.contains(ENV_SECRET_CMD_TIMEOUT_SECS), "msg={to_msg}");
    }
}
