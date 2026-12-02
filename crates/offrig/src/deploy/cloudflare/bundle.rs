//! Embedded **Cloudflare Gateway** bundle assets, `wrangler.jsonc` rendering,
//! and crash-safe `0700` staging directory with `0600` `secrets.json` scrubbing.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::deploy::{
    deploy_tmp_root, ensure_private_dir, open_new_private_file, random_hex, scrub_and_remove_file,
};
use crate::error::OffrigError;
use crate::secrets::SecretValue;

include!(concat!(env!("OUT_DIR"), "/cloudflare_gateway_bundle.rs"));

/// Base image configuration written into staged `wrangler.jsonc` under `containers[0].images.base`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedBaseImage {
    /// Digest-pinned managed Cloudflare registry ref (`registry.cloudflare.com/<acct>/<repo>@sha256:<hex>`).
    ManagedRegistryRef(String),
    /// Local Dockerfile build (`{"dockerfile": "./Dockerfile"}`) staged alongside the Worker sources.
    LocalDockerfile,
}

/// Parameters for rendering staged `wrangler.jsonc`.
#[derive(Debug, Clone)]
pub struct WranglerRenderSpec<'a> {
    pub worker_name: &'a str,
    pub base_image: &'a StagedBaseImage,
    pub custom_domain: Option<&'a str>,
    pub route: Option<&'a str>,
}

/// Validate a Cloudflare Worker name (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, no leading/trailing `-`).
pub fn validate_worker_name(name: &str) -> Result<(), OffrigError> {
    if name.is_empty() || name.len() > 63 {
        return Err(OffrigError::Config(format!(
            "invalid Cloudflare Worker name `{name}`: must be 1..=63 characters matching `^[a-z0-9]([a-z0-9-]{{0,61}}[a-z0-9])?$`"
        )));
    }
    let bytes = name.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !matches!(bytes[bytes.len() - 1], b'a'..=b'z' | b'0'..=b'9')
        || !bytes
            .iter()
            .all(|&b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(OffrigError::Config(format!(
            "invalid Cloudflare Worker name `{name}`: must contain only lowercase ASCII letters, digits, and `-`, starting and ending with a letter or digit"
        )));
    }
    Ok(())
}

/// Derive default Cloudflare Worker name `offrig-gw-<sanitized-rig-name>` (<= 63 chars).
pub fn default_worker_name(rig_name: &str) -> String {
    let mut sanitized = String::with_capacity(rig_name.len());
    for ch in rig_name.chars() {
        let lower = ch.to_ascii_lowercase();
        if matches!(lower, 'a'..='z' | '0'..='9' | '-') {
            sanitized.push(lower);
        } else {
            sanitized.push('-');
        }
    }
    let trimmed = sanitized.trim_matches('-');
    let suffix = if trimmed.is_empty() { "rig" } else { trimmed };
    let mut out = format!("offrig-gw-{suffix}");
    if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

/// Render staged `wrangler.jsonc` from the embedded template via `serde_json`.
///
/// Always sets `"name": "<worker_name>"` directly (Wrangler derives the Container app name
/// `<name>-sandboxdo` from `wrangler.jsonc`, ignoring `--name`), omits `"$schema"`, preserves
/// `compatibility_date`, `durable_objects`, and the complete append-only `migrations` array,
/// and disables `workers_dev` whenever `--custom-domain` or `--route` is configured.
pub fn render_wrangler_jsonc(spec: &WranglerRenderSpec<'_>) -> Result<String, OffrigError> {
    validate_worker_name(spec.worker_name)?;
    if spec.custom_domain.is_some() && spec.route.is_some() {
        return Err(OffrigError::Cli(
            "`--custom-domain` and `--route` are mutually exclusive".into(),
        ));
    }

    let stripped = strip_jsonc_comments(GATEWAY_WRANGLER_TEMPLATE_JSONC);
    let template: Value = serde_json::from_str(&stripped).map_err(|err| {
        OffrigError::Config(format!(
            "failed parsing embedded Cloudflare Gateway wrangler.jsonc template: {err}"
        ))
    })?;

    let compatibility_date = template.get("compatibility_date").cloned().ok_or_else(|| {
        OffrigError::Config("embedded template missing compatibility_date".into())
    })?;
    let durable_objects = template
        .get("durable_objects")
        .cloned()
        .ok_or_else(|| OffrigError::Config("embedded template missing durable_objects".into()))?;
    let migrations = template
        .get("migrations")
        .cloned()
        .ok_or_else(|| OffrigError::Config("embedded template missing migrations".into()))?;

    let base_obj = match spec.base_image {
        StagedBaseImage::ManagedRegistryRef(image_ref) => json!({ "image": image_ref }),
        StagedBaseImage::LocalDockerfile => json!({ "dockerfile": "./Dockerfile" }),
    };

    let workers_dev = spec.custom_domain.is_none() && spec.route.is_none();
    let mut root = serde_json::Map::new();
    root.insert("name".into(), json!(spec.worker_name));
    root.insert("main".into(), json!("src/index.ts"));
    root.insert("compatibility_date".into(), compatibility_date);
    root.insert("workers_dev".into(), json!(workers_dev));

    if let Some(domain) = spec.custom_domain {
        root.insert(
            "routes".into(),
            json!([{ "pattern": domain, "custom_domain": true }]),
        );
    } else if let Some(route) = spec.route {
        root.insert("routes".into(), json!([{ "pattern": route }]));
    }

    root.insert(
        "containers".into(),
        json!([{
            "class_name": "SandboxDO",
            "scheduling_policy": "durable_object",
            "images": {
                "base": base_obj
            }
        }]),
    );
    root.insert("durable_objects".into(), durable_objects);
    root.insert("migrations".into(), migrations);

    serde_json::to_string_pretty(&Value::Object(root)).map_err(|err| {
        OffrigError::Config(format!("failed rendering staged wrangler.jsonc: {err}"))
    })
}

/// Ephemeral `0700` staging directory under `$XDG_STATE_HOME/offrig/tmp/deploy-<pid>-<rand>`.
///
/// Scrubs any `0600` `secrets.json` with zero bytes before deletion both explicitly and on `Drop`.
pub struct StagingDir {
    dir: PathBuf,
    secrets_path: Option<PathBuf>,
    cleaned: bool,
}

impl StagingDir {
    pub fn stage(
        state_dir: &Path,
        spec: &WranglerRenderSpec<'_>,
        gateway_token_for_secrets_file: Option<&SecretValue>,
    ) -> Result<Self, OffrigError> {
        let tmp_root = deploy_tmp_root(state_dir);
        ensure_private_dir(&tmp_root)?;

        let suffix = random_hex(8)?;
        let dir = tmp_root.join(format!("deploy-{}-{suffix}", std::process::id()));
        create_private_dir_exact(&dir)?;
        let src_dir = dir.join("src");
        create_private_dir_exact(&src_dir)?;

        let mut staging = Self {
            dir,
            secrets_path: None,
            cleaned: false,
        };

        let ts_files: &[(&str, &str)] = &[
            ("src/auth.ts", GATEWAY_AUTH_TS),
            ("src/index.ts", GATEWAY_INDEX_TS),
            ("src/registry-do.ts", GATEWAY_REGISTRY_DO_TS),
            ("src/sandbox-do.ts", GATEWAY_SANDBOX_DO_TS),
            ("src/types.ts", GATEWAY_TYPES_TS),
        ];
        for (rel, content) in ts_files {
            write_private_staged_file(&staging.dir.join(rel), content.as_bytes())?;
        }

        if matches!(spec.base_image, StagedBaseImage::LocalDockerfile) {
            write_private_staged_file(
                &staging.dir.join("Dockerfile"),
                GATEWAY_DOCKERFILE.as_bytes(),
            )?;
        }

        let wrangler_jsonc = render_wrangler_jsonc(spec)?;
        write_private_staged_file(
            &staging.dir.join("wrangler.jsonc"),
            format!("{wrangler_jsonc}\n").as_bytes(),
        )?;

        if let Some(token) = gateway_token_for_secrets_file {
            let secrets_path = staging.dir.join("secrets.json");
            let payload =
                serde_json::to_vec(&json!({ "GATEWAY_TOKEN": token.expose() })).map_err(|err| {
                    OffrigError::Config(format!("failed serializing secrets.json: {err}"))
                })?;
            write_private_staged_file(&secrets_path, &payload)?;
            staging.secrets_path = Some(secrets_path);
        }

        Ok(staging)
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn wrangler_config_path(&self) -> PathBuf {
        self.dir.join("wrangler.jsonc")
    }

    pub fn output_ndjson_path(&self) -> PathBuf {
        self.dir.join("wrangler-output.ndjson")
    }

    pub fn secrets_file_path(&self) -> Option<&Path> {
        self.secrets_path.as_deref()
    }

    /// Immediately zero-scrub and remove `secrets.json` (called right after `wrangler deploy` exits).
    pub fn scrub_secrets_file(&mut self) {
        if let Some(path) = self.secrets_path.take() {
            scrub_and_remove_file(&path);
        }
    }

    /// Explicitly scrub secrets and delete the entire staging directory (called on normal exit
    /// and on `SIGINT`/`SIGTERM` handlers where `panic = "abort"` may skip destructors).
    pub fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        self.scrub_secrets_file();
        scrub_and_remove_file(&self.dir.join("secrets.json"));
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn create_private_dir_exact(path: &Path) -> Result<(), OffrigError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| {
        OffrigError::Config(format!(
            "failed creating staging directory `{}`: {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            OffrigError::Config(format!(
                "failed setting 0700 permissions on `{}`: {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

fn write_private_staged_file(path: &Path, bytes: &[u8]) -> Result<(), OffrigError> {
    let mut file = open_new_private_file(path).map_err(|err| {
        OffrigError::Config(format!(
            "failed creating staged file `{}`: {err}",
            path.display()
        ))
    })?;
    file.write_all(bytes).map_err(|err| {
        OffrigError::Config(format!(
            "failed writing staged file `{}`: {err}",
            path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        OffrigError::Config(format!(
            "failed syncing staged file `{}`: {err}",
            path.display()
        ))
    })?;
    Ok(())
}

fn strip_jsonc_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escape = false;

    while let Some(ch) = chars.next() {
        if in_string {
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy::reap_stale_staging_dirs;

    #[test]
    fn embedded_assets_and_domain_separated_digests_are_present() {
        assert!(!GATEWAY_AUTH_TS.is_empty());
        assert!(!GATEWAY_INDEX_TS.is_empty());
        assert!(!GATEWAY_REGISTRY_DO_TS.is_empty());
        assert!(!GATEWAY_SANDBOX_DO_TS.is_empty());
        assert!(!GATEWAY_TYPES_TS.is_empty());
        assert!(!GATEWAY_WRANGLER_TEMPLATE_JSONC.is_empty());
        assert!(!GATEWAY_DOCKERFILE.is_empty());

        assert_eq!(GATEWAY_WORKER_DIGEST.len(), 64);
        assert_eq!(GATEWAY_DOCKERFILE_DIGEST.len(), 64);
        assert_eq!(GATEWAY_BUNDLE_DIGEST.len(), 64);
        assert_ne!(GATEWAY_WORKER_DIGEST, GATEWAY_DOCKERFILE_DIGEST);
        assert_ne!(GATEWAY_BUNDLE_DIGEST, GATEWAY_WORKER_DIGEST);
        assert_ne!(GATEWAY_BUNDLE_DIGEST, GATEWAY_DOCKERFILE_DIGEST);
    }

    #[test]
    fn embedded_assets_match_providers_cloudflare_gateway_verbatim_in_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_gw = manifest_dir
            .join("..")
            .join("..")
            .join("providers")
            .join("cloudflare-gateway");
        if !workspace_gw.exists() {
            // Packaged crates.io tarball outside monorepo.
            return;
        }
        let pairs: &[(&str, &str)] = &[
            ("src/auth.ts", GATEWAY_AUTH_TS),
            ("src/index.ts", GATEWAY_INDEX_TS),
            ("src/registry-do.ts", GATEWAY_REGISTRY_DO_TS),
            ("src/sandbox-do.ts", GATEWAY_SANDBOX_DO_TS),
            ("src/types.ts", GATEWAY_TYPES_TS),
            ("wrangler.jsonc", GATEWAY_WRANGLER_TEMPLATE_JSONC),
            ("Dockerfile", GATEWAY_DOCKERFILE),
        ];
        for (rel, embedded) in pairs {
            let live = fs::read_to_string(workspace_gw.join(rel)).unwrap();
            assert_eq!(
                *embedded, live,
                "crates/offrig/assets/cloudflare-gateway/{rel} drifted from providers/cloudflare-gateway/{rel}"
            );
        }
    }

    #[test]
    fn gateway_dockerfile_matches_curated_base_image_pins() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let core_df = fs::read_to_string(
            manifest_dir
                .join("assets")
                .join("base.ubuntu2404.Dockerfile"),
        )
        .unwrap();

        let extract = |text: &str, prefix: &str| -> String {
            text.lines()
                .find_map(|l| l.strip_prefix(prefix).map(|v| v.trim().to_string()))
                .unwrap_or_else(|| panic!("missing line starting with `{prefix}`"))
        };

        assert_eq!(
            extract(GATEWAY_DOCKERFILE, "FROM "),
            extract(&core_df, "FROM ")
        );
        assert_eq!(
            extract(GATEWAY_DOCKERFILE, "ARG MISE_VERSION="),
            extract(&core_df, "ARG MISE_VERSION=")
        );
        assert_eq!(
            extract(GATEWAY_DOCKERFILE, "ARG MISE_SHA256_X64="),
            extract(&core_df, "ARG MISE_SHA256_X64=")
        );
        assert!(
            GATEWAY_DOCKERFILE.contains(crate::provider::base_image::DOCKER_APT_GPG_FINGERPRINT)
        );
        assert!(GATEWAY_DOCKERFILE.contains("/var/cache/offrig/mise"));
        assert!(!GATEWAY_DOCKERFILE.contains("COPY offrigd"));
    }

    #[test]
    fn render_wrangler_jsonc_handles_image_dockerfile_custom_domain_and_route() {
        let managed_ref = "registry.cloudflare.com/0123456789abcdef0123456789abcdef/offrig-gateway-base@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let rendered = render_wrangler_jsonc(&WranglerRenderSpec {
            worker_name: "offrig-gw-prod",
            base_image: &StagedBaseImage::ManagedRegistryRef(managed_ref.to_string()),
            custom_domain: Some("offrig.example.com"),
            route: None,
        })
        .unwrap();
        let val: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(val["name"], "offrig-gw-prod");
        assert_eq!(val["main"], "src/index.ts");
        assert!(val.get("$schema").is_none());
        assert_eq!(val["workers_dev"], false);
        assert_eq!(
            val["routes"],
            json!([{ "pattern": "offrig.example.com", "custom_domain": true }])
        );
        assert_eq!(val["containers"][0]["images"]["base"]["image"], managed_ref);
        assert!(!val["migrations"].as_array().unwrap().is_empty());

        let local_rendered = render_wrangler_jsonc(&WranglerRenderSpec {
            worker_name: "offrig-gw-dev",
            base_image: &StagedBaseImage::LocalDockerfile,
            custom_domain: None,
            route: None,
        })
        .unwrap();
        let local_val: Value = serde_json::from_str(&local_rendered).unwrap();
        assert_eq!(local_val["workers_dev"], true);
        assert!(local_val.get("routes").is_none());
        assert_eq!(
            local_val["containers"][0]["images"]["base"]["dockerfile"],
            "./Dockerfile"
        );
    }

    #[test]
    fn staging_dir_enforces_private_modes_scrubs_secrets_and_reaps_dead_pids() {
        let state_dir = std::env::temp_dir().join(format!(
            "offrig-staging-unit-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        let token = SecretValue::new("super-secret-gateway-token-0123456789".to_string());
        let staged_path: PathBuf;
        let secrets_path: PathBuf;
        {
            let mut stage = StagingDir::stage(
                &state_dir,
                &WranglerRenderSpec {
                    worker_name: "offrig-gw-test",
                    base_image: &StagedBaseImage::LocalDockerfile,
                    custom_domain: None,
                    route: None,
                },
                Some(&token),
            )
            .unwrap();
            staged_path = stage.path().to_path_buf();
            secrets_path = stage.secrets_file_path().unwrap().to_path_buf();
            assert!(staged_path.join("src/index.ts").exists());
            assert!(staged_path.join("Dockerfile").exists());
            assert!(staged_path.join("wrangler.jsonc").exists());
            assert!(secrets_path.exists());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&staged_path).unwrap().permissions().mode() & 0o777,
                    0o700
                );
                assert_eq!(
                    fs::metadata(&secrets_path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            stage.scrub_secrets_file();
            assert!(!secrets_path.exists());
        }
        assert!(!staged_path.exists());

        // Simulate a dead-PID crashed staging dir with leftover secrets.json.
        let stale_dir = deploy_tmp_root(&state_dir).join("deploy-999999-deadbeef");
        fs::create_dir_all(&stale_dir).unwrap();
        fs::write(stale_dir.join("secrets.json"), r#"{"GATEWAY_TOKEN":"abc"}"#).unwrap();
        let reaped = reap_stale_staging_dirs(&state_dir);
        assert_eq!(reaped, 1);
        assert!(!stale_dir.exists());

        let _ = fs::remove_dir_all(&state_dir);
    }
}
