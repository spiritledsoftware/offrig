use std::io::Write;

use crate::provider::{BaseSnapshotSpec, ProviderError, TargetArch};

/// Curated Ubuntu 24.04 glibc Dockerfile embedded directly into the `offrig` binary.
pub const CURATED_UBUNTU_2404_DOCKERFILE: &str =
    include_str!("../../assets/base.ubuntu2404.Dockerfile");

const BASE_HASH_DOMAIN_PREFIX: &[u8] = b"offrig-base-v1\0";

/// Compute the content-addressed Layer-0 **Base Snapshot** `env_hash`.
///
/// Includes target architecture and exact Dockerfile bytes, never the `offrigd` version.
pub fn compute_base_env_hash(arch: TargetArch, dockerfile: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BASE_HASH_DOMAIN_PREFIX);
    hasher.update(arch.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(dockerfile.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Build the default curated **Base Snapshot** spec for `arch`.
pub fn curated_base_snapshot_spec(arch: TargetArch) -> BaseSnapshotSpec {
    let env_hash = compute_base_env_hash(arch, CURATED_UBUNTU_2404_DOCKERFILE);
    BaseSnapshotSpec {
        arch,
        env_hash,
        dockerfile: CURATED_UBUNTU_2404_DOCKERFILE.to_string(),
    }
}

/// Format the OCI image tag for a Layer-0 **Base Snapshot**.
pub fn base_snapshot_tag(arch: TargetArch, env_hash: &str) -> String {
    let short = &env_hash[..env_hash.len().min(12)];
    format!("offrig/base:{}-{short}", arch.as_str())
}

/// Pack a `Dockerfile` string into an in-memory tar archive for Docker image build.
pub fn build_dockerfile_tar_context(dockerfile: &str) -> Result<Vec<u8>, ProviderError> {
    let bytes = dockerfile.as_bytes();
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    builder
        .append_data(&mut header, "Dockerfile", bytes)
        .map_err(|err| ProviderError::ImageBuild(format!("failed to pack build context: {err}")))?;
    let mut tar_bytes = builder.into_inner().map_err(|err| {
        ProviderError::ImageBuild(format!("failed finalizing build context: {err}"))
    })?;
    tar_bytes.flush().map_err(|err| {
        ProviderError::ImageBuild(format!("failed flushing build context: {err}"))
    })?;
    Ok(tar_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_env_hash_includes_arch_and_is_deterministic() {
        let arm = curated_base_snapshot_spec(TargetArch::Aarch64);
        let amd = curated_base_snapshot_spec(TargetArch::X86_64);
        assert_eq!(arm.env_hash.len(), 64);
        assert_ne!(arm.env_hash, amd.env_hash);
        assert_eq!(
            arm.env_hash,
            compute_base_env_hash(TargetArch::Aarch64, CURATED_UBUNTU_2404_DOCKERFILE)
        );
        assert!(base_snapshot_tag(arm.arch, &arm.env_hash).starts_with("offrig/base:aarch64-"));
    }
}
