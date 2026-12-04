//! Shared `Provider` trait contract conformance suite (`#39`).
//!
//! Every concrete `*Provider` in `crates/offrig/src/provider/` must be wired into
//! [`run_provider_conformance_suite`] with explicit turbofish syntax
//! (`run_provider_conformance_suite::<XxxProvider, _>(&fixture).await`), guarded
//! structurally by `crates/offrig/tests/architecture_invariants.rs`.

use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_util::FutureExt;
use offrig::config::{DockerMode, MIN_MEMORY_MIB};
use offrig::provider::{
    BaseSnapshotSpec, ContainerRuntimeKind, CreateSandboxReq, Provider, ProviderError,
    ResourceSpec, SandboxFilter, SandboxId, SandboxKind, SnapshotFilter, SnapshotId, SnapshotKind,
    SnapshotMeta, SnapshotRef, TargetArch, hash_prefix_matches, repo_id_matches,
};

static CONFORMANCE_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Fixture wrapping a concrete [`Provider`] (offline mock harness or live daemon)
/// for [`run_provider_conformance_suite`].
#[async_trait]
pub trait ProviderConformanceFixture: Sync {
    type Provider: Provider;

    fn provider(&self) -> &Self::Provider;

    /// Build a valid [`BaseSnapshotSpec`] for the given 64-hex `env_hash` and `arch`.
    fn base_snapshot_spec(&self, env_hash: &str, arch: TargetArch) -> BaseSnapshotSpec;

    /// Optional provider-specific invalid [`BaseSnapshotSpec`] cases (for example
    /// unsupported architecture, Docker mode, or build strategy) that must fail upfront
    /// in `lookup_base_snapshot` even when `force_rebuild = true`.
    fn invalid_base_snapshot_specs(
        &self,
        _env_hash: &str,
        _arch: TargetArch,
    ) -> Vec<(&'static str, BaseSnapshotSpec)> {
        Vec::new()
    }

    /// Build a valid [`CreateSandboxReq`] for this Provider.
    fn create_sandbox_req(
        &self,
        kind: SandboxKind,
        snapshot: SnapshotRef,
        worktree_hash: &str,
        repo_id: &str,
        lock_hash: &str,
    ) -> CreateSandboxReq {
        CreateSandboxReq {
            kind,
            snapshot,
            worktree_hash: worktree_hash.to_string(),
            worktree_path: format!("/tmp/offrig-conformance-{repo_id}"),
            repo_id: repo_id.to_string(),
            repo_slug: format!("cf-{}", &repo_id[repo_id.len().saturating_sub(8)..]),
            lock_hash: lock_hash.to_string(),
            resources: ResourceSpec::default(),
            docker_mode: DockerMode::Off,
            allow_host_docker: false,
            quiet_warnings: true,
            runtime_policy: None,
        }
    }

    /// Provider-specific invalid **Saved Snapshot** names that must be rejected by both
    /// `validate_saved_snapshot_name` and `capture_snapshot(Saved)`.
    ///
    /// Providers inheriting the default `Ok(())` validator return an empty slice.
    fn invalid_saved_snapshot_names(&self) -> &'static [&'static str] {
        &[]
    }

    /// Seed a non-ready (e.g., `building`, `pending`, or `saving`) **Base Snapshot** for `spec`
    /// so `[lookup_base_snapshot]` can verify non-ready snapshots are treated as cache misses.
    ///
    /// Returns `Ok(true)` on async-status hosted mocks (`daytona`, `boat`, `cloudflare`, `e2b`,
    /// `instavm`); `Ok(false)` otherwise (`docker`, `fake`, `sprites`, `modal`).
    async fn seed_non_ready_base_snapshot(
        &self,
        _spec: &BaseSnapshotSpec,
    ) -> Result<bool, ProviderError> {
        Ok(false)
    }

    /// Whether this Provider supports [`SandboxKind::Builder`] Sandboxes.
    fn supports_builder_sandboxes(&self) -> bool {
        self.provider().supports_shared_snapshots()
    }

    /// Optional fixture-specific cleanup invoked unconditionally after the suite finishes.
    async fn cleanup(&self) {}
}

#[derive(Default)]
struct TrackedResources {
    sandboxes: Vec<SandboxId>,
    snapshots: Vec<SnapshotId>,
}

impl TrackedResources {
    fn track_sandbox(&mut self, id: &SandboxId) {
        if !self.sandboxes.contains(id) {
            self.sandboxes.push(id.clone());
        }
    }

    fn track_snapshot(&mut self, id: &SnapshotId) {
        if !self.snapshots.contains(id) {
            self.snapshots.push(id.clone());
        }
    }
}

fn derived_hash64(run_tag: &str, label: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"offrig-provider-conformance-v1\0");
    hasher.update(run_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update(label.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Canonical typed entrypoint enforcing the shared [`Provider`] contract across all concrete
/// implementations.
///
/// Tracks every created Sandbox and Snapshot and performs unconditional reverse-order cleanup
/// even if an assertion panics.
pub async fn run_provider_conformance_suite<P, F>(fixture: &F)
where
    P: Provider,
    F: ProviderConformanceFixture<Provider = P>,
{
    let seq = CONFORMANCE_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let run_tag = format!("pid{}-ns{now_nanos}-seq{seq}", std::process::id());
    let run_hex = derived_hash64(&run_tag, "run");
    let env_hash = derived_hash64(&run_tag, "env");
    let alt_env_hash = derived_hash64(&run_tag, "alt-env");
    let non_ready_env_hash = derived_hash64(&run_tag, "non-ready-env");
    let worktree_hash = derived_hash64(&run_tag, "worktree");
    let other_worktree_hash = derived_hash64(&run_tag, "other-worktree");
    let rollback_none_worktree_hash = derived_hash64(&run_tag, "rollback-none-worktree");
    let lock_hash = derived_hash64(&run_tag, "lock");
    let alt_lock_hash = derived_hash64(&run_tag, "alt-lock");

    let repo_id = format!("conformance-repo-{}", &run_hex[..8]);
    let other_repo_id = format!("conformance-other-{}", &run_hex[8..16]);
    // Universal safe Saved Snapshot name: 16 chars, lowercase `[a-z0-9-]`, <= 27-char Boat cap.
    let saved_name = format!("cf-snap-{}", &run_hex[16..24]);
    assert!(
        saved_name.len() <= 27,
        "conformance saved_name `{saved_name}` must fit 27-char Boat cap"
    );

    let tracked = Arc::new(Mutex::new(TrackedResources::default()));
    let provider = fixture.provider();

    let body = async {
        // -------------------------------------------------------------------
        // [probe]
        // -------------------------------------------------------------------
        let caps = provider
            .probe()
            .await
            .expect("[probe] probe() must succeed");
        assert_eq!(
            caps.supports_shared_snapshots,
            provider.supports_shared_snapshots(),
            "[probe] RigCapabilities.supports_shared_snapshots must match Provider::supports_shared_snapshots()"
        );
        assert_ne!(
            caps.runtime_kind,
            ContainerRuntimeKind::Unknown,
            "[probe] runtime_kind must not be Unknown"
        );
        if let Some(max_cpu) = caps.max_cpu {
            assert!(
                max_cpu >= 1,
                "[probe] max_cpu must be >= 1 when Some, got {max_cpu}"
            );
        }
        if let Some(max_mem) = caps.max_memory_mib {
            assert!(
                max_mem >= MIN_MEMORY_MIB,
                "[probe] max_memory_mib must be >= {MIN_MEMORY_MIB} when Some, got {max_mem}"
            );
        }
        if let Some(max_disk) = caps.max_disk_mib {
            assert!(
                max_disk >= 1,
                "[probe] max_disk_mib must be >= 1 when Some, got {max_disk}"
            );
        }

        // -------------------------------------------------------------------
        // [normalize_resource_spec]
        // -------------------------------------------------------------------
        let resource_cases = [
            ResourceSpec::default(),
            ResourceSpec {
                cpu: Some(1),
                memory_mib: Some(500),
                disk_mib: None,
            },
            ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(1500),
                disk_mib: Some(1500),
            },
            ResourceSpec {
                cpu: Some(3),
                memory_mib: Some(3000),
                disk_mib: Some(5000),
            },
            ResourceSpec {
                cpu: Some(2),
                memory_mib: Some(2048),
                disk_mib: Some(10240),
            },
            ResourceSpec {
                cpu: Some(4),
                memory_mib: Some(4096),
                disk_mib: None,
            },
        ];
        for spec in &resource_cases {
            let once = provider.normalize_resource_spec(spec);
            let twice = provider.normalize_resource_spec(&once);
            assert_eq!(
                once, twice,
                "[normalize_resource_spec] normalize_resource_spec must be idempotent for {spec:?}"
            );
        }

        // -------------------------------------------------------------------
        // [lookup_base_snapshot]
        // -------------------------------------------------------------------
        let valid_base_spec = fixture.base_snapshot_spec(&env_hash, caps.arch);

        // Lower-bound invalid resource (`cpu: Some(0)`) must fail upfront even with force_rebuild.
        let mut zero_cpu_spec = valid_base_spec.clone();
        zero_cpu_spec.force_rebuild = true;
        zero_cpu_spec.resources = ResourceSpec {
            cpu: Some(0),
            ..Default::default()
        };
        let zero_cpu_err = provider
            .lookup_base_snapshot(&zero_cpu_spec)
            .await
            .expect_err(
                "[lookup_base_snapshot] cpu=0 must fail upfront even when force_rebuild=true",
            );
        assert!(
            matches!(zero_cpu_err, ProviderError::InvalidResource(_)),
            "[lookup_base_snapshot] cpu=0 should return ProviderError::InvalidResource, got {zero_cpu_err:?}"
        );
        let ensure_zero_cpu_err = provider
            .ensure_base_snapshot(&zero_cpu_spec)
            .await
            .expect_err(
                "[lookup_base_snapshot] ensure_base_snapshot must also reject cpu=0 upfront",
            );
        assert!(
            matches!(ensure_zero_cpu_err, ProviderError::InvalidResource(_)),
            "[lookup_base_snapshot] ensure_base_snapshot(cpu=0) should return ProviderError::InvalidResource, got {ensure_zero_cpu_err:?}"
        );

        // Fixture-supplied invalid specs must also fail upfront even when force_rebuild=true.
        for (label, mut bad_spec) in fixture.invalid_base_snapshot_specs(&env_hash, caps.arch) {
            bad_spec.force_rebuild = true;
            assert!(
                provider.lookup_base_snapshot(&bad_spec).await.is_err(),
                "[lookup_base_snapshot] invalid spec `{label}` must fail upfront even when force_rebuild=true"
            );
        }

        // Valid spec with force_rebuild=true must return Ok(None).
        let mut force_spec = valid_base_spec.clone();
        force_spec.force_rebuild = true;
        let force_res = provider
            .lookup_base_snapshot(&force_spec)
            .await
            .expect("[lookup_base_snapshot] valid force_rebuild=true spec must succeed");
        assert!(
            force_res.is_none(),
            "[lookup_base_snapshot] force_rebuild=true must return Ok(None), got {force_res:?}"
        );

        let base_ref = if provider.supports_shared_snapshots() {
            // Cache miss before build -> Ok(None).
            let miss = provider
                .lookup_base_snapshot(&valid_base_spec)
                .await
                .expect("[lookup_base_snapshot] cache miss must return Ok(None)");
            assert!(
                miss.is_none(),
                "[lookup_base_snapshot] expected cache miss for fresh env_hash, got {miss:?}"
            );

            // Seeded non-ready snapshot (distinct env_hash) -> Ok(None).
            let non_ready_spec = fixture.base_snapshot_spec(&non_ready_env_hash, caps.arch);
            let seeded = fixture
                .seed_non_ready_base_snapshot(&non_ready_spec)
                .await
                .expect("[lookup_base_snapshot] seed_non_ready_base_snapshot failed");
            if seeded {
                let non_ready_hit = provider
                    .lookup_base_snapshot(&non_ready_spec)
                    .await
                    .expect("[lookup_base_snapshot] non-ready lookup must not error");
                assert!(
                    non_ready_hit.is_none(),
                    "[lookup_base_snapshot] non-ready Base Snapshot must return Ok(None), got {non_ready_hit:?}"
                );
            }

            // Build ready Base Snapshot, then verify lookup returns Ok(Some(ref)).
            let built = provider
                .ensure_base_snapshot(&valid_base_spec)
                .await
                .expect("[lookup_base_snapshot] ensure_base_snapshot must succeed");
            tracked.lock().unwrap().track_snapshot(&built.id);

            let hit = provider
                .lookup_base_snapshot(&valid_base_spec)
                .await
                .expect("[lookup_base_snapshot] lookup after ensure_base_snapshot must succeed")
                .expect("[lookup_base_snapshot] lookup must hit ready Base Snapshot");
            assert!(
                hash_prefix_matches(&hit.env_hash, &env_hash),
                "[lookup_base_snapshot] returned env_hash `{}` does not match `{env_hash}`",
                hit.env_hash
            );
            assert_eq!(
                hit.arch, caps.arch,
                "[lookup_base_snapshot] returned arch mismatch"
            );
            assert_eq!(
                hit.id, built.id,
                "[lookup_base_snapshot] returned SnapshotId mismatch"
            );

            // Re-check force_rebuild=true while the ready Base Snapshot is actually cached.
            let warm_force = provider
                .lookup_base_snapshot(&force_spec)
                .await
                .expect("[lookup_base_snapshot] force_rebuild=true on warm cache must succeed");
            assert!(
                warm_force.is_none(),
                "[lookup_base_snapshot] force_rebuild=true must bypass warm Base Snapshot cache, got {warm_force:?}"
            );
            built
        } else {
            // Non-shared Provider (e.g. SpritesProvider): !force_rebuild returns Ok(Some(virtual_ref)).
            let virtual_hit = provider
                .lookup_base_snapshot(&valid_base_spec)
                .await
                .expect("[lookup_base_snapshot] non-shared lookup must succeed")
                .expect("[lookup_base_snapshot] non-shared Provider must return Ok(Some(virtual_ref)) when !force_rebuild");
            assert!(
                hash_prefix_matches(&virtual_hit.env_hash, &env_hash),
                "[lookup_base_snapshot] virtual ref env_hash `{}` does not match `{env_hash}`",
                virtual_hit.env_hash
            );
            assert_eq!(
                virtual_hit.arch, caps.arch,
                "[lookup_base_snapshot] virtual ref arch mismatch"
            );
            provider
                .ensure_base_snapshot(&valid_base_spec)
                .await
                .expect("[lookup_base_snapshot] ensure_base_snapshot on non-shared Provider must succeed")
        };

        // -------------------------------------------------------------------
        // [list_sandboxes]
        // -------------------------------------------------------------------
        let sb_primary = provider
            .create_sandbox(&fixture.create_sandbox_req(
                SandboxKind::Sandbox,
                base_ref.clone(),
                &worktree_hash,
                &repo_id,
                &lock_hash,
            ))
            .await
            .expect("[list_sandboxes] create primary Sandbox failed");
        tracked.lock().unwrap().track_sandbox(&sb_primary.id);

        let sb_other = provider
            .create_sandbox(&fixture.create_sandbox_req(
                SandboxKind::Sandbox,
                base_ref.clone(),
                &other_worktree_hash,
                &other_repo_id,
                &lock_hash,
            ))
            .await
            .expect("[list_sandboxes] create other Sandbox failed");
        tracked.lock().unwrap().track_sandbox(&sb_other.id);

        let sb_isolated = provider
            .create_sandbox(&fixture.create_sandbox_req(
                SandboxKind::Isolated,
                base_ref.clone(),
                &worktree_hash,
                &repo_id,
                &lock_hash,
            ))
            .await
            .expect("[list_sandboxes] create Isolated Sandbox failed");
        tracked.lock().unwrap().track_sandbox(&sb_isolated.id);

        let sb_builder = if fixture.supports_builder_sandboxes() {
            let b = provider
                .create_sandbox(&fixture.create_sandbox_req(
                    SandboxKind::Builder,
                    base_ref.clone(),
                    &worktree_hash,
                    &repo_id,
                    &lock_hash,
                ))
                .await
                .expect("[list_sandboxes] create Builder Sandbox failed");
            tracked.lock().unwrap().track_sandbox(&b.id);
            Some(b)
        } else {
            let err = provider
                .create_sandbox(&fixture.create_sandbox_req(
                    SandboxKind::Builder,
                    base_ref.clone(),
                    &worktree_hash,
                    &repo_id,
                    &lock_hash,
                ))
                .await
                .expect_err(
                    "[list_sandboxes] Provider without builder support must reject create_sandbox(Builder)",
                );
            assert!(
                matches!(err, ProviderError::Unsupported { .. }),
                "[list_sandboxes] expected ProviderError::Unsupported for create_sandbox(Builder), got {err:?}"
            );
            None
        };

        // 1. Default filter (`!include_ephemeral && kind.is_none()`): persistent Sandboxes only.
        let persistent_list = provider
            .list_sandboxes(&SandboxFilter {
                kind: None,
                worktree_hash: None,
                repo_id: None,
                include_ephemeral: false,
            })
            .await
            .expect("[list_sandboxes] default list failed");
        for sb in &persistent_list {
            assert_eq!(
                sb.kind,
                SandboxKind::Sandbox,
                "[list_sandboxes] !include_ephemeral && kind.is_none() leaked non-Sandbox `{}` ({:?})",
                sb.id.0,
                sb.kind
            );
        }
        let persistent_ids: BTreeSet<&str> =
            persistent_list.iter().map(|s| s.id.0.as_str()).collect();
        assert!(
            persistent_ids.contains(sb_primary.id.0.as_str()),
            "[list_sandboxes] default list missing primary Sandbox `{}`",
            sb_primary.id.0
        );
        assert!(
            persistent_ids.contains(sb_other.id.0.as_str()),
            "[list_sandboxes] default list missing other Sandbox `{}`",
            sb_other.id.0
        );
        assert!(
            !persistent_ids.contains(sb_isolated.id.0.as_str()),
            "[list_sandboxes] default list must hide Isolated Sandbox `{}`",
            sb_isolated.id.0
        );
        if let Some(ref b) = sb_builder {
            assert!(
                !persistent_ids.contains(b.id.0.as_str()),
                "[list_sandboxes] default list must hide Builder Sandbox `{}`",
                b.id.0
            );
        }

        // 2. `include_ephemeral = true && kind.is_none()`: includes persistent + ephemerals.
        let all_list = provider
            .list_sandboxes(&SandboxFilter {
                kind: None,
                worktree_hash: None,
                repo_id: None,
                include_ephemeral: true,
            })
            .await
            .expect("[list_sandboxes] include_ephemeral=true list failed");
        let all_ids: BTreeSet<&str> = all_list.iter().map(|s| s.id.0.as_str()).collect();
        assert!(
            all_ids.contains(sb_primary.id.0.as_str()),
            "[list_sandboxes] include_ephemeral=true missing primary Sandbox"
        );
        assert!(
            all_ids.contains(sb_other.id.0.as_str()),
            "[list_sandboxes] include_ephemeral=true missing other Sandbox"
        );
        assert!(
            all_ids.contains(sb_isolated.id.0.as_str()),
            "[list_sandboxes] include_ephemeral=true missing Isolated Sandbox"
        );
        if let Some(ref b) = sb_builder {
            assert!(
                all_ids.contains(b.id.0.as_str()),
                "[list_sandboxes] include_ephemeral=true missing Builder Sandbox"
            );
        }

        // 3. Explicit `kind = Some(Isolated)` with `include_ephemeral = false` returns matching Isolated.
        let iso_list = provider
            .list_sandboxes(&SandboxFilter {
                kind: Some(SandboxKind::Isolated),
                worktree_hash: Some(worktree_hash.clone()),
                repo_id: Some(repo_id.clone()),
                include_ephemeral: false,
            })
            .await
            .expect("[list_sandboxes] explicit kind=Isolated list failed");
        for sb in &iso_list {
            assert_eq!(
                sb.kind,
                SandboxKind::Isolated,
                "[list_sandboxes] kind=Isolated returned wrong kind {:?}",
                sb.kind
            );
        }
        let iso_ids: BTreeSet<&str> = iso_list.iter().map(|s| s.id.0.as_str()).collect();
        assert!(
            iso_ids.contains(sb_isolated.id.0.as_str()),
            "[list_sandboxes] explicit kind=Isolated with include_ephemeral=false must return Isolated Sandbox `{}`",
            sb_isolated.id.0
        );
        assert!(!iso_ids.contains(sb_primary.id.0.as_str()));
        assert!(!iso_ids.contains(sb_other.id.0.as_str()));
        if let Some(ref b) = sb_builder {
            assert!(!iso_ids.contains(b.id.0.as_str()));
        }

        // 4. Explicit `kind = Some(Builder)` with `include_ephemeral = false` (filtered by kind + repo_id
        //    only, since Docker/Fake intentionally leave Builder `worktree_hash` empty).
        if let Some(ref b) = sb_builder {
            let builder_list = provider
                .list_sandboxes(&SandboxFilter {
                    kind: Some(SandboxKind::Builder),
                    worktree_hash: None,
                    repo_id: Some(repo_id.clone()),
                    include_ephemeral: false,
                })
                .await
                .expect("[list_sandboxes] explicit kind=Builder list failed");
            for sb in &builder_list {
                assert_eq!(
                    sb.kind,
                    SandboxKind::Builder,
                    "[list_sandboxes] kind=Builder returned wrong kind {:?}",
                    sb.kind
                );
            }
            let builder_ids: BTreeSet<&str> =
                builder_list.iter().map(|s| s.id.0.as_str()).collect();
            assert!(
                builder_ids.contains(b.id.0.as_str()),
                "[list_sandboxes] explicit kind=Builder with include_ephemeral=false must return Builder Sandbox `{}`",
                b.id.0
            );
            assert!(!builder_ids.contains(sb_primary.id.0.as_str()));
            assert!(!builder_ids.contains(sb_other.id.0.as_str()));
            assert!(!builder_ids.contains(sb_isolated.id.0.as_str()));
        }

        // 5. Full-value `worktree_hash` filter matches via `hash_prefix_matches` and excludes non-matching.
        let wt_list = provider
            .list_sandboxes(&SandboxFilter {
                kind: None,
                worktree_hash: Some(worktree_hash.clone()),
                repo_id: None,
                include_ephemeral: false,
            })
            .await
            .expect("[list_sandboxes] worktree_hash filter list failed");
        for sb in &wt_list {
            assert_eq!(sb.kind, SandboxKind::Sandbox);
            assert!(
                hash_prefix_matches(&sb.worktree_hash, &worktree_hash),
                "[list_sandboxes] returned worktree_hash `{}` does not match filter `{worktree_hash}`",
                sb.worktree_hash
            );
        }
        let wt_ids: BTreeSet<&str> = wt_list.iter().map(|s| s.id.0.as_str()).collect();
        assert!(
            wt_ids.contains(sb_primary.id.0.as_str()),
            "[list_sandboxes] worktree_hash filter missing primary Sandbox"
        );
        assert!(
            !wt_ids.contains(sb_other.id.0.as_str()),
            "[list_sandboxes] worktree_hash filter leaked non-matching Sandbox"
        );
        assert!(!wt_ids.contains(sb_isolated.id.0.as_str()));

        // 6. Full-value `repo_id` filter matches via `repo_id_matches` and excludes non-matching.
        let repo_list = provider
            .list_sandboxes(&SandboxFilter {
                kind: None,
                worktree_hash: None,
                repo_id: Some(repo_id.clone()),
                include_ephemeral: false,
            })
            .await
            .expect("[list_sandboxes] repo_id filter list failed");
        for sb in &repo_list {
            assert_eq!(sb.kind, SandboxKind::Sandbox);
            assert!(
                sb.repo_id
                    .as_deref()
                    .is_some_and(|r| repo_id_matches(r, &repo_id)),
                "[list_sandboxes] returned repo_id `{:?}` does not match filter `{repo_id}`",
                sb.repo_id
            );
        }
        let repo_ids: BTreeSet<&str> = repo_list.iter().map(|s| s.id.0.as_str()).collect();
        assert!(
            repo_ids.contains(sb_primary.id.0.as_str()),
            "[list_sandboxes] repo_id filter missing primary Sandbox"
        );
        assert!(
            !repo_ids.contains(sb_other.id.0.as_str()),
            "[list_sandboxes] repo_id filter leaked non-matching Sandbox"
        );
        assert!(!repo_ids.contains(sb_isolated.id.0.as_str()));

        // -------------------------------------------------------------------
        // [saved_snapshots]
        // -------------------------------------------------------------------
        // Start primary Sandbox before capturing Saved Snapshots so providers requiring a
        // running Sandbox for capture (e.g. Modal/E2B/Boat/Daytona/InstaVM) succeed uniformly.
        provider
            .start_sandbox(&sb_primary.id)
            .await
            .expect("[saved_snapshots] start_sandbox on primary Sandbox failed");

        // Universal safe name must pass validate_saved_snapshot_name.
        provider
            .validate_saved_snapshot_name(&saved_name)
            .expect("[saved_snapshots] universal safe name must pass validate_saved_snapshot_name");

        // Fixture-supplied invalid names must be rejected by BOTH validate_saved_snapshot_name
        // and capture_snapshot(Saved).
        for &bad_name in fixture.invalid_saved_snapshot_names() {
            assert!(
                provider.validate_saved_snapshot_name(bad_name).is_err(),
                "[saved_snapshots] validate_saved_snapshot_name must reject `{bad_name}`"
            );
            let bad_meta = SnapshotMeta {
                kind: SnapshotKind::Saved,
                name: Some(bad_name.to_string()),
                env_hash: env_hash.clone(),
                repo: Some(repo_id.clone()),
                lock_hash: Some(lock_hash.clone()),
                arch: caps.arch,
                source_sandbox: Some(sb_primary.id.0.clone()),
            };
            match provider.capture_snapshot(&sb_primary.id, &bad_meta).await {
                Err(_) => {}
                Ok(leaked) => {
                    tracked
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .track_snapshot(&leaked.id);
                    panic!(
                        "[saved_snapshots] capture_snapshot(Saved) must reject invalid name `{bad_name}`"
                    );
                }
            }
        }

        // Capture initial Saved Snapshot.
        let meta_v1 = SnapshotMeta {
            kind: SnapshotKind::Saved,
            name: Some(saved_name.clone()),
            env_hash: env_hash.clone(),
            repo: Some(repo_id.clone()),
            lock_hash: Some(lock_hash.clone()),
            arch: caps.arch,
            source_sandbox: Some(sb_primary.id.0.clone()),
        };
        let snap_v1 = provider
            .capture_snapshot(&sb_primary.id, &meta_v1)
            .await
            .expect("[saved_snapshots] initial capture_snapshot(Saved) failed");
        tracked.lock().unwrap().track_snapshot(&snap_v1.id);

        // Overwrite the Saved Snapshot with updated env_hash and lock_hash.
        let meta_v2 = SnapshotMeta {
            kind: SnapshotKind::Saved,
            name: Some(saved_name.clone()),
            env_hash: alt_env_hash.clone(),
            repo: Some(repo_id.clone()),
            lock_hash: Some(alt_lock_hash.clone()),
            arch: caps.arch,
            source_sandbox: Some(sb_primary.id.0.clone()),
        };
        let snap_v2 = provider
            .capture_snapshot(&sb_primary.id, &meta_v2)
            .await
            .expect("[saved_snapshots] overwrite capture_snapshot(Saved) failed");
        tracked.lock().unwrap().track_snapshot(&snap_v2.id);

        // Exactly one Saved Snapshot entry for `saved_name` must exist, reflecting updated hashes.
        let saved_entries: Vec<_> = provider
            .list_snapshots(&SnapshotFilter {
                kind: Some(SnapshotKind::Saved),
                ..Default::default()
            })
            .await
            .expect("[saved_snapshots] list_snapshots(Saved) failed")
            .into_iter()
            .filter(|s| s.name.as_deref() == Some(saved_name.as_str()))
            .collect();
        assert_eq!(
            saved_entries.len(),
            1,
            "[saved_snapshots] overwriting Saved Snapshot `{saved_name}` must leave exactly 1 entry, got {saved_entries:?}"
        );
        let saved_info = &saved_entries[0];
        assert_eq!(saved_info.kind, SnapshotKind::Saved);
        assert!(
            hash_prefix_matches(&saved_info.env_hash, &alt_env_hash),
            "[saved_snapshots] overwritten Saved Snapshot env_hash `{}` does not match updated `{alt_env_hash}`",
            saved_info.env_hash
        );
        assert!(
            saved_info
                .lock_hash
                .as_deref()
                .is_some_and(|l| hash_prefix_matches(l, &alt_lock_hash)),
            "[saved_snapshots] overwritten Saved Snapshot lock_hash `{:?}` does not match updated `{alt_lock_hash}`",
            saved_info.lock_hash
        );

        let saved_ref = SnapshotRef {
            id: saved_info.id.clone(),
            tag: saved_info.tag.clone(),
            env_hash: saved_info.env_hash.clone(),
            arch: saved_info.arch.unwrap_or(caps.arch),
        };

        // Rollback contract branches cleanly on `supports_shared_snapshots()`.
        if provider.supports_shared_snapshots() {
            // 1. Shared rollback replacing an existing persistent Sandbox (`Some(&sb_primary.id)`).
            let rb_replace_req = fixture.create_sandbox_req(
                SandboxKind::Sandbox,
                saved_ref.clone(),
                &worktree_hash,
                &repo_id,
                &alt_lock_hash,
            );
            let rolled_replace = provider
                .rollback_sandbox(Some(&sb_primary.id), saved_info, &rb_replace_req)
                .await
                .expect("[saved_snapshots] shared rollback_sandbox(Some) failed");
            tracked.lock().unwrap().track_sandbox(&rolled_replace.id);
            assert_eq!(rolled_replace.kind, SandboxKind::Sandbox);

            let after_replace = provider
                .list_sandboxes(&SandboxFilter {
                    kind: None,
                    worktree_hash: Some(worktree_hash.clone()),
                    repo_id: None,
                    include_ephemeral: false,
                })
                .await
                .expect("[saved_snapshots] list_sandboxes after rollback(Some) failed");
            let replace_ids: BTreeSet<&str> =
                after_replace.iter().map(|s| s.id.0.as_str()).collect();
            assert!(
                replace_ids.contains(rolled_replace.id.0.as_str()),
                "[saved_snapshots] rollback(Some) Sandbox `{}` missing from list_sandboxes",
                rolled_replace.id.0
            );
            if rolled_replace.id != sb_primary.id {
                assert!(
                    !replace_ids.contains(sb_primary.id.0.as_str()),
                    "[saved_snapshots] rollback(Some) left superseded Sandbox `{}` behind",
                    sb_primary.id.0
                );
            }

            // 2. Shared rollback with `None` creating a fresh Sandbox for a new Worktree.
            let rb_fresh_req = fixture.create_sandbox_req(
                SandboxKind::Sandbox,
                saved_ref,
                &rollback_none_worktree_hash,
                &repo_id,
                &alt_lock_hash,
            );
            let rolled_fresh = provider
                .rollback_sandbox(None, saved_info, &rb_fresh_req)
                .await
                .expect("[saved_snapshots] shared rollback_sandbox(None) failed");
            tracked.lock().unwrap().track_sandbox(&rolled_fresh.id);
            assert_eq!(rolled_fresh.kind, SandboxKind::Sandbox);

            let after_fresh = provider
                .list_sandboxes(&SandboxFilter {
                    kind: None,
                    worktree_hash: Some(rollback_none_worktree_hash.clone()),
                    repo_id: None,
                    include_ephemeral: false,
                })
                .await
                .expect("[saved_snapshots] list_sandboxes after rollback(None) failed");
            assert!(
                after_fresh.iter().any(|s| s.id == rolled_fresh.id),
                "[saved_snapshots] rollback(None) Sandbox `{}` missing from list_sandboxes",
                rolled_fresh.id.0
            );
        } else {
            // Per-Sandbox in-place rollback (SpritesProvider): preserves SandboxId on owner and
            // rejects cross-Sandbox or `None` targets with `ProviderError::Unsupported`.
            let rb_req = fixture.create_sandbox_req(
                SandboxKind::Sandbox,
                saved_ref,
                &worktree_hash,
                &repo_id,
                &alt_lock_hash,
            );
            let rolled = provider
                .rollback_sandbox(Some(&sb_primary.id), saved_info, &rb_req)
                .await
                .expect("[saved_snapshots] in-place rollback_sandbox(Some(owner)) failed");
            assert_eq!(
                rolled.id, sb_primary.id,
                "[saved_snapshots] in-place rollback must preserve owning SandboxId"
            );

            let cross_err = provider
                .rollback_sandbox(Some(&sb_other.id), saved_info, &rb_req)
                .await
                .expect_err(
                    "[saved_snapshots] cross-Sandbox rollback must fail on non-shared Provider",
                );
            assert!(
                matches!(cross_err, ProviderError::Unsupported { .. }),
                "[saved_snapshots] expected ProviderError::Unsupported for cross-Sandbox rollback, got {cross_err:?}"
            );

            let none_err = provider
                .rollback_sandbox(None, saved_info, &rb_req)
                .await
                .expect_err("[saved_snapshots] rollback(None) must fail on non-shared Provider");
            assert!(
                matches!(none_err, ProviderError::Unsupported { .. }),
                "[saved_snapshots] expected ProviderError::Unsupported for rollback(None), got {none_err:?}"
            );
        }
    };

    let outcome = AssertUnwindSafe(body).catch_unwind().await;

    // Unconditional reverse-order cleanup: sweep any remaining Sandboxes created for this run's
    // repos (e.g. if rollback_sandbox failed mid-start), then delete tracked Sandboxes, Snapshots,
    // and fixture resources without letting a cleanup panic mask the original assertion panic.
    let (mut sandboxes, snapshots) = {
        let guard = tracked.lock().unwrap_or_else(|e| e.into_inner());
        (guard.sandboxes.clone(), guard.snapshots.clone())
    };
    let mut seen_sandboxes: BTreeSet<String> = sandboxes.iter().map(|s| s.0.clone()).collect();
    for sweep_repo in [&repo_id, &other_repo_id] {
        let listed = AssertUnwindSafe(provider.list_sandboxes(&SandboxFilter {
            kind: None,
            worktree_hash: None,
            repo_id: Some(sweep_repo.clone()),
            include_ephemeral: true,
        }))
        .catch_unwind()
        .await;
        if let Ok(Ok(found)) = listed {
            for sb in found {
                if seen_sandboxes.insert(sb.id.0.clone()) {
                    sandboxes.push(sb.id);
                }
            }
        }
    }
    for id in sandboxes.into_iter().rev() {
        let _ = AssertUnwindSafe(provider.delete_sandbox(&id))
            .catch_unwind()
            .await;
    }
    for id in snapshots.into_iter().rev() {
        let _ = AssertUnwindSafe(provider.delete_snapshot(&id))
            .catch_unwind()
            .await;
    }
    let _ = AssertUnwindSafe(fixture.cleanup()).catch_unwind().await;

    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}
