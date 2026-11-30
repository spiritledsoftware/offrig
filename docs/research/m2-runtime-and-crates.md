# Research: M2 Runtime, Docker Commit/Update Semantics, `mise`, and `toml`

Primary-source findings gathered on 2026-11-30 to ground M2 (`SPI-1471`) implementation details for layered `offrig.toml`, Layer-0/1/Saved **Snapshots**, `DockerProvider` commit/resize, and `mise` installation.

## 1. `toml` Crate Version, MSRV, and Span Diagnostics

- **Source:** crates.io API (`https://crates.io/api/v1/crates/toml`) and `docs.rs/toml/latest`.
- **Verified facts:**
  - Latest stable release is `toml = "1.2.3+spec-1.1.0"` with MSRV **`1.85`** (compatible with the workspace's `rust-version = "1.88"`).
  - `toml::de::Error::span(&self) -> Option<Range<usize>>` exposes exact byte offsets into the TOML source text, including for `#[serde(deny_unknown_fields)]` errors.
  - `toml::Spanned<T>` captures the byte range (`span()`) of parsed fields during Serde deserialization, enabling pinpoint `file:line:col` diagnostics for ADR-0005 trust-boundary sentinel fields (`secrets`, `rigs`, `git`, `allow_host_docker`).
- **Decision impact:** Pin `toml = "1"` strictly in `crates/offrig/Cargo.toml` and forbid `toml` in `crates/offrigd` and `crates/offrig-protocol` via the CI dependency firewall ([ADR-0001](../adr/0001-rust-workspace-for-cli-and-static-worker.md)).

## 2. `mise` CLI Trust, Install, and Shims (`mise 2026.11.x`)

- **Source:** Local `mise 2026.11.14` (`mise trust --help`, `mise install --help`, `mise reshim --help`), matching pinned `MISE_VERSION=v2026.11.15` in `crates/offrig/assets/base.ubuntu2404.Dockerfile`.
- **Verified facts:**
  - `mise trust --all` walks subdirectories respecting `.gitignore` and **explicitly skips hidden directories**—meaning `mise trust --all` can skip `.config/mise.toml`.
  - Passing explicit file paths to `mise trust <file>` trusts each target file directly regardless of hidden parent directories.
  - `-y` / `--yes` is a global flag supported by `mise install --yes` for non-interactive installs.
  - `mise reshim` rebuilds shims in `$MISE_DATA_DIR/shims` (`/var/cache/offrig/mise/shims`).
  - **Runtime trust in `/workspace` (empirically verified on `mise 2026.11.14`):** invoking `mise` inside a fresh directory containing a `mise.toml` with `[env]` fails with exit `1` (`Config files in ... are not trusted`) unless `MISE_TRUSTED_CONFIG_PATHS` includes that directory; setting `MISE_TRUSTED_CONFIG_PATHS=/workspace` passes with exit `0` and loads `[env]`/`[tools]` cleanly.
- **Decision impact:** In Layer-0 **Base Snapshot** builds, invoke `mise trust` with the explicit path of every copied `mise` config file (instead of `mise trust --all`), then run `mise install --yes && mise reshim`, and set `ENV MISE_TRUSTED_CONFIG_PATHS=/workspace` in both the curated base image and custom-image wrapper layer.

## 3. Docker BuildKit `.dockerignore` Rules

- **Source:** Official Docker BuildKit documentation (`docs.docker.com`).
- **Verified facts:**
  - BuildKit checks `<dockerfile>.dockerignore` first, falling back to `.dockerignore` at the build context root.
  - Patterns are evaluated relative to the build context root (unlike `.gitignore`'s unanchored directory semantics), supporting `*`, `?`, `**`, and last-match-wins `!` negation—including re-including paths underneath `*` (e.g., `*` followed by `!src/`).
- **Decision impact:** Custom `env.dockerfile` context packing and `COPY`/`ADD` input hashing use a root-anchored `.dockerignore` matcher checking `<dockerfile>.dockerignore` first, then `.dockerignore`.

## 4. Docker Engine `POST /commit` Config & Label Merge Behavior

- **Source:** `moby/moby` `daemon/commit.go` (`CreateImageFromContainer` and `merge`, lines 26–176).
- **Verified facts:**
  - `CreateImageFromContainer` builds `newConfig` from `c.Config` + `c.Changes`, then unconditionally runs `merge(newConfig, container.Config)`.
  - `merge` copies every key in `container.Config.Labels` that is **absent** from `newConfig.Labels` into the committed image. Simply omitting container-only labels (`dev.offrig.worktree`, `dev.offrig.worktree_path`) from `ContainerConfig.Labels` does **not** strip them—they leak back onto the committed image.
  - `merge` also copies `container.Config.Cmd` (which for `offrig` containers is `["/usr/local/lib/offrig/offrigd", "supervisor"]`) if both `newConfig.Entrypoint` and `newConfig.Cmd` are empty.
- **Decision impact:**
  - Do not set `dev.offrig.worktree` / `dev.offrig.worktree_path` on `SandboxKind::Builder` containers.
  - On `DockerProvider::capture_snapshot`, explicitly overwrite `dev.offrig.worktree = ""` and `dev.offrig.worktree_path = ""` in `ContainerConfig.Labels` (treating empty values as absent when reading Snapshot labels), and ensure `Cmd` is non-empty (parent image's `Cmd`, or `["/bin/sh"]` if parent image had neither `Cmd` nor `Entrypoint`).

## 5. Docker Engine `POST /containers/{id}/update` Memory & Swap Invariants

- **Source:** `moby/moby` `daemon/update.go` and `daemon/container/container_unix.go` (`UpdateContainer`, lines 244–318), plus live `docker info` on OrbStack (Docker `29.8.2`, `SwapLimit=true`).
- **Verified facts:**
  - `UpdateContainer` rejects `Memory` updates when `resources.Memory > cResources.MemorySwap && resources.MemorySwap == 0` with `"Memory limit should be smaller than already set memoryswap limit, update the memoryswap at the same time"`.
  - `UpdateContainer` forbids mixing `NanoCPUs` with `CPUPeriod` or `CPUQuota` on the same container.
- **Decision impact:** `DockerProvider` caches `SystemInfo.swap_limit` during `probe()`, maps `cpu` strictly to `NanoCPUs`, and on both `create_sandbox` and `resize_sandbox` sets `memory = mem_bytes` alongside `memory_swap = Some(mem_bytes.saturating_mul(2))` whenever `swap_limit == true` (and `None` when `swap_limit == false`), allowing live scale-up and scale-down in one `update_container` call.
