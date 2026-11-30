---
status: accepted
---

# Layer-0 Base Snapshot composition and SnapshotPrep Deps builder

Layer-0 **Base Snapshots** always own `mise` toolchain installation (`mise trust && mise install --yes`) alongside system `packages` and `setup` hooks so lockfile churn never reinstalls runtimes. Repositories using the default curated Ubuntu base compose customizations as a thin derived Dockerfile `FROM` the cached curated image; repositories specifying a custom `env.image` or `env.dockerfile` (mutually exclusive; custom `dockerfile` builds with the **Worktree** root as context honoring `.dockerignore`) receive a thin wrapper layer that creates `/usr/local/lib/offrig` (`0755 root:root`), `/workspace`, `/var/lib/offrig`, and `/var/cache/offrig/*`, sets `OFFRIG_IN_SANDBOX=1` and cache env vars, and preserves the custom image's declared `USER` instead of assuming `ubuntu` exists ([ADR-0008](0008-non-root-sandbox-user-and-prestart-worker-injection.md)).

Layer-1 **Deps Snapshots** build automatically on a repository's first **Run** when `[deps]` is configured or auto-detected. Rather than guessing which workspace manifests each package manager needs, the temporary builder syncs the normal **Worktree** through `SyncEngine`, executes `[deps].command`, and then invokes a `0x01` `SnapshotPrep` RPC on `offrigd` that strips all synced source paths and `sync-state.bin` (preserving **Remote-only paths** and `/var/cache/offrig/*`) before committing the **Deps Snapshot**.

## Considered Options

- **Layer-0 `mise` + custom `USER` preservation + full-Worktree builder sync with `SnapshotPrep` strip (chosen):** Matches `GLOSSARY.md` (**Base Snapshot** owns `mise` toolchains), avoids rebuilding the curated Ubuntu base on repo tweaks, supports arbitrary non-Ubuntu custom images (`node:22-bookworm`, `rust:1.85`), and handles complex monorepos (`pnpm-workspace.yaml`, Cargo/uv workspaces, postinstall scripts) without brittle per-ecosystem manifest allowlists while keeping source files out of committed **Deps Snapshots**.
- **Sync only lockfiles + heuristic manifest allowlist into Layer-1 builder:** Avoids syncing source files to the builder, but breaks monorepos with custom workspace configs, patches, or local scripts referenced during install.
- **Force `USER ubuntu` on custom `image`/`dockerfile`:** Uniform permissions, but breaks images without an `ubuntu` user or with UID/home-directory assumptions baked into their base layers.

## Consequences

- `offrig-protocol` gains a `0x01` `SnapshotPrep` Control RPC and a zero-dependency `RemoteOnlyRules` glob matcher (with `!` negation) propagated from client to **Worker**, keeping sync deletion protection and builder cleanup consistent across client and **Worker** without adding heavy dependencies to `offrigd` ([ADR-0001](0001-rust-workspace-for-cli-and-static-worker.md)).
- New **Worktrees** whose `lock_hash` misses exact match fork from the repository's most recent **Deps Snapshot** for `(arch, env_hash, repo)` and run `[deps].command` incrementally in Layer 2; existing **Sandboxes** warn on lockfile drift without wiping unless `deps.auto_update = true`.
