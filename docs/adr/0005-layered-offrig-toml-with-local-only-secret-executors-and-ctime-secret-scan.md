---
status: accepted
---

# Layered offrig.toml with local-only secret executors and ctime secret scan

Repository configuration (`offrig.toml`, plus optional gitignored `offrig.local.toml`) layers over user-global configuration (`~/.config/offrig/config.toml`) via strict schema validation and explicit overrides. Checked-in `offrig.toml` files may declare required secret *names* (such as `secrets = ["NPM_TOKEN"]`), but secret *resolvers* (`env`, `file`, and `cmd`, e.g. `op read` or `gh auth token`) and `allow_host_docker = true` are honored strictly from user-local configuration (`~/.config/offrig/config.toml` or `offrig.local.toml`). Likewise, `sync.include` paths are strictly jailed to the **Worktree** root.

Secrets and ephemeral git credentials (fetched over `yamux` via `offrigd git-credential` for allowlisted hosts only) are injected into command memory/environment per **Run** and never persisted in container or image metadata. Before capturing any **Deps Snapshot** or **Saved Snapshot**, `offrigd` runs a `ctime`-incremental scan over files modified since **Sandbox** start (full scan on first capture or after a new secret is introduced, skipping bulk package caches) for raw and base64 forms of every injected secret and minted git token, aborting the snapshot on any hit and reporting only `{file, secret_name}` (with an explicit `--allow-secrets` override on manual `offrig snap save`).

## Considered Options

- **Local-only secret resolvers + `ctime` pre-snapshot scan (chosen):** Prevents cloning an untrusted repository whose `offrig.toml` runs arbitrary local shell commands (`cmd`) or mounts the host Docker socket, while still supporting 1Password (`op`), Keychain (`security`), Vault, and `gh` without heavyweight vendor SDKs. Reuses `cloudpid`'s battle-tested `ctime`-incremental secret scan design inside `offrigd` so snapshots never silently capture credentials.
- **Allow `cmd`/`file` resolvers in repo `offrig.toml` behind `offrig trust`:** Slightly less duplication when sharing team configs, but turns every `offrig.toml` diff in a PR into local code execution on the developer's laptop.
- **Native Rust Keychain / 1Password SDK integrations in v1:** Eliminates subprocess calls, but pulls in heavy platform-specific/unproven SDK dependencies; deferred as optional post-v1 resolvers.

## Consequences

- Every repository gets zero-config onboarding (`mise.toml`/`.tool-versions` and lockfile auto-detection) without requiring an `offrig.toml`, while explicit overrides stay auditable and safe by default.
- Users who want `docker = "host"` on `local` or `ssh` must explicitly opt in on the **Rig** in `~/.config/offrig/config.toml`.
