---
status: accepted
---

# Non-root Sandbox runtime user and pre-start Worker injection

Curated **Base Snapshots** run **Sandbox** workloads as non-root `ubuntu` (UID 1000) owning `/workspace`, `/var/lib/offrig`, and `/var/cache/offrig/*` with passwordless `sudo`, while `/usr/local/lib/offrig/offrigd` remains `root:root` (`0755`). On `DockerProvider` (`local` and `ssh`), `offrig` injects static `offrigd` into `/usr/local/lib/offrig/offrigd` via Docker's archive API into the created/stopped **Sandbox** before `start_sandbox` so PID 1 runs `offrigd supervisor` without baking `offrigd` into **Base Snapshot** images; subsequent upgrades atomically replace `/usr/local/lib/offrig/offrigd` via same-directory `rename(2)` (`offrigd --replace`) so running PID 1 never hits `ETXTBSY`.

## Considered Options

- **Non-root `ubuntu` (UID 1000) + pre-start injection & atomic rename (chosen):** Prevents root-specific breakages in coding agents (such as Claude Code `--dangerously-skip-permissions`), Chromium/Playwright sandboxing, and `npm`/`pnpm` lifecycle scripts while still permitting interactive `sudo` when needed. Injecting `offrigd` before `start_sandbox` reconciles PID-1 `offrigd supervisor` ([ADR-0006](0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md)) with keeping `offrigd` out of **Base Snapshot** content hashes ([ADR-0002](0002-universal-in-sandbox-worker-over-multiplexed-stream.md)).
- **Run Sandboxes as `root` (UID 0):** Simpler container permissions, but breaks tools that refuse or alter behavior under UID 0 and weakens separation between synced **Worktree** files and the injected **Worker** binary.
- **Neutral `sleep` PID 1 + lazy `offrigd` injection only in `open_worker_stream`:** Avoids pre-start upload, but forces either a container recreate or awkward out-of-band PID-1 signaling when M5 adds autonomous idle self-stop and cgroup memory guarding.

## Consequences

- `DockerProvider` runs `offrigd worker` execs as the container's default `ubuntu` user so synced files in `/workspace` and spawned **Run** commands share UID 1000 ownership, using root only for atomic replacement of `/usr/local/lib/offrig/offrigd`.
- Upgrading `offrig` on the laptop never invalidates **Base Snapshots** or **Deps Snapshots** and never requires restarting an active **Sandbox** to run a newer `offrigd worker`.
