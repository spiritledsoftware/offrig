---
status: accepted
---

# Cgroup-aware memory guard and idle self-stop inside offrigd

Inside every **Sandbox**, `offrigd` runs a built-in cgroup v2 memory guard and an idle self-stop supervisor. The memory guard polls `/sys/fs/cgroup/memory.current` against `memory.max` (falling back to `/proc/meminfo` when unthrottled), terminates the highest-RSS descendant process outside `offrigd` (avoiding `dockerd` until last) at configurable soft/hard thresholds (default 90% `SIGTERM`, 95% `SIGKILL`), and attaches structured OOM diagnostics (`pid`, `comm`, `rss_bytes`, `limit_bytes`) directly to both stderr and `--json` telemetry alongside cgroup `memory.peak` and `cpu.stat`.

When no **Run**, interactive `offrig shell`, or active port forward (bounded by **Hold cap**) holds the **Sandbox** for `idle_timeout`, `offrigd` exits cleanly so `local` and `ssh` containers stop automatically while preserving their Layer-2 disk—even if the developer's laptop sleeps or loses connectivity. On `daytona`, this complements Daytona's native `autoStopInterval` and `autoArchiveInterval`.

## Considered Options

- **In-`offrigd` cgroup v2 memory guard + self-stop timer (chosen):** Stock `earlyoom` reads host `/proc/meminfo` rather than container cgroup ceilings, so on a 32 GiB `ssh` host running multiple 6 GiB **Sandboxes** it fails to protect individual **Sandboxes** from freezing before the whole VM runs out of memory. Moving both the memory guard and idle stop into `offrigd` enforces per-**Sandbox** limits accurately, works inside custom user `Dockerfile`s without requiring extra apt packages or fragile `BASH_ENV` hooks, and removes any need for a host-level idle-reaper daemon on `ssh` machines.
- **External `earlyoom` + host cron/daemon on `ssh`:** Mirrors `cloudpid`'s single-VM container setup, but fails on multi-container shared Linux hosts and requires installing and maintaining host-side services on every `ssh` **Rig**.

## Consequences

- `offrigd` requires zero external monitoring packages in base or custom images and reports OOM kills cleanly even for non-bash commands or `exec` chains.
- `local` and `ssh` **Sandboxes** stop reliably when idle without relying on the laptop's **Local daemon** staying connected, and wake in milliseconds via `docker start` on the next **Run**.
