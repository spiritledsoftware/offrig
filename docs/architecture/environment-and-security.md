# Environment Configuration, Security, and Memory Guard

This document specifies `offrig`'s configuration layering, curated base image and off-repo caches, secret trust boundary, ephemeral git credentials, pre-snapshot secret scanning, and cgroup v2 memory guard. See [`ADR-0005`](../adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md) and [`ADR-0006`](../adr/0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md).

## Configuration Layering

Configuration resolves strictly across three layers (later layers override earlier ones explicitly; unknown keys fail fast with file and line diagnostics):

1. **User-global config:** `~/.config/offrig/config.toml` — defines **Rigs**, `default_rig`, user-wide `[defaults]` for **Environments**, secret resolvers (`[secrets.<NAME>]`), and `allow_host_docker` per **Rig**.
2. **Repository config (checked in):** `<repo>/offrig.toml` — defines the repo's **Environment**, `[deps]`, `[sync]`, `[resources]`, `docker` mode, `ports`, allowed env var names, and *required secret names* (never secret resolver commands or paths).
3. **Local repo override (gitignored):** `<repo>/offrig.local.toml` — personal overrides for that repository (custom default **Rig**, extra sizing, local secret resolver bindings).

### Override Rules

- **Scalars** (`image`, `dockerfile`, `cpu`, `memory`, `idle_minutes`, `docker`, `rig`): explicit override replaces whole.
- **Lists** (`remote_only`, `packages`, `ports`, `sync.include`): append over global defaults with last-match-wins `!` negation (`!dist`) to opt out of a global rule.
- **Maps** (`run.env`): merged key by key (`KEY = true` passes through from the laptop env if set, `KEY = "literal"` injects a static non-secret value, and `KEY = false` drops an inherited entry from an earlier layer).
- **User-global `[defaults]`:** `~/.config/offrig/config.toml` mirrors the repository sections under `[defaults.env]`, `[defaults.deps]`, `[defaults.sync]`, `[defaults.resources]`, and `[defaults.run]`.

### Example Configuration

```toml
# ~/.config/offrig/config.toml (user-local, trusted)
default_rig = "daytona"

[rigs.local]
provider = "local"
allow_host_docker = true

[rigs.homelab]
provider = "ssh"
host = "devbox"                 # uses ~/.ssh/config
socket = "/var/run/docker.sock" # or Podman socket
idle_minutes = 15

[rigs.daytona]
provider = "daytona"
api_key = { env = "DAYTONA_API_KEY" }
auto_stop_minutes = 15
auto_archive_days = 7

[secrets.NPM_TOKEN]
cmd = ["op", "read", "op://Dev/npm/token"]

[secrets.OPENAI_API_KEY]
env = "OPENAI_API_KEY"

[git]
credential_hosts = ["github.com"]
```

```toml
# <repo>/offrig.toml (checked into git, untrusted by default for local execution)
[env]
# Optional: omit to use offrig's curated Ubuntu + mise base image
# image = "ubuntu:24.04"
# dockerfile = ".offrig/Dockerfile"
packages = ["libpq-dev", "chromium"]
setup = "playwright install-deps chromium"

[deps]
# Optional: auto-detected from lockfiles when omitted; set `enabled = false` to opt out
# enabled = true
# auto_update = false
lockfiles = ["pnpm-lock.yaml"]
command = "CI=1 pnpm install --frozen-lockfile"

[sync]
remote_only = ["**/.playwright-cache"]
include = [".env.test"]
git = "auto" # "auto" | "full" | "off"
git_max_bytes = 104857600
conflict = "fail" # "fail" | "overwrite" | "keep-local"

[resources]
cpu = 4
memory_mib = 8192
disk_mib = 20480

[run]
docker = "off" # "off" | "dind" | "host"
secrets = ["NPM_TOKEN"] # references name only; resolved from user-local config
ports = [3000]

[run.env]
RUST_LOG = true # passthrough from laptop env if set
CI = "1"        # static non-secret literal; use `false` to drop an inherited key
```

## Curated Base Image and Off-Repo Cache Stores

When a repo specifies no custom `image` or `dockerfile`, **Base Snapshots** start from `offrig`'s digest-pinned Ubuntu glibc image (never Alpine, avoiding musl/glibc incompatibilities for native Node, Python, Rust, and Playwright binaries):

- **Runtime user and permissions:** Runs as non-root `ubuntu` (UID 1000) owning `/workspace`, `/var/lib/offrig`, and `/var/cache/offrig/*`, with passwordless `sudo` for interactive debugging and setup hooks, while `/usr/local/lib/offrig/offrigd` stays `root:root` (`0755`) ([ADR-0008](../adr/0008-non-root-sandbox-user-and-prestart-worker-injection.md)).
- **Preinstalled system layer:** `build-essential`, `pkg-config`, `libssl-dev`, `zlib1g-dev`, `libffi-dev`, `curl`, `git`, `ripgrep`, `fd-find`, `jq`, `ca-certificates`, `locales` (`en_US.UTF-8`), `procps`, `iproute2`, `openssh-client`, `sudo`, `xz-utils`, and version-pinned `mise` with shims on `PATH` (`/var/cache/offrig/mise/shims`).
- **Off-repo cache layout inside the Sandbox rootfs (`/var/cache/offrig/`):**
  - `PNPM_HOME` + global `~/.config/pnpm/config.yaml` (`storeDir: /var/cache/offrig/pnpm-store`, `confirmModulesPurge: false`). Because `/workspace` is native Linux filesystem rather than FUSE, standard project virtual stores hard-link directly from `/var/cache/offrig/pnpm-store` at native disk speed with zero `EXDEV` and without `cloudpid`'s TypeScript global-virtual-store resolution quirk.
  - `CARGO_HOME=/var/cache/offrig/cargo`
  - `UV_CACHE_DIR=/var/cache/offrig/uv`
  - `TURBO_CACHE_DIR=/var/cache/offrig/turbo`
  - `MISE_DATA_DIR=/var/cache/offrig/mise` and `MISE_CACHE_DIR=/var/cache/offrig/mise-cache`
- Because `/var/cache/offrig` lives inside the Layer-1 **Deps Snapshot** rootfs, every **Worktree** **Sandbox** inherits warm stores immediately without syncing caches across the network.

### Zero-Config Auto-Detection

Without an `offrig.toml`, `offrig` inspects the **Worktree** and constructs an **Environment** automatically:
- **Toolchains:** `mise.toml`, `.mise.toml`, `.config/mise.toml`, or `.tool-versions` → runs `mise trust && mise install --yes` strictly in Layer 0 (**Base Snapshot**).
- **Dependencies:**
  - `pnpm-lock.yaml` → `CI=1 pnpm install --frozen-lockfile`
  - `package-lock.json` → `npm ci`
  - `bun.lock` / `bun.lockb` → `bun install --frozen-lockfile`
  - `uv.lock` → `uv sync --frozen`
  - `Cargo.lock` → `cargo fetch --locked`
  - `go.sum` → `go mod download`
- **Target architecture:** Every **Base Snapshot** and **Deps Snapshot** hash includes the **Rig**'s target architecture (`x86_64` or `aarch64`), so macOS Apple Silicon `local` (`arm64`) and cloud `daytona`/`ssh` (`amd64` or `arm64`) snapshots never collide.

## Security Model and Secrets

### Local Trust Boundary

- `offrig` **never** dumps the laptop's full `env` into a **Sandbox**. Only explicitly allowlisted variable names (`run.env`, CLI `-e`) and declared secrets (`run.secrets`, CLI `--secret`) cross the wire.
- **Checked-in `offrig.toml` cannot execute local commands or hijack host routing:** `[secrets.<NAME>]` resolver definitions (`env`, `file`, `cmd`), `[git].credential_hosts`, `[shim]` routing policy, and `allow_host_docker = true` are read strictly from `~/.config/offrig/config.toml` and gitignored `offrig.local.toml` ([ADR-0005](../adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md), [ADR-0015](../adr/0015-load-aware-shim-spillover-and-libexec-sidecar-packaging.md)).
- Missing secret definitions fail before the **Run** starts with a clear message naming the missing secret and where to define it.

### Ephemeral Git Credentials

- Inside every **Sandbox**, `offrigd` configures git's `credential.helper` to invoke `offrigd git-credential` (never writing tokens to `~/.gitconfig` or `~/.netrc`).
- On credential lookup, `offrigd` sends a `GitCredentialRequest(host, path)` over `yamux` stream `0x04` to the laptop.
- The **Local daemon** (or CLI) answers **only** for hosts listed in user-local `git.credential_hosts`, invoking the user's local git credential helper (such as `gh auth git-credential`), returns the short-lived token in memory, and registers the token's scan pattern in the active **Sandbox**'s secret-scan registry.
- Opt-in SSH agent forwarding (`-A`) is disabled by default and requires explicit flag or user-local opt-in.

### Pre-Snapshot Secret Scanning (`ctime`-Incremental)

Porting `cloudpid`'s battle-tested design into pure Rust inside `offrigd`:
- On **Sandbox** start, `offrigd` creates `/run/offrig/started` and waits 20 ms to clear coarse kernel timestamp ticks.
- Before any **Deps Snapshot** or **Saved Snapshot** is captured, `offrigd` scans regular files on disk:
  - **First snapshot of a Sandbox, or after any new secret was introduced:** full disk scan.
  - **Subsequent snapshots:** `ctime`-incremental scan (only files with `ctime > /run/offrig/started`), catching writes, `chmod`, and renames even if `mtime` was backdated.
  - **Skipped paths:** `/proc`, `/sys`, `/dev`, `/run`, and bulk package download stores (`/var/cache/offrig/pnpm-store`, `.pnpm`, `.bun`, `/var/cache/offrig/cargo/registry/cache`).
  - **Patterns:** raw UTF-8 and base64 forms of every injected secret and minted git token with length >= 8 bytes (for multi-line keys, the longest line; for very long values, a 256-byte middle window).
- On any match, snapshot capture aborts and reports **only** `{ path, secret_name }` (never values or excerpts). Manual `offrig snap save --allow-secrets` provides an explicit escape hatch for the owner.

## Cgroup v2 Memory Guard and Telemetry

Inside every **Sandbox**, `offrigd` runs an asynchronous memory guard ([ADR-0006](../adr/0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md)):

- Polls `/sys/fs/cgroup/memory.current` vs. `/sys/fs/cgroup/memory.max` every 250 ms (falling back to `/proc/meminfo` when `memory.max` is `max`).
- **Soft limit** (default 90% of limit or <512 MiB remaining): sends `SIGTERM` to the highest-RSS descendant process outside `offrigd` (sparing `dockerd` unless no other candidate exists).
- **Hard limit** (default 95% or <256 MiB remaining): sends `SIGKILL`.
- **Actionable diagnostics:** Every intervention records `{ pid, comm, rss_bytes, limit_bytes, signal, timestamp }` and attaches it to the active **Run**:
  - In terminal mode: prints a concise stderr note naming the killed process, its RSS, the **Sandbox** limit, and suggesting reducing tool concurrency (`--maxWorkers`, `--concurrency`, `-j`) or running `offrig sandbox resize`.
  - In `--json` / `--report-file` mode: emits structured telemetry including `exit_code`, `duration_ms`, `rig`, `sandbox`, `sync` stats, `writeback` stats, `telemetry.peak_memory_bytes`, `telemetry.cpu_ms`, `telemetry.oom_events`, and `telemetry.estimated_cost_usd` (when known for the **Provider**).
- `--json` captures stdout/stderr into one clean JSON envelope (no interleaved output); `--json=stream` emits newline-delimited JSON events; `--report-file <path>` streams stdout/stderr normally to the terminal while writing the JSON summary to `<path>`.
