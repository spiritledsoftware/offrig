# Providers, Three-Layer Snapshots, and Sandbox Lifecycle

This document defines the `Provider` seam, the **Providers** (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`), the three-layer copy-on-write **Snapshot** stack, drift/rebuild rules, nested Docker, and idle shutdown. See [`ADR-0003`](../adr/0003-oci-image-commits-and-provider-native-snapshots-for-three-layer-cow.md), [`ADR-0006`](../adr/0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md), [`ADR-0013`](../adr/0013-daytona-provider-name-encoded-snapshots-and-lazy-worker-lifecycle.md), [`ADR-0016`](../adr/0016-boat-provider-vm-snapshots-lease-refresh-and-ssh-key-isolation.md), [`ADR-0017`](../adr/0017-cloudflare-containers-gateway-and-provider.md), [`ADR-0018`](../adr/0018-modal-provider-grpc-tcr-snapshots-and-client-idle-stop.md), [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md), [`ADR-0020`](../adr/0020-fly-sprites-provider-per-sandbox-snapshots-and-ws-worker-stream.md), and [`ADR-0024`](../adr/0024-instavm-provider-memory-snapshot-guard-and-ssh-exec-worker-stream.md).

## The `Provider` Seam

Every **Provider** adapter implements the same narrow trait at the **Sandbox** + **Snapshot** level, hiding host-pool vs. hosted-sandbox differences behind one interface:

```rust
#[async_trait]
pub trait Provider: Send + Sync {
    async fn probe(&self) -> Result<RigCapabilities>;

    async fn ensure_base_snapshot(&self, spec: &BaseSnapshotSpec) -> Result<SnapshotRef>;
    async fn capture_snapshot(&self, sandbox_id: &SandboxId, meta: &SnapshotMeta) -> Result<SnapshotRef>;
    async fn list_snapshots(&self, filter: &SnapshotFilter) -> Result<Vec<SnapshotInfo>>;
    async fn delete_snapshot(&self, id: &SnapshotId) -> Result<()>;

    async fn create_sandbox(&self, req: &CreateSandboxReq) -> Result<SandboxInfo>;
    async fn start_sandbox(&self, id: &SandboxId) -> Result<()>;
    async fn stop_sandbox(&self, id: &SandboxId) -> Result<()>;
    async fn delete_sandbox(&self, id: &SandboxId) -> Result<()>;
    async fn resize_sandbox(&self, id: &SandboxId, resources: &ResourceSpec) -> Result<SandboxInfo>;
    async fn list_sandboxes(&self, filter: &SandboxFilter) -> Result<Vec<SandboxInfo>>;

    async fn open_worker_stream(&self, id: &SandboxId) -> Result<Box<dyn AsyncStream>>;
}
```

- `RigCapabilities` advertises `arch` (`x86_64` / `aarch64`), `supports_dind`, `supports_host_docker`, `supports_resize`, `supports_live_snapshot`, `supports_shared_snapshots`, and resource bounds so `offrig` validates requests before mutating remote state.
- Future **Providers** (Hetzner VM, AWS Spot) implement this same trait; cloud VM provisioners such as Hetzner can compose VM lifecycle (ensure VM + re-attach persistent Volume) directly over `DockerProvider`'s SSH transport.

## v1 Provider Adapters

### `DockerProvider` (`local` and `ssh`)

Both `local` and `ssh` **Rigs** share one `DockerProvider` built on `bollard`, differing only at the `DockerTransport` seam:
- **`local`:** Connects to `DOCKER_HOST`, OrbStack (`~/.orbstack/run/docker.sock`), or `/var/run/docker.sock`.
- **`ssh`:** Connects over an OpenSSH `ControlMaster` tunnel using `ssh -T -W <remote_docker_sock>` (default `/var/run/docker.sock`, configurable for rootless Docker or Podman `/run/user/$UID/podman/podman.sock`). Using `-W` avoids the `podman system dial-stdio` incompatibility while automatically inheriting `~/.ssh/config`, `ProxyJump`, `ProxyCommand`, Tailscale SSH, 1Password SSH agent, and FIDO2 keys—with **zero host daemon or root service** to install on the SSH machine.

How `DockerProvider` maps the domain model:
- **Base Snapshot (Layer 0):** Built once via Docker image build (`offrig/base:<arch>-<env_hash>`) from either `offrig`'s curated Ubuntu Dockerfile or the repo's custom `Dockerfile` / base image + packages + `mise` toolchains + env setup hook.
- **Deps Snapshot (Layer 1):** Started in a temporary builder container from Layer 0, synced with lockfiles and repo metadata, runs the deps hook (populating **Remote-only paths** and `/var/cache/offrig/*` inside the container's own CoW rootfs), passes `offrigd`'s pre-snapshot secret scan, cleans temporary source files, and commits via `docker commit` to `offrig/deps:<repo>-<arch>-<lock_hash>`.
- **Sandbox (Layer 2):** Long-lived container created from the **Deps Snapshot** (or **Base Snapshot**), inheriting Layer 0 and Layer 1 read-only through Docker's storage driver (`overlay2` or `btrfs` CoW) in milliseconds. `DockerProvider` injects static `offrigd` into `/usr/local/lib/offrig/offrigd` (`root:root`, `0755`) into the created/stopped container before `start_sandbox`, then runs `offrigd supervisor` as PID 1 so zombie reaping, idle self-stop, and cgroup memory guarding operate autonomously inside the container without baking `offrigd` into **Base Snapshot** images ([ADR-0008](../adr/0008-non-root-sandbox-user-and-prestart-worker-injection.md)).
- **Saved Snapshot:** Runs `offrigd` pre-snapshot secret scan → `docker commit` → tagged `offrig/saved:<name>`.
- **Self-describing remote inventory:** Every image and container carries standardized OCI labels (`dev.offrig.kind`, `dev.offrig.env_hash`, `dev.offrig.repo`, `dev.offrig.lock_hash`, `dev.offrig.worktree`, `dev.offrig.arch`, `dev.offrig.created_at`). Deleting local cache or switching laptops never orphans remote **Sandboxes** or **Snapshots**.

### `DaytonaProvider` (`daytona`)

Direct Rust HTTP client (`reqwest`) against the Daytona REST API (`DAYTONA_API_URL`, default `https://app.daytona.io/api`, `Authorization: Bearer <api_key>`). See [`../research/daytona.md`](../research/daytona.md) for verified API details.

- **Base Snapshot (Layer 0):** Registered/built via `POST /api/snapshots` from the resolved Dockerfile/image spec and resource profile, named `offrig-base-<arch>-<short_hash>`, and polled until `ACTIVE`.
- **Deps Snapshot (Layer 1) & Saved Snapshot:** Runs `offrigd`'s pre-snapshot secret scan inside the builder or target **Sandbox**, calls `POST /api/sandbox/{id}/snapshot`, and **polls async status until `ACTIVE` or `ERROR`** (explicitly catching Daytona's asynchronous `ENOSPC`/sync failure mode documented in `daytonaio/daytona#5156`).
- **Sandbox (Layer 2):** Created from the matching **Deps Snapshot** (or **Base Snapshot**) with labels carrying `offrig.*` inventory metadata, configured CPU/memory/disk, and Daytona's native `autoStopInterval` and `autoArchiveInterval`.
- **Worker stream (`open_worker_stream`):** Requests a short-lived SSH token via `POST /api/sandbox/{id}/ssh-access`, connects over `ssh -T -e none -o BatchMode=yes` to Daytona's SSH gateway, injects static `offrigd` if missing/mismatched, and runs `offrigd worker`.

### `ModalProvider` (`modal`)

Pure-Rust `tonic` gRPC client (`tls-ring`, zero user-deployed cloud code, zero `protoc`) speaking directly to Modal's control plane (`api.modal.com:443` with automatic fallback to `api.modal2.com:443`) and per-task Task Command Router (TCR). See [`../research/modal.md`](../research/modal.md) and [`ADR-0018`](../adr/0018-modal-provider-grpc-tcr-snapshots-and-client-idle-stop.md).

- **Base Snapshot (Layer 0), Deps Snapshot (Layer 1), and Saved Snapshot:** Published as **Modal Named Images** (`offrig-base:<arch>-<env12>`, `offrig-deps-<repo8>:<arch>-<env12>-<lock12>`, `offrig-saved-<name>:<arch>-<env12|none>-<lock12|none>-<repo8|none>` with `1..=51` char **Saved Snapshot** names, defaulting to `ttl_seconds = -1`). All four `BaseImageSpec` variants (`CuratedDefault`, `CuratedDerived`, `CustomImage`, and self-contained/multi-stage `CustomDockerfile`) are supported on `linux/amd64` and `linux/arm64`.
- **Sandbox (Layer 2) & Cross-Laptop Inventory:** Persistent **Sandboxes** use stable logical IDs (`offrig-sb-<worktree12>`) stored as per-Sandbox JSON files (`/sandboxes/<id>.json`) inside an unmounted Modal Volume v2 (`offrig-state-<app>`). Ephemeral `--isolated` and builder **Sandboxes** carry compact live tags only with zero Volume writes. CPU **Rigs** route to Modal V2 (`SandboxCreateV2`); user-local `[rigs.<name>].gpu` **Rigs** route to Modal V1 (`SandboxCreate`); `runtime = "vm"` enables stock `dockerd` (`supports_dind = true`, forbids `gpu`).
- **Worker stream (`open_worker_stream`):** Bridges `BoxedStream` directly to TCR `TaskExecStart` + `TaskExecStdinWriteStream` + `TaskExecStdioRead` with offset-based recovery across JWT refreshes and Modal's 120-second idle stdin stream timeout (`TaskExecStdinStatus` + 1 MiB sliding replay ring), lazily streaming static `offrigd` via `--replace` as root and dropping privileges into the recorded runtime user.
- **Client-orchestrated idle stop:** `uses_client_idle_stop()` returns `true` (default `idle_minutes = 5`). When the laptop is awake, the **Local daemon** runs `stop_sandbox_on_idle` (`probe-supervisor` → `secret-scan` → `TaskSnapshotFilesystem` → mid-snapshot activity re-check → `SandboxTerminate`). Unattended **Sandboxes** when the laptop sleeps are terminated by entrypoint `offrigd supervisor` (`idle_minutes + 1`) backed by Modal's `idle_timeout_secs = (idle_minutes + 2) * 60`.

### `E2bProvider` (`e2b`)

Direct Rust HTTP/2 client (`reqwest`) against E2B's control-plane REST API (`https://api.e2b.app`, plus BYOC/self-hosted `domain`, `api_url`, and `sandbox_url` overrides; `X-API-Key` header) and guest `envd` (`v0.5.7+`, port `49983`, `X-Access-Token` header). See [`../research/e2b.md`](../research/e2b.md) and [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md).

- **Base Snapshot (Layer 0):** Built via E2B Build System 2.0 (`POST /v3/templates` + `POST /v2/templates/{id}/builds/{build_id}` with deterministic steps and persisted `/usr/local/lib/offrig/env.sh`) from curated Ubuntu 24.04, bare `env.image`, or single-stage `env.dockerfile` (without local `COPY`/`ADD` context), named with the `[a-z0-9-_]` alias grammar (`offrig-base-amd64-<env12>-c<cpu>m<mem>d<disk>`).
- **Deps Snapshot (Layer 1) & Saved Snapshot:** Runs `offrigd`'s pre-snapshot secret scan, then captures an **unconditional filesystem-only (`memory: false`)** one-to-many Snapshot via `POST /sandboxes/{id}/snapshots` so guest RAM (and RAM-only secrets) is never persisted into shared Snapshots. `list_snapshots` merges `GET /v2/templates` and `GET /snapshots` with concurrent metadata hydration (`GET /v2/templates/{bare_alias}`).
- **Sandbox (Layer 2):** Firecracker microVM (`x86_64`) created via `POST /v2/sandboxes` with `network.allowPublicTraffic = false`, `autoPause = true` (persistent **Worktree** **Sandboxes**), `dev.offrig.*` inventory metadata (including `dev.offrig.disk_mib` and `dev.offrig.docker_mode`), and `idle_minutes` in `1..=1440` (refreshed via `POST /sandboxes/{id}/timeout`; optional `paused_retention_days` `1..=36500`). Fixed sizing (`supports_resize: false`; `Provider::tracks_disk_resources() == true`).
- **Worker stream (`open_worker_stream`):** Streams `offrigd worker` over `envd` server-streaming Connect-RPC `POST /process.Process/Start` (`application/connect+proto`, `Keepalive-Ping-Interval: 25`) paired with serialized, write-coalesced (`<= 1 MiB`) unary `POST /process.Process/SendInput`, raw HTTP/1.1 `POST /files` binary upload on cold start, and non-blocking 5 s `Drop` teardown (`CloseStdin` -> 500 ms grace -> `SIGTERM`). `offrigd` resolves `/proc/self/cgroup` dynamically to sample E2B's nested `/sys/fs/cgroup/user` hierarchy.
- **Nested Docker (`dind`):** Runs `dockerd` directly inside the Firecracker microVM with `overlayfs` and `cgroupfs` v2; `docker = "host"` is always refused.

### `SpritesProvider` (`sprites`)

Direct Rust HTTP + WebSocket client (`reqwest` + `tokio-tungstenite`) against Fly Sprites (`https://api.sprites.dev`, `Authorization: Bearer <token>`, `SPRITES_TOKEN`), targeting `linux/amd64` Firecracker microVMs running Ubuntu 26.04 LTS (`resolute`). See [`../research/fly-sprites.md`](../research/fly-sprites.md) and [`ADR-0020`](../adr/0020-fly-sprites-provider-per-sandbox-snapshots-and-ws-worker-stream.md).

- **Per-Sandbox `[env]`/`[deps]` & in-place Saved Snapshots (`supports_shared_snapshots: false`):** Because upstream Fly Sprites checkpoints are strictly per-Sprite and restored in place with no public cross-Sprite fork API, `SpritesProvider` bootstraps `[env]` (packages, on-demand `mise`, `setup`, and GPG-verified `docker-ce` for `docker = "dind"`) and Layer-2 incremental `[deps]` directly inside each **Sandbox**. `offrig snap save`, `list`, `delete`, and `rollback` operate natively on per-Sprite checkpoints (`POST /checkpoint`, `GET /checkpoints`, `DELETE /checkpoints/{id}`, and in-place `POST /checkpoints/{id}/restore` via `Provider::rollback_sandbox`).
- **Worker stream (`open_worker_stream`):** Dials non-TTY `WSS /v1/sprites/{name}/exec` (1-byte stream multiplexer `0x00`–`0x04`) with a 1-RTT warm path (`OFFRIG_STREAM_GO` → `exec offrigd worker`), cold binary injection via `PUT /fs/write`, detached `sudo setsid offrigd supervisor --background`, and immediate stream drop on `0x03` to avoid the 5 s peer Close linger.
- **Scale-to-zero idle hygiene:** Sets `Provider::idle_session_ttl = Some(15s)` so `DaemonPool` closes idle pooled WebSockets (allowing Sprites to drop to `$0`-compute `warm` in ~0.2 s while preserving local **Worktree** watchers), paired with lazy in-Sprite Tasks API holds (`15s` delay / `180s` refresh / async `release_lease`) for long silent **Runs** and tunnels.

### `InstaVmProvider` (`instavm`)

Direct Rust HTTP client (`reqwest`) against InstaVM's REST API (`https://api.instavm.io`, `X-API-Key` header, `INSTAVM_API_KEY`) paired with non-PTY OpenSSH `exec` Worker streaming over `instavm.dev` (`x86_64` Firecracker microVMs). See [`../research/instavm.md`](../research/instavm.md) and [`ADR-0024`](../adr/0024-instavm-provider-memory-snapshot-guard-and-ssh-exec-worker-stream.md).

- **Base Snapshot (Layer 0):** Built via `POST /v1/snapshots` from the digest-pinned Ubuntu 24.04 curated base or a pinned Debian/Ubuntu `env.image` (explicit non-`latest` tag or `@sha256:` digest; `env.dockerfile` unsupported in v1) with a deterministic base64 `post_build_cmd` persisting `/usr/local/lib/offrig/env.sh`, `runtime-user`, and SHA256-verified `mise` outside ephemeral `/tmp`, named with the reversible `d<disk_gb>` grammar (`offrig-base-amd64-<env12>-c<cpu>m<mem>d<disk_gb>`).
- **Memory+disk Deps & Saved Snapshots (`snapshots_capture_memory() -> true`):** Because `POST /v1/vms/{vm_id}/snapshot?wait=true` always captures full VM memory + disk, `SnapshotStore` hard-refuses secret-bearing Layer-1 **Deps Snapshot** builds upfront, and `offrig snap save` (CLI + MCP) unconditionally requires `--allow-secrets` before waking or scanning. `capture_snapshot` quiesces `offrigd supervisor` and cleans `/run/offrig/*` prior to capture (resuming and re-suspending `suspended` **Sandboxes** when needed).
- **Sandbox (Layer 2) & Cross-Process Self-Healing:** Persistent **Sandboxes** expose deterministic logical IDs (`offrig-sb-<worktree12>`) stored in `VM.metadata["dev.offrig.sandbox_id"]`, self-healing across `resume`-minted `vm_id`s via `successor_vm_id` traversal and `GET /v1/sessions/sandboxes?metadata=...`. Uses `vm_lifetime_seconds: "max"`, `auto_suspend: true, auto_resume: false`, rejects `idle_minutes = 0`, and implements `Provider::uses_client_idle_stop() -> true` (`supports_resize: false`, `tracks_disk_resources() -> true`).
- **Worker stream & Nested Docker (`dind`):** Connects via isolated OpenSSH `exec` (`-F /dev/null`, `0600` ed25519 keypair registered via `POST /v1/ssh-keys`, dedicated `instavm_known_hosts`) with 1-RTT `OFFRIG_STREAM_GO` warm bootstrap. `docker = "dind"` installs Debian `docker.io` + `iptables-legacy`, configures `overlay2` + `cgroupfs`, and bind-mounts native `ext4` `/rom/overlay/docker` onto `/var/lib/docker` for unmodified `offrigd supervisor --background --dind`; `docker = "host"` is always refused.

## Three-Layer CoW Model and Drift Rules

```
Layer 0: Base Snapshot   (key: arch + env_hash)
   │     Shared across all repos with the same Environment
   ▼
Layer 1: Deps Snapshot   (key: arch + env_hash + repo + lock_hash)
   │     Shared across all Worktrees of one repo (node_modules, /target, .venv, /var/cache/offrig)
   ▼
Layer 2: Worktree Sandbox (1 persistent CoW container/machine per local Worktree)
         Holds synced dirty source + incremental build outputs across consecutive Runs
         (--isolated forks a disposable Layer-2 Sandbox and deletes it after Write-back)
```

### Drift and Rebuild Semantics

Active **Worktree** **Sandboxes** are never silently wiped beneath an agent or developer:
1. **New Worktree fork:** Forks from the exact matching **Deps Snapshot** `(arch, env_hash, repo, lock_hash)` if present. If missing (for example a feature branch tweaked one dependency), it forks from the repository's **most recent `Deps Snapshot`** for the same `(arch, env_hash)` (inheriting warm `/var/cache/offrig/*` stores!) and runs the deps hook incrementally—typically a few seconds instead of a cold install.
2. **Lockfile drift in an existing Sandbox:** Keeps the active Layer-2 **Sandbox** and its incremental artifacts intact. `offrig` detects the lockfile change, prints a concise notice (or auto-runs incremental deps update if `deps.auto_update = true`), and refreshes the shared Layer-1 **Deps Snapshot** on explicit `offrig snap build deps` (or configurable default-branch refresh).
3. **Environment (`offrig.toml`) drift:** Rebuilds the content-addressed **Base Snapshot** cleanly without destroying existing **Sandboxes**. Running in an older **Sandbox** prints a drift notice pointing to `offrig sandbox reset` (or `--recreate` to re-fork immediately).
4. **Imperative snapshots & rollback:**
   - `offrig shell` → install or debug interactively → `offrig snap save <name>` captures a **Saved Snapshot** (after passing the secret scan).
   - `offrig snap rollback <name>` re-forks the current **Worktree**'s **Sandbox** cleanly from `<name>`.
   - `offrig snap prune` removes unused **Snapshots** older than retention limits while protecting any **Snapshot** referenced by an active **Sandbox** or tagged **Saved Snapshot**.

## Nested Docker (`docker = "off" | "dind" | "host"`)

- **`"off"` (default):** No Docker daemon or socket inside the **Sandbox**.
- **`"dind"`:** Starts an isolated Docker-in-Docker daemon inside the **Sandbox** (`local`/`ssh`, Daytona DinD snapshot profile on `daytona`, VM-native Docker on `boat`, `--network=host` on `cloudflare`, `runtime = "vm"` on `modal`, Firecracker VM-native `dockerd` on `e2b`, native `docker-ce` inside Firecracker microVMs on `sprites`, and native `docker.io` + `iptables-legacy` over ext4 `/rom/overlay/docker` inside Firecracker microVMs on `instavm`). Guarantees zero container-name or port collisions across concurrent **Worktrees**.
- **`"host"`:** Opt-in on `local` and `ssh` **Rigs** only, and only when the user's `~/.config/offrig/config.toml` explicitly sets `allow_host_docker = true` on that **Rig** ([ADR-0005](../adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md)). Bind-mounts the host Docker socket and injects a unique `COMPOSE_PROJECT_NAME=offrig-<worktree_hash>` to avoid compose collisions. Refused cleanly with an actionable error on hosted cloud **Providers** or unpermitted **Rigs**.

## Idle Self-Stop and Hold Cap

- **Holds that keep a Sandbox running:**
  1. An active **Run** (command executing)
  2. An open `offrig shell`
  3. An active `-p` / `-R` port forward (bounded by **Hold cap**, default 60 min without a **Run** or shell)
- **Non-holds:** Background file sync probes, daemon reconnect checks, or idle background processes left behind after a **Run** exits never keep a **Sandbox** alive indefinitely.
- **Enforcement:**
  - On `local` and `ssh`, `offrigd` itself tracks active holds and exits cleanly after `idle_timeout` (default 15 min on `ssh`, 30 min on `local`, `0` = never) or **Hold cap**, stopping the container while preserving its Layer-2 disk even if the laptop sleeps ([ADR-0006](../adr/0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md)).
  - On `daytona`, Daytona's native `autoStopInterval` stops compute to $0 while preserving disk and `autoArchiveInterval` moves long-idle **Sandboxes** to object storage; `offrigd`'s **Hold cap** ensures stale tunnels don't defeat auto-stop.
  - `offrig sandbox stop` stops immediately on any **Rig**.
