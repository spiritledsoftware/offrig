# Research & Design: Fly Sprites (`sprites.dev`) Provider for `offrig`

Primary-source platform research, settled architectural design, and **completed Phase 1 live verification spike** gathered on **2026-12-02** from Fly Sprites' live OpenAPI 3.1 specification (`https://api.sprites.dev/openapi.json`, `version: 0.1.87`, `x-sprite-env-version: 0.0.5`), WebSocket AsyncAPI 3.0 specification (`superfly/sprites-docs/api/asyncapi.json`), official documentation (`superfly/sprites-docs`, `fly.io/sprites.md`, `fly.io/pricing.md`, `fly.io/sprites/release-notes.md`), base image definitions (`superfly/sprites-images`), official Docker Ubuntu 26.04 APT metadata (`download.docker.com/linux/ubuntu/dists/resolute/Release`), all four official SDKs (`superfly/sprites-go`, `superfly/sprites-js`, `superfly/sprites-py`, `superfly/sprites-ex`), and live execution against `https://api.sprites.dev` (org `spirit-led-software`) to ground GitHub issue `#42` (`SpritesProvider`).

> **Verification & Design Status (2026-12-02):**
> - **Primary-source API, wire protocol, image, and codebase facts:** Confirmed.
> - **Phase 1 live verification spike (Experiments 1–6):** **ALL PASSED** (zero leaked Sprites verified post-run; see [Phase 1 Live Verification Spike Results](#phase-1-live-verification-spike-results)).
> - **Accepted ADR:** [ADR-0020](../adr/0020-fly-sprites-provider-per-sandbox-snapshots-and-ws-worker-stream.md) (`status: accepted`).
> - **Minimal `GLOSSARY.md` updates:** Deferred to Phase 2 (`sprites` in **Provider**, plus one parenthetical each on **Sandbox** and **Saved Snapshot**; zero new domain terms).

---

## Executive Summary & Headline Architectural Constraint

Fly Sprites provides hardware-isolated **Firecracker microVMs** running Ubuntu 26.04.1 LTS (`resolute`, kernel `6.12.119-fly`, strictly `linux/amd64` / `x86_64`) with a 100 GB sparse persistent `ext4`/overlay filesystem (`SPRITE_STORAGE_DRIVER=sbd`), 8 vCPUs, 8 GiB default RAM (configurable up to 16 GiB via `/policy/resources` + reboot), automatic scale-to-zero (`running → warm → cold`) with **$0 idle compute billing**, and pure pay-as-you-go metered usage (plus a `$1` no-card starter credit and a `$0/mo` Free plan with `$5/mo` usage and up to 3 Sprites).

Primary-source inspection and live Experiment 2 confirm **one structural constraint that shapes `SpritesProvider`**:

> **Upstream Sprites `checkpoint` / `restore` is strictly per-Sprite and in-place (`POST /v1/sprites/{name}/checkpoints/{id}/restore`).** Neither live OpenAPI `0.1.87`, the `sprite` CLI, nor any of the four official SDKs exposes a public API to fork or clone a `checkpoint` **one-to-many** into a new Sprite. Speculative fork fields on `POST /v1/sprites` are silently ignored (`EMPTY_FRESH_SPRITE`), `/fork` and `/clone` routes return `404`, and `DELETE /v1/sprites/{name}` permanently destroys all checkpoints on that Sprite.

**Settled architectural direction (`D1`, [ADR-0020](../adr/0020-fly-sprites-provider-per-sandbox-snapshots-and-ws-worker-stream.md)):** Adopt **per-Sandbox `[env]`/`[deps]` bootstrapping + native in-place Saved Snapshots** via `RigCapabilities::supports_shared_snapshots: false` (reusing existing `NewSandboxParent.needs_incremental_deps` and disk-persisted `/var/lib/offrig/applied-lock-hash`) and default-implemented `Provider::rollback_sandbox` (restoring in place on Sprites without deleting the Sprite first). This is a deliberate, scoped relaxation of [ADR-0003](../adr/0003-oci-image-commits-and-provider-native-snapshots-for-three-layer-cow.md) that delivers persistent Firecracker **Sandboxes**, `$0`-idle sub-second wakes, native sub-second `offrig snap save`/`delete`/`rollback`, and full `docker = "dind"` today while upgrading seamlessly to 3-layer CoW fan-out if Fly exposes public cross-Sprite forking.

---

## Confirmed Platform Facts (Primary Sources + Live Verification)

### 1. API Surface, Authentication, Org Scoping, and Pricing

- **Base URL:** `https://api.sprites.dev` (overridable via `SPRITES_API_URL` or `[rigs.<name>].api_url`; HTTPS required for non-loopback hosts).
- **Authentication:** `Authorization: Bearer <token>` on all HTTPS REST and WSS WebSocket upgrade requests (`openapi.json`, `asyncapi.json`).
  - Token format: `<org-slug>/<org-id>/<token-id>/<token-value>` (3 slashes, ~124 chars).
  - **Fly.io `FlyV1` macaroon trap (live-verified):** Passing a Fly.io `FlyV1 ...` macaroon directly to `api.sprites.dev/v1/sprites` fails with `HTTP 401 {"error":"authentication failed"}`. (`POST https://api.sprites.dev/v1/organizations/{org}/tokens` exchanges a `FlyV1` macaroon over HTTP/1.1 for a Sprites API token.) If a configured token begins with `FlyV1 `, `probe()` and `offrig rig doctor` should emit a targeted hint directing the user to create a Sprites API token at `https://sprites.dev/account` (or via `sprite auth`).
  - **Organization scoping is implicit in the token:** there is no `X-Sprites-Org` header.
- **Probe endpoint (`GET /v1/sprites?max_results=1`, live-verified `141.4 ms`):**
  - Returns `200 OK` with **both** flat top-level fields (`name`, `sprites`, `running`, `warm`, `cold`, `running_limit`, `warm_limit`, `has_more`, `next_continuation_token`) and nested `org` / `data` / `pagination` objects:
    ```json
    {
      "name": "spirit-led-software",
      "sprites": [],
      "running": 0,
      "warm": 0,
      "cold": 0,
      "running_limit": 10,
      "warm_limit": 10,
      "has_more": false,
      "next_continuation_token": null,
      "org": { "name": "spirit-led-software", "running": 0, "warm": 0, "cold": 0, "running_limit": 10, "warm_limit": 10 }
    }
    ```
  - Validates credentials cleanly (`401`/`403`) without waking any Sprite, and yields org slug + live concurrency limits for `probe()` and `diagnose_runtime()`.
- **Structured errors & request correlation:**
  - Non-2xx responses may carry `Fly-Request-Id` (included in secret-redacted `ProviderError` diagnostics without echoing `Authorization`).
  - Validation failures return map-shaped `{"errors": {"<field>": ["..."]}}` (live-verified: `HTTP 400 {'errors': {'labels': ['label at index 0 must be at most 128 bytes']}}`) as well as array or `message`/`error` shapes; error parser must handle all three.
  - HTTP `429` returns structured `{ error, message, limit, window_seconds, retry_after_seconds, current_count, upgrade_available, upgrade_url }` plus `Retry-After` / `X-RateLimit-*` headers (`sprite_creation_rate_limited`, `concurrent_sprite_limit_exceeded`).
- **Pricing & Free/PAYG accessibility (`fly.io/sprites.md`, `fly.io/pricing.md`):**
  - `$1` starter trial credit (7 days, no credit card); **Free plan (`$0/mo`, card required)** includes `$5/mo` usage and up to **3 Sprites**; **Pay As You Go (`$0/mo + usage`)** removes the 3-Sprite cap.
  - Metered rates: CPU `$0.0385 / CPU-hour`, RAM `$0.021875 / GB-hour`, Hot storage `$0.000683 / GB-hour` (awake only), Cold storage `$0.000027 / GB-hour`. **Compute billing drops to `$0` in both `warm` and `cold` states.**

### 2. MicroVM Runtime, OS Image, Architecture, Resources, and DinD

- **Virtualization & OS (live-verified Experiment 5 & 6):**
  - Dedicated Firecracker microVM running **Ubuntu 26.04.1 LTS (`resolute`)**, kernel `Linux 6.12.119-fly #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux`.
  - **Architecture:** Strictly **`linux/amd64` (`TargetArch::X86_64`)**.
  - **Default user & PID 1:** Non-root **`sprite` (`uid=1001`, `gid=1001`, `HOME=/home/sprite`)** with passwordless `sudo`. Entrypoint `/.pilot/tini -- tail -f /dev/null`. Default `PATH=/home/sprite/.local/bin:/.sprite/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
  - **No custom OCI image or Dockerfile build API:** `CreateSpriteRequest` exposes no OCI image or Dockerfile build hook.
  - **Preinstalled tools:** `build-essential`, `clang`, `git`, `curl`, `wget`, `rsync`, `jq`, `tar`, `gzip`, `xz-utils`, `openssh-client`, `sudo`, `iproute2`, `net-tools`, `procps`, `sqlite3`, `tmux`, `zsh`, `fish`, plus language shims under `/.sprite/bin` (Node 24, Python 3.13 + `uv`, Rust, Go, Ruby, Elixir/Erlang, Java, Bun, Deno). **Not** preinstalled: `mise`, `docker`, `iptables`/`nft`, `zstd` (`offrigd` links `zstd` statically).
- **Resources & `/policy/resources` (live-verified Experiment 1 & 5):**
  - **CPU:** Fixed **8 vCPUs** (`nproc = 8`, `max_cpu = 8`).
  - **Disk:** Fixed **100 GB** sparse overlay (`df -h` = `99G`, `SPRITE_STORAGE_DRIVER=sbd`, `max_disk_mib = 102_400`).
  - **`POST /v1/sprites` `config` block is a silent no-op (live-verified):** Passing `config: { region: "zzz-invalid", cpus: 999, ram_mb: 999999 }` returned `201 Created`, and `primary_region` remained `null` even after boot. Consequently, `region` / `--region` is **omitted** from `RigProviderConfig::Sprites` and `offrig rig add --provider sprites`.
  - **Default RAM is fixed `8 GiB` (`autoscale: false`), NOT `2 GiB` autoscaling (live-verified):** `GET /v1/sprites/{name}/policy/resources` returns `{"memory": {"limit_mb": 8192, "autoscale": false}}` by default, with `/proc/meminfo` reporting `MemTotal: 8388608 kB` (`8 GiB`) and `/sys/fs/cgroup/memory.max = max`. Touching `2.56 GiB` of anonymous RAM grew `/sys/fs/cgroup/memory.current` cleanly (`2.50 GB → 5.19 GB`) with zero OOM or false `memory_guard` kills. Because default Sprites do **not** start at 2 GiB, **no `Provider::adjust_runtime_policy` seam or `ADR-0006` relaxation is needed**.
  - **Memory resizing via `/policy/resources` + `/restart` WORKS LIVE (live-verified):** `POST /v1/sprites/{name}/policy/resources` (`{"memory": {"limit_mb": 4096, "autoscale": false}}`, `HTTP 204`) persists on the control plane and takes effect on cold boot or `POST /v1/sprites/{name}/restart` (`HTTP 202`), rebooting the Sprite to **`MemTotal: 4194304 kB` (`4096 MiB` exact)**. Applying `POST /policy/resources` immediately after `POST /v1/sprites` (while the brand-new Sprite is still `status: "cold"`) boots it directly into the requested `[resources].memory_mib` with zero extra restart; `resize_sandbox` updates `/policy/resources` + `offrig:mem=<mib>` label and invokes `POST /restart` if currently `running`/`warm`.
- **Nested Docker (`docker = "dind"`, live-verified Experiment 6 — `supports_dind: true`):**
  - Capability bounding set includes `cap_sys_admin`, `cap_net_admin`, `cap_net_raw`, `cap_mknod`, `cap_sys_chroot`, `cap_setuid`, `cap_setgid`; `/dev/fuse` and `/dev/net/tun` exist.
  - Official GPG-verified `docker-ce` (`5:29.10.1-1~ubuntu.26.04~resolute`, GPG fingerprint `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` matching existing `DOCKER_APT_GPG_FINGERPRINT` in `crates/offrig/src/provider/base_image.rs`) installs cleanly in `35.6 s` (pulling in `iptables-nft`).
  - `offrigd supervisor --background --dind --socket-user 1001:1001` + `offrigd wait-ready --socket /run/offrig/supervisor.sock --require-dind` succeeds with **zero custom `daemon.json`** (`Storage Driver: overlayfs`, `Cgroup Driver: cgroupfs`, `Cgroup Version: 2`).
  - Both default bridge networking (`docker run --rm alpine:3.20` + outbound HTTPS egress) and `--network=host` pass cleanly, and `/var/lib/docker` images survive checkpoint capture + in-place restore (`RESTORE_DIND_OK`).

### 3. Sprite Lifecycle, Labels, Auto-Sleep, and Tasks API

- **CRUD & `labels` semantics (live-verified Experiment 1):**
  - `POST /v1/sprites` (`132 ms`, `201 Created`): brand-new Sprites start in `status: "cold"`. Accepts `labels: string[]` containing `:` and `=` (`offrig:managed=true`, etc.), up to **128 bytes per label**, and 63-char DNS-safe names. Always set `url_settings: { auth: "sprite" }` (server echoes `private_access: "admins"`) and `wait_for_capacity: false`.
  - `GET /v1/sprites?prefix=offrig-&max_results=500`: pure control-plane query; returns `labels` and never wakes sleeping Sprites.
  - **`PUT /v1/sprites/{name}` `labels` is FULL REPLACEMENT, NOT append (live-verified catch!):** Sending `{"labels": ["offrig:has_saved=1"]}` replaced all 7 existing `offrig:*` labels with just `["offrig:has_saved=1"]`. Every label mutation (`offrig:has_saved=1` on first save, `offrig:mem=<mib>` on resize) MUST perform a read-modify-write (`GET` current labels → upsert key → `PUT` complete `labels` array).
  - `DELETE /v1/sprites/{name}` (`204 No Content`): permanently destroys the Sprite and all of its checkpoints.
- **Auto-sleep, idle WS, and Tasks API (live-verified Experiment 4):**
  - **An open `WSS /exec` connection keeps a Sprite `status: "running"` indefinitely (even with zero stdout and zero WS Pings):** verified past `70 s` for both `no-ping` and `25 s ping` silent `sleep 300` sessions.
  - **Closing the last exec WS drops the Sprite to `warm` (`$0` compute) within `~0.2 s`**, and polling `GET /v1/sprites/{name}` does **not** keep it awake.
  - **Design implication:** `Provider::idle_session_ttl = Some(Duration::from_secs(15))` is **mandatory** so `DaemonPool` closes idle pooled `WSS /exec` sessions after 15 s (retaining local `Worktree` watchers for `watch_ttl`) instead of keeping Sprites billed as `running` for 15 minutes.
  - **In-Sprite Tasks API (live-verified):** `PUT http://sprite/v1/tasks/offrig-active` (`{"expire":"5m"}`) over Unix socket `/.sprite/api.sock` returns `HTTP 200` and holds a 95 s silent Run cleanly; `DELETE` returns `HTTP 204`. Retained as belt-and-suspenders active-Run/tunnel lease (`initial_lease_delay = 15s`, `lease_refresh_interval = 180s`, zero overhead for `< 15s` Runs).
  - **`stop_sandbox` flow (live-verified):** `GET /v1/sprites/{name}/exec` → `POST /v1/sprites/{name}/exec/{sid}/kill` (`HTTP 200`, `SIGTERM`, `exit_code: 143`) + `DELETE` task transitions `running → warm` in **`0.1 s`**.

### 4. Checkpoints API (`POST /checkpoint`, `GET /checkpoints`, `DELETE`, `POST /restore`)

- **Live-verified Experiment 2 results:**
  - `POST /v1/sprites/{name}/checkpoint` (`application/x-ndjson`): **229–278 ms** end-to-end (90–94 ms server-side on small workspace; `10.6 s` after `docker-ce` + `alpine:3.20` install); preserves 125-byte compact single-line JSON `comment` verbatim; emits terminal `{"type": "complete", ...}` (client still fails closed if EOF arrives without terminal `complete`).
  - **Wake-on-list CONFIRMED:** `GET /v1/sprites/{name}/checkpoints` (`81.7 ms`) transitioned a `warm` Sprite to `status: "running"`. This proves the `offrig:has_saved=1` Sprite label guard is **mandatory** so `list_snapshots` only queries Sprites that actually hold `offrig` **Saved Snapshots**.
  - **Synthetic `"Current"` entry:** `GET /checkpoints` returns a synthetic `{"id": "Current", "is_auto": false}` item (no comment) plus `"v1"` (`"initial checkpoint"`). Parsing only items whose `comment` decodes as `{"offrig":1,...}` and skipping `is_auto == true` / `health != ""` filters these out cleanly.
  - **`DELETE /v1/sprites/{name}/checkpoints/{id}` WORKS LIVE (`HTTP 204`)** on **both** non-current (`v3`) and current (`v2`) checkpoints, even though it is omitted from OpenAPI `0.1.87` and all four official SDKs. `SpritesProvider::delete_snapshot` is therefore **fully supported**, and same-**Sandbox** `--force` overwrites delete the superseded checkpoint cleanly (retaining newest-wins deduplication in `list_snapshots` as defensive fallback).
  - **In-place restore (`POST /v1/sprites/{name}/checkpoints/{id}/restore`):** **`1.72 s`** end-to-end; rolls back deleted/added files cleanly and preserves exact `ctime` ordering (`before.txt` keeps pre-checkpoint `ctime`; post-restore writes receive strictly newer `ctime`), keeping incremental `SecretScan` 100% sound.

### 5. WebSocket Exec Framing (`WSS /exec`), `fs/write`, and Live `offrigd` `yamux`

- **Live-verified Experiment 3 results (Hard Go/No-Go Gate — PASS):**
  - **`PUT /v1/sprites/{name}/fs/write`:** Uploaded real `2.57 MiB` (`2,690,096` bytes) static `x86_64-unknown-linux-musl` `offrigd` in **`0.18 s` (`14.02 MiB/s`)** warm (`0.41–0.51 s` cold), exact SHA-256 parity, `0755` mode preserved. Both `mkdir=true` and `mkdirParents=true` work.
  - **Binary `WSS /exec` parity:** `100%` 8-bit binary parity on both the 276-byte control vector (`OFFRIG\0\x01` + `0x00..=0xFF` + control bytes) and a **`16 MiB` (`16,777,216` bytes) random duplex payload** in 64 KiB `0x00` frames (`~10.1 MiB/s` each way, exact SHA-256). Out-of-band JSON events (`session_info`, `debug`, `port_opened`, `exit`) arrive strictly on `TextMessage` frames and never corrupt `0x01` binary stdout.
  - **5-second close-handshake linger trap (live-verified!):** The server holds the WS Close handshake open for **5.0 seconds** after sending `0x03` (`StreamExit`), even if the client immediately sends a WS Close frame (`linger_ms = 5000.8 ms`). **Required Rust implementation:** on receiving `0x03`, immediately break and **drop the `tokio-tungstenite` stream without awaiting the peer's Close frame** (zero 5 s penalty).
  - **`setsid` supervisor survival:** `sudo setsid /usr/local/bin/offrigd supervisor --background --socket-user 1001:1001 </dev/null >/tmp/offrig-sup.log 2>&1 &` survives `/exec` exit cleanly and passes `offrigd probe-supervisor --socket /run/offrig/supervisor.sock`.
  - **Live `offrig_protocol::WorkerSession` roundtrip:** WSS connect `180.5 ms` → 1-RTT `OFFRIG_STREAM_GO` at `199.7 ms` → full `yamux` handshake at **`202.0 ms`** (`worker_version=0.2.0 arch=x86_64`) → `Ping` `75.9 ms` → `RunStart` (`uid=1001(sprite)`, `exit=0`) → `SecretScan` (`1` planted match across `99,282` files → `0` clean) → `-p` forward tunnel (`FWD_ECHO:hello-fwd`) → `-R` reverse tunnel (`REV_ECHO:hello-rev`).

---

## Phase 1 Live Verification Spike Results

Executed **2026-12-02** against live `https://api.sprites.dev` (org `spirit-led-software`, `running_limit: 10`, `warm_limit: 10`) using a self-cleaning harness and real cross-compiled static `x86_64-unknown-linux-musl` `offrigd` (`2.57 MiB`). All `offrig-spike-*` Sprites were deleted post-run (`remaining: 0` verified).

| # | Experiment | Live Measurements & Observations | Verdict & Settled Design Impact |
|---|---|---|---|
| **1** | **Auth, `probe()`, Create/List, `labels`, `PUT`, `config`** | `GET /v1/sprites?max_results=1` `200` (`141.4 ms`, flat + nested `org`). `FlyV1` macaroon → `401` (exchanged via `POST /v1/organizations/{org}/tokens`). `POST /v1/sprites` `201` (`132.2 ms`, starts `cold`), `=`/`:` labels & 63-char names accepted, **128-byte/label cap** (`{"errors":{"labels":[...]}}`). **`PUT /v1/sprites/{name}` replaces full `labels` array.** `config.{region,cpus,ram_mb,storage_gb}` silently ignored (`region="zzz-invalid"` → `201`, `primary_region: null`). | **PASS.** Read-modify-write on label updates; omit `--region` / `region` from config & CLI; parse map-shaped `errors`; add `FlyV1` hint on `401`. |
| **2** | **Checkpoints: Create, Wake-on-List, `DELETE`, Restore, `ctime`, Fork** | `POST /checkpoint` `229–278 ms` (`125 B` JSON `comment` preserved). **`GET /checkpoints` wakes `warm` → `running`** (`81.7 ms`); includes synthetic `"Current"` + `"v1"`. **`DELETE /checkpoints/{id}` returns `204` on both non-current & current checkpoints.** `POST /restore` `1.72 s` in-place, `ctime` ordering sound. Speculative fork fields ignored (`EMPTY_FRESH_SPRITE`); `/fork`, `/clone` → `404`. | **PASS.** Confirms `D1` (`supports_shared_snapshots: false` + in-place `rollback_sandbox`), mandatory `offrig:has_saved=1` wake guard, and **full `delete_snapshot` support**. |
| **3** | **Hard Go/No-Go Gate: `fs/write`, Binary WS Parity, `0x03` Linger, `setsid`, Live `yamux`** | `PUT /fs/write` (`mkdir=true` & `mkdirParents=true`): `2.57 MiB` `offrigd` in **`0.18 s` (`14.02 MiB/s`)**, exact SHA-256. 276 B control vector & **16 MiB** random duplex `cat`: **`100%` parity (`~10.1 MiB/s`)**. Server holds WS Close handshake **5.0 s** after `0x03`. `setsid` `offrigd supervisor` survived `/exec` exit. Live `WorkerSession`: `202 ms` 1-RTT handshake, `75.9 ms` `Ping`, `RunStart`, `SecretScan` (`1` → `0`), `-p` & `-R` tunnels all passed. | **PASS (GO).** Drop/abort WS immediately on `0x03` (never await peer Close frame); pass `--socket /run/offrig/supervisor.sock` to `probe-supervisor` / `wait-ready`. |
| **4** | **Auto-Sleep, Idle WS, Tasks API, `stop_sandbox`** | **`WSS /exec` kept Sprite `running` past `70 s` with zero stdout and zero Pings** (`no-ping` & `25 s ping`). Closing exec WS dropped Sprite to `warm` in `~0.2 s`; `GET /v1/sprites/{name}` did not reset idle. Tasks API `PUT /.sprite/api.sock/v1/tasks/offrig-active` (`200`) held `95 s` silent Run; `DELETE` (`204`). `stop_sandbox` (`GET /exec` → `POST /exec/{sid}/kill` `143` + task delete) → `warm` in **`0.1 s`**. | **PASS.** Locks `idle_session_ttl = Some(15s)`, lazy `15s`/`180s` `5m` Tasks API lease + async `release_lease`, no idle WS Pings, and non-blocking `stop_sandbox`. |
| **5** | **Cgroup v2 `memory_guard`, RAM Scaling, `/policy/resources`** | Kernel `6.12.119-fly`, `8` vCPU, `99G` `sbd` overlay. Default `GET /policy/resources`: `{"memory":{"limit_mb":8192,"autoscale":false}}`; `MemTotal: 8388608 kB` (`8 GiB`), `/sys/fs/cgroup/memory.max = max`. Touching `2.56 GiB` RAM grew `memory.current` (`2.50 → 5.19 GB`) with zero false kills. **`POST /policy/resources` (`4096`) + `POST /restart` (`202`) rebooted to exact `MemTotal: 4194304 kB`.** | **PASS.** **Drops `adjust_runtime_policy` / `ADR-0006` relaxation** (default is fixed 8 GiB, not 2 GiB). Locks `supports_resize: true` (memory-only via `/policy/resources` + `/restart`). |
| **6** | **Nested Docker (`docker = "dind"`)** | `cap_sys_admin`/`cap_net_admin`, `/dev/fuse`, `/dev/net/tun` present. GPG-verified `docker-ce` `29.10.1` (`resolute`, `9DC858229FC7DD38854AE2D88D81803C0EBFCD88`) installed in `35.6 s`. `offrigd supervisor --dind` + `wait-ready --require-dind` passed (`overlayfs`, `cgroupfs` v2, zero `daemon.json`). Bridge + host `docker run` + outbound egress passed; `/var/lib/docker` survived checkpoint (`10.6 s`) + in-place restore (`RESTORE_DIND_OK`). | **PASS.** Locks **`supports_dind: true`** with standard `DOCKER_APT_GPG_FINGERPRINT` install path. |

---

## Settled `SpritesProvider` Architecture (Updated Post-Phase-1)

### 1. Shared `Provider` & `RigCapabilities` Seam Extensions

Only **four** narrow, default-implemented seam extensions are required (removing `adjust_runtime_policy` after Experiment 5 showed default Sprites boot at fixed 8 GiB):

1. **`RigCapabilities::supports_shared_snapshots: bool`** (default `true`; `false` on `SpritesProvider`):
   - `SnapshotStore::resolve_parent_for_new_sandbox_with_progress` skips the throwaway `SandboxKind::Builder` pipeline and returns `NewSandboxParent { snapshot: base_ref.clone(), initial_lock_hash: String::new(), needs_incremental_deps: true }` so existing Layer-2 incremental deps runs `[deps].command` once inside the new **Sandbox** (`offrigd` persists `/var/lib/offrig/applied-lock-hash` on disk across `cold` wakes).
2. **`Provider::rollback_sandbox(&self, sandbox_id: &SandboxId, snapshot: &SnapshotInfo, req: &CreateSandboxReq) -> Result<SandboxInfo, ProviderError>`**:
   - Default implementation runs the existing delete + `create_sandbox` + `start_sandbox` flow.
   - `SpritesProvider` verifies `snapshot.source_sandbox` matches `sandbox_id` (failing fast `ProviderError::Unsupported` on cross-**Sandbox** rollback) and restores **in place** via `POST /v1/sprites/{name}/checkpoints/{id}/restore`. `SnapCommand::Rollback` always calls `best_effort_invalidate_sandbox` on the **Local daemon** before invoking `rollback_sandbox`.
3. **`Provider::idle_session_ttl(&self) -> Option<Duration>`** (default `None`; `Some(15s)` on `SpritesProvider`):
   - `DaemonPool::evict_idle` evicts idle pooled `WorkerSession`s at `provider.idle_session_ttl().map(|t| t.min(watch_ttl)).unwrap_or(watch_ttl)` while retaining local `Worktree` watchers (`self.watches`) for `watch_ttl` (~15 min), letting Sprites return to `warm` (`$0` compute) within `~0.2 s` of eviction.
4. **`Provider::initial_lease_delay(&self) -> Option<Duration>`** (default `None` → `lease_refresh_interval()`) and **`Provider::release_lease(&self, _id: &SandboxId) -> Result<(), ProviderError>`** (default `Ok(())`):
   - `SpritesProvider` sets `initial_lease_delay = Some(15s)` and `lease_refresh_interval = Some(180s)`, upserting `PUT /.sprite/api.sock/v1/tasks/offrig-active` (`{"expire":"5m"}`) only once an active Run/tunnel reaches `15s` (zero overhead for `< 15s` Runs).
   - `drive_lease_refresh_loop` awaits bounded `5s` best-effort `release_lease` on completion when `lease_acquired == true`; `DaemonPool` tracks `lease_acquired` + `active_since` on `PooledSlot`, spawns `release_lease` on its `<= 1s` maintenance tick when `active_runs == 0 && active_tunnels == 0 && lease_acquired`, and runs bounded `5s` best-effort cleanup in `PooledSlot::shutdown`.

### 2. `Provider` Trait Method Mapping (`crates/offrig/src/provider/sprites.rs`)

Aligned with all `#39` shared contract conformance invariants:

| Method | Fly Sprites Implementation | Conformance & Edge-Case Handling |
|---|---|---|
| `probe(&self)` | `GET /v1/sprites?max_results=1` | Returns `TargetArch::X86_64`, `ContainerRuntimeKind::Sprites`, `supports_dind: true`, `supports_host_docker: false`, `supports_live_snapshot: true`, `supports_shared_snapshots: false`, `supports_resize: true`, `max_cpu: Some(8)`, `max_memory_mib: Some(16_384)`, `max_disk_mib: Some(102_400)`. Detects `FlyV1 ` prefix on `401` with actionable token hint. |
| `diagnose_runtime(&self)` | `GET /v1/sprites?max_results=1` | Reports org slug, `running`/`warm`/`cold` counts, `running_limit`/`warm_limit`, `start_blocked` if `running_limit == Some(0)`, and notes per-**Sandbox** checkpoint scope. |
| `lookup_base_snapshot(&self, spec)` | **Upfront validation (#39):** reject non-`X86_64`, `CustomImage`, `CustomDockerfile`, `DockerMode::Host`, out-of-bounds `[resources]`. | Caches `env_hash -> BaseSnapshotBuild` in memory for `CuratedDerived`. Returns `Ok(None)` if `spec.force_rebuild`; else returns `Ok(Some(virtual_ref))` (`sprites:base:amd64:<env12>:default` or `:derived`). |
| `ensure_base_snapshot(&self, spec)` | Same upfront validation + in-memory recipe cache for `:derived`. | Returns deterministic virtual `SnapshotRef` with zero throwaway Sprite created. |
| `capture_snapshot(&self, sandbox_id, meta)` | `POST /v1/sprites/{name}/checkpoint` with compact single-line JSON `comment`, streaming NDJSON to terminal `complete`/`error` (failing closed on truncated EOF). | Supports `SnapshotKind::Saved`; rejects non-`Saved` kinds cleanly. Enforces Rig-wide name uniqueness (`--force` rejects cross-**Sandbox** collision; same-**Sandbox** overwrite deletes superseded checkpoint via `DELETE /checkpoints/{id}`). Adds `offrig:has_saved=1` via read-modify-write `GET` + `PUT /v1/sprites/{name}`. |
| `list_snapshots(&self, filter)` | Queries `GET /v1/sprites/{name}/checkpoints` strictly on Sprites bearing `offrig:has_saved=1`. | Skips synthetic `"Current"`, `is_auto == true`, `health != ""`, and non-`offrig` comments. Deduplicates same-**Sandbox** same-name entries keeping newest `(create_time, id)`. Matches `env_hash`/`lock_hash` via `hash_prefix_matches` and `repo` via `repo_id_matches`. |
| `delete_snapshot(&self, id)` | Composite `SnapshotId` (`<sprite_name>/<checkpoint_id>`). Calls `DELETE /v1/sprites/{name}/checkpoints/{checkpoint_id}` (`HTTP 204`). | Maps `404` → `SnapshotNotFound`. |
| `rollback_sandbox(&self, sandbox_id, snap, _req)` | Verifies `snap.source_sandbox` matches `sandbox_id`; calls `POST /v1/sprites/{name}/checkpoints/{checkpoint_id}/restore` consuming NDJSON to terminal `complete`/`error`. | Rejects cross-**Sandbox** rollback fast with `ProviderError::Unsupported` naming the owning **Sandbox**. Never deletes the Sprite before restoring. |
| `create_sandbox(&self, req)` | Validates `arch`, `docker_mode`, `allow_host_docker`, `resources`. `POST /v1/sprites` (`url_settings: { auth: "sprite" }`, `wait_for_capacity: false`, `labels: string[]`). | `:default` runs 100% statelessly; uncached `:derived` fails fast with `ProviderError::SnapshotNotFound`. If `[resources].memory_mib` is set, calls `POST /policy/resources` (`autoscale: false`) while still `cold` so first boot enters the exact memory limit with zero extra restart. Initializes `/workspace`, `/var/cache/offrig`, `/var/lib/offrig` (`1001:1001`), `/usr/local/lib/offrig/env.sh`, `/etc/profile.d/offrig.sh`, on-demand `mise` ahead of `/.sprite/bin` (only when `mise_files` non-empty), `[env]` `packages`/`setup`, and GPG-verified `docker-ce` (`resolute`, `DOCKER_APT_GPG_FINGERPRINT`, if `docker = "dind"`). Cleans up (`DELETE /v1/sprites/{name}`) on setup failure. |
| `start_sandbox(&self, id)` | Checks Sprite status; if `warm`/`cold`, wakes via lightweight exec (`true`). | Maps `404` → `SandboxNotFound`. |
| `stop_sandbox(&self, id)` | `GET /v1/sprites/{name}`; if `status != "running"`, returns `Ok(())` without waking. If `running`, kills active exec sessions (`GET /exec` → `POST /exec/{sid}/kill`), deletes `offrig-active` task if held, and returns `Ok(())` immediately (non-blocking; Sprite drops to `warm` in `~0.1 s`). | Maps `404` → `SandboxNotFound`. |
| `delete_sandbox(&self, id)` | `DELETE /v1/sprites/{name}` (`204 No Content`). | Maps `404` → `SandboxNotFound`. `SandboxCommand::Rm` / `Reset` prints a stderr warning when owned **Saved Snapshots** (`offrig:has_saved=1`) will be removed alongside the Sprite. |
| `resize_sandbox(&self, id, resources)` | Memory-only resize: rejects `cpu`/`disk_mib` changes with `ProviderError::InvalidResource`; applies `POST /v1/sprites/{name}/policy/resources` (`{ memory: { limit_mb, autoscale: false } }`), updates `offrig:mem=<mib>` via read-modify-write `PUT`, and invokes `POST /v1/sprites/{name}/restart` + readiness check if currently `running`/`warm`. | Never silently ignores requested `cpu` or `disk_mib` edits. |
| `list_sandboxes(&self, filter)` | Paginates `GET /v1/sprites?prefix=offrig-&max_results=500` via `continuation_token` (bounded by `OFFRIG_SPRITES_MAX_PAGES`). Pure control-plane call; never wakes sleeping Sprites. | **#39 invariant:** hides ephemeral kinds only when `!filter.include_ephemeral && filter.kind.is_none()`. Maps `"running"` → `Running`, `"warm"`/`"cold"` → `Stopped` (`labels["sprites.status"]`), unknown → `Other(raw)`. |
| `open_worker_stream(&self, id)` | `tokio-tungstenite` (`rustls` + `ring`) to `WSS /v1/sprites/{name}/exec?cmd=sh&cmd=-c&cmd=<bootstrap>&path=sh&stdin=true&dir=/workspace&max_run_after_disconnect=0s`. | **1-RTT warm path:** verifies `offrigd --fingerprint` + `probe-supervisor --socket /run/offrig/supervisor.sock`, prints `OFFRIG_STREAM_GO` on `0x02` stderr, `exec offrigd worker --workspace /workspace --state-dir /var/lib/offrig --runtime-dir /run/offrig` as `sprite` (`1001:1001`). **Cold path:** uploads `offrigd` via `PUT /fs/write?mkdir=true&mode=0755` + atomic `sudo install`, launches `sudo setsid offrigd supervisor --background [--dind] --socket-user 1001:1001` + `wait-ready --socket /run/offrig/supervisor.sock`, re-dials WS. `64 KiB` stdin chunks, `256 KiB` duplex buf, `8 KiB` `0x02` stderr ring, **immediate stream drop/abort on `0x03`** (avoiding 5 s Close linger), no unsolicited idle WS `Ping`s. |
| `validate_saved_snapshot_name` | 1–64 ASCII `[A-Za-z0-9._-]` starting with `[A-Za-z0-9]`, enforced upfront before waking a stopped **Sandbox** for `SecretScan` (`#39`). | Prevents delimiter/JSON collisions cleanly. |
| `normalize_resource_spec` | Normalizes against fixed 8 vCPU / 100 GiB disk + 8 GiB default memory (or configured `memory_mib`). | Prevents spurious drift warnings on warm **Runs**. |

### 3. Self-Describing Inventory, CLI, and Credential Wiring

- **Sprite names** (DNS-safe `[a-z0-9-]`, ≤ 63 chars):
  - Persistent **Sandbox**: `offrig-sb-<wt12>-<slug12>-<nonce4>` (≤ 39 chars).
  - Isolated **Sandbox**: `offrig-iso-<wt12>-<nonce8>` (≤ 32 chars; functional with concise notice when `[deps]` is active).
- **Sprite `labels: string[]`** (each ≤ 128 bytes; full replacement on `PUT`, so always read-modify-write): `offrig:managed=true`, `offrig:kind=<sandbox|isolated>`, `offrig:wt=<wt12>`, `offrig:env=<env12>`, `offrig:repo=<repo8>`, `offrig:docker=<off|dind>`, `offrig:mem=<mib|8192>`, plus presence-only `offrig:has_saved=1` added on first **Saved Snapshot** capture.
- **Checkpoint `comment`:** Compact single-line JSON `{"offrig":1,"kind":"saved","name":"<name>","env":"<env12>","lock":"<lock12>","repo":"<repo8>","arch":"amd64"}` (~125 bytes).
- **`RigProviderConfig::Sprites` & Credentials (`ADR-0005`, `ADR-0013`):**
  - `token: Option<SecretSource>` — defaults to single canonical `SecretSource::Env { var: "SPRITES_TOKEN" }` (override via `token = { env = "..." | file = "..." | cmd = [...] }` in `~/.config/offrig/config.toml`).
  - `api_url: Option<String>` — defaults to `SPRITES_API_URL` / `https://api.sprites.dev` (HTTPS enforced for non-loopback).
  - No `region` field (omitted after Experiment 1 proved `config.region` is ignored).
  - Forward `sprites_api_url_env` + `sprites_token: Option<SecretValue>` across `0600` `daemon.sock` via `ProviderRuntimeEnv`, expanding `DefaultProviderFactory::credential_tag` from 8 to **9 slots**.
- **CLI (`offrig rig add` & `offrig rig doctor`):**
  - `offrig rig add <name> --provider sprites` accepts `--api-url`, `--token-env` / `--token-file`, `--idle-minutes`, `--default`, `--no-probe`, `--force`, rejecting mismatched flags.
  - `RigConfig::endpoint_fingerprint`: non-secret `sprites:<eff_api_url>:<token_descriptor>`.
  - `offrig rig doctor`: marks OpenSSH checks `Pass` ("not required for sprites Rig"), points auth failures to `SPRITES_TOKEN` / `[rigs.<name>].token` (with a specific hint if a `FlyV1` macaroon is detected), and surfaces org stats + per-**Sandbox** checkpoint scope via `diagnose_runtime()`.
- **Command edge cases (`D1.2`):** `offrig snap build base` validates upfront and notes per-**Sandbox** application; `offrig snap build deps` fails fast `ProviderError::Unsupported`; `offrig snap build all` validates Base and prints a skip notice for shared Deps; `offrig snap prune` cleanly reports nothing to prune; `offrig sandbox reset` always deletes and recreates a fresh Sprite.

---

## Phase 2 Offline Contract Test Plan (`#39` Alignment)

`crates/offrig/tests/sprites_contract.rs` will spin up an in-process mock HTTP + WebSocket server (`tokio::net::TcpListener` + `tokio-tungstenite::accept_async`) covering:
- All `#39` invariants (`lookup_base_snapshot` upfront validation & warm hit, `list_sandboxes` `!include_ephemeral && kind.is_none()` filter, upfront `validate_saved_snapshot_name` before waking, Rig-wide **Saved Snapshot** collision & same-**Sandbox** `--force` overwrite calling `DELETE /checkpoints/{id}`);
- Read-modify-write `PUT /v1/sprites/{name}` label updates preserving all existing `offrig:*` labels;
- Full `WSS /exec` binary framing (`0x00`–`0x04`, 64 KiB chunking, **immediate stream drop on `0x03` without awaiting peer Close frame**, benign vs. error JSON text frames, 1-RTT warm path vs. `PUT /fs/write` cold upload);
- Fail-closed NDJSON checkpoint/restore truncation (EOF without terminal `complete`) and skipping synthetic `"Current"` / `is_auto` / unhealthy checkpoints;
- In-place `rollback_sandbox`, cross-**Sandbox** rejection, and **Local daemon** slot invalidation;
- Stateless `:default` vs. uncached `:derived` `SnapshotNotFound`;
- Memory-only `resize_sandbox` (`POST /policy/resources` + read-modify-write `offrig:mem` + `POST /restart` on running/warm; rejecting `cpu`/`disk_mib` changes);
- Lazy `15s`/`180s` lease acquisition, conditional `release_lease` (`drive_lease_refresh_loop` & `DaemonPool`), and `idle_session_ttl = 15s` session eviction preserving local watchers;
- Structured `429`, map-shaped `400 {"errors": {...}}`, `FlyV1` `401` hint, `Fly-Request-Id`, and secret token redaction across REST and WS errors;
- `ProviderRuntimeEnv` + `DefaultProviderFactory::credential_tag` 9-slot token rotation.

Local verification uses targeted crate checks only (`cargo test -p offrig --test sprites_contract`, `cargo test -p offrig --lib provider::sprites`, `cargo clippy -p offrig --tests`, `cargo fmt --check`).

---

## Sources

- Live Fly Sprites API (`https://api.sprites.dev`) verification spike executed 2026-12-02 (org `spirit-led-software`, `x-sprite-env-version: 0.0.5`)
- Live Sprites OpenAPI 3.1.0 specification: `https://api.sprites.dev/openapi.json` (`version: 0.1.87`, fetched 2026-12-02)
- Sprites WebSocket AsyncAPI 3.0.0 specification: `https://github.com/superfly/sprites-docs/blob/main/api/asyncapi.json`
- Official Sprites documentation repository: `https://github.com/superfly/sprites-docs` (`concepts/checkpoints.mdx`, `concepts/lifecycle.mdx`, `concepts/services.mdx`, `concepts/networking.mdx`, `keeping-sprites-running.mdx`, `working-with-sprites.mdx`, `sprite-maintenance.mdx`, `cli/authentication.mdx`, `cli/commands.mdx`)
- Official Sprites base images repository: `https://github.com/superfly/sprites-images` (`docker-bake.hcl`, `docker-bake.json`, `images/ubuntu-base/Dockerfile`, `images/sprites-classic/Dockerfile`, `images/sprites-classic/devtools/Dockerfile`, `images/sprites-classic/devtools/packages.txt`, `images/sprites-classic/languages/Dockerfile`, `images/sprites-classic/agents/Dockerfile`, `images/sprites-classic/.sprite/entrypoint.sh`, `images/sprites-classic/.sprite/llm-dev.txt`)
- Official Docker APT repository for Ubuntu 26.04 LTS (`resolute`): `https://download.docker.com/linux/ubuntu/dists/resolute/Release` (GPG key `9DC858229FC7DD38854AE2D88D81803C0EBFCD88`, live-verified 2026-12-02)
- Official Fly Sprites SDKs: `https://github.com/superfly/sprites-go`, `https://github.com/superfly/sprites-js`, `https://github.com/superfly/sprites-py`, `https://github.com/superfly/sprites-ex`
- Fly.io product, pricing, and release notes (Markdown endpoints): `https://fly.io/sprites.md`, `https://fly.io/pricing.md`, `https://fly.io/sprites/release-notes.md` (fetched 2026-12-02)
