# Research: Vercel Sandbox Platform Capabilities for `offrig`

Primary-source platform notes gathered from Vercel's live OpenAPI 3.0.3 specification (`https://vercel.com/openapi.json`), `@vercel/sandbox@5.1.0` and `sandbox` CLI source (`github.com/vercel/sandbox`), official Vercel Sandbox / Vercel Container Registry (VCR) docs (`vercel.com/docs/sandbox/*.md`), the **Phase 1 live verification spike** (executed 2026-12-29 on Hobby plan `iad1`), and the **Phase 2A live end-to-end smoke test** (`VercelProvider`, GitHub issue `#45`, [ADR-0026](../adr/0026-vercel-provider-ws-interactive-secret-taint-and-stopped-anchors.md)).

## Primary Sources & Verification Status

- **Live OpenAPI 3.0.3 Spec (`https://vercel.com/openapi.json`, 2026-12-02):** Confirmed exact schemas and parameter rules across all 27 `/v2`/`/v3`/`/v4` sandbox paths, `/v2/teams/{teamId}`, `/v9/projects/{idOrName}`, `/v2/user`, and `/v1/vcr/*`.
- **`@vercel/sandbox@5.1.0` & `sandbox` CLI (`github.com/vercel/sandbox`, 2026-12-02):** Confirmed REST client paths, wire validators, interactive WebSocket PTY client, timeout extension loop, `fs/write` gzip-tar upload, `cmd` `stdin`/`logs` streaming, and managed image Dockerfiles (`images/ubuntu/Dockerfile`, `images/universal/Dockerfile`).
- **Official Vercel Docs (`vercel.com/docs/sandbox/*.md`, `vercel.com/docs/container-registry.md`, 2026-12-02):** Confirmed Active CPU & Provisioned Memory pricing, Hobby/Pro/Enterprise quotas, 64 GiB ephemeral NVMe disk, 19 regions, snapshot expiry & `keepLastSnapshots`, tag limits, security model, and VCR custom images.
- **Phase 1 Live Verification Spike (2026-12-29, Hobby plan, `iad1`):** Completed all go/no-go gates (**G1–G3**) and capability experiments (**E1b–E7**) live against `https://api.vercel.com` (`0` sandboxes and `0` active snapshots left on project).
- **Phase 2A Live End-to-End Smoke Test (2026-12-29, Hobby plan, `iad1`):** Completed full `offrig` + static musl `offrigd` lifecycle (`rig add`, `rig doctor`, cold Base Snapshot + Worktree Sandbox run, secret-bearing tainted run, clean `sandbox stop` with root `offrigd secret-scan` + explicit snapshot, warm resume, and `sandbox rm` + `snap rm` verified clean at `0` sandboxes and `0` active snapshots).

---

## Verified REST API & Platform Behavior

### 1. API Generations, Auth, Scoping, and `probe()`

- **API Host:** `https://api.vercel.com` (`@vercel/sandbox` notes `vercel.com/api` adds an extra edge hop). Configurable via `api_url` / `OFFRIG_VERCEL_API_URL` (requiring `https://` for non-loopback hosts).
- **Authentication:** `Authorization: Bearer <token>` supporting both long-lived Vercel Access Tokens (`OFFRIG_VERCEL_TOKEN` → `VERCEL_TOKEN`) and 12-hour project-scoped `VERCEL_OIDC_TOKEN` JWTs (whose payload carries `owner_id`, `project_id`, `exp`).
- **Team & Project Scoping:**
  - Team scoping is passed as query parameter `teamId=<team_...>` or `slug=<team-slug>` (`team_*` uses `teamId=`, slugs use `slug=`).
  - **Project query-parameter asymmetry (live-verified in E2):**
    - `POST /v3/sandboxes` and `POST /v4/sandboxes`: `projectId` in the JSON request body; **`image` is a top-level string field** (not nested under `source`, which is strictly for `snapshot`/`git`/`tarball`).
    - `GET|PATCH|DELETE /v2/sandboxes/{name}` and `POST /v2|v3/sandboxes/{name}/fork`: `projectId=<id-or-name>` as a **query parameter**.
    - `GET /v2/sandboxes`, `GET /v2/sandboxes/sessions`, and `GET /v2/sandboxes/snapshots`: **`project=<id-or-name>`** (NOT `projectId=`) as a query parameter.
  - **Command & stdin field names (live-verified in E1b/E2):** `POST /v2/sandboxes/sessions/{sid}/cmd` uses `command` (not `cmd`), and `POST /cmd/{id}/stdin` uses `close: true` (not `eof: true`).
- **API Version Differences (`v2` vs. `v3` vs. `v4`):**
  - `POST /v4/sandboxes`, `POST /v3/sandboxes/{name}/fork`, and `POST /v3/sandboxes/sessions/{sessionId}/snapshot` default to 7-day snapshot expiration and `keepLastSnapshots: { count: 1, deleteEvicted: true }` on persistent sandboxes.
  - **Mandatory rule (proven by G3 R6 failure):** `VercelProvider` always passes explicit `snapshotExpiration` (or `expiration` on manual snapshots) and **`keepLastSnapshots: null`** on every sandbox and anchor so retention is deterministic and cross-sandbox snapshots are never evicted out from under **Saved Snapshot** anchors.
- **Probe & Plan Discovery (live-verified in E2 & Phase 2A):**
  - `GET /v2/sandboxes?project=<project>&limit=1` verifies token validity, project existence, and sandbox read scope in one request (`~367 ms` end-to-end in `rig doctor`).
  - Best-effort `GET /v2/teams/{teamId}` (or `GET /v2/user` when `teamId` is omitted) returns `billing.plan ∈ { "hobby", "pro", "enterprise" }`, allowing `probe()` to report exact plan ceilings and `diagnose_runtime()` to surface Hobby limits (4 vCPU / 8,192 MiB, 45 min session cap, 15 GB active snapshot cap, 10 concurrent running sandboxes).

### 2. Compute Architecture, Resource Bounds, Pricing, and Quotas

- **Virtualization:** Every Vercel Sandbox runs in an isolated **Firecracker microVM** (live-verified kernel `Linux 6.18.67`, `Ubuntu 26.04.1 LTS`, `xfs` root `/dev/vdb` at `65,472 MiB` / 64 GiB, `cgroup2fs` with exact `memory.max = vcpus * 2048 MiB`, `SwapTotal = 0`, full root capabilities, `/dev/fuse` and `/dev/net/tun` present, passwordless `/usr/bin/sudo`).
- **CPU Architecture (live-verified in E3):** `x86_64` (`amd64`) is the default. **`architecture: "arm64"` works live** on `vcr.vercel.com/vercel/sandbox/ubuntu:latest` in `iad1` (`aarch64` kernel `6.18.67`) and is honored when requested.
- **Strict Resource Constraints (live-verified in E3):**
  - **`resources.vcpus`:** Must be **`1` or an even integer** (`1, 2, 4, 6, 8, ...`; default `2`). Odd values > 1 (`3`) return `400 bad_request` (`\`resources.vcpus\` should be even`).
  - **`resources.memory`:** Must equal **`vcpus * 2048` MiB** (fixed 2 GiB/vCPU ratio; mismatches return `400 bad_request`).
  - **Disk:** Fixed **64 GiB (`65,536 MiB`)** ephemeral NVMe per sandbox (`df -BM /` = `65472M`, not customizable via API).
  - **Resize (`supports_resize: true`):** `PATCH /v2/sandboxes/{name}` `{ resources: { vcpus, memory } }` on a stopped sandbox takes effect cleanly on next resume (live-verified `1 vCPU / 2.23 GiB` → `4 vCPU / 8.21 GiB`).
  - **List-endpoint `resources` omission (caught in Phase 2A smoke test):** `GET /v2/sandboxes` list items may omit nested `resources`; `VercelProvider` deserializes top-level `vcpus`/`memory` when present and encodes `c=<vcpus>` inside `dev.offrig.meta` (updated on `resize_sandbox`) so `list_sandboxes` never emits spurious resource-drift warnings.
- **Plan Caps & Quotas (`docs/sandbox/pricing.md`, `iad1` rates):**

| Dimension | Hobby (`$0/mo`, non-commercial) | Pro (`$20/mo` credit + metered) | Enterprise |
| --- | --- | --- | --- |
| Max vCPU / RAM | `4` vCPU / `8 GB` (`8,192` MiB) | `8` vCPU / `16 GB` (`16,384` MiB) | `32` vCPU / `64 GB` (`65,536` MiB) |
| Disk (fixed NVMe) | `64 GB` (`65,536` MiB) | `64 GB` (`65,536` MiB) | `64 GB` (`65,536` MiB) |
| Max single session duration | `45 minutes` (`2,700,000` ms) | `24 hours` (`86,400,000` ms) | `24 hours` (`86,400,000` ms) |
| Concurrent running sandboxes | `10` (stopped anchors excluded — proven in E7) | `10,000` | `10,000` |
| Active CPU | `5 hrs/mo` included | `$0.128 / vCPU-hr` | `$0.128 / vCPU-hr` |
| Provisioned Memory (1-min min) | `420 GB-hrs/mo` included | `$0.0212 / GB-hr` | `$0.0212 / GB-hr` |
| Snapshot Storage (active/concurrent) | `15 GB` | `$0.08 / GB-month` | `$0.08 / GB-month` |
| Sandbox Data Transfer | `20 GB/mo` (egress + exposed ports) | Included in Flat Rate CDN | `$0.15 / GB` |
| Control plane / Deletion quota | `1,000 req/min` / `20 req/s` | `10,000 req/min` / `20 req/s` | `100,000 req/min` / `20 req/s` |

- **Regions:** 19 Vercel regions (`iad1` default, `sfo1`, `cle1`, `cdg1`, `fra1`, `arn1`, `sin1`, `pdx1`, `lhr1`, `icn1`, `bom1`, `cpt1`, `dub1`, `gru1`, `hkg1`, `syd1`, `yul1`, `hnd1`, `kix1`). Snapshots are **region-locked** (`snapshot_region_mismatch` if restored in a different region).

### 3. Transport for `open_worker_stream` & Lazy `offrigd` Injection

- **Chosen Transport — `POST /v2/sandboxes/sessions/{sessionId}/interactive` (`openInteractive` WSS, G1 PASS):**
  1. `POST /v2/sandboxes/sessions/{sessionId}/interactive` **must send a JSON body `{}` with `Content-Type: application/json`** (omitting the body returns `HTTP 415 Unsupported Media Type`; with `{}` it returns `HTTP 200` `{ url, token }` in `~87 ms`).
  2. Client polls `GET https://{hostname}/health` until `200`, upgrades WSS (`tokio-tungstenite` + `rustls`), and sends JSON text frame `{"type":"start","command":"sh","args":[...],"cols":80,"rows":24}`.
  3. Inside `sh`, `stty raw -echo -opost -isig -ixon -icrnl` puts the controller PTY into raw 8-bit mode, redirects stderr to `/var/lib/offrig/worker.err` (`if [ -d /var/lib/offrig ]; then exec 2>/var/lib/offrig/worker.err; fi`), sources `/usr/local/lib/offrig/env.sh`, verifies binary fingerprint + `SUPERVISOR_IPC_VERSION`, emits `OFFRIG_STREAM_GO`, and runs `exec sudo -n sh -c '... exec /usr/local/lib/offrig/offrigd worker ... --drop-user 1000:1000'` (root `sudo -n` is required so `offrigd worker` can read `#227`'s `0600 root:root` `supervisor.token` before dropping privileges to `1000:1000`).
  4. **Verified G1 live metrics:** 100% 8-bit binary parity on both the 276-byte control vector (`OFFRIG\0\x01`, `0x00..=0xFF`, `\r\n~.\x03\x04\x11\x13\x1a\x1c\x7f\xff`) and a 16 MiB random full-duplex stream (**9.50 MiB/s** round-trip / **18.99 MiB/s** duplex, 0 unexpected text frames), prompt foreground process-group teardown on both graceful (`<600 ms`) and abrupt TCP close (`<800 ms`), and **200.9 s** idle keepalive with **25 s client-driven WS Ping frames** (`8/8` Pongs, 41–139 ms RTT; `0` server-initiated pings, proving client Pings are mandatory).
- **Control-Plane Command Streaming (`cbor-seq`, E1b PASS):** `POST /cmd` with `Accept: application/vnd.vercel.sandbox.command-stream+cbor-seq` returns RFC 8742 `[128, map]`, `[1, bstr]`, `[2, bstr]` items; `VercelProvider` implements a small zero-dep decoder supporting both `cbor-seq` and JSON/NDJSON fallback.
- **Lazy `offrigd` Injection (`POST /fs/write`, E1b PASS):** Uploading a 2.2 MiB binary via `POST /v2/sandboxes/sessions/{sid}/fs/write` (`application/gzip`, `x-cwd: /tmp`, zero-dep stored-DEFLATE gzip+tar helper) + `sudo` `flock` + `trap 'rm -f "$TMP"' EXIT` + `chown 0:0 && chmod 0755 && mv -f` completed in **543 ms (4.05 MiB/s)** — **4.3× faster** than chunked `POST /cmd/{id}/stdin` (`2,356 ms`, `0.93 MiB/s`).
- **Rejected Transport — Exposed Public Port:** Unauthenticated public URL, bills bidirectional traffic against Hobby's 20 GB/mo transfer cap, drops long-lived WS connections independently, and would violate [ADR-0001](../adr/0001-rust-workspace-for-cli-and-static-worker.md).

### 4. Two-Level Sandbox/Session Model, Stopped Anchors, and R6 Fallback

- **Two-Level Resource Model:**
  - `NamedSandbox` persists across sessions (`name` unique per project, `^[a-zA-Z0-9_-]{1,128}$` — no `.`), carrying up to **5 `tags`** (`key <= 128` chars, `value <= 256` B — exact limits verified in E7).
  - `Session` (`sbx_...`) is one running microVM boot; stopping or snapshotting terminates the session (`supports_live_snapshot: false`).
  - `Snapshot` carries **no `name` or `tags`**, and `GET /v2/sandboxes/snapshots?project=...` retains tombstones with `status: "deleted"` (so `list_snapshots` filters strictly `status == "created"`).
- **Stopped-Anchor Inventory (G3 & E7 PASS):**
  - Every `offrig` **Base**, **Deps**, and **Saved Snapshot** is anchored by a stopped `persistent: true` `NamedSandbox` (`$0.00/mo` compute; E7 proved 17 stopped + 2 running = 19 sandboxes succeeded on Hobby, confirming **R1**: stopped anchors do not consume the 10-running quota).
  - G3 verified full L0 → L1 → Worktree chaining, **R5** (`POST /v3/.../snapshot` automatically updates `currentSnapshotId` on both `persistent: true` and `false`), `PATCH` promotion of `persistent: false` builders/anchors, and strict `ctime` ordering (`restored < boot/started < post_boot`).
- **Critical R6 Failure & Mandatory `keepLastSnapshots: null` Fallback (G3):**
  - Live testing proved **`keepLastSnapshots: { count: 1, deleteEvicted: true }` is NOT cross-sandbox ref-safe**: stopping a Worktree Sandbox immediately deleted `snap_1` (`status: "deleted"`) out from under a persistent **Saved Snapshot** anchor whose `currentSnapshotId` still pointed to `snap_1`.
  - Verified fallback: `VercelProvider` **always passes `keepLastSnapshots: null`** on all sandboxes and anchors, and performs explicit ref-checked `DELETE /v2/sandboxes/snapshots/{snapId}` cleanup of orphaned/superseded Worktree-only snapshots (necessary because `DELETE ?deleteOrphanSnapshots=true` is asynchronous and can lag > 6 s, whereas explicit cleanup immediately reclaims Hobby's 15 GB active snapshot cap).
- **Non-Destructive Expiry (E7 PASS):** Resuming a sandbox whose snapshot expired/was deleted returns `HTTP 410` `snapshot_not_found`. `VercelProvider` fails loud with `offrig sandbox reset` (never silently recreating) and surfaces stopped Worktree Sandboxes with missing/deleted snapshots as `SandboxState::Other("expired")` in `list_sandboxes`.

### 5. Images, Custom VCR Images, and Nested Docker (`supports_dind: true`)

- **`ubuntu:latest` vs. `universal:latest` (E4 PASS):**

| Image | Cold Boot → First Cmd | Snapshot Capture | `Snapshot.sizeBytes` | Restore → First Cmd |
| --- | --- | --- | --- | --- |
| `vcr.vercel.com/vercel/sandbox/ubuntu:latest` | `485 ms` | `1,242 ms` | **`40.38 MiB`** (`42,337,051 B`) | **`348 ms`** |
| `vcr.vercel.com/vercel/sandbox/universal:latest` | `348 ms` | `1,196 ms` | `868.46 MiB` (`910,641,090 B`) | `376 ms` |

  `ubuntu:latest` is **21.5× smaller** per snapshot and is the default `base_image`.
- **Custom VCR Images & R3 `sudo` Requirement (E3 PASS):** Custom images are supported via `vcr.vercel.com/<namespace>/<repo>[:tag|@sha256:...]`. E3 proved `POST /cmd { sudo: true }` invokes `/usr/bin/sudo` from `$PATH` (removing it returns `400 executable_not_found`), so custom VCR images must include `/usr/bin/sudo` with passwordless sudoers. Non-VCR image refs and `[env].dockerfile` (`CustomDockerfile`) fail fast upfront.
- **Nested Docker (`supports_dind: true`, E6 PASS):** Installing `docker.io` (29.1.3) + `iptables` + `ca-certificates` in Layer-0 (`11.1 s`) allows `dockerd` (`overlayfs`, `cgroupfs` v2, `iptables-nft`) to run containers cleanly on **both** default bridge (with internet egress) and `--network=host` (with internet egress). `[run].docker = "host"` is always refused.

### 6. Additive `extend-timeout` & Option A Secret-Session Tainting (`G2` + Recovery)

- **Additive `extend-timeout` (E5 PASS):** `POST /v2/sandboxes/sessions/{sid}/extend-timeout` `{ "duration": <ms> }` adds `duration` to `session.timeout` (`60000 + 60000 → 120000`), returning `400 sandbox_timeout_invalid` past the plan cap (45 min Hobby / 24 h Pro & Enterprise). `VercelProvider::refresh_lease` computes `needed = desired_idle_ms.saturating_sub(remaining_ms)`, clamped to `plan_max_session_ms - current_timeout`, and skips calls `< 10,000 ms`.
- **Option A Secret-Session Tainting & G2 Recovery (G2 CONDITIONAL PASS → Recovery Verified):**
  - `PATCH /v2/sandboxes/{name}` `{ "persistent": false }` **governs the live session immediately** and prevents automatic snapshotting on **both** explicit `POST /stop` and natural 60 s `timeout` (`0` snapshots created, `currentSnapshotId` untouched, tainted files absent).
  - **Platform quirk discovered in G2:** Once any session terminates without producing a snapshot, calling `GET /v2/sandboxes/{name}?resume=true` **hangs server-side (>84 s)** even after `PATCH { persistent: true, currentSnapshotId }`.
  - **Two verified clean paths implemented in `VercelProvider`:**
    1. **Clean `stop_sandbox` / `resize_sandbox`:** Runs root `offrigd secret-scan --socket /run/offrig/supervisor.sock --json` (aborting on exit `10` leak or exit `11` timeout), quiesces supervisor cleanly, takes an explicit `POST /v3/sandboxes/sessions/{sid}/snapshot` (`HTTP 201`), and `PATCH`es `{ persistent: true, currentSnapshotId }`. Next `GET ?resume=true` succeeds in **331 ms** (verified `0.5 s` in Phase 2A smoke test).
    2. **Unattended tainted timeout recovery in `start_sandbox`:** When `GET /v2/sandboxes/{name}` reports `status == "stopped" && !persistent`, `start_sandbox` first verifies `currentSnapshotId` exists with `status == "created"` (else fails loud with `offrig sandbox reset`), then executes `DELETE /v2/sandboxes/{name}?projectId=...&deleteOrphanSnapshots=false` (`165 ms`) followed by `POST /v4/sandboxes` with the **exact same `name`**, `source: { type: "snapshot", snapshotId }`, `persistent: true`, `keepLastSnapshots: null`, and preserved `resources`/`timeout`/`region`/`tags` (`240 ms`; **405 ms** total). `list_sandboxes` synthesizes `LBL_LAST_STOP_WARNING` on stopped `persistent: false` Worktree Sandboxes to alert users that an unattended stop/timeout skipped auto-snapshot due to active secrets.

---

## Live Verification Summary (`Phase 1` & `Phase 2A`)

### Phase 1 Live Spike Matrix (2026-12-29, Hobby Plan `iad1`)

| Gate / Exp | Verdict | Measured Result |
| --- | --- | --- |
| **G1** (`openInteractive` WSS) | **PASS** | 100% 276 B + 16 MiB SHA-256 parity; **9.50 MiB/s** RT (**18.99 MiB/s** duplex); `<600–800 ms` close teardown; **200.9 s** idle with 25 s Pings (`8/8` Pongs); `{}` body required (`415` otherwise). |
| **G2** (`PATCH { persistent: false }`) | **PASS w/ Recovery** | Suppresses auto-snapshot on both `stop` and `61.8 s` natural timeout (`0` snapshots). Clean scanned stop + resume = **331 ms**; unattended tainted recovery (`DELETE ?deleteOrphanSnapshots=false` + same-name recreate) = **405 ms**. |
| **G3** (Anchors, R5, R6 `deleteEvicted`) | **R6 FAIL → Fallback PASS** | L0→L1→WT chaining, R5, `PATCH` promotion, and strict `ctime` ordering PASS. `deleteEvicted: true` broke Saved Anchor; **`keepLastSnapshots: null`** fallback verified preserving all shared snapshots. |
| **E1b** (`cbor-seq` & 2.2 MiB upload) | **PASS** | RFC 8742 CBOR sequence verified; `POST /fs/write` = **543 ms (4.05 MiB/s)** vs `/stdin` = `2,356 ms` (**4.3× faster**). |
| **E2** (v4/v3 routes & `probe()`) | **PASS** | All routes `200`/`201`; `GET /v2/teams/{teamId}` returned `billing.plan = "hobby"`; exact field names verified (`image`, `command`, `close`, `project=` vs `projectId=`). |
| **E3** (Resources, Resize, `arm64`, R3) | **PASS** | `1/2/4` vCPU valid, `3`/`6` rejected (`400`); stopped `PATCH` resize `1→4` vCPU applied on resume; **`arm64` works** on `ubuntu:latest`; R3 proved `/usr/bin/sudo` required. |
| **E4** (`ubuntu` vs `universal`) | **PASS** | `ubuntu:latest` **40.38 MiB** vs `universal:latest` **868.46 MiB** (**21.5× smaller**). |
| **E5** (Additive `extend-timeout`) | **PASS** | Confirmed additive (`60000 + 60000 → 120000`); exceeding Hobby 45 min cap returns `400 sandbox_timeout_invalid`. |
| **E6** (Kernel, cgroup v2, DinD) | **PASS** | Kernel `6.18.67`, XFS `65472M`, `cgroup2fs` `memory.max = 4294967296`, `docker.io` 29.1.3 runs bridge + host containers with egress (`supports_dind: true`). |
| **E7** (`410`, R1 quota, tags/names) | **PASS** | Deleted snapshot returns `410 snapshot_not_found`; 17 stopped + 2 running > 10-running cap succeeded (**R1**); 5-tag / 256-B value / 128-char `^[a-zA-Z0-9_-]+$` limits exact. |

### Phase 2A Live Smoke Test (`offrig` + musl `offrigd`, 2026-12-29, Hobby `iad1`)

- `offrig rig add` + `offrig rig doctor --json`: `ok: true` (`9 pass`, `1 warn` for Hobby caps, `0 fail`), `daemon_reachable` in **367 ms**.
- Cold `offrig run --no-daemon`: Base Snapshot (`2.0 s`) → Worktree Sandbox (`0.4 s`, `persistent=true`) → `/fs/write` upload + supervisor start + `openInteractive` WSS `OFFRIG_STREAM_GO` → **5,396 ms** total (`x86_64`, `uid=1000`).
- Secret-bearing `offrig run --no-daemon --secret ...`: **2,230 ms**, live API verified Worktree Sandbox tainted to `persistent=false`, zero drift warnings.
- `offrig sandbox stop`: root `offrigd secret-scan` → supervisor quiesce → explicit `POST /v3/.../snapshot` → `status=stopped, persistent=true` (**6,112 ms**).
- Warm resume `offrig run --no-daemon`: resumed in **0.5 s** (**4,038 ms** total), zero drift warnings.
- Teardown (`offrig sandbox rm` + `offrig snap rm`): verified via live API **`sandboxes=0`** and **`active_snapshots=0`**.

## Sources

- Vercel Live OpenAPI 3.0.3 Specification (`https://vercel.com/openapi.json`)
- `@vercel/sandbox@5.1.0` & `sandbox` CLI source (`https://github.com/vercel/sandbox`)
- Vercel Sandbox Documentation (`https://vercel.com/docs/sandbox.md`, `pricing.md`, `concepts.md`, `concepts/security.md`, `concepts/images.md`, `concepts/snapshots.md`, `concepts/persistent-sandboxes.md`, `concepts/tags.md`, `concepts/regions.md`, `concepts/authentication.md`, `examples/expose-a-port.md`)
- Vercel Container Registry Documentation (`https://vercel.com/docs/container-registry.md`)
- `offrig` `Provider` seam ([`crates/offrig/src/provider/mod.rs`](../../crates/offrig/src/provider/mod.rs)), [`GLOSSARY.md`](../../GLOSSARY.md), and ADRs [`ADR-0001`](../adr/0001-rust-workspace-for-cli-and-static-worker.md)–[`ADR-0026`](../adr/0026-vercel-provider-ws-interactive-secret-taint-and-stopped-anchors.md)
