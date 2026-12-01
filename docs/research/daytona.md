# Research: Daytona Platform Capabilities for `offrig`

Primary-source platform notes gathered on 2026-11-29 and **verified live against Daytona Cloud (`https://app.daytona.io/api`, `x-daytona-api-version: v0.238.0`) on 2026-11-30** to ground `DaytonaProvider` in [`docs/architecture/providers-and-snapshots.md`](../architecture/providers-and-snapshots.md) and [`ADR-0013`](../adr/0013-daytona-provider-name-encoded-snapshots-and-lazy-worker-lifecycle.md).

## API Generations & Primary Sources

- **Production v0/v1 API (`https://app.daytona.io/api`, live `v0.238.0`):** Authoritative GA API targeted by `DaytonaProvider`. Its live OpenAPI 3.0.0 specification (144 paths) is embedded at `https://www.daytona.io/docs/en/tools/api/` (`/api/openapi.json` returns `404`).
- **V2 alpha API (`https://api.daytona.com`, `2.0.0-alpha.6`):** Alpha control plane tracked in `github.com/daytona/clients` (`contract/api-openapi.json`). Returned `410 GONE` on `GET /sandboxes` during live probing. Out of scope for M4b.
- **OSS repository note:** `daytonaio/daytona` moved core development to a private codebase in June 2026 (final public tag `v0.190.0`); public SDKs and CLI live in `github.com/daytona/clients` and docs in `github.com/daytonaio/docs`.

## Live-Verified v0/v1 API Schemas & Behavior (`v0.238.0`)

### 1. Auth, Regions, and Probe Endpoints
- Authenticate with `Authorization: Bearer <api_key>` (default base URL `https://app.daytona.io/api`).
- **`GET /api/organizations` returns `401 Unauthorized` for API keys** (dashboard JWT-only route).
- **`GET /api/regions` (`200 OK`)** returns a JSON array of region objects: `{ id, name, regionType, proxyUrl, sshGatewayUrl, snapshotManagerUrl, ... }`. On Daytona Cloud shared `us`, `sshGatewayUrl` is `null`, so the SSH gateway host must come from `SshAccessDto.sshCommand` (default `ssh.app.daytona.io:22`).
- **`GET /api/sandbox?limit=1` (`200 OK`)** and **`GET /api/snapshots?limit=1` (`200 OK`)** succeed with API keys and verify sandbox/snapshot scope cleanly in `DaytonaProvider::probe`.
- Default Daytona Cloud resource bounds: up to **16 vCPU**, **32 GiB RAM**, and **256 GiB disk** per **Sandbox** (self-hosted endpoints are uncapped).

### 2. Snapshots API (`POST /api/snapshots`, `GET /api/snapshots`, `DELETE /api/snapshots/{id}`)
- **`POST /api/snapshots` (`200 OK` -> `SnapshotDto`):**
  - Request body (`CreateSnapshot`): `{ name (required), imageName?, entrypoint?, cpu?, memory? (integer GB), disk? (integer GB), gpu?, regionId?, sandboxClass?, buildInfo?: { dockerfileContent, contextHashes? } }`.
  - **No `labels` or `metadata` field** exists on `CreateSnapshot` or `SnapshotDto`. All `offrig` **Snapshot** metadata is encoded reversibly in the `offrig-` Snapshot `name` ([ADR-0013](../adr/0013-daytona-provider-name-encoded-snapshots-and-lazy-worker-lifecycle.md)).
  - **Live-verified name rules:** Accepts uppercase ASCII letters, `.`, `_`, `-`, and names at least **151 characters** long (`200 OK`).
  - **Response field quirk (`SnapshotDto`):** Memory is returned as **`mem`** (integer GB) rather than `memory`; regions are returned as **`regionIds: string[]`** (array, not singular `regionId`); `size` is a floating-point **GB** value (`null` while building); `general: bool` marks built-in Daytona snapshots (`daytona-small`, `windows-*`, etc.).
  - **`SnapshotState` enum:** `pending`, `building`, `pulling`, `snapshotting`, `active`, `inactive`, `error`, `build_failed`, `removing`. Failure details live in `errorReason`.
  - **Live measurement:** Minimal Ubuntu 24.04 `buildInfo.dockerfileContent` (`cpu: 2, memory: 4, disk: 10`) transitioned `pending -> building -> active` in **21.2 s** (`size: 0.078` GB).
- **`GET /api/snapshots`:** Page-paginated (`?page=1&limit=200&name=offrig-`), returning `{ items: SnapshotDto[], total, page, totalPages }`.
- **`GET /api/snapshots/{idOrName}`:** Accepts either Snapshot UUID or exact Snapshot name.
- **`DELETE /api/snapshots/{id}`:** **Asynchronous** (`200 OK`, transitions through `state: "removing"` before returning `404`). Callers recreating a **Snapshot** with the same name must poll `GET /api/snapshots/{id}` until `404`.
- **Local build contexts (`GET /api/object-storage/push-access`):** Returns temporary AWS S3 STS credentials for `prod-daytona-build-context`. Inline `dockerfileContent` requires zero S3 uploads; M4b supports `CuratedDefault`, `CuratedDerived` (with inline base64 `mise` files), `CustomImage`, and self-contained `CustomDockerfile` via inline `dockerfileContent`, failing fast on local-context `COPY`/`ADD` instructions.

### 3. Live Sandbox Snapshot (`POST /api/sandbox/{id}/snapshot`)
- **Live-verified enabled on standard credits:** `POST /api/sandbox/{id}/snapshot` with `{ name, includeMemory: false }` succeeded with `200 OK` **while the container Sandbox was `started`** (returning `Sandbox` with `state: "snapshotting"`).
- Poll `GET /api/snapshots/{name}` until `state == "active"` or terminal failure (`"error"` / `"build_failed"`).
- **Live measurement:** Captured a Layer-1 test **Snapshot** to `active` in **8.5 s**; forking a second **Sandbox** from it reached `started` in **2.56 s** and preserved both `/workspace` and `/usr/local/lib/offrig/offrigd`.
- **Async failure caveat (`daytonaio/daytona#5156`):** Live capture is asynchronous and can transition to `error` after an initial `200` (notably `ENOSPC` when DinD layers exhaust disk). `DaytonaProvider::capture_snapshot` polls to terminal state and surfaces `errorReason` with a disk-headroom hint.

### 4. Sandbox Lifecycle, Resource Constraints, Archival, and Resize
- **`POST /api/sandbox` (`200 OK` -> `Sandbox`):**
  - Supports `name`, `snapshot`, `user`, `env`, `labels: Record<string,string>`, `target`, `autoStopInterval` (**minutes**, `0` = disabled), `autoArchiveInterval` (**minutes**, `0` = max 30 days; convert `auto_archive_days * 1440`).
  - **Hard live constraint:** Passing `cpu`, `memory`, or `disk` alongside `snapshot` is **rejected with `HTTP 400`**: `"Cannot specify Sandbox resources when using a snapshot"`. Compute and disk sizes must be baked into Layer-0 **Base Snapshots** (`POST /api/snapshots`) and carried through **Deps Snapshots**.
  - **Sandbox response fields:** `id`, `name`, `state`, `snapshot` (snapshot name string), `target`, `labels`, `cpu`, `memory` (GB), `disk` (GB), `user`, `autoStopInterval`, `autoArchiveInterval`, `errorReason`, `createdAt`, `updatedAt`.
- **`GET /api/sandbox`:** Cursor-paginated (`?limit=100&cursor=...`), returning `{ items: Sandbox[], nextCursor: string | null }`. Server-side `?labels=` filtering has a brief post-create indexing delay; `DaytonaProvider::list_sandboxes` paginates and filters `labels` client-side.
  - **List-projection eventual-consistency lag (live-verified `v0.238.0`):** `GET /api/sandbox` lags authoritative `GET /api/sandbox/{id}` by ~2 s after lifecycle transitions (`stop`, `start`, `delete`, and `create`), so a newly stopped **Sandbox** can still report `started` in list results immediately after `stop_sandbox`. `DaytonaProvider` reconciles this across three operations:
    - `list_sandboxes` filters and deduplicates candidates across cursor pages on immutable fields (`labels`, region, kind, worktree/repo), then hydrates matched candidates concurrently (bounded to 8 in-flight `GET /api/sandbox/{id}` calls) in deterministic order, dropping `404`/`destroying`/`destroyed`/`deleted` entries and failing closed on non-404 errors.
    - `delete_sandbox` polls `GET /api/sandbox/{id}` past `destroying` until `404` or `destroyed`/`deleted`, failing fast on `error` with redacted `errorReason` and bounded by `OFFRIG_DAYTONA_DELETE_TIMEOUT_SECS`.
    - `create_sandbox` runs a bounded best-effort raw `GET /api/sandbox` visibility poll (5 s cap) for persistent **Sandboxes** (`SandboxKind::Sandbox` only) after reaching `started`, returning `Ok(info)` cleanly if the visibility cap elapses or a transient list-poll error occurs.
- **States & Archival:**
  - `SandboxState` enum includes `creating`, `restoring`, `started`, `starting`, `stopped`, `stopping`, `archived`, `archiving`, `snapshotting`, `paused`, `pausing`, `resuming`, `resizing`, `destroying`, `destroyed`, `error`, `build_failed`.
  - **Live measurements:** `POST /api/sandbox/{id}/stop` took **1.7 s**; `POST /api/sandbox/{id}/archive` took **14.5 s**; `POST /api/sandbox/{id}/start` **natively unarchived and started** the archived Sandbox (`archived -> restoring -> started`) in **3.4 s**.
- **Resize (`POST /api/sandbox/{id}/resize`):** Present in the OpenAPI spec (`{ cpu?, memory?, disk? }`), but **returned `HTTP 404 Cannot POST /api/sandbox/{id}/resize` on live Daytona Cloud `v0.238.0`**. `DaytonaProvider::probe` reports `supports_resize: false`; `resize_sandbox` still calls the endpoint (for self-hosted or org-enabled deployments) and maps `404`/`403` to `ProviderError::Unsupported` pointing to `[resources]` + `offrig sandbox reset` / `--recreate`.

### 5. Short-Lived SSH Gateway & 8-Bit Cleanliness
- **`POST /api/sandbox/{id}/ssh-access?expiresInMinutes=<5..=1440>` (`200 OK`):**
  - Live-verified both `5` and `1440` minute bounds (`200 OK`).
  - Returns `{ id, sandboxId, token, expiresAt, createdAt, updatedAt, sshCommand }` (for example `"ssh <token>@ssh.app.daytona.io"`).
- **Live-verified SSH gateway behavior (`ssh.app.daytona.io:22`):**
  - Accepts `PubkeyAuthentication no` + `IdentityAgent none` + `IdentitiesOnly yes` + `BatchMode yes` + `ClearAllForwardings yes` + `ControlMaster no` (`rc = 0`, preventing local SSH key/agent exposure).
  - **100% 8-bit clean non-PTY binary stream:** `ssh -T -e none` passed all 276 test bytes (`OFFRIG\0\x01`, `0x00..=0xFF`, `~.`, `0x03`, `0x04`, `0x11`, `0x13`) with **exact byte-for-byte parity and zero stdout preamble**.
  - **Throughput:** Uploading a 2 MiB binary over SSH stdin with `sudo` atomic `mv` completed in **0.80 s (2.49 MiB/s)** with exact SHA-256 match.
  - **Security caveat:** OpenSSH prints the username (which is the secret SSH token) in stderr on auth errors; `DaytonaProvider` passes `<token>` only via a `0600` temp `-F ssh_config` inside a `0700` dir (never in `argv`) and redacts both `api_key` and `<token>` from all captured stderr and errors.

### 6. Container Runtime, Architecture, and DinD (`docker = "dind"`)
- **Runtime environment (live `us` container Sandbox):** `x86_64`, PID 1 is `/usr/local/bin/daytona sleep infinity`, Dockerfile `USER ubuntu` (`uid=1000`) is honored even when `Sandbox.user` reports `"daytona"`, cgroup v2 `/sys/fs/cgroup/memory.max` enforces exact requested memory (`4294967296` for 4 GiB), and passwordless `sudo` works.
- **`linux-vm` snapshots:** Unavailable in region `us` (`HTTP 400: Snapshot daytona-vm-small is not available in region us`).
- **DinD live-verified:** Inside a standard Daytona container Sandbox, `sudo` root holds all 41 Linux capabilities (`CapEff: 000001ffffffffff`), `/dev/fuse`, `/dev/net/tun`, and writable `/sys/fs/cgroup`. Installing Docker Engine + `iptables` + `fuse-overlayfs` in Layer 0 built in **48.6 s**, and `dockerd 29.1.3` started cleanly with **`Storage Driver: overlayfs`** and **`Cgroup Driver: cgroupfs`**.

### 7. Rust HTTP Client Compatibility
- `reqwest 0.13.5` (MSRV `1.85`, compatible with workspace `rust-version = "1.88"`, edition `2024`) uses feature **`rustls`** (`rustls-tls` was removed in `0.13`). Added to `crates/offrig` only (`default-features = false`, `features = ["rustls", "json", "stream"]`), keeping `offrigd` and `offrig-protocol` free of HTTP dependencies ([ADR-0001](../adr/0001-rust-workspace-for-cli-and-static-worker.md)).

## Sources

- Live API verification against `https://app.daytona.io/api` (`v0.238.0`) and `ssh.app.daytona.io:22` (2026-11-30)
- Live v0/v1 OpenAPI 3.0.0 specification embedded at `https://www.daytona.io/docs/en/tools/api/`
- Daytona Documentation (`https://www.daytona.io/docs`) and `github.com/daytona/clients`
- `daytonaio/daytona#5156` (`https://github.com/daytonaio/daytona/issues/5156`)
