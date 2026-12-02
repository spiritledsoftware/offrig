# Research & Design: E2B Platform Capabilities for `offrig` (`E2bProvider`)

Primary-source platform research and live-verified architectural design gathered on **2026-12-02** directly from E2B's live OpenAPI 3.0.0 specification (`e2b-dev/e2b/spec/openapi.yml`), `envd` OpenAPI & Protobuf specifications (`spec/envd/{envd.yaml,process/process.proto,filesystem/filesystem.proto}`), E2B's open-source control-plane/data-plane Go backend (`e2b-dev/infra`), official JS SDK (`e2b-dev/e2b/packages/js-sdk`), `e2b.dev/docs`, and a live 6-gate E2B Cloud Hobby verification spike to ground GitHub issue [#43](https://github.com/spiritledsoftware/offrig/issues/43) (part of [#28](https://github.com/spiritledsoftware/offrig/issues/28)).

> **Verification status (LIVE-VERIFIED 2026-12-02):** All API schemas, wire protocols, server-side validation rules, SQL queries, Firecracker kernel flags, **and all 6 Phase 1 live E2B Cloud verification gates** (Hobby tier, `envd v0.12.1`) have been verified end-to-end with guaranteed cleanup (`0` leftover sandboxes/templates/snapshots). Key live findings — notably edge buffering of `Process.StreamInput` (promoting coalesced `<= 1 MiB` unary `Process.SendInput` to primary), non-propagation of Build System 2.0 `ENV` steps to runtime `Process.Start` (solved via `/usr/local/lib/offrig/env.sh`), live confirmation of `memory: false` one-to-many **Snapshots** (`672 ms`), and full `dind` + bridge egress survival across pause/resume (`522 ms`) — are captured below, accepted in [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md), and implemented in `E2bProvider`.

---

## Primary Sources Inspected

- **`e2b-dev/e2b`** (commit `b0b52c8576a890b1d3c27bbc03b00f1d1aabee25`, 2026-12-02):
  - `spec/openapi.yml` (10,194 lines, OpenAPI 3.0.0, server `https://api.e2b.app`)
  - `spec/envd/envd.yaml`, `spec/envd/process/process.proto`, `spec/envd/filesystem/filesystem.proto`
  - `packages/js-sdk/src/{connectionConfig.ts,envd/{rpc.ts,streamingTransport.ts,http2.ts,versions.ts},sandbox/{sandboxApi.ts,commands/{index.ts,inputHandle.ts}},template/{buildApi.ts,dockerfileParser.ts,consts.ts,index.ts}}`
- **`e2b-dev/infra`** (commit `c26a7125d1ae6996a56f4d1441867d5e62a76227`, 2026-11-30):
  - `packages/envd/{main.go,pkg/version.go,internal/api/{auth.go,upload.go},internal/execcontext/context.go,internal/port/forward.go,internal/services/{cgroups/{cgroup2.go,memory.go},memlimit/memlimit.go,process/{service.go,start.go,input.go,handler/{handler.go,multiplex.go}}}}`
  - `packages/api/internal/{constants/templates.go,team/{limits.go,free_disk.go},template/register_build.go,handlers/{sandbox_create.go,sandbox_connect.go,sandbox_pause.go,sandbox_timeout.go,sandbox_get.go,sandboxes_list.go,snapshot_template_create.go,snapshot_template_list.go,template_request_build_v3.go,template_start_build_v2.go,template_delete.go,templates_list_v2.go,team_limits.go,timeout_helper.go,paused_expiry.go},db/queries/{get_team_templates_with_cursor.sql,snapshots/list_team_snapshot_templates.sql}}`
  - `packages/client-proxy/internal/proxy/proxy.go`, `packages/shared/pkg/{id/id.go,consts/{envd.go,sandboxes.go},proxy/{proxy.go,handler.go,host.go,stream_abort.go,pool/client.go}}`
  - `packages/orchestrator/pkg/template/build/{commands/{run.go,user.go,workdir.go,env.go},phases/base/{builder.go,provision.sh}}`
  - `firecracker/fc-kernels/configs/x86_64/6.1.190.config`
- **`e2b.dev/docs`:** Pricing, Hobby vs. Pro limits, lifecycle/auto-pause, templates, and networking documentation.

---

## Verified Control-Plane REST API Schemas & Behavior

### 1. Auth, Custom Endpoints (Cloud / BYOC / Self-Hosted), and `probe()`

- **API Key auth (`ApiKeyAuth`):** Header `X-API-Key: <api_key>` (default base URL `https://api.e2b.app`).
- **Domain / URL resolution (`connectionConfig.ts`):**
  - Default domain: `e2b.app` (env `E2B_DOMAIN`), yielding control-plane URL `https://api.<domain>` (overridable via `api_url` / `E2B_API_URL`) and sandbox data-plane URL:
    - On E2B Cloud domains (`e2b.app`, `e2b.dev`, `e2b.pro`): shared host `https://sandbox.<domain>` with routing headers `E2b-Sandbox-Id: <sandboxID>` and `E2b-Sandbox-Port: 49983` (pooling HTTP/2 connections across Sandboxes).
    - On BYOC / self-hosted domains: direct subdomain `https://49983-<sandboxID>.<sandboxDomain>` (using `Sandbox.domain` from the API response when non-null, else the configured `domain`), avoiding any dependency on `sandbox.<domain>` DNS (`connectionConfig.ts:575-581`, `packages/shared/pkg/proxy/host.go:17-51`).
    - Explicit `sandbox_url` (`E2B_SANDBOX_URL`) overrides both (useful for private proxies and offline mock-server contract tests; `host.go:57-61` also accepts header routing when the host is `localhost` or an IP address).
- **Idempotency & retry headers (`spec/openapi.yml`):**
  - `POST /v2/sandboxes`, `POST /sandboxes/{sandboxID}/snapshots`, `POST /v3/templates`, and `POST /v2/templates/{templateID}/builds/{buildID}` accept `Idempotency-Key` (`^[a-z0-9-]{1,255}$`) and return `Should-Retry: true | false` plus `Retry-After` (delta seconds) on `429` and transient `5xx`.
- **`probe()` auth trap (verified in `spec/openapi.yml:4996-5184`):**
  - `GET /health` requires **no authentication** (`200 OK`, `text/plain`) and therefore cannot validate `X-API-Key`.
  - `GET /unstable/teams/{teamID}/limits` (`TeamLimits`) does **not** accept `ApiKeyAuth` (`X-API-Key`) — it requires dashboard `Bearer` + `X-Team-ID` or Admin auth (`spec/openapi.yml:5158-5162`).
  - `GET /v2/sandboxes?limit=1` and `GET /v2/templates?limit=1` accept `X-API-Key` and verify reachability, API key validity, and team scope cleanly in `E2bProvider::probe`.

### 2. Plan Limits & Resource Validation Rules

From `packages/api/internal/constants/templates.go`, `packages/api/internal/team/{limits.go,free_disk.go}`, and `e2b.dev/docs`:

| Dimension | E2B API Hard Validation (`limits.go`) | E2B Cloud Hobby ($0/mo + $100 credit) | E2B Cloud Pro ($150/mo) |
| --- | --- | --- | --- |
| **vCPU (`cpuCount`)** | `1..=32`, **must be `1` or even** (`cpu == 1 \|\| cpu % 2 == 0`); default `2` | Up to `8` vCPU | `8+` vCPU (up to team `maxVcpu`) |
| **RAM (`memoryMB`)** | `>= 128` MiB, **must be even** (`memoryMB % 2 == 0`); default `1024` (stock `base` template uses `512`) | Up to `8192` MiB (`8 GiB`) | `8192+` MiB (up to team `maxRamMb`) |
| **Disk (`minFreeDiskMb`)** | `>= 0` MiB free space guaranteed **after** template build steps; never shrinks; no arbitrary total-disk knob | Up to `25 GiB` free / `10–25 GiB` root (verify live) | Up to `50 GiB` free / `20+ GiB` root |
| **Max Continuous Runtime** | `timeout` in seconds, `1..=maxLengthHours * 3600` (default `300` s on v2) | **1 hour** (`3600` s) per run before pause | **24 hours** (`86400` s) per run before pause |
| **Concurrent Sandboxes** | Team `concurrentSandboxes` | `10` | `100` (expandable) |
| **Paused Retention** | `pausedRetentionSeconds`: `null` (indefinite) or `3600..=3153600000` (1 h to 100 yr) | Indefinite by default | Indefinite by default |
| **Per-second Active Compute** | Billed only while `running` (`$0` while `paused`) | `$0.000014/vCPU-s` + `$0.0000045/GiB-s` | Same per-second compute rate |

- **Fixed-size vs. resizable templates (`register_build.go:582-747`, `spec/openapi.yml:1440-1454`):**
  - On fixed-size templates, `POST /v2/sandboxes` rejects any `cpuCount` or `memoryMB` that differs from the template's baked values.
  - E2B's backend has `maxCpuCount` and `maxMemoryMB` (128 MiB virtio-mem hotplug slots) for resizable templates, **gated by `featureflags.ResizableTemplatesFlag`** (`register_build.go:603,682`), and memory can only grow (never shrink) while disk cannot be resized per Sandbox. `E2bProvider` therefore defaults to `supports_resize: false` and scopes Layer-0/Layer-1 **Snapshots** by resource profile (just like `DaytonaProvider` in [`ADR-0013`](../adr/0013-daytona-provider-name-encoded-snapshots-and-lazy-worker-lifecycle.md)).

### 3. Templates (Build System 2.0) vs. One-to-Many Persistent Snapshots

Verified from `packages/api/internal/handlers/{template_request_build_v3.go,template_start_build_v2.go,template_delete.go,templates_list_v2.go,snapshot_template_create.go,snapshot_template_list.go}` and their SQL queries:

- **Shared backing table, split listing endpoints:**
  - Templates built via `POST /v3/templates` have `envs.source = 'template'` and are returned by **`GET /v2/templates`** (cursor-paginated via `limit` `1..=100` + `X-Next-Token` header; `GET /templates` is deprecated and errors above 5,000 items).
  - Persistent one-to-many snapshots created via `POST /sandboxes/{sandboxID}/snapshots` have `envs.source = 'snapshot_template'` and are returned by **`GET /snapshots`** (cursor-paginated via `limit` `1..=100` + `X-Next-Token`).
  - **Neither templates nor snapshot templates have a `labels`/`metadata` field.** Cross-laptop self-describing inventory (`ADR-0003`) therefore uses a **reversible name-encoded Snapshot grammar** in the alias.
  - **Exact alias/tag validation (`packages/shared/pkg/id/id.go:17-18`, `spec/openapi.yml:3297`):**
    - `name` max length: `128` chars (supports optional `<team-slug>/` namespace and `:tag`; default tag is `default`).
    - Alias characters: **`^[a-z0-9-_]+$`** (lowercase ASCII letters, digits, `-`, `_`; **no dots `.`**, uppercase is lowercased).
    - Tag characters: `^[a-z0-9-_.]+$` (cannot be a UUID).
- **Template Build v3 flow (`CuratedDefault`, `CuratedDerived`, `CustomImage`, self-contained `CustomDockerfile`):**
  1. `POST /v3/templates` (`202 Accepted`) with `{ name, cpuCount, memoryMB, minFreeDiskMb? }` -> `{ templateID, buildID, names, tags, public }`. Calling with an existing team-owned alias reuses `templateID` and creates a new `buildID`.
  2. (Optional, only if using `COPY` steps) `GET /templates/{templateID}/files/{sha256}` (`201 Created`) -> `{ present, url, headers }`, then `PUT` gzipped tar with explicit `Content-Length` (no chunked transfer encoding on S3 presigned URLs, per `buildApi.ts:157-161`).
  3. `POST /v2/templates/{templateID}/builds/{buildID}` (`202 Accepted`) with `{ fromImage | fromTemplate, steps: [{ type: "RUN"|"ENV"|"USER"|"WORKDIR"|"COPY", args, filesHash?, force? }], force? }`.
     - E2B's builder (`phases/base/provision.sh`) pulls the OCI image (supporting standard Linux distros with `/etc/os-release`), installs `systemd`/init and `envd`, sets `/dev/fuse` to `0666`, runs the `steps` with per-step layer caching, and finalizes the Firecracker template.
     - `CuratedDerived` can pass `fromTemplate: "<curated_default_alias>"` to layer directly on top of the cached `CuratedDefault` **Base Snapshot**!
  4. Poll `GET /templates/{templateID}/builds/{buildID}/status?logsOffset=<n>&limit=100` until `status` is `"ready"` or `"error"` (draining trailing `logEntries` on terminal status; error details live in `reason: { message, step, logEntries }`).
- **One-to-many Snapshot capture (`POST /sandboxes/{sandboxID}/snapshots`):**
  - Request schema (`SandboxSnapshotRequest`): **`{ name?: string, memory?: boolean }`** (note: the REST wire field is boolean `memory`, defaulting to `true`; the JS SDK's `mode: "filesystem"` maps to `memory: false`!).
  - **Synchronous `201 Created`:** Captures while the source **Sandbox** stays running and returns `SnapshotInfo { snapshotID, names }`. Reusing an existing `name` adds a new build to the existing snapshot template (atomic overwrite of `:default`).
  - **Feature-flag gate on `memory: false` (`snapshot_template_create.go:303-326`):** When `FilesystemOnlyCheckpointFlag` is disabled for a team, `memory: false` returns **`HTTP 400`** with `error_code: "snapshot_filesystem_only_disabled"` (`"Snapshots without memory (memory: false) are not enabled for this team; a full snapshot still works"`). Nodes below the orchestrator floor return **`HTTP 409`** with `error_code: "snapshot_filesystem_only_unsupported_node"`.
  - **Primary-source `BaseBuilder`, `finalize`, & `GET /v2/templates/{alias}` findings (verified in `e2b-dev/infra` + live Phase 1 spike):**
  - `packages/orchestrator/pkg/template/build/phases/base/builder.go:47,187,356` hardcodes `const defaultUser = "root"` and copies **only** OCI `Config.Env` (`oci.ParseEnvs(envsImg.Env)`), discarding OCI `Config.User` and `Config.WorkingDir`. Bare `CustomImage` (`fromImage`) therefore executes as `root`, whereas explicit `USER` steps in `CustomDockerfile` invoke `commands/user.go` (`saveUserMeta`) and preserve the declared user (live-verified: `node:22-bookworm` + `USER node` -> `1000:1000:node:/home/node`).
  - `packages/orchestrator/pkg/template/build/phases/finalize/builder.go` + live Gates 3c/4a confirm Build System 2.0 `ENV` steps apply only during build steps / `StartCmd` and do **NOT** populate `envd`'s runtime `Process.Start` environment (`OFFRIG_IN_SANDBOX=unset`, `SPIKE_LIT=unset`). Layer-0 builds therefore persist all effective `ENV` pairs into `/usr/local/lib/offrig/env.sh`, sourced by `open_worker_stream` right before `exec offrigd worker` (matching `BoatProvider`).
  - `packages/orchestrator/pkg/template/build/commands/env.go:65-75` evaluates `ENV` step values inside shell double-quotes (`printf "%s" "<escaped>"`), expanding `$VAR`; literal `$` and backticks in parsed `CustomDockerfile` `ENV` values must therefore be escaped (`\$`, `` \` ``) while leaving intentional runtime references such as `$PATH` unescaped.
  - `packages/api/internal/handlers/template_info.go` and `get_team_template_info.sql.go` (live-verified in Gate 2) confirm `GET /v2/templates/{aliasOrID}` (rejecting `:tag`) queries `WHERE e.id = $1 AND e.team_id = $2 AND e.source IN ('template', 'snapshot_template')` and returns `TemplateV2` (`createdAt`, `updatedAt`, `buildStatus`, `defaultBuild.{createdAt, cpuCount, memoryMB, diskSizeMB, envdVersion}`), enabling both O(1) `lookup_base_snapshot` and bounded-concurrency hydration of `Deps`/`Saved` snapshots returned by `GET /snapshots`.
  - `e2b-openapi.yml:3297` enforces `maxLength: 128` on `TemplateBuildRequestV3.name` (bare alias; `SandboxSnapshotRequest.name` has no OpenAPI `maxLength`), and both handlers extract bare `alias := id.ExtractAlias(identifier)` while storing `team.Slug` separately in `namespace` — confirming bare `offrig-saved-...` aliases (`<= 53 + 63 = 116 <= 128` chars) never collide with `<team-slug>/`.
- **Snapshot & Template Deletion (`DELETE /templates/{templateID}`):**
  - Used for **both** templates and snapshots (`sdk/sandbox/sandboxApi.ts:2108-2121`). Accepts raw `templateID` or `namespace/alias` (optional `:tag` is stripped by `id.ParseName`).
  - Returns `204 No Content` on success, `404` when absent, and **`HTTP 400`** (not `409`) when referenced by running or paused **Sandboxes** (`template_delete.go:111-133`: `"cannot delete template '...' because there are running/paused sandboxes using it"`) -> map to `ProviderError::SnapshotInUse`.

### 4. Sandbox Lifecycle, Metadata, Pause/Resume, and Fixed Deadlines

- **Create (`POST /v2/sandboxes`, `201 Created` -> `Sandbox`):**
  - `POST /sandboxes` is deprecated; use `POST /v2/sandboxes` (`NewSandboxV2`).
  - Accepts `templateID` (works for both Layer-0 templates and Layer-1/Saved snapshot templates), `timeout` (seconds, `>= 1`, default `300`), `autoPause` (`bool`), `autoPauseMemory` (`bool`, default `true`; `false` requires `autoPause: true` and cannot combine with `autoResume: { enabled: true }`), `autoResume: { enabled: bool }`, `pausedRetentionSeconds` (`null` or `3600..=3153600000`), `metadata: Record<string, string>`, `network: { allowPublicTraffic?, exposeLocalhostPorts?, ... }`.
  - Response (`Sandbox`) returns `sandboxID`, `templateID`, `alias`, `envdVersion`, **`envdAccessToken`** (secret!), `trafficAccessToken` (secret!), `domain`, `cpuCount`, `memoryMB`.
- **List (`GET /v2/sandboxes`, `200 OK` -> `ListedSandbox[]` + `X-Next-Token`):**
  - `GET /sandboxes` is deprecated and returns `400` above 5,000 running sandboxes; use `GET /v2/sandboxes`.
  - When `state` is omitted, returns **both `running` and `paused`** sandboxes (`sandboxes_list.go:420-426`).
  - Supports `?metadata=` filtering (URL-encoded `k=v&...`), `?state=running,paused`, `?limit=100`, `?nextToken=...`.
  - **Important omission:** `ListedSandbox` does **not** include `envdAccessToken` or `domain`; `GET /sandboxes/{sandboxID}` (`SandboxDetail`) returns both (plus `lifecycle`, `pauseMode`, `pausedRetentionSeconds`, `expiresAt`, `envdUnresponsiveAtPause`).
- **Pause (`POST /sandboxes/{sandboxID}/pause`):**
  - Optional body `{ memory?: bool, requireHealthyGuest?: bool }` (`memory` defaults to `true`).
  - `204 No Content` on success; **`409` requires body disambiguation (`sandbox_pause.go:126-146,316-319`):** `"already paused"` is idempotent `Ok(())`, `"was resumed while it was being paused"` (`ErrExecutionChanged`) must retry rather than falsely reporting stopped, and `"while in 'pausing' state"` polls `GET /sandboxes/{id}` until `state == "paused"`; `503` when transitioning/busy/unresponsive guest (`requireHealthyGuest` or `memory: false`); `429` with `Retry-After` on pause rate limit.
- **Resume / Connect (`POST /v2/sandboxes/{sandboxID}/connect`):**
  - `POST /sandboxes/{sandboxID}/resume` and `POST /sandboxes/{sandboxID}/connect` are deprecated; use **`POST /v2/sandboxes/{sandboxID}/connect`** with `{ timeout?, memory? }`.
  - Idempotent: returns **`200 OK`** if already running (extending TTL only) or **`201 Created`** if resumed from `paused` (returning fresh `Sandbox` with `envdAccessToken` and `domain`), and internally waits up to 3 attempts if the sandbox is mid-transition (`sandbox_connect.go:121-189`).
  - **Unresponsive-guest recovery:** If paused while `envd` was unresponsive (`envdUnresponsiveAtPause == true`), plain connect returns `409` with `error_code: "sandbox_snapshot_guest_agent_unresponsive"`; retrying with `{ timeout, memory: false }` cold-boots cleanly from disk without needing any feature flag (`spec/openapi.yml:1600-1603`).
- **Fixed deadline & Lease Refresh (`POST /sandboxes/{sandboxID}/timeout`):**
  - `timeout` sets a fixed `endAt = now + timeout`; `envd` traffic does **not** extend `endAt`.
  - `POST /sandboxes/{sandboxID}/timeout` with `{ timeout: <secs> }` resets `endAt` (up to the team's `maxLengthHours` continuous-runtime limit from `startedAt`) and returns `204 No Content`.
  - Maps cleanly onto the existing `Provider::lease_refresh_interval` / `Provider::refresh_lease` seam ([`ADR-0016`](../adr/0016-boat-provider-vm-snapshots-lease-refresh-and-ssh-key-isolation.md)), refreshing **only** during active holds (`Run`, `offrig shell`, `offrig sandbox forward`, Layer-1 builder) and never during warm idle **Local daemon** pooling.
- **Delete (`DELETE /sandboxes/{sandboxID}`):**
  - Permanently deletes both `running` and `paused` sandboxes (`204 No Content`, `404` -> `SandboxNotFound`).

---

## Verified `envd` Wire Protocol (`v0.12.1`) & `open_worker_stream` Analysis

### `envd` Data-Plane Protocol (Verified in `packages/envd/` & `packages/shared/pkg/proxy/`)

- **Port & auth:** `envd` listens on port **`49983`** inside every microVM.
  - Authentication: `X-Access-Token: <envdAccessToken>` (validated in constant time via `api/auth.go:47-86`; `GET /health` is unauthenticated).
  - Target OS user on `Process.Start`: HTTP Basic header `Authorization: Basic <base64("<username>:")>` (`envd/rpc.ts:294-314`; e.g., `root:` or `ubuntu:`).
- **Binary file upload (`POST /files`):**
  - Since `envd v0.5.7`, `POST /files?path=<urlencoded>&username=root` accepts raw **`Content-Type: application/octet-stream`** (`upload.go:358,416-451`, writing directly to disk via `file.ReadFrom(body)` with zero multipart/base64 overhead) and optionally decompresses `Content-Encoding: gzip` (`upload.go:304`). Because `crates/offrig/Cargo.toml` does not depend on `flate2` (preserving **ADR-0019**'s zero-new-crates rule), `E2bProvider` uploads static musl `offrigd` (~2–3 MiB, cold start only) as raw uncompressed `application/octet-stream` over a dedicated `.http1_only()` `reqwest::Client` (`sdk/envd/http2.ts:99-107`) to a same-filesystem temp path `/usr/local/lib/offrig/.offrigd.tmp.<nonce>` (`EnsureDirs` creates the parent dir), followed by atomic `chown 0:0 && chmod 0755 && mv -f` under in-process + guest `flock` (`9>&-`).
- **Process streaming RPCs (`spec/envd/process/process.proto`):**
  - `POST /process.Process/Start` (server-streaming, `Content-Type: application/connect+proto`, `Connect-Protocol-Version: 1`):
    - Request: `StartRequest { process: { cmd, args, envs, cwd }, stdin: true }` (`stdin` = field `4`, tag `0x20 0x01`).
    - Headers: `Keepalive-Ping-Interval: 25` (server emits `ProcessEvent.KeepAlive` frames every 25 s when idle, keeping GCP LB 600 s / `client-proxy` 610 s / `envd` 640 s connections alive indefinitely); **omit `Connect-Timeout-Ms`** so `determineTimeoutFromHeader` returns `0` (no process kill timeout, `start.go:42,229-242`); **omit `Connect-Accept-Encoding`** so compressed `0x01`/`0x03` frames are never negotiated.
    - Response stream: 5-byte Connect envelopes (`[flags: 1B][len: 4B big-endian][payload]`, inbound cap `4 MiB`, where `flags = 0x00` is protobuf `StartResponse` and `flags = 0x02` is JSON `EndStreamResponse`).
    - First event is `StartEvent { pid }`; subsequent events carry raw 8-bit `DataEvent { stdout: bytes | stderr: bytes }` read in 32 KiB chunks from Linux `os.Pipe()` (`handler.go:34,354-388`); terminal event is `EndEvent { exit_code (ZigZag sint32), exited, status, error }`.
  - `POST /process.Process/StreamInput` *(rejected after Phase 1 live spike)*: Although `envd` and `client-proxy` implement client-streaming `StreamInput`, live testing on 2026-12-02 proved E2B Cloud's edge load balancer buffers the **entire** `StreamInput` request body until `END_STREAM` across HTTP/2 `connect+proto`, HTTP/2 `connect+json`, HTTP/1.1 chunked, and direct `49983-<id>.e2b.app` subdomains — preventing incremental interactive stdin delivery.
  - `POST /process.Process/SendInput` *(primary stdin transport, `Content-Type: application/proto`, `Connect-Protocol-Version: 1`)*: Strictly serialized one-in-flight unary POST with greedy `try_recv` write coalescing up to **`1 MiB`** (`UNARY_COALESCE_MAX_BYTES = 1024 * 1024`). Live-verified on E2B Cloud: ~175 ms interactive round-trip latency, exact 276-byte control vector and 16 MiB SHA-256 binary parity (`1.81 MiB/s` at 1 MiB chunks vs. `0.97 MiB/s` at 512 KiB vs. `0.35 MiB/s` at 128 KiB), and 100% immune to proxy client-streaming buffering.
  - `POST /process.Process/CloseStdin` (unary, `Content-Type: application/proto`, `Connect-Protocol-Version: 1`, `envd >= 0.5.2`): closes the child's stdin pipe (`EOF`).
  - `POST /process.Process/SendSignal` (unary): sends `SIGNAL_SIGTERM (15)` or `SIGNAL_SIGKILL (9)` by `pid`.
  - **Proxy behavior (`packages/shared/pkg/proxy/{proxy.go,handler.go,stream_abort.go}`):**
    - `client-proxy` enables `h2c` on its frontend (`proxy.go:85`) and `http.NewResponseController(w).EnableFullDuplex()` (`handler.go:274`), converting mid-stream upstream drops into a clean Connect `0x02` `EndStreamResponse` (`code: "unavailable"`).
    - **Process teardown subtlety (`start.go:39-41`, `handler.go:365`):** Cancelling the `Start` HTTP stream does **not** kill the child process (and `stdout.Read` keeps draining into a no-subscriber sink), nor does ending `StreamInput` close stdin. Therefore `E2bWorkerStream::drop` spawns a non-blocking 5 s teardown task calling `CloseStdin(pid)` (2.5 s), followed by a 500 ms grace wait + best-effort `SendSignal(pid, SIGTERM)` (or immediate `SIGTERM` if `CloseStdin` fails with non-`not_found`).

### Transport Comparison for `open_worker_stream`

| Criterion | **Option A: `envd` Connect-RPC (`Start` + coalesced `SendInput` + `CloseStdin`)** *(Accepted & Live-Verified)* | **Option B: Exposed Sandbox Port Tunnel (WebSocket / HTTP Upgrade)** |
| --- | --- | --- |
| **`crates/offrigd` / `offrig-protocol` impact (`ADR-0001`, `ADR-0002`)** | **Zero** — runs existing `offrigd worker` over stdio pipes; no network server in `offrigd`. | **High** — requires adding an HTTP/WS listener + token auth inside static `offrigd` or a sidecar relay. |
| **8-bit binary cleanliness** | **100% raw binary** (live-verified 276 B control vector + 16 MiB SHA-256 parity). | 100% raw binary (WS binary frames). |
| **Backpressure** | **End-to-end:** `stdout.Read` -> `MultiplexedChannel` (64×32 KiB) -> HTTP/2 flow control; serialized unary `SendInput` (`<= 1 MiB`) -> `mpsc(16)` -> `duplex(256 KiB)`. | End-to-end TCP/WS flow control, but passes through an extra `socat` hop if bound to loopback. |
| **Latency & throughput (live-verified)** | 1-RTT `Start` (`181 ms` to `WorkerSession::connect`), ~`175 ms` interactive RTT, `1.81 MiB/s` bulk write (`1 MiB` coalescing), > `130 s` idle keepalive survival. | Adds up to **1,000 ms + `socat` spawn** discovery lag on loopback (`envd/main.go:47`, `pool/client.go:77`) unless bound to `0.0.0.0`, plus still requires `envd` `Process.Start` to bootstrap. |
| **Security & network policy** | Authenticated via `X-Access-Token` over HTTPS; live-verified with `allowPublicTraffic = false` (`403` on public ports). | Exposes a public sandbox port URL unless `allowPublicTraffic = false` + `trafficAccessToken` is enforced; breaks if port ingress is restricted. |
| **Rust dependency footprint (`crates/offrig` only)** | **Zero new crates** — enable `"http2"` on existing `reqwest 0.13` + ~200 LOC safe-Rust Connect-proto codec (`e2b_connect.rs`). | Reuses existing `tokio-tungstenite` in `crates/offrig`, but bloats `offrigd`. |

**Decision:** Use **Option A (`envd` Connect-RPC server-streaming `Process.Start` + serialized coalesced `<= 1 MiB` unary `Process.SendInput` + `CloseStdin`/`SendSignal`)**, strictly inside `crates/offrig` ([`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md)).

---

## Verified Firecracker Guest Runtime, Cgroup v2 (`memory_guard`), & DinD

### 1. Cgroup v2 `memory_guard` & Telemetry Trap (Critical Primary-Source Finding)

From `packages/envd/main.go:606-625`, `packages/envd/internal/services/cgroups/cgroup2.go`, `packages/envd/internal/services/memlimit/memlimit.go:65-72`, and `crates/offrigd/src/{memory_guard.rs:54-95,telemetry.rs:6-7}`:

- Inside an E2B Firecracker microVM, `/sys/fs/cgroup` is the **VM root cgroup** (which on Linux cgroup v2 has **no** `memory.max` and **no** `memory.current`).
- `envd` creates `/sys/fs/cgroup/user` and spawns every non-PTY user process inside it with:
  ```text
  memory.max = memory.high = MemTotal - min(MemTotal / 8, 128 MiB)
  ```
  - On a **512 MiB** or **1024 MiB** VM, `envd` sets `/sys/fs/cgroup/user/memory.max` to **87.5% of `MemTotal`**.
  - On a **4096 MiB** VM, `envd` sets it to **~96.9% of `MemTotal`**.
- **Gap in current `offrigd`:** `LinuxMemoryPlatform` hardcodes `/sys/fs/cgroup/memory.max` and falls back to `/proc/meminfo` (`100%` of `MemTotal`), and `RunTelemetrySampler` hardcodes `/sys/fs/cgroup/memory.current` and `/sys/fs/cgroup/cpu.stat`. On E2B:
  1. On `<= 1 GiB` VMs, `envd`'s 87.5% cgroup kernel OOM killer would fire **before** `offrigd`'s 90%/95% `/proc/meminfo` guard.
  2. `RunTelemetrySampler` would report `peak_memory_bytes: None` and `cpu_ms: None`.
- **Zero-dependency fix in `crates/offrigd` (preserves `ADR-0001`):** Resolve the process's own unified cgroup v2 path from `/proc/self/cgroup` (`0::<rel_path>` -> `/sys/fs/cgroup/<rel_path>`, falling back to `/sys/fs/cgroup` when `rel_path == "/"`). This is a strict no-op on Docker/Daytona/Cloudflare containers (`0::/`), preserves `/proc/meminfo` fallback on unthrottled KVM VMs (Boat), and makes both `memory_guard` and `RunTelemetrySampler` read `/sys/fs/cgroup/user/*` natively on E2B!

### 2. Nested Docker (`docker = "dind"`) Kernel Feasibility

Verified in `e2b-dev/infra/firecracker/fc-kernels/configs/x86_64/6.1.190.config`:
- **All required kernel features are compiled in (`=y`):** `CONFIG_OVERLAY_FS=y`, `CONFIG_FUSE_FS=y`, `CONFIG_EXT4_FS=y`, `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_CGROUP_FREEZER=y`, `CONFIG_BLK_CGROUP=y`, `CONFIG_BRIDGE=y`, `CONFIG_BRIDGE_NETFILTER=y`, `CONFIG_VETH=y`, `CONFIG_IP_NF_IPTABLES=y`, `CONFIG_IP_NF_NAT=y`, `CONFIG_NF_NAT=y`, `CONFIG_NF_TABLES=y`, `CONFIG_NETFILTER_XT_MATCH_ADDRTYPE=y`, `CONFIG_NETFILTER_XT_MATCH_CONNTRACK=y`, `CONFIG_USER_NS=y`, `CONFIG_PID_NS=y`, `CONFIG_NET_NS=y`, `CONFIG_IPC_NS=y`, `CONFIG_UTS_NS=y`, `CONFIG_SECCOMP=y`, `CONFIG_TUN=y`.
- `envd`'s `/freeze` hierarchy walker even explicitly notes `docker pause` cgroup interactions (`envd.yaml:702`), and `provision.sh` configures `/dev/fuse` `0666`.
- **`docker = "host"`** is refused upfront with `ProviderError::Unsupported` (`ADR-0005`).
- **`docker = "dind"`** feasibility is high, subject to Phase 1 live verification of `dockerd` startup under `offrigd supervisor --background --dind` inside `/sys/fs/cgroup/user` (checking `overlay2` vs `fuse-overlayfs`, iptables/nftables bridge egress, and pause/resume survival).

### 3. RAM-Only Secret Registry vs. `memory: true` Snapshots (`ADR-0005`, `ADR-0014`)

- `offrigd supervisor` holds injected secret patterns (`RunStart.secrets` and `0x04` minted git tokens) exclusively in RAM (`ADR-0014`).
- Taking a **one-to-many Snapshot** (`POST /sandboxes/{id}/snapshots`) with **`memory: false`** runs `envd` `/fsfreeze` (`FIFREEZE`) and persists **only the ext4 filesystem** — guaranteeing zero RAM-resident secret patterns or stale processes ever enter a shared **Deps Snapshot** or **Saved Snapshot**.
- **Risk if `FilesystemOnlyCheckpointFlag` is disabled on E2B Cloud:** Taking a `memory: true` snapshot while `offrigd supervisor` is running would persist guest RAM (including `supervisor`'s in-RAM secret pattern table and open sockets) into E2B snapshot storage. Therefore **Phase 1 Gate 1/2** verifies `memory: false` first, and per [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md) `capture_snapshot` **never** silently downgrades to `memory: true` on `400 snapshot_filesystem_only_disabled` or `409 snapshot_filesystem_only_unsupported_node`.

---

## `E2bProvider` Architectural Design

### Configuration & Credentials (`RigProviderConfig::E2b`)

```toml
# ~/.config/offrig/config.toml
[rigs.e2b]
provider = "e2b"
api_key = { env = "E2B_API_KEY" }   # default if omitted; supports env/file/cmd SecretResolver
# domain = "e2b.app"                # optional (env E2B_DOMAIN; default "e2b.app")
# api_url = "https://api.e2b.app"   # optional BYOC/self-hosted override (env E2B_API_URL)
# sandbox_url = "..."               # optional data-plane override (env E2B_SANDBOX_URL)
# paused_retention_days = 30        # optional; omitted => indefinite retention (null)
idle_minutes = 15                   # default remote idle timeout (clamped to plan max)
```

- `ContainerRuntimeKind::E2b` (`"e2b"`).
- `ProviderRuntimeEnv` adds `e2b_api_url_env: Option<String>`, `e2b_domain_env: Option<String>`, `e2b_sandbox_url_env: Option<String>`, and `e2b_api_key: Option<SecretValue>` (resolved strictly in CLI via `LocalSecretResolver`, sent in memory over `0600` `daemon.sock`, hashed into `DefaultProviderFactory`'s salted BLAKE3 `credential_tag`, never persisted or echoed).
- `RigConfig::endpoint_fingerprint` hashes `(api_url, domain, sandbox_url, api_key.descriptor())` — strictly non-secret (`ADR-0013`).
- `E2B_API_KEY`, `envdAccessToken`, and `trafficAccessToken` are redacted **before** 512-char truncation across all error strings, `Debug` impls, and assembled stderr rings (`trafficAccessToken` is never cached).
- `idle_minutes = 0` and `idle_minutes > 1440` are rejected upfront across user config validation (`[rigs.<name>].idle_minutes` and `offrig rig add --provider e2b`), `validate_run_activation`, and `E2bProvider` (naming E2B's 1 h Hobby / 24 h Pro continuous-runtime cap). `paused_retention_days` is validated in `1..=36500` (`* 86_400` s; omitted -> indefinite `null`).
- `offrig rig add <name> --provider e2b` reuses `--api-key-env`/`--api-key-file`, `--api-url`, `--idle-minutes`, `--default`, `--no-probe`, `--force` and adds `--domain`, `--sandbox-url`, and `--paused-retention-days`.
- Runtime timeout/pagination overrides: `OFFRIG_E2B_HTTP_TIMEOUT_SECS` (`30`), `OFFRIG_E2B_BUILD_TIMEOUT_SECS` (`1800`), `OFFRIG_E2B_SNAPSHOT_TIMEOUT_SECS` (`600`), `OFFRIG_E2B_SANDBOX_TIMEOUT_SECS` (`180`), `OFFRIG_E2B_ENVD_TIMEOUT_SECS` (`60`), `OFFRIG_E2B_DIND_TIMEOUT_SECS` (`120`), and `OFFRIG_E2B_MAX_PAGES` (`50`).

### Reversible Snapshot Naming Grammar (`<= 128` chars, `^[a-z0-9-_]+$`)

All `offrig`-managed E2B templates and snapshot templates encode their inventory metadata reversibly in their alias (keeping `<alias>` well below `128 - len(team_slug) - 1`, using `amd64`/`arm64`, 12-hex hash prefixes matched by `provider::hash_prefix_matches`, and 8-hex `repo_id_hash8` matched by `provider::repo_id_matches`):

| Kind | E2B Resource | Alias Pattern | Example (Length) |
| --- | --- | --- | --- |
| **Base Snapshot** | Template (`POST /v3/templates`) | `offrig-base-<arch>-<env12>-c<cpu>m<mem_mib>d<disk_mib>` | `offrig-base-amd64-a1b2c3d4e5f6-c2m4096d0` (40) |
| **Deps Snapshot** | Snapshot Template (`POST /sandboxes/{id}/snapshots`) | `offrig-deps-<arch>-<env12>-<lock12>-c<cpu>m<mem_mib>d<disk_mib>-<repo8>` | `offrig-deps-amd64-a1b2c3d4e5f6-9876543210ab-c2m4096d0-deadbeef` (62) |
| **Saved Snapshot** | Snapshot Template (`POST /sandboxes/{id}/snapshots`) | `offrig-saved-<arch>-<env12\|none>-<lock12\|none>-<repo8\|none>-<name>` | `offrig-saved-amd64-a1b2c3d4e5f6-9876543210ab-deadbeef-debug_1` (61) |

- Default resources when unspecified: **`2 vCPU / 4096 MiB RAM`** (`d0` = team default free disk).
- User-chosen `offrig snap save <name>` names are validated upfront in `validate_saved_snapshot_name`: `1..=63` chars matching `^[a-z0-9][a-z0-9_-]*$` (preventing E2B's `^[a-z0-9-_]+$` rejection after waking a stopped **Sandbox**).
- Non-`offrig` templates and snapshots are ignored by `list_snapshots`, so `offrig snap ls` and `offrig snap prune` never touch user-managed E2B resources.

### Complete `Provider` Trait Method Mapping (Aligned with #39)

| `Provider` Method | E2B Primitives & Contract Behavior |
| --- | --- |
| `probe(&self)` | `GET /v2/sandboxes?limit=1` + `GET /v2/templates?limit=1` (`X-API-Key`). Returns `RigCapabilities { arch: X86_64, runtime_kind: E2b, rootless: Some(false), supports_dind: true, supports_host_docker: false, supports_resize: false, supports_live_snapshot: true, max_cpu: Some(32), max_memory_mib: None, max_disk_mib: None }` (`supports_dind: true` live-verified in Gate 4). |
| `lookup_base_snapshot(&self, spec)` | **Implemented explicitly (#39).** Validates `spec.arch`, `docker_mode` (refuses `DockerMode::Host`), `build` strategy (refuses multi-stage `FROM`, local/remote `COPY`/`ADD`, `RUN --mount=`, `SHELL`, `ONBUILD`, `HEALTHCHECK`, `STOPSIGNAL` in `CustomDockerfile`), and E2B resource rules (`cpu` 1 or even `<= 32`, `memory_mib` `>= 256` even) **before** network calls. Returns `Ok(None)` if `spec.force_rebuild`. Queries `GET /v2/templates/{bare_alias}`, returning `Ok(Some(SnapshotRef))` only when `buildStatus == "ready"` and `defaultBuild` exists. |
| `ensure_base_snapshot(&self, spec)` | Calls `lookup_base_snapshot`; on hit returns cached `SnapshotRef`. Otherwise builds via E2B Build System 2.0 (`POST /v3/templates` omitting `minFreeDiskMb` when `d0` -> `POST /v2/templates/{id}/builds/{buildID}` -> poll `GET /templates/{id}/builds/{buildID}/status` with `500 ms -> 2 s` backoff and 20-page terminal drain cap). Writes all effective `ENV` vars (`OFFRIG_IN_SANDBOX=1`, cache dirs, `PATH`, parsed `CustomDockerfile` `ENV`s) into `/usr/local/lib/offrig/env.sh` because E2B `finalize` does not persist template `ENV` steps to runtime `Process.Start`. `CuratedDefault` mirrors `base.ubuntu2404.Dockerfile` (`ubuntu` `1000:1000`); `CuratedDerived` layers via `fromTemplate` (reusing ready `CuratedDefault` unless `force_rebuild && no_cache`); `CustomImage` wraps under `root` (`0:0:root:/root` per E2B `BaseBuilder`); `CustomDockerfile` probes runtime user after explicit `USER` steps and escapes literal `\$`/backticks in `ENV` values. |
| `capture_snapshot(&self, sandbox_id, meta)` | Encodes reversible alias for `Deps` or `Saved` (rejecting unsupported kinds; caller has already run `SnapshotPrep` + `SecretScan`). Calls `POST /sandboxes/{sandbox_id}/snapshots` with `{ name, memory: false }` and `Idempotency-Key`. Retries bounded `429`/`503` (never when `Should-Retry: false`). Fails loud on `400 snapshot_filesystem_only_disabled` / `409 snapshot_filesystem_only_unsupported_node` (never silently capturing RAM). On Saved overwrite with changed metadata, captures new alias first then best-effort deletes the superseded alias. |
| `list_snapshots(&self, filter)` | Paginates `GET /v2/templates` (`limit=100`, `X-Next-Token`) for `Base` (`buildStatus == "ready"`) and `GET /snapshots` (`limit=100`, `X-Next-Token`) for `Deps`/`Saved` (stripping `<team-slug>/`, accepting untagged or `:default`, ignoring non-default tags and non-`offrig` entries). Filters by `kind`, `env_hash` (`hash_prefix_matches`), `lock_hash` (`hash_prefix_matches`), `repo` (`repo_id_matches`), `arch`, and `resources` (`normalize_resource_spec`), then hydrates matched `Deps`/`Saved` entries via `buffer_unordered(8)` calls to `GET /v2/templates/{bare_alias}` (gracefully degrading to `None` on `404`/omitted fields). |
| `delete_snapshot(&self, id)` | Calls `DELETE /templates/{id}` (stripping trailing `:<tag>` if present). Maps `204` -> `Ok(())`, `404` -> `ProviderError::SnapshotNotFound`, `400` matching `"sandboxes using it"` -> `ProviderError::SnapshotInUse`, and other `400`s -> `ProviderError::Other`. |
| `create_sandbox(&self, req)` | Validates `docker_mode != Host`, `idle_minutes` (`1..=1440`), and resources upfront. Calls `POST /v2/sandboxes` with `templateID: req.snapshot.id.0`, `timeout` (clamped at `min(idle_secs, 1800)` for ephemeral `Builder`/`Isolated`), `autoPause: req.kind == SandboxKind::Sandbox`, `autoPauseMemory: Some(true)` + `autoResume: { enabled: false }` (persistent), `pausedRetentionSeconds` (persistent, if configured), `network: { allowPublicTraffic: false }`, `metadata: dev.offrig.*` (including `dev.offrig.disk_mib` and immutable `dev.offrig.created_at`; `worktree_path`/`repo`/`snapshot` UTF-8 truncated to 256 B), and `Idempotency-Key`. Caches `(envdAccessToken, domain, envdVersion)` in memory and returns `SandboxInfo`. |
| `start_sandbox(&self, id)` | Calls `POST /v2/sandboxes/{id}/connect` with `{ timeout }`. On `200`/`201`, refreshes cached `(envdAccessToken, domain, envdVersion)` and returns `Ok(())`. On `409` with `error_code == "sandbox_snapshot_guest_agent_unresponsive"`, automatically retries once with `{ timeout, memory: false }` (cold-boot recovery from disk). On `404`, evicts cache and returns `ProviderError::SandboxNotFound` with `offrig sandbox reset` hint. |
| `stop_sandbox(&self, id)` | Calls `POST /sandboxes/{id}/pause` (`{ memory: true }`). Evicts `endpoint_cache`. Maps `204` -> `Ok(())`; disambiguates `409` (`"already paused"` -> `Ok(())`, `"was resumed while it was being paused"` -> retry, `"while in 'pausing' state"` -> poll `GET /sandboxes/{id}` until `paused`); bounded retries on `503` and `429` (`Retry-After`); `404` -> `ProviderError::SandboxNotFound`. |
| `delete_sandbox(&self, id)` | Calls `DELETE /sandboxes/{id}`. Evicts cached `envdAccessToken` and per-Sandbox locks. Maps `204` -> `Ok(())`, `404` -> `ProviderError::SandboxNotFound`. |
| `resize_sandbox(&self, id, resources)` | Validates `resources`, then returns `ProviderError::Unsupported { provider: "e2b", operation: "resize_sandbox" }` pointing to `[resources]` + `offrig sandbox reset` / `--recreate`. |
| `list_sandboxes(&self, filter)` | Paginates `GET /v2/sandboxes?metadata=dev.offrig.managed%3Dtrue&limit=100` (requesting both `running` and `paused`, with cursor-cycle and dedup guards). Maps E2B `running` -> `SandboxState::Running`, `paused` -> `SandboxState::Stopped`. Populates `resources.disk_mib` from `metadata["dev.offrig.disk_mib"]` (`0` -> `None`, never from total `diskSizeMB`). **Strictly obeys #39:** hides `Builder`/`Isolated` only when `!filter.include_ephemeral && filter.kind.is_none()`, and applies explicit `filter.kind`, `filter.worktree_hash`, and `filter.repo_id` client-side. |
| `open_worker_stream(&self, id)` | Ensures `(envdAccessToken, domain, envdVersion >= 0.5.7)` via single-flight cache refresh (`GET /sandboxes/{id}` on miss or `401`, max 1 retry). Runs 1-RTT warm `Process.Start` as `root` (`--fingerprint` + `probe-supervisor [--require-dind]` -> `OFFRIG_STREAM_GO` with `leftover` byte preservation -> sources `/usr/local/lib/offrig/env.sh` -> `exec offrigd worker` as runtime user). On `OFFRIG_NEED_SETUP:<bin>:<sup_flag>`, uploads raw uncompressed `offrigd` over `.http1_only()` `POST /files?path=/usr/local/lib/offrig/.offrigd.tmp.<nonce>&username=root`, installs atomically under in-process `Mutex` + guest `flock` (`9>&-`), starts detached `offrigd supervisor --background --idle-minutes 0 [--dind]` (logs to tmpfs `/run/offrig/supervisor.log`) + `wait-ready`, and retries warm connect once. Wraps server-streaming `Process.Start` (`Keepalive-Ping-Interval: 25`, omitted `Connect-Timeout-Ms`) + serialized coalesced `<= 1 MiB` unary `Process.SendInput` in `tokio::io::duplex(256 KiB)` with `mpsc(16)` backpressure, `16 KiB` redacted stderr ring, and non-blocking 5 s `Drop` `CloseStdin`/`SIGTERM` teardown. |
| `recreate_hint(&self, _)` | `Some("offrig sandbox reset".to_string())`. |
| `normalize_resource_spec(&self, spec)` | Fills default `2 vCPU / 4096 MiB` when `None` (keeping `disk_mib` as configured) so drift checks compare normalized E2B profiles consistently. |
| `tracks_disk_resources(&self)` | Returns `true` (default `false` on `Provider`), consulted by `runner.rs` so `unset -> Some(disk_mib)` drift is caught cleanly without fabricating a tier-dependent `RigCapabilities.max_disk_mib`. |
| `lease_refresh_interval(&self)` | Returns `Some(Duration::from_secs((timeout_secs / 3).clamp(30, 300)))` (default `5 min` for `idle_minutes = 15`). |
| `refresh_lease(&self, id)` | Calls `POST /sandboxes/{id}/timeout` with `{ timeout: effective_timeout_secs }`. Never invoked on warm idle **Local daemon** pooled connections. |
| `diagnose_runtime(&self)` | Validates `probe()` reachability/auth and surfaces compatibility notes (effective endpoints/routing mode, `idle_minutes`, `paused_retention`, bare `env.image` root-user note; warns when `idle_minutes > 60` for Hobby 1 h cap or non-loopback `http://`). |
| `validate_saved_snapshot_name(&self, name)` | Enforces `1..=63` chars of `^[a-z0-9][a-z0-9_-]*$` before waking a stopped **Sandbox**, naming E2B's alias constraint. |

### Accepted Architectural Decision Record

All hard-to-reverse architectural and seam decisions settled during design review and validated by the Phase 1 live spike (`A1`–`A7`, `E1`, `E2`, and `D1`–`D8`) are recorded in [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md).

---

## Phase 1 Live Verification Spike Results (2026-12-02 — ALL 6 GATES PASSED)

Executed on **2026-12-02** against a live E2B Cloud Hobby account (`envd v0.12.1`) via a standalone throwaway Rust binary (`reqwest 0.13` `rustls-no-provider` + `http2` + `stream` + `ring`, real `offrig_protocol::WorkerSession`, and a real cross-compiled `2.57 MiB` static `x86_64-unknown-linux-musl` `offrigd`). Post-run verification confirmed **`0` remaining sandboxes, `0` remaining templates, and `0` remaining snapshots**.

| # | Gate | Live Result | Observed Measurements & Concrete Phase 2 Impact |
| --- | --- | --- | --- |
| **1** | **Go/No-Go:** `envd` Connect-RPC 8-bit binary parity, raw `POST /files`, real `offrigd worker` `yamux`, & idle keepalive | **PASS** *(via coalesced unary `SendInput`)* | **Critical discovery:** E2B Cloud's edge buffers the entire `Process.StreamInput` client-streaming request body until `END_STREAM` across HTTP/2 `connect+proto`, HTTP/2 `connect+json`, HTTP/1.1 chunked, AND direct `49983-<id>.e2b.app` subdomains (data echoed immediately only after `tx` drop). **Promoted serialized unary `POST /process.Process/SendInput` to primary:** 5× interactive echoes in `162–180 ms`, exact 276-byte control vector parity (`OFFRIG\0\x01`, `0x00..=0xFF`, `~.`, `0x03`, `0x04`), exact 16 MiB SHA-256 parity (`1.81 MiB/s` at `1 MiB` coalesced chunks vs. `0.97 MiB/s` at `512 KiB` vs. `0.35 MiB/s` at `128 KiB`), `CloseStdin` EOF `exit_code=0`. Raw HTTP/1.1 `POST /files` uploaded `2.57 MiB` static musl `offrigd` in **`760 ms` (`3.38 MiB/s`)**. Real 1-RTT `WorkerSession::connect` completed in **`181 ms`**, `yamux` `RunStart` succeeded (`exit=0`, `peak_memory_bytes: None` confirming cgroup v2 trap live), `SecretScan` scanned **`32,245` files** (`matches: []`), and a **130 s idle hold** survived GCP LB cleanly (`ping` + `Run #2` passed with zero reconnect). |
| **2** | **Go/No-Go:** One-to-many **Snapshot** (`memory: false`), `GET /v2/templates/{bare_alias}`, & `DELETE` `400` in-use | **PASS** | `POST /sandboxes/{id}/snapshots` (`{ name, memory: false }`) succeeded on Hobby with **`201 Created` in `672 ms`** (unconditional `memory: false` confirmed — no `memory: true` contingency needed). `GET /snapshots` listed it; `GET /v2/templates/{bare_alias}` returned **`200 OK`** with full `createdAt`, `buildStatus: "ready"`, and `defaultBuild.{cpuCount, memoryMB, diskSizeMB, createdAt, envdVersion}`. Two independent cold-boot forks booted in **`2.86 s`** with `/workspace` and `/var/cache/offrig` intact, restored `ctime` (`1796236796`) < post-boot `ctime` (`1796236802`/`1796236803`), and `pgrep offrigd == none` (zero RAM/process leakage). `DELETE /templates/{alias}` returned **`400`** (`"running sandboxes using it"` / `"paused sandboxes using it"`) while referenced and **`204`** once unreferenced. |
| **3** | **Go/No-Go:** Build System 2.0 (`CuratedDefault`, `CuratedDerived`, `CustomDockerfile`) & `minFreeDiskMb` | **PASS** *(with `env.sh` finding)* | `CuratedDefault` (`ubuntu:24.04@sha256:...`, `2c/4G`) reached `ready` in **`37.4 s`**; `CuratedDerived` (`fromTemplate` + GPG-verified Docker Engine CE + `minFreeDiskMb: 10240`) reached `ready` in **`30.7 s`** (`df -m /` showed **`10,222 MiB` free**); `CustomDockerfile` (`node:22-bookworm` + `USER node`) reached `ready` in **`28.6 s`** with `runtime-user=1000:1000:node:/home/node` preserved. **Critical discovery:** `OFFRIG_IN_SANDBOX=unset` and `SPIKE_LIT=unset` at runtime `Process.Start` (confirmed in `finalize/builder.go` — Build System 2.0 `ENV` steps do not seed `envd`'s runtime env). **Fix locked in:** write `/usr/local/lib/offrig/env.sh` during Layer-0 build and source it in `open_worker_stream` before `exec offrigd worker`. |
| **4** | **Go/No-Go:** Nested Docker (`docker = "dind"`) + `/sys/fs/cgroup/user` + pause/resume | **PASS** | `offrigd supervisor --background --idle-minutes 0 --dind --runtime-dir /run/offrig --socket-user 1000:1000` + `wait-ready --require-dind` succeeded in **`6.1 s`**. `docker info`: **`StorageDriver=overlayfs CgroupDriver=cgroupfs CgroupVersion=2`**. `docker run --rm alpine:3.20 wget -qO- https://1.1.1.1/cdn-cgi/trace` passed with full bridge egress. `/proc/self/cgroup` = `0::/user`, `/sys/fs/cgroup/user/memory.max = 3987816448`, `memory.current = 16224256`, `cpu.stat = usage_usec 735181`. After `pause` (`2.05 s`) + `connect` (`522 ms`), `docker ps` and `docker run --rm alpine:3.20 echo dind-after-resume-ok` **survived completely intact** (`supports_dind: true` confirmed). |
| **5** | **Verification:** Pause/resume, `allowPublicTraffic: false`, `timeout`, metadata, & `ResizableTemplatesFlag` | **PASS** | `network: { allowPublicTraffic: false }` kept `envd` `49983` reachable while blocking unauthenticated port `8080` with **`403 Forbidden`** (`"Sandbox is secured with traffic access token"`). `POST /sandboxes/{id}/pause` returned `204` (`2.05 s`), second pause returned **`409`** (`"is already paused"`), `GET /v2/sandboxes?metadata=dev.offrig.managed%3Dtrue` included the paused Sandbox, `POST /v2/sandboxes/{id}/connect` returned **`201`** (`522 ms`) then **`200`** when already running. `POST /v2/sandboxes` with `timeout: 7200` on Hobby returned **`400`** (`"Timeout cannot be greater than 1 hours"`), while `POST /sandboxes/{id}/timeout` with `7200` returned **`204`** and silently clamped `endAt` to `startedAt + 3600 s`. `POST /v3/templates` with `maxCpuCount`/`maxMemoryMB` returned **`400`** (`"Resizable templates are not enabled for your team"`), confirming `supports_resize: false`. |
| **6** | **Verification:** Control-plane `probe()`, auth, & validation error shapes | **PASS** | `GET /v2/sandboxes?limit=1` and `GET /v2/templates?limit=1` returned `200 OK`; invalid `X-API-Key` returned `401 Unauthorized`; odd `cpuCount: 3` returned `400` (`"CPU count must be 1 or an even number"`); `memoryMB: 999998` returned `400` (`"Memory can't be higher than 8192 MiB"` on Hobby); 256-byte `dev.offrig.worktree_path` metadata accepted cleanly. |

---

## Settled Design Decisions (Live-Verified)

All design decisions are accepted in [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md) and [`GLOSSARY.md`](../../GLOSSARY.md):

- **Data-plane transport & dependencies (`A1`, `D1`, `D2`, live Gate 1):** Direct `envd` Connect-RPC server-streaming `Process.Start` + strictly serialized coalesced `<= 1 MiB` unary `Process.SendInput` + `CloseStdin`/`SendSignal` + raw uncompressed HTTP/1.1 `POST /files` strictly inside `crates/offrig`; zero new crates (only enabling `reqwest`'s `"http2"` feature; no `prost`, `tonic`, or `flate2`).
- **One-to-many **Snapshot** trust boundary (`A2`, `D6.4`, live Gate 2):** Unconditional `memory: false` (live-verified on E2B Cloud Hobby in 672 ms); fail loud on `400 snapshot_filesystem_only_disabled` / `409 snapshot_filesystem_only_unsupported_node` and never downgrade to `memory: true`.
- **Layer-0 **Base Snapshot** scope, `env.sh`, & `CustomImage` user (`A3`, `E1`, `D4`, live Gate 3):** Support `CuratedDefault`, `CuratedDerived` (`fromTemplate`), `CustomImage`, and self-contained single-stage `CustomDockerfile` via Build System 2.0; persist effective `ENV` pairs into `/usr/local/lib/offrig/env.sh` sourced before `exec offrigd worker`; fail fast on multi-stage `FROM` and local/remote `COPY`/`ADD` (accepting inline `COPY <<EOF` heredocs); accept E2B `BaseBuilder`'s `root` runtime user for bare `env.image` (`0:0:root:/root`, documented in `offrig rig doctor` with a 2-line `env.dockerfile` `FROM <image>\nUSER <user>` escape hatch).
- **Pause/idle lifecycle & `idle_minutes = 0` (`A4`, `D6.2`, `D6.3`, live Gate 5):** Persistent **Sandboxes** use `autoPause: true`, `autoPauseMemory: true`, `autoResume: { enabled: false }`, active-hold `Provider::refresh_lease`, `409` pause body disambiguation, and single `{ memory: false }` cold-boot recovery on `409 sandbox_snapshot_guest_agent_unresponsive`; ephemeral `Builder`/`Isolated` use `autoPause: false`; reject `idle_minutes = 0` (and `> 1440`) upfront naming Hobby 1 h / Pro 24 h caps.
- **Resource sizing & disk drift seam (`A5`, `E2`, `D5.1`, live Gates 3/5/6):** Default `2 vCPU / 4096 MiB`, `supports_resize: false`, `minFreeDiskMb` persisted in `metadata["dev.offrig.disk_mib"]` (decoupled from total `diskSizeMB`), plus defaulted `Provider::tracks_disk_resources(&self) -> bool` consulted in `runner.rs` to catch `unset -> Some(disk_mib)` drift cleanly.
- **`crates/offrigd` cgroup v2 resolution (`A6`, `D7`, live Gates 1/4):** Zero-dependency `/proc/self/cgroup` unified v2 path helper shared by `memory_guard.rs` and `telemetry.rs` (with `Component::Normal` traversal guard and ancestor walk for `memory.max`).
- **Config, network hardening, & Saved naming (`A7`, `D6.5`, live Gate 5):** `RigProviderConfig::E2b` (`api_key`, `domain`, `api_url`, `sandbox_url`, `paused_retention_days`), `network.allowPublicTraffic = false` default, `1..=63`-char `^[a-z0-9][a-z0-9_-]*$` Saved **Snapshot** name validation, and `e2b` added to **Provider** in [`GLOSSARY.md`](../../GLOSSARY.md).

---

## Sources

- `e2b-dev/e2b` (`main`, commit `b0b52c85`, 2026-12-02): `spec/openapi.yml`, `spec/envd/{envd.yaml,process/process.proto,filesystem/filesystem.proto}`, `packages/js-sdk/src/**`
- `e2b-dev/infra` (`main`, commit `c26a7125`, 2026-11-30): `packages/{api,envd,client-proxy,orchestrator,shared}/**`, `firecracker/fc-kernels/configs/x86_64/6.1.190.config`
- E2B official documentation (`https://e2b.dev/docs`): Sandbox lifecycle, persistence/snapshots, templates (Build System 2.0), networking, and pricing/limits
- `offrig` architectural invariants: [`GLOSSARY.md`](../../GLOSSARY.md), [`docs/architecture/providers-and-snapshots.md`](../architecture/providers-and-snapshots.md), [`ADR-0001`](../adr/0001-rust-workspace-for-cli-and-static-worker.md), [`ADR-0002`](../adr/0002-universal-in-sandbox-worker-over-multiplexed-stream.md), [`ADR-0003`](../adr/0003-oci-image-commits-and-provider-native-snapshots-for-three-layer-cow.md), [`ADR-0005`](../adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md), [`ADR-0006`](../adr/0006-cgroup-aware-memory-guard-and-self-stopping-idle-lifecycle-in-worker.md), [`ADR-0008`](../adr/0008-non-root-sandbox-user-and-prestart-worker-injection.md), [`ADR-0013`](../adr/0013-daytona-provider-name-encoded-snapshots-and-lazy-worker-lifecycle.md), [`ADR-0014`](../adr/0014-resident-sandbox-supervisor-bidirectional-yamux-and-ram-only-secret-registry.md), [`ADR-0016`](../adr/0016-boat-provider-vm-snapshots-lease-refresh-and-ssh-key-isolation.md), [`ADR-0017`](../adr/0017-cloudflare-containers-gateway-and-provider.md), [`ADR-0019`](../adr/0019-e2b-provider-connect-rpc-worker-stream-and-template-snapshots.md), and GitHub issues [#43](https://github.com/spiritledsoftware/offrig/issues/43) & [#39](https://github.com/spiritledsoftware/offrig/issues/39).
