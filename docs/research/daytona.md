# Research: Daytona Platform Capabilities for `offrig`

Primary-source platform notes gathered on 2026-11-29 from Daytona documentation (`daytona.io/docs`) and the `daytonaio/daytona` GitHub repository to ground `DaytonaProvider` in [`docs/architecture/providers-and-snapshots.md`](../architecture/providers-and-snapshots.md).

## Verified Capabilities

### 1. Control Plane REST API and Auth
- Daytona exposes a control-plane REST API authenticated with `Authorization: Bearer <DAYTONA_API_KEY>` (default base URL `https://app.daytona.io/api`, configurable for self-hosted deployments).
- Core resource namespaces relevant to `offrig`:
  - **Sandboxes:** create, get, list, start, stop, archive, resize, delete.
  - **Snapshots:** `POST /api/snapshots` (build/register template from OCI image or Dockerfile + CPU/memory/disk spec), `GET /api/snapshots`, `GET /api/snapshots/{id}`, `DELETE /api/snapshots/{id}`, `POST /api/snapshots/{id}/activate` / `deactivate`.
  - **Live Sandbox Snapshot:** `POST /api/sandbox/{sandboxIdOrName}/snapshot` (SDK `sandbox.create_snapshot(...)`) captures an existing sandbox's filesystem (and memory state for VM sandboxes) into a reusable immutable Snapshot template (`source_sandbox_id` links back to origin).
  - **Volumes:** `POST /api/volumes`, `GET /api/volumes`, `GET /api/volumes/by-name/{name}`, `DELETE /api/volumes/{volumeId}` (S3-backed FUSE volumes; note `cloudpid`'s FUSE I/O lessons—`offrig` uses native sandbox disk + Snapshots for deps rather than FUSE volumes).

### 2. Async Snapshot Polling Caveat (`daytonaio/daytona#5156`)
- Live sandbox snapshot creation is **asynchronous**: the initial HTTP call can return success while background snapshot creation later transitions to `ERROR` (for instance `ENOSPC` during volume sync when DinD layers exceed disk allocation).
- **Design requirement:** `DaytonaProvider::capture_snapshot` must poll `GET /api/snapshots/{id}` until state reaches `ACTIVE` or `ERROR`, surfacing the underlying failure reason rather than assuming the initial `2xx` means a usable **Snapshot**.

### 3. Programmatic Short-Lived SSH Gateway
- Daytona supports programmatic time-limited SSH access without configuring SSH keys inside the sandbox (`POST /api/sandbox/{id}/ssh-access`, SDK `create_ssh_access(expires_in_minutes=...)`).
- Connections route via Daytona's SSH proxy gateway (`ssh <token>@ssh.app.daytona.io`, or `ssh -p 2222 '<sandboxId>#<apiKey>'@proxy.app.daytona.io`).
- Because `offrig` runs `offrigd worker` over a single non-PTY SSH exec channel (`ssh -T -e none`) and multiplexes all sync, exec, git-credential, and `-p`/`-R` TCP tunnels over `yamux`, `DaytonaProvider` does not depend on Daytona create-time `PortRequest` declarations or native SSH `-R` gateway support.

### 4. Lifecycle, Sizing, and Docker-in-Docker
- **Lifecycle states:** `STARTED`, `STOPPED` (compute billing stops; filesystem preserved on disk), `PAUSED` (VM sandboxes), `ARCHIVED` (filesystem moved to object storage; active compute and disk-quota charges drop), `DELETED`.
- **Default timers:** `autoStopInterval` defaults to 15 minutes of inactivity; `autoArchiveInterval` defaults to 7 days stopped.
- **Resource bounds:** Platform configurable bounds up to **16 vCPU**, **32 GiB RAM**, and **256 GiB disk** per sandbox (bounded by organization tier quotas and concurrent sandbox limits).
- **DinD:** Daytona supports Docker-in-Docker and Docker Compose inside sandboxes via DinD-capable snapshots.

## Items to Verify Live in M4 Spike

Before finalizing `DaytonaProvider` in M4, run a live spike against real Daytona credits to confirm:
1. Exact JSON request/response schemas for `POST /api/snapshots`, `POST /api/sandbox/{id}/snapshot`, `POST /api/sandbox/{id}/ssh-access`, and `POST /api/sandbox/{id}/resize` against the live OpenAPI spec.
2. Whether `ssh -T -e none <token>@ssh.app.daytona.io <cmd>` passes an 8-bit-clean non-PTY binary stream (confirming our `OFFRIG\0\x01` banner skips any gateway preamble cleanly) and measured latency/throughput for `yamux` sync streams.
3. Exact snapshot quota limits, build time, and restore time for a Layer-1 **Deps Snapshot** (~1–3 GiB `node_modules`/Cargo cache) and whether live `POST /api/sandbox/{id}/snapshot` is enabled on standard credit tiers.
4. DinD snapshot base requirements and disk headroom behavior inside Daytona sandboxes.

## Sources

- Daytona Documentation — Snapshots, Volumes, Sandboxes, SSH Access, Preview & Ports (`https://www.daytona.io/docs`)
- `daytonaio/daytona` GitHub repository and issue `#5156` (`https://github.com/daytonaio/daytona`)
