# Research: `boat.dev` Platform Capabilities for `offrig`

Primary-source platform notes gathered on 2026-12-01 from Boat's live OpenAPI 3.1.0 specification (`https://docs.boat.dev/openapi/boat-v1.yaml`), `docs.boat.dev`, and **live read-only API verification against `https://boat.dev/api/v1`** to ground `BoatProvider` (`SPI-1495`) and [`ADR-0016`](../adr/0016-boat-provider-vm-snapshots-lease-refresh-and-ssh-key-isolation.md).

## Primary Sources & Verification Status

- **OpenAPI 3.1.0 Spec (`Boat Public API v1`, `1.0.0`):** Fetched live from `https://docs.boat.dev/openapi/boat-v1.yaml` (8,652 lines, server `https://boat.dev/api/v1`, Bearer token `boat_...`).
- **Live read-only API verification (2026-12-01, Personal trial account):** Confirmed `HTTP 200` shapes for `GET /me`, `GET /orgs`, `GET /limits`, `GET /sandboxes?label=dev.offrig.managed%3Dtrue&limit=200`, `GET /saved-snapshots?namePrefix=offrig-`, and `X-Boat-Org: personal` header acceptance across all of them; confirmed `POST /sandboxes` returns `HTTP 402` when `canStart == false` (`billingStatus: "subscription_required"`).
- **Deferred to `boat_live_e2e.rs` (once a funded Boat subscription/wallet is active):** Live VM boot/hydration latency, SSH 8-bit binary cleanliness over `ssh -T -e none`, exact stock Ubuntu VM user/sudo/Docker systemd unit/socket permissions, snapshot path preservation (`/workspace`, `/var/cache/offrig`, `/usr/local/lib/offrig`, `/etc/profile.d/offrig.sh`), cross-tier restore from `/saved-snapshots`, and `PATCH /sandboxes/{id}` `archiveAfter` extension.

## Verified API v1 Schemas & Platform Behavior

### 1. Auth, Orgs, Probe, and Error Envelope
- Authenticate with `Authorization: Bearer <api_key>` (`boat_...`, default base URL `https://boat.dev/api/v1`).
- **Organization wallet scoping:** Send `X-Boat-Org: <org>` header (id `team_...`, case-insensitive name, or `personal`). Live-verified accepted (`HTTP 200`) on `/me`, `/limits`, `/sandboxes`, and `/saved-snapshots`. Ambiguous org names return `409 ambiguous_org`.
- **Canonical error envelope (`ErrorEnvelope`):** `{ ok: false, type, status, code, message, requestId, error: { code, message, status, details? } }`.
- **Unknown query parameters:** Strictly rejected with `400 invalid_query` naming the unknown parameter.
- **`GET /limits` (live-verified `HTTP 200`):** Returns `ok`, `canStart`, `startBlockedReason`, `billingStatus`, `sandboxPlanKey`, `activeSandboxes`, `maxActiveSandboxes`, `unlimited`, and `machineTypes: [{ type, available, reason }]`.
  - Live trial response returned `small` and `default` with `available: true`, `large` with `available: false` (`"not during the free trial; the first payment unlocks it"`), and `xlarge` with `available: false` (`"needs the $100/month plan or higher"`).
- **`GET /me` (live-verified `HTTP 200`):** Returns `user: { id, login, accountPlan, accountStatus, suspended, zeroDataRetention, ... }`. When `zeroDataRetention == true`, stopped sandboxes cannot be resumed (`offrig rig doctor` emits `Warn`).

### 2. Machine Tiers, Virtualization, and Nested Docker
- Every Boat sandbox is a full bare-metal KVM Linux (`x86_64`) Ubuntu VM with its own kernel, systemd, root/passwordless `sudo`, `/dev/kvm`, and native Docker inside the VM (no shared host Docker socket).
- Four fixed machine classes (per `docs.boat.dev` and `boat-v1.yaml`; `Sandbox` response also returns `vcpu`, `memoryGB`, and `billingMultiplier`):

| `type` | vCPU | RAM | User Disk | Billing Multiplier | Availability |
| --- | --- | --- | --- | --- | --- |
| `small` | 2 | 4 GiB | 51 GiB (`52224` MiB) | `0.5×` | Standard / trial |
| `default` | 4 | 8 GiB | 51 GiB (`52224` MiB) | `1×` | Default if omitted |
| `large` | 8 | 16 GiB | 111 GiB (`113664` MiB) | `2×` | Paid plans |
| `xlarge` | 16 | 32 GiB | 251 GiB (`257024` MiB) | `50/9×` (~`5.56×`) | `$100/mo` plan+ or grant |

- **No Dockerfile / OCI base image build API:** `/environments` manages Boat dashboard repos, secrets, and outbound network policies—not base container images. Layer-0 **Base Snapshots** are built by provisioning an ephemeral VM and freezing it via `POST /saved-snapshots`.

### 3. Saved Snapshots (`/saved-snapshots`)
- Canonical endpoints: `GET /saved-snapshots`, `POST /saved-snapshots`, `GET /saved-snapshots/{name}`, `DELETE /saved-snapshots/{name}`. (`/named-snapshots` is marked `deprecated: true` in `boat-v1.yaml`.)
- **Live-verified `GET /saved-snapshots?namePrefix=offrig-` (`HTTP 200`):** Unpaginated (do not pass `limit`/`cursor`). Returns `{ ok, type: "snapshot.saved.list", snapshots: SavedSnapshot[], allowance: { included: 10, used, extra, pricePerExtraMonthlyDollars, ... } }`.
- **Naming constraints:** `^[a-z0-9][a-z0-9-]{0,62}$` (1–63 lowercase alphanumeric + dash, no labels/metadata field). Reserved names: `latest`, `tree`, `pull`, `rm`, `save`, `current`, `self`, `new` (avoided automatically by the `offrig-` prefix).
- **Lifecycle:** `POST /saved-snapshots` (`{ sandboxId, name }`) returns `202` (`status: "saving"`); poll `GET /saved-snapshots/{name}` until `ready` or `failed` (`error`). Re-saving an existing name replaces its artifact once `ready`. Saved snapshots never expire and remain independent of their source sandbox.
- **Deletion:** `DELETE /saved-snapshots/{name}` returns `200` directly (**does not** take `X-Ascii-Confirm-Delete`), or `409 save_in_progress` if a save is still active.

### 4. Sandbox Lifecycle, Labels, Hydration, TTL, and Deletion
- **`POST /sandboxes`:** Supports `Idempotency-Key` header (24h retention; concurrent retry returns `409 idempotency_in_progress`; mismatched body returns `409 idempotency_key_reused`), `type`, `from` (saved snapshot name), `ttlSeconds` (`1..=2592000` or `null` to disable auto-stop; default `3600`), `labels` (up to 20 pairs; keys `[A-Za-z0-9][A-Za-z0-9._/-]{0,62}`, values ≤ 256 bytes), `noEnv` (`true` withholds Boat account secrets/GitHub tokens/credentials), `name` (≤ 120 chars), and `setupScript` (capped at 64 KiB; `BoatProvider` instead uses detached `POST /commands` with up to 5 MiB `stdin`). Omit `monitoring` so account-level `monitoring: false` never fails with `409 monitoring_off_for_account`.
- **`GET /sandboxes` (live-verified `HTTP 200`):** Cursor-paginated (`limit` 1..=200, `cursor`, `pageInfo: { nextCursor, hasMore, limit }`). Supports repeated `label=key=value` filtering (dotted keys like `dev.offrig.managed=true` live-verified `HTTP 200`). In org wallets, lists teammates' sandboxes too; filter `access == "owner"` client-side.
- **States & Hydration:** `state ∈ { init, provisioning, provisioned, cloning, ready, idle, running, archiving, archived, error, cancelled }`. Resumed/forked sandboxes may report `ready` while `hydrated: false` as background restore (`dvol`, `sysdelta`, `images`, `hydrating`, `reconciling`) finishes; wait for `hydrated != false`.
- **TTL & Lease Refresh:** `ttlSeconds` sets a fixed `archiveAfter` deadline (`now + ttlSeconds`), auto-extended only by Boat's own AI prompt endpoint—not SSH traffic. `PATCH /sandboxes/{id}` with `{ ttlSeconds }` resets `archiveAfter = now + ttlSeconds`.
- **Stop & 14-Day Expiry:** `POST /sandboxes/{id}/stop` saves disk first and returns an async `stop` operation (`pending`, `failing`, `completed`, `superseded`). On `failing`, Boat retries automatically without billing; `force: true` discards unsaved writes and must never be sent automatically. Stopped sandbox disk data expires after 14 days (`dataExpiredAt != null`; `POST /resume` returns `409 snapshot_data_expired`).
- **Resume & Resize:** `POST /sandboxes/{id}/resume` accepts `{ type?, ttlSeconds? }` and restores onto a different machine class (`409 type_too_small` if shrinking below used disk; `409 sandbox_stopping` while stop is finishing).
- **Deletion:** `DELETE /sandboxes/{id}` **requires `X-Ascii-Confirm-Delete: <sandboxId>`** (`409` if missing/mismatched) and returns `202` with a background `DeletionOperation` (`bdop_...`); the sandbox disappears immediately from lists, restores, and forks on `202`.
- **Secret-bearing response fields:** `Sandbox.desktopUrl` and `hostedPorts[].url` (`_token=...`) must never be logged or echoed in errors.

### 5. Detached Commands & SSH Access
- **`POST /sandboxes/{id}/commands`:** Supports `command`, `stdin` (up to **5 MiB**, not stored in command history), `user`, and `detached: true` (returns `processId`; poll `GET /sandboxes/{id}/commands/{processId}` for live status, `exitCode`, `oomKilled`, and `stdout`/`stderr` tails—works even when account `monitoring: false`). Never automatically retried on 5xx/timeout (`boat-v1.yaml`).
- **`POST /sandboxes/{id}/sshkey`:** Accepts `{ key: "<openssh public key>" }` (private keys rejected) and returns `{ ok, success, sshUser, machineIp, sshEndpoint, hostKey }`.
  - `sshEndpoint` (`host:port`) is a public IPv4 forwarder set whenever the VM has no public IPv4 of its own; prioritize `sshEndpoint` over `machineIp` (port `22`).
  - `hostKey` is the VM SSH server's public host key, pinned directly in an isolated per-stream `0600` `known_hosts` with `StrictHostKeyChecking yes`.

## Sources

- `https://docs.boat.dev/openapi/boat-v1.yaml` (OpenAPI 3.1.0, `Boat Public API v1` `1.0.0`, fetched 2026-12-01)
- `https://docs.boat.dev` (machine classes, KVM virtualization, Docker, and snapshot lifecycle)
- Live read-only API probe against `https://boat.dev/api/v1` (2026-12-01)
