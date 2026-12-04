# Research & Design: InstaVM Platform Capabilities for `offrig` (`InstaVmProvider`)

Primary-source platform research gathered on **2026-12-04** directly from InstaVM's live OpenAPI 3.1.0 specification (`https://api.instavm.io/openapi.json`, `MicroVM Manager API` v0.1.0, 128 paths), the official Python SDK & CLI (`instavm` `0.26.1` on PyPI / `BandarLabs/sandbox_client`), the official JavaScript/TypeScript SDK (`instavm` `0.17.0` on npm / `instavm/js`), and `instavm.io` documentation, solutions, pricing, and changelog pages to support triaging and designing `InstaVmProvider` (GitHub issue [#67](https://github.com/spiritledsoftware/offrig/issues/67)).

> **Verification status (LIVE-VERIFIED 2026-12-04 — ALL 8 PHASE 1 GATES EXECUTED, ZERO LEAKED RESOURCES):** All API schemas, SDK wire behaviors, **and all 8 Phase 1 live InstaVM verification gates** (Free tier, `https://api.instavm.io`, `instavm.dev`, `offrigd 0.6.0` `linux-x86_64`) have been executed end-to-end with verified zero-leak cleanup (`0` active/suspended VMs, `0` non-system snapshots, `0` SSH keys remaining). Key live findings — notably **non-PTY OpenSSH `exec` passing 100%** (276 B control vector + 16 MiB SHA-256 at `4.35 MiB/s`, single stable `ssh-ed25519` gateway host key, dynamic post-boot SSH keys), **quiesced memory+disk `Deps Snapshot` + 2 parallel forks passing** (`31.2 s` capture, `8.7–13.2 s` fork boots, `pgrep offrigd == none`), **`resume?wait=true` (`2.0 s`) preserving both `session_id` and all `VM.metadata`** while old VMs transition to `status: "killed"`, **immutable wall-clock `vm_lifetime_seconds`** (`"max"` = `3600 s`, default `300 s`, `auto_suspend: true` firing cleanly at `expires_at` via `snapshot_volume_transition` → `suspended`, selecting `Provider::uses_client_idle_stop() -> true`), **Debian/Ubuntu-only Layer-0 `POST /v1/snapshots` builder** (~`426 s` build, `USER root`, `WORKDIR /app`, `build_args.envs` propagated over SSH, `/tmp` ephemeral), **`2/min` shared snapshot rate limit (`HTTP 429`)**, **Free-tier 2-vCPU-only lock (`HTTP 403` on `vcpu_count != 2`)**, **`supports_dind: true` via native `/rom/overlay/docker` ext4 bind-mount** (`docker.io` + `iptables-legacy` + `mount --bind /rom/overlay/docker /var/lib/docker` → `overlay2` + `cgroupfs` v2 + full bridge NAT/egress + `suspend`/`resume` survival; Free-tier DNS blocks Docker Hub while `ghcr.io` & Pro work), and **TLS interception OFF by default without `vault_ids`** — are recorded below.
>
> **Key architectural takeaways for `offrig`:**
> 1. **CRITICAL TRUST-BOUNDARY TRAP (ADR-0005 / ADR-0014):** `POST /v1/vms/{vm_id}/snapshot` explicitly captures a **"full snapshot (memory and disk)"** — there is **no `memory: false` / filesystem-only option** (nor on `clone` or `suspend`). Any secret ever staged into guest RAM (`env`, `stage-env`, `/proc/environ`) before taking a **Deps Snapshot** or **Saved Snapshot** would be persisted in the snapshot.
> 2. **`open_worker_stream` candidate:** `/execute` is synchronous and non-streaming (`execute_streaming` is deprecated), and `/v1/vms/{vm_id}/pty/.../connect` attaches to a **kernel PTY** (line-disciplined, merged stdout/stderr). The cleanest 8-bit-clean non-PTY bidirectional byte-stream candidate is **SSH `exec` via the `instavm.dev` SSH gateway** (`ssh <vm_id>@instavm.dev` with account-level keys from `POST /v1/ssh-keys`), which **must be verified in a live spike** for non-PTY `exec` channel support.
> 3. **Resume mints a new `vm_id`:** `POST /v1/vms/{vm_id}/resume` returns a **fresh `vm_id`** (replacing the suspended VM id), which `InstaVmProvider` must persist/track in **Sandbox** state.
> 4. **No Snapshot metadata/labels:** `SnapshotInfo` has `name` only (no `metadata` map), requiring a reversible name-encoded **Snapshot** grammar (ADR-0003), whereas VMs support `metadata` + server-side JSON filtering via `GET /v1/sessions/sandboxes?metadata=...`.

---

## Primary Sources Inspected

- **Live OpenAPI 3.1.0 Specification:** `https://api.instavm.io/openapi.json` (`title: "MicroVM Manager API"`, `version: "0.1.0"`, 128 paths).
- **Official Python SDK & CLI (`instavm` `0.26.1`):** PyPI package `instavm-0.26.1` (source repo `https://github.com/BandarLabs/sandbox_client`):
  - `instavm/sandbox_client.py` (3,076 lines)
  - `instavm/cli.py` (6,744 lines)
  - `instavm/_cli_config.py` (306 lines)
- **Official JavaScript/TypeScript SDK (`instavm` `0.17.0`):** npm package `instavm@0.17.0` (repo `https://github.com/instavm/js`):
  - `dist/InstaVM-DjkmUcaP.d.ts`, `dist/index.d.ts`, `dist/index.js`
- **Official Website & Documentation (`https://instavm.io`):**
  - `https://instavm.io/llms.txt`, `https://instavm.io/pricing`
  - `https://instavm.io/docs/getting-started/authentication`
  - `https://instavm.io/docs/concepts/{sandboxes,sessions,snapshots,ssh,egress-policies,volumes}`
  - `https://instavm.io/docs/api/execution`
  - `https://instavm.io/solutions/run-any-oci`
  - `https://instavm.io/changelog/2026-07-11-devboxes-suspend-resume-vault`

---

## 1. Company, Product, Primary Sources & SDKs

- **Product & Endpoints:**
  - Website: `https://instavm.io`
  - Documentation: `https://instavm.io/docs` (also referenced as `DEFAULT_DOCS_URL = "https://docs.instavm.io"` in `_cli_config.py:16`)
  - Control-plane REST / WebSocket base URL: `https://api.instavm.io` (`_cli_config.py:15`)
  - OpenAPI 3.1.0 spec: `https://api.instavm.io/openapi.json`
  - Dashboard: `https://dashboard.instavm.io`
  - SSH Gateway: `instavm.dev` (`DEFAULT_SSH_HOST = "instavm.dev"` in `_cli_config.py:18`)
  - GitHub organizations/repos: `https://github.com/instavm` (`instavm/js`, `instavm/coderunner`, `instavm/skills`, `instavm/clickclickclick`) and `https://github.com/BandarLabs/sandbox_client` (Python SDK).
- **Official SDKs & CLI:**
  - **Python SDK + CLI:** `pip install instavm` (`0.26.1` on PyPI) — bundles both the `InstaVM` Python client and the `instavm` CLI.
  - **JS/TS SDK:** `npm install instavm` (`0.17.0` on npm).
  - **Go / Rust SDKs:** None exist in official docs, GitHub, PyPI, or npm. `offrig` will implement `InstaVmProvider` directly against the REST/WebSocket/SSH interfaces in Rust.
- **Authentication:**
  - **API Key format:** `instavm_sk_...` (`docs/getting-started/authentication`; `solutions/run-any-oci` also shows `sk_instavm_...` in an example).
  - **HTTP Header:** `X-API-Key: <api_key>` (`docs/getting-started/authentication`, `sandbox_client.py:320`, `openapi.json` `X-API-Key` header parameter on authenticated routes). Note: `openapi.json` `securitySchemes` also lists `OAuth2PasswordBearer` (`tokenUrl: "v1/login"`), used for dashboard/PKCE login; programmatic API clients use `X-API-Key`.
  - **WebSocket Auth:** Query parameter `?api_key=<api_key>` on PTY WebSocket URLs (`sandbox_client.py:2712,2800`).
  - **Env Var & CLI Config:** `INSTAVM_API_KEY` env var; CLI stores keys in `~/.instavm/config.json` (`_cli_config.py:11-12`).
  - **Scoping:** Account-level only. Docs state: *"Currently, all API keys have full access to your account. Future versions will support scoped permissions."* (`docs/getting-started/authentication`). No org/team/project header scoping.
- **Authenticated `probe()` Endpoints:**
  - `GET /v1/sessions/sandboxes?limit=1` or `GET /v1/vms` or `HEAD /v1/api-keys/` (all accept `X-API-Key`, return `401` on invalid credentials, `403` on disabled account or guest token, and perform no state mutation). (`GET /v1/users/me` exists in `sandbox_client.py:487` though absent from `openapi.json`).

---

## 2. Compute Architecture, Limits, Pricing, & Resource Sizing

### Architecture & Guest Environment

- **Isolation Technology:** Firecracker microVMs backed by KVM; each **Sandbox** receives its own dedicated Linux guest kernel, writable root filesystem, and network stack (`docs/concepts/sandboxes`, `llms.txt`).
- **Default Base Image & Tooling:** `DEFAULT_TEMPLATE_BASE_IMAGE = "docker.io/library/ubuntu:24.04"` (`sandbox_client.py:17`). Default sandbox includes Python 3.11+ with `pip`, Node.js 18+, `curl`, `wget`, `git`, `build-essential`, `ffmpeg`, `imagemagick`, with `/app` as the default working directory (`docs/concepts/sandboxes`).
- **CPU Architecture, Kernel/Init, & Default OS User (LIVE-VERIFIED 2026-12-04):** `x86_64` (`linux-x86_64`), kernel `6.1.139+`, `PID 1 = systemd`, default guest OS `Debian GNU/Linux 12 (bookworm)` (even though Python SDK's `DEFAULT_TEMPLATE_BASE_IMAGE` is `ubuntu:24.04`), default SSH user `uid=0(root)` (`HOME=/root`, `PWD=/app`; non-root `appuser` uid `1000` also exists in `/etc/passwd`), writable root `overlayfs:/overlay/root` (`9.8G` total, `9.3G` free), `/proc/self/cgroup` = `0::/system.slice/instavm-sshd.service` with `memory.max = max` (unthrottled cgroup v2 → `offrigd` cleanly falls back to `/proc/meminfo`, zero `offrigd` changes needed). Note `/dev/fuse`, `/dev/kvm`, and `/dev/net/tun` are absent.

### Resource Sizing & Live Resize

| Dimension | OpenAPI Validation (`openapi.json`) | Docs (`docs/concepts/sandboxes`, `snapshots`) | Notes |
| --- | --- | --- | --- |
| **vCPU (`vcpu_count`)** | `1..=8` (default `2`); `POST /v1/snapshots` `400` states **`vcpu_count` must be `1, 2, 4, 6` or `8`** | `1–8` (default `2`) | **Live-verified:** Free tier rejects `vcpu_count: 1` (and any `!= 2`) on `POST /v1/vms` with **`HTTP 403`** (`"Free tier is limited to 2 CPU cores. Upgrade to Pro for configurable CPU."`), while `POST /v1/snapshots` accepted `vcpu_count: 4` (`HTTP 201`). |
| **RAM (`memory_mb`)** | `128..=8192` MiB (default `512`) | `256–8192` MB (default `512`) | **Live-verified:** Free tier accepts `memory_mb: 2048`, `4096` (`978 ms`), and `8192` (`382 ms`) on `POST /v1/vms` (and `128` on `POST /v1/snapshots`). Guest `/proc/meminfo` showed `MemTotal: 2592780 kB` (~`2532 MiB`) when requesting `2048 MiB`. |
| **Disk (`disk_size_gb`)** | `1..=16` GB (`SnapshotBuildArgs.disk_size_gb`; auto-sized min `3` GB, max `16` GB if omitted) | `1–3` GB (`3 GB Max disk` in `docs/concepts/snapshots` & `solutions/run-any-oci`) | **Live-verified:** `POST /v1/snapshots` accepted `disk_size_gb: 8` (`HTTP 201`), and default VMs / omitted `disk_size_gb` snapshots mount a **`9.8G`** writable `overlayfs:/overlay/root` (`9.3G` free). No per-VM disk knob on `POST /v1/vms`. |
| **Live `resize`** | `PATCH /v1/vms/{vm_id}` (`VMUpdateRequest`) accepts `vcpu_count` and `memory_mb` on running VMs | — | **Caveat (`openapi.json`):** *"vCPUs can grow only back up to the count the running VM started with. Memory and egress changes are applied in the background and may take effect after the response."* Disk cannot be resized. |

### Plan Tiers, Quotas, & Pricing (`https://instavm.io/pricing`)

| Feature | Free (`$0/mo` + `$50` signup credit) | Pro (`$100/mo` + usage) | Enterprise |
| --- | --- | --- | --- |
| **Concurrent Active VMs** | `5` | `100` | Unlimited / Custom |
| **Compute (vCPU)** | `$0.000014/s` (~`$0.05/hr`) | `$0.000014/s` (~`$0.05/hr`) | Custom |
| **Compute (RAM)** | `$0.0000045/s` per GB (~`$0.02/hr`) | `$0.0000045/s` per GB (~`$0.02/hr`) | Custom |
| **Idle / Suspended Compute** | `$0` ("No idle charges") | `$0` ("No idle charges") | Custom |
| **Volume Storage** | `10 GB` included; `$0.0002/GB-hr` overage | `10 GB` included; `$0.0002/GB-hr` overage | Custom |
| **Egress Policy** | Restricted to known package managers + common AI APIs | Unrestricted or granular domain/CIDR allowlists | Custom policy controls |
| **Max `vm_lifetime_seconds` / Snapshot Quota** | `"max"` = **`3600` s (1 hr)** (default `300` s); **2 snapshots/min** shared rate limit (`HTTP 429`) | Higher / Custom | Custom |

---

## 3. Custom OCI Images & 3-Layer Snapshot / Fork Model

Mapping InstaVM onto `offrig`'s 3-layer **Snapshot** hierarchy (**Base Snapshot** -> **Deps Snapshot** -> **Worktree Sandboxes**):

### Layer 0: Custom OCI Base Snapshot (`POST /v1/snapshots`)

- **Endpoint:** `POST /v1/snapshots` (`201 Created` -> `SnapshotInfo` with `status: "building"`).
- **Request (`SnapshotCreateRequest`):**
  - `oci_image` (required `string`): Must name a **fixed tag or digest** (`latest` and other moving tags are rejected with `HTTP 400`).
  - `name` (`string | null`), `vcpu_count` (`1, 2, 4, 6, 8`, default `2`), `memory_mb` (`128..=8192`, default `512`), `type` (`"user" | "system"`, default `"user"`).
  - `build_args` (`SnapshotBuildArgs | null`):
    - `extra_apt_packages`, `extra_pip_packages`, `extra_npm_packages` (space-separated strings)
    - `git_clone_url`, `git_clone_branch` (clones into `/app/repo`)
    - `disk_size_gb` (`1..=16` in OpenAPI; `1..=3` in docs)
    - `envs` (`Record<string, string>`)
    - `post_build_cmd` (shell command run after package installation — usable for `mise` or custom toolchain setup)
    - `template_app_cmd`, `template_app_cwd` (Devbox autostart)
- **Polling:** Poll `GET /v1/snapshots/{snapshot_id}` until `status == "ready"` (or `"failed"`, with `last_error`).
- **Live-verified Layer-0 builder details (2026-12-04):**
  - **No `Dockerfile` build API:** Unlike E2B Build System 2.0, there is no `COPY` file upload or Dockerfile step API; `offrig` expresses Layer-0 setup via `oci_image` + `build_args` (`extra_apt_packages`, `envs`, `post_build_cmd`, `disk_size_gb`).
  - **Debian/Ubuntu (`apt-get`) images only:** InstaVM's internal 80-step snapshot builder Dockerfile (`FROM ${BASE_IMAGE}` → `USER root` → `WORKDIR /app` → `RUN apt-get ...`) fails fast on non-Debian images (`alpine:3.20` failed in `8.9 s` at Step 17/80 `RUN apt-get`).
  - **`@sha256:` digests accepted & build duration:** Both `@sha256:...` digests and `:tag` refs are accepted (`HTTP 201`); `:latest` and untagged refs return `HTTP 400`. End-to-end `POST /v1/snapshots` build (`python:3.13.3`) reached `status: "ready"` in **`425.8 s` (~7.1 min)** (`size_bytes: 3,268,037,382`), so `ensure_base_snapshot` must use a poll timeout `>= 900 s` (configurable via `OFFRIG_INSTAVM_BUILD_TIMEOUT_SECS`).
  - **OCI `USER`/`WORKDIR`/`ENV` & `/tmp`:** InstaVM unconditionally overrides `USER root` and `WORKDIR /app`. `build_args.envs` **does** propagate into runtime SSH `exec` sessions (`OFFRIG_BUILD_ENV=yes123`), and files written by `post_build_cmd` under `/usr/local/lib/offrig/` persist cleanly, whereas `/tmp` is ephemeral and does **not** persist into booted VMs.
  - **Private registry auth:** `SnapshotCreateRequest` has no registry credentials field (public OCI images only in v1).

### Layer 1 & Saved: VM Snapshot Capture (`POST /v1/vms/{vm_id}/snapshot`) & One-to-Many Forking

- **Capture Endpoint:** `POST /v1/vms/{vm_id}/snapshot?wait=true` (`wait=false` is **not supported** and returns `400`). Body: `VMSnapshotRequest { name?: string }`. Returns `VMSnapshotResponse { snapshot_id, status }`.
- **One-to-Many Forking (Verified):** OpenAPI explicitly documents that `snapshot_id` from `POST /v1/vms/{vm_id}/snapshot` can be passed to `POST /v1/vms` (`snapshot_id`) to boot multiple independent VMs from the same snapshot (`solutions/run-any-oci`: *"Build once, boot many... Same snapshot, many VMs"*). `POST /v1/vms/{vm_id}/clone` also performs a 1-step snapshot-and-boot of a running VM.
- **CRITICAL TRAP — Memory + Disk Capture (ADR-0005 / ADR-0014):**
  - OpenAPI `POST /v1/vms/{vm_id}/snapshot` explicitly states: **"Save a full snapshot (memory and disk) of a running VM"**.
  - There is **no `memory: false` / filesystem-only flag** in `VMSnapshotRequest` (nor in `VMCloneRequest` or `suspend`).
  - **Implication for `offrig`:** Because RAM is captured into the snapshot, **no secrets may ever be injected (via `env`, `stage-env`, or worker RPC) into a VM before `POST /v1/vms/{vm_id}/snapshot` is called** (i.e. Layer-1 **Deps Snapshot** build VMs must run secret-free, and `offrig snap save` must refuse or warn if secrets were ever staged in that **Sandbox**).
- **Deletion, Rate Limits, & Name Limits (Live-verified 2026-12-04):**
  - `DELETE /v1/snapshots/{snapshot_id}` returns `HTTP 200` (`{"status":"deleted","snapshot_id":"..."}`) **even while VMs booted from that snapshot are still running** (`offrig`'s `plan_prune` active-Sandbox protection remains responsible for guarding referenced snapshots).
  - Per-VM managed suspend snapshots are **not** listed by `GET /v1/snapshots` (`0` user snapshots visible while a VM is `suspended`).
  - **Shared snapshot rate limit:** Both `POST /v1/snapshots` and `POST /v1/vms/{id}/snapshot` share a **`2/min` rate limit** on Free tier (`HTTP 429`: `"Snapshot rate limit exceeded (2/2 per minute)."`).
  - **`Snapshot.name` length:** Both 63-char (`offrig-deps-...`) and **116-char** (`offrig-saved-...` with a 62-char user name) names succeeded (`HTTP 200`, `status: "ready"`), confirming `offrig-saved-...` fits natively without base36 packing.

### Naming, Labels, & Metadata (ADR-0003)

- **VMs:** `VMCreateRequest.metadata` accepts a JSON object (`object | null`), returned on `VMInfoResponse.metadata` and `GET /v1/sessions/sandboxes` (**live-verified:** preserved across `POST /v1/vms/{id}/resume?wait=true`). `GET /v1/sessions/sandboxes?metadata=<json>` filters VMs server-side across `active`, `suspended`, and `killed` states (using JSON key `sandbox_id` for the VM id).
- **Snapshots:** `SnapshotCreateRequest` and `VMSnapshotRequest` have **only `name: string | null`** — **no `metadata` or `labels` field**. Cross-laptop inventory for **Base**, **Deps**, and **Saved Snapshots** must therefore use a **reversible name-encoded Snapshot grammar** (matching `DaytonaProvider` / `E2bProvider`). **Live-verified:** 63-char (`offrig-deps-...`) and 116-char (`offrig-saved-...`) `[a-z0-9-_]` names are accepted natively.

---

## 4. VM Lifecycle & Idle / Timeout Semantics

| Operation | Endpoint | Key Semantics & Quirks |
| --- | --- | --- |
| **Create** | `POST /v1/vms?wait=true` | Supports `Idempotency-Key` header. Accepts `snapshot_id`, `vcpu_count`, `memory_mb`, `vm_lifetime_seconds` (int or `"max"`), `metadata`, `env`, `egress_policy`, `auto_suspend`, `auto_resume`, `snapshot_on_terminate`, `snapshot_name`, `share`, `volumes`, `vault_ids`. |
| **Get** | `GET /v1/vms/{vm_id}` | Returns `VMInfoResponse` (`vm_id`, `session_id`, `status`, `created_at`, `start_time`, `end_time`, `ssh_host`, `metadata`, `image_variant`, `auto_suspend`, `auto_resume`, `suspended_at`, `vm_lifetime_seconds`, `expires_at`). |
| **List** | `GET /v1/vms` / `GET /v1/sessions/sandboxes` | `GET /v1/vms` lists all VMs (including suspended & ended), newest first; no pagination params. `GET /v1/sessions/sandboxes` supports `?metadata=<json>&limit=1..1000`. |
| **Suspend** | `POST /v1/vms/{vm_id}/suspend` | Saves **memory + disk** to a per-VM managed snapshot and stops billing (`status: "suspending"` -> `"suspended"`). Requires server-side auto-suspend enabled (`400` otherwise). |
| **Resume** | `POST /v1/vms/{vm_id}/resume?wait=true` | **Mints a fresh `vm_id`** returned in the response (old VM gets `successor_vm_id`). With `auto_resume: true`, execute/PTY/SSH/share requests auto-resume a suspended VM. |
| **Delete** | `DELETE /v1/vms/{vm_id}` | Async teardown (`status: "terminating"`). Poll `GET /v1/vms/termination-status/{session_id}` until `state == "terminated"` & `cleanup_complete == true`. Also `POST /kill` (by `session_id`). |
| **Timeout / Lease Refresh** | **None (immutable)** | **Live-verified:** `PATCH /v1/vms/{vm_id}` has no `vm_lifetime_seconds` field, and re-`POST /v1/vms` with an existing `session_id` does **not** extend `expires_at`. Default `vm_lifetime_seconds` = `300 s`, `"max"` = `3600 s` (Free tier); `auto_suspend: true` transitions cleanly `active` → `snapshot_volume_transition` → `suspended` at `expires_at`. |

---

## 5. Command Execution, Streaming Transport (`open_worker_stream`), & File Transfer

`offrig` requires an **8-bit-clean, non-PTY, bidirectional byte stream** with separate stderr, stdin EOF, and exit status to run `offrigd worker` (ADR-0002, ADR-0008).

### Transport Options Evaluated

1. **REST `POST /execute` & `POST /execute_async`:**
   - `POST /execute`: synchronous, `timeout` `1..=600`s (default `60`s), `language` (`python` default, or `bash`/`shell`/`sh`). Non-streaming (`execute_streaming` is deprecated in `sandbox_client.py:764`).
   - `POST /execute_async` / `POST /v1/execute_async`: queues command, returns `task_id`, poll `GET /v1/executions/{item_id}` (reports `status`, `exit_code`, `serialized_stdout`, `serialized_stderr`).
   - **Verdict:** Usable for one-shot bootstrap/diagnostics, **not** for `open_worker_stream`.

2. **PTY WebSocket (`/v1/vms/{vm_id}/pty/sessions` + `wss://api.instavm.io/v1/vms/{vm_id}/pty/{pty_id}/connect?api_key=...`):**
   - Verified in `cli.py:1850-1950` and `sandbox_client.py:2595-2800`: creates a **kernel PTY** (`/bin/bash -il`, or `command` via `/bin/bash -lc`). Binary WS frames carry raw PTY output; text WS frames carry JSON control messages (`{"type": "resize", "cols", "rows"}`, `{"type": "exit", "exit_code"}`).
   - **Verdict:** Because it allocates a kernel PTY, stdout/stderr are merged and subject to PTY line discipline (unless raw-moded) and there is no clean stdin EOF. Only usable as a last-resort framed fallback if SSH `exec` is unavailable.

3. **SSH Gateway (`ssh <vm_id>@instavm.dev` / `POST /v1/ssh-keys`):**
   - Account-level SSH public keys are registered via `POST /v1/ssh-keys` (`GET /v1/ssh-keys`, `DELETE /v1/ssh-keys/{key_id}`).
   - `instavm connect` invokes `ssh <vm_id>@instavm.dev` (`cli.py:1661`, `_cli_config.py:18`); `VMInfoResponse` also returns `ssh_host` (note: `ssh_user` and `ssh_port` are shown in `docs/concepts/ssh` examples but are not listed in `VMInfoResponse` in `openapi.json`).
   - **Verdict (ACCEPTED — LIVE-VERIFIED 2026-12-04):** Standard OpenSSH `exec` (`ssh -F /dev/null -T -e none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o ForwardX11=no -o ForwardAgent=no <vm_id>@instavm.dev ...`) passed all parity checks live: exact exit codes (`42`), separate stdout/stderr, `276/276` 8-bit control-vector parity, `16 MiB` stdin SHA-256 parity (`4.35 MiB/s`), `4 MiB` bidirectional parity (`1.14 MiB/s`), one single stable `ssh-ed25519` gateway host key across VMs, dynamic post-boot key auth, cold `2.70 MiB` `offrigd` stream upload (`3.00 s`), and live `offrigd supervisor` + `worker` handshake. Note `VMInfoResponse.ssh_host` returns `"<vm_id>@instavm.dev"` (user + host combined).

### File Transfer (for ~2.5–3 MiB `offrigd` binary upload)

- **`POST /upload` & `POST /v1/upload`:** `multipart/form-data` with `file`, `remote_path`, `session_id` (required — requires a `session_id`, not `vm_id`), `recursive`. Not needed for `offrigd` (SSH `exec` streams the `2.70 MiB` binary directly in `3.00 s`).
- **`POST /download`:** JSON/form with `session_id` and `file_path`/`filename`; returns JSON `{ filename, size, content }` with **base64-encoded** `content`.
- **SSH (`scp` / `sftp` / `ssh -T ... "cat > ..."`):** Documented in `docs/concepts/ssh` / search results, pending live verification of `instavm.dev` `exec`/subsystem support.

### Exposed Ports / Shares

- `POST /v1/shares` (`ShareRequest { port: 1..=65535, is_public: bool = false }`): **Private by default** (`is_public: false`, requires API key/bearer token). Public port exposure is off unless explicitly requested.

---

## 6. Guest Runtime Details

- **Cgroup v2 layout inside Firecracker microVM (Live-verified 2026-12-04):** `/proc/self/cgroup` is `0::/system.slice/instavm-sshd.service`, `/sys/fs/cgroup/system.slice/instavm-sshd.service/memory.max` is `max` (unthrottled). `offrigd`'s existing `resolve_self_cgroup_v2_dir` cleanly falls back to `/proc/meminfo` with **zero `offrigd` changes**.
- **Nested Docker (`docker = "dind"`) feasibility (Live-verified 2026-12-04 — `supports_dind: true`):** Although `/` is `overlayfs:/overlay/root` (so raw `/var/lib/docker` fails `overlay2` with `driver not supported`), InstaVM already mounts the writable `/dev/vdb` block device as native **`ext4` at `/rom/overlay`** (`9.8G`, `9.3G` free), and the `6.1.139+` Firecracker kernel supports `bridge`, `veth`, and `iptables-legacy` (only `iptables-nft` is unsupported). Installing `docker.io` + `iptables` (reachable even on Free tier via Debian apt; `download.docker.com` is blocked on Free-tier DNS), switching `iptables`/`ip6tables` to `legacy`, setting `net.ipv4.ip_forward=1`, bind-mounting `/rom/overlay/docker` onto `/var/lib/docker` (so unmodified `offrigd supervisor --background --dind` runs `--data-root=/var/lib/docker` on native ext4!), and writing `/etc/docker/daemon.json` (`overlay2` + `native.cgroupdriver=cgroupfs`) was **live-verified end-to-end**: `dockerd` started with `Driver=overlay2 CgroupDriver=cgroupfs CgroupVersion=2`, built & ran a bridge-networked container (`172.17.0.2/16`) with working outbound HTTP/DNS egress, and **survived `suspend` (`27.2 s`) + `resume` intact** with zero restarts. Note for docs/`rig doctor`: Free-tier DNS blocks `registry-1.docker.io`/`auth.docker.io` (while `ghcr.io` and local builds work; Pro tier has unrestricted egress). `docker = "host"` remains refused per `ADR-0005`.
- **Persistent Volumes & Egress Policies (deferred past day one per [#67](https://github.com/spiritledsoftware/offrig/issues/67)):**
  - **Volumes:** First-class endpoints `/v1/volumes*` and `/v1/vms/{vm_id}/volumes*` (`rw`/`ro` mounts, checkpoints, direct file upload/download). Separate from **Snapshots**; do not conflate with day-one **Base**/**Deps**/**Saved Snapshots**.
  - **Egress Policies:** `/v1/egress/vm/{vm_id}` and `/v1/egress/session/{session_id}` (`allow_public_repos`, `allow_http`, `allow_https`, `tls_interception`, `allowed_domains`, `allowed_cidrs`). Note `tls_interception: true` by default in `EgressPolicyRequest` (used by InstaVM's Secrets Vault for TLS-time header injection).

---

## Live API Verification Spike Results (2026-12-04)

All 8 Phase 1 gates from [#67](https://github.com/spiritledsoftware/offrig/issues/67) were executed live against `https://api.instavm.io` and `instavm.dev` (Free tier) with **zero leaked resources** verified at teardown (`Active/suspended VMs: 0`, `Non-system snapshots: 0`, `SSH keys: {"keys": []}`).

| Gate | Status | Key Empirical Measurements & Phase 2 Requirements |
| --- | --- | --- |
| **1. Auth, `probe()`, & SSH keys** | **PASS** | Invalid key `GET /v1/sessions/sandboxes?limit=1` → `HTTP 401` (`180 ms`, no key in body); valid key → `HTTP 200` (`194 ms`). `POST /v1/ssh-keys` (`204 ms`) is **natively idempotent** on duplicate keys (returns same numeric `id`), `GET /v1/ssh-keys` returns `{"keys": [...]}`; keys registered **after** VM boot authenticate immediately (`DYN_KEY_OK`). |
| **2. Non-PTY SSH `exec` (hard go/no-go)** | **PASS** | `ssh -F /dev/null -T -e none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o ForwardX11=no -o ForwardAgent=no` against `<vm_id>@instavm.dev` (`VMInfoResponse.ssh_host` returns `"<vm_id>@instavm.dev"`): exact `rc=42` with separate stdout/stderr (`-F /dev/null` is **mandatory** so user `~/.ssh/config` `ForwardX11` does not pollute stderr), `276/276` 8-bit control-vector parity, `16 MiB` stdin SHA-256 parity at **`4.35 MiB/s`** (`3.68 s`), `4 MiB` bidirectional `cat` parity (`1.14 MiB/s`), **one single stable `ssh-ed25519` gateway host key** across distinct VMs (`StrictHostKeyChecking=yes` passes on VM2 with VM1's `known_hosts`), cold `2.70 MiB` static `offrigd-linux-x86_64` (`0.6.0`) stream upload in `3.00 s` (`sha_match=True`), `setsid offrigd supervisor --background ... </dev/null >/run/offrig/supervisor.log 2>&1 &` + `probe-supervisor --socket /run/offrig/supervisor.sock` (`rc=0`), and `offrigd worker` clean yamux handshake + EOF exit. |
| **3. Guest runtime, cgroup v2, & `dind`** | **PASS (`supports_dind: true`)** | `x86_64`, kernel `6.1.139+`, `PID 1 = systemd`, `uid=0(root)`, `PWD=/app`, `/dev/vdb` mounted as native **`ext4` at `/rom/overlay`** (`9.8G` / `9.3G` free) backing `overlayfs:/overlay/root`, `/proc/self/cgroup` = `0::/system.slice/instavm-sshd.service` with `memory.max = max` (clean `/proc/meminfo` fallback — **zero `offrigd` changes**). `bridge`, `veth`, and `iptables-legacy` all work (`iptables-nft` unsupported). With `docker.io` + `iptables-legacy` + `net.ipv4.ip_forward=1` + `/rom/overlay/docker` (`mount --bind` to `/var/lib/docker`), `dockerd` runs native `overlay2` + `cgroupfs` v2, builds & runs bridge-networked containers (`172.17.0.2/16`) with outbound egress, and **survives `suspend` (`27.2 s`) + `resume` intact** → **`supports_dind: true`** in v1 (note: Free-tier DNS blocks `registry-1.docker.io`/`auth.docker.io`; `ghcr.io`, local builds, and Pro work). |
| **4. Layer-0 Custom OCI `POST /v1/snapshots` & bounds** | **PASS (Debian/Ubuntu)** | `:latest` and untagged refs rejected (`HTTP 400`); `@sha256:` digests and `disk_size_gb: 8` accepted (`HTTP 201`). Free-tier `POST /v1/vms` locks `vcpu_count == 2` (`HTTP 403` on `1`) while allowing `memory_mb` up to `8192` (`382 ms`). Internal 80-step builder sets `USER root`, `WORKDIR /app`, and runs `apt-get` (`alpine:3.20` fails in `8.9 s` at Step 17/80 — document Debian/Ubuntu requirement on `env.image`). Clean `python:3.13.3` build reached `ready` in **`425.8 s`** (`3.27 GB`), booted in `16.0 s`, propagated `build_args.envs` over SSH `exec`, persisted `/usr/local/lib/offrig/env.sh`, and wiped `/tmp` (never write build artifacts under `/tmp`). |
| **5. Memory+disk Snapshots, quiesce, 2 parallel forks, & `Snapshot.name`** | **PASS** | Quiesced `POST /v1/vms/{id}/snapshot?wait=true` (`31.2 s` for 63-char `Deps` name; `51.3 s` for 116-char `Saved` name) booted **2 parallel forks** (`13.2 s` & `8.7 s`), both verified `pgrep offrigd == none`, intact `/app/deps_marker.txt`, 100% isolated filesystems, and fresh `offrigd supervisor` (`probe-supervisor` `rc=0`). Discovered shared **`2/min` snapshot rate limit (`HTTP 429`)** and confirmed `DELETE /v1/snapshots/{id}` returns `HTTP 200` even while forks run. |
| **6. Metadata, `?metadata=`, `suspend`/`resume`, & async `DELETE`** | **PASS** | `auto_suspend: true, auto_resume: false` creates cleanly (`826 ms`); `POST /suspend` transitions to `suspended` in `27.7 s` (with `0` entries leaked into `GET /v1/snapshots`); `POST /resume?wait=true` (`2.03 s`) mints a fresh `vm_id` while **preserving `session_id`, all `VM.metadata`, and `auto_suspend`/`auto_resume`**, and disk state (`/app/persist.txt`) survives intact. Old VM flips to `status: "killed"` (and still appears in `GET /v1/sessions/sandboxes?metadata=...` where the VM id field is named **`sandbox_id`**) → `list_sandboxes` **must** filter out `"killed"`/`"terminated"`/`"ended"` entries. Async `DELETE` + `termination-status/{session_id}` reaches `cleanup_complete: true` in `175–650 ms`. |
| **7. Lifetimes, `auto_suspend`, & lease extension** | **PASS (Branch 4)** | Default `vm_lifetime_seconds` = `300 s`; `"max"` = **`3600 s` (1 hr)** on Free tier. Re-`POST /v1/vms` with existing `session_id` does **not** extend `expires_at` (`vm_lifetime_seconds` is immutable). At `expires_at` (`vm_lifetime_seconds: 60` + `auto_suspend: true`), VM cleanly transitions `active` → **`snapshot_volume_transition`** → `suspended` (`28.9 s`). **Phase 2 lifecycle locked:** pass `vm_lifetime_seconds: "max"`, `auto_suspend: true, auto_resume: false`, reject `idle_minutes = 0` upfront (`ADR-0019`), and implement **`Provider::uses_client_idle_stop() -> true`** (`ADR-0018`) so `DaemonPool` suspends idle **Sandboxes** at `idle_minutes` while unattended VMs still safely auto-suspend at `"max"`. |
| **8. Free-tier egress & TLS interception** | **PASS** | TLS interception is **OFF** by default without `vault_ids` (`github.com` served real Sectigo cert; `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`). Free-tier egress reaches `github.com`, `api.github.com`, `registry.npmjs.org`, `pypi.org`, and `index.crates.io` (`200`), while blocking `download.docker.com` and `example.com` via DNS. |

### Phase 2 Implementation Adjustments Locked by Live Evidence

1. **SSH isolation flags:** Always pass `-F /dev/null -o ForwardX11=no -o ForwardAgent=no` alongside `-T -e none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none` so local `~/.ssh/config` never pollutes `offrigd worker` stderr. Parse `<vm_id>@<host>` from `VMInfoResponse.ssh_host` (or build `<vm_id>@<configured_ssh_host>`).
2. **`list_sandboxes` & `/v1/sessions/sandboxes` schema:** The list endpoint uses JSON keys `sandbox_id` (containing `vm_id`), `started_at`, `end_at`, and includes historical `"killed"` ancestors after `resume`. Filter strictly to active/suspended/transitioning states (`active`, `starting`, `suspended`, `suspending`, `snapshot_volume_transition`) and handle `snapshot_volume_transition` in suspend polling.
3. **Layer-0 timeouts & Debian/Ubuntu constraint:** Default `ensure_base_snapshot` poll timeout to `>= 900 s` (cold `POST /v1/snapshots` took `425.8 s`), never place persistent artifacts under `/tmp` in `post_build_cmd`, and document that `env.image` requires Debian/Ubuntu (`apt-get`-based) OCI images on InstaVM.
4. **Idle lifecycle (Branch 4 locked) & DinD (`supports_dind: true`):** Use `vm_lifetime_seconds: "max"` (`3600 s` Free), `auto_suspend: true, auto_resume: false`, upfront `idle_minutes = 0` rejection, and `Provider::uses_client_idle_stop() -> true` (`ADR-0018`) with `supports_resize: false` and **`supports_dind: true`** (Layer-0 `docker = "dind"` installs `docker.io` + `iptables`, selects `iptables-legacy`/`ip6tables-legacy`, writes `/etc/docker/daemon.json` with `overlay2` + `cgroupfs`; `open_worker_stream` sets `net.ipv4.ip_forward=1`, bind-mounts `/rom/overlay/docker` → `/var/lib/docker`, and launches unmodified `offrigd supervisor --background --dind`).
5. **Snapshot rate-limit (`HTTP 429`) & Free-tier CPU (`HTTP 403`):** Surface actionable error messages on `429` (`2/min` shared snapshot rate limit, retrying with backoff where appropriate) and `403` (`Free tier is limited to 2 CPU cores`), and use the full 116-char `offrig-saved-...` grammar natively (no base36 packing needed).
