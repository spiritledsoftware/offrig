# Research & Design: Modal Sandboxes (`modal.com`) for `offrig`

Primary-source API, protocol, and architectural design notes gathered on **2026-12-02** from [`modal-labs/modal-client`](https://github.com/modal-labs/modal-client) (commit `182f99382886f95d688328d0ede45523f13f2efb`, which now houses `modal_proto/api.proto`, `modal_proto/task_command_router.proto`, and the official Python/Go/JS SDKs after migrating from `modal-labs/libmodal`) and Modal's official documentation (`https://modal.com/docs/guide/*.md`) to triage and ground GitHub issue [#44](https://github.com/spiritledsoftware/offrig/issues/44) (`ModalProvider`, part of [#28](https://github.com/spiritledsoftware/offrig/issues/28)).

> **Verification & design status:** All protocol schemas, RPC names, auth headers, runtime behaviors, and limits below are verified against first-party Modal source code, docs, **and live Phase 1 spike measurements (2026-12-02 on Modal Starter — all 8 Go/No-Go gates passed, see [Section 6.1](#61-live-phase-1-spike-results-2026-12-02-modal-starter))**. Architecture and internal implementation details are accepted in [ADR-0018](../adr/0018-modal-provider-grpc-tcr-snapshots-and-client-idle-stop.md) (`status: accepted`).

---

## 1. Confirmed Primary-Source API & Protocol Facts

### 1.1 Control Plane & Auth (`api.proto`, `go/client.go`, `go/config.go`, `go/auth_token_manager.go`)

- **Repository consolidation:** `modal-labs/libmodal` is archived/deprecated in favor of `modal-labs/modal-client` (`go/`, `js/`, `py/`, `modal_proto/`).
- **Control-plane endpoint:** gRPC over TLS at `https://api.modal.com:443` with secondary fallback `https://api.modal2.com:443` (overridable via `MODAL_SERVER_URL` or Rig config; `go/config.go:155`).
- **Required gRPC metadata headers (`go/client.go:529-626`):**
  - `x-modal-client-type`: integer enum (`9` = `CLIENT_TYPE_LIBMODAL_GO`, `8` = `CLIENT_TYPE_LIBMODAL_JS`, `1` = `CLIENT_TYPE_CLIENT`; `api.proto:94-104`).
  - `x-modal-client-version`: `"1.0.0"` (compatibility version expected by server).
  - `x-modal-libmodal-version`: client identifier string (e.g., `"offrig/<version>"`).
  - `x-modal-host`: target server hostname (required explicitly because server does not read `:authority`).
  - **Token auth:** `x-modal-token-id` (`ak-...`) and `x-modal-token-secret` (`as-...`), resolved from `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET`, explicit `SecretSource`, or `~/.modal.toml` (`$MODAL_CONFIG_PATH`, active profile or `MODAL_PROFILE`).
  - **Short-lived control-plane JWT (`x-modal-auth-token`):** Obtained via unary `/modal.client.ModalClient/AuthTokenGet` (authenticated by `x-modal-token-id` / `x-modal-token-secret`), cached in memory, proactively refreshed at 50–60% of JWT `exp` lifetime, and attached as `x-modal-auth-token` on all other unary RPCs (`go/auth_token_manager.go:34-43`, `go/client.go:607-626`).
  - **Per-attempt retry & throttle headers (`go/client.go:713-780`):** `x-idempotency-key` (UUIDv4), `x-retry-attempt`, `x-throttle-retry-attempt`. Server throttling returns `RESOURCE_EXHAUSTED` with `modal.client.RPCRetryPolicy { float retry_after_secs }` in `grpc-status-details-bin` (`api.proto:4270-4272`).
- **Channel parameters (`go/client.go:367-378, 438-454`):** HTTP/2 keepalive `30 s` interval / `10 s` timeout (`PermitWithoutStream`), 100 MiB max message size, 64 MiB initial stream/conn windows.
- **Unversioned control plane note:** Modal documents its gRPC API as internal/unversioned (`go/client.go:115`). Pinning to a minimal subset of stable Sandbox/Image/Volume/TCR RPCs and recording upstream commit SHA + proto field numbers mitigates drift risk.

### 1.2 Task Command Router (TCR) Data Plane (`task_command_router.proto`, `go/task_command_router_client.go`)

Running Sandbox operations (`exec`, `snapshot_filesystem`, `snapshot_directory`, `mount_image`, `wait_until_ready`, V2 stdio) bypass the central control plane and talk directly over HTTPS gRPC to a per-task **Task Command Router** (`modal.task_command_router.TaskCommandRouter`):

- **Access bootstrap (`go/task_command_router_client.go:450-474`):**
  - V2 Sandbox: returned immediately in `SandboxCreateV2Response.command_router_access` (`{ jwt, url }`) with zero extra RTT; subsequent refreshes call `SandboxGetCommandRouterAccess(sandbox_id)` (which also returns optional `worker_ipv4_address` for direct dialing with URL hostname SNI/`:authority`, `api.proto:4551-4558`).
  - V1 Sandbox (required for GPUs): call `SandboxGetTaskId` → `TaskGetCommandRouterAccess(task_id)`.
- **Auth:** `authorization: Bearer <jwt>` metadata header; refreshed proactively 30 s before JWT `exp` and reactively on `UNAUTHENTICATED` (`go/task_command_router_client.go:587-651`).
- **Exec & streaming stdio (`task_command_router.proto:179-308, 432-448`):**
  - `TaskExecStart`: takes `task_id`, client UUID `exec_id` (idempotency key), `command_args`, `stdout_config = PIPE`, `stderr_config = PIPE`, optional `timeout_secs` (unset = no timeout), optional `workdir`, optional `env` / `secret_sources`, optional `pty_info` (omit for raw 8-bit binary pipe!).
  - `TaskExecStdinWrite`: unary write `(task_id, exec_id, offset, data: bytes, eof: bool)` (used by `modal-go`'s `ContainerProcess.Stdin.Write`, `go/sandbox.go:1926`).
  - `TaskExecStdinWriteStream`: client-streaming RPC (`Start { task_id, exec_id, offset }`, `data: bytes` chunks at 256 KiB, `End {}` for EOF), resumable via `TaskExecStdinStatus` (`num_bytes_written`, `closed`; note calling `TaskExecStdinStatus` evicts any active stdin stream, `task_command_router.proto:436-439`). A broken stream without `End` leaves stdin open for resume (`go/task_command_router_client.go:1072`).
  - `TaskExecStdioRead`: server-streaming RPC `(task_id, exec_id, offset, file_descriptor)` yielding raw `bytes data = 1`, resumable from `offset` across reconnects and JWT refreshes!
  - `TaskExecWait` / `TaskExecPoll`: returns `oneof exit_status { int32 code; int32 signal; }` + `stop_reason`.
  - **Binary cleanliness precedent:** Modal's own `SandboxFilesystem.CopyFromLocal` / `CopyToLocal` (`go/sandbox_fs.go:183-300`) streams arbitrary binary files over `TaskExecStart` + `TaskExecStdinWriteStream` / `TaskExecStdioRead`.

### 1.3 Three Modal Sandbox RPC Generations (`go/sandbox.go`, `sandbox_impl_{v1,v2,persistent}.go`)

| Modal Sandbox API | RPCs | Capabilities & Limitations (Confirmed from Source) | Fit for `offrig` |
| --- | --- | --- | --- |
| **V2 (SDK default for CPU)** | `SandboxCreateV2`, `SandboxListV2`, `SandboxTerminateV2`, `SandboxWaitV2`, `SandboxTagsSetV2`/`GetV2`, `SandboxGetFromNameV2`, `SandboxGetTunnelsV2`, `SandboxGetCommandRouterAccess` | Supports tags, names, `timeout` (<= 24 h), `idle_timeout`, `runtime = "gvisor" \| "vm"`, inline `SecretSources`, returns `task_id` + `command_router_access` at create time. **Rejects GPUs** (`go/sandbox.go:641`) and entrypoint PTYs (`py/modal/sandbox/_sandbox.py:86`). | **Primary path** for all CPU **Sandboxes** |
| **V1 (required for GPU)** | `SandboxCreate`, `SandboxList`, `SandboxTerminate`, `SandboxWait`, `SandboxTagsSet`/`Get`, `SandboxGetFromName`, `SandboxGetTunnels`, `SandboxGetTaskId`, `TaskGetCommandRouterAccess` | Supports **GPUs** (`gpu_config` + `ranked_gpus`), tags, names, `timeout` (<= 24 h), `idle_timeout`, `runtime = "gvisor"`. IDs match `^sb-[A-Za-z0-9]{22}$` (`go/sandbox.go:53-75`). | **Required path** whenever a **Rig** configures `gpu` |
| **Experimental Persistent (`SxSandbox*`)** | `SxSandboxCreate`, `SxSandboxPause`, `SxSandboxResume`, `SxSandboxGet`, `SxSandboxTerminate` | **Experimental.** Rejects custom `Timeout`/`IdleTimeout` (hardcoded 60 m session / 5 m idle), rejects `Name`, `Tags`, `Env`, `GPU`, `PTY`, and auto-pauses with filesystem save **without running `offrigd secret-scan`** (`go/sandbox_impl_persistent.go:202-242`). | **Do NOT use** (violates `ADR-0005` & lacks tags/GPU/idle control) |

### 1.4 Runtimes (`gvisor` vs `vm`), `USER`, Resources, Disk, Architecture, and GPUs

- **Two runtimes (`modal.com/docs/guide/sandboxes.md:750-903`, `api.proto:4405`):**
  - `runtime = "gvisor"` (default): Google gVisor userspace syscall-intercepting kernel. Supports GPUs; **cannot run `dockerd` (DinD)**, FUSE, or nested cgroups.
  - `runtime = "vm"`: Full KVM Linux virtual machine (`Linux modal 7.2.6`). **Officially supports running `dockerd` inside a Sandbox**, with `/var/lib/docker` preserved across `snapshot_filesystem` (`sandboxes.md:803-808`). **Cannot use GPUs** (`sandboxes.md:801`: *"GPU Sandboxes are only supported with `runtime="gvisor"`."*).
- **`USER` is always ignored — containers run as `root` (UID 0) (`existing-images.md:194-205`):**
  - Modal ignores `USER` directives both during image builds and at Sandbox runtime. Dropping to non-root `ubuntu` (UID 1000) for `ADR-0008` compliance must happen explicitly via `su`/`runuser`/`setpriv` in Layer-0 `mise`/`setup` steps and in `open_worker_stream` before `exec offrigd worker`.
  - Flip side: TCR `TaskExecStart` runs as `root`, so atomic `/usr/local/lib/offrig/offrigd` injection and `offrigd supervisor` startup require **zero `sudo`**.
- **Elastic resources & billing (`resources.md`, `sandbox-resources.md`, `api.proto:4303-4312`):**
  - Default request when omitted: **0.125 physical CPU cores** and **128 MiB RAM**; bursts elastically (default CPU limit = request + 16 physical cores). Billed per second at `max(request, actual)`.
  - `cpu` is in **physical cores** (`1.0 core = 2 vCPUs`; wire `milli_cpu` / `milli_cpu_max` in millicores). `memory` is in **MiB** (`memory_mb` / `memory_mb_max`).
  - Upper bounds for CPU/memory are dynamically enforced server-side (`InvalidError` on reject); must be probed on Starter in Phase 1.
  - **Disk (`sandbox-resources.md:175-180`):** Per-container quota defaults to **512 GiB** and **cannot be increased on Sandboxes** (fixed 512 GiB rootfs on VM runtime; `ephemeral_disk` applies to Functions, not Sandboxes).
- **Target architectures (`images.md:277-294`, `api.proto:73-77`):** Supports `linux/amd64` (default) and `linux/arm64` via `Image.platform` (ARM64 Sandbox scheduling on Starter to be verified in Phase 1).
- **GPUs (`gpu.md:1-185`, `go/app.go:346-372`, `api.proto:3259-3263, 4476`):**
  - Requires a valid payment method on file (cannot test on no-card Starter credits).
  - Supported strings: `T4`, `L4`, `A10` (up to `:4`), `L40S`, `A100`, `A100-40GB`, `A100-80GB`, `RTX-PRO-6000`, `H100`/`H100!`, `H200`, `B200`/`B200+`, `B300` (up to `:8` via `<type>:<count>`), plus ordered fallback lists via `ranked_gpus`.
  - GPU Sandboxes use **V1 + `runtime="gvisor"`** and may run on **preemptible** capacity (CPU Sandboxes are not preemptible; `sandbox-resources.md:188`, `sandbox-exit-snapshots.md:226-232`).
- **Sandbox tags & names (`sandboxes.md:1241-1371`, `go/name_utils.go`):**
  - **Name:** `^[a-zA-Z0-9\-_.]{1,64}$` (must not match `ap-[a-zA-Z0-9]{22}`), unique among *running* Sandboxes in an App; freed when the Sandbox terminates.
  - **Tags:** Up to **10 tags** per Sandbox, key <= 63 chars, **<= 512 bytes total** across all keys + values, filterable server-side in `SandboxList` / `SandboxListV2`, mutable only while running.

### 1.5 Images, Snapshots, Named Images, Volumes, and Dicts

- **Image builds (`api.proto:3325-3449`, `go/image.go:242, 337-567`, `py/modal/_image.py:2708, 2745-2766`, `existing-images.md:178-252`):**
  - `ImageGetOrCreate` + `ImageJoinStreaming` (55 s stream chunking with `last_entry_id` resume).
  - Supports `FROM <registry-ref>`, single-RPC multi-stage Dockerfiles (`FROM ... AS ...` + `COPY --from=`), multi-layer chaining via `base_images: [{ docker_tag: "base", image_id }]`, `dockerfile_commands`, `platform` (**set only on root `base_images = []` calls, omitted on derived layers**), `force_build`, `ignore_cache`, and `builder_version` (fetched from `EnvironmentGetOrCreate`).
  - Unsupported Dockerfile directives: `USER` (ignored), `EXPOSE`, `HEALTHCHECK`, `LABEL`, `ONBUILD`, `STOPSIGNAL`, `VOLUME`, `${VAR:-default}` Dockerfile-level interpolations, local-context `COPY`/`ADD` without a Modal Mount (multi-stage `COPY --from=` and single-URL `ADD` work).
  - External registry tags are treated as immutable once cached unless `force_build = true` (`sandboxes.md:1106`).
- **Filesystem & Directory Snapshots (`task_command_router.proto:350-399`, `sandbox-snapshots.md`):**
  - `TaskSnapshotFilesystem` returns an `image_id` (`im-...`) representing the rootfs delta against the base image.
  - **TTL (`go/sandbox.go:1336-1452`):** Defaults to **30 days** hard cutoff from creation (`2_592_000` s); pass `ttl_seconds = -1` (`NoExpiryTTL`) for indefinite retention, or any positive integer seconds.
  - `TaskSnapshotDirectory` snapshots a single directory path into an `image_id` mountable via `TaskMountDirectory` / `TaskUnmountDirectory` (same TTL rules).
  - **Deletion:** `ImageDelete(image_id)` permanently deletes any built or snapshot Image (`sandbox-snapshots.md:792-800`).
- **Named Images (`api.proto:3400-3559`, `named-images.md`, `py/modal/cli/image.py`):**
  - `ImagePublish(image_id, tag = "<name>:<tag>", environment_name)` publishes any built or `snapshot_filesystem()` Image under `<name>:<tag>`, where **both `<name>` and `<tag>` independently allow up to 64 chars** of `[a-zA-Z0-9\-_.]` (`name` cannot start with `im-` or match `ap-<22>`).
  - `ImageGetByTag` provides O(1) lookup by `<name>:<tag>`.
  - `ImageListTags(environment_name, tag_prefix, max_objects <= 100, page_token, image_id?)` lists tags with server-side prefix search and reverse lookup by `image_id`!
  - `ImageNameDelete(tag)` removes the tag association (does not delete the underlying `image_id`; follow with `ImageDelete`).
- **Modal `Dict` (`dicts.md:96`) — UNSUITABLE for durable inventory:**
  - Every `Dict` entry **expires after 7 days of inactivity** (no reads or writes). Cannot store cross-laptop `offrig` **Snapshot** or stopped **Sandbox** metadata (`ADR-0003`).
- **Modal `Volume` v2 (`api.proto:5844-6015`, `py/modal/volume.py:960-1166`, `volumes.md`):**
  - Permanent storage (no inactivity expiry) with direct control-plane gRPC file operations (`VolumeGetOrCreate(version=V2)`, `VolumeListFiles2`, `VolumeGetFile2` → presigned HTTP GET, `VolumePutFiles2` → SHA-256 block check + presigned HTTP PUT + commit call, `VolumeRemoveFile2`) — requires no running container and **never needs to be mounted into any Sandbox**.
- **Exit Snapshots (`sandbox-exit-snapshots.md`, `api.proto:4560-4592`) — UNSAFE for `offrig`:**
  - Opt-in via `experimental_options_v2["enable_exit_snapshot"] = "true"` at **Sandbox creation time** (cannot be toggled off dynamically if a later **Run** injects secrets or mints a git credential!).
  - Captures unconditionally on idle timeout, 24 h timeout, OOM, or `terminate()` **without running `offrigd secret-scan`**, has a 256 GiB delta cap, fixed 30-day TTL, and fails on GPU preemption.
  - Enabling it violates `AGENTS.md` and [`ADR-0005`](../adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md).

---

## 2. Proposed `ModalProvider` Architecture

`ModalProvider` (`crates/offrig/src/provider/modal.rs` + internal `modal/` submodules) implements the narrow `Provider` seam as a **pure Rust gRPC client** with zero user-deployed server code and zero changes to `crates/offrigd` or `crates/offrig-protocol` ([`ADR-0001`](../adr/0001-rust-workspace-for-cli-and-static-worker.md), [`ADR-0002`](../adr/0002-universal-in-sandbox-worker-over-multiplexed-stream.md)).

### 2.1 Rust gRPC Stack (Strict `ADR-0001` Isolation)

- Add strictly to `crates/offrig/Cargo.toml` (and add `tonic`, `tonic-prost`, `prost` to `.github/workflows/ci.yml`'s `dependency-firewall` for `offrigd` and `offrig-protocol`):
  - `tonic = { version = "0.14", default-features = false, features = ["channel", "tls-ring", "tls-webpki-roots"] }` (`0.14.9`, MSRV `1.88`, `edition = "2024"`, reuses `rustls 0.23` + `ring` already in `Cargo.lock` with zero `aws-lc-sys` duplication).
  - `tonic-prost = "0.14"` (MSRV `1.88`)
  - `prost = "0.14"` (MSRV `1.85`)
- **Zero `protoc` build dependency:** Define only the ~25 RPC wrappers and ~40 minimal `#[derive(Clone, PartialEq, prost::Message)]` types directly in `crates/offrig/src/provider/modal/proto.rs` (comment-pinned to upstream `modal_proto/*.proto` commit SHA and field numbers). This keeps `cargo install offrig`, Homebrew formulas, and cross-target releases free of external `protoc` toolchains and avoids compiling 6,600 lines of unused Modal Function/Queue/Cls protos.

### 2.2 Auth, Rig Configuration, and Secret Isolation (`ADR-0005`, `ADR-0011`, `ADR-0013`)

Proposed `RigProviderConfig::Modal` (user-local `~/.config/offrig/config.toml` only):

```toml
[rigs.modal]
provider = "modal"
app = "offrig"                  # Modal App name (default: "offrig", max 51 chars so Volume `offrig-state-<app>` <= 64)
# modal_environment = "main"    # Optional Modal Environment (disambiguated from offrig's Environment; falls back to MODAL_ENVIRONMENT -> ~/.modal.toml)
# profile = "default"           # Optional ~/.modal.toml profile fallback
# server_url = "https://api.modal.com:443"
# token_id = { env = "MODAL_TOKEN_ID" }       # SecretSource pair (env/file/cmd), fallback MODAL_TOKEN_* -> ~/.modal.toml
# token_secret = { env = "MODAL_TOKEN_SECRET" }
# runtime = "gvisor"            # "gvisor" (default) | "vm" (enables docker = "dind", disallows gpu)
# gpu = "L4"                    # Optional Modal GPU string or ordered fallback list, e.g. ["H100", "A100-80GB"]
# regions = ["us-east"]         # Optional scheduler placement regions (note Modal regional price multipliers!)
# arch = "x86_64"               # Default "x86_64"; optional "aarch64" if verified in Phase 1
# snapshot_ttl_days = 0         # 0 = no expiry (-1), else N days
# idle_minutes = 5              # Default 5 min for per-second serverless billing (0 = disable idle stop)
```

- **Credential resolution:** Resolved strictly in the CLI as pairs (`token_id` + `token_secret`) via `LocalSecretResolver` → `MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET` → `~/.modal.toml` (`$MODAL_CONFIG_PATH`, `[rigs.<name>].profile` → `MODAL_PROFILE` → single `active = true` profile; `modal_environment` and `server_url` also fall back to `~/.modal.toml` when unset), forwarded in memory across `0600` `daemon.sock` in `ProviderRuntimeEnv` (`modal_token_id`, `modal_token_secret`), mixed into `DefaultProviderFactory`'s salted BLAKE3 `credential_tag`, and redacted via exact + regex + presigned-URL query-string stripping.
- **`endpoint_fingerprint`:** Strictly non-secret (`server_url`, `app`, `modal_environment`, `profile`, `runtime`, `gpu`, `regions`, `arch`, `snapshot_ttl_days`, `token_id` descriptor, `token_secret` descriptor).
- **GPU placement rationale:** Keeping `gpu` on `[rigs.<name>]` (not repo-level `[resources]`) preserves the provider-agnostic `ResourceSpec` seam, lets `probe()` report accurate `RigCapabilities` (`supports_dind = false` on GPU Rigs), supports Modal-specific GPU syntax (`"H100!"`, `"B200+"`, `"A100-80GB:2"`, fallback arrays), and enforces the `ADR-0005` cost/trust boundary so a checked-in `offrig.toml` cannot silently launch `$30–$50/hr` multi-GPU Sandboxes without user-local opt-in.

### 2.3 `open_worker_stream`: Direct TCR `exec` Stream + 1-RTT Lazy Injection (`ADR-0002`, `ADR-0008`, `ADR-0014`)

- **Chosen transport:** `TaskCommandRouter` `TaskExecStart` + pluggable stdin writer (`TaskExecStdinWriteStream` default with 1 MiB sliding replay ring + `TaskExecStdinStatus` recovery only after dead stream drop; unary `TaskExecStdinWrite` fallback via `OFFRIG_MODAL_TCR_STDIN_MODE`) + `TaskExecStdioRead(STDOUT)` + bounded 8 KiB `STDERR` collector, wrapped in a `tokio::io::duplex(256 KiB)`-backed `BoxedStream` flushing every `<= 64 KiB` chunk immediately.
- **Why TCR `exec` beats Modal `tunnels()` and `CreateConnectToken`:**
  1. Zero changes and zero HTTP/TCP listener dependencies inside `crates/offrigd` (`ADR-0001`, `ADR-0002`).
  2. Zero exposed public `*.w.modal.host` ports; traffic stays authenticated by short-lived per-task TCR JWTs.
  3. Zero create-time port declarations; works identically on V1 (GPU) and V2 (CPU) Sandboxes.
  4. Offset-based transparent stream recovery (`TaskExecStdioRead(offset)`, `TaskExecStdinStatus`) allows seamless reconnection across transient HTTP/2 drops and TCR JWT refreshes without breaking the `yamux` session.
- **PID-1 `offrigd supervisor` bootstrap without baking `offrigd` into Base Snapshots (`ADR-0006`, `ADR-0008`, `ADR-0014`):**
  - **Runtime directory invariant (`/run/offrig` `0o755`):** Omit `--runtime-dir` when launching root `offrigd supervisor` so `crates/offrigd/src/supervisor_ipc.rs` creates `/run/offrig` at mode `0o755` (instead of `0o700` for explicit `--runtime-dir`), letting non-root `ubuntu` (`1000:1000`) traverse `supervisor.sock` (`0o600 ubuntu:ubuntu`) with zero `offrigd` changes.
  - Every Modal Sandbox starts with a tiny shell entrypoint:
    ```sh
    mkdir -p /run/offrig && chmod 0755 /run/offrig && rm -f /run/offrig/exec-supervisor.sh /run/offrig/supervisor.sock /run/offrig/dind.ready /run/offrig/dind.failed
    trap 'exit 0' TERM INT
    while [ ! -x /run/offrig/exec-supervisor.sh ]; do sleep 0.1 2>/dev/null || sleep 1; done
    exec /run/offrig/exec-supervisor.sh
    ```
  - **1-RTT warm path:** `open_worker_stream` resolves Sandbox metadata via a 3-tier cache (`live_sandbox_cache` → `SandboxGetFromNameV2`/`V1` + tags → persistent-only `/sandboxes/<id>.json`; zero Volume calls for ephemerals) and runs a single root `TaskExecStart` preamble checking `/usr/local/lib/offrig/offrigd --fingerprint` == expected AND `offrigd probe-supervisor --socket /run/offrig/supervisor.sock [--require-dind]` == 0. On hit, it writes `OFFRIG_STREAM_GO\n`, reads `/usr/local/lib/offrig/runtime-user` (`1000:1000:ubuntu:/home/ubuntu` for curated, final-stage `USER` for `CustomDockerfile`, `0:0:root:/root` for `CustomImage`), drops privileges fail-closed (`setpriv` → `chroot --userspec` → `runuser` → `su`), and `exec /usr/local/lib/offrig/offrigd worker`.
  - **Cold/mismatch path (exit `42`, serialized by per-Sandbox `bootstrap_lock`):**
    1. Re-check inside lock; if `offrigd` is missing or mismatched, stream the static `linux-musl` `offrigd` ELF over `TaskExecStart` stdin into a temp path, `chmod 0755`, and run `<tmp> --replace /usr/local/lib/offrig/offrigd` (zero `sudo`).
    2. If supervisor is not ready, atomically write `/run/offrig/.exec-supervisor.sh.tmp.<nonce>.$$` (`chmod 0755`) and `mv -f` onto `/run/offrig/exec-supervisor.sh` (`exec /usr/local/lib/offrig/offrigd supervisor --socket-user <uid>:<gid> --idle-minutes <sup_idle> --hold-cap-minutes <hold_cap> [--dind]`), then run `offrigd wait-ready --socket /run/offrig/supervisor.sock [--require-dind] --timeout-secs <30|60>`.
    3. Retry the warm `TaskExecStart` once to enter `offrigd worker`.
  - **Clean disconnect:** Dropping `BoxedStream` sends `TaskExecStdinWriteStreamRequest::End {}` (or unary `eof = true` fallback) so `offrigd worker` exits cleanly with zero orphaned worker processes.

### 2.4 Three-Layer Snapshots & Cross-Laptop Inventory (`ADR-0003`, `ADR-0009`, `ADR-0010`)

- **Why `snapshot_filesystem` over `snapshot_directory`:** **Deps Snapshots** span multiple directories (`/workspace` **Remote-only paths** + `/var/cache/offrig/*` + tool installs), **Saved Snapshots** capture arbitrary rootfs edits from `offrig shell` (including `/var/lib/docker` on `runtime="vm"`), and `snapshot_filesystem` already computes rootfs deltas and supports fast CoW forking for `--isolated` **Runs**. `snapshot_directory` + `mount_image` remains a clean post-v1 optimization.
- **Snapshots (Layer 0, Layer 1, Saved) via Modal Named Images (`ImagePublish`, `ImageGetByTag`, `ImageListTags`, `ImageNameDelete`, `ImageDelete`):**
  - Modal allows **64 chars for `name` + 64 chars for `tag`** (`[a-zA-Z0-9\-_.]`), server-side `tag_prefix = "offrig-"` pagination, O(1) `ImageGetByTag`, and reverse `image_id` lookup in `ImageListTags`:
    - **Base Snapshot:** `offrig-base:<arch>-<env12>` (`amd64` / `arm64`)
    - **Deps Snapshot:** `offrig-deps-<repo8>:<arch>-<env12>-<lock12>` (matches `repo_id_matches` `hash:<repo8>` helper in `crates/offrig/src/provider/mod.rs`)
    - **Saved Snapshot:** `offrig-saved-<name>:<arch>-<env12|none>-<lock12|none>-<repo8|none>` (`1..=51` char user `<name>` budget, validated upfront in `validate_saved_snapshot_name`)
  - Capture-first overwrite ordering: `capture_snapshot` snapshots `new_image_id` before publishing/re-pointing `<name>:<tag>`, and only calls `ImageDelete(old_image_id)` when unreferenced by all Named Image tags, Volume catalog records, and live Sandboxes.
  - All `offrig`-managed snapshots default to `ttl_seconds = -1` (`NoExpiryTTL`), overridable via `[rigs.<name>].snapshot_ttl_days`. Non-`offrig` Named Images are ignored by `list_snapshots` (`tag_prefix = "offrig-"`).
- **Persistent/Stopped Sandboxes via Dedicated Unmounted Modal Volume v2 (`offrig-state-<app>`):**
  - Because terminating a Modal Sandbox destroys its writable rootfs and every restart mints a new Modal `sb-...` ID, `ModalProvider` uses a **stable logical `SandboxId`** (`offrig-sb-<worktree12>` for persistent `Sandbox`; `offrig-iso-<wt8>-<rand8>` / `offrig-bld-<rand12>` for ephemeral kinds) mapped to the Modal Sandbox `name`.
  - Ephemeral `Isolated` and `Builder` Sandboxes live **only** as tagged live Modal Sandboxes (zero Volume reads or writes).
  - Persistent `Sandbox` records live as individual tiny JSON files (`/sandboxes/offrig-sb-<worktree12>.json`, `schema_version = 1`, single block per file → zero cross-Worktree write conflicts; bounded `buffer_unordered(8)` reads with O(1) single-file fast path when `filter.worktree_hash` is set) in an unmounted Modal Volume v2 (`offrig-state-<app>`, `app <= 51` chars, never mounted into any Sandbox per `ADR-0005`).
  - Live Modal Sandboxes carry 9 fixed-width `tags` (`<= 169` bytes <= 512 B cap): `offrig.managed=1`, `offrig.kind`, `offrig.wt`, `offrig.env`, `offrig.lock`, `offrig.repo`, `offrig.arch`, `offrig.dkr`, `offrig.rt`.

### 2.5 Stop, Idle, Hold Cap, 24h Lifetime, and Fail-Closed `SecretScan` (`ADR-0005`, `ADR-0006`, `ADR-0014`, `ADR-0017`, `ADR-0018`)

Because `enable_exit_snapshot` is disabled (cannot gate on `SecretScan`), and an open `offrigd worker` exec stream defeats Modal's native `idle_timeout`, `ModalProvider` coordinates three clean stop paths:

1. **Explicit `offrig sandbox stop` (`stop_sandbox`):**
   - Runs a single TCR probe checking whether `/run/offrig/exec-supervisor.sh` exists (its absence proves never bootstrapped → `had_run_since_boot = false`) and otherwise running `offrigd probe-supervisor --socket /run/offrig/supervisor.sock --json`. If `had_run_since_boot == false`, skips scan/snapshot, marks `Stopped` in the Volume catalog, and terminates the Modal Sandbox. If `/run/offrig/exec-supervisor.sh` exists and `probe-supervisor` fails, **aborts fail-closed** (never assumes clean).
   - Otherwise runs `offrigd secret-scan --json`.
     - Exit `0` (clean): calls `TaskSnapshotFilesystem` → writes updated catalog (`state = "stopped"`, `latest_image_id = new_img`, `is_private_layer2_image = true`) → calls `SandboxTerminate[V2]` → deletes any prior private Layer-2 image (`ImageDelete`, never deleting shared Base/Deps/Saved Snapshots).
     - Exit `10` (secret leak), `11` (timeout), or error: **aborts fail-closed and leaves the Sandbox running**, surfacing an actionable error naming leaked files/secrets (never silently discards work on explicit stop).
2. **Local daemon idle stop while laptop is awake (`ADR-0018`, mirroring `ADR-0016`'s `refresh_lease`):**
   - `Provider` adds two narrow default-no-op methods:
     - `fn uses_client_idle_stop(&self) -> bool { false }` (`true` on `ModalProvider`).
     - `async fn stop_sandbox_on_idle(&self, id: &SandboxId) -> Result<(), ProviderError>` (default calls `stop_sandbox`).
   - `PooledSlot` tracks each slot's resolved `idle_minutes` (honoring repo `[resources].idle_minutes` over `[rigs.<name>].idle_minutes` over `DEFAULT_MODAL_IDLE_MINUTES = 5`). `DaemonServer` stays alive while any `uses_client_idle_stop()` slot has an armed timer (exiting immediately on explicit `offrig daemon stop` / `SIGTERM`), and `DaemonPool` synchronizes incoming Runs (`wait_idle_stops_for_worktree` + `connect_lock`) with background `stop_sandbox_on_idle` tasks (exponential backoff `15 s → 120 s`, disarming after 5 consecutive failures).
   - `stop_sandbox_on_idle` checks `probe-supervisor` (aborting if another client holds an active Run/tunnel), runs `secret-scan` → if clean, `TaskSnapshotFilesystem` → **mid-snapshot `probe-supervisor` activity re-check** (`phase_elapsed_ms`, `started_marker_ns`, active holds; aborts + deletes `new_img` if concurrent activity occurred) → catalog write → `SandboxTerminate[V2]`.
   - If `secret-scan` reports a leak/timeout or supervisor crashed: **skips the snapshot (fail-closed)**, records sticky `dev.offrig.last_stop_warning`, and **still terminates** the Modal Sandbox to bound billing (`ADR-0017` parity).
3. **Unattended idle stop (laptop asleep / network lost / `--no-daemon`):**
   - `runner.rs` pushes `idle_minutes + 1` to PID-1 `offrigd supervisor` on daemon-proxied runs (60 s head start for the awake **Local daemon**, eliminating any timer race) and exact `idle_minutes` under `--no-daemon`. PID-1 `offrigd supervisor` fires `IdleSelfStop` and enforces **Hold cap** (`hold_cap_minutes`, default `60` min) — exiting PID 1 so Modal terminates the Sandbox and drops compute billing to **$0**.
   - Modal's native `idle_timeout_secs = (idle_minutes + 2) * 60` serves as an outer cloud-side backstop (including for cold Sandboxes where `open_worker_stream` never connected), and `timeout_secs = 86400` (24 h) caps absolute lifetime.
   - On next `list_sandboxes` / `start_sandbox`, `ModalProvider` sees the previously running `modal_sandbox_id` is gone, checks `SandboxGetStatus` for termination reason (`IDLE_TIMEOUT`, `TIMEOUT`, `MEMORY_LIMIT`, `PREEMPTED`, `EXITED`), transitions the catalog record to `Stopped`, and records sticky `dev.offrig.last_stop_warning` (cleared on next clean `start_sandbox`).

---

## 3. Complete `Provider` Trait & `#39` Conformance Mapping

| `Provider` Method | `ModalProvider` Behavior & `#39` Invariants |
| --- | --- |
| `probe()` | **Strictly read-only** (`offrig doctor` safe): `AuthTokenGet` + `EnvironmentGetOrCreate(UNSPECIFIED)` + `ClientHello`. Returns `RigCapabilities` (`runtime_kind: ContainerRuntimeKind::Modal`, `supports_dind: runtime == Vm`, `supports_host_docker: false`, `supports_resize: true`, `supports_live_snapshot: true`, `rootless: Some(false)`, `max_disk_mib: Some(524_288)`). Never creates App/Volume. |
| `lookup_base_snapshot(spec)` | **Overridden (`#39`):** Validates `spec.arch`, `docker_mode`, self-contained `CustomDockerfile` directives, and resource bounds *before* any RPC; returns `Ok(None)` if `spec.force_rebuild`; else O(1) `ImageGetByTag("offrig-base:<arch>-<env12>")`. |
| `ensure_base_snapshot(spec)` | Validates upfront → `lookup_base_snapshot` cache check → ensures App (`CREATE_IF_MISSING`) → builds `CuratedDefault`, `CuratedDerived` (chaining `FROM base` + dropping to `ubuntu` for `mise`/`setup`), `CustomImage`, or self-contained `CustomDockerfile` via `ImageGetOrCreate` + `ImageJoinStreaming` → `ImagePublish`. |
| `capture_snapshot(id, meta)` | Validates Saved Snapshot name (`1..=51` chars `[a-zA-Z0-9._-]`) → TCR `TaskSnapshotFilesystem(ttl_seconds)` → `ImagePublish` under canonical `offrig-deps-...` or `offrig-saved-...` tag (and cleans up replaced unreferenced Saved image ID). |
| `list_snapshots(filter)` | Paginates `ImageListTags(tag_prefix = "offrig-", max_objects = 100)`, parses tags reversibly, filters by `kind`, `env_hash` (`hash_prefix_matches`), `repo` (`repo_id_matches`), `lock_hash` (`hash_prefix_matches`), `arch`; ignores `filter.resources` and non-`offrig` tags. |
| `delete_snapshot(id)` | Checks catalog + live Sandboxes for references (`ProviderError::SnapshotInUse`) → finds tags via `ImageListTags(image_id = id)` → `ImageNameDelete` + `ImageDelete` (maps `NotFound` → `SnapshotNotFound`). |
| `create_sandbox(req)` | Validates `docker_mode` and `resources` (rejects custom `disk_mib` if non-configurable) → ensures App (+ catalog Volume for `SandboxKind::Sandbox` only) → `SandboxCreateV2` (CPU) or `SandboxCreate` (GPU) with PID-1 supervisor-exec entrypoint, `name = logical_id`, `tags`, `runtime`, `timeout_secs`, `idle_timeout_secs`, **no `enable_exit_snapshot`** → writes `/sandboxes/<id>.json` for persistent `Sandbox`. |
| `start_sandbox(id)` | Idempotent if live Modal session is running; otherwise recreates Modal Sandbox from `record.latest_image_id` under `name = id` (failing loud with `offrig sandbox reset` hint if `latest_image_id` expired/deleted), updates `modal_sandbox_id`, clears `last_stop_warning`. |
| `stop_sandbox(id)` | Idempotent if `Stopped`. Ephemeral kinds → `SandboxTerminate[V2]`. Persistent `Sandbox` → `probe-supervisor` → skip snapshot if `!had_run_since_boot` → else `secret-scan` (fail-closed, keeping Sandbox alive on leak/timeout!) → `TaskSnapshotFilesystem` → update catalog → delete prior private Layer-2 image → `SandboxTerminate[V2]`. |
| `stop_sandbox_on_idle(id)` | Same as `stop_sandbox`, except on `secret-scan` leak/timeout it skips the snapshot, persists sticky `dev.offrig.last_stop_warning`, and **still terminates** the Modal Sandbox to bound billing (`ADR-0017`). |
| `delete_sandbox(id)` | Terminates live Modal Sandbox (if running), deletes private Layer-2 image (if `is_private_layer2_image`), removes `/sandboxes/<id>.json` from Volume (`SandboxNotFound` if neither existed). |
| `resize_sandbox(id, resources)` | Validates via `validate_resource_spec(..., reject_disk = true)`. If `Stopped`, updates catalog `resources`. If `Running`, runs `secret-scan` (aborting & keeping Sandbox alive on leak/timeout) → `TaskSnapshotFilesystem` → terminates old session → boots new session with updated `cpu`/`memory_mib`. |
| `list_sandboxes(filter)` | Reconciles live `SandboxListV2` + `SandboxList` (V1 GPU) with `/sandboxes/*.json` Volume records; detects unattended exits via `SandboxGetStatus` + attaches sticky warning; honors **`#39` ephemeral filter invariant** (`!filter.include_ephemeral && filter.kind.is_none()` hides `Isolated`/`Builder`, while explicit `filter.kind = Some(Isolated \| Builder)` returns them). |
| `open_worker_stream(id)` | 1-RTT warm TCR `TaskExecStart` check → privilege drop → `exec offrigd worker`; on exit `42`, cold-injects static `offrigd` via `TaskExecStdinWriteStream` + `--replace` (zero `sudo`) + writes `exec-supervisor.sh` + `wait-ready` → retries warm path. Returns offset-resumable `DuplexStream`-backed `BoxedStream`. |
| `validate_saved_snapshot_name(name)` | Upfront validation: `1..=51` chars of `[a-zA-Z0-9._-]`, starts with `[a-zA-Z0-9]`, no `..`, naming Modal's 64-char Named Image limit (`#39`). |
| `diagnose_runtime()` | Read-only check surfacing `runtime` (`gvisor` vs `vm` DinD note), GPU preemptibility + V1 note, and builder version. |
| `lease_refresh_interval()` | `None` (Modal has no fixed non-idle archival deadline like `boat.dev`). |

---

## 4. Settled Design Decisions (`ADR-0018`)

All architectural design questions were settled with the maintainer and empirically verified on 2026-12-02 in [ADR-0018](../adr/0018-modal-provider-grpc-tcr-snapshots-and-client-idle-stop.md) (`status: accepted`):

1. **`[resources]` mapping:** Omit `cpu`/`memory_mib` on Modal when unset (elastic bursting `0.125` core / `128 MiB` floor); map explicit `cpu` **1:1 (`milli_cpu = milli_cpu_max = cpu * 1000`, `max_cpu = 64`)** matching live-verified `nproc` on both `gvisor` and `vm`; pin explicit `memory_mib` (`memory_mb = memory_mb_max = memory_mib`, `max_memory_mib = 344_064`) so `/proc/meminfo` exposes the exact ceiling to `memory_guard`; reject explicit `disk_mib` upfront with `ProviderError::InvalidResource` (Modal fixes Sandbox disk at 512 GiB).
2. **`runtime = "vm"` & DinD support:** Expose Rig-level `runtime = "gvisor" | "vm"` (default `"gvisor"`, `supports_dind = false`; `"vm"` sets `supports_dind = true` with stock `dockerd` / `overlayfs` / working bridge egress and forbids `gpu`), confirmed working on Starter credits in Gate 7.
3. **Default Snapshot TTL:** `ttl_seconds = -1` (`NoExpiryTTL`) by default for all `offrig`-managed snapshots (**Base**, **Deps**, **Saved**, and active private Layer-2 stop images), overridable via `[rigs.<name>].snapshot_ttl_days` (`0` = no expiry).
4. **Cross-laptop inventory:** Hybrid Modal Named Images (**Base**/**Deps**/**Saved Snapshots**, `1..=51` char Saved names; `ImagePublish` atomically re-points existing exact tags) + unmounted Modal Volume v2 (`offrig-state-<app>`, `app <= 51` chars) for per-Sandbox JSON records; ephemeral `Isolated`/`Builder` Sandboxes use 9 compact live tags only.
5. **Idle stop & `SecretScan`:** Narrow `Provider` seam (`uses_client_idle_stop`, `stop_sandbox_on_idle`) + `DEFAULT_MODAL_IDLE_MINUTES = 5` + Local daemon keep-alive until armed slots drain + entrypoint `offrigd supervisor` safety net (`idle_minutes + 1` in daemon mode, exact `idle_minutes` under `--no-daemon`) + `ADR-0017` fail-closed matrix.
6. **GPU, BaseImageSpec, Auth, & Terminology:** User-local `[rigs.<name>].gpu` only (V1 GPU vs V2 CPU); all 4 `BaseImageSpec` variants on `linux/amd64` and `linux/arm64` with upfront static `CustomDockerfile` validation; 3-tier CLI-side pair credential fallback (`SecretSource` → `MODAL_TOKEN_*` → `~/.modal.toml`); `[rigs.<name>].modal_environment` (disambiguated from **Environment**) and `modal` added to [GLOSSARY.md](../../GLOSSARY.md).

---

## 5. Verification Status Matrix

| Topic | Status | Live Phase 1 Evidence (2026-12-02, Modal Starter) |
| --- | --- | --- |
| `api.modal.com:443` gRPC headers (`tonic 0.14` `tls-ring`, zero `aws-lc-sys`) & `api.modal2.com` fallback | **Verified Live** | `AuthTokenGet` 40–47 ms, `api.modal2.com` 79–98 ms, `AppGetOrCreate(UNSPECIFIED)` `NOT_FOUND`. **Live catches:** control-plane RPCs require `x-modal-token-id` + `x-modal-token-secret` alongside `x-modal-auth-token`, and `x-modal-libmodal-version` must be `"modal-go/<semver>"` (e.g. `"modal-go/0.6.0"`). |
| V2 default (CPU) vs V1 required (GPU); `SxSandbox*` experimental limitations | **Verified (Source + V2 Live)** | V2 CPU path verified across Gates 2–8; V1 GPU proto verified in `modal-client`. |
| `USER` ignored (runs as root UID 0); `setpriv` drop to `ubuntu` (`1000:1000`) & `/run/offrig` `0755` traversal | **Verified Live** | `offrigd` (`2.69 MiB`) injected in 244 ms (zero `sudo`), `/run/offrig` `0755 root:root` + `supervisor.sock` `0600 ubuntu:ubuntu`, `uid=1000(ubuntu)` `RunStart` + `SecretScan` passed. |
| `TaskCommandRouter` `exec` binary cleanliness, interactive flush, throughput, drop/resume, & >180 s idle | **Verified Live** | 1-byte streaming RTT 45–68 ms (matches unary 48–54 ms); 276B vector exact; 16 MiB SHA-256 at 10.09 MiB/s; mid-stream drop + `TaskExecStdinStatus` exact 4 MiB SHA-256. **Live catch:** `TaskExecStdinWriteStream` hits server-side 120 s idle `DeadlineExceeded` (leaving `closed=false`); lazy reconnect passed 185 s idle `yamux` ping (449 ms). |
| `enable_exit_snapshot` unsafe for `ADR-0005`; `modal.Dict` 7-day expiry | **Confirmed (Source)** | `sandbox-exit-snapshots.md:9-12`, `dicts.md:96`. |
| `ImagePublish` / `ImageListTags` / `ImageNameDelete` / `ImageDelete` on Starter & `snapshot_filesystem()` | **Verified Live** | Works on both built and `TaskSnapshotFilesystem(ttl=-1)` images; `ImagePublish` on existing exact tag is an **atomic re-point** (`rev=ir-...`). |
| Unmounted `Volume` v2 (`VolumePutFiles2` / `GetFile2` / `ListFiles2` / `RemoveFile2`) | **Verified Live** | `UNSPECIFIED` returns `NOT_FOUND` non-destructively; 2-step SHA-256 PUT 896 ms, GET 460 ms (exact bytes), List & Remove verified. |
| `CURATED_UBUNTU_2404_DOCKERFILE`, `CuratedDerived`, & multi-stage `CustomDockerfile` | **Verified Live** | `CuratedDefault` 36.7 s cold / 61 ms warm; `CuratedDerived` (`platform=""` omitted) 7.6 s (`1000:1000` ownership + `mise 2026.11.15`); single-RPC multi-stage `CustomDockerfile` 4.26 s. **Live catch:** preserve trailing `\` on multiline `dockerfile_commands`. |
| gVisor & VM `memory_guard`, `nproc`, & entrypoint `offrigd supervisor` idle self-stop | **Verified Live** | **Live catch:** both `gvisor` and `vm` report `nproc == milli_cpu / 1000` (`1000` → `1`, `2000` → `2`) → map `cpu * 1000`. gVisor omits `/sys/fs/cgroup/*` and surfaces pinned `memory_mb_max` via `/proc/meminfo`; elastic unset passed 180 MiB alloc; entrypoint (PID 2) `offrigd supervisor --idle-minutes 1` terminated Sandbox at 60.6 s while `yamux` was open. |
| `runtime = "vm"` on Starter + stock `dockerd` DinD + `/var/lib/docker` snapshot | **Verified Live** | Starter permits `runtime = "vm"` (`Linux modal 7.3.4`, 684 ms boot, cgroup v2, 504 GiB rootfs); stock `dockerd` ready in 480 ms (`overlayfs`, bridge egress worked), VM snapshot 824 ms preserved `alpine:3.20`. |
| `SandboxListV2` / `SandboxGetFromNameV2` fields, `SandboxGetStatus`, `linux/arm64`, & Starter caps | **Verified Live** | `SandboxListV2` populates `tags`, `image_id`, `resource_info`, `status` inline; `SandboxGetFromNameV2` needs `SandboxTagsGetV2` for tags; `SandboxGetStatus` reports `USER_TERMINATED`/`IDLE_TIMEOUT`/`EXITED`; `linux/arm64` build (1.60 s) + `aarch64` boot passed; Starter caps are **64 CPUs (`64000 mCPU`) / 344,064 MiB (`336 GiB`) RAM**. |
| GPU Sandboxes (`T4`/`L4`, V1 path) | **Deferred (needs card)** | Modal requires a payment method on file for GPUs (`gpu.md:5`); V1 serialization/dispatch unit-tested offline in Phase 2, live GPU check deferred until billing method attached. |

---

## 6. Phase 1 Live Verification Spike Checklist (Go/No-Go Gates)

Run against a free Modal Starter account (`$30/mo` renewing credits, no card required for CPU) using a standalone throwaway Rust Cargo harness (referencing `tonic 0.14` `tls-ring`, `tonic-prost 0.14`, `prost 0.14`, and a promotable `proto.rs` module without mutating workspace `Cargo.toml` until gates pass) organized into `--gate 1..8 | all` against one throwaway Modal App (`offrig-modal-spike-<rand6>`) with guaranteed `Drop` teardown of all Sandboxes, Named Images, Images, and Volumes.

| Gate # | Experiment | Go / No-Go Pass Criteria |
| --- | --- | --- |
| **1 (Go/No-Go)** | **Rust `tonic 0.14` (`tls-ring`) Auth, Fallback, & Read-Only Probe** | Authenticate against `https://api.modal.com:443` with `x-modal-token-id` / `x-modal-token-secret` → `AuthTokenGet` → attach `x-modal-auth-token` alone → `EnvironmentGetOrCreate(UNSPECIFIED)` + `ClientHello` + `AppGetOrCreate(UNSPECIFIED)` (`NotFound`, non-creating) succeed; verify `api.modal2.com:443` (`x-modal-host: api.modal2.com`); verify `cargo tree` shows zero `aws-lc-sys` and zero `tonic` `"server"` features; confirm `UNAUTHENTICATED` on invalid token fails fast with redacted message. |
| **2 (Go/No-Go)** | **TCR `exec` Binary Stream, `/run/offrig` Traversal, Resume, & Live `offrigd worker` Run** | On a V2 Sandbox, verify: (a) 1-byte interactive flush latency on `TaskExecStdinWriteStream` vs unary `TaskExecStdinWrite`; (b) 276-byte binary vector round-trips byte-for-byte with zero preamble; (c) 16 MiB random binary payload round-trips with exact SHA-256 and measured MiB/s; (d) intentionally drop a mid-stream `TaskExecStdinWriteStream` without `End {}` and verify `TaskExecStdinStatus` + 1 MiB sliding-ring replay preserves exact SHA-256; (e) inject static `x86_64-unknown-linux-musl` `offrigd` via `--replace` (no `sudo`), launch PID-1 `offrigd supervisor` (omitting `--runtime-dir`) and verify `/run/offrig` (`0o755`) + `supervisor.sock` (`0o600 ubuntu:ubuntu`) traversal by `setpriv`-dropped `ubuntu` (`1000:1000`) through full `yamux` handshake + `RunStart` + `SecretScan` + `git-cred` socket creation; (f) verify > 180 s idle / TCR JWT refresh resume and clean `End {}` exit with zero orphans. |
| **3 (Go/No-Go)** | **Layer-0 Image Builds (`CuratedDefault`, `CuratedDerived`, `CustomImage`, Multi-Stage `CustomDockerfile`)** | Build `CURATED_UBUNTU_2404_DOCKERFILE` (`FROM ubuntu:24.04@sha256:...` + `ARG` + multiline `RUN` + `ENV`) via `ImageGetOrCreate` + `ImageJoinStreaming`; chain `CuratedDerived` (`base_images = [{ docker_tag: "base", image_id }]` with `platform = ""` omitted + `mise`/`setup` as `ubuntu`) and verify `/usr/local/lib/offrig/runtime-user`, `/workspace`, and `/var/cache/offrig/*` ownership; verify single-RPC multi-stage `CustomDockerfile` (`FROM ... AS s1` + `COPY --from=s1`). Measure cold vs warm build times. |
| **4 (Go/No-Go)** | **3-Layer Chaining, Cold Stop, Name Release, & `ctime` Ordering** | Chain `Base` → `Deps` (`TaskSnapshotFilesystem(ttl_seconds = -1)`) → `Sandbox` → write file → `offrigd secret-scan` → `TaskSnapshotFilesystem` → `SandboxTerminateV2` → create new Sandbox from Layer-2 snapshot. Verify: (a) files & `/var/cache/offrig` preserved; (b) `ctime <= boot_started_ctime < post_boot_write_ctime`; (c) deleting snapshot (`ImageDelete`) makes subsequent create/start fail loud with `NotFound`; (d) on a cold (never-bootstrapped) Sandbox, `/run/offrig/exec-supervisor.sh` is absent and `idle_timeout_secs` terminates cleanly; (e) measure `ALREADY_EXISTS` name-release delay after `SandboxTerminateV2` to calibrate backoff. |
| **5 (Go/No-Go)** | **Cross-Laptop Inventory (`ImagePublish` Overwrite + Unmounted `Volume` v2)** | (a) Publish built Base + `TaskSnapshotFilesystem` Images via `ImagePublish`; verify `ImageGetByTag`, `ImageListTags(tag_prefix = "offrig-")`, reverse `ImageListTags(image_id = ...)`, **overwrite behavior on an existing exact `<name>:<tag>`** (atomic re-point vs `ALREADY_EXISTS`), and `ImageNameDelete` + `ImageDelete`. (b) Verify `VolumeGetOrCreate(V2, UNSPECIFIED)` returns `NotFound` non-destructively; create `offrig-state-<app>`, round-trip `VolumePutFiles2` (SHA-256 + presigned PUT + commit), `VolumeListFiles2`, `VolumeGetFile2`, `VolumeRemoveFile2`, and measure latency. |
| **6 (Go/No-Go)** | **gVisor `memory_guard`, `nproc` vCPU Calibration, & Supervisor Telemetry** | Inside gVisor under (i) default unset (`0.125` CPU / `128 MiB`), (ii) `milli_cpu = milli_cpu_max = 1000` vs `2000`, and (iii) `memory = (2048, 2048)`, inspect `/sys/fs/cgroup/memory.max`, `memory.current`, `memory.stat`, `cpu.max`, `/proc/meminfo`, `nproc` (locking down `cpu * 500` mapping), and `offrigd` `memory_guard` (confirm no false-kill at 128 MiB when bursting). Confirm `probe-supervisor --json` `phase_elapsed_ms` resets after a short Run finishes, and confirm PID-1 `offrigd supervisor --idle-minutes 1` terminates the Sandbox even with an open `yamux` stream. |
| **7 (Capability Gate)** | **`runtime = "vm"` Availability & Stock `dockerd` (`docker = "dind"`)** | Test `runtime = "vm"` on Starter credits: confirm availability, startup latency vs gVisor, kernel (`uname -srn`), `/sys/fs/cgroup` v2, and **stock `dockerd`** (zero custom `/etc/docker/daemon.json`) via `offrigd supervisor --dind` + `docker run --rm alpine` (including container bridge egress, storage driver `overlay2` vs `fuse-overlayfs`, and `/var/lib/docker` survival across `TaskSnapshotFilesystem`). |
| **8 (Metadata & Bounds)** | **`SandboxGetFromNameV2` / `SandboxListV2` Fields, `SandboxGetStatus`, `linux/arm64`, & Starter Caps** | Verify whether `SandboxGetFromNameV2` and `SandboxListV2` populate `tags`, `image_id`, `resource_info`, and `status` inline (or whether `SandboxTagsGetV2` is needed); verify `SandboxGetStatus` termination reasons (`USER_TERMINATED`, `IDLE_TIMEOUT`, `EXITED`); probe Starter CPU/memory upper caps; test `platform = "linux/arm64"` image build + Sandbox boot. |

### 6.1 Live Phase 1 Spike Results (2026-12-02, Modal Starter)

Executed with a standalone throwaway Rust harness (`tonic 0.14.9` `tls-ring` + `tonic-prost 0.14.9` + `prost 0.14.6` + `rustls 0.23.47` / `ring 0.17.14` + `offrig-protocol`, fresh static `x86_64-unknown-linux-musl` `offrigd`) against a free Modal Starter account (`env = "main"`, `builder_version = "2023.12"`). All throwaway Apps, Sandboxes, Named Images, Images, and Volumes were torn down cleanly after every run.

| Gate | Verdict | Measured Results & Phase 2 Implementation Requirements |
| --- | --- | --- |
| **1. Auth & Probe** | **PASS** | `cargo tree`: **zero `aws-lc-sys`**, zero `tonic` server features. `AuthTokenGet` 40–47 ms (`jwt_len=659`), `api.modal2.com:443` `ClientHello` 79–98 ms, `AppGetOrCreate(UNSPECIFIED)` `NOT_FOUND` (read-only), invalid token `UNAUTHENTICATED` in 40–42 ms. **Required wire rules:** send `x-modal-token-id` + `x-modal-token-secret` alongside `x-modal-auth-token` on every control-plane RPC (omitting the token pair returns `Missing authentication credentials`), and set `x-modal-libmodal-version: "modal-go/0.6.0"` with `x-modal-client-type = 9` (custom prefixes fail `AppGetOrCreate` with `FailedPrecondition`). |
| **2. TCR Stream & Worker** | **PASS** | V2 gVisor boot `751 ms`. 1-byte interactive RTT: `TaskExecStdinWriteStream` `45–68 ms` (flushes immediately, matching unary `48–54 ms`). 276B binary vector exact (0B preamble/stderr). 16 MiB round-trip exact SHA-256 in `1.59 s` (**`10.09 MiB/s`**). Mid-stream drop without `End {}` + `TaskExecStdinStatus(2097152, closed=false)` + resume exact 4 MiB SHA-256. Static `offrigd` (`2.69 MiB`) injected via `--replace` (zero `sudo`) in `244 ms`; `/run/offrig` `0755 root:root` + `supervisor.sock` `0600 ubuntu:ubuntu`; `OFFRIG\0\x01` + `yamux` handshake in `38.9 ms`; `RunStart` as `uid=1000(ubuntu)` + `git_credentials_enabled` + `SecretScan` (`0` matches, 28,068 files); clean `End {}` exit (`Code(0)`, zero orphans). **Required stream rule:** TCR closes an idle `TaskExecStdinWriteStream` at **120 s** (`DeadlineExceeded`) while leaving stdout, `offrigd worker`, and server stdin offset (`closed=false`) intact; lazy resume (`TaskExecStdinStatus` + reopen at `num_bytes_written` + 1 MiB replay ring on next write) passed **185 s idle** with `WorkerSession::ping()` returning `Ok(())` in `449 ms`. |
| **3. Layer-0 Builds** | **PASS** | `CuratedDefault` `36.7 s` cold / `60.7 ms` warm; `CuratedDerived` (`base_images` + `platform=""` omitted) `7.63 s` with `1000:1000` ownership on `/workspace`, `/var/cache/offrig`, and `mise 2026.11.15`; single-RPC multi-stage `CustomDockerfile` (`FROM ... AS s1` + `COPY --from=s1`) `4.26 s` with artifact verified. **Required Dockerfile rule:** preserve trailing `\` line continuations inside `dockerfile_commands` (Modal joins commands with `\n` and parses with a PEG grammar). |
| **4. 3-Layer Chaining** | **PASS** | Layer-1 `TaskSnapshotFilesystem(ttl=-1)` `878 ms`, Layer-2 restore `428 ms`; `ctime` ordering `1796235273 (deps) <= 1796235275 (boot) < 1796235276 (post)`; Layer-2 snapshot `612 ms`; immediate recreate after `SandboxTerminateV2` hit 1 `ALREADY_EXISTS` and succeeded in `976 ms`; `ImageDelete` caused create to fail loud (`NotFound: image ... not found`); cold (never-bootstrapped) Sandbox had no `/run/offrig/exec-supervisor.sh` and terminated under `idle_timeout_secs=20` in `25.3 s` (`TERMINATION_REASON_IDLE_TIMEOUT (10)`). |
| **5. Cross-Laptop Inventory** | **PASS** | `ImagePublish` worked on both built and `TaskSnapshotFilesystem()` images; `ImageGetByTag`, `ImageListTags(tag_prefix="offrig-")`, and reverse `ImageListTags(image_id=...)` all consistent; publishing to an existing exact `<name>:<tag>` performed an **atomic re-point** (`rev=ir-...`, no delete-then-republish gap). Unmounted Volume v2: `VolumeGetOrCreate(V2, UNSPECIFIED)` returned `NOT_FOUND`; `VolumePutFiles2` (2-step SHA-256 + PUT + commit) `896 ms`, `VolumeListFiles2` ok, `VolumeGetFile2` exact bytes `460 ms`, `VolumeRemoveFile2` ok. |
| **6. `memory_guard`, `nproc`, & Idle Self-Stop** | **PASS** | **Required resource rule:** both `gvisor` and `vm` expose **`nproc == milli_cpu / 1000`** (`1000` → `1`, `2000` → `2`) → map `[resources].cpu` **1:1 (`cpu * 1000`)**. gVisor omits `/sys/fs/cgroup/{cpu,memory}.max` and surfaces pinned `memory_mb_max` via `/proc/meminfo` (`MemTotal: 2097152 kB` for 2048 MiB); unset elastic Sandbox passed a 180 MiB allocation cleanly (`oom_events=[]`, no 128 MiB false-kill). `probe-supervisor --json` confirmed `had_run_since_boot` (`false` → `true`) and `phase_elapsed_ms` reset (`2146 ms` → `62 ms`). Modal runs `entrypoint_args` as **PID 2**, and `offrigd supervisor --idle-minutes 1` terminated the Sandbox in **`60.6 s`** (`TERMINATION_REASON_EXITED`, exit `0`) while an open `yamux` stream was held. |
| **7. `runtime = "vm"` DinD** | **PASS** | Available on free Starter credits (`684 ms` boot, `Linux modal 7.3.4`, full cgroup v2 `cpuset cpu io memory hugetlb pids misc`, `504 GiB` rootfs). DinD derived layer built in `14.3 s`; **stock `dockerd`** booted via `offrigd supervisor --dind` in `480 ms` (`StorageDriver=overlayfs`, zero custom `/etc/docker/daemon.json`), `docker run --rm alpine:3.20` and container bridge egress (`https://example.com`) succeeded; VM `TaskSnapshotFilesystem` (`824 ms`) preserved `/var/lib/docker` (`alpine:3.20`) across restore. |
| **8. Metadata, `arm64`, & Caps** | **PASS** | `SandboxListV2` populates `tags`, `image_id`, `resource_info`, and `status` inline; `SandboxGetFromNameV2` omits `tags` (call `SandboxTagsGetV2` on cache miss); `SandboxGetStatus` reports `TERMINATION_REASON_USER_TERMINATED (4)`. Starter hard caps: **`64` CPUs (`64000 mCPU`)** and **`344,064 MiB` (`336 GiB`) RAM** (`InvalidArgument` above). `linux/arm64` image build (`1.60 s`) and `aarch64` Sandbox boot both succeeded on Starter. |

---

## 7. Triage Assessment & Next Steps

- **Triage status:** Issue [#44](https://github.com/spiritledsoftware/offrig/issues/44) has completed design, grilling, and Phase 1 live verification (all 8 Go/No-Go gates passed on 2026-12-02). [ADR-0018](../adr/0018-modal-provider-grpc-tcr-snapshots-and-client-idle-stop.md) is promoted to **`status: accepted`**, [GLOSSARY.md](../../GLOSSARY.md) includes `modal`, and `#44` is moved to **`ready-for-agent`** for Phase 2 `ModalProvider` implementation.
- **Phase 2 implementation checklist:**
  1. Add `tonic 0.14` (`channel`, `tls-ring`, `tls-webpki-roots`), `tonic-prost 0.14`, and `prost 0.14` strictly to `crates/offrig/Cargo.toml` and CI's `dependency-firewall`.
  2. Implement `ModalProvider` (`crates/offrig/src/provider/modal/`), `Provider::uses_client_idle_stop` / `stop_sandbox_on_idle`, `DaemonPool`/`DaemonServer`/`runner.rs` client idle-stop support, `RigProviderConfig::Modal`, `offrig rig add --provider modal`, and `ContainerRuntimeKind::Modal`, incorporating all 6 Phase 1 live wire requirements above.
  3. Cover all `#39` contract invariants and transport/auth/idle-stop/redaction edge cases with offline unit and integration tests.

---

## 8. Primary Sources

- [`modal-labs/modal-client`](https://github.com/modal-labs/modal-client) @ `182f99382886f95d688328d0ede45523f13f2efb` (inspected 2026-12-02):
  - `modal_proto/api.proto`, `modal_proto/task_command_router.proto`
  - `go/client.go`, `go/config.go`, `go/auth_token_manager.go`, `go/app.go`, `go/environment.go`, `go/image.go`, `go/name_utils.go`, `go/sandbox.go`, `go/sandbox_common.go`, `go/sandbox_impl_v1.go`, `go/sandbox_impl_v2.go`, `go/sandbox_impl_persistent.go`, `go/sandbox_fs.go`, `go/task_command_router_client.go`, `go/volume.go`
  - `py/modal/_image.py`, `py/modal/_resources.py`, `py/modal/cli/image.py`, `py/modal/dict.py`, `py/modal/sandbox/_sandbox.py`, `py/modal/volume.py`
- [`modal-labs/libmodal`](https://github.com/modal-labs/libmodal) @ `eac52a9a7f6aae3e4e29e91378eb2cbbcc177728` (`README.md` migration notice to `modal-client`)
- Official Modal documentation (fetched 2026-12-02):
  - `https://modal.com/docs/guide/sandboxes.md`
  - `https://modal.com/docs/guide/sandbox-spawn.md`
  - `https://modal.com/docs/guide/sandbox-networking.md`
  - `https://modal.com/docs/guide/sandbox-snapshots.md`
  - `https://modal.com/docs/guide/sandbox-exit-snapshots.md`
  - `https://modal.com/docs/guide/sandbox-resources.md`
  - `https://modal.com/docs/guide/resources.md`
  - `https://modal.com/docs/guide/gpu.md`
  - `https://modal.com/docs/guide/images.md`
  - `https://modal.com/docs/guide/existing-images.md`
  - `https://modal.com/docs/guide/named-images.md`
  - `https://modal.com/docs/guide/dicts.md`
  - `https://modal.com/docs/guide/volumes.md`
- Crates.io metadata (queried 2026-12-02): `tonic 0.14.9` (MSRV `1.88`, `tls-ring`), `tonic-prost 0.14.9` (MSRV `1.88`), `prost 0.14.6` (MSRV `1.85`).
- `offrig` architectural docs & ADRs: [`GLOSSARY.md`](../../GLOSSARY.md), [`docs/architecture/providers-and-snapshots.md`](../architecture/providers-and-snapshots.md), `ADR-0001`–`ADR-0017`, [`crates/offrig/src/provider/mod.rs`](../../crates/offrig/src/provider/mod.rs), [`crates/offrigd/src/supervisor.rs`](../../crates/offrigd/src/supervisor.rs), [`crates/offrigd/src/memory_guard.rs`](../../crates/offrigd/src/memory_guard.rs).
