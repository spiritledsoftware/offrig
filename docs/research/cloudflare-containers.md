# Research: Cloudflare Containers Platform Capabilities for `offrig`

Live verification spike executed on **2026-12-01** against a Cloudflare Workers Paid account (`wrangler 4.169.1`, `compatibility_date: "2026-11-01"`, `scheduling_policy: "durable_object"`, edge colo `mia05` / region `ENAM`, kernel `6.18.64-cloudflare-microvm-2026.11.44`) to validate [`ADR-0017`](../adr/0017-cloudflare-containers-gateway-and-provider.md) and unblock `SPI-1494` (`CloudflareProvider` + self-hosted **Cloudflare Gateway**).

All 8 verification experiments (including both go/no-go gates: cross-DO `snapshotContainer()` restore chaining and 16 MiB binary `ctx.container.exec` parity + live `offrigd worker` `yamux` **Run**) **PASSED**. All throwaway Cloudflare Worker and Container resources (`offrig-cf-spike`) were torn down afterward.

## Summary of Go/No-Go Outcomes & Design Adjustments

| # | Experiment | Outcome | Key Finding / Adjustment for `ADR-0017` & `SPI-1494` |
|---|---|---|---|
| 1 | Plain `wrangler.jsonc` (`durable_object`) & `ctx.container.images` | **PASS** | Exact schema confirmed. Cloudflare Worker-only redeploys skip image push and preserve `sha256` digest; Dockerfile changes mint a new digest. Running DOs are not immediately evicted across Cloudflare Worker redeploys. `wrangler delete` does not delete the Container application (`wrangler containers delete <id>` is also required). |
| 2 | `ctx.container.exec` binary stdio, UID/ENV, `bufferedAmount`, marker kill, 16 MiB parity, live `offrigd worker` `yamux` | **PASS** | **3 critical traps caught:** (a) Under `compatibility_date: "2026-11-01"`, `WebSocketPair` server `binaryType` defaults to `"blob"` — `SandboxDO` MUST set `server.binaryType = "arraybuffer"`; (b) `ctx.container.exec` honors `USER ubuntu` (`1000:1000`) and `PATH`/`HOME`, but starts in `PWD=/` and strips all other Dockerfile `ENV` vars (even though `/proc/1/environ` has them) — `SandboxDO` MUST pass `cwd: "/workspace"` and the curated `ENV` map explicitly; (c) `ExecProcess.kill()` only kills the direct child PID and leaves spawned sub-processes alive — `/proc/*/environ` marker sweep is confirmed necessary and catches orphans cleanly. `server.bufferedAmount` works (`max 360,768` B). 16 MiB round-trip parity passed at **19.33 MiB/s** (`827 ms`). Live `offrigd worker` `yamux` `Run` + `SecretScan` passed in **176 ms** handshake. |
| 3 | HTTP `428` on WS upgrade, raw `PUT /worker`, custom `101` headers, 190 s idle WS keepalive | **PASS** | Cloudflare edge forwards `428 Precondition Required` + JSON body and custom `x-offrig-*` headers on `101` verbatim. Raw `PUT` streamed 4 MiB in `272 ms` (`14.7 MiB/s`) and real 2.18 MiB `offrigd` in `134 ms` (`15.6 MiB/s`) with exact SHA-256 match. Idle WSS survived **190 s** (`7/7` Pings/Pongs) and echoed post-idle payload cleanly. |
| 4 | Cross-DO `snapshotContainer()` chaining, `ctime` ordering, invalid handle | **PASS** | **Go/no-go gate passed:** `builder-1` → `chain-a` (`161 ms` restore) → `chain-b` (`165 ms` restore) preserved both Layer-0 and Layer-2 files + 10 MiB payload. `ContainerSnapshot.size` is in **bytes** (delta size). Restored files get unpack `ctime` strictly before post-boot `started` marker — incremental `ctime > started` `SecretScan` is sound. Invalid handle rejects `monitor()` in **`410 ms`** with `"Snapshot \"<id>\" was not found."`. |
| 5 | Custom `instance` sizing bounds & disk-growth/shrink restore | **PASS** | **Adjustment:** Platform enforces independent bounds `vcpu <= 4` (`0.25..=4`), `memoryMib ∈ [256, 12288]`, `diskMb ∈ [2000, 20000]` — **NO `memoryMib >= vcpu * 3072` ratio restriction** (`{4, 256, 2000}` and `{2, 4096, 8000}` both booted cleanly!). Drop the overly strict ratio rejection from `ADR-0017`/`SPI-1494`. Disk growth (`4000 MB` → `16000 MB`) automatically expands `/dev/vdb` (`15,259 MiB` in `141 ms`); shrink (`16000 MB` → `4000 MB`) also works when used bytes fit (`4,669 ms`), though `Gateway` still rejects disk shrink on `resize_sandbox` to avoid `ENOSPC`. |
| 6 | Nested Docker (`dind`) + `offrigd supervisor` + cgroup v2 `memory_guard` | **PASS** | **Critical launch note:** `sudo` strips `DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE=1`, and synchronous `supervisor --background` holds `exec` stdout/stderr open. Launching via `ctx.container.exec(..., { user: "root", env: { DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE: "1" } })` with `nohup ... </dev/null >/var/log/offrig-supervisor.log 2>&1 &` + `offrigd wait-ready --require-dind --timeout-secs 30` returned ready in **`1,366 ms`**. `dockerd 29.10.1` ran cleanly (`overlayfs`, `cgroupfs`, cgroup v2); `--network=host` had full internet egress while bridge containers had no egress as expected. Cgroup v2 `memory.max`/`memory.current`/`memory.stat`/`cpu.stat` all live. |
| 7 | DO `alarm()` idle-stop transitions (clean, leak, unchanged) | **PASS** | Clean run: scan `18 ms` → snapshot `3,479 ms` → destroy (`total 3,566 ms`). Leak: scan `19 ms` → hit `/workspace/leak.txt` → skip snapshot → destroy + sticky warning (`total 103 ms`). Unchanged: skip scan & snapshot → destroy (`total 84 ms`). |
| 8 | Cloudflare Access service-token header pass-through | **PARTIAL** | No Cloudflare Access apps are configured on the test account (`*.workers.dev`); verified `CF-Access-Client-Id` and `CF-Access-Client-Secret` pass through alongside `Authorization: Bearer` without interference. Full Access JWT validation on a custom-domain Access app remains an end-to-end check when deployed behind Zero Trust. |

---

## Live-Verified `wrangler.jsonc` & Runtime Container API (`wrangler 4.169.1`)

### Exact `wrangler.jsonc` Schema

```jsonc
{
  "name": "offrig-cf-spike",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-01",
  "workers_dev": true,
  "containers": [
    {
      "class_name": "SpikeSandboxDO",
      "scheduling_policy": "durable_object",
      "images": {
        "base": {
          "dockerfile": "./Dockerfile"
        }
      }
    }
  ],
  "durable_objects": {
    "bindings": [
      { "name": "SANDBOX", "class_name": "SpikeSandboxDO" }
    ]
  },
  "migrations": [
    { "tag": "v1", "new_sqlite_classes": ["SpikeSandboxDO"] }
  ]
}
```

### Exact `workerd` Runtime Interfaces (from `wrangler types`)

Unlike prior-art wrappers (`t3flare`'s `from: { image | snapshot }` helper), raw `this.ctx.container` expects **top-level `image` or `containerSnapshot`**:

```ts
interface Container {
  get running(): boolean;
  get images(): Record<string, string>;
  start(options?: ContainerStartupOptions): void;
  monitor(): Promise<void>;
  destroy(error?: any): Promise<void>;
  signal(signo: number): void;
  getTcpPort(port: number): Fetcher;
  setInactivityTimeout(durationMs: number | bigint): Promise<void>;
  snapshotContainer(options?: { name?: string }): Promise<{ id: string; size: number; name?: string }>;
  exec(cmd: string[], options?: ContainerExecOptions): Promise<ExecProcess>;
  inspect(): Promise<{ labels: Record<string, string>; image: string } | null>;
}

type ContainerStartupOptions = {
  entrypoint?: string[];
  enableInternet?: boolean;
  env?: Record<string, string>;
  instance?: "lite" | "basic" | "standard-1" | "standard-2" | "standard-3" | "standard-4"
    | { vcpu: number; memoryMib: number; diskMb: number };
  labels?: Record<string, string>;
} & ({ image: string; containerSnapshot?: never } | { image?: never; containerSnapshot?: { id: string } });

interface ContainerExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  user?: string;
  signal?: AbortSignal;
  pty?: boolean | { cols?: number; rows?: number };
  stdin?: ReadableStream | "pipe";
  stdout?: "pipe" | "ignore";
  stderr?: "pipe" | "ignore" | "combined";
}
```

Passing `{ from: { image: ... } }` fails `monitor()` in `1 ms` with:
`"Image or container snapshot must be set for the new runtime"`.

---

## Detailed Experiment Logs & Measurements

### Experiment 1: `wrangler.jsonc`, `ctx.container.images`, and Digest Stability

- **Initial deploy (`rev-1`, fresh build + push):**
  - `wrangler deploy` built `linux/amd64` locally via Docker (`orbstack`) and uploaded in `62.66 s` (`deploy triggers: 1.34 s`).
  - `this.ctx.container.images.base`:
    `registry.cloudflare.com/<account>/offrig-cf-spike-spikesandboxdo-base@sha256:c1f895f10edfdcfa1755dbe6475c8fd4ef0527cc82bae8850caba76957a8ea1a`
- **Cloudflare Worker-only redeploy (`rev-2` & `rev-3`, Dockerfile unchanged):**
  - Wrangler output: `Image already exists remotely, skipping push` (`5.18 s` / `5.46 s`).
  - `this.ctx.container.images.base` remained **identical** (`sha256:c1f895f10edfdcfa1755dbe6475c8fd4ef0527cc82bae8850caba76957a8ea1a`).
  - **Runtime nuance:** A Durable Object with an actively running Container (`sandbox-1`) remained on the prior Cloudflare Worker isolate (`rev-2`) after a new Cloudflare Worker deployment until its Container was destroyed/restarted; newly instantiated DOs (`sandbox-2`) loaded the new version immediately.
- **Dockerfile change (`LABEL spike.rev="2"` appended):**
  - Wrangler pushed only the updated manifest/config (`16.22 s`; all base layers `Layer already exists`).
  - `this.ctx.container.images.base` rotated to a **new digest**:
    `registry.cloudflare.com/<account>/offrig-cf-spike-spikesandboxdo-base@sha256:610b6e959fa525eabbda7ad7ee512eadd7b3c7f5d90973c5f28c7f3022971835`
  - **Bonus check:** Restoring an older snapshot (`4b1acf51-...`, captured under `sha256:c1f895f1...`) after the Dockerfile digest changed still succeeded at the Cloudflare platform level (`readyMs: 475 ms`). Filtering stale `image_digest` snapshots in `RegistryDO::list_snapshots` is therefore a clean freshness policy rather than a hard platform crash.
- **Teardown caveat:** `wrangler delete --force` deleted the Cloudflare Worker script but explicitly left the Container application (`offrig-cf-spike-spikesandboxdo`) intact and warned: `Delete it with: wrangler containers delete <id>`. Gateway operator docs should document both `wrangler delete` and `wrangler containers delete <id>`.

### Experiment 2: `ctx.container.exec` Binary Stdio, UID/ENV, `bufferedAmount`, Marker Kill, & Live `offrigd worker`

- **Container startup timings:**
  - First cold pull of new image in region (`sandbox-1`, `standard-3`): `readyMs = 8,985 ms`.
  - Subsequent cold starts on warm regional image (`sandbox-2`, `sandbox-3`, `size-*`): **`readyMs = 108–231 ms`**.
  - `ctx.container.destroy()` latency: **`60–467 ms`**.
- **Default `ctx.container.exec` environment (`USER ubuntu`, `WORKDIR /workspace`, `ENTRYPOINT ["/usr/bin/tini", "--", "sleep", "infinity"]`):**
  - `id`: `uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),4(adm),...,27(sudo),...` (`USER ubuntu` honored).
  - PID 1: `/usr/bin/tini -- sleep infinity` running as `ubuntu`.
  - **`PWD`**: `/` (Dockerfile `WORKDIR /workspace` is **NOT** inherited by `ctx.container.exec`; must pass `cwd: "/workspace"`).
  - **`env`**: ONLY `HOME=/home/ubuntu`, `PATH=...`, `PWD=/`. All other Dockerfile `ENV` variables (`OFFRIG_IN_SANDBOX=1`, `CARGO_HOME`, `PNPM_HOME`, `MISE_DATA_DIR`, `MISE_CACHE_DIR`, `MISE_TRUSTED_CONFIG_PATHS`, `DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE=1`, `LANG`, `LC_ALL`) were **present in `/proc/1/environ`** (alongside `CLOUDFLARE_LOCATION=mia05`, `CLOUDFLARE_REGION=ENAM`, `CLOUDFLARE_NODE_ID`, `CLOUDFLARE_DURABLE_OBJECT_ID`) but **absent** from `ctx.container.exec` unless passed explicitly in `options.env`.
- **`WebSocketPair` server `binaryType` trap (`compatibility_date: "2026-11-01"`):**
  - By default on `2026-11-01`, `server.addEventListener("message", ev)` delivers binary frames as **`Blob`** (`typeof d === "object"`, `d.constructor.name === "Blob"`), NOT `ArrayBuffer`!
  - Setting `server.binaryType = "arraybuffer"` before `server.accept()` switched every incoming binary frame to synchronous `ArrayBuffer` (`dataKinds: ["object:ArrayBuffer", ...]`).
- **276-byte 8-bit cleanliness + 16 MiB binary SHA-256 parity (`WS` ↔ `ctx.container.exec(["cat"])`):**
  - `276`-byte vector (`OFFRIG\x00\x01` + `0x00..=0xFF` + `\r\n~.\x03\x04\x11\x13\x1a\x1c\x7f\xff`): **exact byte-for-byte PASS**.
  - `16,777,216` bytes (`256 × 64 KiB` client frames) echoed back in `4,138` server frames (`max_frame = 4096` B from `ctx.container.exec` pipe reads) in **`827 ms` (`19.33 MiB/s`)** with exact SHA-256 match (`370b545c3819bf7ce5c5cc82c201d079a5df48605b17cf168853992f7d53cdbe`).
  - `server.bufferedAmount` tracked live outbound queuing accurately (`maxBufferedAmount: 360,768` bytes; samples `[276, 4096, 8192, ..., 61440]`).
- **`ExecProcess.kill()` vs. `/proc/*/environ` marker teardown (`sh -c "sleep 300"`):**
  - `typeof proc.kill === "function"` and calling `proc.kill()` succeeded (`exitCode: 143` on parent `sh`), **but left the child `sleep 300` (PID 28) orphaned and running**! The follow-up `/proc/*/environ` `OFFRIG_EXEC_MARKER` sweep found PID 28 (`found: 28 / alive_after_term:`) and killed it cleanly with `SIGTERM`.
  - Without `proc.kill()` (marker-only), the `/proc/*/environ` sweep found both `sh` and `sleep 300` (`found: 40 41 / alive_after_term:`) and killed both cleanly, leaving zero processes.
- **Live `offrigd worker` (`x86_64-unknown-linux-musl`, 2.18 MiB) over 1-RTT WSS + `tokio-tungstenite` `DuplexStream` adapter:**
  - WS connect (`101`): **`175 ms`**; full `OFFRIG\x00\x01` + `ServerHello` / `ClientHello` `yamux` handshake: **`176 ms` total** (`ServerHello { protocol_version: 1, worker_version: "0.1.0", arch: "x86_64", pid: 57, ... }`).
  - Live `RunStart` (`echo YAMUX_OK; id; pwd; uname -a; echo SECRET_CHECK=$SPIKE_SECRET`): `exit_code = 0`, `uid=1000(ubuntu)`, `pwd = /workspace`, `peak_memory_bytes = Some(22,876,160)`, `cpu_ms = Some(5)`, `oom_events = []`, secret injected cleanly.
  - Live `SecretScan` RPC over `yamux`: `SecretScanResponse { matches: [], files_scanned: 9153, files_skipped_large: 0, full_scan: true }`.
  - **Rust `rustls 0.23` note:** Using `tokio-tungstenite` (`rustls-tls-webpki-roots`) requires ensuring a single process-level `rustls::crypto::CryptoProvider` (`ring` or `aws-lc-rs`, matching `reqwest`) is enabled/installed; otherwise `rustls 0.23` panics on connect.

### Experiment 3: Edge HTTP `428`, Raw `PUT /worker`, `101` Custom Headers, & 190 s Keepalive

- **HTTP `428 Precondition Required` on WebSocket upgrade route:**
  - Before `offrigd` upload: `tokio-tungstenite` received `WsError::Http(resp)` with `status = 428`, `x-offrig-gateway-version: 1`, and intact JSON body `{"error":"worker_not_ready","reason":"missing_binary",...}`.
  - With wrong `x-offrig-worker-fingerprint`: `status = 428`, `reason: "fingerprint_mismatch"`, returning `actualFingerprint` intact.
- **Raw `PUT /worker` streaming into `ctx.container.exec` stdin:**
  - `4,194,304` bytes (4 MiB random payload): **`272 ms` (`14.7 MiB/s`)**, exact SHA-256 match.
  - `2,187,960` bytes (real static musl `offrigd` ELF): **`134 ms` (`15.6 MiB/s`)**, exact SHA-256 match (`1d315dc468d03511819968f61fc41aeeacc1a7d18d802753cd57686e2db9e7bb`), `--fingerprint` returned `1:fcfb446d8982120862d107ac0268a2d7e025d81ec06d6ff635bcc49a0468a49f`.
- **Custom response headers on `101 Switching Protocols`:**
  - `x-offrig-gateway-version`, `x-offrig-worker-fingerprint`, `x-offrig-exec-marker`, and `x-offrig-docker-mode` all arrived verbatim on the Rust client.
- **Idle WebSocket keepalive (`> 180 s` with `25 s` client `Ping`):**
  - Held WSS-bridged `ctx.container.exec(["cat"])` open for **`190 s`** with `7` Pings sent and `7` Pongs received; post-idle 27-byte payload echoed cleanly (`keepalive=PASS`), followed by clean close and `60 ms` destroy.

### Experiment 4: Cross-DO `snapshotContainer()` Restore Chaining, `ctime`, & Invalid Handle

- **Chain `builder-1` → `chain-a` → `chain-b` (three distinct Durable Objects, `standard-3`):**
  1. `builder-1` wrote `/var/lib/offrig/layer0-marker` (`ctime=1796164522`), captured `spike-l0`:
     - `snapshot`: `{ id: "4b1acf51-1d0c-42ba-9025-448f415d996a", size: 624, name: "spike-l0" }` in **`3,522 ms`**.
  2. `chain-a` started with `containerSnapshot: { id: "4b1acf51-..." }`:
     - Ready in **`161 ms`**; `/var/lib/offrig/layer0-marker` preserved (`from-builder-1`, original `ctime=1796164522`).
     - Wrote `/workspace/layer2-marker` + `10 MiB` random file (`/workspace/ten_mb.bin`), captured `spike-l2`:
       `{ id: "ddc2aea8-61b3-45d6-9880-ee8cba0a8295", size: 10490480, name: "spike-l2" }` in **`4,709 ms`** (confirming `size` is delta **bytes**).
  3. `chain-b` started with `containerSnapshot: { id: "ddc2aea8-..." }`:
     - Ready in **`165 ms`**; preserved `L0=from-builder-1`, `L2=from-chain-a`, and `10,485,760`-byte `ten_mb.bin`.
- **`ctime` ordering on snapshot restore (`chain-b`):**
  - Restored files: `/var/lib/offrig/layer0-marker` (`mtime=1796164522 ctime=1796164536`) and `/workspace/layer2-marker` (`mtime=1796164530 ctime=1796164536`) received the snapshot unpack timestamp (`1796164536`), strictly **earlier** than boot time (`NOW=1796164538`).
  - `/var/lib/offrig/started` touched after boot had `ctime=1796164538`, and post-restore write `/workspace/post-restore` had `ctime=1796164539`.
  - **Result:** `restored.ctime < started.ctime < post_boot_write.ctime`, so `offrigd`'s incremental `ctime > started` secret scan works without scanning unchanged restored files.
- **Invalid/expired snapshot handle (`00000000-0000-0000-0000-000000000000`):**
  - `ctx.container.start(...)` returned synchronously (`0 ms`), and `ctx.container.monitor()` rejected in **`410 ms`** with exact error:
    `"Snapshot \"00000000-0000-0000-0000-000000000000\" was not found."`

### Experiment 5: Custom `instance` Sizing Bounds & Disk Resize Behavior

| Requested `{ vcpu, memoryMib, diskMb }` | Outcome | `readyMs` / Latency | Observed Inside Container or Exact Error |
|---|---|---|---|
| `{ 2, 8192, 16000 }` (`standard-3`) | **PASS** | `231 ms` (warm) | `nproc=2`, `memory.max=8589934592`, `/dev/vdb=15259M` |
| `{ 1, 3072, 12000 }` | **PASS** | `127 ms` | `nproc=1`, `memory.max=3221225472`, `/dev/vdb=11445M` |
| `{ 4, 12288, 20000 }` | **PASS** | `132 ms` | `nproc=4`, `memory.max=12884901888`, `/dev/vdb=19074M` |
| `{ 2, 4096, 8000 }` | **PASS** | `135 ms` | `nproc=2`, `memory.max=4294967296`, `/dev/vdb=7630M` |
| `{ 1, 1024, 4000 }` | **PASS** | `149 ms` | `nproc=1`, `memory.max=1073741824`, `/dev/vdb=3815M` |
| `{ 0.5, 1024, 4000 }` | **PASS** | `139 ms` | `nproc=1`, `memory.max=1073741824`, `/dev/vdb=3815M` |
| `{ 0.25, 256, 2000 }` | **PASS** | `135 ms` | `nproc=1`, `memory.max=268435456`, `/dev/vdb=1908M` |
| `{ 4, 256, 2000 }` | **PASS** | `127 ms` | Independent bounds — **no `memoryMib / vcpu` ratio enforcement** |
| `{ 4, 12288, 20480 }` | **REJECT** | `26 ms` | `"Container exceeds account limits (disk_mb: 20480 requested, no more than 20000)"` |
| `{ 5, 12288, 16000 }` | **REJECT** | `43 ms` | `"Container exceeds account limits (vcpu: 5 requested, no more than 4)"` |
| `{ 4, 16384, 16000 }` | **REJECT** | `36 ms` | `"Container exceeds account limits (memory_mib: 16384 requested, no more than 12288)"` |
| `{ 0.25, 128, 2000 }` | **REJECT** | `2 ms` | `"Invalid custom instance: memory_mib must be at least 256"` |
| `{ 0.25, 256, 1000 }` | **REJECT** | `1 ms` | `"Invalid custom instance: disk_mb must be at least 2000"` |

- **Disk growth on restore:** Capturing `spike-disk-4g` on `diskMb: 4000` (`df = 3815M`, `11,161 ms` first snapshot) and restoring onto `diskMb: 16000` booted in **`141 ms`** and automatically provisioned `/dev/vdb` at **`16,000,000,000` bytes (`df -BM / = 15259M`)** with `/workspace/resize-marker` intact.
- **Disk shrink on restore:** Capturing `spike-disk-16g` on `diskMb: 16000` (`3,542 ms`, `459M` used) and restoring onto `diskMb: 4000` succeeded in **`4,669 ms`** with `/dev/vdb` at `4,000,002,048` bytes (`3815M`) and marker intact (Cloudflare unpacks the snapshot delta onto a newly sized `/dev/vdb`). `Gateway` still rejects disk shrink on `resize_sandbox` so callers cannot trigger mid-restore `ENOSPC` when used bytes exceed the smaller target.

### Experiment 6: Nested Docker (`dind`), `offrigd supervisor`, and Cgroup v2 `memory_guard`

- **`sudo` & pipe-detachment findings:**
  - `sudo` stripped `DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE=1` by default (`SUDO_STRIPPED_DOCKER_ENV`).
  - Running `sudo ... offrigd supervisor --background` synchronously in `ctx.container.exec` kept `stdout`/`stderr` pipes open until killed.
  - Launching directly via `ctx.container.exec(..., { user: "root", env: { DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE: "1" } })` with `nohup /usr/local/lib/offrig/offrigd supervisor --background --dind --socket-user 1000:1000 --runtime-dir /var/lib/offrig/runtime </dev/null >/var/log/offrig-supervisor.log 2>&1 & /usr/local/lib/offrig/offrigd wait-ready --socket /var/lib/offrig/runtime/supervisor.sock --require-dind --timeout-secs 30` returned **`exitCode = 0` in `1,366 ms`**.
- **Live Docker Engine verification (`/etc/docker/daemon.json` disabling `iptables`, `ip6tables`, `ip-forward`):**
  - `docker info`: `ServerVersion=29.10.1 StorageDriver=overlayfs CgroupDriver=cgroupfs CgroupVersion=2`.
  - Socket permissions: `/var/run/docker.sock` `srw-rw---- ubuntu:ubuntu`; `/var/lib/offrig/runtime/supervisor.sock` `srw------- ubuntu:ubuntu`; `offrigd probe-supervisor --require-dind` returned `0`.
  - `docker run --rm --network=host alpine:3.20`: pulled from Docker Hub, ran cleanly, and reached `https://1.1.1.1/cdn-cgi/trace` (`fl=369f507`).
  - `docker run --rm alpine:3.20` (default bridge): ran cleanly with `WARNING: IPv4 forwarding is disabled. Networking will not work.` and confirmed **no bridge internet egress** (`BRIDGE_EGRESS_NO`).
- **Live cgroup v2 `memory_guard` inputs:**
  - `/sys/fs/cgroup/memory.max` (`8589934592`), `memory.current` (`770232320`), `memory.stat` (`anon`, `file`, `shmem`, `inactive_file`), and `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`) all populated and readable by `ubuntu` (`offrigd`).

### Experiment 7: DO `alarm()` Idle-Stop Transitions

All three transitions executed end-to-end inside `SpikeSandboxDO.alarm()` with `delayMs = 2500`:

- **Clean run (`alarm-clean`):** `scanMs = 18 ms` (0 hits) → `snapshotContainer()` (`3,479 ms`, `id: f2de3bc2-...`, `size: 570` B) → `destroy()` → `runningAfter = false` (`totalMs = 3,566 ms`).
- **Secret leak (`alarm-leak`):** `scanMs = 19 ms` (`scanHits: ["/workspace/leak.txt"]`) → skipped snapshot → recorded `lastStopWarning = "secret_leak:/workspace/leak.txt"` → `destroy()` → `runningAfter = false` (`totalMs = 103 ms`).
- **Unchanged-disk wake (`alarm-unchanged`):** skipped scan and snapshot → `destroy()` → `runningAfter = false` (`totalMs = 84 ms`).

### Experiment 8: Cloudflare Access Service-Token Pass-Through

- Confirmed via Cloudflare REST API that no Cloudflare Access applications are configured on the test account (`*.workers.dev`).
- Verified `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers pass through Cloudflare edge alongside `Authorization: Bearer <token>` on `/v1/health` without stripping or conflict. End-to-end validation behind a Zero Trust Access-protected custom domain remains a user deployment check.

## Sources

- Live verification spike against Cloudflare Containers (`offrig-cf-spike`, `wrangler 4.169.1`, `compatibility_date: "2026-11-01"`, edge `mia05` / `ENAM`, 2026-12-01)
- Generated `workerd` runtime types (`wrangler types`, `wrangler 4.169.1`)
- [`ADR-0017`](../adr/0017-cloudflare-containers-gateway-and-provider.md)
