# Protocol, Local Daemon, Sync, and Port Forwarding

This document details how `offrig` delivers and talks to the **Worker** (`offrigd`), coordinates connections via the **Local daemon**, pushes deltas, applies guarded **Write-back**, tunnels TCP ports, and exposes **Shims**. See [`ADR-0002`](../adr/0002-universal-in-sandbox-worker-over-multiplexed-stream.md), [`ADR-0004`](../adr/0004-smart-source-writeback-with-atomic-conflict-guard-and-readonly-git-view.md), and [`ADR-0011`](../adr/0011-local-daemon-run-proxy-and-direct-management-invalidation.md).

## Worker Sidecar Delivery (`offrigd`)

- `offrigd` is compiled as a static `linux-musl` binary for both `x86_64` and `aarch64` (<5 MiB stripped).
- Release archives and the Homebrew formula bundle both `libexec/offrigd-linux-aarch64` and `libexec/offrigd-linux-x86_64` alongside `libexec/offrigd.sha256` ([`ADR-0015`](../adr/0015-load-aware-shim-spillover-and-libexec-sidecar-packaging.md)). `WorkerSidecarLocator` checks `OFFRIG_WORKER_BIN`, canonical/raw `../libexec/`, sibling binaries, versioned cache (`$OFFRIG_CACHE_DIR` → `$XDG_CACHE_HOME/offrig` → `$HOME/.cache/offrig`, under `workers/<version>/`), and Cargo `target/` dev builds. Whenever `offrigd.sha256` sits beside a candidate (or lists a missing `../libexec/` binary), SHA-256 verification fails closed without falling back to unverified caches.
- `offrigd` is **not** baked into Layer-0 **Base Snapshot** hashes. On `local` and `ssh` (`DockerProvider`), `offrig` injects the matching static binary for the **Rig**'s target architecture into `/usr/local/lib/offrig/offrigd` (`root:root`, `0755`) before `start_sandbox` so PID 1 can launch `offrigd supervisor`. On every `open_worker_stream` (across `local`, `ssh`, and `daytona`), `offrig` checks the installed **Worker** version/fingerprint and atomically replaces `/usr/local/lib/offrig/offrigd` (upload temp file + rename, avoiding `ETXTBSY` while PID 1 runs) if missing or mismatched ([ADR-0008](../adr/0008-non-root-sandbox-user-and-prestart-worker-injection.md)).
- Upgrading `offrig` therefore never invalidates existing **Base Snapshots** or **Deps Snapshots**, and arbitrary user `image = "..."` or `Dockerfile` configs work unchanged.

## Multiplexed Wire Protocol (`offrig-protocol`)

Every **Provider** adapter returns one raw `AsyncRead + AsyncWrite` byte stream to `offrigd worker` running inside the **Sandbox**:
- `local`: `docker exec -i <container> /usr/local/lib/offrig/offrigd worker` via `bollard`
- `ssh`: same `bollard` exec over the OpenSSH `-W` tunneled Docker socket
- `daytona`: `ssh -T -e none -o BatchMode=yes <token>@ssh.app.daytona.io /usr/local/lib/offrig/offrigd worker`

### Handshake and Framing

1. **Magic banner:** Upon starting, `offrigd worker` writes an 8-byte sentinel (`OFFRIG\x00\x01`) plus a length-prefixed `ServerHello` (`protocol_version`, `arch`, `pid`, `manifest_digest`, `started_marker_ns`). `offrig` scans and discards any leading bytes (such as SSH gateway banners or shell profile noise) until the sentinel appears, then replies with `ClientHello`.
2. **Multiplexing:** Both sides upgrade the stream to `yamux` (`yamux::Connection`). Each logical operation opens its own `yamux` substream with independent window-based flow control, preventing bulk file transfers from head-of-line blocking Ctrl-C signals, interactive PTY traffic, or TCP tunnels (see [`ADR-0007`](../adr/0007-yamux-stream-per-rpc-and-self-contained-run-substreams.md)).
3. **Substream kinds:** Every new `yamux` substream begins with a 1-byte stream tag:
   - `0x01` **Control RPC (stream-per-RPC):** short-lived substream carrying one length-prefixed MessagePack (`rmp-serde`) request/response exchange (`Ping`, `SyncPlan`, `RunSignal`, `RunResizePty`, `WritebackPlan`, `WritebackHashPaths`, `WritebackCommit`, `SecretScan`, `SnapshotPrep`, `RecordLockHash`, `ShutdownIdle`).
   - `0x02` **Sync Blob Stream:** `zstd`-compressed raw file payloads streamed in manifest order with per-file headers (`path`, `mode`, `kind`, `uncompressed_len`, `blake3`), supporting both `Push` (Client → Worker) and `Pull` (Worker → Client) directions and `Workspace` / `Git` scopes.
   - `0x03` **Run Stream:** self-contained bidirectional substream for a single **Run** or `offrig shell`, starting with a `RunStart` frame (carrying a client-assigned `run_id` and optional `PtySpec`), followed by 5-byte binary-framed stdin/stdout/stderr chunks (or framed PTY input/output chunks in TTY mode), and ending with a `RunComplete` exit/telemetry frame.
   - `0x04` **Git Credential Callback (Worker → Client):** opened by `offrigd` when `offrigd git-credential` runs inside a command; asks the local client for an ephemeral credential for `(host, path)` without ever persisting credentials on remote disk.
   - `0x05` **TCP Forward (`-p`, Client → Worker):** carries raw TCP bytes for one accepted connection on `127.0.0.1:<local_port>` dialed to `127.0.0.1:<remote_port>` inside the **Sandbox**.
   - `0x06` **TCP Reverse (`-R`, Worker → Client):** carries raw TCP bytes for one accepted connection on `127.0.0.1:<remote_port>` inside the **Sandbox** dialed to `127.0.0.1:<local_port>` on the laptop.

## Local Daemon (`offrig daemon`)

- **Lazy auto-start:** Every `offrig` command (unless `--no-daemon`) connects to `$XDG_RUNTIME_DIR/offrig/daemon.sock` (Linux) or `~/.cache/offrig/daemon.sock` (macOS, directory mode `0700`). If absent, it acquires an atomic `daemon.lock` file and spawns `offrig daemon run` in the background so concurrent coding agents starting simultaneously share one daemon cleanly.
- **Version self-heal:** On connect, the CLI sends its build digest; if the running **Local daemon** is from an older binary (for example after `brew upgrade offrig`) and has no active **Runs**, the daemon exits cleanly and the CLI spawns the new version automatically. If the older daemon has active **Runs**, the CLI leaves it undisturbed, prints a warning, and falls back in-process (`--no-daemon`).
- **Responsibilities:**
  - Keeps warm `yamux` connections to active **Sandboxes** (avoiding repeated SSH handshakes and Daytona token minting across consecutive **Runs**).
  - Watches active **Worktrees** using `notify` (`FSEvents` on macOS, `inotify` on Linux) and maintains an in-memory + persisted BLAKE3 file index (`~/.cache/offrig/index/`), turning repeated **Run** delta computation into a sub-5 ms diff.
  - Hosts active `-p` / `-R` port-forward listeners and coordinates idle self-exit (default 30 min with no active watches, tunnels, or **Runs**).
- **`--no-daemon` fallback:** Runs the exact same `SyncEngine` and `Provider` code in-process via a parallel `ignore`-crate tree walk and one-shot connection—no resident process required.

## Delta Sync and Remote-Only Paths

### Sync Scope

1. **Normal repositories and linked worktrees:** Syncs all git-tracked files plus non-ignored untracked files (honoring `.gitignore`, `.git/info/exclude`, and global gitignore via the `ignore` crate). Non-git directories sync all files except `.offrigignore` and built-in **Remote-only paths**.
2. **Built-in `Remote-only paths`:** Excluded from both push and **Write-back** and never deleted remotely by sync:
   - `**/node_modules`, `**/.pnpm-store`, `**/.venv`, `/target`, `/*/target`, `**/.turbo`, `**/.next`, `**/.nuxt`, `**/.svelte-kit`, `**/.cache`, `**/__pycache__`, `**/.pytest_cache`, `**/.mypy_cache`, `**/.ruff_cache`, `**/.gradle`, `**/.terraform`, `**/.zig-cache`, `**/.dart_tool`, `**/.wrangler`, `**/.parcel-cache`, `**/.nx`, `**/.expo`, `**/.tox`, `**/.nox`.
   - **Git-tracked precedence:** Any file tracked by git stays synced even if it matches a built-in **Remote-only path**, unless explicitly forced remote-only in `offrig.toml`.
   - **Overrides:** `offrig.toml` supports additional `remote_only` patterns (last-match-wins with `!` negation) and `sync.include` patterns for specific gitignored files (such as `.env.test`), strictly jailed inside the **Worktree** root (`..`, absolute paths, and escaping symlinks are rejected).

### Delta Push Flow

1. Client sends its local manifest digest to `offrigd`. If it equals the **Sandbox**'s last-synced digest, push completes in 1 RTT with zero file transfers.
2. Otherwise client and `offrigd` exchange compact path/BLAKE3 diffs; client streams only added/modified files (compressed with `zstd` over a Sync Blob substream) plus the list of synced-path deletions.
3. `offrigd` applies updates atomically (write temp file in same directory + `chmod` + `rename`), preserving executable bits and relative symlinks, and never deleting paths inside **Remote-only paths**.

### Synthesized Read-Only `.git` View

- Tools like `git rev-parse`, `git diff`, `vitest --changed`, and `turbo --affected` expect a working `.git` inside `/workspace`.
- For linked git **Worktrees** (where local `.git` is a file pointing to an absolute macOS path such as `/Users/.../repo/.git/worktrees/feat-a`), `offrig` synthesizes a self-contained `.git/` directory inside the **Sandbox** combining the worktree's `HEAD` and `index` with the common repo's `refs/`, `packed-refs`, sanitized `config` (all embedded credentials/URL tokens stripped!), and `objects/`.
- **Pack-size cap:** Under `sync.git = "auto"` (default), if `.git/objects` exceeds `sync.git_max_bytes` (default **100 MiB**), `offrig` prints a clear warning naming `sync.git_max_bytes` and falls back to lightweight metadata-only sync (`HEAD`, `index`, `refs/`, `packed-refs`, sanitized `config`, `info/exclude`, `shallow`). `sync.git = "full"` syncs `objects/` unconditionally past the cap (still stripping credentials), while `sync.git = "off"` skips `.git/` synthesis and cleans up any stale synthesized `.git/` in the **Sandbox**.
- Synthesized `.git/` transfers travel in an isolated `SyncScope::Git` lane (tracked separately from workspace `sync-state.bin`), are stripped by `SnapshotPrep` before committing **Deps Snapshots**, and are **never written back** to the laptop unless explicitly requested with `--pull .git/...`.

## Write-back and Conflict Guard

1. **Three-phase diff & commit:** On normal completion, `offrig` sends `WritebackPlan` (`0x01`), which diffs `/workspace` against the **Sandbox**'s persisted `sync-state.bin` (`S`) under `sync.lock` (excluding **Remote-only paths** and `.git/`, plus any `--pull <glob>` matches). Only after the client's local conflict guard clears do file payloads stream over `0x02` `SyncBlob` (`Direction::Pull`) and apply atomically locally, followed by `WritebackCommit` (`0x01`) advancing `sync-state.bin` strictly for applied/converged synced-scope paths (so exit-`124` aborts leave `sync-state.bin` untouched for `offrig sync pull --force`).
2. **Trigger rules:**
   - **Normal command completion** (exit status `0..=255`, including non-zero exits so formatters, snapshot tests, and codegen match local parity): **Write-back** runs unless `--ro` was passed (and `offrig shell` writes back on clean exit unless `--ro`).
   - **Abnormal termination** (SIGINT, SIGKILL, OOM kill, or transport disconnect): **Write-back** is skipped automatically so partial/corrupted files never touch local disk (the **Sandbox** remains intact for `offrig sync pull` if desired).
   - **Explicit pulls (`--pull <glob>`):** Pulls matching files even if they reside under **Remote-only paths** (for example `--pull 'dist/**'` or `--pull 'target/release/app'`). May be combined with `--ro` (`--ro --pull 'dist/**'`), overwriting non-synced targets directly while still conflict-checking any matched path that was in the synced baseline.
3. **Atomic conflict guard:**
   - Before downloading blobs or writing any remotely modified or deleted path back to the laptop, `offrig` checks for content-identical convergence (`local == remote`) and verifies each synced-scope local file matches both its pre-**Run** local hash (`B`) and the **Sandbox**'s synced baseline (`S`).
   - If **any** target file changed locally while the remote command ran:
     - `[sync].conflict = "fail"` / `--conflict=fail` (default): abort **Write-back** atomically without writing partial changes, print every conflicted path, leave the remote **Sandbox** untouched so the user can inspect or run `offrig sync pull --force`, and exit with code **`124`** (taking precedence over non-zero remote exit codes while recording `remote_exit_code` in telemetry).
     - `[sync].conflict = "overwrite"` / `"keep-local"`: opt-in per-**Run** or config policies.
4. **Concurrent Runs in one Sandbox:** Multiple commands running simultaneously inside the same **Worktree** **Sandbox** execute in parallel, while `offrigd` serializes the short push and **Write-back** manifest phases with a lightweight per-**Sandbox** sync lock (and the **Local daemon** serializes push/Write-back per pooled session with `sync_gate`) so concurrent **Runs** never interleave partial sync states.

## Port Forwarding (`-p` / `-R`)

- Forward (`-p 3000`, `-p 8080:3000`, or `ports = [3000]` in `offrig.toml`): **Local daemon** binds `127.0.0.1:<local_port>` and proxies accepted sockets over `yamux` stream `0x05` to `offrigd`, which dials `127.0.0.1:<remote_port>` inside the **Sandbox**.
- Reverse (`-R 5432`, `-R 5432:localhost:5432`): `offrigd` binds `127.0.0.1:<remote_port>` inside the **Sandbox** and opens `yamux` stream `0x06` back to the **Local daemon**, which dials `127.0.0.1:<local_port>`.
- Because all tunnels ride inside the single `offrigd` `yamux` session, `-p` and `-R` behave identically across `local`, `ssh`, and `daytona` without opening host ports or depending on Daytona create-time port declarations.

## Opt-in Load-Aware Command Shims (`offrig shim`)

- `offrig shim install pnpm cargo pytest` writes `# offrig-shim v1` POSIX `/bin/sh` wrappers to `$XDG_DATA_HOME/offrig/shims/` (or `~/.local/share/offrig/shims/`, overridable via `OFFRIG_SHIM_DIR`, enabled via `eval "$(offrig shim env)"`) and forbids infrastructure commands (`offrig`, `offrigd`, `sh`, `ssh`, `git`).
- Each **Shim** fast-paths `OFFRIG_IN_SANDBOX=1` and `OFFRIG_SHIM=off|0` directly in `/bin/sh` (stripping the shim directory from `PATH` and `exec`ing the next real binary) and otherwise resolves `offrig` dynamically so `brew upgrade offrig` never breaks installed shims, invoking hidden pre-scanned `offrig shim exec <cmd> -- "$@"` ([`ADR-0015`](../adr/0015-load-aware-shim-spillover-and-libexec-sidecar-packaging.md)).
- Inside an activated **Worktree** (`offrig.toml` / `offrig.local.toml` present, or explicit `OFFRIG_SHIM`), user-local `[shim]` policy (`mode = "auto" | "always" | "off"`, default `"auto"`) routes commands:
  1. `auto` stays local whenever the effective **Rig** uses the `local` **Provider**, and spills to a remote **Rig** (`ssh` / `daytona`) when normalized 1-minute CPU load (`max_load_ratio`, default `0.75`), available RAM (`min_free_memory_percent`, default `20%`), or kernel-released `flock` local concurrency slots (`max_local_concurrent`, default `2`, with `O_CLOEXEC` preserved via `spawn` + wait) trigger.
  2. If a remote **Rig** fails *before* `RunStarted` in `auto` mode due to Rig/Provider/transport/sidecar/Local-daemon unavailability, the **Shim** warns on `stderr` and falls back locally bypassing the slot cap (never on config, ADR-0005, secret, exit-`124`/`126`/`127`, or post-start failures).
