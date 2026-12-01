# Research: M5 Cgroup v2 Working Set, `rustix` Page Size, `aho-corasick`, and Git `GIT_CONFIG_COUNT`

Primary-source findings verified on 2026-12-01 to ground `SPI-1475` (M5 security, memory guard, idle self-stop, and `-p`/`-R` port forwarding; see [`ADR-0014`](../adr/0014-resident-sandbox-supervisor-bidirectional-yamux-and-ram-only-secret-registry.md)).

## 1. Linux Cgroup v2 `memory.current` & `memory.stat` Working-Set Accounting

Verified against the Linux kernel cgroup v2 documentation (`Documentation/admin-guide/cgroup-v2.rst`):

- **`memory.current`** reports hierarchical total memory usage for the cgroup and all descendants, covering anonymous memory (`anon`), file-backed page cache (`file`), kernel memory (slab, page tables, kernel stacks, socket buffers), and `shmem` (`tmpfs`, POSIX shared memory, shared anonymous `mmap`).
- **`shmem` lives on anonymous LRU lists, not `inactive_file`:** Kernel `memory.stat` accounts `shmem`/`tmpfs` separately from `inactive_file`. Subtracting reclaimable clean file cache (`reclaimable_clean = inactive_file.saturating_sub(file_dirty)`) from `memory.current` therefore **never** masks `tmpfs` or anonymous heap pressure under swapless containers, while preventing false-positive OOM kills caused by clean build/package-install page cache (mirroring Kubernetes cAdvisor's `memory.current - inactive_file` working-set metric, made more conservative by preserving `file_dirty` pages that require writeback before reclaim).
- **Fallback when `memory.max` is `"max"` or cgroup v2 is absent:** `/proc/meminfo` exposes `MemTotal` and `MemAvailable` (in KiB), yielding `limit_bytes = MemTotal * 1024` and `used_bytes = (MemTotal - MemAvailable) * 1024` (falling back to `MemFree + Buffers + Cached` when `MemAvailable` is absent).

## 2. `rustix 1.1.6` `"param"` Feature for Safe `page_size()`

Verified directly in the local Cargo registry (`rustix-1.1.6/Cargo.toml` and `rustix-1.1.6/src/param/auxv.rs`):

- `rustix 1.1.6` (already a workspace dependency in `Cargo.lock`) defines `param = []` with **zero additional transitive crates**.
- Enabling `"param"` in `crates/offrigd/Cargo.toml` exposes safe `rustix::param::page_size() -> usize` on both Linux (`getauxval(AT_PAGESZ)`) and macOS, allowing `offrigd` to convert `/proc/<pid>/stat` field 24 (`rss` in pages) accurately across both 4 KiB (`x86_64`) and 64 KiB (`aarch64`) kernels while preserving `unsafe_code = "forbid"`.

## 3. `aho-corasick 1.1.5` in `crates/offrigd` (ADR-0001 Size & Firewall Budget)

Verified directly in `Cargo.lock`, `aho-corasick-1.1.5/Cargo.toml`, and `.github/workflows/ci.yml`:

- **`aho-corasick 1.1.5`** is already resolved in `Cargo.lock` with `rust-version = "1.60.0"` (below `offrig`'s MSRV `1.88`) and default features `["std", "perf-literal"]`, pulling only `memchr` (already in `Cargo.lock` — zero new transitive crates).
- Passes CI's `dependency-firewall` (`crates/offrigd` and `crates/offrig-protocol` forbid `bollard|reqwest|notify|clap|ignore|tar|serde_json|toml|toml_edit`).
- CI's `worker-musl` job compiles `crates/offrigd` with `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`) and enforces static linkage (`no PT_INTERP`) plus the `< 5 MiB` stripped binary size ceiling for both `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.

## 4. Git `GIT_CONFIG_COUNT` + Quoted `!` Credential Helper & `useHttpPath`

Verified against `git-config(1)` / `git-credential(1)` (`git-scm.com`) and tested live with `git 2.56.1`:

- Git (`>= 2.31`) accepts zero-indexed environment config overrides via `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, and `GIT_CONFIG_VALUE_<n>`.
- Setting three consecutive entries appended after any existing `GIT_CONFIG_COUNT`:
  1. `credential.helper = ""` — resets any helper inherited from `/etc/gitconfig`, `~/.gitconfig`, or `.git/config`.
  2. `credential.helper = !'<single-quoted-path>' git-credential` (escaping embedded `'` as `'\''`) — executes `<path> git-credential <op>` via `/bin/sh -c` cleanly even when `<path>` contains spaces.
  3. `credential.useHttpPath = true` — instructs Git to pass `path=` on HTTP/HTTPS credential lookups (required for repository-scoped tokens and subgroups).
- Live verification with `git 2.56.1` (`git credential fill` against a helper located in a directory containing spaces) invoked `ARGV: git-credential get` and returned `username` and `password` with exit code `0` without touching `~/.gitconfig`.

## 5. `yamux 0.14.1` Substream Drop Cancellation

Verified against `yamux 0.14.1` (`Connection::on_drop_stream`):

- Dropping an outbound `yamux::Stream` while in `State::Open` (without prior write-half `shutdown()`) immediately emits a `RST` frame, waking the peer's pending `poll_read` with `Ok(0)`/EOF.
- Keeping a long-lived `0x01` `AwaitHoldCap` substream open on the client and racing `stream.read(&mut [0u8; 1])` against the handler future on the server therefore cancels interrupted `offrig sandbox forward` waiters immediately on `Ctrl-C`, future drop, or client crash without leaking `StreamPermit`s or adding a cancel RPC.

## Sources

- Linux kernel documentation: `Documentation/admin-guide/cgroup-v2.rst` (`memory.current`, `memory.max`, `memory.stat`)
- Local Cargo registry: `rustix-1.1.6/Cargo.toml`, `rustix-1.1.6/src/param/auxv.rs`, `aho-corasick-1.1.5/Cargo.toml`, `yamux-0.14.1`
- Git documentation (`git-scm.com`): `git-config(1)` (`GIT_CONFIG_COUNT`), `git-credential(1)` (`credential.helper`, `credential.useHttpPath`), and empirical test on `git 2.56.1`
- Workspace config: `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml`
