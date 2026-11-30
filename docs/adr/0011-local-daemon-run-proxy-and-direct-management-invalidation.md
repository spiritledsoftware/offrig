---
status: accepted
---

# Local daemon Run proxy with direct management invalidation

When `--no-daemon` is not passed, the `offrig` CLI acts as a thin frontend over a per-user Unix socket (`daemon.sock`) for **Runs**, `offrig shell`, and `offrig sync pull`. The CLI resolves **Worktree** identity, layered `offrig.toml` config, caller environment variables (`-e`, `[run.env]`, `OFFRIG_CONFIG`, `TERM`), local raw-terminal state (`SIGWINCH`/`SIGINT`/`SIGTERM`), and `--report-file` output locally, then streams framed control messages and raw stdin/stdout/stderr chunks over `daemon.sock` while the **Local daemon** owns the `notify` watcher, persisted BLAKE3 index, warm `yamux` `WorkerSession` pool, delta push, and guarded **Write-back** — sharing the exact same execution core that `--no-daemon` runs in-process.

Management commands (`snap`, `sandbox`, `init`, `status`) continue calling the `Provider` seam directly without spawning or requiring the **Local daemon**, sending a best-effort `InvalidateSandbox` notice to `daemon.sock` on mutating operations (`sandbox stop/rm/reset`, `snap rollback`) so pooled `yamux` sessions are dropped immediately. On binary-version mismatch during connect, an idle older **Local daemon** (`active_runs == 0`) exits cleanly so the CLI auto-starts the new binary, whereas a busy older daemon (`active_runs > 0`) is left undisturbed while the upgraded CLI warns and falls back in-process (`--no-daemon`).

## Considered Options

- **Thin-client Run/shell/pull proxy + direct management commands with best-effort invalidation (chosen):** Preserves a single multiplexed `yamux` `WorkerSession` per persistent **Sandbox** across consecutive and concurrent **Runs** (essential for `ssh` and `daytona` latency in M4 and `-p`/`-R` TCP tunnels in M5), guarantees caller environment parity by resolving config/env in the CLI process, keeps management commands fast and daemon-free, and allows `FakeProvider` E2E tests to exercise real Unix-socket daemon IPC via an injectable `Provider` factory.
- **Manifest-only daemon (daemon serves cached BLAKE3 indexes; each CLI opens its own `WorkerSession`):** Simpler IPC without stdio streaming, but throws away warm `yamux` session pooling across **Runs** and cannot host long-lived `-p`/`-R` port forwards or concurrent-Run `sync_gate` coordination.
- **Route all management commands (`snap`, `sandbox`, `status`) through the Local daemon:** Centralizes all `Provider` calls in one process, but forces background daemon startup for simple read-only inspections and duplicates CLI subcommand dispatch over IPC.

## Consequences

- Concurrent persistent **Runs** targeting the same **Sandbox** multiplex over one pooled `Arc<WorkerSession>` while holding a per-slot `sync_gate` only across push and **Write-back** phases (never during command execution); `--isolated` **Runs** reuse the daemon's warm index without entering the persistent pool, and `--recreate` fails fast (exit `125`) if sibling **Runs** are active in that **Sandbox**.
- Watch TTLs and the 30-minute daemon idle self-exit timer refresh strictly on `Run`, `SyncPull`, and active port tunnels — never on `notify` filesystem events or `daemon status` — so idle daemons reliably exit even while developers edit files in an IDE.
