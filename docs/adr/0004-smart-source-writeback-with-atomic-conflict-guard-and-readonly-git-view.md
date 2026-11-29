---
status: accepted
---

# Smart source Write-back with atomic conflict guard and read-only git view

By default, every **Run** pushes tracked and non-ignored untracked files (excluding **Remote-only paths**, with explicit `sync.include` overrides) and applies remote edits, additions, and deletions on synced paths back to the local **Worktree** upon normal command completion (including non-zero exits, matching local parity). **Write-back** is skipped under `--ro` or when a **Run** ends abnormally (SIGINT, SIGKILL, OOM kill, or disconnect). Before overwriting any local file, `offrig` verifies its current hash matches the pre-**Run** baseline; any local modification aborts **Write-back** atomically (exit code `124`), leaving the remote **Sandbox** intact for inspection or explicit recovery (`offrig sync pull --force` or `--conflict=overwrite|keep-local`).

For git repositories—including linked git worktrees whose `.git` file contains an absolute macOS path—`offrig` synthesizes a self-contained read-only `.git/` view inside the **Sandbox** (stripping credentialed remote URLs from `.git/config`, capping `.git/objects` sync at `sync.git_max_bytes`, default 100 MiB) and never writes `.git/` back by default.

## Considered Options

- **Default smart Write-back with atomic conflict refusal + read-only `.git` view (chosen):** Preserves the seamless `outrun` workflow for formatters, lockfile updates, codegen, and snapshot tests while guaranteeing remote commands never silently clobber concurrent local edits or corrupt local git refs/index. Synthesizing `.git/` keeps `git rev-parse`, `vitest --changed`, and `turbo --affected` working inside linked worktrees.
- **Read-only by default (opt-in `--writeback`):** Eliminates surprise local edits, but adds friction to everyday commands that legitimately edit source files.
- **Continuous bidirectional live sync (Mutagen-style):** Better for long-running remote file watchers, but significantly raises conflict-resolution complexity for concurrent agents; deferred as a future opt-in mode.
- **Exclude `.git/` or sync `.git/` bidirectionally:** Excluding `.git/` breaks git-aware build/test tools; bidirectional `.git/` sync risks index and ref corruption across concurrent **Runs**.

## Consequences

- Remote-only dependency and build directories (`node_modules`, `/target`, `/*/target`, `.venv`, `.turbo`, etc.) never cross the wire unless explicitly requested via `--pull <glob>`, while git-tracked files always win over built-in **Remote-only paths** unless forced in `offrig.toml`.
- Concurrent **Runs** inside the same **Worktree** **Sandbox** serialize their push and **Write-back** phases inside `offrigd` while executing commands in parallel.
