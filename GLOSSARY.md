# offrig

offrig offloads local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping the local checkout as the source of truth.

## Compute

**Rig**:
One configured remote or local compute target (`daytona`, `homelab`, `local`), chosen by default or with `--rig`.
_Avoid_: target, backend, host, cluster

**Provider**:
The driver kind behind a **Rig** (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`), owning **Sandbox** and **Snapshot** lifecycle and opening streams to the **Worker**.
_Avoid_: driver, adapter, platform

**Sandbox**:
One persistent, isolated copy-on-write container or machine bound to a single local **Worktree** on a **Rig**, forked from a **Deps Snapshot** or **Base Snapshot** (or bootstrapped per-**Sandbox** on **Providers** without shared cross-**Sandbox** snapshots such as `sprites`).
_Avoid_: workspace, container, instance, box

**Worker**:
The static Linux process (`offrigd`) running inside every **Sandbox** that serves delta sync, **Write-back** tracking, command execution, port forwarding, memory protection, and pre-snapshot secret scans over a single multiplexed stream.
_Avoid_: agent, remote daemon, helper

**Local daemon**:
The lazily auto-started per-user background process (`offrig daemon`) on the developer's machine that holds warm connections to active **Rigs**, watches active **Worktrees**, and coordinates port forwards.
_Avoid_: client daemon, proxy, watcher

## Snapshots and Environments

**Environment**:
The resolved declarative runtime specification (base image or `Dockerfile`, system packages, `mise` toolchains, setup hooks, **Remote-only paths**, and env/secret rules) produced by layering a repository's `offrig.toml` over user-global configuration.
_Avoid_: profile, template, config

**Snapshot**:
An immutable, captured filesystem state (plus memory state on `instavm`) on a **Rig** of one of three kinds: **Base Snapshot**, **Deps Snapshot**, or **Saved Snapshot**.
_Avoid_: checkpoint, golden image, template

**Base Snapshot**:
A content-addressed Layer-0 **Snapshot** of an **Environment** (OS image, packages, `mise` toolchains, and environment setup), shared across repositories with the same **Environment** hash and target architecture.
_Avoid_: base image, layer 0, env snapshot

**Deps Snapshot**:
A content-addressed Layer-1 **Snapshot** forked from a **Base Snapshot**, holding lockfile-keyed **Remote-only paths** and warm package caches, shared across every **Worktree** of a repository.
_Avoid_: workspace snapshot, layer 1, cache snapshot

**Saved Snapshot**:
A user-named **Snapshot** captured explicitly from an existing **Sandbox** (for example after an interactive `offrig shell` session) via `offrig snap save` (scoped per-**Sandbox** and restored in place on `sprites`).
_Avoid_: manual snapshot, imperative snapshot, checkpoint

**Hold cap**:
The maximum time active port forwards or background holds may keep a **Sandbox** running without an active **Run** or shell before idle shutdown triggers.
_Avoid_: max uptime, hard timeout

## Sync and Execution

**Worktree**:
A local git worktree (or standalone non-git project directory) on the developer's machine that remains the source of truth for source files.
_Avoid_: checkout, workspace, repo

**Run**:
One command invocation (`offrig <cmd>`) inside a **Sandbox** (or an ephemeral `--isolated` fork), encompassing delta push, remote execution, resource telemetry, and **Write-back**.
_Avoid_: job, task, exec

**Remote-only path**:
A path kept exclusively inside **Deps Snapshots** and **Sandboxes**, excluded from sync in both directions and protected from sync deletion (such as `node_modules`, `/target`, `.venv`, and `.turbo`).
_Avoid_: ignored path, container-only path, excluded path

**Write-back**:
Applying remote additions, edits, and deletions on synced paths back to the local **Worktree** when a **Run** completes normally, subject to local-edit conflict checks.
_Avoid_: reverse sync, pull-back, download

**Shim**:
An opt-in wrapper executable installed by `offrig shim` that transparently routes matching commands inside configured **Worktrees** either locally or to a remote **Rig** (automatically spilling over under host load or always offloading per user policy) and falls through to the local binary elsewhere.
_Avoid_: alias, proxy command, interceptor
