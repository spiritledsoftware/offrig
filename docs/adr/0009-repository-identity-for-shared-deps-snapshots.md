---
status: accepted
---

# Repository identity for shared Deps Snapshots

Layer-1 **Deps Snapshots** (`offrig/deps:<repo>-<arch>-<lock_hash>`, label `dev.offrig.repo`) identify a repository as `<slug>-<12hex>` derived in priority order from: (1) the normalized `origin` git remote URL (stripping embedded credentials, scheme/SCP syntax differences, and trailing `.git`), (2) `BLAKE3(canonical git-common-dir)` for local-only git repositories without an `origin` remote, and (3) `worktree_hash` for standalone non-git directories. Linked git **Worktrees** share `.git/config` and `git-common-dir`, so every **Worktree** of a repository resolves the exact same `repo` identity while keeping separate per-**Worktree** Layer-2 **Sandboxes** keyed by `dev.offrig.worktree`.

## Considered Options

- **Normalized `origin` URL → `git-common-dir` hash → `worktree_hash` (chosen):** Shares immutable, content-addressed `(arch, env_hash, repo, lock_hash)` **Deps Snapshots** across linked **Worktrees**, separate local clones, and multiple laptops targeting a shared `ssh` or `daytona` **Rig** (aligned with [ADR-0003](0003-oci-image-commits-and-provider-native-snapshots-for-three-layer-cow.md)), while degrading cleanly for local-only repos and non-git directories.
- **Canonical `git-common-dir` hash only:** Shares Layer-1 **Deps Snapshots** across linked **Worktrees** on one machine and is immune to remote renames, but prevents separate clones or a second laptop from reusing warm **Deps Snapshots** on a shared remote **Rig**.
- **Worktree directory basename only (M1 placeholder):** Breaks sharing across linked git **Worktrees** whose folders have different basenames and collides across unrelated repositories sharing a common folder name (such as `app`).

## Consequences

- Changing a repository's `origin` URL causes at most a one-time Layer-1 **Deps Snapshot** cache miss without affecting existing Layer-2 **Sandboxes** (which remain keyed by `dev.offrig.worktree`).
- Credential stripping during URL normalization ensures embedded tokens in remote URLs never leak into hashes, tags, or OCI labels.
