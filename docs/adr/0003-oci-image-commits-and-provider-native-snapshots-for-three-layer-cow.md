---
status: accepted
---

# Three-layer CoW via OCI image commits and provider-native snapshots

Each local **Worktree** maps to a persistent Layer-2 **Sandbox** forked via copy-on-write from a shared **Deps Snapshot** (Layer 1) and **Base Snapshot** (Layer 0), with `--isolated` available for ephemeral per-command forks. On `local` and `ssh` **Rigs**, both **Providers** share one `DockerProvider` (`bollard`) using OCI containers and OCI image commits for **Base**, **Deps**, and **Saved Snapshots** (`ssh` tunnels the remote Docker/Podman socket via OpenSSH `-W <socket>` with `ControlMaster=auto`, requiring no root host daemon on the SSH machine). On `daytona` **Rigs**, all three snapshot layers map onto Daytona's native Snapshots API (`POST /api/snapshots` and `POST /api/sandbox/{id}/snapshot`). **Write-back** change detection lives inside `offrigd` rather than inspecting host `overlayfs` upperdirs.

## Considered Options

- **Docker-compatible OCI commits on `local`/`ssh` + native Daytona Snapshots + in-worker Write-back diffing (chosen):** Works out of the box on macOS OrbStack/Docker and any stock `ext4`/`xfs`/`btrfs` Linux VM without disk reformatting or host daemon installation; exercises both host-pool and hosted-sandbox topologies across the same `Provider` seam in v1; naturally benefits from block-level CoW when Docker runs on `btrfs`; and leaves every **Snapshot** already in OCI image form for future cold registry push/pull.
- **Dedicated `containerd` + `btrfs`/`overlayfs` host manager on `ssh`:** Gives faster block-level snapshots and host-side upperdir diffing, but requires root and dedicated filesystem setup on every SSH host and splits snapshot and diffing logic from `local` and `daytona`.
- **Mandatory microVMs (Firecracker/Kata/`microsandbox`) in v1:** Stronger kernel isolation, but requires KVM/nested virtualization unavailable on many cheap VMs and breaks `local` Docker parity for single-owner trusted workloads.
- **Ephemeral per-command CoW forks by default:** Avoids any Layer-2 state drift, but discards incremental build caches (`target/`, `.tsbuildinfo`, Vitest cache) between consecutive commands in the same **Worktree**.

## Consequences

- `local` and `ssh` share one deep `DockerProvider` module, with OCI image/container labels (`dev.offrig.*`) making remote inventory self-describing across laptops.
- Using OpenSSH `-W <socket>` instead of `docker system dial-stdio` supports both Docker and Podman hosts while inheriting `~/.ssh/config`, `ProxyJump`, Tailscale SSH, and hardware keys.
- Native `containerd`/`btrfs`, microVMs, and cold S3/R2/OCI Snapshot stores stay cleanly behind the `Provider`/`HostRuntime`/`SnapshotStore` seams for post-v1 work.
