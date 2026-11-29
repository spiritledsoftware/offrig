# Research: Host Container Runtime, CoW Storage, and SSH Transport

Primary-source findings gathered on 2026-11-29 to ground `DockerProvider`, `DockerTransport`, and the `yamux` stream protocol in [`ADR-0002`](../adr/0002-universal-in-sandbox-worker-over-multiplexed-stream.md) and [`ADR-0003`](../adr/0003-oci-image-commits-and-provider-native-snapshots-for-three-layer-cow.md).

## 1. Remote Docker/Podman over SSH: `-W <socket>` vs. `docker system dial-stdio`

- Docker CLI's `ssh://user@host` transport executes `ssh user@host docker system dial-stdio` to proxy stdio to the remote daemon's Unix socket.
- **Podman incompatibility:** Podman does **not** implement `podman system dial-stdio`; invoking it fails with exit code `125` (`unrecognized command`).
- **OpenSSH `-W <socket_path>`:** OpenSSH (6.7+) natively tunnels stdio directly to a remote Unix domain socket via `ssh -T -W /var/run/docker.sock user@host` (or `/run/user/$UID/podman/podman.sock` for rootless Podman).
- **Decision impact:** Driving `bollard` over OpenSSH `-W <socket>` works uniformly on both Docker and Podman hosts with zero host daemon installation.

## 2. Rust SSH Ecosystem: System OpenSSH (`ssh`) vs. `russh`

- **System OpenSSH (`openssh` crate / managed `ssh` subprocess with `ControlMaster=auto`):**
  - Automatically inherits `~/.ssh/config` (`Host`, `Match`, `ProxyJump`, `ProxyCommand`, `IdentityAgent`), Tailscale SSH, Cloudflare Access (`cloudflared access ssh`), 1Password SSH agent, and FIDO2/TouchID keys.
  - Zero extra pure-Rust SSH crypto crate maintenance or compile-time weight.
  - Requires `ssh` on `PATH` (universal on macOS and Linux developer laptops).
- **`russh` (pure Rust async SSH on Tokio):**
  - Zero external binary dependency—useful for minimal/distroless containers or CI environments lacking OpenSSH.
  - Requires custom boilerplate to replicate `~/.ssh/config`, `ProxyJump`, and OS agent behaviors reliably.
- **Decision impact:** v1 uses system OpenSSH behind the `DockerTransport` / `WorkerTransport` seam so user SSH setups work out of the box; a pure-Rust `russh` transport option is tracked as a post-v1 backlog item.

## 3. Multiplexing with `yamux` over a Single Byte Stream

- `docker exec -i` yields a single bidirectional byte stream (no native channel multiplexing), and hosted SSH gateways (such as Daytona) may restrict native SSH `-R` reverse forwarding.
- Running `yamux` over the single stdio stream to `offrigd worker` gives per-stream window-based flow control across concurrent command executions, bulk `zstd` sync blobs, git-credential RPC callbacks, and forward/reverse TCP tunnels—preventing bulk sync traffic from head-of-line blocking Ctrl-C signals or interactive PTY I/O.

## 4. `overlay2` (ext4/xfs) vs. `btrfs` CoW Storage

- **`overlay2` on `ext4`/`xfs`:** Works out of the box on virtually every Linux VM and macOS OrbStack/Docker Desktop with zero disk reformatting or btrfs fragmentation tuning. Trade-off: file-level copy-up when modifying an existing large file from a lower layer (acceptable for Layer-0/1 dev dependencies and source trees, where most writes create new files or touch small source/build artifacts).
- **`btrfs` snapshotter (`containerd`/Docker on `btrfs`):** Instant block-level CoW subvolumes and extent sharing, ideal for modifying multi-GB files across many parallel sandboxes, but requires a dedicated `btrfs` filesystem and periodic metadata/fragmentation care (`NOCOW` for heavy DB writes).
- **Decision impact:** v1 targets standard Docker-compatible OCI containers + image commits (`overlay2` default, automatically benefiting from `btrfs` where configured on the host) and places **Write-back** tracking inside `offrigd` rather than inspecting host `overlayfs` upperdirs. A native `containerd` + `btrfs`/`zfs` `HostRuntime` is tracked as a post-v1 optimization.

## 5. Hetzner Cloud Scale-to-Zero Billing (Recorded for Deferred Hetzner Provider)

Verified during Round 1 planning (for the deferred Hetzner Cloud Provider ticket):
- Powered-off Hetzner Cloud servers continue billing full hourly compute/RAM/NVMe cost.
- True scale-to-zero on Hetzner requires deleting the idle VM while persisting the CoW disk pool on a detached **Hetzner Volume** (~€0.044/GB-month) and re-attaching on wake (or taking a compressed **Hetzner Snapshot** at ~€0.011/GB-month before deleting).

## Sources

- OpenSSH `ssh(1)` manual (`-W host:port` / Unix socket forwarding, `ControlMaster`)
- `bollard` Rust crate documentation (`https://docs.rs/bollard`)
- `yamux` / `russh` / `openssh` Rust crate documentation (`https://docs.rs`)
- `containerd` snapshotter documentation (`overlayfs` and `btrfs` snapshotters)
- Hetzner Cloud FAQ & Pricing documentation (powered-off server, Volume, and Snapshot billing)
