# offrig

Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping your local **Worktree** as the source of truth.

> **Status:** v1 milestones M0–M6 implemented (ready for `v0.1.0` release).

## Installation

### Homebrew (macOS & Linux)

```sh
brew install spiritledsoftware/tap/offrig
offrig doctor
```

### Prebuilt Release Archives

Download `offrig-v<version>-<target>.tar.gz` (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-musl`, or `x86_64-unknown-linux-musl`) from GitHub Releases; each archive bundles `bin/offrig` alongside both Linux `offrigd` sidecars and `libexec/offrigd.sha256`.

## What it does

- **Seamless offloading:** Run `offrig pnpm test` or `offrig cargo build` with streamed stdout/stderr/TTY, exit code parity, signal forwarding, relative `cwd`, and guarded source **Write-back**.
- **Elastic load-aware Shims:** Opt into `offrig shim install pnpm cargo` + `eval "$(offrig shim env)"` so commands run locally while your laptop has headroom and spill transparently onto a remote **Rig** (`ssh` / `daytona`) when local concurrency slots, CPU load, or available RAM cross `[shim.routing]` limits (with automatic pre-start local fallback if the remote Rig is unreachable).
- **Explicit environment & snapshot control:** Zero-config `mise.toml` and lockfile detection layered under repo `offrig.toml`, with three-layer copy-on-write **Snapshots** (**Base**, **Deps**, and imperative **Saved Snapshots** via `offrig shell` → `offrig snap save`).
- **Multi-worktree concurrency:** Each local git **Worktree** maps to its own persistent Layer-2 **Sandbox** forked via CoW from shared Layer 0/1 snapshots, so parallel coding agents never collide.
- **Provider-agnostic & client-driven:** No hosted `offrig` control plane. v1 ships `local` (Docker/OrbStack), `ssh` (BYO Linux VM over SSH/Tailscale), and `daytona` (managed cloud **Sandboxes**) behind one narrow `Provider` seam.
- **End-to-end diagnostics:** Run `offrig doctor` (or `offrig doctor --offline --json`) to verify CLI version, config trust boundaries, **Local daemon** health, SHA-256-verified `libexec/` `offrigd` sidecars, OpenSSH client, installed **Shims**, and configured **Rigs**.

## Documentation

- [`docs/architecture/overview.md`](docs/architecture/overview.md) — topology, 3-crate Rust workspace, deep module seams, CLI contract, M0–M6 milestones, and post-v1 backlog
- [`GLOSSARY.md`](GLOSSARY.md) — canonical domain vocabulary
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0015`)
- [`docs/research/`](docs/research/) — primary-source platform notes (Daytona, Docker/Podman/SSH/CoW, M2–M6 crates & release pipeline)
- [`AGENTS.md`](AGENTS.md) — repository rules and agent skill configuration

## License

[MIT](LICENSE)
