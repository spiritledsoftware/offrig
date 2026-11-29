# offrig

Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping your local **Worktree** as the source of truth.

> **Status:** Planning & architecture settled (v1 implementation starting).

## What it does

- **Seamless offloading:** Run `offrig pnpm test` or `offrig cargo build` with streamed stdout/stderr/TTY, exit code parity, signal forwarding, relative `cwd`, and guarded source **Write-back**.
- **Explicit environment & snapshot control:** Zero-config `mise.toml` and lockfile detection layered under repo `offrig.toml`, with three-layer copy-on-write **Snapshots** (**Base**, **Deps**, and imperative **Saved Snapshots** via `offrig shell` → `offrig snap save`).
- **Multi-worktree concurrency:** Each local git **Worktree** maps to its own persistent Layer-2 **Sandbox** forked via CoW from shared Layer 0/1 snapshots, so parallel coding agents never collide.
- **Provider-agnostic & client-driven:** No hosted `offrig` control plane. v1 ships `local` (Docker/OrbStack), `ssh` (BYO Linux VM over SSH/Tailscale), and `daytona` (managed cloud **Sandboxes**) behind one narrow `Provider` seam.

## Documentation

- [`docs/architecture/overview.md`](docs/architecture/overview.md) — topology, 3-crate Rust workspace, deep module seams, CLI contract, M0–M6 milestones, and post-v1 backlog
- [`GLOSSARY.md`](GLOSSARY.md) — canonical domain vocabulary
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0006`)
- [`docs/research/`](docs/research/) — primary-source platform notes (Daytona, Docker/Podman/SSH/CoW)
- [`AGENTS.md`](AGENTS.md) — repository rules and agent skill configuration

## License

[MIT](LICENSE)
