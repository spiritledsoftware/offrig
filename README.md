<p align="center">
  <a href="https://offrig.dev">
    <img src="https://offrig.dev/og-image.png" alt="offrig — Offload compute. Keep your Worktree." width="760" />
  </a>
</p>

<h1 align="center">offrig</h1>

<p align="center">
  Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping your local <strong>Worktree</strong> as the source of truth.
</p>

<p align="center">
  <a href="https://offrig.dev">Website</a> ·
  <a href="https://offrig.dev/docs/">Documentation</a> ·
  <a href="https://offrig.dev/docs/quickstart/">Quickstart</a> ·
  <a href="https://offrig.dev/docs/providers/">Providers</a> ·
  <a href="https://offrig.dev/llms.txt">llms.txt</a>
</p>

> **Status:** Active early development (`v0.2.0`+); releases are automated via GitHub Releases, `install.sh`, Homebrew, and crates.io.

## Installation

### Shell installer (macOS & Linux)

```sh
curl -fsSL https://offrig.dev/install.sh | bash
offrig doctor
```

Installs `bin/offrig` and verified Linux `offrigd` sidecars into `~/.local` by default (override with `OFFRIG_PREFIX` or pin a tag with `OFFRIG_VERSION=v0.2.0`).

### Homebrew (macOS & Linux)

```sh
brew install spiritledsoftware/tap/offrig
offrig doctor
```

### Cargo (crates.io)

```sh
cargo install --locked offrig
```

Note: `cargo install` builds the CLI binary without bundled Linux `offrigd` sidecars; use `install.sh` or Homebrew for ready-to-run bundled sidecars, or build sidecars locally with `just workers`.

### Prebuilt Release Archives

Download `offrig-v<version>-<target>.tar.gz` (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-musl`, or `x86_64-unknown-linux-musl`) from GitHub Releases; each archive bundles `bin/offrig` alongside both Linux `offrigd` sidecars and `libexec/offrigd.sha256`.

### Updating

```sh
offrig update --check
offrig update
```

Standalone installs update `bin/offrig` and verified Linux `offrigd` sidecars atomically in place (pin tags with `--version vX.Y.Z`); Homebrew, Cargo, and other package-manager installs print the owning manager's upgrade command. Disable interactive terminal update notices with `[update] notify = false` in `~/.config/offrig/config.toml` or `OFFRIG_NO_UPDATE_NOTIFIER=1`.

## What it does

- **Seamless offloading:** Run `offrig pnpm test` or `offrig cargo build` with streamed stdout/stderr/TTY, exit code parity, signal forwarding, relative `cwd`, and guarded source **Write-back**.
- **Built-in MCP server & agent skill:** Connect coding agents directly to `offrig mcp` (19 structured stdio MCP tools reusing the **Local daemon**, with bounded output capture, secret redaction, and `--read-only` mode) and install the official `offrig` agent skill via `offrig skill install` (or `npx skills add spiritledsoftware/offrig`).
- **Elastic load-aware Shims:** Opt into `offrig shim install pnpm cargo` + `eval "$(offrig shim env)"` so commands run locally while your laptop has headroom and spill transparently onto a remote **Rig** (`ssh` / `daytona` / `boat` / `cloudflare` / `modal` / `e2b` / `sprites` / `instavm`) when local concurrency slots, CPU load, or available RAM cross `[shim.routing]` limits (with automatic pre-start local fallback if the remote Rig is unreachable).
- **Explicit environment & snapshot control:** Zero-config `mise.toml` and lockfile detection layered under repo `offrig.toml`, with three-layer copy-on-write **Snapshots** (**Base**, **Deps**, and imperative **Saved Snapshots** via `offrig shell` → `offrig snap save`).
- **Multi-worktree concurrency:** Each local git **Worktree** maps to its own persistent Layer-2 **Sandbox** forked via CoW from shared Layer 0/1 snapshots, so parallel coding agents never collide.
- **Provider-agnostic & client-driven:** No hosted `offrig` control plane. Ships `local` (Docker/OrbStack), `ssh` (BYO Linux VM over SSH/Tailscale), `daytona` (managed cloud **Sandboxes**), `boat` (`boat.dev` KVM VMs over REST API v1 + isolated SSH), `cloudflare` (self-hosted Cloudflare Containers Gateway deployable in one command via `offrig rig deploy`), `modal` (Modal serverless **Sandboxes** over pure-Rust gRPC), `e2b` (E2B Cloud and BYOC/self-hosted Firecracker microVMs over REST + `envd` Connect-RPC), `sprites` (Fly Sprites Firecracker microVMs), and `instavm` (InstaVM Firecracker microVMs over REST + isolated OpenSSH `exec`) behind one narrow `Provider` seam.
- **End-to-end diagnostics:** Run `offrig doctor` (or `offrig doctor --offline --json`) to verify CLI version, config trust boundaries, **Local daemon** health, SHA-256-verified `libexec/` `offrigd` sidecars, OpenSSH client, installed **Shims**, and configured **Rigs**.

## Telemetry

Official release binaries collect minimal, anonymous CLI usage and crash telemetry (PostHog and Sentry) to improve reliability — never command arguments, file paths, repository/Rig names, or secrets, and automatically disabled in CI and source builds. Opt out anytime with `offrig telemetry disable`, `DO_NOT_TRACK=1`, `OFFRIG_TELEMETRY=0`, or `[telemetry] enabled = false` in `~/.config/offrig/config.toml`, or inspect sample payloads with `offrig telemetry preview`. See [Telemetry & Privacy](https://offrig.dev/docs/reference/telemetry/) for full details.

## Documentation

- **[`offrig.dev/docs`](https://offrig.dev/docs/)** — user guides, **Provider** setup, CLI & configuration reference, and [`/llms.txt`](https://offrig.dev/llms.txt) for coding agents
- [`docs/architecture/overview.md`](docs/architecture/overview.md) — topology, 3-crate Rust workspace, deep module seams, CLI contract, M0–M6 milestones, and post-v1 backlog
- [`GLOSSARY.md`](GLOSSARY.md) — canonical domain vocabulary
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0024`)
- [`docs/research/`](docs/research/) — primary-source platform notes (Daytona, `boat.dev`, Modal, E2B, Fly Sprites, InstaVM, Docker/Podman/SSH/CoW, M2–M6 crates & release pipeline)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup, PR conventions, and automated release flow
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting and trust-boundary scope
- [`AGENTS.md`](AGENTS.md) — repository rules and agent skill configuration

## License

[MIT](LICENSE)
