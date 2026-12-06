<p align="center">
  <a href="https://offrig.dev">
    <img src="docs/assets/terminal-demo.gif" alt="offrig offloading cargo test from macOS to a remote Linux Sandbox and aborting Write-back with exit 124 on a local edit conflict" width="840" />
  </a>
</p>

<h1 align="center">offrig</h1>

<p align="center">
  <strong>Keep Claude Code, Codex, your editor, keys, and MCP servers on your laptop.<br />Run heavy <code>cargo test</code> and <code>pnpm build</code> commands on a spare Linux box or a cloud microVM.</strong>
</p>

<p align="center">
  MIT-licensed, client-side Rust CLI with zero hosted control plane.<br />
  Works over SSH/Tailscale, Docker/OrbStack/Podman, Cloudflare Containers, Daytona, Modal, E2B, Boat, Fly Sprites, and InstaVM.
</p>

<p align="center">
  <a href="https://offrig.dev">Website</a> ·
  <a href="https://offrig.dev/docs/">Docs</a> ·
  <a href="https://offrig.dev/docs/quickstart/">Quickstart</a> ·
  <a href="https://offrig.dev/docs/providers/">Providers</a> ·
  <a href="https://offrig.dev/llms.txt">llms.txt</a>
</p>

## Install with your coding agent

Paste this prompt into your coding agent:

```text
Follow the instructions at https://offrig.dev/install-offrig/SKILL.md to install and set up offrig.
```

Your agent installs `offrig` with verified Linux `offrigd` sidecars, runs `offrig doctor`, configures your chosen Rig (SSH/Tailscale, Docker/OrbStack, or a cloud sandbox), and optionally wires up the bundled skill, MCP server, and load-aware shims.

## Manual quickstart

```sh
# 1. Install (macOS & Linux — installs bin/offrig + verified Linux offrigd sidecars into ~/.local)
curl -fsSL https://offrig.dev/install.sh | bash

# 2. Point at any Linux machine over SSH/Tailscale (or try `offrig doctor --rig local` with Docker/OrbStack)
offrig rig add box --provider ssh --host dev@linux-box.ts.net --default

# 3. Prefix any heavy command — output streams live, target/ and node_modules/ stay remote
offrig cargo test
```

Using a cloud sandbox instead? Setup takes one command per provider (`cloudflare`, `daytona`, `modal`, `e2b`, `boat`, `sprites`, `instavm`) — see [Providers](https://offrig.dev/docs/providers/).

Wire up the built-in 19-tool MCP server and bundled agent skill manually:

```sh
npx add-mcp "offrig mcp" --name offrig
offrig skill install
```

## Why developers use it

- **Local auth, keys, and MCPs never leave your laptop.** Running cloud coding agents breaks local MCP servers and forces you to push provider auth into remote sandboxes. `offrig` keeps the agent, editor, git history, and secrets local and offloads only the heavy command execution.
- **Parallel git worktrees without RAM meltdowns.** Each git worktree forks its own isolated remote sandbox via copy-on-write from a shared lockfile-keyed dependency snapshot. Heavy build directories (`target/`, `node_modules/`, `.venv/`) stay remote so new worktrees skip cold installs.
- **Never clobbers local edits (`exit 124`).** Generated files and lockfile updates write back cleanly on exit. If you edited a synced file locally while a remote command modified it, write-back aborts with exit code `124` and leaves your local file untouched.
- **Load-aware PATH shims (`offrig shim`).** Opt in with `offrig shim install cargo pnpm` so fast commands stay local when your laptop has headroom and spill to your remote rig automatically when CPU, RAM, or concurrency cross your limits (with automatic local fallback if the rig is offline).
- **Zero hosted control plane.** Pure client-side Rust CLI (`offrig`) + SHA-256-verified static Linux musl worker (`offrigd`) talking directly to your SSH host, Docker socket, or cloud sandbox API key over one multiplexed stream. Checked-in `offrig.toml` files cannot run local secret resolvers or escape your worktree root without explicit local opt-in.

## Other installation methods

### Shell installer options (macOS & Linux)

Override the install prefix with `OFFRIG_PREFIX` or pin a release tag with `OFFRIG_VERSION=v0.8.0`:

```sh
curl -fsSL https://offrig.dev/install.sh | OFFRIG_VERSION=v0.8.0 bash
offrig doctor
```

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

## Build from source

If you want to audit, fork, or maintain your own build of `offrig` and its static Linux `offrigd` worker sidecars:

**Prerequisites:** Rust 1.88+ ([rustup](https://rustup.rs)), [just](https://github.com/casey/just), and — to cross-compile the Linux musl worker sidecars from macOS or Linux — [zig](https://ziglang.org) + [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild).

```sh
git clone https://github.com/spiritledsoftware/offrig.git
cd offrig

# 1. Build and install bin/offrig into ~/.local/bin (override with `PREFIX=/usr/local just install`)
just install

# 2. Build static Linux offrigd sidecars (x86_64 and aarch64)
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
just workers

# 3. Install sidecars and checksums alongside bin/offrig so offrig works from any repo
mkdir -p ~/.local/libexec
cp target/x86_64-unknown-linux-musl/release/offrigd ~/.local/libexec/offrigd-linux-x86_64
cp target/aarch64-unknown-linux-musl/release/offrigd ~/.local/libexec/offrigd-linux-aarch64
(cd ~/.local/libexec && shasum -a 256 offrigd-linux-x86_64 offrigd-linux-aarch64 > offrigd.sha256)

# 4. Verify CLI, sidecar checksums, and local daemon
offrig doctor --offline
```

Notes for forks and self-maintained builds:

- **Zero telemetry by default:** Source builds have no PostHog or Sentry keys compiled in, so CLI telemetry is automatically disabled.
- **Dev workflow:** Run `just run doctor --offline` or `just test` directly from the repo — `offrig` also discovers `target/<arch>-unknown-linux-musl/{release,debug}/offrigd` automatically while developing inside the checkout.
- **Releases & architecture invariants:** See [CONTRIBUTING.md](CONTRIBUTING.md) for the 3-crate workspace layout (`offrig`, `offrigd`, `offrig-protocol`), `just fmt-check` / `just lint` / `just test`, and automated GitHub Release packaging.

## Telemetry

Official release binaries collect minimal, anonymous CLI usage and crash telemetry (PostHog and Sentry) to improve reliability — never command arguments, file paths, repository/Rig names, or secrets, and automatically disabled in CI and source builds. Opt out anytime with `offrig telemetry disable`, `DO_NOT_TRACK=1`, `OFFRIG_TELEMETRY=0`, or `[telemetry] enabled = false` in `~/.config/offrig/config.toml`, or inspect sample payloads with `offrig telemetry preview`. See [Telemetry & Privacy](https://offrig.dev/docs/reference/telemetry/) for full details.

## Documentation

- **[`offrig.dev/docs`](https://offrig.dev/docs/)** — user guides, **Provider** setup, CLI & configuration reference, and [`/llms.txt`](https://offrig.dev/llms.txt) for coding agents
- [`GLOSSARY.md`](GLOSSARY.md) — canonical domain vocabulary
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0024`)
- [`crates/offrig/tests/architecture_invariants.rs`](crates/offrig/tests/architecture_invariants.rs) — executable checks for crate dependency firewall, deep-module `Provider` seam, CLI vocabulary, local trust boundary, and limit diagnostics
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup, PR conventions, and automated release flow
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting and trust-boundary scope
- [`AGENTS.md`](AGENTS.md) — concise repository guidance for coding agents

## License

[MIT](LICENSE)
