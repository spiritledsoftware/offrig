# offrig launch copy pack

These drafts target X, Reddit, and Discord. Pair them with the rendered assets in `marketing/out/`.

| Asset | File | Target channel |
| :--- | :--- | :--- |
| 1080p 28-second demo video with audio | `marketing/out/offrig-demo-x.mp4` | X post 1, GitHub README, GitHub Releases |
| 1080p 16-second loop clip with audio, 2.8 MB | `marketing/out/offrig-clip-discord.mp4` | Discord channels, Reddit video posts |
| 1600x900 technical explainer PNG | `marketing/out/offrig-explainer-card.png` | X reply 1, Reddit image posts, Discord |
| Open Graph link card on `offrig.dev` | `site/public/og-image.png` | Link preview for `https://offrig.dev` |

All drafts use the canonical terms from `GLOSSARY.md`: Worktree, Rig, Provider, Sandbox, Worker, Local daemon, Environment, Base Snapshot, Deps Snapshot, Saved Snapshot, Remote-only path, Run, Write-back, and Shim. None of the headlines include a Provider count or a fabricated benchmark.

---

## X

### Launch thread

Post 1. Attach `marketing/out/offrig-demo-x.mp4`. Leave links out of post 1.

> Running 10 or more coding agents across git Worktrees maxes out my laptop CPU and RAM.
>
> I built offrig, an MIT-licensed Rust CLI that runs builds and tests in snapshotted remote Sandboxes. Your local Worktree stays the source of truth.
>
> offrig has no hosted control plane. You connect it to your own compute.

Reply 1. Attach `marketing/out/offrig-explainer-card.png`.

> Each Run follows three steps:
>
> - offrig pushes file deltas from your local Worktree into a remote Sandbox and applies Write-back when the command exits. If you edited a synced file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your Worktree untouched.
> - Three-layer copy-on-write Snapshots share a Base Snapshot and a lockfile-keyed Deps Snapshot across every Worktree, so parallel Sandboxes skip cold dependency installs.
> - One Provider interface connects to Docker, OrbStack, Podman, SSH, Daytona, Boat, Cloudflare Containers, Modal, E2B, and Fly Sprites.
>
> Documentation and quickstart: https://offrig.dev
> Source code: https://github.com/spiritledsoftware/offrig

Reply 2.

> offrig supports both interactive terminal use and coding agents:
>
> - `offrig mcp` runs a built-in stdio MCP server with 19 tools, bounded output capture, secret redaction, and a `--read-only` flag.
> - `offrig skill install` installs the bundled agent skill to `~/.agents/skills/offrig`.
> - `offrig shim install cargo pnpm` creates PATH Shims that run commands locally when host CPU, RAM, and concurrency slots stay below your limits, and route commands to a remote Rig when load crosses those limits.
>
> Install with the shell script or Homebrew:
>
> `curl -fsSL https://offrig.dev/install.sh | bash`
> `brew install spiritledsoftware/tap/offrig`

---

### Follow-up X post A

Post 2 or 3 days after launch. Attach `marketing/out/offrig-clip-discord.mp4`.

> Running `cargo test` and `pnpm test` across a dozen git Worktrees at the same time saturates local CPU and RAM before token generation slows down.
>
> With offrig, you can point a coding agent at `offrig mcp` or install load-aware Shims:
>
> ```sh
> offrig shim install cargo pnpm
> eval "$(offrig shim env)"
> ```
>
> Shims run commands locally when your laptop has free capacity and route them to a remote Rig when CPU, RAM, or concurrency slots cross your configured thresholds. If the remote Rig is unreachable before execution starts, the Shim falls back to the local binary.
>
> Guide: https://offrig.dev/docs/guides/shims/

---

### Follow-up X post B

Post 4 or 5 days after launch. Attach `marketing/out/offrig-explainer-card.png`.

> Cloning an untrusted repository with an `offrig.toml` file should never execute commands on your machine.
>
> A checked-in `offrig.toml` file cannot do any of the following without user-local opt-in:
>
> - Run local secret resolver commands.
> - Escape the Worktree root through `sync.include`.
> - Mount a host Docker socket.
>
> When you run `offrig snap save`, the Worker runs a pre-snapshot `ctime` secret scan inside the Sandbox before capturing the Saved Snapshot.
>
> Security model: https://offrig.dev/docs/concepts/security/

---

## Reddit

Wait 24 to 48 hours between subreddit posts. Answer technical comments during the first two hours.

### r/rust

Title: `offrig: a Rust CLI and static Linux Worker for running local builds and tests in snapshotted remote Sandboxes`

Media: Upload `marketing/out/offrig-clip-discord.mp4`, or post text with `marketing/out/offrig-explainer-card.png`.

Body:

> I built offrig, an MIT-licensed Rust CLI at version 0.4.0, because compiling Rust workspaces and running test suites across parallel git Worktrees saturated my laptop CPU and RAM. I wanted to keep my local editor, git history, and dotfiles instead of moving to a cloud IDE.
>
> The repository is a three-crate Rust workspace:
>
> - `offrig` provides the local CLI and a per-user Local daemon that starts on demand, holds warm Rig connections, watches active Worktrees, and forwards TCP ports over `yamux` via `-p` and `-R`.
> - `offrigd` is a static Linux musl Worker binary for `x86_64` and `aarch64`. The CLI verifies sidecar SHA-256 checksums and runs `offrigd` inside each remote Sandbox to handle delta sync, Write-back tracking, PTY and pipe execution, cgroup v2 memory guards, and pre-snapshot secret scans over one multiplexed stream. It excludes `bollard`, `reqwest`, and `notify` to stay small.
> - `offrig-protocol` defines the wire protocol shared by `offrig` and `offrigd`.
>
> Each Run executes four steps:
>
> 1. offrig reads `mise.toml`, lockfiles, and repository `offrig.toml` to build a cached Layer-0 Base Snapshot and a lockfile-keyed Layer-1 Deps Snapshot. Paths such as `target/` and `node_modules/` stay as Remote-only paths.
> 2. Each local git Worktree forks its own persistent Layer-2 copy-on-write Sandbox from the warm Deps Snapshot.
> 3. Running `offrig cargo test -p my-crate` pushes local file deltas, streams stdout, stderr, or PTY output with exit-code parity, and applies Write-back when the command completes. If you edited a synced file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your local Worktree untouched.
> 4. One `Provider` trait supports local Docker, OrbStack, Podman, bring-your-own Linux hosts over SSH, Daytona, Boat, a self-hosted Cloudflare Containers Gateway deployed via `offrig rig deploy`, Modal over pure-Rust gRPC, E2B over REST and Connect-RPC, and Fly Sprites. There is no hosted offrig control plane.
>
> offrig also ships opt-in load-aware PATH Shims via `offrig shim install cargo` and a built-in stdio MCP server via `offrig mcp`.
>
> Repository: https://github.com/spiritledsoftware/offrig
> Documentation: https://offrig.dev/docs/
> Architecture and ADRs: https://github.com/spiritledsoftware/offrig/blob/main/docs/architecture/overview.md

---

### r/ClaudeAI and coding-agent subreddits

Also fits `r/codex`, `r/vibecoding`, and `r/LocalLLaMA`. For `r/ClaudeAI`, wait 1 hour before reposting and customize the "How I used Claude Code to build this" paragraph below so it matches your actual workflow.

Title: `I built an open-source CLI and MCP server for Claude Code to offload parallel builds and tests from my laptop`

Media: Upload `marketing/out/offrig-clip-discord.mp4`.

Body:

> I built offrig specifically for running multiple Claude Code sessions across git Worktrees without saturating my laptop CPU and RAM. It is free, open-source under the MIT license, and has no hosted service or paid tier.
>
> How Claude Code helped build it: [Edit these 2 or 3 sentences to match your real workflow, for example: I used Claude Code across parallel git Worktrees while building the Rust workspace, implementing Providers, writing integration tests, and iterating on the `offrig mcp` tool schemas. Running `cargo test` and `pnpm build` across several active Claude Code sessions on one laptop was the exact bottleneck that pushed me to build this, and once the first version worked I used offrig itself to offload those builds during development.]
>
> What offrig does for Claude Code:
>
> - Every git Worktree gets its own persistent remote Sandbox forked via copy-on-write from a shared lockfile-keyed Deps Snapshot. Remote-only paths such as `node_modules`, `target/`, and `.venv` stay warm inside the remote Snapshot so new Worktrees skip cold installs.
> - Run `offrig mcp` to expose 19 stdio MCP tools to Claude Code with bounded head-and-tail output capture, secret redaction, and a `--read-only` flag.
> - Run `offrig skill install --agent claude` to install the bundled Claude Code skill that teaches Claude when to offload commands and how to recover from conflicts or OOM errors.
> - Run `offrig shim install pnpm cargo` if you want commands to run locally while your laptop has headroom and route to a remote Rig when CPU, RAM, or concurrency slots cross your configured limits. If the remote Rig is unreachable before start, the Shim falls back to the local binary.
> - When Claude Code runs code generation or a formatter inside a Sandbox, offrig applies Write-back to your local Worktree on exit. If you edited the same file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your Worktree untouched.
> - You choose the compute Provider: your own Linux machine over SSH or Tailscale, local Docker or OrbStack, a self-hosted Cloudflare Containers Gateway, Modal, E2B, Daytona, Boat, or Fly Sprites.
>
> How to try it for free:
>
> ```sh
> curl -fsSL https://offrig.dev/install.sh | bash
> # or: brew install spiritledsoftware/tap/offrig
> offrig skill install --agent claude
> claude mcp add offrig -- offrig mcp
> ```
>
> You can test it free locally with Docker or OrbStack, or connect it to any Linux box you already own over SSH.
>
> Documentation and `/llms.txt`: https://offrig.dev
> GitHub: https://github.com/spiritledsoftware/offrig

---

### r/selfhosted

Title: `offrig: a client-side CLI that offloads local builds and tests to your own Linux machine over SSH or Tailscale`

Media: Attach `marketing/out/offrig-explainer-card.png`.

Body:

> I wanted to run heavy builds and test suites on a spare Linux machine at home without switching to VS Code Remote or running a web IDE control plane.
>
> I wrote offrig in Rust under the MIT license:
>
> - offrig runs on your macOS or Linux laptop with no hosted control plane. Register your remote Linux host with `offrig rig add homelab --provider ssh --host dev@box.ts.net`, then run `offrig cargo test` or `offrig pnpm build` inside your local Worktree.
> - Your source files, editor, and git history stay on your laptop. offrig pushes source deltas to a persistent per-Worktree Sandbox on your Rig, keeps `node_modules/`, `target/`, and `.venv/` as Remote-only paths inside cached copy-on-write Snapshots, streams terminal output, and applies Write-back on exit. If you edited a synced file locally during the Run, offrig aborts with exit code 124 and leaves your Worktree untouched.
> - Opt-in PATH Shims from `offrig shim install cargo pnpm` run commands locally while your laptop has free CPU and RAM. When local load crosses your configured thresholds, the Shim routes commands to your homelab Rig. If your homelab Rig is unreachable before a Run starts, the Shim runs the local binary.
> - The same CLI also works with local Docker, OrbStack, Podman, a self-hosted Cloudflare Containers Gateway via `offrig rig deploy`, Modal, E2B, Daytona, Boat, and Fly Sprites.
> - Checked-in `offrig.toml` files cannot execute local secret resolver commands, escape the Worktree root via `sync.include`, or mount host Docker sockets without user-local opt-in.
>
> GitHub: https://github.com/spiritledsoftware/offrig
> SSH Provider guide: https://offrig.dev/docs/providers/ssh/

---

### r/commandline

Title: `offrig: run local CLI commands in snapshotted remote Sandboxes while keeping your local Worktree as source of truth`

Media: Upload `marketing/out/offrig-clip-discord.mp4`.

Body:

> I built offrig, an MIT-licensed CLI that runs heavy commands such as `offrig cargo test`, `offrig pnpm build`, and `offrig shell` in remote Sandboxes while keeping your local git Worktree authoritative:
>
> - Every Run streams stdout, stderr, and PTY output with signal forwarding, relative `cwd`, and exit-code parity.
> - Three-layer copy-on-write Snapshots cache a Base Snapshot from `mise.toml`, a lockfile-keyed Deps Snapshot, and a per-Worktree Sandbox. You can capture and restore named Saved Snapshots with `offrig snap save` and `offrig snap rollback`.
> - Guarded Write-back checks for local edits before writing remote changes back to your Worktree and aborts with exit code 124 on conflict.
> - Load-aware PATH Shims from `offrig shim install` run commands locally under low load and route them to a remote Rig when CPU, RAM, or concurrency crosses your configured limits.
> - offrig has no hosted control plane and supports Docker, OrbStack, Podman, SSH, Cloudflare Containers, Modal, E2B, Daytona, Boat, and Fly Sprites.
> - `offrig doctor` checks your local installation, config trust boundaries, Worker sidecars, Shims, and configured Rigs.
>
> ```sh
> curl -fsSL https://offrig.dev/install.sh | bash
> brew install spiritledsoftware/tap/offrig
> ```
>
> Source code: https://github.com/spiritledsoftware/offrig
> Documentation: https://offrig.dev/docs/

---

## Discord

Attach `marketing/out/offrig-clip-discord.mp4`. At 2.8 MB it embeds inline without Nitro.

### General Rust and CLI servers

> I built offrig, an MIT-licensed Rust CLI at version 0.4.0 that runs heavy builds and tests in snapshotted remote Sandboxes while keeping your local git Worktree as the source of truth.
>
> - offrig has no hosted control plane. Point it at Docker, OrbStack, Podman, an SSH or Tailscale host, Daytona, Boat, a self-hosted Cloudflare Containers Gateway deployed with `offrig rig deploy`, Modal, E2B, or Fly Sprites.
> - Three-layer copy-on-write Snapshots share a Base Snapshot from `mise.toml` and a lockfile-keyed Deps Snapshot across every Worktree, so `target/` and `node_modules/` stay warm as Remote-only paths.
> - Every Run streams TTY and stdout with exit-code parity and aborts Write-back with exit code 124 if you edited a synced file locally during the Run.
> - Coding-agent support includes load-aware PATH Shims via `offrig shim`, a built-in stdio MCP server via `offrig mcp`, and `offrig skill install`.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> curl -fsSL https://offrig.dev/install.sh | bash
> ```
>
> Website: https://offrig.dev
> GitHub: https://github.com/spiritledsoftware/offrig

---

### AI coding agent servers

Target servers include Claude Code, Codex, OpenCode, and T3 Code.

> I built offrig, an MIT-licensed CLI for developers whose laptops saturate CPU and RAM when running parallel coding agents across git Worktrees.
>
> - Each git Worktree gets an isolated remote copy-on-write Sandbox forked from a shared lockfile-keyed Deps Snapshot, so new Worktrees skip reinstalling `node_modules` or rebuilding `target/`.
> - Connect agents through `offrig mcp` for 19 stdio tools with bounded output capture and secret redaction, or install the bundled skill with `offrig skill install`.
> - Wrap local commands with `offrig shim` so they run locally when idle and route to a remote Rig when host load crosses your configured limits.
> - Your local Worktree stays authoritative. Write-back aborts with exit code 124 if you edited a synced file locally during a Run.
> - Supported Providers include SSH, Docker, OrbStack, Cloudflare Containers, Modal, E2B, Daytona, Boat, and Fly Sprites.
>
> Install: `brew install spiritledsoftware/tap/offrig`
> Website: https://offrig.dev
> GitHub: https://github.com/spiritledsoftware/offrig

---

### Provider community servers

Target servers include Cloudflare, Modal, E2B, Daytona, Fly.io, and Boat.

> I built offrig, an MIT-licensed CLI that runs local builds, tests, and coding-agent commands in [Provider Name] Sandboxes while keeping your local git Worktree as the source of truth.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> <paste provider setup command below>
> offrig cargo test
> ```
>
> offrig pushes file deltas from your Worktree, keeps `node_modules` and `target/` in warm remote Snapshots, streams stdout and TTY output with exit-code parity, and applies conflict-guarded Write-back on exit. It also includes `offrig mcp` for coding agents.
>
> Setup guide: `https://offrig.dev/docs/providers/<provider>/`
> GitHub: https://github.com/spiritledsoftware/offrig

Provider setup commands for the template above:

- Cloudflare: `offrig rig deploy edge --provider cloudflare`, guide at https://offrig.dev/docs/providers/cloudflare/
- Modal: `offrig rig add modal --provider modal`, guide at https://offrig.dev/docs/providers/modal/
- E2B: `offrig rig add e2b --provider e2b`, guide at https://offrig.dev/docs/providers/e2b/
- Daytona: `offrig rig add cloud --provider daytona`, guide at https://offrig.dev/docs/providers/daytona/
- Fly Sprites: `offrig rig add sprites --provider sprites`, guide at https://offrig.dev/docs/providers/sprites/
- Boat: `offrig rig add vm --provider boat`, guide at https://offrig.dev/docs/providers/boat/

---

## Hacker News

Submit as a URL post on https://news.ycombinator.com/submit, then post the first comment immediately after submitting.

Title: `Show HN: offrig, a Rust CLI to offload local builds to remote Sandboxes`

URL: `https://github.com/spiritledsoftware/offrig`

First comment:

> I built offrig, an MIT-licensed Rust CLI at version 0.4.0, to offload heavy builds and test suites onto snapshotted remote Sandboxes while keeping my local git Worktree as the source of truth.
>
> Running `cargo test` and `pnpm build` across several parallel git Worktrees on one laptop saturates local CPU and RAM. I did not want to move my editor, git history, or dotfiles into a cloud IDE or manage a hosted control plane.
>
> Architecture:
>
> - `offrig` is the local CLI and a per-user Local daemon that starts on demand, holds warm Rig connections, watches active Worktrees, and forwards TCP ports over `yamux` via `-p` and `-R`.
> - `offrigd` is a small static Linux musl Worker binary for `x86_64` and `aarch64`, verified by SHA-256 and injected into each remote Sandbox. It handles delta sync, Write-back tracking, PTY and pipe execution, cgroup v2 memory guards, and pre-snapshot `ctime` secret scans over one multiplexed stream. It excludes `bollard`, `reqwest`, and `notify`.
> - `offrig-protocol` holds the shared wire protocol.
>
> How a Run works:
>
> 1. offrig detects `mise.toml` and lockfiles, layered under `offrig.toml`, to cache a Layer-0 Base Snapshot and a lockfile-keyed Layer-1 Deps Snapshot. Heavy directories such as `target/`, `node_modules/`, and `.venv/` stay inside the remote Snapshot as Remote-only paths.
> 2. Each local git Worktree forks its own persistent Layer-2 copy-on-write Sandbox from the warm Deps Snapshot so parallel Worktrees skip cold installs and avoid lock contention.
> 3. `offrig cargo test` pushes local file deltas, streams stdout, stderr, or PTY output with exit-code parity, and applies guarded Write-back on exit. If you edited a synced file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your local Worktree untouched.
>
> A checked-in `offrig.toml` file cannot execute local secret resolver commands, escape the Worktree root through `sync.include`, or mount host Docker sockets without user-local opt-in.
>
> Everything runs client-side with no hosted control plane. One `Provider` trait supports local Docker, OrbStack, Podman, SSH, Daytona, Boat, a self-hosted Cloudflare Containers Gateway via `offrig rig deploy`, Modal, E2B, and Fly Sprites. The CLI also includes opt-in load-aware PATH Shims via `offrig shim` and a built-in stdio MCP server via `offrig mcp`.
>
> One trade-off to note up front. offrig is not a continuous bidirectional file sync daemon or a remote IDE. It syncs deltas per Run and writes back on normal exit so your local Worktree stays authoritative.
>
> Docs and architecture ADRs: https://offrig.dev/docs/ and https://github.com/spiritledsoftware/offrig/blob/main/docs/architecture/overview.md

---

## Suggested rollout schedule

1. Day 1 morning Eastern Time: publish the X launch thread with the 28-second video in post 1 and the explainer PNG plus links in reply 1. Post the 16-second 1080p clip in two or three Rust and CLI Discord channels.
2. Day 2: publish the `r/rust` post and share the Provider template in Provider Discord channels where you participate.
3. Day 3: publish the `r/ClaudeAI` or primary coding-agent subreddit post and X follow-up post A.
4. Day 5: publish the `r/selfhosted` post and X follow-up post B.
