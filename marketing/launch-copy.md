# offrig launch copy pack

These drafts target X, Reddit, Discord, Hacker News, Provider co-marketing outreach, and developer or MCP directories. They build on the positioning in `.agents/product-marketing.md` and pair with the rendered assets in `marketing/out/`.

| Asset | File | Target channel |
| :--- | :--- | :--- |
| 1080p 28-second demo video with audio | `marketing/out/offrig-demo-x.mp4` | X launch thread post 1, GitHub README, GitHub Releases |
| 1080p 16-second loop clip with audio, 2.5 MB | `marketing/out/offrig-clip-discord.mp4` | Discord channels, Reddit video posts, X follow-ups |
| 1600x900 technical explainer PNG | `marketing/out/offrig-explainer-card.png` | X reply 1, X engineering thread, `r/selfhosted` |
| Open Graph link card on `offrig.dev` | `site/public/og-image.png` | Link preview for `https://offrig.dev` |

All drafts follow `GLOSSARY.md` terms: Worktree, Rig, Provider, Sandbox, Worker, Local daemon, Environment, Base Snapshot, Deps Snapshot, Saved Snapshot, Hold cap, Run, Remote-only path, Write-back, and Shim. No headline states a Provider count or a fabricated benchmark.

Every `offrig.dev` link includes a `?ref=` tag so you can count which channel sends traffic instead of counting likes. Strip `?ref=` parameters before opening pull requests on awesome lists or registries.

---

## X

Follow these X posting rules from the `social` skill on every post below:

- Put the topic and specific claim in the first 8 words so topic routing places the post.
- Leave external links out of post 1 and put links in reply 1.
- Wait at least 60 minutes between original posts so your posts do not decay each other.
- Stay active for 30 minutes after posting to answer every reply.
- Spend 15 minutes a day quote-posting or replying with concrete help on active threads about parallel coding agents eating laptop RAM or cloud agents stalling on local keys and MCP servers.

### Core positioning thread

Use this as your pinned profile thread or primary introduction. Attach `marketing/out/offrig-demo-x.mp4` to post 1.

Post 1.

> Cloud coding agents stall because your keys and MCP servers live on your laptop. Running 10 agents locally melts your RAM.
>
> Keep Claude Code, Codex, MCPs, and your Worktree local. Offload only builds and tests with offrig, an MIT Rust CLI.

Reply 1. Attach `marketing/out/offrig-explainer-card.png`.

> `offrig cargo test` runs in a per-Worktree Sandbox forked from a shared Deps Snapshot, then applies Write-back. Local edit conflict aborts with exit 124.
>
> Docs: https://offrig.dev/?ref=x-launch
> GitHub: https://github.com/spiritledsoftware/offrig

Reply 2.

> One Rust `Provider` trait talks to Docker, OrbStack, Podman, SSH, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> Includes `offrig mcp` with 19 stdio tools and `offrig skill install`.
>
> `brew install spiritledsoftware/tap/offrig`

---

### Wave 2 ship post on InstaVM

One story only: a Reddit user named their microVM workflow, and the Provider shipped the same day. Attach a cropped screenshot of the Reddit thread with `badhiyahai`.

Post 1.

> Yesterday a Reddit user asked for `@instavm_io` Firecracker microVMs in offrig: custom OCI Base Snapshot, one Deps Snapshot, then parallel builds across two git Worktrees.
>
> I shipped the InstaVM Provider in offrig v0.7.0 the same day.

Reply 1.

> Live testing caught one real boundary. InstaVM snapshots capture full VM memory and disk, so disk-only `ctime` scans are not enough.
>
> Shared Deps Snapshots fail closed if you configure secrets.
>
> Guide: https://offrig.dev/docs/providers/instavm/?ref=x-instavm

---

### Wave 2 engineering thread on v0.8.0

High-bookmark technical thread for Rust and infrastructure engineers. Attach `marketing/out/offrig-explainer-card.png` to post 1.

Post 1.

> Putting Docker, SSH hosts, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM behind one Rust `Provider` trait broke four assumptions in our lifecycle code.
>
> We fixed all four in offrig v0.8.0.

Reply 1.

> 1. Memory and disk VM snapshots break disk-only secret scans.
>
> Container snapshots catch file leaks with a `ctime` scan. Firecracker snapshots like InstaVM capture process RAM too, so shared Deps Snapshots refuse upfront if you configure secrets.

Reply 2.

> 2. Raw OpenSSH argument strings hide option-injection bugs.
>
> User-supplied hosts, paths, and flags can parse as SSH options. Every SSH-backed Provider now enforces `--` separators, validates tokens before spawn, and isolates keys with `-F /dev/null`.

Reply 3.

> 3. Implicit booleans fail when 8 Worktrees retry at once.
>
> In v0.8.0 we replaced scattered flags with explicit state machines across pooled Local daemon slots, degraded polling, Write-back gating, Hold-cap grace windows, Cloudflare SandboxDO, and Modal stdin.

Reply 4.

> 4. One shared contract test suite now verifies every Provider against the same invariants.
>
> If you have wrapped containers and microVMs behind one Rust trait, which lifecycle edge case bit you first?
>
> Internals: https://offrig.dev/docs/internals/?ref=x-v080

---

### Follow-up X post on load-aware Shims

Anchored in real developer feedback that paying remote latency on fast local tests feels slow when your laptop is idle. Attach `marketing/out/offrig-clip-discord.mp4`.

Post 1.

> Offloading every `pnpm test` feels slow when your laptop is idle. Running 10 locally melts your RAM.
>
> `offrig shim install cargo pnpm` runs locally when CPU and RAM are free, and routes to your remote Rig once load crosses your threshold.

Reply 1.

> If your remote Rig is unreachable before a Run starts, the Shim runs your local binary instead of failing your build.
>
> Guide: https://offrig.dev/docs/guides/shims/?ref=x-shims

---

### Follow-up X post on untrusted repos

Security angle for developers cloning third-party repositories with coding agents. Attach `marketing/out/offrig-explainer-card.png`.

Post 1.

> Cloning a random GitHub repo with an `offrig.toml` file should never run shell commands on your laptop.
>
> Checked-in `offrig.toml` files cannot run secret resolvers, escape the Worktree via `sync.include`, or mount host Docker without local opt-in.

Reply 1.

> Every limit names itself and the config file that controls it, and `offrigd` runs a pre-snapshot `ctime` secret scan before committing Deps Snapshots or Saved Snapshots.
>
> Security model: https://offrig.dev/docs/concepts/security/?ref=x-security

---

### Quote-tweet and reply triggers for X listening

Search X daily for `"subagents" "ram"`, `"claude cloud" "mcp"`, `"codex cloud" "env"`, and `"worktrees" "laptop"`. Quote-post or reply only when the person describes one of these two real pains:

- Cloud agents missing local keys, `.env`, or MCP servers. Answer their laptop-off question honestly first, then share the split: keep the agent, MCP servers, and keys local, and offload only heavy builds and tests onto a remote Sandbox. Mention `@boatdotdev` or `@instavm_io` when they already use one.
- Too many local subagents exhausting laptop RAM. Share `offrig shim install cargo pnpm` or `offrig mcp` so their local agents keep running while `cargo test` and `pnpm build` spill to a remote Rig.

---

## Reddit

Wait 24 to 48 hours between subreddit posts. Match each community's tone, avoid copy-pasting the same bullet list across subs, and answer every comment in the first two hours.

### Reply to badhiyahai on issue 67

> I shipped the InstaVM Provider in offrig v0.7.0, and v0.8.0 is out too.
>
> Your day-one flow works. You can build a pinned Debian or Ubuntu Base Snapshot from `[env].image`, install dependencies once into a Deps Snapshot, and fork per-Worktree Sandboxes to run parallel builds and tests with guarded Write-back.
>
> Quick setup:
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> # or: curl -fsSL https://offrig.dev/install.sh | bash
> export INSTAVM_API_KEY="instavm_sk_..."
> offrig rig add instavm --provider instavm --api-key-env INSTAVM_API_KEY --default
> offrig cargo test
> ```
>
> InstaVM VM snapshots capture full VM memory and disk. Because of that, offrig refuses to build a shared Deps Snapshot when you configure secrets or git credentials, and `offrig snap save` requires `--allow-secrets`.
>
> Docs: https://offrig.dev/docs/providers/instavm/?ref=reddit-instavm
> If you hit any issues with your OCI image or parallel Worktrees, comment on issue 67.

---

### r/selfhosted

Lead with the homelab pain and spend almost the whole post on SSH and Tailscale rather than cloud Providers.

Title: `I got tired of VS Code Remote, so I built a Rust CLI that offloads local builds and tests to my Linux homelab over Tailscale`

Media: Attach `marketing/out/offrig-explainer-card.png`.

Body:

> I have a spare Linux desktop sitting on my Tailscale network with plenty of RAM, while my MacBook throttles every time I run `cargo test` or a couple of parallel builds. I tried VS Code Remote and cloud devboxes, but I hated moving my editor, dotfiles, and git state off my laptop or running a web control plane.
>
> I wrote offrig, an MIT-licensed client-side Rust CLI, to keep my local git Worktree as the source of truth and send only heavy commands to my Linux machine.
>
> Setup is one command against any Linux host you can SSH into:
>
> ```sh
> offrig rig add homelab --provider ssh --host dev@box.ts.net --default
> offrig cargo test
> ```
>
> How it works on a homelab host:
>
> - offrig copies a small static Linux musl Worker binary named `offrigd` to the remote Sandbox and talks to it over one multiplexed SSH stream with `-F /dev/null`. There is no hosted control plane or background web server to maintain.
> - Each git Worktree gets its own persistent Sandbox forked from a shared Base Snapshot and lockfile-keyed Deps Snapshot. Heavy directories such as `target/`, `node_modules/`, and `.venv/` stay on the Linux host as Remote-only paths.
> - When a command finishes, offrig writes generated files back to your local Worktree. If you edited a synced file locally during the Run, Write-back aborts with exit code 124 and leaves your local files unchanged.
> - Optional load-aware PATH Shims from `offrig shim install cargo pnpm` run commands on your laptop while CPU and RAM are free, spill to your homelab Rig under load, and run locally if your homelab is offline before a Run starts.
> - Untrusted repositories with a checked-in `offrig.toml` cannot run local secret resolvers, read outside the Worktree root, or mount host Docker sockets without opt-in in `~/.config/offrig/config.toml`.
>
> The same CLI also talks to local Docker, OrbStack, Podman, a self-hosted Cloudflare Containers Gateway, and cloud microVM Providers if you ever travel away from your homelab.
>
> GitHub: https://github.com/spiritledsoftware/offrig
> SSH Provider guide: https://offrig.dev/docs/providers/ssh/?ref=r-selfhosted
>
> Curious how people here are offloading heavy compiles to home servers right now. Are most of you using SSH wrappers, `sccache` or `distcc`, or living inside tmux on the server?

---

### r/ClaudeAI and coding-agent subreddits

This draft also fits `r/codex`, `r/vibecoding`, and `r/LocalLLaMA`. For `r/ClaudeAI`, replace the bracketed paragraph with 2 or 3 honest sentences describing how you used Claude Code to build offrig so the post satisfies `ClaudeAI-mod-bot` criterion b.

Title: `I built an open-source CLI and MCP server so Claude Code can run parallel builds across git Worktrees without melting my laptop RAM`

Media: Upload `marketing/out/offrig-clip-discord.mp4`.

Body:

> Running 4 to 10 Claude Code sessions in parallel across git Worktrees kept saturating my laptop RAM whenever two or three agents ran `cargo test` or `pnpm build` at the same time. Moving the agents to Claude Cloud fixed the RAM problem, but then the agents kept stalling because my local MCP servers, `.env` files, and git credentials live on my laptop.
>
> I built offrig to keep Claude Code, my local Worktrees, my MCP servers, and my keys on my laptop while offloading only the heavy builds and tests to snapshotted remote Sandboxes. It is free, open-source under the MIT license, and has no hosted service or paid tier.
>
> [Replace these 2 or 3 sentences with your real Claude Code workflow. Explain how Claude Code helped build the three Rust crates, Providers, integration tests, or `offrig mcp` tool schemas, and how running parallel builds across active Claude Code sessions led you to build offrig.]
>
> How it fits into Claude Code:
>
> - `offrig mcp` runs a local stdio MCP server with 19 tools, bounded head-and-tail output capture so test logs do not fill your context window, secret redaction, and a `--read-only` mode.
> - `offrig skill install --agent claude` installs the bundled skill that tells Claude when to offload commands and how to recover from Write-back conflicts or out-of-memory errors.
> - `offrig shim install pnpm cargo` lets Claude keep calling normal commands. They run locally while your laptop has free CPU and RAM, spill to a remote Rig when load crosses your limits, and run locally if the remote Rig is unreachable before start.
> - Every git Worktree forks its own persistent Sandbox from a shared lockfile-keyed Deps Snapshot, so new Worktrees reuse warm `node_modules` and `target/` directories instead of cold-installing from scratch.
> - If Claude runs a formatter or codegen remotely and you edited the same file locally during the Run, Write-back aborts with exit code 124 and leaves your Worktree unchanged.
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
> You can test it free with local Docker or OrbStack, or connect it to any Linux machine you own over SSH or Tailscale. It also supports Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> Docs and `/llms.txt`: https://offrig.dev/?ref=r-claudeai
> GitHub: https://github.com/spiritledsoftware/offrig
>
> How are you handling heavy test suites when you run multiple Claude Code worktrees at once?

---

### r/madeinrust and Monday r/rust weekly thread

Standalone launch posts are not allowed on `r/rust` under its "No Code Dumps" rule. Use the title below for `r/madeinrust`, or paste the body as a top-level comment in Monday's `r/rust` "What's everyone working on this week?" megathread.

Title: `What broke putting Docker, SSH, and Firecracker microVMs behind one Rust Provider trait in offrig v0.8.0`

Body:

> I have been building [offrig](https://github.com/spiritledsoftware/offrig), an MIT-licensed Rust CLI and static Linux musl Worker named `offrigd` that offloads heavy builds and tests to snapshotted remote Sandboxes while keeping your local git Worktree as the source of truth.
>
> The repository contains three Rust crates: `offrig` for the CLI and per-user Local daemon, `offrigd` for a small musl Worker binary that excludes `bollard`, `reqwest`, and `notify`, and `offrig-protocol` for the multiplexed wire protocol over `yamux`.
>
> Putting local Docker, SSH hosts, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM Firecracker microVMs behind one `Provider` trait forced three engineering cleanups in v0.8.0:
>
> - Memory and disk snapshots changed our secret boundary. Disk-only Providers catch leaked credentials with a pre-snapshot `ctime` scan inside `offrigd`. On InstaVM, Firecracker snapshots capture process RAM too, so shared Deps Snapshots now fail closed whenever you configure secrets or git credentials.
> - Implicit booleans failed under concurrent Worktrees and retries. We replaced scattered lifecycle flags with explicit state machines across pooled Local daemon slots, degraded Worktree polling, Run acquisition and Write-back gating, Hold-cap grace windows, Cloudflare SandboxDO lifecycles, and Modal stdin streaming.
> - Shared contract tests now cover every Provider. Every Provider implementation runs through one shared trait conformance suite, and every SSH-backed Provider enforces `--` argument separators and isolated `-F /dev/null` keypairs.
>
> Architecture internals: https://offrig.dev/docs/internals/?ref=r-madeinrust
>
> If you have wrapped disparate container and microVM APIs behind one Rust trait, how did you structure capability negotiation without turning the trait into an enum soup?

---

### r/commandline

Focus on Unix CLI craft: exit codes, PTY fidelity, port forwarding, and diagnostics.

Title: `offrig: run heavy commands in remote snapshotted Sandboxes with PTY parity, exit-code 124 conflict guards, and load-aware PATH Shims`

Media: Upload `marketing/out/offrig-clip-discord.mp4`.

Body:

> I built offrig because I wanted `offrig cargo test` and `offrig pnpm build` to behave like normal local terminal commands while executing on a remote Linux machine or cloud microVM.
>
> A few CLI details I cared most about getting right:
>
> - Full stdout, stderr, and PTY streaming with signal forwarding, relative `cwd`, and exact exit codes: `124` for a Write-back conflict, `125` for internal or Provider errors, and the remote command's exit code otherwise.
> - Atomic conflict protection on Write-back. If you save a synced file locally while a remote formatter or build is running, offrig aborts Write-back with exit code `124` instead of overwriting your edit.
> - `-p` and `-R` TCP port forwarding over `yamux` through the lazily started Local daemon, so remote tests can hit local services without exposing ports publicly.
> - Load-aware PATH Shims from `offrig shim install cargo pnpm` run commands locally under low load, spill to a remote Rig when CPU, RAM, or concurrency cross your limits, and fall back to the local binary if the Rig is unreachable before start.
> - `offrig doctor` checks your local binary, config trust boundaries, Worker sidecar checksums, Shims, and configured Rigs.
>
> Install:
>
> ```sh
> curl -fsSL https://offrig.dev/install.sh | bash
> brew install spiritledsoftware/tap/offrig
> ```
>
> offrig is MIT-licensed with no hosted control plane and supports Docker, OrbStack, Podman, SSH, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> GitHub: https://github.com/spiritledsoftware/offrig
> CLI reference: https://offrig.dev/docs/reference/cli/?ref=r-commandline
>
> Are there any exit-code conventions or POSIX signal edge cases you expect remote-exec CLIs to get right?

---

## Discord

Attach `marketing/out/offrig-clip-discord.mp4`. At 2.5 MB it embeds inline without Nitro.

### General Rust and CLI servers

> I built offrig v0.8.0, an MIT-licensed Rust CLI and static musl Worker named `offrigd` that runs heavy builds and tests in snapshotted remote Sandboxes while keeping your local git Worktree as the source of truth.
>
> `offrig cargo test` pushes local file deltas, keeps `target/` and `node_modules/` warm inside shared copy-on-write Deps Snapshots across git Worktrees, streams PTY output with exit-code parity, and aborts Write-back with exit code 124 if you edited a synced file locally during the Run.
>
> There is no hosted control plane. Point it at Docker, OrbStack, Podman, an SSH or Tailscale host, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, or InstaVM.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> ```
>
> Docs: https://offrig.dev/?ref=discord-rust
> GitHub: https://github.com/spiritledsoftware/offrig

---

### AI coding agent servers

Target servers include Claude Code, Codex, OpenCode, and T3 Code.

> Running parallel coding agents across git Worktrees melts laptop RAM, while moving agents to the cloud breaks local MCP servers and keys. I built offrig, an MIT-licensed open-source CLI, to split the two.
>
> Your agents, MCP servers, keys, and local Worktrees stay on your laptop. Only the heavy builds and tests run in isolated per-Worktree remote Sandboxes forked from a warm lockfile-keyed Deps Snapshot.
>
> - `offrig mcp` exposes 19 stdio tools with bounded output capture and secret redaction.
> - `offrig skill install` installs the bundled agent skill.
> - `offrig shim install cargo pnpm` runs locally when idle and spills to a remote Rig under load.
>
> Works with SSH or Tailscale, Docker, OrbStack, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> Install: `brew install spiritledsoftware/tap/offrig`
> Docs: https://offrig.dev/?ref=discord-agents
> GitHub: https://github.com/spiritledsoftware/offrig

---

### Provider community servers

Target servers include InstaVM, Boat, Cloudflare, Modal, E2B, Daytona, and Fly.io.

> I built an MIT-licensed Rust CLI called offrig that runs local builds, tests, and coding-agent commands inside [Provider Name] Sandboxes while keeping your editor, git history, and Worktree local.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> <paste provider setup command below>
> offrig cargo test
> ```
>
> It pushes local file deltas, keeps `node_modules` and `target/` warm inside remote Snapshots across git Worktrees, streams PTY output with exit-code parity, and aborts Write-back with exit code 124 if you edited a file locally during the Run. It also ships `offrig mcp` for Claude Code and Codex.
>
> Setup guide: `https://offrig.dev/docs/providers/<provider>/?ref=discord-<provider>`
> GitHub: https://github.com/spiritledsoftware/offrig

Provider setup commands:

- InstaVM: `offrig rig add instavm --provider instavm --api-key-env INSTAVM_API_KEY`, guide at https://offrig.dev/docs/providers/instavm/?ref=discord-instavm
- Boat: `offrig rig add vm --provider boat`, guide at https://offrig.dev/docs/providers/boat/?ref=discord-boat
- Cloudflare: `offrig rig deploy edge --provider cloudflare`, guide at https://offrig.dev/docs/providers/cloudflare/?ref=discord-cloudflare
- Modal: `offrig rig add modal --provider modal`, guide at https://offrig.dev/docs/providers/modal/?ref=discord-modal
- E2B: `offrig rig add e2b --provider e2b`, guide at https://offrig.dev/docs/providers/e2b/?ref=discord-e2b
- Daytona: `offrig rig add cloud --provider daytona`, guide at https://offrig.dev/docs/providers/daytona/?ref=discord-daytona
- Fly Sprites: `offrig rig add sprites --provider sprites`, guide at https://offrig.dev/docs/providers/sprites/?ref=discord-sprites

---

## Hacker News

Submit Tuesday, Wednesday, or Thursday between 8:30 and 9:30 AM Eastern Time on https://news.ycombinator.com/submit, then post the first comment right after submitting.

Title: `Show HN: offrig, a Rust CLI to offload local builds to remote Sandboxes`

URL: `https://github.com/spiritledsoftware/offrig`

First comment:

> I built offrig v0.8.0, an MIT-licensed Rust CLI, because running `cargo test` and `pnpm build` across parallel git Worktrees on my laptop kept exhausting RAM, while moving to cloud coding agents or cloud IDEs broke my local editor, dotfiles, keys, and MCP servers.
>
> offrig keeps your local Worktree as the source of truth and moves only heavy command execution onto snapshotted remote Sandboxes. There is no hosted control plane.
>
> Architecture:
>
> - `offrig` is the local CLI and a lazily started per-user Local daemon that holds warm Rig connections, monitors active Worktrees, and forwards TCP ports over `yamux` via `-p` and `-R`.
> - `offrigd` is a static Linux musl Worker binary for `x86_64` and `aarch64`. The CLI verifies its SHA-256 checksum and copies it into each remote Sandbox. Over one multiplexed stream, `offrigd` runs delta sync, Write-back tracking, PTY and pipe execution, cgroup v2 memory guards, and pre-snapshot `ctime` secret scans. It excludes `bollard`, `reqwest`, and `notify` to stay small.
> - `offrig-protocol` defines the shared wire protocol.
>
> How a Run works:
>
> 1. offrig detects `mise.toml` and lockfiles, merges them under `offrig.toml`, and caches a Base Snapshot and a lockfile-keyed Deps Snapshot. Heavy directories such as `target/`, `node_modules/`, and `.venv/` stay inside the remote Snapshot as Remote-only paths.
> 2. Each local git Worktree forks its own persistent copy-on-write Sandbox from the warm Deps Snapshot so parallel Worktrees skip cold installs and avoid lock contention.
> 3. Running `offrig cargo test` pushes local file deltas, streams stdout, stderr, or PTY output with exit-code parity, and applies guarded Write-back on exit. If you edited a synced file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your local Worktree unchanged.
>
> Security boundaries I treated as non-negotiable:
>
> - A checked-in `offrig.toml` cannot execute local secret resolver commands, escape the Worktree root via `sync.include`, or mount host Docker sockets without user-local opt-in.
> - On disk-only Providers, `offrigd` runs a pre-snapshot `ctime` scan for injected secrets. On Providers whose VM snapshots capture memory plus disk, such as InstaVM Firecracker microVMs, shared Deps Snapshots fail closed if you configure secrets or git credentials.
> - SSH-backed Providers isolate their own `0600` ed25519 keypairs with `-F /dev/null` and enforce `--` option separators.
>
> One `Provider` trait, backed by a shared contract conformance suite, supports local Docker, OrbStack, Podman, SSH, Daytona, Boat, a self-hosted Cloudflare Containers Gateway deployed via `offrig rig deploy`, Modal, E2B, Fly Sprites, and InstaVM. The CLI also includes load-aware PATH Shims via `offrig shim`, a 19-tool stdio MCP server via `offrig mcp`, and a native self-updater via `offrig update`.
>
> offrig is not a continuous bidirectional file sync daemon and it is not built for laptop-off phone workflows. It syncs deltas per Run and writes back on normal exit so your local Worktree stays the source of truth.
>
> Docs and internals: https://offrig.dev/docs/?ref=hn and https://offrig.dev/docs/internals/?ref=hn
>
> I would appreciate feedback on two areas: whether exit 124 plus `offrig sync pull --conflict` matches what you expect for Write-back conflicts, and which sandbox Providers you rely on that should sit behind the trait next.

---

## Borrowed channels and Provider co-marketing outreach

Use permissionless co-marketing from the `co-marketing` skill. The integration and dedicated docs page are already live, so you are handing the Provider team finished work that helps their users right away. Keep DMs short and concrete.

### X DM or email to Provider founders and DevRel

Targets include `@instavm_io`, `@boatdotdev`, `@namespacelabs` with `@20thr` and `@niklasgehlen` on issue 63, Modal, E2B, Daytona, Fly.io, and Cloudflare Containers.

> Hey [Name],
>
> I built offrig, an MIT-licensed Rust CLI that offloads local `cargo test`, `pnpm build`, and Claude Code or Codex MCP commands onto snapshotted remote Sandboxes while keeping the developer's git Worktree local.
>
> We shipped a live-verified [Provider Name] Provider and docs page:
> https://offrig.dev/docs/providers/[provider]/
>
> One detail your users might like: [1 concrete Provider-specific detail, such as "it maps our Base Snapshot and Deps Snapshot hierarchy onto InstaVM Firecracker snapshots and guards memory-plus-disk secret capture" or "it runs boat.dev KVM microVMs with no_env enabled by default"].
>
> I can send over a 16-second demo clip or co-write a short guide if you want to share it with [Provider Name] users. No ask otherwise, just wanted to share what we built on top of your API.
>
> Ian

---

## Directories, MCP registries, and newsletters

Per the `directory-submissions` skill, never paste the exact same description into every listing. Use the distinct positioning variants below, and strip `?ref=` tags from awesome-list and registry PRs.

### Submission order

1. Publish to the Official MCP Registry first via the `mcp-publisher` CLI so Glama and PulseMCP pick up the listing.
2. Submit to agent and MCP directories including Glama, Smithery, MCP.so, and `llms.txt` directories pointing at `https://offrig.dev/llms.txt`.
3. Open one PR per GitHub awesome list after checking each repo's `CONTRIBUTING.md`, starting with `awesome-mcp-servers`, `awesome-claude-code`, and `awesome-rust` if CLI tools qualify.
4. Submit to developer newsletters including `This Week in Rust` in `rust-lang/this-week-in-rust` and `Console.dev`.

### MCP registries and AI directories

Lead with the coding-agent and MCP angle.

- Tagline under 60 chars: `Offload coding-agent builds to snapshotted remote Sandboxes`
- Short description under 160 chars: `Client-side Rust CLI and 19-tool stdio MCP server that offloads heavy builds and tests from parallel coding agents to snapshotted remote Sandboxes.`
- Long description: `offrig keeps Claude Code, Codex, your MCP servers, and your local git Worktrees on your laptop while offloading CPU- and RAM-heavy commands such as cargo test and pnpm build into isolated remote Sandboxes. Each Worktree forks from a shared Base Snapshot and lockfile-keyed Deps Snapshot, streams bounded output with secret redaction through offrig mcp, and protects local edits with conflict-guarded Write-back. MIT-licensed with no hosted control plane; connects to Docker, SSH, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.`

### Developer directories and awesome lists

Lead with technical depth.

- One-liner for awesome lists: `- [offrig](https://github.com/spiritledsoftware/offrig) - Client-side Rust CLI and static Linux Worker for offloading local builds and tests to snapshotted remote Sandboxes with conflict-guarded Write-back and a built-in stdio MCP server.`

### This Week in Rust

Submit under "Project Updates" in `rust-lang/this-week-in-rust`:

> - [offrig v0.8.0: client-side Rust CLI and static musl Worker for offloading local builds and tests to snapshotted remote Sandboxes](https://github.com/spiritledsoftware/offrig)

---

## Rollout schedule

1. Today, reply to `badhiyahai` on Reddit, post the Wave 2 X post on InstaVM tagging `@instavm_io`, send short co-marketing DMs to `@instavm_io` and `@boatdotdev`, and share in the InstaVM and Boat Discord communities.
2. Today or Sunday, post on `r/selfhosted` with `marketing/out/offrig-explainer-card.png` and repost on `r/ClaudeAI` with your real Claude Code build paragraph.
3. Monday morning Eastern Time, post in the `r/rust` "What's everyone working on this week?" megathread, submit `r/madeinrust`, open the `This Week in Rust` PR, and publish `offrig mcp` to the Official MCP Registry.
4. Tuesday morning from 8:30 to 9:30 AM Eastern Time, submit `Show HN` on Hacker News with `https://github.com/spiritledsoftware/offrig`, post the first comment right after, and stay online for two hours to answer comments.
5. Wednesday or Thursday, post the v0.8.0 engineering thread on X with `marketing/out/offrig-explainer-card.png`, and follow up with co-marketing DMs to Modal, E2B, Daytona, Fly.io, and Cloudflare.
