# offrig launch copy pack

Copy pack for X, Reddit, Discord, Hacker News, provider outreach, and developer or MCP directories. Built from `.agents/product-marketing.md`, written in Ian's voice, and paired with the current `v0.11.0` release and assets in `marketing/out/`.

| Asset | File | Best use |
| :--- | :--- | :--- |
| 22s live terminal demo on Daytona (298 KB) | `marketing/out/offrig-terminal-demo.mp4` | Pinned X thread, Daytona outreach, Reddit, Discord |
| 25.7s live terminal demo on Fly Sprites (471 KB) | `marketing/out/offrig-sprites-demo.mp4` | Fly follow-ups, provider community threads |
| 26.0s live terminal demo on Cloudflare Containers (230 KB) | `marketing/out/offrig-cloudflare-demo.mp4` | Thursday X Cloudflare post, Cloudflare DevRel DM |
| 28s motion demo with audio (4.1 MB) | `marketing/out/offrig-demo-x.mp4` | Alternate X launch post |
| 16s loop clip with audio (2.5 MB) | `marketing/out/offrig-clip-discord.mp4` | Discord inline embeds (under Nitro limit), Reddit video |
| 1600x900 technical explainer PNG | `marketing/out/offrig-explainer-card.png` | X reply 1, X engineering thread, `r/selfhosted` |
| Open Graph link card on `offrig.dev` | `site/public/og-image.png` | Link preview for `https://offrig.dev` |

Keep `?ref=` tags on `offrig.dev` links in social and forum posts so PostHog shows which channel actually sends visits. Strip `?ref=` tags before opening pull requests on awesome lists or registries.

---

## X

Posting rules from the X algorithm playbook:

- Put the topic and a specific claim in the first 8 to 10 words so topic routing places the post.
- Put the main `offrig.dev` link directly in post 1 alongside attached native media (video or image) so X renders native media instead of a bare link card, and people who see a provider repost actually get a clickable link. Use reply 1 for setup commands, deeper detail, and the GitHub repo link. (Why: X's May 2026 open-sourced Phoenix ranker [`xai-org/x-algorithm`](https://github.com/xai-org/x-algorithm) has no hard-coded link penalty, and X Head of Product Nikita Bier and Elon Musk confirmed links are no longer penalized after the [Oct 2025 in-app link browser update](https://www.niemanlab.org/2025/10/x-makes-overtures-to-journalists-with-new-feature-designed-to-improve-reach-for-links/) and [July 2026 clarification](https://www.freepressjournal.in/tech/x-product-head-nikita-bier-confirms-link-penalty-removed-over-a-year-ago-tells-mark-zuckerberg-he-can-post-them-directly). Bare link-card posts still lag in [Buffer's dataset](https://buffer.com/resources/links-on-x/) because outbound clicks aren't a scored engagement signal and users bounce out without liking or replying, so always pair the URL with native video or an image.)
- Only attach videos longer than 8 seconds (both live terminal demos are 22 to 26 seconds).
- Space original posts at least 60 minutes apart so they do not decay each other.
- Stay around for 30 minutes after posting to answer every reply.
- Spend 15 minutes a day replying with real help on active threads about parallel agents eating laptop RAM or cloud agents stalling on local keys and MCP servers.

### Core positioning thread (pinned intro)

Attach `marketing/out/offrig-terminal-demo.mp4` to post 1.

Post 1.

> Running 5 Claude Code sessions locally melts my MacBook, but cloud sandboxes break my local MCP servers and keys.
>
> So I built offrig (MIT, Rust) to keep agents, keys, and git worktrees local and only offload heavy builds (0.81s warm cargo test).
>
> https://offrig.dev/?ref=x-launch

Reply 1. Attach `marketing/out/offrig-explainer-card.png`.

> Each git worktree forks a remote sandbox from a shared deps snapshot so target and node_modules stay warm. If I edit a synced file mid-run, write-back aborts with exit 124 instead of overwriting it.
>
> brew install spiritledsoftware/tap/offrig
> https://github.com/spiritledsoftware/offrig

Reply 2.

> No hosted control plane or account needed. Works with SSH/Tailscale, Docker, OrbStack, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, or InstaVM.
>
> Also ships offrig mcp (19 stdio tools with secret redaction) and offrig skill install.

---

### Cloudflare Containers clip post

Attach `marketing/out/offrig-cloudflare-demo.mp4` (26.0s live capture on `cf`, 0.8s warm `cargo test` round-trip, 3.3s snapshot). Cloudflare is the most-visited provider guide on `offrig.dev`.

Post 1.

> Been offloading my MacBook cargo tests onto @CloudflareDev Containers with offrig.
>
> One command deploys the self-hosted gateway to your own Cloudflare account while Claude Code, keys, and git worktrees all stay local.
>
> https://offrig.dev/docs/providers/cloudflare/?ref=x-cloudflare

Reply 1.

> Each worktree forks from a shared dependency snapshot and keeps target remote so local RAM stays flat.
>
> Setup is just:
>
> brew install spiritledsoftware/tap/offrig
> offrig rig deploy edge --provider cloudflare
> offrig cargo test
>
> Repo: https://github.com/spiritledsoftware/offrig

---

### SSH and Tailscale homelab post

Zero new cloud accounts needed. This targets the much larger crowd of devs who already have a spare Linux desktop or cheap VPS on Tailscale. Attach `marketing/out/offrig-explainer-card.png`.

Post 1.

> If you have a spare Linux box on Tailscale, you can offload cargo test and pnpm build from your MacBook without VS Code Remote or tmux.
>
> I built offrig so my editor, Claude Code, and git worktrees stay local while heavy builds run on my Linux box.
>
> https://offrig.dev/docs/providers/ssh/?ref=x-ssh

Reply 1.

> One command to add any SSH host: offrig rig add homelab --provider ssh --host dev@box.ts.net --default
>
> Copies a static musl worker over one multiplexed SSH stream, keeps target and node_modules remote, and bails with exit 124 on mid-run edits.
>
> https://github.com/spiritledsoftware/offrig

---

### Engineering thread on wrapping containers and microVMs in Rust

Good bookmark/DM-forward thread for Rust and infra folks. Attach `marketing/out/offrig-explainer-card.png` to post 1.

Post 1.

> Putting Docker, SSH hosts, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM behind one Rust Provider trait broke four assumptions in offrig.
>
> Here is what actually bit me and how I fixed it: https://offrig.dev/docs/internals/?ref=x-internals

Reply 1.

> 1. Full VM snapshots break disk-only secret scans.
>
> Container providers catch leaked files with a pre-snapshot ctime scan. Firecracker snapshots like InstaVM capture process RAM too, so shared deps snapshots fail closed upfront if secrets are configured.

Reply 2.

> 2. Raw OpenSSH arg strings hide option-injection bugs.
>
> User-supplied hosts, paths, or flags can accidentally parse as SSH options. Every SSH-backed provider now enforces double-dash separators, validates tokens before spawning, and isolates keys with -F /dev/null.

Reply 3.

> 3. Loose booleans fall apart when 8 git worktrees retry at once.
>
> I replaced the scattered flags with explicit state machines across pooled daemon slots, degraded polling, write-back gating, hold-cap grace windows, Cloudflare SandboxDO, and Modal stdin.

Reply 4.

> 4. Every provider now runs against one shared contract test suite so lifecycle drift gets caught before release.
>
> Anyone else wrapped containers and microVMs behind one Rust trait? Curious which edge case bit you first.
>
> Repo: https://github.com/spiritledsoftware/offrig

---

### Load-aware shims post

Grounded in real dev feedback from `@ricardoakrug` (paying remote latency on fast tests feels bad when the laptop is idle). Attach `marketing/out/offrig-clip-discord.mp4`.

Post 1.

> Offloading every pnpm test feels slow when your laptop is idle, and running 8 locally melts your RAM.
>
> So I added load-aware PATH shims to offrig (offrig shim install cargo pnpm). Runs locally when free, spills to your remote rig under load.
>
> https://offrig.dev/docs/guides/shims/?ref=x-shims

Reply 1.

> If your remote machine is unreachable before a run starts, the shim just falls back to your local binary instead of breaking your build.
>
> Repo: https://github.com/spiritledsoftware/offrig

---

### Untrusted repos security post

Attach `marketing/out/offrig-explainer-card.png`.

Post 1.

> Cloning a random GitHub repo with a checked-in offrig.toml should never run shell commands or steal secrets on your laptop.
>
> Repo configs can only name secrets. Resolvers, remote rigs, and host Docker mounts all require local opt-in.
>
> https://offrig.dev/docs/concepts/security/?ref=x-security

Reply 1.

> Checked-in sync rules also cannot escape the worktree root, every limit prints its own name and config key when it triggers, and the worker runs a ctime secret scan before committing snapshots.
>
> Repo: https://github.com/spiritledsoftware/offrig

---

### Daily X listening and reply starters

Search X daily for `"subagents" "ram"`, `"claude code" "macbook" "ram"`, `"claude cloud" "mcp"`, `"codex cloud" "env"`, and `"worktrees" "laptop"`. Reply only when someone is genuinely hitting one of these pains.

When someone complains that parallel local agents are melting their laptop:

> Ran into the exact same thing running parallel Claude Code worktrees on my MacBook. Ended up building a small MIT Rust CLI (offrig) so Claude stays local with all my keys and MCPs, and only cargo test and pnpm build spill over to a remote Linux box or microVM when laptop load spikes. Happy to share the repo if you want to take a look

When someone complains that Codex Cloud or Claude Cloud keeps stalling on local keys or MCP servers:

> Yeah if you need laptop-off execution there is no easy way around shipping keys into the cloud. What worked way better for me when I am at my desk was splitting it: keep Claude Code, MCP servers, and keys local on the laptop, and only offload the heavy builds and tests to a remote sandbox (I built offrig for this). Stops the RAM throttling without fighting cloud auth

---

## Reddit

Wait 24 to 48 hours between subreddit posts. Match each community's norms, keep prose natural, and stay online for two hours to answer comments.

### r/selfhosted

Lead with the homelab pain and stay focused on SSH and Tailscale rather than cloud providers.

Title: `Got tired of VS Code Remote, so I built a Rust CLI to offload cargo and pnpm builds to my Linux box over Tailscale`

Media: Attach `marketing/out/offrig-explainer-card.png`.

Body:

> I have a spare Linux desktop sitting on Tailscale with plenty of RAM, while my MacBook throttles every time I run cargo test or a few parallel builds. I tried VS Code Remote and a few devbox setups, but I hated moving my editor, dotfiles, and git state off my laptop or babysitting a hosted control plane.
>
> So I built offrig (MIT, Rust) to keep my local git worktree as the source of truth and only send heavy build and test commands to my Linux machine.
>
> Setup against any Linux host you can SSH into is two commands:
>
> ```sh
> offrig rig add homelab --provider ssh --host dev@box.ts.net --default
> offrig cargo test
> ```
>
> Under the hood, offrig copies a small static Linux musl worker binary (offrigd) to the remote machine and talks to it over one multiplexed SSH stream with -F /dev/null. There is no web UI, database, or hosted server to maintain. Each git worktree gets its own persistent sandbox forked from a shared lockfile-keyed dependency snapshot, so heavy directories like target, node_modules, and .venv stay on the Linux host instead of eating laptop disk and RAM.
>
> When a command finishes, offrig writes generated files back to your local worktree. If you edited a synced file locally while the remote command was running, write-back aborts with exit code 124 and leaves your local files untouched. There are also optional load-aware PATH shims (offrig shim install cargo pnpm) that keep fast commands local when your laptop is idle, spill to your homelab under load, and fall back locally if your home server is offline.
>
> Repo config files (offrig.toml) are treated as untrusted too, so cloning a random repo cannot run local secret resolvers, read outside the worktree root, or mount host Docker without opt-in in your local ~/.config/offrig/config.toml. It also supports local Docker/OrbStack/Podman and cloud microVM providers if you ever travel away from your homelab.
>
> GitHub: https://github.com/spiritledsoftware/offrig
> SSH guide: https://offrig.dev/docs/providers/ssh/?ref=r-selfhosted
>
> Curious how people here are offloading heavy compiles to home servers right now. Are most of you using custom SSH/rsync scripts, sccache/distcc, or just living inside tmux on the server?

---

### r/ClaudeAI (also fits r/codex, r/vibecoding, r/LocalLLaMA)

For `r/ClaudeAI`, replace the bracketed paragraph with 2 or 3 honest sentences describing how you used Claude Code while building offrig so it clears `ClaudeAI-mod-bot` criterion b.

Title: `Built an open-source CLI and MCP server so parallel Claude Code worktrees stop melting my MacBook RAM`

Media: Upload `marketing/out/offrig-terminal-demo.mp4` (or `marketing/out/offrig-clip-discord.mp4`).

Body:

> Running 4 to 8 Claude Code sessions across git worktrees kept pegging my MacBook's RAM the second two or three agents ran cargo test or pnpm build at the same time. Moving the agents to Claude Cloud fixed the RAM issue, but they kept getting stuck because my local MCP servers, .env files, and git credentials all live on my laptop.
>
> So I built offrig to split the two. Claude Code, your git worktrees, MCP servers, and keys all stay local on your laptop, and only the heavy builds and tests run in isolated remote sandboxes. It is free and MIT-licensed with no hosted service or paid tier.
>
> [Replace with 2 or 3 honest sentences on how you used Claude Code to build offrig: e.g. building the three Rust crates, provider implementations, and contract tests across parallel worktrees, which is literally what triggered the RAM pain in the first place.]
>
> Wiring it into Claude Code takes a minute. offrig mcp exposes 19 stdio tools with bounded head-and-tail output capture (so giant test logs do not blow up your context window), secret redaction, and a read-only mode. offrig skill install --agent claude drops in a bundled skill so Claude knows when to offload commands and how to recover from write-back conflicts or OOMs. And if you would rather let Claude keep running normal commands, offrig shim install pnpm cargo runs locally when your laptop is idle and spills to your remote rig once CPU or RAM gets tight.
>
> Each git worktree forks its own sandbox from a shared lockfile-keyed dependency snapshot, so new worktrees reuse warm target and node_modules folders remotely instead of cold-installing every time. If Claude runs a formatter or codegen remotely and you edited the same file locally mid-run, write-back aborts with exit 124 and leaves your local worktree alone.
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
> You can test it free with local Docker or OrbStack, or point it at any Linux machine you already own over SSH or Tailscale. It also supports Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> Docs: https://offrig.dev/?ref=r-claudeai
> GitHub: https://github.com/spiritledsoftware/offrig
>
> How are you handling heavy test suites when you run multiple Claude Code worktrees at once?

---

### r/madeinrust and Monday r/rust megathread

`r/rust` removes standalone launch posts under Rule 7 ("No Code Dumps"). Use the title below on `r/madeinrust`, or paste the body as a top-level comment in Monday's `r/rust` "What's everyone working on this week?" thread.

Title: `What broke putting Docker, SSH, and Firecracker microVMs behind one Rust Provider trait (offrig v0.11.0)`

Body:

> Been building [offrig](https://github.com/spiritledsoftware/offrig) (MIT, currently v0.11.0), a client-side Rust CLI and static Linux musl worker (offrigd) that offloads heavy local builds and tests to snapshotted remote sandboxes while keeping your local git worktree as the source of truth.
>
> The workspace is split into three crates: offrig for the CLI and lazily started local daemon, offrigd for a small static musl worker binary (excludes bollard, reqwest, and notify to stay tiny), and offrig-protocol for the multiplexed wire protocol over yamux.
>
> Putting local Docker, SSH hosts, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM Firecracker microVMs behind one Provider trait forced a few real design cleanups.
>
> 1. Memory-plus-disk VM snapshots changed the secret boundary. On container providers, offrigd catches leaked files with a pre-snapshot ctime scan. On InstaVM, Firecracker snapshots capture process RAM as well as disk, so shared dependency snapshots now fail closed whenever secrets or git credentials are configured.
> 2. Loose lifecycle booleans broke down once 8 git worktrees retried concurrently. I replaced the scattered flags with explicit state machines across pooled local daemon slots, degraded worktree polling, write-back gating, hold-cap grace windows, Cloudflare SandboxDO lifecycles, and Modal stdin streaming.
> 3. Every provider now runs through one shared trait contract test suite, and every SSH-backed provider validates tokens before spawn, enforces double-dash separators, and isolates keys with -F /dev/null.
>
> Internals write-up: https://offrig.dev/docs/internals/?ref=r-madeinrust
>
> If you have wrapped disparate container and microVM APIs behind one Rust trait before, how did you handle capability negotiation without turning the trait into enum soup?

---

### r/commandline

Focus on Unix CLI craft: exit codes, PTY/signal parity, port forwarding, and diagnostics.

Title: `offrig: run heavy commands on a remote Linux box or microVM with PTY parity, exit-124 edit guards, and load-aware PATH shims`

Media: Upload `marketing/out/offrig-terminal-demo.mp4`.

Body:

> I built offrig because I wanted offrig cargo test and offrig pnpm build to feel like normal local terminal commands while actually running on a remote Linux machine or cloud microVM.
>
> A few CLI details I cared most about getting right: full stdout, stderr, and PTY streaming with signal forwarding, relative cwd, and predictable exit codes (124 for a write-back conflict, 125 for internal or provider errors, and the remote command's exit code otherwise). If you save a synced file locally while a remote build or formatter is running, write-back aborts with exit 124 instead of clobbering your edit.
>
> It also supports -p and -R TCP port forwarding multiplexed over yamux through a lazily started local daemon, so remote test suites can hit local services without exposing ports publicly. Optional load-aware PATH shims (offrig shim install cargo pnpm) run commands locally when CPU and RAM are free, spill to your remote rig under load, and fall back locally if the rig is offline before start. And offrig doctor checks your binary, config trust boundaries, worker checksums, shims, and rigs in one shot.
>
> ```sh
> curl -fsSL https://offrig.dev/install.sh | bash
> # or: brew install spiritledsoftware/tap/offrig
> ```
>
> MIT-licensed, no hosted control plane, and talks to SSH/Tailscale hosts, Docker, OrbStack, Podman, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.
>
> GitHub: https://github.com/spiritledsoftware/offrig
> CLI reference: https://offrig.dev/docs/reference/cli/?ref=r-commandline
>
> Are there any exit-code conventions or POSIX signal edge cases you expect remote-exec CLIs to handle?

---

### Reply to badhiyahai on InstaVM (issue 67)

> Hey, I shipped the InstaVM provider in offrig (up to v0.11.0 now).
>
> Your day-one flow works: pinned Debian or Ubuntu base snapshot from [env].image, one dependency snapshot, then forked per-worktree sandboxes for parallel builds and tests with conflict-guarded write-back.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> export INSTAVM_API_KEY="instavm_sk_..."
> offrig rig add instavm --provider instavm --api-key-env INSTAVM_API_KEY --default
> offrig cargo test
> ```
>
> One heads-up: since InstaVM Firecracker snapshots capture VM memory as well as disk, offrig refuses to build a shared dependency snapshot if you configure secrets or git credentials, and offrig snap save requires --allow-secrets.
>
> Docs: https://offrig.dev/docs/providers/instavm/?ref=reddit-instavm
> Lmk on issue 67 if you hit anything weird with your OCI image or parallel worktrees.

---

## Discord

Attach `marketing/out/offrig-terminal-demo.mp4` (298 KB, crisp live capture) or `marketing/out/offrig-clip-discord.mp4` (2.5 MB). Both embed inline without Nitro.

### General Rust and CLI servers

> Hey folks, been building offrig (MIT Rust CLI + tiny static musl worker) to offload heavy cargo test and pnpm build runs onto a remote Linux box or microVM while keeping my editor, keys, and git worktree local.
>
> Each git worktree forks its own remote sandbox from a shared dependency snapshot (so target and node_modules stay warm remotely), streams PTY output with real exit codes, and aborts write-back with exit 124 if you edit a synced file locally mid-run. No hosted control plane, works over SSH/Tailscale, Docker/OrbStack, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, or InstaVM.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> ```
>
> Docs: https://offrig.dev/?ref=discord-rust
> Repo: https://github.com/spiritledsoftware/offrig

---

### AI coding agent servers (Claude Code, Codex, OpenCode, T3 Code)

> Hey folks, got tired of parallel Claude Code worktrees melting my MacBook RAM (and cloud agents stalling because all my MCP servers and keys are local), so I built offrig (MIT, open-source).
>
> Your agents, MCP servers, keys, and git worktrees all stay on your laptop. Only the heavy builds and tests run in per-worktree remote sandboxes forked from a warm dependency snapshot. It ships an MCP server (offrig mcp, 19 stdio tools with bounded output and secret redaction), a bundled agent skill (offrig skill install), and load-aware PATH shims (offrig shim install cargo pnpm) that run locally when idle and spill remotely under load.
>
> Works with any Linux box over SSH/Tailscale, local Docker/OrbStack, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, or InstaVM.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> ```
>
> Docs: https://offrig.dev/?ref=discord-agents
> Repo: https://github.com/spiritledsoftware/offrig

---

### Provider community servers

Target servers: Cloudflare, Daytona, InstaVM, Modal, E2B, Boat, Fly.io.

> Hey folks, I built an MIT Rust CLI called offrig that keeps Claude Code, your editor, keys, and git worktrees on your laptop and offloads heavy cargo test and pnpm build runs onto [Provider Name] sandboxes.
>
> ```sh
> brew install spiritledsoftware/tap/offrig
> <paste provider setup command below>
> offrig cargo test
> ```
>
> Each git worktree forks from a shared dependency snapshot so target and node_modules stay warm remotely, streams PTY output back cleanly, and aborts with exit 124 if you edit a synced file locally mid-run. Also includes offrig mcp for Claude Code and Codex.
>
> Setup guide: https://offrig.dev/docs/providers/<provider>/?ref=discord-<provider>
> Repo: https://github.com/spiritledsoftware/offrig

Provider setup commands:

- Cloudflare: `offrig rig deploy edge --provider cloudflare` (`https://offrig.dev/docs/providers/cloudflare/?ref=discord-cloudflare`)
- Daytona: `offrig rig add cloud --provider daytona` (`https://offrig.dev/docs/providers/daytona/?ref=discord-daytona`)
- InstaVM: `offrig rig add instavm --provider instavm --api-key-env INSTAVM_API_KEY` (`https://offrig.dev/docs/providers/instavm/?ref=discord-instavm`)
- Fly Sprites: `offrig rig add sprites --provider sprites --token-env SPRITES_TOKEN` (`https://offrig.dev/docs/providers/sprites/?ref=discord-sprites`)
- Modal: `offrig rig add modal --provider modal` (`https://offrig.dev/docs/providers/modal/?ref=discord-modal`)
- E2B: `offrig rig add e2b --provider e2b` (`https://offrig.dev/docs/providers/e2b/?ref=discord-e2b`)
- Boat: `offrig rig add vm --provider boat` (`https://offrig.dev/docs/providers/boat/?ref=discord-boat`)

---

## Hacker News

Context: the Dec 3 Show HN (`#50747955`) had its first comment (`#50747976`) silently auto-killed on a 4-karma account. Before resubmitting (or after emailing `hn@ycombinator.com` to ask about the second-chance pool), build ~15 to 20 karma through normal comments. Submit Tue, Wed, or Thu between 8:30 and 9:30 AM ET, post the first comment right after, and stay active for two hours.

### Optional email to hn@ycombinator.com

Subject: `Show HN comment auto-killed (#50747955)`

> Hi,
>
> I submitted a Show HN for my open-source Rust CLI a few days ago (https://news.ycombinator.com/item?id=50747955), and my intro comment right underneath it (https://news.ycombinator.com/item?id=50747976) got auto-killed right away (probably because my account is pretty new).
>
> Would this be eligible for the second-chance pool or a clean resubmit?
>
> Thanks,
> Ian

### Show HN submission (resubmit)

Title: `Show HN: offrig, a Rust CLI to keep coding agents local and offload heavy builds`

URL: `https://github.com/spiritledsoftware/offrig`

First comment:

> I built offrig (MIT, Rust, v0.11.0) because running 4 to 8 local coding agents across git worktrees kept pegging my MacBook's RAM whenever a couple of them ran cargo test or pnpm build at once. Moving the agents into cloud devboxes fixed the RAM issue, but they kept stalling on missing local MCP servers, .env files, and git credentials.
>
> The split I landed on is keeping Claude Code, Codex, my editor, keys, and git history local on my laptop, and only offloading the heavy build and test commands to a Linux box over SSH/Tailscale or a cloud microVM. There is no hosted control plane or paid tier.
>
> Real numbers from the 22s live terminal recording in the README (macOS arm64 laptop to a remote Linux x86_64 sandbox on Daytona): first-time lockfile dependency snapshot took 5.4s, per-worktree sandbox fork took 3.3s, and a warm offrig cargo test ran in 0.81s wall time with local CPU basically flat. On Fly Sprites, waking a warm microVM takes about 300ms and checkpointing takes about 400ms. Heavy build directories like target and node_modules stay remote so laptop disk and RAM stay quiet.
>
> Under the hood it is three crates: offrig (CLI plus a lazily started local daemon that holds warm connections, tracks deltas, and forwards TCP ports via -p and -R over yamux), offrigd (a small static Linux musl worker for x86_64 and aarch64, SHA-256 verified before copy, excluding bollard, reqwest, and notify), and offrig-protocol. One Provider trait backs SSH/Tailscale Linux hosts (using ssh -W with -F /dev/null and double-dash arg separators), local Docker/OrbStack/Podman, a self-hosted Cloudflare Containers gateway, Daytona, Modal, E2B, Boat, Fly Sprites, and InstaVM.
>
> Two safety details I cared a lot about: if you edit a synced file locally while a remote formatter or build modifies it, write-back aborts with exit code 124 and leaves your local file alone (you reconcile with offrig sync pull --conflict=keep-local or --conflict=overwrite). And checked-in offrig.toml files are treated as untrusted, so they cannot run local secret resolvers, escape the worktree root, or mount host Docker without local opt-in. On providers whose VM snapshots capture full RAM and disk (like InstaVM), shared dependency snapshots fail closed whenever secrets are configured.
>
> Also ships load-aware PATH shims (offrig shim install cargo pnpm runs locally when idle, spills remotely under load, and falls back locally if offline) and a 19-tool stdio MCP server (offrig mcp).
>
> Trade-offs up front: offrig is not a continuous bidirectional file sync daemon and not built for laptop-off phone coding. Your local worktree stays the source of truth and drives every run.
>
> Docs and live demo: https://offrig.dev
>
> Curious about two things: does aborting with exit 124 on mid-run local edit conflicts feel like the right default, and if you already offload builds to a Linux box over Tailscale, what made earlier tools annoying enough to drop?

---

## Provider co-marketing outreach (permissionless DMs)

Builder-to-builder peer DM register: short, concrete, low-pressure, no pitch voice, no formal sign-off. Attach the relevant live terminal clip so they see their platform running fast right away.

### 1. Cloudflare Containers (`@CloudflareDev` / Containers PM & DevRel)

Attach `marketing/out/offrig-cloudflare-demo.mp4` (26.0s live terminal capture on Cloudflare Containers).

> Hey [Name], I built a small open-source Rust CLI called offrig that keeps Claude Code, keys, and git worktrees local on a MacBook and offloads heavy cargo test and pnpm build runs to remote sandboxes.
>
> Added a one-command self-hosted Cloudflare Containers gateway (offrig rig deploy edge --provider cloudflare) and Cloudflare is already the most-visited provider guide on the site: https://offrig.dev/docs/providers/cloudflare/
>
> Attached a short live terminal clip in case your team or the Containers Discord would find it cool. Also lmk if anything in the Containers docs or API is shifting so I can keep the guide accurate

### 2. Daytona (`@daytonaio` / Ivan Burazin / DevRel)

Attach `marketing/out/offrig-terminal-demo.mp4` (recorded live against Daytona).

> Hey [Name], I built an MIT Rust CLI called offrig that keeps coding agents, auth, and git worktrees on your laptop while offloading heavy builds and tests to remote sandboxes (with exit 124 conflict guards so remote runs never clobber local edits).
>
> The 22s live terminal demo at the top of the GitHub README (attached) was actually recorded straight against Daytona. Warm cargo test from macOS arm64 to Daytona Linux x86_64 runs in 0.81s with target kept remote: https://offrig.dev/docs/providers/daytona/
>
> Thought you might find it cool since it shows Daytona running fast in a real dev loop. Lmk if anything in the provider guide looks off

### 3. InstaVM (`@instavm_io`)

Attach `marketing/out/offrig-terminal-demo.mp4`.

> Hey [Name], someone on Reddit (badhiyahai) asked for InstaVM Firecracker microVMs in offrig so they could build one OCI base image, cache deps once, and fork across parallel git worktrees. Got it built, live-tested, and shipped the same day: https://offrig.dev/docs/providers/instavm/
>
> One detail your users might appreciate: since Firecracker snapshots capture VM memory as well as disk, offrig fails closed on shared dependency snapshots if local secrets or git credentials are configured. Attached a quick live clip of offrig in action, lmk if anything in the InstaVM docs page needs a tweak

### 4. Fly.io Sprites (`@flydotio` / Sprites team — post-repost follow-up)

Warm follow-up after the Dec 7 repost on X and the `v0.10.1` Sprites fix.

> Hey [Name], appreciate the repost yesterday! Also just shipped v0.10.1 with a couple quick fixes I hit while running live tests on Sprites (passing the rustup shim PATH cleanly and documenting the fm2_ org token format): https://offrig.dev/docs/providers/sprites/
>
> Sprites waking in ~300ms and checkpointing in ~400ms pairs really well with offrig's load-aware shims. Lmk if anything on the Sprites API changes so I can keep the provider up to date

---

## Directories, MCP registries, and newsletters

Never paste identical copy across directories. Use the distinct framing below per tier, and strip `?ref=` tags from all PRs and registry entries.

### Submission order

1. Publish to the Official MCP Registry first via `mcp-publisher` so Glama and PulseMCP pick it up automatically.
2. Submit to MCP and AI directories (Glama, Smithery, MCP.so, and `llms.txt` directories pointing at `https://offrig.dev/llms.txt`).
3. Open one PR per GitHub awesome list after checking `CONTRIBUTING.md` (`awesome-mcp-servers`, `awesome-claude-code`, `awesome-rust` if CLI tools qualify).
4. Post in Monday's `r/rust` "What's everyone working on this week?" thread (where `This Week in Rust` now sources Project/Tooling Updates) and submit to `Console.dev`.

### Tier 4: Official MCP Registry and AI/MCP directories (agent/MCP angle)

- Tagline (under 60 chars): `Offload coding-agent builds to snapshotted remote sandboxes`
- Short description (under 160 chars): `MIT Rust CLI and 19-tool stdio MCP server that offloads heavy builds and tests from parallel coding agents to snapshotted remote sandboxes.`
- Long description: `offrig keeps Claude Code, Codex, your MCP servers, keys, and local git worktrees on your laptop while offloading heavy commands like cargo test and pnpm build into isolated remote sandboxes. Each worktree forks from a shared base snapshot and lockfile-keyed dependency snapshot, streams bounded output with secret redaction over offrig mcp, and aborts write-back with exit code 124 if you edited a synced file locally mid-run. MIT-licensed with no hosted control plane, supporting SSH/Tailscale hosts, Docker, OrbStack, Podman, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, and InstaVM.`

### Developer directories and awesome lists (technical depth angle)

- One-liner (match the target list's exact punctuation style): `- [offrig](https://github.com/spiritledsoftware/offrig) - MIT Rust CLI and static Linux musl worker for offloading local builds and tests to snapshotted remote sandboxes with exit-124 write-back conflict guards and a 19-tool stdio MCP server.`

### This Week in Rust

`This Week in Rust` stopped accepting PRs for `Project/Tooling Updates` after Issue 664 (`rust-lang/this-week-in-rust#8575`) and now pulls project updates exclusively from `r/rust`. Post in Monday's `r/rust` "What's everyone working on this week?" thread instead. (PRs are still accepted for human-written technical walkthroughs under `Rust Walkthroughs` or `Observations/Thoughts`.)

---

## Next rollout moves (from Dec 8)

Fly Sprites clip (`@flydotio` repost), `community.fly.io` Show & Tell, `v0.11.0`, and the `offrig.dev/_o/*` PostHog proxy are all live. Focus next on channels with high buyer intent and zero new-account friction:

1. **Daily (15 min):** Reply to 3 to 5 live threads on X and Reddit where devs are actively hitting parallel-agent RAM limits or cloud-agent MCP/key friction. Ask how they handle it today and learn where the real pull is.
2. **Today / tomorrow:** Post on `r/selfhosted` leading with the SSH/Tailscale homelab angle (zero new cloud account required), comment in this week's `r/rust` thread (which feeds `This Week in Rust`), claim `glama.json` on Glama, and publish `offrig` to the Official MCP Registry once the next crates.io release includes the `mcp-name:` README token.
3. **In 2 to 3 days:** Post `marketing/out/offrig-cloudflare-demo.mp4` on X with the `offrig.dev` guide link right in post 1 alongside the video (and the install snippet in reply 1), then send the Cloudflare peer DM. Follow up with the Daytona DM right after.
4. **Next week (after building ~15 to 20 HN karma):** Send the short note to `hn@ycombinator.com` or resubmit Show HN on a Tue, Wed, or Thu morning (8:30 to 9:30 AM ET).
