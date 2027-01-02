# Product Marketing Context

**Document version:** v1
**Last updated:** 2026-12-05

## Product Overview

**One-liner:** Client-side Rust CLI that offloads local developer and coding-agent builds and tests onto snapshotted remote Sandboxes while keeping your local git Worktree as the source of truth.
**What it does:** `offrig` pushes local file deltas from your Worktree into a persistent per-Worktree remote Sandbox forked from a shared Base Snapshot and lockfile-keyed Deps Snapshot, streams terminal output with exit-code parity, and applies conflict-guarded Write-back on normal exit. It connects to Docker, OrbStack, Podman, SSH/Tailscale Linux machines, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, InstaVM, and Vercel Sandbox behind one Rust `Provider` trait, with no hosted control plane.
**Product category:** Local-first remote build and coding-agent compute offloading CLI (also sits in MCP server / coding-agent developer tooling).
**Product type:** Open-source developer CLI (MIT license) with bundled static Linux Worker (`offrigd`), stdio MCP server (`offrig mcp`), agent skill (`offrig skill`), and load-aware PATH Shims (`offrig shim`).
**Business model:** 100% free and open-source under the MIT license (`spiritledsoftware/offrig`). No hosted service, no paid tier, no SaaS control plane.

## Target Audience

**Target companies:** Individual developers, OSS maintainers, and engineering teams running heavy Rust, TypeScript, Python, or Docker test suites on macOS or Linux laptops.
**Decision-makers:** Individual engineers adopting CLI tooling directly (bottom-up developer adoption).
**Primary use case:** Offloading CPU- and RAM-heavy builds and tests (`cargo test`, `pnpm build`, Playwright, Docker tests) across multiple local git Worktrees and parallel coding-agent sessions without moving into a cloud IDE or remote agent sandbox.
**Jobs to be done:**
- Run 4 to 16 parallel coding agents across git Worktrees without maxing out laptop RAM or throttling CPU.
- Keep local editor, dotfiles, git history, MCP servers, and local credentials on the laptop while running heavy builds on a spare Linux machine or cloud microVM.
- Share warm dependency directories (`target/`, `node_modules/`, `.venv/`) across Worktrees via copy-on-write Snapshots so new Worktrees skip cold installs.
**Use cases:**
- Multi-Worktree Claude Code / Codex / OpenCode / T3 Code development.
- Homelab offloading over Tailscale/SSH to a spare desktop or server without VS Code Remote.
- Bring-your-own cloud sandbox compute (Vercel Sandbox, InstaVM, Boat, Modal, E2B, Daytona, Fly Sprites, self-hosted Cloudflare Containers Gateway).

## Problems & Pain Points

**Core problem:** Running parallel coding agents or compiling large workspaces across local git Worktrees exhausts laptop RAM and CPU, while moving the entire agent to the cloud breaks local MCP servers, keys, `.env` files, and git credentials.
**Why alternatives fall short:**
- Cloud coding agents (Codex Cloud, Claude Cloud) run in isolated environments that lack local keys, connectors, and MCP servers.
- Cloud IDEs and devboxes (Codespaces, Gitpod, DevPod) move your editor, dotfiles, and source of truth off your laptop and often require a hosted control plane.
- Raw `ssh` / `rsync` scripts lack copy-on-write dependency Snapshots across Worktrees, conflict-guarded Write-back, PTY signal parity, and automatic load-aware spilling.
**What it costs them:** Throttled laptops, OOM-killed agent sessions, repeated cold `cargo build` / `pnpm install` waits per Worktree, or hours debugging cloud auth and connector permissions.
**Emotional tension:** Developers want their local environment to stay fast and authoritative without surrendering control to a hosted vendor.

## Competitive Landscape

**Direct:** Ad-hoc `rsync` + `ssh` wrappers, `depot` / remote build caches (build-only, language-specific), or custom internal offload scripts — fall short because they lack provider-agnostic copy-on-write Snapshots across Worktrees, guarded Write-back (`124` on local conflict), and coding-agent MCP/Shim integration.
**Secondary:** Cloud coding agents (Codex Cloud, Claude Cloud) — fall short because they constantly stall on missing local keys, permissions, and MCP connectors.
**Indirect:** Cloud IDEs and remote devboxes (GitHub Codespaces, Gitpod, VS Code Remote) — fall short because they relocate your editor, dotfiles, and git source of truth onto remote machines.

## Differentiation

**Key differentiators:**
- Zero hosted control plane: pure client-side Rust CLI + static Linux musl Worker (`offrigd`) talking directly to your compute.
- Local Worktree stays the source of truth, protected by atomic conflict-guarded Write-back (aborts with exit code `124` if you edited a synced file locally during a Run).
- Three-layer copy-on-write Snapshots (`Base Snapshot` -> `Deps Snapshot` -> per-Worktree `Sandbox`) keep `target/`, `node_modules/`, and `.venv/` warm as Remote-only paths.
- Explicit local trust boundary: checked-in `offrig.toml` cannot execute local secret resolvers, escape the Worktree root, or mount host Docker sockets; secrets resolve locally per Run and never bake into Snapshots (with pre-snapshot `ctime` secret scans, plus fail-closed protection on memory+disk microVM snapshots like InstaVM).
- Load-aware PATH Shims (`offrig shim`) run commands locally when the laptop has free CPU and RAM and spill to a remote Rig under load, with pre-start local fallback if the Rig is unreachable.
- Native agent integration: built-in 19-tool stdio MCP server (`offrig mcp`), bundled skill (`offrig skill install`), and `--json` / `--report-file` output.
**How we do it differently:** Keep the trust boundary (editor, git, keys, MCP servers) on the laptop and move only the heavy command execution onto snapshotted remote compute.
**Why customers choose us:** No vendor lock-in, works with hardware they already own (Docker, SSH/Tailscale) or their preferred sandbox Provider, and never overwrites local edits.

## Objections

| Objection | Response |
|-----------|----------|
| "I don't want another SaaS or cloud control plane." | `offrig` is a client-side MIT Rust binary with no hosted service. It talks directly to your Docker daemon, SSH/Tailscale host, or your own API key on cloud Providers. |
| "What if a remote Run clobbers files I edited locally?" | Write-back checks for local modifications before applying remote changes and aborts with exit code `124`, leaving your Worktree unchanged. |
| "I don't want every tiny command paying network latency." | `offrig shim` runs commands locally while host CPU, RAM, and concurrency stay below your thresholds, and only offloads when your laptop is under load. |
| "Is it safe to clone an untrusted repo with `offrig.toml`?" | Checked-in `offrig.toml` can only reference secret names; secret resolvers, Rig definitions, git credential hosts, and `allow_host_docker` require user-local opt-in. |
| "What if I want 100% laptop-off cloud execution from my phone?" | `offrig` is not the right tool for headless laptop-off workflows; your local Worktree stays the source of truth and drives Runs. |

**Anti-persona:** Developers looking for a browser-based cloud IDE, continuous bidirectional file sync daemon, or fully laptop-off headless agent hosting.

## Switching Dynamics

**Push:** Laptop RAM exhaustion and thermal throttling from running 4 to 16 parallel coding agents; cloud agents getting stuck on missing local keys and MCP connectors.
**Pull:** Keep local editor, git, keys, and MCPs untouched while offloading `cargo test` / `pnpm build` to a homelab Linux box or Firecracker microVM in one command.
**Habit:** Running everything locally and tolerating slow tests, or hacking together one-off `ssh` / `rsync` aliases.
**Anxiety:** Losing local edits during sync, leaking `.env` or git tokens into remote snapshots, or getting locked into one cloud vendor.

## Customer Language

**How they describe the problem:**
- "so many subagents on my laptop, such limited ram" — `@gdb` on X (600K views)
- "Anytime I start using Codex cloud or Claude cloud, it keeps getting stuck on not having the right keys, permissions and connectors" — `@rohit3a` on X
- "\"tests are cheap\" always irked me! i built something similar, but really liked your implementation (keeping pnpm test local seem a great idea)!" — `@ricardoakrug` on X
**How they describe what they want:**
- "For day one I'd start with a custom OCI base image, install dependencies once, then fork that snapshot into two worktrees and run a real build and test in parallel." — `badhiyahai` on Reddit
**Words to use:** Canonical `GLOSSARY.md` terms: `Worktree`, `Rig`, `Provider`, `Sandbox`, `Worker`, `Local daemon`, `Environment`, `Snapshot`, `Base Snapshot`, `Deps Snapshot`, `Saved Snapshot`, `Hold cap`, `Run`, `Remote-only path`, `Write-back`, `Shim`. Always lowercase `offrig`.
**Words to avoid:** `workspace`, `container` (for Sandbox), `box`, `driver`, `adapter`, `platform`, `checkpoint`, `backend`, `target` (for Rig), `agent` (for Worker), `layer 0` / `layer 1`, `watcher` (for Local daemon). Never hardcode Provider counts in headlines or taglines.

## Brand Voice

| Attribute | Means | Doesn't mean | Example line |
|-----------|-------|--------------|--------------|
| Concrete | Name exact flags, exit codes, and mechanisms (`exit 124`, `-F /dev/null`, `ctime` scan) | Vague claims ("fast, secure, seamless") | "If you edited a synced file locally during the Run, offrig aborts Write-back with exit code 124 and leaves your Worktree unchanged." |
| Builder-direct | First-person engineering prose with honest trade-offs and limits | SaaS hype, exclamation marks, broetry, engagement bait | "offrig is not a continuous bidirectional file sync daemon or a remote IDE." |
| Local-first & skeptical | Treats untrusted repos, secret leaks, and vendor lock-in as real threats | Trust-us security hand-waving | "InstaVM snapshots capture full VM memory and disk, so shared Deps Snapshots fail closed whenever you configure secrets." |
| Uneven & specific | Spends words on what matters to that audience, skips the rest | Identical 5-bullet spec sheet pasted into every channel | Homelab post focuses on SSH/Tailscale and VS Code Remote pain, not cloud Providers. |

**Tone by context:**
- Support / community replies: Warm, fast, concrete, link directly to the relevant doc or GitHub issue.
- Launch: Pain-first, one clear story per post, real trade-offs stated up front, genuine closing question.
- Errors / security: Plain, mechanical, names the exact limit and config key.
- Social (X): Sharp 8-word opening claim, DM-forwardable insight, put the main `offrig.dev` link directly in post 1 paired with native media (never a bare link card), no em dashes or AI tells.
**Terms we own:** `offrig`, `Worktree`, `Rig`, `Sandbox`, `Deps Snapshot`, `Write-back`, `Shim`.
**Never use (and why):** Fabricated benchmarks, unshipped features, customer logos/testimonials we don't have (`PRODUCT.md`), hardcoded Provider counts in headlines (`DESIGN.md`), or SaaS buzzwords (`$unslop`).

## Proof Points

**Metrics:**
- MIT-licensed Rust CLI currently at `v0.14.0` (shipped `v0.4.0` -> `v0.8.0` with InstaVM Provider shipped within 24 hours of a Reddit request).
- 19 built-in stdio MCP tools (`offrig mcp`), shared `Provider` contract conformance suite, 100% client-side.
- Early traction: 10 GitHub stars from initial Wave 1 posts; active community Provider requests (`#63` Namespace, `#67` InstaVM shipped in `#72`).
**Customers:** None to cite publicly yet (never fabricate).
**Testimonials / public signals:**
> "'tests are cheap' always irked me! i built something similar, but really liked your implementation (keeping pnpm test local seem a great idea)!" — `@ricardoakrug` on X
> "Dude add instavm.io to the sandbox providers and I would use it. That's my favorite among these." — `badhiyahai` on Reddit
**Value themes:**
| Theme | Proof |
|-------|-------|
| Safe local-first Write-back | Atomic local-edit check aborts with exit code `124` |
| Security boundary | Untrusted `offrig.toml` cannot run secret resolvers or mount host Docker; `ctime` secret scan + fail-closed memory-snapshot guard on InstaVM |
| Fast community execution | Reddit request (`#67` InstaVM) researched, live-verified, and shipped in `v0.7.0` within 24 hours |
| Multi-Provider without lock-in | Single Rust `Provider` trait + shared contract conformance suite across local Docker/OrbStack/Podman, SSH, Cloudflare Containers, Modal, E2B, Daytona, Boat, Fly Sprites, InstaVM, and Vercel Sandbox |

## Goals

**Business goal:** Grow developer awareness, GitHub stars, real-world usage across coding-agent and homelab workflows, and Provider ecosystem partnerships.
**Conversion action:** Install `offrig` (`brew install spiritledsoftware/tap/offrig` or `curl -fsSL https://offrig.dev/install.sh | bash`) and star `spiritledsoftware/offrig` on GitHub.
**Current metrics:** ~10 stars gained from Wave 1 (small X account + initial Reddit threads); `Show HN`, `r/selfhosted`, `r/ClaudeAI` repost, Provider co-marketing, and MCP/directory registries still untapped.

## Learnings

*Decisions and tested lessons. Newest first. Keep it to about 20 active entries.*

| Date | Learning | Evidence | Applies to | Status |
|------|----------|----------|------------|--------|
| 2026-12-08 | On X, put the main `offrig.dev` link directly in Post 1 alongside native video/image rather than hiding it in Reply 1. X removed explicit link penalties ([Nieman Lab Oct 2025](https://www.niemanlab.org/2025/10/x-makes-overtures-to-journalists-with-new-feature-designed-to-improve-reach-for-links/), [Nikita Bier / Elon Musk July 2026](https://www.freepressjournal.in/tech/x-product-head-nikita-bier-confirms-link-penalty-removed-over-a-year-ago-tells-mark-zuckerberg-he-can-post-them-directly), [`xai-org/x-algorithm`](https://github.com/xai-org/x-algorithm)), bare link cards still lag in [Buffer data](https://buffer.com/resources/links-on-x/) because outbound clicks aren't scored, and followers of reposting accounts never see Reply 1 in their timeline. | Dec 7 `@flydotio` repost of Fly Sprites clip drove only 3 settled GitHub uniques and 0 `t.co` GitHub referrers when the link sat in a reply. | X, social, co-marketing | active |
| 2026-12-04 | Fast-flashing full-screen background colors in demo videos trigger negative strobe feedback ("gave me ellipsis"); use steady matte dark ground with crisp motion instead. | Reddit comment (`randomguy3993`) on Wave 1 video post; fixed in `SceneProviderFlash.tsx`. | Video, X, Reddit, Discord | active |
| 2026-12-04 | `r/rust` removes standalone CLI launch posts under Rule 7 ("No Code Dumps"); use `r/madeinrust`, Monday's `r/rust` "What's everyone working on this week?" megathread, and `This Week in Rust` instead. | Mod removal on Wave 1 `r/rust` post. | Reddit, launch | active |
| 2026-12-03 | `r/ClaudeAI` modbot requires Showcase posts to explicitly state how Claude / Claude Code helped build the project and how to try it for free (1-hour cooldown before reposting). | `ClaudeAI-mod-bot` removal on criterion (b). | Reddit, launch | active |
| 2026-12-03 | Load-aware Shims ("keeping `pnpm test` local when idle") and specific Provider requests (Namespace, InstaVM) drive immediate organic engagement; shipping requested Providers quickly creates strong follow-up stories. | Replies from `@ricardoakrug` (X) and `badhiyahai` (Reddit) in Wave 1. | X, Reddit, co-marketing | active |
| 2026-12-03 | Cold X posts from a small account get minimal impressions without replies on high-intent threads ("subagents + laptop RAM", "cloud agent missing keys/MCP") or Provider account amplification. | 24 views in 40 min on cold launch post vs. 600K-view `@gdb` and 6.2K-view `@rohit3a` pain threads. | X, social, co-marketing | active |

## Changelog

*Newest first. One line per revision: what changed and why.*

- v1 (2026-12-05) — Initial product marketing context drafted from repo docs (`PRODUCT.md`, `GLOSSARY.md`, `CHANGELOG.md`) and Wave 1 launch feedback.
