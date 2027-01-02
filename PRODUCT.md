# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Astro + Starlight in `site/` (using `pnpm`), deployed to Cloudflare via [Alchemy](https://alchemy.run) (`alchemy.run`) at `offrig.dev`.

## Users

Two co-equal primary audiences arriving at `offrig.dev`:

1. **Solo and team developers offloading heavy builds and tests** — working on macOS or Linux laptops who want fast, snapshotted remote execution on their own Docker/SSH machines or cloud sandboxes without giving up their local editor, git state, or **Worktree**.
2. **Developers running parallel coding agents across git Worktrees** — whose laptops bog down under concurrent builds and test suites and who need isolated per-**Worktree** **Sandboxes**, machine-readable output (`--json`, `--report-file`), or opt-in load-aware **Shims** that spill work to remote **Rigs** transparently.

## Product Purpose

`offrig` is a provider-agnostic, MIT-licensed CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping the local **Worktree** as the source of truth.

`offrig.dev` exists to explain what `offrig` does, help developers evaluate whether it fits their compute setup, get them from install to their first offloaded **Run** quickly, and serve as the canonical, up-to-date user documentation for configuration, **Providers**, **Snapshots**, sync/**Write-back**, secrets, and **Shims**.

## Positioning

- **Client-driven, zero hosted control plane:** Unlike hosted cloud-IDE or SaaS devbox platforms, `offrig` runs purely on the developer's machine and talks directly to the compute they already own or choose (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`, `vercel`) behind one narrow `Provider` seam.
- **Local Worktree as source of truth:** Source stays on the laptop; delta pushes sync changes into per-**Worktree** CoW **Sandboxes**, and normal command completions apply guarded **Write-back** with atomic local-edit conflict protection (exit `124` on conflict).
- **Three-layer CoW Snapshots + zero-config detection:** **Base Snapshots** (OS, packages, `mise` toolchains), **Deps Snapshots** (lockfile-keyed **Remote-only paths** and warm off-repo caches), and imperative **Saved Snapshots** (`offrig snap save` / `rollback`) avoid cold installs across parallel **Worktrees**.
- **Explicit local trust boundary:** Checked-in `offrig.toml` files can never execute local secret resolver commands, escape the **Worktree** root via `sync.include`, or mount host Docker sockets without user-local opt-in (`~/.config/offrig/config.toml` or gitignored `offrig.local.toml`), and pre-snapshot `ctime` secret scanning blocks accidental credential leaks.
- **Opt-in elastic Shims:** `offrig shim` runs commands locally while laptop CPU, RAM, and concurrency slots have headroom and spills transparently to remote **Rigs** under load, with automatic pre-start local fallback if a remote **Rig** is unreachable.

## Operating Context

- **Developer environment:** macOS (Apple Silicon / Intel) and Linux (`x86_64` / `aarch64`) terminals; git repositories and linked git **Worktrees** (plus standalone non-git directories); interactive terminals and non-interactive coding-agent harnesses.
- **Distribution channels:** Shell installer (`curl -fsSL https://offrig.dev/install.sh | bash`, served directly from the repo's root `install.sh` with SHA-256-verified Linux `offrigd` sidecars), Homebrew (`brew install spiritledsoftware/tap/offrig`), Cargo (`cargo install --locked offrig`), and GitHub Release tarballs.
- **Configuration lifecycle:** Strict 3-layer TOML (`~/.config/offrig/config.toml` ← `<worktree>/offrig.toml` ← `<worktree>/offrig.local.toml`), scaffoldable via `offrig init` and verifiable via `offrig doctor`.
- **Compute & provider setup:** Zero-daemon local Docker/OrbStack/Podman (`local`), BYO Linux hosts over OpenSSH `-W` (`ssh`), managed cloud sandboxes (`daytona`, `e2b`), KVM/microVM sandboxes (`boat`, `modal`), Fly Sprites microVMs (`sprites`), InstaVM microVMs (`instavm`), Vercel Sandbox microVMs (`vercel`), and self-hosted Cloudflare Containers Gateways deployable in one command (`offrig rig deploy <name> --provider cloudflare`).

## Capabilities and Constraints

- **Confirmed `v0.14.0` CLI surface (16 reserved subcommands):** direct offload / `run`, `shell`, `snap` (`ls`, `build`, `save`, `inspect`, `rollback`, `prune`, `rm`), `sandbox` (`ls`, `status`, `stop`, `rm`, `reset`, `resize`, `forward`), `sync` (`pull`), `rig` (`ls`, `add`, `rm`, `default`, `status`, `doctor`, `deploy`, `upgrade`, `rotate-token`, `destroy`), `daemon` (`start`, `stop`, `status`), `init`, `status`, `doctor`, `shim` (`install`, `remove`, `ls`, `env`), `mcp`, `skill` (`install`, `remove`, `show`, `status`), `update`, `telemetry` (`status`, `enable`, `disable`, `reset-id`, `preview`), `version`.
- **Execution & safety features:** streamed stdout/stderr/TTY, exit-code parity (`124` conflict, `125` internal/config/provider error, `126`/`127` exec errors), signal forwarding, `--isolated` ephemeral forks, `--ro` and `--pull <glob>`, `-p`/`-R` TCP port forwarding over `yamux`, ephemeral git credential RPC, cgroup v2 memory guard with OOM diagnostics, and `--json` / `--json=stream` / `--report-file` telemetry.
- **Licensing & business model:** Pure MIT open-source CLI maintained by `spiritledsoftware`. No commercial tier, no paid hosting, and no SaaS control plane.
- **Terminology constraint:** All user-facing docs and copy must use the canonical vocabulary in `GLOSSARY.md` (**Rig**, **Provider**, **Sandbox**, **Worker**, **Local daemon**, **Environment**, **Snapshot**, **Base Snapshot**, **Deps Snapshot**, **Saved Snapshot**, **Hold cap**, **Worktree**, **Run**, **Remote-only path**, **Write-back**, **Shim**) and avoid its listed synonyms (`workspace`, `container`, `box`, `driver`, `checkpoint`, `agent` for **Worker**, etc.).
- **Undecided product facts:** None — landing page, docs IA, `alchemy.run` deployment, and brand mark are all settled.

## Brand Commitments

- **Name:** `offrig` (lowercase in code, commands, and prose).
- **Domain:** `offrig.dev` (aligns with existing `dev.offrig.*` OCI labels).
- **Publisher / GitHub org:** `spiritledsoftware` (`github.com/spiritledsoftware/offrig`).
- **Vocabulary discipline:** Canonical `GLOSSARY.md` terms are binding across landing page copy, navigation, guides, and CLI examples.
- **Brand mark (locked):** **Cantilevered Strata** (`site/src/assets/offrig-mark.svg`) — three parallel slanted (`dx/dy = 0.55`) architectural slabs: two aligned cobalt layers (**Base** + **Deps**) beneath a forward-cantilevered coral-vermilion top layer (**Sandbox**) with a crisp deep-indigo risograph overprint band; paired with bold lowercase grotesque `offrig` wordmark, adapted across light (`#1B4DFF` / `#FF4F38` / `#141B52` on `#F8F8F8`) and dark (`#4D7CFF` / `#FF5E47` / `#17245E` on `#111318`) stocks.

## Evidence on Hand

- **Real, inspectable codebase & release artifacts:**
  - CLI & subcommand contract: `crates/offrig/src/cli/mod.rs`
  - 3-layer config & defaults: `crates/offrig/src/config/mod.rs`
  - 10 **Provider** implementations (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`, `vercel`) and one-command Cloudflare Gateway deployer: `crates/offrig/src/provider/`, `crates/offrig/src/deploy/cloudflare/`, `providers/cloudflare-gateway/`
  - Installation scripts & release automation: `install.sh`, `scripts/homebrew-formula.sh`, `.github/workflows/release.yml`, `CHANGELOG.md`
  - Canonical docs & ADRs: `README.md`, `GLOSSARY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/adr/0001`–`0026`
- **Explicit absences (must never be fabricated):**
  - No customer logos, user testimonials, or case studies.
  - No published third-party or comparative benchmark numbers.
  - No paid plans, SLAs, or hosted `offrig` cloud service.
  - No pre-existing brand logo or photography assets.

## Product Principles

1. **Truthful to the shipped CLI:** Every command, flag, config key, and **Provider** capability shown on `offrig.dev` must match the actual implemented binary—no aspirational flags, fabricated benchmarks, or unshipped features presented as live.
2. **Respect the local-first mental model:** Explain the product from the developer's **Worktree** outward—how local files stay authoritative, how **Write-back** protects edits, and how the local trust boundary keeps untrusted repos safe.
3. **One vocabulary everywhere:** Use `GLOSSARY.md` terms consistently so a developer reading the landing page, the docs, and `offrig --help` never has to mentally translate between competing names.
4. **Serve both humans and coding agents clearly:** Give interactive developers a fast zero-friction path (`install` → `rig` → `offrig <cmd>`) while giving agent-heavy workflows first-class coverage of multi-**Worktree** isolation, **Shims**, `--json`/`--report-file`, and exit codes.
