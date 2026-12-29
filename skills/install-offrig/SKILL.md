---
name: install-offrig
description: Install offrig with bundled Linux offrigd Worker sidecars, verify the workstation with offrig doctor, configure a default Rig for the user's chosen Provider, wire up optional coding-agent integrations (skill, MCP server, Shims), and verify with a test Run. Use when the user asks to install or set up offrig.
license: MIT
---

# Install and Set Up `offrig`

Follow these steps in order to install `offrig` on the user's machine and verify an end-to-end offloaded **Run**. For full documentation on any **Provider** or CLI flag, consult `https://offrig.dev/llms.txt` (or `https://offrig.dev/llms-full.txt`).

## 1. Check existing installation and OS

Check OS/architecture (`uname -s`, `uname -m`) and whether `offrig` is already on `PATH` (`command -v offrig && offrig --version`):

- Supported operating systems: macOS (`arm64`, `x86_64`) and Linux (`aarch64`, `x86_64`).
- If `offrig` is already installed, run `offrig doctor` and skip to Step 3 unless the user wants to upgrade (`offrig update` for standalone installs, or `brew upgrade offrig` for Homebrew).

## 2. Install `offrig` with bundled `offrigd` Worker sidecars

Choose an install method that bundles both `offrig` and SHA-256-verified Linux `offrigd` **Worker** sidecars:

- **Shell installer (default, macOS & Linux):**
  ```sh
  curl -fsSL https://offrig.dev/install.sh | bash
  ```
  Installs into `~/.local` by default (override prefix with `OFFRIG_PREFIX`). If `~/.local/bin` is missing from `PATH`, add it to the user's shell rc file or note how to add it.
- **Homebrew (macOS & Linux, when `brew` is preferred):**
  ```sh
  brew install spiritledsoftware/tap/offrig
  ```

Prefer `install.sh` or Homebrew over `cargo install --locked offrig`, because `cargo install` compiles only the CLI binary without bundled Linux `offrigd` **Worker** sidecars.

**Done when:** `offrig --version` succeeds on `PATH`.

## 3. Verify workstation prerequisites

Run:

```sh
offrig doctor
```

Confirm the CLI binary, SHA-256-verified `offrigd` **Worker** sidecars, and **Local daemon** checks pass (ignore **Rig**-specific failures until Step 4). If `offrig` is not found, ensure `~/.local/bin` (or Homebrew's `bin/`) is on `PATH`.

**Done when:** Local workstation and `offrigd` sidecar checks pass in `offrig doctor`.

## 4. Configure a default Rig

Ask the user which **Provider** they want for their default **Rig** before creating cloud resources or modifying credentials:

| Provider | Compute | Setup command & guide |
| --- | --- | --- |
| `local` | Local Docker, OrbStack, or Podman (implicit `local` **Rig**, ready out of the box) | `offrig doctor --rig local` · `https://offrig.dev/docs/providers/local/` |
| `ssh` | User's Linux machine over OpenSSH / Tailscale | `offrig rig add box --provider ssh --host user@host --default` · `https://offrig.dev/docs/providers/ssh/` |
| `daytona` | Managed Daytona cloud **Sandboxes** | `offrig rig add cloud --provider daytona --default` · `https://offrig.dev/docs/providers/daytona/` |
| `boat` | `boat.dev` KVM microVMs | `offrig rig add vm --provider boat --default` · `https://offrig.dev/docs/providers/boat/` |
| `cloudflare` | Self-hosted Cloudflare Containers Gateway | `offrig rig deploy edge --provider cloudflare --default` · `https://offrig.dev/docs/providers/cloudflare/` |
| `modal` | Modal serverless **Sandboxes** | `offrig rig add modal --provider modal --default` · `https://offrig.dev/docs/providers/modal/` |
| `e2b` | Hosted or BYOC E2B Firecracker microVMs | `offrig rig add e2b --provider e2b --default` · `https://offrig.dev/docs/providers/e2b/` |
| `sprites` | Fly Sprites Firecracker microVMs | `offrig rig add sprites --provider sprites --default` · `https://offrig.dev/docs/providers/sprites/` |
| `instavm` | InstaVM Firecracker microVMs | `offrig rig add instavm --provider instavm --default` · `https://offrig.dev/docs/providers/instavm/` |
| `vercel` | Vercel Sandbox Firecracker microVMs | `offrig rig add vercel --provider vercel --project <id-or-name> --default` · `https://offrig.dev/docs/providers/vercel/` |

Fetch the chosen **Provider**'s guide before configuring it. Never print, log, or paste API keys, tokens, or SSH passphrases into chat or checked-in files; let the user set credentials locally or via their secret manager.

Verify the configured **Rig**:

```sh
offrig doctor --rig <name>
```

**Done when:** `offrig doctor --rig <name>` passes for the chosen **Rig**.

## 5. Offer optional Worktree and coding-agent integrations

Ask the user which optional integrations they want before changing project or harness files:

1. **Project `offrig.toml`:** Inside a **Worktree**, preview detected **Environment** settings with `offrig init --stdout` or write `offrig.toml` with `offrig init`.
2. **Bundled `offrig` coding-agent skill:** Install offline directly from the CLI so coding agents know when to offload, handle exit `124` **Write-back** conflicts, and diagnose OOM kills:
   ```sh
   offrig skill install
   ```
   Pass `--agent claude`, `--agent codex`, or `--project` if requested.
3. **Built-in stdio MCP server (`offrig mcp`):** Add `{"command": "offrig", "args": ["mcp"]}` to the user's coding-agent MCP settings (see `https://offrig.dev/docs/guides/coding-agents/`).
4. **Load-aware Shims:** For transparent local-first spillover under CPU, RAM, or concurrency load, follow `https://offrig.dev/docs/guides/shims/`.

## 6. Verify with a test Run

Inside the user's **Worktree** (or a scratch directory if none is open), verify end-to-end execution on the active **Rig**:

```sh
offrig status
offrig --ro -- uname -a
```

Using `--ro` skips **Write-back** during the smoke test. Report the installed version, active **Rig**, enabled integrations, and the test **Run** result concisely.
