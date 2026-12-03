# offrig Architecture Overview

`offrig` is a provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs while keeping the laptop's **Worktree** as the source of truth.

These documents record the settled v1 architecture (settled 2026-11-29). Domain terms follow [`GLOSSARY.md`](../../GLOSSARY.md); hard-to-reverse choices are recorded in [`docs/adr/`](../adr/).

| Document | Covers |
| --- | --- |
| `overview.md` (this file) | Scope, topology, Cargo workspace layout, deep modules and seams, CLI contract, milestones, deferred backlog |
| [`protocol-and-sync.md`](protocol-and-sync.md) | `offrigd` sidecar injection, `yamux` + MessagePack protocol, **Local daemon**, delta sync, `.git` view, **Write-back** conflict guard, port forwarding, **Shims** |
| [`providers-and-snapshots.md`](providers-and-snapshots.md) | `Provider` seam, `DockerProvider` (`local` + `ssh`), `DaytonaProvider`, 3-layer **Snapshot** stack, drift and rebuild rules, nested Docker, idle stop and **Hold cap** |
| [`environment-and-security.md`](environment-and-security.md) | Layered `offrig.toml` schema, curated base image and `/var/cache/offrig`, zero-config detection, secret trust boundary, ephemeral git auth, `ctime` secret scan, cgroup memory guard |
| [`../research/daytona.md`](../research/daytona.md) | Verified Daytona REST API, live sandbox snapshots, SSH gateway, lifecycle, and M4 verification checklist |
| [`../research/host-runtime-and-transport.md`](../research/host-runtime-and-transport.md) | Docker/Podman socket tunneling, `bollard`, `openssh` vs. `russh`, `yamux`, and `overlay2` vs. `btrfs` CoW trade-offs |
| [`../research/m2-runtime-and-crates.md`](../research/m2-runtime-and-crates.md) | `toml` 1.x span diagnostics, `mise` trust/shims in `/workspace`, BuildKit `.dockerignore`, Docker `/commit` merge & `/update` swap invariants |
| [`../research/m3-daemon-and-sync-crates.md`](../research/m3-daemon-and-sync-crates.md) | `rustix` `flock` portability, `notify` 8.2.x MSRV/APIs, `ignore::gitignore` top-down matching gotchas, Git `repositoryformatversion` / `[extensions]` rules |
| [`../research/m4a-ssh-rig-and-nested-docker.md`](../research/m4a-ssh-rig-and-nested-docker.md) | `toml_edit` 0.25 MSRV, OpenSSH `-W` / `ControlPath` 104-byte cap, `bollard` 0.21.1 version negotiation & Podman compat, Docker APT packages, DinD/host-socket bridging |
| [`../research/m6-shims-doctor-and-release.md`](../research/m6-shims-doctor-and-release.md) | `sysinfo` 0.38 / `sha2` 0.11 MSRV (`1.88`), `aws-lc-sys` Linux `musl` build deps, `spiritledsoftware` release & `homebrew-tap` conventions |
| [`../research/mcp-server-and-skill.md`](../research/mcp-server-and-skill.md) | MCP `2025-11-25` / `2025-06-18` stdio spec, vendored JSON Schema conformance via dev-only `jsonschema`, Agent Skills standard & `offrig skill` embedding |
| [`../research/self-update.md`](../research/self-update.md) | `flate2` (`miniz_oxide`) & `semver` MSRV/build deps, live GitHub Releases redirect behavior, `reqwest` `Policy::custom` hop-cap caveat, and macOS Apple Silicon `CS_KILL` replacement invariants |
| [`../research/telemetry.md`](../research/telemetry.md) | Sentry HTTP Envelope API & `429` rate limits, `sentry` crate MSRV `1.89` blocker vs. direct HTTP, `panic = "abort"` / `--remap-path-prefix`, PostHog `/batch/` & `$process_person_profile: false`, `donottrack.sh` / W3C GPC, and cookieless `posthog-js` / `@sentry/browser` on `site/` |

## Scope

- **Single-owner trusted workloads** isolated via OCI containers, cgroups v2, and a built-in memory guard (supporting builds, tests, headless browsers, and opt-in nested Docker on any Linux host without requiring KVM).
- **Provider-agnostic and client-driven:** no hosted `offrig` SaaS control plane. Users bring their own local Docker/OrbStack, SSH/Tailscale Linux hosts, or cloud credentials.
- **v1 Providers:** `local` (Docker/OrbStack), `ssh` (BYO Linux VM over SSH/Tailscale), and `daytona` (hosted cloud **Sandboxes**)—deliberately proving the `Provider` seam across both host-pool and hosted-sandbox topologies in v1.
- **First-class callers:** humans in an interactive terminal and coding agents running concurrently across multiple git **Worktrees** (non-interactive defaults, structured `--json` telemetry, optional opt-in **Shims**).

## High-Level Topology

```
Laptop (source of truth)                                   Rig (local | ssh | daytona)
────────────────────────                                   ───────────────────────────
offrig CLI ──Unix sock──▶ Local daemon (offrig daemon)
(or --no-daemon)            ├─ Worktree watcher (FSEvents/inotify)
                            ├─ BLAKE3 sync index
                            ├─ Secret resolver (env/file/cmd)
                            └─ Provider seam ──┬── local: Docker Unix sock ──▶ Sandbox container
                                               ├── ssh:   OpenSSH -W sock   ──▶ Sandbox container
                                               └── daytona: REST + SSH gw   ──▶ Daytona Sandbox
                                                                                   │
                                              ◀═════ 1 multiplexed yamux stream ═══╪══▶ offrigd (Worker)
                                                 • delta push / Write-back pull    │     • /workspace (native FS)
                                                 • PTY / pipe exec + signals       │     • /var/cache/offrig
                                                 • git-credential RPC callbacks    │     • cgroup v2 memory guard
                                                 • -p / -R TCP port tunnels        │     • ctime secret scanner
                                                 • cgroup telemetry / OOM events   │     • idle self-stop timer
```

## Cargo Workspace Layout

Three crates ([ADR-0001](../adr/0001-rust-workspace-for-cli-and-static-worker.md)):

```
crates/
├── offrig-protocol/   Wire framing (OFFRIG\0\x01 + yamux), MessagePack RPC types,
│                      sync manifest/delta types, telemetry/OOM schemas, error codes.
│                      Zero heavy dependencies; shared by offrig and offrigd.
├── offrigd/           Static linux-musl Worker binary (x86_64 & aarch64, <5 MiB stripped).
│                      Yamux server, sync applier, Write-back tracker, PTY/pipe runner,
│                      cgroup v2 memory guard, ctime secret scanner, git-credential shim,
│                      TCP tunnel dialer/listener, idle self-stop supervisor.
└── offrig/            Local CLI + Local daemon binary (darwin & linux).
    └── src/
        ├── cli/       Argument parsing, implicit run dispatch, output formatting, shims
        ├── commands/  Management subcommands (`snap`, `sandbox`, `rig`, `doctor`, `status`, `init`, `skill`)
        ├── config/    Strict schema, ~/.config/offrig + offrig.toml + offrig.local.toml override resolver
        ├── daemon/    Unix socket IPC, atomic lockfile auto-start, FSEvents/inotify watcher
        ├── mcp/       Built-in stdio MCP JSON-RPC 2.0 server, 19 `offrig_*` tools, bounded capture
        ├── product_telemetry/ Privacy-respecting CLI PostHog & Sentry telemetry (`TelemetrySink`, consent, XDG state, spool, scrubber)
        ├── provider/  Provider seam + DockerProvider (local & ssh) + DaytonaProvider
        ├── sync/      BLAKE3 index, Remote-only paths, .git worktree synthesizer, conflict guard
        ├── secrets/   Local-only env/file/cmd resolvers and ephemeral git credential handler
        ├── snapshot/  3-layer snapshot planner, content-address hashing, drift detection
        └── update/    Native self-updater (`ReleaseSource`, install-origin guardrails, sidecar-first swap, passive TTY notifier)
```

## Deep Modules and Seams

Each major seam hides substantial machinery behind a narrow interface and has at least two real adapters (plus in-memory fakes for tests):

| Module | Seam / Interface | v1 Adapters | Future Adapters |
| --- | --- | --- | --- |
| **Provider** | `Provider`: probe, Base/Deps/Saved **Snapshot** ops, **Sandbox** CRUD/resize, `open_worker_stream` | `DockerProvider` (`local`, `ssh`), `DaytonaProvider` | Hetzner VM, Fly/Sprites, AWS Spot, Modal, Cloudflare Containers |
| **DockerTransport** | `DockerTransport`: yield an authenticated Docker/Podman HTTP stream + exec stream | Local Unix socket (`local`), OpenSSH `-W` (`ssh`) | `russh` native SSH transport |
| **WorkerSession** | `WorkerSession`: multiplexed RPC over any `AsyncRead + AsyncWrite` byte stream | `yamux` over stdio (`local`, `ssh`, `daytona`) | Direct WebSocket/QUIC tunnel |
| **SyncEngine** | `SyncEngine`: compute push deltas, synthesize `.git`, apply guarded **Write-back** | **Local daemon** watched index, `--no-daemon` parallel walk | Continuous live sync, read-only virtual FUSE |
| **SecretResolver** | `SecretResolver`: resolve user-local secret definitions into memory-only values | `env`, `file`, `cmd` | Native OS Keychain, 1Password SDK |
| **SnapshotStore** *(internal seam)* | `SnapshotStore`: index, resolve, and prune Layer 0/1/Saved **Snapshots** on a **Rig** | Provider-native OCI labels / Daytona Snapshots | Cold S3 / R2 / OCI Registry push & pull |
| **TelemetrySink** | `TelemetrySink`: submit PostHog `/batch/` and Sentry Envelope payloads (`Sent`, `Retryable`, `PermanentFailure`) | `HttpTelemetrySink` (direct `reqwest` + `ring`, zero redirects) | `FakeTelemetrySink` (unit tests), loopback HTTP (E2E tests) |

## CLI Contract

### Command Grammar

- **Direct offload:** `offrig [flags] <cmd...>` offloads `<cmd...>` directly whenever `<cmd>` is not a reserved subcommand. Near-miss built-in subcommand typos fail fast with exit `125` unless `--` or `run` is used.
- **Unambiguous offload (recommended for agents and scripts):** `offrig [flags] -- <cmd...>` or `offrig run [flags] <cmd...>`.
- **Reserved management subcommands:** `run`, `shell`, `snap`, `sandbox`, `sync`, `rig`, `daemon`, `init`, `status`, `doctor`, `shim`, `mcp`, `skill`, `update`, `telemetry`, `version`.

Key **Run** flags:
- `--rig <name>` — target **Rig** (defaults to `default_rig` or repo override)
- `--ro` — disable **Write-back** for read-only runs
- `--pull <glob>` — explicitly pull matching paths (including inside **Remote-only paths**)
- `--isolated` — run in a disposable ephemeral CoW fork instead of the **Worktree**'s persistent **Sandbox**
- `--conflict <fail|overwrite|keep-local>` — **Write-back** conflict policy (default `fail`)
- `-p <[local:]remote>` / `-R <[remote:]local>` — forward and reverse TCP port tunnels
- `-e <KEY[=VAL]>` / `--secret <NAME>` — per-**Run** env passthrough / named secret injection
- `--json` / `--json=stream` / `--report-file <path>` — structured machine-readable telemetry
- `--no-daemon` — bypass **Local daemon** for a stateless one-shot invocation

Management subcommands:
- `offrig shell` — interactive PTY shell in the **Worktree**'s **Sandbox** (with `--ro` or optional **Write-back** on exit)
- `offrig snap <ls | build | save | inspect | rollback | prune>` — inspect, build Layer 0/1, capture **Saved Snapshots**, rollback a **Sandbox**, or prune old **Snapshots**
- `offrig sandbox <ls | status | stop | reset | rm | resize>` — manage persistent per-**Worktree** **Sandboxes**
- `offrig sync pull [--force | --conflict <fail|overwrite|keep-local>] [--pull <glob>]` — pull remote **Sandbox** changes back to the local **Worktree** (for recovery after exit `124` or abnormal termination)
- `offrig rig <ls | add | rm | default | status | doctor>` — configure and verify **Rigs**
- `offrig daemon <start | stop | status>` — control the **Local daemon**
- `offrig doctor [--rig <name> | --all] [--offline] [--json]` — read-only workstation, `libexec/` sidecar SHA-256, and **Rig** diagnostics
- `offrig shim <install | remove | ls | env>` — manage opt-in load-aware PATH **Shims**
- `offrig mcp [--cwd <PATH>] [--rig <NAME>] [--no-daemon] [--read-only]` — run the built-in stdio MCP server exposing 19 `offrig_*` tools ([ADR-0021](../adr/0021-mcp-stdio-server-security-boundary-and-agent-skill.md))
- `offrig skill <install | remove | show | status>` — install, inspect, and manage the bundled `offrig` coding-agent skill (also installable from GitHub via `npx skills add spiritledsoftware/offrig`)
- `offrig telemetry <status | enable | disable | reset-id | preview>` — inspect, preview, rotate ID, or configure anonymous CLI usage and crash telemetry ([ADR-0023](../adr/0023-privacy-respecting-cli-and-site-telemetry.md))
- `offrig update [--check] [--version <TAG>] [--force] [--json]` — check for or atomically install a standalone `offrig` release and its verified Linux `offrigd` sidecars ([ADR-0022](../adr/0022-native-self-update-sidecar-swap-and-origin-guardrails.md))
- `offrig init` — scaffold `offrig.toml` from detected `mise.toml` and lockfiles

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0..=255` | Remote command's exact exit status (`128 + signal` if terminated by signal) |
| `124` | **Write-back** conflict refused (local file edited during **Run**; remote **Sandbox** intact) |
| `125` | `offrig` internal, config, **Provider**, or transport error (mirrors `docker run`) |
| `126` | Remote command found but not executable |
| `127` | Remote command not found |

## Milestones

Each milestone ships a complete, verifiable vertical slice before the next begins:

| Milestone | Issue | Delivers |
| --- | --- | --- |
| **M0 — Workspace & Protocol Spine** | `SPI-1469` | 3-crate Cargo workspace (`offrig-protocol`, `offrigd`, `offrig`), CI (targeted checks + `linux-musl` cross-build), `OFFRIG\0\x01` + `yamux` + MessagePack handshake and echo/exec roundtrip over stdio. |
| **M1 — `local` Rig End-to-End Run** | `SPI-1470` | `Provider` seam + `DockerProvider` (`local`), curated Ubuntu base image + `offrigd` sidecar injection, one-shot delta push, PTY/pipe execution, signal forwarding, exit code parity, `--json` and `--report-file` telemetry. |
| **M2 — 3-Layer Snapshots & `offrig.toml`** | `SPI-1471` | Layered config resolver (`config.toml` ← `offrig.toml` ← `offrig.local.toml`), zero-config `mise.toml`/lockfile detection, Base/Deps/Saved **Snapshots**, persistent per-**Worktree** **Sandboxes**, `--isolated`, `offrig snap`, `offrig sandbox`, `offrig shell`, `offrig init`. |
| **M3 — Write-back, Local Daemon, & `.git` View** | `SPI-1472` | Auto-started `offrig daemon` (`FSEvents`/`inotify` watcher + warm `yamux` pools), smart source **Write-back** with atomic conflict guard, `--ro`, `--pull`, **Remote-only paths**, synthesized read-only `.git` worktree view with pack cap. |
| **M4a — `ssh` Rig & Nested Docker** | `SPI-1473` | `ssh` **Rig** via OpenSSH `-W` Docker/Podman tunnel, `offrig rig` management, and `docker = "dind" | "host"` (user-local opt-in). |
| **M4b — Daytona Spike & `DaytonaProvider`** | `SPI-1474` | Live Daytona REST/SSH verification spike + `DaytonaProvider` (native Snapshots, SSH gateway, auto-stop/archive, DinD). |
| **M5 — Security, Memory Guard, & Port Forwarding** | `SPI-1475` | Local-only `env`/`file`/`cmd` secret resolvers, ephemeral git credential bridge over `yamux`, `ctime`-incremental pre-snapshot secret scan, built-in cgroup v2 memory guard + OOM reporting, idle self-stop + **Hold cap**, `-p`/`-R` TCP port forwarding over `yamux`. |
| **M6 — Agent Shims & Release Pipeline** | `SPI-1476` | `offrig shim` (`install`/`remove`/`ls`/`env`), `offrig doctor`, GitHub Releases (`darwin` + `linux-musl` + bundled `offrigd` sidecars), and `spiritledsoftware-homebrew-tap` formula. |

## Deferred Post-v1 Backlog

Tracked as GitHub Issues in `spiritledsoftware/offrig`:

1. **Hetzner Cloud managed VM Provider** ([`#27`](https://github.com/spiritledsoftware/offrig/issues/27)) — on-demand VM create/resize + detached persistent Volume scale-to-zero
2. **Additional cloud/serverless Providers** ([`#28`](https://github.com/spiritledsoftware/offrig/issues/28)) — Fly Machines / Sprites, AWS EC2 / Spot, Modal, Cloudflare Containers
3. **Cold Snapshot Store (S3 / R2 / OCI Registry push & pull)** ([`#29`](https://github.com/spiritledsoftware/offrig/issues/29)) — behind `SnapshotStore`
4. **Native `containerd` + `btrfs`/`zfs` host runtime** ([`#30`](https://github.com/spiritledsoftware/offrig/issues/30)) — sub-second block-level CoW on dedicated Linux VMs
5. **MicroVM isolation runtime (`microsandbox` / Firecracker / Kata)** ([`#31`](https://github.com/spiritledsoftware/offrig/issues/31)) — KVM hosts and untrusted workloads
6. ~~**Built-in MCP server (`offrig mcp`)**~~ ([`#32`](https://github.com/spiritledsoftware/offrig/issues/32), shipped in [ADR-0021](../adr/0021-mcp-stdio-server-security-boundary-and-agent-skill.md)) — structured stdio MCP server (`offrig mcp`) and bundled agent skill (`offrig skill`)
7. **Additional environment formats (`devcontainer.json` & Nix flakes)** ([`#33`](https://github.com/spiritledsoftware/offrig/issues/33)) — Environment adapters
8. **Continuous live bidirectional sync mode** ([`#34`](https://github.com/spiritledsoftware/offrig/issues/34)) — long-running remote file watchers
9. **Read-only virtual/FUSE access for oversized datasets** ([`#35`](https://github.com/spiritledsoftware/offrig/issues/35)) — on-demand dataset access outside `/workspace`
10. **Native OS Keychain & 1Password SDK secret resolvers** ([`#36`](https://github.com/spiritledsoftware/offrig/issues/36)) — optional zero-subprocess resolvers
11. **Pure-Rust `russh` transport option** ([`#37`](https://github.com/spiritledsoftware/offrig/issues/37)) — fallback for environments lacking an OpenSSH client binary
