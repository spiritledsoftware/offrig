# offrig

Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs.

## Rules

- Read [`GLOSSARY.md`](GLOSSARY.md) and relevant ADRs in [`docs/adr/`](docs/adr/) before designing or changing modules. Use the canonical vocabulary in code, CLI output, docs, and issues—do not drift to avoided synonyms.
- Architecture and seams live in [`docs/architecture/overview.md`](docs/architecture/overview.md). Keep modules deep: put variation behind the existing seams (`Provider`, `DockerTransport`, `WorkerSession`, `SyncEngine`, `SecretResolver`, `SnapshotStore`) rather than leaking provider-specific logic into callers.
- Verify changes locally with targeted checks only (the test binary or crate you touched, clippy/fmt on changed crates). Leave workspace-wide and cross-target matrix checks to CI.
- Keep `crates/offrigd` tiny and dependency-light: never pull `bollard`, `reqwest`, `notify`, or CLI subcommand dependencies into `offrigd` or `offrig-protocol` ([ADR-0001](docs/adr/0001-rust-workspace-for-cli-and-static-worker.md)).
- Respect the local trust boundary ([ADR-0005](docs/adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md)): checked-in `offrig.toml` files may never execute local secret resolver commands, escape the **Worktree** root via `sync.include`, or enable host Docker socket mounting without user-local opt-in.
- Never print, log, or bake secret values or git credentials into container configs, images, or **Snapshots**. Every limit that triggers must name itself and where to configure it.

## Agent skills

### Issue tracker

Contributors use GitHub Issues through `gh`; the Maintainer works them in Linear (team SPI, project `spiritledsoftware/offrig`). See `docs/agents/issue-tracker.md`.

### Code host

GitHub, via `origin`. See `docs/agents/code-host.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.
