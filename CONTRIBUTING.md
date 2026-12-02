# Contributing to offrig

Thanks for helping. `offrig` is early, so bug reports are as valuable as code. By taking part you agree to
the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting bugs and asking for features

Open a [GitHub issue](https://github.com/spiritledsoftware/offrig/issues/new/choose) with the bug report or feature
request form. For a bug, include `offrig --version`, the **Provider**, and `offrig doctor --offline --json` output with
secrets removed. Report security problems privately instead, as [SECURITY.md](SECURITY.md) says.

The maintainers track work in Linear, which copies each new GitHub issue. Its identifiers, such as `SPI-123`, show
up in commit messages and pull requests; the GitHub issue stays where you hear back.

## Before you write code

For anything bigger than a small fix, open an issue first, or comment on one, so we can agree on the approach before
you spend time on it. Architecture and module seams live in [docs/architecture/overview.md](docs/architecture/overview.md),
design decisions are recorded in [docs/adr/](docs/adr/), and [GLOSSARY.md](GLOSSARY.md) defines the canonical vocabulary
used in code, CLI output, and docs.

## Setting up

You need:

- Rust 1.88 or later ([rustup](https://rustup.rs)) and [just](https://github.com/casey/just)
- macOS or Linux
- Optional: Docker/OrbStack (for `#[ignore]` local Docker E2E tests) and `cargo-zigbuild` + Linux musl targets (for cross-compiling static Linux `offrigd` **Worker** sidecars from macOS)

```sh
just build
just run doctor --offline
just test       # builds offrigd and runs the workspace test suite
just fmt
just lint
just workers    # cross-compiles static x86_64 & aarch64 Linux offrigd sidecars
```

Read [AGENTS.md](AGENTS.md) before making changes.

## Making a change

- Keep a pull request to one change, with tests for what it fixes or adds.
- Keep modules deep behind the existing seams (`Provider`, `DockerTransport`, `WorkerSession`, `SyncEngine`, `SecretResolver`, `SnapshotStore`) rather than leaking provider-specific logic into callers.
- Respect the crate dependency firewall ([ADR-0001](docs/adr/0001-rust-workspace-for-cli-and-static-worker.md)): never pull `bollard`, `reqwest`, `notify`, `clap`, or CLI dependencies into `crates/offrigd` or `crates/offrig-protocol`. CI enforces this automatically.
- Respect the local trust boundary ([ADR-0005](docs/adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md)) and never log or bake secrets into images or **Snapshots**.
- Run `just fmt-check`, `just lint`, and `just test` before you push. CI runs fmt, clippy, and tests on Ubuntu and macOS, enforces the `offrigd` dependency firewall, builds static musl `offrigd` binaries under the 5 MiB budget, and runs local Docker E2E tests. Agents run targeted checks instead; see [AGENTS.md](AGENTS.md).
- Update `README.md`, `GLOSSARY.md`, or `docs/` when changing user-facing behavior or vocabulary. Record hard-to-reverse decisions in `docs/adr/`.
- Title the pull request as a [Conventional Commit](https://www.conventionalcommits.org): `feat: ...` for user-visible additions, `fix: ...` for bug fixes, or `docs:`, `perf:`, `revert:`, `refactor:`, `test:`, `build:`, `ci:`, `chore:`, `style:`. A scope is optional (`fix(boat): ...`), and `!` after the type (`feat!: ...`) marks a breaking change. Pull requests are squashed on merge, so the PR title becomes the commit subject on `main`, and the `Conventional Commit title` check enforces this format.

AI-assisted contributions are welcome; `offrig` itself is built that way. You are responsible for what you submit:
read it, test it, and be ready to explain it.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please). Each merge to `main`
updates a release pull request that bumps the workspace version in `Cargo.toml` (and syncs `Cargo.lock`) and adds
user-facing changes to `CHANGELOG.md`: `feat`, `fix`, `perf`, `revert`, and `docs` titles each get a line; others stay
hidden. Until 1.0, `feat` and breaking changes bump the minor version and `fix` bumps the patch version.

Merging the release pull request tags the version and creates a draft GitHub release. The `Release` workflow then builds
static Linux `offrigd` sidecars (`x86_64` and `aarch64`), packages macOS and Linux archives with `bin/offrig` and
`libexec/offrigd-*`, smoke-tests `install.sh` (including `offrig doctor --offline --json`), attests build provenance,
uploads the archives + `SHA256SUMS` + `install.sh` and publishes the release, publishes `offrig-protocol`, `offrigd`, and
`offrig` to crates.io, and lands the updated Homebrew formula rendered by `scripts/homebrew-formula.sh` in
[spiritledsoftware/homebrew-tap](https://github.com/spiritledsoftware/homebrew-tap) via the `Homebrew` workflow.

- Change the Homebrew formula in `scripts/homebrew-formula.sh`, never directly in the tap.
- If a release step fails, fix it and dispatch `Release` with the tag (`gh workflow run release.yml -f tag=v0.2.0`): it picks up idempotently where the release stands.
- To update the tap alone, dispatch `Homebrew` with the tag (`gh workflow run homebrew.yml -f tag=v0.2.0`).
- To release a specific version instead of the one proposed, put `Release-As: 0.3.0` in the body of a commit on `main`.

## License

`offrig` is [MIT licensed](LICENSE). Contributions are accepted under the same license.
