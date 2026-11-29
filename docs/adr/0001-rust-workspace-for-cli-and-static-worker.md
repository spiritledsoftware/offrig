---
status: accepted
---

# Rust workspace for CLI, local daemon, and static Linux worker

We are building `offrig` (the local CLI and **Local daemon**), `offrigd` (the static `linux-musl` **Worker** binary), and `offrig-protocol` (shared wire types and framing) inside a single three-crate Rust Cargo workspace.

## Considered Options

- **Rust workspace (chosen):** Matches Spirit-Led Software's other native CLIs (`crosspack`, `lspctl`, `neopane`) and Homebrew tap release pipeline; delivers sub-5 ms cold CLI startup (critical when coding agents invoke `offrig` constantly), minimal resident memory for both the **Local daemon** and in-**Sandbox** **Worker**, zero-dependency static `x86_64`/`aarch64` `linux-musl` binaries, and algebraic-type protocol state machines. Splitting into three crates keeps `offrigd` small (<5 MB stripped) by isolating heavyweight client dependencies (`bollard`, `reqwest`, `notify`, CLI subcommands) inside `crates/offrig`.
- **Go module:** Offers faster macOS-to-Linux cross-compiles and first-party Go libraries for `containerd`, Docker, OCI registries, and `tsnet`, but introduces a separate toolchain and release setup from the org's other CLIs and carries higher daemon RSS (~15–20 MB per running **Worker**).
- **TypeScript (Effect) CLI + native worker:** Familiar from `t3flare`/`cloudpid`, but forces cross-language protocol maintenance and slower CLI startup unless compiled to a heavy standalone runtime.

## Consequences

- Cross-compiling `offrigd` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` requires `cargo-zigbuild` (or Linux CI builders) rather than pure `GOOS`/`GOARCH` flags.
- Provider adapters that speak simple REST APIs (such as Daytona) use direct `reqwest` HTTP clients rather than vendor SDKs, keeping dependencies small and uniform.
