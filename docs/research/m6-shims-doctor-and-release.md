# Research: M6 Shims (`sysinfo`), Sidecar Integrity (`sha2`), Linux Musl Builds, and Homebrew Tap

Primary-source findings verified on 2026-12-01 to ground `SPI-1476` ([`ADR-0015`](../adr/0015-load-aware-shim-spillover-and-libexec-sidecar-packaging.md)).

## 1. `sysinfo` Crate Version, MSRV, and Verified APIs

- **MSRV constraint:** `offrig` declares `rust-version = "1.88"` in root `Cargo.toml`. On crates.io, `sysinfo 0.39.0`–`0.40.5` require `rust-version = "1.95"`.
- **Compatible version:** **`sysinfo = "0.38"`** (`0.38.4` latest in the `0.38` series) declares **`rust-version = "1.88"`**, matching the workspace MSRV.
- **Minimal features:** `sysinfo = { version = "0.38", default-features = false, features = ["system"] }` — avoids pulling disk/network/component/user subsystems. Kept strictly inside `crates/offrig` (added to `.github/workflows/ci.yml`'s `dependency-firewall` regex so `offrigd` and `offrig-protocol` can never pull it).
- **Verified signatures (`docs.rs/sysinfo/0.38.4/sysinfo/struct.System.html`):**
  - `pub fn new_with_specifics(refreshes: RefreshKind) -> Self`
  - `pub fn refresh_memory_specifics(&mut self, refresh_kind: MemoryRefreshKind)`
  - `pub fn total_memory(&self) -> u64`
  - `pub fn available_memory(&self) -> u64`
  - `pub fn load_average() -> LoadAvg` (returns `LoadAvg { one, five, fifteen }` directly, not `Result`).
- **Decision impact:** Use `available_memory()` (not `free_memory()`, which ignores macOS inactive/purgeable pages and Linux page cache) and `std::thread::available_parallelism()` for logical CPU count (respecting cgroups and avoiding CPU refresh sleeps).

## 2. `sha2` Crate Version & MSRV

- **`sha2 = "0.11"`** (`0.11.3` latest on crates.io) declares **`rust-version = "1.88"`**, matching the workspace MSRV.
- Kept strictly inside `crates/offrig` (added to `.github/workflows/ci.yml`'s `dependency-firewall` regex) and preserves `[workspace.lints.rust] unsafe_code = "forbid"`.
- Format the 32-byte digest directly to lowercase 64-char hex without adding a separate `hex` crate.

## 3. Linux `musl` Release Builds for `crates/offrig` (`aws-lc-sys`)

- `crates/offrig` depends on `reqwest 0.13.5` (`features = ["rustls", "json", "stream"]`), which transitively pulls `aws-lc-rs 1.19.0` → **`aws-lc-sys 0.47.0`** (verified via `cargo tree -p offrig -i aws-lc-sys`), plus `zstd-sys`.
- Unlike `crates/offrigd` (which only needs `musl-tools`), compiling `crates/offrig` for `x86_64-unknown-linux-musl` (`ubuntu-24.04`) and `aarch64-unknown-linux-musl` (`ubuntu-24.04-arm`) compiles `aws-lc-sys` from C source and therefore requires **`build-essential`, `cmake`, `musl-tools`, and `musl-dev`** alongside `CC_<target>=musl-gcc`.
- Because `.github/workflows/release.yml` also runs its full 4-target build + tarball smoke test on pull requests touching release files, static musl linkage for `crates/offrig` is verified in CI before any tag is cut.

## 4. Spirit-Led Software Release & Homebrew Tap Conventions

Verified directly against `spiritledsoftware/homebrew-tap` (`Formula/neopane.rb`, `Formula/lspctl.rb`) and `spiritledsoftware/neopane` (`.github/workflows/release.yml`, `.github/workflows/homebrew.yml`, `scripts/homebrew-formula.sh`):

- **Runners & targets:** `macos-15` (`aarch64-apple-darwin`), `macos-15-intel` (`x86_64-apple-darwin`), `ubuntu-24.04` (`x86_64-unknown-linux-musl`), `ubuntu-24.04-arm` (`aarch64-unknown-linux-musl`), with `MACOSX_DEPLOYMENT_TARGET: "11.0"` on macOS.
- **GitHub Actions versions:** `actions/create-github-app-token@v3`, `actions/attest-build-provenance@v2` (or `actions/attest@v4`, its successor wrapper; both require `id-token: write` and `attestations: write`), `actions/upload-artifact@v7` / `actions/download-artifact@v8` (or `v4`).
- **Tap PR automation (`homebrew.yml`):** Mints a scoped GitHub App token for `spiritledsoftware/homebrew-tap` (`contents: write`, `pull-requests: write`) from `RELEASE_APP_CLIENT_ID` + `RELEASE_APP_PRIVATE_KEY`, checks version monotonicity against existing `Formula/offrig.rb`, renders via `scripts/homebrew-formula.sh` + `ruby -c`, pushes branch `offrig-<version>`, opens a PR if not already open, and squash-merges via `gh pr merge --squash --delete-branch`.
- **Formula style (`brew audit --strict`):**
  - `desc` <= 80 chars, no leading article or trailing period.
  - Omit explicit `version` when Homebrew infers it cleanly from `.../releases/download/v<ver>/offrig-v<ver>-<target>.tar.gz`.
  - Use `on_macos` / `on_linux` with nested `on_arm` / `on_intel` (or `if Hardware::CPU.arm? ... else ... end`), `bin.install "bin/offrig"`, and `libexec.install Dir["libexec/*"]`.
  - Keep `require "json"` and `JSON.parse(...)` inside `test do` (never evaluated at top-level formula load time).

## Sources

- `crates.io` API: `sysinfo` (`0.38.4`–`0.40.5`) and `sha2` (`0.11.0`–`0.11.3`) metadata & MSRV
- `docs.rs`: `sysinfo 0.38.4` `struct.System.html`
- `cargo tree -p offrig -i aws-lc-sys` (workspace `Cargo.lock`)
- GitHub repos: `spiritledsoftware/homebrew-tap`, `spiritledsoftware/neopane`, `spiritledsoftware/lspctl`
- Homebrew Formula Cookbook & `brew audit --strict` guidelines; GitHub `actions/attest` documentation
