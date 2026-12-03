# Research: `offrig update` (CLI Self-Update)

Primary-source findings verified on 2026-12-03 to ground `offrig update` design and dependency selection.

## 1. `flate2` (Gzip Decompression in `crates/offrig`)

- **Version, MSRV, License (crates.io `flate2 1.1.11`):**
  - Latest `1.x`: **`flate2 = "1.1.11"`**.
  - MSRV: **`rust-version = "1.67.0"`** (`<= 1.88` workspace MSRV).
  - License: **`MIT OR Apache-2.0`**.
- **Pure-Rust Cargo features (zero C toolchain / `zlib`):**
  - `flate2` `default` is `["rust_backend", "runtime_detection"]`.
  - Use **`flate2 = { version = "1.1", default-features = false, features = ["rust_backend"] }`** (or `["rust_backend", "runtime_detection"]` to enable `crc32fast?/std` runtime SIMD detection; or `["miniz_oxide"]` to pin `miniz_oxide` directly).
  - **`rust_backend` vs `miniz_oxide` vs `zlib-rs` (from `flate2 1.1.11` `Cargo.toml`):**
    - `rust_backend = ["miniz_oxide", "any_impl"]`: pure safe Rust, no C compiler. `flate2` `Cargo.toml` notes `rust_backend` may switch to `zlib-rs` in a future release.
    - `miniz_oxide = ["any_impl", "dep:miniz_oxide", "dep:crc32fast"]`: pins the `miniz_oxide` backend explicitly.
    - `zlib-rs = ["any_zlib", "dep:zlib-rs"]`: pure Rust (`zlib-rs 0.6.9`, MSRV `1.75`, license `Zlib`), no C compiler, but uses `unsafe` Rust for optimization.
  - **API:** `flate2::read::GzDecoder::new(reader)` (`docs.rs/flate2/1.1.11/flate2/read/struct.GzDecoder.html`), composed directly with existing `tar = "0.4"` in `crates/offrig`.
- **Transitive crates & static `linux-musl` compatibility:**
  - `miniz_oxide 0.9.1` (MSRV `None`, `MIT OR Zlib OR Apache-2.0`)
  - `crc32fast 1.5.6` (MSRV `1.63`, `MIT OR Apache-2.0`, normal dep `cfg-if ^1.0`)
  - `adler2 2.0.1` (MSRV `None`, `0BSD OR MIT OR Apache-2.0`)
  - `simd-adler32 0.3.10` (MSRV `None`, `MIT`)
  - None of `flate2` (with `rust_backend`/`miniz_oxide`), `miniz_oxide`, `crc32fast`, `adler2`, or `simd-adler32` declare `cc` or C `build.rs` dependencies—all are pure Rust and compile cleanly on `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
  - `[workspace.lints.rust] unsafe_code = "forbid"` applies only to workspace crates, not external dependencies.
  - Add `flate2` and `semver` to the `dependency-firewall` regex in `.github/workflows/ci.yml` so `offrigd` and `offrig-protocol` can never pull them.

## 2. `semver` (Version Comparison in `crates/offrig`)

- **Version, MSRV, License (crates.io `semver 1.0.28`):**
  - Latest `1.x`: **`semver = "1.0.28"`**.
  - MSRV: **`rust-version = "1.68"`** (`<= 1.88` workspace MSRV).
  - License: **`MIT OR Apache-2.0`**.
- **Feature flags (`semver 1.0.28` `Cargo.toml`):**
  - `default = ["std"]`, `std = []`, `serde = ["dep:serde"]`.
  - `default-features = false` works in `no_std` (omitting `std::error::Error` on `semver::Error`); in `crates/offrig` (`std` + `thiserror`), `semver = "1"` (with default `std`) is appropriate.
- **SemVer 2.0.0 prerelease precedence:**
  - `semver::Version` implements `Ord` per SemVer 2.0.0 §11: `major`, `minor`, `patch` compare numerically; an empty `pre` (stable release) has higher precedence than any non-empty `pre` (prerelease); non-empty `pre` identifiers compare dot-separated left-to-right (numeric < alphanumeric, numeric numerically, alphanumeric lexically); `build` metadata is ignored in ordering.
  - Result: `0.4.0 < 0.5.0-rc.1 < 0.5.0` holds directly under `Version::cmp`.

## 3. GitHub Releases HTTP Endpoints & Redirect Behavior

Live-verified against `spiritledsoftware/offrig` on 2026-12-03:

- **Latest release endpoint (`HEAD https://github.com/spiritledsoftware/offrig/releases/latest`):**
  - Returns **`HTTP/2 302`** (`server: github.com`, `content-length: 0`) with:
    `location: https://github.com/spiritledsoftware/offrig/releases/tag/v0.4.0`
  - **No stable release / prerelease-only behavior:** GitHub `/releases/latest` ignores prereleases and drafts. When no stable full release exists (live-verified on `HEAD https://github.com/spiritledsoftware/.github/releases/latest`), GitHub returns **`HTTP/2 302`** with `location: https://github.com/<owner>/<repo>/releases` (whereas the REST API `/repos/{owner}/{repo}/releases/latest` returns `404`).
  - **Decision impact:** Inspect `Location` without following redirects; require the path to start with `/<owner>/<repo>/releases/tag/`, and treat a redirect to `/releases` as "no stable release published".
- **Asset download redirect chain (`HEAD` on `v0.4.0` assets):**
  - Hop 1 (`github.com`): **`HTTP/2 302`** (`content-length: 0`) -> `location: https://release-assets.githubusercontent.com/github-production-release-asset/...` (pre-signed Azure Blob URL with `jwt=` and `sig=`).
  - Hop 2 (`release-assets.githubusercontent.com`, `server: Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0`): **`HTTP/2 200`**, `content-type: application/octet-stream`, `content-length: <bytes>`.
  - Verified identically for `.tar.gz`, `.tar.gz.sha256`, and `SHA256SUMS`.
- **Actual `v0.4.0` artifact sizes (`api.github.com/repos/spiritledsoftware/offrig/releases/tags/v0.4.0`):**

| Asset | Size (bytes) | Content-Type |
| :--- | ---: | :--- |
| `offrig-v0.4.0-aarch64-apple-darwin.tar.gz` | 8,145,244 | `application/x-gtar` |
| `offrig-v0.4.0-aarch64-apple-darwin.tar.gz.sha256` | 108 | `application/octet-stream` |
| `offrig-v0.4.0-x86_64-apple-darwin.tar.gz` | 8,224,214 | `application/x-gtar` |
| `offrig-v0.4.0-x86_64-apple-darwin.tar.gz.sha256` | 107 | `application/octet-stream` |
| `offrig-v0.4.0-aarch64-unknown-linux-musl.tar.gz` | 8,236,598 | `application/x-gtar` |
| `offrig-v0.4.0-aarch64-unknown-linux-musl.tar.gz.sha256` | 114 | `application/octet-stream` |
| `offrig-v0.4.0-x86_64-unknown-linux-musl.tar.gz` | 8,620,157 | `application/x-gtar` |
| `offrig-v0.4.0-x86_64-unknown-linux-musl.tar.gz.sha256` | 113 | `application/octet-stream` |
| `SHA256SUMS` | 442 | `application/octet-stream` |
| `install.sh` | 4,637 | `application/x-shellscript` |

- **Decision impact:** Compressed release tarballs are ~7.8–8.2 MiB today. Capping compressed downloads (e.g., 64 MiB) and extracted binaries (e.g., 128 MiB) gives >7× growth headroom while bounding memory and disk usage.

## 4. `reqwest 0.13` Redirect Policy & Streaming Bounds

Verified against `Cargo.lock` (`reqwest 0.13.5`) and `docs.rs/reqwest/0.13.5`:

- **Stopping on `/releases/latest`:** `reqwest::redirect::Policy::none() -> Self` disables all redirects so the `302` `Response` is returned directly without downloading HTML.
- **Scheme-downgrade & hop-limited asset downloads:** `reqwest::redirect::Policy::custom<T>(policy: T) -> Self where T: Fn(Attempt<'_>) -> Action + Send + Sync + 'static`.
  - **Important caveat:** `docs.rs` explicitly notes that `Policy::custom` does **not** enforce a maximum hop count automatically.
  - Inside the closure, check `attempt.previous().len()` (e.g., reject if `>= 5`), check `attempt.url().scheme() == "https"` (reject `https://` -> `http://` downgrades via `attempt.error(...)`), and otherwise call `attempt.follow()`.
- **Bounded streaming:** `crates/offrig` already enables `reqwest` `stream` feature. Use `Response::content_length() -> Option<u64>` for an upfront ceiling check and `Response::chunk(&mut self) -> Result<Option<Bytes>>` (or `Response::bytes_stream(self)`) to enforce a hard cumulative byte limit while hashing and writing to disk.

## 5. macOS Apple Silicon Code-Signing & Atomic Binary Replacement

- On Apple Silicon (`arm64`), XNU + AMFI mandate a valid code signature (at minimum ad-hoc) for every executable page loaded into memory and cache the validated **`csblob`** per filesystem **vnode/inode**.
- Overwriting a signed Mach-O binary **in-place** (`O_TRUNC` / `write` to the same inode) mutates file contents/offsets while the kernel still associates the vnode with the prior `csblob` state; subsequent execution triggers **`CS_KILL` (`SIGKILL`, exit 137)**.
- **Safe replacement invariant:**
  1. Stage the new binary into a sibling dotfile in the **same directory** (e.g., `.offrig.new.<pid>`), which guarantees a fresh inode/vnode and avoids cross-filesystem `EXDEV` on rename.
  2. Set executable permissions (`0o755`).
  3. Optionally smoke-run the staged dotfile (`--version`) before swapping—this succeeds on macOS because the dotfile has a fresh inode/vnode and clean `csblob`.
  4. Atomically replace the target via `std::fs::rename` (`rename(2)`), swapping the directory entry to the new inode.

## 6. Package-Manager Install-Origin Detection (macOS & Linux)

Resolve both `std::env::current_exe()` and `std::fs::canonicalize(&exe)` (package managers commonly expose symlinks in `$PATH` pointing into versioned stores):

- **Homebrew:** Canonical path inside Cellar:
  - `/opt/homebrew/Cellar/offrig/<ver>/bin/offrig` (Apple Silicon)
  - `/usr/local/Cellar/offrig/<ver>/bin/offrig` (Intel macOS)
  - `/home/linuxbrew/.linuxbrew/Cellar/offrig/<ver>/bin/offrig` (Linuxbrew)
  - `$HOMEBREW_CELLAR/offrig/<ver>/bin/offrig` (custom `HOMEBREW_CELLAR`)
  - Note: `current_exe()` before canonicalization may be the prefix symlink (e.g., `/opt/homebrew/bin/offrig`).
- **Cargo:** `$CARGO_HOME/bin/offrig` (default `~/.cargo/bin/offrig`).
- **Nix:** Canonical path under `/nix/store/<hash>-offrig-<ver>/bin/offrig` (even when invoked via `~/.nix-profile/bin/offrig` or `/run/current-system/sw/bin/offrig` symlinks); `/nix/store` is read-only.
- **mise / asdf / aqua:**
  - `mise`: `$MISE_DATA_DIR/installs/...` (default `~/.local/share/mise/installs/...`) or `$MISE_INSTALLS_DIR/...`; shims in `$MISE_DATA_DIR/shims` re-exec the real binary in `installs/`, so `current_exe()` sees the `installs/` path.
  - `asdf`: `$ASDF_DATA_DIR/installs/...` (default `~/.asdf/installs/...`), invoked via `$ASDF_DATA_DIR/shims`.
  - `aqua`: `$AQUA_ROOT_DIR/pkgs/...` (default `~/.local/share/aquaproj-aqua/pkgs/...`).

## Sources

- `crates.io` API: `flate2` (`1.1.11`), `miniz_oxide` (`0.9.1`), `crc32fast` (`1.5.6`), `adler2` (`2.0.1`), `simd-adler32` (`0.3.10`), `zlib-rs` (`0.6.9`), `semver` (`1.0.28`)
- `raw.githubusercontent.com`: `rust-lang/flate2-rs/main/Cargo.toml`, `dtolnay/semver/1.0.28/Cargo.toml`
- `docs.rs`: `flate2 1.1.11` (`read::GzDecoder`), `reqwest 0.13.5` (`redirect::Policy`, `redirect::Attempt`, `Response`), `semver 1.0.28` (`Version`)
- Live HTTP probes & GitHub REST API: `github.com/spiritledsoftware/offrig/releases/latest`, `github.com/spiritledsoftware/.github/releases/latest`, `api.github.com/repos/spiritledsoftware/offrig/releases/tags/v0.4.0`
- Apple code-signing / XNU `csblob` & `CS_KILL` behavior; Homebrew, Cargo, Nix, mise, asdf, and aqua installation layout documentation
