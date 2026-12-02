# Where `just install` puts offrig, and which Cargo profile builds it.
# Override either with an environment variable or on the command line:
#   just prefix=/usr/local install
prefix := env("PREFIX", home_directory() / ".local")
profile := env("PROFILE", "release")

# List the recipes
default:
    @just --list

# Build workspace into target/debug
build *args:
    cargo build --workspace {{ args }}

# Run offrig from target/debug
run *args:
    cargo run -p offrig -- {{ args }}

# Build offrigd and run the workspace test suite
test *args:
    cargo build -p offrigd
    cargo test --workspace --no-fail-fast {{ args }}

# Build static Linux musl offrigd sidecars (requires cargo-zigbuild + musl targets)
workers:
    cargo zigbuild --release -p offrigd --target x86_64-unknown-linux-musl
    cargo zigbuild --release -p offrigd --target aarch64-unknown-linux-musl

# Format the Rust sources
fmt:
    cargo fmt --all

# Check the Rust sources are formatted
fmt-check:
    cargo fmt --all -- --check

# Lint the Rust workspace
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# Build optimized offrig and install into PREFIX/bin/offrig (~/.local by default).
# The binary is copied beside the old one and renamed over it so macOS code signing stays valid.
[doc("Build optimized and install as PREFIX/bin/offrig (~/.local by default)")]
install:
    cargo build --profile {{ profile }} -p offrig
    mkdir -p {{ quote(prefix / "bin") }}
    cp target/{{ profile }}/offrig {{ quote(prefix / "bin" / ".offrig.new") }}
    chmod 0755 {{ quote(prefix / "bin" / ".offrig.new") }}
    mv -f {{ quote(prefix / "bin" / ".offrig.new") }} {{ quote(prefix / "bin" / "offrig") }}
    @echo "installed {{ prefix }}/bin/offrig ({{ profile }})"
    @echo "note: build Linux offrigd sidecars with 'just workers' or install from a release archive for bundled libexec/ sidecars"

# Run the offrig.dev docs and landing page dev server
site-dev:
    npm --prefix site run dev

# Build the offrig.dev static site
site-build:
    npm --prefix site run build

# Run Astro and TypeScript checks on site/
site-check:
    npm --prefix site run check
    npm --prefix site run typecheck
