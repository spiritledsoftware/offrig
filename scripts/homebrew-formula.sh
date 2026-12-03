#!/bin/sh
# Renders Formula/offrig.rb for spiritledsoftware/homebrew-tap from a release's
# SHA256SUMS file. .github/workflows/homebrew.yml invokes this on every stable
# release and opens + squash-merges a PR in the tap.
#
#   scripts/homebrew-formula.sh VERSION SUMS
set -eu

if [ $# -ne 2 ]; then
  echo "usage: $0 VERSION SUMS" >&2
  exit 2
fi

version=$1
sums=$2

case $version in
v*)
  echo "$0: VERSION must be bare (e.g. 0.1.0), not $version" >&2
  exit 2
  ;;
esac

base="https://github.com/spiritledsoftware/offrig/releases/download/v$version"

sum() {
  file="offrig-v$version-$1.tar.gz"
  s=$(awk -v f="$file" '$2 == f || $2 == ("*" f) || $2 == ("./" f) { print $1 }' "$sums" | head -n1)
  case $s in
  *[!0-9a-fA-F]* | "")
    echo "$0: no sha256 for $file in $sums" >&2
    exit 1
    ;;
  esac
  if [ ${#s} -ne 64 ]; then
    echo "$0: invalid sha256 length for $file in $sums: $s" >&2
    exit 1
  fi
  printf '%s\n' "$s" | tr 'A-F' 'a-f'
}

mac_arm=$(sum aarch64-apple-darwin)
mac_intel=$(sum x86_64-apple-darwin)
linux_arm=$(sum aarch64-unknown-linux-musl)
linux_intel=$(sum x86_64-unknown-linux-musl)

cat <<EOF
class Offrig < Formula
  desc "Offload local commands onto snapshotted remote containers and VMs"
  homepage "https://github.com/spiritledsoftware/offrig"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "$base/offrig-v$version-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    else
      url "$base/offrig-v$version-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "$base/offrig-v$version-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    else
      url "$base/offrig-v$version-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "bin/offrig"
    libexec.install Dir["libexec/*"]
  end
EOF

cat <<'EOF'

  def caveats
    <<~EOS
      Run `offrig doctor` to verify Docker/SSH Rigs and bundled Linux offrigd sidecars.
      To install the bundled coding-agent skill, run:
        offrig skill install
      To enable opt-in load-aware command Shims, run:
        offrig shim install pnpm cargo
        eval "$(offrig shim env)"
      Anonymous usage and crash telemetry can be inspected with `offrig telemetry preview`
      or disabled anytime via `offrig telemetry disable` or `DO_NOT_TRACK=1`.
    EOS
  end

  test do
    require "json"
    assert_match "offrig #{version}", shell_output("#{bin}/offrig --version")
    report = JSON.parse(shell_output("#{bin}/offrig doctor --offline --json"))
    assert_equal 1, report["schema_version"]
    assert_equal true, report["ok"]
    assert_equal 0, report["fail"]
    skill = JSON.parse(shell_output("#{bin}/offrig skill show --json"))
    assert_equal 1, skill["schema_version"]
    assert_equal "offrig", skill["name"]
  end
end
EOF
