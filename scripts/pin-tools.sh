#!/usr/bin/env bash
# Write the checksums of the scanning tools' pinned versions into
# scripts/install-tools.sh, from the checksum files each release publishes.
#
# Usage: scripts/pin-tools.sh
#
# Run it after changing a version in install-tools.sh, as Renovate does. It reads
# the versions there, downloads each release's checksum file over HTTPS, and
# replaces the four checksums per tool that install-tools.sh holds. The result is
# reviewed as any change is: the checksums are those the release itself publishes.
set -euo pipefail

cd "$(dirname "$0")/.."
file=scripts/install-tools.sh
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version() { sed -n "s/^$1=\([0-9][0-9.]*\)\$/\1/p" "$file"; }

# fetch NAME VERSION URL ARCHIVE-FOR-AMD64 ARCHIVE-FOR-ARM64 -> sets <name>_amd64, <name>_arm64
pin() { # name url amd64-archive arm64-archive
  local name=$1 url=$2 amd=$3 arm=$4 sums
  sums="$work/$name.txt"
  curl -fsSL --retry 3 -o "$sums" "$url"
  local a b
  a="$(awk -v f="$amd" '$2 == f {print $1}' "$sums")"
  b="$(awk -v f="$arm" '$2 == f {print $1}' "$sums")"
  [[ "$a" =~ ^[0-9a-f]{64}$ && "$b" =~ ^[0-9a-f]{64}$ ]] || { echo "$name: no checksum for $amd or $arm in $url" >&2; exit 1; }
  # The first ${name}_sum line is Linux x86_64's, and the second Linux aarch64's.
  python3 - "$file" "${name}_sum" "$a" "$b" <<'PY'
import re, sys
path, key, amd, arm = sys.argv[1:]
text = open(path).read()
values = iter([amd, arm])
text, n = re.subn(r"(?m)^(\s*%s=)[0-9a-f]{64}$" % re.escape(key), lambda m: m.group(1) + next(values), text)
if n != 2:
    sys.exit("%s: expected 2 checksums in %s, found %d" % (key, path, n))
open(path, "w").write(text)
PY
}

syft="$(version syft)" grype="$(version grype)" trivy="$(version trivy)"
[ -n "$syft" ] && [ -n "$grype" ] && [ -n "$trivy" ] || { echo "cannot read the versions in $file" >&2; exit 1; }

pin syft "https://github.com/anchore/syft/releases/download/v$syft/syft_${syft}_checksums.txt" \
  "syft_${syft}_linux_amd64.tar.gz" "syft_${syft}_linux_arm64.tar.gz"
pin grype "https://github.com/anchore/grype/releases/download/v$grype/grype_${grype}_checksums.txt" \
  "grype_${grype}_linux_amd64.tar.gz" "grype_${grype}_linux_arm64.tar.gz"
pin trivy "https://github.com/aquasecurity/trivy/releases/download/v$trivy/trivy_${trivy}_checksums.txt" \
  "trivy_${trivy}_Linux-64bit.tar.gz" "trivy_${trivy}_Linux-ARM64.tar.gz"
