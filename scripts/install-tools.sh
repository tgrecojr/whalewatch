#!/usr/bin/env bash
# Install the pinned scanning tools for Linux into a directory, checking each
# download against its published SHA-256.
#
# Usage: scripts/install-tools.sh DIR
#
# Upgrading a tool means changing its version here, running scripts/pin-tools.sh
# to write its checksums, and changing its image in scripts/benchmark/Dockerfile,
# then running scripts/integration-test.sh. Renovate proposes the version; the
# checksums are written by pin-tools.sh, which the version's pull request needs.
set -euo pipefail

dir="${1:?usage: install-tools.sh DIR}"
mkdir -p "$dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# renovate: datasource=github-releases depName=anchore/syft
syft=1.57.2
# renovate: datasource=github-releases depName=anchore/grype
grype=0.122.1
# renovate: datasource=github-releases depName=aquasecurity/trivy
trivy=0.77.0

case "$(uname -sm)" in
"Linux x86_64")
  anchore=linux_amd64 aqua=Linux-64bit
  syft_sum=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
  grype_sum=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
  trivy_sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
  ;;
"Linux aarch64")
  anchore=linux_arm64 aqua=Linux-ARM64
  syft_sum=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
  grype_sum=819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da
  trivy_sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
  ;;
*)
  echo "no pinned tools for $(uname -sm)" >&2
  exit 1
  ;;
esac

install_tool() { # name url sha256
  curl -fsSL --retry 3 -o "$work/$1.tar.gz" "$2"
  echo "$3  $work/$1.tar.gz" | sha256sum -c --quiet
  tar -xzf "$work/$1.tar.gz" -C "$dir" "$1"
}

install_tool syft "https://github.com/anchore/syft/releases/download/v$syft/syft_${syft}_$anchore.tar.gz" "$syft_sum"
install_tool grype "https://github.com/anchore/grype/releases/download/v$grype/grype_${grype}_$anchore.tar.gz" "$grype_sum"
install_tool trivy "https://github.com/aquasecurity/trivy/releases/download/v$trivy/trivy_${trivy}_$aqua.tar.gz" "$trivy_sum"
