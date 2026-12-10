#!/usr/bin/env bash
# Build the image of each program for this machine's platform.
#
# Usage: scripts/build-images.sh [TARGET...]    (default: api worker dbsync dbupdater migrate)
#
# The worker's tool digests depend on the platform, so the script reads them from
# the tools the build installs and gives them back as build arguments, where the
# Dockerfile checks each binary against its digest. SYFT_SHA256, GRYPE_SHA256, and
# TRIVY_SHA256 in the environment are used instead, to check against digests that
# came from somewhere else.
#
# Images are named ${IMAGE_PREFIX:-whalewatch}/TARGET:${VERSION:-dev}.
set -euo pipefail
cd "$(dirname "$0")/.."

prefix="${IMAGE_PREFIX:-whalewatch}"
version="${VERSION:-dev}"
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(api worker dbsync dbupdater migrate)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
docker build --target tool-digests --output "type=local,dest=$work" . >&2

args=()
for tool in syft grype trivy; do
  upper="$(echo "$tool" | tr '[:lower:]' '[:upper:]')"
  override="${upper}_SHA256"
  digest="${!override:-$(cat "$work/$tool")}"
  args+=(--build-arg "${upper}_SHA256=$digest")
done

for target in "${targets[@]}"; do
  docker build --target "$target" --build-arg "VERSION=$version" "${args[@]}" -t "$prefix/$target:$version" .
done
