#!/usr/bin/env bash
# Scan each image of scripts/build-images.sh with Trivy, and fail for a
# vulnerability of high or critical severity that has a fix.
#
# Usage: scripts/scan-images.sh [TARGET...]    (default: api worker dbsync dbupdater migrate)
#
# It uses the trivy on PATH: CI puts there the one scripts/install-tools.sh pins.
# Trivy downloads its vulnerability database, so the result is as of the run.
#
# @spec DEPLOY-CI-002
set -euo pipefail

prefix="${IMAGE_PREFIX:-whalewatch}"
version="${VERSION:-dev}"
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(api worker dbsync dbupdater migrate)

status=0
for target in "${targets[@]}"; do
  echo "== $prefix/$target:$version" >&2
  trivy image --config "" --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
    --no-progress "$prefix/$target:$version" || status=1
done
exit "$status"
