#!/usr/bin/env bash
# Usage: run-fixtures.sh <work-dir>   (needs <work-dir>/fixtures/*.tar and <work-dir>/db/)
set -u
W="$1"
export DOCKER_CONFIG="$W/docker-empty" TRIVY_CACHE_DIR="$W/db/trivy" GRYPE_DB_CACHE_DIR="$W/db/grype"
export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
export TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
for tar in "$W"/fixtures/*.tar; do
  o="$W/outfx/$(basename "$tar" .tar)"; mkdir -p "$o"
  syft scan "docker-archive:$tar" -q -o "syft-json=$o/syft.json" 2>"$o/syft.log"; echo "$?" >"$o/syft.rc"
  grype "sbom:$o/syft.json" -o json --file "$o/grype.json" 2>"$o/grype.log"; echo "$?" >"$o/grype.rc"
  trivy image --input "$tar" --scanners vuln --format json --list-all-pkgs --skip-db-update --skip-java-db-update \
    --offline-scan --cache-backend memory -o "$o/trivy.json" 2>"$o/trivy.log"; echo "$?" >"$o/trivy.rc"
done
