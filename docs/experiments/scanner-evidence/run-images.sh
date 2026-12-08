#!/usr/bin/env bash
# Usage: run-images.sh <work-dir>   (work-dir holds db/ and receives out/)
set -u
W="$1"
mkdir -p "$W/out" "$W/docker-empty"
export DOCKER_CONFIG="$W/docker-empty" TRIVY_CACHE_DIR="$W/db/trivy" GRYPE_DB_CACHE_DIR="$W/db/grype"
export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
export TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
while read -r name ref; do
  [ -z "$name" ] && continue
  o="$W/out/$name"; mkdir -p "$o"
  syft scan "registry:$ref" --platform linux/amd64 -q -o "syft-json=$o/syft.json" 2>"$o/syft.log"; echo "$?" >"$o/syft.rc"
  digest=$(jq -r '.source.metadata.manifestDigest // empty' "$o/syft.json" 2>/dev/null)
  echo "$ref $digest" >"$o/image.txt"
  grype "sbom:$o/syft.json" -o json --file "$o/grype.json" 2>"$o/grype.log"; echo "$?" >"$o/grype.rc"
  trivy image --image-src remote --platform linux/amd64 --scanners vuln --format json --list-all-pkgs \
    --skip-db-update --skip-java-db-update --offline-scan --cache-backend memory -o "$o/trivy.json" "$ref" 2>"$o/trivy.log"; echo "$?" >"$o/trivy.rc"
  echo "$name done: syft=$(cat "$o/syft.rc") grype=$(cat "$o/grype.rc") trivy=$(cat "$o/trivy.rc")"
done
