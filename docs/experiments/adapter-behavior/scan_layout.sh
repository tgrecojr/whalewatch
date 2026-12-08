#!/usr/bin/env bash
# Scan an OCI layout with all three tools in a controlled environment.
# Usage: scan_layout.sh WORK_DIR DB_DIR
# WORK_DIR holds layout/ (see oci_images.py). DB_DIR holds db caches grype/ and trivy/.
# Writes syft.json, grype.json and trivy.json to WORK_DIR. Deletes nothing.
set -euo pipefail
work=$(cd "$1" && pwd)
db=$(cd "$2" && pwd)
mkdir -p "$work/home" "$work/cwd" "$work/tmp"
echo '{}' >"$work/empty.yaml"
: >"$work/empty.ignore"
cd "$work/cwd"
clean=(env -i "PATH=$PATH" "HOME=$work/home" "TMPDIR=$work/tmp" "DOCKER_CONFIG=$work/home")

"${clean[@]}" SYFT_CHECK_FOR_APP_UPDATE=false SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH=-1 \
  syft scan "oci-dir:$work/layout" -c "$work/empty.yaml" -q -o "syft-json=$work/syft.json"

"${clean[@]}" "GRYPE_DB_CACHE_DIR=$db/grype" GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false \
  GRYPE_CHECK_FOR_APP_UPDATE=false \
  grype "sbom:$work/syft.json" -c "$work/empty.yaml" -q -o json >"$work/grype.json"

"${clean[@]}" "TRIVY_CACHE_DIR=$db/trivy" TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true \
  trivy image --input "$work/layout" --config "$work/empty.yaml" --ignorefile "$work/empty.ignore" \
  --scanners vuln --list-all-pkgs --skip-db-update --skip-java-db-update --offline-scan \
  --cache-backend memory --format json --quiet -o "$work/trivy.json"
