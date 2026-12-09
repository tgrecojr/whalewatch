#!/usr/bin/env bash
# Run the tests that use the real Syft, Grype, and Trivy, which must be on PATH.
#
# Usage: scripts/integration-test.sh SNAPSHOT_DIR
#
# SNAPSHOT_DIR holds the vulnerability databases. Any that are missing are
# downloaded into it, about 7 GB in all; ones already there are used as they are,
# and its manifest.json is written again from them.
# A skipped test fails the run, so that a missing tool or database cannot pass
# unnoticed.
set -euo pipefail

snapshot="${1:?usage: integration-test.sh SNAPSHOT_DIR}"
mkdir -p "$snapshot"
snapshot="$(cd "$snapshot" && pwd)"
cd "$(dirname "$0")/.."

if [ ! -f "$snapshot/grype/6/vulnerability.db" ]; then
  GRYPE_DB_CACHE_DIR="$snapshot/grype" GRYPE_CHECK_FOR_APP_UPDATE=false grype db update
fi
if [ ! -f "$snapshot/trivy/db/trivy.db" ]; then
  trivy image --cache-dir "$snapshot/trivy" --download-db-only --no-progress
fi
if [ ! -f "$snapshot/trivy/java-db/trivy-java.db" ]; then
  trivy image --cache-dir "$snapshot/trivy" --download-java-db-only --no-progress
fi

# Scanning reads the build times from the snapshot's manifest, which a node makes
# from the updater's; here it is made from the databases themselves.
go run ./scripts/snapshot-manifest "$snapshot"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
SCAN_TEST_SNAPSHOT="$snapshot" go test -tags integration -count=1 -v ./internal/scanning/... | tee "$log"
if grep -q -- '--- SKIP' "$log"; then
  echo "integration tests were skipped:" >&2
  grep -A1 -- '--- SKIP' "$log" >&2
  exit 1
fi
