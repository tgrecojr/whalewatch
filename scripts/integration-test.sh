#!/usr/bin/env bash
# Run the tests that use the real Syft, Grype, and Trivy, which must be on PATH.
#
# Usage: scripts/integration-test.sh SNAPSHOT_DIR
#
# The worker's test of a whole scan also needs PostgreSQL and an S3 server, which
# scripts/with-postgres.sh and scripts/with-s3.sh start when none is configured.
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

# The updater's own fetcher downloads what is missing, so that the real tools are
# run as the updater runs them.
go run ./scripts/fetch-databases "$snapshot"

# Scanning reads the build times from the snapshot's manifest, which a node makes
# from the updater's; here it is made from the databases themselves.
go run ./scripts/snapshot-manifest "$snapshot"

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
SCAN_TEST_SNAPSHOT="$snapshot" scripts/with-postgres.sh scripts/with-s3.sh \
  go test -tags integration -count=1 -v ./internal/scanning/... ./cmd/worker/... | tee "$log"
if grep -q -- '--- SKIP' "$log"; then
  echo "integration tests were skipped:" >&2
  grep -A1 -- '--- SKIP' "$log" >&2
  exit 1
fi
