#!/usr/bin/env bash
# The checks CI runs. Run before every push. Needs Docker, for the tests that use
# PostgreSQL and S3.
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "gofmt needed:" >&2
  echo "$unformatted" >&2
  exit 1
fi
go vet ./...
golangci-lint run ./...
# RustFS stands in for S3. @spec STORE-TEST-006
scripts/with-postgres.sh scripts/with-s3.sh go test -race ./...
go build ./...
