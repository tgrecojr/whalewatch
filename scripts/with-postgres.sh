#!/usr/bin/env bash
# Run a command with a PostgreSQL for the tests that need one.
#
# Usage: scripts/with-postgres.sh COMMAND [ARGUMENT...]
#
# If WHALEWATCH_TEST_DATABASE_URL is already set, as in CI, that server is used.
# Otherwise a throwaway container is started, reachable from this machine only and
# without a password, and removed when the command ends. Needs Docker.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: with-postgres.sh COMMAND [ARGUMENT...]" >&2; exit 2; }
if [ -n "${WHALEWATCH_TEST_DATABASE_URL:-}" ]; then
  exec "$@"
fi

# Keep in step with the service in .github/workflows/ci.yml.
image="postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"

container="$(docker run --detach --rm --publish 127.0.0.1::5432 \
  --env POSTGRES_HOST_AUTH_METHOD=trust --tmpfs /var/lib/postgresql "$image" \
  -c max_connections=300 -c fsync=off)"
trap 'docker rm --force --volumes "$container" >/dev/null' EXIT

# Asking over TCP skips the temporary server that runs while the image sets up.
ready=
for _ in $(seq 60); do
  if docker exec "$container" pg_isready --quiet --host 127.0.0.1; then
    ready=yes
    break
  fi
  sleep 0.5
done
[ -n "$ready" ] || { echo "PostgreSQL did not start:" >&2; docker logs "$container" >&2; exit 1; }

address="$(docker port "$container" 5432/tcp | head -n 1)"
WHALEWATCH_TEST_DATABASE_URL="postgres://postgres@${address}/postgres?sslmode=disable" "$@"
