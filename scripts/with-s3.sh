#!/usr/bin/env bash
# Run a command with an S3-compatible server for the tests that need one.
#
# Usage: scripts/with-s3.sh COMMAND [ARGUMENT...]
#
# If WHALEWATCH_TEST_S3_ENDPOINT is already set, as in CI, that server is used and
# the credentials in AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY with it. Otherwise
# a throwaway RustFS container is started, reachable from this machine only, with
# credentials made for this run, and removed when the command ends. Needs Docker.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: with-s3.sh COMMAND [ARGUMENT...]" >&2; exit 2; }
if [ -n "${WHALEWATCH_TEST_S3_ENDPOINT:-}" ]; then
  exec "$@"
fi

# Keep in step with the service in .github/workflows/ci.yml.
image="rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c"

access_key="$(openssl rand -hex 8)"
secret_key="$(openssl rand -hex 16)"
container="$(docker run --detach --rm --publish 127.0.0.1::9000 \
  --env RUSTFS_ACCESS_KEY="$access_key" --env RUSTFS_SECRET_KEY="$secret_key" \
  --tmpfs /data:uid=10001,mode=1777 "$image")"
trap 'docker rm --force --volumes "$container" >/dev/null' EXIT

address="$(docker port "$container" 9000/tcp | head -n 1)"
ready=
for _ in $(seq 60); do
  if [ "$(curl --silent --output /dev/null --write-out '%{http_code}' "http://${address}/health" || true)" = 200 ]; then
    ready=yes
    break
  fi
  sleep 0.5
done
[ -n "$ready" ] || { echo "RustFS did not start:" >&2; docker logs "$container" >&2; exit 1; }

WHALEWATCH_TEST_S3_ENDPOINT="http://${address}" \
  AWS_ACCESS_KEY_ID="$access_key" AWS_SECRET_ACCESS_KEY="$secret_key" AWS_REGION=us-east-1 "$@"
