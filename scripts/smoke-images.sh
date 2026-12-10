#!/usr/bin/env bash
# Start each image of scripts/build-images.sh as an operator who has set nothing
# would, and check what the deployment design says it does.
#
# Usage: scripts/smoke-images.sh
#
# - each program exits 1 after logging service.refused that names settings;
# - the long-running programs' --check, with nothing running, exits 1;
# - each tool in the worker's and the updater's images runs, which shows that it
#   needs nothing a distroless static image lacks.
#
# @spec DEPLOY-TEST-004
set -euo pipefail

prefix="${IMAGE_PREFIX:-whalewatch}"
version="${VERSION:-dev}"
status=0
fail() { echo "FAIL: $*" >&2; status=1; }

for program in api worker dbsync dbupdater migrate; do
  image="$prefix/$program:$version"
  out="$(docker run --rm "$image" 2>&1)" && code=0 || code=$?
  [ "$code" -eq 1 ] || fail "$program exited $code with nothing set, want 1"
  case "$out" in
  *'"event":"service.refused"'*'"settings":"WHALEWATCH_'*) ;;
  *) fail "$program did not log service.refused naming settings: $out" ;;
  esac
done

for program in api worker dbsync; do
  docker run --rm "$prefix/$program:$version" --check >/dev/null 2>&1 && code=0 || code=$?
  [ "$code" -eq 1 ] || fail "$program --check with nothing running exited $code, want 1"
done

run_tool() { # program tool args...
  local program="$1" tool="$2"
  shift 2
  docker run --rm --entrypoint "/usr/local/bin/$tool" "$prefix/$program:$version" "$@" >/dev/null 2>&1 ||
    fail "$tool does not run in the $program image"
}
for program in worker dbupdater; do
  run_tool "$program" grype version
  # Trivy reads a trivy.yaml from the working directory unless told not to.
  run_tool "$program" trivy --version --config ""
done
run_tool worker syft version

exit "$status"
