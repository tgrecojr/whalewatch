#!/usr/bin/env bash
# Many concurrent scans on Linux sharing one read-only database volume, with no network.
# Usage: concurrency_linux.sh NEW_WORK_DIR DB_DIR IMAGE_REF [RUNS]
# Creates the Docker volume whalewatch-experiment-db and leaves it in place.
set -euo pipefail
mkdir -p "$1"
work=$(cd "$1" && pwd)
db=$(cd "$2" && pwd)
ref=$3
runs=${4:-32}
volume=whalewatch-experiment-db
grype_image=anchore/grype:v0.122.1
trivy_image=aquasec/trivy:0.77.0

docker pull -q "$grype_image" >/dev/null
docker pull -q "$trivy_image" >/dev/null
docker pull -q "$ref" >/dev/null
docker save -o "$work/image.tar" "$ref"

docker volume create "$volume" >/dev/null
docker run --rm -v "$volume:/data" -v "$db:/src:ro" -v "$work:/in:ro" alpine \
  sh -c 'mkdir -p /data/in && cp -R /src/grype /src/trivy /data/ && cp /in/image.tar /data/in/'

common=(--network none --read-only --tmpfs /tmp:size=4g -v "$volume:/data:ro")
grype_run=(docker run --rm "${common[@]}" -e GRYPE_DB_CACHE_DIR=/data/grype -e GRYPE_DB_AUTO_UPDATE=false
  -e GRYPE_DB_VALIDATE_AGE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false
  "$grype_image" docker-archive:/data/in/image.tar -q -o json)
trivy_run=(docker run --rm "${common[@]}" -e TRIVY_CACHE_DIR=/data/trivy -e TRIVY_DISABLE_TELEMETRY=true
  -e TRIVY_SKIP_VERSION_CHECK=true
  "$trivy_image" image --input /data/in/image.tar --scanners vuln --skip-db-update --skip-java-db-update
  --offline-scan --cache-backend memory --quiet --format json)

sums() {
  docker run --rm -v "$volume:/data:ro" alpine sh -c 'cd /data && find grype trivy -type f -exec sha256sum {} + | sort -k2'
}
sums >"$work/before.sums"

for tool in grype trivy; do
  if [ "$tool" = grype ]; then cmd=("${grype_run[@]}"); else cmd=("${trivy_run[@]}"); fi
  start=$(date +%s)
  "${cmd[@]}" >"$work/$tool-single.json" 2>"$work/$tool-single.log"
  echo "$tool single run: $(($(date +%s) - start))s"
  start=$(date +%s)
  pids=()
  for i in $(seq "$runs"); do
    "${cmd[@]}" >"$work/$tool-$i.json" 2>"$work/$tool-$i.log" &
    pids+=($!)
  done
  failed=0
  for pid in "${pids[@]}"; do wait "$pid" || failed=$((failed + 1)); done
  echo "$tool $runs concurrent runs: $(($(date +%s) - start))s, $failed exited non-zero"
done

sums >"$work/after.sums"
cmp -s "$work/before.sums" "$work/after.sums" && echo "database files unchanged" || echo "DATABASE FILES CHANGED"

python3 -I - "$work" "$runs" <<'PY'
import json, pathlib, sys

work, runs = pathlib.Path(sys.argv[1]), int(sys.argv[2])


def matches(path, tool):
    try:
        d = json.loads(path.read_text())
    except ValueError:
        return None
    if tool == "grype":
        return sorted((m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"]) for m in d["matches"])
    return sorted((v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"])
                  for r in d.get("Results", []) for v in r.get("Vulnerabilities") or [])


for tool in ("grype", "trivy"):
    single = matches(work / f"{tool}-single.json", tool)
    same = sum(matches(work / f"{tool}-{i}.json", tool) == single for i in range(1, runs + 1))
    print(f"{tool}: single run {len(single or [])} matches; {same} of {runs} concurrent runs identical")
PY
echo "Volume left in place: $volume (remove with: docker volume rm $volume)"
