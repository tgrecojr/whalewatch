#!/usr/bin/env bash
# Many scanners sharing one read-only database copy.
# Usage: concurrency.sh DB_DIR IMAGE_TAR SYFT_JSON WORK_DIR [N]
set -u
DB="$1"; TAR="$2"; SBOM="$3"; W="$4"; N="${5:-32}"
rm -rf "$W/run"; mkdir -p "$W/run"
[ -d "$W/ro" ] || { cp -Rc "$DB" "$W/ro" 2>/dev/null || cp -R "$DB" "$W/ro"; }
chmod -R a-w "$W/ro"
snapshot() { find "$W/ro" -type f -exec stat -f '%N %z %m' {} + | sort; }
snapshot > "$W/run/before"
export GRYPE_DB_CACHE_DIR="$W/ro/grype" GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
trivy_one() { trivy image --input "$TAR" --scanners vuln --format json --skip-db-update --skip-java-db-update \
  --offline-scan --cache-backend memory --cache-dir "$W/ro/trivy" --disable-telemetry --skip-version-check -o "$1.json" 2>"$1.log"; echo $? >"$1.rc"; }
grype_one() { grype "sbom:$SBOM" -o json --file "$1.json" 2>"$1.log"; echo $? >"$1.rc"; }
for tool in trivy grype; do
  /usr/bin/time -l bash -c "$(declare -f ${tool}_one); TAR='$TAR' SBOM='$SBOM' W='$W' ${tool}_one '$W/run/$tool-single'" 2>"$W/run/$tool-single.time"
  start=$(date +%s)
  for i in $(seq "$N"); do ${tool}_one "$W/run/$tool-$i" & done; wait
  echo "$tool: $N concurrent took $(( $(date +%s) - start ))s; exit codes: $(cat "$W/run/$tool"-[0-9]*.rc | sort | uniq -c | tr '\n' ' ')"
  awk '/real/{print "  single run seconds:", $1} /maximum resident/{printf "  single run peak memory: %.0f MB\n", $1/1048576}' "$W/run/$tool-single.time"
done
snapshot > "$W/run/after"
cmp -s "$W/run/before" "$W/run/after" && echo "database files unchanged" || { echo "database files CHANGED"; diff "$W/run/before" "$W/run/after" | head; }
python3 -I - "$W/run" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
def key(tool, p):
    r = json.loads(p.read_text())
    if tool == "trivy":
        return sorted((v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"]) for x in r.get("Results") or [] for v in x.get("Vulnerabilities") or [])
    return sorted((m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"]) for m in r["matches"])
for tool in ("trivy", "grype"):
    base = key(tool, d / f"{tool}-single.json")
    runs = sorted(d.glob(f"{tool}-[0-9]*.json"))
    same = sum(key(tool, p) == base for p in runs)
    print(f"{tool}: {same}/{len(runs)} concurrent runs gave the same {len(base)} matches as a single run")
PY
grep -h -i -E 'read-only|permission denied|lock|timeout|FATAL|ERROR' "$W"/run/*.log | cut -c1-200 | sed -E 's/^[0-9TZ:.+-]+[[:space:]]*//' | sort | uniq -c | head -8
chmod -R u+w "$W/ro"
