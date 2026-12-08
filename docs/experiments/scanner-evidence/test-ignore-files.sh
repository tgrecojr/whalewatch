#!/usr/bin/env bash
# Can an ignore file hide findings from a scan, and do pinned settings prevent it?
#
# Usage: test-ignore-files.sh [WORK_DIR]
#
# Everything is created inside WORK_DIR (default: a new temporary directory). The
# ignore files written there affect only the scans this script runs; your own
# Trivy and Grype settings and database caches are not modified.
# Downloads several GB of databases unless WORK_DIR already holds them.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="${1:-$(mktemp -d)}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"

# Settings inherited from your shell would change what is being measured.
for v in $(env | awk -F= '/^(TRIVY|GRYPE|SYFT)_/ {print $1}'); do unset "$v"; done
export TRIVY_CACHE_DIR="$work/db/trivy" GRYPE_DB_CACHE_DIR="$work/db/grype"
export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
export TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true

echo "Work directory: $work"
echo "Preparing databases and test image..."
GRYPE_DB_AUTO_UPDATE=true grype db update >/dev/null
trivy image --download-db-only --quiet
python3 "$here/make-fixtures.py" "$work/fixtures"
image="$work/fixtures/deb12.tar"
syft scan "docker-archive:$image" -q -o "syft-json=$work/sbom.json"

# Separate HOME so that settings in your real home directory are not picked up.
mkdir -p "$work/home" "$work/clean" "$work/planted"
export HOME="$work/home"

scan_grype() { # dir, extra args...
  local dir="$1"; shift
  (cd "$dir" && grype "sbom:$work/sbom.json" -q -o json "$@" | jq -r '.matches[].vulnerability.id' | sort)
}
scan_trivy() { # dir, extra args...
  local dir="$1"; shift
  (cd "$dir" && trivy image --input "$image" --scanners vuln --format json --quiet --skip-db-update \
      --offline-scan --cache-backend memory "$@" | jq -r '.Results[]?.Vulnerabilities[]?.VulnerabilityID' | sort)
}

scan_grype "$work/clean" >"$work/grype-baseline.txt"
scan_trivy "$work/clean" >"$work/trivy-baseline.txt"
if [ ! -s "$work/grype-baseline.txt" ] || [ ! -s "$work/trivy-baseline.txt" ]; then
  echo "A baseline scan found nothing, so the test cannot tell anything. Stopping." >&2
  exit 1
fi

# One ID that each tool reports, listed in that tool's ignore file.
grype_id="$(head -n 1 "$work/grype-baseline.txt")"
trivy_id="$(head -n 1 "$work/trivy-baseline.txt")"
printf 'ignore:\n  - vulnerability: %s\n' "$grype_id" >"$work/planted/.grype.yaml"
printf '%s\n' "$trivy_id" >"$work/planted/.trivyignore"

# Pinned settings: an explicit empty configuration and ignore file.
printf '{}\n' >"$work/empty.yaml"
: >"$work/empty.ignore"

scan_grype "$work/planted" >"$work/grype-planted.txt"
scan_trivy "$work/planted" >"$work/trivy-planted.txt"
scan_grype "$work/planted" -c "$work/empty.yaml" >"$work/grype-pinned.txt"
scan_trivy "$work/planted" --config "$work/empty.yaml" --ignorefile "$work/empty.ignore" >"$work/trivy-pinned.txt"

report() { # tool, id
  local tool="$1" id="$2" mode base now
  base="$(wc -l <"$work/$tool-baseline.txt" | tr -d ' ')"
  echo
  echo "$tool (ignored ID: $id), baseline matches: $base"
  for mode in planted pinned; do
    now="$(wc -l <"$work/$tool-$mode.txt" | tr -d ' ')"
    if cmp -s "$work/$tool-baseline.txt" "$work/$tool-$mode.txt"; then
      echo "  $mode: $now matches, same as baseline (nothing hidden)"
    else
      echo "  $mode: $now matches, DIFFERS from baseline (ignored ID present: $(grep -cx "$id" "$work/$tool-$mode.txt" || true))"
    fi
  done
}
report grype "$grype_id"
report trivy "$trivy_id"

echo
echo "Reading the result:"
echo "  planted DIFFERS  -> the tool picks up ignore files from its working directory"
echo "  pinned same      -> the pinned settings are enough for the adapter"
echo "  pinned DIFFERS   -> the adapter needs another safeguard"
