#!/usr/bin/env bash
# What do Syft and Trivy call each distribution? Pulls public images anonymously.
# Usage: distro_names.sh NEW_WORK_DIR DB_DIR        Deletes nothing.
set -uo pipefail
mkdir -p "$1/home" "$1/cwd" "$1/tmp"
work=$(cd "$1" && pwd)
db=$(cd "$2" && pwd)
echo '{}' >"$work/empty.yaml"
: >"$work/empty.ignore"
cd "$work/cwd" || exit 1
clean=(env -i "PATH=$PATH" "HOME=$work/home" "TMPDIR=$work/tmp" "DOCKER_CONFIG=$work/home")

images=(
  registry.access.redhat.com/ubi9-minimal:latest
  rockylinux/rockylinux:9-minimal
  almalinux:9-minimal
  oraclelinux:9-slim
  amazonlinux:2023
  fedora:latest
  photon:5.0
  mcr.microsoft.com/azurelinux/base/core:3.0
  mcr.microsoft.com/cbl-mariner/base/core:2.0
  registry.suse.com/bci/bci-base:15.6
  cgr.dev/chainguard/static:latest
  sl:7
)
printf '%-48s %-36s %s\n' image "syft ID VERSION_ID (types)" "trivy Family Name"
for image in "${images[@]}"; do
  n=$(echo "$image" | tr '/:' '__')
  "${clean[@]}" SYFT_CHECK_FOR_APP_UPDATE=false \
    syft scan "registry:$image" --platform linux/amd64 -c "$work/empty.yaml" -q -o "syft-json=$work/$n.syft.json" \
    >"$work/$n.syft.log" 2>&1
  "${clean[@]}" "TRIVY_CACHE_DIR=$db/trivy" TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true \
    trivy image --image-src remote --platform linux/amd64 --config "$work/empty.yaml" \
    --ignorefile "$work/empty.ignore" --scanners vuln --list-all-pkgs --skip-db-update --skip-java-db-update \
    --cache-backend memory --format json --quiet -o "$work/$n.trivy.json" "$image" >"$work/$n.trivy.log" 2>&1
  python3 -I - "$image" "$work/$n" <<'PY'
import json, sys
image, stem = sys.argv[1], sys.argv[2]
try:
    s = json.load(open(stem + ".syft.json"))
    types = sorted({a["type"] for a in s["artifacts"] if a["type"] in ("deb", "rpm", "apk", "alpm")})
    syft = f"{s['distro'].get('id')} {s['distro'].get('versionID')} {types}"
except OSError:
    syft = "no result"
try:
    os_ = json.load(open(stem + ".trivy.json"))["Metadata"].get("OS") or {}
    trivy = f"{os_.get('Family')} {os_.get('Name')}" + (" EOSL" if os_.get("EOSL") else "")
except OSError:
    trivy = "no result"
print(f"{image:48} {syft:36} {trivy}")
PY
done
