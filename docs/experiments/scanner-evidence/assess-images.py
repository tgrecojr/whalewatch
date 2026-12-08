#!/usr/bin/env python3
"""Scan a list of images and estimate the answer whalewatch's rules would give for each.

An exploratory tool, not the product: it approximates the rules in
docs/intent/scan-result/scan-result-design.md. It does not merge findings,
check database age, or enforce image limits.

Usage:
    assess-images.py IMAGES_FILE WORK_DIR [--platform linux/amd64]

IMAGES_FILE holds one image reference per line; blank lines and # comments are skipped.
WORK_DIR keeps databases, raw tool output, and report.csv. Reports name your images,
so keep WORK_DIR outside the repository. Registry credentials come from your normal
Docker configuration.
"""
import argparse, collections, csv, datetime, json, os, pathlib, re, sqlite3, subprocess, sys

OS_TYPES = {"deb", "rpm", "apk", "alpm"}
# os-release ID -> name used in the Grype database (approximate)
GRYPE_OS = {"rhel": "redhat", "centos": "redhat", "rocky": "redhat", "amzn": "amazonlinux",
            "ol": "oraclelinux", "arch": "archlinux"}
# Trivy OS family -> os-release ID
TRIVY_OS = {"redhat": "rhel", "amazon": "amzn", "oracle": "ol", "alma": "almalinux"}
ROLLING = {"rolling", "edge", "unstable"}


def run(cmd, env, log):
    with open(log, "w") as err:
        return subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=err).returncode


def load(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def number(text):
    return int(text) if text and text.isdigit() else None


def release_rows(db, distro_id, version):
    """Rows of the Grype operating_systems table that describe this release."""
    name = GRYPE_OS.get(distro_id, distro_id)
    rows = db.execute("select id, major_version, minor_version, label_version, eol_date "
                      "from operating_systems where name = ?", (name,)).fetchall()
    rolling = [r for r in rows if r[3] in ("rolling",) and not r[1]]
    if rolling:
        return rolling, True
    parts = (version or "").split(".")
    major = number(parts[0]) if parts else None
    minor = number(parts[1]) if len(parts) > 1 else None
    same_major = [r for r in rows if major is not None and number(r[1]) == major]
    exact = [r for r in same_major if minor is not None and number(r[2]) == minor]
    return exact or [r for r in same_major if not r[2]], False


def assess(db, ecosystems, out, codes):
    gaps, today = set(), datetime.date.today().isoformat()
    syft, grype, trivy = (load(out / f"{t}.json") for t in ("syft", "grype", "trivy"))
    if codes["syft"] or syft is None:
        gaps.add("CATALOG_FAILED")
    for tool, data in (("grype", grype), ("trivy", trivy)):
        if codes[tool] or data is None:
            gaps.add("SCANNER_FAILED")
    syft, grype, trivy = syft or {}, grype or {}, trivy or {}

    packages = syft.get("artifacts") or []
    if not packages and "CATALOG_FAILED" not in gaps:
        gaps.add("NO_PACKAGES_CATALOGED")
    for entry in syft.get("files") or []:
        if any("no package identified" not in u for u in entry.get("unknowns") or []):
            gaps.add("CATALOG_INCOMPLETE")

    # A Go binary's own unversioned main module is exempt from version and coverage rules.
    exempt = [p for p in packages
              if p["type"] == "go-module" and p["name"] == (p.get("metadata") or {}).get("mainModule")
              and (p.get("version") or "UNKNOWN") in ("UNKNOWN", "(devel)")]
    checked = [p for p in packages if p not in exempt]
    unversioned = [p for p in checked if (p.get("version") or "UNKNOWN") in ("UNKNOWN", "(devel)")]
    if unversioned:
        gaps.add("PACKAGE_VERSION_UNKNOWN")
    unmatched = collections.Counter(p["type"] for p in checked
                                    if p["type"] not in OS_TYPES and p["type"] not in ecosystems)

    distro = syft.get("distro") or {}
    distro_id, version = distro.get("id") or "", distro.get("versionID") or ""
    os_packages = [p for p in packages if p["type"] in OS_TYPES]
    support, eol, eol_date = "NOT_APPLICABLE", False, ""
    trivy_os = (trivy.get("Metadata") or {}).get("OS") or {}
    if not distro_id and os_packages:
        support = "UNCONFIRMED"
        gaps.add("OS_UNIDENTIFIED")
        unmatched.update(p["type"] for p in os_packages)
    elif distro_id:
        if not os_packages:
            gaps.add("OS_PACKAGES_UNREADABLE")
        rows, rolling = release_rows(db, distro_id, version)
        has_data = any(db.execute("select 1 from affected_package_handles "
                                  "where operating_system_id = ? limit 1", (r[0],)).fetchone() for r in rows)
        dates = sorted(r[4][:10] for r in rows if r[4])
        eol_date = dates[-1] if dates else ""
        eol = bool(eol_date and eol_date <= today) or bool(trivy_os.get("EOSL"))
        if eol:
            support = "END_OF_LIFE"
            gaps.add("OS_END_OF_LIFE")
        elif not has_data:
            support = "UNSUPPORTED"
            gaps.add("OS_UNSUPPORTED")
        elif rolling or eol_date or any(r[3] in ROLLING for r in rows):
            support = "SUPPORTED"
        else:
            support = "UNCONFIRMED"
            gaps.add("OS_SUPPORT_UNCONFIRMED")
        if not has_data:
            unmatched.update(p["type"] for p in os_packages)
        family = trivy_os.get("Family") or ""
        family = TRIVY_OS.get(family, family)
        if family not in ("", "none") and (family != distro_id or
                                           (trivy_os.get("Name") or "").split(".")[0] != version.split(".")[0]):
            if not rows or not rolling:
                gaps.add("OS_MISMATCH")
    if unmatched:
        gaps.add("PACKAGES_UNMATCHED")

    grype_count = len(grype.get("matches") or [])
    trivy_count = sum(len(r.get("Vulnerabilities") or []) for r in trivy.get("Results") or [])
    if grype_count or trivy_count or eol:
        outcome = "VULNERABLE"
    else:
        outcome = "INDETERMINATE" if gaps else "NO_KNOWN_VULNERABILITIES"
    return {
        "outcome": outcome,
        "completeness": "INCOMPLETE" if gaps else "COMPLETE",
        "gaps": " ".join(sorted(gaps)),
        "os": f"{distro_id} {version}".strip(),
        "os_support": support,
        "eol_date": eol_date,
        "packages": len(packages),
        "unversioned": len(unversioned),
        "exempt": len(exempt),
        "unmatched": " ".join(f"{k}={v}" for k, v in sorted(unmatched.items())),
        "grype_matches": grype_count,
        "trivy_matches": trivy_count,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("images", type=pathlib.Path)
    ap.add_argument("work", type=pathlib.Path)
    ap.add_argument("--platform", default="linux/amd64")
    args = ap.parse_args()

    refs = [l.split("#")[0].strip() for l in args.images.read_text().splitlines()]
    refs = [r for r in refs if r]
    if any(r.startswith("-") or any(c.isspace() for c in r) for r in refs):
        sys.exit("Each line must hold one image reference with no spaces or leading dash.")
    work = args.work.resolve()
    (work / "out").mkdir(parents=True, exist_ok=True)

    env = dict(os.environ,
               TRIVY_CACHE_DIR=str(work / "db/trivy"), GRYPE_DB_CACHE_DIR=str(work / "db/grype"),
               GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false",
               SYFT_CHECK_FOR_APP_UPDATE="false", SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH="-1",
               TRIVY_DISABLE_TELEMETRY="true", TRIVY_SKIP_VERSION_CHECK="true")

    print("Updating databases (several GB on first run)...", flush=True)
    for cmd in (["grype", "db", "update"], ["trivy", "image", "--download-db-only"],
                ["trivy", "image", "--download-java-db-only"]):
        if run(cmd, env, work / "db-update.log"):
            sys.exit(f"Database download failed: {' '.join(cmd)} (see {work / 'db-update.log'})")

    found = sorted((work / "db/grype").glob("*/vulnerability.db"))
    if not found:
        sys.exit("Grype database not found after update.")
    db = sqlite3.connect(f"{found[-1].as_uri()}?mode=ro", uri=True)
    ecosystems = {r[0].lower() for r in db.execute(
        "select distinct p.ecosystem from packages p join affected_package_handles a on a.package_id = p.id "
        "where a.operating_system_id is null") if r[0]}

    results = []
    for i, ref in enumerate(refs, 1):
        out = work / "out" / f"{i:03d}-{re.sub(r'[^A-Za-z0-9._-]+', '_', ref)[:80]}"
        out.mkdir(exist_ok=True)
        for old in out.glob("*.json"):
            old.unlink()
        print(f"[{i}/{len(refs)}] {ref}", flush=True)
        codes = {"syft": run(["syft", "scan", f"registry:{ref}", "--platform", args.platform, "-q",
                              "-o", f"syft-json={out / 'syft.json'}"], env, out / "syft.log")}
        codes["grype"] = run(["grype", f"sbom:{out / 'syft.json'}", "-o", "json",
                              "--file", str(out / "grype.json")], env, out / "grype.log")
        codes["trivy"] = run(["trivy", "image", "--image-src", "remote", "--platform", args.platform,
                              "--scanners", "vuln", "--format", "json", "--list-all-pkgs",
                              "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                              "--cache-backend", "memory", "-o", str(out / "trivy.json"), ref],
                             env, out / "trivy.log")
        results.append({"image": ref, **assess(db, ecosystems, out, codes)})

    if not results:
        sys.exit("No images listed.")
    with open(work / "report.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)

    print()
    for r in results:
        print(f"{r['outcome']:<26}{r['completeness']:<12}{r['image']}")
        if r["gaps"]:
            print(f"{'':<38}{r['gaps']}")
    print(f"\nImages: {len(results)}")
    for key in ("outcome", "completeness"):
        print(f"{key}: {dict(collections.Counter(r[key] for r in results))}")
    print("gaps:", dict(collections.Counter(g for r in results for g in r["gaps"].split()).most_common()))
    print(f"\nDetail: {work / 'report.csv'}")


if __name__ == "__main__":
    main()
