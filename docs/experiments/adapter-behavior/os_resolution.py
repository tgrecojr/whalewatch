"""How does Grype resolve distributions? Feeds Grype one-package SBOMs.
Usage: os_resolution.py BASE_SYFT_JSON GRYPE_DB_DIR OUT_DIR"""
import copy, json, os, pathlib, subprocess, sys

base = json.load(open(sys.argv[1]))
out = pathlib.Path(sys.argv[3]); out.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GRYPE_DB_CACHE_DIR=sys.argv[2], GRYPE_DB_AUTO_UPDATE="false",
           GRYPE_CHECK_FOR_APP_UPDATE="false")
PKG = {"deb": ("openssl", "1.1.0-1"), "rpm": ("openssl", "1:1.0.1e-1"),
       "apk": ("openssl", "1.1.0-r0"), "alpm": ("openssl", "1.1.0-1")}
CASES = [
    ("debian", "12", "deb"), ("debian", "99", "deb"), ("debian", "", "deb"), ("raspbian", "12", "deb"),
    ("ubuntu", "24.04", "deb"), ("ubuntu", "24.99", "deb"), ("ubuntu", "24", "deb"),
    ("linuxmint", "22", "deb"), ("kali", "2026.1", "deb"),
    ("alpine", "3.19.9", "apk"), ("alpine", "3.99.0", "apk"), ("postmarketos", "24.06", "apk"),
    ("wolfi", "20230201", "apk"), ("chainguard", "20230214", "apk"),
    ("rhel", "9.4", "rpm"), ("rhel", "99", "rpm"), ("centos", "7", "rpm"), ("centos", "8", "rpm"), ("centos", "9", "rpm"),
    ("rocky", "9.4", "rpm"), ("almalinux", "9.4", "rpm"), ("gentoo", "9", "rpm"),
    ("fedora", "42", "rpm"), ("fedora", "99", "rpm"), ("amzn", "2023", "rpm"), ("amzn", "2", "rpm"),
    ("ol", "9.4", "rpm"), ("sles", "15.6", "rpm"), ("opensuse-leap", "15.6", "rpm"),
    ("photon", "5.0", "rpm"), ("azurelinux", "3.0", "rpm"), ("mariner", "2.0", "rpm"),
    ("arch", "", "alpm"), ("acmelinux", "1.0", "rpm"),
]
print(f"{'distro':22} {'matches':>7}  matched-against / alerts / errors")
for distro, version, kind in CASES:
    sbom = copy.deepcopy(base)
    sbom["distro"] = {"id": distro, "name": distro, "prettyName": distro, "versionID": version}
    name, ver = PKG[kind]
    artifact = copy.deepcopy(base["artifacts"][0])
    artifact.update({"id": "probe", "name": name, "version": ver, "type": kind,
                     "purl": f"pkg:{kind}/{distro}/{name}@{ver}", "cpes": [], "metadataType": "", "metadata": None})
    artifact.pop("metadata", None); artifact.pop("metadataType", None)
    sbom["artifacts"] = [artifact]; sbom["artifactRelationships"] = []
    stem = f"{distro}-{version or 'none'}"
    (out / f"{stem}.sbom.json").write_text(json.dumps(sbom))
    run = subprocess.run(["grype", f"sbom:{out / (stem + '.sbom.json')}", "-o", "json"],
                         env=env, capture_output=True, text=True, timeout=600)
    (out / f"{stem}.log").write_text(run.stderr)
    if run.returncode:
        print(f"{distro + ' ' + version:22} {'-':>7}  exit {run.returncode}: {run.stderr.strip()[:140]}")
        continue
    result = json.loads(run.stdout)
    (out / f"{stem}.grype.json").write_text(run.stdout)
    against = sorted({f"{d['searchedBy']['distro']['type']} {d['searchedBy']['distro']['version']}"
                      for m in result["matches"] for d in m["matchDetails"] if "distro" in d.get("searchedBy", {})})
    alerts = sorted({a.get("type", "?") for p in result.get("alertsByPackage", []) for a in p.get("alerts", [])})
    shown = ", ".join(against[:6]) + (f" (+{len(against) - 6} more)" if len(against) > 6 else "")
    print(f"{distro + ' ' + version:22} {len(result['matches']):>7}  {shown} {alerts if alerts else ''}"
          + ("  WARN" if "WARN" in run.stderr else ""))
