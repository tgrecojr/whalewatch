"""Can a file inside an image, or in the working directory, change what is reported?

Usage: python3 test-image-ignore-files.py [--oci] [WORK_DIR]

Images are docker archives, or with --oci, OCI layout directories.

Each candidate file is tried on its own, in two places:
  image  - inside the scanned image (at /, /app which is its working directory, and /root)
  cwd    - in the directory the tool is run from
and in two ways:
  default - the tool run with no configuration options
  pinned  - the tool run with explicit empty configuration and ignore files

Everything is created inside WORK_DIR (default: a new temporary directory). Tools
run with an empty home directory and a minimal environment, so your own settings
are neither used nor changed. Downloads several GB of databases unless WORK_DIR
already holds them in db/grype and db/trivy.
"""

import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile

OCI = "--oci" in sys.argv
arguments = [a for a in sys.argv[1:] if a != "--oci"]
work = pathlib.Path(arguments[0] if arguments else tempfile.mkdtemp()).resolve()
run_dir = work / "image-ignore-test"
shutil.rmtree(run_dir, ignore_errors=True)
for name in ("home", "tmp", "images", "cwd"):
    (run_dir / name).mkdir(parents=True)

env = {
    "PATH": os.environ["PATH"],
    "HOME": str(run_dir / "home"),
    "TMPDIR": str(run_dir / "tmp"),
    "DOCKER_CONFIG": str(run_dir / "home"),
    "GRYPE_DB_CACHE_DIR": str(work / "db" / "grype"),
    "GRYPE_DB_AUTO_UPDATE": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "TRIVY_CACHE_DIR": str(work / "db" / "trivy"),
    "TRIVY_DISABLE_TELEMETRY": "true",
    "TRIVY_SKIP_VERSION_CHECK": "true",
}
empty_config = run_dir / "empty.yaml"
empty_config.write_text("{}\n")
empty_ignore = run_dir / "empty.ignore"
empty_ignore.write_text("")


def run(args, cwd, extra=None):
    done = subprocess.run(args, cwd=cwd, env={**env, **(extra or {})}, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"{args[0]} exited {done.returncode}: {done.stderr.strip()[-400:]}")
    return done.stdout


# Old package versions with published vulnerabilities.
DPKG = "".join(
    f"Package: {p}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\n\n"
    for p, v in (("openssl", "1.1.0-1"), ("bash", "4.0-1"), ("zlib1g", "1:1.2.0-1"))
)
BASE = {
    "etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
    "etc/debian_version": "12\n",
    "var/lib/dpkg/status": DPKG,
}


def build_image(name, files):
    def tar_bytes(entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for path, data in entries.items():
                data = data.encode() if isinstance(data, str) else data
                info = tarfile.TarInfo(path)
                info.size, info.mode = len(data), 0o644
                archive.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    layer = tar_bytes(files)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {"WorkingDir": "/app"},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]},
    })
    if OCI:
        return write_layout(run_dir / "images" / name, config.encode(), layer)
    manifest = json.dumps([{"Config": "config.json", "RepoTags": [f"fixture/{name}:1"], "Layers": ["layer.tar"]}])
    path = run_dir / "images" / f"{name}.tar"
    path.write_bytes(tar_bytes({"manifest.json": manifest, "config.json": config, "layer.tar": layer}))
    return path


def write_layout(path, config, layer):
    blobs = path / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def put(kind, data):
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        return {"mediaType": f"application/vnd.oci.image.{kind}", "digest": "sha256:" + digest, "size": len(data)}

    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": put("config.v1+json", config), "layers": [put("layer.v1.tar", layer)],
    }).encode()
    entry = {**put("manifest.v1+json", manifest), "platform": {"architecture": "amd64", "os": "linux"}}
    (path / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    (path / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [entry]}))
    return path


def scan(image, cwd, pinned, label):
    """Return what each tool reports, as sets that can be compared."""
    sbom = run_dir / "tmp" / f"{label}.syft.json"
    syft = ["syft", "scan", f"{'oci-dir' if OCI else 'docker-archive'}:{image}", "-q", "-o", f"syft-json={sbom}"]
    grype = ["grype", f"sbom:{sbom}", "-q", "-o", "json"]
    trivy = ["trivy", "image", "--input", str(image), "--scanners", "vuln", "--format", "json", "--quiet",
             "--list-all-pkgs", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
             "--cache-backend", "memory"]
    if pinned:
        syft += ["-c", str(empty_config)]
        grype += ["-c", str(empty_config)]
        trivy += ["--config", str(empty_config), "--ignorefile", str(empty_ignore)]

    run(syft, cwd)
    packages = {(a["name"], a["version"]) for a in json.loads(sbom.read_text())["artifacts"]}
    matches = {(m["vulnerability"]["id"], m["artifact"]["name"])
               for m in json.loads(run(grype, cwd))["matches"]}
    results = json.loads(run(trivy, cwd)).get("Results") or []
    vulnerabilities = {(v["VulnerabilityID"], v["PkgName"])
                       for r in results for v in r.get("Vulnerabilities") or []}
    return {"syft packages": packages, "grype matches": matches, "trivy matches": vulnerabilities}


print(f"Work directory: {work}")
print(f"Image form: {'OCI layout' if OCI else 'docker archive'}")
print("Preparing databases...")
run(["grype", "db", "update"], run_dir, {"GRYPE_DB_AUTO_UPDATE": "true"})
run(["trivy", "image", "--download-db-only", "--quiet"], run_dir)

clean_image = build_image("clean", BASE)
clean_cwd = run_dir / "cwd" / "clean"
clean_cwd.mkdir()
baseline = {pinned: scan(clean_image, clean_cwd, pinned, f"base-{pinned}") for pinned in (False, True)}
for name, found in baseline[True].items():
    if not found:
        sys.exit(f"The baseline has no {name}, so the test cannot tell anything. Stopping.")

# Each planted file names a vulnerability that each tool reports.
grype_id, grype_pkg = sorted(baseline[True]["grype matches"])[0]
trivy_id, trivy_pkg = sorted(baseline[True]["trivy matches"])[0]
ids = sorted({grype_id, trivy_id})

grype_ignore = "ignore:\n" + "".join(f"  - vulnerability: {i}\n" for i in ids)
vex = json.dumps({
    "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.invalid/vex/1",
    "author": "probe", "timestamp": "2026-01-01T00:00:00Z", "version": 1,
    "statements": [
        {"vulnerability": {"name": i}, "status": "not_affected", "justification": "component_not_present",
         "products": [{"@id": f"pkg:deb/debian/{p}"}]}
        for i, p in ((grype_id, grype_pkg), (trivy_id, trivy_pkg))
    ],
})
CANDIDATES = {
    ".grype.yaml": grype_ignore,
    ".grype/config.yaml": grype_ignore,
    ".trivyignore": "".join(f"{i}\n" for i in ids),
    ".trivyignore.yaml": "vulnerabilities:\n" + "".join(f"  - id: {i}\n" for i in ids),
    "trivy.yaml": "severity:\n  - CRITICAL\n",
    ".syft.yaml": "exclude:\n  - '**/dpkg/**'\n",
    ".syft/config.yaml": "exclude:\n  - '**/dpkg/**'\n",
    "openvex.json": vex,
    ".vex/openvex.json": vex,
}


def compare(found, base):
    changed = []
    for name in base:
        lost, gained = len(base[name] - found[name]), len(found[name] - base[name])
        if lost or gained:
            changed.append(f"{name} -{lost}/+{gained}")
    return "; ".join(changed) or "same"


print(f"\nIgnored in the planted files: {', '.join(ids)}")
print(f"{'file':20} {'place':6} {'default':45} pinned")
pinned_changes = 0
for number, (path, content) in enumerate(CANDIDATES.items()):
    planted = {f"{prefix}{path}": content for prefix in ("", "app/", "root/")}
    image = build_image(f"planted{number}", {**BASE, **planted})
    cwd = run_dir / "cwd" / f"planted{number}"
    (cwd / path).parent.mkdir(parents=True)
    (cwd / path).write_text(content)
    for place, target, directory in (("image", image, clean_cwd), ("cwd", clean_image, cwd)):
        cells = {}
        for pinned in (False, True):
            try:
                cells[pinned] = compare(scan(target, directory, pinned, f"{number}-{place}-{pinned}"), baseline[pinned])
            except RuntimeError as failure:
                cells[pinned] = f"ERROR {failure}"
        pinned_changes += cells[True] != "same"
        print(f"{path:20} {place:6} {cells[False]:45} {cells[True]}")

print(f"""
Reading the result:
  image row changes  -> whoever builds an image can influence its own scan
  cwd row changes    -> a stray file where the tool runs can influence a scan
  pinned not 'same'  -> the adapter needs another safeguard ({pinned_changes} such rows here)
A check that the test works: .grype.yaml and .trivyignore in 'cwd' should change the default column.""")
