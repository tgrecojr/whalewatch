"""Are read errors kept for files that also yield packages?

Usage: partial_files.py NEW_WORK_DIR        Deletes nothing.

Each image holds one file that is partly readable. Syft runs with
unknowns.remove-when-packages-defined true (its default) and false.
"""
import hashlib, io, json, os, pathlib, subprocess, sys, tarfile, zipfile

work = pathlib.Path(sys.argv[1]).resolve()
for name in ("home", "tmp", "cwd"):
    (work / name).mkdir(parents=True, exist_ok=True)


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            data = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return b.getvalue()


def zipped(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries.items():
            z.writestr(n, d)
    return b.getvalue()


def jar(artifact, extra=None):
    return zipped({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
                   f"META-INF/maven/com.example/{artifact}/pom.properties":
                       f"groupId=com.example\nartifactId={artifact}\nversion=1.0\n", **(extra or {})})


OS = {"etc/os-release": 'ID=debian\nVERSION_ID="12"\n'}
ENTRY = "Package: {}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n"
JUNK = "\x00\x01 this is not an entry \xff\n\n"
DPKG = ENTRY.format("first") + JUNK + ENTRY.format("second")
APK = "P:first\nV:1.0-r0\nA:x86_64\n\n" + JUNK + "P:second\nV:1.0-r0\nA:x86_64\n\n"
CASES = {
    "dpkg-bad-middle": {"var/lib/dpkg/status": DPKG},
    "dpkg-cut-short": {"var/lib/dpkg/status": ENTRY.format("first") + "Package: sec"},
    "apk-bad-middle": {"lib/apk/db/installed": APK},
    "composer-one-bad": {"app/vendor/composer/installed.json":
                         '{"packages":[{"name":"a/b","version":"1.0"},{"name":5,"version":[]}]}'},
    "war-truncated-inside": {"app/outer.war": jar("outer", {"WEB-INF/lib/inner.jar": jar("inner")[:60]})},
    "jar-bad-pom-properties": {"app/lib.jar": jar("lib", {"META-INF/maven/x/y/pom.xml": "<project><unclosed"})},
    "go-mod-binary-and-junk": {"app/node_modules/a/package.json": '{"name":"a","version":"1.0.0"}{"name":'},
}

for setting in ("true", "false"):
    print(f"== remove-when-packages-defined: {setting}")
    config = work / f"{setting}.yaml"
    config.write_text(f"check-for-app-update: false\npackage:\n  nested-archive-max-depth: -1\n"
                      f"unknowns:\n  remove-when-packages-defined: {setting}\n")
    for name, files in CASES.items():
        layer = tar({**OS, **files})
        image_config = json.dumps({"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {
            "type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}})
        manifest = json.dumps([{"Config": "config.json", "RepoTags": [f"fixture/{name}:1"], "Layers": ["layer.tar"]}])
        image = work / f"{name}.tar"
        image.write_bytes(tar({"manifest.json": manifest, "config.json": image_config, "layer.tar": layer}))
        done = subprocess.run(["syft", "scan", f"docker-archive:{image}", "-c", str(config), "-q", "-o", "syft-json"],
                              cwd=work / "cwd", capture_output=True, text=True, check=True,
                              env={"PATH": os.environ["PATH"], "HOME": str(work / "home"), "TMPDIR": str(work / "tmp")})
        result = json.loads(done.stdout)
        recorded = [u[:80] for f in result.get("files", []) for u in f.get("unknowns", [])]
        print(f"{name:24} packages {sorted(a['name'] for a in result['artifacts'])} recorded {recorded}")
