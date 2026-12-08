"""Which extensions does Syft treat as Java? Usage: java_extensions.py NEW_WORK_DIR

For each extension, one valid archive and one file that is not an archive, in an
image. Prints what Syft made of each. Deletes nothing.
"""
import hashlib, io, json, os, pathlib, subprocess, sys, tarfile, zipfile

work = pathlib.Path(sys.argv[1]).resolve()
for name in ("home", "tmp", "cwd"):
    (work / name).mkdir(parents=True, exist_ok=True)
EXTENSIONS = "jar war ear par sar nar jpi hpi kar lpkg far rar aar xar mar zip apk JAR War".split()


def jar(artifact):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        z.writestr(f"META-INF/maven/com.example/{artifact}/pom.properties",
                   f"groupId=com.example\nartifactId={artifact}\nversion=1.0\n")
    return b.getvalue()


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return b.getvalue()


def filename(kind, ext):
    upper = "upper-" if ext != ext.lower() else ""
    return f"{kind}-{upper}{ext}.{ext}"


layer = tar({"app/" + filename(kind, ext): data
             for ext in EXTENSIONS
             for kind, data in (("good", jar(f"in-{ext}")), ("junk", b"\x00\x01 not an archive \xff"))})
config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                     "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}})
manifest = json.dumps([{"Config": "config.json", "RepoTags": ["fixture/ext:1"], "Layers": ["layer.tar"]}])
image = work / "image.tar"
image.write_bytes(tar({"manifest.json": manifest.encode(), "config.json": config.encode(), "layer.tar": layer}))
(work / "empty.yaml").write_text("{}\n")
env = {"PATH": os.environ["PATH"], "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
       "SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH": "-1"}
done = subprocess.run(["syft", "scan", f"docker-archive:{image}", "-c", str(work / "empty.yaml"), "-q", "-o", "syft-json"],
                      cwd=work / "cwd", env=env, capture_output=True, text=True, check=True)
result = json.loads(done.stdout)
print(f"{'extension':10} {'valid archive':45} {'not an archive':45}")
for ext in EXTENSIONS:
    cells = []
    for kind in ("good", "junk"):
        name = filename(kind, ext)
        found = sorted(f"{a['type']}:{a['name']}" for a in result["artifacts"]
                       if any(l["path"].endswith(name) for l in a["locations"]))
        errors = [u for f in result.get("files", []) if f["location"]["path"].endswith(name)
                  for u in f.get("unknowns", [])]
        cells.append(", ".join(found) + (f" [recorded: {errors[0][:40]}]" if errors else "") or "silent")
    print(f"{ext:10} {cells[0]:45} {cells[1]}")
