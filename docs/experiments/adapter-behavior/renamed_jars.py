"""What does Syft report for a published jar under another name, and for odd eggs?

Usage: renamed_jars.py NEW_WORK_DIR JAR_DIR        Deletes nothing.
"""
import hashlib, io, json, os, pathlib, subprocess, sys, tarfile, zipfile

work = pathlib.Path(sys.argv[1]).resolve()
for name in ("home", "tmp", "cwd"):
    (work / name).mkdir(parents=True, exist_ok=True)


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return b.getvalue()


files = {}
for jar in sorted(pathlib.Path(sys.argv[2]).glob("*.jar")):
    data, stem = jar.read_bytes(), jar.name.rsplit("-", 1)[0]
    for new in (jar.name, "app.jar", f"{stem}.jar", "ROOT.war"):
        files[f"{stem}/{new}"] = data
egg = io.BytesIO()
with zipfile.ZipFile(egg, "w") as z:
    z.writestr("EGG-INFO/PKG-INFO", "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n")
files["eggs/junk.egg"] = b"\x00\x01 not an archive \xff"
files["eggs/truncated.egg"] = egg.getvalue()[: len(egg.getvalue()) // 2]

layer = tar(files)
config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                     "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}})
manifest = json.dumps([{"Config": "config.json", "RepoTags": ["fixture/renamed:1"], "Layers": ["layer.tar"]}])
image = work / "image.tar"
image.write_bytes(tar({"manifest.json": manifest.encode(), "config.json": config.encode(), "layer.tar": layer}))
(work / "empty.yaml").write_text("{}\n")
env = {"PATH": os.environ["PATH"], "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
       "SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH": "-1"}
done = subprocess.run(["syft", "scan", f"docker-archive:{image}", "-c", str(work / "empty.yaml"), "-q", "-o",
                       "syft-json"], cwd=work / "cwd", env=env, capture_output=True, text=True, check=True)
result = json.loads(done.stdout)
for path in sorted(files):
    found = [f"{a['name']}@{a['version']}" for a in result["artifacts"]
             if any(l.get("accessPath", l["path"]) == "/" + path or l.get("accessPath", "").startswith(f"/{path}!")
                    for l in a["locations"])]
    recorded = [u[:70] for f in result.get("files", []) if f["location"]["path"] == "/" + path
                for u in f.get("unknowns", [])]
    print(f"{path:52} {sorted(found)} {recorded or ''}")
