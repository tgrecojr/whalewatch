"""How does Syft's nested archive depth setting change what is read and recorded?

Usage: archive_depth.py NEW_WORK_DIR        Deletes nothing.
"""
import hashlib, io, json, os, pathlib, subprocess, sys, tarfile, zipfile

work = pathlib.Path(sys.argv[1]).resolve()
for name in ("home", "tmp", "cwd"):
    (work / name).mkdir(parents=True, exist_ok=True)
JUNK = b"\x00\x01 not an archive \xff"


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


def nested(levels):
    data = jar(f"level{levels}")
    for level in range(levels - 1, 0, -1):
        data = jar(f"level{level}", {f"lib/level{level + 1}.jar": data})
    return data


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as tf:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), 0o644
            tf.addfile(info, io.BytesIO(data))
    return b.getvalue()


good = jar("whole")
layer = tar({
    "app/junk.jar": JUNK,
    "app/truncated.jar": good[: len(good) // 2],
    "app/junk-inside.war": jar("outer-junk", {"WEB-INF/lib/inner.jar": JUNK}),
    "app/truncated-inside.war": jar("outer-truncated", {"WEB-INF/lib/inner.jar": good[:60]}),
    "app/level1.jar": nested(20),
    "app/in.zip": zipped({"lib/inzip.jar": jar("inside-zip")}),
    "app/in.tar.gz": __import__("gzip").compress(tar({"lib/intgz.jar": jar("inside-targz")})),
})
config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                     "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}})
manifest = json.dumps([{"Config": "config.json", "RepoTags": ["fixture/depth:1"], "Layers": ["layer.tar"]}])
image = work / "image.tar"
image.write_bytes(tar({"manifest.json": manifest.encode(), "config.json": config.encode(), "layer.tar": layer}))
(work / "empty.yaml").write_text("{}\n")

for depth in (None, "-1", "1", "16", "17", "100"):
    env = {"PATH": os.environ["PATH"], "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
           "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    if depth is not None:
        env["SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH"] = depth
    done = subprocess.run(["syft", "scan", f"docker-archive:{image}", "-c", str(work / "empty.yaml"), "-q",
                           "-o", "syft-json"], cwd=work / "cwd", env=env, capture_output=True, text=True)
    if done.returncode:
        print(f"depth {depth}: exit {done.returncode}: {done.stderr.strip()[-200:]}")
        continue
    result = json.loads(done.stdout)
    names = {a["name"] for a in result["artifacts"]}
    levels = [int(n[5:]) for n in names if n.startswith("level") and n[5:].isdigit()]
    print(f"depth {depth or 'default'}: deepest level read {max(levels, default=0)} of 20;"
          f" inside zip {'inside-zip' in names}; inside tar.gz {'inside-targz' in names}")
    recorded = [(f["location"]["path"], u) for f in result.get("files", []) for u in f.get("unknowns", [])]
    for path, unknown in sorted(recorded):
        print(f"    recorded {path}: {unknown[:130]}")
    if not recorded:
        print("    nothing recorded")
