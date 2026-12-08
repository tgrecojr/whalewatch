"""Can a Java archive's SHA-1 give Grype the identity it needs?

Usage: identify_jars.py JAR_DIR TRIVY_DB_DIR GRYPE_DB_DIR WORK_DIR
JAR_DIR holds published jars named artifact-version.jar. Nothing in them is run."""
import collections, copy, hashlib, io, json, os, pathlib, sqlite3, subprocess, sys, tarfile, zipfile

jars, trivy_db, grype_db, work = map(pathlib.Path, sys.argv[1:5])
work.mkdir(parents=True, exist_ok=True)
files = {p.name: p.read_bytes() for p in sorted(jars.glob("*.jar"))}

def zipped(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries.items(): z.writestr(n, d)
    return b.getvalue()

def tar(entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in entries.items():
            i = tarfile.TarInfo(n); i.size = len(d); t.addfile(i, io.BytesIO(d))
    return b.getvalue()

content = {f"app/lib/{n}": d for n, d in files.items()}
content["app/app.war"] = zipped({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
                                 **{f"WEB-INF/lib/{n}": d for n, d in files.items()}})
spring = next(n for n in files if n.startswith("spring-beans"))
content["app/renamed/library.jar"] = files[spring]
content["etc/os-release"] = b'ID=debian\nVERSION_ID="12"\n'
layer = tar(content)
config = json.dumps({"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {"type": "layers",
    "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}}).encode()
manifest = json.dumps([{"Config": "config.json", "RepoTags": ["fixture/jars:1"], "Layers": ["layer.tar"]}]).encode()
image = work / "jars.tar"
image.write_bytes(tar({"manifest.json": manifest, "config.json": config, "layer.tar": layer}))

env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false", SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH="-1",
           GRYPE_DB_CACHE_DIR=str(grype_db), GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false")
def run(*args):
    return subprocess.run(args, env=env, check=True, capture_output=True, text=True, cwd=work).stdout

sbom_path = work / "syft.json"
run("syft", "scan", f"docker-archive:{image}", "-q", "-o", f"syft-json={sbom_path}")
sbom = json.loads(sbom_path.read_text())
db = sqlite3.connect(f"file:{trivy_db / 'java-db' / 'trivy-java.db'}?mode=ro", uri=True)

def lookup(sha1):
    return db.execute("select a.group_id, a.artifact_id, i.version from indices i join artifacts a "
                      "on a.id = i.artifact_id where i.sha1 = ?", (bytes.fromhex(sha1),)).fetchone()

def where(a): return a["locations"][0].get("accessPath") or a["locations"][0]["path"]
def sha1_of(a): return next((d["value"] for d in (a.get("metadata") or {}).get("digest", []) if d["algorithm"] == "sha1"), None)
def has_pom(a): return bool((a.get("metadata") or {}).get("pomProperties", {}).get("groupId"))

print("== what Syft records for each Java archive")
print(f"{'path':62} {'name':22} {'version':14} {'pom':4} {'sha1':5} lookup")
rewritten = copy.deepcopy(sbom)
for a in sorted(rewritten["artifacts"], key=where):
    if a["type"] != "java-archive": continue
    digest = sha1_of(a)
    found = lookup(digest) if digest else None
    print(f"{where(a):62} {a['name']:22} {a['version'] or '-':14} {'yes' if has_pom(a) else 'no':4} {'yes' if digest else 'NO':5} "
          f"{':'.join(found) if found else '-'}")
    if found and not has_pom(a):
        g, n, v = found
        a["name"], a["version"], a["purl"] = n, v, f"pkg:maven/{g}/{n}@{v}"
        a["metadata"]["pomProperties"] = {"groupId": g, "artifactId": n, "version": v}
rewritten_path = work / "rewritten.json"
rewritten_path.write_text(json.dumps(rewritten))

def grype(path):
    out = json.loads(run("grype", f"sbom:{path}", "-q", "-o", "json"))
    seen = collections.defaultdict(set)
    for m in out["matches"]:
        l = m["artifact"]["locations"][0]
        seen[l.get("accessPath") or l["path"]].add(m["vulnerability"]["id"])
    return seen

before, after = grype(sbom_path), grype(rewritten_path)
print("\n== Grype matches per archive: as Syft wrote it -> with looked-up names")
for path in sorted(set(before) | set(after) | {where(a) for a in sbom["artifacts"] if a["type"] == "java-archive"}):
    print(f"{path:62} {len(before.get(path, ())):4} -> {len(after.get(path, ())):4}")
