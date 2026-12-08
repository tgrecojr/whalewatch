"""Show packages, paths, layers and Java metadata. Usage: show_layout.py WORK_DIR"""
import json, pathlib, sys

work = pathlib.Path(sys.argv[1])
layers = json.loads((work / "layers.json").read_text())


def layer(digest):
    for i, l in enumerate(layers):
        if digest == l["manifest_digest"]:
            return f"L{i}:manifest"
        if digest == l["diff_id"]:
            return f"L{i}:diffid"
    return digest and "other:" + digest[:19]


syft = json.loads((work / "syft.json").read_text())
print("== SYFT distro", syft["distro"].get("id"), syft["distro"].get("versionID"))
meta = syft["source"]["metadata"]
print("source layers", [layer(l["digest"]) for l in meta.get("layers", [])])
for a in sorted(syft["artifacts"], key=lambda a: a["locations"][0].get("accessPath", "")):
    m = a.get("metadata") or {}
    primary = [l for l in a["locations"] if l.get("annotations", {}).get("evidence") == "primary"] or a["locations"]
    extra = ""
    if a["type"] in ("java-archive", "jenkins-plugin"):
        props, project = m.get("pomProperties") or {}, m.get("pomProject") or {}
        sha1 = any(d.get("algorithm") == "sha1" for d in m.get("digest") or [])
        extra = (f" props={props.get('groupId')} project={project.get('groupId')}"
                 f" parent={(project.get('parent') or {}).get('groupId')} sha1={sha1}")
    where = [(l.get("accessPath"), layer(l.get("layerID"))) for l in primary]
    print(f"{a['type']:12} {a['name']}@{a['version']} {where} {a['purl'][:70]}{extra}")
for f in syft.get("files", []):
    for u in f.get("unknowns", []):
        print("UNKNOWN", f["location"]["path"], "|", u[:110])

trivy = json.loads((work / "trivy.json").read_text())
print("== TRIVY os", trivy["Metadata"].get("OS"))
for r in trivy["Results"]:
    for p in r.get("Packages", []):
        l = p.get("Layer", {})
        print(f"{r['Type']:12} target={r['Target'][:40]!r} {p['Name']}@{p.get('Version')} path={p.get('FilePath')}"
              f" digest={layer(l.get('Digest'))} diff={layer(l.get('DiffID'))}")

grype = json.loads((work / "grype.json").read_text())
seen = {}
for match in grype["matches"]:
    for l in match["artifact"]["locations"]:
        seen[l["path"]] = layer(l.get("layerID"))
print("== GRYPE layer per path", sorted(seen.items())[:5])
