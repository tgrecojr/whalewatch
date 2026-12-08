import json, sys, pathlib, collections
out = pathlib.Path(sys.argv[1])
def load(p):
    try: return json.loads(p.read_text())
    except Exception: return {}
for d in sorted(out.iterdir()):
    s, g, t = load(d/"syft.json"), load(d/"grype.json"), load(d/"trivy.json")
    print("\n=====", d.name, (d/"image.txt").read_text().strip() if (d/"image.txt").exists() else "")
    dist = s.get("distro") or {}
    print(" syft  distro:", dist.get("id"), dist.get("versionID"), "supportEnd=", dist.get("supportEnd"),
          "| pkgs:", dict(collections.Counter(a["type"] for a in s.get("artifacts", []))))
    unk = [u for f in s.get("files", []) for u in f.get("unknowns", [])]
    print(" syft  unknowns:", len(unk), dict(collections.Counter(u[:90] for u in unk).most_common(4)))
    gd = g.get("distro") or {}
    ms = g.get("matches", [])
    print(" grype distro:", gd.get("name"), gd.get("version"), "| matches:", len(ms), "ignored:", len(g.get("ignoredMatches", [])),
          "| alerts:", json.dumps(g.get("alertsByPackage"))[:200])
    print("       keys:", sorted(g.keys()), "distro keys:", sorted(gd.keys()))
    md = t.get("Metadata") or {}
    res = t.get("Results") or []
    print(" trivy OS:", md.get("OS"), "| results:", [(r.get("Class"), r.get("Type"), len(r.get("Packages") or []), len(r.get("Vulnerabilities") or [])) for r in res])
    for tool in ("grype","trivy"):
        for line in (d/f"{tool}.log").read_text().splitlines():
            if any(k in line for k in ("WARN","ERROR","warn","error")): print("  ", tool, "log:", line[:230])
    rc = {t: (d/f"{t}.rc").read_text().strip() for t in ("syft","grype","trivy")}
    if any(v != "0" for v in rc.values()): print("  NONZERO EXIT", rc)
    paths = sorted({(m["vulnerability"]["id"], l.get("accessPath") or l.get("path")) for m in ms for l in m["artifact"]["locations"] if m["artifact"]["type"]=="java-archive"})
    if paths: print("  grype java:", paths)
    tp = sorted({(v["VulnerabilityID"], v.get("PkgPath")) for r in res for v in (r.get("Vulnerabilities") or []) if r.get("Type")=="jar"})
    if tp: print("  trivy java:", tp)
