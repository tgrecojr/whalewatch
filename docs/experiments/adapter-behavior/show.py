"""Print Syft packages and unknowns. Usage: show.py DIR NAME..."""
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
def load(n): return json.loads((d / f"{n}.syft.json").read_text())
def unknowns(r):
    return [(f["location"]["path"], u) for f in r.get("files", []) for u in f.get("unknowns", [])]
for n in sys.argv[2:]:
    r = load(n)
    print(f"== {n}  rc={(d / (n + '.syft.rc')).read_text().strip()} packages={len(r['artifacts'])}")
    for a in sorted(r["artifacts"], key=lambda a: (a["type"], a["name"])):
        if n.startswith("bad-") and a["name"] == "openssl": continue
        print(f"  pkg {a['type']:12} {a['name']:40} {a['version']:20} {[l.get('accessPath') or l['path'] for l in a['locations']]}")
    for p, u in sorted(unknowns(r)): print(f"  unknown {p}: {u[:150]}")
