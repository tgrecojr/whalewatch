"""Run the benchmark and write its report. See README.md.

Usage: python3 -I run.py --data DIR --out DIR
"""

import argparse
import datetime
import json
import pathlib
import platform
import statistics
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
IMAGE = "whalewatch-benchmark"
VOLUME = "whalewatch-benchmark-data"
HELPER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
CONCURRENCY = [1, 2, 4, 8]
MIB = 1 << 20


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, **kwargs)


def load(data):
    """Copy the images and databases into a volume, as a bind mount is slow."""
    subprocess.run(["docker", "volume", "rm", VOLUME], capture_output=True)
    docker(
        "run", "--rm", "--network", "none",
        "-v", f"{data}:/src:ro", "-v", f"{VOLUME}:/data",
        HELPER, "sh", "-c", "cp -a /src/. /data/ && chmod -R a+rX /data",
    )


def container(options, names, concurrency=1):
    """Run one container over the named images and return what it measured."""
    cid = docker(
        "create", "--network", "none",
        "--cpus", str(options.cpus), "--memory", options.memory, "--memory-swap", options.memory,
        "-v", f"{VOLUME}:/data:ro", IMAGE, f"-concurrency={concurrency}", *names,
        capture_output=True,
    ).stdout.strip()
    try:
        ran = subprocess.run(["docker", "start", "-a", cid], capture_output=True, text=True)
        if ran.returncode != 0:
            killed = docker(
                "inspect", "-f", "{{.State.OOMKilled}}", cid, capture_output=True
            ).stdout.strip()
            return {"failed": f"exit {ran.returncode}, OOM killed: {killed}", "log": ran.stderr[-2000:]}
        with tempfile.TemporaryDirectory() as tmp:
            docker("cp", f"{cid}:/tmp/results.json", f"{tmp}/results.json", capture_output=True)
            return json.loads(pathlib.Path(tmp, "results.json").read_text())
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)


def compressed_size(layout):
    def blob(digest):
        return json.loads((layout / "blobs" / "sha256" / digest.split(":")[1]).read_text())

    manifest = blob(json.loads((layout / "index.json").read_text())["manifests"][0]["digest"])
    return sum(layer["size"] for layer in manifest["layers"])


def median(runs, pick):
    return statistics.median(pick(run) for run in runs)


def per_image(runs, sizes):
    rows = []
    for name, got in runs.items():
        good = [run for run in got if "failed" not in run]
        if not good:
            rows.append({"image": name, "failed": got[0]["failed"]})
            continue
        first = good[0]["scans"][0]
        row = {
            "image": name,
            "compressed_bytes": sizes[name],
            "runs": len(good),
            "cpu_s": median(good, lambda r: r["cpu_s"]),
            "anon_peak_bytes": max(r["anon_peak_bytes"] for r in good),
            "cgroup_peak_bytes": max(r["cgroup_peak_bytes"] for r in good),
            "scratch_peak_bytes": max(r["scratch_peak_bytes"] for r in good),
            "oom_kills": sum(r["oom_kills"] for r in good),
            "rss_peak_bytes": {
                process: max(r["rss_peak_bytes"].get(process, 0) for r in good)
                for process in ("syft", "grype", "trivy", "harness")
            },
        }
        for key in ("catalog_s", "grype_s", "trivy_s", "total_s"):
            row[key] = median(good, lambda r: r["scans"][0][key])
        for key in ("packages", "findings", "sbom_bytes", "completeness", "outcome", "statuses"):
            row[key] = first[key]
        rows.append(row)
    return rows


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" + "---:|" * (len(header) - 1)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def report(results):
    setup, images = results["setup"], results["images"]
    measured = sorted((r for r in images if "failed" not in r), key=lambda r: -r["total_s"])
    out = [
        f"# Scan benchmark, {setup['date']}",
        "",
        f"Host: {setup['host']}. Container: {setup['cpus']} CPUs, {setup['memory']} memory, no swap, no network.",
        "Tools: " + ", ".join(f"{k} {v}" for k, v in sorted(setup["versions"].items())) + ".",
        f"Each image figure is from {setup['reps']} runs, one scan per container: the median for times, "
        "the highest for peaks. Image pulls are not included.",
        "",
        "## Per image, slowest first",
        "",
        "Times are in seconds. Grype and Trivy run in parallel after cataloging. Sizes are in MiB.",
        "`Memory` is the peak anonymous memory of the whole container, and `Scratch` the peak disk "
        "used by the scan's working files.",
        "",
        table(
            ["Image", "Compressed", "Packages", "Findings", "Catalog", "Grype", "Trivy", "Total",
             "CPU", "Memory", "Scratch", "SBOM", "Completeness"],
            [[r["image"], round(r["compressed_bytes"] / MIB), r["packages"], r["findings"],
              f"{r['catalog_s']:.1f}", f"{r['grype_s']:.1f}", f"{r['trivy_s']:.1f}", f"{r['total_s']:.1f}",
              f"{r['cpu_s']:.1f}", round(r["anon_peak_bytes"] / MIB), round(r["scratch_peak_bytes"] / MIB),
              f"{r['sbom_bytes'] / MIB:.1f}", r["completeness"]] for r in measured],
        ),
        "",
        "## Peak resident memory by process, MiB",
        "",
        "Resident memory counts mapped database files as well as a process's own memory.",
        "`harness` stands for the worker: file indexing and Java identification run in it.",
        "",
        table(
            ["Image", "syft", "grype", "trivy", "harness"],
            [[r["image"], *(round(r["rss_peak_bytes"][p] / MIB) for p in ("syft", "grype", "trivy", "harness"))]
             for r in sorted(measured, key=lambda r: -r["anon_peak_bytes"])],
        ),
        "",
        "## Throughput",
        "",
        f"One container scans all {len(images)} images once, with the given number of scans at a time.",
        "",
    ]
    rows = []
    for run in results["throughput"]:
        if "failed" in run:
            rows.append([run["concurrency"], run["failed"], "", "", "", "", ""])
            continue
        unsuccessful = sum(any(s != "SUCCEEDED" for s in scan["statuses"].values()) for scan in run["scans"])
        rows.append([
            run["concurrency"], f"{run['wall_s']:.0f}", round(len(run["scans"]) / run["wall_s"] * 3600),
            f"{run['cpu_s'] / run['wall_s']:.1f}", round(run["anon_peak_bytes"] / MIB), run["oom_kills"], unsuccessful,
        ])
    out.append(table(
        ["Scans at once", "Seconds", "Scans per hour", "CPUs busy", "Memory, MiB", "OOM kills",
         "Scans with a failed stage"], rows))
    failures = [r for r in images if "failed" in r]
    if failures:
        out += ["", "## Runs that failed", ""] + [f"- {r['image']}: {r['failed']}" for r in failures]
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=pathlib.Path, required=True, help="holds layouts/ and db/")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="where the report goes")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--memory", default="8g")
    parser.add_argument("--images", nargs="*", help="only these, for a trial")
    parser.add_argument("--keep-volume", action="store_true", help="reuse the data already loaded")
    options = parser.parse_args()
    data = options.data.resolve()
    sys.path.insert(0, str(HERE))
    from fetch import images as listed

    names = options.images or [name for name, _ in listed(HERE / "images.txt")]
    sizes = {name: compressed_size(data / "layouts" / name) for name in names}
    docker("build", "-q", "-f", str(HERE / "Dockerfile"), "-t", IMAGE, str(ROOT))
    if not options.keep_volume:
        load(data)

    container(options, names[:1])  # warms the databases; discarded
    runs = {name: [] for name in names}
    for rep in range(options.reps):
        for name in names:
            got = container(options, [name])
            runs[name].append(got)
            summary = got.get("failed") or f"{got['scans'][0]['total_s']:.1f}s"
            print(f"run {rep + 1}/{options.reps} {name}: {summary}", flush=True)
    throughput = []
    for n in CONCURRENCY:
        got = container(options, names, concurrency=n)
        got["concurrency"] = n
        throughput.append(got)
        print(f"{n} at once: {got.get('failed') or format(got['wall_s'], '.0f') + 's'}", flush=True)

    versions = next(r["versions"] for got in runs.values() for r in got if "failed" not in r)
    server = docker("version", "--format", "{{.Server.Version}}", capture_output=True).stdout.strip()
    chip = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True)
    results = {
        "setup": {
            "date": datetime.date.today().isoformat(),
            "host": f"{chip.stdout.strip()}, {platform.system()}, Docker {server}",
            "cpus": options.cpus, "memory": options.memory, "reps": options.reps, "versions": versions,
        },
        "images": per_image(runs, sizes),
        "throughput": throughput,
    }
    options.out.mkdir(parents=True, exist_ok=True)
    stem = options.out / results["setup"]["date"]
    stem.with_suffix(".json").write_text(json.dumps(results, indent=1) + "\n")
    stem.with_suffix(".md").write_text(report(results))


if __name__ == "__main__":
    main()
