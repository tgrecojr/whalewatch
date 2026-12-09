# Scan benchmark

Measures what scanning a set of popular public images costs: time per stage, CPU,
memory, scratch disk, SBOM size, and throughput with several scans at once. It is
a developer tool, run by hand. Reports are in `docs/benchmarks/`.

Scans go through the same `internal/scanning` code a worker uses, inside a Linux
container with fixed CPU and memory limits and no network. Image pulls are not
measured.

## Running it

Needs Docker and Python 3. Make a data directory holding:

- `db/` — a vulnerability data snapshot: `grype/`, `trivy/db/`, and `trivy/java-db/`
- `layouts/` — the images, which `fetch.py` downloads

```sh
python3 -I scripts/benchmark/fetch.py scripts/benchmark/images.txt DATA/layouts
python3 -I scripts/benchmark/run.py --data DATA --out docs/benchmarks
```

The images take about 9 GB and the databases about 7 GB, and both are held a
second time in the Docker volume `whalewatch-benchmark-data`. A full run takes the better part of an hour.

`run.py --help` lists the limits and a way to try a few images. `--keep-volume`
reuses the data already copied into the volume; leave it out after the data
changes.

## Comparing reports

Reports compare with each other when they use the same host, limits, image list,
and vulnerability data. The figures say how images and tool versions differ, not
how fast a production cluster will be.

`images.txt` pins every image by digest. The tool versions are pinned in the
`Dockerfile`.
