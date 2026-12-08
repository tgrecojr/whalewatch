# Experiment: what evidence do the scanners give for a clean result?

**Date:** 2026-12-08. A record of one run against the versions below; results change with tool and database versions.

## Question

The scan result design (`docs/intent/scan-result/scan-result-design.md`) reports an image clean only on positive evidence. Can Syft, Grype, and Trivy supply that evidence: operating system support, end of life, package coverage, and unread content?

## Setup

| Item | Value |
|---|---|
| Syft | 1.57.2 (Homebrew) |
| Grype | 0.122.1 (Homebrew), database schema 6.1.10 built 2026-12-08T06:21Z |
| Trivy | 0.77.0 (Homebrew), database updated 2026-12-08T13:05Z, Java database 2026-12-08T00:58Z |
| Host | macOS, arm64; images scanned as `linux/amd64` |
| Database size on disk | Grype 3.5 GB, Trivy 1.8 GB, Trivy Java 1.5 GB (6.8 GB per snapshot) |

Grype matches the Syft SBOM. Trivy reads the image. Update checks and Trivy telemetry are off during scans.

## Reproducing

```bash
W=$(mktemp -d); E=docs/experiments/scanner-evidence
GRYPE_DB_CACHE_DIR=$W/db/grype grype db update
trivy image --cache-dir "$W/db/trivy" --download-db-only --disable-telemetry
trivy image --cache-dir "$W/db/trivy" --download-java-db-only --disable-telemetry

bash $E/run-images.sh "$W" < $E/images.txt          # public images
python3 $E/make-fixtures.py "$W/fixtures"           # controlled images
bash $E/run-fixtures.sh "$W"
python3 $E/summarize.py "$W/out"; python3 $E/summarize.py "$W/outfx"
```

`images.txt` uses tags. The digests scanned in this run are listed below.

## Public images

Counts are raw tool matches, not merged findings.

| Image | Digest (amd64) | Packages | Grype | Trivy | Notes |
|---|---|---|---|---|---|
| `debian:trixie-slim` | `ab3b3c8c5159` | 78 | 205 | 220 | Trivy's extra 15 are `TEMP-` IDs |
| `debian:buster-slim` (EOL) | `32220ea48be7` | 84 | 135 | 67 | Trivy flags EOL; Grype does not |
| `alpine:3.19` (EOL) | `b58899f069c4` | 15 | 14 | 10 | Both flag EOL |
| `ubuntu:23.04` (EOL) | `ea1285dffce8` | 90 | 33 | 11 | Both flag EOL |
| `centos:7` (EOL) | `dead07b4d8ed` | 159 | 1790 | 1769 | Trivy flags EOL; Grype does not |
| `distroless/static-debian12` | `6d635b323e6a` | 5 | 0 | 4 | Trivy's four are Debian `DLA-` advisories |
| `chainguard/wolfi-base` | `6a3573125ca3` | 19 | 0 | 0 | |
| `archlinux:base` | `0324bd70c1c4` | 142 | 6 | 43 | Trivy reports no OS and skips the 137 OS packages |
| `opensuse/tumbleweed` | `8450376830af` | 123 | 0 | 0 | Grype cannot identify the distribution |
| `hello-world` | `d1a8d0a4eeb6` | 0 | 0 | 0 | No packages |
| `tomcat:10-jdk21` | `0a56fa9d3761` | 204 | 258 | 228 | 1 of 42 Java packages has version `UNKNOWN` |

## Controlled images

Each Debian fixture holds the same three old packages (`openssl`, `bash`, `zlib1g`).

| Fixture | Grype | Trivy | What it shows |
|---|---|---|---|
| Debian 12 | 132 | 133 | Control |
| Debian 99 (does not exist) | **0** | **0** | Both exit successfully. Trivy logs only "not on the EOL list" |
| Unknown distribution `acmelinux` | 0 | 0 | Trivy treats it as Debian 1.0; Grype warns on stderr |
| dpkg database, no `os-release` | 0 | 0 | Both warn only in logs |
| Debian 12, no package database | 0 | 0 | No packages cataloged |
| Debian 10 vs. 10.13 | 67 / 67 | 31 / 31 | Grype raises its end-of-life alert for `10` and not for `10.13` |
| `SUPPORT_END` in the past | no alert | no flag | The field is read by Syft and otherwise had no effect |
| Alpine 3.99 (does not exist) | **1023** | **0** | Grype matches against advisories from many other releases |
| Nested Java (jar, war, ear) | 24 | 24 | Both find all three copies |
| Truncated top-level jar | not reported | not reported | Syft records it as unknown; Trivy is silent |
| Truncated jar inside a war | not reported | not reported | **Neither tool records it at default settings** |
| Corrupt `package.json`, dpkg database | 0 | 0 | Syft records both; Trivy warns only about dpkg |

All 75 tool runs in the final set, including every failure case above, exited with status 0.

## Findings

1. **Silence is not evidence.** A successful exit with no findings occurs for releases and distributions the tools have no data for.
2. **Grype's database answers coverage directly.** `operating_systems` joined to `affected_package_handles` shows whether a release has advisories. Rolling releases carry the label `rolling` (`edge` for Alpine, `unstable` for Debian). `packages.ecosystem` lists the language ecosystems with data. Coverage is per release or ecosystem, not per package.
3. **End-of-life dates are in Grype's database** (`eol_date`, present for 240 of 265 releases). Grype's own alert is unreliable: it missed Debian 10.13 and CentOS 7. Trivy's `EOSL` flag was correct on all four end-of-life public images. Trivy's dates are built into the tool, and it does not flag a release it does not know.
4. **End-of-life images return findings.** All four tested (Debian, Alpine, Ubuntu, CentOS) did, so under the current design they are `VULNERABLE` and `INCOMPLETE`.
5. **Unread content comes from Syft only.** With `SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH=-1` it also records the truncated jar inside the war. Its `no package identified in …` entries are routine and distinct from read or parse failures.
6. **Trivy identifies Debian from `/etc/debian_version`**, Syft and Grype from `os-release`, so the tools can disagree on the distribution.
7. **The two tools name things differently.** For nested Java, Grype reports GHSA IDs and Trivy CVE IDs, and the paths differ: `/app/app.ear:web.war:WEB-INF/…` against `app/app.ear/web.war/WEB-INF/…`.
8. **Go matching is coarse.** Grype warns that Syft SBOMs carry no function symbols by default (`SYFT_GOLANG_CAPTURE_SYMBOLS`), which may produce false positives.
9. **Trivy sends usage data by default.** Adapters need `--disable-telemetry`.

## Ignore files in the working directory

`test-ignore-files.sh`, run 2026-12-08 with the versions above on the `deb12` fixture. One reported ID was listed in `.grype.yaml` and `.trivyignore` in the directory each tool ran from.

| Tool | Baseline | Ignore file present | Ignore file present, settings pinned |
|---|---|---|---|
| Grype | 132 | 131 (listed ID gone) | 132 |
| Trivy | 133 | 132 (listed ID gone) | 133 |

Both tools apply an ignore file found in their working directory, without being asked. Pinning is enough to stop it: Grype with `-c` naming an empty configuration; Trivy with `--config` and `--ignorefile` naming empty files. The script also gives each tool an empty home directory and removes inherited `TRIVY_`, `GRYPE_` and `SYFT_` variables.

## Ignore, VEX, and configuration files, one at a time

`test-image-ignore-files.py`, run 2026-12-08. Each file was placed alone inside an image (at `/`, at its working directory `/app`, and at `/root`), and separately in the directory the tools ran from. "Default" is no configuration options; "pinned" is explicit empty configuration and ignore files.

| File | Inside the image | Working directory, default | Pinned |
|---|---|---|---|
| `.grype.yaml`, `.grype/config.yaml` | No effect | Grype drops the listed ID | No effect |
| `.trivyignore` | No effect | Trivy drops the listed ID | No effect |
| `trivy.yaml` with a severity filter | No effect | Trivy drops 128 matches | No effect |
| `.syft.yaml`, `.syft/config.yaml` with an exclusion | No effect | Syft drops all 3 packages, so Grype reports nothing | No effect |
| `.trivyignore.yaml`, `openvex.json`, `.vex/openvex.json` | No effect | No effect | No effect |

A configuration file in the working directory can silently empty a scan. None of the files tried inside an image had any effect.

Run again the same day with `--oci`, with each image as an OCI layout directory: the same results. Nothing inside an image had any effect, and every pinned run was unchanged.

## Not tested

- Other file names, and other things in an image that a tool might read as instructions, such as embedded SBOMs.
- Inputs other than an image archive.
- Which releases Trivy's database covers.
- File permission errors, archive size and depth limits, and third-party packages installed from non-distribution repositories.
- Path formats with nested-archive cataloging enabled.
- Scan time, memory, and the cost of Go symbol capture.
- Representative production images.

## Decisions

| # | Question | Decision | Not chosen |
|---|---|---|---|
| 1 | How is an end-of-life OS expressed? | As a `HIGH` finding, so the outcome is `VULNERABLE`; the scan is also `INCOMPLETE` ([decision](../../intent/scan-result/decisions/end-of-life-as-finding.md)) | A completeness gap only |
| 2 | Where does end of life come from? | Grype database dates or Trivy's `EOSL`; either one counts | Grype's alert |
| 3 | Where do OS support and coverage come from? | Grype's database. A release only Trivy covers is treated as unsupported | Also reading Trivy's database |
| 4 | Matches for a release with no data (Alpine 3.99) | Kept, with `OS_UNSUPPORTED` | Discarding them |
| 5 | How is unread content detected? | Syft only, at maximum nested depth, ignoring `no package identified` entries | Parsing Trivy logs |
| 6 | A package with version `UNKNOWN` | Not covered, so the scan is `INCOMPLETE` | Listing it without affecting completeness |
| 7 | A Go binary's own unversioned main module | Exempt from decision 6 and listed in the result. Syft identifies it through `metadata.mainModule` | No exemption; exempting any application artifact |

## Estimated answers under these decisions

`assess-images.py` applied to the public images, same tool versions and databases:

| Answer | Images |
|---|---|
| `VULNERABLE`, `COMPLETE` | `debian:trixie-slim`, `distroless/static-debian12`, `archlinux:base` |
| `NO_KNOWN_VULNERABILITIES`, `COMPLETE` | `wolfi-base` |
| `VULNERABLE`, `INCOMPLETE` (end of life) | `debian:buster-slim`, `alpine:3.19`, `ubuntu:23.04`, `centos:7` |
| `VULNERABLE`, `INCOMPLETE` (unknown version) | `tomcat:10-jdk21` |
| `INDETERMINATE`, `INCOMPLETE` | `opensuse/tumbleweed` (unsupported), `hello-world` (no packages) |

Tomcat's unknown version is its bundled `sample.war`. Arch holds one unversioned package, the main module of the Go binary `/usr/bin/captree`, which is exempt (decision 7).

## Follow-up tools

- `assess-images.py IMAGES_FILE WORK_DIR` estimates the answer for your own images and counts each gap. Keep `WORK_DIR` outside the repository.
- `test-ignore-files.sh [WORK_DIR]` tests whether ignore files in the working directory hide matches, and whether pinned settings prevent it.
- `test-image-ignore-files.py [--oci] [WORK_DIR]` tries ignore, VEX, and configuration files inside an image and in the working directory.
