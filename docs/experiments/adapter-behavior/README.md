# Experiment: how the tools behave where the adapters depend on them

**Date:** 2026-12-08. A record of one run; results change with tool and database versions.

Syft 1.57.2, Grype 0.122.1, Trivy 0.77.0 (Homebrew, macOS arm64), databases as in [scanner evidence](../scanner-evidence/README.md). All images are built locally by the scripts here; none is pulled.

## Reproducing

`W` is a work directory outside the repository holding `db/grype` and `db/trivy`.

```bash
E=docs/experiments/adapter-behavior
bash $E/build_go.sh "$W/go"
python3 $E/make_images.py "$W/fx" "$W/go/bin/tagged"
export SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH=-1
for t in "$W"/fx/*.tar; do syft scan "docker-archive:$t" -q -o "syft-json=${t%.tar}.syft.json"; done
python3 $E/show.py "$W/fx" paths lockfiles healthy
python3 $E/os_resolution.py "$W/fx/healthy.syft.json" "$W/db/grype" "$W/osmap"
bash $E/concurrency.sh "$W/db" "$W/fx/paths.tar" "$W/fx/paths.syft.json" "$W"   # macOS only
```

Grype and Trivy runs over the images, and the database queries, use the commands in the scanner evidence experiment and `sqlite3` on Grype's `vulnerability.db`.

## 1. Operating system support and coverage

**Matches are not evidence of support.** One old `openssl` package, by claimed distribution:

| Claimed | Grype matches |
|---|---|
| Debian 12 / Debian 99 / Debian with no version | 116 / 0 / 536 |
| Ubuntu 24.04 / 24.99 / `24` | 80 / 115 / 115 |
| Alpine 3.99 (does not exist) | 956 |
| Gentoo | 111, from Red Hat data |
| Linux Mint, Kali, made-up distribution | 0, with a warning on stderr only |

- `operating_systems` rows joined to `affected_package_handles` say which releases have advisories. Precision differs by family: major and minor for Alpine, Azure Linux, Mariner, Photon and Ubuntu (minor stored as `4` for `.04`); major for Amazon Linux, Debian, Fedora and Oracle; both for Red Hat and SLES; a label for rolling releases and Debian `unstable`.
- `operating_system_specifier_overrides` maps names: CentOS, Rocky, AlmaLinux, Scientific and Gentoo to Red Hat; Raspbian to Debian; `ol`, `amzn`, `arch` and others to database names. AlmaLinux has its own rows, with end-of-life dates and no advisories.
- Red Hat 8's end-of-life date is 2029-05-31. CentOS 8 ended earlier, and only Trivy's `EOSL` says so (also correct for CentOS 7; absent for CentOS 9).
- Language ecosystems with data: npm, python, java-archive, php-composer, dotnet, go-module, gem, rust-crate, hex, swift, github-action, dart-pub, cpan (5 rows), Bitnami.
- `binary` packages are matched only by CPE (Grype's stock matcher). Without a CPE there are no matches. A product the database has never heard of cannot be told from one with no vulnerabilities except by its absence from `cpes`.

## 2. Damaged files

Syft exits 0 in every case. "Recorded" means an entry in the file's `unknowns`.

| Damaged item | Syft |
|---|---|
| `package.json`, composer `installed.json`, .NET `deps.json`, dpkg, apk and rpm databases | Recorded |
| Truncated jar, zip, tar.gz; truncated jar inside a war | Recorded (`unable to extract archive`) |
| Truncated Go binary | Recorded, beside routine `no package identified` entries |
| **Garbage gemspec, Python `METADATA`, Arch package database** | **Silent** |
| **A `.jar` that is not a zip** | **Silent** |

Trivy logged nothing about the six damaged files whose logs were examined. A jar with the zip encryption flag set was still read; real encryption was not tested.

**Image scans read installed packages, not lockfiles.** From `package-lock.json`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `Gemfile.lock`, `Cargo.lock`, `go.mod`, `composer.lock` and `pom.xml`, Syft cataloged nothing and Trivy only `Cargo.lock`.

## 3. Names, versions and paths

| Topic | Syft / Grype | Trivy |
|---|---|---|
| Nested path | `locations[].accessPath`: `/app/app.war!/WEB-INF/lib/x.jar`; `path` names only the outer file | `FilePath`: `app/app.war/WEB-INF/lib/x.jar` (no leading slash, no `!`) |
| Location of .NET, composer, Go binary packages | In `locations` | In the result's `Target`, not on the package |
| OS package version | `1.1.0-1` | `Version` `1.1.0`, release held separately |
| Go standard library | `go1.27.4` | `v1.27.4` |
| Maven name | Artifact only; group in purl and metadata | `group:artifact` |
| Locally replaced Go module | `example.com/dep`, `UNKNOWN` | `../dep`, no version |
| Jar inside `.zip` or `.tar.gz` | Found | Not opened |

A war whose file name differs from its `pom.properties` artifact yields two Syft packages at one location: the identified one, and one named after the file with version `UNKNOWN`.

## 4. Go main module versions

| Build | Syft version of the main module |
|---|---|
| No version control, or `-buildvcs=false` | `UNKNOWN` |
| In a git repository | Pseudo-version, `+dirty` when modified |
| `-ldflags "-X main.version=9.9.9"` | `v9.9.9`, taken from the flag |

`(devel)` never appears in Syft output. A build of a tagged commit still carried a pseudo-version here, so released tags are untested.

## 5. Sharing one database

32 concurrent processes against one read-only copy:

| Tool | Same matches as a single run | Database files |
|---|---|---|
| Trivy (including a jar that needs the Java database) | 32 of 32 | Unchanged |
| Grype | 32 of 32 | Unchanged |

Trivy ran with `--cache-backend memory` and `--skip-db-update`. A single run on a tiny image peaked at 113 MB (Trivy) and 81 MB (Grype).

## 6. Java archives without Maven metadata

Published jars from Maven Central, checked against their published SHA-1: `jackson-databind` 2.9.0, `xstream` 1.4.5, `snakeyaml` 1.26, `spring-beans` 5.3.17 and `spring-web` 5.2.0.RELEASE. The first three carry `pom.properties`; the Spring jars do not. `identify_jars.py JAR_DIR TRIVY_DB_DIR GRYPE_DB_DIR WORK_DIR` puts them loose, inside a war, and one under another name, in an image.

- Trivy's Java database (`indices` joined to `artifacts`) found all five by SHA-1, with the correct group, artifact and version.
- Syft records the SHA-1 of every jar, including nested ones.
- Without `pom.properties`, Syft derives a group from other clues, and its output does not say whether it did so from evidence:

| Jar | Syft's group | Grype matches |
|---|---|---|
| `spring-beans`, `spring-web` | Correct | 2, 8 |
| `jackson-databind`, `xstream` with `META-INF/maven` removed | Correct | 74, 36 |
| `snakeyaml` with `META-INF/maven` removed | `org.yaml.snakeyaml` (correct: `org.yaml`) | 0 (correct name: 7) |
| `spring-beans` renamed `library.jar` | `library` | 0; 2 with the looked-up name |

A jar altered in any way has a new SHA-1 and is not found.

## Not tested

- Linux, which production uses; concurrency over long periods or with large images.
- Real RPM databases, real encrypted archives, permission errors, archive size limits.
- Representative production images.
