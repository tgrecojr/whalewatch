# Experiment: how the tools behave where the adapters depend on them

**Date:** 2026-12-08. A record of one run; results change with tool and database versions.

Syft 1.57.2, Grype 0.122.1, Trivy 0.77.0 (Homebrew, macOS arm64), databases as in [scanner evidence](../scanner-evidence/README.md). Images are built locally by the scripts here, except that `distro_names.sh` and `concurrency_linux.sh` pull public images. The scripts of sections 7 to 12 state their usage at the top.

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

## 7. Reading an OCI layout

`oci_images.py`, `scan_layout.sh` and `show_layout.py` build a three-layer layout with gzip layers and scan it with the pinned settings.

- Syft reads it with `oci-dir:`, Trivy with `--input DIR`, and Grype from Syft's JSON. A file removed by a later layer is reported by neither.
- Syft and Grype identify layers by diff ID only. Trivy gives both the manifest digest and the diff ID. The manifest's layers and the configuration's diff IDs correspond by position.
- Paths agree after the documented translation for jars, nested and unpacked wars, npm, Python metadata and egg directories, and gemspecs, including default gems.
- **A zipped `.egg` differs:** Syft gives `x.egg!/EGG-INFO/PKG-INFO`, Trivy `x.egg`.
- An unpacked war's own Maven metadata is read by neither; the libraries in it are.
- Files inside a layout had no effect on a scan's settings ([scanner evidence](../scanner-evidence/README.md)).

## 8. Java archives

`java_extensions.py`, `archive_depth.py` and `renamed_jars.py JAR_DIR`.

- Syft reads as Java: `jar war ear par sar nar jpi hpi kar lpkg rar far`, in lower case only. It does not read `.JAR` or `.War`; Trivy does. A valid `.far` also yields a package of type `UnknownPackage`.
- At depth `-1`, a file that only has such a name is silent, inside or outside an archive. A truncated one is recorded. A `.egg` behaves the same.
- At the default depth, Syft already opens nested jars (20 levels here) and jars in zips, not jars in `tar.gz`. A non-archive `.jar` at the top level is recorded. At `-1`, `tar.gz` is opened, Java nesting stops at 16 levels and says so.
- A group from Maven metadata is in `metadata.pomProperties.groupId` or `metadata.pomProject.groupId` (filled from the parent when the project states none). A group guessed from the manifest is only in the package URL.
- A published jar renamed `app.jar` or `ROOT.war` yields one package. One with `pom.properties` keeps its name; one without takes the filename, and its SHA-1 is unchanged. An archive with only synthetic Maven metadata under an unrelated filename also yielded a second, unversioned package named after the file.
- `GRYPE_MATCH_JAVA_USING_CPES` is false by default, so Java matches do not use CPEs.
- The Java database has a unique index on SHA-1 (17.3 million rows).

## 9. Distribution names

`distro_names.sh`, on public base images.

| Distribution | Syft `ID`, release | Trivy family, release |
|---|---|---|
| Red Hat UBI | `rhel` 9.9 | `redhat` 9.9 |
| AlmaLinux | `almalinux` 9.9 | `alma` 9.9 |
| Oracle | `ol` 9.9 | `oracle` 9.9 |
| Amazon Linux 2023 | `amzn` 2023 | `amazon` `2023.12.20261127 (Amazon Linux)` |
| Amazon Linux 2 | `amzn` 2 | `amazon` `2 (Karoo)` |
| CBL-Mariner | `mariner` 2.0 | `cbl-mariner` 2.0 |
| Scientific Linux | `scientific` 7.9 | `redhat` 7.9 |
| Arch | `arch` | none detected |

Rocky, Fedora, Photon, Azure Linux, SLES, Wolfi, Debian, Ubuntu, Alpine, CentOS and openSUSE Tumbleweed use the same names. The Chainguard `static` image identifies itself as `wolfi`.

## 10. GitHub advisories and CVEs

Of the GHSA IDs in Grype's `vulnerability_aliases` that have a CVE alias, all 33,590 have exactly one. All 224 distinct GHSA matches in the scans here related to exactly one CVE.

## 11. Healthy files

The only `unknowns` from the public images of [scanner evidence](../scanner-evidence/README.md) say that no package was identified. Healthy zips, an empty zip, a `tar.gz`, a resources-only jar and the published jars recorded nothing.

## 12. Sharing one database on Linux

`concurrency_linux.sh`: 32 concurrent containers (arm64, 10 CPUs, Docker Desktop), one read-only volume, no network, scanning `tomcat:10-jdk21`.

| Tool | Identical to a single run | Single run | 32 together | Database files |
|---|---|---|---|---|
| Grype (from the image) | 32 of 32, 258 matches | 6 s | 46 s | Unchanged |
| Trivy | 32 of 32, 228 matches | 2 s | 18 s | Unchanged |

## 13. Partly readable files

`partial_files.py`, with `unknowns.remove-when-packages-defined` true (Syft's default) and false.

| Case | Default | `false` |
|---|---|---|
| apk database with a damaged entry between two good ones | Both packages, **error dropped** | Both packages, error recorded |
| dpkg status with a damaged entry, or cut short | Readable packages, silent | The same |
| War with a truncated jar inside; bad `installed.json` or `package.json` | Recorded | Recorded |

With `false`, eight healthy public images and the layout of section 7 recorded only `no package identified` entries.

## 14. Configuration and conversion

- Each tool accepts its settings as JSON in its configuration file. `syft config --load`, `grype config --load` and `trivy image --config FILE --generate-default-config` show the effective values.
- Grype's JSON output declares no format version, only the Grype version in `descriptor.version`.
- `syft convert` turns edited Syft JSON into CycloneDX 1.7 keeping the edited name, version and package URL, with the artifact ID in each `bom-ref`. The artifact's CPEs are carried over unchanged.

## 15. Files the tools leave when they fetch a database

`grype db update` with `GRYPE_DB_CACHE_DIR` set, and `trivy image --cache-dir ... --download-db-only` and `--download-java-db-only`, on 2026-12-09, into an empty directory:

| File | Size | Notes |
|---|---|---|
| `grype/6/vulnerability.db` | 3.8 GB | `db_metadata` holds `build_timestamp` (2026-12-09 06:24:53), and the schema 6.1.10 |
| `grype/6/import.json` | 270 bytes | |
| `grype/6/last_update_check` | 20 bytes | Written by the update check |
| `trivy/db/trivy.db`, `trivy/db/metadata.json` | 2.0 GB, 148 bytes | `Version` 2, `UpdatedAt`, `NextUpdate`, `DownloadedAt` |
| `trivy/java-db/trivy-java.db`, `trivy/java-db/metadata.json` | 1.6 GB, 150 bytes | `Version` 1 |

Nothing else was written. Grype (`dir:` scan, auto-update, update check and age validation off) and Trivy (`fs` scan, `--skip-db-update`, offline, memory cache) both ran against a read-only copy of these directories without `last_update_check`, and wrote nothing to them. The Trivy database's default repositories were `mirror.gcr.io/aquasec/trivy-db:2` and then `ghcr.io`. Downloading the 1 GB Java database took about 7 minutes at about 2.5 MiB/s from the default repository.

## Not tested

- Concurrency over long periods, or on production hardware and storage.
- Real RPM databases, real encrypted archives, permission errors, archive size limits.
- Representative production images, including how often Java archives are unconfirmed or unversioned.
