---
parent: high-level-design
prefix: SCAN
---

# Scanning

## Context and Design Philosophy

This component runs Syft, Grype, and Trivy against one image and turns what they produce into the cataloger report and adapter reports that the [scan result](../scan-result/scan-result-design.md) defines. The tools are built for people at a terminal: they read settings from their surroundings and exit successfully when they have checked nothing. Each run is therefore given a controlled environment, and success is judged from the output.

This component owns:

- how each tool is run, confined, limited, and judged to have succeeded
- translating each tool's names, versions, paths, and values
- confirming the identity of Java archives
- reading the Grype database for operating system support and package coverage

Pulling and unpacking images, distributing databases, job lifecycle, merging, and storing the SBOM belong to other components. The behavior relied on here is recorded in [scanner evidence](../../experiments/scanner-evidence/README.md) and [adapter behavior](../../experiments/adapter-behavior/README.md).

## Inputs and Order

| Input | From |
|---|---|
| The image as a local OCI layout, one platform | Registry access |
| A pinned snapshot directory: the Grype database under `grype/`, the Trivy and Trivy Java databases under `trivy/`, each laid out as the tool's cache directory | Database distribution |
| An empty scratch directory for this scan | Worker |
| The scan deadline | Job lifecycle |
| The scan ID, correlation ID, and attempt number, for logs | Job lifecycle |
| A function to call as each stage starts | Worker |

A scan returns the cataloger report, one report from each configured adapter with the names of the adapters configured, any scan-wide failures, the CycloneDX SBOM, how long each stage took, and whether the worker was at fault. It does not return an error: every failure is stated in a report. The worker is at fault when a tool could not be started or confined, its binary is no longer the one verified, its working files could not be prepared, or the snapshot's databases could not be read. A scanner given a damaged database fails like any other tool, so after an adapter fails its databases are checked: the Grype database must open, and each Trivy database's file must be present with readable metadata.

The stage function is called before cataloging starts and before each adapter that runs. The tool versions read when the worker starts are available to it before any scan. Merging the reports, storing the SBOM, retrying, and removing the scratch directory belong to the worker.

The cataloger runs first, including Java identification. The Grype and Trivy adapters then run in parallel. If cataloging fails, Grype is `NOT_RUN`, since it matches the SBOM, and Trivy still runs.

Cataloging is one step: Syft, the file index, Java identification, and writing the CycloneDX document share its time limit, and if any of them fails the cataloger is `FAILED` and gives no packages, operating system, unread items, or SBOM.

A step that panics is `FAILED`, an `error.internal` event is logged, and the rest of the scan goes on: for the cataloger that means Grype is `NOT_RUN` and Trivy runs, and for an adapter that the other adapters are unaffected. The reports are built from what images and tools supply, so a defect met while reading one must cost one step and not the worker.

### Adapters

A scan is built from a list of adapters. Each adapter states its name, whether it claims coverage, the databases it depends on, whether it needs the cataloger's document, how to run, and how to tell whether its databases are still readable. The scan itself knows none of them by name: it runs whatever the list holds, and adding a scanner is adding an adapter to the list. The list is Grype, then Trivy.

## Running a Tool

| Concern | Rule |
|---|---|
| Binary | A configured absolute path. Its digest is checked when the worker starts; on a mismatch the worker does not start. Its version, which every report states, is read from the binary at the same time; a binary that cannot give one stops the worker too. Before every run the file is compared with the one verified (see [The binary that runs](#the-binary-that-runs)). |
| Confinement | Every tool process is confined by the kernel to the files its run needs and to no network (see [Confinement](#confinement)). |
| Arguments | Built by the worker. No value taken from inside an image becomes an argument. |
| Working directory | New and empty for each run, never one holding image files. |
| Home and temporary directories | New and empty, inside the scan's scratch directory. |
| Environment | Built from a fixed list. Nothing is inherited, so no `SYFT_`, `GRYPE_`, or `TRIVY_` setting and no credential reaches a tool. |
| Configuration | An explicitly named configuration file written by the worker, holding only the settings below, and an empty ignore file for Trivy. Without these, a tool applies configuration it finds in its working directory, which can silently empty a scan. |
| Output | Written to a file in the scratch directory. The tool is killed as soon as the file passes the size limit. Standard output and error are discarded: they are never inherited, kept, or logged. |
| Time | Each step has its own limit and also ends at the scan deadline. The whole process group is killed. |

### The binary that runs

The digest is checked once, when the worker starts, and the file's identity (device, inode, size, modification time, and change time) is recorded with it. Before each run the file at the path is compared with that identity, and a file that differs is not run: the step is `FAILED` with `TOOL_UNAVAILABLE`, and the worker is at fault.

This does not prove that the bytes executed are the bytes hashed: between the comparison and the kernel opening the file there is an instant in which the file could be replaced. The design relies on that being out of reach rather than on closing it. The binaries are in the image's read-only root filesystem, the worker does not run as root, and a tool is confined to its own run's directory, so nothing a scan runs can write to them. What the comparison adds is that a binary replaced by any other means, such as a writable mount put over the path, is noticed at the next run and not only at the next restart.

### Confinement

A tool reads files chosen by whoever built the image, so a flaw in a tool is a way into the worker, which holds registry and database credentials. Every tool process that is given an image, or a document made from one, is therefore confined with Landlock before it starts. (Asking a verified binary for its version, when the worker starts, gives it nothing of an image's.)

| | Allowed |
|---|---|
| Read and execute | The tool's own binary |
| Read | What the run is given: the image layout for Syft and Trivy, the cataloger's document for Grype and for the conversion to CycloneDX, and that tool's part of the snapshot (`grype/` or `trivy/`) |
| Read and write | The run's own directory in the scan's scratch directory, which holds its working, home, and temporary directories, its configuration, and its output |
| Network | No socket of any kind: no TCP, Multipath TCP, UDP, or Unix socket, and none made through `io_uring` |

Everything else in the filesystem is denied, which includes `/proc`, and with it the worker's environment and memory, the other tool's run, other attempts' files, and the service account token. Landlock also keeps a confined process from tracing a process outside its confinement.

The kernel judges a file by where it is, not by the path that led to it. A database that a tool's part of the snapshot reaches through a symbolic link to somewhere else is therefore denied, so a snapshot holds its databases as files beneath its own directory. Hard links are files where they are linked, and are read.

**How.** Landlock confines the calling thread and what it later starts, so a tool cannot be confined from the outside. The worker starts its own binary again in a launcher mode; the launcher applies the rules to itself and then replaces itself with the tool. The launcher is given the rules as an argument and inherits only the tool's environment.

**Fail closed.** Confinement needs Landlock ABI 4, which is the first that can deny TCP, and a kernel that can filter system calls. A worker on a kernel without either, on a kernel where Landlock is not enabled, or built for an operating system other than Linux, is not ready: it logs `worker.not_ready` with the reason `CONFINEMENT_UNAVAILABLE`, claims no job, and scans nothing. No setting turns confinement off. The scanning code is given its confiner by the worker process, and the only one a worker process can supply is the Linux one; tests supply their own. When the worker cannot build a run's confined command, the tool is not started: the step is `FAILED` with `TOOL_UNAVAILABLE`, and the worker is at fault. A launcher that cannot apply the rules it was given ends without starting the tool, and the step is `FAILED` as for any tool that exits with an error.

**What a newer kernel adds.** The launcher asks for everything the kernel offers above ABI 4 and accepts what it gets: from ABI 6, no signal to a process outside the confinement and no connection to an abstract Unix socket outside it; from ABI 10, no UDP.

**Sockets.** Landlock's TCP rules do not cover Multipath TCP, which a kernel that has it enabled offers in place of TCP to any program that asks, and before ABI 10 nothing in Landlock covers UDP. So the launcher also installs a system call filter, after the Landlock rules and before it becomes the tool, that refuses `socket` for every address family and refuses `io_uring_setup`, through which a socket can be made without that call. The filter applies to every thread, is inherited by everything the tool starts, and cannot be removed. A tool given an image needs no socket: it reads files and writes files. A call made through another architecture's system call table ends the process, since the filter names calls by the numbers of the architecture the worker was built for. A worker whose kernel cannot install such a filter is not ready, as for a kernel without Landlock. The tools the updater runs are not confined (see [Deferred](#deferred)).

### Settings

| Tool | Setting | Why |
|---|---|---|
| Syft | Nested archive depth `-1` | By default Syft opens nested Java archives but not, for example, `tar.gz`. `-1` is its deepest general setting, 16 levels; anything deeper is reported unread. |
| Syft | Nested archive content: at most 128 MiB held in memory and 4 GiB on disk | A file of a few kilobytes can declare gigabytes of content. These are provisional values; see [Nested archive limits](#nested-archive-limits). |
| Syft | Application update check off | No network. |
| Syft | The .NET lockfile cataloger (`dotnet-packages-lock-cataloger`) off | A `packages.lock.json` names what a build might use, not what is installed. |
| Syft | Unknowns kept for files that also yield packages | By default Syft drops a file's read errors when it found any package there, which would hide a partly damaged package database. |
| Grype | Database auto-update off; application update check off | No network, and the snapshot is fixed. |
| Grype | Database age validation off | By default Grype fails once its database is five days old. Stale data is scanned and reported as a gap instead. |
| Trivy | Database and Java database updates off, VEX repository update off, offline scan, version check off, telemetry off | No network. |
| Trivy | No persistent scan cache; vulnerability scanning only; list all packages | Runs stay independent, and package identities are needed. |
| Trivy | `packages.lock.json` and `packages.config` skipped | They name what a build might use, not what is installed. |

A test compares each tool's effective configuration with this table, so that a changed default is noticed. It also checks the defaults the design relies on without setting them, since a release that changed one would change what a scan reports:

| Tool | Default relied on |
|---|---|
| Syft | No Java network lookups (`java.use-network`), no remote license search in any ecosystem, no path excluded (`exclude`), and binary packages that an OS package owns left out (`package.exclude-binary-overlap-by-ownership`) |
| Grype | No ignore rule of the user's (`ignore`), no path excluded (`exclude`), and no lookup in external sources (`external-sources.enable`) |
| Trivy | Every severity reported (`severity`), unfixed vulnerabilities reported (`ignore-unfixed`), no status ignored (`ignore-status`), OS and library packages both scanned (`pkg-types`), and no directory skipped (`skip-dirs`) |

#### Nested archive limits

Syft holds the content of nested archives in memory up to one limit and then on disk up to another. Its defaults are 2 GiB and 100 GiB. Content that fits in neither is left out, and Syft records that the archive was cataloged only in part, so it is reported unread and the result is incomplete.

The two values are a first baseline, taken with Syft 1.57.2 on 40 public images (`scripts/benchmark/images.txt`):

| Memory limit | Peak memory on `golang:1.25-alpine` | Packages and errors on the other images |
|---|---|---|
| 2 GiB (default) | 3.9 to 4.7 GiB | the reference |
| 128 MiB | 0.7 to 0.9 GiB | the same on all |
| 16 MiB | 0.3 GiB | packages lost from Jenkins and Elasticsearch |

The memory peak comes from files in Go's own test data, tar archives of at most 6 KiB that declare far larger content. With a 128 MiB memory limit, none of the images measured needs the disk limit for a result to match the reference.

**These values need further baselining and are to be revisited:** with images from real release pipelines, with the memory and disk given to a worker, and after a Syft upgrade. 40 public images do not show how large a legitimate nested archive can be, and the 4 GiB disk limit has not been reached by any of them. They bound only nested archive content, not what a scan uses in all.

A run **succeeds** only if the process exits with status 0 within its limits and its output is present, within the size limit, parses completely, and declares a format version this build understands. Grype's output declares only the Grype version, so a build accepts the minor version it was tested with; Trivy's declares a schema version and the Trivy version, and a build requires both the schema and the minor version it was tested with.

An adapter's run must also **show what it read**, since a tool that read the wrong thing, or nothing, exits just as well:

| Tool | Its output must |
|---|---|
| Grype | Hold a `matches` list, even an empty one. State, in `distro`, the distribution and release the cataloger gave it, for a distribution in the [support table](#operating-system-support): Grype's own name for the distribution, and the release exactly. State, in `descriptor.db.status`, a database that Grype found valid and whose build time is the one the report declares. |
| Trivy | State that the artifact is a container image, and list, in `Metadata.DiffIDs`, exactly the layers of the image's configuration, in order. An image whose configuration the worker cannot read cannot be compared, and fails the adapter too. `Results` may be absent: Trivy leaves it out when it found no package. |

A run that does not is `FAILED`, with a detail saying that the output does not show what was read. A finding with no vulnerability ID makes either tool's output invalid. Anything else is `FAILED`, except that an adapter out of time is `TIMED_OUT`, stating whether its own limit or the scan's ran out. An adapter report that is not `SUCCEEDED` carries a short detail naming the cause, with no tool output in it.

## Cataloger

Syft reads the image and writes its own JSON. After Java identification, that JSON is the source of the report, Grype's input, and the stored CycloneDX SBOM. The document can be hundreds of megabytes, so it is decoded once, into the form the report is built from; it is decoded a second time, into a form that can be written back, only when Java identification renames a package. Nested archives are examined to 16 levels. Syft's default catalogers for images are used, which read installed software and not lockfiles.

The cataloger's time limit covers Syft, the file index, and Java identification. A cataloger report has no timed-out status: a cataloger out of time is `FAILED`. When the scan deadline is what stopped it, or kept it from starting, this component also gives the merger a `SCAN_TIMEOUT` failure.

### File index

The cataloger lists every file of the image's final filesystem from the layer archives, applying deletions, without extracting contents. The one exception is a small SQLite rpm database, which is kept so that it can be checked for being empty (see [Report](#report)). Syft's output cannot answer whether a file exists that produced nothing. Layers may be uncompressed, gzip, or zstd. A layer that cannot be read fails cataloging, since a partial list would hide files.

The index decides the following. Symbolic links are followed within the image's filesystem for release files and package databases.

- **Release file.** Present when `/etc/os-release`, `/usr/lib/os-release`, `/etc/lsb-release`, `/etc/debian_version`, `/etc/alpine-release`, `/etc/redhat-release`, `/etc/centos-release`, `/etc/system-release`, or `/etc/arch-release` exists.
- **Operating system package database.** Present when the index holds a dpkg status file or `status.d` entry (the `.md5sums` files beside the entries are not entries), an apk installed database, an rpm database (`Packages`, `Packages.db`, or `rpmdb.sqlite`) under `/var/lib/rpm` or `/usr/lib/sysimage/rpm`, or a pacman local record, or when Syft cataloged any OS package.
- **Database readable.** Only when the database is present, no read error for it is an unread item, and, for a distribution in the [support table](#operating-system-support), at least one OS package of that distribution's type was cataloged. An empty apk database leaves no error.
- **Silently skipped files.** Each of these that has neither a package located at it nor a read error is an unread item:

| Kind | Paths |
|---|---|
| Gemspec | `**/specifications/**/*.gemspec` |
| Python metadata and eggs | `**/*.dist-info/METADATA`, `**/*.egg-info/PKG-INFO`, `**/*.egg-info` files, `**/*.egg` files |
| Arch package record | `/var/lib/pacman/local/*/desc` |
| Java archive | `.jar`, `.war`, `.ear`, `.par`, `.sar`, `.nar`, `.jpi`, `.hpi`, `.kar`, `.lpkg`, `.rar`, `.far`, in any letter case |

A package located inside an archive or egg counts as located at it. These are the Java archive extensions throughout this design. A file of another format with one of them, such as a RAR archive, has not been read and counts as unread.

A partly damaged dpkg status file is not detected: Syft returns the packages it could read and records nothing.

The silent-skip check covers files in the image's filesystem, not files inside archives. A damaged archive nested in another is still recorded by Syft; a file there that only has an archive's name is not.

### Java identification

Without Maven metadata, Syft derives a Java archive's group from other clues. The guess is often right and sometimes wrong, and its output does not say which. A Java package's identity is **confirmed** when:

1. its archive holds Maven metadata (`pom.properties` or `pom.xml`) naming the group, which Syft records in `metadata.pomProperties.groupId` or `metadata.pomProject.groupId`, or
2. the archive's SHA-1, which Syft records for nested archives too, is in the snapshot's Trivy Java database.

For the second, the database's group, artifact, and version replace Syft's in the package's name, version, and package URL. The CPEs Syft made from the old name are removed, so that no other tool matches on them. The CycloneDX component carries the property `whalewatch:identity` with the value `java-db`. Maven metadata, where present, is not overridden.

An unconfirmed package keeps Syft's names, so that matches on them are reported and merge across scanners, but it is not covered. If the Java database cannot be read, no identity is confirmed by it, and an `error.internal` event with the code `DATABASE_UNREADABLE` is logged, since the stage itself still succeeds.

### Exemption marks

The cataloger marks the packages that may be exempt from coverage; the [scan result design](../scan-result/scan-result-design.md) says when a mark takes effect. A package has at most one mark, the first that applies:

| Mark | Package | Accounted for by |
|---|---|---|
| `WINDOWS_BINARY` | Found by `pe-binary-package-cataloger`, in an image whose configuration states the operating system `linux` | Nothing |
| `OS_PACKAGE_FILE` | A Java archive of unconfirmed identity, each of whose locations is a file that a cataloged OS package lists | That OS package |
| `JAVA_RUNTIME_FILE` | A Java archive of unconfirmed identity, each of whose locations is a file under `lib/` or `jre/lib/` beside the `release` file of a runtime found by `java-jvm-cataloger` | That runtime |

A package found inside another archive is not a file in these terms, so a library bundled within an archive is never marked as a Java file. Syft finds .NET libraries with a different cataloger, so they are not marked as Windows binaries.

### Report

- Packages are Syft's artifacts. File and operating system components are not packages.
- Unread items are Syft's `unknowns`, except those saying that no package was identified and the false alarms below, plus the silently skipped files. An unknown says that no package was identified only when it is Syft's own label for that, `unknowns-labeler: no package identified`: the same words inside another cataloger's error, which can quote a file's name, do not hide the error. Each path is reported once for each reason. An item's reason names only the Syft cataloger that failed: Syft's message can quote the damaged file, and the reason is returned in the result.
- Some Syft errors on healthy images leave nothing unexamined. Each is ignored only where all of its conditions hold, so that the same cataloger failing anywhere else is still reported:

  | Syft cataloger | Ignored when | Why nothing is missed |
  |---|---|---|
  | `dpkg-db-cataloger` | The file is a `.md5sums` file in `/var/lib/dpkg/status.d` | It is a checksum list and declares no package |
  | `linux-kernel-cataloger` | The file is `/etc/sysconfig/kernel` | It is a settings file, not a kernel |
  | `elf-binary-package-cataloger` | The package note is followed by a NUL character that Syft cannot parse, and a cataloged OS package lists the file | The OS package accounts for the file |
  | `file-executable-cataloger` | The machine type is unrecognized and is `0xfd1d` or `0xd11d`, and the file is a location of a cataloged `dotnet` package | These are .NET libraries precompiled for Linux on x64 and arm64, and their package accounts for them |
  | `cargo-auditable-binary-cataloger` | The file format is unknown, and the same file meets the `file-executable-cataloger` conditions above | It is that .NET library, not a Rust program |
  | `rpm-db-cataloger` | It could determine no packages from an `rpmdb.sqlite` in `/var/lib/rpm` or `/usr/lib/sysimage/rpm` that is shown to be empty, and cataloged `rpm` packages were read from another rpm database | An empty second database declares no package |

  An rpm database is shown to be empty when it is at most 1 MiB, no `-wal` file beside it holds data, and its `Packages` table exists and has no rows. The worker copies it into the scan's scratch directory under a name of its own choosing and reads it there. The file is the image author's, so it is opened read-only with SQLite's schema trust off, and it is not read at all if its schema holds a virtual table, a view, or a trigger, which are the ways a database file makes the reader run something. A database that cannot be shown to be empty is reported.
- The operating system family and release are the distribution's `ID` and `VERSION_ID`, with release file and package database facts from the file index.
- A Go package whose name equals its binary's main module path is marked as the main module.

## Translation

The cataloger and both adapters produce package identities in one form, so that the same package from two tools matches.

| Part | Rule |
|---|---|
| Type | Syft and Grype: `java-archive` and `jenkins-plugin` to `maven`, `python` to `pypi`, `go-module` to `golang`, `php-composer` to `composer`, `dotnet` to `nuget`, `rust-crate` to `cargo`, `dart-pub` to `pub`, `binary` to `generic`; `deb`, `rpm`, `apk`, `alpm`, `npm`, `gem`, `hex`, `swift` unchanged; any other keeps its own name. Trivy's types are mapped to the same set. |
| Name | Maven names are `group:artifact`. For the cataloger and Grype the group comes from Maven metadata, else the Java database, else Syft's package URL (see Java identification); Trivy's group and artifact are its own. |
| Version | OS package versions include epoch and release, which Trivy reports in separate fields. The Go standard library's leading `go` is removed. Empty and `UNKNOWN` mean unknown. |
| Location | Syft and Grype: the access path of each location marked as primary evidence, or of every location when none is marked. The access path names a file inside an archive; the plain path names only the outer file. Trivy: the package's file path, or the result target for .NET, composer, and Go binary packages; a leading `/` is added. |
| Archive separator | Trivy writes none. Its path takes the cataloger's spelling when removing every `!` from a cataloger path gives the same string; otherwise `!` is added after each segment ending in a Java archive extension that is followed by more path. For a zipped egg, Trivy names the `.egg` file and the cataloger `<egg>!/EGG-INFO/PKG-INFO`; Trivy's location takes the cataloger's spelling. |

Operating system families use the `ID` of `os-release`. Trivy's `redhat`, `alma`, `oracle`, `amazon`, and `cbl-mariner` are mapped to `rhel`, `almalinux`, `ol`, `amzn`, and `mariner`; its other names are the same. Trivy's release is cut at the first space, since it appends names such as `2 (Karoo)`.

Trivy's OS packages take their type from the family Trivy names: `deb` for `debian` and `ubuntu`; `apk` for `alpine`, `wolfi`, and `chainguard`; `alpm` for `arch`; `rpm` for `redhat`, `centos`, `rocky`, `alma`, `oracle`, `amazon`, `fedora`, `sles`, `opensuse`, `opensuse-leap`, `opensuse-tumbleweed`, `photon`, `cbl-mariner`, and `azurelinux`. A family not listed keeps its own name as the type, so that its packages are never taken for another distribution's.

- **Architecture and package URL** are passed through as the tool reports them.
- **Fix states** are mapped by each adapter to the result's vocabulary, as the [scan result design](../scan-result/scan-result-design.md#severity-and-fix-state) lists, and passed through beside it.
- **Names are each tool's own.** Apart from the archive separator, the Trivy adapter takes nothing from the cataloger's identity of a package, so Trivy remains an independent reading. Where the two name a package differently, their findings stay separate.
- **Layers** are identified by the digest the image manifest gives, so that a caller can find them in the registry. Syft and Grype state diff IDs, which correspond by position to the manifest's layers. A location whose layer a tool does not state has none.

## Grype Adapter

Grype matches the Syft JSON against the snapshot's database at its default settings. Its own end-of-life alert and the matches its built-in rules ignore are not reported.

| Grype reports | Adapter gives |
|---|---|
| A CVE ID | `reported_id` only |
| A GHSA ID with related CVE IDs | The CVE IDs as `equivalent_ids` |
| A vendor advisory ID with related CVE IDs | The advisory in `advisory_ids` and the CVEs as covered CVEs |

An advisory with related CVE IDs gives one raw finding per CVE, each with that CVE's EPSS and known-exploited status.

Severity, CVSS, fix state and versions, data source URL, EPSS, and known-exploited status are passed through. A CVSS rating that names no source takes the first part of the data's namespace as its provider. A match on a package Syft did not list makes the output invalid. It declares the database `grype` with its build time, and claims coverage.

### Operating system support

The adapter reads the Grype database directly and read-only. A database that cannot be read, or whose schema major version this build does not know, makes the adapter `FAILED`. The adapter reports the operating system family and release as the cataloger gave them, having checked that Grype's output states the same.

| Distribution `ID` | Database name | Grype's name | Release compared on |
|---|---|---|---|
| `alpine`, `azurelinux`, `mariner`, `photon`, `ubuntu`, `sles` | same | same | major and minor (`04` equals `4`) |
| `debian`, `fedora` | same | same | major |
| `amzn` | `amazonlinux` | `amazonlinux` | major |
| `ol` | `oraclelinux` | `oraclelinux` | major |
| `rhel` | `redhat` | `redhat` | major |
| `centos`, `scientific` | `redhat` | same | major |
| `rocky` | `redhat` | `rockylinux` | major |
| `almalinux` | `redhat` | same | major |
| `wolfi`, `chainguard` | same | same | rolling |
| `arch` | `archlinux` | `archlinux` | rolling |

This table is complete. Only the base support channel is read; extended support channels are ignored. An Alpine release containing `_` is a pre-release, looked up as `edge`. The distribution's package type is `deb` for `debian` and `ubuntu`; `apk` for `alpine`, `wolfi`, and `chainguard`; `alpm` for `arch`; and `rpm` for the rest.

A release has advisories when the database ties at least one affected package to it. A release compared on a major version takes every base channel entry of that major. A release stating no minor, where major and minor are compared, matches only an entry that has none. Where the matching entries give different end-of-life dates, the earliest applies. A date is past once its day has begun, in UTC, at the scan start. A release compared on a number states one only when it is nothing but numbers separated by dots: Grype matches nothing for a release such as `12-custom` and says nothing about it, so reading its leading `12` would call an unchecked image supported.

The first of these applies:

1. No operating system: `NOT_APPLICABLE`.
2. An operating system whose distribution is not identified: `UNKNOWN`.
3. A distribution not in the table: `UNSUPPORTED`.
4. No release stated, for a release compared on a number: `UNKNOWN`.
5. An end-of-life date not after the scan start: `END_OF_LIFE`.
6. No advisories for the release: `UNSUPPORTED`.
7. A rolling release, or an end-of-life date after the scan start: `SUPPORTED`.
8. Otherwise: `UNKNOWN`.

### Package coverage

The adapter lists every cataloged package, with the identity the cataloger gave it, as covered or not. A package with a known version is covered when the following holds; an empty, `UNKNOWN`, or `(devel)` version is not known.

| Package | The database holds |
|---|---|
| OS package type matching the distribution | advisories for the release |
| Language package | advisories not tied to an operating system for its ecosystem |
| Plain binary (`generic`) | affected entries for the vendor and product of one of its CPEs |

| purl type | Database ecosystem |
|---|---|
| `npm` | `npm` |
| `pypi` | `python` |
| `maven` | `java-archive` |
| `golang` | `go-module` |
| `composer` | `php-composer` |
| `nuget` | `dotnet` |
| `gem` | `gem` |
| `cargo` | `rust-crate` |
| `hex` | `hex` |
| `swift` | `swift` |
| `pub` | `dart-pub` |

A CPE's vendor and product are compared without regard to letter case, after removing its `\` escapes. A Maven package whose identity is not confirmed is not covered, and neither is a Jenkins plugin. A type not in the table is not covered. Matches reported for an uncovered package are kept.

## Trivy Adapter

Trivy reads the image itself, for vulnerabilities only, at its default detection priority, with the snapshot's databases, no persistent scan cache, and no VEX sources.

- It reports the operating system family and release Trivy detected. Trivy calls Scientific Linux `redhat`, so when the cataloger saw `scientific` and Trivy says `redhat`, the adapter reports `scientific`.
- A finding whose package Trivy does not list is kept, identified by what the finding itself states.
- The reported ID is Trivy's vulnerability ID. Its vendor IDs go in `advisory_ids`.
- Severity, CVSS, fixed versions, status, title, and URL are passed through.
- For an image with no operating system, what shows that Trivy read it is the layer list above, not the absence of findings.
- Operating system support is `END_OF_LIFE` when Trivy flags end of service life, `NOT_APPLICABLE` when the image has no operating system, and otherwise `UNKNOWN`. It claims no coverage.
- It declares the databases `trivy` and `trivy-java` with their update times.

## Adapter Report Fields

These hold for every report a scan returns.

| Field | Grype | Trivy |
|---|---|---|
| Claims coverage | Always true, including `FAILED`, `TIMED_OUT`, and `NOT_RUN` | Always false |
| Fix state | Grype's `fix.state`, mapped | Trivy's `Status`, mapped |
| Version | Always | Always |
| Databases | `grype`, on every report; the build time is the `built` of the snapshot's `manifest.json`, and unknown if the manifest cannot give it | `trivy` and `trivy-java`, likewise |
| Operating system, packages, findings | Only when `SUCCEEDED` | Only when `SUCCEEDED` |
| Known exploited | `LISTED` when the match carries an entry, else `NOT_LISTED` | `NOT_CONSULTED` |
| EPSS | As the match carries it | None |

An image has **no operating system** when the cataloger succeeded and found no distribution, release file, or operating system package database. Only then is support `NOT_APPLICABLE`. When the cataloger did not succeed, an adapter that detects no operating system reports `UNKNOWN`.

## Logging

Each step logs `stage.completed` as the [observability design](../observability/observability-design.md) defines, for the `catalog` stage and a `scanner` stage per adapter. A stage that ran out of time, the cataloger included, is logged `TIMED_OUT`. This component adds these error codes: `TOOL_UNAVAILABLE`, `TOOL_EXIT_NONZERO`, `TOOL_KILLED`, `TOOL_TIMEOUT`, `TOOL_OUTPUT_TOO_LARGE`, `TOOL_OUTPUT_INVALID`, `DATABASE_UNREADABLE`, and `IMAGE_UNREADABLE` for an image layout the cataloger cannot read. Any other failure is `UNKNOWN`.

## Configuration

Each tool has a path, an expected SHA-256, and (for each step) a time limit and an output size limit. The worker reads them from the environment, and a duration is written with a unit and a size plainly in bytes or with a unit such as `256MiB`.

| Setting | Variable | Default |
|---|---|---|
| Syft, Grype, Trivy path | `WHALEWATCH_SYFT_PATH`, `WHALEWATCH_GRYPE_PATH`, `WHALEWATCH_TRIVY_PATH` | `/usr/local/bin/` and the tool's name |
| Syft, Grype, Trivy SHA-256 | `WHALEWATCH_SYFT_SHA256`, `WHALEWATCH_GRYPE_SHA256`, `WHALEWATCH_TRIVY_SHA256` | none; required, since the image build is what knows the binary |
| Catalog time limit, output limit | `WHALEWATCH_CATALOG_TIME_LIMIT`, `WHALEWATCH_CATALOG_OUTPUT_LIMIT` | 4 minutes, 512 MiB |
| Grype time limit, output limit | `WHALEWATCH_GRYPE_TIME_LIMIT`, `WHALEWATCH_GRYPE_OUTPUT_LIMIT` | 2 minutes, 256 MiB |
| Trivy time limit, output limit | `WHALEWATCH_TRIVY_TIME_LIMIT`, `WHALEWATCH_TRIVY_OUTPUT_LIMIT` | 2 minutes, 256 MiB |

The cataloger runs, then the adapters run in parallel, so the defaults leave four of the attempt's ten minutes for the pull and slack. They are starting values that performance testing replaces. A worker whose settings are missing or not of their form does not start, and names them.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Tool integration | Separate processes reading each tool's JSON | Linking the tools as Go libraries | One tool's crash does not take down the worker, and their dependency versions stay apart. |
| Judging success | Exit status, fully parsed output of a known format, and the output's own statement of what was read | Exit status alone; exit status and format | Tools exit successfully having checked nothing, and truncated output can parse in part. Grype matches nothing for a release it cannot parse and Trivy for an image it did not open, and neither says so except in these fields. |
| Isolating tools | Landlock, applied by a launcher that then becomes the tool | A user and network namespace for each tool; a container for each tool; no isolation beyond the pod | Landlock needs no privilege, no change to the pod's security context, and no second image, and it denies by default. Namespaces need unprivileged user namespaces, which many clusters turn off. Without isolation a flaw in a parser of image content reaches the worker's credentials. |
| When confinement is unavailable | The worker is not ready and scans nothing | Scan unconfined and log a warning; a setting to turn confinement off | A switch that an operator can flip, or a kernel can flip for them, makes the protection one that is absent exactly when nobody is looking. |
| Network denial | A system call filter that refuses every socket, with Landlock's TCP rules beneath it | Landlock's TCP rules alone, with network policy for the rest | Landlock's rules leave Multipath TCP open, which falls back to plain TCP against any server, so on a kernel with it enabled a confined tool could still connect out. Network policy bounds where a pod may connect, not whether a tool may. The filter refuses the socket itself, whatever its kind. |
| The binary that runs | Digest at start, identity before each run | Digest before each run; execute a verified copy held open by the worker | Hashing three large binaries before every run costs seconds per scan for a file that nothing a scan runs can write. Executing from a held descriptor closes the last instant, and needs a writable place for executables that the read-only root is there to deny. |
| The image's rpm database | Read by the worker with defensive SQLite settings | Read in a confined child process | The read is two fixed queries on a file of at most 1 MiB, and the settings shut the ways a database file makes its reader run something. A flaw in SQLite's own parsing of a damaged file would remain, and a confined child would contain it at the cost of another process for every rpm image; it is deferred. |
| Adapters | A list the scan runs without knowing its members | The scan naming Grype and Trivy | The merger and the scan then need no change for a third scanner, and a report cannot be dropped by a branch that forgot one. |
| Support and coverage | Query the Grype database | Infer from matches or alerts; use Grype's library | Matches appear for releases that do not exist and the alert misses releases. The library ties the worker to Grype's internal interfaces. |
| False alarms from Syft | Ignore named errors, each limited by file or ownership | Report every error; ignore a cataloger's errors altogether | Reporting them marks ordinary distroless, Wolfi, and Rocky Linux images incomplete, and a signal raised on healthy images gets ignored. Ignoring a whole cataloger would hide real gaps. |
| Distribution names | A fixed table | Follow the database's substitution table | The database substitutes data that is not a safe stand-in. |
| Java identity | Maven metadata, else a SHA-1 lookup in the Java database; unconfirmed packages are not covered | Trust Syft's group; count every archive without metadata as unchecked; borrow Trivy's results after both scanners run | Syft's guess can be wrong without saying so. Counting all as unchecked discards correct matches. A lookup before matching shares Trivy's data without making one scanner's coverage depend on the other running. |
| Skipped files | A file index from the layers | Trust Syft's errors; extract the filesystem and walk it | Some damaged files leave no error. Reading archive headers is far cheaper than extraction. |
| Trivy's input | The image | The Syft SBOM | A second, independent reading of the image is the reason for a second scanner. |
| SBOM format for matching | Syft JSON for Grype, CycloneDX stored | CycloneDX for both | Syft's own format keeps the detail Grype matches on. |
| A second rpm database that yields nothing | Ignore it only when it is shown to be empty and another rpm database was read | Ignore it whenever another rpm database was read; report every one | Oracle Linux images such as `mysql` carry an empty database in `/usr/lib/sysimage/rpm`, and reporting it calls a fully read image incomplete. Ignoring it unread would also hide a damaged or populated second database. |
| Nested archive limits | 128 MiB in memory, 4 GiB on disk | Syft's defaults; 16 MiB in memory | The defaults let a file of a few kilobytes take over 4 GiB of memory. 16 MiB loses packages from ordinary Java images. |
| .NET lockfiles and manifests | Turn off Syft's lockfile cataloger by name; have Trivy skip the two files | Turn off Syft's catalogers tagged `declared`; read them as packages | The tag also covers catalogers that find installed software, such as the Java runtime. Reading the files reports vulnerabilities in software that may be absent. Installed .NET packages come from the `.deps.json` files beside the binaries. |

## Open Questions & Future Decisions

### To measure on representative images

1. How often Java archives have no confirmed identity, and so are incomplete.
2. How often application archives yield a second, unversioned package named after the file.
3. Whether the [nested archive limits](#nested-archive-limits) hold for images from real release pipelines, and what memory and disk a worker needs.

### Deferred

1. Confining the tools the updater runs, which read vulnerability data from upstream and not image content.
2. Reading an image's rpm database in a confined child process.
3. Capturing Go function symbols to reduce false positives.
4. Checking for silently skipped files inside archives.
5. Using extended support channels where a customer holds them.
