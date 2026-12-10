# Scanning Specs

Design: [scanning-design.md](scanning-design.md). The "cataloger" runs Syft; the "Grype adapter" and "Trivy adapter" each run one scanner. A "tool" is Syft, Grype, or Trivy. The contract these reports fill, including what counts as unread, covered, or supported, is in the [scan result specs](../scan-result/scan-result-specs.md) (`RESULT-INPUT`, `RESULT-ADAPT`, `RESULT-SUPP`); these specs say how it is met.

## Order

- [x] **SCAN-ORDER-001**: For each scan, the system shall run the cataloger to completion, including Java identification, before starting any adapter.
- [x] **SCAN-ORDER-002**: The system shall run the adapters in parallel.
- [x] **SCAN-ORDER-003**: If cataloging does not succeed, then each adapter that needs the cataloger's document (Grype) shall report `NOT_RUN` and each that does not (Trivy) shall still run.
- [x] **SCAN-ORDER-004**: A scan shall return the cataloger report, one report from each configured adapter, the names of the configured adapters, any scan-wide failures, each stage's duration, and, only when cataloging succeeded, the CycloneDX SBOM.
- [x] **SCAN-ORDER-005**: A scan shall call the stage function it is given before cataloging starts and before each adapter that runs.
- [x] **SCAN-ORDER-006**: A scan shall report a worker fault when a tool could not be started or confined, a tool's binary is not the file verified at start, a tool's working files could not be prepared, or an adapter failed and one of its scanner's databases is found unreadable (the Grype database cannot be opened; a Trivy database's file is missing or its metadata cannot be read), and otherwise not.
- [x] **SCAN-ORDER-007**: The system shall build a scan from a list of adapters, each stating its own name, coverage claim, databases, need for the cataloger's document, and database check, and shall run them without reference to any adapter's name.
- [x] **SCAN-ORDER-008**: If an adapter panics, then its report shall be `FAILED`, the system shall log `error.internal`, and every other step of the scan shall be unaffected.
- [x] **SCAN-ORDER-009**: If the cataloger panics, then its report shall be `FAILED` with no packages and no SBOM, the system shall log `error.internal`, and the adapters shall proceed as for any failed cataloging.

## Running a tool

- [x] **SCAN-RUN-001**: The system shall run each tool from a configured absolute path.
- [x] **SCAN-RUN-002**: If a tool binary's digest does not match its configured digest when a worker starts, then the worker shall not start.
- [x] **SCAN-RUN-003**: The system shall pass no value taken from inside an image as a tool argument.
- [x] **SCAN-RUN-004**: The system shall run each tool in a new empty working directory that holds no image files, with new empty home and temporary directories inside the scan's scratch directory.
- [x] **SCAN-RUN-005**: The system shall give each tool an environment built from a fixed list, inheriting no variable from the worker.
- [x] **SCAN-RUN-006**: The system shall give each tool a configuration file written by the worker that holds only the settings these specs name, and give Trivy an empty ignore file.
- [x] **SCAN-RUN-007**: The system shall have each tool write its output to a file in the scan's scratch directory, and shall discard its standard output and standard error, keeping and logging neither.
- [x] **SCAN-RUN-008**: When a tool step reaches its own time limit or the scan deadline, the system shall kill the tool's whole process group.
- [x] **SCAN-RUN-009**: The system shall take tool paths, expected digests, per-step time limits, and output size limits from configuration.
- [x] **SCAN-RUN-010**: When a tool's output file passes its size limit, the system shall kill the tool.
- [x] **SCAN-RUN-011**: When a worker starts, it shall read each tool's version from its binary, and if it cannot, shall not start.
- [x] **SCAN-RUN-012**: The system shall make the versions of Syft, Grype, and Trivy read at start available to the worker before any scan.
- [x] **SCAN-RUN-013**: When a worker verifies a tool binary's digest, it shall record the file's device, inode, size, modification time, and change time, and before each run shall compare the file at the tool's path with them.
- [x] **SCAN-RUN-014**: If the file at a tool's path is not the file verified at start, then the system shall not run it, the step shall be `FAILED`, and the system shall log the error code `TOOL_UNAVAILABLE`.

## Confinement

- [x] **SCAN-CONF-001**: The system shall start every tool process that is given an image, or a document made from one, confined by Landlock, through a launcher that applies the rules to itself and then replaces itself with the tool.
- [x] **SCAN-CONF-002**: A confined tool shall be able to read and execute its own binary, read the inputs its run is given and its own part of the snapshot, and read and write its run's own directory, and shall be denied every other file, including those under `/proc`.
- [x] **SCAN-CONF-003**: A confined tool shall be unable to open a TCP connection or bind a TCP port, whether it asks for TCP or for Multipath TCP.
- [x] **SCAN-CONF-004**: The scanning code shall take its confiner from the worker process, shall refuse to be constructed without one, and shall offer no setting that runs a tool unconfined.
- [x] **SCAN-CONF-005**: While the kernel does not offer Landlock ABI 4 or later, or cannot install a system call filter that refuses a call with an error, or the worker was not built for Linux on amd64 or arm64, the worker shall not be ready, shall claim no job, and shall log `worker.not_ready` with the reason code `CONFINEMENT_UNAVAILABLE`.
- [x] **SCAN-CONF-006**: If a run's confinement cannot be set up, then the tool shall not run and the step shall be `FAILED`: with the error code `TOOL_UNAVAILABLE` when the worker could not build the confined command, and as a tool that exited with an error when the launcher could not apply the rules it was given.
- [x] **SCAN-CONF-007**: Where the kernel offers a Landlock ABI later than 4, the launcher shall also apply what that ABI can deny.
- [x] **SCAN-CONF-008**: The launcher shall install, after the Landlock rules and before it becomes the tool, a system call filter on every thread that refuses `socket` for every address family and `io_uring_setup` with a permission error, and that ends a process which makes a system call through another architecture's table.
- [D] **SCAN-CONF-009**: The updater shall confine the tools it runs.

## Tool settings

- [x] **SCAN-SET-001**: The cataloger shall run Syft with nested archive depth `-1`, the application update check off, and unknowns kept for files that also yield packages.
- [x] **SCAN-SET-002**: The Grype adapter shall run Grype with database auto-update, database age validation, and the application update check off, using the pinned snapshot's database.
- [x] **SCAN-SET-003**: The Trivy adapter shall run Trivy with database, Java database, and VEX repository updates off, offline scanning, version check and telemetry off, no persistent scan cache, vulnerability scanning only, and all packages listed, using the pinned snapshot's databases.
- [x] **SCAN-SET-004**: The project's tests shall compare each tool's effective configuration with the settings these specs name and with the defaults the design's table of defaults relied on lists.
- [x] **SCAN-SET-005**: The cataloger shall run Syft holding at most 128 MiB of nested archive content in memory and 4 GiB on disk, values that are provisional until further baselining.
- [x] **SCAN-SET-006**: The cataloger shall run Syft without its `dotnet-packages-lock-cataloger`, and the Trivy adapter shall run Trivy skipping every `packages.lock.json` and `packages.config`.

## Judging a run

- [x] **SCAN-JUDGE-001**: The system shall treat a tool run as `SUCCEEDED` only if it exits with status 0 within its limits and its output is present, within the size limit, parses completely, and declares a format version the build understands, taking Grype's minor version as its format version and requiring of Trivy both its schema version and its minor version.
- [x] **SCAN-JUDGE-002**: If an adapter's tool run exceeds a time limit, then the adapter shall report `TIMED_OUT`, stating whether its own limit or the scan's ran out.
- [x] **SCAN-JUDGE-003**: If a cataloger run does not succeed for any reason, or an adapter's tool run does not succeed and did not time out, then the report shall be `FAILED`.
- [x] **SCAN-JUDGE-004**: An adapter report that is not `SUCCEEDED` shall carry a detail naming the cause that contains no tool output.
- [x] **SCAN-JUDGE-005**: If Grype's output has no `matches` list, or, for a distribution named by `SCAN-OSS-001` to `SCAN-OSS-003`, its `distro` does not state Grype's name for the cataloger's distribution and exactly the cataloger's release, then the Grype adapter shall report `FAILED`.
- [x] **SCAN-JUDGE-006**: If Grype's output does not state, in `descriptor.db.status`, a database it found valid whose build time equals the build time the report declares for `grype`, where that is known, then the Grype adapter shall report `FAILED`.
- [x] **SCAN-JUDGE-007**: If Trivy's output does not state the artifact type `container_image`, or its `Metadata.DiffIDs` are not exactly the diff IDs of the image's configuration in order, or the worker cannot read that configuration, then the Trivy adapter shall report `FAILED`; an absent `Results` shall be read as no packages and no findings.
- [x] **SCAN-JUDGE-008**: If a tool's output holds a match or vulnerability with no ID, then its adapter shall report `FAILED`.

## Cataloger

- [x] **SCAN-CAT-001**: The cataloger shall produce the cataloger report, Grype's input, and the stored CycloneDX SBOM from Syft's JSON after Java identification.
- [x] **SCAN-CAT-002**: The cataloger shall report the operating system family and release as the distribution's `ID` and `VERSION_ID`.
- [x] **SCAN-CAT-003**: The cataloger shall mark as the main module a Go package whose name equals its binary's main module path.
- [x] **SCAN-CAT-004**: The cataloger shall report as unread every Syft unknown except those that are Syft's `unknowns-labeler` saying that no package was identified and those named by `SCAN-CAT-007`, `SCAN-CAT-008`, and `SCAN-CAT-010`, giving as the reason only which Syft cataloger could not read the item, and reporting each path once for each reason.
- [x] **SCAN-CAT-005**: The cataloger's time limit shall cover Syft, the file index, Java identification, and writing the CycloneDX document.
- [x] **SCAN-CAT-006**: When the scan deadline stops the cataloger or keeps it from starting, the system shall give the merger a `SCAN_TIMEOUT` failure.
- [x] **SCAN-CAT-007**: The cataloger shall not report as unread a `dpkg-db-cataloger` error on a `.md5sums` file in `/var/lib/dpkg/status.d`, a `linux-kernel-cataloger` error on `/etc/sysconfig/kernel`, or an `elf-binary-package-cataloger` error saying that a NUL character follows a package note, on a file that a cataloged OS package lists.
- [x] **SCAN-CAT-008**: For a location of a cataloged `dotnet` package that has a `file-executable-cataloger` error giving the unrecognized PE machine `0xfd1d` or `0xd11d`, the cataloger shall not report that error, or a `cargo-auditable-binary-cataloger` unknown file format error on the same file, as unread.
- [x] **SCAN-CAT-009**: If any part of cataloging fails, then the cataloger report shall be `FAILED` with no packages, operating system, or unread items, and no SBOM shall be returned.
- [x] **SCAN-CAT-010**: The cataloger shall not report as unread an `rpm-db-cataloger` error saying that it was unable to determine packages from an `rpmdb.sqlite` in `/var/lib/rpm` or `/usr/lib/sysimage/rpm` when a cataloged `rpm` package was read from another rpm database, the file is at most 1 MiB, no `-wal` file beside it holds data, its schema holds no virtual table, view, or trigger, and its `Packages` table exists and holds no rows.
- [x] **SCAN-CAT-011**: The cataloger shall open an image's rpm database read-only with SQLite's schema trust off.
- [x] **SCAN-CAT-012**: The cataloger shall decode Syft's document once to build its report, decoding it again only to write back a package renamed by Java identification, and shall stop reading it when the scan's time runs out.

## Exemption marks

- [x] **SCAN-EXM-001**: In an image whose configuration states the operating system `linux`, the cataloger shall mark `WINDOWS_BINARY` each package found by `pe-binary-package-cataloger`.
- [x] **SCAN-EXM-002**: The cataloger shall mark `OS_PACKAGE_FILE`, accounted for by that OS package, a Java package of unconfirmed identity whose every location is a file that a cataloged OS package lists.
- [x] **SCAN-EXM-003**: The cataloger shall mark `JAVA_RUNTIME_FILE`, accounted for by that runtime, a Java package of unconfirmed identity that is not marked `OS_PACKAGE_FILE` and whose every location is a file under `lib/` or `jre/lib/` beside the `release` file of a runtime found by `java-jvm-cataloger`.
- [x] **SCAN-EXM-004**: The cataloger shall give no Java mark to a package found inside another archive.

## File index

- [x] **SCAN-IDX-001**: The cataloger shall list every file of the image's final filesystem from the layer archives (uncompressed, gzip, or zstd), applying deletions, without extracting file contents other than those `SCAN-CAT-010` reads.
- [x] **SCAN-IDX-002**: When looking for release files and package databases, the cataloger shall follow symbolic links within the image's filesystem only.
- [x] **SCAN-IDX-003**: The cataloger shall report a release file as present when the image holds `/etc/os-release`, `/usr/lib/os-release`, `/etc/lsb-release`, `/etc/debian_version`, `/etc/alpine-release`, `/etc/redhat-release`, `/etc/centos-release`, `/etc/system-release`, or `/etc/arch-release`.
- [x] **SCAN-IDX-004**: The cataloger shall report an OS package database as present when the image holds a dpkg status file or `status.d` entry, an apk installed database, an rpm database (`Packages`, `Packages.db`, or `rpmdb.sqlite`) under `/var/lib/rpm` or `/usr/lib/sysimage/rpm`, or a pacman local record, or when Syft cataloged an OS package.
- [x] **SCAN-IDX-005**: The cataloger shall report an OS package database as readable only when it is present, no read error for it is reported as unread, and, for a distribution named by `SCAN-OSS-001` to `SCAN-OSS-003`, an OS package of that distribution's type was cataloged.
- [x] **SCAN-IDX-006**: The silent-skip check (`RESULT-INPUT-010`) shall cover `**/specifications/**/*.gemspec`; `**/*.dist-info/METADATA`, `**/*.egg-info/PKG-INFO`, `*.egg-info` files, and `*.egg` files; `/var/lib/pacman/local/*/desc`; and files ending, in any letter case, in `.jar`, `.war`, `.ear`, `.par`, `.sar`, `.nar`, `.jpi`, `.hpi`, `.kar`, `.lpkg`, `.rar`, or `.far`; a package located inside such a file or egg counts as located at it.
- [x] **SCAN-IDX-007**: If any layer cannot be read in full, then the cataloger shall report `FAILED`.

## Java identification

- [x] **SCAN-JAVA-001**: When a Java archive holds no Maven metadata naming its group and its SHA-1 is in the snapshot's Trivy Java database, the cataloger shall replace the package's name, version, and package URL with the database's and remove its CPEs.
- [x] **SCAN-JAVA-002**: The cataloger shall not override a name taken from Maven metadata with one from the Java database.
- [x] **SCAN-JAVA-003**: The stored CycloneDX component of a package identified from the Java database shall carry the property `whalewatch:identity` with the value `java-db`.
- [x] **SCAN-JAVA-004**: A Java package whose identity is not confirmed shall keep Syft's names.
- [x] **SCAN-JAVA-005**: If the snapshot's Java database cannot be read, then the cataloger shall confirm no identity from it, log `error.internal` with the code `DATABASE_UNREADABLE`, and continue.

## Translation

- [x] **SCAN-XLAT-001**: The cataloger and both adapters shall translate `java-archive` and `jenkins-plugin` to `maven`, `python` to `pypi`, `go-module` to `golang`, `php-composer` to `composer`, `dotnet` to `nuget`, `rust-crate` to `cargo`, `dart-pub` to `pub`, and `binary` to `generic`, keep `deb`, `rpm`, `apk`, `alpm`, `npm`, `gem`, `hex`, and `swift`, keep any other type's own name, and map Trivy's types to the same set.
- [x] **SCAN-XLAT-002**: The cataloger and the Grype adapter shall name a Maven package `group:artifact`, taking the group from Maven metadata, else the Java database, else Syft's package URL; the Trivy adapter shall name it from Trivy's own group and artifact.
- [x] **SCAN-XLAT-003**: The cataloger and both adapters shall give OS package versions with their epoch and release.
- [x] **SCAN-XLAT-004**: The cataloger and both adapters shall remove the leading `go` from a Go standard library version, and treat an empty or `UNKNOWN` version as unknown.
- [x] **SCAN-XLAT-005**: For Syft and Grype packages, the system shall take as locations the access path of each location marked as primary evidence, or of every location when none is marked.
- [x] **SCAN-XLAT-006**: For Trivy packages, the Trivy adapter shall take the location from the package's file path, or from the result target for .NET, composer, and Go binary packages, adding a leading `/`.
- [x] **SCAN-XLAT-007**: When removing every `!` from a cataloger location gives a Trivy location, the Trivy adapter shall use the cataloger's spelling; otherwise it shall add `!` after each segment ending in a Java archive extension (those of `SCAN-IDX-006`) that is followed by more path.
- [x] **SCAN-XLAT-008**: The adapters shall report operating system families as `os-release` `ID` values, the Trivy adapter mapping `redhat` to `rhel`, `alma` to `almalinux`, `oracle` to `ol`, `amazon` to `amzn`, and `cbl-mariner` to `mariner`.
- [x] **SCAN-XLAT-009**: When Trivy reports the family `redhat` and the cataloger reported `scientific`, the Trivy adapter shall report `scientific`.
- [x] **SCAN-XLAT-010**: The cataloger and both adapters shall pass through each package's architecture and package URL as the tool reports them, except as `SCAN-JAVA-001` replaces them.
- [x] **SCAN-XLAT-011**: The Trivy adapter shall take no part of a package's identity from the cataloger's packages, except the location spelling of `SCAN-XLAT-007`.
- [x] **SCAN-XLAT-012**: The cataloger and both adapters shall identify a location's layer by the digest the image manifest gives for it, and give no layer when the tool states none.
- [x] **SCAN-XLAT-013**: The Trivy adapter shall report an operating system release up to its first space.
- [x] **SCAN-XLAT-015**: The Trivy adapter shall give an OS package the type `deb`, `apk`, `alpm`, or `rpm` only for a family the scanning design lists for that type, and for any other family the family's own name.
- [x] **SCAN-XLAT-016**: Each adapter shall map its tool's fix states as `RESULT-FIND-005` and `RESULT-FIND-006` give, giving `UNKNOWN` for any other, and pass the tool's own string beside it.
- [x] **SCAN-XLAT-014**: When Trivy's location is a `.egg` file and the cataloger has the location `<that file>!/EGG-INFO/PKG-INFO`, the Trivy adapter shall use the cataloger's location.

## Grype adapter

- [x] **SCAN-GRYPE-001**: The Grype adapter shall match the Syft JSON, reporting neither Grype's end-of-life alerts nor the matches its built-in rules ignore.
- [x] **SCAN-GRYPE-002**: For a match with a CVE ID, the Grype adapter shall give only the reported ID; for a GHSA ID, its related CVE IDs as equivalent IDs; for a vendor advisory ID with related CVE IDs, the advisory ID as an advisory ID and the CVEs as covered CVEs.
- [x] **SCAN-GRYPE-003**: The Grype adapter shall pass through severity, CVSS, fix state and versions, data source URL, EPSS, and known-exploited status.
- [x] **SCAN-GRYPE-004**: If the Grype database's schema major version is one the build does not know, then the Grype adapter shall report `FAILED`.
- [x] **SCAN-GRYPE-005**: The Grype adapter shall open the Grype database read-only.

## Operating system support

- [x] **SCAN-OSS-001**: The Grype adapter shall look up `alpine`, `azurelinux`, `mariner`, `photon`, `ubuntu`, and `sles` under the same names on major and minor version, treating a minor `04` as `4`.
- [x] **SCAN-OSS-002**: The Grype adapter shall look up `debian` and `fedora` under the same names, `amzn` as `amazonlinux`, `ol` as `oraclelinux`, and `rhel`, `centos`, `rocky`, `almalinux`, and `scientific` as `redhat`, on major version.
- [x] **SCAN-OSS-003**: The Grype adapter shall look up `wolfi`, `chainguard`, and `arch` (as `archlinux`) as rolling releases, and an Alpine release containing `_` as `edge`.
- [x] **SCAN-OSS-004**: The Grype adapter shall read only the base support channel of a release.
- [x] **SCAN-OSS-005**: The Grype adapter shall report a distribution not named by `SCAN-OSS-001` to `SCAN-OSS-003` as `UNSUPPORTED`.
- [x] **SCAN-OSS-006**: If a listed distribution that is compared on a version number states no release, or one that is not numbers separated by dots, then the Grype adapter shall report it `UNKNOWN` and cover none of its OS packages.
- [x] **SCAN-OSS-007**: When a release has both an end-of-life date not after the scan start and no advisories, the Grype adapter shall report it `END_OF_LIFE`.
- [x] **SCAN-OSS-008**: If an image has an operating system whose distribution is not identified, then the Grype adapter shall report support `UNKNOWN`.
- [x] **SCAN-OSS-009**: The Grype adapter shall report the operating system family and release as the cataloger gave them, having checked them against Grype's output as `SCAN-JUDGE-005` requires.
- [x] **SCAN-OSS-010**: When the database entries matching a release give different end-of-life dates, the Grype adapter shall apply the earliest.
- [x] **SCAN-OSS-011**: Where a distribution is compared on major and minor version and its release states no minor, the Grype adapter shall match only a database entry that has no minor version.

## Package coverage

- [x] **SCAN-COV-001**: The Grype adapter shall list every cataloged package, with the identity the cataloger gave it, as covered or not covered.
- [x] **SCAN-COV-002**: The Grype adapter shall treat an OS package as covered only when its type is the distribution's (`deb` for `debian` and `ubuntu`; `apk` for `alpine`, `wolfi`, and `chainguard`; `alpm` for `arch`; `rpm` otherwise) and the database holds advisories for the release.
- [x] **SCAN-COV-003**: The Grype adapter shall treat a language package as covered only when the database holds advisories not tied to an operating system for its ecosystem: `npm`→`npm`, `pypi`→`python`, `maven`→`java-archive`, `golang`→`go-module`, `composer`→`php-composer`, `nuget`→`dotnet`, `gem`→`gem`, `cargo`→`rust-crate`, `hex`→`hex`, `swift`→`swift`, `pub`→`dart-pub`.
- [x] **SCAN-COV-004**: The Grype adapter shall treat a `generic` package as covered only when the database holds affected entries for the vendor and product of one of its CPEs, compared without regard to letter case and without CPE escapes.
- [x] **SCAN-COV-005**: The Grype adapter shall treat a Jenkins plugin, and any package type not named by `SCAN-COV-002` to `SCAN-COV-004`, as not covered.
- [x] **SCAN-COV-006**: The Grype adapter shall keep the matches reported for a package that is not covered.
- [x] **SCAN-COV-007**: The Grype adapter shall treat a package whose version is empty, `UNKNOWN`, or `(devel)` as not covered.

## Trivy adapter

- [x] **SCAN-TRIVY-001**: The Trivy adapter shall have Trivy read the image itself, at its default detection priority.
- [x] **SCAN-TRIVY-002**: The Trivy adapter shall report Trivy's vulnerability ID as the reported ID and its vendor IDs as advisory IDs.
- [x] **SCAN-TRIVY-003**: The Trivy adapter shall pass through severity, CVSS, fixed versions, status, title, and URL.
- [x] **SCAN-TRIVY-004**: The Trivy adapter shall report the operating system family and release Trivy detected.

## Report fields

- [x] **SCAN-FIELD-001**: Every Grype adapter report shall claim coverage, including reports that are `FAILED`, `TIMED_OUT`, or `NOT_RUN`.
- [x] **SCAN-FIELD-002**: Every adapter report a scan returns shall give the tool's version and name each of its databases, whatever the report's status, giving an unknown build time when the snapshot's `manifest.json` cannot give one; every database's build time is the `built` of that manifest.
- [x] **SCAN-FIELD-003**: An adapter report that is not `SUCCEEDED` shall carry no operating system, packages, or findings.
- [x] **SCAN-FIELD-004**: The Grype adapter shall give a finding's known-exploited value as `LISTED` when the match carries an entry and `NOT_LISTED` otherwise, and its EPSS as the match carries it.
- [x] **SCAN-FIELD-005**: The Trivy adapter shall give a finding's known-exploited value as `NOT_CONSULTED` and no EPSS.
- [x] **SCAN-FIELD-006**: An adapter shall report OS support `NOT_APPLICABLE` only when the cataloger succeeded and found no distribution, release file, or OS package database.
- [x] **SCAN-FIELD-007**: If the cataloger did not succeed and an adapter detects no operating system, then the adapter shall report OS support `UNKNOWN`.

## Logging

- [x] **SCAN-LOG-001**: The system shall log `stage.completed` for the `catalog` stage and for a `scanner` stage of each adapter that runs.
- [x] **SCAN-LOG-002**: A failed or timed-out tool stage shall be logged with the error code `TOOL_UNAVAILABLE`, `TOOL_EXIT_NONZERO`, `TOOL_KILLED`, `TOOL_TIMEOUT`, `TOOL_OUTPUT_TOO_LARGE`, `TOOL_OUTPUT_INVALID`, `DATABASE_UNREADABLE`, `IMAGE_UNREADABLE`, or `UNKNOWN`, according to its cause.
- [x] **SCAN-LOG-003**: A stage that ran out of time, the cataloger included, shall be logged with the status `TIMED_OUT`.

## Configuration

- [x] **SCAN-CFG-001**: The operator shall be able to set each tool's path and expected SHA-256, and the time limit and output size limit of the cataloger, the Grype adapter, and the Trivy adapter, with `WHALEWATCH_SYFT_PATH`, `WHALEWATCH_GRYPE_PATH`, `WHALEWATCH_TRIVY_PATH`, `WHALEWATCH_SYFT_SHA256`, `WHALEWATCH_GRYPE_SHA256`, `WHALEWATCH_TRIVY_SHA256`, `WHALEWATCH_CATALOG_TIME_LIMIT`, `WHALEWATCH_CATALOG_OUTPUT_LIMIT`, `WHALEWATCH_GRYPE_TIME_LIMIT`, `WHALEWATCH_GRYPE_OUTPUT_LIMIT`, `WHALEWATCH_TRIVY_TIME_LIMIT`, and `WHALEWATCH_TRIVY_OUTPUT_LIMIT`, each path defaulting to `/usr/local/bin/` and the tool's name, each limit to the value the scanning design gives, and each digest having no default.
- [x] **SCAN-CFG-002**: If a tool's expected SHA-256 is not set, or a limit is not a positive duration or size, then the worker shall refuse to start, naming each setting at fault and never its value.
