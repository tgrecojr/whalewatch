# Scan Result Specs

Design: [scan-result-design.md](scan-result-design.md). "Merger" is the component that turns the cataloger report and adapter reports into a scan result. An "adapter" runs one vulnerability scanner.

## Cataloger and adapter reports

- [x] **RESULT-INPUT-001**: The merger shall produce the same result from the same configured adapter names, cataloger report, adapter reports, snapshot metadata, and step failures, regardless of the order in which they arrive.
- [x] **RESULT-INPUT-002**: The cataloger shall report its status (`SUCCEEDED`, `FAILED`, or `NOT_RUN`), version, SBOM package identities (marking each Go binary's own main module), operating system, and unread items.
- [x] **RESULT-INPUT-003**: The cataloger shall exclude SBOM file components and operating-system components from its list of packages.
- [x] **RESULT-INPUT-004**: The cataloger shall examine nested archives to the greatest depth Syft allows.
- [x] **RESULT-INPUT-005**: The cataloger shall report as unread each archive it cannot open, nested archive it leaves unexamined, package manifest or package database it cannot parse, and file it cannot read, except the errors named by `SCAN-CAT-007`, `SCAN-CAT-008`, and `SCAN-CAT-010`.
- [x] **RESULT-INPUT-006**: The cataloger shall not report as unread a file or archive that was read and in which no package was identified.
- [x] **RESULT-INPUT-010**: The cataloger shall report as unread each gemspec, Python metadata file or egg, Arch package record, or Java archive (extension in any letter case) in the image's filesystem that yields neither a package nor a read error.
- [x] **RESULT-INPUT-011**: The cataloger shall list only software installed in the image, taking no packages from lockfiles or build manifests.
- [x] **RESULT-INPUT-012**: When a distribution in the scanning design's distribution table is identified and no OS package of its type is cataloged, the cataloger shall report the package database as unreadable.
- [x] **RESULT-INPUT-013**: The cataloger shall treat a Java package's identity as confirmed only when its archive holds Maven metadata naming the group or the archive's SHA-1 is in the snapshot's Java database, taking the database's group, artifact, and version in the second case.
- [x] **RESULT-INPUT-014**: The cataloger shall mark each package eligible for an `OS_PACKAGE_FILE`, `JAVA_RUNTIME_FILE`, or `WINDOWS_BINARY` exemption with that reason and, for the first two, with the package that accounts for it.
- [x] **RESULT-INPUT-007**: Each configured adapter shall yield exactly one report per scan, with status `SUCCEEDED`, `FAILED`, `TIMED_OUT` (stating whether the adapter's own limit or the scan's ran out), or `NOT_RUN`, and whether it claims coverage.
- [x] **RESULT-INPUT-009**: Each adapter report shall name every database its scanner depends on with its upstream build time; the Grype adapter declaring `grype`, and the Trivy adapter `trivy` and `trivy-java`.
- [x] **RESULT-INPUT-008**: If an adapter report's status is not `SUCCEEDED`, then the merger shall take no findings, package coverage, or operating-system support from it.
- [x] **RESULT-INPUT-015**: The merger shall be given the names of the configured adapters apart from their reports, and shall hold no scanner's name or vocabulary of its own.

## Adapter obligations

- [x] **RESULT-ADAPT-001**: Each adapter shall run its scanner without honoring any ignore, VEX, or configuration file from the scanned image or the environment.
- [x] **RESULT-ADAPT-002**: Each adapter shall run its scanner without filtering by severity or fix status, at the tool's default matching precision, with the tool's built-in false-positive rules enabled.
- [x] **RESULT-ADAPT-003**: If vulnerability data marks an entry as not affected, then the adapter shall not report it as a finding.
- [x] **RESULT-ADAPT-004**: An adapter shall mark a package covered only when its database holds data for the package's ecosystem, its distribution release, or, for a plain binary, its product identifier, and the package has a known version; a Maven package whose identity is not confirmed shall not be marked covered.
- [x] **RESULT-ADAPT-005**: Each adapter shall run its scanner without sending usage data and without checking for updates.
- [x] **RESULT-ADAPT-006**: Each adapter shall list in `equivalent_ids` only IDs its scanner's data asserts are the same vulnerability.
- [x] **RESULT-ADAPT-007**: When a raw finding comes from an advisory covering several CVEs, the adapter shall report the advisory ID in `advisory_ids` and the CVEs as covered CVEs.
- [x] **RESULT-ADAPT-008**: Each adapter shall translate its scanner's package types to purl types.
- [x] **RESULT-ADAPT-009**: If a scanner's output holds a finding with no vulnerability ID, then its adapter shall report `FAILED`.
- [x] **RESULT-ADAPT-010**: Each adapter shall give every raw finding's fix state both in the result's vocabulary and as its scanner stated it.

## Operating system support and end of life

- [x] **RESULT-SUPP-001**: The Grype adapter shall report an OS release `SUPPORTED` only when the Grype database holds advisories for the release and either the release's end-of-life date is after the scan start or the database labels the release rolling.
- [x] **RESULT-SUPP-002**: When the Grype database's end-of-life date for the release (compared at the release precision the scanning design gives for the distribution) is not after the scan start, the Grype adapter shall report the release `END_OF_LIFE` with that date.
- [x] **RESULT-SUPP-003**: When the Grype database holds no advisories for an OS release that is not end-of-life, the Grype adapter shall report it `UNSUPPORTED`.
- [x] **RESULT-SUPP-004**: If the Grype adapter cannot establish that an OS release is supported, end-of-life, or unsupported, then it shall report it `UNKNOWN`.
- [x] **RESULT-SUPP-005**: When Trivy flags an OS release as end of service life, the Trivy adapter shall report it `END_OF_LIFE`; otherwise, for an image with an operating system, it shall report `UNKNOWN`.
- [x] **RESULT-SUPP-006**: The Trivy adapter shall report that it does not claim coverage and shall claim data coverage for no package or OS release; the Grype adapter shall report that it claims coverage.
- [x] **RESULT-SUPP-007**: When the scanned image has no operating system, each adapter shall report OS support `NOT_APPLICABLE`.
- [x] **RESULT-SUPP-009**: The Grype adapter shall judge CentOS, Rocky, AlmaLinux, and Scientific Linux releases by Red Hat Enterprise Linux data, and shall report `UNSUPPORTED` any distribution not in the scanning design's distribution table.
- [x] **RESULT-SUPP-008**: For an image with an operating system, the merger shall set `operating_system.support` to the first that applies: `END_OF_LIFE` if any adapter reports it, `SUPPORTED` if an adapter that claims coverage does, `UNSUPPORTED` if one of those does, else `UNCONFIRMED`.

## Package identity and grouping

- [x] **RESULT-PKG-001**: The merger shall identify a package by purl type, normalized name, and version.
- [x] **RESULT-PKG-002**: The merger shall normalize PyPI names per PEP 503, Maven names as `group:artifact`, and Go names as the module path.
- [x] **RESULT-PKG-003**: When comparing OS package (`deb`, `rpm`, `apk`, `alpm`) versions, the merger shall include any epoch and treat an absent epoch as 0.
- [x] **RESULT-PKG-004**: When comparing Go versions, the merger shall ignore a leading `v`.
- [x] **RESULT-PKG-005**: For packages of every type except the OS package types (`deb`, `rpm`, `apk`, `alpm`), the merger shall include location in package identity.
- [x] **RESULT-PKG-006**: The merger shall express a location as the absolute, normalized path of the file declaring the package, keeping `!` between an archive and a path inside it; each adapter shall convert its scanner's archive notation to `!`.
- [x] **RESULT-PKG-007**: When a raw finding for a location-bound package (any type except `deb`, `rpm`, `apk`, `alpm`) has several locations, the merger shall treat it as one record per location.
- [x] **RESULT-PKG-008**: When records for a `deb`, `rpm`, `apk`, or `alpm` package with the same name and version state two or more architectures, the merger shall group each architecture separately and group the records stating none together.
- [x] **RESULT-PKG-009**: When records for a `deb`, `rpm`, `apk`, or `alpm` package with the same name and version state at most one architecture, the merger shall group them together.
- [x] **RESULT-PKG-010**: If a record lacks a name, version, or required location, then the merger shall group it only with records from the same scanner that have identical parts.
- [x] **RESULT-PKG-011**: Before comparing architectures, the merger shall map, without regard to letter case, `x86_64` and `x86-64` to `amd64`; `aarch64` to `arm64`; `i486`, `i586`, `i686`, `x86`, and `386` to `i386`; and `ppc64el` to `ppc64le`.

## Vulnerability identity and merging

- [x] **RESULT-VULN-001**: The merger shall merge vulnerability records only within one package group.
- [x] **RESULT-VULN-002**: When a raw finding covers several CVEs, the merger shall split it into one record per CVE, each listing the advisory ID as an alias.
- [x] **RESULT-VULN-003**: When records in one package group have the same CVE ID, the merger shall merge them into one finding.
- [x] **RESULT-VULN-004**: When a record without a CVE ID of its own has IDs tied, directly or through any chain of IDs that raw findings in the scan declare equivalent, to exactly one CVE, and no two different IDs of one scheme (the part of an ID before its first `-`) are tied in that chain, the merger shall treat it as that CVE, whether or not any scanner reported the CVE itself.
- [x] **RESULT-VULN-005**: When records without a CVE ID in one package group have IDs tied to one another and to no CVE, the merger shall merge them, except as `RESULT-VULN-011` states.
- [x] **RESULT-VULN-006**: If an ID is tied to more than one CVE, then the merger shall not use it to merge records or to give a record a CVE; a record that itself declares exactly one CVE shall keep it.
- [x] **RESULT-VULN-007**: The merger shall not merge records on advisory IDs.
- [x] **RESULT-VULN-008**: The merger shall not merge records that carry two different CVE IDs.
- [x] **RESULT-VULN-010**: When records in one package group resolve to the same canonical vulnerability ID, including records without a CVE that report the same advisory or ambiguous ID, the merger shall make them one finding.
- [x] **RESULT-VULN-009**: The merger shall set a vulnerability finding's canonical ID to its CVE ID, else the lowest GHSA ID tied to it, else the lowest reported ID of its merged records in sort order, and list every other ID as an alias.
- [x] **RESULT-VULN-011**: If the IDs tied to a record without a CVE ID include two different IDs of one scheme (the part of an ID before its first `-`), then the merger shall merge that record only with records that have the same reported ID, and use that reported ID as the canonical ID.
- [x] **RESULT-VULN-012**: If an adapter report holds a raw finding with no reported ID, then the merger shall make no finding of it, give no finding an empty ID, and raise `INTERNAL_ERROR`.

## Vulnerability findings

- [x] **RESULT-FIND-001**: The merger shall give every finding a `type` of `VULNERABILITY` or `OS_END_OF_LIFE`.
- [x] **RESULT-FIND-002**: Each `VULNERABILITY` finding shall carry every distinct source entry from every scanner that reported it, collapsing only identical entries.
- [x] **RESULT-FIND-003**: Each `VULNERABILITY` finding source entry shall carry scanner, reported ID, severity, severity as reported, CVSS, fix, title, and URL.
- [x] **RESULT-FIND-004**: The merger shall map a source's severity, without regard to letter case or surrounding space, to `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NEGLIGIBLE`, or `UNKNOWN`, using `UNKNOWN` for any other value.
- [x] **RESULT-FIND-005**: The Grype adapter shall map Grype fix states `fixed`, `not-fixed`, `wont-fix`, and `unknown` to `FIXED`, `NOT_FIXED`, `WONT_FIX`, and `UNKNOWN`.
- [x] **RESULT-FIND-006**: The Trivy adapter shall map Trivy statuses `fixed` to `FIXED`; `affected` and `fix_deferred` to `NOT_FIXED`; `will_not_fix` and `end_of_life` to `WONT_FIX`; and `unknown` and `under_investigation` to `UNKNOWN`.
- [x] **RESULT-FIND-007**: If a fix state is not in the mapping for its scanner, then the adapter shall give `UNKNOWN`; if an adapter gives a state outside `FIXED`, `NOT_FIXED`, `WONT_FIX`, and `UNKNOWN`, then the merger shall set it to `UNKNOWN`.
- [x] **RESULT-FIND-008**: The merger shall keep each source's original severity and fix-state strings.
- [x] **RESULT-FIND-009**: The merger shall not compute an overall severity or risk score for a `VULNERABILITY` finding.
- [x] **RESULT-FIND-010**: The merger shall set a `VULNERABILITY` finding's `known_exploited.status` to `LISTED` if any source lists it, else `NOT_LISTED` if any source consulted that data, else `NOT_AVAILABLE`.
- [x] **RESULT-FIND-011**: The merger shall set a `VULNERABILITY` finding's `epss` to the value with the latest date, breaking ties by scanner name, with its scanner named, or to status `NOT_AVAILABLE`.
- [x] **RESULT-FIND-012**: The merger shall set `package.sbom` to `NO_SBOM` when no SBOM was produced, else `PRESENT` when an SBOM package has the same identity, else `ABSENT`.
- [x] **RESULT-FIND-013**: The merger shall set `location_status` to `REPORTED` or `NOT_REPORTED`, listing every reported path for a `deb`, `rpm`, `apk`, or `alpm` package and at most one for any other type.
- [x] **RESULT-FIND-014**: Each finding location shall state its layer status and, when known, the layer digest.
- [x] **RESULT-FIND-015**: The merger shall derive a `VULNERABILITY` finding's `id` from package type, name, version, location where it applies, architecture where it separates groups, canonical vulnerability ID, and, for a record lacking a required part, scanner name.
- [x] **RESULT-FIND-016**: Finding `id` values shall be unique within a scan result.
- [x] **RESULT-FIND-017**: The merger shall order findings with the `OS_END_OF_LIFE` finding first, then `VULNERABILITY` findings by canonical ID, package type, name, version, location, and `id`.
- [x] **RESULT-FIND-018**: When no adapter supports the OS release, the merger shall keep the matches reported for it as findings.
- [x] **RESULT-FIND-019**: The merger shall set a finding's `package.purl_status` to `REPORTED` with the lowest package URL any source gave in sort order, or to `NOT_REPORTED` with no `purl`, and shall never construct a package URL.
- [x] **RESULT-FIND-020**: For a `deb`, `rpm`, `apk`, or `alpm` package, the merger shall set a finding's `package.architecture` to the one mapped architecture its sources state, or to `UNKNOWN` when they state none or more than one.

## End-of-life finding

- [x] **RESULT-EOL-001**: When any adapter reports the OS release `END_OF_LIFE`, the merger shall emit exactly one finding of type `OS_END_OF_LIFE`, whether or not any vulnerability matched.
- [x] **RESULT-EOL-002**: Every source entry of an `OS_END_OF_LIFE` finding shall name a scanner that reported end of life and carry severity `HIGH` and `severity_assigned_by` `whalewatch`.
- [x] **RESULT-EOL-003**: The `OS_END_OF_LIFE` finding shall state the same OS family and release as the result's `operating_system` section, and `end_of_life.status` `KNOWN` with the date when an adapter supplies one, else `UNKNOWN` with no date.
- [x] **RESULT-EOL-004**: The `OS_END_OF_LIFE` finding shall carry no vulnerability ID, package, CVSS, EPSS, known-exploited status, or fix.
- [x] **RESULT-EOL-005**: The merger shall derive the `OS_END_OF_LIFE` finding's `id` from the finding type, OS family, and release.

## Completeness

- [x] **RESULT-COMP-001**: The merger shall set completeness to `COMPLETE` only when the image was retrieved and read in full; the cataloger succeeded with at least one package; at least one adapter is configured, each gave exactly one report, and all reported `SUCCEEDED`; a snapshot was pinned, every configured adapter declares at least one database, and every declared database has a known build time not after the scan start and within the maximum age; the OS is absent, or identified, seen alike by every adapter, and confirmed supported; every SBOM package that is not exempt has a known version and is covered; and at least one SBOM package is not exempt; otherwise `INCOMPLETE`.
- [x] **RESULT-COMP-002**: The merger shall list every gap that applies to a scan.
- [x] **RESULT-COMP-003**: Each completeness gap shall carry a `code`, `component`, `detail`, `retry` value, and the `suggestion` given for its code in the design's gap table.
- [x] **RESULT-COMP-004**: If a condition for completeness is unmet and no other gap explains it, then the merger shall raise `INTERNAL_ERROR` (`retry` `MAY_SUCCEED`).
- [x] **RESULT-COMP-006**: The merger shall treat a package version that is empty, `UNKNOWN`, or `(devel)` as unknown.
- [x] **RESULT-COMP-007**: When a Go binary's own main module has an unknown version, the merger shall raise no version or coverage gap for it and shall list it in `completeness.exemptions` with reason `GO_MAIN_MODULE`.
- [x] **RESULT-COMP-008**: The Go main-module exemption shall not apply to that binary's dependencies, and findings reported against an exempt module shall be kept.
- [x] **RESULT-COMP-014**: When a package marked `WINDOWS_BINARY` is covered by no adapter or has an unknown version, the merger shall raise no version or coverage gap for it and shall list it in `completeness.exemptions` with that reason.
- [x] **RESULT-COMP-011**: When a `maven` package marked `OS_PACKAGE_FILE` or `JAVA_RUNTIME_FILE` is not covered or has an unknown version, and the package that accounts for it is covered, the merger shall raise no version or coverage gap for it and shall list it in `completeness.exemptions` with that reason.
- [x] **RESULT-COMP-012**: The merger shall not list as exempt a package marked `OS_PACKAGE_FILE`, `JAVA_RUNTIME_FILE`, or `WINDOWS_BINARY` that is covered and has a known version.
- [x] **RESULT-COMP-013**: The merger shall keep the findings reported against an exempt package.
- [x] **RESULT-COMP-015**: The merger shall exempt no package for a mark other than `OS_PACKAGE_FILE`, `JAVA_RUNTIME_FILE`, and `WINDOWS_BINARY`, and none for `OS_PACKAGE_FILE` or `JAVA_RUNTIME_FILE` on a package whose type is not `maven`.
- [x] **RESULT-COMP-016**: The merger shall count a package as covered, and an OS release as `SUPPORTED` or `UNSUPPORTED`, only on the word of a `SUCCEEDED` adapter that claims coverage.
- [x] **RESULT-COMP-009**: While any adapter that claims coverage has not reported `SUCCEEDED`, the merger shall not raise `PACKAGES_UNMATCHED`, `OS_UNSUPPORTED`, or `OS_SUPPORT_UNCONFIRMED`.
- [x] **RESULT-COMP-010**: When an adapter did not run because an earlier scan step failed, the merger shall raise no gap for that adapter in addition to the earlier step's gap.
- [x] **RESULT-COMP-005**: A gap's `retry` value and `suggestion` shall not change the scan outcome or completeness status.

## Gap codes

- [x] **RESULT-GAP-001**: If the image cannot be fully retrieved, then the merger shall raise `IMAGE_PULL_FAILED` (`retry` `MAY_SUCCEED`).
- [x] **RESULT-GAP-002**: If the image exceeds a configured safety limit, then the merger shall raise `IMAGE_LIMIT_EXCEEDED` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-003**: If a manifest or layer is of a type that cannot be read, then the merger shall raise `IMAGE_FORMAT_UNSUPPORTED` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-004**: If the cataloger runs and produces no SBOM, then the merger shall raise `CATALOG_FAILED` (`retry` `MAY_SUCCEED`).
- [x] **RESULT-GAP-005**: When the cataloger reports any unread item, the merger shall raise `CATALOG_INCOMPLETE` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-027**: The gap for a scan result stored without its findings because it was too large to store shall have the code `RESULT_TOO_LARGE`, the component `result_store`, `retry` `WILL_NOT_HELP`, and a detail that gives the number of findings left out.
- [x] **RESULT-GAP-026**: Each `CATALOG_INCOMPLETE` gap shall carry `item_count` and `items`, the path and reason of each unread item.
- [x] **RESULT-GAP-006**: When the cataloger succeeds and the SBOM lists no packages, the merger shall raise `NO_PACKAGES_CATALOGED` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-022**: When the cataloger succeeds, the SBOM lists at least one package, and every listed package is exempt, the merger shall raise `NO_PACKAGES_CHECKED` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-007**: When an OS package database exists and the distribution cannot be identified, the merger shall raise `OS_UNIDENTIFIED` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-008**: When a distribution is identified and its package database is missing or unreadable, the merger shall raise `OS_PACKAGES_UNREADABLE` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-009**: When a successful adapter's OS family (after mapping to one vocabulary) differs from the cataloger's, or a dot-separated release component that both state is unequal, the merger shall raise `OS_MISMATCH` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-021**: When a successful adapter reports no OS family and the cataloger identified one, the merger shall raise `OS_MISMATCH` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-010**: When any adapter reports the OS release `END_OF_LIFE`, the merger shall raise `OS_END_OF_LIFE` (`retry` `WILL_NOT_HELP`).
- [x] **RESULT-GAP-011**: When every adapter that claims coverage succeeded, no adapter reports the OS release `END_OF_LIFE`, no adapter that claims coverage reports it `SUPPORTED`, and at least one of those reports `UNSUPPORTED`, the merger shall raise `OS_UNSUPPORTED` (`retry` `AFTER_PLATFORM_UPDATE`).
- [x] **RESULT-GAP-012**: When an image has an OS, every adapter that claims coverage succeeded, no adapter reports it `END_OF_LIFE`, and no adapter that claims coverage reports it `SUPPORTED` or `UNSUPPORTED`, the merger shall raise `OS_SUPPORT_UNCONFIRMED` (`retry` `AFTER_PLATFORM_UPDATE`).
- [x] **RESULT-GAP-013**: When SBOM packages that are not exempt have no known version, the merger shall raise one `PACKAGE_VERSION_UNKNOWN` gap (`retry` `WILL_NOT_HELP`) per package type.
- [x] **RESULT-GAP-014**: When SBOM packages with a known version are covered by no adapter that claims coverage and every adapter that claims coverage succeeded, the merger shall raise one `PACKAGES_UNMATCHED` gap (`retry` `AFTER_PLATFORM_UPDATE`) per package type.
- [x] **RESULT-GAP-020**: Each `PACKAGE_VERSION_UNKNOWN` and `PACKAGES_UNMATCHED` gap shall carry `package_type`, the `package_count` of every affected package, and `packages` naming them.
- [x] **RESULT-GAP-015**: When an adapter reports `FAILED`, the merger shall raise `SCANNER_FAILED` (`retry` `MAY_SUCCEED`).
- [x] **RESULT-GAP-016**: When an adapter reports `TIMED_OUT` because its own time limit ran out, the merger shall raise `SCANNER_TIMEOUT` (`retry` `MAY_SUCCEED`).
- [x] **RESULT-GAP-017**: When a database used by a scan has a known build time, not after the scan start, that was older than the maximum age at the scan start, which is the instant the attempt's snapshot was pinned and which the worker gives the merger as an input, the merger shall raise `DATABASE_STALE` (`retry` `AFTER_PLATFORM_UPDATE`).
- [x] **RESULT-GAP-023**: If a database has no known build time or a build time after the scan start, the scan start is not known, or an adapter that succeeded declares no database, then the merger shall raise `DATABASE_UNVERIFIED` (`retry` `AFTER_PLATFORM_UPDATE`) and shall not treat the database as fresh.
- [x] **RESULT-GAP-024**: If no adapter is configured, a configured adapter gave no report or more than one, or a report names an adapter that is not configured, then the merger shall raise `INTERNAL_ERROR`.
- [x] **RESULT-GAP-025**: If the cataloger or any adapter ran and no snapshot was pinned, then the merger shall raise `INTERNAL_ERROR`.
- [x] **RESULT-GAP-018**: When a scan as a whole runs out of time, the merger shall raise `SCAN_TIMEOUT` (`retry` `MAY_SUCCEED`) and no `SCANNER_TIMEOUT` for adapters that limit cut off.
- [x] **RESULT-GAP-019**: When an image has neither a distribution release file nor an OS package database, the merger shall raise no OS gap.

## Outcome

- [x] **RESULT-OUT-001**: When a scan result has at least one finding of any type, the merger shall set `outcome` to `VULNERABLE`.
- [x] **RESULT-OUT-002**: When a scan result has no findings and is `COMPLETE`, the merger shall set `outcome` to `NO_KNOWN_VULNERABILITIES`.
- [x] **RESULT-OUT-003**: When a scan result has no findings and is `INCOMPLETE`, the merger shall set `outcome` to `INDETERMINATE`.
- [x] **RESULT-OUT-004**: If the cataloger fails, an adapter fails, or the scan times out, then the merger shall keep the findings of every adapter that reported `SUCCEEDED`.
- [x] **RESULT-OUT-005**: When a job ends without being able to scan the image, the system shall still produce a scan result with the gaps that explain why.
- [x] **RESULT-OUT-006**: While a job has not ended, the system shall present no scan result and no `outcome` field for it.
- [x] **RESULT-OUT-007**: SBOM storage success or failure shall not change a scan result's completeness or outcome.

## Result document

- [x] **RESULT-DOC-001**: Each scan result shall carry `schema_version`, `scan_id`, `outcome`, `completeness`, `image`, `operating_system`, `started_at`, `completed_at`, `snapshot`, `cataloger`, `scanners`, `sbom`, `finding_count`, `finding_counts`, and `findings`.
- [x] **RESULT-DOC-015**: The scan result `completeness` section shall carry `status`, `gaps`, `exemption_count`, and `exemptions`.
- [x] **RESULT-DOC-002**: The scan result `image` section shall state the requested reference, registry, repository, digest, and platform.
- [x] **RESULT-DOC-003**: The scan result `operating_system.status` shall be `IDENTIFIED`, `NOT_PRESENT`, `UNIDENTIFIED`, or `NOT_DETERMINED`, with family and release when identified (the release `UNKNOWN` when none is stated), taken from the cataloger, else from the first successful adapter by scanner name that identified them.
- [x] **RESULT-DOC-004**: When there is no operating system, the result shall set `operating_system.support` to `NOT_APPLICABLE`; when neither the cataloger nor any successful adapter determined the OS, to `NOT_DETERMINED`.
- [x] **RESULT-DOC-005**: The scan result `snapshot.status` shall be `PINNED`, with the snapshot ID and a list giving each database's name, `built_at_status` (`KNOWN` with the build time, or `UNKNOWN`), and staleness, or `NOT_PINNED`.
- [x] **RESULT-DOC-006**: The scan result shall list every configured adapter with name, version, and status, including adapters that did not run, and showing one that gave no report as `NOT_RUN` with version `UNKNOWN`.
- [x] **RESULT-DOC-007**: The scan result shall include cataloger package count and adapter coverage only for steps that succeeded.
- [x] **RESULT-DOC-008**: When the SBOM is stored, the scan result shall set `sbom.status` `AVAILABLE` with format, specification version, and SHA-256 digest, and, as a caller reads it, download URL and URL expiry.
- [x] **RESULT-DOC-009**: If the SBOM was not produced or not stored, then the scan result shall set `sbom.status` `UNAVAILABLE` with a reason that says which.
- [x] **RESULT-DOC-010**: When a scan result is read, the system shall generate a fresh SBOM URL and expiry and leave every other field as fixed when the scan ended.
- [x] **RESULT-DOC-011**: The scan result's `finding_count` shall equal the number of findings, and `finding_counts` shall give the number of each finding type.
- [x] **RESULT-DOC-012**: The system shall return every finding in a scan result, without truncating or paging the findings.
- [x] **RESULT-DOC-013**: The scan result shall omit a field only where an accompanying status says why it does not apply.
- [x] **RESULT-DOC-014**: The scan result's `schema_version` shall be `major.minor`, now `2.0`, with a new major version for any removed or redefined field or any new value of `outcome` or `completeness.status`.
- [x] **RESULT-DOC-016**: A scan result produced for storage shall carry no SBOM download URL and no URL expiry.
- [x] **RESULT-DOC-017**: If an SBOM was stored but no download URL can be made as the result is read, then the scan result shall set `sbom.status` `UNAVAILABLE` with the reason `LINK_FAILED`.
- [x] **RESULT-DOC-018**: Wherever a scan result names a package, it shall give `type`, `name`, `version`, and `location` (a finding its `locations`), using `UNKNOWN` where one is not known; `architecture` for a `deb`, `rpm`, `apk`, or `alpm` package; and `purl_status` `REPORTED` with the reported `purl`, or `NOT_REPORTED`.
- [x] **RESULT-DOC-019**: A gap's `items` and `packages`, `completeness.exemptions`, and a scanner's `packages_not_in_sbom.packages` shall each hold at most the first 50 entries in sort order beside a count of all of them; a gap `detail` shall be at most 1,000 characters and each text value in those lists at most 250, a longer one being cut to end in `…`.
- [x] **RESULT-DOC-020**: For each adapter that succeeded when the cataloger did, the scan result shall give `packages_not_in_sbom`, counting and naming the packages the adapter examined that the SBOM does not list, and shall raise no gap for them.
- [x] **RESULT-DOC-021**: Every source of a `VULNERABILITY` finding shall carry a `reported_id`.
