---
parent: high-level-design
prefix: RESULT
---

# Scan Result

## Context and Design Philosophy

The scan result is the product. A pipeline's policy engine evaluates it with no human in the loop, so every statement in it is explicit. A clean answer rests on positive evidence: a tool that says nothing about a package, an operating system, or a file has not vouched for it.

This component owns:

- the form in which the cataloger and scanner adapters report to the merger
- how findings from several adapters become one set
- how completeness and outcome are determined
- the result document returned to callers

Running the tools, job lifecycle, endpoints, and SBOM upload belong to other components.

The merger is a pure function of its inputs: the names of the configured adapters, the cataloger report, adapter reports, snapshot metadata, and step failures. The same inputs produce the same result, whatever order the adapters finish in.

## Inputs

### Cataloger report

| Field | Content |
|---|---|
| `status`, `version` | `SUCCEEDED`, `FAILED`, or `NOT_RUN`, and the Syft version. |
| `packages` | Identity of every package in the SBOM, marking each Go binary's own main module and each package eligible for another exemption, with the package that accounts for it where one does. File and operating-system components are not packages. |
| `os` | Distribution family and release; whether a release file and an OS package database exist and are readable. |
| `unread` | Items that could not be read, each with a path and reason. |

The cataloger descends into nested archives to the greatest depth Syft allows. It is the only source of unread items: Syft records them as data, while Trivy mostly reports nothing. Its entries saying no package was identified are not unread items.

### Adapter report

Every configured adapter is required, and each yields exactly one report. The merger is given the names of the configured adapters with the reports, so that a report that is missing is seen: a configured adapter with no report, two reports from one adapter, and a report from an adapter that is not configured each raise `INTERNAL_ERROR`. The merger knows no scanner by name: everything it needs to know about one is in its report.

| Field | Content |
|---|---|
| `scanner`, `version` | Which tool produced the report. |
| `status` | `SUCCEEDED`, `FAILED`, `TIMED_OUT`, or `NOT_RUN`, with detail for all but the first. `TIMED_OUT` states which limit ran out: the adapter's own or the scan's. |
| `claims_coverage` | Whether this adapter can establish package coverage and OS support. |
| `databases` | Name and upstream build time of each database the scanner depends on. |
| `os` | Distribution family and release as this tool detected them, a support value, and the end-of-life date where known. |
| `packages` | Identity of every package examined, each stating whether the tool's data covers it. |
| `findings` | Raw findings: reported ID, equivalent IDs, advisory IDs, covered CVEs, package, locations, severity, CVSS, fix state (in the result's vocabulary and as the tool gave it) and fix versions, title, URL, EPSS, and known-exploited status. |

A report that is not `SUCCEEDED` contributes no findings or coverage, because partial tool output cannot be trusted to be well formed.

### Adapter obligations

- **Nothing is filtered out.** No ignore, VEX, or configuration file from the image or the environment is honored, and nothing is filtered by severity or fix status. Each tool runs at its default matching precision, with its built-in false-positive rules on.
- **Not affected is not a finding.** An entry the vendor data marks as not affected is left out.
- **Package coverage comes from data, not matches.** A package is covered only when the adapter establishes that its database holds data for that ecosystem or distribution release, and the package has a known version. The presence or absence of matches says nothing, and neither does a successful exit status.
- **OS support is positive.** `SUPPORTED` means the database holds advisories for the release and either its end-of-life date is in the future or the database labels it rolling. `END_OF_LIFE` and `UNSUPPORTED` are stated when known. `NOT_APPLICABLE` means the image has no OS. Anything else is `UNKNOWN`.
- **Nothing leaves the platform.** Tools send no usage data and check for no updates.
- **Equivalence is deliberate.** `equivalent_ids` holds only IDs the tool's data asserts are the same vulnerability. IDs that are merely related are excluded. An advisory covering a batch of CVEs goes in `advisory_ids`, and its CVEs in covered CVEs.
- **Types are mapped.** Tool-specific package types are translated to Package URL (purl) types.
- **Fix states are mapped.** Each adapter translates its tool's fix states to the result's vocabulary (see [Severity and fix state](#severity-and-fix-state)) and passes the tool's own string with it.
- **Every finding is identified.** A raw finding has a reported ID. Tool output holding a finding without one is not understood, and the report is `FAILED`.
- **Success is evidence of reading.** A report is `SUCCEEDED` only when the tool's output shows that it read this image or this SBOM with the pinned data; the [scanning design](../scanning/scanning-design.md) says what each tool must show. An exit status shows nothing.

### Where support, coverage, and end of life come from

| Question | Grype adapter | Trivy adapter |
|---|---|---|
| Does data cover the release or ecosystem? | From the Grype database: advisories recorded for that exact release, for the language ecosystem, or for a plain binary's product identifier. A Maven package whose identity is unconfirmed, by neither Maven metadata in its archive nor its digest in the Java database, is not covered | Makes no coverage claim |
| Is the release end-of-life? | The database's end-of-life date for the release, compared at the distribution's precision (see [scanning](../scanning/scanning-design.md)), is not after the scan start | Trivy's end-of-service-life flag |
| `os.support` values | Any | `END_OF_LIFE`, `UNKNOWN`, or `NOT_APPLICABLE` |
| `claims_coverage` | Yes | No |

The result's `operating_system.support` takes the first that applies: `END_OF_LIFE` if any adapter says so, `SUPPORTED` if an adapter that claims coverage says so, `UNSUPPORTED` if one of those says so, else `UNCONFIRMED`. Package coverage, likewise, is taken only from adapters that claim coverage: a `SUPPORTED` release or a covered package stated by an adapter that does not claim coverage counts for nothing.

Matches say nothing about support: Grype returns them for releases that do not exist. CentOS, Rocky, AlmaLinux, and Scientific Linux are rebuilds of Red Hat Enterprise Linux and are judged by its data. No other distribution is judged by another's data, so Gentoo and Raspbian, which Grype matches against Red Hat and Debian data, are `UNSUPPORTED`.

Either adapter saying end-of-life is enough. Grype's own end-of-life alert is not used, because it misses some releases. A release that only Trivy's data covers is treated as unsupported.

## Package Identity

| Part | Rule |
|---|---|
| Type | The purl type, such as `deb`, `rpm`, `apk`, `npm`, `pypi`, `maven`, `golang`, `generic`. |
| Name | Normalized by the ecosystem's own rules: PyPI per PEP 503, Maven as `group:artifact`, Go as the module path. |
| Version | The ecosystem's full version string. An epoch in an OS package version is always part of it, with an absent epoch equal to 0. A Go `v` prefix is not significant. |
| Location | For every type except the OS package types. |
| Architecture | For the OS package types, after the spellings of one architecture are mapped to one: `x86_64` and `x86-64` to `amd64`; `aarch64` to `arm64`; `i486`, `i586`, `i686`, `x86`, and `386` to `i386`; `ppc64el` to `ppc64le`; without regard to letter case. |

The **OS package types** are `deb`, `rpm`, `apk`, and `alpm`.

**Location** is the absolute, normalized path of the file that declares the package: the JAR, `METADATA` file, `package.json`, or binary. `!` separates an archive from a path inside it; each adapter converts its tool's notation to this, and the merger normalizes the segments. A raw finding with several locations becomes one record per location.

**Grouping** does not depend on processing order:

1. Records group on type, name, version, and, where it applies, location.
2. Within an OS package group, if the records state two or more architectures, each architecture is its own group and records stating none form another. Otherwise they are one group.
3. A record lacking a name, version, or required location groups only with records from the same scanner that have identical parts.

## Vulnerability Identity

Findings are compared only within one package group.

1. A raw finding covering several CVEs is split into one record per CVE. Each keeps the advisory ID as an alias.
2. Records with the same CVE ID merge.
3. Across all reports in the scan, the non-CVE IDs that one raw finding gives as its reported and equivalent IDs are **tied**, and ties chain: an ID tied to a second that is tied to a third is tied to the third. A set of tied IDs has the CVEs that any raw finding declares equivalent to one of its members.
4. A set with exactly one CVE gives that CVE to every record with no CVE of its own whose IDs are in the set, whether or not any scanner reported the CVE itself, and however long the chain that leads to it.
5. A set is **in doubt** when it has more than one CVE, or holds two different IDs of one scheme (the part of an ID before its first `-`, such as `GHSA`), since two advisories of one scheme are two advisories whatever alias they share. A set in doubt gives no record a CVE and causes no merge: each of its records with no CVE is named by its reported ID, and so merges only with records reporting the same ID. A record that itself declares exactly one CVE keeps it.
6. Records with no CVE whose IDs are in one set that has no CVE and is not in doubt merge.
7. Advisory IDs never tie and never cause a merge.
8. The canonical ID is the CVE ID; else, for a set in doubt, the reported ID; else the lowest GHSA ID in the set; else the lowest reported ID of the merged records in sort order. All other IDs are listed as aliases.

A package group holds one finding per canonical ID, so records with no CVE that report the same advisory or ambiguous ID are one finding.

Two different CVEs are never merged.

A raw finding with no reported ID is not a finding the merger can name. Adapters do not produce one; if a report holds one all the same, the merger leaves it out and raises `INTERNAL_ERROR`, so that the scan cannot be complete.

## Merged Finding

Every finding has a `type`: `VULNERABILITY` or `OS_END_OF_LIFE`.

### Vulnerability findings

```json
{
  "id": "f_9c1e7a…",
  "type": "VULNERABILITY",
  "vulnerability": { "id": "CVE-2026-1234", "aliases": ["GHSA-xxxx-xxxx-xxxx"] },
  "package": {
    "type": "pypi",
    "name": "requests",
    "version": "2.31.0",
    "purl_status": "REPORTED",
    "purl": "pkg:pypi/requests@2.31.0",
    "sbom": "PRESENT"
  },
  "location_status": "REPORTED",
  "locations": [
    {
      "path": "/usr/lib/python3/site-packages/requests-2.31.0.dist-info/METADATA",
      "layer": { "status": "KNOWN", "digest": "sha256:…" }
    }
  ],
  "sources": [
    {
      "scanner": "grype",
      "reported_id": "GHSA-xxxx-xxxx-xxxx",
      "severity": "HIGH",
      "severity_as_reported": "High",
      "cvss": [{ "version": "3.1", "score": 8.1, "vector": "CVSS:3.1/…", "provider": "ghsa" }],
      "fix": { "state": "FIXED", "state_as_reported": "fixed", "versions": ["2.32.0"] },
      "title": "…",
      "url": "https://…"
    }
  ],
  "epss": { "status": "AVAILABLE", "score": 0.021, "percentile": 0.83, "date": "2026-12-07", "scanner": "grype" },
  "known_exploited": { "status": "NOT_LISTED" }
}
```

- `package.sbom` is `PRESENT`, `ABSENT`, or `NO_SBOM`.
- `package.purl_status` is `REPORTED`, with the lowest package URL any source gave in sort order, or `NOT_REPORTED`, with none. The merger does not make one up: a package URL built from a name alone is often not a valid one.
- `package.architecture` is present for the OS package types: the architecture the sources state, in its mapped spelling, or `UNKNOWN` when none states one or they state several in one group.
- `location_status` is `REPORTED` or `NOT_REPORTED`. A location-bound package has at most one location; an OS package lists every path reported.
- `sources` holds every distinct entry from every scanner. Identical entries collapse; disagreements sit side by side, including two from one scanner.
- `known_exploited.status` is `LISTED` if any source lists it, else `NOT_LISTED` if any source consulted that data, else `NOT_AVAILABLE`.
- `epss` is the value with the latest date, ties broken by scanner name, or `NOT_AVAILABLE`.
- `id` is a hash of package type, name, version, location where it applies, architecture where it separates groups, and canonical vulnerability ID; for a record lacking a required part, the scanner name too. It is unique within a result. It is the same across scans while those inputs are unchanged, so it changes if a vulnerability later gains a CVE.
- The end-of-life finding comes first; vulnerability findings follow, ordered by canonical ID, package type, name, version, location, then `id`.

Matches reported for a release no adapter supports are kept as findings, alongside the `OS_UNSUPPORTED` gap. They may include false positives drawn from other releases.

### End-of-life finding

**An end-of-life operating system is itself a finding with severity `HIGH`.** The outcome is therefore `VULNERABLE` even when no vulnerability matched, and a consumer that acts on `HIGH` findings acts on it. There is at most one per result.

```json
{
  "id": "f_41b7d2…",
  "type": "OS_END_OF_LIFE",
  "operating_system": { "family": "debian", "version": "10.13" },
  "end_of_life": { "status": "KNOWN", "date": "2024-06-30" },
  "sources": [
    { "scanner": "grype", "severity": "HIGH", "severity_assigned_by": "whalewatch" },
    { "scanner": "trivy", "severity": "HIGH", "severity_assigned_by": "whalewatch" }
  ]
}
```

- Severity sits in `sources[].severity`, as for vulnerability findings, so one rule over that field covers both types. It is always `HIGH`, and `severity_assigned_by` is `whalewatch` because the scanners rate no such thing. It is the only severity whalewatch assigns.
- It has no vulnerability ID, package, CVSS, EPSS, known-exploited status, or fix: those fields belong to `VULNERABILITY` findings.
- `end_of_life.status` is `KNOWN` or `UNKNOWN`; a date is present only when known. Trivy supplies no date.
- `id` is a hash of the type, OS family, and release.

### Severity and fix state

`severity` is `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NEGLIGIBLE`, or `UNKNOWN`, taken from the source's value of the same name regardless of case and surrounding space.

`fix.state` is `FIXED`, `NOT_FIXED`, `WONT_FIX`, or `UNKNOWN`. Each adapter maps its tool's states:

| `fix.state` | Grype | Trivy |
|---|---|---|
| `FIXED` | `fixed` | `fixed` |
| `NOT_FIXED` | `not-fixed` | `affected`, `fix_deferred` |
| `WONT_FIX` | `wont-fix` | `will_not_fix`, `end_of_life` |
| `UNKNOWN` | `unknown` | `unknown`, `under_investigation` |

Any severity or fix value not listed here maps to `UNKNOWN`: an adapter gives `UNKNOWN` for a state its table does not hold, and the merger gives `UNKNOWN` for a state outside the vocabulary. The original string is always kept.

## Completeness

A scan is `COMPLETE` only when all of the following are established:

- the whole image was retrieved and read
- the cataloger succeeded and listed at least one package
- at least one adapter is configured, each configured adapter gave exactly one report, and every report is `SUCCEEDED`
- a snapshot was pinned; every configured adapter declares at least one database; and every declared database has a known build time that is not after the scan start and is within the maximum age of it (Grype declares `grype`; Trivy declares `trivy` and `trivy-java`)
- the operating system is absent, or identified, seen as the same release by every adapter, and confirmed supported by an adapter that claims coverage
- every package in the SBOM that is not exempt has a known version and is covered by at least one adapter that claims coverage
- at least one package in the SBOM is not exempt, so that the answer rests on a package that was checked

Otherwise it is `INCOMPLETE`. Every gap that applies is listed, each with a `code`, the `component` it concerns, human-readable `detail`, a `retry` value, and a `suggestion` saying what to do. An unmet condition that no gap explains raises `INTERNAL_ERROR`.

| Code | Raised when | `retry` | Suggestion |
|---|---|---|---|
| `IMAGE_PULL_FAILED` | The image could not be fully retrieved. | `MAY_SUCCEED` | Retry; if it persists, check the reference and registry access. |
| `IMAGE_LIMIT_EXCEEDED` | The image exceeds a configured safety limit. | `WILL_NOT_HELP` | Reduce the image, or ask the operator about the limit. |
| `IMAGE_FORMAT_UNSUPPORTED` | The manifest or a layer is of a type that cannot be read. | `WILL_NOT_HELP` | Publish the image in a supported format. |
| `CATALOG_FAILED` | Syft did not produce an SBOM. | `MAY_SUCCEED` | Retry; if it persists, report it to the operator. |
| `CATALOG_INCOMPLETE` | The cataloger could not read an item (see below). | `WILL_NOT_HELP` | Fix or remove the unreadable item and rebuild. |
| `NO_PACKAGES_CATALOGED` | The SBOM lists no packages. | `WILL_NOT_HELP` | Include package metadata in the image. |
| `NO_PACKAGES_CHECKED` | The SBOM lists packages and every one is exempt. | `WILL_NOT_HELP` | Include package metadata for the software the image runs. |
| `OS_UNIDENTIFIED` | An OS package database exists but the distribution cannot be identified. | `WILL_NOT_HELP` | Keep the distribution release file in the image. |
| `OS_PACKAGES_UNREADABLE` | A distribution is identified but its package database is missing or unreadable. | `WILL_NOT_HELP` | Keep an intact package database in the image. |
| `OS_MISMATCH` | An adapter's family or release differs from the cataloger's, or an adapter saw no operating system where the cataloger identified one (see below). | `WILL_NOT_HELP` | Keep release files that agree and that every scanner reads. |
| `OS_END_OF_LIFE` | Any adapter reports the release as end-of-life. | `WILL_NOT_HELP` | Rebuild on a supported release. |
| `OS_UNSUPPORTED` | No adapter reports `END_OF_LIFE`, no adapter that claims coverage reports `SUPPORTED`, and at least one of those reports `UNSUPPORTED`. | `AFTER_PLATFORM_UPDATE` | Use a supported base image, or wait for data covering this one. |
| `OS_SUPPORT_UNCONFIRMED` | No adapter that claims coverage reports `SUPPORTED`, and neither of the two codes above applies. | `AFTER_PLATFORM_UPDATE` | Use a supported base image, or wait for data confirming this one. |
| `PACKAGE_VERSION_UNKNOWN` | A cataloged package has no known version, so it cannot be matched. One gap per package type, with a count. | `WILL_NOT_HELP` | Add version metadata to the listed packages and rebuild. |
| `PACKAGES_UNMATCHED` | Packages with a known version are covered by no adapter that claims coverage. One gap per package type, with a count. | `AFTER_PLATFORM_UPDATE` | Wait for data or a scanner covering these package types. |
| `SCANNER_FAILED` | An adapter failed. | `MAY_SUCCEED` | Retry; if it persists, report it to the operator. |
| `SCANNER_TIMEOUT` | An adapter exceeded its own time limit. | `MAY_SUCCEED` | Retry; if it persists, report the image to the operator. |
| `DATABASE_STALE` | A database was older than the maximum age when the scan started (the instant the snapshot was pinned, which the worker gives the merger). | `AFTER_PLATFORM_UPDATE` | Retry once the operator has refreshed the databases. |
| `DATABASE_UNVERIFIED` | A database's age cannot be established (see below). | `AFTER_PLATFORM_UPDATE` | Retry once the operator has published databases whose build times are known. |
| `SCAN_TIMEOUT` | The scan as a whole ran out of time. | `MAY_SUCCEED` | Retry; if it persists, report the image to the operator. |
| `INTERNAL_ERROR` | Any other failure of the platform. | `MAY_SUCCEED` | Retry; if it persists, report it to the operator. |
| `RESULT_TOO_LARGE` | The result was too large to store, so it is given without its findings (see below). | `WILL_NOT_HELP` | Read the findings from the scanners directly, or scan a smaller image. |

`retry` says whether sending the same request again can close the gap:

- `MAY_SUCCEED`: an immediate retry may work.
- `AFTER_PLATFORM_UPDATE`: only after whalewatch's data or tools change.
- `WILL_NOT_HELP`: the same image gives the same gap; the image or the platform's configuration has to change.

It is advice about the gap, not a release decision, and it does not change the outcome.

**Database age.** A database is fresh only when its build time is known, is not after the scan start, and is within the maximum age of it. A database with no known build time or a build time after the scan start, any database of a scan whose start is not known, and an adapter that succeeded and declares no database each raise `DATABASE_UNVERIFIED`: none is evidence of current data, and the next snapshot is what can mend them. Such a database is shown as stale in `snapshot`.

**Missing and unexpected reports.** `INTERNAL_ERROR` is raised when no adapter is configured, when a configured adapter gave no report or more than one, when a report comes from an adapter that is not configured, when a step ran and no snapshot was pinned, and when a report holds a finding with no reported ID. The findings of every `SUCCEEDED` report are kept all the same.

**A result too large to store.** `findings` is the one list with no bound, so a result can be larger than the job store keeps. It is then stored without them, by the [job lifecycle](../job-lifecycle/job-lifecycle-design.md) and not by the merger: `findings` is empty, each gap keeps its counts and loses its `packages` and `items`, and everything else is as the scan concluded it, `outcome`, `finding_count`, and `finding_counts` included, so the counts are of findings the result no longer lists. The gap `RESULT_TOO_LARGE`, with the component `result_store`, says so and gives the number left out, which makes the result `INCOMPLETE`. The same scan would produce the same result, so a retry does not help.

**Unread items.** `CATALOG_INCOMPLETE` carries `item_count` and `items`: the path and reason of each unread item. An archive that cannot be opened, a nested archive left unexamined, a package manifest or package database that cannot be parsed, and a file that cannot be read each raise `CATALOG_INCOMPLETE`. So does a gemspec, Python metadata file or egg, Arch package record, or Java archive in the image's filesystem that yields neither a package nor an error, since the cataloger skips some damaged ones silently. A package database that yields no package for a distribution in the scanning design's table is unreadable. A file or archive that was read and in which no package was identified, such as an unrecognized binary, does not.

**Installed software only.** The packages of an image are those installed in it. Lockfiles and build manifests list what might be installed, and are not read.

**Comparing releases.** Tools state releases with different precision, such as CentOS `7` and `7.9.2009`. Families are compared after mapping each tool's names to one vocabulary. Releases differ only when a dot-separated component that both state is unequal. An adapter that succeeded and reports no operating system, where the cataloger identified one, raises `OS_MISMATCH` like one that reports another: a tool that does not recognize the distribution has not checked its packages, whatever its exit status. Trivy recognizes no Arch Linux release, so an Arch Linux image is `INCOMPLETE`.

**Package gaps.** `PACKAGE_VERSION_UNKNOWN` and `PACKAGES_UNMATCHED` also carry `package_type`, `package_count`, and `packages`: the affected packages.

**Naming a package.** Wherever the result names a package (in a gap, an exemption, a finding, or a scanner's `packages_not_in_sbom`) it gives `type`, `name`, `version`, and `location`, each `UNKNOWN` where not known; `architecture` for the OS package types, `UNKNOWN` where not stated; and `purl_status`, which is `REPORTED` with the `purl` the tool gave or `NOT_REPORTED` with none. A finding gives its `locations` in place of `location`.

**Bounded lists.** Only `findings` grows without limit. Every other list of things found in an image (a gap's `items` or `packages`, `completeness.exemptions`, a scanner's `packages_not_in_sbom.packages`) holds at most the first 50 entries in sort order, beside a count of all of them (`item_count`, `package_count`, `exemption_count`), so a list shorter than its count was cut. A `detail` is at most 1,000 characters, and a name, version, location, package URL, path, or reason in one of these lists at most 250; a longer one is cut and ends in `…`. Findings are never cut. Everything in a result other than its findings therefore has a fixed largest size, a few megabytes at the very worst and a few kilobytes for an ordinary image, and whatever stores a result needs a limit only for the findings.

**Unknown versions.** A version is unknown when it is empty, `UNKNOWN`, or `(devel)`.

**Exemptions.** An exempt package is left out of the version and coverage conditions. Findings reported against it are kept. Exempt packages are listed in `completeness.exemptions`, each with its `reason`, and counted in `completeness.exemption_count`.

| `reason` | Exempt when |
|---|---|
| `GO_MAIN_MODULE` | A Go binary's own main module has an unknown version. It is the application being released, with no published version to match. Its dependencies are not exempt. |
| `OS_PACKAGE_FILE` | A Java archive (type `maven`) of unconfirmed identity was installed by an OS package, and that package is covered. |
| `JAVA_RUNTIME_FILE` | A Java archive (type `maven`) of unconfirmed identity is part of a Java runtime's library folder, and the runtime is covered. |
| `WINDOWS_BINARY` | A native Windows binary is in a Linux image. |

Apart from the Go main module, a package is exempt only when it would otherwise raise a gap: one that is covered and has a known version is counted like any other. The cataloger decides which packages are eligible; the merger decides whether the accounting package is covered. The merger honors only the marks in this table, and the two Java marks only on a `maven` package: any other mark exempts nothing.

An image whose every cataloged package is exempt has had nothing checked, and raises `NO_PACKAGES_CHECKED`. A Go service built without version information and holding nothing else is the usual case.

**Root causes only.** A step that failed, timed out, or did not run raises its own gap, and conditions that follow only from its missing output raise none:

- While any adapter that claims coverage has not succeeded, `PACKAGES_UNMATCHED`, `OS_UNSUPPORTED`, and `OS_SUPPORT_UNCONFIRMED` are not raised.
- An adapter that did not run because an earlier step failed raises no gap of its own.
- An adapter cut off by the scan's time limit raises `SCAN_TIMEOUT` and not `SCANNER_TIMEOUT`, which means the adapter exceeded its own limit.
- `INTERNAL_ERROR` is raised only when a condition is unmet and no other gap explains it.

**No operating system.** An image with neither a distribution release file nor an OS package database has none, and raises no OS gap.

## Outcome

| Findings | Completeness | Outcome |
|---|---|---|
| One or more | either | `VULNERABLE` |
| None | `COMPLETE` | `NO_KNOWN_VULNERABILITIES` |
| None | `INCOMPLETE` | `INDETERMINATE` |

Findings from every `SUCCEEDED` adapter are kept whatever else failed, including after a scan timeout or cataloger failure. A job that ends without any findings because it could not scan yields `INDETERMINATE` with the gaps that explain it. A job that has not ended has no result and no `outcome` field.

An end-of-life release is both a finding and a gap: its outcome is `VULNERABLE` and its completeness `INCOMPLETE`, because its vendor data cannot show what else is wrong.

SBOM storage does not affect completeness or outcome.

## Result Document

```json
{
  "schema_version": "2.0",
  "scan_id": "…",
  "outcome": "VULNERABLE",
  "completeness": { "status": "COMPLETE", "gaps": [], "exemption_count": 0, "exemptions": [] },
  "image": {
    "requested_reference": "registry.example.com/team/app:1.4.2",
    "registry": "registry.example.com",
    "repository": "team/app",
    "digest": "sha256:…",
    "platform": "linux/amd64"
  },
  "operating_system": { "status": "IDENTIFIED", "family": "debian", "version": "13", "support": "SUPPORTED" },
  "started_at": "…",
  "completed_at": "…",
  "snapshot": {
    "status": "PINNED",
    "id": "…",
    "databases": [{ "name": "grype", "built_at_status": "KNOWN", "built_at": "…", "stale": false }]
  },
  "cataloger": { "name": "syft", "version": "…", "status": "SUCCEEDED", "package_count": 212 },
  "scanners": [
    {
      "name": "grype",
      "version": "…",
      "status": "SUCCEEDED",
      "coverage": [{ "package_type": "deb", "package_count": 88, "covered_count": 88 }],
      "packages_not_in_sbom": { "package_count": 0, "packages": [] }
    }
  ],
  "sbom": {
    "status": "AVAILABLE",
    "format": "CycloneDX",
    "spec_version": "…",
    "sha256": "…",
    "url": "https://…",
    "url_expires_at": "…"
  },
  "finding_count": 1,
  "finding_counts": { "VULNERABILITY": 1, "OS_END_OF_LIFE": 0 },
  "findings": []
}
```

- `operating_system` family and release are the cataloger's when it identified them, else those of the first successful adapter, by scanner name, that did. When the status is `IDENTIFIED`, `family` and `version` are both present, and `version` is `UNKNOWN` for a distribution that states no release. The end-of-life finding uses the same values.
- `operating_system.status` is `IDENTIFIED`, `NOT_PRESENT`, `UNIDENTIFIED`, or `NOT_DETERMINED`. `support` is `SUPPORTED`, `END_OF_LIFE`, `UNSUPPORTED`, `UNCONFIRMED`, `NOT_APPLICABLE`, or `NOT_DETERMINED`.
- `snapshot.status` is `PINNED`, with `id` and `databases` (a list, empty when no adapter declared one), or `NOT_PINNED`, with neither. Each database has `built_at_status`: `KNOWN` with `built_at`, or `UNKNOWN` without. `stale` is true unless the database is fresh.
- `scanners` lists every configured adapter, including those not run; one that gave no report is `NOT_RUN` with version `UNKNOWN`. Coverage and package counts appear only for a step that succeeded.
- `packages_not_in_sbom` appears for an adapter that succeeded when the cataloger did too. It counts and names the packages the adapter examined that the SBOM does not list. They raise no gap: tools name one package in different ways, so a difference is not evidence of a package the cataloger missed, and any finding against such a package is kept and marked `ABSENT`.
- Every source of a `VULNERABILITY` finding has a `reported_id`.
- `sbom.status` is `AVAILABLE` or `UNAVAILABLE`; the latter carries a `reason` (`NOT_PRODUCED`, `NOT_STORED`, or `LINK_FAILED`, when the SBOM is stored but no download link could be made as the result was read) in place of the document fields. The stored result holds no URL or expiry; both are generated each time the result is read, and everything else is fixed when the scan ends.
- Fields are not omitted to express meaning. A field that does not apply is excluded only where an accompanying status says why, and an empty list means none only where a status shows the list was produced.
- Every finding is returned. Findings are never truncated or paged.

A scan whose image could not be retrieved:

```json
{
  "outcome": "INDETERMINATE",
  "completeness": {
    "status": "INCOMPLETE",
    "exemption_count": 0,
    "exemptions": [],
    "gaps": [
      {
        "code": "IMAGE_PULL_FAILED",
        "component": "registry",
        "detail": "…",
        "retry": "MAY_SUCCEED",
        "suggestion": "Retry; if it persists, check the reference and registry access."
      }
    ]
  },
  "operating_system": { "status": "NOT_DETERMINED", "support": "NOT_DETERMINED" },
  "cataloger": { "name": "syft", "version": "…", "status": "NOT_RUN" },
  "scanners": [{ "name": "grype", "version": "…", "status": "NOT_RUN" }],
  "sbom": { "status": "UNAVAILABLE", "reason": "NOT_PRODUCED" },
  "finding_count": 0,
  "findings": []
}
```

(Fields common to every result are left out of this example.)

### Schema versioning

`schema_version` is `major.minor`, now `2.0`. A minor version may add fields and gap codes. Removing or redefining a field, or adding a value to `outcome` or `completeness.status`, requires a new major version.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Evidence for a clean answer | Positive confirmation of OS support and per-package coverage | Treat a successful exit with no matches as clean | Tools skip unsupported operating systems and unmatched packages without failing. |
| Coverage requirement | At least one adapter covers each package and the OS | Every adapter covers each | Tools differ in what they cover, so requiring all would mark routine scans incomplete. Per-adapter coverage remains visible. |
| End-of-life OS | A finding, and also a completeness gap | A gap only | See [end-of-life as a finding](decisions/end-of-life-as-finding.md). |
| End-of-life severity | `HIGH`, marked as assigned by whalewatch | No severity; `CRITICAL` | See [end-of-life as a finding](decisions/end-of-life-as-finding.md). |
| Retry advice | A value and suggestion on every gap | Gap codes alone | A pipeline should not have to infer from a code whether retrying is useful. |
| Source of support and coverage | The Grype database | Also read Trivy's database; a configured list of rolling releases | The Grype database states advisories, end-of-life dates, rolling releases, and ecosystems. A release only Trivy covers errs toward `INCOMPLETE`. |
| Source of end of life | Grype database date or Trivy's flag, either one | Grype's alert; one tool only | The alert misses releases. Trivy's dates ship with the tool and do not cover releases it does not know. |
| Matches for unsupported releases | Kept | Discarded | The project reports what any scanner finds; the gap tells the consumer the matches are unreliable. |
| Packages with unknown version | Make the scan incomplete | List without affecting completeness | An unversioned package has not been checked. |
| A Go binary's own unversioned main module | Exempt and listed | No exemption; exempt any application artifact | It has no published version to match, so a strict rule keeps ordinary Go services from ever being complete. Other application artifacts cannot be reliably told from third-party ones. |
| Unidentified Java archives that something else accounts for | Exempt and listed while the OS package or runtime is covered | Leave them as gaps; exempt every unidentified archive | The Java runtime holds archives no database identifies, so every JDK image would be incomplete. Exempting every unidentified archive would let an unknown library pass as checked. |
| Native Windows binaries in Linux images | Exempt and listed | Leave them as gaps | Common images ship them, such as Python's installer launchers, and no database covers them. They do not run natively in the image. .NET libraries, which do, are not exempt. |
| Gaps that follow from a failure | Only the root cause | Every unmet condition | Derived gaps give contradictory retry advice and bury the cause. |
| Lockfiles | Not read | Read as packages | A lockfile does not show what is installed, so matching it reports software that may be absent. |
| Silently skipped manifests | Reported unread | Trust the cataloger's own errors | A damaged file that leaves no trace would otherwise count toward a clean answer. |
| Stand-in vulnerability data | Red Hat rebuilds only | Follow every substitution Grype makes; none | Rebuilds track Red Hat's packages; Gentoo and Raspbian build their own. Refusing rebuilds would leave common images incomplete. |
| Unread items | Unreadable content, as recorded by Syft, makes the scan incomplete; unidentified files do not | Any unknown does; none do | Most images hold some unidentified binary, so counting them leaves almost no complete scans. Ignoring unreadable archives allows a false clean. |
| Built-in tool suppressions | Kept; all user and image-supplied suppression and filtering off | Disable built-in rules too | Built-in rules remove known false positives that upstream policy would otherwise have to handle. |
| Optional adapters | Every configured adapter is required | Required and optional adapters | One definition of complete. |
| Package matching | Normalized parts; doubt keeps records separate | Compare raw purl strings; fuzzy name matching | Raw purls differ in qualifiers and encoding, so true duplicates would survive. Fuzzy matching can hide a distinct vulnerability. |
| Location in identity | All types except OS packages | Always; never | Two copies of a library at different paths are two things to fix. OS packages are installed once per architecture and are not always reported with a path. |
| Multi-CVE advisories | One record per CVE | One record per advisory | Consumers reason about CVEs, and per-CVE records are what merges across sources. |
| Severity | Normalized vocabulary per source, plus the original string; no overall severity | One computed severity | Choosing between sources is policy, which belongs upstream. |
| Advisory text | Title and URL | Full descriptions | Descriptions multiply the size of large results and add nothing a policy engine evaluates. |
| An image whose packages are all exempt | `INCOMPLETE`, with `NO_PACKAGES_CHECKED` | `COMPLETE` | Nothing was matched against vulnerability data, so a clean answer would rest on no check at all. |
| An adapter that sees no operating system where the cataloger sees one | `OS_MISMATCH` | No gap; a gap only for adapters that claim coverage | The tool skipped the OS packages without failing. Requiring agreement from every adapter is the one rule that needs no knowledge of which tool reads what. |
| Who may state support and coverage | Only an adapter that claims coverage | Any adapter | The claim is what says an adapter's data was read for the purpose; a stray `covered` from another adapter is a defect, not evidence. |
| Missing reports | The merger is told the configured adapters and raises `INTERNAL_ERROR` for a missing one | Trust the list of reports | A report dropped by a defect would otherwise leave a complete-looking result from the adapters that remain. |
| A database of unknown or future build time | `DATABASE_UNVERIFIED`, retry after a platform update | `INTERNAL_ERROR`, retry at once; treat as fresh | The same snapshot gives the same answer on retry; a new snapshot is what can differ. A build time after the scan start says the clock or the snapshot is wrong, and neither is evidence of fresh data. |
| Alias chains | Followed to any length; a chain reaching two CVEs resolves nothing | One step only | Tools disagree on which alias they report, so one-step resolution leaves one vulnerability as two findings. |
| Two advisories of one scheme joined by a shared alias | Kept apart | Merged | One alias on both does not make two advisories one, and merging would hide a distinct vulnerability. |
| Architecture spellings | Mapped to one before grouping | Compared as given | `x86_64` and `amd64` are one architecture, and comparing them as given splits one package's findings in two. |
| Package URL when no tool gives one | `NOT_REPORTED` | Build one from type, name, and version | A built one is not valid for types whose URL needs a namespace or qualifiers, and a consumer cannot tell it from a real one. |
| Packages an adapter saw that the SBOM lacks | Counted and named per scanner; no gap | A gap; nothing | Tools name the same package differently, so a gap would mark ordinary images incomplete. Saying nothing would hide a real difference in what was read. |
| Lists other than findings | Bounded, with a full count | Unbounded | An image with a hundred thousand unread files or unmatched packages would make a result too large to store, and the consumer would get nothing. The first entries and the count are enough to act on. |
| Fix-state mapping | By each adapter | By the merger, per scanner name | The vocabulary is the tool's, so the adapter that reads the tool owns it, and the merger needs no scanner's name. |
| Failed adapter output | Discarded | Keep whatever parsed | Truncated output can carry wrong values, and the gap already prevents a clean answer. |

## Open Questions & Future Decisions

### To measure on representative images

How often `PACKAGE_VERSION_UNKNOWN`, `PACKAGES_UNMATCHED`, and `CATALOG_INCOMPLETE` occur, and how many packages `packages_not_in_sbom` names, which decides whether such a package should raise a gap. See [the scanner evidence experiment](../../experiments/scanner-evidence/README.md).

### Deferred

1. Whether each finding should also name the successful scanners that did not report it.
2. Whether EPSS and known-exploited data should be looked up for findings whose sources do not supply them.
3. Normalization rules for further package types as test images expose them.
4. Whether an Arch Linux image should be completable, which needs a rule other than agreement by every adapter.
5. EPSS and known-exploited values on a record split from a batch advisory are those the adapter gave the advisory; adapters should supply per-CVE values where their data has them.
