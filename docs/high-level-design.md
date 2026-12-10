# High-Level Design: whalewatch

## Problem

Release pipelines gate on container image scans. Commercial scanning vendors depend on their SaaS platforms for detection and risk data, so when a vendor platform is slow or unavailable, every build that waits on a scan is blocked.

Pipelines producing tens of thousands of releases a day need scan results from infrastructure the operator controls: fast, parallel, and explicit about what was and was not checked.

## Approach

whalewatch is a self-hosted scanning service. A pipeline submits an image reference to an API; workers pull the image, produce an SBOM, run open source vulnerability scanners against it, merge their findings, and return a structured result.

- **Local at scan time.** Scanning uses vulnerability databases held inside the operator's environment. No scan calls an external service other than the configured image registry.
- **Explicit answers.** Every result states its outcome and the evidence behind it. A consumer never has to infer meaning from an empty list or a missing field.
- **Pluggable scanners.** Each scanner sits behind an adapter. Syft catalogs the image; Grype and Trivy are the first vulnerability adapters.
- **Facts, not decisions.** whalewatch reports findings. Release policy is evaluated upstream of this API.

## Target Users

- **Pipeline owners** who need a result quickly enough to sit inside a release, in a form their policy engine can evaluate without interpretation.
- **Platform operators** who run whalewatch on Kubernetes and need to scale it, keep its databases fresh, and see why a scan failed.
- **Security teams** who need to know which scanner reported each finding, which data it used, and what was covered.

## Goals

- A scan never depends on the availability of a vendor SaaS.
- No result claims an image is clean unless the image was completely and successfully checked.
- Scans run in parallel, and capacity grows by adding workers.
- The same CVE in the same package, reported by several scanners, appears as one finding that names every source.
- Every completed scan produces an SBOM, and every result says where it is or why it is unavailable.
- Adding a scanner means writing an adapter, with no change to the API contract.
- Any request can be followed end to end from its correlation ID, with who asked, what was answered, and where the time went.

## Non-Goals

- Policy evaluation, pass/fail verdicts, suppressions, and exceptions.
- Secret, misconfiguration, license, and malware scanning.
- Reusing the result of a completed scan for a later request. A caching layer is a later iteration.
- Long-term retention, history, or reporting on past scans.
- A composite or proprietary risk score.
- A user interface.
- Metrics endpoints such as Prometheus, and span-based tracing such as OpenTelemetry. Logs are the only telemetry.

## Tenets

Listed in priority order.

- **A trustworthy answer over a fast one.**
- **Report what any scanner finds, over only what scanners agree on.**
- **Predictable latency under load over the lowest latency when idle.**

## System Design

```mermaid
flowchart LR
    P[Release pipeline] -->|get token, submit, wait| GW[API gateway]
    GW --> API[Scan API]
    API -->|resolve digest| REG[(Image registries)]
    API <--> PG[(PostgreSQL<br/>queue and job results)]
    PG <--> W[Scan workers]
    W -->|store SBOM| S3[(S3<br/>SBOMs)]
    P -.->|download SBOM| S3
    GW -.->|public keys| API
    W -->|pull image| REG
    UP[Upstream vulnerability data] --> DBU[Database updater]
    DBU -->|verified snapshots| STORE[(Internal snapshot store)]
    STORE --> SYNC[Node database sync]
    SYNC -->|read-only local disk| W
```

### Components

| Component | Responsibility |
|---|---|
| Scan API | Authenticates callers, validates requests, resolves the image to a digest and platform, creates jobs, serves status and results. |
| Job store and queue | PostgreSQL. Holds queued work, job state, and vulnerability results until they expire. A migration job changes its schema when a release is deployed; the API and the workers only check that the schema is one they know, and hold no right to change it. |
| SBOM store | S3. Holds one SBOM document per scan, which a bucket rule expires soon after the result that links to it. One package, [object storage](intent/object-storage/object-storage-design.md), also serves the snapshot store. |
| Scan worker | Takes one job at a time, pulls the image, runs the scan pipeline, writes the result. Holds no state between jobs. |
| Registry connectors | Configured access to each allowed registry: JFrog Artifactory, Amazon ECR, GitHub Container Registry. |
| Cataloger | Runs Syft to produce the SBOM. |
| Scanner adapters | Run one scanner each and translate its output into the common finding and coverage form. |
| Merger | Combines adapter output into one set of findings. |
| Database updater | Fetches upstream vulnerability data, verifies it, and publishes versioned snapshots internally. |
| Node database sync | Brings each worker node's local copy up to the current snapshot, once per node. |

### Scan pipeline

1. The API resolves the reference to a digest and platform and returns a job ID. A request that matches a queued or running job (same repository, reference, digest, platform, and scanner set) attaches to that job.
2. A worker takes the job under a time-limited lease, which it renews while it works, and pins one database snapshot for its whole duration. A job whose lease lapses goes to another worker as a new attempt.
3. The worker pulls the image once into local scratch space.
4. Syft catalogs the image into an SBOM.
5. Adapters run in parallel: Grype matches the Syft SBOM; Trivy analyses the pulled image directly.
6. The worker stores the SBOM in S3. The merger combines findings and coverage, determines the outcome, and stores the result in PostgreSQL.
7. The caller receives the result by waiting on the request or polling the job ID.

### Load

The queue is bounded. The API refuses a submission, with an answer that says to try again later, when the queue is longer than a configured limit or when the caller already has its configured share of the jobs that have not ended; a request that attaches to an existing job is never refused. A refusal costs the caller a retry, where an unbounded queue would give every caller a result too late to use.

The number of workers follows the queue where the operator turns autoscaling on: the cluster's autoscaler then reads the count of queued and running jobs from the job store and sets the worker count between limits the operator configures. Without it the count is the one the operator sets. A worker that is scanning is not removed until its scan ends.

### Result contract

Every result carries two independent statements.

**Outcome:**

| Outcome | Meaning |
|---|---|
| `VULNERABLE` | At least one finding was reported: a vulnerability or an end-of-life operating system. |
| `NO_KNOWN_VULNERABILITIES` | The scan was complete and no scanner reported a finding among the cataloged packages. |
| `INDETERMINATE` | No findings were reported, but the scan was not complete enough to say there are none. |

**Completeness:** `COMPLETE` or `INCOMPLETE`, with a machine-readable reason for every gap, whether retrying can help, and a suggested action.

A scan is complete only when the whole image was read, at least one cataloged package was checked against a scanner's data, the operating system (where present) is identified and still supported by the vulnerability data, every cataloged package is covered by a scanner's data (except the exempt packages below), every required adapter succeeded and saw the operating system the cataloger saw, and every database is within its maximum age. An adapter's exit status is not evidence that it read the image: an adapter that reports no operating system where the cataloger found one leaves the scan incomplete.

**Exempt packages** do not have to be covered, because no scanner data exists for them and holding it against the scan would leave ordinary images never complete. The result lists every one with its reason, and findings reported against it are kept.

| Exempt | What is not checked |
|---|---|
| A Go binary's own unversioned main module | The application's own code |
| An unidentified Java archive that an operating system package installed, where that package is covered | The archive beyond what is known about the OS package |
| An unidentified Java archive in the library folder of a Java runtime, where the runtime is covered | The archive beyond what is known about the runtime. A library copied into that folder is exempt too. |
| A native Windows binary in a Linux image | The binary. It cannot run natively there, but could under an emulator such as Wine or after being copied to a Windows machine. |

**An end-of-life operating system is reported as a finding with severity `HIGH`**, so the outcome is `VULNERABLE`, and the scan is also `INCOMPLETE`: the vendor no longer says what else is wrong. An unsupported operating system, one the vulnerability data does not cover, makes the scan `INCOMPLETE`; with no matches the outcome is `INDETERMINATE`.

The result returns the findings inline and a link to the SBOM: a time-limited download URL and the document's SHA-256 digest. If the SBOM cannot be stored, the findings are still returned and the SBOM is marked unavailable with a reason.

The result also identifies the digest and platform scanned, each tool and its version, each database and its build time, and what each adapter covered.

`NO_KNOWN_VULNERABILITIES` is a statement about cataloged packages and the data in use. Software that the tools cannot identify, such as some statically linked or hand-copied binaries, is outside it. So are dependencies named only in lockfiles or build manifests: whalewatch reads what is installed. So is an operating system package installed from a source other than the distribution, such as a vendor's own repository: it counts as covered by the distribution's data, which says nothing about it, and the package's own fields do not tell the two apart reliably. A file inside an archive that has an archive's name but is not one is not detected, and neither is damage to part of a Debian or Ubuntu package database that leaves other entries readable.

### Findings

- A finding is identified by vulnerability ID (with CVE, GHSA, and other aliases resolved to one record), package identity and version, and, except for OS packages, location in the image.
- Findings merge only when those identities are established as the same. When in doubt they stay separate.
- Each finding names every source that reported it and keeps each source's severity and fix information as reported.
- CVSS, EPSS, and known-exploited status are included where the local data provides them.
- A package found by an adapter but absent from the SBOM is reported and marked as such.
- An end-of-life operating system is a finding of its own type, separate from vulnerability findings. It is rated `HIGH`, the only severity whalewatch assigns itself.

### Vulnerability data

A snapshot is the set of all scanner databases, versioned and immutable. The updater publishes a snapshot only after verifying it, to an internal store in S3, and signs what it publishes so that a node can tell the updater's snapshots from anything else written to the store. The updater holds what it reads back from the store to the same check, so it never signs data it did not itself verify or publish. Each worker node downloads a snapshot once, and only the databases it does not already hold, and shares it read-only among its workers; a scan never downloads data.

An update never changes data a running scan is using:

1. The sync writes a new snapshot into its own directory, beside the ones in use, and verifies it.
2. It atomically repoints `current` at the new directory.
3. A scan resolves `current` once, when it starts, takes a shared lock on that snapshot, and uses that directory until it finishes.
4. An old snapshot is deleted only when it is no longer current and no scan holds its lock. A crashed scan's lock is released by the operating system.

Updates and scans never wait on each other. A snapshot is about 7 GB on disk, and node disk is sized to hold several at once.

A database's maximum age is 48 hours from its upstream build time, and is configurable. The updater checks upstream at least hourly. If upstream is unreachable, scanning continues on the latest snapshot; once a database passes its maximum age, scans are still run and returned, marked `INCOMPLETE`.

### Authentication and authorization

An API gateway sits in front of the Scan API and issues tokens to pipelines. Callers present a short-lived JWT, which the Scan API verifies itself (signature, issuer, audience, and expiry, against the gateway's cached public keys), so a request that bypasses the gateway is still rejected. Token claims determine which registries and repositories a caller may scan and which results it may read. whalewatch does not issue tokens.

A request that waits for a result returns before the gateway's timeout, with the job ID if the scan is still running.

### Result freshness and retention

Retention and freshness are separate. A result stays readable by job ID for its retention period, 7 days by default and configurable; its SBOM expires with it. A result is current only while the snapshot and tool versions that produced it are the ones in service. Publishing a new snapshot makes earlier results stale for reuse without deleting them.

### Observability

Every component writes one structured JSON object per line to standard output. The cluster's log collector ships the lines to Loki; whalewatch does not send logs to Loki itself, so a Loki outage does not affect scans.

**Fixed vocabulary.** Event names and field names come from one catalog shared by all components. Queries and alerts depend on them, so they change only as a deliberate contract change. Fields are flat, so each is directly queryable. Identifiers such as the correlation ID are fields, not Loki labels, which keeps label cardinality low.

**Correlation.** The API gateway supplies a correlation ID in the `X-Correlation-ID` request header. The API validates its length and characters, generates one if it is missing or invalid and says so in the log, returns it on the response, and stores it with the job. Every line about a request or its scan carries the correlation ID and the scan ID.

Logging is best effort: a crash can lose lines, so the log is for tracing and troubleshooting and is not an audit record.

When identical requests share a running scan, the stages are logged once under the correlation ID of the request that started it. Each request that attaches logs a link from its own correlation ID to the scan ID, and completion is logged once for every attached correlation ID, so a search on any of them reaches the outcome. A scan that ends without a result logs a failure event the same way.

**Caller identity.** Request and completion events name the caller from the verified token (its `sub` claim). Rejected authentication is logged with the reason and no claimed identity.

**Stage durations.** Queue wait, image resolution, pull, cataloging, each scanner, merge, SBOM storage, and result storage are each timed in milliseconds, along with the total.

**Results are summarized, never logged.** A completion event carries the outcome, completeness, gap codes, whether the OS is end-of-life, and the number of findings at each severity. A finding is counted once, at the highest severity any of its sources gave it; this count exists only in logs and is not part of the result.

**Never logged:** findings, vulnerability IDs, package names, SBOM content, tokens, credentials, SBOM download URLs (anyone holding one can download the document), or raw output from the scanning tools.

Components with no request behind them, such as the database updater and node sync, log with the same catalog and identify the snapshot instead.

**Queue.** The number of queued and running jobs and the age of the oldest queued job are logged at a fixed interval, so a growing queue can be seen and alerted on from the log.

### Security boundaries

- Images are untrusted input, with limits on size, layer count, decompression, and scan time.
- Only configured registries can be reached, and callers are authorized for what they ask to scan.
- Scanning tools are pinned by digest and verified before use.
- Worker network egress is limited to HTTPS and the job store and never reaches the node's instance metadata. Registry access itself connects only to configured registries and the hosts they redirect to; narrowing the pod's egress to those by name belongs to the operator's network layer.
- Scanner processes are confined by the kernel. Each can read only the image, its database, and its own scratch space, cannot inspect the worker process, and cannot open a socket of any kind, so no registry, job store, or cloud credential is within its reach and a scan cannot call out. A worker that cannot confine its tools does not scan.

### Evolution

Worker stages (fetch, catalog, match, merge) have explicit interfaces. Performance testing determines whether to split them into separately scaled services backed by shared artifact storage. The signals for splitting are stages with sharply different resource needs, or image transfer dominating scan time.

A later caching layer answers a repeat request from a stored result only while that result is current, for the same digest and platform. It stores SBOMs and findings separately: an SBOM stays valid for a given digest, platform, and cataloger version, while findings go stale when vulnerability data changes. Re-matching Trivy without pulling the image again would need Trivy's own inventory stored as well.

## Key Design Decisions

| Decision | Choice | Alternatives and why not |
|---|---|---|
| Service shape | API, durable queue, stateless worker pool | A synchronous API is simpler but ties scan capacity to open requests and handles bursts poorly. Separate fetch, catalog, and match services scale independently but need shared artifact storage and more operation than is justified before performance testing. |
| Cataloging and matching | Syft produces the SBOM; Grype matches it; Trivy analyses the image as a second source | Trivy alone offers one source. Feeding Trivy the Syft SBOM risks lower accuracy than direct image analysis. |
| Partial scanner failure | Return what was found, marked `INCOMPLETE`; never `NO_KNOWN_VULNERABILITIES` | Failing the whole job discards known vulnerabilities. Ignoring the failure produces false assurance. |
| Queue and job storage | PostgreSQL for both | A dedicated broker adds a second stateful system that the expected request rate does not require. |
| Holding a job | A time-limited lease claimed in a short PostgreSQL transaction and renewed by the worker | A row lock held for the whole scan needs no expiry logic, but holds a connection and an open transaction for every running scan and delays database cleanup during long ones. A Kubernetes Job for each scan isolates each image, but adds pod start time to every scan, a dispatcher to run, and heavy Kubernetes API traffic. |
| Scans per worker | One scan in each worker pod | Several in a pod give more throughput for the CPU, but a scan's memory varies from under 200 MiB to several GiB with the image's contents, and running out of memory would take the neighboring scans too. |
| SBOM storage | S3, linked from the result | SBOM documents are large and written once; keeping them in PostgreSQL bloats the job store. |
| Caller authentication | Short-lived JWTs issued by the API gateway and verified by the Scan API | Static API keys are long-lived secrets in pipeline configuration. Mutual TLS adds certificate lifecycle management for every pipeline. Trusting the gateway without verification leaves the API open to anything that can reach it directly. |
| Database distribution | One download per node, shared read-only from local disk, from an S3 store of signed snapshots | A network filesystem puts database reads on the network. A download per worker pod repeats a multi-gigabyte unpack on every scale-up. A central Trivy server has no Grype equivalent. Snapshots as OCI artifacts would tie the platform to a registry that accepts them and need registry access to handle artifacts. A store with no signature would trust everything that can write to the bucket. |
| Multi-platform images | The caller names the platform; a request that omits it for a multi-platform image is rejected with the available platforms | Choosing a default platform makes the caller infer what was scanned. Scanning all platforms multiplies cost for images the caller may not release. |
| Scanner execution | Separate processes behind adapters | Linking the tools as libraries lets one crash take down the worker and couples their dependency versions. |
| Confining scanner processes | Landlock for files and a system call filter that refuses sockets, both applied by the worker to each tool process it starts | Running the tools as another user keeps them from the worker's files and environment but needs the worker to hold the capabilities to change user, and leaves the tools the pod's network. A separate container for the tools isolates them fully but needs the image and results passed between containers and a second set of limits to size. Scrubbing only the tools' environment leaves the worker's own environment and mounted secrets readable by a tool running as the same user. |
| Queue under overload | Refuse new submissions past a queue limit and a per-caller share | Accepting everything keeps the API simple but, with first-in first-out order and an hour's age limit, sustained overload makes every delivered result nearly an hour old. Priorities between callers need a notion of importance the platform does not have. |
| Scaling workers | The cluster's autoscaler reads queue depth from the job store | A fixed worker count is sized for the peak and idle otherwise. A metrics endpoint for the autoscaler to read adds the collector the telemetry decision avoids. |
| Schema changes | A migration job at deploy time; other processes check the schema and refuse one they do not know | Migrating when any process starts needs no extra step, but gives every worker, which handles untrusted images, the right to change the schema, and lets an old binary run against a schema newer than it knows. |
| Language | Go | The three tools are written in Go, which eases sharing their types and formats. |
| Telemetry | Structured JSON logs to standard output | Prometheus metrics and OpenTelemetry tracing add collectors and an instrumentation surface beyond what is needed now; stage durations and correlation IDs in logs answer the current questions. Pushing logs from the application to Loki would couple scans to Loki's availability. |
| SBOM format | CycloneDX | SPDX serves license compliance more than vulnerability exchange. |

## Success Metrics

- Zero `NO_KNOWN_VULNERABILITIES` results from scans with a failed or skipped step.
- Upstream vulnerability data outages cause no failed scan requests while snapshots are within maximum age.
- Throughput rises close to linearly as workers are added.
- The platform sustains peak release volume with a bounded queue wait.
- A pipeline has its result within 5 minutes of asking, queue wait and image pull included, and usually much sooner. A pipeline waits at most an hour, so a job that has not ended by then is of no use to its caller.

Throughput and availability targets, and how often the 5 minutes must be met, are set from measured performance testing.

## Sizing Assumptions

50,000 images a day with a 10x peak, at 30 to 60 seconds per scan, or about 175 to 350 concurrent scans, and so as many worker pods. Performance testing replaces these with measurements.

[Scanning 40 public images](benchmarks/2026-12-08.md) on a laptop, without image pulls or queueing, took a median of 5 seconds, 28 seconds at the 90th percentile, and 144 seconds for the largest.

## Open Questions

- Image size distribution, and how long pulling images takes.
- Whether the gateway uses a different correlation header, and whether `sub` is the claim that best identifies a pipeline.
- The gateway's token claims, public key endpoint, and request timeout.
- Which kernel the worker nodes run. Confining a tool needs Landlock at ABI 4 (Linux 6.7), the first that denies TCP connections as well as file access, and a kernel that filters system calls.
- The queue limit and the per-caller share, which are set from measured throughput.
- Whether many concurrent scans reading one read-only database hold up on production hardware and storage, and over long periods. Trivy and Grype gave the same findings, and left the files unchanged, with 32 concurrent processes in the [adapter behavior experiment](experiments/adapter-behavior/README.md).

## References

- [Deployment design](intent/deployment/deployment-design.md)
- [Scanner evidence experiment](experiments/scanner-evidence/README.md)
- [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype), [Trivy](https://github.com/aquasecurity/trivy)
- [CycloneDX](https://cyclonedx.org/)
- [Trivy supply chain advisory, March 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
