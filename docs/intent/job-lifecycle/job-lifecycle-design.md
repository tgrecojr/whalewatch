---
parent: high-level-design
prefix: JOB
---

# Job Lifecycle

## Context and Design Philosophy

A job is one scan that one or more requests are waiting for. Workers can die at any moment and pipelines gate releases on the answer, so every job ends: with the result of a scan, or with a result saying why there is none. At most one result is ever stored for a job.

This component owns:

- the job store: jobs, the requests attached to them, and stored results
- job states, claiming, leases, attempts, and time limits
- joining identical requests to one job
- ending jobs that no worker finishes, and removing expired ones

Endpoints, authorization, and how a waiting request learns that its job ended belong to the API. Resolving and pulling images belong to registry access. Running the tools belongs to [scanning](../scanning/scanning-design.md), and building the result to [scan result](../scan-result/scan-result-design.md).

## The Job Store

PostgreSQL 19. Every time used for leases, limits, and expiry is the database's clock, so that differences between pod clocks do not matter.

The schema is a set of numbered SQL files built into the program. A process applies those not yet applied when it starts, one process at a time under a database lock, so that replicas starting together do not collide.

| Record | Holds |
|---|---|
| Job | Scan ID (a UUID); registry, repository, requested reference, digest, platform, and scanner set; state; attempt number; lease token and expiry; current stage; when it was created, last requested, last queued, last claimed, and not to be claimed before; the current attempt's scan deadline and abandonment time; the tool versions of the worker that last claimed it; the stored result, the SBOM's location, and expiry once ended |
| Request | The job it is attached to; correlation ID and its source; caller; when it arrived; whether it started the job |

A stored result is the result document as bytes, so that no content taken from an image can be refused by a column type. It carries no SBOM download URL or expiry. The job store returns exactly the bytes it was given; the API adds a fresh URL and expiry each time a result is read. The API also reads a job without its result, and asks which of many jobs have ended, so that a poll or a wait never loads a result.

## States

```mermaid
stateDiagram-v2
    [*] --> QUEUED: submitted
    QUEUED --> RUNNING: claimed
    RUNNING --> QUEUED: requeued
    RUNNING --> DONE: result stored by the lease holder
    QUEUED --> DONE: ended without a scan
    RUNNING --> DONE: ended by the sweeper
    RUNNING --> FAILED: no result can be stored
    QUEUED --> FAILED: no result can be stored
```

`DONE` and `FAILED` are final. `DONE` has a result. `FAILED` has none, and exists only for a result the database refuses to hold.

## Submitting and Joining

Requests are for the same scan when their registry, repository, requested reference, digest, platform, and scanner set are all equal. At most one job that has not ended exists for each, which the database enforces. The scanner set is Grype and Trivy.

A submission creates a job with its request, or attaches its request to the job that already exists. Attaching and ending each lock the job's row, so a request either attaches before the job ends, and is told its outcome, or finds it ended and starts a new job. A finished job is never joined.

## Claiming and Leases

A worker scans one job at a time. Before claiming it checks that a verified snapshot can be pinned and that it has scratch space; the check is a hint, and a pin that fails after it takes the same path. After a failed check, or an attempt in which it was at fault, it waits a minute and checks again. When idle it looks for work every second, each wait lasting between half and one and a half times that, at random, so that workers do not look together.

Claiming is one short transaction: take the oldest `QUEUED` job, by creation time, that may be claimed now and is within its age limit, skipping rows other workers have locked; make it `RUNNING`; raise its attempt number; record the claim time, the worker's tool versions, the attempt's scan deadline and abandonment time; and give it a new random lease token that expires 60 seconds later. The sweeper goes by the recorded times, so processes with different settings, as during a rollout, agree about each attempt.

The worker renews the lease every 20 seconds and records each stage as it enters it. A stage that cannot be recorded does not stop or delay the scan. Every write a worker makes names its lease token and takes effect only while the job is `RUNNING` with that token:

- A write that fails for any reason but the database refusing a result is tried again every second, until the attempt's delivery window ends. The worker then abandons the job.
- A write that matches nothing makes the worker read the job. If the job holds this worker's token and is in the state that write was making, the write took effect and only the acknowledgement was lost, and the worker carries on as though it had been told so. Otherwise the job has been taken away: the worker stops the scan and writes nothing more for it.
- Once delivery has begun, a renewal or stage record that matches nothing is ignored, so that only the delivery decides what is logged.

A worker's own requeue or failure leaves its token on the job; the sweeper's requeue or ending removes it. The token, not the clock, decides who may write, so a worker that has stalled cannot overwrite the work of the one that replaced it, or take another's result for its own.

## An Attempt

An attempt has 10 minutes from its claim to pull and scan the image. This is the scan deadline. The worker counts from when it sent the claim, so it is never later than the database expects. The **delivery window** is the minute that begins when pulling and scanning end, and is for storing the SBOM and the result. Storing the SBOM, retries included, takes at most 30 seconds of it, so that an S3 failure leaves time to store the findings.

1. Pin the current snapshot.
2. Make an empty scratch directory.
3. Pull the image.
4. Scan it.
5. Store the SBOM in S3 under a key made from the scan ID, attempt number, and lease token, so that no two workers ever write one object.
6. Merge, and store the result: set the job `DONE` with the result and its expiry, in one transaction that also reads the attached requests.
7. Log `scan.completed` for each attached request.
8. Remove the scratch directory and release the snapshot.

On a request to shut down, a worker claims nothing more and finishes its current attempt.

## Delivering or Retrying

A job has at most 3 attempts. An attempt is retried only when it has nothing to report and another may do better; anything it did learn is delivered, with its gaps. Where two rows apply, the first does.

A worker is **at fault** when it could not start a tool, prepare a tool's working files, or read its snapshot's databases, or when its readiness check fails after a scan.

| What happened | Then |
|---|---|
| The scan deadline passed, during the pull or the scan | Deliver, with `SCAN_TIMEOUT` and whatever was found |
| No scanner succeeded and the worker was at fault | Requeue; deliver what the scan reported on the last attempt |
| The scan ran, with or without failed or timed-out steps | Deliver |
| The image was not found, access was refused, it exceeds a safety limit, or its format cannot be read | Deliver, with the gap for it |
| The pull failed in a way that may pass | Requeue; deliver on the last attempt |
| The worker could not scan: no scratch space, or the snapshot cannot be used (none to pin, an unsupported schema, or a contended pin) | Requeue; deliver `INTERNAL_ERROR` on the last attempt |
| The SBOM could not be stored | Try again within its 30 seconds; then deliver with the SBOM unavailable |
| The database rejects the result's content or size | `FAILED`; log `scan.failed` |
| The result could not be stored for any other reason | Try again within the delivery window; then abandon the job to the sweeper |
| The worker died, hung, or lost contact | The sweeper requeues or ends the job |

A requeued job may be claimed again after 5 seconds the first time and 30 seconds the second. It keeps its place by creation time.

## Results Without a Scan

When a job's result is stored without its image having been scanned, whether by a worker or the sweeper, the merger is given:

- a `NOT_RUN` cataloger and one `NOT_RUN` report for each scanner in the scanner set, each with its tool's version and no databases
- no snapshot and no SBOM
- the one failure that explains it

The result is `INDETERMINATE`, with that failure as its only gap. A database listed here would add a gap of its own for having no build time.

## The Sweeper

Every API replica runs a sweep every 10 seconds, taking rows others have not locked, so any number of replicas may run it together. It does not depend on a worker being free. It checks a job's age and abandonment again while holding the job's row, in the transaction that requeues or ends it, so that a request or renewal arriving just before is honored.

A `RUNNING` job is **abandoned** when its lease has expired, or when its abandonment time has passed, however recently the lease was renewed. The abandonment time is the scan deadline, the delivery window, and a 30-second margin after the claim: 11 and a half minutes. A replica that has just started, or just regained the database, waits one lease length before treating any expired lease as abandonment, so that workers cut off by an outage can renew first.

| Finds, applying the first row that fits | Does |
|---|---|
| A `QUEUED` job, or an abandoned one, past its age limit | End with `SCAN_TIMEOUT` |
| An abandoned job with no attempts left | End with `INTERNAL_ERROR` |
| An abandoned job with attempts left | Requeue; log `scan.requeued` |
| An ended job past its expiry | Delete the job and its requests |

**Age limit.** A job is past its age limit once an hour has passed since the latest request attached to it, as no pipeline is then still waiting for it. The limit applies between attempts: an attempt that is under way finishes and delivers.

**Ending without a scan.** The sweeper delivers a [result without a scan](#results-without-a-scan), with the tool versions recorded at the last claim, or `unknown` if none, and the last claim time, or the creation time, as its start. It logs `scan.completed` for each request.

## Retention

A job and its SBOM expire 7 days after it ends. From that moment the job is treated as not found, whether or not it has been deleted, so no further link to its SBOM is issued. The sweeper deletes the job and its requests.

The sweeper does not touch S3. A bucket lifecycle rule expires every SBOM object one day after the retention period has passed since it was written, which covers those of attempts that stored no result as well.

## The Worker Process

The worker is the program `worker`: it runs until it is told to stop, one scan at a time, in a pod that holds no state between jobs. It reads its settings (see Configuration), including the registry configuration file, and refuses to start, logging `service.refused` that names every setting at fault and never a value, when any is missing or unusable. It then opens the job store, connects to the SBOM store as [object storage](../object-storage/object-storage-design.md) says, with the right to put and nothing else, and verifies and reads the versions of its three tools ([scanning](../scanning/scanning-design.md)). A tool that fails verification is refused naming that tool's path and digest settings. A process that cannot do any of these exits 1.

**Scratch space.** Scratch is a directory the deployment mounts as a volume of the pod's own, `WHALEWATCH_SCRATCH_DIR` (the system's temporary directory when it is not set). Each attempt makes a new empty directory in it, `attempt-` and a random suffix, holds the pulled image and the tools' working files there, and removes it when the attempt ends. One worker uses a scratch directory: at start it takes an exclusive, non-blocking lock on `.worker.lock` there and holds it until it exits, and a worker that finds it held is refused, naming `WHALEWATCH_SCRATCH_DIR`, so a volume shared by mistake cannot have a live scan's files removed. Holding the lock, anything named `attempt-*` found in the directory was left by a worker that died, and is removed. A scratch directory that cannot be written is refused, naming `WHALEWATCH_SCRATCH_DIR`.

**Readiness.** The worker is ready when a verified snapshot can be pinned (`pin.Ready` on `WHALEWATCH_SNAPSHOT_DIR`, which the node's sync fills) and the scratch volume has at least `WHALEWATCH_SCRATCH_MIN_FREE` bytes free. The default of the minimum is the registry's largest image (`WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES`) and 2 GiB, so that a pull that is allowed to be that large has room for it and for the tools' work. The same check runs before every claim (`JOB-CLAIM-002`) and answers the pod's readiness probe, so that a pod on a node that has not finished its first sync does not complete a rollout and claims nothing. While an attempt runs, the probe stays ready: the worker was ready when it claimed, and the attempt's own files are what fill the volume.

**Probes.** The process listens on `WHALEWATCH_HEALTH_LISTEN` (`:8081` by default) and answers two requests with no token and no log line: `GET /healthz` is 200 while the process runs, and `GET /readyz` is 200 when the worker is ready and 503 otherwise, and 503 from the moment the process is told to stop. An exec probe would start a process on every check, and a worker has no other port to ask. The listener opens first, before the tools are verified, so a slow start is not taken for a dead process: `/healthz` answers from then on and `/readyz` answers 503 until the worker is running. A listener that cannot be opened is refused, naming the variable.

**Check.** Run with `--check`, the worker program reads its probe address, asks that listener for `/healthz`, and exits 0 if it answers 200 and 1 otherwise, writing nothing. It is the image's health check ([deployment](../deployment/deployment-design.md)).

**Stopping.** On SIGINT or SIGTERM the worker claims nothing more, finishes the attempt it has within that attempt's own deadlines, and exits 0; the probes keep answering until then. The pod's termination grace period is set as the Configuration says.

**Credentials.** The worker process holds the job store's URL and the SBOM store's credentials. A scanner is a child process whose environment [scanning](../scanning/scanning-design.md) builds in one place, from a home and a temporary directory in its scan's scratch and nothing of the worker's, so none of them reaches a tool, and the worker's role has no right on the snapshot store.

## Logging

Events are those of the [observability design](../observability/observability-design.md). This component adds the reason codes `LEASE_EXPIRED`, `PULL_FAILED`, and `WORKER_NOT_READY` for `scan.requeued` and `RESULT_REFUSED` for `scan.failed`, and the error codes `STORAGE_UNAVAILABLE` for a failed `sbom_store` stage and `JOB_STORE_UNAVAILABLE` for a failed `result_store` stage.

## Configuration

An operator sets each in the environment of the processes that use it. A duration is written as a number with a unit, such as `30s` or `10m`, and retry delays as a comma-separated list of durations.

| Setting | Variable | Default |
|---|---|---|
| Attempt time limit | `WHALEWATCH_ATTEMPT_LIMIT` | 10 minutes |
| Delivery window | `WHALEWATCH_DELIVERY_WINDOW` | 1 minute |
| SBOM storage limit | `WHALEWATCH_SBOM_LIMIT` | 30 seconds |
| Abandonment margin | `WHALEWATCH_ABANDON_MARGIN` | 30 seconds |
| Attempts per job | `WHALEWATCH_ATTEMPTS` | 3 |
| Lease length | `WHALEWATCH_LEASE` | 60 seconds |
| Lease renewal interval | `WHALEWATCH_LEASE_RENEWAL` | 20 seconds |
| Age limit | `WHALEWATCH_AGE_LIMIT` | 1 hour after the latest request |
| Retry delays | `WHALEWATCH_RETRY_DELAYS` | 5 seconds, 30 seconds |
| Idle poll interval | `WHALEWATCH_POLL_INTERVAL` | 1 second |
| Sweep interval | `WHALEWATCH_SWEEP_INTERVAL` | 10 seconds |
| Result retention | `WHALEWATCH_RETENTION` | 7 days |

The worker process also reads these, and the settings of [registry access](../registry/registry-design.md), [scanning](../scanning/scanning-design.md), and the [snapshot directory](../database-distribution/database-distribution-design.md) it pins from:

| Setting | Variable | Default |
|---|---|---|
| Scratch directory | `WHALEWATCH_SCRATCH_DIR` | the system's temporary directory |
| Free space required to be ready | `WHALEWATCH_SCRATCH_MIN_FREE` | the maximum image size plus 2 GiB |
| Probe address | `WHALEWATCH_HEALTH_LISTEN` | `:8081` |
| Node name for events | `WHALEWATCH_NODE_NAME` | the host name |

The job store is `WHALEWATCH_DATABASE_URL` and the SBOM store `WHALEWATCH_SBOM_STORE`. A size is written plainly in bytes or with a unit, such as `25GiB`.

The defaults are starting values, to be revisited with measurements of pull times and queueing. Each can be set by the operator. Where more attempts are allowed than there are retry delays, later retries wait as long as the last one. A process refuses to start with a setting that is not positive, a renewal interval that is not shorter than the lease, or an SBOM storage limit that is not shorter than the delivery window.

The deployment must keep two things in step with these settings: a worker pod's termination grace period is at least the attempt time limit, delivery window, and abandonment margin together, and S3 expires every SBOM object one day after the retention period.

## Testing

Tests of the job store run against a real PostgreSQL 19, since claiming, locking, and the one-unended-job rule depend on how the database behaves. Tests that need S3 run against RustFS.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Test database and object store | Real PostgreSQL and RustFS | In-memory stand-ins; an embedded database | A stand-in shows nothing about locking or S3 behavior. |
| Schema changes | Embedded SQL files applied at startup | A migration library; a separate migration job | The schema is small, and neither a dependency nor another deployment step is needed for it. |
| Holding a job | A lease with a token that fences every write | A row lock for the whole scan; a Kubernetes Job per scan | See the high-level design. |
| Who may write after a lease expires | The holder of the current token | Refuse writes once the time passes | Until another worker or the sweeper takes the job, the finished work is good and discarding it only delays the pipeline. |
| What makes requests identical | Registry, repository, requested reference, digest, platform, scanner set | Digest, platform, and scanner set alone; leaving out the requested reference | A result names the repository and reference it was asked for, and is read by callers authorized for that repository. A shared job across either would show one caller what another asked, and give a policy engine a reference it never sent. |
| Age limit counted from | The latest attached request | The job's creation | A request that joins an old job would otherwise be given almost no time. Attempts and their time limit still bound the work done. |
| Age limit and a running attempt | The attempt finishes and delivers | End the job at the limit | Ending it would discard findings already in hand. The attempt ends within minutes in any case. |
| When the delivery window begins | When pulling and scanning end, with a separate limit for the SBOM | A fixed minute after the scan deadline, shared by both writes | A shared fixed window lets an S3 outage use the time needed to store the result, and keeps a quick scan retrying for ten minutes. |
| A scan the worker spoiled | Requeue when no scanner succeeded, and make the worker wait | Deliver whatever the scan reported | A worker with a full disk or a damaged database would otherwise empty the queue into results that say nothing. |
| What is retried | Only attempts with nothing to report | Retry any `MAY_SUCCEED` gap | A second scan delays findings already in hand, and the pipeline can ask again. |
| Who ends abandoned jobs | A sweeper in every API replica | Idle workers; a separate scheduled job; a leader among replicas | Workers are all busy exactly when a backlog needs ending. Skipping locked rows makes a leader unnecessary. |
| A hung worker that still renews | The sweeper takes the job once the attempt's limit and delivery window pass | Trust renewal alone | A job must end even if the worker holding it never does. |
| Finding work | Idle workers poll | `LISTEN` and `NOTIFY` | A second of delay is nothing against the latency target, and polling has no connection state to recover. |
| Removing SBOMs | A bucket lifecycle rule alone | The sweeper deletes each SBOM, with the rule for leftovers | The rule is needed anyway for attempts that stored no result. Deleting as well adds S3 calls, retries, and delete permission to remove an object about a day sooner. |
| Shutting down | Finish the current scan | Hand the job back at once | Handing back discards work and uses one of the job's attempts on every deployment. |
| Worker probes | An HTTP listener answering `/healthz` and `/readyz` | An exec probe running the worker binary with a check flag | An exec probe starts a process every few seconds on a pod that is busy scanning, and cannot say when the process is stopping. A listener is the same shape as the API's. |

## Open Questions & Future Decisions

### Deferred

1. Fairness between callers: one caller's burst delays everyone behind it.
2. Refusing submissions when the queue is too long to finish within the age limit.
3. Sizing workers to the queue.
