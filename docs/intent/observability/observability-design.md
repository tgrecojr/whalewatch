---
parent: high-level-design
prefix: OBS
---

# Observability

## Context and Design Philosophy

Operators follow a release from the pipeline through whalewatch using logs alone. Queries and alerts depend on the log, so it has a fixed shape, and what may appear in it is decided in advance.

Logging is best effort. A crash can lose lines, including a scan's completion lines, so the log is a troubleshooting aid and not an audit record.

This component owns:

- the log line format, the event catalog, and field names
- correlation ID rules
- what must never be logged
- the logging package every component uses

Each component owns calling it at the right moments. Collecting, storing, retaining, and alerting on logs belong to the operator's logging platform.

## Line Format

One JSON object per line on standard output, UTF-8. Every field is a string, number, or boolean: no nesting and no arrays, because Loki's `json` parser does not extract arrays.

Every line carries:

| Field | Content |
|---|---|
| `ts` | RFC 3339 UTC with nanoseconds. |
| `level` | `info`, `warn`, or `error`. |
| `event` | A name from the catalog. |
| `log_schema` | Version of this catalog, starting at `1`. |
| `service` | `api`, `worker`, `db-updater`, `db-sync`, or `migrate`. |
| `version` | whalewatch build version. |
| `instance` | Pod name. |

There is no free-text message field; `event` says what happened.

In the catalog, a field marked `?` is optional and is left off when it does not apply or its value is not known. Every other listed field is always present; a required string whose value is not known is `unknown`.

## Correlation

| Rule | Detail |
|---|---|
| Source | The `X-Correlation-ID` request header; the header name is configurable. |
| Valid | 1 to 128 characters from `A-Z a-z 0-9 . _ : -`. |
| Missing or invalid | A random ID is generated. The rejected value is not logged. |
| Repeated header | More than one value is invalid, since a caller's own header must not pass for the gateway's. |
| `correlation_id_source` | `gateway` or `generated`. |
| Response | The ID is returned in the same header, on errors too. |
| Persistence | Stored with the job, so workers log it. |

The correlation ID identifies a request for tracing. It is never used to authorize, to match jobs, or to look up results, and need not be unique.

A request that attaches to a running scan keeps its own correlation ID. Stage events carry the ID of the request that started the scan. `scan.attached` links each further ID to the scan ID. The event that ends a scan, `scan.completed` or `scan.failed`, is emitted once per request, even when requests share an ID, with `primary` true only on the line for the request that started the scan.

## Event Catalog

Field groups used below:

- **request**: `correlation_id`, `correlation_id_source`, `caller`
- **image**: `registry`, `repository`, `digest`, `platform`
- **scan**: `correlation_id`, `scan_id`

Fields listed are in addition to the common fields. `scan_id` is the job ID, a UUID, and the same value as `scan_id` in the result.

### API

| Event | Level | When | Fields |
|---|---|---|---|
| `request.completed` | info | Every HTTP request except health checks | `correlation_id`, `correlation_id_source`, `caller?`, `method`, `route`, `status_code`, `duration_ms`, `scan_id?` |
| `auth.rejected` | warn | Authentication or authorization fails | `correlation_id`, `correlation_id_source`, `caller?`, `reason_code`, `scan_id?`, `requested_reference?` |
| `scan.submitted` | info | A job is created | request, `scan_id`, image, `requested_reference`, `duration_resolve_ms` |
| `scan.attached` | info | A request joins a queued or running job | request, `scan_id`, image, `requested_reference`, `duration_resolve_ms` |
| `scan.rejected` | warn | A submission is refused | request, `requested_reference`, `reason_code`, `duration_resolve_ms?` |
| `result.read` | info | A result is returned, whether on submission or on a later read | request, `scan_id`, `outcome`, `completeness` |

`route` is the route template, such as `/scans/{id}`, never the requested URL, and `unmatched` when no route matches. `method` is a standard HTTP method or `OTHER`.

`caller` is present only for a verified token, so a claimed identity is never logged. A request that ends with no answer is still logged: `status_code` is 499 when its caller went away and 408 when its body did not arrive in time. `request.completed` and `auth.rejected` carry the scan ID the request named in its URL, if it has the form of a scan ID. `auth.rejected` also carries the image reference when authorization of a verified token fails; the body of an unauthenticated request is not read for logging.

`requested_reference` is logged only if it parses as an image reference that begins with a registry host (a name containing a dot or a port), holds no token-shaped string, and is at most 512 characters. It is logged as the scan API took it, with the registry host in lower case, and is otherwise unaltered; if it fails these tests it is `unknown`. A short name such as `nginx:1.27` is indistinguishable from `user:password`.

### Worker and job lifecycle

| Event | Level | When | Fields |
|---|---|---|---|
| `scan.started` | info | A worker takes a job | scan, image, `attempt`, `node`, `snapshot_id?`, `duration_queue_wait_ms` |
| `stage.completed` | info, or warn if not successful | A stage ends | scan, `attempt`, `stage`, `scanner?`, `status`, `duration_ms`, `error_code?`, `error_detail?` |
| `scan.completed` | info | A result is stored; once per request | See below |
| `scan.requeued` | warn | A job goes back to the queue | scan, `attempt`, `reason_code`, `stage?` |
| `scan.failed` | error | A job ends and no result can be stored; once per request | request, `scan_id`, image, `attempt`, `reason_code`, `stage?`, `primary`, `duration_total_ms` |

`stage` is `pull`, `catalog`, `scanner`, `merge`, `sbom_store`, or `result_store`; a `scanner` stage also carries `scanner`. `status` is `SUCCEEDED`, `FAILED`, or `TIMED_OUT`. A stage that does not run emits nothing. `error_code` is present on every stage that did not succeed.

A job that exhausts its attempts, including by repeatedly crashing its worker, or that expires still gets a stored `INDETERMINATE` result and logs `scan.completed`. `scan.failed` is only for a job whose result cannot be stored at all.

`scan.requeued`, `scan.failed`, and the `scan.completed` of a job no worker finished are logged by whichever component requeues or ends the job, since a crashed worker logs nothing. The `stage` of `scan.requeued` and `scan.failed` is the stage the job last recorded.

### Completion

`scan.completed` carries:

| Fields | Content |
|---|---|
| request, `scan_id`, image | Who asked and for what. |
| `attempt` | The last attempt; 0 for a job no worker started. |
| `primary`, `shared` | Whether this line is for the starting request, and whether more than one request shares the scan. |
| `outcome`, `completeness` | From the result. |
| `gap_codes` | Distinct codes, sorted, joined with commas; empty when complete. |
| `os_end_of_life` | Whether the result has an end-of-life finding. |
| `findings_total`, `findings_critical`, `findings_high`, `findings_medium`, `findings_low`, `findings_negligible`, `findings_unknown` | Counts. |
| `snapshot_id?` | Vulnerability data used. |
| `duration_total_ms` | From job creation to stored result, across all attempts. It measures the scan, not how long a later-attached request waited. |
| `duration_queue_wait_ms` | From when the job was last queued, any retry delay included, to the final attempt's claim; for a job that ended while queued, to its end. |
| `duration_pull_ms?`, `duration_catalog_ms?`, `duration_merge_ms?`, `duration_sbom_store_ms?` | Stage durations in the final attempt. |
| `duration_scanner_<name>_ms?` | One for each scanner that ran in the final attempt, such as `duration_scanner_grype_ms`. |

A job the sweeper ends has no stage durations, since an abandoned attempt records none.

Each finding is counted once, at the highest severity among its sources, ordered `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NEGLIGIBLE`, `UNKNOWN`. The six counts sum to `findings_total`. An end-of-life finding counts in `findings_high`.

A scanner's name is the one its adapter gives: 1 to 32 lowercase letters, digits, and underscores, beginning with a letter. The logging package holds no list of scanners, so adding an adapter adds its name to `scanner` and its own duration field with no change to the package.

The result's own storage is timed only in its `stage.completed` event, since the completion event is emitted after it.

### Vulnerability data, dependencies, and process

| Event | Level | When | Fields |
|---|---|---|---|
| `db.fetch.failed` | warn | Upstream data cannot be fetched | `database`, `error_code`, `error_detail?` |
| `db.publish.failed` | error | A snapshot cannot be published | `snapshot_id`, `error_code`, `error_detail?` |
| `db.snapshot.published` | info | A verified snapshot is published | `snapshot_id`, `duration_ms` |
| `db.snapshot.rejected` | error | A snapshot or one of its databases fails verification | `snapshot_id`, `database?`, `reason_code` |
| `db.snapshot.held` | warn | A snapshot retired longer than the hold limit is still held | `snapshot_id`, `node`, `held_minutes` |
| `worker.not_ready` | warn | A worker cannot claim, or was at fault in an attempt: it cannot confine its tools, cannot pin a snapshot, its scratch volume is short of space or cannot be measured, or it could not run its tools or store an image | `node`, `reason_code` |
| `queue.depth` | info | Once in each interval, by one sweeper | `queued`, `running`, `duration_oldest_queued_ms` |
| `schema.migrated` | info | The migration program has brought the job store's schema up to date | `changes`, the number it applied |
| `db.sync.failed` | error | A node cannot download, verify, or activate a snapshot | `node`, `snapshot_id?`, `error_code`, `error_detail?` |
| `db.snapshot.activated` | info | A node switches to a snapshot | `snapshot_id`, `previous_snapshot_id?`, `node`, `duration_ms` |
| `db.snapshot.removed` | info | A node deletes an old snapshot | `snapshot_id`, `node` |
| `db.stale` | error | A node's current database is past its maximum age; repeated hourly by that node's sync | `node`, `database`, `snapshot_id`, `age_hours` |
| `dependency.failed` | error | PostgreSQL, S3, the gateway's public keys, or a registry cannot be used | `dependency`, `host?`, `error_code`, `error_detail?`, `correlation_id?`, `scan_id?` |
| `registry.rejected` | warn | A registry says an image does not exist or refuses the service's credentials | `host`, `status_code`, `correlation_id?`, `scan_id?` |
| `service.started` | info | A process is ready, or the run of a program that makes one run begins | none |
| `service.stopping` | info | A process begins shutting down, or its one run ends | `reason_code` |
| `service.refused` | error | A process refuses to start because of its settings | `settings`, the names of those at fault, never their values |
| `error.internal` | error | An unexpected failure with no more specific event | `error_code`, `error_detail?`, `site?`, `correlation_id?`, `scan_id?`, `attempt?` |

Every program logs `service.started` and `service.stopping`: the scan API, the worker, the node sync, the database updater, and the migration program. The updater and the migration program make one run and exit, so they log `service.started` when their settings are accepted and the run begins, and `service.stopping` when it ends. The `reason_code` of `service.stopping` is `SHUTDOWN` when the process was told to stop, `COMPLETED` when a run ended as it should, and `FAILED` when the process stops because it cannot go on. A process that refuses its settings logs `service.refused` and neither of the two.

`error.internal` has the code `PANIC` for a recovered panic and `LIBRARY_LOG` for text a library wrote to a standard logger. A `PANIC` carries `site`, a name fixed in the code for the goroutine or step that was recovered, such as `worker.renew_lease`, so that the line says where to look without holding anything the panic said.

An HTTP status is always `status_code`, in `request.completed` and in `registry.rejected`; `status` is only ever a stage's status word, so the field has one type.

`dependency` is `postgres`, `s3`, `gateway_keys`, or `registry`, and for a registry `host` names it. A registry may answer 404 for an image the credentials may not read, so `registry.rejected` gives the operator the host and status that the caller cannot be told. A dependency failure during a scan stage logs both `stage.completed` and `dependency.failed`. Registry failures appear in the `pull` stage or in `scan.rejected`.

## What Is Never Logged

- findings, vulnerability IDs, package names or versions, file paths from inside an image, and SBOM content
- tokens, credentials, authorization headers, and database connection strings
- SBOM download URLs and any other signed URL
- output from Syft, Grype, or Trivy
- request or response bodies
- gap `detail` and suggestions, which can name files and packages

## Preventing Leaks

The logging package exposes one function per event, taking typed fields. Components cannot add fields or events. A lint rule forbids the standard logging packages, printing, and direct writes to standard output and error outside it; it guards against mistakes and is not a complete barrier.

`error_code` and `reason_code` come from fixed lists held by the logging package; the design of each component that logs them adds its codes, and a test fails for a code in the lists that no design names. The package's own are the error codes `UNKNOWN`, `LIBRARY_LOG`, and `PANIC`, and the reason codes `UNKNOWN`, `SHUTDOWN`, `COMPLETED`, and `FAILED`.

Every string field accepts only listed values or a defined shape, and is `unknown` otherwise, so a component's mistake does not put content in the log:

| Fields | Accepted |
|---|---|
| `outcome`, `completeness`, `status`, `stage`, `dependency`, `database`, `correlation_id_source`, `method` | The values listed for them; databases are `grype`, `trivy`, and `trivy-java`. |
| `scanner` | 1 to 32 lowercase letters, digits, and underscores, beginning with a letter. A duration is written only for a scanner whose name has that shape. |
| `site` | Lowercase words joined by dots and underscores, at most 64 characters. |
| `gap_codes` | Words of capital letters and underscores. |
| `registry`, `repository`, `digest`, `platform` | A host with optional port, a repository path, an algorithm and hex digest, and `os/arch[/variant]`. |
| `route` | A path of plain segments and `{name}` placeholders. |
| `node`, `snapshot_id` | A host name, and up to 128 characters of the correlation ID alphabet. |

`caller` is free text. If it holds anything that looks like a credential or a query (a token-shaped or bearer string, user information, or a query or fragment on a URL), the whole value is replaced with `[removed]`. It is truncated to 512 characters.

`error_detail` is the other free-text field, and the package writes it only for error types it recognizes, rendering the text itself from their safe parts. Any other error has a code and no detail. A request error shows its method, scheme, and host, never its path or query. A `stage.completed` for the `pull`, `catalog`, `scanner`, or `merge` stage never has detail, because those errors can quote image content, tool output, or registry responses. Detail is truncated to 500 characters.

Output that does not come from the logging package is closed off:

- The standard output and error of Syft, Grype, and Trivy processes are always captured, never inherited.
- Every program redirects the Go default loggers into the package as the first thing it does, and gives every HTTP server it runs, the worker's probe listener included, the package's error logger. The package records `error.internal` and discards the message text. Debug messages are dropped without a line, since recording library chatter as errors would bury real ones.
- A panic in any goroutine whalewatch starts, or in a step it guards, is recovered and recorded as `error.internal` with its `site` and without the panic value.

A fatal runtime error, or a panic in a goroutine a dependency starts, still prints raw text to standard error. These lines are not JSON and are the one exception to the line format.

## Behavior and Configuration

- Log lines are written synchronously. When standard output backs up, the writer waits, so no line is dropped for being slow; a stalled log pipeline on a node slows the work on that node.
- A write that returns an error does not fail the request or the scan, and a closed output pipe does not end the process.
- After a partly written line, the next one starts on a new line, so only the torn line is unreadable.
- Every catalog event is always written; there is no log level setting.

## Finding a Request

The queries assume one stream label, `app="whalewatch"`, set by the log collector. The collector sets no stream label named like a catalog field, because Loki renames a colliding extracted field to `<name>_extracted`.

```logql
{app="whalewatch"} | json | correlation_id="…"
{app="whalewatch"} | json | event="scan.completed" | primary="true" | outcome="INDETERMINATE"
```

If the first query shows `scan.attached`, searching its `scan_id` gives the stages, which are logged under the starting request's ID. Counting or averaging over scans filters on `primary="true"`; counting what callers were told does not.

## Obligations on Other Components

- The job store keeps each request's correlation ID, correlation ID source, and caller with the job.
- A worker records the job's current stage as it enters it.
- A request either attaches before the job's ending events are emitted, or starts a new job.
- A job that exhausts its attempts or expires is given an `INDETERMINATE` result with the gaps that explain it.
- Only the component whose result is stored emits `scan.completed`.
- Every component that starts a goroutine or a tool process follows the output rules above.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Enforcing the vocabulary | A typed function per event | A shared logger with naming conventions | Conventions drift, and a free-form logger lets a finding or token into the log by accident. |
| Field shape | Flat scalars | Nested objects and arrays | A flat name is the name a query uses, and Loki's `json` parser skips arrays. |
| Values that look secret | Replace the whole value | Trim the secret out of the value | Trimming depends on finding where a secret ends, which quotes, spaces, and unencoded characters defeat. |
| Free-text errors | Detail only for recognized error types | Codes only; every error string, scrubbed; raw error strings | Codes alone make storage and database failures hard to diagnose. Pattern scrubbing cannot recognize package names, file paths, or every credential format. |
| Shared scans | Stages once, ending event per request | Duplicate every event per request; one ending event only | Duplicating inflates volume; one ending event leaves attached pipelines with no outcome under their ID. |
| Delivery guarantee | Best effort | At least once, tracking unwritten completion lines in the job store | Tracking adds state and recovery work to the job design, and the log is not needed as an audit record. |
| Backed-up output | Writer waits | Buffer and drop, counting losses | Slow output is not a reason to lose lines; trustworthiness comes before speed. |
| Log level setting | None | A configurable level | Suppressing `info` would remove who asked and what they were told, which tracing a request depends on, and the catalog has no `debug` events to turn on. |
| Delivery | Standard output | Push to Loki | Scans do not depend on Loki being available. |

## Open Questions & Future Decisions

### Deferred

1. Whether to send the correlation ID to registries and S3, so their access logs can be joined.
2. Metrics derived from these events.
