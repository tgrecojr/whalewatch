# Observability Specs

Design: [observability-design.md](observability-design.md). The "logging package" is the one package through which every whalewatch component writes logs; its event catalog, field names, and field groups are defined in the design. A "request" is one HTTP request to the scan API. A "job" is one queued scan, which several requests may share. A scan's "ending event" is `scan.completed` or `scan.failed`.

## Line format

- [x] **OBS-LINE-001**: The logging package shall write each log entry to standard output as one UTF-8 JSON object on one line.
- [x] **OBS-LINE-002**: The logging package shall write every log field as a JSON string, number, or boolean, never as an object, array, or null.
- [x] **OBS-LINE-003**: Every log line written by the logging package shall carry `ts` (RFC 3339 UTC with nanoseconds), `level`, `event`, `log_schema` (`1`), `service`, `version`, and `instance`.
- [x] **OBS-LINE-004**: The logging package shall write no free-text message field.
- [x] **OBS-LINE-005**: When an optional field of a log event does not apply or has no known value, the logging package shall leave it out of the line.
- [x] **OBS-LINE-006**: When a required string field of a log event has no known value, the logging package shall write it as `unknown`.
- [x] **OBS-LINE-007**: The logging package shall expose one function per catalog event, each accepting only that event's typed fields.
- [x] **OBS-LINE-009**: No log event shall carry an HTTP status in a field named `status`: an HTTP status shall be `status_code`, a number, and `status` shall be a stage's status word.
- [x] **OBS-LINE-008**: Outside the logging package and tests, the project's lint rules shall reject importing `log`, `log/slog`, or `log/syslog`; calling `fmt.Print`, `fmt.Printf`, `fmt.Println`, `print`, `println`, or `debug.PrintStack`; and using `os.Stdout`, `os.Stderr`, `os.NewFile`, or the `syscall` and `unix` write function and standard descriptors.

## Correlation ID

- [x] **OBS-CORR-001**: The scan API shall take a request's correlation ID from the configured request header, `X-Correlation-ID` by default.
- [x] **OBS-CORR-002**: The scan API shall accept a supplied correlation ID only if it is 1 to 128 characters from `A-Z a-z 0-9 . _ : -`.
- [x] **OBS-CORR-003**: If a request's correlation ID is missing or invalid, then the scan API shall use a randomly generated one and shall log the rejected value nowhere.
- [x] **OBS-CORR-004**: Log events carrying a request's correlation ID source shall give `correlation_id_source` as `gateway` for a supplied ID and `generated` for a generated one.
- [x] **OBS-CORR-005**: The scan API shall return the request's correlation ID in the configured header on every response, including error responses.
- [x] **OBS-CORR-006**: The system shall not use a correlation ID to authorize a request, match a job, or look up a result.
- [x] **OBS-CORR-007**: The job store shall keep with a job the correlation ID, correlation ID source, and caller of every request that started or attached to it.
- [x] **OBS-CORR-008**: Worker events about a job (`scan.started`, `stage.completed`, `scan.requeued`) shall carry the correlation ID of the request that started the job.
- [x] **OBS-CORR-009**: If a request carries more than one value of the correlation ID header, then the scan API shall treat the correlation ID as invalid.
- [x] **OBS-CORR-010**: `scan_id` in every log event shall be the job ID, a UUID, equal to `scan_id` in the job's result.

## API events

- [x] **OBS-API-001**: When the scan API finishes any HTTP request other than a health check, it shall log `request.completed`, including a request that ends with no answer (API-LOG-006).
- [x] **OBS-API-002**: In `request.completed`, `route` shall be the route template, or `unmatched` when no route matches, and never the requested URL.
- [x] **OBS-API-003**: In `request.completed`, `method` shall be a standard HTTP method or `OTHER`.
- [x] **OBS-API-004**: When authentication or authorization of a request fails, the scan API shall log `auth.rejected` with a reason code.
- [x] **OBS-API-005**: The scan API shall log a `caller` only from the `sub` claim of a verified token, never an identity claimed by an unverified or rejected token.
- [x] **OBS-API-006**: When a request names a scan ID in its URL, the scan API shall include it in that request's `request.completed` and `auth.rejected` events.
- [x] **OBS-API-007**: When a submission creates a job, the scan API shall log `scan.submitted`.
- [x] **OBS-API-008**: When a submission joins a queued or running job, the scan API shall log `scan.attached`.
- [x] **OBS-API-009**: When a submission is refused, the scan API shall log `scan.rejected` with a reason code.
- [x] **OBS-API-010**: The scan API shall record image resolution time as `duration_resolve_ms` in `scan.submitted` and `scan.attached`, and in `scan.rejected` when resolution was attempted.
- [x] **OBS-API-011**: When the scan API returns a scan result, on submission or on a later read, it shall log `result.read` with the outcome and completeness returned.
- [x] **OBS-API-012**: If a submitted image reference does not parse as an image reference beginning with a registry host (a name containing a dot or a port), holds a JWT-shaped or bearer string, or is longer than 512 characters, then log events shall give `requested_reference` as `unknown`; otherwise as the scan API took it, with the registry host in lower case, and otherwise unaltered.
- [x] **OBS-API-013**: If a value offered as a scan ID is not a UUID, then log events shall not contain it.
- [x] **OBS-API-014**: When authorization of a request with a verified token fails, `auth.rejected` shall carry the image reference the request named, if any.
- [x] **OBS-API-015**: When authentication of a request fails, `auth.rejected` shall carry no image reference, and the scan API shall not read the request body for logging.

## Worker and job events

- [x] **OBS-JOB-001**: When a worker takes a job, it shall log `scan.started` with the attempt number, node, and queue wait.
- [x] **OBS-JOB-002**: When a scan stage (`pull`, `catalog`, `scanner`, `merge`, `sbom_store`, or `result_store`) ends, the worker shall log `stage.completed` with the attempt, status (`SUCCEEDED`, `FAILED`, or `TIMED_OUT`), and duration, and for a `scanner` stage the scanner name.
- [x] **OBS-JOB-003**: The worker shall log no `stage.completed` for a stage that does not run.
- [x] **OBS-JOB-004**: If a scan stage does not succeed, then its `stage.completed` event shall be at level `warn` and carry an `error_code`; otherwise it shall be at level `info`.
- [x] **OBS-JOB-005**: When a worker enters a scan stage, it shall record that stage with the job.
- [x] **OBS-JOB-006**: When a job goes back to the queue, the component that requeues it shall log `scan.requeued` with the attempt, reason code, and last recorded stage.
- [x] **OBS-JOB-007**: When a job ends and no result can be stored for it, the component that ends it shall log `scan.failed` for each request attached to it, with the attempt, reason code, last recorded stage, and total duration.
- [x] **OBS-JOB-008**: When a job's result is stored, only the component whose result was stored shall log `scan.completed`, once for each request attached to the job, including requests that share a correlation ID.
- [x] **OBS-JOB-009**: Each ending event of a job shall have `primary` true on the line for the request that started the job and false on every other line.
- [x] **OBS-JOB-010**: A submission shall either attach to a job before the job's ending events are logged or start a new job.
- [x] **OBS-JOB-011**: When a job exhausts its attempts or expires, the component that ends it shall store an `INDETERMINATE` result with the gaps that explain it and log `scan.completed`.
- [x] **OBS-JOB-012**: When a job that no worker started is ended, its ending event shall give `attempt` as 0, and a `scan.completed` for it shall give the whole queued time as `duration_queue_wait_ms`.

## Completion summary

- [x] **OBS-SUM-001**: Each `scan.completed` event shall carry the request fields, scan ID, image fields, attempt, `primary`, `shared` (whether more than one request shares the job), outcome, and completeness.
- [x] **OBS-SUM-002**: `gap_codes` in `scan.completed` shall be the result's distinct gap codes, sorted and joined with commas, and empty when the result has no gaps.
- [x] **OBS-SUM-003**: `os_end_of_life` in `scan.completed` shall be true exactly when the result has a finding of type `OS_END_OF_LIFE`.
- [x] **OBS-SUM-004**: `scan.completed` shall count each finding of the result once, in `findings_critical`, `findings_high`, `findings_medium`, `findings_low`, `findings_negligible`, or `findings_unknown`, by the highest severity among its sources in that order.
- [x] **OBS-SUM-005**: `findings_total` in `scan.completed` shall equal the number of findings in the result and the sum of the six severity counts.
- [x] **OBS-SUM-006**: `duration_total_ms` in an ending event shall run from job creation to the end of the job, across all attempts.
- [x] **OBS-SUM-007**: Queue wait and stage durations in `scan.completed` shall describe the attempt that produced the result: queue wait running from when the job was last queued to that attempt's claim, or to the job's end for a job that ended while queued; and each stage duration left out when the stage did not run, all of them for a job the sweeper ended.
- [x] **OBS-SUM-008**: `scan.completed` shall report each scanner that ran as its own `duration_scanner_<name>_ms` field, where the name is the one the scanner's adapter gives, and shall write no such field for a name that is not 1 to 32 lowercase letters, digits, and underscores beginning with a letter.
- [x] **OBS-SUM-009**: When a scan used pinned vulnerability data, `scan.completed` shall carry its `snapshot_id`.

## Vulnerability data, dependency, and process events

- [x] **OBS-DATA-001**: When upstream vulnerability data cannot be fetched, the database updater shall log `db.fetch.failed`.
- [x] **OBS-DATA-002**: When a verified vulnerability database snapshot is published, the database updater shall log `db.snapshot.published`; when publishing fails, `db.publish.failed`.
- [x] **OBS-DATA-003**: When a vulnerability database snapshot fails verification before publication, the database updater shall log `db.snapshot.rejected`.
- [x] **OBS-DATA-004**: When a node cannot download, verify, or activate a snapshot, its node sync shall log `db.sync.failed`.
- [x] **OBS-DATA-005**: When a node switches to a snapshot or deletes an old one, its node sync shall log `db.snapshot.activated` or `db.snapshot.removed` respectively.
- [x] **OBS-DATA-006**: While a node's current vulnerability database is older than its maximum age, that node's sync shall log `db.stale`, with `age_hours`, hourly.
- [x] **OBS-DATA-007**: When PostgreSQL, S3, or the gateway's public keys cannot be used, the component affected shall log `dependency.failed` naming `postgres`, `s3`, `gateway_keys`, or `registry` (with the registry's `host`), in addition to `stage.completed` when the failure is in a scan stage.
- [x] **OBS-DATA-011**: When a snapshot retired longer than the hold limit is still held, its node sync shall log `db.snapshot.held`.
- [x] **OBS-DATA-012**: When a worker cannot pin a snapshot, it shall log `worker.not_ready` with the reason code `NO_SNAPSHOT`, `UNSUPPORTED_SCHEMA`, or `CONTENDED`; when it cannot confine its tools (SCAN-CONF-005), with `CONFINEMENT_UNAVAILABLE`; for the other reasons a worker is not ready or at fault (JOB-PROC-014, JOB-RETRY-015), with `NO_SCRATCH_SPACE`, `SCRATCH_UNUSABLE`, or `SCAN_FAULT`.
- [x] **OBS-DATA-014**: The `queue.depth` event (JOB-QUEUE-006) shall carry `queued` and `running` as numbers and `duration_oldest_queued_ms`, which is 0 when no job is queued.
- [x] **OBS-DATA-015**: The `schema.migrated` event (JOB-STORE-014) shall carry `changes`, the number of schema changes applied, which is 0 when the schema was already up to date.
- [x] **OBS-DATA-013**: The `db.snapshot.rejected` event shall carry no `database` when the rejection is not about one database.
- [x] **OBS-DATA-008**: Each whalewatch process (the scan API, the worker, the node sync, the database updater, and the migration program) shall log `service.started` when it is ready, or when its run begins for a program that makes one run and exits, and `service.stopping` when it begins shutting down or its run ends, with the reason code `SHUTDOWN` when it was told to stop, `COMPLETED` when a run ended as it should, and `FAILED` when it stops because it cannot go on.
- [x] **OBS-DATA-016**: The `registry.rejected` event shall carry the registry's HTTP status as `status_code`.
- [x] **OBS-DATA-009**: When an unexpected failure has no more specific catalog event, the component shall log `error.internal`.
- [x] **OBS-DATA-010**: If a whalewatch process refuses to start because of its settings, it shall log `service.refused` naming the settings at fault and giving no setting's value.

## What never reaches the log

- [x] **OBS-SAFE-001**: Log lines shall contain no findings, vulnerability IDs, package names or versions, file paths from inside an image, SBOM content, or gap detail or suggestions.
- [x] **OBS-SAFE-002**: Log lines shall contain no tokens, credentials, authorization headers, database connection strings, SBOM download URLs, other signed URLs, scanner or cataloger output, or request or response bodies.
- [x] **OBS-SAFE-003**: `error_code` and `reason_code` in every log event shall each come from a fixed list defined by the logging package.
- [x] **OBS-SAFE-004**: The logging package shall write `error_detail` only for error types it recognizes, rendering the text from their safe parts.
- [x] **OBS-SAFE-005**: `stage.completed` events for the `pull`, `catalog`, `scanner`, and `merge` stages shall carry no `error_detail`.
- [x] **OBS-SAFE-006**: If `caller` or `error_detail` holds a JWT-shaped or bearer string, user information, or a URL query or fragment, then the logging package shall replace the whole value with `[removed]`.
- [x] **OBS-SAFE-007**: The logging package shall truncate `error_detail` to 500 characters and `caller` to 512 before JSON-encoding them once.
- [x] **OBS-SAFE-008**: The system shall capture the standard output and standard error of every Syft, Grype, and Trivy process rather than letting it inherit them.
- [x] **OBS-SAFE-009**: When the HTTP server's error logger, or the Go default loggers at info level or above, are written to, the logging package shall log `error.internal` and discard the message text; debug messages shall be dropped.
- [x] **OBS-SAFE-010**: When a goroutine started by whalewatch, or a step it guards, panics, the system shall recover it and log `error.internal` with the error code `PANIC` and `site`, a name fixed in the code for where the panic was recovered, and without the panic value.
- [x] **OBS-SAFE-013**: Each whalewatch process shall redirect the Go default loggers into the logging package when it starts, and shall give every HTTP server it runs the logging package's error logger.
- [x] **OBS-SAFE-014**: Every error code and reason code in the logging package's fixed lists shall be named in a design under `docs/intent`.
- [x] **OBS-SAFE-011**: The logging package shall write a string field that has listed values or a defined shape (outcome, completeness, status, stage, scanner, site, dependency, database, correlation ID and its source, method, gap codes, image fields, route, node, snapshot ID) as `unknown` when the value given does not match.
- [x] **OBS-SAFE-012**: In `error_detail`, a request error shall show only its operation, scheme, host, and whether it timed out, and no host when the address cannot be parsed unambiguously.

## Behavior

- [x] **OBS-RUN-001**: While standard output cannot accept more data, the logging package shall wait rather than drop a log line.
- [x] **OBS-RUN-002**: If writing a log line returns an error, then the request or scan being logged shall not fail because of it.
- [x] **OBS-RUN-003**: If the standard output pipe is closed, then the whalewatch process shall continue running.
- [x] **OBS-RUN-004**: If a log line is only partly written, then the logging package shall start the next line on a new line.
