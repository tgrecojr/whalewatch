# Job Lifecycle Specs

Design: [job-lifecycle-design.md](job-lifecycle-design.md). A "job" is one scan that one or more requests are waiting for; it is `QUEUED`, `RUNNING`, `DONE`, or `FAILED`, and has ended when `DONE` or `FAILED`. An "attempt" is one claim of a job by a worker. The "job store" is the PostgreSQL record of jobs, requests, and results. The "sweeper" is the periodic task that looks after jobs no worker is finishing. A result is "delivered" when it is stored and its job set `DONE`. Gap codes are those of the scan result design. Logging of job events is specified by the `OBS` specs.

## Job store

- [x] **JOB-STORE-001**: The job store shall take every time used for a job's leases, delays, age limit, and expiry from the database's clock.
- [x] **JOB-STORE-002**: The job store shall give each job a UUID scan ID and keep its registry, repository, requested reference, digest, platform, scanner set, state, and attempt number.
- [x] **JOB-STORE-003**: The job store shall keep a job's result as bytes and return exactly the bytes it was given.
- [x] **JOB-STORE-004**: Once a job is `DONE` or `FAILED`, the job store shall change neither its state nor its result.
- [x] **JOB-STORE-005**: A job shall be `FAILED` only when the database rejects its result's content or size, and a `FAILED` job shall have no result.
- [x] **JOB-STORE-006**: The job store shall keep for each job its current stage; when it was created, last requested, last queued, and last claimed; the time before which it may not be claimed; and the current attempt's scan deadline and abandonment time.
- [x] **JOB-STORE-007**: Every job's scanner set shall be Grype and Trivy.
- [x] **JOB-STORE-008**: When the program `migrate` runs, alone or at the same moment as another run, each schema change shall be applied exactly once, and no run shall fail because another is applying it.
- [x] **JOB-STORE-009**: The job store shall give a job's state, target, attempt, and SBOM key without its result.
- [x] **JOB-STORE-010**: When given a list of scan IDs, the job store shall say which of those jobs have ended and not expired, in one query.
- [x] **JOB-STORE-011**: The job store shall say whether the database answers, within a time the caller sets.
- [x] **JOB-STORE-012**: When the API or the worker opens the job store and the database has not had every schema change the program holds, or has had one the program does not hold, the process shall log `dependency.failed` for `postgres` with the error code `SCHEMA_BEHIND` or `SCHEMA_AHEAD` respectively, and exit 1.
- [x] **JOB-STORE-013**: The API and the worker shall make no change to the job store's schema.
- [x] **JOB-STORE-014**: When the program `migrate` is run, it shall read only `WHALEWATCH_DATABASE_URL`, apply the schema changes the database has not had, log `schema.migrated` with the number applied, and exit 0; if the URL is missing it shall log `service.refused` naming it, and if the changes cannot be applied it shall log `dependency.failed` for `postgres`, and in both cases exit 1.
- [x] **JOB-STORE-015**: A process shall keep at most `WHALEWATCH_DATABASE_POOL` connections to the job store, which is 4 in a worker and 16 in an API replica when not set.
- [x] **JOB-STORE-016**: When a process opens the job store and its transactions would not run at read committed, the job store shall refuse to open.
- [x] **JOB-STORE-017**: The job store shall provide the view `queue_depth`, of one row with the `bigint` columns `queued` (jobs `QUEUED`), `running` (jobs `RUNNING`), and `unended` (their sum).
- [x] **JOB-STORE-018**: When a result given for delivery is larger than `WHALEWATCH_RESULT_LIMIT` (64 MiB when not set), the job store shall refuse it as too large without sending it to the database.

## Submitting and joining

- [x] **JOB-JOIN-001**: When a request is submitted and a job that has not ended has the same registry, repository, requested reference, digest, platform, and scanner set, the job store shall attach the request to that job and record the request's arrival as the job's latest.
- [x] **JOB-JOIN-002**: When a request is submitted and no job that has not ended matches it on all of registry, repository, requested reference, digest, platform, and scanner set, the job store shall create a `QUEUED` job with the request recorded as the one that started it.
- [x] **JOB-JOIN-003**: The database shall permit at most one job that has not ended for each combination of registry, repository, requested reference, digest, platform, and scanner set, including when matching requests are submitted at the same moment.
- [x] **JOB-JOIN-004**: When a submission and the ending of a matching job happen at the same moment, the job store shall either attach the request before the job ends, so that the request is among those the ending reads, or create a new job.
- [x] **JOB-JOIN-005**: The job store shall never attach a request to a job that has ended.
- [x] **JOB-JOIN-006**: When a request attaches to a job that already records 1,000 requests, the job store shall give the request the job and record its arrival as the job's latest, and shall record no request for it.

## Bounding the queue

- [x] **JOB-QUEUE-001**: When a submission would create a job and the number of `QUEUED` jobs is at least `WHALEWATCH_QUEUE_LIMIT` (10,000 when not set), the job store shall refuse it as the queue being full.
- [x] **JOB-QUEUE-002**: When a submission would create a job and the number of jobs that have not ended and that the submission's caller started is at least `WHALEWATCH_CALLER_SHARE` (1,000 when not set), the job store shall refuse it as the caller having its share.
- [x] **JOB-QUEUE-003**: When a submission matches a job that has not ended, the job store shall attach it however long the queue is and however many jobs its caller has.
- [x] **JOB-QUEUE-004**: When the job store refuses a submission, it shall store neither a job nor a request.
- [x] **JOB-QUEUE-005**: The job store shall record, for each job, the caller whose request started it.
- [x] **JOB-QUEUE-006**: Once in each `WHALEWATCH_QUEUE_LOG_INTERVAL` (1 minute when not set), one of the sweepers running on the job store, and only one, shall log `queue.depth` with the number of `QUEUED` jobs, the number of `RUNNING` jobs, and the time the oldest `QUEUED` job has waited since it was created.

## Claiming and leases

- [x] **JOB-CLAIM-001**: A worker shall work on at most one job at a time.
- [x] **JOB-CLAIM-002**: Before claiming a job, a worker shall check that a verified vulnerability data snapshot can be pinned and that it has scratch space, and shall claim nothing when either check fails.
- [x] **JOB-CLAIM-003**: When a readiness check before claiming fails, or an attempt ends in which the worker was at fault (JOB-RETRY-007, JOB-RETRY-008, JOB-RETRY-012, JOB-RETRY-013), the worker shall wait 1 minute before checking again.
- [x] **JOB-CLAIM-004**: While a ready worker has no job, it shall look for one every 1 second, each wait chosen at random between half and one and a half times that.
- [x] **JOB-CLAIM-005**: When a worker claims, the job store shall give it the `QUEUED` job created earliest among those whose retry delay has passed and that are within their age limit, or nothing when there is none.
- [x] **JOB-CLAIM-006**: When several workers claim at the same moment, the job store shall give no job to more than one of them, and a claim shall not wait for a job another claim holds.
- [x] **JOB-CLAIM-007**: When a job is claimed, the job store shall set it `RUNNING`, raise its attempt number by one, record the claim time, the worker's tool versions, and the attempt's scan deadline and abandonment time, and give it a new random lease token that expires 60 seconds later.
- [x] **JOB-CLAIM-008**: While a worker holds a job, it shall extend the lease to 60 seconds ahead every 20 seconds.
- [x] **JOB-CLAIM-009**: The job store shall apply a worker's write only while the job is `RUNNING` with the lease token the write names, whether or not the lease's expiry time has passed.
- [x] **JOB-CLAIM-010**: When a worker's write matches no job, and the job holds that worker's lease token and is in the state the write was making (`DONE`, `QUEUED`, or `FAILED`), the worker shall treat the write as applied and log what follows from it.
- [x] **JOB-CLAIM-011**: When a worker's write matches no job and JOB-CLAIM-010 does not apply, the worker shall stop the scan and write nothing more for the job, except as JOB-CLAIM-014 says.
- [x] **JOB-CLAIM-012**: If a worker's write that ends an attempt (a delivery, a requeue, or a failure) fails for any reason other than the database rejecting a result's content or size, or does not answer within the store's time limit, then the worker shall retry it every 1 second until the attempt's delivery window ends and then abandon the job.
- [x] **JOB-CLAIM-013**: A worker's requeue or failure of a job shall leave its lease token on the job, and the sweeper's requeue or ending of a job shall remove it.
- [x] **JOB-CLAIM-014**: Once a worker has begun delivering a result, it shall ignore a lease renewal or stage record that matches no job.
- [x] **JOB-CLAIM-015**: If recording a job's current stage fails, then the worker shall neither stop nor delay the scan.
- [x] **JOB-CLAIM-016**: If a lease renewal fails for any reason other than matching no job, or does not answer within the store's time limit, then the worker shall try it again every 1 second until one succeeds.
- [x] **JOB-CLAIM-017**: The worker shall limit every call it makes to the job store to `WHALEWATCH_STORE_TIME_LIMIT` (5 seconds when not set), and a delivery to that and a further second for each mebibyte of its result.
- [x] **JOB-CLAIM-018**: When a worker is told to stop while its claim is being answered, the claim shall not be cut short, and the worker shall work the job it is given.
- [x] **JOB-CLAIM-019**: While claims fail because the job store cannot be used, the worker shall wait between them a time that doubles with each failure in a row, from the idle poll interval to at most 30 seconds, chosen at random between half and one and a half times that, and shall return to the idle poll interval after a claim that is answered.

## An attempt

- [x] **JOB-ATT-001**: The scan deadline of an attempt shall be 10 minutes after its claim, counted by the worker from when it sent the claim, and shall cover pulling and scanning the image.
- [x] **JOB-ATT-002**: The delivery window of an attempt shall be the 1 minute from when pulling and scanning end, for storing the SBOM and the result.
- [x] **JOB-ATT-003**: For each attempt, a worker shall pin one vulnerability data snapshot and make a new empty scratch directory before pulling the image.
- [x] **JOB-ATT-004**: The worker shall store an attempt's SBOM in S3 under a key made from the scan ID, attempt number, and lease token.
- [x] **JOB-ATT-005**: When a worker delivers a result, the job store shall set the job `DONE`, keep the result, the SBOM's location, and the expiry, and read the attached requests, all in one transaction.
- [x] **JOB-ATT-006**: When an attempt ends for any reason, the worker shall remove its scratch directory and release its snapshot, and if the directory cannot be removed shall log `error.internal` with the error code `SCRATCH_NOT_REMOVED`.
- [x] **JOB-ATT-007**: When a worker is asked to shut down, it shall claim no further job and shall finish its current attempt.
- [x] **JOB-ATT-008**: The deployment shall give a worker pod a termination grace period at least as long as the attempt time limit, delivery window, and abandonment margin together.
- [x] **JOB-ATT-009**: Storing an attempt's SBOM, retries included, shall take at most 30 seconds of the delivery window.

## Delivering or retrying

- [x] **JOB-RETRY-001**: A job shall have at most 3 attempts.
- [x] **JOB-RETRY-002**: When an attempt's scan deadline passes during the pull or the scan, the worker shall deliver a result with a `SCAN_TIMEOUT` gap and whatever was found, and shall not retry, whatever else went wrong in the attempt.
- [x] **JOB-RETRY-003**: When the cataloger or a scanner ran, and JOB-RETRY-012 does not apply, the worker shall deliver the result, with a gap for each failed or timed-out step, and shall not retry.
- [x] **JOB-RETRY-004**: When the image is not found (a pull-time not found is final: the API found the image when it resolved it, and a deleted image does not return), the registry is not one the worker is configured for, it exceeds a safety limit, or its format cannot be read, the worker shall deliver the result on that attempt, with `IMAGE_PULL_FAILED`, `IMAGE_LIMIT_EXCEEDED`, or `IMAGE_FORMAT_UNSUPPORTED` as applies.
- [x] **JOB-RETRY-005**: If the pull fails in a way that may pass on an attempt before the last, then the worker shall requeue the job with reason `PULL_FAILED` and store no result.
- [x] **JOB-RETRY-006**: If the pull fails in a way that may pass on the last attempt, then the worker shall deliver a result with an `IMAGE_PULL_FAILED` gap.
- [x] **JOB-RETRY-007**: If the worker cannot scan for want of scratch space or a usable snapshot (no snapshot, an unsupported schema, or a pin that was contended), or cannot store the pulled image on its disk (`PullLocalFailure`), on an attempt before the last, then it shall requeue the job with reason `WORKER_NOT_READY` and store no result.
- [x] **JOB-RETRY-008**: If the worker cannot scan for want of scratch space or a usable snapshot, or cannot store the pulled image on its disk, on the last attempt, then it shall deliver a result with an `INTERNAL_ERROR` gap.
- [x] **JOB-RETRY-009**: If storing the SBOM fails, then the worker shall retry within the SBOM storage limit and, if it still fails, deliver the result with the SBOM unavailable as not stored.
- [x] **JOB-RETRY-010**: If the database rejects a result's content, or rejects a result that has already been reduced as JOB-RETRY-014 says, then the component storing it shall set the job `FAILED` and log `scan.failed` with reason `RESULT_REFUSED`.
- [x] **JOB-RETRY-011**: When a job is requeued, the job store shall allow it to be claimed again no sooner than 5 seconds after its first attempt and 30 seconds after its second or any later one, and shall keep its creation time as its place in the queue.
- [x] **JOB-RETRY-012**: If no scanner succeeded and the worker was at fault (scanning reports a worker fault, or the readiness check fails after the scan, made once the attempt's scratch directory has been removed) on an attempt before the last, then the worker shall requeue the job with reason `WORKER_NOT_READY` and store no result.
- [x] **JOB-RETRY-013**: If no scanner succeeded and the worker was at fault on the last attempt, then the worker shall deliver the result of what the scan reported.
- [x] **JOB-RETRY-014**: If a worker's result is refused as too large, by the job store or by the database, then the worker shall deliver that result with its outcome, finding counts, and other sections unchanged, with no findings and with neither the `packages` nor the `items` of its gaps, their counts unchanged, with completeness `INCOMPLETE`, and with the added gap `RESULT_TOO_LARGE` that RESULT-GAP-027 defines.
- [x] **JOB-RETRY-015**: When an attempt ends in which the worker was at fault, the worker shall log `worker.not_ready` with the snapshot's reason, `NO_SCRATCH_SPACE`, `SCRATCH_UNUSABLE`, or, for a fault that scanning reports or a pulled image that could not be stored, `SCAN_FAULT`.

## Results without a scan

- [x] **JOB-NOSCAN-001**: When a worker or the sweeper stores a result for a job whose image was not scanned, the merger shall be given a `NOT_RUN` cataloger report, one `NOT_RUN` report for each scanner in the job's scanner set with its tool's version and no databases, no snapshot, no SBOM, and exactly one failure.
- [x] **JOB-NOSCAN-002**: A result for a job whose image was not scanned shall be `INDETERMINATE`, with the gap for its one failure as its only gap.

## The sweeper

- [x] **JOB-SWEEP-001**: Every API replica shall run the sweeper every 10 seconds.
- [x] **JOB-SWEEP-002**: When several sweepers run at the same moment, each job shall be requeued or ended once, and a sweeper shall not wait for a job another has locked.
- [x] **JOB-SWEEP-003**: The sweeper shall treat a `RUNNING` job as abandoned when its lease has expired.
- [x] **JOB-SWEEP-004**: The sweeper shall treat a `RUNNING` job as abandoned when the abandonment time recorded at its claim has passed (11 and a half minutes after it), however recently its lease was renewed.
- [x] **JOB-SWEEP-005**: When an API replica starts, or regains the job store after losing it (JOB-SWEEP-015), its sweeper shall wait 60 seconds before treating any job as abandoned because its lease expired.
- [x] **JOB-SWEEP-006**: When a `QUEUED` or abandoned job is past its age limit, the sweeper shall end it with a `SCAN_TIMEOUT` failure, even when it also has no attempts left.
- [x] **JOB-SWEEP-007**: When an abandoned job within its age limit has had 3 attempts, the sweeper shall end it with an `INTERNAL_ERROR` failure.
- [x] **JOB-SWEEP-008**: When an abandoned job within its age limit has had fewer than 3 attempts, the sweeper shall requeue it with reason `LEASE_EXPIRED`.
- [x] **JOB-SWEEP-009**: A job shall be past its age limit once 1 hour has passed since the latest request attached to it arrived, or once 3 hours (`WHALEWATCH_AGE_CEILING`) have passed since it was created.
- [x] **JOB-SWEEP-010**: The sweeper shall not end or requeue a `RUNNING` job that is not abandoned, even when it is past its age limit.
- [x] **JOB-SWEEP-011**: When the sweeper ends a job, it shall deliver a result for a job whose image was not scanned (JOB-NOSCAN-001).
- [x] **JOB-SWEEP-013**: A result the sweeper builds shall give the tool versions recorded at the job's last claim, or `unknown` when it was never claimed, and the last claim time, or else the creation time, as its start.
- [x] **JOB-SWEEP-014**: The sweeper shall requeue or end a job only if its age and abandonment conditions still hold while the sweeper holds the job's row, in the same transaction.
- [x] **JOB-SWEEP-015**: A sweeper shall take the job store as lost when the database does not answer at the start of a pass within the store's time limit, or when a statement of the pass fails for a reason that is neither the database refusing it nor the pass's own time running out, including when another job's statement in the same pass was refused.
- [x] **JOB-SWEEP-016**: A sweeper's pass shall requeue or end at most 500 jobs, the earliest created first.

## Logging

- [x] **JOB-LOG-001**: A failed `sbom_store` stage shall carry the error code `STORAGE_UNAVAILABLE`, and a failed `result_store` stage `JOB_STORE_UNAVAILABLE`.

## The worker process

- [x] **JOB-PROC-001**: When the worker process starts and a setting is missing or unusable, including the job store's URL, the registry configuration file, the SBOM store, the maximum age of a database, the object storage endpoint, a tool's setting, the scratch directory, the probe address, and a node name (from `WHALEWATCH_NODE_NAME` or the host name) that is not 1 to 253 characters of letters, digits, `.`, `_` and `-`, the process shall log `service.refused` naming every setting at fault and never a value, and exit 1.
- [x] **JOB-PROC-002**: When the worker process cannot open the job store or connect to object storage, it shall exit 1 without claiming a job, and when a tool fails verification or its version cannot be read, it shall log `service.refused` naming that tool's path and digest settings and exit 1.
- [x] **JOB-PROC-003**: When the worker process starts and holds the lock of JOB-PROC-012, it shall remove every entry named `attempt-*` in the scratch directory, and if the directory cannot be written shall log `service.refused` naming `WHALEWATCH_SCRATCH_DIR` and exit 1.
- [x] **JOB-PROC-004**: When an attempt makes its scratch directory, the worker shall make a new empty directory named `attempt-` and a random suffix inside the scratch directory.
- [x] **JOB-PROC-005**: The worker shall be ready only when a verified snapshot can be pinned from `WHALEWATCH_SNAPSHOT_DIR` and the scratch directory's volume has at least `WHALEWATCH_SCRATCH_MIN_FREE` bytes free, which is the registry's maximum image size and 2 GiB when not set.
- [x] **JOB-PROC-006**: The worker process shall answer `GET /healthz` with 200 while it runs, except as JOB-PROC-015 says, and `GET /readyz` with 200 when the worker is ready and 503 when it is not or has been told to stop, on `WHALEWATCH_HEALTH_LISTEN` (`:8081` by default), with no token, and shall log neither; the listener shall open before the tools are verified, `/readyz` shall answer 503 until the worker is running, and shall answer 200 while an attempt runs.
- [x] **JOB-PROC-007**: When the worker process is told to stop by SIGINT or SIGTERM, it shall claim no more jobs, finish the attempt it has, keep answering the probes until then, and exit 0.
- [x] **JOB-PROC-008**: The worker process shall hold the SBOM store only as one that can put, and no store of snapshots.
- [x] **JOB-PROC-009**: When the worker process runs a scanner, the scanner's environment shall hold none of the worker's own variables, including the job store's URL and any credential of the worker's.
- [x] **JOB-PROC-010**: The operator shall be able to set the scratch directory, the free space required, the probe address, and the node's name with `WHALEWATCH_SCRATCH_DIR`, `WHALEWATCH_SCRATCH_MIN_FREE`, `WHALEWATCH_HEALTH_LISTEN`, and `WHALEWATCH_NODE_NAME`.
- [x] **JOB-PROC-011**: The worker process shall be tested with the real job store and a local S3-compatible store, stand-in tools, and a snapshot directory, covering a job pulled, scanned by tools that fail, and delivered, a worker that is not ready until a snapshot is current, each refusal, a start after a worker that died, a second worker on one scratch directory, probes during an attempt, a stop during an attempt, and a scanner that is shown not to see the worker's variables.
- [x] **JOB-PROC-013**: When the worker process is run with `--check`, it shall read only its probe address, ask the listener on `127.0.0.1` at its port, or at its host when that is not a wildcard, for `/healthz` for at most 3 seconds, write no log line, and exit 0 if the answer is 200 and 1 otherwise, without starting a worker.
- [x] **JOB-PROC-012**: When the worker process starts, it shall take an exclusive, non-blocking lock on the file `.worker.lock` in the scratch directory, before removing anything there, and hold it until it exits, and if another process holds it, shall log `service.refused` naming `WHALEWATCH_SCRATCH_DIR` and exit 1.
- [x] **JOB-PROC-014**: When a readiness check before claiming fails, the worker shall log `worker.not_ready` with the snapshot's reason, `NO_SCRATCH_SPACE` when the scratch volume has less free than is required, or `SCRATCH_UNUSABLE` when the volume cannot be measured.
- [x] **JOB-PROC-015**: While an attempt has been running for longer than the attempt time limit, delivery window, and abandonment margin together, the worker process shall answer `GET /healthz` with 503.

## Retention

- [x] **JOB-KEEP-001**: A job shall expire 7 days after it ends.
- [x] **JOB-KEEP-002**: From a job's expiry, the job store shall report it as not found, whether or not it has been deleted.
- [x] **JOB-KEEP-003**: The sweeper shall delete each expired job and its requests, making no call to S3.
- [x] **JOB-KEEP-005**: The deployment shall configure S3 to expire every SBOM object 1 day after the result retention period has passed since it was written.

## Configuration

- [x] **JOB-CFG-001**: The operator shall be able to set the attempt time limit, delivery window, SBOM storage limit, abandonment margin, attempts per job, lease length, renewal interval, age limit, age ceiling, retry delays, idle poll interval, sweep interval, result retention, store time limit, connection pool size, queue limit, caller's share, `queue.depth` interval, and largest result kept, each defaulting to the value the job lifecycle specs give.
- [x] **JOB-CFG-002**: If any job lifecycle setting is not positive, the lease renewal interval is not shorter than the lease length, the SBOM storage limit is not shorter than the delivery window, the store time limit is not shorter than the lease length less the renewal interval, or the age ceiling is shorter than the age limit, then the process shall refuse to start.
