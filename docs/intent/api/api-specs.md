# Scan API Specs

Design: [api-design.md](api-design.md). A "job" is one scan that one or more requests are waiting for; it has *ended* when it is `DONE` or `FAILED`. A "token" is the JWT in the request's `Authorization` header. An "allowed pattern" is an entry of the token's claim listing images, and the "configured registries" are those the service reaches. Specs for correlation IDs and the request and submission events are the observability specs `OBS-CORR` and `OBS-API`; these specs add what only the API decides.

## Order of checks

- [x] **API-ORD-001**: When a submission is made, the scan API shall check, in this order, and answer for the first that fails: size limits and read time (API-REQ-002 to API-REQ-004), authentication (API-AUTH), `wait` (API-REQ-005), the body's shape (API-REQ-001), the platform's form (API-REQ-006), the reference (API-REF-001 and API-REF-002), authorization (API-AUTHZ-001), resolving the image (API-REF-004 to API-REF-009), then the queue's limits (API-SUB-005).
- [x] **API-ORD-002**: When a read is made, the scan API shall check, in this order, and answer for the first that fails: size limits and read time, authentication, `wait`, the scan ID's form (API-EP-005), the job's existence, then authorization (API-AUTHZ-004).
- [x] **API-ORD-003**: When a read names a scan ID that is not a UUID, the scan API shall answer without asking the job store anything and without adding the request to those waiting.

## Endpoints

- [x] **API-EP-001**: The scan API shall serve `POST /v1/scans` to submit an image and `GET /v1/scans/{scan_id}` to read a job.
- [x] **API-EP-002**: When a submission or read finds its job `DONE`, the scan API shall answer 200 with the result document.
- [x] **API-EP-003**: When a submission or read finds its job `QUEUED` or `RUNNING`, the scan API shall answer 202 with a body of exactly `scan_id` and `status` (`QUEUED` or `RUNNING`), and with no `outcome` and no other field.
- [x] **API-EP-004**: When a submission or read answers 202, the scan API shall set `Location` to `/v1/scans/{scan_id}` and `Retry-After` to 1.
- [x] **API-EP-005**: When a read names a scan ID that is not a UUID, or a job that does not exist or has expired, the scan API shall answer 404 with the error code `NOT_FOUND`.
- [x] **API-EP-006**: When a submission or read finds its job `FAILED`, the scan API shall answer 500 with the error code `SCAN_FAILED`, and the scan ID as `error.scan_id`.
- [x] **API-EP-007**: When the scan API answers with an error, the body shall be `{"error": {"code", "message"}}`, with no token, credential, or content from an image in the message, and nothing of the request in it except that `PLATFORM_REQUIRED` and `PLATFORM_UNAVAILABLE` add `error.available`, a list of the platforms the image has as `os/arch[/variant]` strings.
- [x] **API-EP-008**: When a request names no route, the scan API shall answer 404 with the error code `NOT_FOUND`; when it names a route with a method it does not serve, 405 with the error code `METHOD_NOT_ALLOWED` and an `Allow` header.
- [x] **API-EP-009**: When a submission creates a job or joins a running one, the scan API shall answer in the same form.
- [x] **API-EP-010**: When the scan API answers 401, it shall set `WWW-Authenticate` to `Bearer`; when it answers 502 or 503, `Retry-After` to 5; and when it answers 429, `Retry-After` to 30.
- [x] **API-EP-011**: The HTTP server's own answer to a request whose request line it cannot parse, or whose headers are over 64 KiB, is the one answer that need not have the form of API-EP-007, carry the correlation header, or be logged as `request.completed`.

## Request

- [x] **API-REQ-001**: When a submission body is not a JSON object with a string `reference`, optionally a string `platform`, and no other field, or names a field twice, the scan API shall answer 400 with the error code `INVALID_REQUEST`.
- [x] **API-REQ-002**: When a request body is over 4 KiB, the scan API shall answer 413 with the error code `INVALID_REQUEST`.
- [x] **API-REQ-003**: When a request's URL is over 2 KiB, the scan API shall answer 414 with the error code `INVALID_REQUEST`; when its headers are over 8 KiB, 431 with the error code `INVALID_REQUEST`.
- [x] **API-REQ-004**: When a request's headers and body are not received within 10 seconds, the scan API shall close the connection without an answer.
- [x] **API-REQ-005**: When a request's `wait` is empty, signed, fractional, or not made of ASCII digits, or is given twice, the scan API shall answer 400 with the error code `INVALID_REQUEST`.
- [x] **API-REQ-006**: When a submission's `platform` is not `os/arch` or `os/arch/variant`, the scan API shall answer 400 with the error code `INVALID_REQUEST`.
- [x] **API-REQ-007**: When a request has no `wait`, the scan API shall wait 0 seconds; when its `wait` is more than the configured longest wait, however large, the scan API shall wait that long; and it shall read a `wait` by its value, whatever zeros it begins with.
- [x] **API-REQ-008**: The scan API shall close a connection that has had no request on it for the idle timeout (5 minutes by default), and shall cut off an answer not written within the read time, the resolve limit, the longest wait, and 1 minute together.

## Reference

- [x] **API-REF-001**: When a reference is longer than 1,024 bytes, does not follow the grammar of image references, names no registry, or names neither a tag nor a digest, the scan API shall answer 400 with the error code `INVALID_REFERENCE`.
- [x] **API-REF-002**: When a reference's registry has user information, a scheme, a trailing dot, or an address in brackets, or its repository has an upper-case letter or an empty or `..` segment, the scan API shall answer 400 with the error code `INVALID_REFERENCE`.
- [x] **API-REF-003**: The scan API shall make a reference's registry host lower case and keep its port as given, and use the result as the requested reference, for the job, and for matching the configured registries and allowed patterns.
- [x] **API-REF-004**: When a platform is given and the image has no such platform, the scan API shall answer 422 with the error code `PLATFORM_UNAVAILABLE`.
- [x] **API-REF-005**: When no platform is given and the image has several, the scan API shall answer 422 with the error code `PLATFORM_REQUIRED`.
- [x] **API-REF-006**: When no platform is given and the image has one, the scan API shall use that one.
- [x] **API-REF-007**: When the registry says the image does not exist, the scan API shall answer 404 with the error code `NOT_FOUND` and create no job.
- [x] **API-REF-008**: When the registry cannot be reached, does not answer within the resolve time limit, refuses the service's own credentials, or fails in any other way, the scan API shall answer 502 with the error code `REGISTRY_UNAVAILABLE` and create no job.
- [x] **API-REF-010**: When the registry says the image exists but cannot be scanned, because its format is not supported or it is over a limit, the scan API shall answer 422 with the error code `IMAGE_UNSUPPORTED`, with no detail of the registry's in the message, and create no job.
- [x] **API-REF-009**: When a reference names a digest, the scan API shall resolve it through the registry as it does a tag.

## Authentication

- [x] **API-AUTH-001**: When a request other than a health check does not carry exactly one `Authorization` header holding `Bearer` (in any case) and a token, the scan API shall answer 401 with the error code `UNAUTHENTICATED`, having read of the request only its headers.
- [x] **API-AUTH-002**: The scan API shall take a token from the `Authorization` header only.
- [x] **API-AUTH-003**: When a token's signature does not verify against the gateway's public key it names, or the token's `alg` is not `EdDSA`, or that key is not an Ed25519 key or names another algorithm, the scan API shall answer 401 with the error code `UNAUTHENTICATED`.
- [x] **API-AUTH-004**: When a token's issuer is not the configured issuer, or its audience neither is nor contains the configured audience, the scan API shall answer 401 with the error code `UNAUTHENTICATED`.
- [x] **API-AUTH-005**: When a token has no expiry, or its expiry has passed, or its not-before time has not, allowing 60 seconds of clock difference, the scan API shall answer 401 with the error code `UNAUTHENTICATED`.
- [x] **API-AUTH-006**: When a token's `sub` is not a non-empty string, the scan API shall answer 401 with the error code `UNAUTHENTICATED`; otherwise it shall use `sub` as the caller.
- [x] **API-AUTH-007**: The scan API shall fetch the gateway's public keys when it starts and every hour.
- [x] **API-AUTH-008**: When a token names a key the scan API does not hold, it shall fetch the gateway's public keys, unless such a fetch succeeded within the last minute or failed within the last 5 seconds.
- [x] **API-AUTH-013**: A fetch of the gateway's public keys that a token prompts shall run with a time limit of its own of 10 seconds, shall not be stopped by the request that prompted it ending, and shall be the only one running; a request whose token names a key not held shall wait for it no longer than the request lasts.
- [x] **API-AUTH-009**: While the scan API holds no public keys, it shall try to fetch them once a minute.
- [x] **API-AUTH-010**: If fetching the gateway's public keys fails, then the scan API shall keep verifying with the keys it holds, and shall log `dependency.failed` for `gateway_keys` with the error code `UNKNOWN`.
- [x] **API-AUTH-011**: When a request has a well-formed bearer token while the scan API holds no public keys, it shall answer 503 with the error code `UNAVAILABLE`.
- [x] **API-AUTH-012**: The scan API shall check a token once, when the request arrives, and not again while the request waits.

## Authorization

- [x] **API-AUTHZ-001**: When a submission names a registry that is not a configured registry, or a registry and repository that match no allowed pattern, the scan API shall answer 403 with the error code `FORBIDDEN` and one message for both, and shall contact no registry.
- [x] **API-AUTHZ-002**: An allowed pattern without `*` shall match the one registry and repository it names, with the registry's host compared in lower case.
- [x] **API-AUTHZ-003**: An allowed pattern ending in `/*` after a registry and a non-empty repository path shall match every repository under that path at any depth, and not the path itself.
- [x] **API-AUTHZ-004**: An allowed pattern of any other form, including a bare `*`, a host alone, a `*` anywhere but the end, and `registry/*`, shall match nothing.
- [x] **API-AUTHZ-005**: If the token's claim of allowed patterns is missing or is not a list, then the scan API shall allow the caller nothing; it shall ignore entries of the list that are not strings.
- [x] **API-AUTHZ-006**: When a read names a job whose registry and repository match no allowed pattern, the scan API shall answer with the status, error code, and message it gives for a job that does not exist.
- [x] **API-AUTHZ-007**: When a caller is allowed a repository, the scan API shall let it read the result of any job for that repository, whoever asked for the job.

## Submitting and waiting

- [x] **API-SUB-001**: When a submission is accepted, the scan API shall submit to the job store the resolved registry, repository, digest, and platform, the requested reference, and the request's correlation ID, correlation ID source, and caller.
- [x] **API-SUB-002**: When the scan API refuses a request, it shall create no job.
- [x] **API-SUB-003**: If the job store cannot be used for a request, then the scan API shall answer 503 with the error code `UNAVAILABLE`, and shall not answer a failed read as `NOT_FOUND`.
- [x] **API-SUB-004**: The scan API shall read a job's stored result only to return it, and shall answer a `202`, check authorization, and find which jobs have ended without reading one.
- [x] **API-SUB-005**: When the job store refuses a submission because the queue is full or the caller has its share (JOB-QUEUE-001, JOB-QUEUE-002), the scan API shall answer 429 with the error code `QUEUE_FULL` or `CALLER_LIMIT_REACHED` respectively, and log `scan.rejected` with that reason.
- [x] **API-SUB-006**: The scan API shall limit every call it makes to the job store, for a request or for the watcher, to the store's time limit (5 seconds by default), and shall answer a request whose call does not return in that time as it does one whose call failed.
- [x] **API-WAIT-001**: When a request waits, the scan API shall answer as soon as its job has ended, or when its wait has passed.
- [x] **API-WAIT-002**: Each scan API replica shall find which of the jobs its requests are waiting for have ended with one query to the job store at each interval, 250 milliseconds by default.
- [x] **API-WAIT-003**: When a request waits, the scan API shall add its job to those waited for before it reads the job's state once itself.
- [x] **API-WAIT-004**: When the caller goes away or the replica is shutting down, a waiting request shall stop waiting, and answer for the job's state found by one more read if the caller is still there.
- [x] **API-WAIT-005**: While a replica is waiting for the configured greatest number of requests, a request that asks to wait shall be answered after one read of its job, as though it had asked for no wait.
- [x] **API-WAIT-006**: When a job a request learned had ended can no longer be read, the scan API shall answer 404 with the error code `NOT_FOUND`.
- [x] **API-WAIT-007**: If the watcher's query fails, then the scan API shall ask again at the next interval and log `dependency.failed` for `postgres`, at most once in 10 seconds.

## Reading a result

- [x] **API-READ-001**: When the scan API returns a result whose `sbom.status` is `AVAILABLE`, it shall set the SBOM's URL to a link that is valid for the configured link lifetime from the read, and the URL expiry to the end of that time, replacing any the stored result holds.
- [x] **API-READ-002**: When the scan API returns a result, it shall leave every field as stored, except the SBOM's URL and URL expiry.
- [x] **API-READ-003**: When the scan API returns a result whose `sbom.status` is not `AVAILABLE`, it shall set no SBOM URL and no URL expiry.
- [x] **API-READ-004**: The scan API shall make an SBOM link without a call to S3.
- [x] **API-READ-005**: If an SBOM link cannot be made, then the scan API shall return the result with `sbom.status` `UNAVAILABLE`, the reason `LINK_FAILED`, and none of the SBOM's format, specification version, digest, or URL, and shall log `dependency.failed` for `s3` with the error code `STORAGE_UNAVAILABLE`.
- [x] **API-READ-006**: The scan API shall return every finding of a result.
- [x] **API-READ-007**: When a caller accepts compression, the scan API shall compress the response.
- [x] **API-READ-008**: If stored bytes cannot be read as a result, or their SBOM section, outcome, or completeness status is missing, then the scan API shall answer 500 with the error code `INTERNAL` and log `error.internal`.

## Correlation

- [x] **API-CORR-001**: When a scan API process starts with a correlation ID header that is `Authorization`, `Content-Type`, `Content-Length`, `Content-Encoding`, `Accept-Encoding`, `Cookie`, or `Host`, it shall refuse to start.

## Health and operation

- [x] **API-OPS-001**: When `GET /healthz` is requested, the scan API shall answer 200 while the process runs.
- [x] **API-OPS-002**: When `GET /readyz` is requested, the scan API shall answer 200 if a ping of the job store, limited to 2 seconds, succeeds and the gateway's public keys are held, and otherwise 503.
- [x] **API-OPS-003**: The scan API shall need no token for `/healthz` and `/readyz`.
- [x] **API-OPS-004**: Every scan API replica shall run the job lifecycle's sweeper from when it starts until it stops.
- [x] **API-OPS-005**: When the scan API replica is asked to stop, it shall answer `/readyz` with 503 at once.
- [x] **API-OPS-008**: When the scan API replica is asked to stop, it shall go on accepting and answering requests for the drain delay (5 seconds by default) before it stops accepting connections.
- [x] **API-OPS-007**: When the scan API is run with `--check`, it shall read only its listen address, ask the listener on `127.0.0.1` at its port, or at its host when that is not a wildcard, for `/healthz` for at most 3 seconds, write no log line, and exit 0 if the answer is 200 and 1 otherwise, without starting a replica.
- [x] **API-OPS-006**: When the scan API replica is asked to stop, it shall finish the requests it has, and exit when they have ended or the shutdown time limit has passed.

## Logging

- [x] **API-LOG-001**: When the scan API refuses a request for want of a token, it shall log `auth.rejected` with the reason `TOKEN_MISSING` if the `Authorization` header is absent, repeated, or not `Bearer`, `TOKEN_EXPIRED` if the token's expiry has passed, and `TOKEN_INVALID` for any other failure to verify it.
- [x] **API-LOG-002**: When the scan API refuses a submission as `FORBIDDEN`, or answers a read as `NOT_FOUND` for want of authorization, it shall log `auth.rejected` with the reason `NOT_AUTHORIZED`, and no `scan.rejected`.
- [x] **API-LOG-003**: When the scan API refuses a submission for `INVALID_REFERENCE`, `PLATFORM_REQUIRED`, `PLATFORM_UNAVAILABLE`, an image the registry does not have, an image that cannot be scanned, or `REGISTRY_UNAVAILABLE`, it shall log `scan.rejected` with the reason `INVALID_REFERENCE`, `PLATFORM_REQUIRED`, `PLATFORM_UNAVAILABLE`, `IMAGE_NOT_FOUND`, `IMAGE_UNSUPPORTED` or `IMAGE_LIMIT_EXCEEDED` (the latter when the image is over a limit), or `REGISTRY_UNAVAILABLE` respectively.
- [x] **API-LOG-004**: When the scan API refuses a request as `INVALID_REQUEST`, it shall log `request.completed` and no other event for it.
- [x] **API-LOG-005**: If the job store cannot be used, then the scan API shall log `dependency.failed` for `postgres` with the error code `JOB_STORE_UNAVAILABLE`.
- [x] **API-LOG-006**: When a request ends with no answer because its caller went away, the scan API shall log `request.completed` with the status 499; when it ends because its body was not received in time, with the status 408.
- [x] **API-LOG-007**: If a call to the job store or to registry access fails after the request's caller has gone away, then the scan API shall log neither `dependency.failed` nor `scan.rejected` for it.

## Configuration

- [x] **API-CFG-001**: The operator shall be able to set the listen address, job store URL, gateway key set URL, issuer, audience, the claim that lists allowed patterns, the path of the registry configuration file, the SBOM store, the correlation ID header, the longest wait, the greatest number of requests waiting at once, the watcher's interval, the resolve time limit, the SBOM link lifetime, the shutdown time limit, the drain delay, and the idle connection timeout, each defaulting to the value the design gives.
- [x] **API-CFG-002**: The operator shall be able to set the job lifecycle's settings in the scan API.
- [x] **API-CFG-003**: If the scan API has no job store URL, gateway key set URL, issuer, audience, registry configuration file, or SBOM store, or a registry configuration that registry access refuses (REG-CFG-002), or a longest wait, number of requests waiting, watcher interval, resolve limit, link lifetime, shutdown limit, drain delay, or idle timeout that is not positive, then the process shall refuse to start.
- [x] **API-CFG-004**: If the gateway key set URL is not a URL with the scheme `https`, or `http` with a loopback host, then the scan API process shall refuse to start, naming `WHALEWATCH_GATEWAY_KEYS_URL`.
- [x] **API-CFG-005**: If a setting a program reads holds the text `REPLACE_ME`, then the program shall refuse to start, naming that setting and not its value.
