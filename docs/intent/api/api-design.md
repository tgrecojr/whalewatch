---
parent: high-level-design
prefix: API
---

# Scan API

## Context and Design Philosophy

The Scan API is the only way in. A pipeline asks it to scan an image and gets back the result, or a scan ID to come back with when the scan has not ended. The API is a thin layer over the job store: it decides who may ask what, turns a reference into one precise image, and tells a caller what a job holds. It never scans, and it does not know how a result is built.

This component owns:

- the endpoints, their request and response shapes, and their errors
- verifying tokens and deciding which images a caller may scan and read
- validating a reference and turning it into a registry, repository, digest, and platform
- submitting jobs, and waiting for them to end
- adding a fresh SBOM link to every result it returns
- correlation IDs and the request events defined by the [observability design](../observability/observability-design.md)
- health checks, and running the sweeper in every replica

Finding an image's digest and platforms belongs to registry access, which the API reaches through a small interface. Job rules belong to the [job lifecycle](../job-lifecycle/job-lifecycle-design.md), result content to [scan result](../scan-result/scan-result-design.md).

The API keeps no state of its own. Any replica can answer any request, and a replica's loss costs only the requests it was serving: their jobs go on.

## Endpoints

| Endpoint | Does |
|---|---|
| `POST /v1/scans` | Submits an image. Body `{"reference": "...", "platform": "linux/amd64"}`; `platform` is optional. |
| `GET /v1/scans/{scan_id}` | Reads a job's result, or says where the job is. |
| `GET /healthz`, `GET /readyz` | Whether the process is alive, and whether it can serve. Neither needs a token. |

Both scan endpoints take `wait`, a number of whole seconds written in digits only. A value that is empty, signed, fractional, or not a number, or a `wait` given twice, is `INVALID_REQUEST`; a number over the maximum, however large, is taken as the maximum. The request returns as soon as the job has ended, or when that many seconds have passed, whichever is first. `wait` is 0 when absent and is lowered to the configured maximum, 25 seconds by default, which must stay under the gateway's timeout. A pipeline that wants its result as soon as there is one asks again with `wait` until it has it.

| Job is | Status | Body |
|---|---|---|
| `DONE` | 200 | The result document, with a fresh SBOM link |
| `QUEUED` or `RUNNING` | 202 | Exactly `{"scan_id", "status"}`, `status` being `QUEUED` or `RUNNING`; `Location` is the path of the job, `/v1/scans/{scan_id}`, and `Retry-After` is 1. No result, no `outcome`, and nothing of the image or of who else is waiting. |
| `FAILED` | 500 | An error with code `SCAN_FAILED` and the `scan_id`. The job is final: reading it again gives the same answer, and submitting again makes a new job. |
| unknown, expired, or not the caller's to read | 404 | An error with code `NOT_FOUND` |

Submitting and reading answer the same way, so a client has one path to write. A submission that creates a job and one that joins a running job look the same to the caller.

### Errors

Every error has the form `{"error": {"code", "message"}}`, and may add fields the code defines. Messages are for people and never include a token, a credential, or content from an image. An error repeats nothing of the request, except that `PLATFORM_REQUIRED` and `PLATFORM_UNAVAILABLE` list the platforms the image has, which a caller authorized for the image may know.

| Code | Status | When |
|---|---|---|
| `INVALID_REQUEST` | 400 | The body is not JSON of the expected shape, `wait` is not a whole number, or `platform` is malformed. 413, 414, or 431 for a body, URL, or headers over their limits (4 KiB, 2 KiB, 8 KiB) |
| `INVALID_REFERENCE` | 400 | The reference is not a valid image reference, names no registry or neither tag nor digest, or is longer than 1,024 bytes |
| `UNAUTHENTICATED` | 401 | No token, or one that fails verification |
| `FORBIDDEN` | 403 | A verified token that does not allow this image, or this registry is not one the service reaches. The message is the same for both. |
| `NOT_FOUND` | 404 | The scan is unknown, has expired, or is for a repository the token does not allow; or the registry has no such image |
| `PLATFORM_REQUIRED` | 422 | The image is for several platforms and none was named; the error adds `available` |
| `PLATFORM_UNAVAILABLE` | 422 | The image has no such platform; the error adds `available` |
| `IMAGE_UNSUPPORTED` | 422 | The image exists but cannot be scanned: its format is not supported or it is over a limit. Trying again cannot change this. |
| `REGISTRY_UNAVAILABLE` | 502 | The registry could not be reached or refused the service's own credentials |
| `METHOD_NOT_ALLOWED` | 405 | The route does not serve the method |
| `UNAVAILABLE` | 503 | The job store cannot be used. A failure to read is never answered as `NOT_FOUND`. |
| `INTERNAL` | 500 | A stored result cannot be read as a result |

An image the registry says does not exist is a request that cannot succeed, so it is refused at once and no job is made. A registry that cannot be reached is not a verdict on the image, so the caller is told to try again.

## Authentication

A request carries one `Authorization` header holding `Bearer` (in any case) and a JWT issued by the gateway. A token in the query string or a second `Authorization` header is not accepted. The API checks, against the gateway's public keys, the signature, issuer, audience, and expiry, and a not-before time if the token has one, allowing 60 seconds of clock difference. The issuer must equal the configured one exactly; the audience, a string or a list, must be or contain the configured one; `exp` must be present. Only Ed25519 signatures (`EdDSA`) are accepted: the token's `alg` must be `EdDSA`, and the key it names must be an Ed25519 key whose key set entry names no other algorithm. Keys of any other type in the key set are not used, and `none` and shared-secret algorithms are never accepted. The caller is the token's `sub` claim, which must be a non-empty string. A token that fails any of this is `UNAUTHENTICATED`, including one that names a key not held after the fetch the keys allow.

A token is checked once, when the request arrives. A request that waits is not checked again, and a later read is judged by the token it carries.

The keys are fetched from the gateway's key set URL, and kept in memory. They are fetched when the process starts and again hourly, when a token names a key not held (at most once a minute), and, while none are held, once a minute. If a fetch fails, the keys held are still used, and the failure is logged as `dependency.failed` for `gateway_keys`; a process that has never held keys is not ready.

A request without a verified token is refused before anything else is looked at, and logged as `auth.rejected` with the reason and no claimed identity.

## Authorization

The token says which images its holder may scan and read. The claim that says so has a configured name and holds a list of patterns, each a registry host (with its port, if it has one) and a repository path, such as `registry.example.com/team/*`. A pattern with no `*` matches one repository exactly. A pattern ending in `/*` matches every repository under that path, at any depth, but not the path itself. No other use of `*` is a pattern: a bare `*`, one in the middle, or a host alone matches nothing. A claim that is missing, is not a list, or has entries that are not strings authorizes nothing, and the entries that are not strings are ignored. A caller may submit and read for an image whose registry and repository match a pattern. A result is therefore readable by every caller authorized for its repository, not only by the one who asked.

Authorization of a submission is decided from the reference alone, before the registry is contacted: a caller who may not scan an image learns nothing about whether it exists, and the service makes no registry call on the word of a caller it will refuse. A registry the service is not configured to reach is refused as `FORBIDDEN` for the same reason, with the same message.

A read has no reference, so the job is looked up first and its registry and repository are matched against the token. A scan that is unknown and one the caller may not read are both `NOT_FOUND`, so a scan ID that reaches someone it was not meant for tells them nothing. A refusal is logged as `auth.rejected`.

## Order of checks

A request is checked in an order that decides which error it gets when it has several: size limits and read time, then authentication, then `wait`, then the body's shape, the platform's form, and the reference, then authorization, then resolving the image. A read checks the scan ID's form and the job's existence before authorization. A request that cannot be read within 10 seconds has its connection closed with no answer.

Authorization refusals are logged as `auth.rejected`, and refusals after authorization as `scan.rejected`. A request refused for its form, as `INVALID_REQUEST`, is logged only by `request.completed`. A job store that cannot be used is logged as `dependency.failed`.

## Submitting

1. Verify the token, and read the correlation ID.
2. Read and validate the body. A reference is `registry/repository`, with `:tag` or `@sha256:digest` or both, and names its registry and a tag or digest in full: nothing is assumed for a name that omits either. It follows the grammar of image references, so a repository is lower case with no empty or `..` segments, and a registry is a host name with an optional port, with no user information, scheme, trailing dot, or address in brackets. The registry's host is made lower case, and its port kept as given, so that the registries the service reaches, the token's patterns, and the job's identity all compare one spelling. The requested reference is stored in that form. The same image asked for as `repo:tag` and as `repo:tag@sha256:...` has two requested references and so two jobs.
3. Authorize the caller for the registry and repository.
4. Resolve the reference to a digest and platform, through registry access, within the resolve time limit. A platform given must be one the image has; one left out is taken from an image that has only one.
5. Submit the job to the job store with the resolved registry, repository, requested reference, digest, and platform, and the request's correlation ID and caller. The store attaches the request to an unended job for the same target, or makes one.
6. Log `scan.submitted` or `scan.attached`, with the time resolving took.
7. Wait for the job as the request asks, then answer.

A reference that names a digest is still resolved, so that its platform is known and the registry has said the image exists.

## Waiting

A request that waits does not poll the store itself. Each replica runs one watcher over every job its requests are waiting for, which asks the store every 250 milliseconds which of them have ended, in one query. The cost is a fixed number of queries a second per replica however many requests wait. A request first adds its job to the watcher and then looks at the job once itself, so a job that ended before it was watched is not waited for. It waits for its job's ending or its own limit, and also stops when the caller goes away or the replica is shutting down, answering `202` then if the job has not ended. A replica waits for at most a set number of requests at once; a request that would be one more is answered at once, as though it had asked for no wait.

An ended job is kept for the retention period, so one that a request has just learned of is read at once. If it has gone, the answer is `NOT_FOUND`.

A submission is idempotent in effect: a caller that never saw the answer, because the replica was lost, submits again and joins the same job if the image still resolves to the same digest and platform. A tag that has moved in between makes a new job.

## What the API Needs of the Job Store

Two reads beyond those the job store has: a job's state, target, and SBOM key without its result, so that a `202`, an authorization check, and the watcher never load a result; and, from a list of scan IDs, which of those have ended and not expired, in one query. A failure of either is `UNAVAILABLE`, and only a job that is not there is `NOT_FOUND`.

## Reading a Result

The job store holds the result as the bytes the merger produced. The API reads them as a result, sets the SBOM's link and nothing else, and writes the result out again: when the SBOM is `AVAILABLE`, it sets a time-limited download URL for the SBOM object the job names, and the time the URL expires, valid for 15 minutes by default, replacing any that the stored result holds; otherwise it sets neither. Every other field is as stored. Stored bytes that are not a result, or whose SBOM section cannot be found, are an `INTERNAL` error, logged as `error.internal`. The URL is made by signing locally, with no call to S3, and is different at every read. The result is returned whole, with every finding, never in pages or cut short. Responses are compressed for callers that accept it.

If the URL cannot be made, the result is still returned, with its SBOM `UNAVAILABLE` and the reason `LINK_FAILED`, and `dependency.failed` is logged for `s3`. A problem with SBOM links never withholds findings.

`result.read` is logged once for every result returned, whether on submission or on a later read.

## Correlation

The correlation ID is taken from the configured header, validated, replaced with a random one when missing, invalid, or repeated, and returned in the same header on every response, as the observability design says. A value folded from several headers contains a comma and so is invalid. The header written to the response always holds the validated or generated value, never the one received. A process refuses to start if the configured header is `Authorization` or another header the service reads for another purpose. It is only for tracing: it never decides who may do what, which job a request joins, or which result it reads.

## The Sweeper

Every replica runs the job lifecycle's sweeper from the time it starts until it stops. The replica is ready before the sweeper's first pass, since the sweeper waits for one lease length before trusting an expired lease.

## Health and Shutdown

`/healthz` answers while the process runs. `/readyz` answers only when the job store can be reached and the gateway's keys are held. Neither is logged as a request. When asked to stop, a replica stops answering `/readyz` at once, finishes the requests it has, answers waiting requests with where their jobs are, and exits when they are done or the shutdown time limit passes. Run with `--check`, the program reads its settings, asks its own listener for `/healthz`, and exits 0 if it answers 200 and 1 otherwise, writing nothing; it is the image's health check ([deployment](../deployment/deployment-design.md)).

## Logging

Events are those of the observability design. This component adds the reason codes `TOKEN_MISSING`, `TOKEN_INVALID`, `TOKEN_EXPIRED`, `NOT_AUTHORIZED`, `PLATFORM_REQUIRED`, `PLATFORM_UNAVAILABLE`, `IMAGE_NOT_FOUND`, `IMAGE_UNSUPPORTED`, `IMAGE_LIMIT_EXCEEDED`, and `REGISTRY_UNAVAILABLE`, alongside the existing `INVALID_REFERENCE`.

## Configuration

An operator sets each in the environment. A duration is written as a number with a unit, such as `25s`, and the registries as the hosts of the registry configuration file, each with its port if it has one.

| Setting | Variable | Default |
|---|---|---|
| Listen address | `WHALEWATCH_LISTEN` | `:8080` |
| Job store URL | `WHALEWATCH_DATABASE_URL` | none; never logged or written in an error |
| Gateway key set URL | `WHALEWATCH_GATEWAY_KEYS_URL` | none |
| Gateway issuer | `WHALEWATCH_GATEWAY_ISSUER` | none |
| Gateway audience | `WHALEWATCH_GATEWAY_AUDIENCE` | none |
| Claim that lists allowed images | `WHALEWATCH_ALLOWED_IMAGES_CLAIM` | `repositories` |
| Registry configuration file; its registries are the ones the service reaches (see [registry access](../registry/registry-design.md)) | `WHALEWATCH_REGISTRY_CONFIG` | none |
| S3 bucket and prefix of the SBOM store, as `s3://BUCKET[/PREFIX]` (see [object storage](../object-storage/object-storage-design.md)) | `WHALEWATCH_SBOM_STORE` | none |
| Interval of the watcher | `WHALEWATCH_WATCH_INTERVAL` | 250 milliseconds |
| Correlation ID header | `WHALEWATCH_CORRELATION_HEADER` | `X-Correlation-ID` |
| Longest wait | `WHALEWATCH_MAX_WAIT` | 25 seconds |
| Requests waiting at once, in each replica | `WHALEWATCH_MAX_WAITERS` | 2,000 |
| Resolve time limit | `WHALEWATCH_RESOLVE_LIMIT` | 10 seconds |
| SBOM link lifetime | `WHALEWATCH_SBOM_LINK_LIFETIME` | 15 minutes |
| Shutdown time limit | `WHALEWATCH_SHUTDOWN_LIMIT` | 30 seconds |

The longest URL, headers, and time to read them and the body are 2 KiB, 8 KiB, and 10 seconds, and are not settings.

The job lifecycle's settings are set here too. A process refuses to start without a job store URL, a key set URL, an issuer, an audience, and at least one registry, or with a maximum wait, resolve limit, link lifetime, or shutdown limit that is not positive.

## Testing

Tests run the API in process against real PostgreSQL 19, with the watcher's interval and the registry stand-in set by the test and the job store's queries counted by a wrapper around it, with a stand-in for registry access that answers as a registry would, and a key set made for the test. S3 is not needed: signing a URL makes no call.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| How a caller gets a result | One shape for submitting and reading, with an optional bounded wait | Submitting always returns at once, and the caller polls; submitting always waits | A pipeline that wants the quickest answer asks once and usually gets it. A fixed wait would tie up a connection for every slow scan, or a gateway timeout would cut it. |
| How waiting learns of an ending | One batched query per replica every 250 ms | A query per waiting request; `LISTEN` and `NOTIFY` | A per-request poll grows with the number waiting. `NOTIFY` needs a connection whose state must be recovered, and a missed notice stalls a caller until it gives up. A quarter second is small against the latency target. |
| Default wait | None | Wait the maximum | A caller who wants to wait says so, and a client that forgets holds no connections. |
| Unauthorized read | 404, as for an unknown scan | 403 | Scan IDs are random but are shared in pipeline output and logs, and one that reaches the wrong caller should confirm nothing. The caller has no use for the distinction. A submission is refused with 403, since the caller named the image. |
| A failed job | 500 with `SCAN_FAILED` | 200 with a status field; a 4xx | A job fails only when the database refuses its result, which is the service's fault, and a client that checks only for success must not mistake it for one. Pipelines that retry 500s stop at their own limit, and the failure is rare. |
| Who may read a result | Any caller authorized for the job's repository | Only the callers who asked for it | A job is shared among requests. A result is no more sensitive than the repository it describes, and callers are authorized by repository, not by request. |
| Authorization before resolving | From the reference alone | After resolving, on the resolved image | The registry is not called for a caller who will be refused, and a refused caller learns nothing about what exists. The repository does not change when a reference is resolved. |
| Registry in a reference | Always named | A default registry | Only the configured registries are reached. A default would be a guess about which. |
| Image not found | 404 at once, no job | A job that ends with `IMAGE_PULL_FAILED` | The API has already asked the registry; making a job to ask again produces the same answer later and takes a worker's time. |
| Signature algorithm | Ed25519 only | RSA and ECDSA as well | Refusing the older algorithms removes a class of algorithm-confusion and weak-key mistakes. Ed25519 is small, fast to verify, and has no parameters to get wrong. A post-quantum signature algorithm is added when JWTs have a standard for one and the library supports it; accepting a key type is a single entry, so it changes nothing else. |
| Verifying tokens | In the API, against cached keys | Trusting the gateway | See the high-level design. |
| Keys during an outage | Keep using those held | Refuse every request | A gateway outage would stop scans that were authorized moments ago, and keys change rarely. |
| SBOM link | Signed locally for each read, 15 minutes | Stored with the result; fetched from S3 | A stored link expires before the result does. Signing makes no call, so reading a result needs only the job store. |
| Link failure | Return the result, SBOM `UNAVAILABLE` | Fail the read | See the scan result design: SBOM storage never changes a result. |

## Open Questions & Future Decisions

1. The gateway must be able to sign tokens with Ed25519; if it cannot, the accepted algorithms are revisited.
2. The gateway's token claims, key set URL, request timeout, and correlation header are not known. The maximum wait, the claim that lists images, and the header are settings until they are.
3. Whether `sub` identifies a pipeline well enough to be the caller.
4. Fairness between callers, and refusing submissions when the queue is too long, are deferred with the job lifecycle's.
5. Limits on how many requests may wait at once in a replica.
6. Whether to compress or stream very large results.
