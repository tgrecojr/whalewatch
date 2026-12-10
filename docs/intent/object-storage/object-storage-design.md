---
parent: high-level-design
prefix: STORE
---

# Object Storage

## Context and Design Philosophy

Three components keep data in S3: the worker writes each scan's SBOM, the API links to it, and the database distribution keeps its signed snapshots there (the updater writes, every node reads). Each of them is written against a small interface of its own (`worker.SBOMStore`, `api.SBOMSigner`, `snapshot.Reader` and `updater.Store`). Object storage is the one Go package, `internal/s3store`, that implements those interfaces over the AWS SDK for Go v2, so that exactly one place knows how S3 is addressed, authenticated, retried, and how its errors map to the platform's.

The package adds no policy. Which keys exist, what a snapshot is, how long an SBOM lives, and what a failed write means to a job are decided by the components above. Object storage's part is to make S3 do what those components' interfaces say, and above all to make the two conditional writes that the snapshot store's safety rests on (a pointer replaced only if unchanged, an archive created only if absent) either work or fail loudly. A store that ignores a conditional header looks like S3 until two updaters race, so the package can prove, before the updater writes anything, that the store enforces them.

## Stores

A store is an S3 bucket and an optional key prefix, written `s3://BUCKET` or `s3://BUCKET/PREFIX`, with no trailing slash and no `?` or `#`. The interfaces speak in keys relative to the prefix, so a component never sees where its store sits, and two stores (the SBOMs and the snapshots) may be two buckets or two prefixes of one.

| Store | Setting | Used through | By |
|---|---|---|---|
| Snapshots | `WHALEWATCH_SNAPSHOT_STORE` | `snapshot.Reader` (reads), `updater.Store` (reads and writes) | node sync (reads), updater (reads and writes) |
| SBOMs | `WHALEWATCH_SBOM_STORE` | `worker.SBOMStore` (put), `api.SBOMSigner` (link) | worker (put), API (link) |

Both are read in every process that uses the store, and a process that needs a store refuses to start when its setting is absent or malformed, naming the variable and never a value that could hold a credential.

## Connecting

The SDK's default configuration finds the region and credentials, in a Kubernetes pod through its service account's role or the node's pod identity, so no credential is in the platform's configuration. Two optional settings serve S3-compatible servers, such as the one the tests use:

| Setting | Variable | Default |
|---|---|---|
| Endpoint URL | `WHALEWATCH_S3_ENDPOINT` | the region's AWS endpoint |
| Path-style addressing | set whenever an endpoint is given | virtual-hosted |

An endpoint must be `https`, except that `http` is accepted for a loopback address, because a test server on the same machine has no certificate. Nothing else turns off transport security or certificate checks.

Requests to the snapshot store are made with the SDK's standard retryer, which a failed updater run or sync tick tolerates and repeats, except the write of the pointer: a retry after a timeout whose first request had landed would be refused by its own condition and read as a conflict with another updater, so the pointer is written in one attempt and an uncertain outcome is an ordinary error. A repeated create-only write that finds its own object answers that the key exists, which the updater already settles by comparing the object with what it meant to write. The SBOM store makes one attempt per call: the worker retries within the SBOM storage limit (`JOB-ATT-009`), and a second layer of retries would spend that limit unseen. Every call honors its context's deadline.

## Snapshot store operations

These implement `snapshot.Reader` and `updater.Store`, whose meanings the [database distribution design](../database-distribution/database-distribution-design.md) gives. What S3 adds:

- **`Get` and `Head`** return the object's size, ETag, last-modified time, and SHA-256. The SHA-256 is kept as user metadata (`sha256`, hexadecimal) on every object the store writes, because an S3 object checksum of a multipart upload is a checksum of checksums and so says nothing a node can compare with a manifest's digest. An object with no such metadata reports an empty SHA-256, which the interface already allows. A missing object is `snapshot.ErrNotFound`. A bucket that does not exist is not a missing object: S3 answers a `Get` there with 404 and the code `NoSuchBucket`, which object storage returns as an error, so that a mistyped bucket is a store that cannot be read and never a store with nothing in it.
- **`PutIfAbsent`** writes the object only if the key is free (`If-None-Match: *`) and says whether it did: a key that exists answers `false` with no error, and the existing object is untouched. A body of any size is accepted, since archives are gigabytes: it is sent in parts of 32 MiB, at most 4 at a time, so memory is bounded by the parts in flight, with the condition on the request that makes the object appear, and a part upload that is cut off leaves no object. An upload that ends without its object is aborted, on a context of its own, so that its parts stop holding storage; a process that is killed before it can abort leaves the parts to the bucket's rule that aborts incomplete multipart uploads after a day, which the deployment sets ([deployment](../deployment/deployment-design.md)). When the caller gives a SHA-256, object storage hashes the body as it streams, because S3 holds only checksums of parts for a multipart object, and abandons the upload before it is completed if the digest is not that of the whole body, so an object that arrives damaged is never created; the digest is recorded as the `sha256` metadata. A caller that gives none gets no check and no metadata. A conflicting write in progress (409) leaves it unknown whether the key is free, so it is an error, not an answer of `false`.
- **`PutPointer`** writes `current.json` with `If-Match` on the ETag the caller read, or `If-None-Match: *` when the caller read none (first publication). A condition S3 refuses, because the pointer changed or appeared, or an answer that the pointer no longer exists (S3 answers a replacement conditional on an entity tag with 404 then), is `snapshot.ErrConflict`. S3 also answers a concurrent conflicting write with a conflict status (409); that too is `snapshot.ErrConflict`, since the caller's answer is the same: read again and decide. ETags are sent as S3 returns them, with their quotes.
- **`List`** returns every object under a prefix, across pages, with size, ETag, and last-modified time, and no SHA-256, since a listing does not carry user metadata.
- **`Delete`** removes an object, and an object that is already absent is not an error.

Any other failure is returned as an error that wraps the cause with no URL, header, or credential in its text, and that callers log as `STORAGE_UNAVAILABLE`.

### Proving the store enforces conditions

`Probe` takes a store and checks, with scratch objects under a `probe/` prefix that it removes afterwards, that the store (1) refuses a second create-only write to a key, leaving the first body; (2) refuses a replacement made with the ETag of an earlier version; and (3) accepts a replacement made with the current ETag. It returns an error naming the check that failed. It also removes any object under `probe/` last modified more than an hour ago, which a run that died partway leaves behind. The updater runs it before its first write of a run, and refuses to run when it fails; a store that ignores a condition would let two updaters overwrite each other's pointer or an archive's name be reused. The same function is the first test of the package against each store the tests use.

## SBOM store operations

- **`Put`** writes the SBOM under its key with the content type `application/vnd.cyclonedx+json`. The key is unique per scan, attempt, and lease token (`JOB-ATT-004`), so the write is unconditional, and a repeated write of the same key by the same attempt replaces the same bytes. A body is read once and held in memory by the caller, as the SBOM is a document of megabytes, not an archive.
- **`Link`** makes a presigned `GET` URL for a key that works until the given time, as a local computation (`API-READ-004`); the SBOM store, unlike the snapshot store, is read by callers outside the cluster, and a link is the only way they read it. The link asks S3 to answer with `Content-Disposition: attachment` and the content type above. `Link` takes the context of the request it serves, and the one thing it can wait for, a refresh of the credentials, ends when that context does or after 10 seconds.

A presigned URL stops working when the credentials that signed it expire, even if its own expiry is later. The credential source is therefore asked to refresh any credential that would expire before the link's lifetime ends: it is configured with an expiry window of the link lifetime, so a link is never signed with a credential that will end first. If no credential can be had, `Link` fails, and the API reports the SBOM as `UNAVAILABLE` with the reason `LINK_FAILED`.

A link's expiry may not exceed S3's own limit of 7 days. A longer request is an error, not a silently shortened link.

**The link lifetime a process is configured with** (`WHALEWATCH_SBOM_LINK_LIFETIME`, 15 minutes by default) has a lower ceiling: 12 hours, the longest session an AWS role can grant. Object storage refuses a longer one when the process connects, and the API refuses to start, naming the setting. Below that ceiling the real bound is the session length of the role that signs, which is one hour unless the operator has raised it: since a credential is refreshed whenever it has less than the link lifetime left, a lifetime at or above the session length makes every credential too short the moment it is issued, and every link fails. The lifetime is therefore set well below the role's session length, half of it at most, which also keeps credential refreshes to a few per session.

## Security

- The platform uses the least access each role needs, and the deployment gives each role exactly this: the API `s3:GetObject` on the SBOM store's keys (a link is only as good as its signer's right to read); the worker `s3:PutObject` there; the updater `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, and `s3:ListBucket` on the snapshot store; a node sync `s3:GetObject` and `s3:ListBucket` on it. None has rights on the other store. `s3:ListBucket` is what makes S3 answer a missing key with 404; without it the answer is 403, which object storage reports as an error, never as a missing object.
- A presigned URL is a credential. Nothing in the package returns a URL in an error, and callers do not log one (`OBS-SAFE-002`).
- The snapshot store is not trusted for content: what a node accepts is decided by signatures and digests, not by where the bytes came from (see the database distribution design). Object storage's conditional writes are for correctness under concurrency, and the `Probe` protects that, not trust.

## Observability

The package logs nothing. It returns errors, and the API, worker, updater, and node sync log `dependency.failed` for `s3` with `STORAGE_UNAVAILABLE`, as the specs of each say.

## Testing

The package is tested against a real S3-compatible server, RustFS, which the tests start in a throwaway container with `scripts/with-s3.sh`, in the way `scripts/with-postgres.sh` starts PostgreSQL, and which CI starts as a service. A server that ignores a condition would pass tests that only check an answer was returned, so the first test is `Probe`, and a server that fails it fails the run. The same contract tests (create-only writes, pointer replacement, listing across pages, deleting an absent key, a large multipart body, a damaged body refused) also run against `snapshottest.MemStore`, so that the stand-in the other components' tests use is held to the behavior of the real thing. Fault cases that a healthy server cannot make (a connection cut mid-upload, a 409 on the pointer, a 500 on every call, credentials that fail) use an HTTP server in the test that answers as S3 does. Links are checked by reading the object with the URL, by waiting past its expiry, and by tampering with it.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| One package for both stores | `internal/s3store`, with a snapshot store and an SBOM store type sharing one connection setup | A package per consumer; each consumer building its own S3 client | Addressing, endpoint, credentials, retry, and error mapping are the same for both, and a second copy would drift. The types stay separate so that a process holds only the operations it is meant to have. |
| Where the SHA-256 of an object lives | User metadata on each object written by the store | S3's additional checksum header; a sidecar object | A multipart object's S3 checksum is not a digest of its content, and archives need multipart. A sidecar doubles the objects and the ways to be inconsistent. The node verifies the content itself in any case, so metadata is only a convenience that cannot make a bad object trusted. |
| Enforcing conditional writes | A probe before the updater writes, refusing to run on failure | Trusting the server; documenting that the store must support them | Some S3-compatible servers accept the headers and ignore them, with no error. The failure appears only as a lost update in a race that is rare and unobserved. A cheap probe turns it into a refusal to start. |
| Test server | RustFS, as the job lifecycle design already names | MinIO; Garage; an in-process fake | MinIO is not used for licensing reasons. Garage ignores `If-None-Match` and `If-Match`, so it cannot test what matters. A fake shows nothing about S3's behavior; the in-memory store is kept only as a fast stand-in, held to the same contract tests. |
| SBOM retries | One attempt per call; the worker retries | SDK retries as for the snapshot store | The worker's limit for storing an SBOM covers its retries (`JOB-ATT-009`); a hidden retry layer would run past it. |
| Link signing credentials | An expiry window equal to the link lifetime | The SDK's default window; a long-lived credential | With the default, a link made just before a credential ends stops working before its stated expiry, and a caller sees a failed download of a link the API said was valid. |
| Ceiling on the configured link lifetime | 12 hours, refused at start | S3's 7 days; no ceiling, leaving each link to fail | No role's session lasts longer than 12 hours, so a longer lifetime can never be honored, and a process that starts and then fails every link hides a setting that was wrong from the first. |
| A bucket that does not exist | An error | The same answer as a missing object | A node sync reads a missing pointer as a store nothing has been published to, and waits. A mistyped bucket would wait the same way for ever. |
| Endpoint override | One optional endpoint, `https` or loopback `http`, path-style | A setting to skip certificate checks; per-store endpoints | A test server needs an endpoint and nothing else. Skipping checks is never needed, and offering it invites using it. |

## Open Questions & Future Decisions

### Deferred
1. A size limit on a single `Put` of an SBOM, taken from measurements of real SBOM sizes. The worker already limits what the cataloger may produce; until measured, the store imposes none of its own.
2. Server-side encryption settings. The bucket's default applies; whether the platform should require a specific key is a deployment decision.

## References

- [High-level design](../../high-level-design.md)
- [Database distribution design](../database-distribution/database-distribution-design.md)
- [Job lifecycle design](../job-lifecycle/job-lifecycle-design.md)
- [API design](../api/api-design.md)
