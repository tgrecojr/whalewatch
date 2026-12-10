# Object Storage Specs

Design: [object-storage-design.md](object-storage-design.md). A "store" is an S3 bucket and an optional key prefix, written `s3://BUCKET[/PREFIX]`. A "key" is relative to the store's prefix. The "snapshot store" is the store named by `WHALEWATCH_SNAPSHOT_STORE`, and the "SBOM store" is the one named by `WHALEWATCH_SBOM_STORE`. "Object storage" is the Go package `internal/s3store`. An "entity tag" is the ETag S3 gives an object, quotes included. A "link" is a presigned URL for reading one object.

## Configuration

- [x] **STORE-CFG-001**: When a process that uses a store starts, object storage shall read the store from the environment variable for that store as `s3://BUCKET` or `s3://BUCKET/PREFIX`, and shall present every key to the caller without the prefix.
- [x] **STORE-CFG-002**: If a store setting is absent, is not an `s3` URL, names no bucket, has a query, a fragment, or a trailing slash, or has an empty segment in its prefix, then object storage shall refuse the setting, naming the variable and never its value.
- [x] **STORE-CFG-003**: Object storage shall take the region and credentials from the AWS default configuration, and shall have no setting that holds a credential.
- [x] **STORE-CFG-004**: When `WHALEWATCH_S3_ENDPOINT` is set, object storage shall send every request of both stores to that endpoint with path-style addressing.
- [x] **STORE-CFG-005**: If `WHALEWATCH_S3_ENDPOINT` is not an `https` URL, and not an `http` URL for a loopback address, then object storage shall refuse it, naming the variable and never its value.
- [x] **STORE-CFG-006**: Object storage shall offer no setting that skips certificate verification or allows plain HTTP to a non-loopback address.
- [x] **STORE-CFG-007**: If the link lifetime a process connects with is longer than 12 hours, then object storage shall refuse to connect, and the scan API shall log `service.refused` naming `WHALEWATCH_SBOM_LINK_LIFETIME` and not start.

## Snapshot store

- [x] **STORE-SNAP-001**: When `Get` or `Head` names an object that does not exist, object storage shall return `snapshot.ErrNotFound`.
- [x] **STORE-SNAP-002**: When `Get` or `Head` names an object, object storage shall report its size, entity tag, and last-modified time, and its SHA-256 from the `sha256` metadata the store wrote with it, or an empty SHA-256 if it has none.
- [x] **STORE-SNAP-003**: When `PutIfAbsent` names a key that has no object, object storage shall create the object, record the caller's SHA-256, when it gives one, as its `sha256` metadata, and return `true`.
- [x] **STORE-SNAP-004**: When `PutIfAbsent` names a key that has an object, object storage shall leave that object as it is, and return `false` with no error, and when S3 answers instead that a conflicting write is in progress, shall return an error.
- [x] **STORE-SNAP-005**: When `PutIfAbsent` is given a SHA-256 that is not the SHA-256 of the whole body, whatever its size, object storage shall hash the body as it is sent, create no object at that key, and return an error.
- [x] **STORE-SNAP-006**: When `PutIfAbsent` is given a body larger than one part of 32 MiB, object storage shall send it in parts, at most 4 at a time, holding no more of the body in memory than the parts in flight, and the object shall appear only when its last part is accepted, as a create-only write.
- [x] **STORE-SNAP-007**: When a `PutIfAbsent` body ends in an error or the call's context ends, object storage shall create no object and shall abort the upload on a context that outlives the call's, so that it leaves no upload that continues to hold storage.
- [x] **STORE-SNAP-008**: When `PutPointer` is given the entity tag the caller read, object storage shall replace `current.json` only if its entity tag is still that one.
- [x] **STORE-SNAP-009**: When `PutPointer` is given no entity tag, object storage shall create `current.json` only if no object has that key.
- [x] **STORE-SNAP-010**: When S3 refuses a `PutPointer` because its condition is not met, or answers that `current.json` does not exist to a write that was conditional on an entity tag, or answers that a conflicting write is in progress, object storage shall return `snapshot.ErrConflict`.
- [x] **STORE-SNAP-011**: When `List` names a prefix, object storage shall return every object under it across all of the store's pages, with size, entity tag, and last-modified time, in key order.
- [x] **STORE-SNAP-012**: When `Delete` names a key, object storage shall remove the object, and when there is none, shall return no error.
- [x] **STORE-SNAP-013**: When a call fails for any other reason, object storage shall return an error that wraps the cause and whose text holds no URL, header value, or credential.
- [x] **STORE-SNAP-014**: Object storage shall make each snapshot store request with the SDK's standard retries, except `PutPointer`, which shall make one attempt, and shall stop when the call's context ends.
- [x] **STORE-SNAP-015**: When S3 answers `Get` or `Head` with a refusal of access, object storage shall return an error and not `snapshot.ErrNotFound`.
- [x] **STORE-SNAP-016**: When S3 answers `Get` that the bucket does not exist, object storage shall return an error and not `snapshot.ErrNotFound`.

## Proving conditions

- [x] **STORE-PROBE-001**: When `Probe` is called, object storage shall, with scratch objects under the key prefix `probe/`, check that a second create-only write to a key is refused and leaves the first body, that a replacement made with an out-of-date entity tag is refused and leaves the current body, and that a replacement made with the current entity tag succeeds.
- [x] **STORE-PROBE-002**: If any of those checks fails, then `Probe` shall return an error that names the check.
- [x] **STORE-PROBE-003**: When `Probe` ends, whatever its result, it shall remove its scratch objects, and a key of its own shall not be shared with a concurrent `Probe`.
- [x] **STORE-PROBE-004**: When `Probe` runs, it shall remove every object under `probe/` last modified more than 1 hour earlier.

## SBOM store

- [x] **STORE-SBOM-001**: When `Put` is given a key and an SBOM, object storage shall write the object with the content type `application/vnd.cyclonedx+json`, unconditionally, so that writing the same key again replaces it.
- [x] **STORE-SBOM-002**: When a `Put` fails, object storage shall have made one attempt and shall return an error as STORE-SNAP-013 says, and shall stop when the call's context ends.
- [x] **STORE-LINK-001**: When `Link` is given a key and an expiry, object storage shall return a presigned `GET` URL for that object that is valid until the expiry, and shall make no request to S3.
- [x] **STORE-LINK-002**: When a link is used, S3 shall answer with `Content-Disposition: attachment` and the content type `application/vnd.cyclonedx+json`.
- [x] **STORE-LINK-003**: When `Link` signs a link, object storage shall use credentials that remain valid until the link expires, refreshing them first if they would end sooner, and if it can obtain no such credentials shall return an error.
- [x] **STORE-LINK-004**: If a link's expiry is not after the present, or is more than 7 days away, then `Link` shall return an error and no URL.
- [x] **STORE-LINK-005**: When `Link` returns an error, its text shall hold no URL, and no credential.
- [x] **STORE-LINK-006**: When `Link` has to wait for credentials, it shall stop when the caller's context ends, or after 10 seconds, and return an error.

## Security

- [x] **STORE-SEC-001**: Object storage shall give the API's and the worker's SBOM store no operation on snapshot keys, and a node sync's snapshot store no operation that writes or deletes.
- [x] **STORE-SEC-002**: Object storage shall never write a link, a header value, or a credential to a log, and shall log nothing itself.

## Testing

- [x] **STORE-TEST-001**: The tests of object storage shall run against a real S3-compatible server, RustFS, that `scripts/with-s3.sh` starts for them, with no test reaching the internet, and shall fail, not skip, when none is configured.
- [x] **STORE-TEST-002**: The first test of object storage against a server shall be `Probe`, and a server that fails it shall fail the run.
- [x] **STORE-TEST-003**: The contract tests for STORE-SNAP-001 to STORE-SNAP-012 shall also run against `snapshottest.MemStore`.
- [x] **STORE-TEST-004**: The tests shall cover the failures a healthy server cannot make, by a test HTTP server that answers as S3 does: a connection cut during an upload, a conflict on the pointer, a server error on every call, and credentials that cannot be had.
- [x] **STORE-TEST-005**: The tests of `Link` shall read an object with a link, and shall show that the link fails after its expiry, with a changed key, and with a changed signature.
- [x] **STORE-TEST-006**: `scripts/check.sh` shall run the tests of object storage against RustFS.
