# Registry Access Specs

Design: [registry-design.md](registry-design.md). A "reference" is a registry, repository, and a tag and/or digest. An "image manifest" is the manifest of one platform's image, as opposed to an index. A "layout" is an OCI image layout in the pull's scratch directory. A "configured registry" is an entry of the registry configuration file. "Registry access" is the Go package that resolves and pulls, linked into the API and the worker. A registry's answer is "wrong content" when a manifest or blob has a digest, size, or platform other than the one it was asked for. A "sha256 digest" is `sha256:` followed by 64 lower-case hexadecimal digits. A "configured host" is a configured registry's `host` or one of its `token_hosts`. The values that cross to the API and the worker (`Reference`, `Resolved`, `ErrImageNotFound`, `PlatformError`, `ImageError`, `PullError`, and its kinds) are those of the package `internal/image`.

## Configuration

- [x] **REG-CFG-001**: When a process that uses registry access starts, registry access shall read the registry configuration from the JSON file named by `WHALEWATCH_REGISTRY_CONFIG`, and the process shall reach no registry that the file does not list.
- [x] **REG-CFG-002**: When the configuration file is missing, is not valid JSON, lists no registry, names a host twice, has a `kind` other than `basic`, `ecr`, or `anonymous`, lacks a `username_file` or `password_file` for a `basic` entry, has a field the configuration does not define, has a limit setting that is not a positive whole number, has an `ecr` entry whose region cannot be taken from its host and that names none, or has a `token_hosts` entry that is not a host name, registry access shall refuse to start the process and say which entry and why, without any credential in the message.
- [x] **REG-CFG-003**: When a configured host is compared with the host of a reference, registry access shall compare them as lower-case strings with the port as given, so that a default port is not removed and two names for one registry are different entries.
- [x] **REG-CFG-004**: When a `basic` registry needs a credential, registry access shall read the user name and password from their files at that time, and again when a file has changed, so that a rotated secret needs no restart.
- [x] **REG-CFG-005**: When a credential file cannot be read at the time a credential is needed, or a `basic` registry's user name and password are both empty, registry access shall fail that registry's request as unavailable and log a failed dependency, and the process shall keep running.
- [x] **REG-CFG-006**: When an `ecr` registry needs a credential, registry access shall obtain an authorization token through the AWS default credential chain, keep it until shortly before it expires, and when several requests find it expired, refresh it once while the others wait, each for no longer than its own context lasts.
- [x] **REG-CFG-007**: When an `ecr` host is `ACCOUNT.dkr.ecr.REGION.amazonaws.com` or `ACCOUNT.dkr.ecr.REGION.amazonaws.com.cn`, registry access shall take its region from the host; for any other `ecr` host it shall use the entry's `region`, and when there is none the process shall refuse to start (REG-CFG-002).
- [x] **REG-CFG-008**: When an `ecr` registry answers 401, or answers 403 to a token that registry access obtained more than a minute before, registry access shall refresh the token once and repeat that request once; a 403 to a token obtained within the last minute shall be the credentials being refused, with no refresh.
- [x] **REG-CFG-009**: When an `anonymous` registry is reached, registry access shall send no credential.
- [x] **REG-CFG-010**: Registry access shall reach every registry over HTTPS with certificate verification and without a proxy, whatever proxy the environment names, and shall offer no setting that allows plain HTTP or skips certificate checks.
- [x] **REG-CFG-011**: When a `basic` or `anonymous` registry answers 401 with no Bearer challenge, or answers 401 again after the token its challenge asked for was fetched, registry access shall treat it as the credentials being refused and shall not refresh or repeat the request.
- [x] **REG-CFG-012**: Registry access shall use a registry's `token_hosts`, empty when absent, as the only hosts other than its own that a token service may be on.
- [x] **REG-CFG-014**: When a registry answers 401 with one or more challenges, registry access shall take as the token service the realm of the first challenge whose scheme is `Bearer`, compared without regard to letter case.
- [x] **REG-CFG-015**: When a token service gives a token, registry access shall keep it for nine tenths of the life the answer states, taking a stated life as no more than a day and a missing or non-positive one as a minute, and shall drop the expired tokens it holds for that registry when it stores a new one.
- [x] **REG-CFG-016**: When several requests need a token for the same registry and repository at once, registry access shall make one token request while the others wait, each for no longer than its own context lasts.
- [x] **REG-CFG-013**: Registry access shall take the layer limit, per-layer byte limit, image byte limit, and layers-at-once from `WHALEWATCH_REGISTRY_MAX_LAYERS`, `WHALEWATCH_REGISTRY_MAX_LAYER_BYTES`, `WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES`, and `WHALEWATCH_REGISTRY_PULL_CONCURRENCY`, in the API and the workers alike.

## Resolving

- [x] **REG-RES-001**: When a reference names a registry that is not configured, registry access shall report the registry as unavailable without making any request; as the API refuses such a reference by authorization first, this answers only when the API's list and the file disagree.
- [x] **REG-RES-002**: When resolving a reference that names a digest, registry access shall fetch the manifest by that digest and shall not consult a tag in the reference.
- [x] **REG-RES-003**: When resolving fetches a manifest by digest, registry access shall hash its content, and when the content does not have that digest, shall treat the answer as wrong content and report the registry as unavailable.
- [x] **REG-RES-004**: When the manifest is an index, registry access shall leave out entries that are attestations or have no platform, take the remaining entries as the image's available platforms, and write each as `os/arch` or `os/arch/variant` in lower case.
- [x] **REG-RES-005**: When a platform was asked for and the manifest is an index, registry access shall fetch the manifest of the entry that matches it, by digest, and verify that content as REG-RES-003 says.
- [x] **REG-RES-006**: When no platform was asked for and the manifest is an index with exactly one available platform, registry access shall use that one; with several, it shall report a platform as required with the available platforms; with none, it shall report the image as unsupported.
- [x] **REG-RES-007**: When a platform was asked for and the index has no entry that matches, registry access shall report the platform as not available with the available platforms.
- [x] **REG-RES-008**: When two index entries state the same platform, registry access shall use the first in the index.
- [x] **REG-RES-009**: When an index entry is itself an index, registry access shall report the image as unsupported, so that an index is followed one level only.
- [x] **REG-RES-026**: When the index entry to fetch has a digest that is not a sha256 digest, registry access shall report the image as unsupported and shall make no request with that digest.
- [x] **REG-RES-027**: When an index entry or an image's configuration states an operating system, architecture, or variant that, in lower case, is not 1 to 32 of the characters `a` to `z`, `0` to `9`, `.`, `_`, and `-` (a variant may also be absent), or an index has more than 128 available platforms, registry access shall report the image as unsupported, so that no other text from a registry is stored with a job or returned to a caller as a platform.
- [x] **REG-RES-028**: When a platform asked for is not `os/arch` or `os/arch/variant` with parts of the form REG-RES-027 gives, registry access shall report the platform as not available, with no available platforms, without making any request.
- [x] **REG-RES-010**: When comparing platforms, registry access shall treat a variant that is the architecture's default, `v1` for `amd64` and `v8` for `arm64`, as the same as no variant, shall require other variants to match, and shall return a platform in lower case and without a default variant.
- [x] **REG-RES-011**: When an image's platform states an operating system version or features, registry access shall report the image as unsupported.
- [x] **REG-RES-012**: When the manifest to scan is an image manifest, registry access shall fetch its configuration blob, take the operating system, architecture, and variant from it, and when a platform was asked for, no index entry led to the manifest, and the platform differs from it, report the platform as not available with the platform the image has.
- [x] **REG-RES-029**: When an index entry led to the image manifest, registry access shall require the entry and the configuration to state the same operating system and architecture, shall take a variant that only one of them states as the image's, and when both state a variant and they differ, or the operating system or architecture differ, shall report the platform as not available with the platform the configuration states.
- [x] **REG-RES-013**: When resolving finishes, registry access shall return the digest of the platform-specific image manifest, never the digest of an index, with the platform.
- [x] **REG-RES-014**: When resolving, registry access shall fetch no layer.
- [x] **REG-RES-015**: Registry access shall decide a manifest's type from the `mediaType` its content states, using the response's Content-Type only when the content states none, and when the two disagree shall report the image as unsupported.
- [x] **REG-RES-016**: When the manifest is a Docker schema 1 manifest, an artifact that is not a container image, or an index with no image in it, or its configuration media type is not an image configuration, registry access shall report the image as unsupported.
- [x] **REG-RES-017**: When the manifest is over 4 MiB or its configuration blob is over 1 MiB, or a descriptor carries its content inline instead of naming a blob, registry access shall report the image as unsupported.
- [x] **REG-RES-018**: When a layer's media type is not an uncompressed, gzip, or zstd tar archive of the OCI or Docker family, including a foreign, non-distributable, or encrypted layer, registry access shall report the image as unsupported.
- [x] **REG-RES-019**: When a size in a descriptor is negative, missing, or so large that sizes cannot be added, registry access shall report the image as unsupported.
- [x] **REG-RES-020**: When the layers, counting a layer that appears more than once as one, number more than the layer limit, or any is larger than the per-layer limit, or together are larger than the image limit, as the manifest's sizes state them, with the total being the sum of distinct layers' sizes and not counting the manifest or configuration, registry access shall report the image as over a limit, naming which limit.
- [x] **REG-RES-021**: When the registry answers 404 for a manifest or blob that resolving needs, registry access shall report the image as not found.
- [x] **REG-RES-022**: When the service's credentials are refused (401 or 403), or the registry cannot be reached, is too slow, answers 429 or 5xx after the retries of REG-RES-023, or answers with content that is not a registry's, registry access shall report the registry as unavailable.
- [x] **REG-RES-023**: When a request fails by a connection error, 429, or 5xx, or returns wrong content, registry access shall retry it up to three times, waiting 100 ms, 300 ms, and 900 ms, within the time the caller allows, and for a 429 shall wait as long as `Retry-After` says, whether it gives a number of seconds or an HTTP date, when that fits in that time; a 429 or 5xx from a token service shall be retried in the same way, by repeating the request that needed the token.
- [x] **REG-RES-024**: When resolving, registry access shall stop promptly when the caller's context ends, shall count that time as one for the whole resolve and not for each request, and shall report the registry as unavailable and retry nothing more when it ends.
- [x] **REG-RES-030**: When a resolve fetches a manifest by a digest that is not a sha256 digest, registry access shall make no request and shall report the registry as unavailable.
- [x] **REG-RES-025**: Registry access shall satisfy the API's `Resolver` interface: an image that does not exist is `ErrImageNotFound`, a platform that is required or not available is a `*PlatformError` with the available platforms, an image that is unsupported or over a limit is an `*ImageError` naming which and why, which the API answers as 422 `IMAGE_UNSUPPORTED`, and every other failure is an error that the API reports as the registry being unavailable.

## Pulling

- [x] **REG-PULL-001**: When pulling, registry access shall check that the job's registry is configured and when it is not fail as `PullRefused`, fetch the manifest by the job's digest, and treat content that does not have that digest as wrong content.
- [x] **REG-PULL-021**: When the job's digest is not a sha256 digest, or its platform is not of the form REG-RES-028 gives, registry access shall make no request and shall fail the pull as wrong content.
- [x] **REG-PULL-002**: When pulling fetches a manifest, registry access shall apply the checks of REG-RES-011 and REG-RES-015 to REG-RES-020 before it fetches any layer.
- [x] **REG-PULL-003**: When pulling has fetched the configuration blob, registry access shall check that the platform it states is the job's, compared as REG-RES-010 compares platforms except that a configuration that states no variant agrees with any variant of the job's, and when it is not shall treat the answer as wrong content.
- [x] **REG-PULL-004**: When pulling, registry access shall fetch the configuration blob and each distinct layer once, up to four at a time by default, and shall fetch nothing of an index, of other platforms, or of their layers.
- [x] **REG-PULL-005**: When writing a blob, registry access shall write it to a file created for it alone that fails if the name exists and does not follow a link, compute its digest as it is written, and move it to `blobs/sha256/` under its digest only when the digest and the declared size match.
- [x] **REG-PULL-006**: When a blob's digest or size does not match, registry access shall remove what it wrote and treat the answer as wrong content.
- [x] **REG-PULL-007**: When a layer's first bytes are not of the kind its media type states, registry access shall report the image as unsupported: a gzip or zstd layer begins with that format's signature, and an uncompressed layer is empty or begins with a 512-byte block that is a tar header with a correct checksum, of any entry type, or is all zeros.
- [x] **REG-PULL-008**: When every blob is written, registry access shall flush them to disk, then write `oci-layout`, then write the manifest into `blobs/sha256/`, and then write `index.json` last, naming the one image manifest with the media type it was read as (REG-RES-015), its size, and its platform, and copying no annotation from the registry.
- [x] **REG-PULL-009**: When a pull returns success, the layout shall be complete and its manifest, configuration, and layers shall each have the digest that names them.
- [x] **REG-PULL-010**: When a pull fails, registry access shall remove what it wrote into the scratch directory.
- [x] **REG-PULL-011**: When a manifest, configuration, or blob request fails by a connection error, a cut-off body, 429, or 5xx, or returns wrong content, registry access shall discard what was written and retry it from its beginning, up to three times with the waits of REG-RES-023 and while the attempt's deadline has not ended.
- [x] **REG-PULL-012**: When a blob's download link expires partway, registry access shall request the blob's link again once.
- [x] **REG-PULL-013**: When bytes of a blob arrive beyond its declared size, registry access shall stop reading it and treat the answer as wrong content.
- [x] **REG-PULL-014**: When the sizes a manifest declares are over the layer, per-layer, or image limit, registry access shall fail the pull as over a limit before it fetches any layer, and as it reads no blob beyond its declared size (REG-PULL-013), shall never write more than the per-layer limit for a layer or more than the image limit for the image's distinct layers.
- [x] **REG-PULL-022**: When no byte of a response body arrives for 60 seconds, registry access shall stop reading it and treat it as a cut-off body, which REG-RES-023 and REG-PULL-011 retry.
- [x] **REG-PULL-015**: Registry access shall take the layer, per-layer, and image limits from configuration, with defaults of 256 layers, 5 GiB for a layer, and 20 GiB for an image, as compressed bytes, and the number of layers fetched at once from configuration with a default of four.
- [x] **REG-PULL-016**: When a pull runs, registry access shall stop promptly when its context ends, shall not apply a time limit of its own, and shall return no `PullError` for a pull that stopped because its context ended, so that the worker records a timed-out scan.
- [x] **REG-PULL-017**: When a pull fails, registry access shall return a `*PullError` holding a kind from the table below and the stage `error_code` registry access chose, and the worker shall record that code:

  | What happened | `PullKind` | `error_code` |
  |---|---|---|
  | Manifest or blob not found | `PullNotFound` | `IMAGE_NOT_FOUND` |
  | Credentials refused (401, 403), or a credential that cannot be had | `PullFailed` | `REGISTRY_UNAVAILABLE` |
  | A registry that is not in the configuration file | `PullRefused` | `REGISTRY_REFUSED` |
  | A configured limit reached | `PullLimitExceeded` | `IMAGE_LIMIT_EXCEEDED` |
  | A format that cannot be scanned | `PullFormatUnsupported` | `IMAGE_FORMAT_UNSUPPORTED` |
  | Wrong content after retries | `PullFailed` | `REGISTRY_CONTENT_INVALID` |
  | Network failure, a body that stops arriving, 429 or 5xx after retries | `PullFailed` | `REGISTRY_UNAVAILABLE` |
  | A disk error, including a full disk, or an unexpected failure in registry access | `PullLocalFailure` | `INTERNAL_ERROR` |

- [x] **REG-PULL-018**: Registry access shall satisfy the worker's `Puller` interface: it takes the job's target and a scratch directory, and returns nil only when the layout is complete.
- [x] **REG-PULL-019**: When several pulls and resolves run in one process, registry access shall share connections and registry tokens among them, and a request that gets a 429 shall wait as its own `Retry-After` says.
- [D] **REG-PULL-020**: When a registry answers 429, registry access shall slow every request in the process to that registry for as long as `Retry-After` says. Deferred: it would also delay the API's resolves.

## Security

- [x] **REG-SEC-001**: When sending a request, registry access shall send the registry's credentials only to its configured host, and to a token service only when that is the registry's own host or one of its `token_hosts`.
- [x] **REG-SEC-002**: When a request is redirected to another host, registry access shall follow the redirect without any credential or registry token; a redirect that stays on the host the request was sent to keeps them.
- [x] **REG-SEC-003**: When connecting to a host that is not a configured host, registry access shall refuse an address that is loopback, private, in `100.64.0.0/10`, link-local (which holds the cloud metadata addresses), in `192.0.0.0/24`, multicast, or unspecified, or that is an IPv4-mapped or `64:ff9b::/96` IPv6 address carrying such an IPv4 address, judged on the address connected to, and shall follow at most five redirects.
- [x] **REG-SEC-008**: When connecting to a configured host, registry access shall connect at whatever address its name resolves to, so that a registry or token service inside the operator's network can be reached.
- [x] **REG-SEC-009**: When a registry's Bearer challenge names a realm that is not a URL, registry access shall report the registry as unavailable.
- [x] **REG-SEC-010**: If registry access fails unexpectedly while resolving or pulling, then it shall log `error.internal` with the code `PANIC`, report a resolve as the registry being unavailable and a pull as `PullLocalFailure`, and leave the process running.
- [x] **REG-SEC-004**: When a token service or redirect names a scheme other than HTTPS, registry access shall not follow it.
- [x] **REG-SEC-005**: Registry access shall never put a credential or registry token in a log, an error, or an answer, and shall never write one into the scratch directory or pass one to a scanner process.
- [x] **REG-SEC-006**: Registry access shall parse manifests and configuration only within their size limits, and shall not unpack a layer.
- [x] **REG-SEC-007**: When a registry's text, URL, or error body would otherwise appear in an error or log, registry access shall leave it out, and shall log the registry host and the status code instead.

## Observability

- [x] **REG-OBS-001**: When the worker's pull fails, the worker shall record the stage's `error_code` that the `PullError` carries (REG-PULL-017), and these codes (`IMAGE_NOT_FOUND`, `REGISTRY_REFUSED`, `IMAGE_LIMIT_EXCEEDED`, `IMAGE_FORMAT_UNSUPPORTED`, `REGISTRY_CONTENT_INVALID`, `REGISTRY_UNAVAILABLE`) shall be in the observability design's set of error codes for the `pull` stage.
- [x] **REG-OBS-002**: When a registry is unavailable or refuses the service's credentials, registry access shall log `dependency.failed` with the dependency `registry` and the registry host.
- [x] **REG-OBS-006**: When a credential for a registry cannot be had, registry access shall log `dependency.failed` with the `error_code` `REGISTRY_CREDENTIALS_DENIED` when AWS refused to give an ECR token and `REGISTRY_CREDENTIALS_UNAVAILABLE` otherwise, and these codes shall be in the logging package's list of error codes.
- [x] **REG-OBS-007**: When the caller of a resolve or a pull gives its correlation ID, and its scan ID when it has one, registry access shall put them on every `dependency.failed`, `registry.rejected`, and `error.internal` event it logs for that call.
- [x] **REG-OBS-003**: When a registry answers that an image is missing or refuses the service's credentials, registry access shall log a `registry.rejected` warning with the registry host and, as `status_code`, the status the registry gave.
- [x] **REG-OBS-005**: When the API refuses an image as unsupported or over a limit, it shall log the reason and which limit or format, and not a registry outage.
- [x] **REG-OBS-004**: When registry access logs, it shall do so only through `internal/logging`.

## Testing

- [x] **REG-TEST-001**: Registry access shall be tested through the real protocol against an in-process registry that the tests fill with images they build and can make fail by status, slow or cut-off body, wrong content, and redirect to another host, and shall use no real registry in the default tests, and shall test the `ecr` kind against a stand-in for the authorization token call.
- [x] **REG-TEST-002**: The transport that the API and the worker use shall be tested as it is, against in-process servers on the loopback address, for REG-SEC-003 and REG-SEC-008.
- [x] **REG-TEST-003**: The package `internal/registry` shall import neither `internal/api` nor `internal/worker`, and a test shall fail when it does.
