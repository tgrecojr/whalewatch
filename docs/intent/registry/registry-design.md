---
parent: high-level-design
prefix: REG
---

# Registry Access

## Context and Design Philosophy

Every scan starts with an image in a registry that the platform did not build. Registry access turns what a caller wrote, such as `registry.example.com/team/app:1.4`, into one exact image, and later copies that image onto a worker's disk in the form the scanning tools read. It is the platform's only dealing with image registries, and so the one place that holds registry credentials, enforces what an untrusted image may be, and decides what a registry's failure means for a caller.

Two other components consume it, through two small interfaces:

- The [scan API](../api/api-design.md) **resolves** a reference to a digest and a platform, within a request.
- A [worker](../job-lifecycle/job-lifecycle-design.md) **pulls** the resolved image into an OCI layout in its scratch directory, which [scanning](../scanning/scanning-design.md) takes as input.

Registry access is a Go package linked into both processes, not a service. The values that cross those interfaces (a reference, what it resolved to, and the errors that say why a resolve or a pull failed) live in a package of their own, `internal/image`, which the API, the worker, and registry access each import; registry access imports neither of its consumers, and neither links the other's code through it. Scanner processes never receive credentials or network access to a registry: they are given a directory.

Guiding principles:

- **The image is exactly what was resolved.** A pull is by digest, so a tag that moves between resolving and pulling cannot change what is scanned, and every blob is verified against its digest as it is written.
- **A registry's answer is classified, not passed on.** Callers need to know whether an image does not exist, may not be read, cannot be read by this platform, or could not be reached. Registry error text never reaches a caller or a log.
- **Untrusted input has limits that are enforced while reading**, so an image cannot use the disk or the time before a limit applies.
- **Fast by construction.** Pulling is likely the largest part of a scan's time, so layers are fetched in parallel over connections that are kept, and nothing is fetched that the scan does not need.

This component owns:

- the registry configuration and credentials
- resolving references, choosing platforms, and classifying images that cannot be scanned
- pulling an image into an OCI layout, with limits and digest verification
- classifying failures for the API and the worker

It does not own which images a caller may scan (the API's authorization), when to retry a job (the job lifecycle), or reading what is in the layers (scanning).

## Registry Configuration

An operator describes the registries the platform may reach in one JSON file, whose path is `WHALEWATCH_REGISTRY_CONFIG`. The file holds no credential, only the paths of credential files, so it is mounted from a Kubernetes ConfigMap, and the credential files it names are mounted from a Secret. It is read by both the API and the workers. A registry that is not in it cannot be reached by anything: it is the list of configured registries the API authorizes against.

```json
{
  "registries": [
    {"host": "ghcr.io", "kind": "basic",
     "username_file": "/etc/whalewatch/registries/ghcr/username",
     "password_file": "/etc/whalewatch/registries/ghcr/token",
     "token_hosts": ["auth.example.com"]},
    {"host": "artifactory.example.com", "kind": "basic",
     "username_file": "…", "password_file": "…"},
    {"host": "123456789012.dkr.ecr.us-east-1.amazonaws.com", "kind": "ecr"},
    {"host": "ecr-cache.example.com", "kind": "ecr", "region": "us-east-1"},
    {"host": "registry.example.org:5000", "kind": "anonymous"}
  ]
}
```

| Kind | Credentials |
|---|---|
| `basic` | A user name and a password or token, each read from a file. This serves GitHub Container Registry, JFrog Artifactory, and any registry that takes them. |
| `ecr` | Amazon ECR. The AWS default credential chain (in Kubernetes, the pod's IAM role) obtains an authorization token, which is kept until shortly before it expires and refreshed by one caller at a time while others wait; a caller that is waiting stops when its own time ends. A host of the form `ACCOUNT.dkr.ecr.REGION.amazonaws.com` (or `.amazonaws.com.cn`) gives its region and account; any other host, such as a pull-through cache, a FIPS endpoint (`dkr.ecr-fips`), or a host under another AWS domain, names its `region` in the entry. A token that expires while a pull is under way is refreshed once and the request that was refused is repeated. ECR answers an expired token with 401 or with 403, and answers 403 as well for a repository the role may not read, so a 403 refreshes the token only when the token is more than a minute old: a token that new has not expired, and refreshing it for every denied repository would spend the account's token requests. The role needs `ecr:GetAuthorizationToken`, and `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` on the repositories. ECR Public (`public.ecr.aws`) issues its tokens through a different service and is not an `ecr` entry. |
| `anonymous` | None. |

An entry's `token_hosts` is a list of other hosts its token service may live on, and is empty when absent. A 401 from a `basic` or `anonymous` registry, once any token its challenge asks for has been fetched, is final: only `ecr` has a credential that can expire and be refreshed. A host is a registry host name in lower case, with its port if it has one, and appears once. It is compared with the host of a reference as the API writes that, in lower case with the port as given: a default port is not removed and no two names are treated as one, so `docker.io` and `index.docker.io` are different entries and the operator lists the one callers use. Credential files are read when a credential is needed and again when the file changes, so a rotated secret needs no restart. A registry is always reached over HTTPS, directly: there is no setting that allows plain HTTP or skips certificate checks, and no proxy is used, whatever the environment says. A registry whose certificate is signed by a private authority is trusted by giving the process that authority's certificates in the file or directory that `SSL_CERT_FILE` or `SSL_CERT_DIR` names. Credentials are sent only to the registry they are for. A registry's challenge may name another host to get a token from, and a blob download may be redirected to another host, as GitHub Container Registry and ECR do. A token service is used, with the credentials, only when it is the registry's own host or is listed for that registry as one of its `token_hosts`; a redirected download is followed to another host without any credential, and keeps its credential only when it stays on the registry's own host. Neither a credential nor a token is ever logged, returned, or placed in an error.

**Which addresses may be connected to** depends on who named the host. A host the operator configured, which is a registry's `host` or one of its `token_hosts`, is connected to at whatever address its name resolves to: registries inside the operator's network, such as an Artifactory on a private address or ECR through a VPC endpoint, are the ordinary case. Any other host is one a registry named in a redirect, and a connection to it is refused when the address is loopback, private, shared between a provider and its customers (`100.64.0.0/10`), link-local (which holds the cloud metadata addresses), reserved for protocol use (`192.0.0.0/24`), multicast, unspecified, or an IPv6 address that carries one of those IPv4 addresses inside it (IPv4-mapped, or NAT64's `64:ff9b::/96`). The address judged is the one connected to, so a name that resolves differently the second time gains nothing. At most five redirects are followed.

A registry's 401 may carry several challenges. The first whose scheme is `Bearer`, in any letter case, names the token service; its realm must be an HTTPS URL, and a challenge that is not one is a registry that cannot be used, never a failure of the process. A token is kept for nine tenths of the life the token service states, and for a minute when it states none; a stated life is taken as no more than a day. Expired tokens are dropped when a new one is stored, and when several requests need a token for the same repository at once, one fetches it while the others wait.

The limits in Pulling and the number of layers fetched at once are set by `WHALEWATCH_REGISTRY_MAX_LAYERS`, `WHALEWATCH_REGISTRY_MAX_LAYER_BYTES`, `WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES`, and `WHALEWATCH_REGISTRY_PULL_CONCURRENCY`. The API and the workers both read them, so resolving and pulling judge an image alike; pulling is the one that decides, and an image that resolving accepted and a worker's limits refuse is reported at pull. A value that is not a positive whole number stops the process from starting.

A process refuses to start with a file that is missing, is not valid, has a field it does not know (so that a misspelled `token_hosts`, or a password written into the file, is not silently ignored), names a host twice, has a kind it does not know, lacks a file a kind needs, or lists no registry, or has a `token_hosts` entry that is not a host name. A credential that cannot be had when needed, which is a `basic` entry's file that cannot be read, a `basic` entry whose user name and password are both empty, or an ECR token that AWS does not give, fails that registry's requests as unavailable and is logged as a failed dependency, without stopping the process.

## Resolving

Resolving takes a reference (registry, repository, tag and/or digest) and an optional platform and returns the digest of the image manifest to scan and the platform it is for. It reads manifests and one small configuration blob, and never a layer.

1. Check the platform asked for, when there is one, and then fetch the manifest the reference names. When it names a digest, the digest decides, and a tag beside it is not consulted. The request accepts OCI and Docker manifests and indexes. A manifest fetched by digest is hashed, and one whose content does not have that digest is a registry answer that is not a registry's. Only a sha256 digest, written as `sha256:` and 64 lower-case hexadecimal digits, is ever asked for: it is the one digest that is verified, and the one form that is safe to place in a request's path.
2. If it is an **index**, list its entries. Entries that are not images, which are attestations and entries with no platform (`unknown/unknown`), are not platforms of the image and are left out. The rest are the image's **available** platforms, each written `os/arch` or `os/arch/variant`. If a platform was asked for, take the entry that matches it; with none asked for, the image must have exactly one. When two entries state the same platform, the first in the index is taken. Then fetch that entry's manifest by its digest, which must be a sha256 digest, and verify it as in step 1. An entry that is itself an index is unsupported, so an index is followed one level.
3. The manifest to scan is now an **image manifest**. Its configuration blob names the operating system, architecture, and variant, which are written in lower case. A single-platform image has no index, so this is where its platform comes from. A platform asked for must be it. Where an index entry led here, the entry and the configuration must name the same operating system and architecture; older build tools leave the variant out of one or the other, so a variant that only one of them states is the image's, and when both state one they must agree.
4. Check the image against what can be scanned (below), and return the manifest's digest and platform. A reference to a registry that is not configured is refused before any request; the API has already refused it by authorization, so this is a backstop for the two disagreeing.

**Platforms match with their defaults understood**: a variant that is the architecture's default is the same as none, so `linux/arm64` and `linux/arm64/v8` name the same platform, as do `linux/amd64` and `linux/amd64/v1`. These two are the only defaults; for other variants, such as `arm/v6` and `arm/v7`, the variant must match. A platform is returned in lower case and without a default variant. An image whose platform states an operating system version or features, as Windows images do, is unsupported.

**A platform's parts are names, not text.** The operating system, architecture, and variant that an index or a configuration states are stored with the job and returned to callers, so each must be 1 to 32 of the characters `a` to `z`, `0` to `9`, `.`, `_`, and `-` once in lower case. An image that states anything else, or an index with more than 128 platforms, is unsupported. A platform asked for that is not of this form matches no image, and is answered as not available before any request is made.

**The digest returned is the platform-specific image manifest's.** It is the thing scanned, so a result names exactly that, and two requests that resolve to it are one scan. It is not the digest of the index a tag points to.

**What can be scanned** is decided from the manifest alone, so that an image that can never be scanned is refused at the request rather than after a job's retries:

- The manifest is an OCI or Docker schema 2 image manifest, by the `mediaType` its own content states; the Content-Type of the response is used only when the content states none, and a disagreement between them is unsupported. Docker schema 1, artifacts that are not container images (such as Helm charts), and indexes with no image in them are unsupported, as is a configuration whose media type is not an image configuration, including the empty configuration of an artifact.
- The configuration blob is no more than 1 MiB and the manifest no more than 4 MiB. A descriptor that carries its content inline instead of naming a blob is unsupported.
- Every layer's media type is one of the tar archive types, uncompressed, gzip, or zstd, of either family. Any other, including a foreign layer fetched from a URL outside the registry, a layer marked non-distributable, and an encrypted layer, is unsupported.
- Every size a descriptor states is a whole number from 0 up to the limits below. A size that is negative, missing, or too large to add is unsupported.
- The layers number no more than the limit and each is no larger than its limit, and together no larger than the total limit, as sizes in the manifest state them. The total is the sum of the distinct layers' sizes, and the manifest and configuration do not count toward it. A layer that appears twice is counted once, as it is fetched once. These are the same limits that pulling enforces.

An image that fails these is reported to the caller as unsupported or over a limit, not as a registry failure.

### What resolving reports

| The registry said, or the image is | Reported as |
|---|---|
| The manifest, or the blob a step needs, does not exist (404) | Image not found |
| The index has no platform, or one platform was asked for and absent | The available platforms, and whether a platform was required or not available |
| A format that cannot be scanned, or over a limit | Image unsupported or over a limit, with which. The API answers 422 `IMAGE_UNSUPPORTED`, because retrying cannot change it |
| The service's credentials were refused (401, 403) or could not be had, the registry could not be reached, was too slow, answered 429 or 5xx after retries, or sent an answer that is not a registry's | Registry unavailable |

A refusal of the service's own credentials is the platform's fault, not the caller's, and is reported as unavailable so that the caller does not conclude the image is missing. Some registries, GitHub Container Registry and ECR among them, answer 404 for a repository the credentials may not read, so a missing permission can look like a missing image; the log names the registry and the status for the operator, since the caller cannot be told more. Requests are retried for 429, 5xx, connection failures, and wrong content up to three times with waits of 100 ms, then 300 ms, then 900 ms, and a 429's `Retry-After`, whether it gives a number of seconds or a date, is honored when it fits. A token service's 429 and 5xx are retried in the same way, as part of the request that needed the token. The API's resolve time limit covers the whole resolve, not each request: when it ends, resolving stops, reports the registry as unavailable, and retries nothing more.

## Pulling

Pulling takes a job's registry, repository, digest, and platform, and a scratch directory, and leaves in it an OCI layout holding that one image.

1. Check that the registry is configured, that the job's digest is a sha256 digest, and that its platform is one; a job with any other is one registry access did not resolve, and fails as wrong content without a request. Fetch the manifest by digest, and check that its content has that digest; one that does not is wrong content, retried as below. Check it against the limits above, so that a manifest that changed or never could be scanned is stopped before any layer is fetched. Fetch the configuration blob and check that the platform it states is the job's, compared as resolving compares platforms, and that it states no operating system version or features, so that a registry cannot serve a different image under the digest. A configuration that states no variant agrees with whichever variant the job names, since resolving took that variant from the index.
2. Fetch the configuration blob and every distinct layer, several at a time (four by default), each over a kept connection. Each blob is written to a file created for it alone, which fails if the name exists and does not follow a link, under `blobs/sha256/` while its digest is computed, and renamed into place only when it matches. A blob that does not match is removed. The first bytes of a layer are checked against its media type, so that a layer labeled gzip that is not gzip is unsupported rather than a surprise to the scanner: a gzip or zstd layer begins with that format's signature, and an uncompressed layer is empty or begins with a 512-byte tar header whose checksum holds, whatever kind of entry the header is, or with the zero block that ends an archive.
3. When every blob is written and flushed to disk, write `oci-layout`, put the manifest in `blobs/sha256/`, and write an `index.json` that names the one image manifest, with its media type, size, and platform. The media type is the one the manifest was read as, so a manifest that states none is named by the type its response gave. Nothing of the index the tag pointed to, of other platforms, or of their layers is fetched, and no annotation of the registry's is copied.

The layout is complete only when all three steps have finished, and the pull has returned success only then. `index.json` is written last, so a layout without it is not one. On failure the pull removes what it wrote; the worker removes the directory itself after every attempt, so a pull that is cut off leaves nothing that matters.

A manifest, configuration, or blob request is retried, a blob from its beginning, up to three times with the waits resolving uses, when it fails by a connection error, a cut-off body, 429, or 5xx, or returns wrong content, discarding what was written. Retrying stops when the attempt's deadline ends, and an attempt whose deadline ended is a timed-out scan, never an unavailable registry. A download link that expires partway, which pre-signed links do, is requested again once. A body from which no byte arrives for 60 seconds is a cut-off body, so a connection that stays open and silent costs a retry and not the rest of the attempt. A blob larger than its descriptor says, or shorter, or of the wrong digest, is the registry's content being wrong.

**Limits** are enforced as bytes arrive, not trusted from the manifest. The sizes the manifest declares are held to the limits before any layer is fetched, and a manifest over one fails the pull as over a limit, which the job reports to its caller as `IMAGE_LIMIT_EXCEEDED`. Each blob is then read no further than its declared size, so no layer can take more than the per-layer limit and the distinct layers together no more than the total, whatever the registry sends. Defaults are 256 layers, 5 GiB for one layer, and 20 GiB for the image, as compressed bytes of distinct layers, to be set from measurements; the scratch disk must hold the total with room for the temporary files of the layers in flight and for what scanning writes, so the worker's disk is sized above it. A blob that goes beyond its own declared size is not over a limit: it is the registry's content being wrong. A disk that is full is a failure of the worker, not of the registry. These limits protect the worker's scratch disk; what a layer expands to is read, not stored, by [scanning](../scanning/scanning-design.md), which bounds its own reading.

**Time.** A pull has no limit of its own on how long it takes. It runs under the attempt's deadline, which the worker gives it as the context, and stops promptly when it ends. A slow registry is therefore bounded by the same deadline as a slow scan; only a registry that sends nothing at all is cut short, as a cut-off body.

**An unexpected failure** inside registry access, which is a panic, never ends the process that called it. It is logged as an internal error, a resolve reports the registry as unavailable, and a pull fails as a failure of the worker.

### What pulling reports

| What happened | Worker's `PullKind` | Stage `error_code` |
|---|---|---|
| Manifest or blob not found | `PullNotFound` | `IMAGE_NOT_FOUND` |
| Credentials refused (401, 403), or a credential that cannot be had | `PullFailed` | `REGISTRY_UNAVAILABLE` |
| A registry that is not in the configuration file | `PullRefused` | `REGISTRY_REFUSED` |
| A manifest whose declared sizes are over a limit | `PullLimitExceeded` | `IMAGE_LIMIT_EXCEEDED` |
| Unsupported format | `PullFormatUnsupported` | `IMAGE_FORMAT_UNSUPPORTED` |
| A blob whose digest or size is wrong after retries, including one larger than it declared, a manifest whose digest or platform is wrong, or a job whose digest is not sha256 | `PullFailed` | `REGISTRY_CONTENT_INVALID` |
| Network failure, a body that stops arriving, 429 or 5xx after retries | `PullFailed` | `REGISTRY_UNAVAILABLE` |
| A disk error, including a full disk, or an unexpected failure in registry access | `PullLocalFailure` | `INTERNAL_ERROR` |

A `PullError`, which `internal/image` defines, carries its kind and the stage `error_code` the registry package chose, because one kind has several codes. The job lifecycle decides which kinds end the job and which are retried: a credential the registry refused is the platform's to fix, so it is retried like an unavailable registry and never ends the job at once as the caller's fault; a local failure is a worker that is not ready. A manifest or blob that is not found at pull time, though the API found it at resolving, ends the job as a failed pull, since a deleted image does not return. A registry that persistently serves wrong content is retried only as often as the job's attempts allow, and its job then ends with `IMAGE_PULL_FAILED`.

## Performance

A pull is parallel across layers and sequential within one, because a layer is a single stream whose cost is its bytes. Connections to a registry are shared by every pull and resolve in a process, so a worker that runs one scan after another reuses its connections and its registry tokens. Each request honors its own 429's `Retry-After`; slowing every request in a process to one registry together is deferred, since it would also delay the API's resolves. Resolving costs one to three small requests, and its time is part of the caller's wait, so it runs with the API's resolve time limit.

Layers are not cached between jobs. Base layers repeat across images, so a cache on each node keyed by layer digest would remove most of the bytes of many pulls, but it adds a store whose size, eviction, and untrusted content need their own design. It is a deferred decision to be made from measurements of how long pulls take and how much of each is shared.

## Security

- Only configured registries are reached. A reference to another host is refused before any request, and a token service or download host is reached only as the configuration says.
- Credentials are read in the API and worker processes only, never passed to scanner processes, and never written to the scratch directory.
- A registry names where to send a blob download and where to get a token. Both are followed only over HTTPS and with the registry's credentials withheld from any other host, and a host that only a registry named is never connected to at an address inside the operator's network.
- Nothing a registry sends is placed in a request's path, stored with a job, or returned to a caller until its form has been checked: a digest is a sha256 digest, and a platform's parts are short names.
- Everything a registry sends is untrusted: manifests and configuration are parsed with size limits, digests are verified, and the registry's own words appear in no answer or log.
- A layer's content is written to disk as the registry sent it and read later by tools that treat it as untrusted. Registry access does not unpack a layer.

## Observability

Resolving's time is logged by the API (`duration_resolve_ms`) and pulling's by the worker as the `pull` stage, as the [observability design](../observability/observability-design.md) defines. This component adds the error codes `IMAGE_NOT_FOUND`, `REGISTRY_REFUSED`, `IMAGE_LIMIT_EXCEEDED`, `IMAGE_FORMAT_UNSUPPORTED`, `REGISTRY_CONTENT_INVALID`, and `REGISTRY_UNAVAILABLE` for the `pull` stage, and `dependency.failed` is logged, as for other dependencies, with the dependency `registry` and the host, for a registry that is unavailable or whose credentials are refused. Its `error_code` is `REGISTRY_UNAVAILABLE` or `REGISTRY_CONTENT_INVALID`, or one of two codes this component adds for the service's own credentials, so that an operator can tell a broken credential from a broken registry: `REGISTRY_CREDENTIALS_UNAVAILABLE` when a credential cannot be had (a file that cannot be read or is empty, or AWS not answering), and `REGISTRY_CREDENTIALS_DENIED` when AWS refuses to give an ECR token, which is a role without the permission. The stage and the caller still see an unavailable registry. For a refused or missing image a `registry.rejected` warning records the registry host and, as `status_code`, the status the registry gave, because a registry's 404 can hide a missing permission; stage events carry no such detail. Both events carry the correlation ID and the scan ID of the request or the scan they belong to, which the API and the worker give registry access with the call; a resolve has no scan yet, so it carries the correlation ID alone. The API logs the true class of an image it refuses, unsupported or over a limit, not a registry outage. No registry error text, URL, or credential is logged, and of an AWS error only its class.

## Testing

Tests run the real protocol against an in-process registry that the test fills with images it builds (single-platform, indexes, attestations, many layers, a large layer, wrong digests, foreign layers, schema 1), and can make fail in every way the tables above list: statuses, slow and cut-off bodies, wrong content, redirects to another host. A pull's output is read back as an OCI layout. Real registries are not used by the default tests. The ECR kind is tested against a stand-in for the token call. Most tests reach the in-process registry through a transport of their own that maps host names to it; the transport the processes use is tested as it is, against in-process servers on the loopback address, so that the rule for which addresses may be connected to is tested where it is enforced.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Registry client | A small client over `net/http` in the registry package, with AWS's SDK for ECR tokens only | The `go-containerregistry` library; `containers/image`; shelling out to `crane` or `skopeo` | The platform's rules are made at the request: which hosts get credentials, how redirects and token services are followed, what address is connected to, how a failed request is retried and for how long, when a body stops being read, and how a layout is written. A general library has its own retries, redirects, and authentication that would each have to be worked around, and the protocol that is used (manifests, blobs, and a token request) is small. `containers/image` brings cgo dependencies. A subprocess needs the binary in the API image, a process per call, and error handling by parsing text, and would still hold the credentials. |
| Where the code runs | A package in the API and the worker | A registry service | A service is another system to run, secure, and scale, between two processes that already have the network access and the credentials needed. |
| Configuration | One JSON file of registries, naming credential files that come from a secret | An environment variable list of hosts plus variables for each credential | Credentials in a mounted file stay out of process listings and the environment, and a registry's kind and credentials are described together. |
| Credentials | Files read when needed, ECR through the AWS default chain | Environment variables; credentials in the file | Files rotate without a restart; the default chain supports pod IAM roles. |
| Transport | HTTPS only | An insecure setting for development | A setting that disables certificate checks gets left on. Tests supply their own trusted transport. |
| Digest identity | The platform-specific image manifest's digest | The index's digest | The result describes what was scanned, and two tags that point at one image manifest are one scan. |
| What is scanned | One platform's image | Every platform of an index | The caller names the platform, as the high-level design requires; scanning all multiplies cost. |
| Pull by | The digest | The tag again | A tag moved after resolving would scan a different image than the one that was reported. |
| Unscannable images | Refused at resolving, from the manifest | Found when pulling | A job's retries cannot change the answer, and the caller should learn it at once. |
| Enforcing limits | As bytes arrive | Trusting the manifest's declared sizes | A registry or a manifest can lie about sizes. |
| Layer cache between jobs | Deferred | A cache on each node | See Performance. |
| Retrying a blob | From its beginning | Resuming with a range request | A retry from the start is simple and correct for every registry. A resume pays only when large layers fail late, which measurements will show. |
| Following token services and redirects | Only to the registry's own host or listed token hosts, credentials withheld from download hosts | Following whatever a registry names | A registry's headers are input from outside the platform, and following them unchecked would let a compromised registry send the worker's requests, with its credentials, into the cluster. |
| Addresses inside the operator's network | Refused for a host a registry named; allowed for a host the operator configured | Refusing them for every connection; an entry setting that allows them | The rule exists to stop a registry from steering requests into the cluster, and a host in the configuration file was named by the operator, not by a registry. Refusing every such address makes a registry on a private address, which is where an operator's own Artifactory or an ECR VPC endpoint is, unreachable. A setting per entry asks the operator to say twice that the host is theirs. |
| A proxy | None, whatever the environment says | Honoring `HTTPS_PROXY` | The address rule is judged on the address connected to, and through a proxy that is always the proxy's, so a registry's redirect could reach anything the proxy can. An operator whose only route to a registry is a proxy mirrors it into a registry the platform can reach. |
| Shared values | A package of their own, `internal/image` | The API and the worker each defining the types their interface uses, and registry access importing both | Registry access is the lower layer. Importing its consumers to satisfy their interfaces links the worker into the API's program and the API into the worker's, and makes a third consumer import both. |
| A 403 from ECR | Refreshes the token once, when the token is more than a minute old | Never refreshing on 403; always refreshing | ECR's documentation gives 403 as the answer to an expired token, so never refreshing leaves a long pull failing at the token's twelfth hour. A missing repository permission is also a 403, and always refreshing would make one token request for every denied request. |
| An index entry whose platform is not a name | The image is unsupported | Leaving the entry out, as an attestation is | An entry left out silently could make an index of two platforms resolve as if it had one. An index that states what cannot be a platform is not one to guess about. |
| A panic in registry access | Caught at resolve and pull, logged, and reported as a failure | Letting it end the process | A registry's answer is untrusted, and one that finds a fault in the code would otherwise end a worker on every attempt at the job. |
| A stalled body | Cut off after 60 seconds without a byte, and retried | Only the attempt's deadline | The deadline is sized for the whole scan, and one silent connection would use all of it. A limit on a blob's whole time would have to be sized for the largest layer on the slowest link. |
| Reading a manifest's type | The `mediaType` in its content | The response's Content-Type | Registries differ in what they send as Content-Type, and the content is what is parsed. |
| Wrong content from a registry | Retried as a failure that may pass, within the job's attempts | Ending the job at once | A cache in front of a registry can serve a bad blob once; the job lifecycle's attempts already bound the retries. |
| Unsupported images at the API | A 422 of its own, `IMAGE_UNSUPPORTED` | A 502 | A 502 tells a caller to try again, and retrying cannot change the answer. |
| A credential the registry refuses, at pull | Retried as an unavailable registry | Ending the job at once | The credential is the platform's to fix, so the caller is not at fault, and a rotated secret may make the next attempt work. |
| A disk error at pull | A worker that is not ready | Blaming the registry | The registry did nothing wrong, and the job lifecycle has a path for this. |
| Slowing all requests together on a 429 | Deferred | One shared limiter per process | It would let one noisy registry use the API's resolve time; each request waits as its own 429 says. |
| Attestation entries | Left out of an index's platforms | Listing them | A caller cannot ask to scan a signature, and listing `unknown/unknown` invites the mistake. |

## Open Questions & Future Decisions

1. The limits on layers and bytes need measurement against real images, and the per-layer and total defaults are starting values.
2. How long pulling takes, and whether a node-local layer cache is worth its cost.
3. Whether a registry needs a limit on concurrent pulls shared by every worker, or slowing every request in a process together on a 429, to stay within its rate limits.
4. Whether retrying a large layer from its start wastes enough time to justify resuming it with a range request.
5. Whether an operator needs a registry reached through an egress proxy, which is refused today.
6. Docker Hub and its alias host names are not supported until it is a registry the platform needs. Registries whose token service lives on another host are supported through `token_hosts`, but only the registries the platform uses have been tried.

## References

- [High-level design](../../high-level-design.md)
- [Scan API](../api/api-design.md)
- [Job lifecycle](../job-lifecycle/job-lifecycle-design.md)
- [Scanning](../scanning/scanning-design.md)
- [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
- [Amazon ECR: HTTP 403 errors when pushing or pulling](https://docs.aws.amazon.com/AmazonECR/latest/userguide/common-errors-docker.html#error-403)
