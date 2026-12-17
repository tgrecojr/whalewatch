# whalewatch

A self-hosted container image scanning service for release pipelines. It returns vulnerability findings and an SBOM without depending on a vendor's SaaS. Release policy is evaluated by the caller.

**Status:** the service is built and has not yet had a release. Its five programs (the scan API, the scan worker, the node database sync, the database updater, and the schema migration) build into container images, and the repository ships the Kubernetes manifests and AWS definitions to run them. It has been tested by its own suites and not yet in production.

## Running it

whalewatch runs on Kubernetes, with PostgreSQL for its queue and results and S3 for SBOMs and vulnerability database snapshots. An API gateway in front of it issues the tokens it accepts.

```bash
scripts/build-images.sh    # one image for each program
scripts/smoke-images.sh    # each refuses to start with nothing set, and says what is missing
kubectl kustomize deploy/k8s/base   # the manifests; every value that is yours to set is REPLACE_ME
```

[`deploy/README.md`](deploy/README.md) is the operator's guide: the order of a first deployment, the database roles, what the scanning nodes need (a Linux kernel with Landlock, and a directory for the databases), autoscaling, key rotation, and alerts. A pipeline then submits an image and reads its result as the [API design](docs/intent/api/api-design.md) describes.

## Reading a result

| `outcome` | Meaning |
|---|---|
| `VULNERABLE` | At least one finding. |
| `NO_KNOWN_VULNERABILITIES` | The scan was complete and nothing was found. |
| `INDETERMINATE` | Nothing was found, but the scan was not complete enough to say there is nothing. |

`completeness` is reported separately; a result can be both `VULNERABLE` and `INCOMPLETE`. When it is `INCOMPLETE`, `completeness.gaps` says why: each gap has a `code`, the `component` it concerns, a `detail`, a `retry` value that says whether asking again can help, and a `suggestion`.

The result document is `schema_version` `2.0`. What a release policy most often reads:

| Field | What it holds |
|---|---|
| `findings` | Every finding, in full. Each has `sources`, one for each scanner that reported it, and the severity is in `sources[].severity`. |
| `finding_count`, `finding_counts` | The number of findings, and the number at each severity. |
| `completeness.gaps[].packages`, `completeness.gaps[].items` | The packages, or the unread files, a gap is about: at most the first 50, beside `package_count` or `item_count`, which count all of them. |
| `completeness.exemptions` | Packages no scanner data covers that do not make a scan incomplete (see below): at most the first 50, beside `exemption_count`. |
| `scanners[].packages_not_in_sbom` | Packages a scanner examined that the SBOM does not list. They raise no gap. |
| `package.purl_status` | `REPORTED` with a `purl` a scanner gave, or `NOT_REPORTED` with none. whalewatch never makes one up. |
| `sbom` | A link to the SBOM, made fresh at each read, or `UNAVAILABLE` with a `reason`. |

A result with very many findings can be too large to store. It is then returned without them: `findings` is empty, `finding_count` and `finding_counts` still say how many there were, and the gap `RESULT_TOO_LARGE` says so. A policy that reads only `findings` would take such a result for a clean one, so read `outcome` and the counts.

> **An end-of-life operating system is a finding with severity `HIGH`.** It makes the outcome `VULNERABLE` even when no vulnerability matched, and the scan is also `INCOMPLETE`. whalewatch assigns this rating itself and marks it `severity_assigned_by: whalewatch`.

## What a complete result does not check

A `COMPLETE` scan can still hold packages that no scanner data covers. Each is listed in `completeness.exemptions` with a `reason`:

| `reason` | What it is |
|---|---|
| `GO_MAIN_MODULE` | A Go program's own code, which has no published version. |
| `OS_PACKAGE_FILE` | A Java archive that cannot be identified, installed by an operating system package that is checked. |
| `JAVA_RUNTIME_FILE` | A Java archive that cannot be identified, in a checked Java runtime's library folder. A library copied into that folder is exempted too. |
| `WINDOWS_BINARY` | A native Windows binary in a Linux image. It could still run under an emulator such as Wine, or on a Windows machine it is copied to. |

If your release policy must not accept one of these, have it read `completeness.exemptions`.

## Documentation

- [High-level design](docs/high-level-design.md)
- [Deploying whalewatch](deploy/README.md)
- [Deployment design](docs/intent/deployment/deployment-design.md)
- [Scan result design](docs/intent/scan-result/scan-result-design.md) and [requirements](docs/intent/scan-result/scan-result-specs.md)
- [What the scanners can and cannot tell us](docs/experiments/scanner-evidence/README.md)

## Development

Needs Go 1.27, golangci-lint 2, and Docker. `go.mod` pins the exact Go release, which `go` fetches by itself, and
`.tool-versions` pins golangci-lint, which `mise install` installs.

```bash
scripts/check.sh          # format, vet, lint, test, build
scripts/install-hooks.sh  # run the checks before each commit
scripts/integration-test.sh SNAPSHOT_DIR  # tests against the real Syft, Grype, and Trivy
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

The settings each program reads are listed in [`AGENTS.md`](AGENTS.md) § Environment Variables; `.env.example` is a template for a local environment.

## License

[MIT](LICENSE)
