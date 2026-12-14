# whalewatch

## Overview

A self-hosted container image scanning platform for release pipelines. A pipeline asks it to scan an image and gets back vulnerability findings and an SBOM in a structured format, without depending on a vendor's SaaS. See `docs/high-level-design.md`.

## Tech Stack

- Language: Go
- Scanning tools: Syft, Grype, Trivy
- Queue and job results: PostgreSQL
- SBOM storage: S3
- Authentication: JWT issued by an API gateway
- Deployment: Kubernetes

## Commands

- `scripts/check.sh` — format check, vet, lint, tests, build
- `go run ./cmd/migrate` — bring the job store's schema up to date; the API and the workers only check it and refuse to start on one that is behind or ahead
- `scripts/with-postgres.sh go test -race ./...` — run tests, starting a throwaway PostgreSQL in Docker
- `golangci-lint run ./...` — lint
- `go build ./...` — build
- `scripts/install-hooks.sh` — install the pre-commit hook
- `scripts/integration-test.sh SNAPSHOT_DIR` — tests against the real Syft, Grype, and Trivy
- `scripts/build-images.sh` — build the image of each program; `scripts/smoke-images.sh` starts each as an operator who has set nothing would; `scripts/scan-images.sh` scans each with Trivy and fails for a fixable vulnerability of high or critical severity
- `kubectl kustomize deploy/k8s/base` (or an example under `deploy/k8s/examples`) — render the manifests; `tofu -chdir=deploy/aws validate` after `tofu -chdir=deploy/aws init -backend=false` — check the AWS definitions
- `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` — known vulnerabilities in code the programs reach, as CI's `vulnerabilities` job runs it
- Each long-running program run with `--check` exits 0 when it is healthy, which is the images' `HEALTHCHECK`

## Architecture

An API accepts scan requests and queues them. A pool of workers pulls each image once, catalogs it, runs the scanner adapters, and merges their findings. See `docs/high-level-design.md § System Design`.

Code lives in `cmd/` (`api`, `worker`, `migrate`, `dbupdater`, `dbsync`) and `internal/`, with tests beside the code. `internal/result` holds the merger and the result document. `internal/jobs` is the job store; its schema is `internal/jobs/schema/`, where a released file is never edited. `internal/snapshot` is database distribution: `pin` is all a worker knows of it, `updater` is the only code that writes the store, and the node sync is in the package itself. `internal/s3store` is the only code that speaks to S3. `internal/registry` is the only code that speaks to a registry; the values it shares with the API and the worker are in `internal/image`, so that it imports neither. `internal/confine` confines every tool run with Landlock: the worker starts its own binary again with `--confine` as the launcher, and a worker that cannot confine (not Linux, or a kernel without Landlock ABI 4) is never ready. `deploy/` holds the Kustomize base (`k8s/base`), the components an overlay may list (`k8s/components`: worker autoscaling with KEDA, NodeLocal DNS, a gateway outside the cluster, a Trivy mirror login), the AWS definitions in OpenTofu (`aws`), and the operator's README; the `Dockerfile` has a target for each program. `internal/logging` is the only way components log; lint rejects other logging and printing.

## Environment Variables

All are read from the environment, and a duration is written with a unit, such as `25s`. Defaults and meanings are in `docs/intent/api/api-design.md § Configuration` and `docs/intent/job-lifecycle/job-lifecycle-design.md § Configuration`.

- API process, required: `WHALEWATCH_DATABASE_URL`, `WHALEWATCH_GATEWAY_KEYS_URL`, `WHALEWATCH_GATEWAY_ISSUER`, `WHALEWATCH_GATEWAY_AUDIENCE`, `WHALEWATCH_REGISTRY_CONFIG`, `WHALEWATCH_SBOM_STORE`.
- API process, optional: `WHALEWATCH_LISTEN`, `WHALEWATCH_ALLOWED_IMAGES_CLAIM`, `WHALEWATCH_CORRELATION_HEADER`, `WHALEWATCH_MAX_WAIT`, `WHALEWATCH_MAX_WAITERS`, `WHALEWATCH_WATCH_INTERVAL`, `WHALEWATCH_RESOLVE_LIMIT`, `WHALEWATCH_SBOM_LINK_LIFETIME`, `WHALEWATCH_SHUTDOWN_LIMIT`, `WHALEWATCH_DRAIN_DELAY`, `WHALEWATCH_IDLE_TIMEOUT`.
- Job lifecycle, optional, in every process that uses the job store: `WHALEWATCH_ATTEMPT_LIMIT`, `WHALEWATCH_DELIVERY_WINDOW`, `WHALEWATCH_SBOM_LIMIT`, `WHALEWATCH_ABANDON_MARGIN`, `WHALEWATCH_ATTEMPTS`, `WHALEWATCH_LEASE`, `WHALEWATCH_LEASE_RENEWAL`, `WHALEWATCH_AGE_LIMIT`, `WHALEWATCH_RETRY_DELAYS`, `WHALEWATCH_POLL_INTERVAL`, `WHALEWATCH_SWEEP_INTERVAL`, `WHALEWATCH_RETENTION`, `WHALEWATCH_AGE_CEILING`, `WHALEWATCH_STORE_TIME_LIMIT`, `WHALEWATCH_DATABASE_POOL`, `WHALEWATCH_QUEUE_LIMIT`, `WHALEWATCH_CALLER_SHARE`, `WHALEWATCH_QUEUE_LOG_INTERVAL`, `WHALEWATCH_RESULT_LIMIT`.
- Migration program, required: `WHALEWATCH_DATABASE_URL`, and it reads nothing else.
- A setting whose value still contains `REPLACE_ME` is refused as not set.
- Worker process, required: `WHALEWATCH_DATABASE_URL`, `WHALEWATCH_REGISTRY_CONFIG`, `WHALEWATCH_SBOM_STORE`, and a digest for each tool, `WHALEWATCH_SYFT_SHA256`, `WHALEWATCH_GRYPE_SHA256`, `WHALEWATCH_TRIVY_SHA256`. Optional: `WHALEWATCH_SCRATCH_DIR`, `WHALEWATCH_SCRATCH_MIN_FREE`, `WHALEWATCH_HEALTH_LISTEN`, `WHALEWATCH_NODE_NAME`, `WHALEWATCH_SNAPSHOT_DIR`, `WHALEWATCH_DATABASE_MAX_AGE`, each tool's `WHALEWATCH_SYFT_PATH`, `WHALEWATCH_GRYPE_PATH`, `WHALEWATCH_TRIVY_PATH`, and the limits `WHALEWATCH_CATALOG_TIME_LIMIT`, `WHALEWATCH_CATALOG_OUTPUT_LIMIT`, `WHALEWATCH_GRYPE_TIME_LIMIT`, `WHALEWATCH_GRYPE_OUTPUT_LIMIT`, `WHALEWATCH_TRIVY_TIME_LIMIT`, `WHALEWATCH_TRIVY_OUTPUT_LIMIT`. See `docs/intent/job-lifecycle/job-lifecycle-design.md § The Worker Process` and `docs/intent/scanning/scanning-design.md § Configuration`.
- Registry access, in the API and every worker: `WHALEWATCH_REGISTRY_CONFIG` (the path of the registry configuration file); optional `WHALEWATCH_REGISTRY_MAX_LAYERS`, `WHALEWATCH_REGISTRY_MAX_LAYER_BYTES`, `WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES`, `WHALEWATCH_REGISTRY_PULL_CONCURRENCY`. See `docs/intent/registry/registry-design.md § Registry Configuration`.
- Database distribution, in the updater and the node sync (and the worker for the directory and maximum age): `WHALEWATCH_SNAPSHOT_STORE`, `WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE` (node sync; optional in the updater, for the older keys it still builds on), `WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE` and `WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID` (updater), a digest for each of the updater's tools, `WHALEWATCH_GRYPE_SHA256` and `WHALEWATCH_TRIVY_SHA256` (updater), `WHALEWATCH_SNAPSHOT_DIR`; optional `WHALEWATCH_GRYPE_DB_URL`, `WHALEWATCH_TRIVY_DB_REPOSITORY`, `WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY`, `WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE` and `WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE` (updater, a login to a Trivy mirror), `WHALEWATCH_DATABASE_MAX_AGE`, `WHALEWATCH_SYNC_INTERVAL` (which the node sync's `--check` reads too), `WHALEWATCH_SYNC_DISK_MARGIN`, `WHALEWATCH_SNAPSHOT_HOLD_LIMIT`, `WHALEWATCH_NODE_NAME` (node sync). See `docs/intent/database-distribution/database-distribution-design.md § Configuration`.
- Object storage, in every process that uses an S3 store: `WHALEWATCH_SBOM_STORE` (API and worker; `WHALEWATCH_SNAPSHOT_STORE` is the snapshot store's), and optional `WHALEWATCH_S3_ENDPOINT` for an S3-compatible server. Credentials and region come from the AWS default chain. See `docs/intent/object-storage/object-storage-design.md`.
- Migration program: `WHALEWATCH_DATABASE_URL`, for a role that may change the schema, and nothing else. A value that still holds `REPLACE_ME`, the placeholder of the deployment's definitions, is refused by every program wherever it is read.
- Not whalewatch's own, and honoured by every program through Go's standard library: `SSL_CERT_DIR` and `SSL_CERT_FILE`, for a registry or a store behind a private certificate authority (`deploy/README.md`).
- The confinement tests read `WHALEWATCH_REQUIRE_CONFINEMENT`, which CI sets: with it, a kernel that cannot confine a tool fails them, where without it they skip.
- Tests that use PostgreSQL read `WHALEWATCH_TEST_DATABASE_URL`, which `scripts/with-postgres.sh` sets. Tests that use S3 read `WHALEWATCH_TEST_S3_ENDPOINT` (with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`), which `scripts/with-s3.sh` sets.

## LID
- Mode: Full
- Version: 1.4.7

## Linked-Intent Development (MANDATORY)

**Consult the `linked-intent-dev` skill for ALL code changes.** All changes flow through the arrow of intent in one direction:

```
HLD → LLDs → EARS → Tests → Code
```

- **All changes**: consult the `linked-intent-dev` skill if your harness provides it; otherwise read `docs/lid/workflow.md` before making changes, and if it is missing and `## LID` records no decline, offer the user once to add it from https://raw.githubusercontent.com/jszmajda/lid/v1.4.7/plugins/linked-intent-dev/skills/update-lid/references/workflow-doc.md (on decline, add `- Workflow doc: declined` to `## LID`). The workflow in one line: HLD check → LLD → EARS specs → edge audit → failing tests first → code — inspected at each phase.
- **Bug fixes**: walk the arrow like any other change — find where behavior diverged from intent and cascade from there. No short-circuit.

Each phase's output is inspected — by the user or an inspector they name — before the next begins; ambiguous spec readings go back to the user. **Docs carry current intent, written to be read cold** — write each doc as if authored fresh today, from current intent alone: no narration of how it changed, no meaning that needs the conversation that produced it, no rebuttals to questions only a past discussion raised. Rationale, considered alternatives, and constraints a fresh author would independently write stay; record rejected alternatives and why in the LLD's Decisions & Alternatives table, not as asides in body prose.

**Memory vs. intent.** Before saving durable project knowledge to agent or tool memory, test whether it is project *intent* — would a fresh agent, in any tool, next session, need it to build this system correctly? If yes, record it in the arrow (HLD / LLD / EARS / decision doc), which travels and cascades — not in private, per-tool memory, where intent escapes the arrow. Knowledge about the user or how they like to work stays in memory.

### Navigation

| What you need | Where to look |
|---|---|
| High-level design | `docs/high-level-design.md` |
| Design tree (sub-HLDs, LLDs, their specs) | `docs/intent/` — one folder per node |
| EARS specs | beside each design doc as `{node}-specs.md` in the node's folder under `docs/intent/` |
| Decision docs | `docs/decisions/` (project-level) and `docs/intent/<segment>/decisions/` |

### Terminology

- **HLD**: High-Level Design — single project-level doc at `docs/high-level-design.md`.
- **LLD**: Low-Level Design — detailed component design doc in `docs/intent/`. The design layer is a recursive tree: the root is the HLD, leaf LLDs own EARS, and a component deep enough to outgrow one doc becomes a sub-HLD (HLD-shaped, owns no EARS) with children beneath it. "HLD" and "LLD" are roles by position; depth-2 (one HLD over flat leaf LLDs) is the default.
- **EARS**: Easy Approach to Requirements Syntax — structured one-line requirements beside each design doc as `{node}-specs.md` in the node's folder under `docs/intent/`. IDs are path-concatenated — the root-to-leaf path of the owning segment plus a number — so a prefix grep gathers a subtree. Markers: `[x]` implemented, `[ ]` active gap, `[D]` deferred.
- **Arrow**: the unidirectional chain from vision to code (HLD → LLDs → EARS → Tests → Code). Strictly a DAG of intent.
- **Arrow segment**: the territory owned by one leaf LLD — the LLD itself plus the specs, tests, and code that cite its EARS IDs. The boundary is the leaf prefix. Within-segment cascade is free; across-segment cascade pauses.
- **Cascade**: propagating a change downstream through the arrow so adjacent levels stay coherent.

### Code annotations

Annotate code and tests with `@spec` comments citing EARS IDs:

```
// @spec AUTH-UI-001, AUTH-UI-002
```

Place the annotation at the *entry point of the behavior's implementation graph* — the topmost function or module owning the specified behavior, not every helper. When a behavior spans multiple subsystems (UI + API + database, for example), annotate at the entry point in each subsystem. Tests follow the same rule: annotate the test that directly exercises the spec, not every inner assertion.
