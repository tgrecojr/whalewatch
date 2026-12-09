---
parent: high-level-design
prefix: DEPLOY
---

# Deployment

## Context and Design Philosophy

whalewatch runs on Kubernetes, with PostgreSQL for the job store and S3 for SBOMs and database snapshots. This component is what the repository ships so that an operator can run it: one container image for each of the four programs, a Kustomize base of Kubernetes manifests, and OpenTofu (Terraform syntax) definitions of the AWS parts, which are the buckets, the IAM role of each program, and the S3 gateway endpoint. It makes no decision of its own about how whalewatch behaves. It places the decisions the other designs have already made (the least access each role needs, one scan per pod, a snapshot directory shared read-only on each node, a worker that finishes its attempt before it stops) into artifacts, and it tests that the artifacts keep them.

What the operator supplies is deliberately small: a cluster and namespace, a PostgreSQL database, the two buckets, the secrets (the job store's URL, registry credentials, the signing key), the registry configuration, the public keys, the API gateway's key location, and the node provisioning for the snapshot directory. Nothing in the repository holds a secret, a bucket name, or a cluster address; the manifests refer to each by name, and the base ships examples with placeholders.

The artifacts are plain. The manifests are YAML that `kubectl kustomize` joins and an overlay patches, with no templating. The Dockerfile is one file with a target for each program.

## Images

One image for each program, built from one `Dockerfile` with a target each: `api`, `worker`, `dbsync`, and `dbupdater`. A program carries only what it runs: the API and the node sync carry their static binary and nothing else, and the worker and the updater also carry the tools they run.

Every target is multi-stage. The build stage compiles the binary statically with the module's pinned Go toolchain, with the release version set as `main.version`, and the final stage is a distroless static image that runs as a non-root user with a read-only root filesystem, so there is no shell, package manager, or compiler in a running container. Base images are named by tag and digest, which Renovate updates. The final stage runs as user 10001 for the node sync and the updater, and 10002 for the API and the worker, so that a worker can never write the snapshot directory the sync writes, even if a manifest were to mount it writable.

**Tools.** The worker and updater images take Syft, Grype, and Trivy from `scripts/install-tools.sh`, which holds the one pin of each tool's version and checks each download against its published SHA-256, so the worker and the updater always have the same Grype and Trivy ([database distribution](../database-distribution/database-distribution-design.md), `DIST-UPD-002`). The worker verifies each binary against its own digest at start ([scanning](../scanning/scanning-design.md)). The digest depends on the platform the binary is for, so the build script (`scripts/build-images.sh`) installs the tools for the platform being built, takes the SHA-256 of each binary, and passes them as build arguments; the `Dockerfile` checks that each binary in the image has the digest it was given, so that a mismatch fails the build, and sets `WHALEWATCH_SYFT_SHA256`, `WHALEWATCH_GRYPE_SHA256`, and `WHALEWATCH_TRIVY_SHA256` in the worker image. The tools are at `/usr/local/bin`, where the worker looks by default. They are static binaries, so the final stage has no libc; the build's tests run each tool's `version` inside the image to show that, and a tool that needs more moves the worker and updater to a base image with libc. A build is for one platform, since the digests differ by platform; publishing one image for several is not part of the build.

**Health.** Each long-running program has a `--check` flag that reads its usual settings, runs no work, writes no log line, and exits 0 when the process that runs with them is healthy and 1 otherwise: the API and the worker ask their own listener for `/healthz`, and the node sync tries the lock that its running process holds on its snapshots directory, and is healthy when the lock is held. The `Dockerfile` makes it the image's `HEALTHCHECK` for those three programs, and Kubernetes runs it as the node sync's liveness probe, since that program has no listener. The flag reads only the one setting it needs, the listen address (`WHALEWATCH_LISTEN` or `WHALEWATCH_HEALTH_LISTEN`), and asks `127.0.0.1` at its port when the address is a wildcard, so that an unrelated setting that is wrong cannot make a healthy process look dead. The node sync's check takes the lock for an instant when no sync holds it, and a sync that starts in that instant is refused once and restarted, which is harmless. The updater runs once and exits, so it has neither.

## Kubernetes

The base is in `deploy/k8s/base`, with a `kustomization.yaml` that lists each file. Each workload has its own ServiceAccount, so that an IAM role is given to one program and no other.

| Workload | Kind | Shape |
|---|---|---|
| Scan API | Deployment, with a ClusterIP Service and a PodDisruptionBudget | 2 replicas spread across nodes, and at least 1 kept through a node drain; port 8080; readiness `/readyz` and liveness `/healthz`; the sweeper runs in each replica, as the API design says |
| Scan worker | Deployment | One container, so one scan, in each pod; probes on 8081 (`/readyz` for readiness, `/healthz` for liveness); `terminationGracePeriodSeconds` 720; a scratch volume at `/scratch`; the node's snapshot directory mounted read-only; scheduled only on nodes labeled `whalewatch/scan: "true"`, as the sync is |
| Node database sync | DaemonSet, on the nodes labeled for scanning | Writes the node's snapshot directory, mounted from the host; the `--check` liveness probe; a rolling update that takes one node's pod down before starting its replacement |
| Database updater | CronJob | Every 3 hours; no overlapping runs; its scratch volume at `/tmp`; a deadline that ends a stuck run; one retry of a failed run, and finished jobs removed after a day; its failure is visible in the job's status |

**Grace period.** A worker pod's termination grace period must outlast the attempt it is finishing: the attempt time limit, the delivery window, and the abandonment margin together are 11 minutes 30 seconds at the defaults, and the pod is given 12 minutes ([job lifecycle](../job-lifecycle/job-lifecycle-design.md), `JOB-ATT-008`). A change to those settings changes the period, and a test compares the two.

**The snapshot directory.** The sync writes a directory on each scanning node's local disk, `/var/lib/whalewatch/snapshots`, and the workers on the node mount it read-only. The pods use `hostPath` of type `Directory`, never `DirectoryOrCreate`, because a directory the kubelet creates belongs to root and a program that does not run as root could not write it. The directory is therefore part of provisioning the node, which is the operator's: it exists before the pods start, owned by user 10001, mode 0755, on the node's own disk and not on a network filesystem. A pod on a node where it does not exist fails to start, which is visible and safe. No container in the base runs as root, and none sets up the directory.

**Volumes.** A program's root filesystem is read-only. The worker's scratch and the updater's `/tmp` are `emptyDir` volumes on the node's disk. The API, the sync, and the worker each have a small `emptyDir` at `/tmp`, where the Go runtime or a library needs one.

**Settings and secrets.** Settings that are not secret are in a ConfigMap, `whalewatch-config`, which each workload takes as its environment: it has no store URL, bucket, or credential of its own, since the base ships its keys with placeholders for the operator to overlay. Secrets are Secrets the operator makes, which the base only names and mounts: `whalewatch-database` (the job store's URL, as an environment variable), `whalewatch-registries` (the registry credential files, mounted in the API and worker), `whalewatch-signing-key` (the updater only), and the registry configuration and public keys as ConfigMaps. Every value the operator must set is exactly `REPLACE_ME` in the base, so a workload applied from the base alone refuses to start, naming what is unset, and the base cannot be taken for a finished deployment. The base holds example files with placeholders, not secrets.

**The login to a Trivy mirror** is for an operator whose Trivy repositories are in a registry that needs one (see the [database distribution design](../database-distribution/database-distribution-design.md) § The process and the tools), so it is not in the base: a Kustomize component, `deploy/k8s/components/trivy-mirror-login`, adds it to the updater's CronJob and to nothing else. The component mounts a Secret, `whalewatch-trivy-login`, with the keys `username` and `password`, read-only at `/etc/whalewatch/trivy-login`, and sets `WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE` and `WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE` to those two files. An operator who needs the login lists the component in the overlay, makes the Secret, and sets both Trivy repository settings in the overlay's ConfigMap values; an updater that has the login without both repositories refuses to start and names them. An overlay that does not list the component has no mount and no setting, so the updater runs with no login. A mounted Secret is required, not optional: a pod that names a Secret that does not exist stays unstarted, which an operator sees at once, where an optional one would leave a login that the updater refuses to start without. The Secret's values are not in the component, and an example of its form, with placeholders, sits beside the component and is not part of it. AWS credentials are never a secret: each pod's ServiceAccount carries the annotation for its IAM role (IRSA), and the AWS SDK's default chain finds them.

**Security of a pod.** Every container sets `runAsNonRoot`, a user ID, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, all capabilities dropped, and the runtime's default seccomp profile, and no pod mounts the Kubernetes API token. The Pod Security Standards forbid `hostPath` volumes at both the baseline and restricted levels, and the sync and the workers need one, so the namespace enforces the privileged level and sets `audit` and `warn` to restricted, which shows each way a pod falls short of it. What the privileged level would allow is narrowed by a ValidatingAdmissionPolicy in the base, which rejects any pod in the namespace with a `hostPath` volume other than the snapshots directory, as type `Directory`, and any pod that mounts it writable other than the node sync's. So the one host mount is exactly what the design says, and no other pod in the namespace has the privileged level's freedoms.

**Network.** The base sets a default-deny policy for the namespace's ingress and egress, and allows only what each workload does: the API accepts connections on 8080 from the gateway and from pods the operator labels as callers; every workload resolves names with the cluster's DNS; the API, workers, and sweepers reach PostgreSQL on 5432; and the API, worker, sync, and updater, and the worker for its registries, reach `443` anywhere except link-local addresses, and 5432 is likewise open outward except link-local, for the operator's overlay to narrow to the database's address, so that a scanner process, which runs in the worker's pod, cannot reach the node's instance metadata. A pod network policy cannot name an S3 prefix list or a registry's host name, so what it can say about egress is the port, which the manifests give; the narrower statement (only the configured registries and S3) belongs to the node's security groups and the S3 gateway endpoint, where the operator can put it, and the registry access code itself refuses loopback, private, and link-local addresses ([registry design](../registry/registry-design.md)).

## Sizing

The values are starting points that performance testing replaces.

| Workload | Requests | Limits | Scratch |
|---|---|---|---|
| API | 250m CPU, 256 MiB | 512 MiB | none |
| Worker | 1 CPU, 2 GiB | 4 GiB | `emptyDir` on the node's disk, which has the free space the worker's readiness check asks for (the largest image and 2 GiB) |
| Node sync | 100m CPU, 256 MiB | 512 MiB | the snapshots directory on the node's disk |
| Updater | 250m CPU, 512 MiB | 1 GiB | 24 GiB: the three databases (about 7 GiB unpacked), their archives, and the files being packed are held at once |

A scan's memory runs from under 200 MiB to several GiB with the image's contents, so the worker's limit is the top of what a pod may take and a pod that is killed for it is an attempt that ends and is retried. The updater's memory is not below 128 MiB, which a multipart upload needs ([object storage](../object-storage/object-storage-design.md)). A scanning node's disk is sized for the current snapshot, one full copy being downloaded, the snapshots that scans still hold, and the scratch of every worker on it ([database distribution](../database-distribution/database-distribution-design.md) § Performance), which is also the operator's to provision.

## AWS

`deploy/aws` holds OpenTofu definitions in Terraform syntax, which an operator may use as they are or take as the statement of what to create. They declare no provider credentials and no state backend. They define:

- **IAM roles**, one for each program's ServiceAccount, trusted through the cluster's OIDC provider, each with exactly the access the [object storage design](../object-storage/object-storage-design.md) gives it: the API `s3:GetObject` on the SBOM store's keys; the worker `s3:PutObject` there; the updater `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` on the snapshot store's keys and `s3:ListBucket` on its bucket; the node sync `s3:GetObject` on the snapshot store's keys and `s3:ListBucket` on its bucket. The snapshot store has a bucket of its own, and `s3:ListBucket` has no condition on the prefix: S3 answers a missing key with 404 only to a caller that may list the bucket, and a condition on the prefix may not be taken as that right, in which case the first read of the pointer would be refused as forbidden and nothing could be published. The bucket holds nothing but snapshots, so listing it exposes nothing else. S3-compatible servers used in tests do not enforce policies, so a deployment confirms this with its first run of the updater and its first sync. No role has a right on the other store, and the worker has none on snapshots. The policies are JSON files in `deploy/aws/policies`, with the bucket and prefix as placeholders, which the definitions fill in and the tests read as they are.
- **Buckets** for the two stores, with public access blocked, default encryption, and no versioning on the snapshot store. The SBOM bucket has a lifecycle rule that expires every object one day after the job retention period has passed since it was written, so a result's SBOM link never outlives the rule by less than a day ([job lifecycle](../job-lifecycle/job-lifecycle-design.md), `JOB-KEEP-005`); the rule's age is the retention in days plus one, and one variable gives the retention.
- **Unfinished uploads**: both buckets abort an upload left unfinished for a day, which a killed updater or worker leaves holding storage, and the snapshot bucket expires nothing, since the updater removes snapshots itself.
- **A gateway endpoint** for S3 in the cluster's VPC, so that nodes download snapshots through it and not through a NAT gateway.

## Testing

The manifests, the policies, and the Dockerfile are tested for the properties above, so that a change that loses one is found:

- A Go test reads every manifest in the base and checks the invariants (the ValidatingAdmissionPolicy and the namespace's labels among them, and that every value left to the operator is `REPLACE_ME`): each container non-root with a read-only root filesystem, no privilege escalation, no capabilities, and no image on `latest`; each workload has its own ServiceAccount; each probe names a path and port the program answers on; the worker's grace period is at least the attempt limit, delivery window, and abandonment margin together; the hostPath type is `Directory`; the worker mounts the snapshots read-only; the node sync alone mounts it writable; the updater's scratch is at least 24 GiB; no manifest holds a secret value.
- A Go test reads each policy and checks the actions and resources of each role against the object storage design, and that no role can reach the other store.
- A Go test reads the component and checks that it is a component, that it changes the updater's CronJob alone, that the Secret it mounts is read-only and required, that each setting it adds is a file under the mount path, and that it holds no secret value.
- CI validates the manifests, and the example overlay that lists the component, with `kubeconform` after `kubectl kustomize` joins them, and the definitions with `tofu validate`.
- CI builds each image, runs it with no settings, and checks that it exits 1 after logging `service.refused` that names settings, and that `--check` with nothing running exits 1, and runs each tool's `version` inside the worker and updater images.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Images | One for each program | One image holding all four programs and the tools, chosen by command | The API and the sync have no use for three scanners (about 300 MB and their attack surface), and a program that does not run a tool has nothing to verify. A single image is simpler to build but makes every role carry everything. |
| Tool digests | Build arguments from the build script, checked in the build | The digest from the pinned tarball; a digest read from a file at start | A binary's digest depends on the platform; checking it in the build makes a mismatch a failed build and not a worker that will not start. A file read at start would be a new way for a setting to go wrong. |
| The Trivy mirror login | A Kustomize component the overlay lists, mounting a required Secret | The base mounting an optional Secret and always setting the two files; a patch described in the README | An optional mount with the settings always set would make an updater with no login refuse to start, and one without the settings would ignore a login that was mounted. A patch in prose is not tested, and the component is rendered by CI and checked by a test. |
| Manifests | A Kustomize base of plain YAML | A Helm chart | An operator's overlay patches what differs. A chart's templating would have to be rendered before it could be tested, and the manifests carry few values. |
| The snapshot directory | A node provisioning step, mounted with `hostPath` type `Directory` | An init container running as root to create and `chown` it; `DirectoryOrCreate`; a local PersistentVolume | No container runs as root. `DirectoryOrCreate` makes the directory as root, so the sync could not write it. A PersistentVolume adds a provisioner to something a node already has. |
| Container health | A `--check` flag, the image's `HEALTHCHECK` and the node sync's liveness probe | No `HEALTHCHECK`, since Kubernetes ignores it | The sync has no listener, so its liveness needs a check, and the flag gives the images a health check without a shell or `curl`. |
| AWS access | IRSA, one role for each ServiceAccount | Node instance roles; EKS Pod Identity | A node role gives every pod on the node every right, which defeats the least access each program needs. Pod Identity needs a link-local agent, which the worker's egress rule blocks to keep the node's metadata from scanner processes. |
| Infrastructure | OpenTofu definitions in Terraform syntax, with policies as JSON | Prose only; CloudFormation | The access of each role is the thing most worth getting exactly right, and a definition is checked and applied, where prose drifts. The JSON policies are read by tests without a parser for HCL. |

## Open Questions & Future Decisions

### Deferred
1. Scaling the workers on queue depth. The platform has no metric for it yet, so the base sets a replica count the operator changes.
2. Restricting a worker's egress to the configured registries by name, which needs a network layer that understands host names, beyond what a NetworkPolicy says.
3. Image signing and provenance for the images the build produces, and publishing one image for several platforms.
4. A way to provision the snapshots directory on a node image, with a recent snapshot in it (the database distribution design measures what a first sync costs).

## References

- [High-level design](../../high-level-design.md)
- [Object storage design](../object-storage/object-storage-design.md)
- [Database distribution design](../database-distribution/database-distribution-design.md)
- [Job lifecycle design](../job-lifecycle/job-lifecycle-design.md)
- [API design](../api/api-design.md)
- [Scanning design](../scanning/scanning-design.md)
