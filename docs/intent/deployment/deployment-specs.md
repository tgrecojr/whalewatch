# Deployment Specs

Design: [deployment-design.md](deployment-design.md). The "base" is the Kustomize base in `deploy/k8s/base`. A "program" is the scan API (`api`), the scan worker (`worker`), the node database sync (`dbsync`), the database updater (`dbupdater`), or the schema migration (`migrate`). A "component" is a Kustomize component under `deploy/k8s/components`, which an overlay lists. A "scanning node" is a node labeled for scanning, where the sync runs and workers are scheduled. The "snapshots directory" is `/var/lib/whalewatch/snapshots` on a scanning node. An "SBOM store" and a "snapshot store" are as the [object storage specs](../object-storage/object-storage-specs.md) define them.

## Images

- [x] **DEPLOY-IMG-001**: The `Dockerfile` shall have one target for each program, and the image of each shall hold that program's binary and nothing else, except that the worker's and the updater's images shall also hold the tools they run.
- [x] **DEPLOY-IMG-002**: Each image shall be built in stages, from a base image named by tag and digest, and shall run as a non-root user, 10001 for the node sync and the updater and 10002 for the API, the worker, and the migration program, with no shell and no package manager.
- [x] **DEPLOY-IMG-003**: The worker's and the updater's images shall hold the Syft, Grype, and Trivy of the versions `scripts/install-tools.sh` pins, installed by that script, at `/usr/local/bin`.
- [x] **DEPLOY-IMG-004**: When an image of the worker is built, the build shall fail unless the SHA-256 of each tool in it is the one given as a build argument, and the image shall set `WHALEWATCH_SYFT_SHA256`, `WHALEWATCH_GRYPE_SHA256`, and `WHALEWATCH_TRIVY_SHA256` to those digests; the updater's image shall be built and set in the same way for Grype and Trivy.
- [x] **DEPLOY-IMG-005**: The image of the API, of the worker, and of the node sync shall have a `HEALTHCHECK` that runs the program with `--check`.
- [x] **DEPLOY-IMG-006**: Each image shall set the program's version, from the build.

## Workloads

- [x] **DEPLOY-K8S-001**: The base shall define the scan API as a Deployment of at least 2 replicas, spread across nodes, with a ClusterIP Service on port 8080, readiness on `/readyz` and liveness on `/healthz`, and a PodDisruptionBudget that keeps at least 1 replica through a node drain.
- [x] **DEPLOY-K8S-013**: The base shall give an API pod a termination grace period that is at least the drain delay and the shutdown limit together at their defaults.
- [x] **DEPLOY-K8S-014**: The base shall give the workers a PodDisruptionBudget that lets a node drain take at most 1 worker pod at a time.
- [x] **DEPLOY-K8S-002**: The base shall define the scan worker as a Deployment whose pods each hold one container, with readiness on `/readyz` and liveness on `/healthz` of port 8081, scheduled only on nodes labeled `whalewatch/scan: "true"`.
- [x] **DEPLOY-K8S-003**: The base shall give a worker pod a termination grace period of 720 seconds, which shall be at least the attempt time limit, delivery window, and abandonment margin together at their defaults.
- [x] **DEPLOY-K8S-004**: The base shall define the node sync as a DaemonSet on nodes labeled `whalewatch/scan: "true"`, with a liveness probe that runs the program with `--check` in the container, where it reads the sync interval the node sync was started with, and a rolling update that takes one node's pod down before its replacement starts.
- [x] **DEPLOY-K8S-005**: The base shall define the database updater as a CronJob that runs every hour, allows no overlapping run, never restarts a failed pod in place, retries a failed run once, ends a run that is still going after 90 minutes, keeps the last 3 runs of each outcome, and removes a finished job after a day, and shall mount the public keys list in it and set `WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE` to that file.
- [x] **DEPLOY-K8S-006**: Each workload of the base shall have a ServiceAccount of its own, which carries the annotation for the IAM role of its program, except the migration Job's, whose program uses no AWS service and whose ServiceAccount carries none.
- [x] **DEPLOY-K8S-007**: The base shall mount the snapshots directory from the host with `hostPath` of type `Directory`, writable only in the node sync, and read-only in the worker, and shall have no container that creates or changes it.
- [x] **DEPLOY-K8S-008**: The base shall give the worker a scratch volume at `/scratch`, set as `WHALEWATCH_SCRATCH_DIR`, the updater a scratch volume of at least 24 GiB at its temporary directory, and the API, the node sync, the worker, and the migration Job each an `emptyDir` at `/tmp`.
- [x] **DEPLOY-K8S-009**: The base shall take each workload's settings that are not secret from a ConfigMap named `whalewatch-config` (the migration Job has none), the job store's URL from a Secret named `whalewatch-database` for the API and the worker and from one named `whalewatch-database-migrate` for the migration Job, the registry credentials from a Secret named `whalewatch-registries`, and the updater's signing key from a Secret named `whalewatch-signing-key`, and shall hold no secret value, bucket name, or cluster address of its own: each value the operator must set shall be exactly `REPLACE_ME`.
- [x] **DEPLOY-K8S-010**: The base shall give each workload the requests and limits the design's sizing table gives, with the updater's memory limit not below 128 MiB.
- [x] **DEPLOY-K8S-015**: Each container of the base shall request as much ephemeral storage as the size limits of its pod's `emptyDir` volumes together.
- [x] **DEPLOY-K8S-016**: The base shall define the schema migration as a Job that runs the `migrate` image once, with its own ServiceAccount, never restarts a failed pod in place, retries at most 3 times, ends a run still going after 10 minutes, and is removed an hour after it finishes; and no other workload of the base shall be given the migration's Secret.
- [x] **DEPLOY-K8S-017**: The base shall set `WHALEWATCH_DATABASE_POOL` on the API to 16 and on the worker to 4.
- [x] **DEPLOY-K8S-018**: The base shall take the registry configuration from a ConfigMap named `whalewatch-registry-config` and the public keys list from one named `whalewatch-public-keys`, and every example registry configuration the repository ships shall be accepted by the programs' registry configuration reader once its placeholders are replaced with a host name.
- [x] **DEPLOY-K8S-019**: The component `worker-autoscaling` shall add a KEDA `ScaledObject` for the worker Deployment, with a `postgresql` trigger whose query reads `unended` from `queue_depth` and whose target is 1 for each replica, at least 1 and at most 10 replicas, and a `TriggerAuthentication` that takes the `connection` from the key `url` of a Secret named `whalewatch-database-autoscaler`; it shall remove the worker Deployment's replica count, and shall change no other object of the base.
- [x] **DEPLOY-K8S-021**: The operator's README shall give the SQL statements that make the three database roles (the migration's, the API's and workers', and the autoscaler's), and the tests shall run those statements against PostgreSQL and check that the migration's role can migrate, that the API's and workers' role can use the job store and cannot change the schema, and that the autoscaler's role can read `unended` from `queue_depth` and can read or write nothing else.
- [x] **DEPLOY-K8S-020**: The component `worker-autoscaling` shall hold no secret value, and shall be accompanied by an example of the Secret it reads, with each value `REPLACE_ME`.
- [x] **DEPLOY-K8S-011**: The Kustomize component `deploy/k8s/components/trivy-mirror-login` shall change the database updater's CronJob and no other object, by mounting the Secret `whalewatch-trivy-login`, which is required, read-only at `/etc/whalewatch/trivy-login`, and by setting `WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE` to `/etc/whalewatch/trivy-login/username` and `WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE` to `/etc/whalewatch/trivy-login/password`; and the base shall mount no such Secret and set neither variable.
- [x] **DEPLOY-K8S-012**: The component shall hold no secret value, and shall be accompanied by an example of the Secret it mounts, with each value `REPLACE_ME`.

## Pod security

- [x] **DEPLOY-SEC-001**: Each container of the base shall set `runAsNonRoot`, a user ID, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, the dropping of all capabilities, and the runtime's default seccomp profile, and no image shall be named by the tag `latest` or by no tag or digest.
- [x] **DEPLOY-SEC-002**: No pod of the base shall mount the Kubernetes API token.
- [x] **DEPLOY-SEC-003**: The base shall label its namespace to enforce the privileged Pod Security Standard, which a `hostPath` volume needs, and to audit and warn at the restricted level.
- [x] **DEPLOY-SEC-004**: The base shall define a ValidatingAdmissionPolicy, bound to its namespace, that rejects a pod with a `hostPath` volume other than `/var/lib/whalewatch/snapshots` of type `Directory`, and a pod that mounts that volume writable and is not the node sync's.
- [x] **DEPLOY-SEC-005**: The ValidatingAdmissionPolicy shall reject a pod that has a privileged container, that uses the host's network, PID namespace, or IPC namespace, or that adds a capability to a container, where a container is any of the pod's containers, init containers, and ephemeral containers.
- [x] **DEPLOY-SEC-006**: The ValidatingAdmissionPolicy shall apply to the creation and update of pods and of a pod's ephemeral containers, and shall fail closed.
- [x] **DEPLOY-SEC-007**: The base shall give the ValidatingAdmissionPolicy, its binding, and the Namespace no namespace of their own when it is rendered.
- [x] **DEPLOY-SEC-008**: No pod of the base shall set anything the worker's confinement of its tools cannot run under: each worker container shall set `allowPrivilegeEscalation: false` and the runtime's default seccomp profile, and no other seccomp profile.
- [x] **DEPLOY-NET-001**: The base shall deny all ingress and egress in the namespace by default, and allow only: the API's ingress on 8080 from the gateway and from pods the operator labels as callers; DNS to the cluster; PostgreSQL on 5432 from the API, the workers, and the migration Job, and `443` from the programs that use S3 or a registry, each to any address except link-local, for the operator's overlay to narrow.
- [x] **DEPLOY-NET-002**: The component `nodelocal-dns` shall add one NetworkPolicy that allows every pod of the namespace port 53, over UDP and TCP, to the address `169.254.20.10` and no other, and shall change no object of the base.
- [x] **DEPLOY-NET-003**: The component `external-gateway` shall add one NetworkPolicy that allows ingress to the API's pods on port 8080 from an address range that is `REPLACE_ME` in the component, and shall change no object of the base.

## AWS

- [x] **DEPLOY-AWS-001**: The definitions shall give each program's role exactly these rights: the API `s3:GetObject` on the SBOM store's keys; the worker `s3:PutObject` on the SBOM store's keys; the updater `s3:GetObject`, `s3:PutObject`, and `s3:DeleteObject` on the snapshot store's keys and `s3:ListBucket` on its bucket; and the node sync `s3:GetObject` on the snapshot store's keys and `s3:ListBucket` on its bucket, where `s3:ListBucket` has no condition on the prefix and the snapshot store has a bucket of its own.
- [x] **DEPLOY-AWS-002**: No role of the definitions shall have a right on the store that is not its program's, and none shall have a right on any other resource, except as DEPLOY-AWS-008 gives.
- [x] **DEPLOY-AWS-008**: Where the variable that lists ECR repository ARNs is not empty, the definitions shall also give the API's and the worker's roles, and no other, `ecr:GetAuthorizationToken` on all resources and `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` on the listed repositories alone; where it is empty, which is its default, they shall give no role any ECR right.
- [x] **DEPLOY-AWS-009**: The definitions shall give each bucket a policy that denies every request not made over TLS.
- [x] **DEPLOY-AWS-010**: Every name the definitions give a role, a policy, or another named resource shall begin with a variable's prefix, which is `whalewatch` by default.
- [x] **DEPLOY-AWS-003**: Each role of the definitions shall be assumable only by the ServiceAccount of its program, through the cluster's OIDC provider.
- [x] **DEPLOY-AWS-004**: The definitions shall give each bucket blocked public access and default encryption, and the snapshot store no versioning.
- [x] **DEPLOY-AWS-005**: The definitions shall expire every object of the SBOM store a number of days after it was written that is the job retention in days and 1 more, with the retention a variable of 7 days by default.
- [x] **DEPLOY-AWS-007**: The definitions shall give the snapshot store a rule that aborts an upload left unfinished for a day and expires nothing, and the SBOM store the same rule beside its expiry.
- [x] **DEPLOY-AWS-006**: The definitions shall give the cluster's VPC a gateway endpoint for S3.

## Testing

- [x] **DEPLOY-TEST-001**: The tests shall read every manifest of the base and check DEPLOY-K8S-001 to DEPLOY-K8S-010, DEPLOY-K8S-013 to DEPLOY-K8S-018, DEPLOY-SEC-001 to DEPLOY-SEC-008, DEPLOY-NET-001, and that each probe names a path and port the program answers on.
- [x] **DEPLOY-TEST-002**: The tests shall read each policy and check DEPLOY-AWS-001 to DEPLOY-AWS-003, and DEPLOY-AWS-005 and DEPLOY-AWS-008 to DEPLOY-AWS-010 against the definitions.
- [x] **DEPLOY-TEST-003**: CI shall validate the base with `kubeconform` after `kubectl kustomize` joins it, and the definitions with `tofu validate`.
- [x] **DEPLOY-TEST-004**: CI shall build each image, and run it with no settings, and check that it exits 1 after logging `service.refused` naming settings, and that `--check` of the API, worker, and node sync, with nothing running, exits 1 (the migration program among the images built and run with no settings), and run each tool's `version` inside the worker's and the updater's images and require that it exits 0.
- [x] **DEPLOY-TEST-005**: The tests shall read the component and check DEPLOY-K8S-011 and DEPLOY-K8S-012, and CI shall validate an example overlay that lists the component, with `kubeconform` after `kubectl kustomize` joins it, and check that the updater's CronJob in the result mounts the Secret and sets both variables, and that the base alone does neither.
- [x] **DEPLOY-TEST-006**: The tests shall render each component over the base and check DEPLOY-K8S-019, DEPLOY-K8S-020, DEPLOY-NET-002, and DEPLOY-NET-003, and CI shall render an example overlay for each component and validate it with `kubeconform`, skipping only KEDA's kinds.
- [x] **DEPLOY-TEST-007**: The tests shall evaluate each expression of the ValidatingAdmissionPolicy against a pod that breaks its rule, in a container, an init container, and an ephemeral container where the rule is about containers, and against every pod of the base, which shall pass.

## Continuous integration and release

- [x] **DEPLOY-CI-001**: CI shall run `govulncheck` over the module and fail for a vulnerability in code the programs reach.
- [x] **DEPLOY-CI-002**: CI shall scan each image it builds with the Trivy that `scripts/install-tools.sh` pins, and fail for a vulnerability of high or critical severity that has a fix.
- [x] **DEPLOY-CI-003**: CI shall run the confinement tests on Linux with `WHALEWATCH_REQUIRE_CONFINEMENT` set, and while it is set a confinement test shall fail, and not skip, on a kernel that cannot confine a tool.
- [x] **DEPLOY-CI-004**: Every workflow shall name each action it uses by a full commit hash, shall grant at the top level no permission but reading the repository's contents, and shall grant a job a further permission only where the job uses it.
- [x] **DEPLOY-CI-005**: When a tag that begins with `v` is pushed, the release workflow shall build each program's image at that version and push it to `ghcr.io` under the repository's owner, with the permission to write packages; no workflow shall push an image for any other event.
- [x] **DEPLOY-CI-006**: Renovate shall be configured to update the image pins in `scripts/with-postgres.sh` and `scripts/with-s3.sh`.
