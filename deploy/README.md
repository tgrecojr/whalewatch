# Deploying whalewatch

The design is in `docs/intent/deployment/deployment-design.md`. This directory holds:

- `k8s/base`: the Kustomize base. It is not deployable as it is: each value you must set is `REPLACE_ME`, and a program started with one refuses to start, naming it. Make an overlay that sets the image tags (`whalewatch/api`, `whalewatch/worker`, `whalewatch/dbsync`, `whalewatch/dbupdater`, `whalewatch/migrate`), the values in `whalewatch-config`, and each ServiceAccount's `eks.amazonaws.com/role-arn`, and narrows the network policies' addresses.
- `k8s/examples`: the Secrets and ConfigMaps you make yourself, and an example overlay for each component. They hold placeholders; keep the real values out of the repository.
- `k8s/components`: what an overlay lists when the cluster needs it: `worker-autoscaling` (scale the workers on the queue with KEDA), `nodelocal-dns` (a cluster with NodeLocal DNSCache), `external-gateway` (an API gateway that is not a pod of the cluster), and `trivy-mirror-login` (a Trivy mirror that needs a login).
- `aws`: OpenTofu (or Terraform) definitions of the two buckets, the four IAM roles, and the S3 gateway endpoint. They declare no credentials and no state backend. `tofu apply` or `terraform apply` with `oidc_provider_arn`, `oidc_provider_host`, the two bucket names, `vpc_id`, and `route_table_ids`; the `role_arns` output is what the ServiceAccounts' annotations take. `name_prefix` (default `whalewatch`) begins every role's and policy's name, so that two deployments can share an account.

Build the images with `scripts/build-images.sh`, check them with `scripts/smoke-images.sh`, and scan them with `scripts/scan-images.sh`. A version tag (`v1.2.3`) pushed to the repository publishes them to `ghcr.io/OWNER/whalewatch/PROGRAM:TAG`, signed and with their build provenance attested.

To check that a published image is this repository's build of that tag, before running it:

```sh
cosign verify ghcr.io/OWNER/whalewatch/PROGRAM:TAG \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/OWNER/whalewatch/.github/workflows/release.yml@refs/tags/TAG

gh attestation verify oci://ghcr.io/OWNER/whalewatch/PROGRAM:TAG \
  --repo OWNER/whalewatch --signer-workflow OWNER/whalewatch/.github/workflows/release.yml
```

## The order of a first deployment

1. **AWS**: apply `deploy/aws`. Set `retention_days` to `WHALEWATCH_RETENTION` in whole days, rounded up (both are 7 days by default): a rule shorter than the retention deletes an SBOM whose result still links to it. For a registry configuration with an `ecr` entry, list the repositories in `ecr_repository_arns`; the API's and the worker's roles are then given the right to read those and no others.
2. **The database**: make the database and its three roles ([Database roles](#database-roles)).
3. **The nodes**: label them, check their kernel, and provision the snapshots directory ([Before the first pod starts](#before-the-first-pod-starts)).
4. **Keys**: make the updater's signing key and the list of public keys (the database distribution design, § Keys), as the Secret `whalewatch-signing-key` and the ConfigMap `whalewatch-public-keys`.
5. **Secrets and ConfigMaps**: make those in `k8s/examples/secrets.example.yaml` with your values.
6. **Apply your overlay.** Everything may be applied at once. The migration Job brings the schema up to date; an API replica or a worker that starts before it has finished logs `dependency.failed` with `SCHEMA_BEHIND`, exits, and is started again, so they become ready on their own once it has run.
7. **Publish the first snapshot**: `kubectl -n whalewatch create job --from=cronjob/whalewatch-dbupdater first-run`. Until it has published, every node sync logs `db.sync.failed` with `SNAPSHOT_NOT_PUBLISHED` (once, then hourly) and no worker is ready; that is the expected state of a first boot, not a fault. The same code with a snapshot store that has been published to means the node's `WHALEWATCH_SNAPSHOT_STORE` names another prefix than the updater's.
8. **Grant the autoscaler its view**, if you use the component, now that the migration has made it ([Database roles](#database-roles)).

A later release is applied the same way. A Job's pod cannot be changed once the Job exists, so the migration Job is removed an hour after it finishes; when you apply a release sooner than that, delete it first: `kubectl -n whalewatch delete job whalewatch-migrate --ignore-not-found`. Running it against a schema that is current changes nothing.

**A changed setting needs a restart.** A pod reads `whalewatch-config` and the database Secrets when it starts. After changing one, restart what reads it: `kubectl -n whalewatch rollout restart deployment/whalewatch-api deployment/whalewatch-worker daemonset/whalewatch-dbsync`. The updater and the migration read theirs at each run. The mounted files (the registry configuration, the registry credentials, the public keys) are read again without a restart.

## Database roles

The programs do not share a login. The migration owns the schema; the API and the workers read and write rows and can change nothing else, so a worker, which handles untrusted images, has no right to alter the schema; the autoscaler reads one view.

Run this once, as an administrator, connected to the whalewatch database, with a password of your own in place of each `REPLACE_ME`:

```sql
CREATE ROLE whalewatch_migrate LOGIN PASSWORD 'REPLACE_ME';
CREATE ROLE whalewatch_app LOGIN PASSWORD 'REPLACE_ME';
CREATE ROLE whalewatch_autoscaler LOGIN PASSWORD 'REPLACE_ME';
GRANT CREATE, USAGE ON SCHEMA public TO whalewatch_migrate;
GRANT USAGE ON SCHEMA public TO whalewatch_app, whalewatch_autoscaler;
ALTER DEFAULT PRIVILEGES FOR ROLE whalewatch_migrate IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO whalewatch_app;
```

And this once the migration has run for the first time, for the autoscaling component:

```sql
GRANT SELECT ON queue_depth TO whalewatch_autoscaler;
```

The three URLs go in the Secrets `whalewatch-database-migrate` (the migration Job), `whalewatch-database` (the API and the workers), and `whalewatch-database-autoscaler` (the component). A test runs these statements and checks what each role can and cannot do.

**Connections.** Each API replica keeps at most 16 connections and each worker at most 4 (`WHALEWATCH_DATABASE_POOL`, set on each workload in the base). The server's `max_connections` must cover 16 for each replica, 4 for each worker at the most you will scale to, and a few for the migration, the autoscaler, and yourself; 2 replicas and 10 workers need about 80. In front of a pooler, use session mode: the job store sets its transactions' isolation when it connects and checks it, which a transaction-mode pooler does not carry.

**The network.** The base opens 5432 to anywhere but link-local addresses; narrow `allow-postgres-egress` to the database's address in your overlay.

## Before the first pod starts

**Label the nodes that scan** with `whalewatch/scan=true`. The node sync runs on them, and workers are scheduled only on them.

**Check the scanning nodes' kernel.** A worker confines each tool with Landlock and needs ABI 4 of it, which is Linux 6.7 or later unless your distribution has brought it to an older kernel. Check a node with `uname -r` and `cat /sys/kernel/security/lsm` (the list must hold `landlock`). A worker on a node without it is never ready and logs `worker.not_ready` with `CONFINEMENT_UNAVAILABLE`; nothing in the pod's settings can stand in for the kernel. The pod needs nothing added: the default seccomp profiles of containerd and Docker allow Landlock's system calls.

**Provision the snapshots directory on each of those nodes**, in the node image or its launch template. No container creates or changes it, and a pod on a node without it does not start:

```sh
install -d -o 10001 -g 10001 -m 0755 /var/lib/whalewatch/snapshots
```

It is on the node's own disk, not a network filesystem. Size the disk for the current snapshot, one full copy being downloaded, the snapshots that scans still hold, and the scratch of every worker on the node (about 7 GiB for each full copy; see the database distribution design).

**Label the namespaces of the callers** that may reach the API with `whalewatch/caller=true`.
For a gateway that is not a pod of the cluster, list the `external-gateway` component and patch its address range (`k8s/examples/external-gateway`).

**Confirm the snapshot store with the first run.** The roles list the snapshot bucket without a condition on the prefix, so that S3 answers a missing key with 404, which the updater and the node sync rely on. Run the updater once (`kubectl create job --from=cronjob/whalewatch-dbupdater first-run`) and check that it publishes, and that a node's sync activates the snapshot.


## Namespace, DNS, and the admission policy

**Another namespace.** The base deploys to `whalewatch`, and each object names it. To use another name, set `namespace:` in your overlay for the namespaced objects, and patch three things that it does not reach: the Namespace's own name, the `namespaceSelector` of the binding `whalewatch-pods` (which selects the namespace by `kubernetes.io/metadata.name`), and the `namespace` variable of `deploy/aws`, which the roles' trust names. Remove the `namespace` Kustomize puts on the ValidatingAdmissionPolicy and its binding, which are cluster-scoped. A binding left selecting `whalewatch` constrains nothing in your namespace.

**What the admission policy holds.** The namespace must enforce the privileged Pod Security level, because the node sync and the workers mount one directory of the host. The policy `whalewatch-pods` takes back what that level would otherwise allow any pod in the namespace: a `hostPath` other than the snapshots directory, a writable mount of it outside the node sync, a privileged container, the host's network, PID, or IPC namespace, and an added capability, in containers, init containers, and ephemeral containers (so `kubectl debug` with a privileged profile is refused). It does not restate the rest of the restricted level; the namespace's `audit` and `warn` labels show a pod that falls short of it.

**NodeLocal DNSCache.** The base allows DNS to pods in `kube-system` and denies link-local addresses, where a node's instance metadata is. A cluster with NodeLocal DNSCache resolves at a link-local address on the node, so list the `nodelocal-dns` component, which allows port 53 to `169.254.20.10` alone; patch the address if your cache listens elsewhere.

## Autoscaling the workers

List the `worker-autoscaling` component on a cluster that runs [KEDA](https://keda.sh). It scales the worker Deployment between 1 and 10 replicas to one worker for each job that is queued or running, read from the job store's `queue_depth` view, and removes the Deployment's own replica count. Make the Secret `whalewatch-database-autoscaler` (`k8s/components/worker-autoscaling/secret.example.yaml`) for the role above. KEDA's operator connects to the database from its own namespace, so the database must accept it from there. Raise `maxReplicaCount` in your overlay together with the database's connections and the scanning nodes' capacity. A worker that is removed while it scans finishes its attempt within its grace period.

## Settings worth a decision

- **The queue.** A submission is refused with `QUEUE_FULL` once `WHALEWATCH_QUEUE_LIMIT` jobs (10,000) are queued, and with `CALLER_LIMIT_REACHED` once one caller has `WHALEWATCH_CALLER_SHARE` (1,000) unended. A job that would wait longer than the age limit is ended unscanned, so the limit worth having is about what your workers clear in that time. `queue.depth` is logged every `WHALEWATCH_QUEUE_LOG_INTERVAL` (1 minute).
- **SBOM links.** `WHALEWATCH_SBOM_LINK_LIFETIME` (15 minutes) may not exceed 12 hours, and must be at most half the session length of the API's role, which is one hour unless you have raised it: a link stops working when the credential that signed it expires. For links longer than 30 minutes, raise the role's maximum session first.
- **The gateway's idle timeout** must be shorter than the API's, `WHALEWATCH_IDLE_TIMEOUT` (5 minutes). Otherwise the gateway can send a submission on a connection the API is closing, and a submission is not a request a gateway sends again.
- **The hop from the gateway to the API** is plain HTTP, and tokens cross it. Protect it with your mesh's mutual TLS, or keep it on a network that only the gateway can reach; the base's ingress policy admits only the namespaces you label and the range you give the `external-gateway` component.
- **A private certificate authority**, for a registry or an S3-compatible store whose certificate a public authority did not sign: mount the authority's certificate as a PEM file in a directory of its own in the API, the worker, and whichever of the node sync and the updater reach that store, and set `SSL_CERT_DIR` to that directory. The programs then trust it as well as the authorities in the image. `SSL_CERT_FILE` replaces the image's authorities with one file instead. There is no setting that skips verification.
- **Retention.** `WHALEWATCH_RETENTION` and the SBOM bucket's `retention_days` are one decision; change them together.

## Signing keys

The database distribution design (§ Replacing and Revoking a Key) is the authority; this is its order.

**Replacing a key**, with no scan stopped:

1. Add the new public key to `whalewatch-public-keys`. The node syncs and the updater both mount it, and nodes read it at every tick.
2. Give the updater the new private key (`whalewatch-signing-key`) and set `WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID` to its ID. The next run publishes the same databases again under the new key, and each node activates that snapshot without a download.
3. When every node has logged `db.snapshot.activated` for that snapshot, remove the old public key.

**Revoking a key** you no longer trust is the same without the wait: run step 2 at once (`kubectl -n whalewatch create job --from=cronjob/whalewatch-dbupdater rekey`), and remove the old public key as soon as it has published. Every node stops using what the old key signed at its next tick, and its workers are not ready until the new snapshot is active.

**A key removed by mistake** is put back; the node's snapshot was deactivated, not deleted, and the next tick activates it again.

**When the updater refuses the pointer.** The updater verifies the snapshot it builds on, and will not run while the store's pointer is signed by a key that is not its own and not in the public keys list: it logs `db.snapshot.rejected` and publishes nothing, and no node changes. This is what step 2 before step 1 looks like. Put the key that signed the current pointer back in `whalewatch-public-keys` and let the next run go on. If that key is truly gone, the design has no routine path: the pointer cannot be built on, and a store started over begins its sequence again, which every node that has seen a higher one refuses by design. That is a rebuild of the store and of each scanning node's snapshots directory, to be planned and not improvised; keep the retired public key until its successor has published so that it never comes to this.

## Alerts

The programs write one JSON object per line to standard output, and the events are a fixed catalog (the observability design). With Loki, these LogQL expressions are a starting set; each selects on the namespace your collector labels the streams with.

```logql
# No current vulnerability data on a node: scans there stop.
count_over_time({namespace="whalewatch"} | json | event="db.stale" [1h]) > 0

# A snapshot was refused: a bad signature, a replayed pointer, or a failed verification.
count_over_time({namespace="whalewatch"} | json | event="db.snapshot.rejected" [15m]) > 0

# A dependency is failing: PostgreSQL, S3, the gateway's keys, or a registry.
sum by (dependency, error_code) (count_over_time({namespace="whalewatch"} | json | event="dependency.failed" [10m])) > 5

# Workers that cannot scan, by reason (CONFINEMENT_UNAVAILABLE is a node's kernel).
sum by (reason_code) (count_over_time({namespace="whalewatch"} | json | event="worker.not_ready" [10m])) > 0

# A process that will not start because of its settings.
count_over_time({namespace="whalewatch"} | json | event="service.refused" [10m]) > 0

# The queue is not being cleared: the oldest queued job has waited over 10 minutes.
max_over_time({namespace="whalewatch"} | json | event="queue.depth" | unwrap duration_oldest_queued_ms [5m]) > 600000

# The queue is near its limit (10,000 by default).
max_over_time({namespace="whalewatch"} | json | event="queue.depth" | unwrap queued [5m]) > 8000

# No queue.depth at all: no API replica's sweeper is running.
absent_over_time({namespace="whalewatch"} | json | event="queue.depth" [5m])

# Scans are failing.
sum(count_over_time({namespace="whalewatch"} | json | event="scan.failed" [15m])) > 5
```

## A Trivy mirror that needs a login

By default the updater fetches Trivy's databases from `mirror.gcr.io` and `ghcr.io`. Where those are not reachable, or a mirror in your registry is required, point the updater at it and, if the mirror needs a login, add the component:

1. Set `WHALEWATCH_TRIVY_DB_REPOSITORY` and `WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY` in your overlay's `whalewatch-config`, each as `HOST[:PORT]/PATH:TAG`. `k8s/examples/trivy-mirror` shows this.
2. List `k8s/components/trivy-mirror-login` under `components:` in your overlay.
3. Make the Secret `whalewatch-trivy-login` with the keys `username` and `password` (`k8s/components/trivy-mirror-login/secret.example.yaml` shows its form). Neither value may hold a space, a comma, or a control character, which Trivy splits at; use a service account or a token that has none. The updater refuses to start, naming the file's setting, if one does, and also if the login is set and either repository is not.

The component changes the updater's CronJob and nothing else, and the login reaches Trivy's two database downloads and no other process. Each run is a new pod, so a rotated Secret applies at the next run. A mirror that rejects the login shows as `db.fetch.failed` with `UPSTREAM_UNAVAILABLE`; the reason is in the mirror's own log.

**A mirror on a port other than 443** is not reachable under the base's network policy, which allows egress on 443 alone. Add a NetworkPolicy to your overlay that selects the updater (`app.kubernetes.io/name: whalewatch-dbupdater`) and allows egress to the mirror's address and port, and narrow the base's `allow-https-egress` to your addresses as the overlay already does for the others.
