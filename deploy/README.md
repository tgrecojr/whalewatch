# Deploying whalewatch

The design is in `docs/intent/deployment/deployment-design.md`. This directory holds:

- `k8s/base`: the Kustomize base. It is not deployable as it is: each value you must set is `REPLACE_ME`, and a program started with one refuses to start, naming it. Make an overlay that sets the image tags (`whalewatch/api`, `whalewatch/worker`, `whalewatch/dbsync`, `whalewatch/dbupdater`), the values in `whalewatch-config`, and each ServiceAccount's `eks.amazonaws.com/role-arn`, and narrows the network policies' addresses.
- `k8s/examples`: the Secrets and ConfigMaps you make yourself, and an overlay (`trivy-mirror`) that uses the component below. They hold placeholders; keep the real values out of the repository.
- `k8s/components/trivy-mirror-login`: a Kustomize component that gives the database updater a login to a Trivy mirror (see below).
- `aws`: OpenTofu (or Terraform) definitions of the two buckets, the four IAM roles, and the S3 gateway endpoint. They declare no credentials and no state backend. `terraform apply` or `tofu apply` with `oidc_provider_arn`, `oidc_provider_host`, the two bucket names, `vpc_id`, and `route_table_ids`; the `role_arns` output is what the ServiceAccounts' annotations take.

Build the images with `scripts/build-images.sh`, and check them with `scripts/smoke-images.sh`.

## Before the first pod starts

**Label the nodes that scan** with `whalewatch/scan=true`. The node sync runs on them, and workers are scheduled only on them.

**Provision the snapshots directory on each of those nodes**, in the node image or its launch template. No container creates or changes it, and a pod on a node without it does not start:

```sh
install -d -o 10001 -g 10001 -m 0755 /var/lib/whalewatch/snapshots
```

It is on the node's own disk, not a network filesystem. Size the disk for the current snapshot, one full copy being downloaded, the snapshots that scans still hold, and the scratch of every worker on the node (about 7 GiB for each full copy; see the database distribution design).

**Label the namespaces of the callers** that may reach the API with `whalewatch/caller=true`.

**Confirm the snapshot store with the first run.** The roles list the snapshot bucket without a condition on the prefix, so that S3 answers a missing key with 404, which the updater and the node sync rely on. Run the updater once (`kubectl create job --from=cronjob/whalewatch-dbupdater first-run`) and check that it publishes, and that a node's sync activates the snapshot.

## A Trivy mirror that needs a login

By default the updater fetches Trivy's databases from `mirror.gcr.io` and `ghcr.io`. Where those are not reachable, or a mirror in your registry is required, point the updater at it and, if the mirror needs a login, add the component:

1. Set `WHALEWATCH_TRIVY_DB_REPOSITORY` and `WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY` in your overlay's `whalewatch-config`, each as `HOST[:PORT]/PATH:TAG`. `k8s/examples/trivy-mirror` shows this.
2. List `k8s/components/trivy-mirror-login` under `components:` in your overlay.
3. Make the Secret `whalewatch-trivy-login` with the keys `username` and `password` (`k8s/components/trivy-mirror-login/secret.example.yaml` shows its form). Neither value may hold a space, a comma, or a control character, which Trivy splits at; use a service account or a token that has none. The updater refuses to start, naming the file's setting, if one does, and also if the login is set and either repository is not.

The component changes the updater's CronJob and nothing else, and the login reaches Trivy's two database downloads and no other process. Each run is a new pod, so a rotated Secret applies at the next run. A mirror that rejects the login shows as `db.fetch.failed` with `UPSTREAM_UNAVAILABLE`; the reason is in the mirror's own log.

**A mirror on a port other than 443** is not reachable under the base's network policy, which allows egress on 443 alone. Add a NetworkPolicy to your overlay that selects the updater (`app.kubernetes.io/name: whalewatch-dbupdater`) and allows egress to the mirror's address and port, and narrow the base's `allow-https-egress` to your addresses as the overlay already does for the others.
