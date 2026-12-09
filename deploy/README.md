# Deploying whalewatch

The design is in `docs/intent/deployment/deployment-design.md`. This directory holds:

- `k8s/base`: the Kustomize base. It is not deployable as it is: each value you must set is `REPLACE_ME`, and a program started with one refuses to start, naming it. Make an overlay that sets the image tags (`whalewatch/api`, `whalewatch/worker`, `whalewatch/dbsync`, `whalewatch/dbupdater`), the values in `whalewatch-config`, and each ServiceAccount's `eks.amazonaws.com/role-arn`, and narrows the network policies' addresses.
- `k8s/examples`: the Secrets and ConfigMaps you make yourself. They hold placeholders; keep the real values out of the repository.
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
