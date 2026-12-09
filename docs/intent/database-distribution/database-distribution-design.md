---
parent: high-level-design
prefix: DIST
---

# Database Distribution

## Context and Design Philosophy

A scan never fetches vulnerability data. Grype, Trivy, and Trivy's Java database are kept up to date elsewhere and handed to each scan as one read-only directory, the **snapshot** that [scanning](../scanning/scanning-design.md) takes as input. Database distribution is everything between the upstream publishers and that directory:

- an **updater** that fetches upstream data, verifies it, and publishes a signed snapshot to an internal store in S3
- a **node sync** on every worker node that downloads a published snapshot once, verifies it, and makes it current for that node
- **pinning**, by which a worker holds one snapshot for the whole of a scan and the sync knows when it may delete one

It does not own what a database means for a scan (how old is too old is applied by [scanning](../scanning/scanning-design.md) and the [result](../scan-result/scan-result-design.md)), when a worker is ready to claim a job (the [job lifecycle](../job-lifecycle/job-lifecycle-design.md), which asks this component whether a snapshot is held), or the worker's scratch space.

Guiding principles:

- **A scan's data never changes under it.** A snapshot is immutable once it is current anywhere, and a scan holds one snapshot from its start to its end.
- **Nothing is activated that was not checked.** A node activates a snapshot only after its signature, its digests, and the readability of its databases are verified on that node, so a damaged download, a damaged store, and a hostile write to the store are all stopped before a scan can use the data.
- **Old data is better than none, and is never hidden.** If upstream or the store is unavailable, scans continue on the latest snapshot. Their results say how old each database is, and operators are told when a database passes its maximum age.
- **Move only what changed.** The databases update on different schedules. A node downloads only the databases it does not already hold.
- **Only the updater reaches the internet.** Workers and node syncs reach the internal store and nothing else.

## Snapshots

A **snapshot** is a set of three databases: `grype`, `trivy`, and `trivy-java`. Each database is stored once, by its content, and a snapshot names the version of each.

| Database | Files | Upstream |
|---|---|---|
| `grype` | `grype/6/vulnerability.db` and `grype/6/import.json`, in the Grype cache layout for the schema this build uses (the directory is named by the schema's major version, and a build reads one major at a time) | The Grype database listing for that schema |
| `trivy` | `trivy/db/trivy.db` and `trivy/db/metadata.json` (`Version`, `UpdatedAt`, `NextUpdate`, and the `DownloadedAt` of the updater's fetch) | The Trivy database OCI artifact |
| `trivy-java` | `trivy/java-db/trivy-java.db` and `trivy/java-db/metadata.json` | The Trivy Java database OCI artifact |

These are the files the tools leave when they fetch a database, less one: Grype also writes `last_update_check` beside the database, which the updater leaves out of the archive, because Grype's update check is off when scanning and both tools were run against a read-only copy without it. The Grype build time is `build_timestamp` in the database's `db_metadata` table, which matches the listing's `built`.

On a node, a snapshot is a directory named by its ID that holds the three databases in exactly the layout scanning expects (`grype/` and `trivy/`, each a tool's cache directory), the snapshot's manifest and its signature, and a file `.lock`.

**Snapshot ID.** `YYYYMMDDTHHMMSSZ-XXXXXXXX`: the manifest's `published_at` as a UTC time and the first eight hexadecimal digits of the SHA-256 of the manifest file's bytes. The manifest does not state its own ID; anyone holding the manifest derives it, and a node checks that the ID the pointer gives and the key the manifest was fetched under are the derived one. IDs sort by publication, and are valid correlation-alphabet values for the `snapshot_id` log field.

**Database build time.** The time upstream built a database, as the database's own metadata states it. The updater records it in the manifest as `built`, and a node checks that each database it builds says the same. The manifest's `built` is the one source of build times for everything downstream: [scanning](../scanning/scanning-design.md) reads it from the snapshot's `manifest.json`. A database's **age** is the scan's start time, in UTC, minus its build time, and a negative age (a clock that runs behind) is counted as zero. The scan's start time is the instant the worker's pin succeeded in that attempt, by the worker's clock; the worker passes it to the merger as an input, so that the merger reads no clock. All three databases count toward a scan's staleness, whether or not the image has content that one of them serves. Its **maximum age** is 48 hours by default, as the high-level design sets.

### The store

The internal store is one S3 prefix. Objects are never overwritten and never changed.

| Key | Holds |
|---|---|
| `databases/NAME/SHA256.tar.zst` | One database as a tar archive compressed with zstd, named by the SHA-256 of that archive |
| `snapshots/ID/manifest.json` | The snapshot's manifest |
| `snapshots/ID/manifest.json.sig` | The manifest's signature |
| `current.json` | The pointer: `{"id", "sequence", "manifest_sha256", "key_id", "signature"}`, the snapshot nodes should use, signed by the updater over the bytes `whalewatch-pointer-v1`, a newline, the `id`, a newline, the `sequence` in decimal, a newline, the `manifest_sha256`, and a newline; written last, and only if it has not changed since the run read it |

**The manifest** is JSON and names everything a node needs to verify a snapshot:

- `published_at`, and `sequence`: the publication time in whole seconds since the epoch, or one more than the sequence of the snapshot that was current when the run began if that is greater, so that it grows with every snapshot
- `key_id`, the key that signed it
- `tools`, the version of Grype and Trivy that fetched and checked the databases. It is recorded for the operator; nothing checks it, because the workers' versions can differ from it during a rollout, and a database is accepted by its schema
- `databases`, one entry for each of the three: `name`, the object's `sha256` and `size`, `unpacked_size` (the bytes the archive unpacks to), `built` (the build time), `schema` (Grype's schema version, Trivy's `Version`), and `files`, each file's path, size, and SHA-256

**The signature** is an Ed25519 signature over the manifest file's exact bytes as stored; a node verifies the bytes it fetched, never a re-serialisation of them. The updater holds the private key; nodes and workers are given a list of public keys with their key IDs, so a key can be replaced by first adding the new public key everywhere and then signing with it.

A node needs only the signatures and a database's digests to know that what it unpacked is what the updater published. The updater's own checks (below) establish that what it published is sound. Only the updater signs and only the node sync verifies; workers verify nothing and are given no keys.

A key that is no longer in a node's list of public keys is revoked on that node: the node sync checks the signature of the current snapshot's manifest against the present list when it starts and at every tick, and a snapshot signed by a key that is not in it is deactivated (see the Node Sync).

## The Updater

The updater runs once an hour as a Kubernetes CronJob that is allowed only one run at a time; the conditional write of `current.json` makes that true of the store even if the CronJob is misconfigured. It is the only component with access to the internet and the only one that can write the store. A run:

1. **Check the store, then read `current.json`**. Before writing anything the run proves that the store enforces conditional writes (see [object storage](../object-storage/object-storage-design.md) § Proving the store enforces conditions) and refuses to run if it does not, since the pointer's safety and the immutability of archive names depend on it and a store that ignores the conditions gives no error to show it. The run then reads `current.json` and the manifest it names, to know which version of each database the current snapshot holds, and the entity tag of `current.json` as read.
2. **Fetch each database**, one after the other, by the tool that publishes it, using the same build of the tool that the workers run, so that each tool's own checksum and digest checks apply and the schema it fetches is one the workers can read:
   - Grype's `db update` with its cache directory set to a scratch directory, from the listing URL the operator configures (Grype's own by default).
   - Trivy's `--download-db-only` and `--download-java-db-only`, from the repositories the operator configures (Trivy's own defaults, which are `mirror.gcr.io` and then `ghcr.io`; a mirror in the operator's registry is the usual choice where egress to those is not allowed).
   Each tool runs with no telemetry and no version checks, as when scanning.
3. **Decide what changed.** A database whose build time equals the current snapshot's is not published again, with no event, and the snapshot keeps the version it has. A database whose build time is older than the current snapshot's is rejected (below). A database that could not be fetched keeps its current version, and `db.fetch.failed` is logged. A run in which no database is newer ends here. A run that finds no current snapshot is the first run: it publishes only if all three databases are fetched and verified.
4. **Verify each new database** before it can be published (below).
5. **Upload** each new database as its archive with a SHA-256 checksum, only if no object of that name exists. An object that already exists is compared by size and stored checksum, and when it does not match, the run fails with `db.publish.failed` and an operator removes the object. Then write the manifest, then its signature, then `current.json`, which is a conditional write that succeeds only if the object's entity tag is still the one the run read (or, on the first run, if it does not exist). A run that loses that race fails with `db.publish.failed` and publishes nothing. Because `current.json` is written last, a node never sees a snapshot whose objects are not all there.
6. **Remove what has expired**, only after step 5 has succeeded in the same run. The manifests kept are the current one, the 24 most recent with a lower sequence, and any with a higher sequence last modified in the past 24 hours (a run in progress); every other manifest and its signature is removed. Database archives are removed when none of the kept manifests names them and the store says they were last modified more than 24 hours ago. A run that did not publish removes nothing, so concurrent runs cannot remove each other's work, and the objects of a run that lost the race are removed after a day. A node that is downloading a snapshot that a later one has since replaced can find archives gone only after that day, and a failed download is retried by the sync (see the Node Sync).

So each database is refreshed as soon as it is upstream and passes its checks, even when another database's upstream is down. A snapshot is never a mixture of unchecked parts, and is never made of fewer than three databases.

### The process and the tools

The updater is the program `dbupdater`: one run, then it exits. It reads its settings (see Configuration) and the store's, connects to S3 as [object storage](../object-storage/object-storage-design.md) says, and makes one run in a scratch directory it removes when the run ends, whatever the outcome. The scratch directory is the system's temporary directory, which the deployment mounts as a volume large enough for the three databases and their archives.

A tool is run as a child process in the scratch directory of its database, and each is given the least of the updater's environment it needs: a search path, a home directory and a temporary directory inside the scratch directory (the container's own filesystem may be read-only), the proxy and certificate-authority variables of the operator's egress (`HTTPS_PROXY`, `NO_PROXY`, their lower-case forms, `SSL_CERT_FILE`, and `SSL_CERT_DIR`), and the settings below. It is given none of the updater's AWS credentials or other variables, since a mirror the operator names is not the store and must not receive them. The one credential a tool is given is the login to a Trivy mirror, described next, and only Trivy gets it. Grype runs as `grype db update` with its cache directory set to `grype/` and no check for a newer Grype; Trivy runs as `trivy image --download-db-only` or `--download-java-db-only` with its cache directory set to `trivy/` and no version check. Neither tool has telemetry on.

**The Trivy mirror login.** A mirror of the Trivy repositories in a corporate registry usually requires a login. The operator mounts a username and a password as two files from a Kubernetes secret, and names them with `WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE` and `WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE`. The updater reads both when the process starts, removes one trailing line ending (`\n` or `\r\n`) from each, and gives the Trivy runs that fetch a database, and no other process, their contents as `TRIVY_USERNAME` and `TRIVY_PASSWORD` in the environment, which is where Trivy reads a registry login from; a password in an argument would show in the process list. Trivy reads these two variables as lists split at every comma and every space, with no way to quote one, so a value that holds either is refused rather than misread as two. The Trivy run that reads the tool's version contacts no registry and is given no login. The settings are accepted only as a pair, only with both repository settings set (so that the login is never offered to Trivy's default hosts, `mirror.gcr.io` and `ghcr.io`, which it did not come from), and only when each file holds a non-empty value with no control character, space, or comma. Trivy offers the one login to the host of each repository it reads, so the two repositories are expected to sit on one mirror, or on mirrors that accept the same login. A repository setting holds one repository, since a list is not accepted, so the login goes to those two hosts and no other. A setting that is present and empty counts as not set. A login that the mirror refuses is a Trivy run that ends with a failure, which is a database that could not be fetched (`db.fetch.failed`, `UPSTREAM_UNAVAILABLE`); the event does not say why, since the tool's output is not read, and the operator finds the cause in the mirror's own log. The login is never logged, written to the scratch directory, or put in an error, a manifest, or a snapshot, and Grype does not receive it.

A tool's output is discarded, not logged, since it is untrusted text; its exit status is what the run reads. A tool that exits with a failure, or that is still running 30 minutes after it started, is a database that could not be fetched (`db.fetch.failed`); a tool that exits with success but leaves files that do not pass the checks below is a database that failed verification (`db.snapshot.rejected`), not a fetch failure. A tool that is still running when the run's context ends is killed with the processes it started, and a run whose context has ended fetches nothing more and returns the context's error.

The versions of the two tools go into the manifest, read once when the process starts from `grype version` and `trivy --version`; a process that cannot read them does not start, since a manifest that names the wrong versions would mislead the node and the scans. The updater uses the binaries on its search path, which the image pins to the versions the workers use.

The Grype listing URL must be an `https` URL, and a Trivy repository an OCI repository name such as `ghcr.io/aquasecurity/trivy-db`: no scheme, space, or query, and not beginning with `-`. Each is passed to its tool as the value of one option, never as a separate argument. A setting that is not of its form is refused at start-up (see Configuration).

The process exits 0 when its run ended without an error, including a run that published nothing because nothing was new and a run that kept a database's current version after a fetch or a rejection: those are reported by their events, and a stale database by the nodes' `db.stale`. It exits 1 when it cannot start, or when the run failed or was refused (the store could not be read or written, a publication conflicted, the store ignores conditional writes, or the process was told to stop, whatever the run had reached), so that a failed publication is visible in the job's status.


### What the updater verifies

A database is published only when all of these hold. A failure is logged as `db.snapshot.rejected` with the database and the reason, and the run keeps the version it already has for that database.

- The tool that fetched it reported success, so its own checksum or digest check passed.
- It has exactly the files named in the table above (the updater first removes `last_update_check`), and each is a regular file of a size within the limit for that database. Otherwise the reason is `DATABASE_UNREADABLE`.
- Its schema is one this build of the tools reads: for Grype, a schema major version the scanning adapter knows; for Trivy, a `Version` the build supports. Otherwise the reason is `SCHEMA_UNSUPPORTED`.
- It opens and answers: the Grype database is opened read-only with SQLite and its metadata and `operating_systems` tables are read; the Trivy metadata parses and its database file is not empty. Otherwise the reason is `DATABASE_UNREADABLE`.
- Its build time is not in the future (`SNAPSHOT_FROM_FUTURE`), and is not older than the database's maximum age (`DATABASE_TOO_OLD`). Data that is already too old is not worth publishing as new.
- It is not older than the version the current snapshot holds (reason `DATABASE_NOT_NEWER`).

The unpacked database is read by the tools themselves only when a scan runs. A database that opens and is nonetheless wrong is outside what these checks can find; scanning a fixture image with both tools before publishing would find it, and is a deferred decision (Open Questions).

### Failures and what they mean

| What happened | What the updater does | What users see |
|---|---|---|
| A database's upstream cannot be reached or answers badly | `db.fetch.failed`; keeps that database's current version; publishes the rest | Nothing, until that database passes its maximum age |
| A database fails verification | `db.snapshot.rejected`; keeps its current version | Same |
| The store cannot be written or read | `db.publish.failed`; the run ends with nothing published | Same |
| The updater is not run | Nothing is published | Same. Nodes report `db.stale` as databases age |

## The Node Sync

A node sync runs on every worker node, as a DaemonSet, and keeps a directory on the node's disk that the worker pods mount read-only. It never writes where a scan reads, and a scan never waits for it.

The node's directory:

```
snapshots/
  current -> 20261209T081500Z-3f9a1c2b      a symbolic link
  20261209T081500Z-3f9a1c2b/
    grype/ trivy/ manifest.json manifest.json.sig .lock .verified
  20261208T202000Z-91c0d4e2/                an older snapshot a scan still holds
  .incoming/                                where a snapshot is built
```

Every minute, the sync reads `current.json`. When it names a snapshot that is not current on the node, the sync:

1. **Fetches and checks the pointer and the manifest.** The pointer's signature and the manifest's must each verify against one of the node's public keys; the manifest's SHA-256 must be the pointer's `manifest_sha256`, and the ID derived from the manifest must be the pointer's `id`; the `sequence` must be greater than the node's **floor**, the highest sequence the node has activated, which the node keeps in a file that survives the deletion of snapshots, so that an earlier snapshot, which the signature would also pass, cannot be put back; and `published_at` and each database's `built` must not be more than five minutes ahead of the node's clock. That tolerance is a fixed constant. A node whose clock runs more than that behind the updater's rejects every snapshot with the reason `SNAPSHOT_FROM_FUTURE` and is not ready, which is a clock fault to correct, not an attack. Anything that fails is logged as `db.snapshot.rejected` and ignored, and the node stays on what it has. **A node never judges a snapshot by the age of its databases**: it activates a newer snapshot whatever the age, and a node with no current snapshot activates the newest valid one, so that scans run and say how old the data is, as the high-level design requires. Age is judged only by the updater when it publishes, and reported by `db.stale`. A node **holds** a snapshot when it is current there, decided by the full manifest digest and not by the ID. When the pointer names a snapshot that is in `snapshots/`, verified, and above the floor, but not current, the node activates it from its own files with no download.
2. **Checks there is room** for the databases it does not already hold, with a margin, using each database's `unpacked_size`. Without room it fails with `db.sync.failed` rather than filling the disk. A link that later cannot be made and falls back to a copy can need room the check did not count; running out then fails the sync in the same way.
3. **Builds the snapshot in `.incoming/ID`.** For each database, if a snapshot on this node that is verified and not being deleted already holds that database's `sha256` (found by the manifest of that snapshot), its files are **hard-linked** into the new directory, which costs no disk and no download. Otherwise the archive is streamed from the store through its SHA-256 and the zstd decoder into the tar reader, and each file is written under the path the manifest names. Snapshots and `.incoming/` are on one filesystem, which the sync checks when it starts; a link that cannot be made (a different filesystem, a link limit) is made as a copy instead.
4. **Verifies what it built.** Every file, including those that were linked, has the size and SHA-256 the manifest names, nothing else is there, each database says the build time the manifest gives, and the databases open as the updater's checks require (the same readability check). Files are then made read-only.
5. **Activates it.** It flushes the files, then `.verified`, and the directories to disk; moves the directory to `snapshots/ID`; replaces `current` with a symbolic link to it by renaming a new link over the old, which is atomic; and records the snapshot's sequence as the node's floor.
6. **Removes old snapshots**: every snapshot that is not current and that no scan holds (see Pinning). A snapshot that is held is left, and found again by the next run. When the sync makes a snapshot no longer current it records the time in a file `.retired` in that snapshot's directory. A snapshot that is held and has been retired for longer than the **hold limit** (`WHALEWATCH_SNAPSHOT_HOLD_LIMIT`, set at least as long as the job lifecycle's abandonment time) is logged as `db.snapshot.held`, with the minutes since it was retired.

A failure at any step removes `.incoming/ID` and leaves `current` where it was. The sync tries that snapshot again after a wait that starts at the sync interval and doubles after each failure up to ten minutes (or stays at the interval, if that is longer) while the same snapshot ID keeps failing, so that a broken snapshot is not downloaded again every minute. The wait is kept in memory, and is reset when `current.json` names another ID or the process restarts. It applies only to downloading that snapshot: the repair, the key check, and the staleness log run on every tick. A download that fails because the store no longer has an archive is the same failure, and ends when the pointer names a newer snapshot.

**At start, and at every tick, the sync repairs the node's state, in this order:** first the repair, then the key check, then the pointer.

- A directory in `.incoming/` left by a crash is removed. A `current` that is dangling, points outside `snapshots/`, or names a snapshot without `.verified` is removed.
- At start, the floor is raised to the sequence of a valid `current` if that is higher, so that a crash between linking a snapshot and recording the floor cannot leave the floor behind.
- If nothing valid is current, the newest snapshot in `snapshots/` that is verified, correctly signed, and above the floor is re-verified and made current, so that a crash between moving a snapshot and linking it loses nothing; failing that, the sync fetches the store's current snapshot.
- The key list is read again. A `current` whose manifest is signed by a key that is no longer in it is removed, so that workers become not ready at their next check, and scans already running finish. Revocation only moves forward: the revoked snapshot's sequence is the floor, so no snapshot already on the node is above it, and the node waits for a snapshot that the updater signs with a key in the list. Until then no scan starts on that node.

### Staleness

Every hour, the sync compares each database of the current snapshot's age with its maximum age and logs `db.stale` for each one that is past it. It does this whether or not the store or upstream can be reached.

### The process

The node sync is the program `dbsync`, and it runs until it is told to stop. It reads its settings (see Configuration), connects to S3 as [object storage](../object-storage/object-storage-design.md) says with the read-only view of the snapshot store, which can only read, and runs the loop above: it starts (the checks and repairs of DIST-SYNC-018 to DIST-SYNC-020 and DIST-SYNC-024), then ticks every interval, and checks staleness once at start and then every hour. A tick that fails is logged and tried again after its backoff; it never ends the process. A tick whose context has ended because the process was told to stop logs nothing, since nothing failed.

Each event of the node sync that has a `node` field carries the node's name. The name is `WHALEWATCH_NODE_NAME`, which the DaemonSet sets from the pod's node, and the host name when it is not set; it must be 1 to 253 characters of letters, digits, `.`, `_` and `-`.

Only one node sync may work in a snapshots directory. At start the process takes an exclusive, non-blocking lock on `.sync.lock` in that directory and holds it until it exits; the kernel releases it if the process dies. A process that finds it held is refused, naming `WHALEWATCH_SNAPSHOT_DIR`, so a replacement pod that starts while its predecessor is still running cannot race it over `current`, `.incoming`, or the floor.

The process exits 1 when it cannot start: a setting is missing or unusable, the snapshots directory is refused (DIST-SYNC-020), or the floor or the key list cannot be read at start. It names the settings at fault and never their values. When it is told to stop it abandons a download in progress and exits 0, since a node sync that is stopped, as when its pod is replaced, has failed at nothing; an activation that has begun is completed first, because it takes no network and a half-made one is repaired by the next start in any case. Run with `--check`, the program reads its snapshots directory, tries the lock above, and exits 0 if another process holds it, which is the sign of a running node sync, and 1 if it could take it; it writes nothing and lets go at once. The deployment uses it as the DaemonSet's liveness probe, since the program has no listener ([deployment](../deployment/deployment-design.md)). The node sync's role reads the store and nothing else, and a scanner never has it.

## Pinning

A worker holds a snapshot for the length of a scan as follows. The same code serves the sync when it decides what it may delete.

**Pin:**

1. Read `current` and open the snapshot directory it names. If there is no `current`, or the snapshot has no `.verified`, there is no snapshot to pin.
2. Take a shared advisory lock (`flock`) on the snapshot's `.lock`.
3. Confirm that the `.lock` file that is locked is the file still at that path (the same device and inode). If it is not, the sync removed the snapshot between steps 1 and 2: release the lock and begin again, up to three times.

The lock file is opened close-on-exec and is never passed to a scanner process. A pin ends in one of three ways, each of which is the worker's inability to scan and not a gap in the image's result: **no snapshot** (there is no valid `current`), **unsupported schema** (a database's schema is not one this build reads), and **contended** (the three tries failed because snapshots were replaced as fast as the worker could take them). Pinning reports each as its own error (`ErrNoSnapshot`, `ErrUnsupportedSchema`, `ErrContended`), so that the worker can tell them apart. The job lifecycle treats all three as a worker that is not ready (JOB-RETRY-007); the worker logs which one it was.

**Release** is closing the lock. A scan that ends by crashing releases it because the operating system releases the lock when the process ends.

**Delete (by the sync):** take an exclusive, non-blocking lock on the snapshot's `.lock`. If that fails, a scan holds it, and the snapshot stays. If it is taken, rename the directory to `.deleting/ID`, which takes it out of `snapshots/` in one step, and then remove it. A pinner sees the snapshot whole, or finds it gone and starts again.

The snapshots directory is on the node's local disk. The sync refuses to start when it is on a network or FUSE filesystem, where an advisory lock may not be honored across containers, when `snapshots/` and `.incoming/` are on different filesystems, or when two separate opens of a lock file do not exclude each other: it logs `service.refused` naming `WHALEWATCH_SNAPSHOT_DIR` and exits. A node whose sync does not run has no `current`, so its workers are not ready, which is safe. The sync creates `.lock` empty when it builds a snapshot, and a worker opens it read-only, which is enough to take a shared lock.

The worker's readiness check asks this component whether a snapshot can be pinned: `current` is valid, the snapshot is `.verified`, and the schema of each database is one this build of the adapters reads. The check is a hint: it holds nothing, so a pin that follows it can still end as above, which is again a worker that is not ready and takes the same path. A snapshot the build cannot read makes the worker not ready, which the job lifecycle already treats as a worker that must not claim jobs. The sync also refuses to activate a snapshot whose schema its own build does not read (`SCHEMA_UNSUPPORTED`), so with the sync and the workers on one release the worker's check never fires; it is a second check, for a node whose sync and workers are of different releases during a rollout, and it is the worker's build that is behind then, not the sync's work that failed.

What a pin returns is the snapshot's ID, its directory, the maximum age, and a function that releases it, as [scanning](../scanning/scanning-design.md) and the job lifecycle take it. Scanning reads the databases' build times from `manifest.json` in the directory.

## Configuration

All are read from the environment. A duration is written with a unit, such as `1m`.

| Setting | Variable | Default | Read by |
|---|---|---|---|
| S3 bucket and prefix of the store | `WHALEWATCH_SNAPSHOT_STORE` | none | updater, node sync |
| The node's name, for the `node` field of events | `WHALEWATCH_NODE_NAME` | the host name | node sync |
| Public keys, with their key IDs, as a file | `WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE` | none | node sync (read again on every tick) |
| Private key and its key ID, as files | `WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE`, `WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID` | none | updater |
| The node's snapshots directory | `WHALEWATCH_SNAPSHOT_DIR` | `/var/lib/whalewatch/snapshots` | node sync, worker |
| Grype database listing URL | `WHALEWATCH_GRYPE_DB_URL` | the Grype default | updater |
| Trivy database repository and Trivy Java database repository | `WHALEWATCH_TRIVY_DB_REPOSITORY`, `WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY` | the Trivy defaults | updater |
| Login to a Trivy mirror, as two files | `WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE`, `WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE` | none (no login) | updater |
| Maximum age of a database | `WHALEWATCH_DATABASE_MAX_AGE` | `48h` | updater, node sync, worker |
| How often the sync reads `current.json` | `WHALEWATCH_SYNC_INTERVAL` | `1m` | node sync |
| How long a retired snapshot may be held before it is logged | `WHALEWATCH_SNAPSHOT_HOLD_LIMIT` | `15m` | node sync |
| Space to keep free on the node's disk beyond what a snapshot needs | `WHALEWATCH_SYNC_DISK_MARGIN` | `5GiB` | node sync |

A process refuses to start, and logs `service.refused` naming the settings, when a required setting is missing, a key file cannot be read or is not an Ed25519 key, a duration is not positive, or the Trivy mirror login is set only in part, is set without both Trivy repositories, or names a file that cannot be read, is empty, or holds a control character, a space, or a comma.

The store's S3 credentials are those of the pod's IAM role. The updater's role may read and write the prefix; the node sync's may read it, and the workers' has no right on it, since a worker reads only the node's own directory.

## Performance

A snapshot is about 7 GB unpacked. A node that has nothing downloads all of it, and a node that has a previous snapshot downloads only the databases that changed: Trivy's database is rebuilt several times a day and is the smallest (about 150 MB compressed upstream), and Grype's and the Java database change about daily. Unpacking happens as the archive streams in, so a node needs the snapshot's unpacked size and no more, and the data is written once.

**Disk.** A node's disk holds the current snapshot, the databases being downloaded, each snapshot a scan still holds, and the workers' scratch directories. A held snapshot costs only the databases that differ from the current one, because unchanged files are shared by hard links. A scan lasts at most the attempt limit, and snapshots change at most every few hours, so the snapshots held beyond the current are few: at most the attempt limit divided by the update interval, rounded up. The worst case is one full copy (about 7 GB) each, and the node disk is sized for the current snapshot, one full copy being downloaded, that number of held copies, and the scratch of every worker. The sync's free-space margin is the room it leaves for scratch.

**Network.** Nodes reach S3 through a VPC gateway endpoint, so that the downloads are not carried and billed by a NAT gateway. The store's keys need no spreading for request rates: each database archive has a key of its own, S3 scales per prefix, and the one key every node reads, `current.json`, is a few hundred bytes read once a minute by each node. A node's download is limited by one connection's speed; if measurements show that matters, the sync can fetch an archive as several parallel ranged requests and join them in order before unpacking, with no change to the store.

Pods that start on a node that has not finished its first sync are not ready (the worker's readiness check), so a scale-up onto new nodes delays workers by one download but fails no scan. How long that takes on real nodes, and whether it needs a faster path (a node image that already holds a recent snapshot is the obvious one), is measured, not assumed (Open Questions).

Scans read the databases from local disk, and the experiments in `docs/experiments/adapter-behavior` found 32 concurrent scans on one read-only copy giving the same findings as one.

## Security

- The updater is the only component with egress to the internet, and the only writer of the store. Its role writes under one prefix.
- A node trusts a snapshot only by its signatures and digests, not because it is in the store. Writing to the bucket cannot make a node activate data: the signatures need the private key, which only the updater holds. The pointer is signed too, so it cannot be turned toward another signed snapshot undetected.
- Replaying an older signed snapshot is stopped by each node's sequence floor. A node with no floor and no current snapshot, such as a new one, can be given an older signed snapshot by someone who can write to the store; its scans then run on data whose age they report, as the maximum age requires, and `db.stale` is logged.
- A revoked key is removed from the key list; the node sync then stops using what it signed (see the Node Sync).
- A downloaded archive is untrusted until it is verified. Unpacking writes only regular files at the paths the manifest names, relative and without `..`, and refuses links, devices, and anything else; it stops at the database's declared unpacked size, so that an archive cannot grow past what the manifest allows; and it never writes outside `.incoming/ID`.
- The signing key is a file mounted from a Kubernetes secret into the updater only, and is never logged or written in an error.
- The Trivy mirror login is two files mounted from a Kubernetes secret into the updater only. It reaches Trivy and no other process, goes only to repositories the operator named, and is never logged or written in an error, the scratch directory, a manifest, or a snapshot.
- Scanner processes are given a directory to read and nothing else. They hold no credentials for the store.
- The snapshot directory is mounted read-only into worker pods, and its files are read-only.

## Observability

The `db.*` events of the [observability design](../observability/observability-design.md) are written by the updater and the node sync, with `node` set to the node's name for the sync's events. This component adds:

- the event `db.snapshot.held` (warn; `snapshot_id`, `node`, `held_minutes`): a snapshot retired longer than the hold limit is still held
- the event `worker.not_ready` (warn; `node`, `reason_code`): a worker's pin ended as `NO_SNAPSHOT`, `UNSUPPORTED_SCHEMA`, or `CONTENDED`
- error codes `UPSTREAM_UNAVAILABLE` (a publisher cannot be reached or answers badly), `DISK_FULL` (a node has no room), `PUBLISH_CONFLICT` (the pointer changed during a run, or an object of the same name differs), and the existing `STORAGE_UNAVAILABLE` (the store cannot be read or written)
- reason codes for `db.snapshot.rejected`: `CHECKSUM_MISMATCH`, `SIGNATURE_INVALID`, `SCHEMA_UNSUPPORTED`, `DATABASE_UNREADABLE`, `ARCHIVE_UNSAFE`, `SNAPSHOT_NOT_NEWER` (a node: the sequence is not above the floor), `DATABASE_NOT_NEWER` (the updater: a database is older than the current one), `SNAPSHOT_FROM_FUTURE`, `KEY_UNKNOWN`, and `DATABASE_TOO_OLD` (the updater only). A rejection that is not about one database, such as a signature or a sequence, carries no `database`.

The `error_code` of each failure: `db.fetch.failed` is `UPSTREAM_UNAVAILABLE`; `db.publish.failed` is `STORAGE_UNAVAILABLE`, or `PUBLISH_CONFLICT`; `db.sync.failed` is `STORAGE_UNAVAILABLE`, `DISK_FULL`, or `INTERNAL_ERROR` for a failure on the node's own disk. `db.snapshot.activated` measures the time from the start of the sync of that snapshot to its activation, and `db.stale` carries `age_hours`.

`db.snapshot.published` is logged by the updater with the time the run took; `db.snapshot.activated` and `db.snapshot.removed` by each node's sync. A key, a signature value, a presigned URL, or an S3 error message is never logged: the error code and the database or snapshot are.

## Testing

Tests use a local S3-compatible store and a fake upstream that serves listings and archives the test builds, so that no test reaches the internet. The code takes its filesystem, clock, store, and the running of the tools through interfaces, so that tests can inject a failure at each step of an activation, a lock that does not exclude, and a clock that runs ahead or behind. A build test checks that the worker's packages import no code for signatures or the store's writes, and that the node sync's import none for fetching from publishers. Tests cover the updater's run, including each way a database can fail its checks and an upstream that is down; the sync's steps, including a tampered archive, a signature by an unknown key, an older sequence, a manifest from the future, and a disk without room; archives built to be hostile (paths with `..`, links, devices, an archive that unpacks past its declared size); hard-linking of unchanged databases; and pinning with concurrent syncs, including the race between resolving `current` and deleting a snapshot, and a holder that is killed. The updater's use of the real tools is exercised by the integration test script, which already runs against the real Syft, Grype, and Trivy.

## Decisions & Alternatives

| Decision | Chosen | Alternatives Considered | Rationale |
|---|---|---|---|
| Internal store | S3 | An internal registry holding snapshots as OCI artifacts; PostgreSQL | S3 is already a dependency and holds large immutable objects well. Artifacts would tie the platform to a registry that accepts them and need registry access to handle them. PostgreSQL does not suit multi-gigabyte objects. |
| How a node gets data | A DaemonSet that syncs to a directory on the node | A sidecar or init container in every worker pod; a shared network filesystem | A download per pod repeats the multi-gigabyte unpack on every scale-up; a network filesystem puts database reads on the network. |
| Exit status of a run | 0 unless the run itself failed or was refused | 1 whenever a database was unavailable or rejected | A database that is not new, is upstream-down, or fails its checks is expected on some runs and is already an event, and the nodes alert on stale data; a Job that fails for an upstream outage trains operators to ignore failed Jobs. A failed publication is the platform's own fault and must be visible. |
| Tools' environment | A fixed short list, with no inherited credentials, and the Trivy mirror login for Trivy alone | The updater's whole environment | The tools talk to hosts the operator names, and the environment of an updater holds the credentials to write the store. |
| How Trivy gets the mirror login | Two files read at start and passed as `TRIVY_USERNAME` and `TRIVY_PASSWORD` | The password as an option; a Docker `config.json` in the tool's home directory; the login as environment variables of the updater | An option shows in the process list. A `config.json` would put the login on disk in the scratch directory and need the registry's host written in it. Variables of the updater's own would reach Grype and need the operator to name them in the secret's mount rather than in two settings that can be checked. Files are how a secret reaches a pod without appearing in the manifest. |
| Where the login may go | Only with both repositories named by the operator | Whatever Trivy would contact | With a repository left at its default, Trivy would offer the mirror's login to `mirror.gcr.io` and `ghcr.io`. |
| Trust | An Ed25519-signed manifest, checked with digests on the node | Checksums only; trusting the bucket | Checksums stored beside the data protect against damage but not against a hostile write. Ed25519 is used where the platform needs a signature. |
| Storage unit | One object per database, by content, and a manifest naming three | One archive for the whole snapshot | The databases change on different schedules, and a node should download only what changed. A failed upstream for one database does not stop the others from being refreshed. |
| How databases are fetched | By the tools themselves, at the same version as the workers | Writing clients for the Grype listing and the Trivy artifacts | The tools apply their own checksum, digest, and schema logic, and follow their publishers' layout changes. A client of ours would copy that logic and have to keep up with it. |
| Making a snapshot from unchanged databases | Hard links to files the node already holds | Copying them; layering through symbolic links to shared directories | Hard links cost nothing, leave each snapshot a plain directory that can be deleted alone, and share files that never change. |
| Activation | A symbolic link renamed over `current` | Moving directories into place | The rename of a link is atomic, and a scan that resolved the old link keeps its directory. |
| Holding a snapshot | An advisory lock on a file in its directory | A reference count file; a lease in PostgreSQL | The operating system releases a crashed holder's lock, and no state outside the node is needed. |
| Replay of an older snapshot | A sequence that must grow, with a floor on each node | Relying on the maximum age alone | An older snapshot signed within the maximum age would otherwise be accepted. |
| The pointer | Signed, with the manifest's digest, and written only if unchanged since read | An unsigned pointer | An unsigned pointer lets a writer of the bucket choose which signed snapshot nodes use. A conditional write keeps two updaters from overwriting each other. |
| Deleting a snapshot | Rename out of `snapshots/` under the exclusive lock, then remove | Removing in place | A pinner then sees the snapshot whole or gone, never half removed. |
| Snapshots kept beyond those held | None | Keeping the previous few | A held snapshot costs only the databases that changed, and no rollback is possible without a trusted older sequence. |
| Smoke scan before publishing | Deferred | Scanning a fixture with both tools on every run | It finds a database that opens but is wrong, at the cost of a fixture to maintain and a slower run. The checks above come first. |
| Failed upstream for one database | Publish the others, keep that one's current version | Publish nothing until all three are up | The age of each database is what matters, and one publisher's outage should not stop the others from being refreshed. |
| Snapshot ID | Derived from the manifest's publication time and digest, not stated in it | An ID stated in the manifest | A manifest cannot contain a digest of itself, and a derived ID cannot disagree with the bytes it names. |
| Age on a node | A node never rejects or skips a snapshot for age | A node refuses over-age snapshots when it has a current one | The updater already refuses to publish data past its maximum age, and a node that held back a newer snapshot because it was old would keep older data still. Age is reported, not enforced, on the node. |
| Revocation of a key | Forward only: the revoked snapshot is removed and the node waits for one signed by a listed key | Falling back to an older snapshot on the node | Every snapshot already on the node is at or below the floor, so none could be activated without weakening replay protection; and a revoked key means the operator no longer trusts what it signed, so waiting for a snapshot signed by a listed key is the safe state. |

## Open Questions & Future Decisions

1. How long a node takes to download and unpack a full snapshot and an update of one database, on real nodes and an S3 in the same region; this decides whether a node image that already holds a recent snapshot is needed.
2. Whether to scan a fixture with both tools before publishing a snapshot, to find a database that opens but is wrong.
3. How much scratch space the updater needs: the three databases, their archives, and the files being packed are held at once. The deployment sizes the volume from measurements of a run.
4. Whether the node sync should report that it is alive other than by running: a heartbeat file that a probe reads, which would also tell a stalled sync from an idle one. Until then the node's `db.stale` events and a worker's `worker.not_ready` are the signals.
5. How `ghcr.io`'s rate limits behave for an hourly run, which decides whether an operator without a corporate mirror needs one.
6. How the updater authenticates to a mirror of Grype's listing and archives that needs a login: Grype has no setting for one, so a mirror of Grype's data that requires one needs a proxy in front of it that holds the login.
7. Whether a second signing key should be required (two signatures) for the store.

## References

- [High-level design](../../high-level-design.md)
- [Scanning](../scanning/scanning-design.md)
- [Job lifecycle](../job-lifecycle/job-lifecycle-design.md)
- [Observability](../observability/observability-design.md)
- [Adapter behavior experiment](../../experiments/adapter-behavior/README.md)
