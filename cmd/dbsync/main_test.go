package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/s3store/s3test"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// node is a complete, valid environment for the node sync: a bucket on the test
// server, the public key of the key that signs, and a snapshots directory.
type node struct {
	env  map[string]string
	key  snapshottest.Key
	dir  string
	loc  s3store.Location
	conn *s3store.Conn
}

func newNode(t *testing.T) *node {
	t.Helper()
	key := snapshottest.NewKey(t, "key-1")
	keys := filepath.Join(t.TempDir(), "public.keys")
	if err := os.WriteFile(keys, snapshottest.PublicFile(key), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "snapshots")
	store := "s3://" + s3test.Bucket(t) + "/snapshots"
	loc, err := s3store.ParseLocation(s3store.SnapshotStoreVariable, store)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s3store.Connect(context.Background(), s3store.Options{Endpoint: s3test.Endpoint(t)})
	if err != nil {
		t.Fatal(err)
	}
	return &node{
		key: key, dir: dir, loc: loc, conn: conn,
		env: map[string]string{
			"WHALEWATCH_SNAPSHOT_STORE":            store,
			"WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE": keys,
			"WHALEWATCH_SNAPSHOT_DIR":              dir,
			"WHALEWATCH_S3_ENDPOINT":               s3test.Endpoint(t),
			"WHALEWATCH_NODE_NAME":                 "node-1",
			"WHALEWATCH_SYNC_INTERVAL":             "200ms",
			"WHALEWATCH_SYNC_DISK_MARGIN":          "1MiB",
		},
	}
}

func get(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// publish makes the updater publish a signed snapshot of databases built a few
// hours ago, and returns its ID.
func (n *node) publish(t *testing.T) string {
	t.Helper()
	now := time.Now()
	log, _ := snapshottest.NewLog(logging.ServiceDBUpdater)
	up := snapshottest.NewUpstream(now.Add(-4*time.Hour), now.Add(-3*time.Hour), now.Add(-6*time.Hour))
	res, err := updater.New(updater.Config{
		Store: n.conn.Snapshots(n.loc), Fetcher: up, Key: n.key.Private, KeyID: n.key.ID, MaxAge: 48 * time.Hour,
		Tools: snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"}, Scratch: t.TempDir(), Log: log,
		MaxFileBytes: map[string]int64{snapshot.Grype: 1 << 20, snapshot.Trivy: 1 << 20, snapshot.TrivyJava: 1 << 20},
	}).Run(context.Background())
	if err != nil || !res.Published {
		t.Fatalf("publishing: %+v, %v", res, err)
	}
	return res.SnapshotID
}

// running is a node sync process in a goroutine.
type running struct {
	cancel context.CancelFunc
	done   chan struct{}
	code   int
	log    *snapshottest.Log
}

func (n *node) start(t *testing.T, env map[string]string) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan struct{}), log: &snapshottest.Log{}}
	go func() { r.code = run(ctx, get(env), r.log); close(r.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(15 * time.Second):
		}
	})
	return r
}

// stop tells the process to stop and returns its exit code.
func (r *running) stop(t *testing.T) int {
	t.Helper()
	r.cancel()
	select {
	case <-r.done:
		return r.code
	case <-time.After(5 * time.Second):
		t.Fatal("the process did not stop within a few seconds")
		return -1
	}
}

// exits waits for a process that ends by itself.
func (r *running) exits(t *testing.T) int {
	t.Helper()
	select {
	case <-r.done:
		return r.code
	case <-time.After(15 * time.Second):
		t.Fatal("the process did not end")
		return -1
	}
}

func (r *running) waitFor(t *testing.T, event string, count int) {
	t.Helper()
	for range 500 {
		if len(r.log.Named(t, event)) >= count {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %q event (want %d) in: %s", event, count, r.log.Text())
}

func current(dir string) string {
	target, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// A first sync makes the published snapshot current; a second tick finds nothing
// new and does nothing; a stop ends the process well.
// @spec DIST-SYNC-001, DIST-SYNC-026, DIST-SYNC-029, DIST-TEST-008
func TestAFirstSyncActivatesTheSnapshotAndASecondFindsNothingNew(t *testing.T) {
	n := newNode(t)
	id := n.publish(t)
	r := n.start(t, n.env)
	r.waitFor(t, "db.snapshot.activated", 1)
	if got := current(n.dir); got != id {
		t.Fatalf("current is %q, want %q", got, id)
	}
	activated := r.log.Named(t, "db.snapshot.activated")[0]
	if activated["node"] != "node-1" || activated["snapshot_id"] != id {
		t.Errorf("event %v", activated)
	}
	time.Sleep(700 * time.Millisecond) // a few more ticks
	if n := len(r.log.Named(t, "db.snapshot.activated")); n != 1 {
		t.Errorf("%d activations after several ticks", n)
	}
	if n := len(r.log.Named(t, "db.sync.failed")); n != 0 {
		t.Errorf("%d sync failures: %s", n, r.log.Text())
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	// @spec OBS-DATA-008
	started, stopping := r.log.Named(t, "service.started"), r.log.Named(t, "service.stopping")
	if len(started) != 1 || len(stopping) != 1 || stopping[0]["reason_code"] != "SHUTDOWN" || started[0]["service"] != "db-sync" {
		t.Errorf("service.started %v, service.stopping %v, want one each, stopping for SHUTDOWN", started, stopping)
	}
	if got := current(n.dir); got != id {
		t.Errorf("a stop changed current to %q", got)
	}
	if n := len(r.log.Named(t, "db.sync.failed")); n != 0 {
		t.Errorf("a stop logged %d sync failures", n)
	}
}

// The node's name is the host name when none is set.
// @spec DIST-SYNC-026, DIST-TEST-008
func TestTheNodeIsNamedByTheHostNameWhenNoneIsSet(t *testing.T) {
	n := newNode(t)
	n.publish(t)
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("no host name")
	}
	delete(n.env, "WHALEWATCH_NODE_NAME")
	r := n.start(t, n.env)
	r.waitFor(t, "db.snapshot.activated", 1)
	if got := r.log.Named(t, "db.snapshot.activated")[0]["node"]; got != host {
		t.Errorf("node %v, want %q", got, host)
	}
	r.stop(t)
}

// A process told to stop during a download ends within a few seconds, exits 0, logs
// no failure, and leaves a directory the next start repairs.
// @spec DIST-SYNC-029, DIST-TEST-008
func TestAStopDuringADownloadEndsTheProcessWell(t *testing.T) {
	n := newNode(t)
	n.publish(t)
	// Every read of an archive stalls at the store's side of a proxy that holds it
	// open until the process is told to stop.
	stall := stallingProxy(t, s3test.Endpoint(t), ".tar.zst")
	n.env["WHALEWATCH_S3_ENDPOINT"] = stall.url
	r := n.start(t, n.env)
	stall.waitForArchiveRequest(t)
	if code := r.stop(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if n := len(r.log.Named(t, "db.sync.failed")); n != 0 {
		t.Errorf("a stop logged %d sync failures: %s", n, r.log.Text())
	}
	if got := current(n.dir); got != "" {
		t.Errorf("a snapshot became current: %q", got)
	}
	// The next start repairs what was left and syncs.
	n.env["WHALEWATCH_S3_ENDPOINT"] = s3test.Endpoint(t)
	again := n.start(t, n.env)
	again.waitFor(t, "db.snapshot.activated", 1)
	again.stop(t)
}

// A tick that fails does not end the process.
// @spec DIST-SYNC-029, DIST-TEST-008
func TestAFailingTickDoesNotEndTheProcess(t *testing.T) {
	n := newNode(t)
	n.env["WHALEWATCH_S3_ENDPOINT"] = "http://127.0.0.1:1" // nothing listens
	r := n.start(t, n.env)
	r.waitFor(t, "db.sync.failed", 1)
	select {
	case <-r.done:
		t.Fatalf("the process ended with %d", r.code)
	case <-time.After(300 * time.Millisecond):
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
}

// A database that has become stale is reported while the store cannot be reached.
// @spec DIST-SYNC-022, OBS-DATA-006, DIST-TEST-008
func TestAStaleDatabaseIsReportedWhileTheStoreCannotBeReached(t *testing.T) {
	n := newNode(t)
	id := n.publish(t)
	first := n.start(t, n.env)
	first.waitFor(t, "db.snapshot.activated", 1)
	first.stop(t)

	n.env["WHALEWATCH_S3_ENDPOINT"] = "http://127.0.0.1:1"
	n.env["WHALEWATCH_DATABASE_MAX_AGE"] = "1h" // the databases were built 3 to 6 hours ago
	r := n.start(t, n.env)
	r.waitFor(t, "db.stale", 3)
	r.waitFor(t, "db.sync.failed", 1)
	for _, e := range r.log.Named(t, "db.stale") {
		if e["snapshot_id"] != id || e["node"] != "node-1" {
			t.Errorf("event %v", e)
		}
	}
	if got := current(n.dir); got != id {
		t.Errorf("current is %q, want it kept as %q", got, id)
	}
	r.stop(t)
}

// Only one process works in a directory.
// @spec DIST-SYNC-030, DIST-TEST-008
func TestASecondProcessOnTheSameDirectoryIsRefused(t *testing.T) {
	n := newNode(t)
	n.publish(t)
	first := n.start(t, n.env)
	first.waitFor(t, "db.snapshot.activated", 1)

	second := n.start(t, n.env)
	if code := second.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := second.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SNAPSHOT_DIR" {
		t.Errorf("service.refused %v", refused)
	}
	if code := first.stop(t); code != 0 {
		t.Errorf("the first process exited %d", code)
	}
	// The lock goes with the process.
	third := n.start(t, n.env)
	third.waitFor(t, "db.snapshot.activated", 0)
	time.Sleep(300 * time.Millisecond)
	select {
	case <-third.done:
		t.Fatalf("a process after the first stopped ended with %d: %s", third.code, third.log.Text())
	default:
	}
	third.stop(t)
}

// @spec DIST-SYNC-027, DIST-CFG-002, DIST-TEST-008
func TestAProcessWithSettingsThatAreMissingOrUnusableNamesThemAndWritesNoValue(t *testing.T) {
	for name, c := range map[string]struct{ set, value, want string }{
		"no store":                     {"WHALEWATCH_SNAPSHOT_STORE", "", "WHALEWATCH_SNAPSHOT_STORE"},
		"a store that is not s3":       {"WHALEWATCH_SNAPSHOT_STORE", "http://user:hunter2@bucket/x", "WHALEWATCH_SNAPSHOT_STORE"},
		"no keys file":                 {"WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE", "", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"},
		"an endpoint without TLS":      {"WHALEWATCH_S3_ENDPOINT", "http://user:hunter2@s3.example.com", "WHALEWATCH_S3_ENDPOINT"},
		"an interval that is not one":  {"WHALEWATCH_SYNC_INTERVAL", "hunter2", "WHALEWATCH_SYNC_INTERVAL"},
		"a node name with a space":     {"WHALEWATCH_NODE_NAME", "hunter2 node", "WHALEWATCH_NODE_NAME"},
		"a node name that is too long": {"WHALEWATCH_NODE_NAME", strings.Repeat("h", 254), "WHALEWATCH_NODE_NAME"},
		// @spec API-CFG-005
		"a store still the placeholder":     {"WHALEWATCH_SNAPSHOT_STORE", "s3://REPLACE_ME/hunter2", "WHALEWATCH_SNAPSHOT_STORE"},
		"an endpoint still the placeholder": {"WHALEWATCH_S3_ENDPOINT", "https://REPLACE_ME.hunter2", "WHALEWATCH_S3_ENDPOINT"},
		"a node name still the placeholder": {"WHALEWATCH_NODE_NAME", "REPLACE_ME", "WHALEWATCH_NODE_NAME"},
		"a keys file still the placeholder": {"WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE", "/hunter2/REPLACE_ME", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"},
		"a directory still the placeholder": {"WHALEWATCH_SNAPSHOT_DIR", "/hunter2/REPLACE_ME", "WHALEWATCH_SNAPSHOT_DIR"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.env[c.set] = c.value
			r := n.start(t, n.env)
			if code := r.exits(t); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := r.log.Named(t, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.want {
				t.Errorf("service.refused %v, want it to name %s", refused, c.want)
			}
			if strings.Contains(r.log.Text(), "hunter2") || strings.Contains(r.log.Text(), "REPLACE_ME") {
				t.Errorf("a value was logged: %s", r.log.Text())
			}
			// @spec OBS-DATA-008
			if n := len(r.log.Named(t, "service.started")) + len(r.log.Named(t, "service.stopping")); n != 0 {
				t.Errorf("a process that refused its settings logged a start or a stop: %s", r.log.Text())
			}
		})
	}
}

// Every setting at fault is named together.
// @spec DIST-SYNC-027, DIST-TEST-008
func TestAProcessNamesEverySettingAtFault(t *testing.T) {
	log := &snapshottest.Log{}
	if code := run(context.Background(), func(string) string { return "" }, log); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := log.Named(t, "service.refused")
	if len(refused) != 1 {
		t.Fatalf("%d service.refused lines", len(refused))
	}
	for _, name := range []string{"WHALEWATCH_SNAPSHOT_STORE", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"} {
		if !strings.Contains(refused[0]["settings"].(string), name) {
			t.Errorf("settings %v does not name %s", refused[0]["settings"], name)
		}
	}
}

// @spec DIST-SYNC-028, DIST-TEST-008
func TestAProcessWhoseKeysCannotBeReadDoesNotStart(t *testing.T) {
	for name, content := range map[string]string{"a damaged list": "not a key list", "an empty list": ""} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			if err := os.WriteFile(n.env["WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"], []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			r := n.start(t, n.env)
			if code := r.exits(t); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
		})
	}
	t.Run("a list that is missing", func(t *testing.T) {
		n := newNode(t)
		if err := os.Remove(n.env["WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"]); err != nil {
			t.Fatal(err)
		}
		if code := n.start(t, n.env).exits(t); code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
	})
}

// A directory the node sync refuses (DIST-SYNC-020) ends the process with 1.
// @spec DIST-SYNC-028, DIST-SYNC-020, DIST-TEST-008
func TestAProcessWhoseDirectoryIsRefusedDoesNotStart(t *testing.T) {
	n := newNode(t)
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n.env["WHALEWATCH_SNAPSHOT_DIR"] = filepath.Join(file, "snapshots") // under a file
	r := n.start(t, n.env)
	if code := r.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if n := len(r.log.Named(t, "service.refused")); n != 1 {
		t.Errorf("%d service.refused lines: %s", n, r.log.Text())
	}
}

// Held for the test of the lock itself: another descriptor's lock on the file is
// what the process sees.
// @spec DIST-SYNC-030, DIST-TEST-008
func TestALockHeldByAnotherProcessRefusesTheStart(t *testing.T) {
	n := newNode(t)
	if err := os.MkdirAll(n.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(n.dir, ".sync.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	r := n.start(t, n.env)
	if code := r.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := r.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SNAPSHOT_DIR" {
		t.Errorf("service.refused %v", refused)
	}
}
