package snapshot_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

var ctx = context.Background()

func startNode(t *testing.T, n *snapshottest.Node) {
	t.Helper()
	if err := n.Syncer.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
}

// tick runs a round that must not fail.
func tick(t *testing.T, n *snapshottest.Node) {
	t.Helper()
	if err := n.Syncer.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
}

// tickFails runs a round in which a sync fails, which is logged as db.sync.failed.
func tickFails(t *testing.T, n *snapshottest.Node) {
	t.Helper()
	if err := n.Syncer.Tick(ctx); err == nil {
		t.Fatal("the tick did not fail")
	}
}

// synced is a world with one snapshot published and a node that has activated it.
func synced(t *testing.T, o snapshottest.NodeOptions) (*snapshottest.World, *snapshottest.Node, string) {
	t.Helper()
	w := snapshottest.NewWorld(t)
	w.Publish()
	n := w.NewNode(o)
	startNode(t, n)
	tick(t, n)
	id := w.Pointer().ID
	if n.Current() != id {
		t.Fatalf("the node is on %q, want %s", n.Current(), id)
	}
	return w, n, id
}

// publishNext moves the world on and publishes a snapshot with a newer Trivy database.
func publishNext(t *testing.T, w *snapshottest.World) string {
	t.Helper()
	w.Clock.Advance(time.Hour)
	w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
	return w.Publish().SnapshotID
}

func nodeReasons(t *testing.T, n *snapshottest.Node) []string {
	t.Helper()
	var out []string
	for _, e := range n.Log.Named(t, "db.snapshot.rejected") {
		out = append(out, e["reason_code"].(string))
	}
	return out
}

func syncFailures(t *testing.T, n *snapshottest.Node) []string {
	t.Helper()
	var out []string
	for _, e := range n.Log.Named(t, "db.sync.failed") {
		out = append(out, e["error_code"].(string))
	}
	return out
}

func idle(t *testing.T, n *snapshottest.Node) {
	t.Helper()
	if left := n.Names(pin.IncomingDir); len(left) != 0 {
		t.Errorf("%s holds %v", pin.IncomingDir, left)
	}
	if left := n.Names(pin.DeletingDir); len(left) != 0 {
		t.Errorf("%s holds %v", pin.DeletingDir, left)
	}
}

// A node with nothing makes the published snapshot current, with the layout the
// scanners read and nothing a worker could write.
//
// @spec DIST-SYNC-001, DIST-SYNC-010, DIST-SYNC-012, DIST-SYNC-013, DIST-SYNC-014, DIST-SNAP-001, DIST-SNAP-010, DIST-SEC-005, OBS-DATA-005
func TestTheFirstSnapshotIsActivated(t *testing.T) {
	w, n, id := synced(t, snapshottest.NodeOptions{})
	m, raw := w.Manifest()
	idle(t, n)

	root := filepath.Join(n.Dir, id)
	for _, d := range m.Databases {
		for _, f := range d.Files {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
			if err != nil || snapshottest.Sum(data) != f.SHA256 || int64(len(data)) != f.Size {
				t.Errorf("%s: %v", f.Path, err)
			}
		}
	}
	for name, content := range map[string][]byte{
		pin.ManifestName:          raw,
		pin.ManifestName + ".sig": w.Store.Raw(snapshot.SignatureKey(id)),
		pin.LockName:              {},
		pin.VerifiedName:          nil,
	} {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if content != nil && string(data) != string(content) {
			t.Errorf("%s differs from the store's", name)
		}
	}
	if info, err := os.Stat(filepath.Join(root, pin.LockName)); err != nil || info.Size() != 0 {
		t.Errorf("the lock file: %v", err)
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if info, err := d.Info(); err != nil || info.Mode().Perm()&0o222 != 0 {
			t.Errorf("%s is writable (%v)", path, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(n.Dir, "current")); err != nil || filepath.Base(target) != id {
		t.Errorf("current -> %q, %v", target, err)
	}

	activated := n.Log.Named(t, "db.snapshot.activated")
	if len(activated) != 1 || activated[0]["snapshot_id"] != id || activated[0]["node"] != "node-1" {
		t.Fatalf("activated events %v", activated)
	}
	if _, ok := activated[0]["previous_snapshot_id"]; ok {
		t.Error("the first snapshot has a previous one")
	}

	// A worker can pin it.
	p, err := pin.Pin(n.Dir, pin.Options{MaxAge: 48 * time.Hour})
	if err != nil || p.ID != id {
		t.Fatalf("pin: %+v, %v", p, err)
	}
	p.Release()

	// A second round finds nothing to do.
	w.Store.ResetCounts()
	events := len(n.Log.Events(t))
	tick(t, n)
	if w.Store.ArchiveGets() != 0 || len(n.Log.Events(t)) != events {
		t.Errorf("the second round downloaded %d archives and logged %d lines", w.Store.ArchiveGets(), len(n.Log.Events(t))-events)
	}
}

// An update downloads only the databases that changed and links the others to the
// files the node already holds.
//
// @spec DIST-SYNC-006, DIST-SYNC-009, DIST-SYNC-014, DIST-TEST-004
func TestAnUpdateTakesOnlyWhatChanged(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{})
	held, err := pin.Pin(n.Dir, pin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	second := publishNext(t, w)
	w.Store.ResetCounts()
	tick(t, n)

	if n.Current() != second || w.Store.ArchiveGets() != 1 {
		t.Fatalf("current %s, %d archives downloaded", n.Current(), w.Store.ArchiveGets())
	}
	same := func(path string) bool {
		a, errA := os.Stat(filepath.Join(n.Dir, first, path))
		b, errB := os.Stat(filepath.Join(n.Dir, second, path))
		if errA != nil || errB != nil {
			t.Fatalf("%s: %v, %v", path, errA, errB)
		}
		return os.SameFile(a, b)
	}
	if !same("grype/6/vulnerability.db") || !same("trivy/java-db/trivy-java.db") {
		t.Error("the unchanged databases are not linked")
	}
	if same("trivy/db/trivy.db") {
		t.Error("the changed database is linked")
	}
	if activated := n.Log.Named(t, "db.snapshot.activated"); len(activated) != 2 || activated[1]["previous_snapshot_id"] != first {
		t.Errorf("activated events %v", activated)
	}
}

// When files cannot be linked they are copied, and the snapshot is the same.
//
// @spec DIST-SYNC-021, DIST-TEST-004
func TestFilesAreCopiedWhenTheyCannotBeLinked(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{Platform: snapshot.Platform{
		Link: func(oldname, newname string) error { return errors.New("too many links") },
	}})
	held, err := pin.Pin(n.Dir, pin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	second := publishNext(t, w)
	w.Store.ResetCounts()
	tick(t, n)
	if n.Current() != second || w.Store.ArchiveGets() != 1 {
		t.Fatalf("current %s, %d archives downloaded", n.Current(), w.Store.ArchiveGets())
	}
	a, _ := os.Stat(filepath.Join(n.Dir, first, "grype/6/vulnerability.db"))
	b, _ := os.Stat(filepath.Join(n.Dir, second, "grype/6/vulnerability.db"))
	if a == nil || b == nil || os.SameFile(a, b) {
		t.Fatal("the files are not copies")
	}
}

// A pointer or manifest that fails a check is logged and ignored, and the node stays
// on what it has.
//
// @spec DIST-SYNC-002, DIST-SYNC-003, DIST-SYNC-004, DIST-SYNC-005
func TestWhatTheNodeRejects(t *testing.T) {
	other := snapshottest.Key{}
	cases := []struct {
		name   string
		reason string // "-" when any reason will do
		forge  func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery
	}{
		{"a manifest whose signature does not verify", "SIGNATURE_INVALID", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{BadSignature: true}
		}},
		{"a key that is not in the list", "KEY_UNKNOWN", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Key: &other}
		}},
		{"a pointer whose signature does not verify", "SIGNATURE_INVALID", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Pointer: func(p *snapshot.Pointer) { p.Sequence++ }}
		}},
		{"a pointer that names another manifest digest", "-", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Pointer: func(p *snapshot.Pointer) {
				*p = snapshot.NewPointer(w.Key.Private, w.Key.ID, p.ID, p.Sequence, strings.Repeat("0", 64))
			}}
		}},
		{"a pointer whose ID is not the manifest's", "-", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Pointer: func(p *snapshot.Pointer) {
				// The manifest is stored where the pointer says, but is not the one the ID names.
				fake := "20261209T000000Z-00000000"
				w.Store.Set(snapshot.ManifestKey(fake), w.Store.Raw(snapshot.ManifestKey(p.ID)))
				w.Store.Set(snapshot.SignatureKey(fake), w.Store.Raw(snapshot.SignatureKey(p.ID)))
				*p = snapshot.NewPointer(w.Key.Private, w.Key.ID, fake, p.Sequence, p.ManifestSHA256)
			}}
		}},
		{"the sequence of the current snapshot", "SNAPSHOT_NOT_NEWER", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.Sequence = m.Sequence; f.Tools.Grype = "other" }}
		}},
		{"a lower sequence", "SNAPSHOT_NOT_NEWER", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.Sequence = m.Sequence - 10 }}
		}},
		{"a publication time in the future", "SNAPSHOT_FROM_FUTURE", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.PublishedAt = n.Clock.Now().Add(10 * time.Minute) }}
		}},
		{"a build time in the future", "SNAPSHOT_FROM_FUTURE", func(w *snapshottest.World, n *snapshottest.Node, m snapshot.Manifest) snapshottest.Forgery {
			return snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.Databases[1].Built = n.Clock.Now().Add(10 * time.Minute) }}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			other = snapshottest.NewKey(t, "key-9")
			w, n, first := synced(t, snapshottest.NodeOptions{})
			m, _ := w.Manifest()
			w.Forge(c.forge(w, n, m))
			w.Store.ResetCounts()
			tick(t, n)
			if n.Current() != first || len(n.Snapshots()) != 1 || w.Store.ArchiveGets() != 0 {
				t.Fatalf("the node is on %s with %v, %d archives downloaded", n.Current(), n.Snapshots(), w.Store.ArchiveGets())
			}
			idle(t, n)
			got := nodeReasons(t, n)
			if len(got) != 1 || (c.reason != "-" && got[0] != c.reason) {
				t.Fatalf("rejections %v, want %s", got, c.reason)
			}
			if c.reason == "SIGNATURE_INVALID" || c.reason == "KEY_UNKNOWN" || c.reason == "SNAPSHOT_NOT_NEWER" {
				if _, ok := n.Log.Named(t, "db.snapshot.rejected")[0]["database"]; ok {
					t.Error("a rejection that is not about a database names one")
				}
			}
		})
	}

	t.Run("a publication time 4 minutes ahead is within the tolerance", func(t *testing.T) {
		w, n, _ := synced(t, snapshottest.NodeOptions{})
		id := w.Forge(snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.PublishedAt = n.Clock.Now().Add(4 * time.Minute) }})
		tick(t, n)
		if n.Current() != id {
			t.Fatalf("the node is on %s, rejections %v", n.Current(), nodeReasons(t, n))
		}
	})
	t.Run("a node whose clock runs behind rejects every snapshot", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		w.Clock.Advance(30 * time.Minute)
		w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
		w.Publish()
		n.Clock.Advance(-10 * time.Minute)
		tick(t, n)
		if n.Current() != first || !slices.Equal(nodeReasons(t, n), []string{"SNAPSHOT_FROM_FUTURE"}) {
			t.Fatalf("the node is on %s, rejections %v", n.Current(), nodeReasons(t, n))
		}
	})
}

// The age of a database is never a reason for a node to reject or skip a snapshot.
//
// @spec DIST-SYNC-007
func TestAgeIsNeverReasonToRejectASnapshot(t *testing.T) {
	old := func(w *snapshottest.World) snapshottest.Forgery {
		built := w.Clock.Now().Add(-100 * time.Hour)
		dbs := map[string]snapshot.Database{}
		archives := map[string][]byte{}
		for _, name := range snapshot.Names() {
			d, archive, _ := snapshottest.BuildDatabase(t, name, snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{}, built)
			dbs[name], archives[name] = d, archive
		}
		return snapshottest.Forgery{Databases: dbs, Archives: archives}
	}
	t.Run("a node with no snapshot", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		id := w.Forge(old(w))
		n := w.NewNode(snapshottest.NodeOptions{})
		startNode(t, n)
		tick(t, n)
		if n.Current() != id {
			t.Fatalf("the node is on %q, rejections %v, failures %v", n.Current(), nodeReasons(t, n), syncFailures(t, n))
		}
	})
	t.Run("a node with a snapshot", func(t *testing.T) {
		w, n, _ := synced(t, snapshottest.NodeOptions{})
		id := w.Forge(old(w))
		tick(t, n)
		if n.Current() != id {
			t.Fatalf("the node is on %q, rejections %v, failures %v", n.Current(), nodeReasons(t, n), syncFailures(t, n))
		}
	})
}

// A snapshot that was built and verified but not made current is made current from
// the node's own files, without a download.
//
// @spec DIST-SYNC-025, DIST-SYNC-014
func TestAVerifiedSnapshotIsActivatedFromTheNodesFiles(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{})
	second := publishNext(t, w)
	failing := true
	n.Config.Platform.Fault = func(step string) error {
		if failing && step == "link" {
			return errors.New("crash")
		}
		return nil
	}
	n = nodeWith(n)
	tickFails(t, n)
	if n.Current() != first || !slices.Contains(n.Snapshots(), second) {
		t.Fatalf("current %s, snapshots %v", n.Current(), n.Snapshots())
	}
	failing = false
	w.Store.ResetCounts()
	n.Clock.Advance(time.Hour)
	tick(t, n)
	if n.Current() != second || w.Store.ArchiveGets() != 0 {
		t.Fatalf("current %s, %d archives downloaded", n.Current(), w.Store.ArchiveGets())
	}
}

// nodeWith makes a node sync from a node's config, with the same directory.
func nodeWith(n *snapshottest.Node) *snapshottest.Node {
	cfg := n.Config
	n.Syncer = snapshot.NewSyncer(cfg)
	return n
}

// The node checks for room before it builds, counting only what it does not hold.
//
// @spec DIST-SYNC-008
func TestTheNodeChecksForRoom(t *testing.T) {
	t.Run("a snapshot that does not fit", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		m, _ := w.Manifest()
		var total int64
		for _, d := range m.Databases {
			total += d.UnpackedSize
		}
		const margin = 1000
		for free, fits := range map[int64]bool{total + margin - 1: false, total + margin: true} {
			w.Store.ResetCounts()
			n := w.NewNode(snapshottest.NodeOptions{DiskMargin: margin, Platform: snapshot.Platform{
				FreeBytes: func(string) (int64, error) { return free, nil },
			}})
			startNode(t, n)
			if fits {
				tick(t, n)
				if n.Current() == "" {
					t.Errorf("free %d: the snapshot was not built", free)
				}
				continue
			}
			tickFails(t, n)
			if n.Current() != "" || w.Store.ArchiveGets() != 0 || !slices.Equal(syncFailures(t, n), []string{"DISK_FULL"}) {
				t.Errorf("free %d: current %q, %d archives, failures %v", free, n.Current(), w.Store.ArchiveGets(), syncFailures(t, n))
			}
			idle(t, n)
		}
	})
	t.Run("only what the node does not hold is counted", func(t *testing.T) {
		w, n, _ := synced(t, snapshottest.NodeOptions{})
		publishNext(t, w)
		m, _ := w.Manifest()
		var trivy int64
		for _, d := range m.Databases {
			if d.Name == "trivy" {
				trivy = d.UnpackedSize
			}
		}
		n.Config.Platform.FreeBytes = func(string) (int64, error) { return trivy, nil }
		n.Config.DiskMargin = 0
		n = nodeWith(n)
		tick(t, n)
		if n.Current() != w.Pointer().ID {
			t.Fatalf("the node is on %s: %v", n.Current(), syncFailures(t, n))
		}
	})
	t.Run("a copy that runs out of room", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		publishNext(t, w)
		n.Config.Platform.Link = func(string, string) error { return errors.New("no links") }
		n.Config.Platform.Fault = func(step string) error {
			if step == "copy:grype" {
				return syscall.ENOSPC
			}
			return nil
		}
		n = nodeWith(n)
		tickFails(t, n)
		if n.Current() != first || !slices.Equal(syncFailures(t, n), []string{"DISK_FULL"}) {
			t.Fatalf("current %s, failures %v", n.Current(), syncFailures(t, n))
		}
		idle(t, n)
	})
}

// A step of a sync that fails leaves nothing behind and the current snapshot as it
// was, and the store's words are not logged.
//
// @spec DIST-SYNC-017, DIST-OBS-002, DIST-OBS-004, DIST-TEST-006
func TestAStepThatFails(t *testing.T) {
	for _, step := range []string{"download:trivy", "verify", "flush", "move"} {
		t.Run(step, func(t *testing.T) {
			w, n, first := synced(t, snapshottest.NodeOptions{})
			second := publishNext(t, w)
			n.Config.Platform.Fault = func(s string) error {
				if s == step {
					return errors.New("SECRET-STEP-TEXT")
				}
				return nil
			}
			n = nodeWith(n)
			tickFails(t, n)
			if n.Current() != first || slices.Contains(n.Snapshots(), second) {
				t.Fatalf("current %s, snapshots %v", n.Current(), n.Snapshots())
			}
			idle(t, n)
			if got := syncFailures(t, n); !slices.Equal(got, []string{"INTERNAL_ERROR"}) {
				t.Fatalf("failures %v", got)
			}
			if strings.Contains(n.Log.Text(), "SECRET") {
				t.Error("the log holds the error's text")
			}
		})
	}
	t.Run("the store fails", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		publishNext(t, w)
		w.Store.Fail = func(op, key string) error {
			if op == "get" && strings.HasPrefix(key, "databases/") {
				return errors.New("SECRET-S3-TEXT https://bucket.s3.amazonaws.com/?X-Amz-Signature=abc")
			}
			return nil
		}
		tickFails(t, n)
		if n.Current() != first || !slices.Equal(syncFailures(t, n), []string{"STORAGE_UNAVAILABLE"}) {
			t.Fatalf("current %s, failures %v", n.Current(), syncFailures(t, n))
		}
		idle(t, n)
		if strings.Contains(n.Log.Text(), "SECRET") || strings.Contains(n.Log.Text(), "X-Amz") {
			t.Error("the log holds the store's words")
		}
	})
}

// A snapshot that keeps failing is downloaded again after a wait that doubles from
// the sync interval to ten minutes, while the repair, the key check, and the
// staleness log run every round.
//
// @spec DIST-SYNC-017
func TestTheWaitAfterAFailureGrows(t *testing.T) {
	setup := func(t *testing.T, interval time.Duration) (*snapshottest.World, *snapshottest.Node, *[]time.Duration, time.Time) {
		w, n, _ := synced(t, snapshottest.NodeOptions{Interval: interval})
		publishNext(t, w)
		begin := n.Clock.Now()
		var seen []time.Duration
		n.Config.Platform.Fault = func(step string) error {
			if step == "download:trivy" {
				seen = append(seen, n.Clock.Now().Sub(begin))
				return errors.New("down")
			}
			return nil
		}
		return w, nodeWith(n), &seen, begin
	}
	t.Run("a minute", func(t *testing.T) {
		w, n, seen, _ := setup(t, time.Minute)
		for range 80 { // 40 minutes in steps of 30 seconds
			_ = n.Syncer.Tick(ctx) //nolint:errcheck // failures are what this test counts
			n.Clock.Advance(30 * time.Second)
		}
		var want []time.Duration
		for _, m := range []int{0, 1, 3, 7, 15, 25, 35} {
			want = append(want, time.Duration(m)*time.Minute)
		}
		if !slices.Equal(*seen, want) {
			t.Fatalf("downloads tried at %v, want %v", *seen, want)
		}

		// A new snapshot is tried at once.
		publishNext(t, w)
		_ = n.Syncer.Tick(ctx) //nolint:errcheck // the download fails
		if len(*seen) != len(want)+1 {
			t.Fatalf("the new snapshot was not tried at once: %v", *seen)
		}
	})
	t.Run("an interval longer than ten minutes", func(t *testing.T) {
		_, n, seen, _ := setup(t, 15*time.Minute)
		for range 8 {
			_ = n.Syncer.Tick(ctx) //nolint:errcheck // failures are what this test counts
			n.Clock.Advance(5 * time.Minute)
		}
		if want := []time.Duration{0, 15 * time.Minute, 30 * time.Minute}; !slices.Equal(*seen, want) {
			t.Fatalf("downloads tried at %v, want %v", *seen, want)
		}
	})
	t.Run("the repair and the key check go on", func(t *testing.T) {
		w, n, seen, _ := setup(t, time.Minute)
		_ = n.Syncer.Tick(ctx) //nolint:errcheck // the first failure
		stray := filepath.Join(n.Dir, pin.IncomingDir, "stray")
		if err := os.MkdirAll(stray, 0o700); err != nil {
			t.Fatal(err)
		}
		n.Clock.Advance(30 * time.Second)
		tick(t, n) // in the wait: no download
		if len(*seen) != 1 {
			t.Fatalf("downloads %v", *seen)
		}
		if _, err := os.Stat(stray); !os.IsNotExist(err) {
			t.Error("the repair did not run during the wait")
		}
		w.NodeKeys = nil
		n.Clock.Advance(30 * time.Second)
		w.NodeKeys = []snapshottest.Key{snapshottest.NewKey(t, "key-2")}
		_ = n.Syncer.Tick(ctx) //nolint:errcheck // a download may be tried
		if n.Current() != "" {
			t.Error("the key check did not run during the wait")
		}
	})
}

// A node that is stopped and started again repairs what a crash left, and raises its
// floor to the snapshot that is current.
//
// @spec DIST-SYNC-018, DIST-SYNC-024, DIST-SYNC-014, DIST-SYNC-003, DIST-SYNC-025
func TestRepairAfterACrash(t *testing.T) {
	t.Run("a directory left in the incoming directory", func(t *testing.T) {
		_, n, first := synced(t, snapshottest.NodeOptions{})
		stray := filepath.Join(n.Dir, pin.IncomingDir, "20261209T000000Z-deadbeef")
		if err := os.MkdirAll(stray, 0o700); err != nil {
			t.Fatal(err)
		}
		startNode(t, nodeWith(n))
		if _, err := os.Stat(stray); !os.IsNotExist(err) || n.Current() != first {
			t.Fatalf("the directory was not removed, or current is %s", n.Current())
		}
	})
	t.Run("a current that is dangling, or outside, or not verified", func(t *testing.T) {
		for name, damage := range map[string]func(n *snapshottest.Node, id string){
			"dangling": func(n *snapshottest.Node, id string) {
				if err := os.RemoveAll(filepath.Join(n.Dir, id)); err != nil {
					t.Fatal(err)
				}
			},
			"outside": func(n *snapshottest.Node, id string) {
				outside := t.TempDir()
				_ = os.Remove(filepath.Join(n.Dir, "current"))
				if err := os.Symlink(outside, filepath.Join(n.Dir, "current")); err != nil {
					t.Fatal(err)
				}
			},
			"not verified": func(n *snapshottest.Node, id string) {
				dir := filepath.Join(n.Dir, id)
				_ = os.Chmod(dir, 0o755)
				if err := os.Remove(filepath.Join(dir, pin.VerifiedName)); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				w, n, first := synced(t, snapshottest.NodeOptions{})
				damage(n, first)
				n = nodeWith(n)
				startNode(t, n)
				if name == "outside" {
					// The snapshot itself is whole: it is verified again and put back.
					if n.Current() != first {
						t.Fatalf("current %q, want the snapshot that is still on the node", n.Current())
					}
				} else {
					if n.Current() != "" {
						t.Fatalf("current %q is not valid", n.Current())
					}
					if _, err := pin.Pin(n.Dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
						t.Fatalf("pin: %v", err)
					}
				}
				// Whatever the node has, a newer snapshot is taken.
				next := publishNext(t, w)
				tick(t, n)
				if n.Current() != next {
					t.Fatalf("current %q, want %s", n.Current(), next)
				}
			})
		}
	})
	t.Run("a snapshot moved into place but never linked, with the store out of reach", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		n := w.NewNode(snapshottest.NodeOptions{})
		n.Config.Platform.Fault = func(step string) error {
			if step == "link" {
				return errors.New("crash")
			}
			return nil
		}
		n = nodeWith(n)
		startNode(t, n)
		tickFails(t, n)
		id := w.Pointer().ID
		if n.Current() != "" || !slices.Contains(n.Snapshots(), id) {
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
		w.Store.Fail = func(op, key string) error { return errors.New("the store is out of reach") }
		n.Config.Platform.Fault = nil
		n = nodeWith(n)
		startNode(t, n)
		if n.Current() != id {
			t.Fatalf("current %q after the restart", n.Current())
		}
	})
	t.Run("a floor that could not be written leaves current as it was", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		second := publishNext(t, w)
		n.Config.Platform.Fault = func(step string) error {
			if step == "floor" {
				return errors.New("crash")
			}
			return nil
		}
		n = nodeWith(n)
		tickFails(t, n)
		if n.Current() != first || !slices.Contains(n.Snapshots(), second) {
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
		n.Config.Platform.Fault = nil
		n = nodeWith(n)
		startNode(t, n)

		// The start raised the floor to the snapshot that is on the node, so a validly
		// signed snapshot between the two sequences does not pass a stale floor.
		firstManifest := func() snapshot.Manifest {
			m, err := snapshot.DecodeManifest(w.Store.Raw(snapshot.ManifestKey(first)))
			if err != nil {
				t.Fatal(err)
			}
			return m
		}()
		genuine := w.Store.Raw(snapshot.PointerKey)
		w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { m.Sequence = firstManifest.Sequence + 1 }})
		tick(t, n)
		if n.Current() != first || !slices.Equal(nodeReasons(t, n), []string{"SNAPSHOT_NOT_NEWER"}) {
			t.Fatalf("current %q, rejections %v", n.Current(), nodeReasons(t, n))
		}

		// The snapshot the node began to activate is at the floor, and is finished
		// from the node's own files.
		w.Store.Set(snapshot.PointerKey, genuine)
		w.Store.ResetCounts()
		tick(t, n)
		if n.Current() != second || w.Store.ArchiveGets() != 0 {
			t.Fatalf("current %q, %d archives downloaded", n.Current(), w.Store.ArchiveGets())
		}
	})
	t.Run("the floor is raised before current is linked", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		second := publishNext(t, w)
		m, _ := w.Manifest()
		n.Config.Platform.Fault = func(step string) error {
			if step == "link" {
				return errors.New("crash")
			}
			return nil
		}
		n = nodeWith(n)
		tickFails(t, n)
		floor, err := os.ReadFile(filepath.Join(n.Dir, ".floor"))
		if err != nil || strings.TrimSpace(string(floor)) != strconv.FormatInt(m.Sequence, 10) {
			t.Fatalf("the floor is %q (%v), want %d", floor, err, m.Sequence)
		}
		if n.Current() != first || !slices.Contains(n.Snapshots(), second) {
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
	})
}

// A key that is no longer in the list takes the current snapshot out of use at once,
// and no snapshot already on the node is put back.
//
// @spec DIST-SYNC-019, DIST-SYNC-023, DIST-SYNC-018
func TestARevokedKey(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{})
	held, err := pin.Pin(n.Dir, pin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()

	next := snapshottest.NewKey(t, "key-2")
	w.NodeKeys = []snapshottest.Key{next}
	tick(t, n)
	if n.Current() != "" || !slices.Contains(n.Snapshots(), first) {
		t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
	}
	if _, err := pin.Pin(n.Dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
		t.Fatalf("pin: %v", err)
	}
	if err := pin.Ready(n.Dir); !errors.Is(err, pin.ErrNoSnapshot) {
		t.Fatalf("ready: %v", err)
	}
	// The pointer is still signed by the key that was removed.
	tick(t, n)
	if n.Current() != "" {
		t.Fatal("the node went back to a snapshot signed by a revoked key")
	}
	if got := nodeReasons(t, n); len(got) == 0 || got[len(got)-1] != "KEY_UNKNOWN" {
		t.Errorf("rejections %v", got)
	}

	// The updater signs the next snapshot with the new key. It still lists the old
	// one, whose snapshot it builds on.
	w.UpdaterKeys = []snapshottest.Key{w.Key}
	w.Key = next
	id := publishNext(t, w)
	tick(t, n)
	if n.Current() != id {
		t.Fatalf("current %q, want %s; rejections %v", n.Current(), id, nodeReasons(t, n))
	}

	// At start too.
	w.NodeKeys = []snapshottest.Key{snapshottest.NewKey(t, "key-3")}
	startNode(t, nodeWith(n))
	if n.Current() != "" {
		t.Fatal("start left a snapshot signed by a revoked key")
	}
}

// A snapshot a scan holds is left, logged when it has been held too long, and
// removed once it is released.
//
// @spec DIST-SYNC-015, DIST-SYNC-016, DIST-OBS-003, DIST-PIN-004, DIST-PIN-005, OBS-DATA-005
func TestAHeldSnapshotIsLeftAndThenRemoved(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{HoldLimit: 15 * time.Minute})
	held, err := pin.Pin(n.Dir, pin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	second := publishNext(t, w)
	n.Clock.Advance(time.Hour)
	tick(t, n)
	if n.Current() != second || !slices.Contains(n.Snapshots(), first) {
		t.Fatalf("current %s, snapshots %v", n.Current(), n.Snapshots())
	}
	if _, err := os.Stat(filepath.Join(n.Dir, first, pin.RetiredName)); err != nil {
		t.Fatalf("the retired snapshot has no record of when: %v", err)
	}
	if len(n.Log.Named(t, "db.snapshot.held")) != 0 {
		t.Fatal("a snapshot just retired is logged as held")
	}
	n.Clock.Advance(10 * time.Minute)
	tick(t, n)
	if len(n.Log.Named(t, "db.snapshot.held")) != 0 {
		t.Fatal("a snapshot held for 10 minutes is logged")
	}
	n.Clock.Advance(6 * time.Minute)
	tick(t, n)
	logged := n.Log.Named(t, "db.snapshot.held")
	if len(logged) == 0 || logged[0]["snapshot_id"] != first || logged[0]["node"] != "node-1" || logged[0]["held_minutes"].(float64) < 15 {
		t.Fatalf("held events %v", logged)
	}
	if !slices.Contains(n.Snapshots(), first) {
		t.Fatal("the held snapshot was removed")
	}
	held.Release()
	tick(t, n)
	if slices.Contains(n.Snapshots(), first) {
		t.Fatalf("the released snapshot is still there: %v", n.Snapshots())
	}
	removed := n.Log.Named(t, "db.snapshot.removed")
	if len(removed) != 1 || removed[0]["snapshot_id"] != first {
		t.Fatalf("removed events %v", removed)
	}
	idle(t, n)
}

// A node says when a database of its current snapshot is past its maximum age,
// whether or not the store can be reached.
//
// @spec DIST-SYNC-022, OBS-DATA-006
func TestStaleDatabasesAreLogged(t *testing.T) {
	w, n, id := synced(t, snapshottest.NodeOptions{})
	w.Store.Fail = func(op, key string) error { return errors.New("down") }
	n.Clock.Set(snapshottest.Start.Add(40 * time.Hour))
	n.Syncer.CheckStale()
	if got := n.Log.Named(t, "db.stale"); len(got) != 0 {
		t.Fatalf("fresh databases logged: %v", got)
	}
	n.Clock.Set(snapshottest.Start.Add(45 * time.Hour)) // grype 49h, trivy 48h, java 51h
	n.Syncer.CheckStale()
	got := map[string]float64{}
	for _, e := range n.Log.Named(t, "db.stale") {
		if e["snapshot_id"] != id || e["node"] != "node-1" {
			t.Errorf("event %v", e)
		}
		got[e["database"].(string)] = e["age_hours"].(float64)
	}
	if len(got) != 2 || got["grype"] != 49 || got["trivy-java"] != 51 {
		t.Fatalf("stale databases %v", got)
	}
}

// The node sync will not start where its locks cannot be trusted.
//
// @spec DIST-SYNC-020
func TestTheSyncRefusesToStart(t *testing.T) {
	for name, platform := range map[string]snapshot.Platform{
		"a network filesystem":      {CheckLocal: func(string) error { return errors.New("nfs") }},
		"two filesystems":           {SameFilesystem: func(a, b string) (bool, error) { return false, nil }},
		"locks that do not exclude": {CheckLocks: func(string) error { return errors.New("locks do not exclude") }},
	} {
		t.Run(name, func(t *testing.T) {
			w := snapshottest.NewWorld(t)
			n := w.NewNode(snapshottest.NodeOptions{Platform: platform})
			if err := n.Syncer.Start(ctx); !errors.Is(err, snapshot.ErrRefused) {
				t.Fatalf("start: %v", err)
			}
			refused := n.Log.Named(t, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SNAPSHOT_DIR" {
				t.Fatalf("refused events %v", refused)
			}
		})
	}
	t.Run("a local directory", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		n := w.NewNode(snapshottest.NodeOptions{})
		if err := n.Syncer.Start(ctx); err != nil {
			t.Fatalf("start: %v", err)
		}
		for _, sub := range []string{pin.IncomingDir} {
			if _, err := os.Stat(filepath.Join(n.Dir, sub)); err != nil {
				t.Errorf("%s: %v", sub, err)
			}
		}
	})
}

// A lock file the sync made can be locked by a process that opens it read-only.
//
// @spec DIST-SNAP-010, DIST-PIN-001
func TestTheLockFileTakesAReadOnlyLock(t *testing.T) {
	_, n, id := synced(t, snapshottest.NodeOptions{})
	f, err := os.Open(filepath.Join(n.Dir, id, pin.LockName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatalf("a shared lock on a read-only open: %v", err)
	}
}
