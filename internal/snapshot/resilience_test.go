package snapshot_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

func floorOf(t *testing.T, n *snapshottest.Node) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(n.Dir, ".floor"))
	if err != nil {
		t.Fatalf("the floor: %v", err)
	}
	return strings.TrimSpace(string(data))
}

// A floor file that a crash left empty, or that is not a number, does not stop the
// node: it is logged, and the floor is what the snapshots on the node say it was.
//
// @spec DIST-SYNC-024, DIST-TEST-002
func TestADamagedFloorFileIsRecoveredFromTheNodesSnapshots(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "not a number": "soon\n", "negative": "-4\n"} {
		t.Run(name, func(t *testing.T) {
			w, n, first := synced(t, snapshottest.NodeOptions{})
			m, _ := w.Manifest()
			if err := os.WriteFile(filepath.Join(n.Dir, ".floor"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			n = nodeWith(n)
			startNode(t, n)
			if got := syncFailures(t, n); !slices.Equal(got, []string{"INTERNAL_ERROR"}) {
				t.Fatalf("failures %v", got)
			}
			if got := floorOf(t, n); got != strconv.FormatInt(m.Sequence, 10) {
				t.Fatalf("the floor is %q, want %d", got, m.Sequence)
			}
			if n.Current() != first {
				t.Fatalf("current %q", n.Current())
			}
			// An older snapshot is still refused.
			w.Forge(snapshottest.Forgery{Mutate: func(f *snapshot.Manifest) { f.Sequence = m.Sequence - 1 }})
			tick(t, n)
			if got := nodeReasons(t, n); !slices.Equal(got, []string{"SNAPSHOT_NOT_NEWER"}) {
				t.Fatalf("rejections %v", got)
			}
		})
	}
	t.Run("a floor file that cannot be read stops the start", func(t *testing.T) {
		_, n, _ := synced(t, snapshottest.NodeOptions{})
		floor := filepath.Join(n.Dir, ".floor")
		if err := os.Remove(floor); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(floor, 0o755); err != nil {
			t.Fatal(err)
		}
		n = nodeWith(n)
		if err := n.Syncer.Start(ctx); err == nil {
			t.Fatal("the node started")
		}
	})
}

// The floor is raised to a snapshot a listed key signed, and never to one that no
// listed key did.
//
// @spec DIST-SYNC-024
func TestTheFloorIsRaisedOnlyFromSnapshotsAListedKeySigned(t *testing.T) {
	w, n, _ := synced(t, snapshottest.NodeOptions{})
	m, _ := w.Manifest()
	if err := os.Remove(filepath.Join(n.Dir, ".floor")); err != nil {
		t.Fatal(err)
	}
	w.NodeKeys = []snapshottest.Key{snapshottest.NewKey(t, "key-2")}
	n = nodeWith(n)
	startNode(t, n)
	if _, err := os.Stat(filepath.Join(n.Dir, ".floor")); !os.IsNotExist(err) {
		t.Fatalf("a floor was written from a snapshot of an unlisted key: %q", floorOf(t, n))
	}
	w.NodeKeys = []snapshottest.Key{w.Key}
	n = nodeWith(n)
	startNode(t, n)
	if got := floorOf(t, n); got != strconv.FormatInt(m.Sequence, 10) {
		t.Fatalf("the floor is %q, want %d", got, m.Sequence)
	}
}

// slowStore serves the store's objects, and blocks where a test says, until the
// request is abandoned.
type slowStore struct {
	snapshot.Reader
	block func(key string) bool
}

type blockedBody struct {
	ctx    context.Context
	closed chan struct{}
}

func (b *blockedBody) Read([]byte) (int, error) {
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-b.closed:
		return 0, errors.New("closed")
	}
}

func (b *blockedBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func (s *slowStore) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	if s.block(key) {
		return &blockedBody{ctx: ctx, closed: make(chan struct{})}, snapshot.Object{Key: key}, nil
	}
	return s.Reader.Get(ctx, key)
}

// A store that stops answering does not hold the sync: the request is abandoned,
// logged as the store's failure, and the rest of the tick goes on.
//
// @spec DIST-SYNC-034, DIST-TEST-002
func TestAStoreThatStopsAnsweringIsAbandoned(t *testing.T) {
	for name, block := range map[string]func(key string) bool{
		"the pointer":            func(key string) bool { return key == snapshot.PointerKey },
		"a manifest":             func(key string) bool { return strings.HasSuffix(key, "manifest.json") },
		"a signature":            func(key string) bool { return strings.HasSuffix(key, ".sig") },
		"an archive that stalls": func(key string) bool { return strings.HasPrefix(key, "databases/trivy/") },
	} {
		t.Run(name, func(t *testing.T) {
			w, n, first := synced(t, snapshottest.NodeOptions{})
			second := publishNext(t, w)
			blocking := true
			n.Config.Store = &slowStore{Reader: w.Store, block: func(key string) bool { return blocking && block(key) }}
			n.Config.CallTimeout, n.Config.StallLimit = 100*time.Millisecond, 100*time.Millisecond
			n = nodeWith(n)
			stray := filepath.Join(n.Dir, "20261209T000000Z-00000000")
			if err := os.MkdirAll(stray, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stray, pin.LockName), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			tickFails(t, n)
			if took := time.Since(began); took > 20*time.Second {
				t.Fatalf("the tick took %v", took)
			}
			if got := syncFailures(t, n); !slices.Equal(got, []string{"STORAGE_UNAVAILABLE"}) {
				t.Fatalf("failures %v", got)
			}
			if n.Current() != first {
				t.Fatalf("current %q", n.Current())
			}
			idle(t, n)
			if slices.Contains(n.Snapshots(), filepath.Base(stray)) {
				t.Error("the tick did not go on to remove what nothing holds")
			}
			// When the store answers again the snapshot is taken.
			blocking = false
			n.Clock.Advance(time.Hour)
			tick(t, n)
			if n.Current() != second {
				t.Fatalf("current %q, want %s", n.Current(), second)
			}
		})
	}
}

// A store with no pointer is said, once and then hourly, and is not the same as a
// store that cannot be read.
//
// @spec DIST-SYNC-035, DIST-OBS-002, DIST-TEST-002, OBS-DATA-004
func TestAStoreWithNoPointerIsLoggedOnceAnHour(t *testing.T) {
	w := snapshottest.NewWorld(t)
	n := w.NewNode(snapshottest.NodeOptions{})
	startNode(t, n)
	for range 5 {
		tick(t, n)
		n.Clock.Advance(time.Minute)
	}
	if got := syncFailures(t, n); !slices.Equal(got, []string{"SNAPSHOT_NOT_PUBLISHED"}) {
		t.Fatalf("failures %v", got)
	}
	n.Clock.Advance(56 * time.Minute)
	tick(t, n)
	if got := syncFailures(t, n); len(got) != 2 || got[1] != "SNAPSHOT_NOT_PUBLISHED" {
		t.Fatalf("failures after an hour %v", got)
	}
	failed := n.Log.Named(t, "db.sync.failed")
	if failed[0]["node"] != "node-1" {
		t.Errorf("event %v", failed[0])
	}
	if _, ok := failed[0]["snapshot_id"]; ok {
		t.Errorf("an absent pointer names a snapshot: %v", failed[0])
	}

	// A store that cannot be read is another failure.
	w.Store.Fail = func(op, key string) error { return errors.New("NoSuchBucket") }
	n.Clock.Advance(time.Minute)
	tickFails(t, n)
	if got := syncFailures(t, n); len(got) != 3 || got[2] != "STORAGE_UNAVAILABLE" {
		t.Fatalf("failures %v", got)
	}
	w.Store.Fail = nil

	// Once there is a pointer it is taken, and its absence later is said anew.
	w.Publish()
	tick(t, n)
	if n.Current() != w.Pointer().ID {
		t.Fatalf("current %q", n.Current())
	}
}

func tamper(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tampered"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// Files that were linked from a snapshot on the node and failed the verification
// are damaged on this node: the next try fetches that database from the store.
//
// @spec DIST-SYNC-032, DIST-TEST-004
func TestADamagedLinkSourceIsNotLinkedAgain(t *testing.T) {
	w, n, first := synced(t, snapshottest.NodeOptions{})
	tamper(t, filepath.Join(n.Dir, first, "grype/6/vulnerability.db"))
	second := publishNext(t, w) // only Trivy changes, so Grype's files are linked
	tick(t, n)
	if n.Current() != first || !slices.Equal(nodeReasons(t, n), []string{"CHECKSUM_MISMATCH"}) {
		t.Fatalf("current %q, rejections %v", n.Current(), nodeReasons(t, n))
	}
	if got := n.Log.Named(t, "db.snapshot.rejected")[0]["database"]; got != "grype" {
		t.Errorf("the rejection names %v, want grype", got)
	}
	w.Store.ResetCounts()
	n.Clock.Advance(2 * time.Minute)
	tick(t, n)
	if n.Current() != second {
		t.Fatalf("current %q, want %s; rejections %v", n.Current(), second, nodeReasons(t, n))
	}
	m, _ := w.Manifest()
	var grype string
	for _, d := range m.Databases {
		if d.Name == "grype" {
			grype = snapshot.DatabaseKey(d.Name, d.SHA256)
		}
	}
	if w.Store.Gets[grype] != 1 {
		t.Errorf("the damaged database was fetched %d times, want once", w.Store.Gets[grype])
	}
	idle(t, n)
}

// A verified snapshot on the node that fails its second verification is logged,
// is no longer taken as verified, and is removed.
//
// @spec DIST-SYNC-033, DIST-SYNC-025, DIST-SYNC-018
func TestADamagedSnapshotOnTheNodeIsRetired(t *testing.T) {
	t.Run("one the pointer names is built again", func(t *testing.T) {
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
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
		tamper(t, filepath.Join(n.Dir, second, "trivy/db/trivy.db"))
		failing = false
		w.Store.ResetCounts()
		n.Clock.Advance(time.Hour)
		tick(t, n)
		if got := nodeReasons(t, n); !slices.Equal(got, []string{"CHECKSUM_MISMATCH"}) {
			t.Fatalf("rejections %v", got)
		}
		rejected := n.Log.Named(t, "db.snapshot.rejected")[0]
		if rejected["snapshot_id"] != second || rejected["database"] != "trivy" {
			t.Errorf("rejection %v", rejected)
		}
		if n.Current() != second || w.Store.ArchiveGets() == 0 {
			t.Fatalf("current %q, %d archives downloaded", n.Current(), w.Store.ArchiveGets())
		}
		data, err := os.ReadFile(filepath.Join(n.Dir, second, "trivy/db/trivy.db"))
		if err != nil || strings.HasSuffix(string(data), "tampered") {
			t.Fatalf("the damaged file is still in the snapshot: %v", err)
		}
		idle(t, n)
	})
	t.Run("one found by the repair is taken out of use", func(t *testing.T) {
		_, n, first := synced(t, snapshottest.NodeOptions{})
		tamper(t, filepath.Join(n.Dir, first, "grype/6/vulnerability.db"))
		if err := os.Remove(filepath.Join(n.Dir, "current")); err != nil {
			t.Fatal(err)
		}
		n = nodeWith(n)
		startNode(t, n)
		if n.Current() != "" || slices.Contains(n.Snapshots(), first) {
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
		if got := nodeReasons(t, n); !slices.Equal(got, []string{"CHECKSUM_MISMATCH"}) {
			t.Fatalf("rejections %v", got)
		}
		if removed := n.Log.Named(t, "db.snapshot.removed"); len(removed) != 1 || removed[0]["snapshot_id"] != first {
			t.Fatalf("removed events %v", removed)
		}
		if got := syncFailures(t, n); len(got) != 0 {
			t.Errorf("a damaged snapshot is also logged as a failed sync: %v", got)
		}
	})
	t.Run("one a scan holds stays until it is released, and is not used", func(t *testing.T) {
		_, n, first := synced(t, snapshottest.NodeOptions{})
		held, err := pin.Pin(n.Dir, pin.Options{})
		if err != nil {
			t.Fatal(err)
		}
		tamper(t, filepath.Join(n.Dir, first, "grype/6/vulnerability.db"))
		if err := os.Remove(filepath.Join(n.Dir, "current")); err != nil {
			t.Fatal(err)
		}
		n = nodeWith(n)
		startNode(t, n)
		if n.Current() != "" || !slices.Contains(n.Snapshots(), first) {
			t.Fatalf("current %q, snapshots %v", n.Current(), n.Snapshots())
		}
		if _, err := os.Stat(filepath.Join(n.Dir, first, pin.VerifiedName)); !os.IsNotExist(err) {
			t.Fatalf("the damaged snapshot is still marked verified: %v", err)
		}
		held.Release()
		tick(t, n)
		if slices.Contains(n.Snapshots(), first) {
			t.Fatalf("the released snapshot is still there: %v", n.Snapshots())
		}
	})
}

func aliveAt(t *testing.T, n *snapshottest.Node) time.Time {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(n.Dir, snapshot.AliveName))
	if err != nil {
		t.Fatalf("the liveness file: %v", err)
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("the liveness file holds %q", data)
	}
	return at
}

// A running sync writes the time as it works, so that one that holds its lock and
// has stopped moving can be told from one that is at work.
//
// @spec DIST-SYNC-036, DIST-SYNC-031
func TestTheSyncWritesTheTimeAsItWorks(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	n := w.NewNode(snapshottest.NodeOptions{})
	if snapshot.SyncAlive(n.Dir, time.Minute, n.Clock.Now()) {
		t.Fatal("a sync that never ran is alive")
	}
	startNode(t, n)
	if at := aliveAt(t, n); !at.Equal(n.Clock.Now()) {
		t.Fatalf("written at %v at the start, want %v", at, n.Clock.Now())
	}

	// During a tick: at its start, as bytes move but no more than every ten
	// seconds, and at its end.
	var during []time.Time
	n.Config.Platform.Fault = func(step string) error {
		switch step {
		case "download:grype":
			during = append(during, aliveAt(t, n))
			n.Clock.Advance(4 * time.Second)
		case "download:trivy":
			during = append(during, aliveAt(t, n)) // 4 seconds on: not written again
			n.Clock.Advance(7 * time.Second)
		case "verify":
			during = append(during, aliveAt(t, n)) // 11 seconds on: written as trivy's bytes moved
			n.Clock.Advance(30 * time.Second)
		case "flush":
			during = append(during, aliveAt(t, n)) // written as the verification read
		}
		return nil
	}
	n = nodeWith(n)
	n.Clock.Advance(time.Minute)
	begin := n.Clock.Now()
	tick(t, n)
	want := []time.Time{begin, begin, begin.Add(11 * time.Second), begin.Add(41 * time.Second)}
	if !slices.EqualFunc(during, want, func(a, b time.Time) bool { return a.Equal(b) }) {
		t.Fatalf("written at %v during the tick, want %v", during, want)
	}
	n.Clock.Advance(time.Second)
	n.Config.Platform.Fault = nil
	n = nodeWith(n)
	tick(t, n)
	if at := aliveAt(t, n); !at.Equal(n.Clock.Now()) {
		t.Fatalf("written at %v at the end of a tick, want %v", at, n.Clock.Now())
	}

	// How old the file may be: ten minutes, or five intervals when that is longer.
	last := n.Clock.Now()
	for _, c := range []struct {
		interval time.Duration
		after    time.Duration
		alive    bool
	}{
		{time.Minute, 10 * time.Minute, true},
		{time.Minute, 10*time.Minute + time.Second, false},
		{10 * time.Second, 9 * time.Minute, true},
		{5 * time.Minute, 25 * time.Minute, true},
		{5 * time.Minute, 25*time.Minute + time.Second, false},
	} {
		if got := snapshot.SyncAlive(n.Dir, c.interval, last.Add(c.after)); got != c.alive {
			t.Errorf("interval %v, %v after the last write: alive %v, want %v", c.interval, c.after, got, c.alive)
		}
	}
	if err := os.WriteFile(filepath.Join(n.Dir, snapshot.AliveName), []byte("soon"), 0o644); err != nil {
		t.Fatal(err)
	}
	if snapshot.SyncAlive(n.Dir, time.Minute, last) {
		t.Error("a liveness file that holds no time is taken as alive")
	}
}
