package pin_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

const (
	idOne = "20261209T081500Z-3f9a1c2b"
	idTwo = "20261209T091500Z-91c0d4e2"
)

// makeSnapshot writes a verified snapshot directory with the schemas given and
// makes current name it when current is true.
func makeSnapshot(t *testing.T, dir, id string, schemas map[string]string, current bool) string {
	t.Helper()
	path := filepath.Join(dir, id)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	type db struct {
		Name   string `json:"name"`
		Schema string `json:"schema"`
	}
	var dbs []db
	for name, schema := range schemas {
		dbs = append(dbs, db{name, schema})
	}
	manifest, err := json.Marshal(map[string]any{"databases": dbs})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{pin.ManifestName: manifest, pin.LockName: nil, pin.VerifiedName: nil} {
		if err := os.WriteFile(filepath.Join(path, name), data, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	if current {
		setCurrent(t, dir, id)
	}
	return path
}

func setCurrent(t *testing.T, dir, id string) {
	t.Helper()
	tmp := filepath.Join(dir, ".current.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(id, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, pin.CurrentName)); err != nil {
		t.Fatal(err)
	}
}

var good = map[string]string{"grype": "6.1.10", "trivy": "2", "trivy-java": "1"}

// A pin returns the snapshot's ID, its directory, the maximum age, and a
// function that releases it.
//
// @spec DIST-PIN-001, DIST-PIN-007
func TestPinReturnsTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := makeSnapshot(t, dir, idOne, good, true)
	p, err := pin.Pin(dir, pin.Options{MaxAge: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if p.ID != idOne || p.Path != path || p.MaxAge != 48*time.Hour || p.Release == nil {
		t.Fatalf("pinned %+v", p)
	}
	p.Release() // releasing twice is harmless
}

// @spec DIST-PIN-002, DIST-PIN-006
func TestWhatCannotBePinned(t *testing.T) {
	t.Run("no current", func(t *testing.T) {
		dir := t.TempDir()
		makeSnapshot(t, dir, idOne, good, false)
		if _, err := pin.Pin(dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("pin: %v", err)
		}
		if err := pin.Ready(dir); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("ready: %v", err)
		}
	})
	t.Run("a directory that does not exist", func(t *testing.T) {
		if _, err := pin.Pin(filepath.Join(t.TempDir(), "absent"), pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("pin: %v", err)
		}
	})
	t.Run("not verified", func(t *testing.T) {
		dir := t.TempDir()
		path := makeSnapshot(t, dir, idOne, good, true)
		if err := os.Remove(filepath.Join(path, pin.VerifiedName)); err != nil {
			t.Fatal(err)
		}
		if _, err := pin.Pin(dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("pin: %v", err)
		}
		if err := pin.Ready(dir); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("ready: %v", err)
		}
	})
	t.Run("dangling", func(t *testing.T) {
		dir := t.TempDir()
		setCurrent(t, dir, idOne)
		if _, err := pin.Pin(dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("pin: %v", err)
		}
	})
	t.Run("outside the directory", func(t *testing.T) {
		dir := t.TempDir()
		outside := makeSnapshot(t, t.TempDir(), idOne, good, false)
		if err := os.Symlink(outside, filepath.Join(dir, pin.CurrentName)); err != nil {
			t.Fatal(err)
		}
		if _, err := pin.Pin(dir, pin.Options{}); !errors.Is(err, pin.ErrNoSnapshot) {
			t.Fatalf("pin: %v", err)
		}
	})
	for name, schemas := range map[string]map[string]string{
		"grype schema":               {"grype": "7.0.0", "trivy": "2", "trivy-java": "1"},
		"trivy schema":               {"grype": "6.1.10", "trivy": "3", "trivy-java": "1"},
		"java schema":                {"grype": "6.1.10", "trivy": "2", "trivy-java": "2"},
		"a database that is missing": {"grype": "6.1.10", "trivy": "2"},
	} {
		t.Run("unsupported "+name, func(t *testing.T) {
			dir := t.TempDir()
			makeSnapshot(t, dir, idOne, schemas, true)
			if _, err := pin.Pin(dir, pin.Options{}); !errors.Is(err, pin.ErrUnsupportedSchema) {
				t.Fatalf("pin: %v", err)
			}
			if err := pin.Ready(dir); !errors.Is(err, pin.ErrUnsupportedSchema) {
				t.Fatalf("ready: %v", err)
			}
		})
	}
	t.Run("ready when a pin can be made, holding nothing", func(t *testing.T) {
		dir := t.TempDir()
		makeSnapshot(t, dir, idOne, good, true)
		if err := pin.Ready(dir); err != nil {
			t.Fatal(err)
		}
		if removed, err := pin.Remove(dir, idOne); err != nil || !removed {
			t.Fatalf("ready held the snapshot: removed %v, %v", removed, err)
		}
	})
}

// A pin that loses the snapshot between resolving current and locking it begins
// again, and ends as contended after three tries.
//
// @spec DIST-PIN-001, DIST-PIN-002, DIST-TEST-005
func TestPinRacesWithDeletion(t *testing.T) {
	t.Run("one replacement", func(t *testing.T) {
		dir := t.TempDir()
		makeSnapshot(t, dir, idOne, good, true)
		var calls atomic.Int32
		p, err := pin.Pin(dir, pin.Options{AfterResolve: func() {
			if calls.Add(1) == 1 {
				makeSnapshot(t, dir, idTwo, good, true)
				if removed, err := pin.Remove(dir, idOne); err != nil || !removed {
					t.Errorf("removing the first: %v, %v", removed, err)
				}
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Release()
		if p.ID != idTwo || calls.Load() != 2 {
			t.Fatalf("pinned %s after %d tries", p.ID, calls.Load())
		}
	})
	t.Run("replaced every time", func(t *testing.T) {
		dir := t.TempDir()
		makeSnapshot(t, dir, idOne, good, true)
		var calls atomic.Int32
		ids := []string{idOne, idTwo, "20261209T101500Z-aaaaaaaa", "20261209T111500Z-bbbbbbbb"}
		_, err := pin.Pin(dir, pin.Options{AfterResolve: func() {
			n := int(calls.Add(1))
			makeSnapshot(t, dir, ids[n], good, true)
			if removed, err := pin.Remove(dir, ids[n-1]); err != nil || !removed {
				t.Errorf("removing %s: %v, %v", ids[n-1], removed, err)
			}
		}})
		if !errors.Is(err, pin.ErrContended) || calls.Load() != 3 {
			t.Fatalf("pin: %v after %d tries", err, calls.Load())
		}
	})
}

// A snapshot a scan holds is not removed, and is when released; removal moves the
// directory out of the snapshots first.
//
// @spec DIST-PIN-004, DIST-PIN-005
func TestAHeldSnapshotIsNotRemoved(t *testing.T) {
	dir := t.TempDir()
	path := makeSnapshot(t, dir, idOne, good, true)
	p, err := pin.Pin(dir, pin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	removed, err := pin.Remove(dir, idOne)
	if err != nil || removed {
		t.Fatalf("removed a held snapshot: %v, %v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(path, pin.ManifestName)); err != nil {
		t.Fatal("the held snapshot lost files")
	}
	p.Release()
	removed, err = pin.Remove(dir, idOne)
	if err != nil || !removed {
		t.Fatalf("removed %v, %v", removed, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the snapshot is still there: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, pin.DeletingDir)); len(left) != 0 { //nolint:errcheck // absent is empty
		t.Fatalf("%d entries left in %s", len(left), pin.DeletingDir)
	}
}

// A holder that is killed releases the snapshot, as the operating system releases
// its lock.
//
// @spec DIST-PIN-003, DIST-TEST-005
func TestAKilledHolderReleases(t *testing.T) {
	if os.Getenv("WHALEWATCH_PIN_HOLDER") != "" {
		t.Skip("this is the holder")
	}
	dir := t.TempDir()
	makeSnapshot(t, dir, idOne, good, true)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHolder$")
	cmd.Env = append(os.Environ(), "WHALEWATCH_PIN_HOLDER="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "held\n" {
		t.Fatalf("the holder said %q, %v", line, err)
	}
	if removed, _ := pin.Remove(dir, idOne); removed { //nolint:errcheck // the error is not the point
		t.Fatal("removed a snapshot another process holds")
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if removed, err := pin.Remove(dir, idOne); err != nil || !removed {
		t.Fatalf("the killed holder still holds it: %v, %v", removed, err)
	}
}

// TestHolder is the process TestAKilledHolderReleases starts.
func TestHolder(t *testing.T) {
	dir := os.Getenv("WHALEWATCH_PIN_HOLDER")
	if dir == "" {
		t.Skip("run by another test")
	}
	if _, err := pin.Pin(dir, pin.Options{}); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("held\n")
	select {}
}

// A worker reads a snapshot it cannot write: directories and files are read-only,
// and a shared lock needs only a read-only open.
//
// @spec DIST-SEC-005, DIST-TEST-005
func TestPinNeedsNoWriteAccess(t *testing.T) {
	dir := t.TempDir()
	path := makeSnapshot(t, dir, idOne, good, true)
	for _, p := range []string{path, dir} {
		if err := os.Chmod(p, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o755); _ = os.Chmod(dir, 0o755) })
	p, err := pin.Pin(dir, pin.Options{})
	if err != nil {
		t.Fatalf("pin on a read-only directory: %v", err)
	}
	p.Release()
}
