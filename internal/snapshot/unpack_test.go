package snapshot_test

import (
	"archive/tar"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

var builtAt = snapshottest.Start.Add(-time.Hour)

// forgedDatabase replaces one database of a snapshot written to the store, so that
// the signatures and digests all hold and only what is inside the archive is wrong.
func forgedDatabase(t *testing.T, name string, entries []snapshottest.Entry, d snapshot.Database) snapshottest.Forgery {
	t.Helper()
	archive := snapshottest.Archive(entries)
	d.SHA256, d.Size = snapshottest.Sum(archive), int64(len(archive))
	return snapshottest.Forgery{
		Archives:  map[string][]byte{name: archive},
		Databases: map[string]snapshot.Database{name: d},
	}
}

// coldNode is a node with nothing, and a world whose store holds a good snapshot.
func coldNode(t *testing.T) (*snapshottest.World, *snapshottest.Node) {
	t.Helper()
	w := snapshottest.NewWorld(t)
	w.Publish()
	n := w.NewNode(snapshottest.NodeOptions{})
	startNode(t, n)
	return w, n
}

func rejectedWith(t *testing.T, n *snapshottest.Node, reason string) {
	t.Helper()
	if got := nodeReasons(t, n); !slices.Equal(got, []string{reason}) {
		t.Fatalf("rejections %v, want [%s]; failures %v", got, reason, syncFailures(t, n))
	}
	if n.Current() != "" || len(n.Snapshots()) != 0 {
		t.Errorf("the node holds %q, %v", n.Current(), n.Snapshots())
	}
	idle(t, n)
}

// An archive is untrusted: it may write only regular files at the paths the manifest
// names, inside the directory being built, and no more than the manifest declares.
//
// @spec DIST-SYNC-011, DIST-SEC-004, DIST-TEST-003
func TestHostileArchivesAreRefused(t *testing.T) {
	escape := filepath.Join(t.TempDir(), "evil")
	cases := map[string]func(legit []snapshottest.Entry) []snapshottest.Entry{
		"a path with ..": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "../../../evil", Data: []byte("x")})
		},
		"a path that climbs and returns": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/../../../evil", Data: []byte("x")})
		},
		"an absolute path": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: escape, Data: []byte("x")})
		},
		"a symbolic link": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/link", Type: tar.TypeSymlink, Link: filepath.Dir(escape)})
		},
		"a file written through a symbolic link": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/link", Type: tar.TypeSymlink, Link: filepath.Dir(escape)},
				snapshottest.Entry{Name: "trivy/db/link/evil", Data: []byte("x")})
		},
		"a hard link": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/link", Type: tar.TypeLink, Link: "/etc/passwd"})
		},
		"a device": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/null", Type: tar.TypeChar})
		},
		"a directory": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/sub", Type: tar.TypeDir})
		},
		"a file the manifest does not name": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, snapshottest.Entry{Name: "trivy/db/extra", Data: []byte("x")})
		},
		"a file twice": func(l []snapshottest.Entry) []snapshottest.Entry {
			return append(l, l[0])
		},
	}
	for name, hostile := range cases {
		t.Run(name, func(t *testing.T) {
			w, n := coldNode(t)
			d, _, legit := snapshottest.BuildDatabase(t, "trivy", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{}, builtAt)
			w.Forge(forgedDatabase(t, "trivy", hostile(slices.Clone(legit)), d))
			tick(t, n)
			rejectedWith(t, n, "ARCHIVE_UNSAFE")
			for _, path := range []string{
				escape, filepath.Join(n.Dir, "evil"), filepath.Join(filepath.Dir(n.Dir), "evil"),
				filepath.Join(n.Dir, pin.IncomingDir, "evil"),
			} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("%s exists", path)
				}
			}
		})
	}
	t.Run("an archive that unpacks past what the manifest declares", func(t *testing.T) {
		w, n := coldNode(t)
		d, _, legit := snapshottest.BuildDatabase(t, "trivy", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{}, builtAt)
		bomb := slices.Clone(legit)
		bomb[0].Data = make([]byte, 32<<20) // compresses to almost nothing
		w.Forge(forgedDatabase(t, "trivy", bomb, d))
		tick(t, n)
		rejectedWith(t, n, "ARCHIVE_UNSAFE")
	})
}

// An archive is one frame with a bounded window and nothing after its tar stream,
// and its digest is of the whole object.
//
// @spec DIST-SNAP-012, DIST-SYNC-010, DIST-TEST-003
func TestAnArchiveIsReadWholeAndWithinItsWindow(t *testing.T) {
	forged := func(t *testing.T, archive func(legit []snapshottest.Entry) []byte) (*snapshottest.Node, string) {
		t.Helper()
		w, n := coldNode(t)
		d, _, legit := snapshottest.BuildDatabase(t, "trivy", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{}, builtAt)
		data := archive(legit)
		d.SHA256, d.Size = snapshottest.Sum(data), int64(len(data))
		id := w.Forge(snapshottest.Forgery{
			Archives:  map[string][]byte{"trivy": data},
			Databases: map[string]snapshot.Database{"trivy": d},
		})
		tick(t, n)
		return n, id
	}
	t.Run("a window above the limit is refused", func(t *testing.T) {
		n, _ := forged(t, func(legit []snapshottest.Entry) []byte {
			return snapshottest.StoredFrame(snapshottest.Tar(legit, nil), 24) // 16 MiB
		})
		rejectedWith(t, n, "ARCHIVE_UNSAFE")
	})
	t.Run("a window at the limit is read", func(t *testing.T) {
		n, id := forged(t, func(legit []snapshottest.Entry) []byte {
			return snapshottest.StoredFrame(snapshottest.Tar(legit, nil), 23) // 8 MiB
		})
		if n.Current() != id {
			t.Fatalf("current %q, rejections %v", n.Current(), nodeReasons(t, n))
		}
	})
	t.Run("data after the tar stream is refused", func(t *testing.T) {
		n, _ := forged(t, func(legit []snapshottest.Entry) []byte {
			return snapshottest.ArchiveWith(legit, append(make([]byte, 4096), []byte("hidden")...))
		})
		rejectedWith(t, n, "ARCHIVE_UNSAFE")
	})
	t.Run("padding of zeros after the tar stream is not data", func(t *testing.T) {
		n, id := forged(t, func(legit []snapshottest.Entry) []byte {
			return snapshottest.ArchiveWith(legit, make([]byte, 65536))
		})
		if n.Current() != id {
			t.Fatalf("current %q, rejections %v", n.Current(), nodeReasons(t, n))
		}
	})
	t.Run("bytes after the frame make the digest another", func(t *testing.T) {
		// The manifest names the digest of the archive alone; what the store serves
		// has more after it, which the tar stream never asks for.
		w, n := coldNode(t)
		m, _ := w.Manifest()
		for _, d := range m.Databases {
			if d.Name == "trivy" {
				key := snapshot.DatabaseKey(d.Name, d.SHA256)
				w.Store.Set(key, append(w.Store.Raw(key), make([]byte, 1048576)...))
			}
		}
		tick(t, n)
		if got := nodeReasons(t, n); len(got) != 1 || n.Current() != "" {
			t.Fatalf("current %q, rejections %v", n.Current(), got)
		}
	})
}

// What was unpacked is checked against the manifest, and what cannot be read is
// refused, before anything is made current.
//
// @spec DIST-SYNC-012, DIST-SYNC-009
func TestADamagedSnapshotIsRefused(t *testing.T) {
	t.Run("an archive damaged in the store", func(t *testing.T) {
		w, n := coldNode(t)
		m, _ := w.Manifest()
		for _, d := range m.Databases {
			if d.Name == "trivy" {
				key := snapshot.DatabaseKey(d.Name, d.SHA256)
				data := w.Store.Raw(key)
				data[len(data)/2] ^= 0xff
				w.Store.Set(key, data)
			}
		}
		tick(t, n)
		rejectedWith(t, n, "CHECKSUM_MISMATCH")
	})
	for name, mutate := range map[string]func(*snapshot.Database){
		"a file digest that is not the file's": func(d *snapshot.Database) { d.Files[0].SHA256 = snapshottest.Sum([]byte("other")) },
		"a file size that is not the file's": func(d *snapshot.Database) {
			d.Files[0].Size++
			d.UnpackedSize++
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, n := coldNode(t)
			w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { mutate(&m.Databases[1]) }})
			tick(t, n)
			rejectedWith(t, n, "CHECKSUM_MISMATCH")
		})
	}
	t.Run("a build time the database does not state", func(t *testing.T) {
		w, n := coldNode(t)
		w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { m.Databases[0].Built = m.Databases[0].Built.Add(-time.Hour) }})
		tick(t, n)
		if len(nodeReasons(t, n)) != 1 || n.Current() != "" {
			t.Fatalf("rejections %v, current %q", nodeReasons(t, n), n.Current())
		}
	})
	for name, c := range map[string]struct {
		database string
		grype    snapshottest.GrypeOptions
		trivy    snapshottest.TrivyOptions
		reason   string
	}{
		"a Grype schema this build does not read":    {"grype", snapshottest.GrypeOptions{Model: 7}, snapshottest.TrivyOptions{}, "SCHEMA_UNSUPPORTED"},
		"a Trivy schema this build does not read":    {"trivy", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{Version: 3}, "SCHEMA_UNSUPPORTED"},
		"a Java schema this build does not read":     {"trivy-java", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{Version: 2}, "SCHEMA_UNSUPPORTED"},
		"a Grype database that is not a database":    {"grype", snapshottest.GrypeOptions{NotSQLite: true}, snapshottest.TrivyOptions{}, "DATABASE_UNREADABLE"},
		"a Grype database without operating systems": {"grype", snapshottest.GrypeOptions{NoOSTable: true}, snapshottest.TrivyOptions{}, "DATABASE_UNREADABLE"},
		"an empty Trivy database":                    {"trivy", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{Empty: true}, "DATABASE_UNREADABLE"},
		"Trivy metadata that does not parse":         {"trivy-java", snapshottest.GrypeOptions{}, snapshottest.TrivyOptions{BadJSON: true}, "DATABASE_UNREADABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			w, n := coldNode(t)
			d, archive, _ := snapshottest.BuildDatabase(t, c.database, c.grype, c.trivy, builtAt)
			w.Forge(snapshottest.Forgery{Archives: map[string][]byte{c.database: archive}, Databases: map[string]snapshot.Database{c.database: d}})
			tick(t, n)
			rejectedWith(t, n, c.reason)
			if got := n.Log.Named(t, "db.snapshot.rejected")[0]["database"]; got != c.database {
				t.Errorf("the rejection names %v, want %s", got, c.database)
			}
		})
	}
	t.Run("a linked file that was changed on the node", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		held, err := pin.Pin(n.Dir, pin.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		path := filepath.Join(n.Dir, first, "grype/6/vulnerability.db")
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
		publishNext(t, w) // only Trivy changes, so Grype's files are linked
		tick(t, n)
		if n.Current() != first || !slices.Equal(nodeReasons(t, n), []string{"CHECKSUM_MISMATCH"}) {
			t.Fatalf("current %q, rejections %v", n.Current(), nodeReasons(t, n))
		}
		idle(t, n)
	})
	t.Run("a snapshot that is not linked from an unverified one", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		held, err := pin.Pin(n.Dir, pin.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		dir := filepath.Join(n.Dir, first)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, pin.VerifiedName)); err != nil {
			t.Fatal(err)
		}
		second := publishNext(t, w)
		w.Store.ResetCounts()
		tick(t, n)
		if w.Store.ArchiveGets() != 3 || n.Current() != second {
			t.Fatalf("current %q, %d archives downloaded: an unverified snapshot was used as a source", n.Current(), w.Store.ArchiveGets())
		}
	})
}
