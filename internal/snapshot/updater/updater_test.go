package updater_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

var errUpstream = errors.New("SECRET-UPSTREAM-TEXT")

func databaseOf(t *testing.T, m snapshot.Manifest, name string) snapshot.Database {
	t.Helper()
	for _, d := range m.Databases {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("the manifest has no database %q", name)
	return snapshot.Database{}
}

func archiveOf(t *testing.T, w *snapshottest.World, d snapshot.Database) map[string][]byte {
	t.Helper()
	raw := w.Store.Raw(snapshot.DatabaseKey(d.Name, d.SHA256))
	if raw == nil {
		t.Fatalf("the store has no archive for %s", d.Name)
	}
	files, err := snapshottest.Unpack(raw)
	if err != nil {
		t.Fatalf("the archive of %s does not unpack: %v", d.Name, err)
	}
	return files
}

func rejections(t *testing.T, w *snapshottest.World) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, e := range w.UpOut.Named(t, "db.snapshot.rejected") {
		name, _ := e["database"].(string)
		reason, _ := e["reason_code"].(string)
		got[name] = reason
	}
	return got
}

func noSecrets(t *testing.T, w *snapshottest.World) {
	t.Helper()
	text := w.UpOut.Text()
	for _, secret := range []string{"SECRET", "X-Amz", base64.StdEncoding.EncodeToString(w.Key.Private.Seed())} {
		if strings.Contains(text, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

// The first run fetches the three databases and publishes a snapshot of them.
//
// @spec DIST-UPD-001, DIST-UPD-002, DIST-UPD-007, DIST-UPD-013, DIST-UPD-014, DIST-UPD-016, DIST-UPD-018
// @spec DIST-SNAP-001, DIST-SNAP-003, DIST-SNAP-004, DIST-SNAP-005, DIST-SNAP-006, DIST-SNAP-007, DIST-SNAP-008, OBS-DATA-002
func TestTheFirstRunPublishesASnapshot(t *testing.T) {
	w := snapshottest.NewWorld(t)
	res := w.Publish()
	pointer := w.Pointer()
	m, raw := w.Manifest()
	if !res.Published || res.SnapshotID != pointer.ID {
		t.Fatalf("result %+v, pointer %+v", res, pointer)
	}

	keys := slices.Sorted(slices.Values(w.Store.Keys("")))
	want := []string{snapshot.PointerKey, snapshot.ManifestKey(pointer.ID), snapshot.SignatureKey(pointer.ID)}
	for _, d := range m.Databases {
		want = append(want, snapshot.DatabaseKey(d.Name, d.SHA256))
	}
	if !slices.Equal(keys, slices.Sorted(slices.Values(want))) {
		t.Fatalf("the store holds %v, want %v", keys, want)
	}

	wantFiles := map[string][]string{
		"grype":      {"grype/6/import.json", "grype/6/vulnerability.db"},
		"trivy":      {"trivy/db/metadata.json", "trivy/db/trivy.db"},
		"trivy-java": {"trivy/java-db/metadata.json", "trivy/java-db/trivy-java.db"},
	}
	wantBuilt := map[string]time.Time{
		"grype": snapshottest.Start.Add(-4 * time.Hour), "trivy": snapshottest.Start.Add(-3 * time.Hour),
		"trivy-java": snapshottest.Start.Add(-6 * time.Hour),
	}
	wantSchema := map[string]string{"grype": "6.1.10", "trivy": "2", "trivy-java": "1"}
	if len(m.Databases) != 3 {
		t.Fatalf("%d databases", len(m.Databases))
	}
	for _, d := range m.Databases {
		stored := w.Store.Raw(snapshot.DatabaseKey(d.Name, d.SHA256))
		if snapshottest.Sum(stored) != d.SHA256 || d.Size != int64(len(stored)) {
			t.Errorf("%s: the archive is not named by its digest, or its size is wrong", d.Name)
		}
		files := archiveOf(t, w, d)
		var names []string
		var unpacked int64
		for name, data := range files {
			names = append(names, name)
			unpacked += int64(len(data))
		}
		slices.Sort(names)
		if !slices.Equal(names, wantFiles[d.Name]) {
			t.Errorf("%s holds %v, want %v", d.Name, names, wantFiles[d.Name])
		}
		if d.UnpackedSize != unpacked || len(d.Files) != len(files) {
			t.Errorf("%s: unpacked size %d (want %d), %d files listed", d.Name, d.UnpackedSize, unpacked, len(d.Files))
		}
		for _, f := range d.Files {
			if data, ok := files[f.Path]; !ok || f.Size != int64(len(data)) || f.SHA256 != snapshottest.Sum(data) {
				t.Errorf("%s: file %s is described wrongly", d.Name, f.Path)
			}
		}
		if !d.Built.Equal(wantBuilt[d.Name]) {
			t.Errorf("%s built %v, want %v", d.Name, d.Built, wantBuilt[d.Name])
		}
		if d.Schema != wantSchema[d.Name] {
			t.Errorf("%s schema %q, want %q", d.Name, d.Schema, wantSchema[d.Name])
		}
	}

	if !m.PublishedAt.Equal(snapshottest.Start) || m.Sequence != snapshottest.Start.Unix() || m.KeyID != w.Key.ID {
		t.Errorf("manifest %v, %d, %s", m.PublishedAt, m.Sequence, m.KeyID)
	}
	if m.Tools.Grype != "0.122.1" || m.Tools.Trivy != "0.77.0" {
		t.Errorf("tools %+v", m.Tools)
	}
	id, err := snapshot.ID(raw)
	if err != nil || id != pointer.ID || pointer.ManifestSHA256 != snapshottest.Sum(raw) || pointer.Sequence != m.Sequence {
		t.Errorf("pointer %+v does not describe the manifest (ID %s, %v)", pointer, id, err)
	}
	trusted := snapshot.PublicKeys{w.Key.ID: w.Key.Public}
	if err := trusted.VerifyManifest(m.KeyID, raw, w.Store.Raw(snapshot.SignatureKey(id))); err != nil {
		t.Errorf("the manifest's signature: %v", err)
	}
	if err := trusted.VerifyPointer(pointer); err != nil {
		t.Errorf("the pointer's signature: %v", err)
	}

	// The pointer is written last, after the archives, the manifest, and its signature.
	last := len(w.Store.Writes) - 1
	if last < 3 || w.Store.Writes[last] != snapshot.PointerKey || w.Store.Writes[last-1] != snapshot.SignatureKey(id) ||
		w.Store.Writes[last-2] != snapshot.ManifestKey(id) {
		t.Fatalf("writes in the order %v", w.Store.Writes)
	}
	for _, key := range w.Store.Writes[:last-2] {
		if !strings.HasPrefix(key, "databases/") {
			t.Errorf("%s was written before the manifest", key)
		}
	}
	if published := w.UpOut.Named(t, "db.snapshot.published"); len(published) != 1 || published[0]["snapshot_id"] != id {
		t.Errorf("published events %v", published)
	}
	if len(w.Up.Calls) != 3 {
		t.Errorf("the tools were run %v", w.Up.Calls)
	}
}

// When no database is newer than the current snapshot's, nothing is published and
// nothing is logged.
//
// @spec DIST-UPD-003, DIST-UPD-005
func TestNothingNewPublishesNothing(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	before := w.Store.Raw(snapshot.PointerKey)
	w.Store.ResetCounts()
	events := len(w.UpOut.Events(t))
	w.Clock.Advance(time.Hour)

	res := w.Publish()
	if res.Published || len(w.Store.Writes) != 0 || string(w.Store.Raw(snapshot.PointerKey)) != string(before) {
		t.Fatalf("result %+v, writes %v", res, w.Store.Writes)
	}
	if got := len(w.UpOut.Events(t)); got != events {
		t.Fatalf("the run logged %d more lines: %s", got-events, w.UpOut.Text())
	}
}

// A database that changed is uploaded, and the others stay as they were.
//
// @spec DIST-UPD-003, DIST-UPD-013, DIST-UPD-016
func TestOnlyNewDatabasesAreUploaded(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	first, _ := w.Manifest()
	w.Clock.Advance(time.Hour)
	w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
	w.Store.ResetCounts()

	res := w.Publish()
	second, _ := w.Manifest()
	if !res.Published || res.SnapshotID == "" {
		t.Fatalf("result %+v", res)
	}
	archives := 0
	for _, key := range w.Store.Writes {
		if strings.HasPrefix(key, "databases/") {
			archives++
		}
	}
	if archives != 1 {
		t.Errorf("%d archives uploaded: %v", archives, w.Store.Writes)
	}
	for _, name := range []string{"grype", "trivy-java"} {
		if databaseOf(t, first, name).SHA256 != databaseOf(t, second, name).SHA256 {
			t.Errorf("%s changed", name)
		}
	}
	if databaseOf(t, first, "trivy").SHA256 == databaseOf(t, second, "trivy").SHA256 {
		t.Error("trivy did not change")
	}
	if second.Sequence <= first.Sequence {
		t.Errorf("sequence %d after %d", second.Sequence, first.Sequence)
	}
}

// The sequence grows with every snapshot, even when the clock runs behind.
//
// @spec DIST-SNAP-005
func TestTheSequenceAlwaysGrows(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	first, _ := w.Manifest()
	w.Clock.Advance(-10 * time.Minute)
	w.Up.Publish("trivy", w.Clock.Now().Add(-5*time.Minute))
	w.Publish()
	second, _ := w.Manifest()
	if second.Sequence != first.Sequence+1 {
		t.Fatalf("sequence %d after %d", second.Sequence, first.Sequence)
	}
}

// A database that cannot be fetched keeps its current version while the others
// are published.
//
// @spec DIST-UPD-004, DIST-UPD-016, DIST-OBS-002, DIST-OBS-004, OBS-DATA-001
func TestAFailedFetchKeepsTheCurrentVersion(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	first, _ := w.Manifest()
	w.Clock.Advance(time.Hour)
	w.Up.Fail("grype", errUpstream)
	w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))

	if res := w.Publish(); !res.Published {
		t.Fatalf("result %+v", res)
	}
	second, _ := w.Manifest()
	if databaseOf(t, second, "grype").SHA256 != databaseOf(t, first, "grype").SHA256 ||
		databaseOf(t, second, "trivy").SHA256 == databaseOf(t, first, "trivy").SHA256 {
		t.Error("grype should keep its version and trivy take the new one")
	}
	failed := w.UpOut.Named(t, "db.fetch.failed")
	if len(failed) != 1 || failed[0]["database"] != "grype" || failed[0]["error_code"] != "UPSTREAM_UNAVAILABLE" {
		t.Fatalf("fetch failures %v", failed)
	}
	noSecrets(t, w)
}

// With no current snapshot, nothing is published unless all three databases are.
//
// @spec DIST-UPD-016
func TestTheFirstRunNeedsAllThree(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Up.Fail("trivy-java", errUpstream)
	res, err := w.Updater().Run(context.Background())
	if err != nil || res.Published {
		t.Fatalf("result %+v, %v", res, err)
	}
	if w.Store.Raw(snapshot.PointerKey) != nil || len(w.Store.Keys("snapshots/")) != 0 {
		t.Fatalf("the store holds %v", w.Store.Keys(""))
	}
	if failed := w.UpOut.Named(t, "db.fetch.failed"); len(failed) != 1 {
		t.Errorf("fetch failures %v", failed)
	}
	noSecrets(t, w)

	w.Up.Fail("trivy-java", nil)
	if res := w.Publish(); !res.Published {
		t.Fatalf("result %+v", res)
	}
}

// A database is published only when it passes every check; one that fails is
// logged and keeps its current version, and the run goes on with the others.
//
// @spec DIST-UPD-006, DIST-UPD-007, DIST-UPD-008, DIST-UPD-009, DIST-UPD-010, DIST-UPD-011, DIST-UPD-012
func TestADatabaseThatFailsItsChecksIsRejected(t *testing.T) {
	later := func(w *snapshottest.World) time.Time { return w.Clock.Now().Add(-10 * time.Minute) }
	newer := func(w *snapshottest.World, database string) {
		w.Clock.Advance(time.Hour)
		w.Up.Publish(database, later(w))
	}
	extraFile := func(path string) func(string) error {
		return func(dir string) error { return os.WriteFile(filepath.Join(dir, path), []byte("x"), 0o600) }
	}
	cases := []struct {
		name     string
		database string
		setup    func(w *snapshottest.World)
		reason   string
	}{
		{"an extra file", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Alter("grype", extraFile("grype/6/extra.db"))
		}, "DATABASE_UNREADABLE"},
		{"an extra file in the Trivy cache", "trivy", func(w *snapshottest.World) {
			newer(w, "trivy")
			w.Up.Alter("trivy", extraFile("trivy/db/extra"))
		}, "DATABASE_UNREADABLE"},
		{"a missing file", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Alter("grype", func(dir string) error { return os.Remove(filepath.Join(dir, "grype/6/import.json")) })
		}, "DATABASE_UNREADABLE"},
		{"a file that is a link", "trivy-java", func(w *snapshottest.World) {
			newer(w, "trivy-java")
			w.Up.Alter("trivy-java", func(dir string) error {
				path := filepath.Join(dir, "trivy/java-db/metadata.json")
				if err := os.Rename(path, path+".real"); err != nil {
					return err
				}
				return os.Symlink(path+".real", path)
			})
		}, "DATABASE_UNREADABLE"},
		{"a file past its limit", "trivy", func(w *snapshottest.World) {
			newer(w, "trivy")
			w.Up.Alter("trivy", func(dir string) error {
				return os.WriteFile(filepath.Join(dir, "trivy/db/trivy.db"), make([]byte, 2<<20), 0o600)
			})
		}, "DATABASE_UNREADABLE"},
		{"a Grype schema this build does not read", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Grype(snapshottest.GrypeOptions{Model: 7})
		}, "SCHEMA_UNSUPPORTED"},
		{"a Trivy schema this build does not read", "trivy", func(w *snapshottest.World) {
			newer(w, "trivy")
			w.Up.Trivy("trivy", snapshottest.TrivyOptions{Version: 3})
		}, "SCHEMA_UNSUPPORTED"},
		{"a Java schema this build does not read", "trivy-java", func(w *snapshottest.World) {
			newer(w, "trivy-java")
			w.Up.Trivy("trivy-java", snapshottest.TrivyOptions{Version: 2})
		}, "SCHEMA_UNSUPPORTED"},
		{"a Grype database that is not a database", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Grype(snapshottest.GrypeOptions{NotSQLite: true})
		}, "DATABASE_UNREADABLE"},
		{"a Grype database without its operating systems", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Grype(snapshottest.GrypeOptions{NoOSTable: true})
		}, "DATABASE_UNREADABLE"},
		{"a Grype database without metadata", "grype", func(w *snapshottest.World) {
			newer(w, "grype")
			w.Up.Grype(snapshottest.GrypeOptions{NoMetadata: true})
		}, "DATABASE_UNREADABLE"},
		{"Trivy metadata that does not parse", "trivy", func(w *snapshottest.World) {
			newer(w, "trivy")
			w.Up.Trivy("trivy", snapshottest.TrivyOptions{BadJSON: true})
		}, "DATABASE_UNREADABLE"},
		{"Trivy metadata that is missing", "trivy-java", func(w *snapshottest.World) {
			newer(w, "trivy-java")
			w.Up.Trivy("trivy-java", snapshottest.TrivyOptions{NoMetadata: true})
		}, "DATABASE_UNREADABLE"},
		{"an empty Trivy database", "trivy", func(w *snapshottest.World) {
			newer(w, "trivy")
			w.Up.Trivy("trivy", snapshottest.TrivyOptions{Empty: true})
		}, "DATABASE_UNREADABLE"},
		{"a build time in the future", "trivy", func(w *snapshottest.World) {
			w.Clock.Advance(time.Hour)
			w.Up.Publish("trivy", w.Clock.Now().Add(10*time.Minute))
		}, "SNAPSHOT_FROM_FUTURE"},
		{"a build older than the current one", "trivy", func(w *snapshottest.World) {
			w.Clock.Advance(time.Hour)
			w.Up.Publish("trivy", snapshottest.Start.Add(-5*time.Hour))
		}, "DATABASE_NOT_NEWER"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := snapshottest.NewWorld(t)
			w.Publish()
			pointer := w.Store.Raw(snapshot.PointerKey)
			c.setup(w)
			res, err := w.Updater().Run(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.Published || string(w.Store.Raw(snapshot.PointerKey)) != string(pointer) {
				t.Fatalf("a snapshot was published: %+v", res)
			}
			got := rejections(t, w)
			if got[c.database] != c.reason || len(got) != 1 {
				t.Fatalf("rejections %v, want %s for %s", got, c.reason, c.database)
			}
		})
	}

	t.Run("a build that is too old is rejected when a version of it is published", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		first := w.Pointer().ID
		w.Clock.Advance(60 * time.Hour)
		w.Up.Publish("trivy", w.Clock.Now().Add(-49*time.Hour)) // newer than the one published, and past the limit
		res, err := w.Updater().Run(context.Background())
		if err != nil || res.Published || w.Pointer().ID != first {
			t.Fatalf("result %+v, %v", res, err)
		}
		if got := rejections(t, w); got["trivy"] != "DATABASE_TOO_OLD" {
			t.Fatalf("rejections %v", got)
		}
	})
	t.Run("a first run publishes a build that is too old, there being none to keep", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Up.Publish("trivy", snapshottest.Start.Add(-49*time.Hour))
		res, err := w.Updater().Run(context.Background())
		if err != nil || !res.Published {
			t.Fatalf("result %+v, %v", res, err)
		}
		m, _ := w.Manifest()
		if !databaseOf(t, m, "trivy").Built.Equal(snapshottest.Start.Add(-49 * time.Hour)) {
			t.Errorf("the snapshot's trivy was built %v", databaseOf(t, m, "trivy").Built)
		}
		if got := rejections(t, w); len(got) != 0 {
			t.Fatalf("rejections %v", got)
		}
	})
	t.Run("a build 4 minutes ahead is within the tolerance", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		w.Clock.Advance(time.Hour)
		w.Up.Publish("trivy", w.Clock.Now().Add(4*time.Minute))
		if res := w.Publish(); !res.Published {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a build equal to the current one is skipped without a word", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		w.Clock.Advance(time.Hour)
		if res := w.Publish(); res.Published || len(rejections(t, w)) != 0 {
			t.Fatalf("result %+v, rejections %v", res, rejections(t, w))
		}
	})
	t.Run("the others are published", func(t *testing.T) {
		w := snapshottest.NewWorld(t)
		w.Publish()
		first, _ := w.Manifest()
		w.Clock.Advance(time.Hour)
		w.Up.Publish("trivy", later(w))
		w.Up.Trivy("trivy", snapshottest.TrivyOptions{Empty: true})
		w.Up.Publish("grype", later(w))
		if res := w.Publish(); !res.Published {
			t.Fatalf("result %+v", res)
		}
		second, _ := w.Manifest()
		if databaseOf(t, second, "trivy").SHA256 != databaseOf(t, first, "trivy").SHA256 ||
			databaseOf(t, second, "grype").SHA256 == databaseOf(t, first, "grype").SHA256 {
			t.Error("trivy should keep its version and grype take the new one")
		}
		if got := rejections(t, w); got["trivy"] != "DATABASE_UNREADABLE" {
			t.Errorf("rejections %v", got)
		}
	})
}

// The pointer is replaced only if it is still as the run read it; a run that loses
// that race publishes nothing new and removes nothing.
//
// @spec DIST-UPD-015, DIST-OBS-002
func TestALostRaceForThePointer(t *testing.T) {
	for _, first := range []bool{true, false} {
		t.Run(fmt.Sprintf("first run %v", first), func(t *testing.T) {
			w := snapshottest.NewWorld(t)
			if !first {
				w.Publish()
				w.Clock.Advance(time.Hour)
				w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
			}
			other := []byte(`{"id":"somebody-else"}`)
			announced := len(w.UpOut.Named(t, "db.snapshot.published"))
			w.Store.Before = func(op, key string) {
				if op == "pointer" {
					w.Store.Before = nil
					w.Store.Set(snapshot.PointerKey, other)
				}
			}
			w.Store.Fail = func(op, key string) error {
				if op == "delete" {
					t.Errorf("a run that lost the race removed %s", key)
				}
				return nil
			}
			if _, err := w.Updater().Run(context.Background()); err == nil {
				t.Fatal("the run did not fail")
			}
			if string(w.Store.Raw(snapshot.PointerKey)) != string(other) {
				t.Fatal("the pointer was replaced")
			}
			failed := w.UpOut.Named(t, "db.publish.failed")
			if len(failed) != 1 || failed[0]["error_code"] != "PUBLISH_CONFLICT" {
				t.Fatalf("publish failures %v", failed)
			}
			if got := len(w.UpOut.Named(t, "db.snapshot.published")); got != announced {
				t.Errorf("a snapshot was announced")
			}
		})
	}
}

// An archive that is already in the store under the name of the new one but is
// not the same stops the run.
//
// @spec DIST-UPD-013, OBS-DATA-002
func TestAnArchiveThatDiffersFromTheOneInTheStore(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Store.Before = func(op, key string) {
		if op == "put" && strings.HasPrefix(key, "databases/trivy/") {
			w.Store.Before = nil
			w.Store.Set(key, []byte("a damaged object"))
		}
	}
	if _, err := w.Updater().Run(context.Background()); err == nil {
		t.Fatal("the run did not fail")
	}
	if w.Store.Raw(snapshot.PointerKey) != nil || len(w.Store.Keys("snapshots/")) != 0 {
		t.Fatalf("something was published: %v", w.Store.Keys(""))
	}
	if failed := w.UpOut.Named(t, "db.publish.failed"); len(failed) != 1 || failed[0]["error_code"] != "PUBLISH_CONFLICT" {
		t.Fatalf("publish failures %v", failed)
	}
}

// When the store cannot be read or written, nothing is published, and the log holds
// the error code and not the store's words.
//
// @spec DIST-UPD-019, DIST-OBS-002, DIST-OBS-004, DIST-TEST-006
func TestWhenTheStoreFails(t *testing.T) {
	for name, fail := range map[string]func(op, key string) bool{
		"reading the pointer":  func(op, key string) bool { return op == "get" && key == snapshot.PointerKey },
		"writing an archive":   func(op, key string) bool { return op == "put" && strings.HasPrefix(key, "databases/") },
		"writing the manifest": func(op, key string) bool { return op == "put" && strings.HasSuffix(key, "manifest.json") },
		"writing the pointer":  func(op, key string) bool { return op == "pointer" },
	} {
		t.Run(name, func(t *testing.T) {
			w := snapshottest.NewWorld(t)
			w.Store.Fail = func(op, key string) error {
				if fail(op, key) {
					return errors.New("SECRET-S3-TEXT AccessDenied https://bucket.s3.amazonaws.com/?X-Amz-Signature=abc")
				}
				return nil
			}
			if _, err := w.Updater().Run(context.Background()); err == nil {
				t.Fatal("the run did not fail")
			}
			if w.Store.Raw(snapshot.PointerKey) != nil {
				t.Fatal("a pointer was written")
			}
			failed := w.UpOut.Named(t, "db.publish.failed")
			if len(failed) != 1 || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
				t.Fatalf("publish failures %v", failed)
			}
			noSecrets(t, w)
		})
	}
}

// A store that ignores conditional writes stops the run before it writes anything,
// and the log names the setting, not the store.
//
// @spec DIST-UPD-020
func TestAStoreThatIgnoresConditionsStopsTheRun(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Store.ProbeErr = fmt.Errorf("create-only write ignored: %w", snapshot.ErrConditionsIgnored)
	if _, err := w.Updater().Run(context.Background()); err == nil {
		t.Fatal("the run did not fail")
	}
	if len(w.Store.Writes) != 0 || len(w.Store.Keys("")) != 0 {
		t.Fatalf("something was written: %v", w.Store.Writes)
	}
	refused := w.UpOut.Named(t, "service.refused")
	if len(refused) != 1 || fmt.Sprint(refused[0]["settings"]) != "WHALEWATCH_SNAPSHOT_STORE" {
		t.Fatalf("refusals %v", refused)
	}
	if n := len(w.UpOut.Named(t, "db.publish.failed")) + len(w.UpOut.Named(t, "db.snapshot.published")); n != 0 {
		t.Errorf("%d publication events", n)
	}
	noSecrets(t, w)
}

// A probe that cannot reach the store is a failed run, not a refusal.
//
// @spec DIST-UPD-019, DIST-UPD-020
func TestAProbeThatCannotReachTheStoreFailsTheRun(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Store.ProbeErr = errors.New("SECRET-S3-TEXT AccessDenied")
	if _, err := w.Updater().Run(context.Background()); err == nil {
		t.Fatal("the run did not fail")
	}
	if len(w.Store.Keys("")) != 0 {
		t.Fatalf("something was written: %v", w.Store.Keys(""))
	}
	if refused := w.UpOut.Named(t, "service.refused"); len(refused) != 0 {
		t.Fatalf("refusals %v", refused)
	}
	failed := w.UpOut.Named(t, "db.publish.failed")
	if len(failed) != 1 || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
		t.Fatalf("publish failures %v", failed)
	}
	noSecrets(t, w)
}

// stopper is a fetcher that ends the run's context when it is first called.
type stopper struct {
	cancel context.CancelFunc
	calls  []string
}

func (s *stopper) Fetch(ctx context.Context, name, dir string) error {
	s.calls = append(s.calls, name)
	s.cancel()
	return ctx.Err()
}

// A run whose context has ended fetches nothing more, says nothing of the
// databases it did not fetch, writes nothing, and returns the context's error.
//
// @spec DIST-UPD-025
func TestARunThatIsStoppedFetchesNothingMore(t *testing.T) {
	w := snapshottest.NewWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := &stopper{cancel: cancel}
	cfg := updater.Config{
		Store: w.Store, Fetcher: stop, Key: w.Key.Private, KeyID: w.Key.ID, MaxAge: w.MaxAge,
		Tools: snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"}, Scratch: t.TempDir(), Now: w.Clock.Now, Log: w.UpLog,
	}
	_, err := updater.New(cfg).Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want the context's", err)
	}
	if len(stop.calls) != 1 {
		t.Errorf("fetched %v after the stop", stop.calls)
	}
	if n := len(w.UpOut.Named(t, "db.fetch.failed")); n != 0 {
		t.Errorf("%d fetch failures were logged for a run that was stopped", n)
	}
	if len(w.Store.Keys("")) != 0 {
		t.Errorf("something was written: %v", w.Store.Keys(""))
	}
	// A run that has been stopped before it starts fetches nothing.
	stop.calls = nil
	if _, err := updater.New(cfg).Run(ctx); !errors.Is(err, context.Canceled) || len(stop.calls) != 0 {
		t.Errorf("a run that began stopped: %v, fetched %v", err, stop.calls)
	}
}

// After a run that published, the updater removes what has expired and nothing
// else; a run that published nothing removes nothing.
//
// @spec DIST-UPD-017
func TestWhatHasExpiredIsRemoved(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	for range 29 {
		w.Clock.Advance(time.Hour)
		w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
		w.Publish()
	}
	manifests := w.Store.Keys("snapshots/")
	pointer := w.Pointer()
	if got := len(manifests); got != 2*25 {
		t.Fatalf("%d manifest objects kept, want the current snapshot and 24 before it, each with its signature", got)
	}
	if !slices.Contains(manifests, snapshot.ManifestKey(pointer.ID)) || !slices.Contains(manifests, snapshot.SignatureKey(pointer.ID)) {
		t.Fatal("the current manifest was removed")
	}
	named := map[string]bool{}
	for _, key := range manifests {
		if !strings.HasSuffix(key, "manifest.json") {
			continue
		}
		m, err := snapshot.DecodeManifest(w.Store.Raw(key))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range m.Databases {
			named[snapshot.DatabaseKey(d.Name, d.SHA256)] = true
		}
	}
	for _, key := range w.Store.Keys("databases/") {
		if named[key] {
			continue
		}
		objects, err := w.Store.List(context.Background(), key)
		if err != nil || len(objects) != 1 {
			t.Fatalf("listing %s: %v", key, err)
		}
		if age := w.Clock.Now().Sub(objects[0].Modified); age > 24*time.Hour {
			t.Errorf("%s is %v old and named by no kept manifest", key, age)
		}
	}
	if len(named) == 0 || len(w.Store.Keys("databases/trivy/")) < 24 {
		t.Fatal("archives that kept manifests name were removed")
	}

	// A seeded archive that nothing names is kept while it is recent and removed
	// once it is old.
	recent, old := "databases/trivy/"+strings.Repeat("1", 64)+".tar.zst", "databases/trivy/"+strings.Repeat("2", 64)+".tar.zst"
	w.Store.Set(recent, []byte("recent"))
	w.Store.Set(old, []byte("old"))
	w.Store.SetModified(old, w.Clock.Now().Add(-25*time.Hour))

	// A run that publishes nothing removes nothing.
	w.Clock.Advance(time.Minute)
	if res := w.Publish(); res.Published {
		t.Fatal("published")
	}
	if w.Store.Raw(old) == nil {
		t.Fatal("a run that published nothing removed an object")
	}

	// A manifest with a higher sequence last modified in the past day is a run in
	// progress and is kept; an older one is not.
	m, _ := w.Manifest()
	inProgress, stale := m, m
	inProgress.Sequence += 1000000
	stale.Sequence += 2000000
	keep, drop := storeManifest(t, w, inProgress), storeManifest(t, w, stale)
	w.Store.SetModified(drop, w.Clock.Now().Add(-25*time.Hour))

	w.Clock.Advance(time.Hour)
	w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
	w.Publish()
	if w.Store.Raw(recent) == nil || w.Store.Raw(old) != nil {
		t.Errorf("recent archive kept: %v, old archive removed: %v", w.Store.Raw(recent) != nil, w.Store.Raw(old) == nil)
	}
	if w.Store.Raw(keep) == nil {
		t.Error("a manifest of a run in progress was removed")
	}
	if w.Store.Raw(drop) != nil {
		t.Error("an old manifest with a higher sequence was kept")
	}
}

func storeManifest(t *testing.T, w *snapshottest.World, m snapshot.Manifest) string {
	t.Helper()
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	id, err := snapshot.ID(raw)
	if err != nil {
		t.Fatal(err)
	}
	w.Store.Set(snapshot.ManifestKey(id), raw)
	return snapshot.ManifestKey(id)
}
