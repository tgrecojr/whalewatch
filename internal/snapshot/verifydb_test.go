package snapshot_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

// A database says its own build time and schema, and is opened read-only.
//
// @spec DIST-SNAP-008, DIST-UPD-008, DIST-UPD-009
func TestADatabaseStatesItsBuildTimeAndSchema(t *testing.T) {
	built := time.Date(2026, 12, 9, 6, 24, 53, 0, time.UTC)
	root := t.TempDir()
	if err := snapshottest.WriteGrype(root, snapshottest.GrypeOptions{Built: built}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"trivy", "trivy-java"} {
		if err := snapshottest.WriteTrivy(root, name, snapshottest.TrivyOptions{Built: built.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	before := listing(t, root)
	for name, want := range map[string]snapshot.DBInfo{
		"grype":      {Built: built, Schema: "6.1.10"},
		"trivy":      {Built: built.Add(time.Hour), Schema: "2"},
		"trivy-java": {Built: built.Add(time.Hour), Schema: "1"},
	} {
		got, err := snapshot.VerifyDatabase(ctx, name, root)
		if err != nil || !got.Built.Equal(want.Built) || got.Schema != want.Schema {
			t.Errorf("%s: %+v, %v; want %+v", name, got, err, want)
		}
	}
	if after := listing(t, root); !equalListings(before, after) {
		t.Errorf("verifying changed the files: %v then %v", before, after)
	}
}

func listing(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = snapshottest.Sum(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func equalListings(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// @spec DIST-UPD-008, DIST-UPD-009
func TestADatabaseThatCannotBeUsed(t *testing.T) {
	built := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		name   string
		write  func(root string) error
		reason logging.ReasonCode
	}{
		"nothing there": {"grype", func(string) error { return nil }, logging.ReasonDatabaseUnreadable},
		"an unsupported Grype model": {"grype", func(r string) error {
			return snapshottest.WriteGrype(r, snapshottest.GrypeOptions{Built: built, Model: 5})
		}, logging.ReasonSchemaUnsupported},
		"not SQLite": {"grype", func(r string) error {
			return snapshottest.WriteGrype(r, snapshottest.GrypeOptions{Built: built, NotSQLite: true})
		}, logging.ReasonDatabaseUnreadable},
		"no operating systems": {"grype", func(r string) error {
			return snapshottest.WriteGrype(r, snapshottest.GrypeOptions{Built: built, NoOSTable: true})
		}, logging.ReasonDatabaseUnreadable},
		"no metadata row": {"grype", func(r string) error {
			return snapshottest.WriteGrype(r, snapshottest.GrypeOptions{Built: built, NoMetadata: true})
		}, logging.ReasonDatabaseUnreadable},
		"an unsupported Trivy version": {"trivy", func(r string) error {
			return snapshottest.WriteTrivy(r, "trivy", snapshottest.TrivyOptions{Built: built, Version: 3})
		}, logging.ReasonSchemaUnsupported},
		"an unsupported Java version": {"trivy-java", func(r string) error {
			return snapshottest.WriteTrivy(r, "trivy-java", snapshottest.TrivyOptions{Built: built, Version: 2})
		}, logging.ReasonSchemaUnsupported},
		"an empty database": {"trivy", func(r string) error {
			return snapshottest.WriteTrivy(r, "trivy", snapshottest.TrivyOptions{Built: built, Empty: true})
		}, logging.ReasonDatabaseUnreadable},
		"metadata that does not parse": {"trivy", func(r string) error {
			return snapshottest.WriteTrivy(r, "trivy", snapshottest.TrivyOptions{Built: built, BadJSON: true})
		}, logging.ReasonDatabaseUnreadable},
		"no metadata file": {"trivy-java", func(r string) error {
			return snapshottest.WriteTrivy(r, "trivy-java", snapshottest.TrivyOptions{Built: built, NoMetadata: true})
		}, logging.ReasonDatabaseUnreadable},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := c.write(root); err != nil {
				t.Fatal(err)
			}
			_, err := snapshot.VerifyDatabase(ctx, c.name, root)
			var refused *snapshot.VerifyError
			if !errors.As(err, &refused) || refused.Reason != c.reason {
				t.Fatalf("error %v, want %s", err, c.reason)
			}
		})
	}
}
