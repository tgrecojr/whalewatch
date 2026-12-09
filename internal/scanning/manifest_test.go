package scanning

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A database's build time is the one in the snapshot's manifest, whatever the
// database's own files say, and is unknown when the manifest cannot give it.
//
// @spec SCAN-FIELD-002, DIST-SNAP-009
func TestBuildTimesAreTheManifests(t *testing.T) {
	write := func(t *testing.T, manifest string) string {
		t.Helper()
		snapshot := grypeSnapshot(t, grypeSchema) // its database says 2026-12-08 06:21:43
		if err := os.MkdirAll(filepath.Join(snapshot, "trivy", "db"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(snapshot, "trivy", "db", "metadata.json"), []byte(`{"UpdatedAt":"2026-12-01T00:00:00Z"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if manifest != "" {
			if err := os.WriteFile(filepath.Join(snapshot, "manifest.json"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return snapshot
	}
	const manifest = `{"databases":[
		{"name":"grype","built":"2026-12-09T06:24:53Z"},
		{"name":"trivy","built":"2026-12-09T09:00:00Z"},
		{"name":"trivy-java","built":"2026-12-08T22:00:00Z"}]}`
	want := map[string]time.Time{
		"grype":      time.Date(2026, 12, 9, 6, 24, 53, 0, time.UTC),
		"trivy":      time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC),
		"trivy-java": time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC),
	}
	snapshot := write(t, manifest)
	for name, built := range want {
		got := databaseFromManifest(snapshot, name)
		if got.Name != name || !got.BuiltAt.Equal(built) {
			t.Errorf("%s: %+v, want built %v", name, got, built)
		}
	}
	for name, m := range map[string]string{
		"no manifest":                     "",
		"a manifest that is broken":       "{",
		"a manifest without the database": `{"databases":[{"name":"grype","built":"2026-12-09T06:24:53Z"}]}`,
		"a build time that is not a time": `{"databases":[{"name":"trivy","built":"yesterday"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := databaseFromManifest(write(t, m), "trivy")
			if got.Name != "trivy" || !got.BuiltAt.IsZero() {
				t.Errorf("%+v, want an unknown build time", got)
			}
		})
	}
}
