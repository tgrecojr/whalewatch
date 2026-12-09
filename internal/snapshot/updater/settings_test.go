package updater_test

import (
	"errors"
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

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func updaterEnv(t *testing.T) map[string]string {
	t.Helper()
	key := snapshottest.NewKey(t, "key-1")
	file := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(file, snapshottest.PrivateFile(key), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"WHALEWATCH_SNAPSHOT_STORE":            "bucket/prefix",
		"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE": file,
		"WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID":   "key-1",
	}
}

// @spec DIST-CFG-001
func TestUpdaterSettingsAndDefaults(t *testing.T) {
	vars := updaterEnv(t)
	s, key, err := updater.ParseSettings(env(vars))
	if err != nil {
		t.Fatal(err)
	}
	if s.Store != "bucket/prefix" || s.SigningKeyID != "key-1" || s.MaxAge != 48*time.Hour || len(key) == 0 {
		t.Fatalf("settings %+v", s)
	}
	if s.GrypeDBURL != "" || s.TrivyDBRepository != "" || s.TrivyJavaDBRepository != "" {
		t.Fatalf("the tools' own defaults are not left alone: %+v", s)
	}
	vars["WHALEWATCH_GRYPE_DB_URL"] = "https://mirror.example.com/listing.json"
	vars["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "registry.example.com/trivy-db"
	vars["WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"] = "registry.example.com/trivy-java-db"
	vars["WHALEWATCH_DATABASE_MAX_AGE"] = "72h"
	s, _, err = updater.ParseSettings(env(vars))
	if err != nil || s.GrypeDBURL != vars["WHALEWATCH_GRYPE_DB_URL"] || s.TrivyDBRepository != "registry.example.com/trivy-db" ||
		s.TrivyJavaDBRepository != "registry.example.com/trivy-java-db" || s.MaxAge != 72*time.Hour {
		t.Fatalf("settings %+v, %v", s, err)
	}
}

// The mirrors the tools take are accepted in their usual forms.
//
// @spec DIST-CFG-002, DIST-UPD-021, DIST-UPD-022
func TestUpdaterAcceptsTheFormsOfMirrorsTheToolsTake(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"Grype":             {"WHALEWATCH_GRYPE_DB_URL": "https://grype.anchore.io/databases/v6/latest.json"},
		"a port":            {"WHALEWATCH_GRYPE_DB_URL": "https://mirror.example.com:8443/l.json"},
		"Trivy by name":     {"WHALEWATCH_TRIVY_DB_REPOSITORY": "registry.example.com/team/trivy-db"},
		"Trivy by tag":      {"WHALEWATCH_TRIVY_DB_REPOSITORY": "ghcr.io/aquasecurity/trivy-db:2"},
		"Trivy by digest":   {"WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY": "ghcr.io/aquasecurity/trivy-java-db@sha256:" + strings.Repeat("a", 64)},
		"Trivy with a port": {"WHALEWATCH_TRIVY_DB_REPOSITORY": "registry.example.com:5000/trivy-db:2"},
	} {
		t.Run(name, func(t *testing.T) {
			vars := updaterEnv(t)
			for k, v := range set {
				vars[k] = v
			}
			if _, _, err := updater.ParseSettings(env(vars)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A process that lacks a setting, has a key it cannot use, a duration that is not
// positive, or a mirror that is not of the form a tool takes refuses to start,
// naming the settings and never their values.
//
// @spec DIST-CFG-002
func TestUpdaterRefusesBadSettings(t *testing.T) {
	notAKey := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(notAKey, []byte("SECRET-NOT-A-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(map[string]string)
		names  []string
	}{
		"no store":                        {func(m map[string]string) { delete(m, "WHALEWATCH_SNAPSHOT_STORE") }, []string{"WHALEWATCH_SNAPSHOT_STORE"}},
		"no key file":                     {func(m map[string]string) { delete(m, "WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE") }, []string{"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"}},
		"no key ID":                       {func(m map[string]string) { delete(m, "WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID") }, []string{"WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID"}},
		"a key file that is not there":    {func(m map[string]string) { m["WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"] += ".absent" }, []string{"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"}},
		"a key that is not Ed25519":       {func(m map[string]string) { m["WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"] = notAKey }, []string{"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"}},
		"a duration without a unit":       {func(m map[string]string) { m["WHALEWATCH_DATABASE_MAX_AGE"] = "48" }, []string{"WHALEWATCH_DATABASE_MAX_AGE"}},
		"a zero duration":                 {func(m map[string]string) { m["WHALEWATCH_DATABASE_MAX_AGE"] = "0s" }, []string{"WHALEWATCH_DATABASE_MAX_AGE"}},
		"a negative duration":             {func(m map[string]string) { m["WHALEWATCH_DATABASE_MAX_AGE"] = "-1h" }, []string{"WHALEWATCH_DATABASE_MAX_AGE"}},
		"a Grype listing over plain HTTP": {func(m map[string]string) { m["WHALEWATCH_GRYPE_DB_URL"] = "http://mirror.example.com/l.json" }, []string{"WHALEWATCH_GRYPE_DB_URL"}},
		"a Grype listing that is no URL":  {func(m map[string]string) { m["WHALEWATCH_GRYPE_DB_URL"] = "SECRET-mirror" }, []string{"WHALEWATCH_GRYPE_DB_URL"}},
		"a Grype listing with credentials": {func(m map[string]string) {
			m["WHALEWATCH_GRYPE_DB_URL"] = "https://user:SECRET@mirror.example.com/l.json"
		}, []string{"WHALEWATCH_GRYPE_DB_URL"}},
		"a Trivy repository with a scheme":  {func(m map[string]string) { m["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "https://ghcr.io/SECRET/trivy-db" }, []string{"WHALEWATCH_TRIVY_DB_REPOSITORY"}},
		"a Trivy repository with a space":   {func(m map[string]string) { m["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "ghcr.io/a SECRET" }, []string{"WHALEWATCH_TRIVY_DB_REPOSITORY"}},
		"a Trivy repository with a query":   {func(m map[string]string) { m["WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"] = "ghcr.io/a?SECRET=1" }, []string{"WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"}},
		"a Trivy repository that is a flag": {func(m map[string]string) { m["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "--SECRET-flag" }, []string{"WHALEWATCH_TRIVY_DB_REPOSITORY"}},
		"several at once": {func(m map[string]string) {
			delete(m, "WHALEWATCH_SNAPSHOT_STORE")
			m["WHALEWATCH_DATABASE_MAX_AGE"] = "SECRET-DURATION"
		}, []string{"WHALEWATCH_DATABASE_MAX_AGE", "WHALEWATCH_SNAPSHOT_STORE"}},
	} {
		t.Run(name, func(t *testing.T) {
			vars := updaterEnv(t)
			c.change(vars)
			_, _, err := updater.ParseSettings(env(vars))
			var bad *snapshot.SettingsError
			if !errors.As(err, &bad) {
				t.Fatalf("error %v", err)
			}
			got := slices.Clone(bad.Names)
			slices.Sort(got)
			if !slices.Equal(got, c.names) {
				t.Fatalf("settings at fault %v, want %v", got, c.names)
			}
			for _, secret := range []string{"SECRET", "bucket/prefix", notAKey} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error holds %q: %v", secret, err)
				}
			}
		})
	}
}
