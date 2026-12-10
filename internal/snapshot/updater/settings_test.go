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
		"WHALEWATCH_GRYPE_SHA256":              strings.Repeat("a", 64),
		"WHALEWATCH_TRIVY_SHA256":              strings.Repeat("B", 64),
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

// loginFiles writes the two files of the Trivy mirror login, and sets them and the
// two repositories the login needs.
func loginFiles(t *testing.T, vars map[string]string, username, password string) {
	t.Helper()
	dir := t.TempDir()
	for variable, content := range map[string]string{
		"WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE": username,
		"WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE": password,
	} {
		file := filepath.Join(dir, strings.ToLower(variable))
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		vars[variable] = file
	}
	vars["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "registry.example.com/trivy-db:2"
	vars["WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"] = "registry.example.com/trivy-java-db:1"
}

// @spec DIST-UPD-030, DIST-CFG-001
func TestTheTrivyMirrorLoginIsReadFromItsFiles(t *testing.T) {
	for name, c := range map[string]struct{ username, password string }{
		"without a line ending":       {"robot", "s3cret"},
		"with a newline":              {"robot\n", "s3cret\n"},
		"with a carriage return":      {"robot\r\n", "s3cret\r\n"},
		"with symbols":                {"robot$ci", strings.Join([]string{"p@s", "s=&%'\"|;"}, "")},
		"with only one line ending":   {"robot", "s3cret\n"},
		"that leaves an inner symbol": {"domain\\robot", strings.Join([]string{"p@s", "s:word"}, "")},
	} {
		t.Run(name, func(t *testing.T) {
			vars := updaterEnv(t)
			loginFiles(t, vars, c.username, c.password)
			s, _, err := updater.ParseSettings(env(vars))
			if err != nil {
				t.Fatal(err)
			}
			want := func(v string) string { return strings.TrimSuffix(strings.TrimSuffix(v, "\n"), "\r") }
			if s.TrivyUsername != want(c.username) || s.TrivyPassword != want(c.password) {
				t.Errorf("login %q %q, want %q %q", s.TrivyUsername, s.TrivyPassword, want(c.username), want(c.password))
			}
		})
	}
	vars := updaterEnv(t)
	s, _, err := updater.ParseSettings(env(vars))
	if err != nil || s.TrivyUsername != "" || s.TrivyPassword != "" {
		t.Errorf("a login where none was set: %+v, %v", s, err)
	}
}

// A process that has the login in part, without both repositories, or in a file it
// cannot use refuses to start, naming the settings and never what the files hold.
//
// @spec DIST-CFG-003, DIST-CFG-002
func TestUpdaterRefusesAMirrorLoginItCannotUse(t *testing.T) {
	const user, pass = "WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE", "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE"
	const repo, javaRepo = "WHALEWATCH_TRIVY_DB_REPOSITORY", "WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"
	write := func(t *testing.T, vars map[string]string, variable, content string) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "login")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		vars[variable] = file
	}
	for name, c := range map[string]struct {
		change func(*testing.T, map[string]string)
		names  []string
	}{
		"only the username":            {func(_ *testing.T, m map[string]string) { delete(m, pass) }, []string{pass}},
		"only the password":            {func(_ *testing.T, m map[string]string) { delete(m, user) }, []string{user}},
		"a username file not there":    {func(_ *testing.T, m map[string]string) { m[user] += ".absent" }, []string{user}},
		"a password file not there":    {func(_ *testing.T, m map[string]string) { m[pass] += ".absent" }, []string{pass}},
		"an empty username":            {func(t *testing.T, m map[string]string) { write(t, m, user, "") }, []string{user}},
		"a username that is a newline": {func(t *testing.T, m map[string]string) { write(t, m, user, "\n") }, []string{user}},
		"an empty password":            {func(t *testing.T, m map[string]string) { write(t, m, pass, "\r\n") }, []string{pass}},
		"two lines in a password":      {func(t *testing.T, m map[string]string) { write(t, m, pass, "SECRET\nSECRET2\n") }, []string{pass}},
		"a control character":          {func(t *testing.T, m map[string]string) { write(t, m, user, "SE\x00CRET") }, []string{user}},
		"a space in a password":        {func(t *testing.T, m map[string]string) { write(t, m, pass, "SECRET two") }, []string{pass}},
		"a tab in a username":          {func(t *testing.T, m map[string]string) { write(t, m, user, "SECRET\ttwo") }, []string{user}},
		"a comma in a username":        {func(t *testing.T, m map[string]string) { write(t, m, user, "SECRET,two") }, []string{user}},
		"a comma in a password":        {func(t *testing.T, m map[string]string) { write(t, m, pass, "SECRET,two\n") }, []string{pass}},
		"no repository":                {func(_ *testing.T, m map[string]string) { delete(m, repo) }, []string{repo}},
		"no Java repository":           {func(_ *testing.T, m map[string]string) { delete(m, javaRepo) }, []string{javaRepo}},
		"neither repository":           {func(_ *testing.T, m map[string]string) { delete(m, repo); delete(m, javaRepo) }, []string{repo, javaRepo}},
		"a repository that is empty":   {func(_ *testing.T, m map[string]string) { m[repo] = "" }, []string{repo}},
		"several at once": {func(t *testing.T, m map[string]string) {
			write(t, m, pass, "SECRET,two")
			delete(m, javaRepo)
			m["WHALEWATCH_DATABASE_MAX_AGE"] = "SECRET-DURATION"
		}, []string{"WHALEWATCH_DATABASE_MAX_AGE", javaRepo, pass}},
	} {
		t.Run(name, func(t *testing.T) {
			vars := updaterEnv(t)
			loginFiles(t, vars, "robot", "s3cret")
			c.change(t, vars)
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
			for _, secret := range []string{"SECRET", "s3cret", "robot"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error holds %q: %v", secret, err)
				}
			}
		})
	}
}

// A setting that is present and empty is a setting that is not set.
//
// @spec DIST-CFG-003
func TestAnEmptyMirrorLoginSettingIsNotSet(t *testing.T) {
	vars := updaterEnv(t)
	vars["WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE"] = ""
	vars["WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE"] = ""
	s, _, err := updater.ParseSettings(env(vars))
	if err != nil || s.TrivyUsername != "" || s.TrivyPassword != "" {
		t.Fatalf("%+v, %v", s, err)
	}
}

// The digests of the tools are required, and are digests.
//
// @spec DIST-UPD-034, DIST-CFG-001, DIST-CFG-002
func TestUpdaterRequiresADigestForEachTool(t *testing.T) {
	vars := updaterEnv(t)
	s, _, err := updater.ParseSettings(env(vars))
	if err != nil || s.GrypeSHA256 != strings.Repeat("a", 64) || s.TrivySHA256 != strings.Repeat("b", 64) {
		t.Fatalf("settings %+v, %v", s, err)
	}
	for name, value := range map[string]string{"missing": "", "short": "abc123", "not hexadecimal": strings.Repeat("z", 64), "a path": "/usr/local/bin/grype"} {
		t.Run(name, func(t *testing.T) {
			for _, setting := range []string{"WHALEWATCH_GRYPE_SHA256", "WHALEWATCH_TRIVY_SHA256"} {
				vars := updaterEnv(t)
				vars[setting] = value
				_, _, err := updater.ParseSettings(env(vars))
				var bad *snapshot.SettingsError
				if !errors.As(err, &bad) || !slices.Equal(bad.Names, []string{setting}) {
					t.Fatalf("%s: %v", setting, err)
				}
			}
		})
	}
}

// The updater may be given the list of public keys the nodes trust, so that it
// builds on a snapshot an older key signed.
//
// @spec DIST-CFG-002, DIST-UPD-031
func TestUpdaterReadsThePublicKeysItStillTrusts(t *testing.T) {
	write := func(t *testing.T, data []byte) string {
		t.Helper()
		file := filepath.Join(t.TempDir(), "public.keys")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	own, old := snapshottest.NewKey(t, "key-1"), snapshottest.NewKey(t, "key-0")
	base := func(t *testing.T) map[string]string {
		vars := updaterEnv(t)
		if err := os.WriteFile(vars["WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"], snapshottest.PrivateFile(own), 0o600); err != nil {
			t.Fatal(err)
		}
		return vars
	}
	t.Run("none is set", func(t *testing.T) {
		s, _, err := updater.ParseSettings(env(base(t)))
		if err != nil || len(s.Trusted) != 0 {
			t.Fatalf("trusted %v, %v", s.Trusted, err)
		}
	})
	t.Run("a list with the older key and its own", func(t *testing.T) {
		vars := base(t)
		vars["WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"] = write(t, snapshottest.PublicFile(old, own))
		s, _, err := updater.ParseSettings(env(vars))
		if err != nil || len(s.Trusted) != 2 || !s.Trusted["key-0"].Equal(old.Public) {
			t.Fatalf("trusted %v, %v", s.Trusted, err)
		}
	})
	impostor := snapshottest.NewKey(t, "key-1")
	for name, file := range map[string]func(t *testing.T) string{
		"a file that is not there":                        func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
		"a file that is not a list of keys":               func(t *testing.T) string { return write(t, []byte("hunter2\n")) },
		"an empty list":                                   func(t *testing.T) string { return write(t, nil) },
		"its own key ID with a key it does not sign with": func(t *testing.T) string { return write(t, snapshottest.PublicFile(old, impostor)) },
	} {
		t.Run(name, func(t *testing.T) {
			vars := base(t)
			vars["WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"] = file(t)
			_, _, err := updater.ParseSettings(env(vars))
			var bad *snapshot.SettingsError
			if !errors.As(err, &bad) || !slices.Equal(bad.Names, []string{"WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE"}) {
				t.Fatalf("%v", err)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Error("the error holds the file's content")
			}
		})
	}
}
