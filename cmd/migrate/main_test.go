package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

func lines(t *testing.T, out *bytes.Buffer) []map[string]any {
	t.Helper()
	var all []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		all = append(all, m)
	}
	return all
}

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

// @spec JOB-STORE-014, OBS-DATA-015
func TestMigrateAppliesTheSchemaAndSaysHowMuch(t *testing.T) {
	url := testdb.Empty(t)
	// Nothing else is read, so nothing else need be right.
	getenv := env(map[string]string{"WHALEWATCH_DATABASE_URL": url, "WHALEWATCH_LEASE": "nonsense", "WHALEWATCH_SBOM_STORE": "REPLACE_ME"})

	var first bytes.Buffer
	if code := run(context.Background(), getenv, &first); code != 0 {
		t.Fatalf("exit code %d on an empty database, want 0: %s", code, first.String())
	}
	logged := lines(t, &first)
	if len(logged) != 1 || logged[0]["event"] != "schema.migrated" || logged[0]["service"] != "migrate" {
		t.Fatalf("logged %v, want schema.migrated alone", logged)
	}
	applied, _ := logged[0]["changes"].(float64)
	if applied < 2 {
		t.Errorf("%v changes applied to an empty database, want every schema file", logged[0]["changes"])
	}

	// The API and the workers can now open it.
	store, err := jobs.Open(context.Background(), url, jobs.DefaultSettings())
	if err != nil {
		t.Fatalf("opening the migrated database: %v", err)
	}
	store.Close()

	var second bytes.Buffer
	if code := run(context.Background(), getenv, &second); code != 0 {
		t.Fatalf("exit code %d on a current database, want 0", code)
	}
	if again := lines(t, &second); len(again) != 1 || again[0]["event"] != "schema.migrated" || again[0]["changes"] != float64(0) {
		t.Errorf("a current database logged %v, want schema.migrated with no changes", again)
	}
}

// @spec JOB-STORE-014
func TestMigrateRefusesWithoutADatabaseURL(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"not set":               {},
		"a placeholder left in": {"WHALEWATCH_DATABASE_URL": "postgres://whalewatch:REPLACE_ME@db/whalewatch"},
	} {
		var out bytes.Buffer
		if code := run(context.Background(), env(values), &out); code != 1 {
			t.Errorf("%s: exit code %d, want 1", name, code)
		}
		logged := lines(t, &out)
		if len(logged) != 1 || logged[0]["event"] != "service.refused" || logged[0]["settings"] != "WHALEWATCH_DATABASE_URL" {
			t.Errorf("%s: logged %v, want service.refused naming the URL once", name, logged)
		}
		if strings.Contains(out.String(), "REPLACE_ME") {
			t.Errorf("%s: the value was logged", name)
		}
	}
}

// @spec JOB-STORE-014
func TestMigrateThatCannotReachTheDatabaseFailsWithoutRepeatingItsURL(t *testing.T) {
	var out bytes.Buffer
	getenv := env(map[string]string{"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@127.0.0.1:1/none?connect_timeout=2"})
	if code := run(context.Background(), getenv, &out); code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	logged := lines(t, &out)
	if len(logged) != 1 || logged[0]["event"] != "dependency.failed" || logged[0]["dependency"] != "postgres" {
		t.Errorf("logged %v, want dependency.failed for postgres", logged)
	}
	if strings.Contains(out.String(), "s3cret-password") {
		t.Error("the job store URL's password was logged")
	}
}
