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
	// @spec OBS-DATA-008
	if len(logged) != 3 || logged[0]["event"] != "service.started" || logged[1]["event"] != "schema.migrated" ||
		logged[1]["service"] != "migrate" || logged[2]["event"] != "service.stopping" || logged[2]["reason_code"] != "COMPLETED" {
		t.Fatalf("logged %v, want the start, schema.migrated, and the stop of a run that completed", logged)
	}
	applied, _ := logged[1]["changes"].(float64)
	if applied < 2 {
		t.Errorf("%v changes applied to an empty database, want every schema file", logged[1]["changes"])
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
	if again := lines(t, &second); len(again) != 3 || again[1]["event"] != "schema.migrated" || again[1]["changes"] != float64(0) {
		t.Errorf("a current database logged %v, want schema.migrated with no changes", again)
	}
}

// @spec JOB-STORE-014, OBS-DATA-008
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

// @spec JOB-STORE-014, OBS-DATA-008
func TestMigrateThatCannotReachTheDatabaseFailsWithoutRepeatingItsURL(t *testing.T) {
	var out bytes.Buffer
	getenv := env(map[string]string{"WHALEWATCH_DATABASE_URL": "postgres://user:s3cret-password@127.0.0.1:1/none?connect_timeout=2"})
	if code := run(context.Background(), getenv, &out); code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	logged := lines(t, &out)
	if len(logged) != 3 || logged[0]["event"] != "service.started" || logged[1]["event"] != "dependency.failed" ||
		logged[1]["dependency"] != "postgres" || logged[2]["event"] != "service.stopping" || logged[2]["reason_code"] != "FAILED" {
		t.Errorf("logged %v, want the start, dependency.failed for postgres, and the stop of a run that failed", logged)
	}
	if strings.Contains(out.String(), "s3cret-password") {
		t.Error("the job store URL's password was logged")
	}
}
