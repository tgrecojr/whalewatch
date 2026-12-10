package deploy_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

// The statements the operator's README gives for the database's roles are run as
// they are written, and each role can then do what its program does and no more:
// the migration changes the schema, the API and the workers read and write rows
// and cannot change it, and the autoscaler reads the queue's depth and nothing
// else.
//
// @spec DEPLOY-K8S-021
func TestTheDocumentedDatabaseRolesCanDoWhatTheirProgramsDoAndNoMore(t *testing.T) {
	blocks := regexp.MustCompile("(?s)```sql\n(.*?)```").FindAllStringSubmatch(string(read(t, "README.md")), -1)
	var before, after string
	for _, b := range blocks {
		switch {
		case strings.Contains(b[1], "CREATE ROLE"):
			before = b[1]
		case strings.Contains(b[1], "queue_depth"):
			after = b[1]
		}
	}
	if before == "" || after == "" {
		t.Fatal("the README does not give the roles' statements and the autoscaler's grant")
	}

	ctx := context.Background()
	admin := testdb.Empty(t)
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	// Roles belong to the server, not the database, so each test run has its own.
	rename := func(sql string) string {
		return regexp.MustCompile(`whalewatch_(migrate|app|autoscaler)`).ReplaceAllString(sql, "whalewatch_${1}_"+hex.EncodeToString(suffix))
	}
	role := func(name string) string { return rename("whalewatch_" + name) }
	as := func(name string) string {
		u, err := url.Parse(admin)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.User(role(name))
		return u.String()
	}
	conn := func(url string) *pgx.Conn {
		c, err := pgx.Connect(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close(ctx) })
		return c
	}
	root := conn(admin)
	t.Cleanup(func() {
		for _, name := range []string{"app", "autoscaler", "migrate"} {
			for _, sql := range []string{"DROP OWNED BY " + role(name), "DROP ROLE IF EXISTS " + role(name)} {
				if _, err := root.Exec(ctx, sql); err != nil {
					t.Logf("%s: %v", sql, err)
				}
			}
		}
	})
	if _, err := root.Exec(ctx, rename(before)); err != nil {
		t.Fatalf("the README's statements for the roles fail: %v", err)
	}

	// The migration role brings the schema up to date.
	if applied, err := jobs.Migrate(ctx, as("migrate")); err != nil || applied == 0 {
		t.Fatalf("the migration role cannot migrate: %d changes, %v", applied, err)
	}
	if _, err := root.Exec(ctx, rename(after)); err != nil {
		t.Fatalf("the README's grant for the autoscaler fails: %v", err)
	}

	// The API's and the workers' role opens the store and works a job through it.
	store, err := jobs.Open(ctx, as("app"), jobs.DefaultSettings())
	if err != nil {
		t.Fatalf("the application role cannot open the job store: %v", err)
	}
	defer store.Close()
	submitted, err := store.Submit(ctx, jobs.Target{
		Registry: "registry.example.com", Repository: "team/app", Reference: "registry.example.com/team/app:1.0",
		Digest: "sha256:" + strings.Repeat("a", 64), Platform: "linux/amd64",
	}, jobs.Requester{CorrelationID: "c", CorrelationSource: "gateway", Caller: "pipeline"})
	if err != nil {
		t.Fatalf("the application role cannot submit: %v", err)
	}
	claim, err := store.Claim(ctx, jobs.ToolVersions{Syft: "1", Grype: "1", Trivy: "1"})
	if err != nil || claim == nil || claim.ScanID != submitted.ScanID {
		t.Fatalf("the application role cannot claim: %+v, %v", claim, err)
	}
	if err := jobs.NewSweeper(store, nil).Sweep(ctx); err != nil {
		t.Errorf("the application role cannot sweep: %v", err)
	}
	app := conn(as("app"))
	for _, sql := range []string{
		"CREATE TABLE intruder (x int)", "ALTER TABLE jobs ADD COLUMN x int", "DROP TABLE jobs",
		"DROP VIEW queue_depth", "TRUNCATE jobs", "CREATE INDEX intruder ON jobs (state)",
	} {
		if _, err := app.Exec(ctx, sql); err == nil {
			t.Errorf("the application role may run %q", sql)
		}
	}
	// Its own schema is not ahead after all that: nothing was changed.
	if _, err := jobs.Migrate(ctx, as("migrate")); err != nil {
		t.Errorf("a second migration fails: %v", err)
	}

	// The autoscaler reads the number the scaler asks for, and nothing else.
	scaler := conn(as("autoscaler"))
	var unended int64
	if err := scaler.QueryRow(ctx, "SELECT unended FROM queue_depth").Scan(&unended); err != nil || unended != 1 {
		t.Errorf("the autoscaler reads %d unended jobs (%v), want the 1 that is running", unended, err)
	}
	for _, sql := range []string{
		"SELECT count(*) FROM jobs", "SELECT count(*) FROM requests", "UPDATE jobs SET state = 'DONE'",
		"DELETE FROM jobs", "CREATE TABLE intruder (x int)", "INSERT INTO queue_report DEFAULT VALUES",
	} {
		if _, err := scaler.Exec(ctx, sql); err == nil {
			t.Errorf("the autoscaler may run %q", sql)
		}
	}
}
