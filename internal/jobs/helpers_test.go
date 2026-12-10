package jobs_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// newDatabase creates an empty database for one test and returns its URL. A test
// that needs a database fails without one, so that none can pass unrun.
func newDatabase(t *testing.T) string {
	t.Helper()
	server := os.Getenv("WHALEWATCH_TEST_DATABASE_URL")
	if server == "" {
		t.Fatal("no database: run scripts/with-postgres.sh go test ./...")
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "test_" + hex.EncodeToString(suffix)
	admin := connect(t, server)
	if _, err := admin.Exec(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func connect(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// db is a store on its own database, with a second connection through which a
// test can arrange what only time or another process would.
type db struct {
	t     *testing.T
	url   string
	store *jobs.Store
	conn  *pgx.Conn
}

func newStore(t *testing.T) *db {
	t.Helper()
	return newStoreWith(t, jobs.DefaultSettings())
}

func newStoreWith(t *testing.T, settings jobs.Settings) *db {
	t.Helper()
	url := newDatabase(t)
	if _, err := jobs.Migrate(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(t.Context(), url, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return &db{t: t, url: url, store: store, conn: connect(t, url)}
}

func (d *db) exec(sql string, args ...any) {
	d.t.Helper()
	if _, err := d.conn.Exec(context.Background(), sql, args...); err != nil {
		d.t.Fatal(err)
	}
}

func (d *db) now() time.Time {
	d.t.Helper()
	var now time.Time
	if err := d.conn.QueryRow(context.Background(), "SELECT clock_timestamp()").Scan(&now); err != nil {
		d.t.Fatal(err)
	}
	return now
}

// age moves every time a job holds into the past, as though that much had passed.
func (d *db) age(scanID string, by time.Duration) {
	d.t.Helper()
	columns := []string{"created_at", "last_requested_at", "last_queued_at", "claimed_at", "not_before",
		"lease_expires_at", "scan_deadline_at", "abandon_at", "ended_at", "expires_at"}
	for i, column := range columns {
		columns[i] = column + " = " + column + " - make_interval(secs => $2)"
	}
	d.exec("UPDATE jobs SET "+strings.Join(columns, ", ")+" WHERE scan_id = $1", scanID, by.Seconds())
}

func target(name string) jobs.Target {
	return jobs.Target{
		Registry: "registry.example.com", Repository: "team/" + name,
		Reference: "registry.example.com/team/" + name + ":1.0",
		Digest:    "sha256:" + strings.Repeat("a", 64), Platform: "linux/amd64",
	}
}

func requester(id string) jobs.Requester {
	return jobs.Requester{CorrelationID: id, CorrelationSource: "gateway", Caller: "pipeline-" + id}
}

var versions = jobs.ToolVersions{Syft: "1.57.2", Grype: "0.122.1", Trivy: "0.77.0"}

func (d *db) submit(t jobs.Target, id string) jobs.Submission {
	d.t.Helper()
	s, err := d.store.Submit(context.Background(), t, requester(id))
	if err != nil {
		d.t.Fatal(err)
	}
	return s
}

func (d *db) claim() *jobs.Claim {
	d.t.Helper()
	c, err := d.store.Claim(context.Background(), versions)
	if err != nil {
		d.t.Fatal(err)
	}
	return c
}

// claimed submits one job and claims it.
func (d *db) claimed(name string) *jobs.Claim {
	d.t.Helper()
	s := d.submit(target(name), name)
	c := d.claim()
	if c == nil || c.ScanID != s.ScanID {
		d.t.Fatalf("claimed %+v, want job %s", c, s.ScanID)
	}
	return c
}

func (d *db) get(scanID string) jobs.Job {
	d.t.Helper()
	j, err := d.store.Get(context.Background(), scanID)
	if err != nil {
		d.t.Fatal(err)
	}
	return j
}

func correlations(requests []jobs.Request) []string {
	var out []string
	for _, r := range requests {
		out = append(out, r.CorrelationID)
	}
	slices.Sort(out)
	return out
}

// within says whether a time the database recorded fell between two of its own.
func within(t, from, to time.Time) bool { return !t.Before(from) && !t.After(to) }
