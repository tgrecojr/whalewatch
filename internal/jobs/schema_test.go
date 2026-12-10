package jobs_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// Migrations start together on an empty database, and again on a current one.
//
// @spec JOB-STORE-008, JOB-STORE-014
func TestSchemaIsAppliedOnce(t *testing.T) {
	url := newDatabase(t)
	for _, when := range []string{"an empty database", "a current one"} {
		var wait sync.WaitGroup
		errs := make([]error, 8)
		applied := make([]int, 8)
		for i := range errs {
			wait.Go(func() { applied[i], errs[i] = jobs.Migrate(context.Background(), url) })
		}
		wait.Wait()
		total := 0
		for i, err := range errs {
			if err != nil {
				t.Fatalf("migrating %s: %v", when, err)
			}
			total += applied[i]
		}
		// Whichever run came first applied every change, and the rest none.
		want := 0
		if when == "an empty database" {
			want = schemaChanges
		}
		if total != want {
			t.Errorf("%s: %d changes applied in all, want %d", when, total, want)
		}
	}
	store, err := jobs.Open(t.Context(), url, jobs.DefaultSettings())
	if err != nil {
		t.Fatalf("opening a migrated database: %v", err)
	}
	store.Close()
}

// schemaChanges is how many schema files the program holds.
const schemaChanges = 2

// A program that only uses the job store changes nothing in it, and refuses a
// schema that is not its own.
//
// @spec JOB-STORE-012, JOB-STORE-013
func TestOpenRefusesASchemaThatIsNotTheProgramsAndChangesNothing(t *testing.T) {
	url := newDatabase(t)
	conn := connect(t, url)
	tables := func() int {
		t.Helper()
		var n int
		err := conn.QueryRow(context.Background(),
			"SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'").Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Nothing applied.
	if _, err := jobs.Open(t.Context(), url, jobs.DefaultSettings()); !errors.Is(err, jobs.ErrSchemaBehind) {
		t.Errorf("an empty database: %v, want ErrSchemaBehind", err)
	}
	if n := tables(); n != 0 {
		t.Errorf("opening an empty database left %d tables in it", n)
	}

	if _, err := jobs.Migrate(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	before := tables()

	// One change short.
	var last string
	if err := conn.QueryRow(context.Background(), "DELETE FROM schema_changes WHERE name = (SELECT max(name) FROM schema_changes) RETURNING name").Scan(&last); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Open(t.Context(), url, jobs.DefaultSettings()); !errors.Is(err, jobs.ErrSchemaBehind) {
		t.Errorf("a database one change short: %v, want ErrSchemaBehind", err)
	}
	if _, err := conn.Exec(context.Background(), "INSERT INTO schema_changes (name) VALUES ($1)", last); err != nil {
		t.Fatal(err)
	}

	// A change from a later release.
	if _, err := conn.Exec(context.Background(), "INSERT INTO schema_changes (name) VALUES ('schema/9999_later.sql')"); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.Open(t.Context(), url, jobs.DefaultSettings()); !errors.Is(err, jobs.ErrSchemaAhead) {
		t.Errorf("a database with a later change: %v, want ErrSchemaAhead", err)
	}
	if n := tables(); n != before {
		t.Errorf("opening changed the number of tables from %d to %d", before, n)
	}
}

// @spec JOB-STORE-017
func TestTheQueueDepthViewCountsUnendedJobs(t *testing.T) {
	d := newStore(t)
	ended := d.claimed("ended")
	if _, err := d.store.Fail(t.Context(), ended.Held); err != nil {
		t.Fatal(err)
	}
	d.claimed("running")
	d.submit(target("queued-1"), "a")
	d.submit(target("queued-2"), "b")
	var queued, running, unended int64
	var types [3]string
	err := d.conn.QueryRow(t.Context(), `
		SELECT queued, running, unended, pg_typeof(queued)::text, pg_typeof(running)::text, pg_typeof(unended)::text
		FROM queue_depth`).Scan(&queued, &running, &unended, &types[0], &types[1], &types[2])
	if err != nil {
		t.Fatal(err)
	}
	if queued != 2 || running != 1 || unended != 3 {
		t.Errorf("queued %d, running %d, unended %d; want 2, 1, 3", queued, running, unended)
	}
	for _, typ := range types {
		if typ != "bigint" {
			t.Errorf("a column of type %s, want bigint", typ)
		}
	}
}

// @spec JOB-STORE-015
func TestTheStoreKeepsNoMoreConnectionsThanItsPool(t *testing.T) {
	settings := jobs.DefaultSettings()
	settings.PoolSize = 2
	d := newStoreWith(t, settings)
	// More calls at once than the pool has connections: each holds one for a moment.
	var wait sync.WaitGroup
	for range 12 {
		wait.Go(func() { _ = d.store.Ping(context.Background()) })
	}
	peak := 0
	for range 50 {
		var n int
		err := d.conn.QueryRow(t.Context(),
			"SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()").Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		peak = max(peak, n)
	}
	wait.Wait()
	if peak > 2 {
		t.Errorf("%d connections at once, with a pool of 2", peak)
	}
}
