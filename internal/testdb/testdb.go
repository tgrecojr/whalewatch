// Package testdb gives a test a PostgreSQL database of its own.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// New creates a database for one test with the job store's schema applied, as
// the migration program leaves it, drops it when the test ends, and returns its
// URL. A test that needs a database fails without one, so that none can pass
// unrun.
func New(t *testing.T) string {
	t.Helper()
	url := Empty(t)
	if _, err := jobs.Migrate(context.Background(), url); err != nil {
		t.Fatal(err)
	}
	return url
}

// Empty is New without the schema.
func Empty(t *testing.T) string {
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
	admin, err := pgx.Connect(context.Background(), server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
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
