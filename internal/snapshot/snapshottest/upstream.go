package snapshottest

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the driver the databases are read with

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// GrypeOptions shape a fake Grype database.
type GrypeOptions struct {
	Built      time.Time
	Model      int  // 6 when zero
	NotSQLite  bool // the file is not a database
	NoOSTable  bool // the operating_systems table is missing
	NoMetadata bool // db_metadata is empty
}

// WriteGrype writes the files the Grype tool leaves under a cache directory,
// including last_update_check.
func WriteGrype(dir string, o GrypeOptions) error {
	d := filepath.Join(dir, "grype", "6")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	path := filepath.Join(d, "vulnerability.db")
	if o.NotSQLite {
		if err := os.WriteFile(path, []byte("this is not a database"), 0o600); err != nil {
			return err
		}
	} else if err := writeGrypeDB(path, o); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(d, "import.json"), []byte(`{"digest":"xxh64:0"}`), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d, "last_update_check"), []byte("2026-12-09T00:00:00Z"), 0o600)
}

func writeGrypeDB(path string, o GrypeOptions) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	model := o.Model
	if model == 0 {
		model = 6
	}
	statements := []string{
		"CREATE TABLE db_metadata (build_timestamp datetime NOT NULL, model integer NOT NULL, revision integer NOT NULL, addition integer NOT NULL)",
		"CREATE TABLE packages (id integer PRIMARY KEY, ecosystem text, name text)",
	}
	if !o.NoOSTable {
		statements = append(statements, "CREATE TABLE operating_systems (id integer PRIMARY KEY, name text, major_version text)",
			"INSERT INTO operating_systems (name, major_version) VALUES ('debian', '12')")
	}
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	if !o.NoMetadata {
		_, err = db.Exec("INSERT INTO db_metadata VALUES (?, ?, 1, 10)", o.Built.UTC().Format("2006-01-02 15:04:05")+"+00:00", model)
	}
	return err
}

// TrivyOptions shape a fake Trivy database or Trivy Java database.
type TrivyOptions struct {
	Built      time.Time
	Version    int  // 2 for trivy, 1 for trivy-java when zero
	Empty      bool // the database file is empty
	BadJSON    bool // metadata.json does not parse
	NoMetadata bool
}

// WriteTrivy writes the files the Trivy tool leaves under a cache directory for
// the database name ("trivy" or "trivy-java").
func WriteTrivy(dir, name string, o TrivyOptions) error {
	sub, file, version := filepath.Join("trivy", "db"), "trivy.db", 2
	if name == snapshot.TrivyJava {
		sub, file, version = filepath.Join("trivy", "java-db"), "trivy-java.db", 1
	}
	if o.Version != 0 {
		version = o.Version
	}
	d := filepath.Join(dir, sub)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	content := []byte(fmt.Sprintf("%s database built %s", name, o.Built.UTC().Format(time.RFC3339)))
	if o.Empty {
		content = nil
	}
	if err := os.WriteFile(filepath.Join(d, file), content, 0o600); err != nil {
		return err
	}
	if o.NoMetadata {
		return nil
	}
	meta, err := json.Marshal(map[string]any{
		"Version": version, "UpdatedAt": o.Built.UTC().Format(time.RFC3339),
		"NextUpdate": o.Built.Add(24 * time.Hour).UTC().Format(time.RFC3339), "DownloadedAt": "2026-12-09T11:55:00Z",
	})
	if err != nil {
		return err
	}
	if o.BadJSON {
		meta = []byte("{not json")
	}
	return os.WriteFile(filepath.Join(d, "metadata.json"), meta, 0o600)
}

// Upstream is a fake of the publishers of the databases, as the tools reach them.
type Upstream struct {
	mu     sync.Mutex
	built  map[string]time.Time
	errs   map[string]error
	alters map[string]func(dir string) error
	grype  GrypeOptions
	trivy  map[string]TrivyOptions
	Calls  []string
}

// NewUpstream makes an upstream whose databases were built at the given times.
func NewUpstream(grype, trivy, java time.Time) *Upstream {
	return &Upstream{
		built:  map[string]time.Time{snapshot.Grype: grype, snapshot.Trivy: trivy, snapshot.TrivyJava: java},
		errs:   map[string]error{},
		alters: map[string]func(string) error{},
		trivy:  map[string]TrivyOptions{},
	}
}

// Publish says a database was built again at a time.
func (u *Upstream) Publish(name string, built time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.built[name] = built
}

// Fail makes fetching a database fail, or work again with nil.
func (u *Upstream) Fail(name string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.errs[name] = err
}

// Alter changes what a fetch leaves in the cache directory, or restores it with nil.
func (u *Upstream) Alter(name string, f func(dir string) error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.alters[name] = f
}

// Grype sets how the Grype database is built.
func (u *Upstream) Grype(o GrypeOptions) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.grype = o
}

// Trivy sets how a Trivy database is built.
func (u *Upstream) Trivy(name string, o TrivyOptions) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.trivy[name] = o
}

// Fetch implements the updater's fetcher.
func (u *Upstream) Fetch(ctx context.Context, name, dir string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, name)
	if err := u.errs[name]; err != nil {
		return err
	}
	built := u.built[name]
	var err error
	switch name {
	case snapshot.Grype:
		o := u.grype
		o.Built = built
		err = WriteGrype(dir, o)
	default:
		o := u.trivy[name]
		o.Built = built
		err = WriteTrivy(dir, name, o)
	}
	if err != nil {
		return err
	}
	if alter := u.alters[name]; alter != nil {
		return alter(dir)
	}
	return nil
}
