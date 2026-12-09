package snapshot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // the driver Grype's database is read with

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

// DBInfo is what a database says of itself.
type DBInfo struct {
	Built  time.Time
	Schema string
}

// VerifyError says why a database was refused.
type VerifyError struct {
	Reason logging.ReasonCode
	Err    error
}

func (e *VerifyError) Error() string { return fmt.Sprintf("%s: %v", e.Reason, e.Err) }
func (e *VerifyError) Unwrap() error { return e.Err }

func unreadable(err error) error {
	return &VerifyError{Reason: logging.ReasonDatabaseUnreadable, Err: err}
}

// VerifyDatabase opens the database named name under the cache directory root,
// reads its metadata, and checks that its schema is one this build reads.
//
// @spec DIST-SNAP-008, DIST-UPD-008, DIST-UPD-009, DIST-SYNC-012
func VerifyDatabase(ctx context.Context, name, root string) (DBInfo, error) {
	var info DBInfo
	var err error
	switch name {
	case Grype:
		info, err = verifyGrype(ctx, filepath.Join(root, "grype", "6", "vulnerability.db"))
	case Trivy:
		info, err = verifyTrivy(name, filepath.Join(root, "trivy", "db"), "trivy.db")
	case TrivyJava:
		info, err = verifyTrivy(name, filepath.Join(root, "trivy", "java-db"), "trivy-java.db")
	default:
		err = unreadable(fmt.Errorf("no database is named %q", name))
	}
	if err != nil {
		return DBInfo{}, err
	}
	if !pin.SupportedSchema(name, info.Schema) {
		return DBInfo{}, &VerifyError{Reason: logging.ReasonSchemaUnsupported, Err: fmt.Errorf("%s has schema %s", name, info.Schema)}
	}
	return info, nil
}

func verifyGrype(ctx context.Context, path string) (DBInfo, error) {
	if _, err := os.Stat(path); err != nil {
		return DBInfo{}, unreadable(err)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return DBInfo{}, unreadable(err)
	}
	// Read-only and immutable, so that opening it writes nothing beside it.
	location := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return DBInfo{}, unreadable(err)
	}
	defer func() { _ = db.Close() }()
	var built string
	var model, revision, addition int
	err = db.QueryRowContext(ctx, "SELECT CAST(build_timestamp AS TEXT), model, revision, addition FROM db_metadata LIMIT 1").
		Scan(&built, &model, &revision, &addition)
	if err != nil {
		return DBInfo{}, unreadable(err)
	}
	info := DBInfo{Schema: fmt.Sprintf("%d.%d.%d", model, revision, addition)}
	if info.Built, err = parseBuildTime(built); err != nil {
		return DBInfo{}, unreadable(err)
	}
	if !pin.SupportedSchema(Grype, info.Schema) {
		return info, nil // the schema check says why
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM operating_systems").Scan(&count); err != nil {
		return DBInfo{}, unreadable(err)
	}
	return info, nil
}

func parseBuildTime(s string) (time.Time, error) {
	for _, layout := range []string{"2006-01-02 15:04:05.999999999-07:00", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("the build time is not a time")
}

func verifyTrivy(name, dir, file string) (DBInfo, error) {
	data, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return DBInfo{}, unreadable(err)
	}
	var meta struct {
		Version   int
		UpdatedAt time.Time
	}
	if err := json.Unmarshal(data, &meta); err != nil || meta.UpdatedAt.IsZero() {
		return DBInfo{}, unreadable(fmt.Errorf("the metadata of %s does not parse", name))
	}
	if st, err := os.Stat(filepath.Join(dir, file)); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return DBInfo{}, unreadable(fmt.Errorf("the database of %s is missing or empty", name))
	}
	return DBInfo{Built: meta.UpdatedAt.UTC(), Schema: fmt.Sprint(meta.Version)}, nil
}
