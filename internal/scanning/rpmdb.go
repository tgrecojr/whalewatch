package scanning

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
)

// maxEmptyDatabase bounds the rpm databases kept to be checked. An empty one is
// about 200 KiB.
const maxEmptyDatabase = 1 << 20

// undeterminedRPM is Syft saying that an rpm database gave it no packages.
const undeterminedRPM = "rpm-db-cataloger: unable to determine packages"

var rpmDirectories = []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"}

var rpmDatabaseNames = []string{"Packages", "Packages.db", "rpmdb.sqlite"}

// isRPMDatabase reports whether a path is where an rpm database is kept.
func isRPMDatabase(name string) bool {
	return slices.Contains(rpmDirectories, path.Dir(name)) && slices.Contains(rpmDatabaseNames, path.Base(name))
}

// keptForCheck reports whether a layer's file is a database whose content the
// index keeps.
func keptForCheck(name string, size int64) bool {
	return size <= maxEmptyDatabase && isRPMDatabase(name) && path.Base(name) == "rpmdb.sqlite"
}

// emptyRPMDatabases lists the SQLite rpm databases of the image that are shown
// to hold no package. One that cannot be shown to is left out.
//
// @spec SCAN-CAT-010
func emptyRPMDatabases(ctx context.Context, x fileIndex, scratch string) []string {
	var empty []string
	for _, dir := range rpmDirectories {
		name := dir + "/rpmdb.sqlite"
		database, _, ok := x.resolve(name)
		if !ok || database.content == nil {
			continue
		}
		// Writes still in the log are not in the database file.
		parent, _, _ := x.resolve(dir)
		if wal, ok := parent.children["rpmdb.sqlite-wal"]; ok && !wal.isEmpty {
			continue
		}
		if holdsNoPackage(ctx, database.content, scratch) {
			empty = append(empty, name)
		}
	}
	return empty
}

// holdsNoPackage reads a copy of a database, kept under a name of the worker's
// own in the scan's scratch directory.
func holdsNoPackage(ctx context.Context, content []byte, scratch string) bool {
	dir, err := os.MkdirTemp(scratch, "rpmdb-")
	if err != nil {
		return false
	}
	copied := filepath.Join(dir, "rpmdb.sqlite")
	if err := os.WriteFile(copied, content, 0o600); err != nil {
		return false
	}
	db, err := openDatabase(copied)
	if err != nil {
		return false
	}
	defer func() { _ = db.Close() }()
	var tables, packages int
	err = db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'Packages'`).Scan(&tables)
	if err != nil || tables != 1 {
		return false
	}
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM Packages LIMIT 1)`).Scan(&packages)
	return err == nil && packages == 0
}
