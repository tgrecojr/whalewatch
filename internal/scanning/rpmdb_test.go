package scanning

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

const (
	rpmDB      = "var/lib/rpm/rpmdb.sqlite"
	rpmSpare   = "usr/lib/sysimage/rpm/rpmdb.sqlite"
	noPackages = "rpm-db-cataloger: unable to determine packages"
)

// sqliteFile is the content of a database made by the statements.
func sqliteFile(t *testing.T, statements ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A database from an image is opened so that it can change nothing and its
// schema is not trusted.
//
// @spec SCAN-CAT-011
func TestImageDatabaseIsOpenedUntrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	content := sqliteFile(t, `CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB)`)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := openUntrusted(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for pragma, want := range map[string]int{"trusted_schema": 0, "query_only": 1, "cell_size_check": 1} {
		var got int
		if err := db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got); err != nil || got != want {
			t.Errorf("%s is %d (%v), want %d", pragma, got, err, want)
		}
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO Packages VALUES (1, x'00')`); err == nil {
		t.Error("the database could be written")
	}
	if _, err := db.ExecContext(t.Context(), `CREATE TABLE other(x)`); err == nil {
		t.Error("the schema could be changed")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != content {
		t.Errorf("the file changed: %v", err)
	}
	if left, _ := filepath.Glob(path + "-*"); len(left) != 0 {
		t.Errorf("files were left beside it: %q", left)
	}
}

// An image like the Oracle Linux ones holds its packages in one rpm database and
// an empty second one. Only a database shown to be empty, beside one that was
// read, is passed over.
//
// @spec SCAN-CAT-010, SCAN-CAT-004, SCAN-IDX-005, SCAN-IDX-001
func TestEmptySecondRPMDatabase(t *testing.T) {
	const table = `CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB)`
	empty := sqliteFile(t, table)
	type image struct {
		files    layer
		spare    string   // the path Syft's error is on
		readFrom string   // where the rpm package was read from; "" for none
		errors   []string // Syft's errors on that path
	}
	for name, c := range map[string]struct {
		change  func(*image)
		ignored bool
	}{
		"empty":                {func(*image) {}, true},
		"empty with empty wal": {func(i *image) { i.files[rpmSpare+"-wal"] = "" }, true},
		"the other way round": {func(i *image) {
			i.files = layer{rpmSpare: "x", rpmDB: empty}
			i.spare, i.readFrom = "/"+rpmDB, "/"+rpmSpare
		}, true},

		"holds a package": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `INSERT INTO Packages VALUES (1, x'00')`)
		}, false},
		"no Packages table": {func(i *image) { i.files[rpmSpare] = sqliteFile(t, `CREATE TABLE other(x)`) }, false},
		// An rpm database holds nothing that makes its reader run something.
		"holds a view": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `CREATE VIEW v AS SELECT 1`)
		}, false},
		"Packages is a view": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, `CREATE TABLE held(hnum INTEGER)`, `CREATE VIEW Packages AS SELECT hnum FROM held`)
		}, false},
		"holds a trigger": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `CREATE TRIGGER g AFTER INSERT ON Packages BEGIN DELETE FROM Packages; END`)
		}, false},
		"holds a virtual table": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `CREATE VIRTUAL TABLE v USING fts5(x)`)
		}, false},
		"holds another table and an index": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `CREATE TABLE Name(key TEXT, hnum INTEGER)`, `CREATE INDEX n ON Name(key)`)
		}, true},
		"not a database": {func(i *image) {
			i.files[rpmSpare] = strings.Repeat("not a database ", 100)
		}, false},
		"empty file": {func(i *image) { i.files[rpmSpare] = "" }, false},
		"over 1 MiB": {func(i *image) {
			i.files[rpmSpare] = sqliteFile(t, table, `CREATE TABLE pad(b BLOB)`, `INSERT INTO pad VALUES (zeroblob(1100000))`)
		}, false},
		"wal holds data":        {func(i *image) { i.files[rpmSpare+"-wal"] = "pending writes" }, false},
		"no package read":       {func(i *image) { i.readFrom = "" }, false},
		"read only from itself": {func(i *image) { i.readFrom = i.spare }, false},
		"read from elsewhere":   {func(i *image) { i.readFrom = "/app/some.rpm" }, false},
		"another error": {func(i *image) {
			i.errors = []string{"rpm-db-cataloger: unable to open the database"}
		}, false},
		"another cataloger": {func(i *image) {
			i.errors = []string{"binary-classifier-cataloger: unable to determine packages"}
		}, false},
		"outside the rpm directories": {func(i *image) {
			i.files["app/rpmdb.sqlite"], i.spare = empty, "/app/rpmdb.sqlite"
		}, false},
		"not in the image": {func(i *image) { delete(i.files, rpmSpare) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			i := image{
				files: layer{rpmDB: "x", rpmSpare: empty},
				spare: "/" + rpmSpare, readFrom: "/" + rpmDB, errors: []string{noPackages},
			}
			c.change(&i)

			var artifacts []artifact
			if i.readFrom != "" {
				artifacts = append(artifacts, at(artifact{id: "bash", typ: "rpm", name: "bash", version: "5"}, i.readFrom, i.readFrom))
			}
			quoted := make([]string, len(i.errors))
			for n, e := range i.errors {
				quoted[n] = fmt.Sprintf("%q", e)
			}
			unknowns := fmt.Sprintf(`[{"location": {"path": %q}, "unknowns": [%s]}]`, i.spare, strings.Join(quoted, ","))

			s := newStandIn(t)
			s.write("syft.scan.json", string(syftDocument(`{"id": "ol", "versionID": "9.9"}`, unknowns, artifacts...)))
			s.write("syft.convert.json", `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`)
			s.write("grype.run.json", string(grypeDocument(matchedAs("oraclelinux", "9.9"))))
			i.files["etc/os-release"] = "ID=ol\n"
			r := request(t)
			r.Layout = imageOf(t, "application/vnd.oci.image.layer.v1.tar+gzip", i.files)

			got := s.scan(t.Context(), s.config(), r).Cataloger
			reported := slices.ContainsFunc(got.Unread, func(item result.UnreadItem) bool { return item.Path == i.spare })
			if reported == c.ignored {
				t.Errorf("%s: unread %+v, want ignored %v", got.Status, got.Unread, c.ignored)
			}
			if c.ignored && !got.OS.PackageDBReadable {
				t.Errorf("OS %+v", got.OS)
			}
		})
	}
}
