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
			s.write("grype.run.json", string(grypeDocument("")))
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
