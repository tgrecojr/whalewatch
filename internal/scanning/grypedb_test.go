package scanning

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

var scanStart = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// release is one operating system entry of a test database.
type release struct {
	name, major, minor, label, channel, eol string
	noAdvisories                            bool
}

var releases = []release{
	{name: "alpine", major: "3", minor: "22", eol: "2027-05-01"},
	{name: "alpine", major: "3", minor: "21", eol: "2026-12-08"},
	{name: "alpine", major: "3", minor: "20", eol: "2026-12-09"},
	{name: "alpine", major: "3", minor: "19", eol: "2025-11-01"},
	{name: "alpine", label: "edge"},
	{name: "ubuntu", major: "24", minor: "4", eol: "2029-05-31"},
	{name: "ubuntu", major: "24", minor: "4", channel: "esm", eol: "2020-01-01"},
	{name: "ubuntu", major: "25", minor: "10"},
	{name: "ubuntu", major: "20", minor: "4", channel: "esm", eol: "2030-05-31"},
	{name: "debian", major: "12", eol: "2028-06-30"},
	{name: "debian", major: "13"},
	{name: "debian", major: "11", eol: "2025-01-01", noAdvisories: true},
	{name: "debian", major: "14", eol: "2031-01-01", noAdvisories: true},
	{name: "redhat", major: "9", eol: "2032-05-31"},
	{name: "redhat", major: "9", minor: "4", channel: "eus", eol: "2020-01-01"},
	{name: "redhat", major: "8", minor: "6", eol: "2029-05-31"},
	{name: "redhat", major: "7", eol: "2024-06-30"},
	{name: "redhat", major: "6", eol: "2030-01-01"},
	{name: "redhat", major: "6", minor: "1", eol: "2020-01-01"},
	{name: "sles", major: "15"},
	{name: "sles", major: "15", minor: "7", eol: "2031-07-31"},
	{name: "amazonlinux", major: "2023", eol: "2029-06-30"},
	{name: "amazonlinux", major: "2", eol: "2026-06-30"},
	{name: "oraclelinux", major: "9", eol: "2032-06-30"},
	{name: "fedora", major: "43", eol: "2027-12-01"},
	{name: "photon", major: "5", minor: "0", eol: "2028-01-01"},
	{name: "azurelinux", major: "3", minor: "0"},
	{name: "mariner", major: "2", minor: "0"},
	{name: "wolfi", label: "rolling"},
	{name: "chainguard", label: "rolling"},
	{name: "archlinux", label: "rolling"},
}

// grypeSnapshot writes a Grype database holding the tables read here, in the
// real one's schema.
func grypeSnapshot(t *testing.T, model int) string {
	t.Helper()
	snapshot := t.TempDir()
	dir := filepath.Join(snapshot, "grype", "6")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	run := func(statement string, args ...any) int64 {
		t.Helper()
		done, err := db.Exec(statement, args...)
		if err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		id, err := done.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, statement := range []string{
		"CREATE TABLE db_metadata (build_timestamp datetime NOT NULL, model integer NOT NULL, revision integer NOT NULL, addition integer NOT NULL)",
		"CREATE TABLE operating_systems (id integer PRIMARY KEY, name text, release_id text, major_version text, minor_version text, label_version text, codename text, channel text, eol_date datetime, eoas_date datetime)",
		"CREATE TABLE packages (id integer PRIMARY KEY, ecosystem text, name text)",
		"CREATE TABLE affected_package_handles (id integer PRIMARY KEY, vulnerability_id integer NOT NULL, operating_system_id integer, package_id integer, blob_id integer)",
		"CREATE TABLE cpes (id integer PRIMARY KEY, part text NOT NULL, vendor text, product text NOT NULL)",
		"CREATE TABLE affected_cpe_handles (id integer PRIMARY KEY, vulnerability_id integer NOT NULL, cpe_id integer, blob_id integer)",
	} {
		run(statement)
	}
	run("INSERT INTO db_metadata VALUES ('2026-12-08 06:21:43+00:00', ?, 1, 10)", model)

	affected := func(os, pkg any) {
		run("INSERT INTO affected_package_handles (vulnerability_id, operating_system_id, package_id) VALUES (1, ?, ?)", os, pkg)
	}
	osPkg := run("INSERT INTO packages (ecosystem, name) VALUES ('deb', 'openssl')")
	for _, r := range releases {
		var eol any
		if r.eol != "" {
			eol = r.eol + " 00:00:00+00:00"
		}
		id := run("INSERT INTO operating_systems (name, major_version, minor_version, label_version, channel, eol_date) VALUES (?, ?, ?, ?, ?, ?)",
			r.name, r.major, r.minor, r.label, r.channel, eol)
		if !r.noAdvisories {
			affected(id, osPkg)
		}
	}
	// No swift entries at all, and hex entries only for an operating system.
	for _, ecosystem := range []string{
		"npm", "python", "java-archive", "go-module", "php-composer", "dotnet", "gem", "rust-crate", "dart-pub",
	} {
		affected(nil, run("INSERT INTO packages (ecosystem, name) VALUES (?, 'x')", ecosystem))
	}
	affected(1, run("INSERT INTO packages (ecosystem, name) VALUES ('hex', 'x')"))
	cpe := func(vendor, product string, hasAffected bool) {
		id := run("INSERT INTO cpes (part, vendor, product) VALUES ('a', ?, ?)", vendor, product)
		if hasAffected {
			run("INSERT INTO affected_cpe_handles (vulnerability_id, cpe_id) VALUES (1, ?)", id)
		}
	}
	cpe("nodejs", "node.js", true)
	cpe("GNU", "g++", true)
	cpe("quiet", "quiet", false)
	return snapshot
}

func openTestDB(t *testing.T) grypeDB {
	t.Helper()
	db, err := openGrypeDB(t.Context(), grypeSnapshot(t, 6))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.close)
	return db
}

type osCase struct {
	family, release string
	want            result.Support
	eol             string
}

func checkSupport(t *testing.T, db grypeDB, cases []osCase) {
	t.Helper()
	for _, c := range cases {
		os := result.CatalogerOS{Family: c.family, Release: c.release, HasReleaseFile: true, HasPackageDB: true}
		got, err := db.support(t.Context(), os, scanStart)
		if err != nil {
			t.Fatal(err)
		}
		want := result.AdapterOS{Family: c.family, Release: c.release, Support: c.want, EOLDate: c.eol}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

// @spec SCAN-OSS-001, SCAN-OSS-009, SCAN-OSS-011, RESULT-SUPP-001, RESULT-SUPP-003
func TestReleasesComparedOnMajorAndMinor(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"alpine", "3.22.8", result.SupportSupported, "2027-05-01"},
		{"alpine", "3.99.0", result.SupportUnsupported, ""},
		{"ubuntu", "24.04", result.SupportSupported, "2029-05-31"},
		{"ubuntu", "24.99", result.SupportUnsupported, ""},
		{"ubuntu", "24", result.SupportUnsupported, ""},
		{"sles", "15.7", result.SupportSupported, "2031-07-31"},
		{"sles", "15", result.SupportUnknown, ""},
		{"photon", "5.0", result.SupportSupported, "2028-01-01"},
		{"azurelinux", "3.0", result.SupportUnknown, ""},
		{"mariner", "2.0", result.SupportUnknown, ""},
		{"ubuntu", "25.10", result.SupportUnknown, ""},
	})
}

// @spec SCAN-OSS-002, RESULT-SUPP-009
func TestReleasesComparedOnMajor(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"debian", "12", result.SupportSupported, "2028-06-30"},
		{"debian", "12.5", result.SupportSupported, "2028-06-30"},
		{"debian", "13", result.SupportUnknown, ""},
		{"debian", "99", result.SupportUnsupported, ""},
		{"debian", "14", result.SupportUnsupported, ""},
		{"fedora", "43", result.SupportSupported, "2027-12-01"},
		{"amzn", "2023", result.SupportSupported, "2029-06-30"},
		{"amzn", "2", result.SupportEndOfLife, "2026-06-30"},
		{"ol", "9.5", result.SupportSupported, "2032-06-30"},
		{"rhel", "9.4", result.SupportSupported, "2032-05-31"},
		{"centos", "9", result.SupportSupported, "2032-05-31"},
		{"rocky", "9.4", result.SupportSupported, "2032-05-31"},
		{"almalinux", "8.10", result.SupportSupported, "2029-05-31"},
		{"scientific", "7.9", result.SupportEndOfLife, "2024-06-30"},
	})
}

// @spec SCAN-OSS-003
func TestRollingAndPreReleases(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"wolfi", "20230201", result.SupportSupported, ""},
		{"chainguard", "", result.SupportSupported, ""},
		{"arch", "", result.SupportSupported, ""},
		{"alpine", "3.23.0_alpha20260101", result.SupportUnknown, ""},
	})
}

// A date is past from the start of its day.
//
// @spec SCAN-OSS-007, SCAN-OSS-010, RESULT-SUPP-002
func TestEndOfLife(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"alpine", "3.21.0", result.SupportEndOfLife, "2026-12-08"},
		{"alpine", "3.20.0", result.SupportSupported, "2026-12-09"},
		{"alpine", "3.19.1", result.SupportEndOfLife, "2025-11-01"},
		{"debian", "11", result.SupportEndOfLife, "2025-01-01"},
		{"rhel", "6", result.SupportEndOfLife, "2020-01-01"},
	})
}

// Extended support channels are not read, whether they would extend or end
// support.
//
// @spec SCAN-OSS-004
func TestOnlyTheBaseChannel(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"ubuntu", "20.04", result.SupportUnsupported, ""},
		{"ubuntu", "24.04", result.SupportSupported, "2029-05-31"},
		{"rhel", "9", result.SupportSupported, "2032-05-31"},
	})
}

// @spec SCAN-OSS-005, SCAN-OSS-006, RESULT-SUPP-004, RESULT-SUPP-009
func TestWhatCannotBeLookedUp(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"gentoo", "2.15", result.SupportUnsupported, ""},
		{"raspbian", "12", result.SupportUnsupported, ""},
		{"busybox", "1.38.0", result.SupportUnsupported, ""},
		{"amazonlinux", "2023", result.SupportUnsupported, ""}, // a database name, not an ID
		{"debian", "", result.SupportUnknown, ""},
		{"alpine", "", result.SupportUnknown, ""},
		{"fedora", "rawhide", result.SupportUnknown, ""},
	})
}

// @spec SCAN-OSS-008, SCAN-FIELD-006, RESULT-SUPP-007
func TestImagesWithoutAnIdentifiedDistribution(t *testing.T) {
	db := openTestDB(t)
	for _, c := range []struct {
		os   result.CatalogerOS
		want result.Support
	}{
		{result.CatalogerOS{}, result.SupportNotApplicable},
		{result.CatalogerOS{HasReleaseFile: true}, result.SupportUnknown},
		{result.CatalogerOS{HasPackageDB: true}, result.SupportUnknown},
	} {
		got, err := db.support(t.Context(), c.os, scanStart)
		if err != nil {
			t.Fatal(err)
		}
		if got.Support != c.want {
			t.Errorf("%+v: got %s, want %s", c.os, got.Support, c.want)
		}
	}
}

// examine reports which of the artifacts the database covers, by name.
func examine(t *testing.T, db grypeDB, family, release string, unconfirmed []string, artifacts ...artifact) map[string]bool {
	t.Helper()
	distro := ""
	if family != "" {
		distro = fmt.Sprintf(`{"id": %q, "versionID": %q}`, family, release)
	}
	cat := mustSyft(t, syftDocument(distro, "", artifacts...))
	got, err := db.coverage(t.Context(), cat, unconfirmed)
	if err != nil {
		t.Fatal(err)
	}
	listed := make([]result.Package, len(got))
	covered := map[string]bool{}
	for i, p := range got {
		listed[i] = p.Package
		covered[p.Package.Name] = p.Covered
	}
	if !reflect.DeepEqual(listed, cat.packages) {
		t.Errorf("listed %+v, want %+v", listed, cat.packages)
	}
	return covered
}

func expectCovered(t *testing.T, got map[string]bool, names ...string) {
	t.Helper()
	var covered []string
	for name, yes := range got {
		if yes {
			covered = append(covered, name)
		}
	}
	slices.Sort(covered)
	slices.Sort(names)
	if !slices.Equal(covered, names) {
		t.Errorf("covered %q, want %q", covered, names)
	}
}

// @spec SCAN-COV-001, SCAN-COV-002, RESULT-ADAPT-004
func TestOSPackageCoverage(t *testing.T) {
	db := openTestDB(t)
	all := []artifact{
		{typ: "deb", name: "a-deb", version: "1"}, {typ: "rpm", name: "a-rpm", version: "1"},
		{typ: "apk", name: "an-apk", version: "1"}, {typ: "alpm", name: "an-alpm", version: "1"},
	}
	for _, c := range []struct {
		family, release string
		covered         []string
	}{
		{"debian", "12", []string{"a-deb"}},
		{"debian", "99", nil},
		{"debian", "14", nil}, // listed without advisories
		{"debian", "", nil},
		{"ubuntu", "24.04", []string{"a-deb"}},
		{"ubuntu", "20.04", nil},                 // extended support only
		{"alpine", "3.19.1", []string{"an-apk"}}, // ended, but its advisories remain
		{"wolfi", "", []string{"an-apk"}},
		{"chainguard", "", []string{"an-apk"}},
		{"arch", "", []string{"an-alpm"}},
		{"rocky", "9.4", []string{"a-rpm"}},
		{"amzn", "2023", []string{"a-rpm"}},
		{"gentoo", "2.15", nil},
		{"", "", nil},
	} {
		expectCovered(t, examine(t, db, c.family, c.release, nil, all...), c.covered...)
	}
}

// @spec SCAN-COV-003, SCAN-COV-005, RESULT-ADAPT-004
func TestLanguagePackageCoverage(t *testing.T) {
	var all []artifact
	// Syft's types, with the names the packages are given.
	for _, typ := range []string{
		"npm", "python", "java-archive", "go-module", "php-composer", "dotnet", "gem", "rust-crate", "dart-pub",
		"hex", "swift", "jenkins-plugin", "linux-kernel", "conan",
	} {
		all = append(all, artifact{typ: typ, name: "p-" + typ, version: "1"})
	}
	expectCovered(t, examine(t, openTestDB(t), "", "", nil, all...),
		"p-npm", "p-python", "p-java-archive", "p-go-module", "p-php-composer", "p-dotnet", "p-gem",
		"p-rust-crate", "p-dart-pub")
}

// @spec SCAN-COV-005, SCAN-COV-007, RESULT-ADAPT-004
func TestUnconfirmedAndUnversionedPackages(t *testing.T) {
	got := examine(t, openTestDB(t), "debian", "12", []string{"java-archive:doubtful"},
		artifact{typ: "java-archive", name: "sure", version: "1"},
		artifact{typ: "java-archive", name: "doubtful", version: "1"},
		artifact{typ: "npm", name: "empty", version: ""},
		artifact{typ: "npm", name: "unknown", version: "UNKNOWN"},
		artifact{typ: "go-module", name: "devel", version: "(devel)"},
		artifact{typ: "deb", name: "unversioned", version: ""},
	)
	expectCovered(t, got, "sure")
}

// @spec SCAN-COV-004, RESULT-ADAPT-004
func TestPlainBinaryCoverage(t *testing.T) {
	binary := func(name string, cpes ...string) artifact {
		return artifact{typ: "binary", name: name, version: "1", cpes: cpes}
	}
	cpe := func(vendor, product string) string {
		return "cpe:2.3:a:" + vendor + ":" + product + ":1:*:*:*:*:*:*:*"
	}
	got := examine(t, openTestDB(t), "", "", nil,
		binary("node", cpe("other", "node"), cpe("nodejs", "node.js")),
		binary("compiler", cpe("gnu", `G\+\+`)),
		binary("quiet", cpe("quiet", "quiet")),
		binary("stranger", cpe("someone", "node.js")),
		binary("bare"),
		binary("garbled", "not a cpe"),
	)
	expectCovered(t, got, "node", "compiler")
}

// @spec SCAN-GRYPE-004, SCAN-GRYPE-005
func TestOpeningTheDatabase(t *testing.T) {
	for _, model := range []int{5, 7} {
		if db, err := openGrypeDB(t.Context(), grypeSnapshot(t, model)); err == nil {
			db.close()
			t.Errorf("schema %d was accepted: %v", model, err)
		}
	}
	absent := t.TempDir()
	if _, err := openGrypeDB(t.Context(), absent); err == nil {
		t.Errorf("an absent database was accepted: %v", err)
	}
	if entries, err := os.ReadDir(absent); err != nil || len(entries) != 0 {
		t.Errorf("the snapshot was written to: %v %v", entries, err)
	}

	snapshot := grypeSnapshot(t, 6)
	dir := filepath.Join(snapshot, "grype", "6")
	before, err := os.ReadFile(filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := openGrypeDB(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.support(t.Context(), result.CatalogerOS{Family: "debian", Release: "12"}, scanStart); err != nil {
		t.Fatal(err)
	}
	db.close()
	after, err := os.ReadFile(filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) || len(files) != 1 {
		t.Errorf("the snapshot changed: %d files", len(files))
	}

	if err := os.WriteFile(filepath.Join(dir, "vulnerability.db"),
		[]byte(strings.Repeat("this is not a database ", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openGrypeDB(t.Context(), snapshot); err == nil {
		t.Errorf("a corrupt database was accepted: %v", err)
	}
}

// @spec SCAN-FIELD-002
func TestDatabaseDeclaration(t *testing.T) {
	built := time.Date(2026, 12, 8, 6, 21, 43, 0, time.UTC)
	for _, model := range []int{6, 7} { // an unknown schema still says when it was built
		got := grypeDatabase(t.Context(), grypeSnapshot(t, model))
		if got.Name != "grype" || !got.BuiltAt.Equal(built) {
			t.Errorf("schema %d: got %+v", model, got)
		}
	}
	if got := grypeDatabase(t.Context(), t.TempDir()); got.Name != "grype" || !got.BuiltAt.IsZero() {
		t.Errorf("without a database: got %+v", got)
	}
}
