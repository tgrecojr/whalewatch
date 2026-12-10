package scanning

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

const (
	knownSHA   = "1111111111111111111111111111111111111111"
	unknownSHA = "2222222222222222222222222222222222222222"
)

// javaSnapshot writes a Java database in the real one's schema, holding one
// artifact under knownSHA.
func javaSnapshot(t *testing.T) string {
	t.Helper()
	snapshot := t.TempDir()
	path := filepath.Join(snapshot, "trivy", "java-db")
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(path, "trivy-java.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	digest, err := hex.DecodeString(knownSHA)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE artifacts(id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT)`,
		`CREATE TABLE indices(artifact_id INTEGER, version TEXT, sha1 BLOB, archive_type TEXT)`,
		`CREATE UNIQUE INDEX indices_sha1_idx ON indices(sha1)`,
		`INSERT INTO artifacts VALUES (7, 'org.real', 'real-lib')`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO indices VALUES (7, '5.3.17', ?, 'jar')`, digest); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func javaArtifact(id, typ, metadata string) string {
	return `{"id": "` + id + `", "type": "` + typ + `", "name": "guess", "version": "0.1",
		"purl": "pkg:maven/guess/guess@0.1", "cpes": [{"cpe": "cpe:2.3:a:guess:guess:0.1:*:*:*:*:*:*:*"}],
		"locations": [], "language": "java", "metadata": ` + metadata + `}`
}

func digestOf(sha string) string {
	return `{"digest": [{"algorithm": "sha1", "value": "` + sha + `"}]}`
}

func javaDocument(artifacts ...string) []byte {
	// The large number must survive the document being rewritten.
	return []byte(`{"schema": {"version": "16.1.13"}, "source": {"metadata": {"imageSize": 9007199254740993}},
		"distro": {}, "files": [], "artifacts": [` + strings.Join(artifacts, ",") + `]}`)
}

func identify(t *testing.T, snapshot string, document []byte) identification {
	t.Helper()
	decoded, err := decodeSyft(document)
	if err != nil {
		t.Fatal(err)
	}
	got, err := identifyJava(t.Context(), &decoded, document, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

type entry struct {
	ID, Name, Version, PURL, Language string
	CPEs                              []any
	Metadata                          map[string]any
}

func artifactsOf(t *testing.T, document []byte) map[string]entry {
	t.Helper()
	var parsed struct{ Artifacts []entry }
	if err := json.Unmarshal(document, &parsed); err != nil {
		t.Fatalf("%v: %s", err, document)
	}
	out := map[string]entry{}
	for _, a := range parsed.Artifacts {
		out[a.ID] = a
	}
	return out
}

// A package renamed from the database loses the CPEs made from its old name.
//
// @spec SCAN-JAVA-001, SCAN-CAT-001, SCAN-XLAT-002, RESULT-INPUT-013
func TestIdentityComesFromTheDatabase(t *testing.T) {
	for _, typ := range []string{"java-archive", "jenkins-plugin"} {
		got := identify(t, javaSnapshot(t), javaDocument(javaArtifact("a", typ, digestOf(knownSHA))))
		a := artifactsOf(t, got.sbom)["a"]
		if a.Name != "real-lib" || a.Version != "5.3.17" || a.PURL != "pkg:maven/org.real/real-lib@5.3.17" {
			t.Errorf("%s: %+v", typ, a)
		}
		if len(a.CPEs) != 0 {
			t.Errorf("CPEs of the old name remain: %v", a.CPEs)
		}
		if a.Language != "java" || a.Metadata["digest"] == nil {
			t.Errorf("other fields were lost: %+v", a)
		}
		if !slices.Equal(got.fromDatabase, []string{"a"}) || len(got.unconfirmed) != 0 {
			t.Errorf("from database %q, unconfirmed %q", got.fromDatabase, got.unconfirmed)
		}
		if !strings.Contains(string(got.sbom), "9007199254740993") {
			t.Error("a number was altered")
		}
		// The rewritten document is what the cataloger report is read from.
		report := mustSyft(t, got.sbom)
		if len(report.packages) != 1 || report.packages[0].Name != "org.real:real-lib" {
			t.Errorf("reported %+v", report.packages)
		}
	}
}

// @spec SCAN-JAVA-002, SCAN-JAVA-004, RESULT-INPUT-013
func TestWhatTheDatabaseDoesNotChange(t *testing.T) {
	properties := `{"pomProperties": {"groupId": "org.own"}, "digest": [{"algorithm": "sha1", "value": "` + knownSHA + `"}]}`
	document := javaDocument(
		javaArtifact("properties", "java-archive", properties),
		javaArtifact("project", "java-archive", `{"pomProject": {"groupId": "org.own"}}`),
		javaArtifact("unfound", "java-archive", digestOf(unknownSHA)),
		javaArtifact("undigested", "java-archive", `{}`),
		javaArtifact("garbled", "java-archive", digestOf("not hex")),
		`{"id": "npm", "type": "npm", "name": "n", "version": "1", "purl": "pkg:npm/n@1",
			"cpes": [{"cpe": "c"}], "metadata": `+digestOf(knownSHA)+`}`,
	)
	got := identify(t, javaSnapshot(t), document)
	before, after := artifactsOf(t, document), artifactsOf(t, got.sbom)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("changed:\n%+v\n%+v", before, after)
	}
	unconfirmed := slices.Sorted(slices.Values(got.unconfirmed))
	if want := []string{"garbled", "undigested", "unfound"}; !slices.Equal(unconfirmed, want) {
		t.Errorf("unconfirmed %q, want %q", unconfirmed, want)
	}
	if len(got.fromDatabase) != 0 || got.databaseError != nil {
		t.Errorf("from database %q, error %v", got.fromDatabase, got.databaseError)
	}
}

// @spec SCAN-JAVA-005
func TestUnreadableJavaDatabase(t *testing.T) {
	corrupt := javaSnapshot(t)
	if err := os.WriteFile(filepath.Join(corrupt, "trivy", "java-db", "trivy-java.db"),
		[]byte("this is not a database, and is long enough to be read as one"), 0o600); err != nil {
		t.Fatal(err)
	}
	document := javaDocument(
		javaArtifact("found", "java-archive", digestOf(knownSHA)),
		javaArtifact("own", "java-archive", `{"pomProperties": {"groupId": "org.own"}}`),
	)
	for what, snapshot := range map[string]string{"corrupt": corrupt, "absent": t.TempDir()} {
		got := identify(t, snapshot, document)
		if got.databaseError == nil {
			t.Errorf("%s: no database error", what)
		}
		if !slices.Equal(got.unconfirmed, []string{"found"}) || len(got.fromDatabase) != 0 {
			t.Errorf("%s: unconfirmed %q, from database %q", what, got.unconfirmed, got.fromDatabase)
		}
		if a := artifactsOf(t, got.sbom)["found"]; a.Name != "guess" {
			t.Errorf("%s: renamed to %q", what, a.Name)
		}
		if _, err := os.Stat(filepath.Join(snapshot, "trivy", "java-db", "trivy-java.db")); what == "absent" && err == nil {
			t.Error("a database was created in the snapshot")
		}
	}
}

// @spec SCAN-JAVA-001
func TestSnapshotIsNotWritten(t *testing.T) {
	snapshot := javaSnapshot(t)
	dir := filepath.Join(snapshot, "trivy", "java-db")
	before, err := os.ReadFile(filepath.Join(dir, "trivy-java.db"))
	if err != nil {
		t.Fatal(err)
	}
	identify(t, snapshot, javaDocument(javaArtifact("a", "java-archive", digestOf(knownSHA))))
	after, err := os.ReadFile(filepath.Join(dir, "trivy-java.db"))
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
}

// @spec SCAN-JAVA-003
func TestSBOMSaysWhereAnIdentityCameFrom(t *testing.T) {
	document := []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": "urn:uuid:1", "components": [
		{"bom-ref": "pkg:maven/org.real/real-lib@5.3.17?package-id=abc", "name": "real-lib",
		 "properties": [{"name": "syft:package:type", "value": "java-archive"}]},
		{"bom-ref": "pkg:maven/org.own/other@1?package-id=abcd", "name": "other"},
		{"bom-ref": "file-1", "name": "a file"}
	]}`)
	got, err := markIdentified(document, []string{"abc"})
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if err := json.Unmarshal(document, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &after); err != nil {
		t.Fatal(err)
	}
	first := before["components"].([]any)[0].(map[string]any)
	first["properties"] = append(first["properties"].([]any),
		map[string]any{"name": "whalewatch:identity", "value": "java-db"})
	if !reflect.DeepEqual(before, after) {
		t.Errorf("got %s", got)
	}

	if _, err := markIdentified(document, []string{"missing"}); err == nil {
		t.Errorf("a component that is not there was accepted: %v", err)
	}
}
