package scanning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// Two layers: the diff IDs the tools state, and the manifest's digests.
const (
	diff0, manifest0 = "sha256:d0", "sha256:m0"
	diff1, manifest1 = "sha256:d1", "sha256:m1"
)

var testLayers = layerDigests{diff0: manifest0, diff1: manifest1}

// @spec SCAN-XLAT-012
func TestLayerDigestsComeFromTheManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("index.json", `{"schemaVersion": 2, "manifests": [{"digest": "sha256:aa"}]}`)
	write("blobs/sha256/aa", `{"config": {"digest": "sha256:bb"},
		"layers": [{"digest": "sha256:c1"}, {"digest": "sha256:c2"}]}`)
	write("blobs/sha256/bb", `{"rootfs": {"diff_ids": ["sha256:e1", "sha256:e2"]}}`)

	got, err := readLayers(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := layerDigests{"sha256:e1": "sha256:c1", "sha256:e2": "sha256:c2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	write("blobs/sha256/bb", `{"rootfs": {"diff_ids": ["sha256:e1"]}}`)
	if _, err := readLayers(dir); err == nil {
		t.Errorf("layers that do not correspond were accepted: %v", err)
	}
}

// artifact is one entry of a Syft document.
type artifact struct {
	id, typ, name, version, purl string
	locations                    string // JSON array; one primary location when empty
	metadata                     string // JSON object
	cpes                         []string
	foundBy                      string
}

func (a artifact) json() string {
	if a.id == "" {
		a.id = a.typ + ":" + a.name
	}
	if a.locations == "" {
		a.locations = `[` + location("/app/"+a.name, "/app/"+a.name, diff1, "primary") + `]`
	}
	if a.metadata == "" {
		a.metadata = `{}`
	}
	cpes := make([]string, len(a.cpes))
	for i, c := range a.cpes {
		cpes[i] = fmt.Sprintf(`{"cpe": %q}`, c)
	}
	return fmt.Sprintf(`{"id": %q, "foundBy": %q, "type": %q, "name": %q, "version": %q, "purl": %q, "locations": %s, "metadata": %s, "cpes": [%s]}`,
		a.id, a.foundBy, a.typ, a.name, a.version, a.purl, a.locations, a.metadata, strings.Join(cpes, ","))
}

func location(path, access, layer, evidence string) string {
	return fmt.Sprintf(`{"path": %q, "accessPath": %q, "layerID": %q, "annotations": {"evidence": %q}}`,
		path, access, layer, evidence)
}

func syftDocument(distro, files string, artifacts ...artifact) []byte {
	entries := make([]string, len(artifacts))
	for i, a := range artifacts {
		entries[i] = a.json()
	}
	if distro == "" {
		distro = `{}`
	}
	if files == "" {
		files = `[]`
	}
	return fmt.Appendf(nil, `{"schema": {"version": "16.1.13"}, "distro": %s, "files": %s, "artifacts": [%s]}`,
		distro, files, strings.Join(entries, ","))
}

func mustSyft(t *testing.T, data []byte) catalog {
	t.Helper()
	if !json.Valid(data) {
		t.Fatalf("the test document is not JSON: %s", data)
	}
	document, err := decodeSyft(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readSyft(t.Context(), document, testLayers)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func onlyPackage(t *testing.T, a artifact) result.Package {
	t.Helper()
	got := mustSyft(t, syftDocument("", "", a))
	if len(got.packages) != 1 {
		t.Fatalf("want one package, got %v", got.packages)
	}
	return got.packages[0]
}

// @spec SCAN-XLAT-001
// @spec RESULT-ADAPT-008
func TestSyftTypes(t *testing.T) {
	want := map[string]string{
		"java-archive": "maven", "jenkins-plugin": "maven", "python": "pypi", "go-module": "golang",
		"php-composer": "composer", "dotnet": "nuget", "rust-crate": "cargo", "dart-pub": "pub",
		"binary": "generic", "deb": "deb", "rpm": "rpm", "apk": "apk", "alpm": "alpm", "npm": "npm",
		"gem": "gem", "hex": "hex", "swift": "swift", "linux-kernel": "linux-kernel",
		"UnknownPackage": "UnknownPackage",
	}
	for syft, purl := range want {
		if got := onlyPackage(t, artifact{typ: syft, name: "a", version: "1"}).Type; got != purl {
			t.Errorf("%s became %q, want %q", syft, got, purl)
		}
	}
}

// @spec SCAN-XLAT-002
func TestMavenNames(t *testing.T) {
	cases := []struct{ what, metadata, purl, want string }{
		{"pom.properties", `{"pomProperties": {"groupId": "org.props"}}`, "pkg:maven/org.other/lib@1", "org.props:lib"},
		{"pom.xml", `{"pomProject": {"groupId": "org.xml"}}`, "pkg:maven/org.other/lib@1", "org.xml:lib"},
		{"neither", `{}`, "pkg:maven/org.purl/lib@1", "org.purl:lib"},
	}
	for _, c := range cases {
		for _, typ := range []string{"java-archive", "jenkins-plugin"} {
			got := onlyPackage(t, artifact{typ: typ, name: "lib", version: "1", purl: c.purl, metadata: c.metadata})
			if got.Name != c.want {
				t.Errorf("%s (%s): %q, want %q", c.what, typ, got.Name, c.want)
			}
		}
	}
}

// @spec SCAN-XLAT-003, SCAN-XLAT-004
func TestSyftVersions(t *testing.T) {
	cases := []struct{ typ, name, in, want string }{
		{"rpm", "bind-license", "32:9.11.4-26.P2.el7", "32:9.11.4-26.P2.el7"},
		{"deb", "openssl", "1.1.0-1", "1.1.0-1"},
		{"go-module", "stdlib", "go1.27.4", "1.27.4"},
		{"go-module", "golang.org/x/net", "v0.1.0", "v0.1.0"},
		{"npm", "gopher", "go1", "go1"},
		{"npm", "a", "UNKNOWN", ""},
		{"npm", "a", "", ""},
	}
	for _, c := range cases {
		if got := onlyPackage(t, artifact{typ: c.typ, name: c.name, version: c.in}).Version; got != c.want {
			t.Errorf("%s %q: %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// @spec SCAN-XLAT-005, SCAN-XLAT-012
func TestSyftLocations(t *testing.T) {
	nested := "/app/app.war!/WEB-INF/lib/x.jar"
	cases := []struct {
		what, locations string
		want            []result.Location
	}{
		{
			"primary evidence only, by access path",
			`[` + location("/app/app.war", nested, diff1, "primary") + `,` +
				location("/app/other", "/app/other", diff0, "supporting") + `]`,
			[]result.Location{{Path: nested, LayerDigest: manifest1}},
		},
		{
			"all of them when none is primary",
			`[` + location("/a", "/a", diff0, "supporting") + `,` + location("/b", "/b", "", "") + `]`,
			[]result.Location{{Path: "/a", LayerDigest: manifest0}, {Path: "/b"}},
		},
		{
			"a layer the manifest does not list",
			`[` + location("/a", "/a", "sha256:zz", "primary") + `]`,
			[]result.Location{{Path: "/a"}},
		},
	}
	for _, c := range cases {
		got := onlyPackage(t, artifact{typ: "npm", name: "a", version: "1", locations: c.locations}).Locations
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

// @spec SCAN-XLAT-010
func TestSyftArchitectureAndPackageURL(t *testing.T) {
	purl := "pkg:deb/debian/adduser@3.118?arch=all&distro=debian-10"
	got := onlyPackage(t, artifact{typ: "deb", name: "adduser", version: "3.118", purl: purl,
		metadata: `{"architecture": "all"}`})
	if got.Arch != "all" || got.PURL != purl {
		t.Errorf("arch %q, purl %q", got.Arch, got.PURL)
	}
}

// @spec SCAN-CAT-002
// @spec RESULT-INPUT-002
func TestOperatingSystemFamilyAndRelease(t *testing.T) {
	got := mustSyft(t, syftDocument(`{"id": "ubuntu", "version": "24.04.1 LTS", "versionID": "24.04"}`, ""))
	if got.family != "ubuntu" || got.release != "24.04" {
		t.Errorf("got %q %q", got.family, got.release)
	}
	if none := mustSyft(t, syftDocument("", "")); none.family != "" || none.release != "" {
		t.Errorf("an image with no distribution gave %q %q", none.family, none.release)
	}
}

// @spec SCAN-CAT-003
// @spec RESULT-INPUT-002
func TestGoMainModule(t *testing.T) {
	metadata := `{"mainModule": "example.com/app"}`
	main := onlyPackage(t, artifact{typ: "go-module", name: "example.com/app", version: "UNKNOWN", metadata: metadata})
	dep := onlyPackage(t, artifact{typ: "go-module", name: "example.com/dep", version: "v1", metadata: metadata})
	if !main.GoMainModule || dep.GoMainModule {
		t.Errorf("main %v, dependency %v", main.GoMainModule, dep.GoMainModule)
	}
}

// What a damaged file holds can end up in Syft's message, so the reason names
// only the cataloger that failed.
//
// @spec SCAN-CAT-004
// @spec RESULT-INPUT-005, RESULT-INPUT-006
// @spec RESULT-INPUT-002
func TestUnreadItems(t *testing.T) {
	files := `[
		{"location": {"path": "/lib/apk/db/installed"},
		 "unknowns": ["apk-db-cataloger: unable to parse field data from line \"contents-of-the-file\""]},
		{"location": {"path": "/app/x.war"},
		 "unknowns": ["archive-cataloger: nested archive not cataloged: the nested archive depth limit was reached"]},
		{"location": {"path": "/hello"}, "unknowns": ["unknowns-labeler: no package identified in executable file"]},
		{"location": {"path": "/a.zip"}, "unknowns": ["unknowns-labeler: no package identified in archive"]},
		{"location": {"path": "/fine"}}
	]`
	got := mustSyft(t, syftDocument("", files)).unread
	var paths []string
	for _, item := range got {
		paths = append(paths, item.Path)
		if item.Reason == "" || strings.Contains(item.Reason, "contents-of-the-file") {
			t.Errorf("%s: reason %q", item.Path, item.Reason)
		}
	}
	slices.Sort(paths)
	if want := []string{"/app/x.war", "/lib/apk/db/installed"}; !slices.Equal(paths, want) {
		t.Errorf("unread %q, want %q", paths, want)
	}
	for _, item := range got {
		if item.Path == "/lib/apk/db/installed" && !strings.Contains(item.Reason, "apk-db-cataloger") {
			t.Errorf("the reason does not name the cataloger: %q", item.Reason)
		}
	}
}

// Only the named errors, under their conditions, are ignored.
//
// @spec SCAN-CAT-007
func TestFalseAlarms(t *testing.T) {
	const (
		dpkg   = "dpkg-db-cataloger: unable to determine packages"
		kernel = "linux-kernel-cataloger: unable to get magic type for file: EOF"
		note   = "elf-binary-package-cataloger: unable to process ELF binary: " +
			`unable to unmarshal ELF package notes payload: invalid character '\x00' after top-level value`
		otherNote = "elf-binary-package-cataloger: unable to process ELF binary: " +
			"unable to unmarshal ELF package notes payload: unexpected end of JSON input"
		another = "file-executable-cataloger: unable to determine executable kind"
	)
	owner := func(typ string, paths ...string) artifact {
		files := make([]string, len(paths))
		for i, p := range paths {
			files[i] = fmt.Sprintf(`{"path": %q}`, p)
		}
		return artifact{typ: typ, name: "owner-" + typ, version: "1",
			metadata: `{"files": [` + strings.Join(files, ",") + `]}`}
	}
	owners := []artifact{
		owner("apk", "/usr/lib/libc.so.6", "/usr/lib/other.so", "/usr/lib/mixed.so"),
		owner("python", "/app/vendored.so"),
	}
	for _, c := range []struct {
		path, unknown string
		reported      bool
	}{
		{"/var/lib/dpkg/status.d/libc6.md5sums", dpkg, false},
		{"/var/lib/dpkg/status.d/libc6", dpkg, true},
		{"/var/lib/dpkg/status", dpkg, true},
		{"/app/libc6.md5sums", dpkg, true},
		{"/var/lib/dpkg/status.d/other.md5sums", another, true},

		{"/etc/sysconfig/kernel", kernel, false},
		{"/boot/vmlinuz", kernel, true},
		{"/etc/sysconfig/kernel", another, true},

		{"/usr/lib/libc.so.6", note, false},
		{"/usr/lib/unowned.so", note, true},
		{"/app/vendored.so", note, true}, // listed, but not by an OS package
		{"/usr/lib/other.so", otherNote, true},
		{"/usr/lib/libc.so.6", another, true},
	} {
		files := fmt.Sprintf(`[{"location": {"path": %q}, "unknowns": [%q]}]`, c.path, c.unknown)
		got := mustSyft(t, syftDocument("", files, owners...)).unread
		if (len(got) == 1) != c.reported {
			t.Errorf("%s, %q: unread %+v, want reported %v", c.path, c.unknown, got, c.reported)
		}
	}

	// A false alarm does not hide another error on the same file.
	files := fmt.Sprintf(`[{"location": {"path": "/usr/lib/mixed.so"}, "unknowns": [%q, %q]}]`, note, another)
	got := mustSyft(t, syftDocument("", files, owners...)).unread
	if len(got) != 1 || !strings.Contains(got[0].Reason, "file-executable-cataloger") {
		t.Errorf("unread %+v", got)
	}
}

// .NET libraries precompiled for Linux carry a machine type two catalogers do
// not know. The errors are ignored only where a .NET package accounts for the
// file.
//
// @spec SCAN-CAT-008
func TestDotNetLibrariesPrecompiledForLinux(t *testing.T) {
	const (
		x64   = "file-executable-cataloger: unable to determine PE features: unrecognized PE machine: 0xfd1d"
		arm   = "file-executable-cataloger: unable to determine PE features: unrecognized PE machine: 0xd11d"
		other = "file-executable-cataloger: unable to determine PE features: unrecognized PE machine: 0x1234"
		rust  = "cargo-auditable-binary-cataloger: rust cataloger: unable to read dependency information: unknown file format"
		eof   = "cargo-auditable-binary-cataloger: rust cataloger: unable to read dependency information: unexpected EOF"
		bad   = "file-executable-cataloger: unable to determine executable kind"
	)
	owned := func(typ, path string) artifact {
		return at(artifact{typ: typ, name: typ + path, version: "1"}, path, path)
	}
	artifacts := []artifact{owned("dotnet", "/app/lib.dll"), owned("binary", "/app/native.dll")}
	for name, c := range map[string]struct {
		path     string
		unknowns []string
		reported []string // the catalogers still reported
	}{
		"x64":                       {"/app/lib.dll", []string{x64, rust}, nil},
		"arm64":                     {"/app/lib.dll", []string{arm, rust}, nil},
		"machine error alone":       {"/app/lib.dll", []string{x64}, nil},
		"rust error alone":          {"/app/lib.dll", []string{rust}, []string{"cargo-auditable-binary-cataloger"}},
		"another machine":           {"/app/lib.dll", []string{other, rust}, []string{"file-executable-cataloger", "cargo-auditable-binary-cataloger"}},
		"another rust error":        {"/app/lib.dll", []string{x64, eof}, []string{"cargo-auditable-binary-cataloger"}},
		"another error beside":      {"/app/lib.dll", []string{x64, bad}, []string{"file-executable-cataloger"}},
		"no package":                {"/app/orphan.dll", []string{x64, rust}, []string{"file-executable-cataloger", "cargo-auditable-binary-cataloger"}},
		"not a .NET package's file": {"/app/native.dll", []string{x64, rust}, []string{"file-executable-cataloger", "cargo-auditable-binary-cataloger"}},
	} {
		quoted := make([]string, len(c.unknowns))
		for i, u := range c.unknowns {
			quoted[i] = fmt.Sprintf("%q", u)
		}
		files := fmt.Sprintf(`[{"location": {"path": %q}, "unknowns": [%s]}]`, c.path, strings.Join(quoted, ","))
		var got []string
		for _, item := range mustSyft(t, syftDocument("", files, artifacts...)).unread {
			cataloger, _, _ := strings.Cut(item.Reason, " ")
			got = append(got, cataloger)
		}
		if !slices.Equal(got, c.reported) {
			t.Errorf("%s: reported %q, want %q", name, got, c.reported)
		}
	}
}

func TestSyftDocumentThatIsNotOne(t *testing.T) {
	if _, err := decodeSyft([]byte(`{"artifacts": "none"}`)); err == nil {
		t.Errorf("accepted: %v", err)
	}
}

// Syft lists files and the operating system apart from its packages, and neither
// is counted as one.
//
// @spec RESULT-INPUT-003
func TestOnlyArtifactsArePackages(t *testing.T) {
	files := `[{"location": {"path": "/etc/os-release"}}, {"location": {"path": "/usr/bin/tool"},
		"executable": {"format": "elf"}}]`
	got := mustSyft(t, syftDocument(`{"id": "debian", "versionID": "12"}`, files,
		artifact{typ: "deb", name: "openssl", version: "3.0"}))
	if len(got.packages) != 1 || got.packages[0].Name != "openssl" {
		t.Errorf("packages %+v", got.packages)
	}
}
