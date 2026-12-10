package scanning

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

func trivyDocument(os string, results ...string) []byte {
	if os == "" {
		os = `{}`
	}
	return fmt.Appendf(nil, `{"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "ArtifactType": "container_image",
		"Metadata": {"OS": %s, "DiffIDs": %s}, "Results": [%s]}`, os, diffIDsOfTheImage, strings.Join(results, ","))
}

// diffIDsOfTheImage stands in a prepared Trivy document for the layers of the
// image a scan is given, which the stand-in fills in before the scan.
const diffIDsOfTheImage = `["the image's layers"]`

func trivyResult(class, typ, target string, packages, vulnerabilities string) string {
	return fmt.Sprintf(`{"Class": %q, "Type": %q, "Target": %q, "Packages": [%s], "Vulnerabilities": [%s]}`,
		class, typ, target, packages, vulnerabilities)
}

func trivyPackage(name, version, path string) string {
	return fmt.Sprintf(`{"Name": %q, "Version": %q, "FilePath": %q, "Identifier": {"UID": %q}}`,
		name, version, path, name)
}

// cataloged is a successful cataloger report with packages at these locations.
func cataloged(family string, paths ...string) result.CatalogerReport {
	report := result.CatalogerReport{
		Status: result.StatusSucceeded,
		OS:     result.CatalogerOS{Family: family, HasReleaseFile: family != "", HasPackageDB: family != ""},
	}
	for _, path := range paths {
		report.Packages = append(report.Packages, result.Package{
			Type: "maven", Name: "cataloger:name", Version: "9",
			Locations: []result.Location{{Path: path}},
		})
	}
	return report
}

func mustTrivy(t *testing.T, data []byte, cataloger result.CatalogerReport) trivyReport {
	t.Helper()
	got, err := readTrivy(data, cataloger, testLayers)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// located is the one package of a document holding one result.
func located(t *testing.T, resultJSON string, cataloger result.CatalogerReport) result.Package {
	t.Helper()
	got := mustTrivy(t, trivyDocument("", resultJSON), cataloger)
	if len(got.packages) != 1 {
		t.Fatalf("want one package, got %+v", got.packages)
	}
	return got.packages[0].Package
}

func paths(p result.Package) []string {
	var out []string
	for _, l := range p.Locations {
		out = append(out, l.Path)
	}
	return out
}

// @spec SCAN-XLAT-001
// @spec RESULT-ADAPT-008
func TestTrivyTypes(t *testing.T) {
	languages := map[string]string{
		"jar": "maven", "node-pkg": "npm", "python-pkg": "pypi", "gemspec": "gem", "dotnet-core": "nuget",
		"composer-vendor": "composer", "gobinary": "golang", "rustbinary": "cargo", "cargo": "cargo",
		"conda-pkg": "conda-pkg",
	}
	for trivy, purl := range languages {
		got := located(t, trivyResult("lang-pkgs", trivy, "t", trivyPackage("a", "1", "a"), ""), cataloged(""))
		if got.Type != purl {
			t.Errorf("%s became %q, want %q", trivy, got.Type, purl)
		}
	}
	families := map[string]string{
		"debian": "deb", "ubuntu": "deb", "alpine": "apk", "wolfi": "apk", "chainguard": "apk",
		"centos": "rpm", "redhat": "rpm", "amazon": "rpm",
	}
	for family, purl := range families {
		got := located(t, trivyResult("os-pkgs", family, "t", trivyPackage("a", "1", ""), ""), cataloged(family))
		if got.Type != purl {
			t.Errorf("an OS package of %s became %q, want %q", family, got.Type, purl)
		}
	}
}

// @spec SCAN-XLAT-003, SCAN-XLAT-004, SCAN-XLAT-010
func TestTrivyVersionsArchitectureAndPackageURL(t *testing.T) {
	pkg := `{"Name": "bind-license", "Epoch": 32, "Version": "9.11.4", "Release": "26.P2.el7", "Arch": "noarch",
		"Identifier": {"PURL": "pkg:rpm/centos/bind-license@9.11.4-26.P2.el7?epoch=32", "UID": "u"}}`
	got := located(t, trivyResult("os-pkgs", "centos", "t", pkg, ""), cataloged("centos"))
	if got.Version != "32:9.11.4-26.P2.el7" || got.Arch != "noarch" ||
		got.PURL != "pkg:rpm/centos/bind-license@9.11.4-26.P2.el7?epoch=32" {
		t.Errorf("got %+v", got)
	}
	if len(got.Locations) != 0 {
		t.Errorf("an OS package has no path of its own: %v", got.Locations)
	}
	for in, want := range map[string]string{"1.1.0": "1.1.0", "UNKNOWN": "", "": ""} {
		got := located(t, trivyResult("lang-pkgs", "node-pkg", "t", trivyPackage("a", in, "a"), ""), cataloged(""))
		if got.Version != want {
			t.Errorf("%q became %q", in, got.Version)
		}
	}
	// The Go standard library's version arrives with a v, which the merger ignores.
	stdlib := located(t, trivyResult("lang-pkgs", "gobinary", "bin/app", trivyPackage("stdlib", "v1.27.4", ""), ""),
		cataloged(""))
	if stdlib.Version != "v1.27.4" {
		t.Errorf("stdlib %q", stdlib.Version)
	}
}

// @spec SCAN-XLAT-006
func TestTrivyLocations(t *testing.T) {
	npm := located(t, trivyResult("lang-pkgs", "node-pkg", "Node.js",
		trivyPackage("a", "1", "app/node_modules/a/package.json"), ""), cataloged(""))
	if got := paths(npm); !slices.Equal(got, []string{"/app/node_modules/a/package.json"}) {
		t.Errorf("from the package's path: %q", got)
	}
	for _, typ := range []string{"dotnet-core", "composer-vendor", "gobinary"} {
		got := paths(located(t, trivyResult("lang-pkgs", typ, "app/target", trivyPackage("a", "1", ""), ""),
			cataloged("")))
		if !slices.Equal(got, []string{"/app/target"}) {
			t.Errorf("%s takes the result target: %q", typ, got)
		}
	}
	// Any other result target is a label, not a path.
	bare := located(t, trivyResult("lang-pkgs", "node-pkg", "Node.js", trivyPackage("a", "1", ""), ""), cataloged(""))
	if len(bare.Locations) != 0 {
		t.Errorf("got %v", bare.Locations)
	}
}

// @spec SCAN-XLAT-007, SCAN-XLAT-014
func TestTrivyArchivePathsTakeTheCatalogersSpelling(t *testing.T) {
	cases := []struct{ what, trivy, cataloger, want string }{
		{"the cataloger's spelling", "app/a.war/WEB-INF/lib/x.jar", "/app/a.war!/WEB-INF/lib/x.jar",
			"/app/a.war!/WEB-INF/lib/x.jar"},
		{"a directory named like an archive", "app/exploded.war/lib/x.jar", "/app/exploded.war/lib/x.jar",
			"/app/exploded.war/lib/x.jar"},
		{"unknown to the cataloger", "app/a.EAR/b.war/c.jar", "/elsewhere", "/app/a.EAR!/b.war!/c.jar"},
		{"a rar inside a far", "a.far/b.rar/c", "/elsewhere", "/a.far!/b.rar!/c"},
		{"a zipped egg", "site/r.egg", "/site/r.egg!/EGG-INFO/PKG-INFO", "/site/r.egg!/EGG-INFO/PKG-INFO"},
		{"an egg the cataloger did not open", "site/r.egg", "/elsewhere", "/site/r.egg"},
	}
	for _, c := range cases {
		got := paths(located(t, trivyResult("lang-pkgs", "jar", "Java", trivyPackage("a", "1", c.trivy), ""),
			cataloged("", c.cataloger)))
		if !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// @spec SCAN-XLAT-002, SCAN-XLAT-011
func TestTrivyKeepsItsOwnNames(t *testing.T) {
	got := located(t, trivyResult("lang-pkgs", "jar", "Java", trivyPackage("org.trivy:lib", "1", "app/lib.jar"), ""),
		cataloged("", "/app/lib.jar"))
	if got.Name != "org.trivy:lib" || got.Version != "1" {
		t.Errorf("got %+v", got)
	}
}

// @spec SCAN-XLAT-012
func TestTrivyLayers(t *testing.T) {
	for layer, want := range map[string]string{
		`{"Digest": "sha256:m1", "DiffID": "sha256:d1"}`: manifest1,
		`{"DiffID": "sha256:d0"}`:                        manifest0,
		`{}`:                                             "",
	} {
		pkg := `{"Name": "a", "Version": "1", "FilePath": "a", "Layer": ` + layer + `}`
		got := located(t, trivyResult("lang-pkgs", "node-pkg", "t", pkg, ""), cataloged(""))
		if len(got.Locations) != 1 || got.Locations[0].LayerDigest != want {
			t.Errorf("%s gave %v", layer, got.Locations)
		}
	}
}

// @spec SCAN-TRIVY-002, SCAN-TRIVY-003, SCAN-FIELD-005
func TestTrivyFinding(t *testing.T) {
	vulnerability := `{"VulnerabilityID": "CVE-2021-0001", "VendorIDs": ["GHSA-x"], "PkgName": "a",
		"PkgIdentifier": {"UID": "a"}, "InstalledVersion": "1", "Severity": "CRITICAL", "Status": "fixed",
		"FixedVersion": "2.15.0, 2.3.1", "Title": "a title", "PrimaryURL": "https://example.test/1",
		"CVSS": {
			"redhat": {"V3Vector": "CVSS:3.0/AV:N", "V3Score": 9.8},
			"nvd": {"V2Vector": "AV:N", "V2Score": 9.3, "V3Vector": "CVSS:3.1/AV:N", "V3Score": 10,
			        "V40Vector": "CVSS:4.0/AV:N", "V40Score": 9.0}
		}}`
	got := mustTrivy(t, trivyDocument("", trivyResult("lang-pkgs", "node-pkg", "t",
		trivyPackage("a", "1", "app/a/package.json"), vulnerability)), cataloged(""))
	want := []result.RawFinding{{
		ReportedID:  "CVE-2021-0001",
		AdvisoryIDs: []string{"GHSA-x"},
		Package: result.Package{
			Type: "npm", Name: "a", Version: "1",
			Locations: []result.Location{{Path: "/app/a/package.json"}},
		},
		Severity: "CRITICAL",
		CVSS: []result.CVSS{
			{Version: "2.0", Score: 9.3, Vector: "AV:N", Provider: "nvd"},
			{Version: "3.1", Score: 10, Vector: "CVSS:3.1/AV:N", Provider: "nvd"},
			{Version: "4.0", Score: 9.0, Vector: "CVSS:4.0/AV:N", Provider: "nvd"},
			{Version: "3.0", Score: 9.8, Vector: "CVSS:3.0/AV:N", Provider: "redhat"},
		},
		FixState:    result.FixFixed,
		FixReported: "fixed",
		FixVersions: []string{"2.15.0", "2.3.1"},
		Title:       "a title",
		URL:         "https://example.test/1",
		KEV:         result.KEVNotConsulted,
	}}
	if !reflect.DeepEqual(got.findings, want) {
		t.Errorf("got %+v\nwant %+v", got.findings, want)
	}
	if len(got.packages) != 1 || got.packages[0].Covered {
		t.Errorf("Trivy examines packages and covers none: %+v", got.packages)
	}
}

// Two copies of a package at two paths stay two findings.
func TestTrivyFindingFollowsItsOwnCopy(t *testing.T) {
	packages := `{"Name": "a", "Version": "1", "FilePath": "one/a", "Identifier": {"UID": "u1"}},
		{"Name": "a", "Version": "1", "FilePath": "two/a", "Identifier": {"UID": "u2"}}`
	vulnerability := `{"VulnerabilityID": "CVE-1", "PkgName": "a", "InstalledVersion": "1",
		"PkgIdentifier": {"UID": "u2"}}`
	got := mustTrivy(t, trivyDocument("", trivyResult("lang-pkgs", "node-pkg", "t", packages, vulnerability)),
		cataloged(""))
	if len(got.findings) != 1 || !slices.Equal(paths(got.findings[0].Package), []string{"/two/a"}) {
		t.Errorf("got %+v", got.findings)
	}
}

// A finding is never dropped, even when the document lists no package for it.
func TestTrivyFindingWithoutAListedPackage(t *testing.T) {
	vulnerability := `{"VulnerabilityID": "CVE-1", "PkgName": "ghost", "InstalledVersion": "3",
		"PkgPath": "app/ghost"}`
	got := mustTrivy(t, trivyDocument("", trivyResult("lang-pkgs", "node-pkg", "t", "", vulnerability)), cataloged(""))
	if len(got.findings) != 1 || got.findings[0].Package.Name != "ghost" || got.findings[0].Package.Version != "3" ||
		!slices.Equal(paths(got.findings[0].Package), []string{"/app/ghost"}) {
		t.Errorf("got %+v", got.findings)
	}
}

// @spec SCAN-TRIVY-004, SCAN-XLAT-008, SCAN-XLAT-013
func TestTrivyOperatingSystem(t *testing.T) {
	cases := []struct{ family, name, wantFamily, wantRelease string }{
		{"redhat", "9.9", "rhel", "9.9"},
		{"alma", "9.9", "almalinux", "9.9"},
		{"oracle", "9.9", "ol", "9.9"},
		{"amazon", "2 (Karoo)", "amzn", "2"},
		{"amazon", "2023.12.20261127 (Amazon Linux)", "amzn", "2023.12.20261127"},
		{"cbl-mariner", "2.0", "mariner", "2.0"},
		{"debian", "13.8", "debian", "13.8"},
	}
	for _, c := range cases {
		os := fmt.Sprintf(`{"Family": %q, "Name": %q}`, c.family, c.name)
		got := mustTrivy(t, trivyDocument(os), cataloged(c.wantFamily)).os
		if got.Family != c.wantFamily || got.Release != c.wantRelease {
			t.Errorf("%s %s: %q %q", c.family, c.name, got.Family, got.Release)
		}
	}
}

// @spec SCAN-XLAT-009
func TestTrivyScientificLinux(t *testing.T) {
	os := `{"Family": "redhat", "Name": "7.9"}`
	if got := mustTrivy(t, trivyDocument(os), cataloged("scientific")).os.Family; got != "scientific" {
		t.Errorf("got %q", got)
	}
	if got := mustTrivy(t, trivyDocument(os), cataloged("rhel")).os.Family; got != "rhel" {
		t.Errorf("got %q", got)
	}
}

// @spec SCAN-FIELD-006, SCAN-FIELD-007, RESULT-SUPP-005
func TestTrivySupport(t *testing.T) {
	failed := result.CatalogerReport{Status: result.StatusFailed}
	unidentified := result.CatalogerReport{
		Status: result.StatusSucceeded, OS: result.CatalogerOS{HasPackageDB: true},
	}
	releaseFileOnly := result.CatalogerReport{
		Status: result.StatusSucceeded, OS: result.CatalogerOS{HasReleaseFile: true},
	}
	debian := `{"Family": "debian", "Name": "12"}`
	cases := []struct {
		what, os  string
		cataloger result.CatalogerReport
		want      result.Support
	}{
		{"end of service life", `{"Family": "debian", "Name": "10", "EOSL": true}`, cataloged("debian"),
			result.SupportEndOfLife},
		{"otherwise unknown", debian, cataloged("debian"), result.SupportUnknown},
		{"no operating system", "", cataloged(""), result.SupportNotApplicable},
		{"undetected by Trivy only", "", cataloged("arch"), result.SupportUnknown},
		{"unidentified", "", unidentified, result.SupportUnknown},
		{"a release file only", "", releaseFileOnly, result.SupportUnknown},
		{"the cataloger failed", "", failed, result.SupportUnknown},
	}
	for _, c := range cases {
		if got := mustTrivy(t, trivyDocument(c.os), c.cataloger).os.Support; got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestTrivyDocumentThatIsNotOne(t *testing.T) {
	_, err := readTrivy([]byte(`{"Results": "none"}`), cataloged(""), testLayers)
	if err == nil {
		t.Errorf("accepted: %v", err)
	}
}

// Trivy lists what it suppressed apart from its findings, and states a status for
// each finding. Neither way does an entry that is not affected become a finding.
//
// @spec RESULT-ADAPT-003
func TestTrivyNotAffectedIsNotAFinding(t *testing.T) {
	entry := func(id, status string) string {
		return `{"VulnerabilityID": "` + id + `", "PkgName": "a", "PkgIdentifier": {"UID": "a"},
			"InstalledVersion": "1", "Severity": "HIGH", "Status": "` + status + `"}`
	}
	r := trivyResult("lang-pkgs", "node-pkg", "t", trivyPackage("a", "1", "app/a/package.json"),
		entry("CVE-2021-0001", "not_affected")+","+entry("CVE-2021-0002", "affected"))
	// A suppressed entry, as Trivy would list one.
	suppressed := `, "ExperimentalModifiedFindings": [{"Type": "vulnerability", "Status": "not_affected",
		"Finding": ` + entry("CVE-2021-0003", "affected") + `}]}`
	r = strings.TrimSuffix(strings.TrimSpace(r), "}") + suppressed

	got := mustTrivy(t, trivyDocument("", r), cataloged("")).findings
	if len(got) != 1 || got[0].ReportedID != "CVE-2021-0002" {
		t.Errorf("findings %+v", got)
	}
}
