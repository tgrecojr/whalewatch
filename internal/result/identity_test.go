package result_test

import (
	"slices"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// both has each scanner report one finding against its own view of a package.
func both(g, tr result.RawFinding) result.Input {
	in := clean()
	withPackages(&in, g.Package)
	grype(&in).Findings = []result.RawFinding{g}
	trivy(&in).Findings = []result.RawFinding{tr}
	return in
}

// @spec RESULT-PKG-001, RESULT-PKG-002, RESULT-PKG-003, RESULT-PKG-004, RESULT-PKG-006
func TestPackageIdentityNormalization(t *testing.T) {
	tests := []struct {
		name       string
		a, b       result.Package
		wantMerged bool
	}{
		{"same package", lib("pypi", "requests", "2.31.0", appPath), lib("pypi", "requests", "2.31.0", appPath), true},
		{"different type", lib("pypi", "requests", "2.31.0", appPath), lib("npm", "requests", "2.31.0", appPath), false},
		{"different version", lib("pypi", "requests", "2.31.0", appPath), lib("pypi", "requests", "2.32.0", appPath), false},
		{"pypi PEP 503", lib("pypi", "Ruamel.YAML__clib", "1.0", appPath), lib("pypi", "ruamel-yaml-clib", "1.0", appPath), true},
		{"maven group:artifact", lib("maven", "org.apache.logging.log4j/log4j-core", "2.14.1", "/app/a.jar"),
			lib("maven", "org.apache.logging.log4j:log4j-core", "2.14.1", "/app/a.jar"), true},
		{"deb absent epoch is zero", deb("zlib1g", "0:1.2.13-1"), deb("zlib1g", "1.2.13-1"), true},
		{"deb epoch matters", deb("zlib1g", "1:1.2.13-1"), deb("zlib1g", "1.2.13-1"), false},
		{"go v prefix", lib("golang", "golang.org/x/net", "v0.17.0", "/usr/bin/app"), lib("golang", "golang.org/x/net", "0.17.0", "/usr/bin/app"), true},
		{"relative and unclean path", lib("maven", "g:a", "1", "app//./lib/a.jar"), lib("maven", "g:a", "1", "/app/lib/a.jar"), true},
		{"path inside archive", lib("maven", "g:a", "1", "app/x.war!WEB-INF//lib/a.jar"), lib("maven", "g:a", "1", "/app/x.war!WEB-INF/lib/a.jar"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := result.Merge(both(raw("CVE-2026-0001", tt.a), raw("CVE-2026-0001", tt.b)))
			want := 2
			if tt.wantMerged {
				want = 1
			}
			findings(t, r, want)
		})
	}
}

// @spec RESULT-PKG-005, RESULT-PKG-006
func TestLocationSeparatesLanguagePackages(t *testing.T) {
	r := result.Merge(both(
		raw("CVE-2026-0001", lib("pypi", "requests", "2.31.0", appPath)),
		raw("CVE-2026-0001", lib("pypi", "requests", "2.31.0", otherPath))))
	fs := findings(t, r, 2)
	got := []string{(*fs[0].Locations)[0].Path, (*fs[1].Locations)[0].Path}
	if want := []string{appPath, otherPath}; !slices.Equal(got, want) {
		t.Errorf("paths = %v, want %v", got, want)
	}
}

// @spec RESULT-PKG-005, RESULT-FIND-013
func TestOSPackagesIgnoreLocation(t *testing.T) {
	for _, typ := range []string{"deb", "rpm", "apk", "alpm"} {
		t.Run(typ, func(t *testing.T) {
			a := lib(typ, "openssl", "3.0-1", "/var/lib/db/a")
			b := lib(typ, "openssl", "3.0-1", "/var/lib/db/b")
			r := result.Merge(both(raw("CVE-2026-0001", a), raw("CVE-2026-0001", b)))
			f := findings(t, r, 1)[0]
			if f.LocationStatus != "REPORTED" || f.Locations == nil || len(*f.Locations) != 2 {
				t.Errorf("location_status=%q locations=%s", f.LocationStatus, dump(t, f.Locations))
			}
		})
	}
}

// @spec RESULT-PKG-007, RESULT-FIND-013
func TestLanguageFindingWithSeveralLocationsBecomesOnePerLocation(t *testing.T) {
	p := lib("npm", "lodash", "4.17.0", "/a/package.json")
	p.Locations = append(p.Locations, result.Location{Path: "/b/package.json"})
	in := clean()
	withPackages(&in, p)
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", p)}
	for _, f := range findings(t, result.Merge(in), 2) {
		if f.Locations == nil || len(*f.Locations) != 1 {
			t.Errorf("want one location, got %s", dump(t, f.Locations))
		}
	}
}

// @spec RESULT-PKG-008, RESULT-PKG-009
func TestArchitectureGrouping(t *testing.T) {
	withArch := func(arch string) result.RawFinding {
		p := deb("openssl", "3.0-1")
		p.Arch = arch
		return raw("CVE-2026-0001", p)
	}
	tests := []struct {
		name   string
		arches []string
		want   int
	}{
		{"one stated, one not", []string{"amd64", ""}, 1},
		{"none stated", []string{"", ""}, 1},
		{"two stated", []string{"amd64", "arm64"}, 2},
		{"two stated and one not", []string{"amd64", "", "arm64"}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := clean()
			for _, a := range tt.arches {
				grype(&in).Findings = append(grype(&in).Findings, withArch(a))
			}
			findings(t, result.Merge(in), tt.want)
		})
	}
}

// @spec RESULT-PKG-010
func TestRecordMissingRequiredPartGroupsOnlyWithItsOwnScanner(t *testing.T) {
	noPath := result.Package{Type: "pypi", Name: "requests", Version: "2.31.0"}
	in := clean()
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", noPath), raw("CVE-2026-0001", noPath)}
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", noPath)}
	fs := findings(t, result.Merge(in), 2)
	if fs[0].ID == fs[1].ID {
		t.Error("finding ids must differ")
	}
	if fs[0].LocationStatus != "NOT_REPORTED" {
		t.Errorf("location_status = %q", fs[0].LocationStatus)
	}
}

// @spec RESULT-VULN-001, RESULT-VULN-003
func TestSameCVEInSamePackageMergesAndDifferentPackagesDoNot(t *testing.T) {
	ssl, bash := deb("openssl", "3.0-1"), deb("bash", "5.0-1")
	in := clean()
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", ssl), raw("CVE-2026-0001", bash)}
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", ssl)}
	fs := findings(t, result.Merge(in), 2)
	if n := len(fs[0].Sources) + len(fs[1].Sources); n != 3 {
		t.Errorf("sources = %d, want 3", n)
	}
}

// @spec RESULT-VULN-002, RESULT-VULN-007
func TestBatchAdvisorySplitsPerCVE(t *testing.T) {
	p := deb("openssl", "3.0-1")
	advisory := raw("ALAS-2026-1", p)
	advisory.AdvisoryIDs = []string{"ALAS-2026-1"}
	advisory.CoveredCVEs = []string{"CVE-2026-0001", "CVE-2026-0002"}
	bare := raw("ALAS-2026-1", p)
	bare.AdvisoryIDs = []string{"ALAS-2026-1"}
	r := result.Merge(both(advisory, bare))
	fs := findings(t, r, 3)
	if got, want := vulnIDs(r), []string{"ALAS-2026-1", "CVE-2026-0001", "CVE-2026-0002"}; !slices.Equal(got, want) {
		t.Fatalf("ids = %v, want %v", got, want)
	}
	for _, f := range fs[1:] {
		if !slices.Contains(f.Vulnerability.Aliases, "ALAS-2026-1") {
			t.Errorf("%s aliases = %v", f.Vulnerability.ID, f.Vulnerability.Aliases)
		}
	}
}

// @spec RESULT-VULN-004, RESULT-VULN-009
func TestIDWithExactlyOneCVETakesThatCVE(t *testing.T) {
	p := lib("pypi", "requests", "2.31.0", appPath)
	ghsa := raw("GHSA-aaaa-bbbb-cccc", p)
	ghsa.EquivalentIDs = []string{"CVE-2026-0001"}

	t.Run("merges with the CVE record", func(t *testing.T) {
		f := findings(t, result.Merge(both(ghsa, raw("CVE-2026-0001", p))), 1)[0]
		if f.Vulnerability.ID != "CVE-2026-0001" || !slices.Equal(f.Vulnerability.Aliases, []string{"GHSA-aaaa-bbbb-cccc"}) {
			t.Errorf("vulnerability = %+v", *f.Vulnerability)
		}
	})
	t.Run("takes the CVE when no scanner reported it", func(t *testing.T) {
		in := clean()
		grype(&in).Findings = []result.RawFinding{ghsa}
		f := findings(t, result.Merge(in), 1)[0]
		if f.Vulnerability.ID != "CVE-2026-0001" {
			t.Errorf("id = %q", f.Vulnerability.ID)
		}
	})
}

// @spec RESULT-VULN-004
func TestEquivalenceDeclaredInOneReportAppliesToAnother(t *testing.T) {
	a := lib("pypi", "requests", "2.31.0", appPath)
	b := lib("pypi", "urllib3", "2.0.0", otherPath)
	declares := raw("GHSA-aaaa-bbbb-cccc", a)
	declares.EquivalentIDs = []string{"CVE-2026-0001"}
	in := clean()
	grype(&in).Findings = []result.RawFinding{declares}
	trivy(&in).Findings = []result.RawFinding{raw("GHSA-aaaa-bbbb-cccc", b)}
	if got, want := vulnIDs(result.Merge(in)), []string{"CVE-2026-0001", "CVE-2026-0001"}; !slices.Equal(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}
}

// @spec RESULT-VULN-005, RESULT-VULN-009
func TestRecordsWithoutCVEMergeOnSharedID(t *testing.T) {
	p := lib("npm", "lodash", "4.17.0", "/a/package.json")
	other := raw("OSV-2026-9", p)
	other.EquivalentIDs = []string{"GHSA-aaaa-bbbb-cccc"}
	f := findings(t, result.Merge(both(raw("GHSA-aaaa-bbbb-cccc", p), other)), 1)[0]
	if f.Vulnerability.ID != "GHSA-aaaa-bbbb-cccc" || !slices.Equal(f.Vulnerability.Aliases, []string{"OSV-2026-9"}) {
		t.Errorf("vulnerability = %+v", *f.Vulnerability)
	}
}

// @spec RESULT-VULN-009
func TestCanonicalIDFallsBackToLowestReportedID(t *testing.T) {
	p := deb("openssl", "3.0-1")
	a := raw("ZZZ-2", p)
	b := raw("DLA-1", p)
	b.EquivalentIDs = []string{"ZZZ-2"}
	f := findings(t, result.Merge(both(a, b)), 1)[0]
	if f.Vulnerability.ID != "DLA-1" {
		t.Errorf("id = %q, want DLA-1", f.Vulnerability.ID)
	}
}

// @spec RESULT-VULN-006, RESULT-VULN-008
func TestAmbiguousIDNeverMergesTwoCVEs(t *testing.T) {
	p := lib("pypi", "requests", "2.31.0", appPath)
	a := raw("CVE-2026-0001", p)
	a.EquivalentIDs = []string{"GHSA-aaaa-bbbb-cccc"}
	b := raw("CVE-2026-0002", p)
	b.EquivalentIDs = []string{"GHSA-aaaa-bbbb-cccc"}
	in := clean()
	grype(&in).Findings = []result.RawFinding{a, b}
	trivy(&in).Findings = []result.RawFinding{raw("GHSA-aaaa-bbbb-cccc", p)}
	r := result.Merge(in)
	findings(t, r, 3)
	want := []string{"CVE-2026-0001", "CVE-2026-0002", "GHSA-aaaa-bbbb-cccc"}
	if got := vulnIDs(r); !slices.Equal(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}
}

// An ID covering two CVEs names its own finding, which must still list them.
//
// @spec RESULT-VULN-006, RESULT-VULN-009
func TestEveryOtherIDIsListedAsAlias(t *testing.T) {
	p := lib("pypi", "requests", "2.31.0", appPath)
	ghsa := raw("GHSA-aaaa-bbbb-cccc", p)
	ghsa.EquivalentIDs = []string{"CVE-2026-0001", "CVE-2026-0002"}
	in := clean()
	grype(&in).Findings = []result.RawFinding{ghsa}
	f := findings(t, result.Merge(in), 1)[0]
	want := []string{"CVE-2026-0001", "CVE-2026-0002"}
	if f.Vulnerability.ID != "GHSA-aaaa-bbbb-cccc" || !slices.Equal(f.Vulnerability.Aliases, want) {
		t.Errorf("vulnerability = %+v", *f.Vulnerability)
	}
}

// @spec RESULT-VULN-010
func TestSameReportedIDWithoutCVEIsOneFinding(t *testing.T) {
	p := deb("openssl", "3.0-1")
	advisory := raw("DLA-4845-1", p)
	advisory.AdvisoryIDs = []string{"DLA-4845-1"}
	f := findings(t, result.Merge(both(advisory, advisory)), 1)[0]
	if f.Vulnerability.ID != "DLA-4845-1" || len(f.Sources) != 2 {
		t.Errorf("finding = %s", dump(t, f))
	}
}
