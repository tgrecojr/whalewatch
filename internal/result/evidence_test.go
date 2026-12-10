package result_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// The merger is told which adapters are configured, so a report that is missing,
// doubled, or from elsewhere is seen.
//
// @spec RESULT-GAP-024, RESULT-DOC-006, RESULT-INPUT-015
func TestReportsAreCheckedAgainstTheConfiguredAdapters(t *testing.T) {
	t.Run("a configured adapter with no report", func(t *testing.T) {
		in := clean()
		in.Adapters = in.Adapters[:1]
		r := result.Merge(in)
		wantGaps(t, r, result.GapInternalError)
		if g := gap(t, r, result.GapInternalError); g.Component != "trivy" {
			t.Errorf("gap = %s", dump(t, g))
		}
		want := `{"name":"trivy","version":"UNKNOWN","status":"NOT_RUN"}`
		if len(r.Scanners) != 2 || dump(t, r.Scanners[1]) != want {
			t.Errorf("scanners = %s", dump(t, r.Scanners))
		}
	})
	t.Run("two reports from one adapter", func(t *testing.T) {
		in := clean()
		in.Adapters = append(in.Adapters, in.Adapters[1])
		wantGaps(t, result.Merge(in), result.GapInternalError)
	})
	t.Run("a report from an adapter that is not configured", func(t *testing.T) {
		in := clean()
		in.Configured = []string{"grype"}
		p := deb("openssl", "3.5.0-1")
		trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", p)}
		r := result.Merge(in)
		wantGaps(t, r, result.GapInternalError)
		findings(t, r, 1)
	})
	t.Run("an adapter of any name", func(t *testing.T) {
		in := clean()
		in.Configured = []string{"grype", "osv-scanner"}
		trivy(&in).Scanner = "osv-scanner"
		wantGaps(t, result.Merge(in))
	})
}

// @spec RESULT-GAP-025
func TestStepsThatRanWithoutASnapshot(t *testing.T) {
	in := clean()
	in.SnapshotID = ""
	r := result.Merge(in)
	wantGaps(t, r, result.GapInternalError)
	if g := gap(t, r, result.GapInternalError); g.Component != "snapshot" {
		t.Errorf("gap = %s", dump(t, g))
	}

	none := notScanned(result.GapImagePullFailed)
	none.SnapshotID = ""
	wantGaps(t, result.Merge(none), result.GapImagePullFailed)
}

// @spec RESULT-GAP-023, RESULT-DOC-005
func TestDatabaseOfUnknownAgeIsNeverFresh(t *testing.T) {
	tests := map[string]func(*result.Input){
		"no build time":         func(in *result.Input) { grype(in).Databases[0].BuiltAt = time.Time{} },
		"built after the start": func(in *result.Input) { grype(in).Databases[0].BuiltAt = start.Add(time.Hour) },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			in := clean()
			change(&in)
			r := result.Merge(in)
			wantGaps(t, r, result.GapDatabaseUnverified)
			if g := gap(t, r, result.GapDatabaseUnverified); g.Retry != result.RetryAfterPlatformUpdate || g.Component != "grype" {
				t.Errorf("gap = %s", dump(t, g))
			}
			if db := (*r.Snapshot.Databases)[0]; !db.Stale {
				t.Errorf("database = %s, want it shown stale", dump(t, db))
			}
		})
	}
	t.Run("scan start not known", func(t *testing.T) {
		in := clean()
		in.StartedAt = time.Time{}
		r := result.Merge(in)
		wantGaps(t, r, result.GapDatabaseUnverified, result.GapDatabaseUnverified, result.GapDatabaseUnverified)
		for _, db := range *r.Snapshot.Databases {
			if !db.Stale {
				t.Errorf("database = %s, want it shown stale", dump(t, db))
			}
		}
	})
	t.Run("unknown build time is stated", func(t *testing.T) {
		in := clean()
		grype(&in).Databases[0].BuiltAt = time.Time{}
		got := dump(t, (*result.Merge(in).Snapshot.Databases)[0])
		if want := `{"name":"grype","built_at_status":"UNKNOWN","stale":true}`; got != want {
			t.Errorf("database = %s", got)
		}
	})
}

// Only an adapter that claims coverage can vouch for a package or a release.
//
// @spec RESULT-COMP-016, RESULT-SUPP-008, RESULT-GAP-011, RESULT-GAP-012, RESULT-GAP-014
func TestOnlyAClaimingAdapterVouches(t *testing.T) {
	t.Run("coverage", func(t *testing.T) {
		in := clean()
		grype(&in).Packages[0].Covered = false
		trivy(&in).Packages[0].Covered = true
		wantGaps(t, result.Merge(in), result.GapPackagesUnmatched)
	})
	t.Run("supported", func(t *testing.T) {
		in := clean()
		grype(&in).OS.Support = result.SupportUnknown
		trivy(&in).OS.Support = result.SupportSupported
		r := result.Merge(in)
		wantGaps(t, r, result.GapOSSupportUnconfirmed)
		if r.OperatingSystem.Support != result.SupportUnconfirmed {
			t.Errorf("support = %q", r.OperatingSystem.Support)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		in := clean()
		grype(&in).OS.Support = result.SupportUnknown
		trivy(&in).OS.Support = result.SupportUnsupported
		wantGaps(t, result.Merge(in), result.GapOSSupportUnconfirmed)
	})
	t.Run("end of life counts from any adapter", func(t *testing.T) {
		in := clean()
		trivy(&in).OS.Support = result.SupportEndOfLife
		r := result.Merge(in)
		wantGaps(t, r, result.GapOSEndOfLife)
		if r.OperatingSystem.Support != result.SupportEndOfLife {
			t.Errorf("support = %q", r.OperatingSystem.Support)
		}
	})
}

// @spec RESULT-COMP-015
func TestOnlyKnownMarksExempt(t *testing.T) {
	owner := lib("generic", "openjdk", "21", "/opt/jdk/release")
	t.Run("a mark the merger does not know", func(t *testing.T) {
		p := lib("generic", "thing", "1.0", "/app/thing")
		p.Mark = "TRUST_ME"
		r := result.Merge(scanOf([]string{"thing"}, p, deb("openssl", "3.0")))
		wantGaps(t, r, result.GapPackagesUnmatched)
		if len(r.Completeness.Exemptions) != 0 {
			t.Errorf("exemptions = %s", dump(t, r.Completeness.Exemptions))
		}
	})
	for _, mark := range []result.ExemptionReason{result.ExemptionOSPackageFile, result.ExemptionJavaRuntimeFile} {
		t.Run(string(mark)+" on a package that is not a Java archive", func(t *testing.T) {
			p := lib("npm", "left-pad", "1.0", "/opt/jdk/lib/package.json")
			p.Mark, p.AccountedBy = mark, &owner
			r := result.Merge(scanOf([]string{"left-pad"}, p, owner))
			wantGaps(t, r, result.GapPackagesUnmatched)
			if len(r.Completeness.Exemptions) != 0 {
				t.Errorf("exemptions = %s", dump(t, r.Completeness.Exemptions))
			}
		})
	}
}

// @spec RESULT-GAP-022, RESULT-COMP-001
func TestImageOfOnlyExemptPackagesIsIncomplete(t *testing.T) {
	main := lib("golang", "example.com/service", "(devel)", "/usr/bin/service")
	main.GoMainModule = true
	noOS := func(pkgs ...result.Package) result.Input {
		in := scanOf([]string{"example.com/service"}, pkgs...)
		in.Cataloger.OS = result.CatalogerOS{}
		grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
		trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
		trivy(&in).Packages = nil
		return in
	}
	r := result.Merge(noOS(main))
	wantGaps(t, r, result.GapNoPackagesChecked)
	if r.Outcome != result.OutcomeIndeterminate || r.Completeness.ExemptionCount != 1 {
		t.Errorf("outcome = %q, exemptions = %d", r.Outcome, r.Completeness.ExemptionCount)
	}

	// One checked package beside it is enough.
	wantGaps(t, result.Merge(noOS(main, lib("golang", "golang.org/x/net", "0.17.0", "/usr/bin/service"))))
}

// @spec RESULT-GAP-021, RESULT-GAP-009
func TestAdapterThatSeesNoOperatingSystem(t *testing.T) {
	in := clean()
	trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
	r := result.Merge(in)
	wantGaps(t, r, result.GapOSMismatch)
	g := gap(t, r, result.GapOSMismatch)
	if g.Component != "trivy" || g.Retry != result.RetryWillNotHelp || !strings.Contains(g.Detail, "no operating system") {
		t.Errorf("gap = %s", dump(t, g))
	}

	// With no operating system in the image there is nothing to disagree about.
	none := clean()
	withPackages(&none, lib("npm", "left-pad", "1.0", "/app/package.json"))
	none.Cataloger.OS = result.CatalogerOS{}
	grype(&none).OS = result.AdapterOS{Support: result.SupportNotApplicable}
	trivy(&none).OS = result.AdapterOS{Support: result.SupportNotApplicable}
	trivy(&none).Packages = nil
	wantGaps(t, result.Merge(none))
}

// @spec RESULT-GAP-026, RESULT-DOC-019
func TestUnreadItemsAreCountedAndBounded(t *testing.T) {
	in := clean()
	for i := range 120 {
		in.Cataloger.Unread = append(in.Cataloger.Unread,
			result.UnreadItem{Path: fmt.Sprintf("/lib/%03d.jar", 119-i), Reason: "bad archive"})
	}
	in.Cataloger.Unread = append(in.Cataloger.Unread,
		result.UnreadItem{Path: "/" + strings.Repeat("é", 400), Reason: strings.Repeat("r", 400)})
	r := result.Merge(in)
	wantGaps(t, r, result.GapCatalogIncomplete)
	g := gap(t, r, result.GapCatalogIncomplete)
	if g.ItemCount != 121 || len(g.Items) != 50 {
		t.Fatalf("item_count = %d, items = %d", g.ItemCount, len(g.Items))
	}
	if g.Items[0] != (result.UnreadPath{Path: "/lib/000.jar", Reason: "bad archive"}) || g.Items[49].Path != "/lib/049.jar" {
		t.Errorf("items = %s", dump(t, g.Items[:2]))
	}
	if len(g.Detail) > 1000 || strings.Contains(g.Detail, ".jar") {
		t.Errorf("detail = %q", g.Detail)
	}

	one := clean()
	one.Cataloger.Unread = in.Cataloger.Unread[120:]
	item := gap(t, result.Merge(one), result.GapCatalogIncomplete).Items[0]
	for _, text := range []string{item.Path, item.Reason} {
		if n := len([]rune(text)); n != 250 || !strings.HasSuffix(text, "…") {
			t.Errorf("text of %d characters ending %q", n, text[len(text)-3:])
		}
	}
}

// @spec RESULT-DOC-019, RESULT-GAP-020, RESULT-DOC-012
func TestListsOtherThanFindingsAreBounded(t *testing.T) {
	in := clean()
	in.Cataloger.OS = result.CatalogerOS{}
	grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
	trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
	var pkgs []result.Package
	for i := range 70 {
		pkgs = append(pkgs, lib("npm", fmt.Sprintf("unmatched-%03d", i), "1.0", "/app/package.json"))
		w := windowsBinary("1.0")
		w.Name = fmt.Sprintf("launcher-%03d", i)
		pkgs = append(pkgs, w)
	}
	withPackages(&in, pkgs...)
	for i := range grype(&in).Packages {
		grype(&in).Packages[i].Covered = false
	}
	trivy(&in).Packages = nil
	for i := range 70 {
		trivy(&in).Packages = append(trivy(&in).Packages,
			result.ExaminedPackage{Package: lib("npm", fmt.Sprintf("only-trivy-%03d", i), "1.0", "/app/package.json")})
	}
	failure := result.Failure{Code: result.GapInternalError, Component: "worker", Detail: strings.Repeat("x", 5000)}
	in.Failures = []result.Failure{failure}

	r := result.Merge(in)
	wantGaps(t, r, result.GapPackagesUnmatched, result.GapInternalError)
	g := gap(t, r, result.GapPackagesUnmatched)
	if g.PackageCount != 70 || len(g.Packages) != 50 || g.Packages[0].Name != "unmatched-000" {
		t.Errorf("package_count = %d, packages = %d, first = %s", g.PackageCount, len(g.Packages), dump(t, g.Packages[0]))
	}
	if c := r.Completeness; c.ExemptionCount != 70 || len(c.Exemptions) != 50 || c.Exemptions[0].Name != "launcher-000" {
		t.Errorf("exemption_count = %d, exemptions = %d", c.ExemptionCount, len(c.Exemptions))
	}
	if n := len([]rune(gap(t, r, result.GapInternalError).Detail)); n != 1000 {
		t.Errorf("detail of %d characters", n)
	}
	absent := r.Scanners[1].NotInSBOM
	if absent == nil || absent.PackageCount != 70 || len(absent.Packages) != 50 || absent.Packages[0].Name != "only-trivy-000" {
		t.Errorf("packages_not_in_sbom = %s", dump(t, absent))
	}
}

// @spec RESULT-DOC-020
func TestPackagesAnAdapterSawThatTheSBOMLacks(t *testing.T) {
	in := clean()
	extra := result.Package{Type: "deb", Name: "libssl3", Version: "3.5.0-1", Arch: "x86_64", PURL: "pkg:deb/debian/libssl3@3.5.0-1"}
	trivy(&in).Packages = append(trivy(&in).Packages, result.ExaminedPackage{Package: extra})
	r := result.Merge(in)
	wantGaps(t, r)
	want := `{"package_count":1,"packages":[{"type":"deb","name":"libssl3","version":"3.5.0-1","location":"UNKNOWN",` +
		`"architecture":"amd64","purl_status":"REPORTED","purl":"pkg:deb/debian/libssl3@3.5.0-1"}]}`
	if got := dump(t, r.Scanners[1].NotInSBOM); got != want {
		t.Errorf("packages_not_in_sbom = %s", got)
	}

	failed := clean()
	failed.Cataloger = result.CatalogerReport{Status: result.StatusFailed, Version: "1.57.2"}
	if s := result.Merge(failed).Scanners[1]; s.NotInSBOM != nil {
		t.Errorf("packages_not_in_sbom = %s with no SBOM", dump(t, s.NotInSBOM))
	}
}

// @spec RESULT-PKG-011, RESULT-PKG-008, RESULT-FIND-020
func TestArchitectureSpellings(t *testing.T) {
	pkg := func(arch string) result.Package {
		p := deb("openssl", "3.5.0-1")
		p.Arch = arch
		return p
	}
	same := [][2]string{{"amd64", "x86_64"}, {"AMD64", "x86-64"}, {"arm64", "aarch64"}, {"i386", "i686"},
		{"i386", "i586"}, {"386", "x86"}, {"i486", "i386"}, {"ppc64le", "ppc64el"}}
	for _, pair := range same {
		t.Run(pair[0]+" and "+pair[1], func(t *testing.T) {
			in := clean()
			grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", pkg(pair[0]))}
			trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", pkg(pair[1]))}
			f := findings(t, result.Merge(in), 1)[0]
			if len(f.Sources) != 2 || f.Package.Architecture == "UNKNOWN" || f.Package.Architecture == "" {
				t.Errorf("finding = %s", dump(t, f))
			}
		})
	}
	t.Run("two architectures stay apart and each is named", func(t *testing.T) {
		in := clean()
		grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", pkg("amd64")), raw("CVE-2026-0001", pkg("aarch64"))}
		fs := findings(t, result.Merge(in), 2)
		got := []string{fs[0].Package.Architecture, fs[1].Package.Architecture}
		slices.Sort(got)
		if !slices.Equal(got, []string{"amd64", "arm64"}) {
			t.Errorf("architectures = %v", got)
		}
	})
	t.Run("none stated", func(t *testing.T) {
		in := clean()
		grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", pkg(""))}
		if f := findings(t, result.Merge(in), 1)[0]; f.Package.Architecture != "UNKNOWN" {
			t.Errorf("architecture = %q", f.Package.Architecture)
		}
	})
	t.Run("not given for a language package", func(t *testing.T) {
		f := findings(t, result.Merge(vulnerable(raw("CVE-2026-0001", requests))), 1)[0]
		if _, ok := object(t, f.Package)["architecture"]; ok {
			t.Errorf("package = %s", dump(t, f.Package))
		}
	})
}

// @spec RESULT-FIND-019
func TestPackageURLIsOnlyEverReported(t *testing.T) {
	maven := lib("maven", "org.example:lib", "1.0", "/app/lib.jar")
	in := clean()
	withPackages(&in, maven)
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", maven)}
	got := dump(t, findings(t, result.Merge(in), 1)[0].Package)
	want := `{"type":"maven","name":"org.example:lib","version":"1.0","purl_status":"NOT_REPORTED","sbom":"PRESENT"}`
	if got != want {
		t.Errorf("package = %s", got)
	}

	a, b := maven, maven
	a.PURL, b.PURL = "pkg:maven/org.example/lib@1.0?type=jar", "pkg:maven/org.example/lib@1.0"
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", a)}
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", b)}
	p := findings(t, result.Merge(in), 1)[0].Package
	if p.PURLStatus != "REPORTED" || p.PURL != "pkg:maven/org.example/lib@1.0" {
		t.Errorf("package = %s", dump(t, p))
	}
}

func equivalent(id string, pkg result.Package, ids ...string) result.RawFinding {
	rf := raw(id, pkg)
	rf.EquivalentIDs = ids
	return rf
}

// @spec RESULT-VULN-004
func TestAliasChainsAreFollowedToTheCVE(t *testing.T) {
	other := lib("pypi", "urllib3", "2.0.0", "/app/lib/urllib3-2.0.0.dist-info/METADATA")
	in := vulnerable(
		// The chain is spread over three findings on another package.
		equivalent("PYSEC-2026-1", other, "GHSA-aaaa-aaaa-aaaa"),
		equivalent("OSV-2026-7", other, "PYSEC-2026-1"),
		equivalent("GHSA-aaaa-aaaa-aaaa", other, "CVE-2026-0001"),
		raw("OSV-2026-7", requests),
	)
	in.Cataloger.Packages = append(in.Cataloger.Packages, other)
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", requests)}
	r := result.Merge(in)
	for _, f := range r.Findings {
		if f.Vulnerability.ID != "CVE-2026-0001" {
			t.Errorf("finding named %s, want the CVE: %s", f.Vulnerability.ID, dump(t, f.Vulnerability))
		}
	}
	onRequests := 0
	for _, f := range r.Findings {
		if f.Package.Name == "requests" {
			onRequests++
			if len(f.Sources) != 2 {
				t.Errorf("sources = %s", dump(t, f.Sources))
			}
		}
	}
	if onRequests != 1 {
		t.Errorf("%d findings on requests, want the two reports merged into one", onRequests)
	}
}

// @spec RESULT-VULN-006, RESULT-VULN-008
func TestChainReachingTwoCVEsResolvesNothing(t *testing.T) {
	in := vulnerable(
		equivalent("GHSA-aaaa-aaaa-aaaa", requests, "PYSEC-2026-1", "CVE-2026-0001"),
		equivalent("OSV-2026-7", requests, "PYSEC-2026-1", "CVE-2026-0002"),
		raw("PYSEC-2026-1", requests),
	)
	got := vulnIDs(result.Merge(in))
	want := []string{"CVE-2026-0001", "CVE-2026-0002", "PYSEC-2026-1"}
	if !slices.Equal(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}
}

// One alias on two advisories of one scheme does not make them one.
//
// @spec RESULT-VULN-011, RESULT-VULN-005
func TestAliasBridgingTwoAdvisoriesDoesNotMergeThem(t *testing.T) {
	in := vulnerable(
		equivalent("GHSA-aaaa-aaaa-aaaa", requests, "PYSEC-2026-1"),
		equivalent("GHSA-bbbb-bbbb-bbbb", requests, "PYSEC-2026-1"),
	)
	trivy(&in).Findings = []result.RawFinding{raw("GHSA-bbbb-bbbb-bbbb", requests), raw("PYSEC-2026-1", requests)}
	r := result.Merge(in)
	got := vulnIDs(r)
	want := []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "PYSEC-2026-1"}
	if !slices.Equal(got, want) {
		t.Fatalf("ids = %v, want %v", got, want)
	}
	if n := len(r.Findings[1].Sources); n != 2 {
		t.Errorf("the advisory both scanners reported has %d sources, want 2", n)
	}

	// The same holds when the bridged set reaches a CVE: neither advisory takes it.
	in = vulnerable(
		equivalent("GHSA-aaaa-aaaa-aaaa", requests, "PYSEC-2026-1"),
		equivalent("GHSA-bbbb-bbbb-bbbb", requests, "PYSEC-2026-1", "CVE-2026-0001"),
	)
	got = vulnIDs(result.Merge(in))
	if want := []string{"CVE-2026-0001", "GHSA-aaaa-aaaa-aaaa"}; !slices.Equal(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}

	// Two schemes naming one advisory still merge.
	in = vulnerable(equivalent("GHSA-aaaa-aaaa-aaaa", requests, "PYSEC-2026-1"))
	trivy(&in).Findings = []result.RawFinding{raw("PYSEC-2026-1", requests)}
	if got := vulnIDs(result.Merge(in)); !slices.Equal(got, []string{"GHSA-aaaa-aaaa-aaaa"}) {
		t.Errorf("ids = %v", got)
	}
}

// @spec RESULT-VULN-012, RESULT-DOC-021
func TestFindingWithNoIDIsNeverAFinding(t *testing.T) {
	for _, id := range []string{"", "  "} {
		in := vulnerable(raw(id, requests), raw(id, requests), equivalent("GHSA-aaaa-aaaa-aaaa", requests, ""))
		trivy(&in).Findings = []result.RawFinding{raw(id, requests)}
		r := result.Merge(in)
		wantGaps(t, r, result.GapInternalError, result.GapInternalError)
		fs := findings(t, r, 1)
		if fs[0].Vulnerability.ID != "GHSA-aaaa-aaaa-aaaa" || len(fs[0].Vulnerability.Aliases) != 0 {
			t.Errorf("vulnerability = %s", dump(t, fs[0].Vulnerability))
		}
		for _, s := range fs[0].Sources {
			if s.ReportedID == "" {
				t.Errorf("source without a reported ID: %s", dump(t, s))
			}
		}
	}
}

// @spec RESULT-DOC-003, RESULT-DOC-013
func TestIdentifiedOperatingSystemAlwaysStatesAVersion(t *testing.T) {
	in := clean()
	in.Cataloger.OS.Release = ""
	grype(&in).OS.Release, trivy(&in).OS.Release = "", ""
	got := dump(t, result.Merge(in).OperatingSystem)
	if want := `{"status":"IDENTIFIED","family":"debian","version":"UNKNOWN","support":"SUPPORTED"}`; got != want {
		t.Errorf("operating_system = %s", got)
	}
}

// A field is left out only where a status beside it says why.
//
// @spec RESULT-DOC-013, RESULT-DOC-018
func TestOmittedFieldsHaveAStatusThatSaysWhy(t *testing.T) {
	t.Run("snapshot databases", func(t *testing.T) {
		in := clean()
		grype(&in).Databases, trivy(&in).Databases = nil, nil
		got := dump(t, result.Merge(in).Snapshot)
		if want := `{"status":"PINNED","id":"snap-1","databases":[]}`; got != want {
			t.Errorf("snapshot = %s", got)
		}
	})
	t.Run("packages named in a gap", func(t *testing.T) {
		in := clean()
		p := deb("mystery", "1.0")
		p.Arch = ""
		in.Cataloger.Packages = append(in.Cataloger.Packages, p)
		g := gap(t, result.Merge(in), result.GapPackagesUnmatched)
		want := `[{"type":"deb","name":"mystery","version":"1.0","location":"UNKNOWN","architecture":"UNKNOWN","purl_status":"NOT_REPORTED"}]`
		if got := dump(t, g.Packages); got != want {
			t.Errorf("packages = %s", got)
		}
	})
	t.Run("lists and counts of a result with nothing in them", func(t *testing.T) {
		m := object(t, result.Merge(clean()))
		completeness, _ := m["completeness"].(map[string]any)
		if completeness["exemption_count"] != float64(0) {
			t.Errorf("exemption_count = %v", completeness["exemption_count"])
		}
		for _, s := range m["scanners"].([]any) {
			absent, _ := s.(map[string]any)["packages_not_in_sbom"].(map[string]any)
			if list, ok := absent["packages"].([]any); !ok || len(list) != 0 || absent["package_count"] != float64(0) {
				t.Errorf("packages_not_in_sbom = %v", absent)
			}
		}
	})
}
