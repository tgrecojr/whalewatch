package result_test

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

var requests = lib("pypi", "requests", "2.31.0", appPath)

func vulnerable(g ...result.RawFinding) result.Input {
	in := clean()
	withPackages(&in, requests)
	grype(&in).Findings = g
	return in
}

// @spec RESULT-FIND-001, RESULT-FIND-003, RESULT-FIND-008
func TestVulnerabilityFindingFields(t *testing.T) {
	rf := raw("CVE-2026-0001", requests)
	rf.CVSS = []result.CVSS{{Version: "3.1", Score: 8.1, Vector: "v", Provider: "ghsa"}}
	rf.FixState, rf.FixReported, rf.FixVersions = result.FixFixed, "fixed", []string{"2.32.0"}
	f := findings(t, result.Merge(vulnerable(rf)), 1)[0]
	if f.Type != result.TypeVulnerability {
		t.Errorf("type = %q", f.Type)
	}
	src := object(t, f)["sources"].([]any)[0].(map[string]any)
	want := map[string]any{
		"scanner": "grype", "reported_id": "CVE-2026-0001", "severity": "HIGH", "severity_as_reported": "High",
		"title": "title CVE-2026-0001", "url": "https://example.com/CVE-2026-0001",
	}
	for k, v := range want {
		if src[k] != v {
			t.Errorf("source %s = %v, want %v", k, src[k], v)
		}
	}
	if got := dump(t, src["fix"]); got != `{"state":"FIXED","state_as_reported":"fixed","versions":["2.32.0"]}` {
		t.Errorf("fix = %s", got)
	}
	if c, ok := src["cvss"].([]any); !ok || len(c) != 1 {
		t.Errorf("cvss = %v", src["cvss"])
	}
	if _, ok := src["severity_assigned_by"]; ok {
		t.Error("severity_assigned_by must not appear on a scanner's rating")
	}
}

// @spec RESULT-FIND-002, RESULT-FIND-009
func TestSourcesKeepDisagreementsAndCollapseIdentical(t *testing.T) {
	low := raw("CVE-2026-0001", requests)
	low.Severity = "Low"
	in := vulnerable(raw("CVE-2026-0001", requests), raw("CVE-2026-0001", requests), low)
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", requests)}
	f := findings(t, result.Merge(in), 1)[0]
	if len(f.Sources) != 3 {
		t.Fatalf("sources = %s", dump(t, f.Sources))
	}
	for _, key := range []string{"severity", "risk_score", "score"} {
		if _, ok := object(t, f)[key]; ok {
			t.Errorf("finding must have no overall %q", key)
		}
	}
}

// @spec RESULT-FIND-004, RESULT-FIND-008
func TestSeverityMapping(t *testing.T) {
	for reported, want := range map[string]string{
		"Critical": "CRITICAL", "HIGH": "HIGH", "medium": "MEDIUM", "Low": "LOW",
		"Negligible": "NEGLIGIBLE", "Unknown": "UNKNOWN", "Important": "UNKNOWN", "": "UNKNOWN",
	} {
		t.Run("severity "+reported, func(t *testing.T) {
			rf := raw("CVE-2026-0001", requests)
			rf.Severity = reported
			s := findings(t, result.Merge(vulnerable(rf)), 1)[0].Sources[0]
			if s.Severity != want || s.SeverityAsReported == nil || *s.SeverityAsReported != reported {
				t.Errorf("got %s", dump(t, s))
			}
		})
	}
}

// The adapters map their tools' states (the scanning tests show each mapping);
// the merger keeps a state of the vocabulary and trusts no other.
//
// @spec RESULT-FIND-007, RESULT-FIND-008, RESULT-INPUT-015
func TestFixStateIsTheAdaptersToMap(t *testing.T) {
	tests := []struct{ state, reported, want string }{
		{result.FixFixed, "fixed", "FIXED"}, {result.FixNotFixed, "fix_deferred", "NOT_FIXED"},
		{result.FixWontFix, "wont-fix", "WONT_FIX"}, {result.FixUnknown, "under_investigation", "UNKNOWN"},
		{"fixed", "fixed", "UNKNOWN"}, {"", "", "UNKNOWN"}, {"PATCHED", "patched", "UNKNOWN"},
	}
	for _, scanner := range []string{"grype", "a-scanner-of-any-name"} {
		for _, tt := range tests {
			t.Run(scanner+" "+tt.state+" "+tt.reported, func(t *testing.T) {
				rf := raw("CVE-2026-0001", requests)
				rf.FixState, rf.FixReported = tt.state, tt.reported
				in := vulnerable()
				grype(&in).Scanner, in.Configured = scanner, []string{scanner, "trivy"}
				grype(&in).Findings = []result.RawFinding{rf}
				r := result.Merge(in)
				wantGaps(t, r)
				fix := findings(t, r, 1)[0].Sources[0].Fix
				if fix == nil || fix.State != tt.want || fix.StateAsReported != tt.reported || fix.Versions == nil {
					t.Errorf("fix = %s, want %s", dump(t, fix), tt.want)
				}
			})
		}
	}
}

// @spec RESULT-FIND-010
func TestKnownExploited(t *testing.T) {
	tests := []struct {
		name string
		g, t result.KEV
		want string
	}{
		{"any listing wins", result.KEVNotListed, result.KEVListed, "LISTED"},
		{"consulted and not listed", result.KEVNotListed, result.KEVNotConsulted, "NOT_LISTED"},
		{"never consulted", result.KEVNotConsulted, result.KEVNotConsulted, "NOT_AVAILABLE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := raw("CVE-2026-0001", requests), raw("CVE-2026-0001", requests)
			a.KEV, b.KEV = tt.g, tt.t
			in := vulnerable(a)
			trivy(&in).Findings = []result.RawFinding{b}
			f := findings(t, result.Merge(in), 1)[0]
			if f.KnownExploited == nil || f.KnownExploited.Status != tt.want {
				t.Errorf("known_exploited = %s", dump(t, f.KnownExploited))
			}
		})
	}
}

// @spec RESULT-FIND-011
func TestEPSSSelection(t *testing.T) {
	score := func(s float64, date string) result.RawFinding {
		rf := raw("CVE-2026-0001", requests)
		rf.EPSS = &result.EPSS{Score: s, Percentile: 0.5, Date: date}
		return rf
	}
	tests := []struct {
		name        string
		g, t        result.RawFinding
		wantStatus  string
		wantScanner string
	}{
		{"latest date", score(0.1, "2026-12-01"), score(0.2, "2026-12-07"), "AVAILABLE", "trivy"},
		{"tie broken by scanner name", score(0.1, "2026-12-07"), score(0.2, "2026-12-07"), "AVAILABLE", "grype"},
		{"none", raw("CVE-2026-0001", requests), raw("CVE-2026-0001", requests), "NOT_AVAILABLE", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := vulnerable(tt.g)
			trivy(&in).Findings = []result.RawFinding{tt.t}
			e := findings(t, result.Merge(in), 1)[0].EPSS
			if e == nil || e.Status != tt.wantStatus || e.Scanner != tt.wantScanner {
				t.Errorf("epss = %s", dump(t, e))
			}
		})
	}
}

// @spec RESULT-FIND-012
func TestSBOMMembership(t *testing.T) {
	extra := lib("npm", "lodash", "4.17.0", "/a/package.json")
	t.Run("present and absent", func(t *testing.T) {
		in := vulnerable(raw("CVE-2026-0001", requests))
		trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0002", extra)}
		fs := findings(t, result.Merge(in), 2)
		if fs[0].Package.SBOM != "PRESENT" || fs[1].Package.SBOM != "ABSENT" {
			t.Errorf("sbom = %q, %q", fs[0].Package.SBOM, fs[1].Package.SBOM)
		}
	})
	t.Run("no SBOM", func(t *testing.T) {
		in := vulnerable()
		in.Cataloger = result.CatalogerReport{Status: result.StatusFailed}
		in.SBOM = result.SBOMInput{}
		fail(grype(&in), result.StatusNotRun)
		trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0002", extra)}
		f := findings(t, result.Merge(in), 1)[0]
		if f.Package.SBOM != "NO_SBOM" {
			t.Errorf("sbom = %q", f.Package.SBOM)
		}
	})
}

// @spec RESULT-FIND-014
func TestLayerStatus(t *testing.T) {
	unknownLayer := lib("npm", "lodash", "4.17.0", "/a/package.json")
	unknownLayer.Locations[0].LayerDigest = ""
	in := vulnerable(raw("CVE-2026-0001", requests), raw("CVE-2026-0002", unknownLayer))
	fs := findings(t, result.Merge(in), 2)
	if got := dump(t, (*fs[0].Locations)[0].Layer); got != `{"status":"KNOWN","digest":"sha256:layer"}` {
		t.Errorf("layer = %s", got)
	}
	if got := dump(t, (*fs[1].Locations)[0].Layer); got != `{"status":"UNKNOWN"}` {
		t.Errorf("layer = %s", got)
	}
}

// @spec RESULT-FIND-015, RESULT-FIND-016
func TestFindingIDs(t *testing.T) {
	id := func(t *testing.T, cve string, p result.Package) string {
		t.Helper()
		got := findings(t, result.Merge(vulnerable(raw(cve, p))), 1)[0].ID
		if !strings.HasPrefix(got, "f_") || len(got) == len("f_") {
			t.Fatalf("id = %q", got)
		}
		return got
	}
	base := id(t, "CVE-2026-0001", requests)
	if again := id(t, "CVE-2026-0001", requests); again != base {
		t.Errorf("same inputs gave %q and %q", base, again)
	}
	for name, other := range map[string]string{
		"vulnerability": id(t, "CVE-2026-0002", requests),
		"version":       id(t, "CVE-2026-0001", lib("pypi", "requests", "2.32.0", appPath)),
		"location":      id(t, "CVE-2026-0001", lib("pypi", "requests", "2.31.0", otherPath)),
		"type":          id(t, "CVE-2026-0001", lib("npm", "requests", "2.31.0", appPath)),
		"name":          id(t, "CVE-2026-0001", lib("pypi", "urllib3", "2.31.0", appPath)),
	} {
		if other == base {
			t.Errorf("changing %s did not change the id", name)
		}
	}
}

// @spec RESULT-FIND-017, RESULT-INPUT-001
func TestOrderingIsStableWhateverOrderReportsArrive(t *testing.T) {
	zlib := deb("zlib1g", "1.0-1")
	build := func() result.Input {
		in := clean()
		withPackages(&in, requests, zlib)
		grype(&in).OS = result.AdapterOS{Family: "debian", Release: "13", Support: result.SupportEndOfLife}
		grype(&in).Findings = []result.RawFinding{
			raw("CVE-2026-0002", requests), raw("CVE-2026-0001", zlib), raw("CVE-2026-0001", requests),
		}
		trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", requests)}
		return in
	}
	first := result.Merge(build())
	findings(t, first, 4)
	if first.Findings[0].Type != result.TypeOSEndOfLife {
		t.Errorf("first finding = %q", first.Findings[0].Type)
	}
	if got, want := vulnIDs(first), []string{"CVE-2026-0001", "CVE-2026-0001", "CVE-2026-0002"}; !slices.Equal(got, want) {
		t.Errorf("ids = %v", got)
	}
	if first.Findings[1].Package.Type != "deb" {
		t.Errorf("same CVE orders by package type, got %q first", first.Findings[1].Package.Type)
	}

	reordered := build()
	slices.Reverse(reordered.Adapters)
	slices.Reverse(reordered.Adapters[1].Findings)
	if a, b := dump(t, first), dump(t, result.Merge(reordered)); a != b {
		t.Errorf("results differ by arrival order:\n%s\n%s", a, b)
	}
}

// @spec RESULT-FIND-018
func TestMatchesForUnsupportedReleaseAreKept(t *testing.T) {
	in := clean()
	grype(&in).OS.Support = result.SupportUnsupported
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", deb("openssl", "3.5.0-1"))}
	r := result.Merge(in)
	findings(t, r, 1)
	wantGaps(t, r, result.GapOSUnsupported)
}

// A scan with overlapping aliases, advisories, locations, and gaps gives the same
// bytes however its inputs are ordered.
//
// @spec RESULT-INPUT-001
func TestShuffledInputsGiveIdenticalResults(t *testing.T) {
	ssl, arm := deb("openssl", "3.0-1"), deb("openssl", "3.0-1")
	arm.Arch = "arm64"
	other := lib("pypi", "requests", "2.31.0", otherPath)
	unversioned := lib("maven", "g:a", "", "/app/a.jar")

	link := func(id string, p result.Package, equivalent ...string) result.RawFinding {
		rf := raw(id, p)
		rf.EquivalentIDs = equivalent
		return rf
	}
	batch := raw("ALAS-1", ssl)
	batch.AdvisoryIDs, batch.CoveredCVEs = []string{"ALAS-1"}, []string{"CVE-2026-0001", "CVE-2026-0002"}

	build := func(r *rand.Rand) result.Input {
		in := clean()
		withPackages(&in, ssl, requests, other, unversioned)
		grype(&in).Findings = []result.RawFinding{
			batch, link("GHSA-a", requests, "CVE-2026-0003"), link("GHSA-b", requests, "CVE-2026-0004", "CVE-2026-0005"),
			link("OSV-1", other, "OSV-2"), link("OSV-2", other, "OSV-3"), raw("CVE-2026-0001", arm),
		}
		trivy(&in).Findings = []result.RawFinding{
			link("CVE-2026-0003", requests), link("GHSA-b", requests), link("OSV-3", other), raw("CVE-2026-0001", ssl),
		}
		trivy(&in).Databases[0].BuiltAt = start.Add(-72 * time.Hour)
		for _, a := range []*result.AdapterReport{grype(&in), trivy(&in)} {
			r.Shuffle(len(a.Findings), func(i, j int) { a.Findings[i], a.Findings[j] = a.Findings[j], a.Findings[i] })
		}
		r.Shuffle(len(in.Cataloger.Packages), func(i, j int) {
			p := in.Cataloger.Packages
			p[i], p[j] = p[j], p[i]
		})
		r.Shuffle(len(in.Adapters), func(i, j int) { in.Adapters[i], in.Adapters[j] = in.Adapters[j], in.Adapters[i] })
		return in
	}

	r := rand.New(rand.NewPCG(1, 2))
	want := dump(t, result.Merge(build(r)))
	for range 200 {
		if got := dump(t, result.Merge(build(r))); got != want {
			t.Fatalf("results differ:\n%s\n%s", want, got)
		}
	}
}
