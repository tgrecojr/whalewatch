package result_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// notScanned is a job that ended before anything could run.
func notScanned(code result.GapCode) result.Input {
	in := clean()
	in.Failures = []result.Failure{{Code: code, Component: "registry", Detail: "boom"}}
	in.Cataloger = result.CatalogerReport{Status: result.StatusNotRun, Version: "1.57.2"}
	fail(grype(&in), result.StatusNotRun)
	fail(trivy(&in), result.StatusNotRun)
	in.SBOM = result.SBOMInput{}
	return in
}

// @spec RESULT-COMP-001, RESULT-OUT-002
func TestCleanScanIsCompleteWithNoKnownVulnerabilities(t *testing.T) {
	r := result.Merge(clean())
	wantGaps(t, r)
	if r.Outcome != result.OutcomeNoKnownVulnerabilities {
		t.Errorf("outcome = %q", r.Outcome)
	}
}

// Each case breaks one thing in a clean scan and states the exact gaps expected.
//
// @spec RESULT-COMP-001, RESULT-COMP-004, RESULT-COMP-009, RESULT-COMP-010
// @spec RESULT-GAP-001, RESULT-GAP-002, RESULT-GAP-003, RESULT-GAP-004, RESULT-GAP-005, RESULT-GAP-006
// @spec RESULT-GAP-007, RESULT-GAP-008, RESULT-GAP-009, RESULT-GAP-011, RESULT-GAP-012, RESULT-GAP-015
// @spec RESULT-GAP-016, RESULT-GAP-017, RESULT-GAP-018, RESULT-GAP-019, RESULT-INPUT-008, RESULT-OUT-003
func TestGaps(t *testing.T) {
	retry := map[result.GapCode]result.Retry{
		result.GapImagePullFailed:        result.RetryMaySucceed,
		result.GapImageLimitExceeded:     result.RetryWillNotHelp,
		result.GapImageFormatUnsupported: result.RetryWillNotHelp,
		result.GapCatalogFailed:          result.RetryMaySucceed,
		result.GapCatalogIncomplete:      result.RetryWillNotHelp,
		result.GapNoPackagesCataloged:    result.RetryWillNotHelp,
		result.GapNoPackagesChecked:      result.RetryWillNotHelp,
		result.GapDatabaseUnverified:     result.RetryAfterPlatformUpdate,
		result.GapOSUnidentified:         result.RetryWillNotHelp,
		result.GapOSPackagesUnreadable:   result.RetryWillNotHelp,
		result.GapOSMismatch:             result.RetryWillNotHelp,
		result.GapOSEndOfLife:            result.RetryWillNotHelp,
		result.GapOSUnsupported:          result.RetryAfterPlatformUpdate,
		result.GapOSSupportUnconfirmed:   result.RetryAfterPlatformUpdate,
		result.GapPackageVersionUnknown:  result.RetryWillNotHelp,
		result.GapPackagesUnmatched:      result.RetryAfterPlatformUpdate,
		result.GapScannerFailed:          result.RetryMaySucceed,
		result.GapScannerTimeout:         result.RetryMaySucceed,
		result.GapDatabaseStale:          result.RetryAfterPlatformUpdate,
		result.GapScanTimeout:            result.RetryMaySucceed,
		result.GapInternalError:          result.RetryMaySucceed,
		result.GapResultTooLarge:         result.RetryWillNotHelp,
	}
	type gaps = []result.GapCode
	tests := []struct {
		name  string
		input func() result.Input
		want  gaps
	}{
		{"image pull failed", func() result.Input { return notScanned(result.GapImagePullFailed) }, gaps{result.GapImagePullFailed}},
		{"image limit", func() result.Input { return notScanned(result.GapImageLimitExceeded) }, gaps{result.GapImageLimitExceeded}},
		{"image format", func() result.Input { return notScanned(result.GapImageFormatUnsupported) }, gaps{result.GapImageFormatUnsupported}},
		{"not run and unexplained", func() result.Input {
			in := clean()
			fail(trivy(&in), result.StatusNotRun)
			return in
		}, gaps{result.GapInternalError}},
		{"cataloger failed", func() result.Input {
			in := clean()
			in.Cataloger = result.CatalogerReport{Status: result.StatusFailed}
			fail(grype(&in), result.StatusNotRun)
			return in
		}, gaps{result.GapCatalogFailed}},
		{"unread item", func() result.Input {
			in := clean()
			in.Cataloger.Unread = []result.UnreadItem{{Path: "/app/a.jar", Reason: "not a zip"}}
			return in
		}, gaps{result.GapCatalogIncomplete}},
		{"no packages", func() result.Input {
			in := clean()
			withPackages(&in)
			in.Cataloger.OS = result.CatalogerOS{}
			grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			return in
		}, gaps{result.GapNoPackagesCataloged}},
		{"no operating system raises no OS gap", func() result.Input {
			in := clean()
			withPackages(&in, lib("golang", "golang.org/x/net", "0.17.0", "/app"))
			in.Cataloger.OS = result.CatalogerOS{}
			grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			return in
		}, nil},
		{"unidentified OS", func() result.Input {
			in := clean()
			in.Cataloger.OS = result.CatalogerOS{HasPackageDB: true, PackageDBReadable: true}
			grype(&in).OS = result.AdapterOS{Support: result.SupportUnknown}
			trivy(&in).OS = result.AdapterOS{Support: result.SupportUnknown}
			return in
		}, gaps{result.GapOSUnidentified, result.GapOSSupportUnconfirmed}},
		{"package database missing", func() result.Input {
			in := clean()
			withPackages(&in, lib("golang", "golang.org/x/net", "0.17.0", "/app"))
			in.Cataloger.OS.HasPackageDB = false
			return in
		}, gaps{result.GapOSPackagesUnreadable}},
		{"package database unreadable", func() result.Input {
			in := clean()
			in.Cataloger.OS.PackageDBReadable = false
			return in
		}, gaps{result.GapOSPackagesUnreadable}},
		{"family mismatch", func() result.Input {
			in := clean()
			trivy(&in).OS.Family = "ubuntu"
			return in
		}, gaps{result.GapOSMismatch}},
		{"release mismatch", func() result.Input {
			in := clean()
			trivy(&in).OS.Release = "12"
			return in
		}, gaps{result.GapOSMismatch}},
		{"more precise release is not a mismatch", func() result.Input {
			in := clean()
			trivy(&in).OS.Release = "13.8.1"
			return in
		}, nil},
		{"adapter that names no OS where the cataloger does", func() result.Input {
			in := clean()
			trivy(&in).OS = result.AdapterOS{Support: result.SupportUnknown}
			return in
		}, gaps{result.GapOSMismatch}},
		{"unsupported", func() result.Input {
			in := clean()
			grype(&in).OS.Support = result.SupportUnsupported
			return in
		}, gaps{result.GapOSUnsupported}},
		{"support unconfirmed", func() result.Input {
			in := clean()
			grype(&in).OS.Support = result.SupportUnknown
			return in
		}, gaps{result.GapOSSupportUnconfirmed}},
		{"coverage adapter failed raises only the root cause", func() result.Input {
			in := clean()
			fail(grype(&in), result.StatusFailed)
			return in
		}, gaps{result.GapScannerFailed}},
		{"other adapter failed", func() result.Input {
			in := clean()
			fail(trivy(&in), result.StatusFailed)
			return in
		}, gaps{result.GapScannerFailed}},
		{"adapter's own time limit", func() result.Input {
			in := clean()
			fail(trivy(&in), result.StatusTimedOut)
			trivy(&in).Timeout = result.TimeoutAdapter
			return in
		}, gaps{result.GapScannerTimeout}},
		{"scan time limit", func() result.Input {
			in := clean()
			fail(trivy(&in), result.StatusTimedOut)
			trivy(&in).Timeout = result.TimeoutScan
			in.Failures = []result.Failure{{Code: result.GapScanTimeout, Component: "scan", Detail: "boom"}}
			return in
		}, gaps{result.GapScanTimeout}},
		{"stale database", func() result.Input {
			in := clean()
			trivy(&in).Databases[0].BuiltAt = start.Add(-49 * time.Hour)
			return in
		}, gaps{result.GapDatabaseStale}},
		{"database exactly at the maximum age", func() result.Input {
			in := clean()
			trivy(&in).Databases[0].BuiltAt = start.Add(-48 * time.Hour)
			return in
		}, nil},
		{"database with no build time", func() result.Input {
			in := clean()
			grype(&in).Databases[0].BuiltAt = time.Time{}
			return in
		}, gaps{result.GapDatabaseUnverified}},
		{"adapter declaring no database", func() result.Input {
			in := clean()
			trivy(&in).Databases = nil
			return in
		}, gaps{result.GapDatabaseUnverified}},
		{"database built after the scan started", func() result.Input {
			in := clean()
			trivy(&in).Databases[1].BuiltAt = start.Add(time.Second)
			return in
		}, gaps{result.GapDatabaseUnverified}},
		{"database built as the scan started", func() result.Input {
			in := clean()
			trivy(&in).Databases[1].BuiltAt = start
			return in
		}, nil},
		{"no adapters configured", func() result.Input {
			in := clean()
			in.Configured, in.Adapters = nil, nil
			return in
		}, gaps{result.GapInternalError, result.GapOSSupportUnconfirmed, result.GapPackagesUnmatched}},
		{"every package exempt", func() result.Input {
			in := clean()
			main := lib("golang", "example.com/service", "(devel)", "/usr/bin/service")
			main.GoMainModule = true
			withPackages(&in, main)
			grype(&in).Packages[0].Covered = false
			in.Cataloger.OS = result.CatalogerOS{}
			grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			return in
		}, gaps{result.GapNoPackagesChecked}},
		{"adapter saw no operating system", func() result.Input {
			in := clean()
			trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			return in
		}, gaps{result.GapOSMismatch}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := result.Merge(tt.input())
			wantGaps(t, r, tt.want...)
			for _, g := range r.Completeness.Gaps {
				if g.Retry != retry[g.Code] {
					t.Errorf("%s retry = %q, want %q", g.Code, g.Retry, retry[g.Code])
				}
				if g.Component == "" || g.Detail == "" || g.Suggestion == "" {
					t.Errorf("%s is missing component, detail, or suggestion: %s", g.Code, dump(t, g))
				}
			}
			want := result.OutcomeNoKnownVulnerabilities
			if len(tt.want) > 0 {
				want = result.OutcomeIndeterminate
			}
			if r.Outcome != want {
				t.Errorf("outcome = %q, want %q", r.Outcome, want)
			}
		})
	}
}

// @spec RESULT-COMP-003
func TestSuggestionsComeFromTheDesignTable(t *testing.T) {
	got := gap(t, result.Merge(notScanned(result.GapImagePullFailed)), result.GapImagePullFailed).Suggestion
	if want := "Retry; if it persists, check the reference and registry access."; got != want {
		t.Errorf("suggestion = %q", got)
	}
	got = gap(t, result.Merge(endOfLife()), result.GapOSEndOfLife).Suggestion
	if want := "Rebuild on a supported release."; got != want {
		t.Errorf("suggestion = %q", got)
	}
}

// @spec RESULT-COMP-002, RESULT-COMP-005
func TestEveryGapIsListedAndRetryDoesNotChangeTheAnswer(t *testing.T) {
	in := clean()
	in.Cataloger.Unread = []result.UnreadItem{{Path: "/a.jar", Reason: "bad"}}
	trivy(&in).Databases[0].BuiltAt = start.Add(-72 * time.Hour)
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", deb("openssl", "3.5.0-1"))}
	r := result.Merge(in)
	wantGaps(t, r, result.GapCatalogIncomplete, result.GapDatabaseStale)
	if r.Outcome != result.OutcomeVulnerable {
		t.Errorf("outcome = %q", r.Outcome)
	}
}

// @spec RESULT-COMP-006, RESULT-GAP-013, RESULT-GAP-020
func TestUnknownVersions(t *testing.T) {
	for _, version := range []string{"", "UNKNOWN", "(devel)"} {
		t.Run("version "+version, func(t *testing.T) {
			in := clean()
			withPackages(&in,
				lib("maven", "g:one", version, "/app/one.jar"),
				lib("maven", "g:two", version, "/app/two.jar"),
				lib("npm", "three", version, "/app/package.json"))
			in.Cataloger.OS = result.CatalogerOS{}
			grype(&in).Packages = nil
			grype(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			trivy(&in).OS = result.AdapterOS{Support: result.SupportNotApplicable}
			r := result.Merge(in)
			wantGaps(t, r, result.GapPackageVersionUnknown, result.GapPackageVersionUnknown)
			byType := map[string]result.Gap{}
			for _, g := range r.Completeness.Gaps {
				byType[g.PackageType] = g
			}
			maven := byType["maven"]
			if maven.PackageCount != 2 || len(maven.Packages) != 2 || byType["npm"].PackageCount != 1 {
				t.Fatalf("gaps = %s", dump(t, r.Completeness.Gaps))
			}
			wantVersion := version
			if wantVersion == "" {
				wantVersion = "UNKNOWN"
			}
			want := result.PackageRef{Type: "maven", Name: "g:one", Version: wantVersion, Location: "/app/one.jar", PURLStatus: "NOT_REPORTED"}
			if maven.Packages[0] != want {
				t.Errorf("package = %+v, want %+v", maven.Packages[0], want)
			}
		})
	}
}

// @spec RESULT-GAP-014, RESULT-GAP-020, RESULT-COMP-001
func TestUnmatchedPackages(t *testing.T) {
	in := clean()
	extra := result.Package{Type: "generic", Name: "mystery", Version: "1.0"}
	in.Cataloger.Packages = append(in.Cataloger.Packages, extra)
	grype(&in).Packages = append(grype(&in).Packages, result.ExaminedPackage{Package: extra})
	r := result.Merge(in)
	wantGaps(t, r, result.GapPackagesUnmatched)
	g := gap(t, r, result.GapPackagesUnmatched)
	want := result.PackageRef{Type: "generic", Name: "mystery", Version: "1.0", Location: "UNKNOWN", PURLStatus: "NOT_REPORTED"}
	if g.PackageType != "generic" || g.PackageCount != 1 || len(g.Packages) != 1 || g.Packages[0] != want {
		t.Errorf("gap = %s", dump(t, g))
	}
}

// @spec RESULT-COMP-007, RESULT-COMP-008
func TestGoMainModuleExemption(t *testing.T) {
	main := lib("golang", "example.com/service", "(devel)", "/usr/bin/service")
	main.GoMainModule = true
	dep := lib("golang", "golang.org/x/net", "0.17.0", "/usr/bin/service")

	build := func(pkgs ...result.Package) result.Input {
		in := clean()
		withPackages(&in, pkgs...)
		for i := range grype(&in).Packages {
			p := &grype(&in).Packages[i]
			p.Covered = p.Package.Version != "(devel)"
		}
		return in
	}
	t.Run("exempt and listed", func(t *testing.T) {
		r := result.Merge(build(main, dep))
		wantGaps(t, r)
		want := `[{"reason":"GO_MAIN_MODULE","type":"golang","name":"example.com/service","version":"(devel)",` +
			`"location":"/usr/bin/service","purl_status":"NOT_REPORTED"}]`
		if got := dump(t, r.Completeness.Exemptions); got != want {
			t.Errorf("exemptions = %s", got)
		}
	})
	t.Run("dependencies are not exempt", func(t *testing.T) {
		bad := lib("golang", "golang.org/x/text", "(devel)", "/usr/bin/service")
		wantGaps(t, result.Merge(build(main, dep, bad)), result.GapPackageVersionUnknown)
	})
	t.Run("findings against it are kept", func(t *testing.T) {
		in := build(main, dep)
		grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", main)}
		findings(t, result.Merge(in), 1)
	})
}

// @spec RESULT-OUT-004, RESULT-INPUT-008
func TestFindingsFromSuccessfulAdaptersSurviveFailures(t *testing.T) {
	p := deb("openssl", "3.5.0-1")
	in := clean()
	fail(trivy(&in), result.StatusTimedOut)
	trivy(&in).Timeout = result.TimeoutScan
	trivy(&in).Findings = []result.RawFinding{raw("CVE-2026-9999", p)}
	in.Failures = []result.Failure{{Code: result.GapScanTimeout, Component: "scan", Detail: "boom"}}
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", p)}
	r := result.Merge(in)
	findings(t, r, 1)
	if got := vulnIDs(r); len(got) != 1 || got[0] != "CVE-2026-0001" {
		t.Errorf("ids = %v", got)
	}
	if r.Outcome != result.OutcomeVulnerable {
		t.Errorf("outcome = %q", r.Outcome)
	}
}

// @spec RESULT-OUT-005
func TestJobThatCouldNotScanStillHasAResult(t *testing.T) {
	r := result.Merge(notScanned(result.GapImagePullFailed))
	if r.ScanID != "scan-1" || r.Outcome != result.OutcomeIndeterminate || r.Findings == nil || len(r.Findings) != 0 {
		t.Errorf("result = %s", dump(t, r))
	}
}

// The gap of a result stored without its findings is the design's, and says how
// many were left out.
//
// @spec RESULT-GAP-027
func TestTheGapOfAResultTooLargeToStore(t *testing.T) {
	g := result.TooLarge(123456)
	if g.Code != "RESULT_TOO_LARGE" || g.Component != "result_store" || g.Retry != result.RetryWillNotHelp {
		t.Errorf("the gap is %+v", g)
	}
	if !strings.Contains(g.Detail, "123456 findings") || g.Suggestion == "" || len([]rune(g.Detail)) > 1000 {
		t.Errorf("the gap's detail %q or suggestion %q", g.Detail, g.Suggestion)
	}
	if len(g.Packages) != 0 || len(g.Items) != 0 {
		t.Errorf("the gap lists something: %+v", g)
	}
}
