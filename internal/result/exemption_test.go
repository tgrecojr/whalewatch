package result_test

import (
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

func windowsBinary(version string) result.Package {
	p := lib("generic", "launcher", version, "/app/launcher.exe")
	p.Mark = result.ExemptionWindowsBinary
	return p
}

func javaFile(mark result.ExemptionReason, version string, owner *result.Package) result.Package {
	p := lib("maven", "jrt-fs:jrt-fs", version, "/opt/jdk/lib/jrt-fs.jar")
	p.Mark, p.AccountedBy = mark, owner
	return p
}

// scanOf is a scan of these packages in which the named ones are not covered.
func scanOf(uncovered []string, pkgs ...result.Package) result.Input {
	in := clean()
	withPackages(&in, pkgs...)
	for i := range grype(&in).Packages {
		p := &grype(&in).Packages[i]
		for _, name := range uncovered {
			if p.Package.Name == name {
				p.Covered = false
			}
		}
	}
	return in
}

// @spec RESULT-COMP-014
func TestWindowsBinaryExemption(t *testing.T) {
	for _, version := range []string{"1.1.0", ""} {
		r := result.Merge(scanOf([]string{"launcher"}, windowsBinary(version), deb("openssl", "3.0")))
		wantGaps(t, r)
		shown := version
		if shown == "" {
			shown = "UNKNOWN"
		}
		want := `[{"reason":"WINDOWS_BINARY","type":"generic","name":"launcher","version":"` + shown +
			`","location":"/app/launcher.exe","purl_status":"NOT_REPORTED"}]`
		if got := dump(t, r.Completeness.Exemptions); got != want {
			t.Errorf("exemptions = %s, want %s", got, want)
		}
		if r.Completeness.Status != result.Complete {
			t.Errorf("status = %s", r.Completeness.Status)
		}
	}
}

// @spec RESULT-COMP-011
func TestJavaFileExemptions(t *testing.T) {
	owner := lib("generic", "openjdk", "21", "/opt/jdk/release")
	for _, mark := range []result.ExemptionReason{result.ExemptionOSPackageFile, result.ExemptionJavaRuntimeFile} {
		for _, version := range []string{"21.0.1", ""} {
			shown := version
			if shown == "" {
				shown = "UNKNOWN"
			}
			file := javaFile(mark, version, &owner)
			r := result.Merge(scanOf([]string{"jrt-fs:jrt-fs"}, file, owner))
			wantGaps(t, r)
			want := `[{"reason":"` + string(mark) + `","type":"maven","name":"jrt-fs:jrt-fs","version":"` + shown +
				`","location":"/opt/jdk/lib/jrt-fs.jar","purl_status":"NOT_REPORTED"}]`
			if got := dump(t, r.Completeness.Exemptions); got != want {
				t.Errorf("exemptions = %s, want %s", got, want)
			}
		}
	}
}

// Nothing accounts for a file whose owner is not covered, not cataloged, or not
// named.
//
// @spec RESULT-COMP-011
func TestJavaFileWithoutACoveredOwner(t *testing.T) {
	owner := lib("generic", "openjdk", "21", "/opt/jdk/release")
	absent := lib("generic", "openjdk", "8", "/elsewhere/release")
	for name, c := range map[string]struct {
		uncovered []string
		file      result.Package
		gaps      []result.GapCode
	}{
		"owner uncovered": {
			[]string{"jrt-fs:jrt-fs", "openjdk"},
			javaFile(result.ExemptionJavaRuntimeFile, "21", &owner),
			[]result.GapCode{result.GapPackagesUnmatched, result.GapPackagesUnmatched},
		},
		"owner not cataloged": {
			[]string{"jrt-fs:jrt-fs"},
			javaFile(result.ExemptionJavaRuntimeFile, "21", &absent),
			[]result.GapCode{result.GapPackagesUnmatched},
		},
		"owner not named": {
			[]string{"jrt-fs:jrt-fs"},
			javaFile(result.ExemptionOSPackageFile, "21", nil),
			[]result.GapCode{result.GapPackagesUnmatched},
		},
		"unversioned, owner uncovered": {
			[]string{"jrt-fs:jrt-fs", "openjdk"},
			javaFile(result.ExemptionJavaRuntimeFile, "", &owner),
			[]result.GapCode{result.GapPackageVersionUnknown, result.GapPackagesUnmatched},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := result.Merge(scanOf(c.uncovered, c.file, owner))
			wantGaps(t, r, c.gaps...)
			if len(r.Completeness.Exemptions) != 0 {
				t.Errorf("exemptions = %s", dump(t, r.Completeness.Exemptions))
			}
		})
	}
}

// @spec RESULT-COMP-012
func TestCoveredMarkedPackagesAreNotListed(t *testing.T) {
	owner := lib("generic", "openjdk", "21", "/opt/jdk/release")
	r := result.Merge(scanOf(nil, windowsBinary("1"), javaFile(result.ExemptionJavaRuntimeFile, "21", &owner), owner))
	wantGaps(t, r)
	if len(r.Completeness.Exemptions) != 0 {
		t.Errorf("exemptions = %s", dump(t, r.Completeness.Exemptions))
	}
}

// An exemption covers the marked package only.
//
// @spec RESULT-COMP-014
func TestUnmarkedPackagesStayGaps(t *testing.T) {
	other := lib("generic", "launcher", "1", "/app/other.exe")
	r := result.Merge(scanOf([]string{"launcher"}, windowsBinary("1"), other))
	wantGaps(t, r, result.GapPackagesUnmatched)
	if len(r.Completeness.Exemptions) != 1 {
		t.Errorf("exemptions = %s", dump(t, r.Completeness.Exemptions))
	}
}

// @spec RESULT-COMP-013
func TestFindingsOnExemptPackagesAreKept(t *testing.T) {
	p := windowsBinary("1")
	in := scanOf([]string{"launcher"}, p)
	grype(&in).Findings = []result.RawFinding{raw("CVE-2026-0001", p)}
	r := result.Merge(in)
	findings(t, r, 1)
	if len(r.Completeness.Exemptions) != 1 || r.Outcome != result.OutcomeVulnerable {
		t.Errorf("outcome = %s, exemptions = %s", r.Outcome, dump(t, r.Completeness.Exemptions))
	}
}
