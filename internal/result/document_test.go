package result_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// @spec RESULT-DOC-001, RESULT-DOC-002, RESULT-DOC-014, RESULT-DOC-015
func TestDocumentSections(t *testing.T) {
	want := []string{"cataloger", "completed_at", "completeness", "finding_count", "finding_counts", "findings",
		"image", "operating_system", "outcome", "sbom", "scan_id", "scanners", "schema_version", "snapshot", "started_at"}
	for name, in := range map[string]result.Input{"clean": clean(), "not scanned": notScanned(result.GapImagePullFailed)} {
		t.Run(name, func(t *testing.T) {
			m := object(t, result.Merge(in))
			if got := keys(m); !slices.Equal(got, want) {
				t.Errorf("fields = %v", got)
			}
			if m["schema_version"] != "2.0" || m["scan_id"] != "scan-1" {
				t.Errorf("schema_version=%v scan_id=%v", m["schema_version"], m["scan_id"])
			}
			image, _ := m["image"].(map[string]any)
			if got := keys(image); !slices.Equal(got, []string{"digest", "platform", "registry", "repository", "requested_reference"}) {
				t.Errorf("image fields = %v", got)
			}
			completeness, _ := m["completeness"].(map[string]any)
			if got := keys(completeness); !slices.Equal(got, []string{"exemption_count", "exemptions", "gaps", "status"}) {
				t.Errorf("completeness fields = %v", got)
			}
		})
	}
}

// @spec RESULT-DOC-005
func TestSnapshotSection(t *testing.T) {
	r := result.Merge(clean())
	s := r.Snapshot
	if s.Status != "PINNED" || s.ID != "snap-1" || s.Databases == nil || len(*s.Databases) != 3 {
		t.Fatalf("snapshot = %s", dump(t, s))
	}
	if got, want := dump(t, (*s.Databases)[0]), `{"name":"grype","built_at_status":"KNOWN","built_at":"2026-12-08T06:00:00Z","stale":false}`; got != want {
		t.Errorf("database = %s", got)
	}
	in := notScanned(result.GapImagePullFailed)
	in.SnapshotID = ""
	if got := dump(t, result.Merge(in).Snapshot); got != `{"status":"NOT_PINNED"}` {
		t.Errorf("snapshot = %s", got)
	}
}

// @spec RESULT-DOC-006, RESULT-DOC-007
func TestStepSummaries(t *testing.T) {
	t.Run("successful steps report counts", func(t *testing.T) {
		r := result.Merge(clean())
		if got := dump(t, r.Cataloger); got != `{"name":"syft","version":"1.57.2","status":"SUCCEEDED","package_count":1}` {
			t.Errorf("cataloger = %s", got)
		}
		want := `[{"name":"grype","version":"0.122.1","status":"SUCCEEDED",` +
			`"coverage":[{"package_type":"deb","package_count":1,"covered_count":1}],` +
			`"packages_not_in_sbom":{"package_count":0,"packages":[]}},` +
			`{"name":"trivy","version":"0.77.0","status":"SUCCEEDED",` +
			`"coverage":[{"package_type":"deb","package_count":1,"covered_count":0}],` +
			`"packages_not_in_sbom":{"package_count":0,"packages":[]}}]`
		if got := dump(t, r.Scanners); got != want {
			t.Errorf("scanners = %s", got)
		}
	})
	t.Run("steps that did not run are listed without counts", func(t *testing.T) {
		r := result.Merge(notScanned(result.GapImagePullFailed))
		if got := dump(t, r.Cataloger); got != `{"name":"syft","version":"1.57.2","status":"NOT_RUN"}` {
			t.Errorf("cataloger = %s", got)
		}
		want := `[{"name":"grype","version":"0.122.1","status":"NOT_RUN"},{"name":"trivy","version":"0.77.0","status":"NOT_RUN"}]`
		if got := dump(t, r.Scanners); got != want {
			t.Errorf("scanners = %s", got)
		}
	})
}

// @spec RESULT-DOC-008, RESULT-DOC-009, RESULT-OUT-007
func TestSBOMSection(t *testing.T) {
	t.Run("available", func(t *testing.T) {
		want := `{"status":"AVAILABLE","format":"CycloneDX","spec_version":"1.6","sha256":"abc123",` +
			`"url":"https://sbom.example.com/scan-1","url_expires_at":"2026-12-08T13:00:00Z"}`
		if got := dump(t, result.Merge(clean()).SBOM); got != want {
			t.Errorf("sbom = %s", got)
		}
	})
	t.Run("not stored does not change the answer", func(t *testing.T) {
		in := clean()
		in.SBOM.Stored = false
		r := result.Merge(in)
		if got := dump(t, r.SBOM); got != `{"status":"UNAVAILABLE","reason":"NOT_STORED"}` {
			t.Errorf("sbom = %s", got)
		}
		wantGaps(t, r)
		if r.Outcome != result.OutcomeNoKnownVulnerabilities {
			t.Errorf("outcome = %q", r.Outcome)
		}
	})
	t.Run("not produced", func(t *testing.T) {
		got := dump(t, result.Merge(notScanned(result.GapImagePullFailed)).SBOM)
		if got != `{"status":"UNAVAILABLE","reason":"NOT_PRODUCED"}` {
			t.Errorf("sbom = %s", got)
		}
	})
}

// The worker gives no URL for a result it stores; one is added on each read.
//
// @spec RESULT-DOC-016
func TestStoredResultHasNoSBOMLink(t *testing.T) {
	in := clean()
	in.SBOM.URL, in.SBOM.URLExpiresAt = "", time.Time{}
	want := `{"status":"AVAILABLE","format":"CycloneDX","spec_version":"1.6","sha256":"abc123"}`
	if got := dump(t, result.Merge(in).SBOM); got != want {
		t.Errorf("sbom = %s", got)
	}
}

// @spec RESULT-DOC-011, RESULT-DOC-012
func TestCountsAndNoTruncation(t *testing.T) {
	in := endOfLife()
	p := deb("openssl", "3.5.0-1")
	for i := range 5000 {
		grype(&in).Findings = append(grype(&in).Findings, raw(fmt.Sprintf("CVE-2026-%05d", i), p))
	}
	r := result.Merge(in)
	if r.FindingCount != 5001 || len(r.Findings) != 5001 {
		t.Fatalf("finding_count=%d findings=%d", r.FindingCount, len(r.Findings))
	}
	if r.FindingCounts[result.TypeVulnerability] != 5000 || r.FindingCounts[result.TypeOSEndOfLife] != 1 {
		t.Errorf("finding_counts = %v", r.FindingCounts)
	}
	if got := dump(t, result.Merge(clean()).FindingCounts); got != `{"OS_END_OF_LIFE":0,"VULNERABILITY":0}` {
		t.Errorf("finding_counts = %s", got)
	}
}

// Lists and fields are present even when empty, so nothing is expressed by omission.
//
// @spec RESULT-DOC-013
func TestNothingIsExpressedByOmission(t *testing.T) {
	m := object(t, result.Merge(clean()))
	completeness, _ := m["completeness"].(map[string]any)
	for name, v := range map[string]any{"findings": m["findings"], "gaps": completeness["gaps"], "exemptions": completeness["exemptions"]} {
		if list, ok := v.([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %v, want an empty list", name, v)
		}
	}

	in := clean()
	rf := raw("CVE-2026-0001", deb("openssl", "3.5.0-1"))
	rf.Title, rf.URL, rf.Severity, rf.CVSS = "", "", "", nil
	grype(&in).Findings = []result.RawFinding{rf}
	f := findings(t, result.Merge(in), 1)[0]
	fm := object(t, f)
	want := []string{"epss", "id", "known_exploited", "location_status", "locations", "package", "sources", "type", "vulnerability"}
	if got := keys(fm); !slices.Equal(got, want) {
		t.Errorf("finding fields = %v", got)
	}
	src := fm["sources"].([]any)[0].(map[string]any)
	wantSrc := []string{"cvss", "fix", "reported_id", "scanner", "severity", "severity_as_reported", "title", "url"}
	if got := keys(src); !slices.Equal(got, wantSrc) {
		t.Errorf("source fields = %v", got)
	}
	if f.LocationStatus != "NOT_REPORTED" || f.Vulnerability.Aliases == nil {
		t.Errorf("location_status=%q aliases=%v", f.LocationStatus, f.Vulnerability.Aliases)
	}
}
