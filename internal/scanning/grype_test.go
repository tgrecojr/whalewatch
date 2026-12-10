package scanning

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/result"
)

var log4j = result.Package{
	Type: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1",
	PURL:      "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	Locations: []result.Location{{Path: "/app/log4j-core.jar", LayerDigest: manifest1}},
}

var testCatalog = catalog{packages: []result.Package{log4j}, byID: map[string]result.Package{"a1": log4j}}

func grypeDocument(extra string, matches ...string) []byte {
	return fmt.Appendf(nil, `{"descriptor": {"name": "grype", "version": "0.122.1",
		"db": {"status": {"valid": true, "built": %q}}}, %s "matches": [%s]}`,
		grypeBuilt, extra, strings.Join(matches, ","))
}

// grypeBuilt is when the Grype database of the tests' snapshot was built.
const grypeBuilt = "2026-12-08T06:21:43Z"

// matchedAs is the distribution Grype states it matched against.
func matchedAs(name, version string) string {
	return fmt.Sprintf(`"distro": {"name": %q, "version": %q},`, name, version)
}

// match is a Grype match on the log4j artifact. Grype names it by artifact only.
func match(vulnerability string, related ...string) string {
	entries := make([]string, len(related))
	for i, id := range related {
		entries[i] = fmt.Sprintf(`{"id": %q}`, id)
	}
	return fmt.Sprintf(`{"vulnerability": %s, "relatedVulnerabilities": [%s],
		"artifact": {"id": "a1", "name": "log4j-core", "type": "java-archive", "version": "2.14.1"}}`,
		vulnerability, strings.Join(entries, ","))
}

func mustGrype(t *testing.T, data []byte) []result.RawFinding {
	t.Helper()
	got, err := readGrype(data, testCatalog)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

const fullVulnerability = `{
	"id": "GHSA-aaaa-bbbb-cccc", "namespace": "github:language:java", "severity": "Critical",
	"dataSource": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
	"cvss": [
		{"version": "3.1", "vector": "CVSS:3.1/AV:N", "metrics": {"baseScore": 10}},
		{"source": "nvd@nist.gov", "version": "2.0", "vector": "AV:N", "metrics": {"baseScore": 9.3}}
	],
	"fix": {"state": "fixed", "versions": ["2.15.0", "2.16.0"]},
	"epss": [{"cve": "CVE-2021-0001", "epss": 0.9, "percentile": 0.99, "date": "2026-12-07"}],
	"knownExploited": [{"cve": "CVE-2021-0001"}]
}`

// @spec SCAN-GRYPE-003, SCAN-FIELD-004
func TestGrypeFindingIsPassedThrough(t *testing.T) {
	got := mustGrype(t, grypeDocument("", match(fullVulnerability, "CVE-2021-0001")))
	want := []result.RawFinding{{
		ReportedID:    "GHSA-aaaa-bbbb-cccc",
		EquivalentIDs: []string{"CVE-2021-0001"},
		Package:       log4j,
		Severity:      "Critical",
		CVSS: []result.CVSS{
			{Version: "3.1", Score: 10, Vector: "CVSS:3.1/AV:N", Provider: "github"},
			{Version: "2.0", Score: 9.3, Vector: "AV:N", Provider: "nvd@nist.gov"},
		},
		FixState:    result.FixFixed,
		FixReported: "fixed",
		FixVersions: []string{"2.15.0", "2.16.0"},
		URL:         "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
		EPSS:        &result.EPSS{Score: 0.9, Percentile: 0.99, Date: "2026-12-07"},
		KEV:         result.KEVListed,
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// @spec SCAN-FIELD-004
func TestGrypeFindingWithoutExploitData(t *testing.T) {
	got := mustGrype(t, grypeDocument("", match(`{"id": "CVE-2021-0002", "severity": "Low"}`, "CVE-2021-0002")))
	if len(got) != 1 || got[0].EPSS != nil || got[0].KEV != result.KEVNotListed {
		t.Errorf("got %+v", got)
	}
}

// @spec SCAN-GRYPE-002
// @spec RESULT-ADAPT-006
func TestGrypeIdentifiers(t *testing.T) {
	cve := mustGrype(t, grypeDocument("", match(`{"id": "CVE-2021-0002"}`, "CVE-2021-0002", "CVE-2021-0003")))
	if len(cve) != 1 || cve[0].ReportedID != "CVE-2021-0002" ||
		len(cve[0].EquivalentIDs)+len(cve[0].AdvisoryIDs)+len(cve[0].CoveredCVEs) != 0 {
		t.Errorf("a CVE match carries only its ID: %+v", cve)
	}

	ghsa := mustGrype(t, grypeDocument("", match(`{"id": "GHSA-x"}`, "CVE-2021-0004", "GHSA-y")))
	if len(ghsa) != 1 || !slices.Equal(ghsa[0].EquivalentIDs, []string{"CVE-2021-0004"}) ||
		len(ghsa[0].AdvisoryIDs)+len(ghsa[0].CoveredCVEs) != 0 {
		t.Errorf("a GHSA match: %+v", ghsa)
	}

	bare := mustGrype(t, grypeDocument("", match(`{"id": "ALAS-2026-1"}`)))
	if len(bare) != 1 || bare[0].ReportedID != "ALAS-2026-1" || len(bare[0].CoveredCVEs) != 0 {
		t.Errorf("an advisory naming no CVE: %+v", bare)
	}
}

// An advisory covering several CVEs gives one raw finding for each, so that each
// keeps its own exploit data.
//
// @spec SCAN-GRYPE-002, SCAN-GRYPE-003, SCAN-FIELD-004
// @spec RESULT-ADAPT-007
func TestGrypeBatchAdvisory(t *testing.T) {
	vulnerability := `{"id": "AVG-2898", "severity": "High",
		"epss": [{"cve": "CVE-2025-0001", "epss": 0.1, "percentile": 0.2, "date": "2026-12-07"},
		         {"cve": "CVE-2025-0002", "epss": 0.3, "percentile": 0.4, "date": "2026-12-07"}],
		"knownExploited": [{"cve": "CVE-2025-0002"}]}`
	got := mustGrype(t, grypeDocument("", match(vulnerability, "CVE-2025-0001", "CVE-2025-0002")))
	if len(got) != 2 {
		t.Fatalf("want one finding per CVE, got %+v", got)
	}
	slices.SortFunc(got, func(a, b result.RawFinding) int {
		return strings.Compare(strings.Join(a.CoveredCVEs, ""), strings.Join(b.CoveredCVEs, ""))
	})
	for i, want := range []struct {
		cve   string
		score float64
		kev   result.KEV
	}{{"CVE-2025-0001", 0.1, result.KEVNotListed}, {"CVE-2025-0002", 0.3, result.KEVListed}} {
		f := got[i]
		if f.ReportedID != "AVG-2898" || !slices.Equal(f.AdvisoryIDs, []string{"AVG-2898"}) ||
			!slices.Equal(f.CoveredCVEs, []string{want.cve}) || len(f.EquivalentIDs) != 0 {
			t.Errorf("identifiers: %+v", f)
		}
		if f.EPSS == nil || f.EPSS.Score != want.score || f.KEV != want.kev || f.Severity != "High" {
			t.Errorf("%s: %+v", want.cve, f)
		}
	}
}

// @spec SCAN-GRYPE-001
// @spec RESULT-ADAPT-003
func TestGrypeIgnoredMatchesAndAlertsAreNotFindings(t *testing.T) {
	extra := `"ignoredMatches": [` + match(`{"id": "CVE-2021-0009"}`) + `],
		"alertsByPackage": [{"alerts": [{"type": "distro-eol"}]}],`
	if got := mustGrype(t, grypeDocument(extra)); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}

// A finding is never dropped: one that cannot be placed fails the document.
func TestGrypeMatchOnAnUnknownPackage(t *testing.T) {
	stray := `{"vulnerability": {"id": "CVE-2021-0002"}, "artifact": {"id": "nobody", "name": "x"}}`
	if _, err := readGrype(grypeDocument("", stray), testCatalog); err == nil {
		t.Errorf("accepted: %v", err)
	}
}
