package logging_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

func vulnerability(severities ...string) result.Finding {
	f := result.Finding{Type: result.TypeVulnerability}
	for _, s := range severities {
		f.Sources = append(f.Sources, result.Source{Scanner: "grype", Severity: s})
	}
	return f
}

func completedLines(t *testing.T, e logging.ScanCompletedEvent) []map[string]any {
	t.Helper()
	e.ScanID, e.Image, e.Started = scanID, image, starter
	log, out := newLogger()
	log.ScanCompleted(e)
	all := lines(t, out.String())
	if len(all) == 0 {
		t.Fatal("nothing was logged")
	}
	return all
}

// @spec OBS-SUM-001, OBS-SUM-002, OBS-SUM-003, OBS-SUM-004, OBS-SUM-005, OBS-SUM-009
func TestCompletionSummary(t *testing.T) {
	line := completedLines(t, logging.ScanCompletedEvent{
		Attempt: 2,
		Result: result.Result{
			Outcome: result.OutcomeVulnerable,
			Completeness: result.Completeness{Status: result.Incomplete, Gaps: []result.Gap{
				{Code: result.GapScannerFailed}, {Code: result.GapOSEndOfLife}, {Code: result.GapScannerFailed},
			}},
			Snapshot: result.Snapshot{Status: "PINNED", ID: "snap-9"},
			Findings: []result.Finding{
				{Type: result.TypeOSEndOfLife, Sources: []result.Source{{Severity: "HIGH"}, {Severity: "HIGH"}}},
				vulnerability("LOW", "CRITICAL"),
				vulnerability("UNKNOWN", "MEDIUM"),
				vulnerability("NEGLIGIBLE", "LOW"),
				vulnerability("UNKNOWN", "NEGLIGIBLE"),
				vulnerability("UNKNOWN"),
				vulnerability("MEDIUM", "HIGH"),
			},
		},
	})[0]
	want(t, line, map[string]any{
		"outcome": "VULNERABLE", "completeness": "INCOMPLETE", "attempt": 2, "shared": false, "primary": true,
		"gap_codes": "OS_END_OF_LIFE,SCANNER_FAILED", "os_end_of_life": true, "snapshot_id": "snap-9",
		"findings_total": 7, "findings_critical": 1, "findings_high": 2, "findings_medium": 1,
		"findings_low": 1, "findings_negligible": 1, "findings_unknown": 1,
	})
}

// @spec OBS-SUM-001, OBS-SUM-002, OBS-SUM-003, OBS-SUM-007, OBS-SUM-009
func TestCompletionWithNothingToReport(t *testing.T) {
	all := completedLines(t, logging.ScanCompletedEvent{
		Attached: []logging.Request{joiner},
		Result: result.Result{
			Outcome:      result.OutcomeNoKnownVulnerabilities,
			Completeness: result.Completeness{Status: result.Complete},
			Snapshot:     result.Snapshot{Status: "NOT_PINNED"},
		},
		QueueWait: 7 * time.Millisecond,
	})
	for _, line := range all {
		want(t, line, map[string]any{"gap_codes": "", "os_end_of_life": false, "findings_total": 0, "shared": true, "duration_queue_wait_ms": 7})
		absent(t, line, "snapshot_id", "duration_pull_ms", "duration_catalog_ms", "duration_merge_ms",
			"duration_sbom_store_ms", "duration_scanner_grype_ms", "duration_scanner_trivy_ms")
	}
}

// @spec OBS-SUM-007, OBS-SUM-008
func TestCompletionDurations(t *testing.T) {
	line := completedLines(t, logging.ScanCompletedEvent{
		Pull: ms(0), Catalog: ms(1500),
		Scanners: map[logging.Scanner]time.Duration{
			logging.ScannerTrivy:                     2 * time.Second,
			"osv_scanner2":                           3 * time.Second, // a scanner added later needs no change here
			"somebody-else":                          time.Second,
			"Grype":                                  time.Second,
			"x\",\"level\":\"y":                      time.Second,
			logging.Scanner(strings.Repeat("a", 33)): time.Second,
		},
	})[0]
	// A stage that ran in under a millisecond is still reported.
	want(t, line, map[string]any{
		"duration_pull_ms": 0, "duration_catalog_ms": 1500, "duration_scanner_trivy_ms": 2000, "duration_scanner_osv_scanner2_ms": 3000,
	})
	absent(t, line, "duration_merge_ms", "duration_scanner_grype_ms", "duration_scanner_somebody-else_ms", "duration_scanner_Grype_ms")
	for name := range line {
		if strings.HasPrefix(name, "duration_scanner_") && name != "duration_scanner_trivy_ms" && name != "duration_scanner_osv_scanner2_ms" {
			t.Errorf("a scanner name that is not the shape of one was written: %s", name)
		}
	}
}

// Nothing from inside a result reaches the log.
//
// @spec OBS-SAFE-001, OBS-SAFE-002
func TestResultContentIsNeverLogged(t *testing.T) {
	const canary = "CANARY"
	text := func() *string { s := canary; return &s }
	e := logging.ScanCompletedEvent{
		Result: result.Result{
			Outcome: result.OutcomeVulnerable,
			Image:   result.Image{RequestedReference: canary},
			Completeness: result.Completeness{
				Status: result.Incomplete,
				Gaps: []result.Gap{{Code: result.GapCatalogIncomplete, Component: canary, Detail: canary, Suggestion: canary, Packages: []result.PackageRef{{Name: canary, Version: canary, Location: canary, PURL: canary}},
					Items: []result.UnreadPath{{Path: canary, Reason: canary}}}},
				Exemptions: []result.Exemption{{Reason: canary, PackageRef: result.PackageRef{Name: canary, Location: canary, PURL: canary}}},
			},
			SBOM: result.SBOM{Status: "AVAILABLE", URL: canary, SHA256: canary},
			Findings: []result.Finding{{
				ID: canary, Type: result.TypeVulnerability,
				Vulnerability: &result.Vulnerability{ID: canary, Aliases: []string{canary}},
				Package:       &result.FindingPackage{Name: canary, Version: canary, PURL: canary},
				Locations:     &[]result.FindingPath{{Path: canary}},
				Sources:       []result.Source{{ReportedID: canary, Severity: "HIGH", Title: text(), URL: text(), SeverityAsReported: text()}},
			}},
		},
	}
	e.ScanID, e.Image, e.Started = scanID, image, starter
	log, out := newLogger()
	log.ScanCompleted(e)
	if out.String() == "" {
		t.Fatal("nothing was logged")
	}
	if strings.Contains(out.String(), canary) {
		t.Errorf("result content reached the log: %s", out.String())
	}
}
