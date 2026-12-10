package result

import (
	"cmp"
	"slices"
)

// Merge produces the scan result from the cataloger report, adapter reports,
// snapshot metadata, and step failures. It is a pure function: the same inputs
// give the same result whatever order they arrive in.
//
// @spec RESULT-INPUT-001, RESULT-INPUT-008, RESULT-INPUT-015, RESULT-OUT-004
// @spec RESULT-DOC-001, RESULT-DOC-002, RESULT-DOC-011, RESULT-DOC-013, RESULT-DOC-014
func Merge(in Input) Result {
	adapters := slices.Clone(in.Adapters)
	slices.SortStableFunc(adapters, func(a, b AdapterReport) int { return cmp.Compare(a.Scanner, b.Scanner) })
	in.Adapters = adapters

	sbom := catalogedPackages(in.Cataloger)
	system := operatingSystem(in)

	findings := []Finding{}
	if eol, ok := endOfLifeFinding(in, system); ok {
		findings = append(findings, eol)
	}
	endOfLifeCount := len(findings)
	findings = append(findings, vulnerabilityFindings(in, sbom)...)

	completeness := assessCompleteness(in, system, sbom)

	return Result{
		SchemaVersion:   SchemaVersion,
		ScanID:          in.ScanID,
		Outcome:         outcome(len(findings), completeness.Status),
		Completeness:    completeness,
		Image:           in.Image,
		OperatingSystem: system,
		StartedAt:       in.StartedAt,
		CompletedAt:     in.CompletedAt,
		Snapshot:        snapshot(in),
		Cataloger:       catalogerSummary(in.Cataloger),
		Scanners:        scannerSummaries(in, sbom),
		SBOM:            sbomSection(in.SBOM),
		FindingCount:    len(findings),
		FindingCounts: map[string]int{
			TypeVulnerability: len(findings) - endOfLifeCount,
			TypeOSEndOfLife:   endOfLifeCount,
		},
		Findings: findings,
	}
}

// @spec RESULT-OUT-001, RESULT-OUT-002, RESULT-OUT-003, RESULT-OUT-007, RESULT-COMP-005
func outcome(findings int, status CompletenessStatus) Outcome {
	switch {
	case findings > 0:
		return OutcomeVulnerable
	case status == Complete:
		return OutcomeNoKnownVulnerabilities
	default:
		return OutcomeIndeterminate
	}
}
