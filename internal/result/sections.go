package result

import (
	"cmp"
	"slices"
)

// @spec RESULT-DOC-005
func snapshot(in Input) Snapshot {
	if in.SnapshotID == "" {
		return Snapshot{Status: "NOT_PINNED"}
	}
	var databases []SnapshotDatabase
	for _, a := range in.Adapters {
		for _, d := range a.Databases {
			entry := SnapshotDatabase{Name: d.Name, Stale: stale(d.BuiltAt, in.StartedAt, in.MaxDatabaseAge)}
			if !d.BuiltAt.IsZero() {
				built := d.BuiltAt
				entry.BuiltAt = &built
			}
			databases = append(databases, entry)
		}
	}
	// Of two entries for one name, the stale one sorts first and is kept.
	slices.SortStableFunc(databases, func(a, b SnapshotDatabase) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(boolRank(b.Stale), boolRank(a.Stale)))
	})
	databases = slices.CompactFunc(databases, func(a, b SnapshotDatabase) bool { return a.Name == b.Name })
	return Snapshot{Status: "PINNED", ID: in.SnapshotID, Databases: databases}
}

// @spec RESULT-DOC-007
func catalogerSummary(c CatalogerReport) CatalogerSummary {
	s := CatalogerSummary{Name: "syft", Version: c.Version, Status: c.Status}
	if c.Status == StatusSucceeded {
		count := len(c.Packages)
		s.PackageCount = &count
	}
	return s
}

// @spec RESULT-DOC-006, RESULT-DOC-007
func scannerSummaries(adapters []AdapterReport) []ScannerSummary {
	out := make([]ScannerSummary, 0, len(adapters))
	for _, a := range adapters {
		s := ScannerSummary{Name: a.Scanner, Version: a.Version, Status: a.Status}
		if a.Status == StatusSucceeded {
			coverage := coverageByType(a.Packages)
			s.Coverage = &coverage
		}
		out = append(out, s)
	}
	return out
}

func coverageByType(packages []ExaminedPackage) []Coverage {
	byType := map[string]*Coverage{}
	for _, p := range packages {
		c := byType[p.Package.Type]
		if c == nil {
			c = &Coverage{PackageType: p.Package.Type}
			byType[p.Package.Type] = c
		}
		c.PackageCount++
		if p.Covered {
			c.CoveredCount++
		}
	}
	out := []Coverage{}
	for _, c := range byType {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b Coverage) int { return cmp.Compare(a.PackageType, b.PackageType) })
	return out
}

// @spec RESULT-DOC-008, RESULT-DOC-009, RESULT-DOC-016
func sbomSection(s SBOMInput) SBOM {
	switch {
	case !s.Produced:
		return SBOM{Status: "UNAVAILABLE", Reason: "NOT_PRODUCED"}
	case !s.Stored:
		return SBOM{Status: "UNAVAILABLE", Reason: "NOT_STORED"}
	}
	out := SBOM{
		Status: "AVAILABLE", Format: s.Format, SpecVersion: s.SpecVersion,
		SHA256: s.SHA256, URL: s.URL,
	}
	// A result being stored has no link, so no expiry either.
	if !s.URLExpiresAt.IsZero() {
		out.URLExpiresAt = &s.URLExpiresAt
	}
	return out
}
