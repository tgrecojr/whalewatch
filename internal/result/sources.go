package result

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
)

// @spec RESULT-FIND-004
func severity(reported string) string {
	switch s := strings.ToUpper(reported); s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE":
		return s
	}
	return unknown
}

var fixStates = map[string]map[string]string{
	ScannerGrype: {
		"fixed": "FIXED", "not-fixed": "NOT_FIXED", "wont-fix": "WONT_FIX", "unknown": unknown,
	},
	ScannerTrivy: {
		"fixed": "FIXED", "affected": "NOT_FIXED", "fix_deferred": "NOT_FIXED",
		"will_not_fix": "WONT_FIX", "end_of_life": "WONT_FIX",
		"unknown": unknown, "under_investigation": unknown,
	},
}

// @spec RESULT-FIND-005, RESULT-FIND-006, RESULT-FIND-007
func fixState(scanner, reported string) string {
	if state, ok := fixStates[scanner][reported]; ok {
		return state
	}
	return unknown
}

// sources lists every distinct thing any scanner said, without choosing between
// them.
//
// @spec RESULT-FIND-002, RESULT-FIND-003, RESULT-FIND-008, RESULT-FIND-009
func sources(rs []*record) []Source {
	type keyed struct {
		key    string
		source Source
	}
	all := make([]keyed, 0, len(rs))
	for _, r := range rs {
		cvss := append([]CVSS{}, r.raw.CVSS...)
		slices.SortFunc(cvss, func(a, b CVSS) int {
			return cmp.Or(cmp.Compare(a.Version, b.Version), cmp.Compare(a.Provider, b.Provider),
				cmp.Compare(a.Score, b.Score), cmp.Compare(a.Vector, b.Vector))
		})
		versions := append([]string{}, r.raw.FixVersions...)
		slices.Sort(versions)
		reported, title, url := r.raw.Severity, r.raw.Title, r.raw.URL
		s := Source{
			Scanner:            r.scanner,
			ReportedID:         r.raw.ReportedID,
			Severity:           severity(reported),
			SeverityAsReported: &reported,
			CVSS:               &cvss,
			Fix:                &Fix{State: fixState(r.scanner, r.raw.FixState), StateAsReported: r.raw.FixState, Versions: versions},
			Title:              &title,
			URL:                &url,
		}
		// Source holds only strings, numbers, and slices of them.
		encoded, _ := json.Marshal(s)
		all = append(all, keyed{s.Scanner + "\x00" + s.ReportedID + "\x00" + string(encoded), s})
	}
	slices.SortFunc(all, func(a, b keyed) int { return cmp.Compare(a.key, b.key) })
	all = slices.CompactFunc(all, func(a, b keyed) bool { return a.key == b.key })

	out := make([]Source, 0, len(all))
	for _, k := range all {
		out = append(out, k.source)
	}
	return out
}

// @spec RESULT-FIND-010
func knownExploited(rs []*record) *KEVResult {
	status := "NOT_AVAILABLE"
	for _, r := range rs {
		switch r.raw.KEV {
		case KEVListed:
			return &KEVResult{Status: string(KEVListed)}
		case KEVNotListed:
			status = string(KEVNotListed)
		}
	}
	return &KEVResult{Status: status}
}

// @spec RESULT-FIND-011
func selectEPSS(rs []*record) *EPSSResult {
	var best *record
	// better prefers the later date, then the earlier scanner name, then the
	// higher score so that the choice never depends on order.
	better := func(a, b *record) int {
		return cmp.Or(
			cmp.Compare(a.raw.EPSS.Date, b.raw.EPSS.Date),
			cmp.Compare(b.scanner, a.scanner),
			cmp.Compare(a.raw.EPSS.Score, b.raw.EPSS.Score),
			cmp.Compare(a.raw.EPSS.Percentile, b.raw.EPSS.Percentile),
		)
	}
	for _, r := range rs {
		if r.raw.EPSS != nil && (best == nil || better(r, best) > 0) {
			best = r
		}
	}
	if best == nil {
		return &EPSSResult{Status: "NOT_AVAILABLE"}
	}
	e := *best.raw.EPSS
	return &EPSSResult{Status: "AVAILABLE", Score: &e.Score, Percentile: &e.Percentile, Date: e.Date, Scanner: best.scanner}
}
