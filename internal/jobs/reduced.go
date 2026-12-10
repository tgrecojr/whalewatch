package jobs

import (
	"slices"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// WithoutFindings is a result too large to keep, made small enough: what it
// concluded stays, and what it listed goes. The outcome, the counts of findings,
// and every other section are as they were; the findings and the packages and
// items its gaps name are left out, their counts kept, and a gap says so, which
// makes it incomplete.
//
// @spec JOB-RETRY-014
func WithoutFindings(r result.Result) result.Result {
	out := r
	out.Findings = []result.Finding{}
	out.Completeness.Status = result.Incomplete
	out.Completeness.Gaps = slices.Clone(r.Completeness.Gaps)
	for i := range out.Completeness.Gaps {
		out.Completeness.Gaps[i].Packages = nil
		out.Completeness.Gaps[i].Items = nil
	}
	out.Completeness.Gaps = append(out.Completeness.Gaps, result.TooLarge(r.FindingCount))
	return out
}
