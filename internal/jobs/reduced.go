package jobs

import (
	"fmt"
	"slices"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// WithoutFindings is a result too large to keep, made small enough: what it
// concluded stays, and what it listed goes. The outcome, the counts of findings,
// and every other section are as they were; the findings and the packages its
// gaps name are left out, and a gap says so, which makes it incomplete.
//
// @spec JOB-RETRY-014
func WithoutFindings(r result.Result) result.Result {
	out := r
	out.Findings = []result.Finding{}
	out.Completeness.Status = result.Incomplete
	out.Completeness.Gaps = slices.Clone(r.Completeness.Gaps)
	for i := range out.Completeness.Gaps {
		out.Completeness.Gaps[i].Packages = nil
	}
	out.Completeness.Gaps = append(out.Completeness.Gaps, result.Gap{
		Code:      result.GapInternalError,
		Component: "result_store",
		Detail: fmt.Sprintf(
			"the result was too large to store, so its %d findings and the packages its gaps name are left out", r.FindingCount),
		Retry:      result.RetryWillNotHelp,
		Suggestion: "read the findings from the scanners directly, or scan a smaller image; the counts given are of the findings left out",
	})
	return out
}
