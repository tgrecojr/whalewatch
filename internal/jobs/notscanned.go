package jobs

import (
	"cmp"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// NotScanned is what there is to say of a job whose image was never scanned.
type NotScanned struct {
	ScanID                 string
	Target                 Target
	Versions               ToolVersions // empty where no worker ever took the job
	StartedAt, CompletedAt time.Time
	Failure                result.Failure // why there is no scan
}

// Result is the job's result: nothing ran, and the one failure says why. No
// database is named, as nothing was matched against one, and one without a build
// time would be a gap of its own.
//
// @spec JOB-NOSCAN-001, JOB-NOSCAN-002
func (n NotScanned) Result() result.Result {
	version := func(v string) string { return cmp.Or(v, "unknown") }
	return result.Merge(result.Input{
		ScanID: n.ScanID,
		Image: result.Image{
			RequestedReference: n.Target.Reference, Registry: n.Target.Registry,
			Repository: n.Target.Repository, Digest: n.Target.Digest, Platform: n.Target.Platform,
		},
		StartedAt:   n.StartedAt,
		CompletedAt: n.CompletedAt,
		Failures:    []result.Failure{n.Failure},
		Cataloger:   result.CatalogerReport{Status: result.StatusNotRun, Version: version(n.Versions.Syft)},
		Adapters: []result.AdapterReport{
			{Scanner: result.ScannerGrype, Version: version(n.Versions.Grype), Status: result.StatusNotRun, ClaimsCoverage: true},
			{Scanner: result.ScannerTrivy, Version: version(n.Versions.Trivy), Status: result.StatusNotRun},
		},
	})
}
