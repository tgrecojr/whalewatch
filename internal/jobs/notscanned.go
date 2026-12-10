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

// scanners names the scanner adapters whose versions a job records. It is the
// one place the job store ties its version columns to adapter names.
func (v ToolVersions) scanners() map[string]string {
	return map[string]string{"grype": v.Grype, "trivy": v.Trivy}
}

// Result is the job's result: nothing ran, and the one failure says why. No
// database is named, as nothing was matched against one, and one without a build
// time would be a gap of its own.
//
// @spec JOB-NOSCAN-001, JOB-NOSCAN-002
func (n NotScanned) Result() result.Result {
	version := func(v string) string { return cmp.Or(v, "unknown") }
	var configured []string
	var adapters []result.AdapterReport
	for name, v := range n.Versions.scanners() {
		configured = append(configured, name)
		adapters = append(adapters, result.AdapterReport{Scanner: name, Version: version(v), Status: result.StatusNotRun})
	}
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
		Configured:  configured,
		Adapters:    adapters,
	})
}
