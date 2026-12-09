package jobs_test

import (
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// notScanned checks the shape every result of an unscanned image has.
func notScanned(t *testing.T, r result.Result, code result.GapCode, versions jobs.ToolVersions) {
	t.Helper()
	if r.Outcome != result.OutcomeIndeterminate || r.Completeness.Status != result.Incomplete {
		t.Errorf("%s: %s %s", code, r.Outcome, r.Completeness.Status)
	}
	if len(r.Completeness.Gaps) != 1 || r.Completeness.Gaps[0].Code != code {
		t.Errorf("%s: gaps %+v", code, r.Completeness.Gaps)
	}
	if r.Cataloger.Status != result.StatusNotRun || r.Cataloger.Version != versions.Syft {
		t.Errorf("%s: cataloger %+v", code, r.Cataloger)
	}
	if len(r.Scanners) != 2 {
		t.Fatalf("%s: scanners %+v", code, r.Scanners)
	}
	for i, want := range []struct{ name, version string }{{"grype", versions.Grype}, {"trivy", versions.Trivy}} {
		if s := r.Scanners[i]; s.Name != want.name || s.Version != want.version || s.Status != result.StatusNotRun {
			t.Errorf("%s: scanner %+v", code, s)
		}
	}
	if r.Snapshot.Status != "NOT_PINNED" || len(r.Snapshot.Databases) != 0 {
		t.Errorf("%s: snapshot %+v", code, r.Snapshot)
	}
	if r.SBOM.Status != "UNAVAILABLE" || r.SBOM.Reason != "NOT_PRODUCED" || len(r.Findings) != 0 {
		t.Errorf("%s: sbom %+v, findings %d", code, r.SBOM, len(r.Findings))
	}
}

// @spec JOB-NOSCAN-001, JOB-NOSCAN-002
func TestResultWithoutAScan(t *testing.T) {
	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for _, code := range []result.GapCode{
		result.GapImagePullFailed, result.GapImageLimitExceeded, result.GapImageFormatUnsupported,
		result.GapScanTimeout, result.GapInternalError,
	} {
		r := jobs.NotScanned{
			ScanID: "123e4567-e89b-12d3-a456-426614174000", Target: target("app"), Versions: versions,
			StartedAt: start, CompletedAt: start.Add(time.Minute),
			Failure: result.Failure{Code: code},
		}.Result()
		notScanned(t, r, code, versions)
		x := target("app")
		want := result.Image{RequestedReference: x.Reference, Registry: x.Registry,
			Repository: x.Repository, Digest: x.Digest, Platform: x.Platform}
		if r.ScanID != "123e4567-e89b-12d3-a456-426614174000" || r.Image != want ||
			!r.StartedAt.Equal(start) || !r.CompletedAt.Equal(start.Add(time.Minute)) {
			t.Errorf("%+v", r)
		}
	}
	unknown := jobs.NotScanned{Target: target("app"), Failure: result.Failure{Code: result.GapScanTimeout}}.Result()
	notScanned(t, unknown, result.GapScanTimeout, jobs.ToolVersions{Syft: "unknown", Grype: "unknown", Trivy: "unknown"})
}
