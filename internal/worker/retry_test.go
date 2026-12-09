package worker_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec JOB-RETRY-001, JOB-RETRY-005, JOB-RETRY-006, OBS-JOB-006
func TestAPullThatMayPassIsTriedUpToThreeTimes(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullFailed)
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if j := r.job(id); j.Attempt != 3 {
		t.Errorf("job had %d attempts, want 3", j.Attempt)
	}
	if n := r.jobs.delivers.Load(); n != 1 {
		t.Errorf("%d results stored, want only the last attempt's", n)
	}
	if codes := gapCodes(r.result(id)); !slices.Equal(codes, []result.GapCode{result.GapImagePullFailed}) {
		t.Errorf("gaps %v, want IMAGE_PULL_FAILED alone", codes)
	}
	requeued := r.events("scan.requeued")
	if len(requeued) != 2 {
		t.Fatalf("%d requeues, want 2", len(requeued))
	}
	for i, e := range requeued {
		if e["reason_code"] != "PULL_FAILED" || e["attempt"] != float64(i+1) || e["stage"] != "pull" {
			t.Errorf("requeue %d logged as %v, want reason PULL_FAILED, attempt %d, stage pull", i, e, i+1)
		}
	}
	if r.scanner.count() != 0 {
		t.Error("an image that could not be pulled was scanned")
	}
}

// @spec JOB-RETRY-002
func TestAnAttemptThatRunsOutOfTimeDeliversWhatItHas(t *testing.T) {
	short := func(r *rig) { r.settings.AttemptLimit = 300 * time.Millisecond }
	t.Run("during the pull", func(t *testing.T) {
		r := newRig(t, short)
		r.puller.pull = func(ctx context.Context, _ jobs.Target, _ string) error {
			<-ctx.Done()
			return &worker.PullError{Kind: worker.PullFailed, Err: ctx.Err()}
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if j := r.job(id); j.Attempt != 1 {
			t.Errorf("job had %d attempts, want a timeout not to be retried", j.Attempt)
		}
		if !slices.Contains(gapCodes(r.result(id)), result.GapScanTimeout) {
			t.Errorf("gaps %v lack SCAN_TIMEOUT", gapCodes(r.result(id)))
		}
	})
	t.Run("during the scan, whatever else went wrong", func(t *testing.T) {
		r := newRig(t, short)
		r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
			<-ctx.Done()
			return failedReport(true) // would be retried, but for the time
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if j := r.job(id); j.Attempt != 1 {
			t.Errorf("job had %d attempts, want a timeout not to be retried", j.Attempt)
		}
		if !slices.Contains(gapCodes(r.result(id)), result.GapScanTimeout) {
			t.Errorf("gaps %v lack SCAN_TIMEOUT", gapCodes(r.result(id)))
		}
	})
}

// @spec JOB-RETRY-003
func TestAScanThatRanIsDeliveredEvenWithFailedSteps(t *testing.T) {
	r := newRig(t)
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		rep := goodReport()
		rep.Adapters[0].Status = result.StatusFailed
		rep.Adapters[1].Status = result.StatusTimedOut
		rep.Adapters[1].Timeout = result.TimeoutScope("SCANNER")
		return rep
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if j := r.job(id); j.Attempt != 1 {
		t.Errorf("job had %d attempts, want 1", j.Attempt)
	}
	if got := r.result(id).Completeness.Status; got != result.Incomplete {
		t.Errorf("completeness %s, want INCOMPLETE", got)
	}
	t.Run("one scanner succeeded and the worker was at fault for the other", func(t *testing.T) {
		r := newRig(t)
		r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
			rep := goodReport()
			rep.Adapters[1].Status = result.StatusFailed
			rep.WorkerFault = true
			return rep
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if j := r.job(id); j.Attempt != 1 {
			t.Errorf("job had %d attempts, want 1", j.Attempt)
		}
	})
}

// @spec JOB-RETRY-004
func TestAnImageThatWillNotBePulledIsDeliveredAtOnce(t *testing.T) {
	for _, c := range []struct {
		kind worker.PullKind
		want result.GapCode
	}{
		{worker.PullNotFound, result.GapImagePullFailed},
		{worker.PullRefused, result.GapImagePullFailed},
		{worker.PullLimitExceeded, result.GapImageLimitExceeded},
		{worker.PullFormatUnsupported, result.GapImageFormatUnsupported},
	} {
		t.Run(string(c.want), func(t *testing.T) {
			r := newRig(t)
			r.pullFails(c.kind)
			id := r.submit("a", "1")
			r.start()
			r.waitForState(id, jobs.Done)
			if j := r.job(id); j.Attempt != 1 {
				t.Errorf("job had %d attempts, want 1", j.Attempt)
			}
			if codes := gapCodes(r.result(id)); !slices.Equal(codes, []result.GapCode{c.want}) {
				t.Errorf("gaps %v, want %v alone", codes, c.want)
			}
		})
	}
}

// @spec JOB-RETRY-007, JOB-RETRY-008, JOB-CLAIM-003
func TestAWorkerThatCannotScanSendsTheJobBackAndOnTheLastAttemptSaysSo(t *testing.T) {
	for name, fail := range map[string]func(*rig){
		"no scratch space": func(r *rig) {
			r.host.scratch = func() error { return errors.New("no space left on device") }
		},
		"no usable snapshot": func(r *rig) {
			r.host.pin = func() error { return errors.New("the snapshot is gone") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			fail(r)
			id := r.submit("a", "1")
			r.start()
			r.waitForState(id, jobs.Done)
			if j := r.job(id); j.Attempt != 3 {
				t.Errorf("job had %d attempts, want 3", j.Attempt)
			}
			if n := r.jobs.delivers.Load(); n != 1 {
				t.Errorf("%d results stored, want only the last attempt's", n)
			}
			if codes := gapCodes(r.result(id)); !slices.Equal(codes, []result.GapCode{result.GapInternalError}) {
				t.Errorf("gaps %v, want INTERNAL_ERROR alone", codes)
			}
			requeued := r.events("scan.requeued")
			if len(requeued) != 2 || requeued[0]["reason_code"] != "WORKER_NOT_READY" {
				t.Errorf("requeues %v, want 2 with reason WORKER_NOT_READY", requeued)
			}
			if got := len(slices.DeleteFunc(r.slept(), func(d time.Duration) bool { return d != time.Minute })); got < 2 {
				t.Errorf("the worker waited a minute %d times, want it after each attempt it failed", got)
			}
			if r.scanner.count() != 0 {
				t.Error("a worker that could not prepare scanned anyway")
			}
		})
	}
}

// @spec JOB-RETRY-012, JOB-RETRY-013
func TestWhenNothingWorkedBecauseOfTheWorkerTheJobIsRetried(t *testing.T) {
	t.Run("a tool or database fault", func(t *testing.T) {
		r := newRig(t)
		r.scanner.scan = func(context.Context, scanning.Request) scanning.Report { return failedReport(true) }
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if j := r.job(id); j.Attempt != 3 {
			t.Errorf("job had %d attempts, want 3", j.Attempt)
		}
		if n := r.jobs.delivers.Load(); n != 1 {
			t.Errorf("%d results stored, want only the last attempt's", n)
		}
		requeued := r.events("scan.requeued")
		if len(requeued) != 2 || requeued[0]["reason_code"] != "WORKER_NOT_READY" {
			t.Errorf("requeues %v, want 2 with reason WORKER_NOT_READY", requeued)
		}
		codes := gapCodes(r.result(id))
		if !slices.Contains(codes, result.GapCatalogFailed) || slices.Contains(codes, result.GapInternalError) {
			t.Errorf("gaps %v, want what the scan reported", codes)
		}
	})
	t.Run("the readiness check fails after the scan", func(t *testing.T) {
		r := newRig(t)
		var scanned atomic.Bool
		r.host.ready = func() error {
			if scanned.Load() {
				return errors.New("the snapshot's databases cannot be read")
			}
			return nil
		}
		r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
			scanned.Store(true)
			return failedReport(false)
		}
		id := r.submit("a", "1")
		r.start()
		r.waitFor("a requeue", func() bool { return len(r.events("scan.requeued")) > 0 })
		if e := r.events("scan.requeued")[0]; e["reason_code"] != "WORKER_NOT_READY" || e["attempt"] != float64(1) {
			t.Errorf("requeue logged as %v", e)
		}
		if r.job(id).State == jobs.Done {
			t.Error("a result was stored for a scan in which the worker was at fault")
		}
	})
}

// @spec JOB-NOSCAN-001
func TestAJobNeverScannedGetsTheNotScannedResult(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullNotFound)
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	got := r.result(id)
	j := r.job(id)
	want := jobs.NotScanned{
		ScanID: id, Target: image("a"),
		Versions: jobs.ToolVersions{Syft: "1.57.2", Grype: "0.122.1", Trivy: "0.77.0"},
		Failure:  result.Failure{Code: result.GapImagePullFailed, Component: "registry", Detail: "x"},
	}.Result()
	if got.Cataloger != want.Cataloger {
		t.Errorf("cataloger %+v, want %+v", got.Cataloger, want.Cataloger)
	}
	if len(got.Scanners) != len(want.Scanners) {
		t.Fatalf("scanners %+v, want %+v", got.Scanners, want.Scanners)
	}
	for i := range got.Scanners {
		if got.Scanners[i].Name != want.Scanners[i].Name || got.Scanners[i].Version != want.Scanners[i].Version ||
			got.Scanners[i].Status != result.StatusNotRun {
			t.Errorf("scanner %+v, want %+v", got.Scanners[i], want.Scanners[i])
		}
	}
	if got.SBOM.Status != "UNAVAILABLE" || got.SBOM.Reason != "NOT_PRODUCED" || j.SBOMKey != "" {
		t.Errorf("SBOM %+v (key %q), want unavailable because not produced", got.SBOM, j.SBOMKey)
	}
	if len(got.Completeness.Gaps) != len(want.Completeness.Gaps) {
		t.Errorf("gaps %v, want the same as for any job never scanned: %v", gapCodes(got), gapCodes(want))
	}
}

// @spec JOB-RETRY-010, JOB-STORE-005, OBS-JOB-007
func TestAResultTheDatabaseRefusesFailsTheJob(t *testing.T) {
	r := newRig(t)
	r.jobs.onDeliver = func(context.Context, jobs.Held, func() (jobs.Ending, error)) (jobs.Ending, error) {
		return jobs.Ending{}, jobs.ErrResultRefused
	}
	id := r.submit("a", "1")
	r.submit("a", "2")
	r.start()
	r.waitForState(id, jobs.Failed)
	if j := r.job(id); j.Result != nil {
		t.Error("a failed job holds a result")
	}
	r.waitFor("both requests told", func() bool { return len(r.events("scan.failed")) >= 2 })
	settle()
	failed := r.events("scan.failed")
	if len(failed) != 2 {
		t.Fatalf("%d scan.failed lines, want one for each of 2 requests", len(failed))
	}
	for _, e := range failed {
		if e["reason_code"] != "RESULT_REFUSED" || e["attempt"] != float64(1) || e["stage"] != "result_store" || e["duration_total_ms"] == nil {
			t.Errorf("scan.failed %v lacks the reason RESULT_REFUSED, attempt 1, stage result_store, or a total", e)
		}
	}
	if n := len(r.events("scan.completed")); n != 0 {
		t.Errorf("%d scan.completed lines for a failed job", n)
	}
}
