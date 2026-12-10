package worker_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

func (r *rig) notReadyReasons() []string {
	var reasons []string
	for _, e := range r.events("worker.not_ready") {
		reason, _ := e["reason_code"].(string)
		reasons = append(reasons, reason)
	}
	return reasons
}

// A worker whose own disk failed it would fail the next job too.
//
// @spec JOB-CLAIM-003, JOB-RETRY-015
func TestAWorkerThatCannotStoreTheImageWaitsAndSaysWhy(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullLocalFailure)
	id := r.submit("a", "1")
	r.start()
	r.waitFor("the job is back", func() bool { return r.job(id).Attempt >= 1 && r.job(id).State == jobs.Queued })
	r.waitFor("the wait", func() bool { return slices.Contains(r.slept(), time.Minute) })
	if got := r.notReadyReasons(); len(got) == 0 || got[0] != "SCAN_FAULT" {
		t.Errorf("worker.not_ready reasons %v, want SCAN_FAULT", got)
	}
}

// @spec JOB-PROC-014
func TestAWorkerSaysWhyItsScratchVolumeKeepsItFromClaiming(t *testing.T) {
	for want, sentinel := range map[string]error{
		"NO_SCRATCH_SPACE": worker.ErrScratchSpace,
		"SCRATCH_UNUSABLE": worker.ErrScratchUnusable,
	} {
		t.Run(want, func(t *testing.T) {
			r := newRig(t)
			r.host.ready = func() error { return fmt.Errorf("%w: as the host found it", sentinel) }
			r.start()
			r.waitFor("it is logged", func() bool { return len(r.notReadyReasons()) > 0 })
			if got := r.notReadyReasons()[0]; got != want {
				t.Errorf("worker.not_ready has the reason %s, want %s", got, want)
			}
			if e := r.events("worker.not_ready")[0]; e["node"] != "node-1" || e["level"] != "warn" {
				t.Errorf("worker.not_ready %v", e)
			}
		})
	}
}

// @spec JOB-RETRY-015
func TestAnAttemptInWhichTheWorkerWasAtFaultSaysWhy(t *testing.T) {
	cases := map[string]struct {
		arrange func(r *rig)
		want    string
	}{
		"no scratch directory can be made": {func(r *rig) {
			r.host.scratch = func() error { return errors.New("no space left on device") }
		}, "SCRATCH_UNUSABLE"},
		"scanning reports a fault of the worker's": {func(r *rig) {
			r.scanner.scan = func(context.Context, scanning.Request) scanning.Report { return failedReport(true) }
		}, "SCAN_FAULT"},
		"the readiness check fails after the scan": {func(r *rig) {
			var scanned atomic.Bool
			r.host.ready = func() error {
				if scanned.Load() {
					return fmt.Errorf("%w: after the scan", worker.ErrScratchSpace)
				}
				return nil
			}
			r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
				scanned.Store(true)
				return failedReport(false)
			}
		}, "NO_SCRATCH_SPACE"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.arrange(r)
			r.submit("a", "1")
			r.start()
			r.waitFor("a requeue", func() bool { return len(r.events("scan.requeued")) > 0 })
			r.waitFor("the reason", func() bool { return len(r.notReadyReasons()) > 0 })
			if got := r.notReadyReasons()[0]; got != c.want {
				t.Errorf("worker.not_ready has the reason %s, want %s", got, c.want)
			}
		})
	}
}

// An image that all but fills the scratch volume is not the worker's fault: the
// volume is judged once the attempt's own files are gone.
//
// @spec JOB-RETRY-012
func TestTheCheckAfterAScanDoesNotCountTheAttemptsOwnFiles(t *testing.T) {
	r := newRig(t)
	var scanned atomic.Bool
	r.host.ready = func() error {
		if !scanned.Load() {
			return nil
		}
		r.host.mu.Lock()
		dirs := slices.Clone(r.host.dirs)
		r.host.mu.Unlock()
		for _, dir := range dirs {
			if _, err := os.Stat(dir); err == nil {
				return fmt.Errorf("%w: the attempt's files fill it", worker.ErrScratchSpace)
			}
		}
		return nil
	}
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		scanned.Store(true)
		return failedReport(false)
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if j := r.job(id); j.Attempt != 1 {
		t.Errorf("the job took %d attempts, want its first delivered", j.Attempt)
	}
	if n := len(r.events("scan.requeued")); n != 0 {
		t.Errorf("%d requeues of a scan that failed through no fault of the worker's", n)
	}
}

// @spec JOB-ATT-006
func TestAScratchDirectoryThatCannotBeRemovedIsLogged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes what it may not write")
	}
	r := newRig(t)
	t.Cleanup(func() { _ = os.Chmod(r.host.root, 0o700) }) //nolint:gosec // the test's own directory
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		_ = os.Chmod(r.host.root, 0o500) //nolint:gosec // the test's own directory
		return goodReport()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.waitFor("the failure is logged", func() bool {
		for _, e := range r.events("error.internal") {
			if e["error_code"] == "SCRATCH_NOT_REMOVED" && e["scan_id"] == id {
				return true
			}
		}
		return false
	})
}

// A call the store does not answer costs one try, not the delivery window.
//
// @spec JOB-CLAIM-012, JOB-CLAIM-017
func TestAWriteThatIsNotAnsweredIsTriedAgainWithinTheWindow(t *testing.T) {
	r := newRig(t, func(r *rig) { r.settings.StoreLimit = 150 * time.Millisecond })
	var calls atomic.Int32
	r.jobs.onDeliver = func(ctx context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done() // a connection that has stopped answering
			return jobs.Ending{}, ctx.Err()
		}
		return real()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if n := calls.Load(); n != 2 {
		t.Errorf("%d deliveries sent, want the one that hung and one more", n)
	}
	if n := len(r.events("scan.completed")); n != 1 {
		t.Errorf("%d scan.completed lines, want 1", n)
	}
}

// @spec JOB-CLAIM-016
func TestARenewalThatFailsIsTriedAgainAtOnce(t *testing.T) {
	r := newRig(t, func(r *rig) { r.settings.Renewal = 2 * time.Second })
	var mu sync.Mutex
	var tries []time.Time
	r.jobs.onRenew = func(_ context.Context, real func() error) error {
		mu.Lock()
		tries = append(tries, time.Now())
		n := len(tries)
		mu.Unlock()
		if n <= 2 {
			return errors.New("connection reset by peer")
		}
		return real()
	}
	tried := func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(tries)
	}
	r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
		for len(tried()) < 3 && ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		return goodReport()
	}
	r.settings.AttemptLimit = 10 * time.Second
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	got := tried()
	if len(got) < 3 {
		t.Fatalf("%d renewals tried, want the two that failed and one more", len(got))
	}
	// Far sooner than the renewal interval of two seconds.
	if gap := got[2].Sub(got[0]); gap > time.Second {
		t.Errorf("the renewal that succeeded came %v after the first that failed, want it tried again at once", gap)
	}
}

// @spec JOB-CLAIM-018
func TestAClaimBeingAnsweredWhenTheWorkerIsStoppedIsWorked(t *testing.T) {
	r := newRig(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var cut atomic.Bool
	r.jobs.onClaim = func(ctx context.Context, real func() (*jobs.Claim, error)) (*jobs.Claim, error) {
		first := false
		once.Do(func() { first = true })
		if !first {
			return real()
		}
		close(entered)
		<-release
		cut.Store(ctx.Err() != nil)
		return real()
	}
	id := r.submit("a", "1")
	r.start()
	r.await(entered)
	r.stop()
	time.Sleep(50 * time.Millisecond)
	close(release)
	r.waitForState(id, jobs.Done)
	if cut.Load() {
		t.Error("the stop cut the claim short")
	}
}

// @spec JOB-CLAIM-019
func TestClaimsThatFailAreSpacedFurtherApart(t *testing.T) {
	const failures = 14
	r := newRig(t)
	var calls atomic.Int32
	r.jobs.onClaim = func(_ context.Context, real func() (*jobs.Claim, error)) (*jobs.Claim, error) {
		if calls.Add(1) <= failures {
			return nil, errors.New("connection refused")
		}
		return real()
	}
	r.start()
	r.waitFor("claims after the failures", func() bool { return len(r.slept()) >= failures+5 })
	waits := r.slept()
	poll := r.settings.Poll
	for i := range failures {
		base := min(poll<<i, 30*time.Second)
		if waits[i] < base/2 || waits[i] > base*3/2 {
			t.Errorf("after failure %d the worker waited %v, want within half of %v either way", i+1, waits[i], base)
		}
	}
	if last := waits[failures-1]; last < 15*time.Second {
		t.Errorf("the longest wait was %v, want it to have reached the limit of 30s", last)
	}
	for _, w := range waits[failures : failures+5] {
		if w < poll/2 || w > poll*3/2 {
			t.Errorf("after a claim that was answered the worker waited %v, want the idle poll interval again", w)
		}
	}
	if n := len(r.events("dependency.failed")); n != failures {
		t.Errorf("%d dependency.failed lines, want one for each of %d failed claims", n, failures)
	}
}

// @spec JOB-RETRY-014, JOB-RETRY-010
func TestAResultTooLargeToKeepIsDeliveredWithoutItsFindings(t *testing.T) {
	t.Run("delivered without them", func(t *testing.T) {
		r := newRig(t)
		var calls atomic.Int32
		r.jobs.onDeliver = func(_ context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
			if calls.Add(1) == 1 {
				return jobs.Ending{}, jobs.ErrResultTooLarge
			}
			return real()
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		got := r.result(id)
		// What this scan, which cataloged nothing, concludes.
		if got.Outcome != "INDETERMINATE" {
			t.Errorf("outcome %s, want what the scan concluded", got.Outcome)
		}
		if got.Completeness.Status != result.Incomplete || got.Findings == nil || len(got.Findings) != 0 {
			t.Errorf("completeness %s with findings %v, want INCOMPLETE and none", got.Completeness.Status, got.Findings)
		}
		gaps := got.Completeness.Gaps
		if len(gaps) == 0 {
			t.Fatal("no gap says the findings were left out")
		}
		if last := gaps[len(gaps)-1]; last.Code != result.GapResultTooLarge || last.Component != "result_store" || last.Retry != result.RetryWillNotHelp {
			t.Errorf("the added gap is %+v", last)
		}
		if n := r.jobs.fails.Load(); n != 0 {
			t.Errorf("the job was failed %d times", n)
		}
		completed := r.events("scan.completed")
		if len(completed) != 1 || completed[0]["completeness"] != "INCOMPLETE" {
			t.Errorf("scan.completed %v, want one saying INCOMPLETE", completed)
		}
	})
	t.Run("failed when still refused", func(t *testing.T) {
		r := newRig(t)
		r.jobs.onDeliver = func(context.Context, jobs.Held, func() (jobs.Ending, error)) (jobs.Ending, error) {
			return jobs.Ending{}, jobs.ErrResultTooLarge
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Failed)
		if n := r.jobs.delivers.Load(); n != 2 {
			t.Errorf("%d deliveries, want the whole result and the reduced one", n)
		}
		r.waitFor("the failure is logged", func() bool { return len(r.events("scan.failed")) == 1 })
		if e := r.events("scan.failed")[0]; e["reason_code"] != "RESULT_REFUSED" {
			t.Errorf("scan.failed %v", e)
		}
	})
}

// @spec JOB-PROC-015
func TestAnAttemptThatOutlastsEveryLimitIsStuck(t *testing.T) {
	r := newRig(t, func(r *rig) {
		r.settings.AttemptLimit, r.settings.DeliveryWindow = 300*time.Millisecond, 500*time.Millisecond
		r.settings.Margin = 100 * time.Millisecond
	})
	release := make(chan struct{})
	scanning1 := make(chan struct{})
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		close(scanning1)
		<-release // a scan that does not stop when told to
		return goodReport()
	}
	r.begin()
	if r.worker.Stuck() {
		t.Fatal("a worker with no attempt is stuck")
	}
	r.submit("a", "1")
	r.start()
	r.await(scanning1)
	if r.worker.Stuck() {
		t.Error("an attempt within its limits is stuck")
	}
	r.waitFor("the attempt has outlasted its limits", r.worker.Stuck)
	close(release)
	r.waitFor("the attempt has ended", func() bool { return !r.worker.Stuck() })
}
