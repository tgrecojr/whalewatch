package worker_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec JOB-CLAIM-001
func TestAWorkerWorksOnOneJobAtATime(t *testing.T) {
	r := newRig(t)
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		time.Sleep(60 * time.Millisecond)
		return goodReport()
	}
	ids := []string{r.submit("a", "1"), r.submit("b", "2"), r.submit("c", "3")}
	r.start()
	for _, id := range ids {
		r.waitForState(id, jobs.Done)
	}
	if r.scanner.maxActive != 1 {
		t.Errorf("%d scans at once, want 1", r.scanner.maxActive)
	}
}

// @spec JOB-CLAIM-002
func TestNothingIsClaimedWhileNotReady(t *testing.T) {
	for name, problem := range map[string]string{
		"no verified snapshot": "no verified snapshot",
		"no scratch space":     "no scratch space",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.host.ready = func() error { return errors.New(problem) }
			id := r.submit("a", "1")
			r.start()
			r.waitFor("the worker has waited", func() bool { return len(r.slept()) >= 3 })
			r.jobs.mu.Lock()
			n := r.jobs.claims
			r.jobs.mu.Unlock()
			if n != 0 {
				t.Errorf("%d claims sent, want none", n)
			}
			if j := r.job(id); j.State != jobs.Queued || j.Attempt != 0 {
				t.Errorf("job is %s at attempt %d, want untouched", j.State, j.Attempt)
			}
		})
	}
}

// @spec JOB-CLAIM-003
func TestAWorkerWaitsAMinuteWhenItCannotWork(t *testing.T) {
	t.Run("before claiming", func(t *testing.T) {
		r := newRig(t)
		r.host.ready = func() error { return errors.New("no verified snapshot") }
		r.submit("a", "1")
		r.start()
		r.waitFor("a wait", func() bool { return len(r.slept()) > 0 })
		if got := r.slept()[0]; got != time.Minute {
			t.Errorf("waited %v, want 1m", got)
		}
	})
	t.Run("after an attempt in which it was at fault", func(t *testing.T) {
		r := newRig(t)
		r.scanner.scan = func(context.Context, scanning.Request) scanning.Report { return failedReport(true) }
		id := r.submit("a", "1")
		r.start()
		r.waitFor("the job is back", func() bool { return r.job(id).Attempt >= 1 && r.job(id).State == jobs.Queued })
		if !slices.Contains(r.slept(), time.Minute) {
			t.Errorf("waits were %v, want one of 1m", r.slept())
		}
	})
}

// @spec JOB-CLAIM-004
func TestAnIdleWorkerLooksForJobsWithJitter(t *testing.T) {
	r := newRig(t)
	r.start()
	r.waitFor("many polls", func() bool { return len(r.slept()) >= 30 })
	waits := r.slept()[:30]
	poll := r.settings.Poll
	for _, w := range waits {
		if w < poll/2 || w > poll*3/2 {
			t.Fatalf("waited %v between looks, want within half of %v either way", w, poll)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(waits)))) < 5 {
		t.Errorf("waits %v are hardly jittered", waits)
	}
}

// The scan is held until the lease has been renewed several times, so that what is
// checked is what the worker did while it held the job and not how long a machine
// took to run it.
//
// @spec JOB-CLAIM-008
func TestTheLeaseIsRenewedWhileAJobIsHeld(t *testing.T) {
	const wanted = 4
	r := newRig(t)
	renewed := func() []time.Time {
		r.jobs.mu.Lock()
		defer r.jobs.mu.Unlock()
		return slices.Clone(r.jobs.renews)
	}
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		deadline := time.Now().Add(10 * time.Second)
		for len(renewed()) < wanted && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		return goodReport()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	renews := renewed()
	if len(renews) < wanted {
		t.Fatalf("%d renewals while the job was held, want at least %d", len(renews), wanted)
	}
	// What the lease needs is that each renewal comes before the last one's lease ends.
	for i := 1; i < len(renews); i++ {
		if gap := renews[i].Sub(renews[i-1]); gap >= r.settings.Lease {
			t.Errorf("renewals %v apart, which is not within the lease of %v", gap, r.settings.Lease)
		}
	}
}

// A write that took effect but whose answer was lost is tried again, finds the
// job no longer matching, and is taken as applied.
//
// @spec JOB-CLAIM-010
func TestALostAcknowledgementIsTakenAsApplied(t *testing.T) {
	// lose makes the real call and then reports a broken connection, once.
	lose := func() func(context.Context, func() error) error {
		var lost atomic.Bool
		return func(_ context.Context, real func() error) error {
			err := real()
			if err == nil && lost.CompareAndSwap(false, true) {
				return errUnavailable
			}
			return err
		}
	}
	t.Run("a result", func(t *testing.T) {
		r := newRig(t)
		var lost atomic.Bool
		r.jobs.onDeliver = func(_ context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
			e, err := real()
			if err == nil && lost.CompareAndSwap(false, true) {
				return jobs.Ending{}, errUnavailable
			}
			return e, err
		}
		id := r.submit("a", "1")
		r.submit("a", "2")
		r.start()
		r.waitForState(id, jobs.Done)
		r.waitFor("scan.completed", func() bool { return len(r.events("scan.completed")) >= 2 })
		settle()
		if n := len(r.events("scan.completed")); n != 2 {
			t.Errorf("%d scan.completed lines, want one for each of the two requests", n)
		}
		if n := len(r.events("scan.failed")) + len(r.events("scan.requeued")); n != 0 {
			t.Errorf("%d lines saying the job did not complete", n)
		}
	})
	t.Run("a requeue", func(t *testing.T) {
		r := newRig(t)
		r.pullFails(worker.PullFailed)
		r.jobs.onRequeue = func(ctx context.Context, real func() error) error { return lose()(ctx, real) }
		id := r.submit("a", "1")
		r.start()
		r.waitFor("a requeue is logged", func() bool { return len(r.events("scan.requeued")) >= 1 })
		settle()
		if got := r.events("scan.requeued")[0]["attempt"]; got != float64(1) {
			t.Errorf("requeue logged for attempt %v, want 1", got)
		}
		if r.job(id).Attempt < 1 {
			t.Error("job was never claimed")
		}
	})
	t.Run("a failure", func(t *testing.T) {
		r := newRig(t)
		var lost atomic.Bool
		r.jobs.onDeliver = func(context.Context, jobs.Held, func() (jobs.Ending, error)) (jobs.Ending, error) {
			return jobs.Ending{}, jobs.ErrResultRefused
		}
		r.jobs.onFail = func(_ context.Context, real func() (jobs.Ending, error)) (jobs.Ending, error) {
			e, err := real()
			if err == nil && lost.CompareAndSwap(false, true) {
				return jobs.Ending{}, errUnavailable
			}
			return e, err
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Failed)
		r.waitFor("scan.failed", func() bool { return len(r.events("scan.failed")) >= 1 })
		settle()
		if n := len(r.events("scan.failed")); n != 1 {
			t.Errorf("%d scan.failed lines, want 1", n)
		}
	})
}

// A job another process has taken back is not the worker's to write to.
//
// @spec JOB-CLAIM-011
func TestAJobTakenAwayIsLeftAlone(t *testing.T) {
	r := newRig(t)
	stopped := make(chan struct{})
	running := make(chan struct{})
	r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
		close(running)
		select {
		case <-ctx.Done():
			close(stopped)
		case <-time.After(5 * time.Second):
		}
		return goodReport()
	}
	id := r.submit("a", "1")
	r.start()
	r.await(running)
	// What the sweeper does to an expired lease.
	r.exec("UPDATE jobs SET state = 'QUEUED', lease_token = NULL, not_before = now() + interval '1 hour' WHERE scan_id = $1", id)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the scan was not stopped")
	}
	settle()
	if n := r.jobs.delivers.Load() + r.jobs.fails.Load() + r.jobs.requeues.Load(); n != 0 {
		t.Errorf("%d writes after the job was taken away, want none", n)
	}
	if j := r.job(id); j.State != jobs.Queued || j.Token != "" {
		t.Errorf("job is %s with token %q, want it as the sweeper left it", j.State, j.Token)
	}
	if n := len(r.events("scan.completed")) + len(r.events("scan.requeued")) + len(r.events("scan.failed")); n != 0 {
		t.Errorf("%d ending lines from a worker that no longer held the job", n)
	}
}

// @spec JOB-CLAIM-012
func TestAFailedWriteIsTriedAgainUntilTheWindowEnds(t *testing.T) {
	t.Run("and then succeeds", func(t *testing.T) {
		r := newRig(t)
		var tries atomic.Int32
		r.jobs.onDeliver = func(_ context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
			if tries.Add(1) <= 3 {
				return jobs.Ending{}, errUnavailable
			}
			return real()
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if n := tries.Load(); n != 4 {
			t.Errorf("%d tries, want 4", n)
		}
	})
	t.Run("and then the job is abandoned", func(t *testing.T) {
		r := newRig(t)
		first := ""
		r.jobs.onDeliver = func(_ context.Context, h jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
			if first == "" {
				first = h.ScanID
			}
			if h.ScanID == first {
				return jobs.Ending{}, errUnavailable
			}
			return real()
		}
		abandoned := r.submit("a", "1")
		r.start()
		r.waitFor("the first job is tried", func() bool { return r.jobs.delivers.Load() > 0 })
		began := time.Now()
		next := r.submit("b", "2")
		r.waitForState(next, jobs.Done)
		if took := time.Since(began); took < 500*time.Millisecond {
			t.Errorf("the worker moved on after %v, before the %v window ended", took, r.settings.DeliveryWindow)
		}
		j := r.job(abandoned)
		if j.State != jobs.Running {
			t.Errorf("abandoned job is %s, want RUNNING for the sweeper to find", j.State)
		}
		if len(r.events("scan.failed")) != 0 {
			t.Error("an abandoned job was logged as failed")
		}
	})
}

// @spec JOB-CLAIM-014
func TestOnceDeliveryBeginsAMissedRenewalIsIgnored(t *testing.T) {
	r := newRig(t)
	var delivering atomic.Bool
	r.jobs.onDeliver = func(_ context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
		delivering.Store(true)
		time.Sleep(3 * r.settings.Renewal)
		return real()
	}
	miss := func() error {
		if delivering.Load() {
			return jobs.ErrNotHeld
		}
		return nil
	}
	r.jobs.onRenew = func(_ context.Context, real func() error) error {
		if err := miss(); err != nil {
			return err
		}
		return real()
	}
	r.jobs.onSetStage = func(_ context.Context, _ string, real func() error) error {
		if err := miss(); err != nil {
			return err
		}
		return real()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.waitFor("scan.completed", func() bool { return len(r.events("scan.completed")) == 1 })
}

// @spec JOB-CLAIM-015
func TestAStageThatCannotBeRecordedDoesNotHoldUpTheScan(t *testing.T) {
	for name, record := range map[string]func(ctx context.Context, stage string, real func() error) error{
		"fails": func(context.Context, string, func() error) error { return errUnavailable },
		"hangs": func(ctx context.Context, _ string, _ func() error) error {
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
			return errUnavailable
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.jobs.onSetStage = record
			var stopped atomic.Bool
			r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
				time.Sleep(50 * time.Millisecond)
				stopped.Store(ctx.Err() != nil)
				return goodReport()
			}
			id := r.submit("a", "1")
			began := time.Now()
			r.start()
			r.waitForState(id, jobs.Done)
			// A scan that waited for the stage record would not run before the attempt's
			// limit, and would be stopped (below); the time is for a clearer message.
			if took := time.Since(began); took >= r.settings.AttemptLimit {
				t.Errorf("the job took %v, want the scan not to wait for the stage record", took)
			}
			if stopped.Load() {
				t.Error("the scan was stopped")
			}
		})
	}
}

// @spec OBS-JOB-005
func TestEachStageIsRecordedWithTheJob(t *testing.T) {
	r := newRig(t)
	id := r.submit("a", "1")
	stage := func() string { return r.job(id).Stage }
	hold := func(name string) { r.waitFor("stage is "+name, func() bool { return stage() == name }) }
	r.puller.pull = func(context.Context, jobs.Target, string) error { hold("pull"); return nil }
	r.scanner.scan = func(_ context.Context, req scanning.Request) scanning.Report {
		// The scanning stages are announced by the scan itself, as it enters them.
		hold("scanner")
		return goodReport()
	}
	r.sboms.put = func(context.Context, string, []byte) error { hold("sbom_store"); return nil }
	r.jobs.onDeliver = func(_ context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
		hold("result_store")
		return real()
	}
	r.start()
	r.waitForState(id, jobs.Done)
}
