package worker_test

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec JOB-ATT-001
func TestTheScanDeadlineCountsFromWhenTheClaimWasSent(t *testing.T) {
	r := newRig(t)
	r.jobs.onClaim = func(_ context.Context, real func() (*jobs.Claim, error)) (*jobs.Claim, error) {
		c, err := real()
		time.Sleep(150 * time.Millisecond) // the answer is slow to arrive
		return c, err
	}
	var pull, scan time.Time
	r.puller.pull = func(ctx context.Context, _ jobs.Target, _ string) error {
		pull, _ = ctx.Deadline()
		return nil
	}
	r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
		scan, _ = ctx.Deadline()
		return goodReport()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.jobs.mu.Lock()
	sent := r.jobs.sent[0]
	r.jobs.mu.Unlock()
	want := sent.Add(r.settings.AttemptLimit)
	if d := pull.Sub(want); d > 5*time.Millisecond || d < -40*time.Millisecond {
		t.Errorf("pull deadline is %v from claim sent + limit, want it no later", d)
	}
	if !scan.Equal(pull) {
		t.Errorf("the scan's deadline %v differs from the pull's %v, want one for both", scan, pull)
	}
}

// @spec JOB-ATT-002
func TestTheDeliveryWindowBeginsWhenScanningEnds(t *testing.T) {
	r := newRig(t)
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		time.Sleep(600 * time.Millisecond) // long enough to tell a window that began at the claim from one that began here
		return goodReport()
	}
	var sbom, result time.Time
	r.sboms.put = func(ctx context.Context, _ string, _ []byte) error {
		sbom, _ = ctx.Deadline()
		return nil
	}
	r.jobs.onDeliver = func(ctx context.Context, _ jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
		result, _ = ctx.Deadline()
		return real()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.scanner.mu.Lock()
	ended := r.scanner.ended
	r.scanner.mu.Unlock()
	want := ended.Add(r.settings.DeliveryWindow)
	// A window counted from the claim would end 600ms early, and the worker takes
	// some time, longer on a busy machine, to set its deadline once the scan has ended.
	if d := result.Sub(want); d < -10*time.Millisecond || d > 400*time.Millisecond {
		t.Errorf("result deadline is %v from the window's end, want the window from when the scan ended", d)
	}
	if sbom.IsZero() || sbom.After(result) {
		t.Errorf("SBOM deadline %v is not within the window ending %v", sbom, result)
	}
}

// @spec JOB-ATT-003, JOB-ATT-006
func TestEachAttemptHasItsOwnSnapshotAndScratchDirectory(t *testing.T) {
	r := newRig(t)
	var attempts atomic.Int32
	var empty []bool
	var mu sync.Mutex
	r.scanner.scan = func(_ context.Context, req scanning.Request) scanning.Report {
		entries, err := os.ReadDir(req.Scratch)
		mu.Lock()
		empty = append(empty, err == nil && len(entries) == 0)
		mu.Unlock()
		if attempts.Add(1) == 1 {
			return failedReport(true) // sends the job back for another attempt
		}
		return goodReport()
	}
	r.puller.pull = func(context.Context, jobs.Target, string) error {
		r.host.mu.Lock()
		defer r.host.mu.Unlock()
		if r.host.pins != len(r.host.dirs) || r.host.pins == 0 {
			t.Errorf("at the pull %d snapshots pinned and %d scratch directories made, want one of each so far", r.host.pins, len(r.host.dirs))
		}
		return nil
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.waitFor("everything released", func() bool {
		r.host.mu.Lock()
		defer r.host.mu.Unlock()
		return r.host.freed == r.host.pins
	})
	r.host.mu.Lock()
	defer r.host.mu.Unlock()
	if r.host.pins != 2 || len(r.host.dirs) != 2 || r.host.dirs[0] == r.host.dirs[1] {
		t.Fatalf("%d pins and directories %v, want a new one for each of 2 attempts", r.host.pins, r.host.dirs)
	}
	if !slices.Equal(empty, []bool{true, true}) {
		t.Errorf("scratch directory was empty at the scan: %v", empty)
	}
	for _, dir := range r.host.dirs {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("scratch directory %s was not removed", dir)
		}
	}
	for _, req := range r.scanner.requests {
		if !slices.Contains(r.host.snaps, req.Snapshot) {
			t.Errorf("scan was given snapshot %q, want the pinned one", req.Snapshot)
		}
	}
}

// @spec JOB-ATT-006
func TestWhateverEndsAnAttemptTheScratchDirectoryIsRemoved(t *testing.T) {
	t.Run("the job is requeued", func(t *testing.T) {
		r := newRig(t)
		r.pullFails(worker.PullFailed)
		id := r.submit("a", "1")
		r.start()
		r.waitFor("a requeue", func() bool { return r.job(id).Attempt >= 1 && len(r.events("scan.requeued")) > 0 })
		assertReleased(t, r)
	})
	t.Run("the job is taken away", func(t *testing.T) {
		r := newRig(t)
		running := make(chan struct{})
		r.scanner.scan = func(ctx context.Context, _ scanning.Request) scanning.Report {
			close(running)
			<-ctx.Done()
			return goodReport()
		}
		id := r.submit("a", "1")
		r.start()
		r.await(running)
		r.exec("UPDATE jobs SET state = 'QUEUED', lease_token = NULL, not_before = now() + interval '1 hour' WHERE scan_id = $1", id)
		assertReleased(t, r)
	})
	t.Run("the job is abandoned", func(t *testing.T) {
		r := newRig(t)
		r.jobs.onDeliver = func(context.Context, jobs.Held, func() (jobs.Ending, error)) (jobs.Ending, error) {
			return jobs.Ending{}, errUnavailable
		}
		r.submit("a", "1")
		r.start()
		assertReleased(t, r)
	})
}

func assertReleased(t *testing.T, r *rig) {
	t.Helper()
	r.waitFor("the attempt's directory and snapshot are given up", func() bool {
		r.host.mu.Lock()
		defer r.host.mu.Unlock()
		if r.host.pins == 0 || r.host.freed != r.host.pins {
			return false
		}
		for _, dir := range r.host.dirs {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				return false
			}
		}
		return true
	})
}

// @spec JOB-ATT-004
func TestTheSBOMKeyNamesTheScanAttemptAndLease(t *testing.T) {
	r := newRig(t)
	var held jobs.Held
	r.jobs.onDeliver = func(_ context.Context, h jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error) {
		held = h
		return real()
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if len(r.sboms.keys) != 1 {
		t.Fatalf("SBOM stored %d times, want once", len(r.sboms.keys))
	}
	key := r.sboms.keys[0]
	if !strings.Contains(key, held.ScanID) || !strings.Contains(key, held.Token) ||
		!slices.Contains(strings.FieldsFunc(key, func(c rune) bool { return c == '/' || c == '.' }), strconv.Itoa(1)) {
		t.Errorf("key %q lacks the scan ID %q, the attempt number 1, or the lease token %q", key, held.ScanID, held.Token)
	}
	if got := r.job(id).SBOMKey; got != key {
		t.Errorf("job records SBOM key %q, want %q", got, key)
	}
}

// @spec JOB-ATT-007
func TestAWorkerAskedToStopFinishesItsAttemptAndClaimsNothingMore(t *testing.T) {
	r := newRig(t)
	running, release := make(chan struct{}), make(chan struct{})
	r.scanner.scan = func(context.Context, scanning.Request) scanning.Report {
		close(running)
		<-release
		return goodReport()
	}
	first := r.submit("a", "1")
	second := r.submit("b", "2")
	r.start()
	r.await(running)
	r.stop()
	select {
	case err := <-r.done:
		t.Fatalf("the worker returned (%v) while an attempt was running", err)
	case <-time.After(200 * time.Millisecond):
	}
	if r.job(first).State != jobs.Running {
		t.Fatal("the attempt did not carry on after the request to stop")
	}
	close(release)
	select {
	case err := <-r.done:
		if err != nil {
			t.Errorf("the worker returned %v after a clean stop", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not return after finishing its attempt")
	}
	if r.job(first).State != jobs.Done {
		t.Errorf("first job is %s, want DONE", r.job(first).State)
	}
	if j := r.job(second); j.State != jobs.Queued || j.Attempt != 0 {
		t.Errorf("second job is %s at attempt %d, want it left alone", j.State, j.Attempt)
	}
	r.done <- nil // for the cleanup
}

// @spec JOB-ATT-009, JOB-RETRY-009
func TestStoringTheSBOMTakesNoMoreThanItsLimit(t *testing.T) {
	t.Run("a store that hangs", func(t *testing.T) {
		r := newRig(t)
		var deadline time.Time
		var began time.Time
		r.sboms.put = func(ctx context.Context, _ string, _ []byte) error {
			began = time.Now()
			deadline, _ = ctx.Deadline()
			<-ctx.Done()
			return ctx.Err()
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if limit := deadline.Sub(began); limit > r.settings.SBOMLimit+50*time.Millisecond {
			t.Errorf("the SBOM store was given %v, want no more than %v", limit, r.settings.SBOMLimit)
		}
		res := r.result(id)
		if res.SBOM.Status != "UNAVAILABLE" || res.SBOM.Reason != "NOT_STORED" {
			t.Errorf("SBOM is %+v, want UNAVAILABLE because NOT_STORED", res.SBOM)
		}
		if r.job(id).SBOMKey != "" {
			t.Error("a job whose SBOM was not stored names an SBOM key")
		}
		if res.Outcome == "" || res.Findings == nil {
			t.Errorf("the findings were not delivered with the SBOM missing: %+v", res)
		}
	})
	t.Run("a store that recovers", func(t *testing.T) {
		r := newRig(t)
		var tries atomic.Int32
		r.sboms.put = func(context.Context, string, []byte) error {
			if tries.Add(1) <= 2 {
				return errUnavailable
			}
			return nil
		}
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if n := tries.Load(); n != 3 {
			t.Errorf("%d tries, want 3", n)
		}
		if got := r.result(id).SBOM.Status; got != "AVAILABLE" {
			t.Errorf("SBOM is %s, want AVAILABLE", got)
		}
	})
}
