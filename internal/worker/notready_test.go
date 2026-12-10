package worker_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

// When a pin cannot be made the worker is not ready, the job takes the path of a
// worker that cannot scan, and the log says which of the three it was.
//
// @spec DIST-PIN-002, DIST-OBS-005, OBS-DATA-012, JOB-RETRY-007, SCAN-CONF-005
func TestAPinThatCannotBeMadeIsLoggedAsWhyTheWorkerIsNotReady(t *testing.T) {
	for _, c := range []struct {
		err    error
		reason string
	}{
		{pin.ErrNoSnapshot, "NO_SNAPSHOT"},
		{pin.ErrUnsupportedSchema, "UNSUPPORTED_SCHEMA"},
		{pin.ErrContended, "CONTENDED"},
	} {
		t.Run(c.reason, func(t *testing.T) {
			r := newRig(t)
			r.host.pin = func() error { return fmt.Errorf("pinning: %w", c.err) }
			id := r.submit("a", "1")
			r.start()
			r.waitForState(id, jobs.Done)
			if requeued := r.events("scan.requeued"); len(requeued) != 2 || requeued[0]["reason_code"] != "WORKER_NOT_READY" {
				t.Errorf("requeues %v", requeued)
			}
			events := r.events("worker.not_ready")
			if len(events) != 3 {
				t.Fatalf("%d worker.not_ready events, want one for each of the 3 attempts", len(events))
			}
			for _, e := range events {
				if e["reason_code"] != c.reason || e["node"] == nil {
					t.Errorf("event %v", e)
				}
			}
			if r.scanner.count() != 0 {
				t.Error("a scan ran without a snapshot")
			}
		})
	}
	t.Run("another failure is not one of the three", func(t *testing.T) {
		r := newRig(t)
		r.host.pin = func() error { return errors.New("the disk failed") }
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if events := r.events("worker.not_ready"); len(events) != 0 {
			t.Errorf("events %v", events)
		}
	})
	t.Run("a readiness check that says why", func(t *testing.T) {
		r := newRig(t)
		r.host.ready = func() error { return fmt.Errorf("checking: %w", pin.ErrUnsupportedSchema) }
		r.submit("a", "1")
		r.start()
		r.waitFor("a not-ready event", func() bool { return len(r.events("worker.not_ready")) > 0 })
		if e := r.events("worker.not_ready")[0]; e["reason_code"] != "UNSUPPORTED_SCHEMA" {
			t.Errorf("event %v", e)
		}
		if r.scanner.count() != 0 {
			t.Error("a scan ran although the worker was not ready")
		}
	})
	t.Run("tools that cannot be confined", func(t *testing.T) {
		r := newRig(t)
		r.host.ready = func() error {
			return fmt.Errorf("%w: the kernel offers Landlock ABI 3", scanning.ErrConfinementUnavailable)
		}
		id := r.submit("a", "1")
		r.start()
		r.waitFor("a not-ready event", func() bool { return len(r.events("worker.not_ready")) > 0 })
		if e := r.events("worker.not_ready")[0]; e["reason_code"] != "CONFINEMENT_UNAVAILABLE" {
			t.Errorf("event %v", e)
		}
		if r.scanner.count() != 0 {
			t.Error("a scan ran although its tools could not be confined")
		}
		if state := r.job(id).State; state != jobs.Queued {
			t.Errorf("the job is %s", state)
		}
	})
}

// A scan starts when its pin succeeds, and the scanner is told that instant.
//
// @spec DIST-SNAP-009
func TestTheScanStartsWhenThePinSucceeds(t *testing.T) {
	r := newRig(t)
	var pinned time.Time
	r.host.pin = func() error {
		time.Sleep(50 * time.Millisecond)
		pinned = time.Now()
		return nil
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.scanner.mu.Lock()
	defer r.scanner.mu.Unlock()
	if len(r.scanner.requests) != 1 {
		t.Fatalf("%d scans", len(r.scanner.requests))
	}
	if started := r.scanner.requests[0].StartedAt; started.Before(pinned) {
		t.Errorf("the scan started at %v, before the pin succeeded at %v", started, pinned)
	}
	_ = scanning.Request{}
}
