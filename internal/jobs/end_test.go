package jobs_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// Bytes no text or JSON column would take back unchanged.
var awkward = []byte("{ \"b\": 1, \"a\": \"\x00\xff\\u0000\" }\n")

// @spec JOB-ATT-005, JOB-STORE-003, JOB-KEEP-001, OBS-CORR-007
func TestDelivery(t *testing.T) {
	d := newStore(t)
	s := d.submit(target("app"), "one")
	d.submit(target("app"), "two")
	d.age(s.ScanID, 3*time.Second)
	c := d.claim()
	if c == nil {
		t.Fatal("nothing to claim")
	}
	if err := d.store.SetStage(t.Context(), c.Held, "result_store"); err != nil {
		t.Fatal(err)
	}
	d.submit(target("app"), "three")
	before := d.now()
	ending, err := d.store.Deliver(t.Context(), c.Held, awkward, "sboms/key")
	if err != nil {
		t.Fatal(err)
	}
	if ending.ScanID != c.ScanID || ending.Target != target("app") || ending.Attempt != 1 || ending.Stage != "result_store" {
		t.Errorf("ending %+v", ending)
	}
	if len(ending.Requests) != 3 || !ending.Requests[0].Started || ending.Requests[0].Requester != requester("one") ||
		ending.Requests[1].Started || ending.Requests[2].Started {
		t.Errorf("requests %+v", ending.Requests)
	}
	if got := correlations(ending.Requests); !slices.Equal(got, []string{"one", "three", "two"}) {
		t.Errorf("requests %q", got)
	}
	if ending.Total < 3*time.Second || ending.QueueWait < 3*time.Second || ending.QueueWait > ending.Total {
		t.Errorf("total %v, queue wait %v", ending.Total, ending.QueueWait)
	}
	j := d.get(c.ScanID)
	if j.State != jobs.Done || !bytes.Equal(j.Result, awkward) || j.SBOMKey != "sboms/key" || j.Token != c.Token {
		t.Errorf("job %+v", j)
	}
	if j.EndedAt.Before(before) || j.ExpiresAt.Sub(j.EndedAt) != 7*24*time.Hour {
		t.Errorf("ended %v, expires %v", j.EndedAt, j.ExpiresAt)
	}
	// Reading the ending again gives what delivering gave, for a worker whose
	// acknowledgement was lost.
	again, err := d.store.Ended(t.Context(), c.ScanID)
	if err != nil || !slices.Equal(correlations(again.Requests), correlations(ending.Requests)) ||
		again.Total != ending.Total || again.QueueWait != ending.QueueWait || again.Attempt != ending.Attempt {
		t.Errorf("ended %+v %v", again, err)
	}
}

// @spec JOB-STORE-004, JOB-JOIN-005
func TestEndedJobsDoNotChange(t *testing.T) {
	d := newStore(t)
	for name, end := range map[string]func(jobs.Held) (jobs.Ending, error){
		"done": func(h jobs.Held) (jobs.Ending, error) {
			return d.store.Deliver(context.Background(), h, []byte("first"), "key")
		},
		"failed": func(h jobs.Held) (jobs.Ending, error) { return d.store.Fail(context.Background(), h) },
	} {
		c := d.claimed(name)
		if _, err := end(c.Held); err != nil {
			t.Fatal(err)
		}
		refused(t, d, c.Held, name)
		if next := d.claim(); next != nil {
			t.Errorf("%s: claimed %+v", name, next)
		}
		if s := d.submit(target(name), "after"); !s.Created || s.ScanID == c.ScanID {
			t.Errorf("%s: a request joined an ended job: %+v", name, s)
		}
		if got := d.claim(); got != nil {
			if _, err := d.store.Fail(t.Context(), got.Held); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// @spec JOB-STORE-005, JOB-RETRY-010
func TestAFailedJobHasNoResult(t *testing.T) {
	d := newStore(t)
	// Stands for any content or size the database will not hold.
	d.exec("ALTER TABLE jobs ADD CONSTRAINT test_size CHECK (octet_length(result) < 8)")
	c := d.claimed("app")
	_, err := d.store.Deliver(t.Context(), c.Held, []byte("much too long"), "key")
	if !errors.Is(err, jobs.ErrResultRefused) {
		t.Fatalf("delivering what the database refuses: %v", err)
	}
	if j := d.get(c.ScanID); j.State != jobs.Running || j.Result != nil {
		t.Errorf("a refused delivery changed the job: %+v", j)
	}
	ending, err := d.store.Fail(t.Context(), c.Held)
	if err != nil || len(ending.Requests) != 1 {
		t.Fatal(ending, err)
	}
	j := d.get(c.ScanID)
	if j.State != jobs.Failed || j.Result != nil || j.SBOMKey != "" || j.Token != c.Token || j.ExpiresAt.IsZero() {
		t.Errorf("job %+v", j)
	}
	// The database holds the rule itself.
	for name, sql := range map[string]string{
		"a failed job with a result": "UPDATE jobs SET result = 'x' WHERE scan_id = $1",
		"a done job without one":     "UPDATE jobs SET state = 'DONE' WHERE scan_id = $1",
	} {
		if _, err := d.conn.Exec(t.Context(), sql, c.ScanID); err == nil {
			t.Errorf("the database accepted %s", name)
		}
	}
}

// A failure that is not a refusal is not reported as one.
//
// @spec JOB-STORE-005
func TestOtherFailuresAreNotRefusals(t *testing.T) {
	d := newStore(t)
	c := d.claimed("app")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := d.store.Deliver(ctx, c.Held, []byte("{}"), "")
	if err == nil || errors.Is(err, jobs.ErrResultRefused) || errors.Is(err, jobs.ErrNotHeld) {
		t.Errorf("a cancelled delivery: %v", err)
	}
}

// @spec JOB-KEEP-002
func TestExpiredJobsAreNotFound(t *testing.T) {
	d := newStore(t)
	c := d.claimed("app")
	if _, err := d.store.Deliver(t.Context(), c.Held, []byte("{}"), ""); err != nil {
		t.Fatal(err)
	}
	d.age(c.ScanID, 7*24*time.Hour-time.Minute)
	d.get(c.ScanID)
	d.age(c.ScanID, 2*time.Minute)
	for _, id := range []string{c.ScanID, "00000000-0000-0000-0000-000000000000", "not-a-scan-id"} {
		if _, err := d.store.Get(t.Context(), id); !errors.Is(err, jobs.ErrNotFound) {
			t.Errorf("get %s: %v", id, err)
		}
		if _, err := d.store.Ended(t.Context(), id); !errors.Is(err, jobs.ErrNotFound) {
			t.Errorf("ended %s: %v", id, err)
		}
	}
}
