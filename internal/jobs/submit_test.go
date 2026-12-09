package jobs_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// @spec JOB-STORE-001, JOB-STORE-002, JOB-STORE-006, JOB-STORE-007, JOB-JOIN-002
func TestSubmissionCreatesAQueuedJob(t *testing.T) {
	d := newStore(t)
	before := d.now()
	s := d.submit(target("app"), "one")
	after := d.now()
	if !s.Created || len(s.ScanID) != 36 {
		t.Fatalf("submission %+v", s)
	}
	j := d.get(s.ScanID)
	if j.State != jobs.Queued || j.Attempt != 0 || j.Target != target("app") || j.Token != "" || j.Stage != "" {
		t.Errorf("job %+v", j)
	}
	if !slices.Equal(j.Scanners, []string{"grype", "trivy"}) {
		t.Errorf("scanners %q", j.Scanners)
	}
	for name, at := range map[string]bool{
		"created": within(j.CreatedAt, before, after), "last requested": within(j.LastRequestedAt, before, after),
		"last queued": within(j.LastQueuedAt, before, after),
	} {
		if !at {
			t.Errorf("%s is not the database's time: %+v", name, j)
		}
	}
	if !j.ClaimedAt.IsZero() || !j.EndedAt.IsZero() || j.Result != nil {
		t.Errorf("job %+v", j)
	}
}

// @spec JOB-JOIN-001
func TestMatchingRequestsShareAJob(t *testing.T) {
	d := newStore(t)
	first := d.submit(target("app"), "one")
	d.age(first.ScanID, 600e9)
	created := d.get(first.ScanID).CreatedAt

	second := d.submit(target("app"), "two")
	if second.Created || second.ScanID != first.ScanID {
		t.Fatalf("second %+v, first %+v", second, first)
	}
	j := d.get(first.ScanID)
	if !j.CreatedAt.Equal(created) || !j.LastRequestedAt.After(created) {
		t.Errorf("created %v, last requested %v", j.CreatedAt, j.LastRequestedAt)
	}
	// A running job is joined too.
	if d.claim() == nil {
		t.Fatal("nothing to claim")
	}
	third := d.submit(target("app"), "three")
	if third.Created || third.ScanID != first.ScanID {
		t.Errorf("third %+v", third)
	}
}

// @spec JOB-JOIN-001, JOB-JOIN-002, JOB-JOIN-003
func TestAnyDifferenceMakesAnotherJob(t *testing.T) {
	d := newStore(t)
	base := d.submit(target("app"), "one")
	for name, change := range map[string]func(*jobs.Target){
		"registry":   func(x *jobs.Target) { x.Registry = "other.example.com" },
		"repository": func(x *jobs.Target) { x.Repository = "team/other" },
		"reference":  func(x *jobs.Target) { x.Reference += "-other" },
		"digest":     func(x *jobs.Target) { x.Digest = "sha256:other" },
		"platform":   func(x *jobs.Target) { x.Platform = "linux/arm64" },
	} {
		other := target("app")
		change(&other)
		if s := d.submit(other, name); !s.Created || s.ScanID == base.ScanID {
			t.Errorf("another %s joined: %+v", name, s)
		}
	}
}

// @spec JOB-JOIN-003
func TestMatchingRequestsAtOneMoment(t *testing.T) {
	d := newStore(t)
	for round := range 5 {
		subject := target("app")
		subject.Digest = []string{"sha256:1", "sha256:2", "sha256:3", "sha256:4", "sha256:5"}[round]
		got := make([]jobs.Submission, 24)
		errs := make([]error, len(got))
		var wait sync.WaitGroup
		for i := range got {
			wait.Go(func() { got[i], errs[i] = d.store.Submit(context.Background(), subject, requester("x")) })
		}
		wait.Wait()
		created := 0
		for i, s := range got {
			if errs[i] != nil {
				t.Fatal(errs[i])
			}
			if s.ScanID != got[0].ScanID {
				t.Fatalf("round %d made two jobs", round)
			}
			if s.Created {
				created++
			}
		}
		if created != 1 {
			t.Errorf("round %d: %d requests say they created the job", round, created)
		}
	}
	// The database holds the rule itself, not only the store.
	_, err := d.conn.Exec(context.Background(), `INSERT INTO jobs
		SELECT (jsonb_populate_record(j, jsonb_build_object('scan_id', gen_random_uuid()))).*
		FROM jobs j LIMIT 1`)
	if err == nil {
		t.Error("the database accepted a second unended job for one target")
	}
}

// A request attaches before the ending reads the requests, or gets a new job.
//
// @spec JOB-JOIN-004, JOB-JOIN-005, OBS-JOB-010
func TestSubmittingWhileAJobEnds(t *testing.T) {
	d := newStore(t)
	for range 20 {
		c := d.claimed("app")
		var ending jobs.Ending
		var late jobs.Submission
		var endErr, submitErr error
		var wait sync.WaitGroup
		wait.Go(func() { ending, endErr = d.store.Deliver(context.Background(), c.Held, []byte("{}"), "") })
		wait.Go(func() { late, submitErr = d.store.Submit(context.Background(), target("app"), requester("late")) })
		wait.Wait()
		if endErr != nil || submitErr != nil {
			t.Fatal(endErr, submitErr)
		}
		attached := slices.Contains(correlations(ending.Requests), "late")
		if joined := late.ScanID == c.ScanID; joined != attached || joined == late.Created {
			t.Fatalf("joined %v, read by the ending %v, created %v", joined, attached, late.Created)
		}
		if late.Created {
			next := d.claim()
			if next == nil {
				t.Fatal("the new job cannot be claimed")
			}
			if _, err := d.store.Deliver(context.Background(), next.Held, []byte("{}"), ""); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The same, with the ending held open while the request arrives: the request
// waits for it, and then does not join the job that has ended.
//
// @spec JOB-JOIN-004, JOB-JOIN-005
func TestASubmissionWaitsOutAnEnding(t *testing.T) {
	d := newStore(t)
	first := d.submit(target("app"), "one")
	tx, err := d.conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(),
		"UPDATE jobs SET state = 'DONE', result = 'x', ended_at = now() WHERE scan_id = $1", first.ScanID); err != nil {
		t.Fatal(err)
	}
	done := make(chan jobs.Submission, 1)
	failed := make(chan error, 1)
	go func() {
		s, err := d.store.Submit(context.Background(), target("app"), requester("two"))
		done <- s
		failed <- err
	}()
	select {
	case s := <-done:
		t.Fatalf("the submission did not wait for the ending: %+v, %v", s, <-failed)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := <-done, <-failed
	if err != nil || !s.Created || s.ScanID == first.ScanID {
		t.Errorf("submission %+v, %v", s, err)
	}
}
