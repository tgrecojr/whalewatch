package jobs_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// @spec JOB-CLAIM-007, JOB-STORE-001, JOB-STORE-006, OBS-CORR-007
func TestClaim(t *testing.T) {
	d := newStore(t)
	if c := d.claim(); c != nil {
		t.Fatalf("claimed from an empty store: %+v", c)
	}
	s := d.submit(target("app"), "one")
	d.submit(target("app"), "two")
	d.age(s.ScanID, 90*time.Second)
	before := d.now()
	c := d.claim()
	after := d.now()
	if c == nil || c.ScanID != s.ScanID || c.Target != target("app") || c.Attempt != 1 || c.Token == "" {
		t.Fatalf("claim %+v", c)
	}
	if !slices.Equal(c.Scanners, []string{"grype", "trivy"}) || c.Starter != requester("one") {
		t.Errorf("scanners %q, starter %+v", c.Scanners, c.Starter)
	}
	// It has waited since it was queued, the 90 seconds included.
	if c.QueueWait < 90*time.Second || c.QueueWait > 100*time.Second {
		t.Errorf("queue wait %v", c.QueueWait)
	}
	j := d.get(s.ScanID)
	if j.State != jobs.Running || j.Attempt != 1 || j.Token != c.Token || j.Versions != versions {
		t.Errorf("job %+v", j)
	}
	if !within(j.ClaimedAt, before, after) {
		t.Errorf("claimed at %v, not the database's time", j.ClaimedAt)
	}
	for name, got := range map[string]time.Duration{
		"lease":         j.LeaseExpiresAt.Sub(j.ClaimedAt),
		"scan deadline": j.ScanDeadline.Sub(j.ClaimedAt),
		"abandonment":   j.AbandonAt.Sub(j.ClaimedAt),
	} {
		want := map[string]time.Duration{
			"lease": time.Minute, "scan deadline": 10 * time.Minute, "abandonment": 11*time.Minute + 30*time.Second,
		}[name]
		if got != want {
			t.Errorf("%s %v after the claim, want %v", name, got, want)
		}
	}
	if next := d.claim(); next != nil {
		t.Errorf("a running job was claimed again: %+v", next)
	}
	other := d.claimed("other")
	if other.Token == c.Token {
		t.Error("two claims share a token")
	}
}

// @spec JOB-CLAIM-005
func TestWhichJobIsClaimed(t *testing.T) {
	d := newStore(t)
	young := d.submit(target("young"), "y")
	oldest := d.submit(target("oldest"), "o")
	middle := d.submit(target("middle"), "m")
	d.age(oldest.ScanID, 20*time.Minute)
	d.age(middle.ScanID, 10*time.Minute)

	// Neither is claimable: one waits out a delay, one is past its age limit.
	delayed := d.submit(target("delayed"), "d")
	d.age(delayed.ScanID, 30*time.Minute)
	d.exec("UPDATE jobs SET not_before = clock_timestamp() + interval '1 minute' WHERE scan_id = $1", delayed.ScanID)
	expired := d.submit(target("expired"), "e")
	d.age(expired.ScanID, time.Hour+time.Second)

	// An old job that a request joined a moment ago is still wanted.
	wanted := d.submit(target("wanted"), "w")
	d.age(wanted.ScanID, 2*time.Hour)
	d.submit(target("wanted"), "again")

	var order []string
	for c := d.claim(); c != nil; c = d.claim() {
		order = append(order, c.ScanID)
	}
	if want := []string{wanted.ScanID, oldest.ScanID, middle.ScanID, young.ScanID}; !slices.Equal(order, want) {
		t.Errorf("claimed %q, want %q", order, want)
	}
}

// @spec JOB-CLAIM-006
func TestWorkersClaimingAtOneMoment(t *testing.T) {
	d := newStore(t)
	const submitted = 12
	for i := range submitted {
		d.submit(target(string(rune('a'+i))), "x")
	}
	got := make([]*jobs.Claim, 3*submitted)
	errs := make([]error, len(got))
	var wait sync.WaitGroup
	for i := range got {
		wait.Go(func() { got[i], errs[i] = d.store.Claim(context.Background(), versions) })
	}
	wait.Wait()
	seen := map[string]bool{}
	for i, c := range got {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if c == nil {
			continue
		}
		if seen[c.ScanID] {
			t.Errorf("job %s was given twice", c.ScanID)
		}
		seen[c.ScanID] = true
	}
	// A claim that skipped a row another was taking may have found nothing.
	for c := d.claim(); c != nil; c = d.claim() {
		seen[c.ScanID] = true
	}
	if len(seen) != submitted {
		t.Errorf("%d of %d jobs were claimed", len(seen), submitted)
	}
}

// @spec JOB-CLAIM-006
func TestClaimPassesOverALockedJob(t *testing.T) {
	d := newStore(t)
	first := d.submit(target("first"), "1")
	second := d.submit(target("second"), "2")
	d.age(first.ScanID, time.Minute)
	tx, err := d.conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), "SELECT 1 FROM jobs WHERE scan_id = $1 FOR UPDATE", first.ScanID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := d.store.Claim(ctx, versions)
	if err != nil {
		t.Fatalf("the claim waited or failed: %v", err)
	}
	if c == nil || c.ScanID != second.ScanID {
		t.Errorf("claimed %+v, want the second job", c)
	}
}

// writes are every write a worker makes on a job it holds.
func writes(s *jobs.Store) map[string]func(jobs.Held) error {
	ctx := context.Background()
	return map[string]func(jobs.Held) error{
		"renew":   func(h jobs.Held) error { return s.Renew(ctx, h) },
		"stage":   func(h jobs.Held) error { return s.SetStage(ctx, h, "pull") },
		"requeue": func(h jobs.Held) error { return s.Requeue(ctx, h) },
		"deliver": func(h jobs.Held) error { _, err := s.Deliver(ctx, h, []byte("late"), "key"); return err },
		"fail":    func(h jobs.Held) error { _, err := s.Fail(ctx, h); return err },
	}
}

func refused(t *testing.T, d *db, held jobs.Held, why string) {
	t.Helper()
	before := d.get(held.ScanID)
	for name, write := range writes(d.store) {
		if err := write(held); !errors.Is(err, jobs.ErrNotHeld) {
			t.Errorf("%s, %s: %v", why, name, err)
		}
	}
	after := d.get(held.ScanID)
	if after.State != before.State || after.Token != before.Token || after.Stage != before.Stage ||
		string(after.Result) != string(before.Result) || !after.LeaseExpiresAt.Equal(before.LeaseExpiresAt) {
		t.Errorf("%s changed the job: %+v, was %+v", why, after, before)
	}
}

// @spec JOB-CLAIM-009
func TestOnlyTheHolderWrites(t *testing.T) {
	d := newStore(t)
	c := d.claimed("app")
	refused(t, d, jobs.Held{ScanID: c.ScanID, Token: "00000000-0000-0000-0000-000000000000"}, "another token")
	refused(t, d, jobs.Held{ScanID: c.ScanID}, "no token")

	// The lease's time has passed, but nobody has taken the job.
	d.age(c.ScanID, 5*time.Minute)
	if err := d.store.Renew(t.Context(), c.Held); err != nil {
		t.Fatalf("renew after expiry: %v", err)
	}

	// Taken by a later claim, the first holder writes nothing.
	if err := d.store.Requeue(t.Context(), c.Held); err != nil {
		t.Fatal(err)
	}
	refused(t, d, c.Held, "requeued")
	d.age(c.ScanID, time.Minute)
	second := d.claim()
	if second == nil || second.Attempt != 2 || second.Token == c.Token {
		t.Fatalf("second claim %+v", second)
	}
	refused(t, d, c.Held, "claimed again")
}

// @spec JOB-CLAIM-008, JOB-STORE-006, OBS-JOB-005
func TestRenewalAndStage(t *testing.T) {
	d := newStore(t)
	c := d.claimed("app")
	d.age(c.ScanID, 40*time.Second)
	before := d.now()
	if err := d.store.Renew(t.Context(), c.Held); err != nil {
		t.Fatal(err)
	}
	if left := d.get(c.ScanID).LeaseExpiresAt.Sub(before); left < time.Minute || left > time.Minute+10*time.Second {
		t.Errorf("lease runs %v past the renewal", left)
	}
	for _, stage := range []string{"pull", "catalog"} {
		if err := d.store.SetStage(t.Context(), c.Held, stage); err != nil {
			t.Fatal(err)
		}
		if got := d.get(c.ScanID).Stage; got != stage {
			t.Errorf("stage %q, want %q", got, stage)
		}
	}
}

// @spec JOB-RETRY-011, JOB-CLAIM-013, JOB-STORE-006
func TestRequeue(t *testing.T) {
	d := newStore(t)
	c := d.claimed("app")
	created := d.get(c.ScanID).CreatedAt
	d.submit(target("newer"), "n")
	for attempt, delay := range []time.Duration{5 * time.Second, 30 * time.Second, 30 * time.Second} {
		if c.Attempt != attempt+1 {
			t.Fatalf("attempt %d, want %d", c.Attempt, attempt+1)
		}
		before := d.now()
		if err := d.store.Requeue(t.Context(), c.Held); err != nil {
			t.Fatal(err)
		}
		j := d.get(c.ScanID)
		if j.State != jobs.Queued || j.Token != c.Token || j.Attempt != attempt+1 || !j.CreatedAt.Equal(created) {
			t.Errorf("requeued: %+v", j)
		}
		if j.LastQueuedAt.Before(before) || j.NotBefore.Sub(j.LastQueuedAt) != delay {
			t.Errorf("attempt %d: queued %v, claimable %v later, want %v", attempt+1,
				j.LastQueuedAt, j.NotBefore.Sub(j.LastQueuedAt), delay)
		}
		// Until the delay passes the newer job goes first, and only it.
		if attempt == 0 {
			n := d.claim()
			if n == nil || n.ScanID == c.ScanID {
				t.Fatalf("claimed %+v during the delay", n)
			}
		} else if n := d.claim(); n != nil {
			t.Fatalf("claimed %+v during the delay", n)
		}
		// Once it has, the job comes before one submitted since, keeping its place.
		d.exec("UPDATE jobs SET not_before = not_before - make_interval(secs => $2) WHERE scan_id = $1",
			c.ScanID, delay.Seconds())
		later := d.submit(target("later"+delay.String()+c.Token), "l")
		again := d.claim()
		if again == nil || again.ScanID != c.ScanID {
			t.Fatalf("claimed %+v after the delay, want the requeued job", again)
		}
		c = again
		if n := d.claim(); n == nil || n.ScanID != later.ScanID {
			t.Fatalf("claimed %+v, want the later job", n)
		}
	}
}
