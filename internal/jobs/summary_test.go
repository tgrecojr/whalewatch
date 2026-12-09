package jobs_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// delivered makes a job that ended with a result and an SBOM.
func (d *db) delivered(name string) string {
	d.t.Helper()
	c := d.claimed(name)
	if _, err := d.store.Deliver(d.t.Context(), c.Held, []byte(`{"a":1}`), "sboms/"+name); err != nil {
		d.t.Fatal(err)
	}
	return c.ScanID
}

// @spec JOB-STORE-009
func TestSummary(t *testing.T) {
	d := newStore(t)
	running := d.claimed("running")
	done := d.delivered("done")
	failed := d.claimed("failed")
	if _, err := d.store.Fail(t.Context(), failed.Held); err != nil {
		t.Fatal(err)
	}
	// Made last, as a claim takes the oldest queued job.
	queued := d.submit(target("queued"), "1").ScanID
	for _, c := range []struct {
		id      string
		name    string
		state   jobs.State
		attempt int
		sbom    string
	}{
		{queued, "queued", jobs.Queued, 0, ""},
		{running.ScanID, "running", jobs.Running, 1, ""},
		{done, "done", jobs.Done, 1, "sboms/done"},
		{failed.ScanID, "failed", jobs.Failed, 1, ""},
	} {
		got, err := d.store.Summary(t.Context(), c.id)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := jobs.Summary{ScanID: c.id, Target: target(c.name), State: c.state, Attempt: c.attempt, SBOMKey: c.sbom}
		if got != want {
			t.Errorf("%s: summary %+v, want %+v", c.name, got, want)
		}
	}
}

// @spec JOB-STORE-009
func TestSummaryOfAJobThatIsNotThere(t *testing.T) {
	d := newStore(t)
	done := d.delivered("done")
	d.age(done, 7*24*time.Hour+time.Minute) // past its retention
	for name, id := range map[string]string{
		"unknown":  "6b1f2c0e-8a43-4d7e-9a55-0f6d1c8e4b10",
		"not a ID": "not-a-uuid",
		"empty":    "",
		"expired":  done,
	} {
		if _, err := d.store.Summary(t.Context(), id); !errors.Is(err, jobs.ErrNotFound) {
			t.Errorf("%s: error %v, want ErrNotFound", name, err)
		}
	}
}

// @spec JOB-STORE-009
func TestSummaryFailsWhenTheDatabaseDoes(t *testing.T) {
	d := newStore(t)
	id := d.submit(target("a"), "1").ScanID
	d.store.Close()
	if _, err := d.store.Summary(t.Context(), id); err == nil || errors.Is(err, jobs.ErrNotFound) {
		t.Errorf("error %v, want a failure that is not ErrNotFound", err)
	}
}

// @spec JOB-STORE-010
func TestEndedAmong(t *testing.T) {
	d := newStore(t)
	running := d.claimed("running").ScanID
	done := d.delivered("done")
	failedClaim := d.claimed("failed")
	if _, err := d.store.Fail(t.Context(), failedClaim.Held); err != nil {
		t.Fatal(err)
	}
	expired := d.delivered("expired")
	d.age(expired, 7*24*time.Hour+time.Minute)
	// Made last, as a claim takes the oldest queued job.
	queued := d.submit(target("queued"), "1").ScanID

	ask := []string{queued, running, done, failedClaim.ScanID, expired,
		"6b1f2c0e-8a43-4d7e-9a55-0f6d1c8e4b10", "not-a-uuid", "", done}
	got, err := d.store.EndedAmong(t.Context(), ask)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{done, failedClaim.ScanID}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("ended %v, want %v (each once)", got, want)
	}
}

// @spec JOB-STORE-010
func TestEndedAmongManyAndNone(t *testing.T) {
	d := newStore(t)
	if got, err := d.store.EndedAmong(t.Context(), nil); err != nil || len(got) != 0 {
		t.Errorf("for no IDs: %v, %v", got, err)
	}
	var ids []string
	for i := range 300 {
		ids = append(ids, d.submit(target(fmt.Sprint("job", i)), "1").ScanID)
	}
	c := d.claim()
	if _, err := d.store.Deliver(t.Context(), c.Held, []byte(`{}`), ""); err != nil {
		t.Fatal(err)
	}
	got, err := d.store.EndedAmong(t.Context(), ids)
	if err != nil || !slices.Equal(got, []string{c.ScanID}) {
		t.Errorf("ended %v, %v, want just %s", got, err, c.ScanID)
	}
}

// @spec JOB-STORE-010
func TestEndedAmongFailsWhenTheDatabaseDoes(t *testing.T) {
	d := newStore(t)
	id := d.submit(target("a"), "1").ScanID
	d.store.Close()
	if _, err := d.store.EndedAmong(t.Context(), []string{id}); err == nil {
		t.Error("no error from a closed store")
	}
}
