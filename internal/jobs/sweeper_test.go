package jobs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

// events are the log lines of one kind.
func (b *buffer) events(t *testing.T, event string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	decoder := json.NewDecoder(bytes.NewReader(b.b.Bytes()))
	for {
		var line map[string]any
		if err := decoder.Decode(&line); err == io.EOF {
			return out
		} else if err != nil {
			t.Fatal(err)
		}
		if line["event"] == event {
			out = append(out, line)
		}
	}
}

// A lease short enough that a test can wait out the sweeper's first one.
const shortLease = 500 * time.Millisecond

func sweepSettings() jobs.Settings {
	s := jobs.DefaultSettings()
	s.Lease, s.Renewal = shortLease, shortLease/50
	s.StoreLimit = shortLease - shortLease/10 // as long as so short a lease allows
	return s
}

type sweeping struct {
	*db
	log     *logging.Logger
	logged  *buffer
	sweeper *jobs.Sweeper
}

func newSweeping(t *testing.T, settings jobs.Settings) *sweeping {
	t.Helper()
	logged := &buffer{}
	log := logging.New(logging.Config{Out: logged, Service: logging.ServiceAPI})
	d := newStoreWith(t, settings)
	return &sweeping{db: d, log: log, logged: logged, sweeper: jobs.NewSweeper(d.store, log)}
}

// settled is a sweeper past its first lease's wait.
func settled(t *testing.T) *sweeping {
	t.Helper()
	s := newSweeping(t, sweepSettings())
	time.Sleep(shortLease + 100*time.Millisecond)
	return s
}

func (s *sweeping) sweep() {
	s.t.Helper()
	if err := s.sweeper.Sweep(context.Background()); err != nil {
		s.t.Fatal(err)
	}
}

// held keeps a claimed job's lease running, whatever the test's lease length.
func (s *sweeping) held(name string) *jobs.Claim {
	s.t.Helper()
	c := s.claimed(name)
	s.exec("UPDATE jobs SET lease_expires_at = now() + interval '1 hour' WHERE scan_id = $1", c.ScanID)
	return c
}

func (s *sweeping) set(scanID, assignment string) {
	s.t.Helper()
	s.exec("UPDATE jobs SET "+assignment+" WHERE scan_id = $1", scanID)
}

const (
	leaseExpired = "lease_expires_at = now() - interval '1 second'"
	overdue      = "abandon_at = now() - interval '1 second'"
	unwanted     = "last_requested_at = now() - interval '1 hour 1 second'"
	lastAttempt  = "attempt = 3"
)

func decoded(t *testing.T, j jobs.Job) result.Result {
	t.Helper()
	var r result.Result
	if err := json.Unmarshal(j.Result, &r); err != nil {
		t.Fatalf("result %q: %v", j.Result, err)
	}
	return r
}

// @spec JOB-SWEEP-003, JOB-SWEEP-004, JOB-SWEEP-006, JOB-SWEEP-007, JOB-SWEEP-008
// @spec JOB-SWEEP-009, JOB-SWEEP-010
func TestWhatTheSweeperDoes(t *testing.T) {
	for name, c := range map[string]struct {
		running bool
		changes []string
		state   jobs.State
		gap     result.GapCode // when ended
		requeue bool
	}{
		"a queued job":                    {state: jobs.Queued},
		"queued, just within its age":     {changes: []string{"last_requested_at = now() - interval '59 minutes'"}, state: jobs.Queued},
		"queued, past its age":            {changes: []string{unwanted}, state: jobs.Done, gap: result.GapScanTimeout},
		"queued and delayed, past it":     {changes: []string{unwanted, "not_before = now() + interval '1 minute'"}, state: jobs.Done, gap: result.GapScanTimeout},
		"a running job":                   {running: true, state: jobs.Running},
		"running past its age":            {running: true, changes: []string{unwanted}, state: jobs.Running},
		"its lease expired":               {running: true, changes: []string{leaseExpired}, state: jobs.Queued, requeue: true},
		"overdue, though renewing":        {running: true, changes: []string{overdue}, state: jobs.Queued, requeue: true},
		"abandoned on its second attempt": {running: true, changes: []string{leaseExpired, "attempt = 2"}, state: jobs.Queued, requeue: true},
		"abandoned on its last":           {running: true, changes: []string{leaseExpired, lastAttempt}, state: jobs.Done, gap: result.GapInternalError},
		"overdue on its last":             {running: true, changes: []string{overdue, lastAttempt}, state: jobs.Done, gap: result.GapInternalError},
		"abandoned past its age":          {running: true, changes: []string{leaseExpired, unwanted}, state: jobs.Done, gap: result.GapScanTimeout},
		"past its age and its attempts":   {running: true, changes: []string{overdue, unwanted, lastAttempt}, state: jobs.Done, gap: result.GapScanTimeout},
		"last attempt, still working":     {running: true, changes: []string{lastAttempt}, state: jobs.Running},
	} {
		t.Run(name, func(t *testing.T) {
			s := settled(t)
			var id string
			if c.running {
				id = s.held("app").ScanID
			} else {
				id = s.submit(target("app"), "app").ScanID
			}
			for _, change := range c.changes {
				s.set(id, change)
			}
			s.sweep()
			j := s.get(id)
			if j.State != c.state {
				t.Fatalf("state %s, want %s", j.State, c.state)
			}
			if c.gap != "" {
				if gaps := decoded(t, j).Completeness.Gaps; len(gaps) != 1 || gaps[0].Code != c.gap {
					t.Errorf("gaps %+v, want %s", gaps, c.gap)
				}
			}
			requeued := s.logged.events(t, "scan.requeued")
			if c.requeue != (len(requeued) == 1) {
				t.Errorf("requeue lines %v", requeued)
			}
			completed := s.logged.events(t, "scan.completed")
			if (c.gap != "") != (len(completed) == 1) {
				t.Errorf("completion lines %v", completed)
			}
		})
	}
}

// @spec JOB-SWEEP-008, JOB-CLAIM-013, JOB-RETRY-011, OBS-JOB-006, OBS-CORR-008
func TestSweeperRequeue(t *testing.T) {
	s := settled(t)
	s.submit(target("app"), "starter")
	s.submit(target("app"), "joiner")
	c := s.claim()
	if c == nil {
		t.Fatal("nothing to claim")
	}
	if err := s.store.SetStage(t.Context(), c.Held, "catalog"); err != nil {
		t.Fatal(err)
	}
	s.set(c.ScanID, leaseExpired)
	before := s.now()
	s.sweep()
	j := s.get(c.ScanID)
	if j.State != jobs.Queued || j.Token != "" || j.Attempt != 1 {
		t.Errorf("job %+v", j)
	}
	if j.LastQueuedAt.Before(before) || j.NotBefore.Sub(j.LastQueuedAt) != 5*time.Second {
		t.Errorf("queued %v, claimable %v later", j.LastQueuedAt, j.NotBefore.Sub(j.LastQueuedAt))
	}
	refused(t, s.db, c.Held, "taken by the sweeper")
	lines := s.logged.events(t, "scan.requeued")
	if len(lines) != 1 {
		t.Fatalf("lines %v", lines)
	}
	for field, want := range map[string]any{
		"scan_id": c.ScanID, "correlation_id": "starter", "attempt": float64(1),
		"reason_code": "LEASE_EXPIRED", "stage": "catalog",
	} {
		if lines[0][field] != want {
			t.Errorf("%s = %v, want %v", field, lines[0][field], want)
		}
	}
}

// @spec JOB-SWEEP-011, JOB-SWEEP-013, JOB-NOSCAN-001, JOB-CLAIM-013, JOB-STORE-004
// @spec OBS-JOB-008, OBS-JOB-009, OBS-JOB-011, OBS-SUM-006, OBS-SUM-007
func TestEndingAJobThatWasTried(t *testing.T) {
	s := settled(t)
	id := s.submit(target("app"), "starter").ScanID
	s.submit(target("app"), "joiner")
	s.age(id, 10*time.Second) // queued ten seconds before its claim
	c := s.claim()
	if c == nil {
		t.Fatal("nothing to claim")
	}
	s.age(id, 20*time.Second)
	s.set(id, overdue)
	s.set(id, lastAttempt)
	claimedAt := s.get(id).ClaimedAt
	s.sweep()

	j := s.get(id)
	if j.State != jobs.Done || j.Token != "" || j.SBOMKey != "" || j.ExpiresAt.Sub(j.EndedAt) != 7*24*time.Hour {
		t.Errorf("job %+v", j)
	}
	r := decoded(t, j)
	notScanned(t, r, result.GapInternalError, versions)
	if r.ScanID != id || r.Image.Digest != target("app").Digest || r.Image.RequestedReference != target("app").Reference {
		t.Errorf("image %+v", r.Image)
	}
	if !r.StartedAt.Equal(claimedAt) || !r.CompletedAt.Equal(j.EndedAt) {
		t.Errorf("started %v, completed %v; claimed %v, ended %v", r.StartedAt, r.CompletedAt, claimedAt, j.EndedAt)
	}
	refused(t, s.db, c.Held, "ended by the sweeper")

	lines := s.logged.events(t, "scan.completed")
	if len(lines) != 2 {
		t.Fatalf("lines %v", lines)
	}
	for i, want := range []struct {
		correlation string
		primary     bool
	}{{"starter", true}, {"joiner", false}} {
		line := lines[i]
		if line["correlation_id"] != want.correlation || line["primary"] != want.primary || line["shared"] != true ||
			line["caller"] != "pipeline-"+want.correlation || line["attempt"] != float64(3) ||
			line["outcome"] != "INDETERMINATE" || line["gap_codes"] != "INTERNAL_ERROR" {
			t.Errorf("line %v", line)
		}
		total, wait := line["duration_total_ms"].(float64), line["duration_queue_wait_ms"].(float64)
		if total < 30_000 || total > 40_000 || wait < 10_000 || wait > 15_000 {
			t.Errorf("total %v, queue wait %v", total, wait)
		}
		for field := range line {
			if strings.HasPrefix(field, "duration_") && field != "duration_total_ms" && field != "duration_queue_wait_ms" {
				t.Errorf("a job the sweeper ended gives %s", field)
			}
		}
	}

	// Once ended, it is left alone.
	s.sweep()
	if len(s.logged.events(t, "scan.completed")) != 2 || !bytes.Equal(s.get(id).Result, j.Result) {
		t.Error("a second sweep ended the job again")
	}
}

// @spec JOB-SWEEP-013, OBS-JOB-012, OBS-SUM-007
func TestEndingAJobThatWaited(t *testing.T) {
	unknown := jobs.ToolVersions{Syft: "unknown", Grype: "unknown", Trivy: "unknown"}
	t.Run("never claimed", func(t *testing.T) {
		s := settled(t)
		id := s.submit(target("app"), "one").ScanID
		s.age(id, 2*time.Hour)
		created := s.get(id).CreatedAt
		s.sweep()
		r := decoded(t, s.get(id))
		notScanned(t, r, result.GapScanTimeout, unknown)
		if !r.StartedAt.Equal(created) {
			t.Errorf("started %v, created %v", r.StartedAt, created)
		}
		line := s.logged.events(t, "scan.completed")[0]
		if line["attempt"] != float64(0) || line["duration_queue_wait_ms"].(float64) < 7_200_000 {
			t.Errorf("line %v", line)
		}
	})
	t.Run("queued again after an attempt", func(t *testing.T) {
		s := settled(t)
		c := s.claimed("app")
		if err := s.store.Requeue(t.Context(), c.Held); err != nil {
			t.Fatal(err)
		}
		s.age(c.ScanID, 2*time.Hour)
		claimedAt := s.get(c.ScanID).ClaimedAt
		s.sweep()
		r := decoded(t, s.get(c.ScanID))
		notScanned(t, r, result.GapScanTimeout, versions)
		if !r.StartedAt.Equal(claimedAt) {
			t.Errorf("started %v, claimed %v", r.StartedAt, claimedAt)
		}
		line := s.logged.events(t, "scan.completed")[0]
		wait := line["duration_queue_wait_ms"].(float64)
		if line["attempt"] != float64(1) || wait < 7_200_000 || wait > 7_210_000 {
			t.Errorf("line %v", line)
		}
	})
}

// @spec JOB-SWEEP-002
func TestSweepersAtOneMoment(t *testing.T) {
	s := settled(t)
	const jobCount = 30
	for i := range jobCount {
		id := s.submit(target(strings.Repeat("a", i+1)), "x").ScanID
		s.set(id, unwanted)
	}
	var wait sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		sweeper := jobs.NewSweeper(s.store, s.log)
		wait.Go(func() { errs[i] = sweeper.Sweep(context.Background()) })
	}
	wait.Wait()
	s.sweep()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	seen := map[any]int{}
	for _, line := range s.logged.events(t, "scan.completed") {
		seen[line["scan_id"]]++
	}
	if len(seen) != jobCount {
		t.Errorf("%d of %d jobs ended", len(seen), jobCount)
	}
	for id, times := range seen {
		if times != 1 {
			t.Errorf("job %v ended %d times", id, times)
		}
	}
}

// @spec JOB-SWEEP-002
func TestSweeperPassesOverALockedJob(t *testing.T) {
	s := settled(t)
	locked := s.submit(target("locked"), "l").ScanID
	free := s.submit(target("free"), "f").ScanID
	s.set(locked, unwanted)
	s.set(free, unwanted)
	tx, err := s.conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), "SELECT 1 FROM jobs WHERE scan_id = $1 FOR UPDATE", locked); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := s.sweeper.Sweep(ctx); err != nil {
		t.Fatalf("the sweep waited or failed: %v", err)
	}
	lines := s.logged.events(t, "scan.completed")
	if len(lines) != 1 || lines[0]["scan_id"] != free {
		t.Errorf("lines %v", lines)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.sweep()
	if s.get(locked).State != jobs.Done {
		t.Error("the job was not ended once free")
	}
}

// A request arriving as the sweeper times a job out either keeps the job alive or
// starts another. It is never given the timeout.
//
// @spec JOB-SWEEP-014, JOB-JOIN-004
func TestSubmittingWhileTheSweeperEnds(t *testing.T) {
	s := settled(t)
	for i := range 40 {
		name := strings.Repeat("b", i+1)
		id := s.submit(target(name), "first").ScanID
		s.set(id, unwanted)
		var late jobs.Submission
		var submitErr, sweepErr error
		var wait sync.WaitGroup
		wait.Go(func() { sweepErr = s.sweeper.Sweep(context.Background()) })
		wait.Go(func() { late, submitErr = s.store.Submit(context.Background(), target(name), requester("late")) })
		wait.Wait()
		if err := errors.Join(sweepErr, submitErr); err != nil {
			t.Fatal(err)
		}
		state := s.get(id).State
		if joined := late.ScanID == id; joined != (state == jobs.Queued) {
			t.Fatalf("joined %v, but the job is %s", joined, state)
		}
	}
}

// A new sweeper does not yet take an expired lease for abandonment; what does not
// depend on a lease it does at once.
//
// @spec JOB-SWEEP-005
func TestSweeperWaitsAfterStarting(t *testing.T) {
	settings := jobs.DefaultSettings() // a lease of a minute, longer than the test
	s := newSweeping(t, settings)
	expired := s.held("expired")
	s.set(expired.ScanID, leaseExpired)
	late := s.held("late")
	s.set(late.ScanID, overdue)
	old := s.submit(target("old"), "o").ScanID
	s.set(old, unwanted)
	s.sweep()
	if got := s.get(expired.ScanID).State; got != jobs.Running {
		t.Errorf("a new sweeper took an expired lease: %s", got)
	}
	if s.get(late.ScanID).State != jobs.Queued || s.get(old).State != jobs.Done {
		t.Errorf("overdue %s, old %s", s.get(late.ScanID).State, s.get(old).State)
	}
}

// proxy stands between a store and its database, so that a test can cut them off.
type proxy struct {
	mu       sync.Mutex
	down     bool
	open     []net.Conn
	listener net.Listener
}

func newProxy(t *testing.T, to string) *proxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{listener: listener}
	t.Cleanup(func() { _ = listener.Close(); p.setDown(true) })
	go func() {
		for {
			from, err := listener.Accept()
			if err != nil {
				return
			}
			onward, err := net.Dial("tcp", to)
			p.mu.Lock()
			if err != nil || p.down {
				_ = from.Close()
				if onward != nil {
					_ = onward.Close()
				}
				p.mu.Unlock()
				continue
			}
			p.open = append(p.open, from, onward)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(onward, from); _ = onward.Close() }()
			go func() { _, _ = io.Copy(from, onward); _ = from.Close() }()
		}
	}()
	return p
}

func (p *proxy) setDown(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
	if down {
		for _, c := range p.open {
			_ = c.Close()
		}
		p.open = nil
	}
}

// through is a store on the test's database that can be cut off from it.
func through(t *testing.T, d *db, settings jobs.Settings) (*jobs.Store, *proxy) {
	t.Helper()
	u, err := url.Parse(d.url)
	if err != nil {
		t.Fatal(err)
	}
	p := newProxy(t, u.Host)
	u.Host = p.listener.Addr().String()
	store, err := jobs.Open(t.Context(), u.String(), settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store, p
}

// @spec JOB-SWEEP-005
func TestSweeperWaitsAfterAnOutage(t *testing.T) {
	s := newSweeping(t, sweepSettings())
	store, p := through(t, s.db, sweepSettings())
	sweeper := jobs.NewSweeper(store, s.log)
	time.Sleep(shortLease + 100*time.Millisecond)
	if err := sweeper.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.setDown(true)
	if err := sweeper.Sweep(t.Context()); err == nil {
		t.Fatal("a sweep without a database succeeded")
	}
	p.setDown(false)
	c := s.held("app")
	s.set(c.ScanID, leaseExpired)
	if err := sweeper.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.get(c.ScanID).State; got != jobs.Running {
		t.Fatalf("taken at once after the outage: %s", got)
	}
	time.Sleep(shortLease + 100*time.Millisecond)
	if err := sweeper.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := s.get(c.ScanID).State; got != jobs.Queued {
		t.Errorf("not taken after the wait: %s", got)
	}
}

// @spec JOB-STORE-005, JOB-RETRY-010, OBS-JOB-007
func TestSweeperResultTheDatabaseRefuses(t *testing.T) {
	s := settled(t)
	s.exec("ALTER TABLE jobs ADD CONSTRAINT test_size CHECK (octet_length(result) < 8)")
	id := s.submit(target("app"), "starter").ScanID
	s.submit(target("app"), "joiner")
	s.set(id, unwanted)
	s.sweep()
	if j := s.get(id); j.State != jobs.Failed || j.Result != nil || j.Token != "" {
		t.Errorf("job %+v", j)
	}
	lines := s.logged.events(t, "scan.failed")
	if len(lines) != 2 || lines[0]["reason_code"] != "RESULT_REFUSED" || lines[0]["primary"] != true {
		t.Errorf("failed lines %v", lines)
	}
	if got := s.logged.events(t, "scan.completed"); len(got) != 0 {
		t.Errorf("completion lines %v", got)
	}
}

// @spec JOB-KEEP-003
func TestSweeperDeletesExpiredJobs(t *testing.T) {
	s := settled(t)
	end := func(name string, fail bool) string {
		c := s.held(name)
		var err error
		if fail {
			_, err = s.store.Fail(t.Context(), c.Held)
		} else {
			_, err = s.store.Deliver(t.Context(), c.Held, []byte("{}"), "sboms/"+name)
		}
		if err != nil {
			t.Fatal(err)
		}
		return c.ScanID
	}
	done, failed, kept := end("done", false), end("failed", true), end("kept", false)
	queued := s.submit(target("queued"), "q").ScanID
	s.age(done, 7*24*time.Hour+time.Second)
	s.age(failed, 7*24*time.Hour+time.Second)
	s.age(kept, 7*24*time.Hour-time.Minute)
	s.sweep()
	for id, want := range map[string]int{done: 0, failed: 0, kept: 1, queued: 1} {
		for _, table := range []string{"jobs", "requests"} {
			var rows int
			if err := s.conn.QueryRow(t.Context(), "SELECT count(*) FROM "+table+" WHERE scan_id = $1", id).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if rows != want {
				t.Errorf("%s rows for %s: %d, want %d", table, id, rows, want)
			}
		}
	}
}

// @spec JOB-SWEEP-001, OBS-DATA-007
func TestSweeperRunsAtItsInterval(t *testing.T) {
	settings := sweepSettings()
	settings.Sweep = 50 * time.Millisecond
	s := newSweeping(t, settings)
	store, p := through(t, s.db, settings)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		jobs.NewSweeper(store, s.log).Run(ctx)
	}()
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("never: %s", what)
			}
		}
	}
	for _, name := range []string{"first", "second"} {
		id := s.submit(target(name), name).ScanID
		s.set(id, unwanted)
		eventually(name+" job ended", func() bool { return s.get(id).State == jobs.Done })
	}
	p.setDown(true)
	eventually("the lost database logged", func() bool {
		for _, line := range s.logged.events(t, "dependency.failed") {
			if line["dependency"] == "postgres" && line["error_code"] == "JOB_STORE_UNAVAILABLE" {
				return true
			}
		}
		return false
	})
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("it did not stop")
	}
}
