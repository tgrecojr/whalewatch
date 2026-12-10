package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/result"
)

func (d *db) count(sql string, args ...any) int {
	d.t.Helper()
	var n int
	if err := d.conn.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n
}

// @spec JOB-QUEUE-001, JOB-QUEUE-003, JOB-QUEUE-004
func TestAFullQueueRefusesNewJobsAndStillAttaches(t *testing.T) {
	settings := jobs.DefaultSettings()
	settings.QueueLimit = 2
	d := newStoreWith(t, settings)
	first := d.submit(target("one"), "a")
	d.submit(target("two"), "b")

	_, err := d.store.Submit(t.Context(), target("three"), requester("c"))
	if !errors.Is(err, jobs.ErrQueueFull) {
		t.Fatalf("a third job in a queue of two: %v, want ErrQueueFull", err)
	}
	if jobsN, requests := d.count("SELECT count(*) FROM jobs"), d.count("SELECT count(*) FROM requests"); jobsN != 2 || requests != 2 {
		t.Errorf("a refusal left %d jobs and %d requests, want 2 and 2", jobsN, requests)
	}

	// A request for work already queued adds no work.
	attached, err := d.store.Submit(t.Context(), target("one"), requester("d"))
	if err != nil || attached.Created || attached.ScanID != first.ScanID {
		t.Errorf("attaching to a job in a full queue: %+v, %v", attached, err)
	}

	// The limit is on what waits: a job a worker has taken makes room.
	if d.claim() == nil {
		t.Fatal("nothing to claim")
	}
	if _, err := d.store.Submit(t.Context(), target("three"), requester("c")); err != nil {
		t.Errorf("after a job was claimed: %v", err)
	}
}

// @spec JOB-QUEUE-002, JOB-QUEUE-003, JOB-QUEUE-004, JOB-QUEUE-005
func TestACallerHasAShareOfTheUnendedJobs(t *testing.T) {
	settings := jobs.DefaultSettings()
	settings.CallerShare = 2
	d := newStoreWith(t, settings)
	as := func(caller, correlation string) jobs.Requester {
		return jobs.Requester{CorrelationID: correlation, CorrelationSource: "gateway", Caller: caller}
	}
	submit := func(name string, by jobs.Requester) (jobs.Submission, error) {
		return d.store.Submit(t.Context(), target(name), by)
	}
	one, err := submit("one", as("greedy", "1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := submit("two", as("greedy", "2")); err != nil {
		t.Fatal(err)
	}
	if got := d.count("SELECT count(*) FROM jobs WHERE started_by = 'greedy'"); got != 2 {
		t.Errorf("%d jobs record that greedy started them, want 2", got)
	}

	if _, err := submit("three", as("greedy", "3")); !errors.Is(err, jobs.ErrCallerShare) {
		t.Fatalf("a third job for a caller with a share of two: %v, want ErrCallerShare", err)
	}
	if jobsN, requests := d.count("SELECT count(*) FROM jobs"), d.count("SELECT count(*) FROM requests"); jobsN != 2 || requests != 2 {
		t.Errorf("a refusal left %d jobs and %d requests, want 2 and 2", jobsN, requests)
	}

	// Another caller is not held to it, and a job that caller started is not
	// counted against one who attaches to it.
	other, err := submit("three", as("modest", "4"))
	if err != nil {
		t.Fatalf("another caller: %v", err)
	}
	attached, err := submit("three", as("greedy", "5"))
	if err != nil || attached.Created || attached.ScanID != other.ScanID {
		t.Errorf("attaching at the share: %+v, %v", attached, err)
	}

	// A running job still counts, and an ended one does not.
	c := d.claim()
	if c == nil || c.ScanID != one.ScanID {
		t.Fatalf("claimed %+v, want %s", c, one.ScanID)
	}
	if _, err := submit("four", as("greedy", "6")); !errors.Is(err, jobs.ErrCallerShare) {
		t.Errorf("with one job running and one queued: %v, want ErrCallerShare", err)
	}
	if _, err := d.store.Fail(t.Context(), c.Held); err != nil {
		t.Fatal(err)
	}
	if _, err := submit("four", as("greedy", "6")); err != nil {
		t.Errorf("after one of its jobs ended: %v", err)
	}
}

// @spec JOB-JOIN-006
func TestAJobRecordsAThousandRequestsAndNoMore(t *testing.T) {
	d := newStore(t)
	first := d.submit(target("app"), "starter")
	d.exec(`INSERT INTO requests (scan_id, correlation_id, correlation_source, caller, started)
		SELECT $1, 'filler-' || n, 'gateway', 'filler', false FROM generate_series(1, 998) AS n`, first.ScanID)
	last := d.submit(target("app"), "the-thousandth")
	if got := d.count("SELECT count(*) FROM requests WHERE scan_id = $1", first.ScanID); got != 1000 {
		t.Fatalf("%d requests recorded, want 1000", got)
	}
	d.age(first.ScanID, 10*time.Minute)
	before := d.now()
	over := d.submit(target("app"), "one-more")
	if over.Created || over.ScanID != first.ScanID || last.ScanID != first.ScanID {
		t.Errorf("the request over the limit was given %+v, want job %s", over, first.ScanID)
	}
	if got := d.count("SELECT count(*) FROM requests WHERE scan_id = $1", first.ScanID); got != 1000 {
		t.Errorf("%d requests recorded, want 1000", got)
	}
	if j := d.get(first.ScanID); j.LastRequestedAt.Before(before) {
		t.Errorf("the arrival was not recorded as the job's latest")
	}
}

// @spec JOB-STORE-018
func TestAResultLargerThanIsKeptIsRefusedUnsent(t *testing.T) {
	settings := jobs.DefaultSettings()
	settings.ResultLimit = 16
	d := newStoreWith(t, settings)
	c := d.claimed("app")
	_, err := d.store.Deliver(t.Context(), c.Held, []byte(`{"findings":[1,2,3]}`), "")
	if !errors.Is(err, jobs.ErrResultTooLarge) || !errors.Is(err, jobs.ErrResultRefused) {
		t.Fatalf("a result of 20 bytes with a limit of 16: %v, want ErrResultTooLarge, which is an ErrResultRefused", err)
	}
	if j := d.get(c.ScanID); j.State != jobs.Running || j.Result != nil {
		t.Errorf("the job after a refusal: %s", j.State)
	}
	if _, err := d.store.Deliver(t.Context(), c.Held, []byte(`{"findings":[]}`), ""); err != nil {
		t.Errorf("a result within the limit: %v", err)
	}
}

// A result the database refuses for its content is not one that is too large.
//
// @spec JOB-RETRY-010
func TestAResultRefusedForItsContentIsNotTooLarge(t *testing.T) {
	d := newStore(t)
	d.exec("ALTER TABLE jobs ADD CONSTRAINT test_content CHECK (result IS NULL OR get_byte(result, 0) <> 120)")
	c := d.claimed("app")
	_, err := d.store.Deliver(t.Context(), c.Held, []byte("x"), "")
	if !errors.Is(err, jobs.ErrResultRefused) || errors.Is(err, jobs.ErrResultTooLarge) {
		t.Errorf("a result the database refuses: %v, want ErrResultRefused and not ErrResultTooLarge", err)
	}
}

// @spec JOB-RETRY-014, RESULT-GAP-027
func TestAResultWithoutItsFindingsKeepsWhatItConcluded(t *testing.T) {
	whole := result.Result{
		SchemaVersion: "1", ScanID: "id", Outcome: result.OutcomeVulnerable,
		Completeness: result.Completeness{Status: result.Complete, Gaps: []result.Gap{{
			Code: result.GapCatalogIncomplete, Component: "syft", PackageCount: 2,
			Packages:  []result.PackageRef{{Name: "a"}, {Name: "b"}},
			ItemCount: 3, Items: []result.UnreadPath{{Path: "/x", Reason: "r"}, {Path: "/y", Reason: "r"}, {Path: "/z", Reason: "r"}},
		}}, ExemptionCount: 1, Exemptions: []result.Exemption{{Reason: "GO_MAIN_MODULE"}}},
		FindingCount: 2, FindingCounts: map[string]int{"HIGH": 2},
		Findings: []result.Finding{{ID: "CVE-1"}, {ID: "CVE-2"}},
	}
	got := jobs.WithoutFindings(whole)
	if got.Outcome != whole.Outcome || got.FindingCount != 2 || got.FindingCounts["HIGH"] != 2 || got.ScanID != "id" {
		t.Errorf("what the scan concluded changed: %+v", got)
	}
	if got.Findings == nil || len(got.Findings) != 0 {
		t.Errorf("findings %v, want an empty list", got.Findings)
	}
	if got.Completeness.Status != result.Incomplete {
		t.Errorf("completeness %s, want INCOMPLETE", got.Completeness.Status)
	}
	gaps := got.Completeness.Gaps
	if len(gaps) != 2 || gaps[0].Code != result.GapCatalogIncomplete || gaps[0].PackageCount != 2 || gaps[0].ItemCount != 3 ||
		len(gaps[0].Packages) != 0 || len(gaps[0].Items) != 0 {
		t.Fatalf("gaps %+v, want the scan's gap with its counts and without its packages or items, and one more", gaps)
	}
	if added := gaps[1]; added.Code != result.GapResultTooLarge || added.Component != "result_store" || added.Retry != result.RetryWillNotHelp ||
		!strings.Contains(added.Detail, "2 findings") {
		t.Errorf("the added gap %+v", added)
	}
	// The other sections are as they were.
	if got.Completeness.ExemptionCount != 1 || len(got.Completeness.Exemptions) != 1 {
		t.Errorf("the exemptions changed: %+v", got.Completeness)
	}
	// The result given is not changed by it.
	if len(whole.Findings) != 2 || len(whole.Completeness.Gaps) != 1 || len(whole.Completeness.Gaps[0].Packages) != 2 || len(whole.Completeness.Gaps[0].Items) != 3 {
		t.Errorf("the whole result was changed: %+v", whole)
	}
}

// @spec JOB-SWEEP-009
func TestAJobIsPastItsAgeAtTheCeilingWhoeverStillAsks(t *testing.T) {
	s := settled(t)
	asked := s.submit(target("asked-for"), "a").ScanID
	s.set(asked, "created_at = now() - interval '3 hours 1 second'") // and requested just now
	young := s.submit(target("young"), "b").ScanID
	s.set(young, "created_at = now() - interval '2 hours 59 minutes'")
	if c := s.claim(); c == nil || c.ScanID != young {
		t.Fatalf("claimed %+v, want only the job within the ceiling, %s", c, young)
	}
	s.sweep()
	j := s.get(asked)
	if j.State != jobs.Done {
		t.Fatalf("a job past the ceiling is %s, want DONE", j.State)
	}
	if gaps := decoded(t, j).Completeness.Gaps; len(gaps) != 1 || gaps[0].Code != result.GapScanTimeout {
		t.Errorf("gaps %+v, want SCAN_TIMEOUT", gaps)
	}
}

// @spec JOB-SWEEP-016
func TestAPassSettlesFiveHundredJobsEarliestFirst(t *testing.T) {
	s := settled(t)
	ids := make([]string, 501)
	for i := range ids {
		ids[i] = s.submit(target(fmt.Sprintf("app-%03d", i)), "r").ScanID
		// In the order they were made, whatever the clock's resolution.
		s.exec("UPDATE jobs SET created_at = now() - make_interval(secs => $2) WHERE scan_id = $1", ids[i], 1000-i)
	}
	s.exec("UPDATE jobs SET " + unwanted)
	s.sweep()
	if got := s.count("SELECT count(*) FROM jobs WHERE state = 'DONE'"); got != 500 {
		t.Fatalf("one pass ended %d jobs, want 500", got)
	}
	if j := s.get(ids[500]); j.State != jobs.Queued {
		t.Errorf("the job left for the next pass is not the latest created: it is %s", j.State)
	}
	s.sweep()
	if got := s.count("SELECT count(*) FROM jobs WHERE state = 'DONE'"); got != 501 {
		t.Errorf("two passes ended %d jobs, want 501", got)
	}
}

// A pass that runs out of time over work it could do has not lost the database,
// and goes on taking expired leases at once.
//
// @spec JOB-SWEEP-015
func TestASlowPassHasNotLostTheDatabase(t *testing.T) {
	s := settled(t)
	s.sweep()
	// Another session holds the row a pass ends with, so the pass waits on it.
	s.exec("UPDATE queue_report SET reported_at = '-infinity'")
	holder := connect(t, s.url)
	if _, err := holder.Exec(t.Context(), "BEGIN; UPDATE queue_report SET reported_at = '-infinity'"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	err := s.sweeper.Sweep(short)
	cancel()
	if err == nil {
		t.Fatal("a pass that could not finish in its time succeeded")
	}
	if _, err := holder.Exec(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	c := s.held("app")
	s.set(c.ScanID, leaseExpired)
	s.sweep()
	if got := s.get(c.ScanID).State; got != jobs.Queued {
		t.Errorf("after a slow pass an expired lease was not taken at once: the job is %s", got)
	}
}

// One job's failure does not hide that the database was lost at a later one.
//
// @spec JOB-SWEEP-015
func TestARefusedJobDoesNotHideALostDatabase(t *testing.T) {
	s := settled(t)
	s.sweep()
	first := s.submit(target("first"), "a").ScanID
	s.set(first, unwanted+", created_at = now() - interval '2 hours'")
	second := s.submit(target("second"), "b").ScanID
	s.set(second, unwanted)
	// The database refuses what the sweeper does to the first job, and the
	// session ends under it at the second.
	s.exec(`CREATE FUNCTION trouble() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF OLD.reference LIKE '%first%' THEN
				RAISE EXCEPTION 'not this one' USING ERRCODE = '22000';
			END IF;
			PERFORM pg_terminate_backend(pg_backend_pid());
			RETURN NEW;
		END $$`)
	s.exec("CREATE TRIGGER trouble BEFORE UPDATE ON jobs FOR EACH ROW EXECUTE FUNCTION trouble()")
	if err := s.sweeper.Sweep(t.Context()); err == nil {
		t.Fatal("a pass in which both jobs failed succeeded")
	}
	s.exec("DROP TRIGGER trouble ON jobs")

	c := s.held("third")
	s.set(c.ScanID, leaseExpired)
	s.sweep()
	if got := s.get(c.ScanID).State; got != jobs.Running {
		t.Errorf("an expired lease was taken at once after the database was lost: the job is %s", got)
	}
}

// @spec JOB-QUEUE-006, OBS-DATA-014
func TestOneSweeperLogsTheQueuesDepthInEachInterval(t *testing.T) {
	s := settled(t)
	other := jobs.NewSweeper(s.store, s.log)
	s.held("running")
	old := s.submit(target("old"), "a").ScanID
	s.submit(target("new"), "b")
	s.exec("UPDATE jobs SET created_at = now() - interval '10 minutes' WHERE scan_id = $1", old)

	for range 3 {
		s.sweep()
		if err := other.Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	lines := s.logged.events(t, "queue.depth")
	if len(lines) != 1 {
		t.Fatalf("%d queue.depth lines from two sweepers in one interval, want 1: %v", len(lines), lines)
	}
	line := lines[0]
	if line["queued"] != float64(2) || line["running"] != float64(1) {
		t.Errorf("queued %v, running %v; want 2 and 1", line["queued"], line["running"])
	}
	if waited, _ := line["duration_oldest_queued_ms"].(float64); waited < 600_000 || waited > 660_000 {
		t.Errorf("the oldest queued job has waited %v ms, want ten minutes", line["duration_oldest_queued_ms"])
	}
	if line["level"] != "info" {
		t.Errorf("level %v", line["level"])
	}

	// The next interval.
	s.exec("UPDATE queue_report SET reported_at = now() - interval '1 minute'")
	s.exec("UPDATE jobs SET state = 'DONE', result = '{}', ended_at = now(), expires_at = now() + interval '1 day' WHERE state = 'QUEUED'")
	s.sweep()
	if err := other.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	lines = s.logged.events(t, "queue.depth")
	if len(lines) != 2 {
		t.Fatalf("%d queue.depth lines after a second interval, want 2", len(lines))
	}
	if lines[1]["queued"] != float64(0) || lines[1]["duration_oldest_queued_ms"] != float64(0) {
		t.Errorf("an empty queue logged as %v", lines[1])
	}
}
