package worker_test

import (
	"context"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec OBS-JOB-001, OBS-CORR-008
func TestAWorkerLogsWhenItTakesAJobWithTheStartersCorrelationID(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullFailed) // so that stages, a requeue, and a second attempt are logged
	id := r.submit("a", "corr-start")
	r.submit("a", "corr-join")
	r.start()
	r.waitForState(id, jobs.Done)

	started := r.events("scan.started")
	if len(started) != 3 {
		t.Fatalf("%d scan.started lines, want one for each attempt", len(started))
	}
	for i, e := range started {
		if e["attempt"] != float64(i+1) || e["node"] != "node-1" || e["duration_queue_wait_ms"] == nil {
			t.Errorf("scan.started %v lacks attempt %d, the node, or the queue wait", e, i+1)
		}
	}
	for _, event := range []string{"scan.started", "stage.completed", "scan.requeued"} {
		lines := r.events(event)
		if len(lines) == 0 {
			t.Errorf("no %s lines", event)
		}
		for _, e := range lines {
			if e["correlation_id"] != "corr-start" || e["scan_id"] != id {
				t.Errorf("%s line %v lacks the starter's correlation ID or the scan ID", event, e)
			}
		}
	}
}

// @spec OBS-JOB-002, OBS-JOB-003, OBS-JOB-004
func TestEveryStageThatRunsIsLoggedAndNoOtherIs(t *testing.T) {
	t.Run("a scan that ran", func(t *testing.T) {
		r := newRig(t)
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		for _, stage := range []string{"pull", "merge", "sbom_store", "result_store"} {
			lines := r.stageEvents(stage)
			if len(lines) != 1 {
				t.Errorf("%d stage.completed lines for %s, want 1", len(lines), stage)
				continue
			}
			e := lines[0]
			if e["status"] != "SUCCEEDED" || e["attempt"] != float64(1) || e["duration_ms"] == nil || e["level"] != "info" {
				t.Errorf("%s logged as %v", stage, e)
			}
		}
	})
	t.Run("a pull that failed", func(t *testing.T) {
		r := newRig(t)
		r.pullFails(worker.PullNotFound)
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		pull := r.stageEvents("pull")
		if len(pull) != 1 || pull[0]["status"] != "FAILED" || pull[0]["level"] != "warn" || pull[0]["error_code"] == nil {
			t.Errorf("pull logged as %v, want a warning that failed, with an error code", pull)
		}
		for _, stage := range []string{"catalog", "scanner", "sbom_store"} {
			if n := len(r.stageEvents(stage)); n != 0 {
				t.Errorf("%d stage.completed lines for %s, which did not run", n, stage)
			}
		}
	})
	t.Run("a pull that timed out", func(t *testing.T) {
		r := newRig(t, func(r *rig) { r.settings.AttemptLimit = 300 * time.Millisecond })
		r.puller.pull = func(ctx context.Context, _ jobs.Target, _ string) error { <-ctx.Done(); return ctx.Err() }
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		if pull := r.stageEvents("pull"); len(pull) != 1 || pull[0]["status"] != "TIMED_OUT" {
			t.Errorf("pull logged as %v, want TIMED_OUT", pull)
		}
	})
}

// @spec JOB-LOG-001, OBS-DATA-007
func TestFailedStoringStagesAndTheirDependenciesAreLogged(t *testing.T) {
	t.Run("the SBOM store", func(t *testing.T) {
		r := newRig(t)
		r.sboms.put = func(context.Context, string, []byte) error { return errUnavailable }
		id := r.submit("a", "1")
		r.start()
		r.waitForState(id, jobs.Done)
		stage := r.stageEvents("sbom_store")
		if len(stage) != 1 || stage[0]["status"] != "FAILED" || stage[0]["error_code"] != "STORAGE_UNAVAILABLE" {
			t.Errorf("sbom_store logged as %v, want FAILED with STORAGE_UNAVAILABLE", stage)
		}
		failed := r.events("dependency.failed")
		if len(failed) == 0 || failed[0]["dependency"] != "s3" {
			t.Errorf("dependency.failed lines %v, want one naming s3", failed)
		}
	})
	t.Run("the job store", func(t *testing.T) {
		r := newRig(t)
		r.jobs.onDeliver = func(context.Context, jobs.Held, func() (jobs.Ending, error)) (jobs.Ending, error) {
			return jobs.Ending{}, errUnavailable
		}
		r.submit("a", "1")
		r.start()
		r.waitFor("a result_store stage", func() bool { return len(r.stageEvents("result_store")) > 0 })
		stage := r.stageEvents("result_store")[0]
		if stage["status"] != "FAILED" || stage["error_code"] != "JOB_STORE_UNAVAILABLE" {
			t.Errorf("result_store logged as %v, want FAILED with JOB_STORE_UNAVAILABLE", stage)
		}
		failed := r.events("dependency.failed")
		if len(failed) == 0 || failed[0]["dependency"] != "postgres" {
			t.Errorf("dependency.failed lines %v, want one naming postgres", failed)
		}
	})
}

// @spec OBS-JOB-008, OBS-SUM-006, OBS-SUM-007
func TestAStoredResultIsLoggedOnceForEachRequest(t *testing.T) {
	r := newRig(t)
	id := r.submit("a", "shared")
	r.submit("a", "shared") // a second request that has the same correlation ID
	r.exec("UPDATE jobs SET created_at = created_at - interval '5 seconds' WHERE scan_id = $1", id)
	r.start()
	r.waitForState(id, jobs.Done)
	r.waitFor("both lines", func() bool { return len(r.events("scan.completed")) >= 2 })
	settle()
	lines := r.events("scan.completed")
	if len(lines) != 2 {
		t.Fatalf("%d scan.completed lines, want 2", len(lines))
	}
	primaries := 0
	for _, e := range lines {
		if e["primary"] == true {
			primaries++
		}
		if e["duration_total_ms"].(float64) < 5000 {
			t.Errorf("total %v ms, want it counted from the job's creation, 5s ago", e["duration_total_ms"])
		}
		if e["duration_queue_wait_ms"].(float64) >= 5000 {
			t.Errorf("queue wait %v ms, want it counted from the job's last queueing", e["duration_queue_wait_ms"])
		}
		for _, field := range []string{"duration_pull_ms", "duration_merge_ms", "duration_sbom_store_ms", "duration_catalog_ms", "duration_scanner_grype_ms", "duration_scanner_trivy_ms"} {
			if e[field] == nil {
				t.Errorf("scan.completed lacks %s for a scan in which that stage ran", field)
			}
		}
		if e["duration_catalog_ms"] != float64(30) || e["duration_scanner_grype_ms"] != float64(20) {
			t.Errorf("catalog and scanner durations are %v and %v, want what the scan reported", e["duration_catalog_ms"], e["duration_scanner_grype_ms"])
		}
	}
	if primaries != 1 {
		t.Errorf("%d primary lines, want 1", primaries)
	}
}

// @spec OBS-SUM-007
func TestStageDurationsOfStagesThatDidNotRunAreLeftOut(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullNotFound)
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	r.waitFor("a line", func() bool { return len(r.events("scan.completed")) >= 1 })
	e := r.events("scan.completed")[0]
	for _, field := range []string{"duration_catalog_ms", "duration_sbom_store_ms", "duration_scanner_grype_ms", "duration_scanner_trivy_ms"} {
		if _, ok := e[field]; ok {
			t.Errorf("scan.completed has %s for a stage that did not run", field)
		}
	}
	if e["duration_pull_ms"] == nil {
		t.Error("scan.completed lacks the duration of the pull, which ran")
	}
}
