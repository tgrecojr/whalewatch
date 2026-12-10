package logging_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// @spec OBS-LINE-003, OBS-LINE-004
func TestCommonFields(t *testing.T) {
	log, out := newLogger()
	log.ServiceStarted()
	line := only(t, out)
	fields(t, line)
	want(t, line, map[string]any{
		"ts": "2026-12-08T19:03:05.123456789Z", "level": "info", "event": "service.started",
		"log_schema": 1, "service": "worker", "version": "1.2.3", "instance": "worker-7",
	})
}

// Every catalog event writes exactly its listed fields at its level.
//
// @spec OBS-LINE-007
func TestCatalog(t *testing.T) {
	boom := context.DeadlineExceeded
	scan := []string{"correlation_id", "scan_id"}
	f := func(names ...string) []string { return names }
	submission := logging.SubmissionEvent{
		Request: starter, ScanID: scanID, Image: image,
		Reference: "registry.example.com/team/app:1.4.2", Resolve: 12 * time.Millisecond,
	}
	completed := logging.ScanCompletedEvent{
		ScanID: scanID, Image: image, Started: starter, Attempt: 1,
		Result: result.Result{
			Outcome:      result.OutcomeNoKnownVulnerabilities,
			Completeness: result.Completeness{Status: result.Complete},
			Snapshot:     result.Snapshot{Status: "PINNED", ID: "snap-1"},
		},
		Total: time.Second, QueueWait: time.Millisecond,
		Pull: ms(1), Catalog: ms(2), Merge: ms(3), SBOMStore: ms(4),
		Scanners: map[logging.Scanner]time.Duration{logging.ScannerGrype: 5 * time.Millisecond, logging.ScannerTrivy: 6 * time.Millisecond},
	}

	cases := []struct {
		event, level string
		emit         func(*logging.Logger)
		fields       [][]string
	}{
		{"request.completed", "info", func(l *logging.Logger) {
			l.RequestCompleted(logging.RequestCompletedEvent{Request: starter, Method: "GET", Route: "/scans/{id}", Status: 200, ScanID: scanID})
		}, [][]string{request, f("method", "route", "status_code", "duration_ms", "scan_id")}},
		{"auth.rejected", "warn", func(l *logging.Logger) {
			l.AuthRejected(logging.AuthRejectedEvent{Request: starter, Reason: logging.ReasonUnknown, ScanID: scanID, Reference: "registry.example.com/team/app:1"})
		}, [][]string{request, f("reason_code", "scan_id", "requested_reference")}},
		{"scan.submitted", "info", func(l *logging.Logger) { l.ScanSubmitted(submission) },
			[][]string{request, imageF, f("scan_id", "requested_reference", "duration_resolve_ms")}},
		{"scan.attached", "info", func(l *logging.Logger) { l.ScanAttached(submission) },
			[][]string{request, imageF, f("scan_id", "requested_reference", "duration_resolve_ms")}},
		{"scan.rejected", "warn", func(l *logging.Logger) {
			l.ScanRejected(logging.ScanRejectedEvent{Request: starter, Reference: "registry.example.com/team/app:1", Reason: logging.ReasonUnknown, Resolve: ms(9)})
		}, [][]string{request, f("requested_reference", "reason_code", "duration_resolve_ms")}},
		{"result.read", "info", func(l *logging.Logger) {
			l.ResultRead(logging.ResultReadEvent{Request: starter, ScanID: scanID, Outcome: result.OutcomeVulnerable, Completeness: result.Complete})
		}, [][]string{request, f("scan_id", "outcome", "completeness")}},
		{"scan.started", "info", func(l *logging.Logger) {
			l.ScanStarted(logging.ScanStartedEvent{CorrelationID: "c", ScanID: scanID, Image: image, Attempt: 1, Node: "node-1", SnapshotID: "snap-1"})
		}, [][]string{scan, imageF, f("attempt", "node", "snapshot_id", "duration_queue_wait_ms")}},
		{"stage.completed", "warn", func(l *logging.Logger) {
			l.StageCompleted(logging.StageCompletedEvent{
				CorrelationID: "c", ScanID: scanID, Attempt: 1, Stage: logging.StageScanner, Scanner: logging.ScannerGrype,
				Status: result.StatusTimedOut, ErrorCode: logging.ErrorUnknown,
			})
		}, [][]string{scan, f("attempt", "stage", "scanner", "status", "duration_ms", "error_code")}},
		{"scan.completed", "info", func(l *logging.Logger) { l.ScanCompleted(completed) },
			[][]string{request, imageF, f(
				"scan_id", "attempt", "primary", "shared", "outcome", "completeness", "gap_codes", "os_end_of_life",
				"findings_total", "findings_critical", "findings_high", "findings_medium", "findings_low", "findings_negligible", "findings_unknown",
				"snapshot_id", "duration_total_ms", "duration_queue_wait_ms", "duration_pull_ms", "duration_catalog_ms",
				"duration_merge_ms", "duration_sbom_store_ms", "duration_scanner_grype_ms", "duration_scanner_trivy_ms")}},
		{"scan.requeued", "warn", func(l *logging.Logger) {
			l.ScanRequeued(logging.ScanRequeuedEvent{CorrelationID: "c", ScanID: scanID, Attempt: 1, Reason: logging.ReasonUnknown, Stage: logging.StagePull})
		}, [][]string{scan, f("attempt", "reason_code", "stage")}},
		{"scan.failed", "error", func(l *logging.Logger) {
			l.ScanFailed(logging.ScanFailedEvent{ScanID: scanID, Image: image, Started: starter, Attempt: 3, Reason: logging.ReasonResultRefused, Stage: logging.StageResultStore})
		}, [][]string{request, imageF, f("scan_id", "attempt", "reason_code", "stage", "primary", "duration_total_ms")}},
		{"db.fetch.failed", "warn", func(l *logging.Logger) {
			l.DBFetchFailed(logging.DBFetchFailedEvent{Database: "grype", ErrorCode: logging.ErrorUnknown, Err: boom})
		}, [][]string{f("database", "error_code", "error_detail")}},
		{"db.publish.failed", "error", func(l *logging.Logger) {
			l.DBPublishFailed(logging.DBPublishFailedEvent{SnapshotID: "s", ErrorCode: logging.ErrorUnknown, Err: boom})
		}, [][]string{f("snapshot_id", "error_code", "error_detail")}},
		{"db.snapshot.published", "info", func(l *logging.Logger) {
			l.DBSnapshotPublished(logging.DBSnapshotPublishedEvent{SnapshotID: "s"})
		}, [][]string{f("snapshot_id", "duration_ms")}},
		{"db.snapshot.rejected", "error", func(l *logging.Logger) {
			l.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: "s", Database: "grype", Reason: logging.ReasonUnknown})
		}, [][]string{f("snapshot_id", "database", "reason_code")}},
		{"db.sync.failed", "error", func(l *logging.Logger) {
			l.DBSyncFailed(logging.DBSyncFailedEvent{Node: "n", SnapshotID: "s", ErrorCode: logging.ErrorUnknown, Err: boom})
		}, [][]string{f("node", "snapshot_id", "error_code", "error_detail")}},
		{"db.snapshot.held", "warn", func(l *logging.Logger) {
			l.DBSnapshotHeld(logging.DBSnapshotHeldEvent{SnapshotID: "s", Node: "n", HeldMinutes: 20})
		}, [][]string{f("snapshot_id", "node", "held_minutes")}},
		{"worker.not_ready", "warn", func(l *logging.Logger) {
			l.WorkerNotReady(logging.WorkerNotReadyEvent{Node: "n", Reason: logging.ReasonNoSnapshot})
		}, [][]string{f("node", "reason_code")}},
		{"db.snapshot.activated", "info", func(l *logging.Logger) {
			l.DBSnapshotActivated(logging.DBSnapshotActivatedEvent{SnapshotID: "s", PreviousSnapshotID: "r", Node: "n"})
		}, [][]string{f("snapshot_id", "previous_snapshot_id", "node", "duration_ms")}},
		{"db.snapshot.removed", "info", func(l *logging.Logger) {
			l.DBSnapshotRemoved(logging.DBSnapshotRemovedEvent{SnapshotID: "s", Node: "n"})
		}, [][]string{f("snapshot_id", "node")}},
		{"db.stale", "error", func(l *logging.Logger) {
			l.DBStale(logging.DBStaleEvent{Node: "n", Database: "grype", SnapshotID: "s", AgeHours: 49})
		}, [][]string{f("node", "database", "snapshot_id", "age_hours")}},
		{"dependency.failed", "error", func(l *logging.Logger) {
			l.DependencyFailed(logging.DependencyFailedEvent{Dependency: logging.DependencyS3, ErrorCode: logging.ErrorUnknown, Err: boom, CorrelationID: "c", ScanID: scanID})
		}, [][]string{scan, f("dependency", "error_code", "error_detail")}},
		{"registry.rejected", "warn", func(l *logging.Logger) {
			l.RegistryRejected(logging.RegistryRejectedEvent{Host: "ghcr.io", Status: 404, CorrelationID: "c", ScanID: scanID})
		}, [][]string{scan, f("host", "status_code")}},
		{"service.started", "info", func(l *logging.Logger) { l.ServiceStarted() }, nil},
		{"service.stopping", "info", func(l *logging.Logger) { l.ServiceStopping(logging.ReasonShutdown) },
			[][]string{f("reason_code")}},
		{"service.refused", "error", func(l *logging.Logger) { l.ServiceRefused([]string{"WHALEWATCH_DATABASE_URL", "WHALEWATCH_MAX_WAIT"}) },
			[][]string{f("settings")}},
		{"error.internal", "error", func(l *logging.Logger) {
			l.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorUnknown, Err: boom, CorrelationID: "c", ScanID: scanID, Attempt: 2})
		}, [][]string{scan, f("error_code", "error_detail", "attempt")}},
		{"queue.depth", "info", func(l *logging.Logger) {
			l.QueueDepth(logging.QueueDepthEvent{Queued: 3, Running: 2, OldestQueued: time.Minute})
		}, [][]string{f("queued", "running", "duration_oldest_queued_ms")}},
		{"schema.migrated", "info", func(l *logging.Logger) { l.SchemaMigrated(2) }, [][]string{f("changes")}},
	}
	if len(cases) != 29 {
		t.Fatalf("the catalog has 29 events, %d are tested", len(cases))
	}
	for _, c := range cases {
		t.Run(c.event, func(t *testing.T) {
			log, out := newLogger()
			c.emit(log)
			line := only(t, out)
			fields(t, line, c.fields...)
			want(t, line, map[string]any{"event": c.event, "level": c.level})
			// @spec OBS-LINE-009
			if status, has := line["status"]; has {
				if _, word := status.(string); !word {
					t.Errorf("status is %#v: an HTTP status is status_code, and status is a word", status)
				}
			}
		})
	}
}

// @spec OBS-LINE-005
func TestOptionalFieldsAreLeftOut(t *testing.T) {
	log, out := newLogger()
	log.RequestCompleted(logging.RequestCompletedEvent{
		Request: logging.Request{Correlation: starter.Correlation}, Method: "GET", Route: "/scans", Status: 401,
	})
	absent(t, only(t, out), "caller", "scan_id")

	log, out = newLogger()
	log.ScanRejected(logging.ScanRejectedEvent{Request: starter, Reason: logging.ReasonInvalidReference})
	absent(t, only(t, out), "duration_resolve_ms")

	log, out = newLogger()
	log.DBSnapshotActivated(logging.DBSnapshotActivatedEvent{SnapshotID: "s", Node: "n"})
	absent(t, only(t, out), "previous_snapshot_id")
}

// @spec OBS-LINE-006
func TestRequiredStringsAreUnknown(t *testing.T) {
	log, out := newLogger()
	log.ScanSubmitted(logging.SubmissionEvent{Request: logging.Request{Correlation: starter.Correlation}, ScanID: scanID})
	want(t, only(t, out), map[string]any{
		"caller": "unknown", "registry": "unknown", "repository": "unknown",
		"digest": "unknown", "platform": "unknown", "requested_reference": "unknown",
	})
}

// @spec OBS-API-002, OBS-API-003
func TestRouteAndMethod(t *testing.T) {
	log, out := newLogger()
	log.RequestCompleted(logging.RequestCompletedEvent{Request: starter, Method: "BREW?token=abc", Status: 404})
	want(t, only(t, out), map[string]any{"method": "OTHER", "route": "unmatched"})
}

// @spec OBS-API-015
func TestUnverifiedCallerHasNoReference(t *testing.T) {
	log, out := newLogger()
	log.AuthRejected(logging.AuthRejectedEvent{
		Request: logging.Request{Correlation: starter.Correlation}, Reason: logging.ReasonUnknown,
		Reference: "registry.example.com/team/app:1",
	})
	absent(t, only(t, out), "requested_reference", "caller")
}

// @spec OBS-JOB-004
func TestStageLevelAndErrorCode(t *testing.T) {
	for status, level := range map[result.Status]string{
		result.StatusSucceeded: "info", result.StatusFailed: "warn", result.StatusTimedOut: "warn",
	} {
		log, out := newLogger()
		log.StageCompleted(logging.StageCompletedEvent{CorrelationID: "c", ScanID: scanID, Attempt: 1, Stage: logging.StageCatalog, Status: status})
		line := only(t, out)
		want(t, line, map[string]any{"level": level, "status": string(status)})
		absent(t, line, "scanner")
		if status == result.StatusSucceeded {
			absent(t, line, "error_code")
		} else {
			want(t, line, map[string]any{"error_code": "UNKNOWN"})
		}
	}
}

// @spec OBS-JOB-009
func TestEndingEventsPerRequest(t *testing.T) {
	// A third request shares the joiner's correlation ID and still gets a line.
	attached := []logging.Request{joiner, joiner}
	emit := map[string]func(*logging.Logger){
		"scan.completed": func(l *logging.Logger) {
			l.ScanCompleted(logging.ScanCompletedEvent{ScanID: scanID, Image: image, Started: starter, Attached: attached, Total: 4 * time.Second})
		},
		"scan.failed": func(l *logging.Logger) {
			l.ScanFailed(logging.ScanFailedEvent{ScanID: scanID, Image: image, Started: starter, Attached: attached, Total: 4 * time.Second})
		},
	}
	for event, f := range emit {
		log, out := newLogger()
		f(log)
		all := lines(t, out.String())
		if len(all) != 3 {
			t.Fatalf("%s: want 3 lines, got %d", event, len(all))
		}
		primaries := 0
		for _, line := range all {
			want(t, line, map[string]any{"event": event, "scan_id": scanID, "duration_total_ms": 4000, "attempt": 0})
			if line["primary"] == true {
				primaries++
				want(t, line, map[string]any{"correlation_id": "corr-start", "caller": "pipeline-a", "correlation_id_source": "gateway"})
			} else {
				want(t, line, map[string]any{"correlation_id": "corr-join", "caller": "pipeline-b", "correlation_id_source": "generated"})
			}
		}
		if primaries != 1 {
			t.Errorf("%s: want exactly one primary line, got %d", event, primaries)
		}
	}
}

// Only the names of settings are written, whatever is passed.
//
// @spec OBS-DATA-010
func TestServiceRefusedWritesSettingNamesAndNeverValues(t *testing.T) {
	log, out := newLogger()
	log.ServiceRefused([]string{"WHALEWATCH_MAX_WAIT", "postgres://user:s3cret-password@db/x", "has space", ""})
	line := only(t, out)
	got, _ := line["settings"].(string)
	if got != "WHALEWATCH_MAX_WAIT" {
		t.Errorf("settings logged as %q, want only the name that is one", got)
	}
	if strings.Contains(fmt.Sprint(line), "s3cret-password") {
		t.Error("a value was logged")
	}
}
