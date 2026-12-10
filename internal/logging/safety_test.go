package logging_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// A made-up value shaped like a token. It is assembled from plain parts so that no
// token-shaped text sits in the repository.
var jwtShaped = encoded(`{"alg":"none"}`) + "." + encoded(`{"sub":"fake"}`) + "." + encoded("fakesignature")

func encoded(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func reference(t *testing.T, ref string) any {
	t.Helper()
	log, out := newLogger()
	log.ScanRejected(logging.ScanRejectedEvent{Request: starter, Reference: ref, Reason: logging.ReasonInvalidReference})
	return only(t, out)["requested_reference"]
}

// @spec OBS-API-012, OBS-SAFE-006
func TestRequestedReference(t *testing.T) {
	for _, ref := range []string{
		"localhost:5000/app",
		"registry.example.com/team/app:1.4.2",
		"registry.example.com:5000/team/sub/app_name",
		"registry.example.com/team/app@" + digest,
		"registry.example.com/team/app:1.4.2@" + digest,
		"123456789012.dkr.ecr.us-east-1.amazonaws.com/app:latest",
		"ghcr.io/owner/app:v1.0.0-rc.1",
	} {
		if got := reference(t, ref); got != ref {
			t.Errorf("%q: got %v", ref, got)
		}
	}
	for _, ref := range []string{
		"",
		// Without a registry host these cannot be told from user:password.
		"nginx",
		"nginx:1.27",
		"admin:NotARealPassword",
		"x-access-token:NOT_a_real.value",
		"team/app:1.0",
		"user:secret@registry.example.com/app",
		"https://registry.example.com/app",
		"https://bucket.example.com/object?X-Amz-Signature=abc",
		"registry.example.com/app?token=abc",
		"registry.example.com/app#fragment",
		"Bearer abc.def",
		jwtShaped,
		"registry.example.com/app:" + jwtShaped,
		"has space",
		"a\nb",
		strings.Repeat("a/", 600) + "app",
	} {
		if got := reference(t, ref); got != "unknown" {
			t.Errorf("%q: want unknown, got %v", ref, got)
		}
	}
}

// @spec OBS-API-013, OBS-CORR-010
func TestScanIDMustBeAUUID(t *testing.T) {
	for _, id := range []string{"../../etc/passwd", jwtShaped, "123", scanID + "x"} {
		log, out := newLogger()
		log.RequestCompleted(logging.RequestCompletedEvent{Request: starter, Method: "GET", Route: "/scans/{id}", Status: 404, ScanID: id})
		absent(t, only(t, out), "scan_id")

		log, out = newLogger()
		log.ResultRead(logging.ResultReadEvent{Request: starter, ScanID: id})
		want(t, only(t, out), map[string]any{"scan_id": "unknown"})
	}
}

func caller(t *testing.T, value string) string {
	t.Helper()
	log, out := newLogger()
	log.ResultRead(logging.ResultReadEvent{Request: logging.Request{Correlation: starter.Correlation, Caller: value}, ScanID: scanID})
	got, _ := only(t, out)["caller"].(string)
	if got == "" {
		t.Fatalf("no caller was logged for %q", value)
	}
	return got
}

// @spec OBS-SAFE-006
func TestSecretLookingCallersAreReplaced(t *testing.T) {
	for _, in := range []string{
		"https://alice:hunter2@host.example.com/p",
		"https://alice:hun'ter2@host.example.com/p",
		`https://alice:hun"ter2@host.example.com/p`,
		"https://host.example.com/p?sig=abc123",
		"https://host.example.com/o?name='x'&Signature=abc123",
		"https://host.example.com/o?name=a b&sig=abc123",
		"https://host.example.com/p#frag99",
		"user:hunter2@registry.example/app",
		"//user:hunter2@registry.example/app",
		"registry.example/app?Signature=abc123",
		"Bearer opaque123token",
		"bearer%20opaque123token",
		"x " + jwtShaped + " y",
		encoded(`{"alg":"dir"}`) + "..aXY.Y2lwaGVy.dGFn",
	} {
		if got := caller(t, in); got != "[removed]" {
			t.Errorf("%q: got %q", in, got)
		}
		// The optional caller of request.completed is treated the same way.
		log, out := newLogger()
		log.RequestCompleted(logging.RequestCompletedEvent{Request: logging.Request{Correlation: starter.Correlation, Caller: in}, Method: "GET"})
		want(t, only(t, out), map[string]any{"caller": "[removed]"})
	}
	// Ordinary identities are untouched, including ones with @ or a question mark.
	for _, in := range []string{"pipeline@example.com", "team/app#1?", "spiffe://cluster/ns/ci", "system:serviceaccount:ci:builder"} {
		if got := caller(t, in); got != in {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

// @spec OBS-SAFE-011
func TestOpenFieldsTakeOnlyWhatTheyShould(t *testing.T) {
	const bad = "u:CANARY@host?sig=CANARY bearer CANARY"
	badImage := logging.Image{Registry: bad, Repository: bad, Digest: bad, Platform: bad}
	badRequest := logging.Request{Correlation: logging.Correlation{ID: bad, Source: bad}, Caller: "ok"}
	emit := []func(*logging.Logger){
		func(l *logging.Logger) {
			l.RequestCompleted(logging.RequestCompletedEvent{Request: badRequest, Method: bad, Route: "/p?sig=CANARY"})
		},
		func(l *logging.Logger) {
			l.ResultRead(logging.ResultReadEvent{Request: starter, ScanID: scanID, Outcome: "CVE-CANARY", Completeness: bad})
		},
		func(l *logging.Logger) {
			l.ScanStarted(logging.ScanStartedEvent{CorrelationID: bad, ScanID: bad, Image: badImage, Node: bad, SnapshotID: bad})
		},
		func(l *logging.Logger) {
			l.StageCompleted(logging.StageCompletedEvent{ScanID: scanID, Stage: bad, Scanner: bad, Status: bad})
		},
		func(l *logging.Logger) {
			l.ScanRequeued(logging.ScanRequeuedEvent{ScanID: scanID, Stage: bad, Reason: bad})
		},
		func(l *logging.Logger) {
			l.ScanCompleted(logging.ScanCompletedEvent{ScanID: scanID, Image: badImage, Started: starter, Result: result.Result{
				Outcome:      bad,
				Completeness: result.Completeness{Status: bad, Gaps: []result.Gap{{Code: "CVE-0000-0001 CANARY"}}},
				Snapshot:     result.Snapshot{ID: bad},
			}})
		},
		func(l *logging.Logger) {
			l.DBStale(logging.DBStaleEvent{Node: bad, Database: bad, SnapshotID: bad})
		},
		func(l *logging.Logger) {
			l.DependencyFailed(logging.DependencyFailedEvent{Dependency: bad})
		},
	}
	for i, f := range emit {
		log, out := newLogger()
		f(log)
		line := only(t, out)
		if strings.Contains(out.String(), "CANARY") {
			t.Errorf("case %d (%v) logged what it was given: %s", i, line["event"], out.String())
		}
	}
	// Well-formed values pass.
	log, out := newLogger()
	log.ScanStarted(logging.ScanStartedEvent{
		CorrelationID: "c", ScanID: scanID, Node: "ip-10-0-0-1.ec2.internal", SnapshotID: "2026-12-08T06:00:00Z",
		Image: logging.Image{Registry: "localhost:5000", Repository: "a/b_c/d-e", Digest: digest, Platform: "linux/arm64/v8"},
	})
	want(t, only(t, out), map[string]any{
		"node": "ip-10-0-0-1.ec2.internal", "snapshot_id": "2026-12-08T06:00:00Z",
		"registry": "localhost:5000", "repository": "a/b_c/d-e", "platform": "linux/arm64/v8",
	})
}

// @spec OBS-SAFE-007
func TestTruncation(t *testing.T) {
	got := caller(t, strings.Repeat("é", 600))
	if utf8.RuneCountInString(got) != 512 {
		t.Errorf("caller has %d characters", utf8.RuneCountInString(got))
	}
	// Escaped once: a quote and newline come back as they went in.
	if got := caller(t, "a\"b\nc"); got != "a\"b\nc" {
		t.Errorf("got %q", got)
	}
	log, out := newLogger()
	log.InternalError(logging.InternalErrorEvent{Err: &url.Error{
		Op: "Get", URL: "https://" + strings.Repeat("a", 900), Err: errors.New("x"),
	}})
	detail, _ := only(t, out)["error_detail"].(string)
	if utf8.RuneCountInString(detail) != 500 {
		t.Errorf("error_detail has %d characters", utf8.RuneCountInString(detail))
	}
}

// @spec OBS-SAFE-003
func TestCodesComeFromTheFixedList(t *testing.T) {
	log, out := newLogger()
	log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{Reason: "made up CANARY"})
	want(t, only(t, out), map[string]any{"reason_code": "UNKNOWN"})

	log, out = newLogger()
	log.InternalError(logging.InternalErrorEvent{ErrorCode: "made up CANARY"})
	want(t, only(t, out), map[string]any{"error_code": "UNKNOWN"})
}

func detail(t *testing.T, err error) (map[string]any, string) {
	t.Helper()
	log, out := newLogger()
	log.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorUnknown, Err: err})
	return only(t, out), out.String()
}

// @spec OBS-SAFE-004
func TestErrorDetailOnlyForRecognizedTypes(t *testing.T) {
	for _, err := range []error{
		nil,
		errors.New("CANARY"),
		fmt.Errorf("opening CANARY: %w", context.DeadlineExceeded),
	} {
		line, raw := detail(t, err)
		if strings.Contains(raw, "CANARY") {
			t.Errorf("unrecognized text was logged: %s", raw)
		}
		if err == nil {
			absent(t, line, "error_detail")
		}
	}
	// A recognized error stays recognized when wrapped, without the wrapper's text.
	line, _ := detail(t, fmt.Errorf("CANARY: %w", context.DeadlineExceeded))
	want(t, line, map[string]any{"error_detail": "deadline exceeded"})
	line, _ = detail(t, context.Canceled)
	want(t, line, map[string]any{"error_detail": "canceled"})

	line, raw := detail(t, &url.Error{
		Op: "Get", URL: "https://alice:hunter2@host.example.com/p?sig=abc123#CANARY", Err: errors.New("CANARY"),
	})
	want(t, line, map[string]any{"error_detail": "Get https://host.example.com: failed"})
	for _, bad := range []string{"hunter2", "abc123", "CANARY"} {
		if strings.Contains(raw, bad) {
			t.Errorf("%q was logged: %s", bad, raw)
		}
	}
}

// @spec OBS-SAFE-012
func TestRequestErrorsShowNoMoreThanTheHost(t *testing.T) {
	for address, expected := range map[string]string{
		"https://reg.example.com/v2/org/CANARY/blobs":  "Get https://reg.example.com: failed",
		"https://user:99887?CANARY@host.example.com/p": "Get: failed",
		"https://user:99887/CANARY@host.example.com/p": "Get: failed",
		"https://host.example.com:8443/p?sig=CANARY":   "Get https://host.example.com:8443: failed",
		"CANARY not a url": "Get: failed",
	} {
		line, raw := detail(t, &url.Error{Op: "Get", URL: address, Err: errors.New("CANARY")})
		want(t, line, map[string]any{"error_detail": expected})
		if strings.Contains(raw, "CANARY") || strings.Contains(raw, "99887") {
			t.Errorf("%q: %s", address, raw)
		}
	}
	// An empty error value of a recognized type is not a crash.
	var none *url.Error
	line, _ := detail(t, none)
	absent(t, line, "error_detail")
}

// @spec OBS-SAFE-005
func TestStagesThatNeverCarryDetail(t *testing.T) {
	for stage, allowed := range map[logging.Stage]bool{
		logging.StagePull: false, logging.StageCatalog: false, logging.StageScanner: false, logging.StageMerge: false,
		logging.StageSBOMStore: true, logging.StageResultStore: true,
	} {
		log, out := newLogger()
		log.StageCompleted(logging.StageCompletedEvent{
			ScanID: scanID, Stage: stage, Status: result.StatusFailed, Err: context.DeadlineExceeded,
		})
		_, has := only(t, out)["error_detail"]
		if has != allowed {
			t.Errorf("%s: error_detail present = %v", stage, has)
		}
	}
}

// @spec OBS-SAFE-009
func TestStandardLoggersAreRedirected(t *testing.T) {
	previousFlags, previousOut, previousSlog := stdlog.Flags(), stdlog.Writer(), slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(previousSlog)
		stdlog.SetOutput(previousOut)
		stdlog.SetFlags(previousFlags)
	})

	log, out := newLogger()
	log.CaptureStandardLoggers()
	stdlog.Print("CANARY one")
	slog.Error("CANARY two", "key", "CANARY")
	slog.Info("CANARY three")
	slog.Debug("CANARY dropped")
	log.ServerErrorLog().Printf("CANARY %s", "four")

	all := lines(t, out.String())
	if len(all) != 4 {
		t.Fatalf("want 4 lines, got %d: %s", len(all), out.String())
	}
	for _, line := range all {
		want(t, line, map[string]any{"event": "error.internal", "error_code": "LIBRARY_LOG"})
	}
	if strings.Contains(out.String(), "CANARY") {
		t.Errorf("library text was logged: %s", out.String())
	}
}

// @spec OBS-SAFE-010
func TestPanicsAreRecovered(t *testing.T) {
	log, out := newLogger()
	done := make(chan struct{})
	log.Go("a.site", func() {
		defer close(done)
		panic("CANARY")
	})
	<-done
	deadline := time.Now().Add(2 * time.Second)
	for out.String() == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	line := only(t, out)
	want(t, line, map[string]any{"event": "error.internal", "error_code": "PANIC"})
	if strings.Contains(out.String(), "CANARY") {
		t.Errorf("the panic value was logged: %s", out.String())
	}
}
