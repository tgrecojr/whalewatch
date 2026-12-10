package worker_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec REG-OBS-001, REG-PULL-017
func TestThePullStageRecordsTheErrorCodeThePullErrorCarries(t *testing.T) {
	for _, c := range []struct {
		err  *worker.PullError
		want string
	}{
		{&worker.PullError{Kind: worker.PullFailed, Code: "REGISTRY_CONTENT_INVALID", Err: errUnavailable}, "REGISTRY_CONTENT_INVALID"},
		{&worker.PullError{Kind: worker.PullFailed, Code: "REGISTRY_UNAVAILABLE", Err: errUnavailable}, "REGISTRY_UNAVAILABLE"},
		{&worker.PullError{Kind: worker.PullNotFound, Code: "IMAGE_NOT_FOUND", Err: errUnavailable}, "IMAGE_NOT_FOUND"},
		{&worker.PullError{Kind: worker.PullRefused, Code: "REGISTRY_REFUSED", Err: errUnavailable}, "REGISTRY_REFUSED"},
		{&worker.PullError{Kind: worker.PullLimitExceeded, Code: "IMAGE_LIMIT_EXCEEDED", Err: errUnavailable}, "IMAGE_LIMIT_EXCEEDED"},
		{&worker.PullError{Kind: worker.PullFormatUnsupported, Code: "IMAGE_FORMAT_UNSUPPORTED", Err: errUnavailable}, "IMAGE_FORMAT_UNSUPPORTED"},
		{&worker.PullError{Kind: worker.PullNotFound, Err: errUnavailable}, "IMAGE_NOT_FOUND"}, // derived from the kind
		{&worker.PullError{Kind: worker.PullFailed, Err: errUnavailable}, "UNKNOWN"},
	} {
		t.Run(c.want, func(t *testing.T) {
			r := newRig(t)
			r.puller.pull = func(context.Context, jobs.Target, string) error { return c.err }
			r.submit("a", "1")
			r.start()
			r.waitFor("the pull stage is logged", func() bool { return len(r.stageEvents("pull")) > 0 })
			if got := r.stageEvents("pull")[0]["error_code"]; got != c.want {
				t.Errorf("the pull stage's error_code is %v, want %s", got, c.want)
			}
		})
	}
}

// @spec REG-PULL-017, JOB-RETRY-007, JOB-RETRY-008
func TestAWorkerThatCannotStoreTheImageSendsTheJobBackAsNotReady(t *testing.T) {
	r := newRig(t)
	r.pullFails(worker.PullLocalFailure)
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if j := r.job(id); j.Attempt != 3 {
		t.Errorf("job had %d attempts, want 3", j.Attempt)
	}
	if codes := gapCodes(r.result(id)); !slices.Equal(codes, []result.GapCode{result.GapInternalError}) {
		t.Errorf("gaps %v, want INTERNAL_ERROR alone, not a failed pull", codes)
	}
	requeued := r.events("scan.requeued")
	if len(requeued) != 2 || requeued[0]["reason_code"] != "WORKER_NOT_READY" {
		t.Errorf("requeues %v, want 2 with reason WORKER_NOT_READY", requeued)
	}
	if got := len(slices.DeleteFunc(r.slept(), func(d time.Duration) bool { return d != time.Minute })); got < 2 {
		t.Errorf("the worker waited a minute %d times, want it after each attempt its disk failed", got)
	}
}

// @spec REG-PULL-017, JOB-RETRY-004
func TestARegistryThatRefusedTheServicesCredentialsIsRetriedAsUnavailable(t *testing.T) {
	r := newRig(t)
	r.puller.pull = func(context.Context, jobs.Target, string) error {
		return &worker.PullError{Kind: worker.PullFailed, Code: "REGISTRY_UNAVAILABLE", Err: errUnavailable}
	}
	id := r.submit("a", "1")
	r.start()
	r.waitForState(id, jobs.Done)
	if j := r.job(id); j.Attempt != 3 {
		t.Errorf("job had %d attempts, want 3", j.Attempt)
	}
	if codes := gapCodes(r.result(id)); !slices.Equal(codes, []result.GapCode{result.GapImagePullFailed}) {
		t.Errorf("gaps %v, want IMAGE_PULL_FAILED after the last attempt", codes)
	}
	_ = logging.ErrorUnknown
}
