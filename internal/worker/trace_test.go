package worker_test

import (
	"context"
	"sync"
	"testing"

	shared "github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// @spec REG-OBS-007
func TestThePullIsGivenTheScansCorrelationAndScanID(t *testing.T) {
	r := newRig(t)
	var mu sync.Mutex
	var got []shared.Trace
	r.puller.pull = func(ctx context.Context, _ jobs.Target, _ string) error {
		mu.Lock()
		got = append(got, shared.TraceOf(ctx))
		mu.Unlock()
		return nil
	}
	id := r.submit("a", "corr-1")
	r.start()
	r.waitForState(id, jobs.Done)
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 || got[0].CorrelationID != "corr-1" || got[0].ScanID != id {
		t.Errorf("the pull was given the trace %+v, want the correlation ID corr-1 and the scan ID %s", got, id)
	}
}
