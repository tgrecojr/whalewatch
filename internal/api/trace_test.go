package api_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/image"
)

// @spec REG-OBS-007
func TestTheResolveIsGivenTheRequestsCorrelationID(t *testing.T) {
	r := newRig(t)
	var mu sync.Mutex
	var got image.Trace
	r.reg.resolve = func(ctx context.Context, _ api.Reference, _ string) (api.Resolved, error) {
		mu.Lock()
		got = image.TraceOf(ctx)
		mu.Unlock()
		return api.Resolved{}, api.ErrImageNotFound
	}
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`, Header: http.Header{"X-Correlation-Id": {"c-1"}}})
	mu.Lock()
	defer mu.Unlock()
	if got.CorrelationID != "c-1" || got.ScanID != "" {
		t.Errorf("the resolve was given the trace %+v, want the correlation ID c-1 and no scan", got)
	}
}
