package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// @spec API-ORD-001
func TestASubmissionIsCheckedInOrder(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(context.Context, api.Reference, string) (api.Resolved, error) {
		return api.Resolved{}, api.ErrImageNotFound
	}
	bad := http.Header{"Authorization": {"Bearer nonsense"}}
	post := func(path, body string, h http.Header) reply {
		return r.send(ask{Method: http.MethodPost, Path: path, Body: body, Header: h})
	}
	const (
		ok           = `{"reference":"registry.test/team/app:1"}`
		unauthorized = `{"reference":"registry.test/other/app:1"}`
	)
	// size limits before authentication
	post("/v1/scans", strings.Repeat("a", 5000), bad).wantError(t, 413, "INVALID_REQUEST")
	// authentication before `wait`, the body, the reference
	post("/v1/scans?wait=x", `{"reference":"Bad"}`, bad).wantError(t, 401, "UNAUTHENTICATED")
	// `wait` before the body's shape and the reference
	post("/v1/scans?wait=x", `{"reference":"Bad"}`, nil).wantError(t, 400, "INVALID_REQUEST")
	// the platform's form before the reference
	post("/v1/scans", `{"reference":"Bad","platform":"x"}`, nil).wantError(t, 400, "INVALID_REQUEST")
	// the reference before authorization
	post("/v1/scans", `{"reference":"registry.test/Other/app:1"}`, nil).wantError(t, 400, "INVALID_REFERENCE")
	// authorization before resolving
	post("/v1/scans", unauthorized, nil).wantError(t, 403, "FORBIDDEN")
	if len(r.reg.called()) != 0 {
		t.Error("an image the caller may not scan was resolved")
	}
	// and resolving last
	post("/v1/scans", ok, nil).wantError(t, 404, "NOT_FOUND")
	if len(r.reg.called()) != 1 {
		t.Errorf("%d registry calls, want 1", len(r.reg.called()))
	}
}
