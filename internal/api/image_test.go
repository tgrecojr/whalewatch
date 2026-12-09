package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// @spec API-REF-010, API-LOG-003, REG-RES-025, REG-OBS-005
func TestAnImageThatCannotBeScannedIsRefusedAtOnceWithNoJobAndItsReasonLogged(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(_ context.Context, ref api.Reference, _ string) (api.Resolved, error) {
		if ref.Repository == "team/big" {
			return api.Resolved{}, &api.ImageError{Limit: "layers", Reason: "too many layers: SECRET-REGISTRY-TEXT"}
		}
		return api.Resolved{}, &api.ImageError{Reason: "docker schema 1: SECRET-REGISTRY-TEXT"}
	}
	r.submit("registry.test/team/old:1").wantError(t, 422, "IMAGE_UNSUPPORTED")
	got := r.submit("registry.test/team/big:1")
	got.wantError(t, 422, "IMAGE_UNSUPPORTED")
	if strings.Contains(string(got.Body), "SECRET-REGISTRY-TEXT") {
		t.Errorf("the answer %s repeats what the registry said", got.Body)
	}
	if n := len(r.jobs.submissions()); n != 0 {
		t.Errorf("%d jobs made, want none", n)
	}
	r.requests(2)
	lines := r.events("scan.rejected")
	if len(lines) != 2 || lines[0]["reason_code"] != "IMAGE_UNSUPPORTED" || lines[1]["reason_code"] != "IMAGE_LIMIT_EXCEEDED" {
		t.Errorf("scan.rejected lines %v, want IMAGE_UNSUPPORTED then IMAGE_LIMIT_EXCEEDED", lines)
	}
	if strings.Contains(r.out.String(), "SECRET-REGISTRY-TEXT") {
		t.Error("the log holds what the registry said")
	}
}
