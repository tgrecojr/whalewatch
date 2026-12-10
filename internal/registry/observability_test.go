package registry_test

import (
	"net/http"
	"strings"
	"testing"
)

// @spec REG-OBS-002
func TestAnUnavailableRegistryIsALoggedFailedDependency(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") {
			http.Error(w, registryText, http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	_, _ = r.resolve("team/app", "1", "")
	failed := r.events("dependency.failed")
	if len(failed) == 0 {
		t.Fatal("no dependency.failed event")
	}
	if failed[0]["dependency"] != "registry" || failed[0]["host"] != r.host {
		t.Errorf("event %v, want the dependency registry and the host %s", failed[0], r.host)
	}
}

// @spec REG-OBS-002
func TestRefusedCredentialsAreALoggedFailedDependency(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.basicPass = "changed"
	_, _ = r.resolve("team/app", "1", "")
	if len(r.events("dependency.failed")) == 0 {
		t.Error("refused credentials were not logged as a failed dependency")
	}
}

// @spec REG-OBS-003
func TestAMissingOrRefusedImageLogsTheHostAndTheStatus(t *testing.T) {
	r := newRig(t)
	_, _ = r.resolve("team/app", "nope", "")
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.basicPass = "changed"
	_, _ = r.resolve("team/app", "1", "")
	got := r.events("registry.rejected")
	if len(got) < 2 {
		t.Fatalf("%d registry.rejected events, want one for the 404 and one for the 401", len(got))
	}
	statuses := map[float64]bool{}
	for _, e := range got {
		if e["host"] != r.host {
			t.Errorf("event %v does not name the host %s", e, r.host)
		}
		if s, ok := e["status_code"].(float64); ok {
			statuses[s] = true
		}
	}
	if !statuses[404] || !statuses[401] {
		t.Errorf("statuses logged %v, want 404 and 401", statuses)
	}
}
