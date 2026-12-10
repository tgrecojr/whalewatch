package healthcheck_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/healthcheck"
)

// The check asks the process itself: not a proxy the environment names, and not
// wherever an answer sends it.
//
// @spec API-OPS-007, JOB-PROC-013
func TestTheCheckAsksTheProcessItselfAndNoOther(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)

	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/healthz", http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	if code := healthcheck.Check(strings.TrimPrefix(redirecting.URL, "http://")); code != 1 {
		t.Errorf("a process that redirects is healthy (%d), want it unhealthy: it did not answer 200", code)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the check followed a redirect %d times", n)
	}

	// A proxy that would answer 200 for anything is not asked.
	t.Setenv("HTTP_PROXY", other.URL)
	t.Setenv("http_proxy", other.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	if code := healthcheck.Check("192.0.2.1:9"); code != 1 { // an address nothing answers at
		t.Errorf("a process that is not there is healthy (%d) through a proxy", code)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the check asked a proxy %d times", n)
	}

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(healthy.Close)
	if code := healthcheck.Check(strings.TrimPrefix(healthy.URL, "http://")); code != 0 {
		t.Errorf("a process that answers 200 is unhealthy (%d)", code)
	}
}
