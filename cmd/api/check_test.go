package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// listener starts a server that answers /healthz with a status, and returns its port.
func listener(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(status)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// @spec API-OPS-007
func TestCheckIsHealthyWhenTheListenerAnswers200(t *testing.T) {
	port := listener(t, http.StatusOK)
	for name, listen := range map[string]string{
		"a host and port":     "127.0.0.1:" + port,
		"a wildcard address":  ":" + port,
		"an unspecified IPv4": "0.0.0.0:" + port,
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"WHALEWATCH_LISTEN": listen}
			if code := check(func(k string) string { return env[k] }); code != 0 {
				t.Errorf("exit code %d, want 0", code)
			}
		})
	}
}

// Nothing else need be set, or be right, for the check.
// @spec API-OPS-007
func TestCheckReadsOnlyTheListenAddress(t *testing.T) {
	port := listener(t, http.StatusOK)
	env := map[string]string{"WHALEWATCH_LISTEN": ":" + port, "WHALEWATCH_DATABASE_URL": "not a url", "WHALEWATCH_MAX_WAIT": "hunter2"}
	if code := check(func(k string) string { return env[k] }); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
}

// @spec API-OPS-007
func TestCheckIsUnhealthyWhenThereIsNoListenerOrItDoesNotAnswer200(t *testing.T) {
	for name, listen := range map[string]string{
		"a listener that answers 503": ":" + listener(t, http.StatusServiceUnavailable),
		"no listener":                 "127.0.0.1:1",
		"an address that is not one":  "hunter2",
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{"WHALEWATCH_LISTEN": listen}
			if code := check(func(k string) string { return env[k] }); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
		})
	}
}

// With nothing set the check looks at the default address, where nothing listens in a test.
// @spec API-OPS-007
func TestCheckWithNoSettingsLooksAtThePortTheAPIListensOnByDefault(t *testing.T) {
	if got := checkAddress(func(string) string { return "" }); got != "127.0.0.1:8080" {
		t.Errorf("the check asks %q, want 127.0.0.1:8080", got)
	}
}
