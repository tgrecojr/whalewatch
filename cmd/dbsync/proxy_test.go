package main

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stalling is a proxy to the test server that holds each request whose path ends
// with a suffix open, sending nothing, until the client goes away.
type stalling struct {
	url      string
	requests atomic.Int32
}

func stallingProxy(t *testing.T, target, suffix string) *stalling {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	s := &stalling{}
	proxy := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, suffix) {
			s.requests.Add(1)
			<-r.Context().Done()
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

func (s *stalling) waitForArchiveRequest(t *testing.T) {
	t.Helper()
	for range 500 {
		if s.requests.Load() > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the process never asked for an archive")
}
