package api_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

func (r *rig) setStore(change func(*store)) {
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	change(r.jobs)
}

const appBody = `{"reference":"registry.test/team/app:1"}`

// @spec API-SUB-005, API-EP-010, API-ORD-001
func TestASubmissionTheQueueHasNoRoomForIsRefusedAndSaysWhenToTryAgain(t *testing.T) {
	for code, refusal := range map[string]error{
		"QUEUE_FULL":           jobs.ErrQueueFull,
		"CALLER_LIMIT_REACHED": jobs.ErrCallerShare,
	} {
		t.Run(code, func(t *testing.T) {
			r := newRig(t)
			r.setStore(func(s *store) { s.refuse = refusal })
			got := r.submit("registry.test/team/app:1")
			got.wantError(t, 429, code)
			if after := got.Header.Get("Retry-After"); after != "30" {
				t.Errorf("Retry-After is %q, want 30", after)
			}
			// The image was resolved first: the limits are the last thing checked.
			if len(r.reg.called()) != 1 {
				t.Errorf("%d resolutions before the refusal, want 1", len(r.reg.called()))
			}
			r.requests(1)
			rejected := r.events("scan.rejected")
			if len(rejected) != 1 || rejected[0]["reason_code"] != code || rejected[0]["duration_resolve_ms"] == nil ||
				rejected[0]["requested_reference"] != "registry.test/team/app:1" {
				t.Errorf("scan.rejected %v, want one with the reason %s", rejected, code)
			}
			r.quiet("scan.submitted", "scan.attached", "dependency.failed")
		})
	}
}

// @spec API-EP-010
func TestAnswersThatCanBeTriedAgainSayHow(t *testing.T) {
	r := newRig(t)
	unauthenticated := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: appBody, NoAuth: true})
	unauthenticated.wantError(t, 401, "UNAUTHENTICATED")
	if got := unauthenticated.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("a 401 has WWW-Authenticate %q, want Bearer", got)
	}

	r.reg.mu.Lock()
	r.reg.resolve = func(context.Context, api.Reference, string) (api.Resolved, error) {
		return api.Resolved{}, errors.New("connection refused")
	}
	r.reg.mu.Unlock()
	registry := r.submit("registry.test/team/app:1")
	registry.wantError(t, 502, "REGISTRY_UNAVAILABLE")
	if got := registry.Header.Get("Retry-After"); got != "5" {
		t.Errorf("a 502 has Retry-After %q, want 5", got)
	}

	r.setStore(func(s *store) { s.down = true })
	down := r.get("11111111-1111-4111-8111-111111111111")
	down.wantError(t, 503, "UNAVAILABLE")
	if got := down.Header.Get("Retry-After"); got != "5" {
		t.Errorf("a 503 has Retry-After %q, want 5", got)
	}
}

// @spec API-REQ-001
func TestABodyThatNamesAFieldTwiceIsRefused(t *testing.T) {
	r := newRig(t)
	for name, body := range map[string]string{
		"reference twice":            `{"reference":"registry.test/team/other:1","reference":"registry.test/team/app:1"}`,
		"platform twice":             `{"reference":"registry.test/team/app:1","platform":"linux/amd64","platform":"linux/arm64"}`,
		"the same value twice":       `{"reference":"registry.test/team/app:1","reference":"registry.test/team/app:1"}`,
		"something after the object": appBody + ` {"reference":"registry.test/team/app:1"}`,
		"a reference that is null":   `{"reference":null}`,
		"an object for a reference":  `{"reference":{"a":"b"}}`,
	} {
		got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: body})
		if got.Status != 400 || got.err().Code != "INVALID_REQUEST" {
			t.Errorf("%s: answered %d %s, want 400 INVALID_REQUEST", name, got.Status, got.Body)
		}
	}
	if len(r.jobs.submissions()) != 0 || len(r.reg.called()) != 0 {
		t.Error("a refused body reached the registry or the job store")
	}
	// The same fields once, in either order and with space between, are accepted.
	if got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: " { \"platform\" : \"linux/amd64\" ,\n \"reference\" : \"registry.test/team/app:1\" } \n"}); got.Status != 202 {
		t.Errorf("a well-formed body answered %d %s", got.Status, got.Body)
	}
}

// @spec API-REQ-007
func TestAWaitIsReadByItsValue(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.MaxWait = 700 * time.Millisecond })
	id := r.submit("registry.test/team/app:1").scanID(t)
	for query, atLeast := range map[string]time.Duration{
		"wait=00000000000000000000": 0,                      // nought, however it is written
		"wait=0000000001":           600 * time.Millisecond, // one second, which is over the longest wait
		"wait=99999999999999999999": 600 * time.Millisecond,
		"wait=00000000000000000099": 600 * time.Millisecond,
	} {
		start := time.Now()
		got := r.send(ask{Path: "/v1/scans/" + id + "?" + query})
		took := time.Since(start)
		if got.Status != 202 {
			t.Errorf("%s: answered %d %s, want 202", query, got.Status, got.Body)
		}
		if took < atLeast || took > atLeast+500*time.Millisecond {
			t.Errorf("%s: answered after %v, want a wait of about %v", query, took, atLeast)
		}
	}
}

// @spec API-ORD-003
func TestAScanIDThatIsNotOneIsAnsweredWithoutTheJobStoreOrTheWatcher(t *testing.T) {
	r := newRig(t)
	// A request that does wait, so that the watcher is asking.
	id := r.submit("registry.test/team/app:1").scanID(t)
	waiting := r.later(ask{Path: "/v1/scans/" + id + "?wait=1"})
	time.Sleep(100 * time.Millisecond)
	r.jobs.mu.Lock()
	before := r.jobs.summaries
	r.jobs.mu.Unlock()

	for _, bad := range []string{"not-a-scan-id", "11111111-1111-4111-8111-11111111111", "%27%3B%20DROP"} {
		start := time.Now()
		got := r.send(ask{Path: "/v1/scans/" + bad + "?wait=1"})
		got.wantError(t, 404, "NOT_FOUND")
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Errorf("%s: answered after %v, want at once", bad, took)
		}
	}
	if got := waiting.wait(t); got.Status != 202 {
		t.Errorf("the request that was waiting was answered %d %s: the watcher was upset", got.Status, got.Body)
	}
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	// The waiting request reads its job once more when its wait ends.
	if r.jobs.summaries > before+1 {
		t.Errorf("%d reads of the job store for IDs no job has", r.jobs.summaries-before-1)
	}
	for _, asked := range r.jobs.ended {
		for _, one := range asked {
			if one != id {
				t.Errorf("the watcher asked the job store about %q", one)
			}
		}
	}
}

// @spec API-LOG-006, API-LOG-007
func TestARequestWhoseCallerWentAwayIsLoggedAndBlamesNoDependency(t *testing.T) {
	t.Run("while it waits", func(t *testing.T) {
		r := newRig(t)
		id := r.submit("registry.test/team/app:1").scanID(t)
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/scans/"+id+"?wait=3", nil)
		req.Header.Set("Authorization", "Bearer "+r.token("ci-pipeline", "registry.test/team/*"))
		req.Header.Set("X-Correlation-Id", "gone-waiting")
		gone := make(chan struct{})
		go func() {
			defer close(gone)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
		time.Sleep(200 * time.Millisecond)
		cancel()
		<-gone
		line := r.completed("gone-waiting")
		if line["status_code"] != float64(499) || line["route"] != "/v1/scans/{scan_id}" || line["scan_id"] != id {
			t.Errorf("request.completed %v, want the status 499 for the read", line)
		}
		r.quiet("dependency.failed")
	})
	t.Run("while its image is resolved", func(t *testing.T) {
		r := newRig(t, func(c *api.Config) { c.ResolveLimit = 5 * time.Second })
		resolving := make(chan struct{})
		r.reg.mu.Lock()
		r.reg.resolve = func(ctx context.Context, _ api.Reference, _ string) (api.Resolved, error) {
			close(resolving)
			<-ctx.Done()
			return api.Resolved{}, ctx.Err()
		}
		r.reg.mu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, r.url+"/v1/scans", strings.NewReader(appBody))
		req.Header.Set("Authorization", "Bearer "+r.token("ci-pipeline", "registry.test/team/*"))
		req.Header.Set("X-Correlation-Id", "gone-resolving")
		gone := make(chan struct{})
		go func() {
			defer close(gone)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
		<-resolving
		cancel()
		<-gone
		line := r.completed("gone-resolving")
		if line["status_code"] != float64(499) {
			t.Errorf("request.completed %v, want the status 499", line)
		}
		r.quiet("scan.rejected", "dependency.failed", "scan.submitted")
	})
	t.Run("a body not received in time", func(t *testing.T) {
		r := newRig(t, func(c *api.Config) { c.ReadTime = 300 * time.Millisecond })
		conn, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck // test
		partial := "POST /v1/scans HTTP/1.1\r\nHost: x\r\nX-Correlation-Id: slow-body\r\nContent-Length: 60\r\nAuthorization: Bearer " +
			r.token("ci-pipeline", "registry.test/team/*") + "\r\n\r\n{\"reference\""
		if _, err := conn.Write([]byte(partial)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if got, _ := io.ReadAll(conn); len(got) != 0 {
			t.Errorf("answered %q, want the connection closed with no answer", got)
		}
		line := r.completed("slow-body")
		if line["status_code"] != float64(408) || line["route"] != "/v1/scans" {
			t.Errorf("request.completed %v, want the status 408", line)
		}
		r.quiet("scan.rejected", "dependency.failed")
	})
}

// completed is the request.completed line of the request with that correlation ID.
func (r *rig) completed(correlation string) map[string]any {
	r.t.Helper()
	var found map[string]any
	waitFor(r.t, "request.completed for "+correlation, func() bool {
		for _, e := range r.events("request.completed") {
			if e["correlation_id"] == correlation {
				found = e
				return true
			}
		}
		return false
	})
	return found
}

// @spec API-READ-008
func TestAStoredResultThatDoesNotSayWhatItConcludedIsNotReturned(t *testing.T) {
	for name, stored := range map[string]string{
		"no outcome":      `{"completeness":{"status":"COMPLETE"},"sbom":{"status":"UNAVAILABLE"}}`,
		"no completeness": `{"outcome":"VULNERABLE","sbom":{"status":"UNAVAILABLE"}}`,
		"no status in it": `{"outcome":"VULNERABLE","completeness":{"gaps":[]},"sbom":{"status":"UNAVAILABLE"}}`,
		"an empty object": `{"outcome":"","completeness":{"status":""},"sbom":{"status":"UNAVAILABLE"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			id := r.submit("registry.test/team/app:1").scanID(t)
			r.deliver(id, []byte(stored), "")
			got := r.get(id)
			got.wantError(t, 500, "INTERNAL")
			if n := len(r.events("error.internal")); n != 1 {
				t.Errorf("%d error.internal lines, want 1", n)
			}
			r.quiet("result.read")
		})
	}
}

// @spec API-READ-007
func TestACallerThatAcceptsEveryCodingIsSentGzip(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 50, result.SBOM{Status: "UNAVAILABLE", Reason: "NOT_PRODUCED"}, "")
	for accept, want := range map[string]bool{
		"*":                  true,
		"br, *;q=0.5":        true,
		"gzip;q=0, *":        false, // what it says of gzip counts over what it says of all
		"*;q=0":              false,
		"identity, *;q=0.0":  false,
		"GZIP; q=0.8":        true,
		"gzip;q=0.000":       false,
		"deflate, gzip;q=1":  true,
		"deflate":            false,
		"br;q=1.0, identity": false,
	} {
		got := r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Accept-Encoding": {accept}}})
		if got.Status != 200 {
			t.Fatalf("%q: answered %d", accept, got.Status)
		}
		if zipped := got.Header.Get("Content-Encoding") == "gzip"; zipped != want {
			t.Errorf("Accept-Encoding %q: gzip sent is %v, want %v", accept, zipped, want)
		}
	}
}

// @spec API-WAIT-007
func TestAWatcherThatCannotAskSaysSoAndNotAtEveryInterval(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	waiting := r.later(ask{Path: "/v1/scans/" + id + "?wait=1", Header: http.Header{"X-Correlation-Id": {"the-waiter"}}})
	time.Sleep(150 * time.Millisecond)
	r.setStore(func(s *store) { s.down = true })
	waiting.wait(t).wantError(t, 503, "UNAVAILABLE")
	r.jobs.mu.Lock()
	asked := len(r.jobs.ended)
	r.jobs.mu.Unlock()
	if asked < 10 {
		t.Fatalf("the watcher asked %d times, want it to have gone on asking", asked)
	}
	var watchers int
	for _, e := range r.events("dependency.failed") {
		if e["dependency"] != "postgres" || e["error_code"] != "JOB_STORE_UNAVAILABLE" {
			t.Errorf("dependency.failed %v", e)
		}
		if e["correlation_id"] == nil {
			watchers++
		}
	}
	if watchers != 1 {
		t.Errorf("the watcher logged %d failures in under a second of an outage, want 1", watchers)
	}
}

// @spec API-SUB-006
func TestAJobStoreThatDoesNotAnswerFailsTheCallAndNotTheRequestsWholeTime(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.StoreLimit = 200 * time.Millisecond })
	r.setStore(func(s *store) { s.hang = true })
	start := time.Now()
	got := r.get("11111111-1111-4111-8111-111111111111")
	got.wantError(t, 503, "UNAVAILABLE")
	if took := time.Since(start); took < 150*time.Millisecond || took > 2*time.Second {
		t.Errorf("answered after %v, want the store's time limit of 200ms", took)
	}
	r.requests(1)
	if failed := r.events("dependency.failed"); len(failed) != 1 || failed[0]["dependency"] != "postgres" {
		t.Errorf("dependency.failed %v, want one for postgres", failed)
	}
}

// @spec API-REQ-008
func TestConnectionsAreNotHeldWithoutLimit(t *testing.T) {
	cfg := api.Config{ReadTime: 10 * time.Second, ResolveLimit: 7 * time.Second, MaxWait: 25 * time.Second}
	srv := api.New(cfg).HTTP("127.0.0.1:0")
	if srv.IdleTimeout != 5*time.Minute {
		t.Errorf("idle timeout %v, want 5m when not set", srv.IdleTimeout)
	}
	if want := 10*time.Second + 7*time.Second + 25*time.Second + time.Minute; srv.WriteTimeout != want {
		t.Errorf("an answer is cut off after %v, want %v", srv.WriteTimeout, want)
	}
	cfg.IdleTimeout = 90 * time.Second
	if got := api.New(cfg).HTTP("127.0.0.1:0").IdleTimeout; got != 90*time.Second {
		t.Errorf("idle timeout %v, want the 90s set", got)
	}

	// An idle connection is closed by the server.
	r := newRig(t, func(c *api.Config) { c.IdleTimeout = 300 * time.Millisecond })
	conn, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // test
	if _, err := conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("the idle connection was not closed: %v", err)
	}
	if took := time.Since(start); took < 250*time.Millisecond {
		t.Errorf("closed after %v, want it kept for the idle timeout", took)
	}
}

// @spec API-OPS-005, API-OPS-008
func TestAReplicaAskedToStopIsNotReadyAtOnceAndServesForTheDrainDelay(t *testing.T) {
	svc := startService(t, func(s *api.Settings, _ *service) { s.DrainDelay = 1500 * time.Millisecond })
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	token := signedToken(t, svc.priv)
	post := func() int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, svc.url+"/v1/scans", strings.NewReader(appBody))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := (&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	start := time.Now()
	svc.stop()
	waitFor(t, "not ready", func() bool { return svc.status("/readyz") == 503 })
	if took := time.Since(start); took > 700*time.Millisecond {
		t.Errorf("not ready %v after being asked to stop, want at once", took)
	}
	// New connections are still accepted and answered.
	if status := post(); status != 202 {
		t.Errorf("a submission during the drain delay answered %d, want 202", status)
	}
	select {
	case err := <-svc.done:
		if err != nil {
			t.Errorf("Serve returned %v", err)
		}
		if took := time.Since(start); took < 1400*time.Millisecond {
			t.Errorf("Serve returned %v after being asked to stop, want it to serve for the drain delay", took)
		}
		svc.done <- nil
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
	}
	if status := post(); status != 0 {
		t.Errorf("a submission after the replica stopped answered %d", status)
	}
}

// @spec JOB-STORE-012, JOB-STORE-013
func TestAReplicaWhoseSchemaIsBehindSaysSoAndDoesNotStart(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test
	settings := api.Settings{
		DatabaseURL: testdb.Empty(t), KeysURL: "http://127.0.0.1:1/keys",
		Issuer: issuer, Audience: audience, Registries: []string{"registry.test"},
		MaxWait: time.Second, MaxWaiters: 1, WatchEvery: time.Second, ResolveLimit: time.Second,
		LinkLifetime: time.Minute, ShutdownLimit: time.Second, Jobs: testJobSettings(),
	}
	out := &syncBuffer{}
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceAPI, Version: "1.2.3", Instance: "api-1"})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := api.Serve(ctx, settings, api.Dependencies{Resolver: &resolver{}, Signer: &signer{}}, l, log); err == nil {
		t.Fatal("Serve started on a database with no schema")
	}
	if !strings.Contains(out.String(), `"error_code":"SCHEMA_BEHIND"`) || !strings.Contains(out.String(), `"dependency":"postgres"`) {
		t.Errorf("the log does not say the schema is behind: %s", out.String())
	}
	if strings.Contains(out.String(), "service.started") {
		t.Error("the replica started")
	}
}
