package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

// client gives up on a replica that never answers.
var client = &http.Client{Timeout: 10 * time.Second}

// proxy relays connections to the database and can be cut off, as a network can.
type proxy struct {
	addr  string
	mu    sync.Mutex
	l     net.Listener
	conns []net.Conn
}

func newProxy(t *testing.T, target string) *proxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: l.Addr().String(), l: l}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, in, out)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	t.Cleanup(p.cut)
	return p
}

// cut ends every connection and refuses new ones.
func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.l.Close()
	for _, c := range p.conns {
		_ = c.Close()
	}
}

// service is an API replica run by Serve.
type service struct {
	t      *testing.T
	url    string
	stop   context.CancelFunc
	done   chan error
	out    *syncBuffer
	reg    *resolver
	signer *signer
	dbURL  string
	priv   ed25519.PrivateKey
}

// startService runs Serve over a new database, a gateway that publishes a key,
// and the stand-ins for registry access and SBOM signing.
func startService(t *testing.T, change ...func(*api.Settings, *service)) *service {
	t.Helper()
	svc := &service{t: t, out: &syncBuffer{}, reg: &resolver{}, signer: &signer{}, done: make(chan error, 1), dbURL: testdb.New(t)}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc.priv = priv
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pub),
		}}})
	}))
	t.Cleanup(keys.Close)
	settings := api.Settings{
		Listen: "127.0.0.1:0", KeysURL: keys.URL, Issuer: issuer, Audience: audience, Claim: "repositories",
		Registries: []string{"registry.test"}, CorrelationHeader: "X-Correlation-ID",
		MaxWait: 3 * time.Second, MaxWaiters: 100, WatchEvery: 20 * time.Millisecond, ResolveLimit: time.Second,
		LinkLifetime: 15 * time.Minute, ShutdownLimit: 2 * time.Second, Jobs: testJobSettings(),
	}
	for _, c := range change {
		c(&settings, svc)
	}
	settings.DatabaseURL = svc.dbURL
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc.url = "http://" + l.Addr().String()
	log := logging.New(logging.Config{Out: svc.out, Service: logging.ServiceAPI, Version: "1.2.3", Instance: "api-1"})
	ctx, cancel := context.WithCancel(context.Background())
	svc.stop = cancel
	go func() {
		svc.done <- api.Serve(ctx, settings, api.Dependencies{Resolver: svc.reg, Signer: svc.signer}, l, log)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-svc.done: //nolint:errcheck // the result was checked by the test, if it cared
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return svc
}

func (s *service) status(path string, wait ...string) int {
	s.t.Helper()
	req, _ := http.NewRequestWithContext(s.t.Context(), http.MethodGet, s.url+path, nil)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close() //nolint:errcheck // read only
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// @spec API-OPS-002, API-OPS-003
func TestAReplicaBecomesReadyOnceItHoldsTheGatewaysKeys(t *testing.T) {
	svc := startService(t)
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	if svc.status("/healthz") != 200 {
		t.Error("healthz is not 200")
	}
}

// @spec API-OPS-002
func TestAReplicaWhoseDatabaseIsCutOffStopsBeingReady(t *testing.T) {
	var p *proxy
	svc := startService(t, func(_ *api.Settings, s *service) {
		target := os.Getenv("WHALEWATCH_TEST_DATABASE_URL")
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		p = newProxy(t, u.Host)
		u2, _ := url.Parse(s.dbURL)
		u2.Host = p.addr
		s.dbURL = u2.String()
	})
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	p.cut()
	waitFor(t, "an unready replica", func() bool { return svc.status("/readyz") == 503 })
	if svc.status("/healthz") != 200 {
		t.Error("a replica that is not ready is not alive")
	}
}

// @spec API-OPS-004, JOB-SWEEP-001
func TestEveryReplicaSweepsWithoutBeingAskedToByAnyRequest(t *testing.T) {
	svc := startService(t)
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	store, err := jobs.Open(t.Context(), svc.dbURL, testJobSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sub, err := store.Submit(t.Context(), jobs.Target{
		Registry: "registry.test", Repository: "team/app", Reference: "registry.test/team/app:1", Digest: digest, Platform: "linux/amd64",
	}, jobs.Requester{CorrelationID: "c", CorrelationSource: "generated", Caller: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	// A worker takes the job and is lost: its lease lapses and is never renewed.
	if c, err := store.Claim(t.Context(), jobs.ToolVersions{}); err != nil || c == nil || c.ScanID != sub.ScanID {
		t.Fatalf("claim: %v %v", c, err)
	}
	waitFor(t, "the sweeper to give the job back", func() bool {
		sum, err := store.Summary(t.Context(), sub.ScanID)
		return err == nil && sum.State == jobs.Queued
	})
}

// @spec API-OPS-006
func TestAReplicaAskedToStopAnswersWaitingRequestsAndExits(t *testing.T) {
	svc := startService(t)
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	token := signedToken(t, svc.priv)
	post := func(wait string) (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, svc.url+"/v1/scans?wait="+wait, strings.NewReader(`{"reference":"registry.test/team/app:1"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close() //nolint:errcheck // read only
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if status, body := post("0"); status != 202 {
		t.Fatalf("a submission answered %d %s, want 202", status, body)
	}
	type answer struct {
		status int
		body   string
	}
	got := make(chan answer, 1)
	go func() { s, b := post("3"); got <- answer{s, b} }()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	svc.stop()
	select {
	case a := <-got:
		if a.status != 202 || time.Since(start) > 1500*time.Millisecond {
			t.Errorf("the waiting request was answered %d %s after %v, want 202 at once", a.status, a.body, time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting request was not answered")
	}
	select {
	case err := <-svc.done:
		if err != nil {
			t.Errorf("Serve returned %v after a clean stop", err)
		}
		svc.done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	if conn, err := net.DialTimeout("tcp", strings.TrimPrefix(svc.url, "http://"), time.Second); err == nil {
		_ = conn.Close()
		t.Error("the replica still accepts connections after it stopped")
	}
	started, stopping := svc.eventsOf("service.started"), svc.eventsOf("service.stopping")
	if len(started) != 1 || len(stopping) != 1 || stopping[0]["reason_code"] != "SHUTDOWN" {
		t.Errorf("service.started %v, service.stopping %v, want one each, stopping for SHUTDOWN", started, stopping)
	}
}

// @spec API-OPS-006
func TestAReplicaThatCannotFinishItsRequestsExitsWhenTheShutdownLimitPasses(t *testing.T) {
	svc := startService(t, func(s *api.Settings, _ *service) {
		s.ShutdownLimit = 500 * time.Millisecond
		s.ResolveLimit = 20 * time.Second
	})
	waitFor(t, "a ready replica", func() bool { return svc.status("/readyz") == 200 })
	release := make(chan struct{})
	defer close(release)
	svc.reg.resolve = func(ctx context.Context, _ api.Reference, _ string) (api.Resolved, error) {
		select { // a registry that does not answer
		case <-release:
		case <-ctx.Done():
		}
		return api.Resolved{}, ctx.Err()
	}
	token := signedToken(t, svc.priv)
	go func() {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, svc.url+"/v1/scans", strings.NewReader(`{"reference":"registry.test/team/app:1"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	waitFor(t, "the request to reach the registry", func() bool { return len(svc.reg.called()) > 0 })
	start := time.Now()
	svc.stop()
	select {
	case err := <-svc.done:
		if d := time.Since(start); d < 400*time.Millisecond || d > 3*time.Second {
			t.Errorf("Serve returned after %v, want about the 500 ms shutdown limit", d)
		}
		if err != nil {
			t.Errorf("Serve returned %v", err)
		}
		svc.done <- nil
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return when the shutdown limit passed")
	}
}

// @spec API-CFG-003
func TestAReplicaThatCannotUseItsJobStoreFailsToStartWithoutRepeatingItsURL(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test
	settings := api.Settings{
		DatabaseURL: "postgres://user:s3cret-password@127.0.0.1:1/none", KeysURL: "http://127.0.0.1:1/keys",
		Issuer: issuer, Audience: audience, Registries: []string{"registry.test"},
		MaxWait: time.Second, MaxWaiters: 1, WatchEvery: time.Second, ResolveLimit: time.Second,
		LinkLifetime: time.Minute, ShutdownLimit: time.Second, Jobs: testJobSettings(),
	}
	out := &syncBuffer{}
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceAPI, Version: "1.2.3", Instance: "api-1"})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	err = api.Serve(ctx, settings, api.Dependencies{Resolver: &resolver{}, Signer: &signer{}}, l, log)
	if err == nil {
		t.Fatal("Serve returned no error for a job store it cannot reach")
	}
	if strings.Contains(err.Error(), "s3cret-password") || strings.Contains(out.String(), "s3cret-password") {
		t.Error("the job store URL's password was repeated")
	}
}

func (s *service) eventsOf(name string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s.out.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == name {
			out = append(out, m)
		}
	}
	return out
}
