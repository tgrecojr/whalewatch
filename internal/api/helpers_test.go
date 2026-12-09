package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

const (
	issuer   = "https://gateway.test"
	audience = "whalewatch"
	digest   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB  = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var errUnavailable = errors.New("unavailable")

// syncBuffer is a log output that can be read while it is written.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// store is the job store with hooks, as the API sees it.
type store struct {
	*jobs.Store
	mu        sync.Mutex
	submitted []submission
	summaries int
	down      bool // every call fails
}

type submission struct {
	Target jobs.Target
	By     jobs.Requester
}

func (s *store) Submit(ctx context.Context, t jobs.Target, by jobs.Requester) (jobs.Submission, error) {
	s.mu.Lock()
	s.submitted = append(s.submitted, submission{t, by})
	down := s.down
	s.mu.Unlock()
	if down {
		return jobs.Submission{}, errUnavailable
	}
	return s.Store.Submit(ctx, t, by)
}

func (s *store) Summary(ctx context.Context, id string) (jobs.Summary, error) {
	s.mu.Lock()
	s.summaries++
	down := s.down
	s.mu.Unlock()
	if down {
		return jobs.Summary{}, errUnavailable
	}
	return s.Store.Summary(ctx, id)
}

func (s *store) submissions() []submission {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]submission(nil), s.submitted...)
}

// resolver is a registry stand-in that answers as a registry would.
type resolver struct {
	mu      sync.Mutex
	calls   []call
	resolve func(ctx context.Context, ref api.Reference, platform string) (api.Resolved, error)
}

type call struct {
	Ref      api.Reference
	Platform string
}

func (r *resolver) Resolve(ctx context.Context, ref api.Reference, platform string) (api.Resolved, error) {
	r.mu.Lock()
	r.calls = append(r.calls, call{ref, platform})
	f := r.resolve
	r.mu.Unlock()
	if f != nil {
		return f(ctx, ref, platform)
	}
	return api.Resolved{Digest: digest, Platform: "linux/amd64"}, nil
}

func (r *resolver) called() []call {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]call(nil), r.calls...)
}

// rig is the API, running over a real job store, a gateway stand-in, and a
// registry stand-in.
type rig struct {
	t        *testing.T
	jobs     *store
	reg      *resolver
	out      *syncBuffer
	url      string
	addr     string
	priv     ed25519.PrivateKey
	verifier *auth.Verifier
	conn     *pgx.Conn
}

// newRig starts the API. Tokens made by token() verify; the gateway publishes
// the key unless a test says otherwise.
func newRig(t *testing.T, change ...func(*api.Config)) *rig {
	t.Helper()
	r := &rig{t: t, out: &syncBuffer{}, reg: &resolver{}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.priv = priv
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "x": base64.RawURLEncoding.EncodeToString(pub),
		}}})
	}))
	t.Cleanup(keys.Close)
	log := logging.New(logging.Config{Out: r.out, Service: logging.ServiceAPI, Version: "1.2.3", Instance: "api-1"})
	r.verifier = auth.New(auth.Config{KeysURL: keys.URL, Issuer: issuer, Audience: audience, Log: log})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.verifier.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, "gateway keys", r.verifier.Ready)

	settings := jobs.Settings{
		AttemptLimit: 2 * time.Second, DeliveryWindow: time.Second, SBOMLimit: 400 * time.Millisecond,
		Margin: 500 * time.Millisecond, Attempts: 3, Lease: 600 * time.Millisecond, Renewal: 100 * time.Millisecond,
		AgeLimit: time.Hour, RetryDelays: []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
		Poll: 20 * time.Millisecond, Sweep: 100 * time.Millisecond, Retention: time.Hour,
	}
	url := testdb.New(t)
	real, err := jobs.Open(t.Context(), url, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(real.Close)
	r.jobs = &store{Store: real}
	if r.conn, err = pgx.Connect(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.conn.Close(context.Background()) })

	cfg := api.Config{
		Jobs: r.jobs, Resolver: r.reg, Auth: r.verifier, Log: log,
		Registries:   []string{"registry.test", "reg.test:5000"},
		ResolveLimit: time.Second, ReadTime: 10 * time.Second,
	}
	for _, c := range change {
		c(&cfg)
	}
	srv := api.New(cfg).HTTP("127.0.0.1:0")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	r.addr = l.Addr().String()
	r.url = "http://" + r.addr
	return r
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// token is a verifying token for the caller; patterns are the images it allows.
func (r *rig) token(sub string, patterns ...string) string {
	return r.tokenWith(func(c jwt.MapClaims) {
		c["sub"] = sub
		list := []any{}
		for _, p := range patterns {
			list = append(list, p)
		}
		c["repositories"] = list
	})
}

func (r *rig) tokenWith(change func(jwt.MapClaims)) string {
	c := jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": "ci-pipeline", "exp": time.Now().Add(time.Hour).Unix(),
		"repositories": []any{"registry.test/team/*", "reg.test:5000/a/b"},
	}
	if change != nil {
		change(c)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(r.priv)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// A reply is what the API answered.
type reply struct {
	Status int
	Header http.Header
	Body   []byte
}

// An ask is a request to make. A request without Header["Authorization"] carries
// a token for the usual caller, unless NoAuth.
type ask struct {
	Method, Path string
	Body         string
	Header       http.Header
	NoAuth       bool
}

func (r *rig) send(a ask) reply {
	r.t.Helper()
	if a.Method == "" {
		a.Method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(r.t.Context(), a.Method, r.url+a.Path, strings.NewReader(a.Body))
	if err != nil {
		r.t.Fatal(err)
	}
	for k, v := range a.Header {
		req.Header[k] = v
	}
	if !a.NoAuth && req.Header.Get("Authorization") == "" && a.Header["Authorization"] == nil {
		req.Header.Set("Authorization", "Bearer "+r.token("ci-pipeline", "registry.test/team/*", "reg.test:5000/a/b"))
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // read only
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	return reply{resp.StatusCode, resp.Header, body}
}

// submit asks for an image to be scanned, with the usual caller.
func (r *rig) submit(reference string, platform ...string) reply {
	r.t.Helper()
	body := map[string]any{"reference": reference}
	if len(platform) > 0 {
		body["platform"] = platform[0]
	}
	b, _ := json.Marshal(body)
	return r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: string(b)})
}

// get reads a job, with the usual caller.
func (r *rig) get(scanID string) reply {
	r.t.Helper()
	return r.send(ask{Path: "/v1/scans/" + scanID})
}

// errorOf is the error an answer holds.
type apiError struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	ScanID    string   `json:"scan_id"`
	Available []string `json:"available"`
}

func (p reply) err() apiError {
	var body struct {
		Error apiError `json:"error"`
	}
	_ = json.Unmarshal(p.Body, &body)
	return body.Error
}

// wantError fails the test unless the answer is that error.
func (p reply) wantError(t *testing.T, status int, code string) {
	t.Helper()
	if p.Status != status || p.err().Code != code {
		t.Errorf("answered %d %q (%s), want %d %s", p.Status, p.err().Code, p.Body, status, code)
	}
}

// scanID is the scan ID of a 202.
func (p reply) scanID(t *testing.T) string {
	t.Helper()
	var body struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(p.Body, &body); err != nil || body.ScanID == "" {
		t.Fatalf("answer %d %s holds no scan ID", p.Status, p.Body)
	}
	return body.ScanID
}

// fail makes the job FAILED, as a worker would.
func (r *rig) fail(scanID string) {
	r.t.Helper()
	c, err := r.jobs.Claim(r.t.Context(), jobs.ToolVersions{})
	if err != nil || c == nil || c.ScanID != scanID {
		r.t.Fatalf("claimed %v (%v) while making %s fail", c, err, scanID)
	}
	if _, err := r.jobs.Fail(r.t.Context(), c.Held); err != nil {
		r.t.Fatal(err)
	}
}

// events are the log lines of one kind.
func (r *rig) events(name string) []map[string]any {
	r.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(r.out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			r.t.Fatalf("log line is not JSON: %q", line)
		}
		if m["event"] == name {
			out = append(out, m)
		}
	}
	return out
}

// requests are the request.completed lines; the API logs one after it answers.
func (r *rig) requests(n int) []map[string]any {
	r.t.Helper()
	waitFor(r.t, "request.completed lines", func() bool { return len(r.events("request.completed")) >= n })
	return r.events("request.completed")
}

// quiet fails the test if an event of that kind was logged.
func (r *rig) quiet(events ...string) {
	r.t.Helper()
	for _, e := range events {
		if n := len(r.events(e)); n != 0 {
			r.t.Errorf("%d %s lines, want none", n, e)
		}
	}
}

func toolVersions() jobs.ToolVersions { return jobs.ToolVersions{} }

// exec runs SQL against the job store's database.
func (r *rig) exec(sql string, args ...any) {
	r.t.Helper()
	if _, err := r.conn.Exec(r.t.Context(), sql, args...); err != nil {
		r.t.Fatal(err)
	}
}
