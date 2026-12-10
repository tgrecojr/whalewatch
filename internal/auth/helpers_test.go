package auth_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

const (
	issuer   = "https://gateway.test"
	audience = "whalewatch"
)

// key is a signing key the test made, with the JWK the gateway would publish.
type key struct {
	kid    string
	alg    string // what the key set says; empty to leave it out
	secret crypto.Signer
	method jwt.SigningMethod
	jwk    map[string]any
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var (
	rsaOnce sync.Once
	rsaPair [2]*rsa.PrivateKey
)

// rsaKey makes (or reuses, since RSA keys are slow to make) the n'th RSA key.
func rsaKey(t *testing.T, kid string, n int) *key {
	t.Helper()
	rsaOnce.Do(func() {
		for i := range rsaPair {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			rsaPair[i] = k
		}
	})
	k := rsaPair[n]
	return &key{kid: kid, alg: "RS256", secret: k, method: jwt.SigningMethodRS256, jwk: map[string]any{
		"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}}
}

func ecKey(t *testing.T, kid string) *key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &key{kid: kid, alg: "ES256", secret: k, method: jwt.SigningMethodES256, jwk: map[string]any{
		"kty": "EC", "kid": kid, "alg": "ES256", "crv": "P-256",
		"x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32))),
	}}
}

func edKey(t *testing.T, kid string) *key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &key{kid: kid, alg: "EdDSA", secret: priv, method: jwt.SigningMethodEdDSA, jwk: map[string]any{
		"kty": "OKP", "kid": kid, "alg": "EdDSA", "crv": "Ed25519", "x": b64(pub),
	}}
}

// withoutAlg is the same key published without naming an algorithm.
func (k *key) withoutAlg() *key {
	c := *k
	c.alg = ""
	c.jwk = map[string]any{}
	for name, v := range k.jwk {
		if name != "alg" {
			c.jwk[name] = v
		}
	}
	return &c
}

// gateway is a stand-in for the gateway's key set URL.
type gateway struct {
	t     *testing.T
	srv   *httptest.Server
	mu    sync.Mutex
	keys  []*key
	body  string // sent instead of the key set when not empty
	fail  int    // status to answer with instead when not zero
	count int
	hold  chan struct{} // when set, an answer waits until it is closed
}

func newGateway(t *testing.T, keys ...*key) *gateway {
	g := &gateway{t: t, keys: keys}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		g.mu.Lock()
		g.count++
		hold := g.hold
		g.mu.Unlock()
		if hold != nil {
			<-hold
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.fail != 0 {
			http.Error(w, "down", g.fail)
			return
		}
		if g.body != "" {
			_, _ = w.Write([]byte(g.body))
			return
		}
		set := []map[string]any{}
		for _, k := range g.keys {
			set = append(set, k.jwk)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gateway) set(f func(*gateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

func (g *gateway) fetches() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.count
}

// clock is a time the test moves.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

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

// rig is a Verifier over a gateway stand-in, started.
type rig struct {
	t   *testing.T
	gw  *gateway
	clk *clock
	out *syncBuffer
	v   *auth.Verifier
}

// newRig starts a Verifier whose gateway publishes keys. Routine fetches are
// rare and the gap is long unless a test changes them.
func newRig(t *testing.T, keys []*key, change ...func(*auth.Config)) *rig {
	t.Helper()
	return newRigWith(t, keys, func(*gateway) {}, change...)
}

// newRigWith is newRig with the gateway set up before the Verifier starts.
func newRigWith(t *testing.T, keys []*key, setup func(*gateway), change ...func(*auth.Config)) *rig {
	t.Helper()
	r := &rig{t: t, gw: newGateway(t, keys...), out: &syncBuffer{}, clk: &clock{at: time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)}}
	setup(r.gw)
	cfg := auth.Config{
		KeysURL: r.gw.srv.URL, Issuer: issuer, Audience: audience,
		Log: logging.New(logging.Config{Out: r.out, Service: logging.ServiceAPI, Version: "1.2.3", Instance: "api-1"}),
		Now: r.clk.now, Refresh: time.Hour, Gap: time.Minute,
	}
	for _, c := range change {
		c(&cfg)
	}
	r.v = auth.New(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.v.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

// ready waits for the Verifier to hold keys.
func (r *rig) ready() {
	r.t.Helper()
	waitFor(r.t, "keys held", r.v.Ready)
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

// claims are a token's claims, valid at the rig's time unless changed.
func (r *rig) claims(change ...func(jwt.MapClaims)) jwt.MapClaims {
	c := jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": "ci-pipeline",
		"exp": r.clk.now().Add(time.Hour).Unix(), "iat": r.clk.now().Unix(),
		"repositories": []any{"registry.test/team/*"},
	}
	for _, f := range change {
		f(c)
	}
	return c
}

// sign makes a token of the claims, signed by k.
func sign(t *testing.T, k *key, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(k.method, claims)
	tok.Header["kid"] = k.kid
	s, err := tok.SignedString(k.secret)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// bearer is the header a client would send for a token.
func bearer(token string) []string { return []string{"Bearer " + token} }

// verify checks a token the way a request would present it.
func (r *rig) verify(token string) (auth.Caller, error) {
	r.t.Helper()
	return r.v.Verify(r.t.Context(), bearer(token))
}

// events are the log lines of one kind.
func (r *rig) events(name string) []map[string]any {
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
