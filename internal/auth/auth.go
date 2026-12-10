// Package auth decides who a request comes from and what that caller may use.
// It verifies the gateway's tokens against the gateway's public keys, which it
// fetches and keeps, and matches the images a token allows.
//
// Only Ed25519 signatures are accepted. Keys of any other type in the gateway's
// key set are not used.
package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Why a token was refused. Verify returns one of these, and errors.Is tells
// them apart. None carries any part of the token.
var (
	// ErrNoToken: the Authorization header is absent, repeated, or not Bearer
	// with a token.
	ErrNoToken = errors.New("no bearer token")
	// ErrExpired: the token verified in every way except that its expiry has
	// passed.
	ErrExpired = errors.New("token expired")
	// ErrInvalid: the token failed any other check.
	ErrInvalid = errors.New("token invalid")
	// ErrUnavailable: the token is well formed but no public keys are held.
	ErrUnavailable = errors.New("no gateway keys held")
)

const (
	clockDifference = 60 * time.Second
	keySetLimit     = 1 << 20 // bytes of key set read
	fetchLimit      = 10 * time.Second
	failedGap       = 5 * time.Second // before a token may prompt a fetch after one that failed
	defaultClaim    = "repositories"
)

// Config is what a Verifier needs.
type Config struct {
	KeysURL  string // the gateway's key set
	Issuer   string // must equal the token's iss
	Audience string // must be or be in the token's aud
	Claim    string // the claim listing allowed images; "repositories" when empty
	Log      *logging.Logger

	Client  *http.Client     // for fetching keys; a client with a 10 second limit when nil
	Now     func() time.Time // time.Now when nil; judges tokens and spaces unknown-key fetches
	Refresh time.Duration    // between routine fetches; an hour when zero
	Gap     time.Duration    // least between fetches that a token or an empty store prompts; a minute when zero
}

// A Verifier holds the gateway's public keys and verifies tokens with them.
type Verifier struct {
	cfg    Config
	parser *jwt.Parser

	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey

	fetchMu  sync.Mutex    // guards the two below
	fetching chan struct{} // closed when the fetch under way ends; nil when none is
	next     time.Time     // before this, by cfg.Now, no token prompts a fetch
}

// New returns a Verifier that holds no keys until Run has fetched them.
func New(cfg Config) *Verifier {
	if cfg.Claim == "" {
		cfg.Claim = defaultClaim
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: fetchLimit}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Refresh <= 0 {
		cfg.Refresh = time.Hour
	}
	if cfg.Gap <= 0 {
		cfg.Gap = time.Minute
	}
	return &Verifier{
		cfg: cfg,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
			jwt.WithTimeFunc(cfg.Now),
			jwt.WithLeeway(clockDifference),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.Audience),
			jwt.WithExpirationRequired(),
		),
	}
}

// Run fetches the keys now, again every Refresh, and every Gap while none is
// held, until ctx ends.
//
// @spec API-AUTH-007, API-AUTH-009
func (v *Verifier) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-v.start(false):
		}
		wait := v.cfg.Refresh
		if !v.Ready() {
			wait = v.cfg.Gap
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Ready reports whether any key is held.
func (v *Verifier) Ready() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.keys) > 0
}

// start begins a fetch, unless one is under way, and returns a channel closed
// when the fetch under way ends. A fetch that a token prompts is not begun
// while the last one is too recent, and the channel is then nil.
//
// The fetch belongs to the process and to no request: it has a time limit of its
// own, and a caller that goes away does not stop it, so a request cannot use up
// the fetch and leave the next genuine token refused. The time before which no
// token prompts another is counted from when the fetch ends, by how it ended.
//
// @spec API-AUTH-008, API-AUTH-013
func (v *Verifier) start(prompted bool) <-chan struct{} {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if v.fetching != nil {
		return v.fetching
	}
	if prompted && v.cfg.Now().Before(v.next) {
		return nil
	}
	done := make(chan struct{})
	v.fetching = done
	finish := func(fetched bool) {
		gap := v.cfg.Gap
		if !fetched {
			gap = min(gap, failedGap)
		}
		v.fetchMu.Lock()
		v.next, v.fetching = v.cfg.Now().Add(gap), nil
		v.fetchMu.Unlock()
		close(done)
	}
	v.cfg.Log.GoOr("auth.fetch_keys", func() {
		ctx, cancel := context.WithTimeout(context.Background(), fetchLimit)
		defer cancel()
		finish(v.fetch(ctx))
	}, func() { finish(false) })
	return done
}

// fetch replaces the keys held with the gateway's, and logs a failure, leaving
// the keys held as they were. It says whether it replaced them.
//
// @spec API-AUTH-010
func (v *Verifier) fetch(ctx context.Context) bool {
	keys, err := v.fetchKeys(ctx)
	if err != nil {
		if v.cfg.Log != nil {
			v.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{
				Dependency: logging.DependencyGatewayKeys, ErrorCode: logging.ErrorUnknown, Err: err,
			})
		}
		return false
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return true
}

func (v *Verifier) fetchKeys(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.KeysURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read only
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the gateway answered %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, keySetLimit)).Decode(&set); err != nil {
		return nil, fmt.Errorf("the key set cannot be read: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" ||
			(k.Alg != "" && k.Alg != "EdDSA") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("the key set holds no usable key")
	}
	return keys, nil
}

// key returns the held key of that name. When it is not held, the keys are
// fetched first if the last fetch allows, and the request waits for the fetch
// under way for as long as the request lasts.
//
// @spec API-AUTH-008, API-AUTH-013
func (v *Verifier) key(ctx context.Context, kid string) (ed25519.PublicKey, bool) {
	if k, ok := v.held(kid); ok {
		return k, true
	}
	if fetched := v.start(true); fetched != nil {
		select {
		case <-fetched:
		case <-ctx.Done():
		}
	}
	return v.held(kid)
}

func (v *Verifier) held(kid string) (ed25519.PublicKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok := v.keys[kid]
	return k, ok
}

// A Caller is who a verified token names and the images it allows.
type Caller struct {
	ID      string // the token's sub
	allowed []pattern
}

// Verify checks the values of the Authorization header (all of them, so that a
// repeated header is seen) and returns the caller the token names. When it
// fails the error is ErrNoToken, ErrExpired, ErrInvalid, or ErrUnavailable.
//
// @spec API-AUTH-001, API-AUTH-003, API-AUTH-004, API-AUTH-005, API-AUTH-006, API-AUTH-011
func (v *Verifier) Verify(ctx context.Context, authorization []string) (Caller, error) {
	raw, ok := bearerToken(authorization)
	if !ok {
		return Caller{}, ErrNoToken
	}
	unverified := jwt.MapClaims{}
	if _, _, err := v.parser.ParseUnverified(raw, &unverified); err != nil {
		return Caller{}, ErrInvalid
	}
	if !v.Ready() {
		return Caller{}, ErrUnavailable
	}
	claims := jwt.MapClaims{}
	_, err := v.parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("no key named")
		}
		k, ok := v.key(ctx, kid)
		if !ok {
			return nil, errors.New("key not held")
		}
		return k, nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) && !errors.Is(err, jwt.ErrTokenSignatureInvalid) &&
			!errors.Is(err, jwt.ErrTokenInvalidIssuer) && !errors.Is(err, jwt.ErrTokenInvalidAudience) &&
			!errors.Is(err, jwt.ErrTokenNotValidYet) && !errors.Is(err, jwt.ErrTokenRequiredClaimMissing) {
			return Caller{}, ErrExpired
		}
		return Caller{}, ErrInvalid
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return Caller{}, ErrInvalid
	}
	return Caller{ID: sub, allowed: patterns(claims[v.cfg.Claim])}, nil
}

// bearerToken is the token of an Authorization header that holds exactly one
// value, of the form "Bearer" and a token.
func bearerToken(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}
