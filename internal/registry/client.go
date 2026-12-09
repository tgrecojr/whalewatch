// Package registry is the platform's only dealing with image registries: it
// resolves a reference to one image and pulls that image into an OCI layout.
// See docs/intent/registry/registry-design.md.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Options are what a Client needs.
type Options struct {
	Config    *Config
	Limits    Limits
	Transport http.RoundTripper // NewTransport() when nil
	ECR       ECRAuth           // DefaultECRAuth when nil
	Log       *logging.Logger   // nothing is logged when nil
	Sleep     func(ctx context.Context, d time.Duration)
	Now       func() time.Time // time.Now when nil
}

// Client resolves and pulls images. It is safe for concurrent use and shares its
// connections and tokens among all callers.
type Client struct {
	cfg    *Config
	limits Limits
	http   *http.Client
	ecr    ECRAuth
	log    *logging.Logger
	sleep  func(ctx context.Context, d time.Duration)
	now    func() time.Time
}

const (
	maxRedirects = 5
	maxRetries   = 3
	ecrMargin    = 5 * time.Minute
)

var retryWaits = [maxRetries]time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 900 * time.Millisecond}

var errRedirectRefused = errors.New("a redirect was refused")

// New returns a Client.
//
// @spec REG-CFG-010, REG-PULL-019
func New(o Options) *Client {
	c := &Client{cfg: o.Config, limits: o.Limits.withDefaults(), ecr: o.ECR, log: o.Log, sleep: o.Sleep, now: o.Now}
	if c.ecr == nil {
		c.ecr = DefaultECRAuth
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.sleep == nil {
		c.sleep = func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	rt := o.Transport
	if rt == nil {
		rt = NewTransport()
	}
	c.http = &http.Client{Transport: rt, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects || req.URL.Scheme != "https" {
			return errRedirectRefused
		}
		req.Header.Del("Authorization") // a download host is given no credential
		return nil
	}}
	return c
}

// class says what a failed request means.
type class int

const (
	classUnavailable class = iota // the registry could not answer, or answered what is not a registry's
	classNotFound
	classRefused  // the service's credentials were refused
	classContent  // the registry's content is not what was asked for
	classFormat   // the image cannot be scanned
	classLimit    // the image is over a limit
	classLocal    // the worker's own disk
	classNotKnown // the registry is not configured
)

// failure is why a step failed.
type failure struct {
	class      class
	status     int
	err        error
	retryable  bool
	retryAfter time.Duration
	image      *imageProblem
}

type imageProblem struct{ limit, reason string }

func (f *failure) Error() string { return f.err.Error() }

func unavailable(host string, status int, retry bool, why string) *failure {
	msg := host + " is unavailable: " + why
	if status != 0 {
		msg = fmt.Sprintf("%s is unavailable: status %d", host, status)
	}
	return &failure{class: classUnavailable, status: status, err: errors.New(msg), retryable: retry}
}

func content(host, why string) *failure {
	return &failure{class: classContent, err: fmt.Errorf("%s sent content that is not what was asked for: %s", host, why), retryable: true}
}

func unsupported(reason string) *failure {
	return &failure{class: classFormat, err: errors.New("the image cannot be scanned: " + reason), image: &imageProblem{reason: reason}}
}

func overLimit(limit, reason string) *failure {
	return &failure{class: classLimit, err: errors.New("the image is over a limit: " + reason), image: &imageProblem{limit: limit, reason: reason}}
}

// try runs step, retrying a failure that may pass up to three times with short
// waits while ctx lasts. A 429's Retry-After is waited out when it fits.
//
// @spec REG-RES-023, REG-PULL-011
func (c *Client) try(ctx context.Context, step func() *failure) *failure {
	for attempt := 0; ; attempt++ {
		f := step()
		if f == nil || !f.retryable || attempt == maxRetries || ctx.Err() != nil {
			return f
		}
		wait := retryWaits[attempt]
		if f.retryAfter > 0 {
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < f.retryAfter {
				return f
			} else if !ok && f.retryAfter > 30*time.Second {
				return f
			}
			wait = f.retryAfter
		}
		c.sleep(ctx, wait)
		if ctx.Err() != nil {
			return f
		}
	}
}

// credentials are what to send to the registry itself.
//
// @spec REG-CFG-004, REG-CFG-005, REG-CFG-009
func (c *Client) credentials(ctx context.Context, e *entry) (user, pass string, err error) {
	switch e.kind {
	case kindBasic:
		if user, err = e.user.read(); err != nil {
			return "", "", err
		}
		pass, err = e.pass.read()
		return user, pass, err
	case kindECR:
		pass, err = c.ecrToken(ctx, e)
		return "AWS", pass, err
	}
	return "", "", nil
}

// ecrToken is the ECR token, kept until shortly before it expires and refreshed
// by one caller at a time.
//
// @spec REG-CFG-006
func (c *Client) ecrToken(ctx context.Context, e *entry) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ecr != "" && c.now().Add(ecrMargin).Before(e.ecrExp) {
		return e.ecr, nil
	}
	token, exp, err := c.ecr(ctx, e.region)
	if err != nil {
		return "", err
	}
	e.ecr, e.ecrExp = token, exp
	return token, nil
}

func (c *Client) forgetECR(e *entry, token string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ecr == token {
		e.ecr = ""
	}
}

// get makes one request to a registry and returns its body for a 200, or why it
// did not. repo scopes a token. The caller closes the body.
//
// @spec REG-SEC-001, REG-SEC-002, REG-CFG-008, REG-CFG-011
func (c *Client) get(ctx context.Context, e *entry, path, repo string, accept []string) (*http.Response, *failure) {
	target := "https://" + e.host + path
	scope := "repository:" + repo + ":pull"
	refreshedECR, fetchedToken := false, false
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, unavailable(e.host, 0, false, "the request cannot be made")
		}
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		user, pass, err := c.credentials(ctx, e)
		if err != nil {
			return nil, unavailable(e.host, 0, false, "its credentials cannot be read")
		}
		e.mu.Lock()
		tok, haveTok := e.bearer[scope]
		e.mu.Unlock()
		switch {
		case haveTok && c.now().Before(tok.expires):
			req.Header.Set("Authorization", "Bearer "+tok.value)
		case user != "" || pass != "":
			req.SetBasicAuth(user, pass)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, unavailable(e.host, 0, false, "the time ran out")
			}
			return nil, unavailable(e.host, 0, !errors.Is(err, errRedirectRefused), "the connection failed")
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			return resp, nil
		case resp.StatusCode == http.StatusUnauthorized && resp.Request.URL.Host == e.host:
			challenge := resp.Header.Get("WWW-Authenticate")
			_ = resp.Body.Close()
			if realm, ok := parseBearer(challenge); ok && !fetchedToken {
				fetchedToken = true
				if f := c.fetchToken(ctx, e, realm, scope, user, pass); f != nil {
					return nil, f
				}
				continue
			}
			if e.kind == kindECR && !refreshedECR {
				refreshedECR = true
				c.forgetECR(e, pass)
				continue
			}
			return nil, &failure{class: classRefused, status: 401, err: unavailable(e.host, 401, false, "").err}
		}
		f := c.classify(e, resp)
		_ = resp.Body.Close()
		return nil, f
	}
}

func (c *Client) classify(e *entry, resp *http.Response) *failure {
	redirected := resp.Request.URL.Host != e.host
	switch s := resp.StatusCode; {
	case s == http.StatusNotFound:
		return &failure{class: classNotFound, status: s, err: fmt.Errorf("%s: not found", e.host)}
	case s == http.StatusUnauthorized || s == http.StatusForbidden:
		f := &failure{class: classRefused, status: s, err: unavailable(e.host, s, false, "").err}
		if redirected {
			f.class = classUnavailable // a download link that expired, not the credentials
			f.err = unavailable(e.host, s, false, "").err
			f.image = &imageProblem{reason: "link"}
		}
		return f
	case s == http.StatusTooManyRequests:
		f := unavailable(e.host, s, true, "")
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			f.retryAfter = time.Duration(secs) * time.Second
		}
		return f
	case s >= 500:
		return unavailable(e.host, s, true, "")
	}
	return unavailable(e.host, resp.StatusCode, false, "")
}

func expiredLink(f *failure) bool { return f != nil && f.image != nil && f.image.reason == "link" }

// parseBearer returns the realm of a Bearer challenge.
func parseBearer(challenge string) (string, bool) {
	rest, ok := strings.CutPrefix(challenge, "Bearer ")
	if !ok {
		return "", false
	}
	params := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			params[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	realm := params["realm"]
	if realm == "" {
		return "", false
	}
	u, _ := url.Parse(realm)
	q := u.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}

// fetchToken gets a bearer token from the token service a challenge names, only
// when that is the registry's own host or one of its token hosts.
//
// @spec REG-SEC-001, REG-SEC-004, REG-CFG-012
func (c *Client) fetchToken(ctx context.Context, e *entry, realm, scope, user, pass string) *failure {
	u, err := url.Parse(realm)
	if err != nil || u.Scheme != "https" || (u.Host != e.host && !e.tokenHosts[u.Host]) {
		return unavailable(e.host, 0, false, "its token service is not allowed")
	}
	q := u.Query()
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return unavailable(e.host, 0, false, "the token request cannot be made")
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return unavailable(e.host, 0, ctx.Err() == nil && !errors.Is(err, errRedirectRefused), "the token service cannot be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &failure{class: classRefused, status: resp.StatusCode, err: unavailable(e.host, resp.StatusCode, false, "").err}
	}
	if resp.StatusCode != http.StatusOK {
		return unavailable(e.host, resp.StatusCode, resp.StatusCode >= 500, "")
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return unavailable(e.host, 0, false, "its token service answered what is not a token")
	}
	token := body.Token
	if token == "" {
		token = body.AccessToken
	}
	if token == "" {
		return unavailable(e.host, 0, false, "its token service gave no token")
	}
	life := time.Duration(body.ExpiresIn) * time.Second
	if life <= 0 {
		life = time.Minute
	}
	e.mu.Lock()
	e.bearer[scope] = bearerToken{value: token, expires: c.now().Add(life * 9 / 10)}
	e.mu.Unlock()
	return nil
}

// readAll reads a body of at most limit bytes; a longer body is reported as
// tooBig without reading further.
func readAll(r io.Reader, limit int64) (b []byte, tooBig bool, err error) {
	b, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > limit {
		return nil, true, nil
	}
	return b, false, nil
}

// logFailure records what the operator needs of a failed request: that a
// registry is unavailable or refused the service, or has no such image.
//
// @spec REG-OBS-002, REG-OBS-003, REG-SEC-005, REG-SEC-007
func (c *Client) logFailure(host string, f *failure) {
	if c.log == nil || f == nil {
		return
	}
	switch f.class {
	case classNotFound:
		c.log.RegistryRejected(logging.RegistryRejectedEvent{Host: host, Status: f.status})
	case classRefused:
		c.log.RegistryRejected(logging.RegistryRejectedEvent{Host: host, Status: f.status})
		c.dependencyFailed(host, f)
	case classUnavailable, classContent:
		c.dependencyFailed(host, f)
	}
}

func (c *Client) dependencyFailed(host string, f *failure) {
	if c.log == nil {
		return
	}
	code := logging.ErrorCode("REGISTRY_UNAVAILABLE")
	if f.class == classContent {
		code = "REGISTRY_CONTENT_INVALID"
	}
	c.log.DependencyFailed(logging.DependencyFailedEvent{Dependency: logging.Dependency("registry"), Host: host, ErrorCode: code, Err: f.err})
}
