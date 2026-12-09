// Package registry is the platform's only dealing with image registries: it
// resolves a reference to one image and pulls that image into an OCI layout.
// See docs/intent/registry/registry-design.md.
package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Options are what a Client needs.
type Options struct {
	Config    *Config
	Limits    Limits
	Transport http.RoundTripper // NewTransport(Config) when nil
	ECR       ECRAuth           // DefaultECRAuth when nil
	Log       *logging.Logger   // nothing is logged when nil
	Sleep     func(ctx context.Context, d time.Duration)
	Now       func() time.Time // time.Now when nil
	Stall     time.Duration    // how long a body may send nothing; a minute when zero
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
	stall  time.Duration
}

const (
	maxRedirects = 5
	maxRetries   = 3
	ecrMargin    = 5 * time.Minute
	// ecrFresh is how new an ECR token is when a 403 cannot mean it expired.
	ecrFresh     = time.Minute
	defaultStall = time.Minute
	// A token is kept for a minute when its service states no life, and a
	// stated life is taken as no more than a day.
	defaultTokenLife = time.Minute
	maxTokenLife     = 24 * time.Hour
)

var retryWaits = [maxRetries]time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 900 * time.Millisecond}

var errRedirectRefused = errors.New("a redirect was refused")

// New returns a Client.
//
// @spec REG-CFG-010, REG-PULL-019, REG-SEC-002
func New(o Options) *Client {
	c := &Client{cfg: o.Config, limits: o.Limits.withDefaults(), ecr: o.ECR, log: o.Log, sleep: o.Sleep, now: o.Now, stall: o.Stall}
	if c.ecr == nil {
		c.ecr = DefaultECRAuth
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.stall <= 0 {
		c.stall = defaultStall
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
		rt = NewTransport(o.Config)
	}
	c.http = &http.Client{Transport: rt, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects || req.URL.Scheme != "https" {
			return errRedirectRefused
		}
		if req.URL.Host != via[0].URL.Host {
			req.Header.Del("Authorization") // another host is given no credential
		}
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
	classLocal    // the worker's own disk, or an unexpected failure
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
	link       bool              // a download link that expired, not the credentials
	code       logging.ErrorCode // what dependency.failed says, when not the class's own code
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

func refused(host string, status int) *failure {
	return &failure{class: classRefused, status: status, err: unavailable(host, status, false, "").err}
}

func content(host, why string) *failure {
	return &failure{class: classContent, err: fmt.Errorf("%s sent content that is not what was asked for: %s", host, why), retryable: true}
}

// notResolved is a digest or platform that registry access would not have given
// a job: wrong content that no retry of a request can change.
func notResolved(host, why string) *failure {
	f := content(host, why)
	f.retryable = false
	return f
}

func unsupported(reason string) *failure {
	return &failure{class: classFormat, err: errors.New("the image cannot be scanned: " + reason), image: &imageProblem{reason: reason}}
}

func overLimit(limit, reason string) *failure {
	return &failure{class: classLimit, err: errors.New("the image is over a limit: " + reason), image: &imageProblem{limit: limit, reason: reason}}
}

func timeRanOut(host string) *failure { return unavailable(host, 0, false, "the time ran out") }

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
// @spec REG-CFG-004, REG-CFG-005, REG-CFG-009, REG-OBS-006
func (c *Client) credentials(ctx context.Context, e *entry) (user, pass string, f *failure) {
	noCredential := func(code logging.ErrorCode, why string) *failure {
		f := unavailable(e.host, 0, false, why)
		f.code = code
		return f
	}
	switch e.kind {
	case kindBasic:
		user, err := e.user.read()
		if err != nil {
			return "", "", noCredential(logging.ErrorRegistryCredentialsUnavailable, "its credentials cannot be read")
		}
		pass, err := e.pass.read()
		if err != nil {
			return "", "", noCredential(logging.ErrorRegistryCredentialsUnavailable, "its credentials cannot be read")
		}
		if user == "" && pass == "" {
			return "", "", noCredential(logging.ErrorRegistryCredentialsUnavailable, "its credentials are empty")
		}
		return user, pass, nil
	case kindECR:
		pass, err := c.ecrToken(ctx, e)
		switch {
		case err == nil:
			return "AWS", pass, nil
		case ctx.Err() != nil:
			return "", "", timeRanOut(e.host)
		case errors.Is(err, ErrECRDenied):
			return "", "", noCredential(logging.ErrorRegistryCredentialsDenied, "AWS refused to give its credentials")
		}
		return "", "", noCredential(logging.ErrorRegistryCredentialsUnavailable, "its credentials cannot be had")
	}
	return "", "", nil
}

// ecrToken is the ECR token, kept until shortly before it expires and refreshed
// by one caller at a time while the others wait, each for as long as its own
// context lasts.
//
// @spec REG-CFG-006
func (c *Client) ecrToken(ctx context.Context, e *entry) (string, error) {
	for {
		e.mu.Lock()
		if e.ecr != "" && c.now().Add(ecrMargin).Before(e.ecrExp) {
			token := e.ecr
			e.mu.Unlock()
			return token, nil
		}
		wait := e.ecrWait
		if wait == nil {
			done := make(chan struct{})
			e.ecrWait = done
			e.mu.Unlock()
			return c.refreshECR(ctx, e, done)
		}
		e.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

// refreshECR gets a new ECR token and lets those waiting on done go on, however
// the call ends.
func (c *Client) refreshECR(ctx context.Context, e *entry, done chan struct{}) (token string, err error) {
	defer func() {
		e.mu.Lock()
		e.ecrWait = nil
		e.mu.Unlock()
		close(done)
	}()
	token, exp, err := c.ecr(ctx, e.region)
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.ecr, e.ecrExp, e.ecrGot = token, exp, c.now()
	e.mu.Unlock()
	return token, nil
}

func (c *Client) forgetECR(e *entry, token string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ecr == token {
		e.ecr = ""
	}
}

// ecrMayHaveExpired says whether token is one obtained long enough ago that a
// 403 can mean it expired.
func (c *Client) ecrMayHaveExpired(e *entry, token string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ecr == token && c.now().Sub(e.ecrGot) > ecrFresh
}

// send makes one request and returns its response, whose body is cut off when
// it stops arriving. The caller closes the body.
//
// @spec REG-PULL-022
func (c *Client) send(ctx context.Context, target string, prepare func(*http.Request)) (*http.Response, error) {
	ctx, stop := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		stop()
		return nil, err
	}
	prepare(req)
	resp, err := c.http.Do(req)
	if err != nil {
		stop()
		return nil, err
	}
	resp.Body = newStallBody(resp.Body, c.stall, stop)
	return resp, nil
}

// get makes one request to a registry and returns its body for a 200, or why it
// did not. repo scopes a token. The caller closes the body.
//
// @spec REG-SEC-001, REG-CFG-008, REG-CFG-011, REG-CFG-014
func (c *Client) get(ctx context.Context, e *entry, path, repo string, accept []string) (*http.Response, *failure) {
	target := "https://" + e.host + path
	scope := "repository:" + repo + ":pull"
	refreshedECR, fetchedToken := false, false
	for {
		user, pass, f := c.credentials(ctx, e)
		if f != nil {
			return nil, f
		}
		token := c.heldToken(e, scope)
		resp, err := c.send(ctx, target, func(req *http.Request) {
			if len(accept) > 0 {
				req.Header.Set("Accept", strings.Join(accept, ", "))
			}
			switch {
			case token != "":
				req.Header.Set("Authorization", "Bearer "+token)
			case user != "" || pass != "":
				req.SetBasicAuth(user, pass)
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil, timeRanOut(e.host)
			}
			return nil, unavailable(e.host, 0, !errors.Is(err, errRedirectRefused), "the connection failed")
		}
		own := resp.Request.URL.Host == e.host
		switch {
		case resp.StatusCode == http.StatusOK:
			return resp, nil
		case resp.StatusCode == http.StatusUnauthorized && own:
			realm, service, bearer := bearerChallenge(resp.Header.Values("WWW-Authenticate"))
			_ = resp.Body.Close()
			if bearer && !fetchedToken {
				fetchedToken = true
				if f := c.tokenFor(ctx, e, realm, service, scope, user, pass, token); f != nil {
					return nil, f
				}
				continue
			}
			if e.kind == kindECR && !refreshedECR {
				refreshedECR = true
				c.forgetECR(e, pass)
				continue
			}
			return nil, refused(e.host, http.StatusUnauthorized)
		case resp.StatusCode == http.StatusForbidden && own && e.kind == kindECR && !refreshedECR && c.ecrMayHaveExpired(e, pass):
			_ = resp.Body.Close()
			refreshedECR = true
			c.forgetECR(e, pass)
			continue
		}
		f = c.classify(e, resp)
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
		if redirected {
			f := unavailable(e.host, s, false, "")
			f.link = true
			return f
		}
		return refused(e.host, s)
	case s == http.StatusTooManyRequests:
		f := unavailable(e.host, s, true, "")
		f.retryAfter = c.retryAfter(resp.Header.Get("Retry-After"))
		return f
	case s >= 500:
		return unavailable(e.host, s, true, "")
	}
	return unavailable(e.host, resp.StatusCode, false, "")
}

// retryAfter reads a Retry-After header, which gives a number of seconds or a
// date. It is zero when the header gives neither, or a time that has passed.
//
// @spec REG-RES-023
func (c *Client) retryAfter(header string) time.Duration {
	header = strings.TrimSpace(header)
	if secs, err := strconv.ParseInt(header, 10, 32); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second
		}
		return 0
	}
	if at, err := http.ParseTime(header); err == nil {
		if d := at.Sub(c.now()); d > 0 {
			return d
		}
	}
	return 0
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
// registry is unavailable or refused the service, or has no such image. The
// events carry the trace the caller put in ctx.
//
// @spec REG-OBS-002, REG-OBS-003, REG-OBS-006, REG-OBS-007, REG-SEC-005, REG-SEC-007
func (c *Client) logFailure(ctx context.Context, host string, f *failure) {
	if c.log == nil || f == nil {
		return
	}
	trace := image.TraceOf(ctx)
	rejected := func() {
		c.log.RegistryRejected(logging.RegistryRejectedEvent{
			Host: host, Status: f.status, CorrelationID: trace.CorrelationID, ScanID: trace.ScanID,
		})
	}
	failed := func() {
		code := logging.ErrorRegistryUnavailable
		switch {
		case f.code != "":
			code = f.code
		case f.class == classContent:
			code = logging.ErrorRegistryContentInvalid
		}
		c.log.DependencyFailed(logging.DependencyFailedEvent{
			Dependency: logging.Dependency("registry"), Host: host, ErrorCode: code, Err: f.err,
			CorrelationID: trace.CorrelationID, ScanID: trace.ScanID,
		})
	}
	switch f.class {
	case classNotFound:
		rejected()
	case classRefused:
		rejected()
		failed()
	case classUnavailable, classContent:
		failed()
	}
}

// failedUnexpectedly logs a panic in registry access, with the caller's trace
// and without what the panic said, which may be a registry's words.
//
// @spec REG-SEC-010
func (c *Client) failedUnexpectedly(ctx context.Context) {
	trace := image.TraceOf(ctx)
	c.log.InternalError(logging.InternalErrorEvent{
		ErrorCode: logging.ErrorPanic, CorrelationID: trace.CorrelationID, ScanID: trace.ScanID,
	})
}
