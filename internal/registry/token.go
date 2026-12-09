package registry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// bearerChallenge finds, among a 401's challenges, the first whose scheme is
// Bearer in any letter case, and returns the realm and service it names.
//
// @spec REG-CFG-014
func bearerChallenge(headers []string) (realm, service string, ok bool) {
	for _, header := range headers {
		for _, ch := range challenges(header) {
			if !strings.EqualFold(ch.scheme, "Bearer") {
				continue
			}
			if realm := ch.params["realm"]; realm != "" {
				return realm, ch.params["service"], true
			}
		}
	}
	return "", "", false
}

type challenge struct {
	scheme string
	params map[string]string
}

// challenges takes one WWW-Authenticate header apart. A header may hold several
// challenges, each a scheme followed by name=value pairs separated by commas,
// and a value in quotes may itself hold commas.
func challenges(header string) []challenge {
	var out []challenge
	for _, part := range splitOutsideQuotes(header) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// A part that begins with a word and a space before any "=" starts a challenge.
		if word, rest, found := strings.Cut(part, " "); found && !strings.Contains(word, "=") {
			out = append(out, challenge{scheme: word, params: map[string]string{}})
			part = strings.TrimSpace(rest)
		} else if !strings.Contains(part, "=") {
			out = append(out, challenge{scheme: part, params: map[string]string{}})
			continue
		}
		if len(out) == 0 {
			continue
		}
		if k, v, found := strings.Cut(part, "="); found {
			out[len(out)-1].params[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out
}

// splitOutsideQuotes splits s at the commas that are not inside quotes.
func splitOutsideQuotes(s string) []string {
	var parts []string
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// heldToken is the bearer token held for scope, or empty when none is held or
// it has expired.
func (c *Client) heldToken(e *entry, scope string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t, ok := e.bearer[scope]; ok && c.now().Before(t.expires) {
		return t.value
	}
	return ""
}

// tokenFor sees that a bearer token other than the one the registry just
// rejected is held for scope. One caller fetches it while the others that need
// it wait, each for as long as its own context lasts.
//
// @spec REG-CFG-016
func (c *Client) tokenFor(ctx context.Context, e *entry, realm, service, scope, user, pass, rejected string) *failure {
	for {
		e.mu.Lock()
		if t, ok := e.bearer[scope]; ok && t.value != rejected && c.now().Before(t.expires) {
			e.mu.Unlock()
			return nil
		}
		wait := e.fetching[scope]
		if wait == nil {
			done := make(chan struct{})
			e.fetching[scope] = done
			e.mu.Unlock()
			f := c.fetchToken(ctx, e, realm, service, scope, user, pass)
			e.mu.Lock()
			delete(e.fetching, scope)
			e.mu.Unlock()
			close(done)
			return f
		}
		e.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return timeRanOut(e.host)
		}
	}
}

// fetchToken gets a bearer token from the token service a challenge names, only
// when that is the registry's own host or one of its token hosts.
//
// @spec REG-SEC-001, REG-SEC-004, REG-SEC-009, REG-CFG-012, REG-CFG-015
func (c *Client) fetchToken(ctx context.Context, e *entry, realm, service, scope, user, pass string) *failure {
	u, err := url.Parse(realm)
	if err != nil || u.Scheme != "https" || (u.Host != e.host && !e.tokenHosts[u.Host]) {
		return unavailable(e.host, 0, false, "its token service is not allowed")
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	q.Set("scope", scope)
	u.RawQuery = q.Encode()
	resp, err := c.send(ctx, u.String(), func(req *http.Request) {
		if user != "" || pass != "" {
			req.SetBasicAuth(user, pass)
		}
	})
	if err != nil {
		return unavailable(e.host, 0, ctx.Err() == nil && !errors.Is(err, errRedirectRefused), "the token service cannot be reached")
	}
	defer func() { _ = resp.Body.Close() }()
	switch s := resp.StatusCode; s {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return refused(e.host, s)
	case http.StatusTooManyRequests:
		f := unavailable(e.host, s, true, "")
		f.retryAfter = c.retryAfter(resp.Header.Get("Retry-After"))
		return f
	default:
		return unavailable(e.host, s, s >= 500, "")
	}
	var body struct {
		Token       string  `json:"token"`
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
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
	life := defaultTokenLife
	switch {
	case body.ExpiresIn >= maxTokenLife.Seconds():
		life = maxTokenLife
	case body.ExpiresIn > 0:
		life = time.Duration(body.ExpiresIn * float64(time.Second))
	}
	now := c.now()
	e.mu.Lock()
	for held, t := range e.bearer {
		if !now.Before(t.expires) {
			delete(e.bearer, held)
		}
	}
	e.bearer[scope] = bearerToken{value: token, expires: now.Add(life * 9 / 10)}
	e.mu.Unlock()
	return nil
}
