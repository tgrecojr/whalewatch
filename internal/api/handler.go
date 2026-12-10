package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// The routes, as logged. A scan's path is pathScans and its ID.
const (
	pathScans = "/v1/scans"
	routeRead = pathScans + "/{scan_id}"
)

// call is one request being answered.
type call struct {
	w      http.ResponseWriter
	r      *http.Request
	corr   logging.Correlation
	caller auth.Caller
	known  bool // the caller's token was verified
	scanID string
	route  string
	status int
	closed bool // the request ended with no answer; status is what is logged of it
}

// left reports whether the caller has gone away, and if so ends the request
// with no answer: there is no one to give one to, and whatever failed because
// the caller left is not a failure of what was being asked.
//
// @spec API-LOG-006, API-LOG-007
func (c *call) left() bool {
	if c.r.Context().Err() == nil {
		return false
	}
	c.closed, c.status = true, statusCallerGone
	return true
}

// Header and WriteHeader let call stand in for the writer, to see the status.
func (c *call) Header() http.Header { return c.w.Header() }

func (c *call) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.w.Write(b)
}

func (c *call) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.w.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection.
func (c *call) Unwrap() http.ResponseWriter { return c.w }

func (c *call) request() logging.Request {
	req := logging.Request{Correlation: c.corr}
	if c.known {
		req.Caller = c.caller.ID
	}
	return req
}

func (c *call) by() jobs.Requester {
	return jobs.Requester{CorrelationID: c.corr.ID, CorrelationSource: string(c.corr.Source), Caller: c.caller.ID}
}

// Handler serves the API's routes.
//
// @spec API-EP-001, API-EP-008, API-LOG-006, OBS-API-001, OBS-API-002, OBS-CORR-001, OBS-CORR-005
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.health(w, r) {
			return
		}
		start := time.Now()
		c := &call{w: w, r: r, corr: logging.CorrelationFrom(r.Header, s.cfg.CorrelationHeader)}
		w.Header().Set(s.header, c.corr.ID)
		s.route(c)
		// A request that ended with no answer is logged like any other.
		if s.cfg.Log != nil {
			s.cfg.Log.RequestCompleted(logging.RequestCompletedEvent{
				Request: c.request(), Method: r.Method, Route: c.route, Status: c.status,
				Duration: time.Since(start), ScanID: c.scanID,
			})
		}
	})
}

// route finds what the request is for and answers it.
func (s *Server) route(c *call) {
	path := c.r.URL.Path
	var serve func(*call)
	var allow, route string
	switch {
	case path == pathScans:
		serve, allow, route = s.submit, http.MethodPost, pathScans
	case strings.HasPrefix(path, pathScans+"/") && len(path) > len(pathScans)+1 && !strings.Contains(path[len(pathScans)+1:], "/"):
		serve, allow, route = s.read, http.MethodGet, routeRead
		c.scanID = path[len(pathScans)+1:]
	default:
		notFound().write(c)
		return
	}
	if c.r.Method != allow {
		c.scanID = ""
		problem{status: http.StatusMethodNotAllowed, code: codeMethodNotAllowed, message: "That method is not served here.", allow: allow}.write(c)
		return
	}
	c.route = route
	// A request refused before its body is read is answered at once and its
	// connection closed, so that the server does not wait for a body that may
	// never come.
	if p := s.limits(c.r); p != nil {
		c.Header().Set("Connection", "close")
		p.write(c)
		return
	}
	if p := s.authenticate(c); p != nil {
		if c.closed {
			return
		}
		c.Header().Set("Connection", "close")
		p.write(c)
		return
	}
	serve(c)
}

// limits refuses a request whose URL, headers, or declared body are over their limits.
//
// @spec API-REQ-002, API-REQ-003
func (s *Server) limits(r *http.Request) *problem {
	if len(r.RequestURI) > maxURL {
		return &problem{status: http.StatusRequestURITooLong, code: codeInvalidRequest, message: "The URL is too long."}
	}
	size := 0
	for name, values := range r.Header {
		for _, v := range values {
			size += len(name) + len(v) + 4
		}
	}
	if size > maxHeaders {
		return &problem{status: http.StatusRequestHeaderFieldsTooLarge, code: codeInvalidRequest, message: "The headers are too large."}
	}
	if r.ContentLength > maxBody {
		return &problem{status: http.StatusRequestEntityTooLarge, code: codeInvalidRequest, message: "The body is too large."}
	}
	return nil
}

// authenticate verifies the token, answering and logging for one that fails. It
// reads only the request's headers.
//
// @spec API-AUTH-001, API-AUTH-002, API-AUTH-011, API-LOG-001, OBS-API-004, OBS-API-005, OBS-API-015
func (s *Server) authenticate(c *call) *problem {
	caller, err := s.cfg.Auth.Verify(c.r.Context(), c.r.Header.Values("Authorization"))
	if err == nil {
		c.caller, c.known = caller, true
		return nil
	}
	reason := logging.ReasonTokenInvalid
	switch {
	case errors.Is(err, auth.ErrUnavailable):
		p := unavailable()
		return &p
	case c.left():
		// The token named a key not held, and the caller left before the keys
		// came: the token was not judged.
		return &problem{}
	case errors.Is(err, auth.ErrNoToken):
		reason = logging.ReasonTokenMissing
	case errors.Is(err, auth.ErrExpired):
		reason = logging.ReasonTokenExpired
	}
	s.rejected(c, reason, "")
	return &problem{status: http.StatusUnauthorized, code: codeUnauthenticated, message: messageUnauthenticated}
}

// rejected logs auth.rejected. A reference is logged only for a verified caller.
//
// @spec API-LOG-002
func (s *Server) rejected(c *call, reason logging.ReasonCode, reference string) {
	if s.cfg.Log != nil {
		s.cfg.Log.AuthRejected(logging.AuthRejectedEvent{Request: c.request(), Reason: reason, ScanID: c.scanID, Reference: reference})
	}
}

// wait reads the request's `wait`: whole seconds, in ASCII digits, given once.
// It is read by its value, so zeros before it change nothing, and a value past
// any longest wait is that longest wait however many digits it has.
//
// @spec API-REQ-005, API-REQ-007
func wait(q string) (int, *problem) {
	values, err := url.ParseQuery(q)
	if err != nil {
		p := invalidRequest("The query is not valid.")
		return 0, &p
	}
	got, given := values["wait"]
	if !given {
		return 0, nil
	}
	if len(got) != 1 || got[0] == "" || strings.Trim(got[0], "0123456789") != "" {
		p := invalidRequest("wait must be a whole number of seconds, written in digits.")
		return 0, &p
	}
	digits := strings.TrimLeft(got[0], "0")
	if len(digits) > 6 {
		return 1 << 20, nil // far beyond any longest wait
	}
	n := 0
	for _, d := range digits {
		n = n*10 + int(d-'0')
	}
	return n, nil
}

type submission struct {
	Reference string `json:"reference"`
	Platform  string `json:"platform"`
}

// body reads and checks a submission's body. A body that cannot be received in
// time has the connection closed with no answer.
//
// @spec API-REQ-001, API-REQ-002, API-REQ-004, API-REQ-006
func (s *Server) body(c *call) (submission, *problem) {
	// The server's own writer, which is told to close a connection whose body
	// was too large.
	raw, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		var netErr net.Error
		switch {
		case errors.As(err, &tooBig):
			return submission{}, &problem{status: http.StatusRequestEntityTooLarge, code: codeInvalidRequest, message: "The body is too large."}
		case errors.As(err, &netErr) && netErr.Timeout():
			c.hangUp()
			return submission{}, &problem{}
		case c.left():
			return submission{}, &problem{}
		}
		p := invalidRequest("The body could not be read.")
		return submission{}, &p
	}
	sub, ok := decode(raw)
	if !ok {
		bad := invalidRequest("The body must be a JSON object with a string reference and, optionally, a string platform.")
		return submission{}, &bad
	}
	return sub, nil
}

// decode reads a submission's body: one JSON object, with a string reference,
// optionally a string platform of the right form, no other field, no field
// twice, and nothing after it. A field given twice is refused because readers
// of JSON differ over which one counts, and what the gateway checked must be
// what is scanned.
func decode(raw []byte) (sub submission, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return sub, false
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		name, isName := t.(string)
		if err != nil || !isName || seen[name] {
			return sub, false
		}
		seen[name] = true
		t, err = dec.Token()
		value, isString := t.(string)
		if err != nil || !isString {
			return sub, false
		}
		switch name {
		case "reference":
			sub.Reference = value
		case "platform":
			if !platform.MatchString(value) {
				return sub, false
			}
			sub.Platform = value
		default:
			return sub, false
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return sub, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return sub, false
	}
	return sub, seen["reference"]
}

// hangUp closes the connection without an answer, for a body that was not
// received in time.
func (c *call) hangUp() {
	c.closed, c.status = true, statusBodyTimeout
	conn, _, err := http.NewResponseController(c).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// resolve asks registry access for the image, within the resolve time limit. A
// platform left out is the image's one, and a digest is resolved as a tag is:
// both are registry access's to do.
//
// @spec API-REF-006, API-REF-009
func (s *Server) resolve(ctx context.Context, ref Reference, platform string) (Resolved, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ResolveLimit)
	defer cancel()
	type answer struct {
		res Resolved
		err error
	}
	done := make(chan answer, 1)
	s.cfg.Log.GoOr("api.resolve", func() {
		res, err := s.cfg.Resolver.Resolve(ctx, ref, platform)
		done <- answer{res, err}
	}, func() { done <- answer{err: errors.New("the resolver failed")} })
	select {
	case a := <-done:
		return a.res, a.err
	case <-ctx.Done():
		return Resolved{}, ctx.Err()
	}
}
