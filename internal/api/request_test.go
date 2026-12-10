package api_test

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// @spec API-EP-001, API-EP-008, API-EP-007
func TestUnknownRoutesAndMethodsAreAnsweredWithTheErrorShape(t *testing.T) {
	r := newRig(t)
	for _, path := range []string{"/", "/v1", "/v1/scans/", "/v2/scans", "/v1/scans/a/b", "/nothing"} {
		got := r.send(ask{Path: path})
		got.wantError(t, 404, "NOT_FOUND")
	}
	for _, c := range []struct{ method, path, allow string }{
		{http.MethodPut, "/v1/scans", "POST"},
		{http.MethodGet, "/v1/scans", "POST"},
		{http.MethodDelete, "/v1/scans", "POST"},
		{http.MethodPost, "/v1/scans/11111111-1111-4111-8111-111111111111", "GET"},
		{http.MethodDelete, "/v1/scans/11111111-1111-4111-8111-111111111111", "GET"},
	} {
		got := r.send(ask{Method: c.method, Path: c.path})
		got.wantError(t, 405, "METHOD_NOT_ALLOWED")
		if allow := got.Header.Get("Allow"); !strings.Contains(allow, c.allow) {
			t.Errorf("%s %s: Allow is %q, want it to name %s", c.method, c.path, allow, c.allow)
		}
	}
	// An error holds a code and a message, and nothing else unless the code adds it.
	got := r.send(ask{Path: "/secret-looking/path?token=abc"})
	if got.err().Message == "" || strings.Contains(string(got.Body), "secret-looking") || strings.Contains(string(got.Body), "abc") {
		t.Errorf("error body %s is empty of message or repeats the request", got.Body)
	}
	if ct := got.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type %q, want JSON", ct)
	}
}

// @spec API-REQ-001
func TestASubmissionBodyThatIsNotTheExpectedObjectIsRefused(t *testing.T) {
	r := newRig(t)
	for name, body := range map[string]string{
		"empty":              "",
		"not JSON":           "reference=registry.test/team/app:1",
		"an array":           `[]`,
		"a string":           `"registry.test/team/app:1"`,
		"null":               `null`,
		"an empty object":    `{}`,
		"reference a number": `{"reference": 5}`,
		"reference null":     `{"reference": null}`,
		"reference a list":   `{"reference": ["registry.test/team/app:1"]}`,
		"platform a number":  `{"reference": "registry.test/team/app:1", "platform": 5}`,
		"platform null":      `{"reference": "registry.test/team/app:1", "platform": null}`,
		"another field":      `{"reference": "registry.test/team/app:1", "tag": "x"}`,
		"trailing text":      `{"reference": "registry.test/team/app:1"} extra`,
		"two objects":        `{"reference": "registry.test/team/app:1"}{"reference": "registry.test/team/app:2"}`,
		"truncated":          `{"reference": "registry.test/team/app:1"`,
	} {
		got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: body})
		if got.Status != 400 || got.err().Code != "INVALID_REQUEST" {
			t.Errorf("%s: answered %d %s, want 400 INVALID_REQUEST", name, got.Status, got.Body)
		}
	}
	if n := len(r.jobs.submissions()); n != 0 || len(r.reg.called()) != 0 {
		t.Errorf("%d submissions and %d registry calls for refused bodies, want none", n, len(r.reg.called()))
	}
}

// @spec API-REQ-006
func TestAPlatformThatIsNotOSAndArchitectureIsRefused(t *testing.T) {
	r := newRig(t)
	for _, platform := range []string{"", "linux", "linux/", "/amd64", "linux//v8", "a/b/c/d", "linux/amd 64", "linux/amd64/", " linux/amd64"} {
		got := r.submit("registry.test/team/app:1", platform)
		if got.Status != 400 || got.err().Code != "INVALID_REQUEST" {
			t.Errorf("platform %q: answered %d %s, want 400 INVALID_REQUEST", platform, got.Status, got.Body)
		}
	}
	if len(r.reg.called()) != 0 {
		t.Error("the registry was contacted for a malformed platform")
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64/v8", "windows/amd64"} {
		if got := r.submit("registry.test/team/app:1", platform); got.Status != 202 {
			t.Errorf("platform %q: answered %d %s, want it accepted", platform, got.Status, got.Body)
		}
	}
}

// @spec API-REQ-005
func TestAWaitThatIsNotWholeSecondsInDigitsIsRefused(t *testing.T) {
	r := newRig(t)
	for _, q := range []string{"wait=", "wait=-1", "wait=+1", "wait=1.5", "wait=1e1", "wait=abc", "wait=0x10", "wait=١", "wait=1&wait=1", "wait=1&wait=", "wait=%201", "wait=1%20"} {
		for _, a := range []ask{
			{Method: http.MethodPost, Path: "/v1/scans?" + q, Body: `{"reference":"registry.test/team/app:1"}`},
			{Path: "/v1/scans/11111111-1111-4111-8111-111111111111?" + q},
		} {
			if got := r.send(a); got.Status != 400 || got.err().Code != "INVALID_REQUEST" {
				t.Errorf("%s %s: answered %d %s, want 400 INVALID_REQUEST", a.Method+" ", a.Path, got.Status, got.Body)
			}
		}
	}
	for _, q := range []string{"wait=0", "wait=00", "wait=1"} {
		if got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans?" + q, Body: `{"reference":"registry.test/team/app:1"}`}); got.Status != 202 && got.Status != 200 {
			t.Errorf("%s: answered %d %s, want it accepted", q, got.Status, got.Body)
		}
	}
}

// @spec API-REQ-002, API-REQ-003
func TestRequestsOverTheirSizeLimitsAreRefused(t *testing.T) {
	r := newRig(t)
	t.Run("body", func(t *testing.T) {
		pad := strings.Repeat("a", 4096)
		got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1","platform":"` + pad + `"}`})
		got.wantError(t, 413, "INVALID_REQUEST")
		// Exactly 4 KiB is not over the limit.
		body := `{"reference":"registry.test/team/app:1"}`
		body += strings.Repeat(" ", 4096-len(body))
		if got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: body}); got.Status != 202 {
			t.Errorf("a body of exactly 4 KiB: answered %d %s, want 202", got.Status, got.Body)
		}
	})
	t.Run("URL", func(t *testing.T) {
		r.send(ask{Path: "/v1/scans/" + strings.Repeat("a", 2100)}).wantError(t, 414, "INVALID_REQUEST")
		r.send(ask{Path: "/v1/scans/11111111-1111-4111-8111-111111111111?x=" + strings.Repeat("a", 2100)}).wantError(t, 414, "INVALID_REQUEST")
	})
	t.Run("headers", func(t *testing.T) {
		h := http.Header{"X-Padding": {strings.Repeat("a", 9000)}}
		r.send(ask{Path: "/v1/scans/11111111-1111-4111-8111-111111111111", Header: h}).wantError(t, 431, "INVALID_REQUEST")
		many := http.Header{}
		for i := range 400 {
			many.Set("X-Pad-"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26)), strings.Repeat("b", 30))
		}
		r.send(ask{Path: "/v1/scans/11111111-1111-4111-8111-111111111111", Header: many}).wantError(t, 431, "INVALID_REQUEST")
	})
	t.Run("before authentication", func(t *testing.T) {
		got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: strings.Repeat("a", 5000), NoAuth: true})
		got.wantError(t, 413, "INVALID_REQUEST")
	})
}

// @spec API-REQ-004
func TestARequestNotReceivedInTimeHasItsConnectionClosedWithoutAnAnswer(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.ReadTime = 300 * time.Millisecond })
	for name, partial := range map[string]string{
		"headers": "POST /v1/scans HTTP/1.1\r\nHost: x\r\n",
		"body":    "POST /v1/scans HTTP/1.1\r\nHost: x\r\nContent-Length: 60\r\nAuthorization: Bearer " + r.token("ci-pipeline", "registry.test/team/*") + "\r\n\r\n{\"reference\"",
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", r.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() //nolint:errcheck // test
			if _, err := conn.Write([]byte(partial)); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			start := time.Now()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("the connection was not closed: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("answered %q, want the connection closed with no answer", got)
			}
			if d := time.Since(start); d < 250*time.Millisecond {
				t.Errorf("closed after %v, want it to wait out the read time", d)
			}
		})
	}
}

// @spec API-AUTH-001, API-ORD-001, OBS-API-015
func TestARequestWithoutAVerifiedTokenIsRefusedWithoutReadingItsBody(t *testing.T) {
	r := newRig(t)
	conn, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // test
	// The body is promised and never sent; an answer must come without it.
	_, _ = conn.Write([]byte("POST /v1/scans HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\nAuthorization: Basic abc\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 401") {
		t.Fatalf("read %q (%v), want a 401 given without the body", buf[:n], err)
	}
}

// What net/http refuses before the API sees it gets net/http's own answer: not
// the API's form, no correlation header, and no request.completed.
//
// @spec API-EP-011
func TestARequestTheServerCannotParseGetsTheServersOwnAnswerAndIsNotLogged(t *testing.T) {
	r := newRig(t)
	for name, c := range map[string]struct{ request, status string }{
		"a request line that is not one": {"THIS IS NOT HTTP\r\n\r\n", "HTTP/1.1 400"},
		"headers over 64 KiB": {
			"GET /v1/scans/11111111-1111-4111-8111-111111111111 HTTP/1.1\r\nHost: x\r\nX-Fill: " + strings.Repeat("a", 80<<10) + "\r\n\r\n",
			"HTTP/1.1 431",
		},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", r.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()                   //nolint:errcheck // test
			_, _ = conn.Write([]byte(c.request)) //nolint:errcheck // the server may close while it is written
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			got, _ := io.ReadAll(conn) //nolint:errcheck // what was read is checked
			answer := string(got)
			if !strings.HasPrefix(answer, c.status) {
				t.Fatalf("answered %.80q, want %s", answer, c.status)
			}
			if strings.Contains(strings.ToLower(answer), "correlation") || strings.Contains(answer, `"error"`) {
				t.Errorf("the answer has the API's form or its correlation header: %.300q", answer)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	if logged := r.events("request.completed"); len(logged) != 0 {
		t.Errorf("request.completed was logged for a request the API never saw: %v", logged)
	}
}
