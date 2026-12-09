package api_test

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// @spec OBS-CORR-001, OBS-CORR-002, OBS-CORR-003, OBS-CORR-004, OBS-CORR-005, OBS-CORR-009
func TestTheCorrelationIDIsTakenFromTheHeaderValidatedAndReturnedOnEveryAnswer(t *testing.T) {
	valid := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	for _, header := range []string{"", "X-Request-Id"} {
		name := header
		if name == "" {
			name = "X-Correlation-Id"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(c *api.Config) { c.CorrelationHeader = header })
			send := func(h http.Header, path string) reply {
				return r.send(ask{Path: path, Header: h})
			}
			// A valid one is used, and returned, on a 404, a 405, a 401 and a 202.
			for _, a := range []ask{
				{Path: "/nothing"}, {Method: http.MethodPut, Path: "/v1/scans"},
				{Path: "/v1/scans/" + unknownID}, {Path: "/v1/scans/" + unknownID, NoAuth: true},
				{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`},
			} {
				a.Header = http.Header{name: {"trace-123:abc.d_e"}}
				if got := r.send(a); got.Header.Get(name) != "trace-123:abc.d_e" {
					t.Errorf("%s %s: returned %q, want the ID sent", a.Method, a.Path, got.Header.Get(name))
				}
			}
			// Missing, invalid and repeated ones are replaced, and the rejected value is logged nowhere.
			for label, h := range map[string]http.Header{
				"missing":  nil,
				"empty":    {name: {""}},
				"invalid":  {name: {"has space"}},
				"a comma":  {name: {"a,b"}},
				"too long": {name: {strings.Repeat("a", 129)}},
				"repeated": {name: {"first-one", "second-one"}},
				"folded":   {name: {"first-one, second-one"}},
			} {
				got := send(h, "/v1/scans/"+unknownID)
				id := got.Header.Get(name)
				if !valid.MatchString(id) || id == "first-one" || id == "second-one" || id == strings.Repeat("a", 129) {
					t.Errorf("%s: returned %q, want a generated valid ID", label, id)
				}
			}
			r.requests(7 + 5 + 0)
			if log := r.out.String(); strings.Contains(log, "has space") || strings.Contains(log, "first-one") || strings.Contains(log, "second-one") {
				t.Error("a rejected correlation ID was logged")
			}
			var generated, gateway int
			for _, e := range r.events("request.completed") {
				switch e["correlation_id_source"] {
				case "generated":
					generated++
				case "gateway":
					gateway++
				}
			}
			if generated != 7 || gateway != 5 {
				t.Errorf("%d generated and %d gateway sources, want 7 and 5", generated, gateway)
			}
		})
	}
}

// @spec OBS-CORR-006
func TestTheCorrelationIDDecidesNothing(t *testing.T) {
	r := newRig(t)
	same := http.Header{"X-Correlation-Id": {"same-id"}}
	a := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/a:1"}`, Header: same})
	b := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/b:1"}`, Header: same})
	if a.scanID(t) == b.scanID(t) {
		t.Error("two images with one correlation ID joined one job")
	}
	// A correlation ID that is another caller's name or a scan ID authorizes nothing.
	for _, id := range []string{"ci-pipeline", a.scanID(t)} {
		got := r.send(ask{Path: "/v1/scans/" + a.scanID(t), NoAuth: true, Header: http.Header{"X-Correlation-Id": {id}}})
		got.wantError(t, 401, "UNAUTHENTICATED")
	}
}

// @spec OBS-API-001, OBS-API-002, OBS-API-006
func TestEveryRequestIsLoggedWhenItIsDoneByRouteTemplateAndScanID(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.get(id)
	r.get("not-a-uuid")
	r.send(ask{Path: "/some/secret/path?token=abc"})
	r.send(ask{Method: "BREW", Path: "/v1/scans"})
	r.send(ask{Path: "/v1/scans/" + id, NoAuth: true})
	lines := r.requests(6)
	type want struct {
		method, route string
		status        float64
		scanID        any
	}
	wants := []want{
		{"POST", "/v1/scans", 202, nil},
		{"GET", "/v1/scans/{scan_id}", 202, id},
		{"GET", "/v1/scans/{scan_id}", 404, nil},
		{"GET", "unmatched", 404, nil},
		{"OTHER", "unmatched", -1, nil},
		{"GET", "/v1/scans/{scan_id}", 401, id},
	}
	for i, w := range wants {
		e := lines[i]
		if e["method"] != w.method || e["route"] != w.route || e["scan_id"] != w.scanID || (w.status > 0 && e["status_code"] != w.status) {
			t.Errorf("line %d is %v, want %+v", i, e, w)
		}
		if e["duration_ms"] == nil {
			t.Errorf("line %d has no duration", i)
		}
	}
	if log := r.out.String(); strings.Contains(log, "not-a-uuid") || strings.Contains(log, "secret/path") || strings.Contains(log, "token=abc") {
		t.Error("the log holds a requested URL or a scan ID that is not a UUID")
	}
}

// @spec API-LOG-001, OBS-API-004, OBS-API-005, OBS-API-015
func TestAnAuthenticationFailureIsLoggedWithItsReasonAndNoIdentity(t *testing.T) {
	r := newRig(t)
	expired := r.tokenWith(func(c jwt.MapClaims) {
		c["sub"] = "claimed-identity"
		c["exp"] = time.Now().Add(-time.Hour).Unix()
	})
	forged := r.tokenWith(func(c jwt.MapClaims) { c["sub"] = "forged-identity"; c["iss"] = "https://evil.test" })
	body := `{"reference":"registry.test/team/app:1"}`
	for _, c := range []struct {
		reason string
		h      http.Header
	}{
		{"TOKEN_MISSING", nil},
		{"TOKEN_MISSING", http.Header{"Authorization": {"Basic abc"}}},
		{"TOKEN_MISSING", http.Header{"Authorization": {"Bearer a", "Bearer b"}}},
		{"TOKEN_EXPIRED", http.Header{"Authorization": {"Bearer " + expired}}},
		{"TOKEN_INVALID", http.Header{"Authorization": {"Bearer " + forged}}},
		{"TOKEN_INVALID", http.Header{"Authorization": {"Bearer nonsense"}}},
	} {
		r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: body, NoAuth: c.h == nil, Header: c.h})
		lines := r.events("auth.rejected")
		if len(lines) == 0 {
			t.Errorf("nothing logged for a refusal with reason %s", c.reason)
			continue
		}
		last := lines[len(lines)-1]
		if last["reason_code"] != c.reason {
			t.Errorf("logged reason %v, want %s (%v)", last["reason_code"], c.reason, last)
		}
		if last["level"] != "warn" {
			t.Errorf("logged at %v, want warn", last["level"])
		}
	}
	r.requests(6)
	for _, e := range r.events("auth.rejected") {
		if e["caller"] != nil || e["requested_reference"] != nil {
			t.Errorf("auth.rejected %v names a caller or reference without a verified token", e)
		}
	}
	if log := r.out.String(); strings.Contains(log, "claimed-identity") || strings.Contains(log, "forged-identity") ||
		strings.Contains(log, expired) || strings.Contains(log, forged) {
		t.Error("the log holds an identity claimed by an unverified token, or a token")
	}
}

// @spec API-LOG-002, OBS-API-004, OBS-API-014, OBS-API-006
func TestAnAuthorizationRefusalIsLoggedAsAuthRejectedAndNotAsScanRejected(t *testing.T) {
	r := newRig(t)
	r.submit("registry.test/other/app:1").wantError(t, 403, "FORBIDDEN")
	r.submit("elsewhere.test/team/app:1").wantError(t, 403, "FORBIDDEN")
	id := r.submit("registry.test/team/app:1").scanID(t)
	nobody := http.Header{"Authorization": {"Bearer " + r.token("nobody")}}
	r.send(ask{Path: "/v1/scans/" + id, Header: nobody}).wantError(t, 404, "NOT_FOUND")
	r.requests(4)
	lines := r.events("auth.rejected")
	if len(lines) != 3 {
		t.Fatalf("%d auth.rejected lines, want 3", len(lines))
	}
	for _, e := range lines {
		if e["reason_code"] != "NOT_AUTHORIZED" {
			t.Errorf("reason %v, want NOT_AUTHORIZED", e["reason_code"])
		}
	}
	if lines[0]["caller"] != "ci-pipeline" || lines[0]["requested_reference"] != "registry.test/other/app:1" {
		t.Errorf("first line %v, want the verified caller and the reference named", lines[0])
	}
	if lines[1]["requested_reference"] != "elsewhere.test/team/app:1" {
		t.Errorf("second line %v, want the reference named", lines[1])
	}
	if lines[2]["caller"] != "nobody" || lines[2]["scan_id"] != id {
		t.Errorf("third line %v, want the caller and the scan ID", lines[2])
	}
	r.quiet("scan.rejected")
}

// @spec API-LOG-003, OBS-API-009, OBS-API-010
func TestARefusedSubmissionIsLoggedWithItsReasonAndHowLongResolvingTook(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(_ context.Context, ref api.Reference, platform string) (api.Resolved, error) {
		switch ref.Repository {
		case "team/gone":
			return api.Resolved{}, api.ErrImageNotFound
		case "team/down":
			return api.Resolved{}, errors.New("boom")
		case "team/multi":
			return api.Resolved{}, &api.PlatformError{Required: true, Available: []string{"linux/amd64", "linux/arm64"}}
		}
		return api.Resolved{}, &api.PlatformError{Available: []string{"linux/amd64"}}
	}
	r.submit("registry.test/team/Bad:1")
	r.submit("registry.test/team/multi:1")
	r.submit("registry.test/team/app:1", "linux/s390x")
	r.submit("registry.test/team/gone:1")
	r.submit("registry.test/team/down:1")
	r.requests(5)
	lines := r.events("scan.rejected")
	if len(lines) != 5 {
		t.Fatalf("%d scan.rejected lines, want 5", len(lines))
	}
	for i, reason := range []string{"INVALID_REFERENCE", "PLATFORM_REQUIRED", "PLATFORM_UNAVAILABLE", "IMAGE_NOT_FOUND", "REGISTRY_UNAVAILABLE"} {
		e := lines[i]
		if e["reason_code"] != reason || e["caller"] != "ci-pipeline" || e["level"] != "warn" {
			t.Errorf("line %d is %v, want reason %s", i, e, reason)
		}
		if has := e["duration_resolve_ms"] != nil; has != (i != 0) {
			t.Errorf("line %d (%s): duration_resolve_ms present is %v", i, reason, has)
		}
	}
	if lines[0]["requested_reference"] != "unknown" {
		t.Errorf("an invalid reference was logged as %v, want unknown", lines[0]["requested_reference"])
	}
	if lines[3]["requested_reference"] != "registry.test/team/gone:1" {
		t.Errorf("reference logged as %v", lines[3]["requested_reference"])
	}
	r.quiet("auth.rejected")
	if strings.Contains(r.out.String(), "boom") {
		t.Error("the log holds what the registry said")
	}
}

// @spec API-LOG-004
func TestARequestRefusedAsInvalidIsLoggedByRequestCompletedAlone(t *testing.T) {
	r := newRig(t)
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{`})
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans?wait=x", Body: `{"reference":"registry.test/team/app:1"}`})
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1","platform":"x"}`})
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: strings.Repeat("a", 5000)})
	lines := r.requests(4)
	for _, e := range lines {
		if e["status_code"] != float64(400) && e["status_code"] != float64(413) {
			t.Errorf("line %v, want a 400 or 413", e)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(r.out.String()), "\n") {
		if !strings.Contains(line, "request.completed") {
			t.Errorf("a line other than request.completed was logged: %s", line)
		}
	}
}

// @spec OBS-API-007, OBS-API-008, OBS-API-010
func TestACreatedJobAndAJoinedJobAreLoggedWithTheTimeResolvingTook(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(context.Context, api.Reference, string) (api.Resolved, error) {
		time.Sleep(30 * time.Millisecond)
		return api.Resolved{Digest: digest, Platform: "linux/amd64"}, nil
	}
	first := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`, Header: http.Header{"X-Correlation-Id": {"c-1"}}})
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`, Header: http.Header{"X-Correlation-Id": {"c-2"}}})
	r.requests(2)
	submitted, attached := r.events("scan.submitted"), r.events("scan.attached")
	if len(submitted) != 1 || len(attached) != 1 {
		t.Fatalf("%d scan.submitted and %d scan.attached lines, want one each", len(submitted), len(attached))
	}
	for _, e := range []map[string]any{submitted[0], attached[0]} {
		if e["scan_id"] != first.scanID(t) || e["registry"] != "registry.test" || e["repository"] != "team/app" ||
			e["digest"] != digest || e["platform"] != "linux/amd64" || e["requested_reference"] != "registry.test/team/app:1" ||
			e["caller"] != "ci-pipeline" {
			t.Errorf("line %v lacks the scan, image, reference or caller", e)
		}
		if d, _ := e["duration_resolve_ms"].(float64); d < 25 {
			t.Errorf("duration_resolve_ms is %v, want what resolving took", e["duration_resolve_ms"])
		}
	}
	if submitted[0]["correlation_id"] != "c-1" || attached[0]["correlation_id"] != "c-2" {
		t.Errorf("correlation IDs %v and %v, want each request's own", submitted[0]["correlation_id"], attached[0]["correlation_id"])
	}
}

// @spec API-LOG-005, OBS-API-004
func TestAJobStoreThatCannotBeUsedIsLoggedAsAFailedDependency(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.jobs.mu.Lock()
	r.jobs.down = true
	r.jobs.mu.Unlock()
	r.submit("registry.test/team/other:1")
	r.get(id)
	failed := r.events("dependency.failed")
	if len(failed) != 2 {
		t.Fatalf("%d dependency.failed lines, want 2", len(failed))
	}
	for _, e := range failed {
		if e["dependency"] != "postgres" || e["error_code"] != "JOB_STORE_UNAVAILABLE" {
			t.Errorf("line %v, want postgres with JOB_STORE_UNAVAILABLE", e)
		}
	}
}

// @spec API-EP-007
func TestNoAnswerOrLogHoldsATokenOrWhatTheRegistrySaid(t *testing.T) {
	r := newRig(t)
	r.reg.resolve = func(context.Context, api.Reference, string) (api.Resolved, error) {
		return api.Resolved{}, errors.New("registry said: Bearer SECRET-REGISTRY-TOKEN")
	}
	token := r.token("ci-pipeline", "registry.test/team/*")
	got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`,
		Header: http.Header{"Authorization": {"Bearer " + token}}})
	r.requests(1)
	for _, out := range []string{string(got.Body), r.out.String()} {
		if strings.Contains(out, "SECRET-REGISTRY-TOKEN") || strings.Contains(out, token) {
			t.Errorf("output holds a secret: %s", out)
		}
	}
}
