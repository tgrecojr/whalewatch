package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/auth"
)

// @spec API-EP-003, API-EP-004, API-EP-009, API-SUB-001
func TestASubmissionMakesAJobOrJoinsOneAndAnswersInTheSameForm(t *testing.T) {
	r := newRig(t)
	first := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`,
		Header: http.Header{"X-Correlation-Id": {"corr-one"}}})
	second := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`,
		Header: http.Header{"X-Correlation-Id": {"corr-two"}}})
	for name, got := range map[string]reply{"first": first, "second": second} {
		if got.Status != 202 {
			t.Fatalf("%s: answered %d %s, want 202", name, got.Status, got.Body)
		}
		var body map[string]any
		if err := json.Unmarshal(got.Body, &body); err != nil || len(body) != 2 || body["status"] != "QUEUED" || body["scan_id"] == nil {
			t.Errorf("%s: body %s, want exactly scan_id and status QUEUED", name, got.Body)
		}
		if loc := got.Header.Get("Location"); loc != "/v1/scans/"+got.scanID(t) {
			t.Errorf("%s: Location is %q", name, loc)
		}
		if got.Header.Get("Retry-After") != "1" {
			t.Errorf("%s: Retry-After is %q, want 1", name, got.Header.Get("Retry-After"))
		}
	}
	if first.scanID(t) != second.scanID(t) {
		t.Error("two submissions of one image made two jobs")
	}
	sub := r.jobs.submissions()
	if len(sub) != 2 {
		t.Fatalf("%d submissions to the job store, want 2", len(sub))
	}
	want := sub[0].Target
	if want.Registry != "registry.test" || want.Repository != "team/app" || want.Digest != digest ||
		want.Platform != "linux/amd64" || want.Reference != "registry.test/team/app:1" {
		t.Errorf("submitted %+v, want the resolved image and the requested reference", want)
	}
	if by := sub[0].By; by.CorrelationID != "corr-one" || by.CorrelationSource != "gateway" || by.Caller != "ci-pipeline" {
		t.Errorf("submitted by %+v, want the request's correlation ID, its source, and the caller", by)
	}
	if by := sub[1].By; by.CorrelationID != "corr-two" {
		t.Errorf("second submitted by %+v, want its own correlation ID", by)
	}
}

// @spec API-AUTH-001, API-AUTH-002
func TestOnlyTheAuthorizationHeaderCarriesATokenAndItsFailuresAre401(t *testing.T) {
	r := newRig(t)
	good := r.token("ci-pipeline", "registry.test/team/*")
	body := `{"reference":"registry.test/team/app:1"}`
	for name, a := range map[string]ask{
		"no header":         {Method: http.MethodPost, Path: "/v1/scans", Body: body, NoAuth: true},
		"not Bearer":        {Method: http.MethodPost, Path: "/v1/scans", Body: body, Header: http.Header{"Authorization": {"Basic " + good}}},
		"two headers":       {Method: http.MethodPost, Path: "/v1/scans", Body: body, Header: http.Header{"Authorization": {"Bearer " + good, "Bearer " + good}}},
		"in the query":      {Method: http.MethodPost, Path: "/v1/scans?access_token=" + good + "&token=" + good, Body: body, NoAuth: true},
		"in another header": {Method: http.MethodPost, Path: "/v1/scans", Body: body, NoAuth: true, Header: http.Header{"X-Authorization": {"Bearer " + good}, "Cookie": {"token=" + good}}},
		"not a token":       {Method: http.MethodPost, Path: "/v1/scans", Body: body, Header: http.Header{"Authorization": {"Bearer nonsense"}}},
		"on a read":         {Path: "/v1/scans/11111111-1111-4111-8111-111111111111", NoAuth: true},
	} {
		got := r.send(a)
		if got.Status != 401 || got.err().Code != "UNAUTHENTICATED" {
			t.Errorf("%s: answered %d %s, want 401 UNAUTHENTICATED", name, got.Status, got.Body)
		}
	}
	if len(r.jobs.submissions()) != 0 || len(r.reg.called()) != 0 {
		t.Error("a request without a verified token reached the job store or the registry")
	}
	// The same token in the header is accepted.
	if got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: body, Header: http.Header{"Authorization": {"Bearer " + good}}}); got.Status != 202 {
		t.Errorf("a good token: answered %d %s", got.Status, got.Body)
	}
}

// @spec API-AUTH-011
func TestWithNoGatewayKeysAWellFormedTokenIsAnswered503(t *testing.T) {
	// A verifier that has never held keys: its gateway is down.
	down := auth.New(auth.Config{KeysURL: "http://127.0.0.1:1/none", Issuer: issuer, Audience: audience})
	r := newRig(t, func(c *api.Config) { c.Auth = down })
	token := r.token("ci-pipeline", "registry.test/team/*")
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`,
		Header: http.Header{"Authorization": {"Bearer " + token}}}).wantError(t, 503, "UNAVAILABLE")
	r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{}`,
		Header: http.Header{"Authorization": {"Bearer nonsense"}}}).wantError(t, 401, "UNAUTHENTICATED")
}

// @spec API-AUTHZ-001
func TestAnImageTheCallerIsNotAllowedOrTheServiceDoesNotReachIsRefusedTheSameWay(t *testing.T) {
	r := newRig(t)
	refs := map[string]string{
		"a repository outside every pattern": "registry.test/other/app:1",
		"the path of a /* pattern itself":    "registry.test/team:1",
		"a registry that is not configured":  "elsewhere.test/team/app:1",
		"a configured registry, other port":  "reg.test:5001/a/b:1",
		"a configured registry, no port":     "reg.test/a/b:1",
	}
	messages := map[string]bool{}
	for name, ref := range refs {
		got := r.submit(ref)
		got.wantError(t, 403, "FORBIDDEN")
		messages[got.err().Message] = true
		if strings.Contains(string(got.Body), "elsewhere.test") || strings.Contains(string(got.Body), "other/app") {
			t.Errorf("%s: the answer %s repeats the reference", name, got.Body)
		}
	}
	if len(messages) != 1 {
		t.Errorf("%d different messages %v, want one for both causes", len(messages), messages)
	}
	if len(r.reg.called()) != 0 || len(r.jobs.submissions()) != 0 {
		t.Errorf("the registry was called %d times and %d jobs made for refused images", len(r.reg.called()), len(r.jobs.submissions()))
	}
	// An allowed image in a configured registry, host in capitals, is accepted.
	if got := r.submit("REGISTRY.test/team/deep/er/app:1"); got.Status != 202 {
		t.Errorf("an allowed image: answered %d %s", got.Status, got.Body)
	}
	if got := r.submit("reg.test:5000/a/b:1"); got.Status != 202 {
		t.Errorf("an exactly allowed image: answered %d %s", got.Status, got.Body)
	}
}

// @spec API-AUTHZ-001, API-AUTHZ-005
func TestACallerWhoseTokenAllowsNothingMayScanNothing(t *testing.T) {
	r := newRig(t)
	for name, change := range map[string]func(jwt.MapClaims){
		"no claim":            func(c jwt.MapClaims) { delete(c, "repositories") },
		"not a list":          func(c jwt.MapClaims) { c["repositories"] = "registry.test/team/*" },
		"patterns of no form": func(c jwt.MapClaims) { c["repositories"] = []any{"*", "registry.test", 5} },
	} {
		got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans", Body: `{"reference":"registry.test/team/app:1"}`,
			Header: http.Header{"Authorization": {"Bearer " + r.tokenWith(change)}}})
		if got.Status != 403 {
			t.Errorf("%s: answered %d %s, want 403", name, got.Status, got.Body)
		}
	}
}

// @spec API-SUB-003
func TestWhenTheJobStoreCannotBeUsedTheAnswerIs503AndNeverNotFound(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.jobs.mu.Lock()
	r.jobs.down = true
	r.jobs.mu.Unlock()
	r.submit("registry.test/team/other:1").wantError(t, 503, "UNAVAILABLE")
	r.get(id).wantError(t, 503, "UNAVAILABLE")
}

// @spec API-EP-006
func TestAFailedJobIsAnswered500WithItsScanIDAndSubmittingAgainMakesANewJob(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.fail(id)
	got := r.get(id)
	got.wantError(t, 500, "SCAN_FAILED")
	if got.err().ScanID != id {
		t.Errorf("scan_id is %q, want %q", got.err().ScanID, id)
	}
	again := r.submit("registry.test/team/app:1")
	if again.Status != 202 || again.scanID(t) == id {
		t.Errorf("submitting again answered %d %s, want a new job", again.Status, again.Body)
	}
}
