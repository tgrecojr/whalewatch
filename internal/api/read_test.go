package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

const unknownID = "22222222-2222-4222-8222-222222222222"

// @spec API-EP-003, API-EP-004, RESULT-OUT-006
func TestReadingAJobThatHasNotEndedSaysWhereItIs(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	for _, wantStatus := range []string{"QUEUED", "RUNNING"} {
		if wantStatus == "RUNNING" {
			if c, err := r.jobs.Claim(t.Context(), toolVersions()); err != nil || c == nil {
				t.Fatalf("claim: %v %v", c, err)
			}
		}
		got := r.get(id)
		if got.Status != 202 {
			t.Fatalf("answered %d %s, want 202", got.Status, got.Body)
		}
		var body map[string]any
		if err := json.Unmarshal(got.Body, &body); err != nil || len(body) != 2 || body["scan_id"] != id || body["status"] != wantStatus {
			t.Errorf("body %s, want exactly scan_id %s and status %s", got.Body, id, wantStatus)
		}
		if got.Header.Get("Location") != "/v1/scans/"+id || got.Header.Get("Retry-After") != "1" {
			t.Errorf("Location %q, Retry-After %q", got.Header.Get("Location"), got.Header.Get("Retry-After"))
		}
	}
}

// @spec API-EP-005
func TestReadingAJobThatIsNotThereIsNotFound(t *testing.T) {
	r := newRig(t)
	for _, id := range []string{unknownID, "not-a-uuid", "11111111-1111-4111-8111-11111111111", "11111111111141118111111111111111", "../etc/passwd", "%20", "ÿ"} {
		r.get(id).wantError(t, 404, "NOT_FOUND")
	}
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.exec("UPDATE jobs SET expires_at = now() - interval '1 second' WHERE scan_id = $1", id)
	r.get(id).wantError(t, 404, "NOT_FOUND")
}

// @spec API-AUTHZ-006, API-AUTHZ-007, API-ORD-002
func TestAJobIsReadableByWhoeverMayUseItsRepositoryAndOthersLearnNothing(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t) // asked for by ci-pipeline

	other := func(sub string, patterns ...string) reply {
		return r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Authorization": {"Bearer " + r.token(sub, patterns...)}}})
	}
	// Another caller allowed the repository reads it.
	if got := other("someone-else", "registry.test/team/app"); got.Status != 202 {
		t.Errorf("another caller allowed the repository: answered %d %s, want 202", got.Status, got.Body)
	}
	// A caller not allowed it is told what a job that does not exist gets.
	missing := r.get(unknownID)
	for name, got := range map[string]reply{
		"a pattern for another repository": other("x", "registry.test/team/other"),
		"a pattern for another registry":   other("x", "elsewhere.test/team/*"),
		"no patterns":                      other("x"),
		"a pattern of no form":             other("x", "*"),
	} {
		got.wantError(t, 404, "NOT_FOUND")
		if got.err().Message != missing.err().Message || got.Status != missing.Status {
			t.Errorf("%s: answered %d %q, want what a job that does not exist gets: %d %q", name, got.Status, got.err().Message, missing.Status, missing.err().Message)
		}
	}
}

// @spec API-ORD-002
func TestAReadIsCheckedInOrder(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	bad := http.Header{"Authorization": {"Bearer nonsense"}}
	r.send(ask{Path: "/v1/scans/not-a-uuid?wait=x", Header: bad}).wantError(t, 401, "UNAUTHENTICATED")
	r.send(ask{Path: "/v1/scans/not-a-uuid?wait=x"}).wantError(t, 400, "INVALID_REQUEST")
	r.send(ask{Path: "/v1/scans/not-a-uuid"}).wantError(t, 404, "NOT_FOUND")
	r.send(ask{Path: "/v1/scans/" + id + "?wait=x"}).wantError(t, 400, "INVALID_REQUEST")
	r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Authorization": {"Bearer " + r.tokenWith(func(c jwt.MapClaims) { c["repositories"] = []any{} })}}}).wantError(t, 404, "NOT_FOUND")
}

// @spec API-SUB-004
func TestAnAnswerOf202NeverLoadsAResult(t *testing.T) {
	// The API reaches the store only through Submit and Summary: neither returns a result.
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.get(id)
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	if r.jobs.summaries == 0 {
		t.Error("the job was not looked at through its summary")
	}
}
