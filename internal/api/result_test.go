package api_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

const sbomKey = "sboms/scan/1/token.cdx.json"

func count(m map[string]any, field string) int { l, _ := m[field].([]any); return len(l) }

func sbomOf(m map[string]any) map[string]any { s, _ := m["sbom"].(map[string]any); return s }

// @spec API-EP-002, API-READ-001, API-READ-004, RESULT-DOC-010
func TestAFinishedJobIsAnsweredWithItsResultAndAFreshSBOMLink(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 3, availableSBOM, sbomKey)
	before := time.Now()
	first, second := r.get(id), r.get(id)
	for _, got := range []reply{first, second} {
		if got.Status != 200 {
			t.Fatalf("answered %d %s, want 200", got.Status, got.Body)
		}
		if ct := got.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("content type %q", ct)
		}
		if got.Header.Get("Location") != "" || got.Header.Get("Retry-After") != "" {
			t.Error("a result carries a Location or Retry-After")
		}
	}
	a, b := sbomOf(first.decoded(t)), sbomOf(second.decoded(t))
	if a["url"] == b["url"] || a["url"] == "https://stale.example/old" {
		t.Errorf("links %v and %v, want a fresh one at each read", a["url"], b["url"])
	}
	links := r.signer.links()
	if len(links) != 2 || links[0].Key != sbomKey {
		t.Fatalf("signed %+v, want the job's SBOM key twice", links)
	}
	stamp, _ := a["url_expires_at"].(string)
	expires, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		t.Fatalf("the link's expiry %q is not a time: %v", stamp, err)
	}
	if d := expires.Sub(before.Add(15 * time.Minute)); d < -time.Second || d > 5*time.Second {
		t.Errorf("link expires %v from 15 minutes after the read began, want that time", d)
	}
	if !expires.Equal(links[0].Expires) {
		t.Errorf("response says the link expires %v, but it was signed to expire %v", expires, links[0].Expires)
	}
}

// @spec API-READ-002, API-READ-006, RESULT-DOC-010
func TestAResultIsReturnedAsStoredWholeExceptForTheSBOMLink(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 500, availableSBOM, sbomKey)
	var stored map[string]any
	row := r.conn.QueryRow(t.Context(), "SELECT result FROM jobs WHERE scan_id = $1", id)
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	got := r.get(id).decoded(t)
	if n := count(got, "findings"); n != 500 {
		t.Errorf("%d findings returned, want all 500", n)
	}
	delete(sbomOf(stored), "url")
	delete(sbomOf(stored), "url_expires_at")
	delete(sbomOf(got), "url")
	delete(sbomOf(got), "url_expires_at")
	if !reflect.DeepEqual(got, stored) {
		t.Errorf("the answer differs from the stored result in more than the link:\n got %.300v\nwant %.300v", got, stored)
	}
}

// @spec API-READ-003
func TestAResultWhoseSBOMIsNotAvailableGetsNoLink(t *testing.T) {
	for _, reason := range []string{"NOT_STORED", "NOT_PRODUCED"} {
		r := newRig(t)
		id := r.submit("registry.test/team/app:1").scanID(t)
		stored := storedResult(id, 1, result.SBOM{Status: "UNAVAILABLE", Reason: reason})
		// A stored result should hold no link; one that does must not be passed on.
		var m map[string]any
		_ = json.Unmarshal(stored, &m)
		sbomOf(m)["url"], sbomOf(m)["url_expires_at"] = "https://stale.example/old", "2020-01-01T00:00:00Z"
		stored, _ = json.Marshal(m)
		r.deliver(id, stored, "")
		got := sbomOf(r.get(id).decoded(t))
		if got["status"] != "UNAVAILABLE" || got["reason"] != reason || got["url"] != nil || got["url_expires_at"] != nil {
			t.Errorf("%s: sbom is %v, want unavailable with its reason and no link", reason, got)
		}
		if len(r.signer.links()) != 0 {
			t.Errorf("%s: a link was made for an SBOM that is not available", reason)
		}
	}
}

// @spec API-READ-005, RESULT-DOC-017
func TestWhenNoLinkCanBeMadeTheResultIsStillReturnedWithItsFindings(t *testing.T) {
	r := newRig(t)
	r.signer.fail = errors.New("signing key unavailable")
	id := r.done("app", 4, availableSBOM, sbomKey)
	got := r.get(id)
	if got.Status != 200 {
		t.Fatalf("answered %d %s, want 200", got.Status, got.Body)
	}
	body := got.decoded(t)
	s := sbomOf(body)
	if s["status"] != "UNAVAILABLE" || s["reason"] != "LINK_FAILED" {
		t.Errorf("sbom is %v, want UNAVAILABLE because LINK_FAILED", s)
	}
	for _, field := range []string{"format", "spec_version", "sha256", "url", "url_expires_at"} {
		if _, ok := s[field]; ok {
			t.Errorf("sbom still holds %s", field)
		}
	}
	if n := count(body, "findings"); n != 4 {
		t.Errorf("%d findings, want all 4", n)
	}
	failed := r.events("dependency.failed")
	if len(failed) != 1 || failed[0]["dependency"] != "s3" || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
		t.Errorf("dependency.failed lines %v, want one for s3 with STORAGE_UNAVAILABLE", failed)
	}
	if strings.Contains(r.out.String(), "signing key unavailable") {
		t.Error("the log repeats the signer's error text")
	}
}

// @spec API-READ-007
func TestAResultIsCompressedForACallerThatAcceptsIt(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 300, availableSBOM, sbomKey)
	got := r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Accept-Encoding": {"gzip"}}})
	if got.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("content encoding %q, want gzip", got.Header.Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(bytes.NewReader(got.Body))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(plain, &m); err != nil || count(m, "findings") != 300 {
		t.Errorf("compressed answer does not hold the result: %v", err)
	}
	if len(got.Body) >= len(plain) {
		t.Errorf("%d bytes compressed from %d, want fewer", len(got.Body), len(plain))
	}
	if plainly := r.get(id); plainly.Header.Get("Content-Encoding") != "" {
		t.Errorf("a caller that did not accept compression was sent %q", plainly.Header.Get("Content-Encoding"))
	}
}

// @spec API-READ-008
func TestStoredBytesThatAreNotAResultAreAnInternalError(t *testing.T) {
	for name, bytesStored := range map[string]string{
		"not JSON":                 `not json at all`,
		"not an object":            `[1, 2]`,
		"no sbom section":          `{"scan_id":"x","outcome":"NO_VULNERABLE","findings":[]}`,
		"sbom not an object":       `{"sbom": "yes"}`,
		"sbom with no status":      `{"sbom": {}}`,
		"sbom status not a string": `{"sbom": {"status": 5}}`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			id := r.submit("registry.test/team/app:1").scanID(t)
			r.deliver(id, []byte(bytesStored), "")
			got := r.get(id)
			got.wantError(t, 500, "INTERNAL")
			if strings.Contains(string(got.Body), "not json") {
				t.Errorf("the answer repeats what was stored: %s", got.Body)
			}
			if n := len(r.events("error.internal")); n != 1 {
				t.Errorf("%d error.internal lines, want 1", n)
			}
		})
	}
}

// @spec API-AUTHZ-006, API-SUB-004, API-EP-002
func TestAnAuthorizationCheckAnAnswerOf202AndAnAnswerOf404LoadNoResult(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	r.get(id)
	r.get(unknownID)
	r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Authorization": {"Bearer " + r.token("nobody")}}})
	r.jobs.mu.Lock()
	gets := r.jobs.gets
	r.jobs.mu.Unlock()
	if gets != 0 {
		t.Errorf("%d reads of a whole job, want none", gets)
	}
	r.deliver(id, storedResult(id, 1, availableSBOM), sbomKey)
	r.send(ask{Path: "/v1/scans/" + id, Header: http.Header{"Authorization": {"Bearer " + r.token("nobody")}}}).wantError(t, 404, "NOT_FOUND")
	r.jobs.mu.Lock()
	gets = r.jobs.gets
	r.jobs.mu.Unlock()
	if gets != 0 {
		t.Errorf("%d reads of a whole job for a caller who may not read it, want none", gets)
	}
	r.get(id)
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	if r.jobs.gets != 1 {
		t.Errorf("%d reads of a whole job to return its result, want 1", r.jobs.gets)
	}
}

// @spec OBS-API-011
func TestEveryResultReturnedIsLoggedOnceWithItsOutcomeAndCompleteness(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 2, availableSBOM, sbomKey)
	r.get(id)
	r.get(id)
	r.get(unknownID)
	r.requests(4)
	lines := r.events("result.read")
	if len(lines) != 2 {
		t.Fatalf("%d result.read lines, want 2", len(lines))
	}
	for _, e := range lines {
		if e["scan_id"] != id || e["outcome"] != "VULNERABLE" || e["completeness"] != "COMPLETE" || e["caller"] != "ci-pipeline" {
			t.Errorf("result.read %v, want the scan, its outcome and completeness, and the caller", e)
		}
	}
}
