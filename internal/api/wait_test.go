package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// pending is a request being made in the background.
type pending struct {
	done  chan struct{}
	reply reply
	took  time.Duration
}

func (r *rig) later(a ask) *pending {
	p := &pending{done: make(chan struct{})}
	start := time.Now()
	go func() {
		defer close(p.done)
		p.reply = r.send(a)
		p.took = time.Since(start)
	}()
	return p
}

func (p *pending) wait(t *testing.T) reply {
	t.Helper()
	select {
	case <-p.done:
		return p.reply
	case <-time.After(10 * time.Second):
		t.Fatal("a request was not answered")
		return reply{}
	}
}

func (p *pending) answered() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func submitBody(repo string) string { return `{"reference":"registry.test/team/` + repo + `:1"}` }

// @spec API-REQ-007
func TestARequestWaitsNoLongerThanItAsksForAndNoLongerThanTheLongestWait(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.MaxWait = 1 * time.Second })
	id := r.submit("registry.test/team/app:1").scanID(t)

	start := time.Now()
	if got := r.get(id); got.Status != 202 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("no wait: answered %d after %v, want 202 at once", got.Status, time.Since(start))
	}
	start = time.Now()
	if got := r.send(ask{Path: "/v1/scans/" + id + "?wait=0"}); got.Status != 202 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("wait=0: answered %d after %v, want 202 at once", got.Status, time.Since(start))
	}
	for _, huge := range []string{"3600", "99999999999999999999999999999999999999999999999999"} {
		start = time.Now()
		got := r.send(ask{Path: "/v1/scans/" + id + "?wait=" + huge})
		if d := time.Since(start); got.Status != 202 || d < 800*time.Millisecond || d > 2500*time.Millisecond {
			t.Errorf("wait=%s: answered %d after %v, want 202 after the longest wait, 1s", huge, got.Status, d)
		}
	}
}

// @spec API-WAIT-001, API-EP-002, API-EP-009, API-WAIT-003
func TestARequestThatWaitsIsAnsweredAsSoonAsItsJobEnds(t *testing.T) {
	for name, a := range map[string]func(id string) ask{
		"a read": func(id string) ask { return ask{Path: "/v1/scans/" + id + "?wait=3"} },
		"a submission": func(string) ask {
			return ask{Method: http.MethodPost, Path: "/v1/scans?wait=3", Body: submitBody("app")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			id := r.submit("registry.test/team/app:1").scanID(t)
			p := r.later(a(id))
			time.Sleep(200 * time.Millisecond)
			if p.answered() {
				t.Fatalf("answered before its job ended: %d %s", p.reply.Status, p.reply.Body)
			}
			r.deliver(id, storedResult(id, 2, availableSBOM), sbomKey)
			got := p.wait(t)
			if got.Status != 200 || got.decoded(t)["scan_id"] != id {
				t.Errorf("answered %d %s, want the result", got.Status, got.Body)
			}
			if p.took > 1500*time.Millisecond {
				t.Errorf("answered after %v, want soon after the job ended, not the whole wait", p.took)
			}
		})
	}
}

// @spec API-WAIT-001
func TestARequestThatWaitsIsAnswered202WhenItsWaitPassesAndFailedWhenItsJobFails(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	start := time.Now()
	got := r.send(ask{Path: "/v1/scans/" + id + "?wait=1"})
	if d := time.Since(start); got.Status != 202 || d < 900*time.Millisecond || d > 2*time.Second {
		t.Errorf("answered %d after %v, want 202 after 1s", got.Status, d)
	}
	p := r.later(ask{Path: "/v1/scans/" + id + "?wait=3"})
	time.Sleep(200 * time.Millisecond)
	r.fail(id)
	p.wait(t).wantError(t, 500, "SCAN_FAILED")
}

// @spec API-WAIT-001, API-WAIT-003
func TestAJobThatEndedBeforeTheRequestWasWatchedIsNotWaitedFor(t *testing.T) {
	r := newRig(t)
	id := r.done("app", 1, availableSBOM, sbomKey)
	start := time.Now()
	got := r.send(ask{Path: "/v1/scans/" + id + "?wait=3"})
	if got.Status != 200 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("answered %d after %v, want the result at once", got.Status, time.Since(start))
	}
}

// @spec API-WAIT-002
func TestAReplicaAsksOnceAtEachIntervalAboutEveryJobItsRequestsWaitFor(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.WatchEvery = 50 * time.Millisecond })
	var ids []string
	for _, repo := range []string{"a", "b", "c", "d", "e", "f"} {
		ids = append(ids, r.submit("registry.test/team/"+repo+":1").scanID(t))
	}
	var waiting []*pending
	for _, id := range ids {
		for range 3 { // several requests for each job
			waiting = append(waiting, r.later(ask{Path: "/v1/scans/" + id + "?wait=2"}))
		}
	}
	time.Sleep(1 * time.Second)
	r.jobs.mu.Lock()
	calls := append([][]string(nil), r.jobs.ended...)
	summaries := r.jobs.summaries
	r.jobs.mu.Unlock()
	most := 0
	for _, c := range calls {
		most = max(most, len(c))
	}
	if most != 6 {
		t.Errorf("the most jobs asked about in one query is %d, want all 6", most)
	}
	if n := len(calls); n > 30 { // about 20 intervals in a second
		t.Errorf("%d queries in a second at a 50 ms interval, want about 20, not one for each of %d requests", n, len(waiting))
	}
	// Each request looked at its job once to begin with, and the waiting did not look again.
	if summaries > 6+len(waiting)+6*3 {
		t.Errorf("%d reads of job state, want about one for each request: the wait is not a poll", summaries)
	}
	for _, p := range waiting {
		p.wait(t)
	}
}

// @spec API-WAIT-004
func TestARequestWhoseCallerWentAwayStopsWaitingAndFreesItsPlace(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.MaxWaiters = 1 })
	id := r.submit("registry.test/team/app:1").scanID(t)
	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/v1/scans/"+id+"?wait=3", nil)
	req.Header.Set("Authorization", "Bearer "+r.token("ci-pipeline", "registry.test/team/*"))
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-gone
	time.Sleep(200 * time.Millisecond)
	// The one place is free again: a request that asks to wait does wait.
	start := time.Now()
	got := r.send(ask{Path: "/v1/scans/" + id + "?wait=1"})
	if d := time.Since(start); got.Status != 202 || d < 800*time.Millisecond {
		t.Errorf("answered %d after %v, want a wait of 1s since the place was freed", got.Status, d)
	}
}

// @spec API-WAIT-004
func TestWhenTheReplicaIsShuttingDownWaitingRequestsAreAnsweredWithWhereTheirJobsAre(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	p := r.later(ask{Path: "/v1/scans/" + id + "?wait=3"})
	time.Sleep(200 * time.Millisecond)
	r.stop()
	got := p.wait(t)
	if got.Status != 202 || got.decoded(t)["scan_id"] != id || p.took > 1500*time.Millisecond {
		t.Errorf("answered %d %s after %v, want 202 at once", got.Status, got.Body, p.took)
	}
	// A job that ended meanwhile is answered with its result.
	r2 := newRig(t)
	id2 := r2.submit("registry.test/team/app:1").scanID(t)
	p2 := r2.later(ask{Path: "/v1/scans/" + id2 + "?wait=3"})
	time.Sleep(200 * time.Millisecond)
	r2.deliver(id2, storedResult(id2, 1, availableSBOM), sbomKey)
	r2.stop()
	if got := p2.wait(t); got.Status != 200 && got.Status != 202 {
		t.Errorf("answered %d %s", got.Status, got.Body)
	}
}

// @spec API-WAIT-005
func TestARequestOverTheLimitOnWaitersIsAnsweredAsThoughItAskedForNoWait(t *testing.T) {
	r := newRig(t, func(c *api.Config) { c.MaxWaiters = 2 })
	id := r.submit("registry.test/team/app:1").scanID(t)
	first := r.later(ask{Path: "/v1/scans/" + id + "?wait=2"})
	second := r.later(ask{Path: "/v1/scans/" + id + "?wait=2"})
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	got := r.send(ask{Path: "/v1/scans/" + id + "?wait=2"})
	if got.Status != 202 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("the third request: answered %d after %v, want 202 at once", got.Status, time.Since(start))
	}
	if first.answered() || second.answered() {
		t.Error("a request that was waiting was answered early")
	}
	first.wait(t)
	second.wait(t)
	// A submission over the limit still makes or joins its job.
	if got := r.send(ask{Method: http.MethodPost, Path: "/v1/scans?wait=2", Body: submitBody("app")}); got.Status != 202 {
		t.Errorf("a submission: answered %d", got.Status)
	}
}

// @spec API-WAIT-006
func TestAJobThatEndedAndCannotBeReadAnyMoreIsNotFound(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	p := r.later(ask{Path: "/v1/scans/" + id + "?wait=3"})
	time.Sleep(200 * time.Millisecond)
	r.jobs.mu.Lock()
	r.jobs.beforeGet = func() { r.exec("DELETE FROM jobs WHERE scan_id = $1", id) }
	r.jobs.mu.Unlock()
	r.deliver(id, storedResult(id, 1, availableSBOM), sbomKey)
	p.wait(t).wantError(t, 404, "NOT_FOUND")
}

// @spec API-AUTH-012
func TestATokenIsCheckedOnceWhenTheRequestArrivesAndNotAgainWhileItWaits(t *testing.T) {
	r := newRig(t)
	id := r.submit("registry.test/team/app:1").scanID(t)
	// A token past its expiry by 58 seconds, still inside the 60 seconds allowed;
	// by the time the request has waited a few seconds it would not verify.
	late := r.tokenWith(func(c jwt.MapClaims) {
		c["exp"] = time.Now().Add(-58 * time.Second).Unix()
		c["repositories"] = []any{"registry.test/team/*"}
	})
	p := r.later(ask{Path: "/v1/scans/" + id + "?wait=3", Header: http.Header{"Authorization": {"Bearer " + late}}})
	time.Sleep(2500 * time.Millisecond)
	r.deliver(id, storedResult(id, 1, availableSBOM), sbomKey)
	if got := p.wait(t); got.Status != 200 {
		t.Errorf("answered %d %s, want the result: the token was good when the request arrived", got.Status, got.Body)
	}
}
