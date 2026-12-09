package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/auth"
)

// @spec API-OPS-001, API-OPS-003
func TestHealthzAnswers200WithNoTokenWhileTheProcessRuns(t *testing.T) {
	r := newRig(t)
	if got := r.send(ask{Path: "/healthz", NoAuth: true}); got.Status != 200 {
		t.Errorf("answered %d %s, want 200", got.Status, got.Body)
	}
	// The process is alive though nothing it depends on is.
	r.jobs.mu.Lock()
	r.jobs.down = true
	r.jobs.mu.Unlock()
	if got := r.send(ask{Path: "/healthz", NoAuth: true}); got.Status != 200 {
		t.Errorf("with the job store down: answered %d, want 200", got.Status)
	}
}

// @spec API-OPS-002, API-OPS-003
func TestReadyzAnswers200OnlyWhenTheJobStoreAnswersAndTheGatewaysKeysAreHeld(t *testing.T) {
	r := newRig(t)
	if got := r.send(ask{Path: "/readyz", NoAuth: true}); got.Status != 200 {
		t.Fatalf("with everything up: answered %d %s, want 200", got.Status, got.Body)
	}
	r.jobs.mu.Lock()
	r.jobs.down = true
	r.jobs.mu.Unlock()
	if got := r.send(ask{Path: "/readyz", NoAuth: true}); got.Status != 503 {
		t.Errorf("with the job store down: answered %d, want 503", got.Status)
	}
	// A verifier that has never held keys.
	noKeys := newRig(t, func(c *api.Config) {
		c.Auth = auth.New(auth.Config{KeysURL: "http://127.0.0.1:1/none", Issuer: issuer, Audience: audience})
	})
	if got := noKeys.send(ask{Path: "/readyz", NoAuth: true}); got.Status != 503 {
		t.Errorf("with no keys held: answered %d, want 503", got.Status)
	}
	if got := noKeys.send(ask{Path: "/healthz", NoAuth: true}); got.Status != 200 {
		t.Errorf("healthz with no keys held: answered %d, want 200", got.Status)
	}
}

// @spec API-OPS-002
func TestAPingOfTheJobStoreIsGivenTwoSeconds(t *testing.T) {
	r := newRig(t)
	var deadline time.Time
	r.jobs.mu.Lock()
	r.jobs.pinging = func(ctx context.Context) error {
		deadline, _ = ctx.Deadline()
		<-ctx.Done() // a database that never answers
		return ctx.Err()
	}
	r.jobs.mu.Unlock()
	start := time.Now()
	got := r.send(ask{Path: "/readyz", NoAuth: true})
	if d := time.Since(start); got.Status != 503 || d < 1800*time.Millisecond || d > 3500*time.Millisecond {
		t.Errorf("answered %d after %v, want 503 after about 2s", got.Status, d)
	}
	r.jobs.mu.Lock()
	defer r.jobs.mu.Unlock()
	if d := time.Until(deadline); d > 0 || deadline.IsZero() {
		t.Errorf("the ping had deadline %v, want one 2 seconds after it began", deadline)
	}
}

// @spec API-OPS-005
func TestAReplicaAskedToStopStopsBeingReadyAtOnceButStaysAlive(t *testing.T) {
	r := newRig(t)
	if got := r.send(ask{Path: "/readyz", NoAuth: true}); got.Status != 200 {
		t.Fatalf("answered %d before stopping, want 200", got.Status)
	}
	r.stop()
	if got := r.send(ask{Path: "/readyz", NoAuth: true}); got.Status != 503 {
		t.Errorf("answered %d after being asked to stop, want 503", got.Status)
	}
	if got := r.send(ask{Path: "/healthz", NoAuth: true}); got.Status != 200 {
		t.Errorf("healthz answered %d after being asked to stop, want 200", got.Status)
	}
}

// Neither health check is a request in the logs.
// @spec OBS-API-001
func TestHealthChecksAreNotLoggedAsRequests(t *testing.T) {
	r := newRig(t)
	r.send(ask{Path: "/healthz", NoAuth: true})
	r.send(ask{Path: "/readyz", NoAuth: true})
	r.get(unknownID)
	r.requests(1)
	time.Sleep(100 * time.Millisecond)
	lines := r.events("request.completed")
	if len(lines) != 1 || lines[0]["route"] == "/healthz" {
		t.Errorf("%d request.completed lines %v, want only the scan read", len(lines), lines)
	}
}
