package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
)

// held makes the gateway keep its answers back until the returned function is
// called.
func (g *gateway) held() (release func()) {
	hold := make(chan struct{})
	g.set(func(g *gateway) { g.hold = hold })
	var once sync.Once
	return func() {
		once.Do(func() {
			g.set(func(g *gateway) { g.hold = nil })
			close(hold)
		})
	}
}

// A request that goes away cannot use up the fetch and leave the next genuine
// token refused.
//
// @spec API-AUTH-013
func TestAFetchATokenPromptsOutlivesTheRequestThatPromptedIt(t *testing.T) {
	known, later := edKey(t, "known"), edKey(t, "later")
	r := newRig(t, []*key{known})
	r.ready()
	base := r.gw.fetches()
	r.gw.set(func(g *gateway) { g.keys = []*key{known, later} })
	r.clk.advance(2 * time.Minute)
	release := r.gw.held()
	t.Cleanup(release)

	token := sign(t, later, r.claims())
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.v.Verify(ctx, bearer(token)); !errors.Is(err, auth.ErrInvalid) {
		t.Fatalf("a request that ended before the keys came: %v, want ErrInvalid", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the request waited %v for the fetch, want no longer than it lasted", took)
	}

	// The fetch it prompted goes on, and the next request has the key by it.
	release()
	waitFor(t, "the new key is held", func() bool {
		_, err := r.verify(token)
		return err == nil
	})
	if n := r.gw.fetches() - base; n != 1 {
		t.Errorf("%d fetches, want the one the first request prompted", n)
	}
}

// @spec API-AUTH-013
func TestOneFetchRunsAtATimeAndRequestsWithHeldKeysDoNotWaitForIt(t *testing.T) {
	known, later := edKey(t, "known"), edKey(t, "later")
	r := newRig(t, []*key{known})
	r.ready()
	base := r.gw.fetches()
	r.gw.set(func(g *gateway) { g.keys = []*key{known, later} })
	r.clk.advance(2 * time.Minute)
	release := r.gw.held()
	t.Cleanup(release)

	token := sign(t, later, r.claims())
	const requests = 8
	errs := make(chan error, requests)
	for range requests {
		go func() {
			_, err := r.verify(token)
			errs <- err
		}()
	}
	waitFor(t, "the fetch has reached the gateway", func() bool { return r.gw.fetches() > base })

	// A token under a key already held is verified while the fetch is under way.
	start := time.Now()
	if _, err := r.verify(sign(t, known, r.claims())); err != nil {
		t.Errorf("a token under a held key during a fetch: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("a token under a held key waited %v for the fetch", took)
	}
	select {
	case err := <-errs:
		t.Fatalf("a request was answered (%v) before the fetch it waits for ended", err)
	case <-time.After(100 * time.Millisecond):
	}

	release()
	for range requests {
		if err := <-errs; err != nil {
			t.Errorf("a request that waited for the fetch: %v", err)
		}
	}
	if n := r.gw.fetches() - base; n != 1 {
		t.Errorf("%d fetches for %d requests at once, want 1", n, requests)
	}
}

// @spec API-AUTH-008
func TestAfterAFetchThatFailedATokenPromptsAnotherInFiveSeconds(t *testing.T) {
	known, stranger := edKey(t, "known"), edKey(t, "stranger")
	r := newRig(t, []*key{known})
	r.ready()
	r.clk.advance(2 * time.Minute)
	r.gw.set(func(g *gateway) { g.fail = 503 })
	before := r.gw.fetches()
	ask := func() {
		t.Helper()
		if _, err := r.verify(sign(t, stranger, r.claims())); !errors.Is(err, auth.ErrInvalid) {
			t.Fatalf("a token under a key not held: %v, want ErrInvalid", err)
		}
	}
	ask()
	if n := r.gw.fetches() - before; n != 1 {
		t.Fatalf("%d fetches for a token naming an unknown key, want 1", n)
	}
	r.clk.advance(4 * time.Second)
	ask()
	if n := r.gw.fetches() - before; n != 1 {
		t.Errorf("%d fetches 4 seconds after one that failed, want still 1", n)
	}
	r.clk.advance(2 * time.Second)
	ask()
	if n := r.gw.fetches() - before; n != 2 {
		t.Errorf("%d fetches 6 seconds after one that failed, want 2", n)
	}
	// The keys held before are still in use.
	if _, err := r.verify(sign(t, known, r.claims())); err != nil {
		t.Errorf("a token under a key held from before: %v", err)
	}
}
