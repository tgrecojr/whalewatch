package auth_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
)

// @spec API-AUTH-007
func TestKeysAreFetchedAtStartAndEveryRefresh(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k}, func(c *auth.Config) { c.Refresh = 60 * time.Millisecond })
	r.ready()
	if n := r.gw.fetches(); n < 1 {
		t.Fatalf("%d fetches once keys are held, want one at the start", n)
	}
	waitFor(t, "three fetches", func() bool { return r.gw.fetches() >= 3 })

	// A key added to the set is held at the next routine fetch, without any token asking.
	added := edKey(t, "k2")
	r.gw.set(func(g *gateway) { g.keys = append(g.keys, added) })
	waitFor(t, "the new key", func() bool {
		_, err := r.verify(sign(t, added, r.claims()))
		return err == nil
	})
	// And a key removed from it is dropped.
	r.gw.set(func(g *gateway) { g.keys = []*key{added} })
	waitFor(t, "the old key gone", func() bool {
		_, err := r.verify(sign(t, k, r.claims()))
		return errors.Is(err, auth.ErrInvalid)
	})
}

// @spec API-AUTH-008
func TestATokenNamingAnUnknownKeyFetchesTheKeysNoMoreThanOncePerGap(t *testing.T) {
	known, later := edKey(t, "known"), edKey(t, "later")
	r := newRig(t, []*key{known})
	r.ready()
	base := r.gw.fetches()

	// The gateway has begun to publish a new key since the last fetch: the token is accepted
	// after one fetch.
	r.gw.set(func(g *gateway) { g.keys = []*key{known, later} })
	r.clk.advance(2 * time.Minute)
	if _, err := r.verify(sign(t, later, r.claims())); err != nil {
		t.Fatalf("a token under a key the gateway has begun to publish: %v", err)
	}
	if n := r.gw.fetches() - base; n != 1 {
		t.Fatalf("%d fetches for a token naming an unknown key, want 1", n)
	}

	// A key the gateway does not publish: refused, and a second such token inside the
	// gap does not fetch again.
	stranger := edKey(t, "stranger")
	before := r.gw.fetches()
	r.clk.advance(2 * time.Minute)
	for range 5 {
		if _, err := r.verify(sign(t, stranger, r.claims())); !errors.Is(err, auth.ErrInvalid) {
			t.Fatalf("a token under an unpublished key: got %v, want ErrInvalid", err)
		}
	}
	if n := r.gw.fetches() - before; n != 1 {
		t.Errorf("%d fetches for five tokens inside one gap, want 1", n)
	}
	r.clk.advance(30 * time.Second)
	_, _ = r.verify(sign(t, stranger, r.claims()))
	if n := r.gw.fetches() - before; n != 1 {
		t.Errorf("%d fetches 30 seconds on, want still 1", n)
	}
	r.clk.advance(31 * time.Second)
	_, _ = r.verify(sign(t, stranger, r.claims()))
	if n := r.gw.fetches() - before; n != 2 {
		t.Errorf("%d fetches a gap later, want 2", n)
	}
}

// @spec API-AUTH-008
func TestATokenWithNoKeyNameFetchesNothing(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k})
	r.ready()
	r.clk.advance(2 * time.Minute)
	before := r.gw.fetches()
	nameless := *k
	nameless.kid = ""
	if _, err := r.verify(sign(t, &nameless, r.claims())); !errors.Is(err, auth.ErrInvalid) {
		t.Errorf("a token naming no key: got %v, want ErrInvalid", err)
	}
	if n := r.gw.fetches() - before; n != 0 {
		t.Errorf("%d fetches for a token that names no key, want 0", n)
	}
}

// @spec API-AUTH-009, API-AUTH-011
func TestWhileNoKeysAreHeldTheyAreFetchedEveryGapAndTokensAreAnsweredUnavailable(t *testing.T) {
	k := edKey(t, "k1")
	r2 := newRigDown(t, k, func(c *auth.Config) { c.Gap = 40 * time.Millisecond })
	waitFor(t, "several tries", func() bool { return r2.gw.fetches() >= 3 })
	if r2.v.Ready() {
		t.Fatal("ready with no keys")
	}
	token := sign(t, k, r2.claims())
	if _, err := r2.verify(token); !errors.Is(err, auth.ErrUnavailable) {
		t.Errorf("a well-formed token with no keys held: got %v, want ErrUnavailable", err)
	}
	if _, err := r2.verify("not-a-token"); !errors.Is(err, auth.ErrInvalid) {
		t.Errorf("a token that is not well formed with no keys held: got %v, want ErrInvalid", err)
	}
	if _, err := r2.v.Verify(t.Context(), nil); !errors.Is(err, auth.ErrNoToken) {
		t.Errorf("no token with no keys held: got %v, want ErrNoToken", err)
	}

	// The gateway comes back; the keys are held without any request asking.
	r2.gw.set(func(g *gateway) { g.fail = 0 })
	waitFor(t, "keys held", r2.v.Ready)
	if _, err := r2.verify(token); err != nil {
		t.Errorf("after the gateway came back: %v", err)
	}
}

// newRigDown starts a Verifier whose gateway is failing.
func newRigDown(t *testing.T, k *key, change ...func(*auth.Config)) *rig {
	t.Helper()
	return newRigWith(t, []*key{k}, func(g *gateway) { g.fail = 503 }, change...)
}

// @spec API-AUTH-010
func TestWhenFetchingFailsTheKeysHeldStayInUseAndTheFailureIsLogged(t *testing.T) {
	failures := map[string]func(*gateway){
		"the gateway answers an error": func(g *gateway) { g.fail = 500 },
		"the answer is not a key set":  func(g *gateway) { g.body = "<html>oops</html>" },
		"the key set holds no key":     func(g *gateway) { g.body = `{"keys":[]}` },
		"the key set holds only RSA and EC keys": func(g *gateway) {
			g.keys = []*key{rsaKey(t, "k1", 0), ecKey(t, "k1")}
		},
		"the key set holds only keys that cannot be used": func(g *gateway) {
			g.body = `{"keys":[{"kty":"RSA","kid":"k1","n":"!!","e":"AQAB"},{"kty":"oct","kid":"x","k":"AAAA"}]}`
		},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			k := edKey(t, "k1")
			r := newRig(t, []*key{k}, func(c *auth.Config) { c.Refresh = 40 * time.Millisecond })
			r.ready()
			r.gw.set(fail)
			waitFor(t, "a logged failure", func() bool { return len(r.events("dependency.failed")) > 0 })
			e := r.events("dependency.failed")[0]
			if e["dependency"] != "gateway_keys" || e["error_code"] != "UNKNOWN" {
				t.Errorf("logged %v, want gateway_keys with UNKNOWN", e)
			}
			if _, err := r.verify(sign(t, k, r.claims())); err != nil {
				t.Errorf("after a failed fetch: %v, want the held keys still used", err)
			}
			if !r.v.Ready() {
				t.Error("not ready though keys are held")
			}
		})
	}
}

// @spec API-AUTH-010
func TestAFailedFetchAtStartIsLoggedToo(t *testing.T) {
	k := edKey(t, "k1")
	r := newRigDown(t, k, func(c *auth.Config) { c.Gap = 30 * time.Millisecond })
	waitFor(t, "a logged failure", func() bool { return len(r.events("dependency.failed")) > 0 })
	if e := r.events("dependency.failed")[0]; e["dependency"] != "gateway_keys" || e["error_code"] != "UNKNOWN" {
		t.Errorf("logged %v, want gateway_keys with UNKNOWN", e)
	}
}

// @spec API-AUTH-007
func TestVerifyingWhileKeysAreRefetchedIsSafe(t *testing.T) {
	k := edKey(t, "k1")
	r := newRig(t, []*key{k}, func(c *auth.Config) { c.Refresh = 5 * time.Millisecond })
	r.ready()
	token := sign(t, k, r.claims())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if _, err := r.verify(token); err != nil {
					t.Errorf("verify during refetching: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
