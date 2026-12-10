package registry_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

// tokenRig is a registry that wants a bearer token from a token service on its
// own host, which answers with what token returns.
func tokenRig(t *testing.T, now func() time.Time, token func(w http.ResponseWriter, n int32)) (*rig, *atomic.Int32) {
	t.Helper()
	r := newRig(t, func(o *rigOpts) { o.now = now })
	r.reg.basicUser = ""
	r.reg.bearer, r.reg.realm = "tok", "https://registry.test/token"
	var calls atomic.Int32
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/token" {
			return false
		}
		token(w, calls.Add(1))
		return true
	})
	return r, &calls
}

// @spec REG-SEC-009
func TestAChallengeWhoseRealmIsNotAURLIsAnUnavailableRegistry(t *testing.T) {
	for _, realm := range []string{":", "%zz", "https://[::1", "https://a b/"} {
		t.Run(realm, func(t *testing.T) {
			r := newRig(t)
			b := r.reg.image("team/app", "1", imgOpts{})
			r.reg.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="x"`)
				w.WriteHeader(http.StatusUnauthorized)
				return true
			})
			if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
				t.Errorf("resolving answered %s, want unavailable", got)
			}
			_, err := r.pull("team/app", b, "")
			wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
			if n := len(r.events("error.internal")); n != 0 {
				t.Errorf("%d internal errors were logged for a malformed challenge, want none", n)
			}
		})
	}
}

// @spec REG-CFG-014
func TestTheBearerChallengeIsFoundAmongSeveralAndInAnyCase(t *testing.T) {
	for name, challenges := range map[string][]string{
		"lower case":           {`bearer realm="https://registry.test/token",service="x"`},
		"upper case":           {`BEARER realm="https://registry.test/token"`},
		"after a Basic header": {`Basic realm="registry"`, `Bearer realm="https://registry.test/token",service="x"`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.reg.basicUser = ""
			r.reg.image("team/app", "1", imgOpts{})
			r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
				if req.URL.Path == "/token" {
					_, _ = w.Write([]byte(`{"token":"tok"}`))
					return true
				}
				if req.Header.Get("Authorization") == "Bearer tok" {
					return false
				}
				for _, c := range challenges {
					w.Header().Add("WWW-Authenticate", c)
				}
				w.WriteHeader(http.StatusUnauthorized)
				return true
			})
			if _, err := r.resolve("team/app", "1", ""); err != nil {
				t.Errorf("the token service the challenge named was not used: %v", err)
			}
		})
	}
}

// @spec REG-CFG-015
func TestATokenIsKeptNoLongerThanADayAndExpiredOnesAreDropped(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	life := "9223372036854775807"
	r, calls := tokenRig(t, now, func(w http.ResponseWriter, _ int32) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"token":"tok","expires_in":%s}`, life)
	})
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.image("team/other", "1", imgOpts{})
	for i := 0; i < 2; i++ {
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d token requests for two resolves, want the token kept", n)
	}
	advance(20 * time.Hour)
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d token requests after 20 hours, want the token of a very long stated life still kept", n)
	}
	advance(3 * time.Hour)
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d token requests after 23 hours, want 2: a stated life is no more than a day, kept for nine tenths of it", n)
	}
	mu.Lock()
	life = "60"
	mu.Unlock()
	advance(48 * time.Hour)
	if _, err := r.resolve("team/other", "1", ""); err != nil {
		t.Fatal(err)
	}
	if n := r.client.HeldTokens(r.host); n != 1 {
		t.Errorf("%d tokens are held after the first expired and another was stored, want 1", n)
	}
}

// @spec REG-CFG-016
func TestRequestsThatNeedTheSameTokenFetchItOnce(t *testing.T) {
	r, calls := tokenRig(t, nil, func(w http.ResponseWriter, _ int32) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"token":"tok","expires_in":300}`))
	})
	r.reg.image("team/app", "1", imgOpts{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.resolve("team/app", "1", ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("%d token requests for 8 concurrent resolves of one repository, want 1", n)
	}
}

// @spec REG-RES-023
func TestATokenServiceThatIsBusyIsAskedAgain(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			r, calls := tokenRig(t, nil, func(w http.ResponseWriter, n int32) {
				if n == 1 {
					w.WriteHeader(status)
					return
				}
				_, _ = w.Write([]byte(`{"token":"tok"}`))
			})
			r.reg.image("team/app", "1", imgOpts{})
			if _, err := r.resolve("team/app", "1", ""); err != nil {
				t.Errorf("the resolve did not survive one %d from the token service: %v", status, err)
			}
			if n := calls.Load(); n != 2 {
				t.Errorf("%d token requests, want 2", n)
			}
		})
	}
}

// @spec REG-RES-023
func TestRetryAfterIsHonoredAsADate(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := newRig(t, func(o *rigOpts) { o.now = func() time.Time { return clock } })
	r.reg.image("team/app", "1", imgOpts{})
	var served atomic.Int32
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") && served.Add(1) == 1 {
			w.Header().Set("Retry-After", clock.Add(7*time.Second).Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if got := r.slept(); len(got) != 1 || got[0] != 7*time.Second {
		t.Errorf("waited %v, want the 7 seconds until the date Retry-After gave", got)
	}
}

// @spec REG-CFG-008
func TestAnECR403RefreshesOnlyATokenOlderThanAMinute(t *testing.T) {
	setup := func(t *testing.T, age time.Duration) (*rig, *ecrStub, *built) {
		clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		var mu sync.Mutex
		now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
		s := &ecrStub{token: func(n int) (string, time.Time) {
			return map[int]string{1: "token-1", 2: "token-2", 3: "token-3"}[n], now().Add(12 * time.Hour)
		}}
		r := newECRRig(t, s, ecrHost, "", now)
		b := r.reg.image("team/app", "1", imgOpts{})
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		clock = clock.Add(age)
		mu.Unlock()
		r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
			if req.Header.Get("Authorization") == "Basic "+basic("AWS", "token-1") {
				w.WriteHeader(http.StatusForbidden) // as ECR answers an expired token
				return true
			}
			return false
		})
		r.reg.basicPass = "token-2"
		return r, s, b
	}
	t.Run("an old token", func(t *testing.T) {
		r, s, b := setup(t, 2*time.Hour)
		if _, err := r.pull("team/app", b, ""); err != nil {
			t.Fatalf("the pull did not survive a 403 for an expired token: %v", err)
		}
		if n := s.calls.Load(); n != 2 {
			t.Errorf("%d token calls, want one refresh", n)
		}
	})
	t.Run("a token just obtained", func(t *testing.T) {
		r, s, b := setup(t, 10*time.Second)
		_, err := r.pull("team/app", b, "")
		wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
		if n := s.calls.Load(); n != 1 {
			t.Errorf("%d token calls, want no refresh for a token that cannot have expired", n)
		}
	})
}

// @spec REG-CFG-006
func TestWaitingForATokenRefreshEndsWithTheCallersTime(t *testing.T) {
	s := &ecrStub{gate: make(chan struct{}), token: func(int) (string, time.Time) { return "token-1", time.Now().Add(time.Hour) }}
	r := newECRRig(t, s, ecrHost, "", nil)
	r.reg.image("team/app", "1", imgOpts{})
	first := make(chan error, 1)
	go func() { first <- errOf(r.resolve("team/app", "1", "")) }()
	for s.calls.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	release := time.AfterFunc(3*time.Second, func() { close(s.gate) })
	began := time.Now()
	if err := r.resolveWith(ctx); err == nil {
		t.Error("a resolve whose time ended while another refreshed the token succeeded")
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the waiting resolve took %v, want it to stop when its own time ended", took)
	}
	if release.Stop() {
		close(s.gate)
	}
	if err := <-first; err != nil {
		t.Errorf("the resolve that refreshed the token: %v", err)
	}
}

// @spec REG-CFG-002
func TestAConfigurationWithAnUnknownFieldIsRefused(t *testing.T) {
	r := newRig(t)
	for name, entry := range map[string]map[string]any{
		"a misspelled field": {"host": "a.test", "kind": "anonymous", "token_host": []string{"auth.test"}},
		"an inline password": {"host": "a.test", "kind": "anonymous", "password": password},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := registry.LoadConfig(r.writeConfig(entry))
			if err == nil {
				t.Fatal("the configuration was accepted")
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("the refusal repeats a credential: %v", err)
			}
		})
	}
}

// @spec REG-CFG-005, REG-OBS-006
func TestABasicRegistryWithEmptyCredentialsIsUnavailable(t *testing.T) {
	r := newRig(t)
	r.reg.basicUser = "" // the registry would serve a request without credentials
	r.reg.image("team/app", "1", imgOpts{})
	for _, name := range []string{"username", "password"} {
		if err := os.WriteFile(r.dir+"/"+name, []byte("\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
		t.Errorf("answered %s, want unavailable: empty credentials are not an anonymous registry", got)
	}
	if n := r.reg.count(func(seen) bool { return true }); n != 0 {
		t.Errorf("%d requests were made without the credentials the entry promises", n)
	}
	failed := r.events("dependency.failed")
	if len(failed) == 0 || failed[0]["error_code"] != "REGISTRY_CREDENTIALS_UNAVAILABLE" {
		t.Errorf("dependency.failed events %v, want the code REGISTRY_CREDENTIALS_UNAVAILABLE", failed)
	}
}

// @spec REG-OBS-006
func TestAnECRTokenThatAWSWillNotGiveIsLoggedByItsClass(t *testing.T) {
	const awsText = "AccessDeniedException: User arn:aws:iam::123456789012:role/SECRET-ROLE is not authorized"
	for code, failure := range map[string]error{
		"REGISTRY_CREDENTIALS_DENIED":      fmt.Errorf("%w: %s", registry.ErrECRDenied, awsText),
		"REGISTRY_CREDENTIALS_UNAVAILABLE": errors.New("RequestError: send request failed: " + awsText),
	} {
		t.Run(code, func(t *testing.T) {
			r := newRig(t, func(o *rigOpts) {
				o.host, o.kind = ecrHost, "ecr"
				o.ecr = func(context.Context, string) (string, time.Time, error) { return "", time.Time{}, failure }
			})
			r.reg.image("team/app", "1", imgOpts{})
			err := errOf(r.resolve("team/app", "1", ""))
			if got := answer(err); got != "unavailable" {
				t.Errorf("answered %s, want unavailable", got)
			}
			failed := r.events("dependency.failed")
			if len(failed) == 0 || failed[0]["error_code"] != code {
				t.Errorf("dependency.failed events %v, want the code %s", failed, code)
			}
			if all := err.Error() + r.out.String(); strings.Contains(all, "SECRET-ROLE") || strings.Contains(all, "AccessDeniedException") {
				t.Errorf("AWS's own words appear in the error or the log: %s", all)
			}
		})
	}
}

// @spec REG-SEC-010
func TestAnUnexpectedFailureEndsTheCallAndNotTheProcess(t *testing.T) {
	r := newRig(t, func(o *rigOpts) {
		o.host, o.kind = ecrHost, "ecr"
		o.ecr = func(context.Context, string) (string, time.Time, error) { panic("boom " + registryText) }
	})
	b := r.reg.image("team/app", "1", imgOpts{})
	err := errOf(r.resolve("team/app", "1", ""))
	if got := answer(err); got != "unavailable" {
		t.Errorf("resolving answered %s, want unavailable", got)
	}
	dir, pullErr := r.pull("team/app", b, "")
	wantPull(t, pullErr, image.PullLocalFailure, "INTERNAL_ERROR")
	if !isEmptyDir(t, dir) {
		t.Error("a pull that failed unexpectedly left files behind")
	}
	internal := r.events("error.internal")
	if len(internal) != 2 || internal[0]["error_code"] != "PANIC" {
		t.Errorf("error.internal events %v, want one PANIC for the resolve and one for the pull", internal)
	}
	if all := err.Error() + pullErr.Error() + r.out.String(); strings.Contains(all, registryText) {
		t.Error("what the failure said appears in an error or the log")
	}
}

// @spec REG-OBS-007
func TestRegistryEventsCarryTheCallersCorrelationAndScan(t *testing.T) {
	const correlation, scan = "corr-1234", "0190a3c5-7d1e-7c3a-9b1f-3e5d7a9c1b2d"
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = r.client.Resolve(image.WithTrace(ctx, correlation, ""), r.ref("team/app", "missing"), "")
	rejected := r.events("registry.rejected")
	if len(rejected) != 1 || rejected[0]["correlation_id"] != correlation {
		t.Errorf("registry.rejected events %v, want one with the correlation ID %s", rejected, correlation)
	}
	if _, has := rejected[0]["scan_id"]; has {
		t.Errorf("a resolve's event names a scan: %v", rejected[0])
	}
	r.reg.basicPass = "changed"
	dir := t.TempDir()
	_ = r.client.Pull(image.WithTrace(ctx, correlation, scan), r.target("team/app", b, ""), dir)
	for _, name := range []string{"registry.rejected", "dependency.failed"} {
		events := r.events(name)
		last := events[len(events)-1]
		if last["correlation_id"] != correlation || last["scan_id"] != scan {
			t.Errorf("%s event %v, want the correlation ID %s and the scan ID %s", name, last, correlation, scan)
		}
	}
}

// @spec REG-SEC-002
func TestARedirectOnTheRegistrysOwnHostKeepsTheCredential(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	d := b.layerDigests[0]
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path == "/v2/team/app/blobs/"+d {
			http.Redirect(w, req, "https://registry.test/v2/moved/blobs/"+d, http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Errorf("a redirect that stayed on the registry's host was not followed with its credential: %v", err)
	}
}
