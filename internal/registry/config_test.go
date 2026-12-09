package registry_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/registry"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// @spec REG-CFG-002
func TestAConfigurationThatIsNotUsableIsRefusedAndSaysWhy(t *testing.T) {
	dir := t.TempDir()
	user := filepath.Join(dir, "u")
	pass := filepath.Join(dir, "p")
	for _, p := range []string{user, pass} {
		if err := os.WriteFile(p, []byte(password), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := `{"host":"a.test","kind":"basic","username_file":"` + user + `","password_file":"` + pass + `"}`
	cases := map[string]struct{ file, mentions string }{
		"not JSON":           {`{"registries": [`, ""},
		"no registries":      {`{"registries": []}`, ""},
		"a host twice":       {`{"registries":[` + good + `,` + good + `]}`, "a.test"},
		"an unknown kind":    {`{"registries":[{"host":"a.test","kind":"oauth"}]}`, "a.test"},
		"no password file":   {`{"registries":[{"host":"a.test","kind":"basic","username_file":"` + user + `"}]}`, "a.test"},
		"no user name file":  {`{"registries":[{"host":"a.test","kind":"basic","password_file":"` + pass + `"}]}`, "a.test"},
		"a bad token host":   {`{"registries":[{"host":"a.test","kind":"anonymous","token_hosts":["https://x.test/y"]}]}`, "a.test"},
		"ecr without region": {`{"registries":[{"host":"cache.test","kind":"ecr"}]}`, "cache.test"},
		"no host":            {`{"registries":[{"kind":"anonymous"}]}`, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "registries.json")
			if err := os.WriteFile(path, []byte(c.file), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := registry.LoadConfig(path)
			if err == nil {
				t.Fatal("the configuration was accepted")
			}
			if c.mentions != "" && !strings.Contains(err.Error(), c.mentions) {
				t.Errorf("the message %q does not name the entry %q", err, c.mentions)
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("the message %q contains a credential", err)
			}
		})
	}
	if _, err := registry.LoadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a configuration file that does not exist was accepted")
	}
}

// @spec REG-CFG-001
func TestTheConfigurationListsTheRegistriesTheAPIAuthorizesAgainst(t *testing.T) {
	r := newRig(t, func(o *rigOpts) {
		o.extra = []map[string]any{{"host": "registry.example.org:5000", "kind": "anonymous"}}
	})
	cfg, err := registry.LoadConfig(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Hosts(), ","); got != "registry.example.org:5000,registry.test" {
		t.Errorf("hosts %q, want both, sorted", got)
	}
}

// @spec REG-CFG-002
func TestAGoodConfigurationIsAccepted(t *testing.T) {
	newRig(t, func(o *rigOpts) {
		o.extra = []map[string]any{
			{"host": "123456789012.dkr.ecr.us-east-1.amazonaws.com", "kind": "ecr"},
			{"host": "123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn", "kind": "ecr"},
			{"host": "cache.test", "kind": "ecr", "region": "us-east-1"},
			{"host": "registry.example.org:5000", "kind": "anonymous"},
		}
	})
}

// @spec REG-CFG-001, REG-RES-001, REG-PULL-001
func TestAnUnconfiguredRegistryIsNotReached(t *testing.T) {
	r := newRig(t)
	other := newFake(t, r.routes, "other.test")
	b := other.image("team/app", "1", imgOpts{})
	if got := answer(errOf(r.client.Resolve(context.Background(), api2("other.test", "team/app", "1"), ""))); got != "unavailable" {
		t.Errorf("resolve answered %s, want unavailable", got)
	}
	_, err := r.pullFrom("other.test", "team/app", b)
	wantPull(t, err, worker.PullRefused, "REGISTRY_REFUSED")
	if n := other.count(func(seen) bool { return true }); n != 0 {
		t.Errorf("an unconfigured registry got %d requests, want none", n)
	}
}

// @spec REG-CFG-003
func TestHostsAreComparedExactly(t *testing.T) {
	r := newRig(t, func(o *rigOpts) { o.host = "registry.test:5000" })
	r.reg.image("team/app", "1", imgOpts{})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatalf("a host with its port as configured was refused: %v", err)
	}
	for _, host := range []string{"registry.test", "REGISTRY.test:5000", "registry.test:443"} {
		_, err := r.client.Resolve(context.Background(), api2(host, "team/app", "1"), "")
		if answer(err) != "unavailable" {
			t.Errorf("host %q answered %s, want it treated as another registry", host, answer(err))
		}
	}
}

// @spec REG-CFG-004
func TestARotatedCredentialNeedsNoRestart(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	r.reg.basicPass = "rotated-password"
	path := filepath.Join(r.dir, "password")
	if err := os.WriteFile(path, []byte("rotated-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Errorf("resolving after the secret was rotated: %v", err)
	}
}

// @spec REG-CFG-005, REG-OBS-002
func TestACredentialFileThatCannotBeReadFailsOnlyThatRegistry(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	path := filepath.Join(r.dir, "password")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
	failed := r.events("dependency.failed")
	if len(failed) == 0 || failed[0]["dependency"] != "registry" || failed[0]["host"] != r.host {
		t.Errorf("dependency.failed events %v, want one for the registry %s", failed, r.host)
	}
	if err := os.WriteFile(path, []byte(password), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Errorf("after the file came back: %v", err)
	}
}

const ecrHost = "123456789012.dkr.ecr.us-east-1.amazonaws.com"

type ecrStub struct {
	mu      sync.Mutex
	regions []string
	calls   atomic.Int32
	token   func(n int) (string, time.Time)
	gate    chan struct{}
}

func (s *ecrStub) auth(ctx context.Context, region string) (string, time.Time, error) {
	n := int(s.calls.Add(1))
	s.mu.Lock()
	s.regions = append(s.regions, region)
	s.mu.Unlock()
	if s.gate != nil {
		<-s.gate
	}
	tok, exp := s.token(n)
	return tok, exp, nil
}

func newECRRig(t *testing.T, s *ecrStub, host, region string, now func() time.Time) *rig {
	r := newRig(t, func(o *rigOpts) {
		o.host, o.kind, o.region, o.ecr, o.now = host, "ecr", region, s.auth, now
	})
	r.reg.basicUser, r.reg.basicPass = "AWS", "token-1"
	return r
}

// @spec REG-CFG-006, REG-CFG-007
func TestECRTokensAreKeptAndTheRegionComesFromTheHost(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	s := &ecrStub{token: func(n int) (string, time.Time) {
		return map[int]string{1: "token-1", 2: "token-2"}[n], clock.Add(12 * time.Hour)
	}}
	r := newECRRig(t, s, ecrHost, "", now)
	r.reg.image("team/app", "1", imgOpts{})
	for i := 0; i < 2; i++ {
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.calls.Load(); n != 1 {
		t.Errorf("%d token calls for two resolves, want the token kept", n)
	}
	if s.regions[0] != "us-east-1" {
		t.Errorf("region %q, want the host's us-east-1", s.regions[0])
	}
	mu.Lock()
	clock = clock.Add(12 * time.Hour)
	mu.Unlock()
	r.reg.basicPass = "token-2"
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatalf("after the token expired: %v", err)
	}
	if n := s.calls.Load(); n != 2 {
		t.Errorf("%d token calls, want a second once the first expired", n)
	}
}

// @spec REG-CFG-007
func TestAnECRHostOfAnotherFormNamesItsRegion(t *testing.T) {
	s := &ecrStub{token: func(int) (string, time.Time) { return "token-1", time.Now().Add(time.Hour) }}
	r := newECRRig(t, s, "cache.test", "eu-west-2", nil)
	r.reg.image("team/app", "1", imgOpts{})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if s.regions[0] != "eu-west-2" {
		t.Errorf("region %q, want the entry's eu-west-2", s.regions[0])
	}
}

// @spec REG-CFG-006
func TestManyRequestsFindingAnExpiredTokenRefreshItOnce(t *testing.T) {
	s := &ecrStub{gate: make(chan struct{}), token: func(int) (string, time.Time) { return "token-1", time.Now().Add(time.Hour) }}
	r := newECRRig(t, s, ecrHost, "", nil)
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
	time.Sleep(200 * time.Millisecond)
	close(s.gate)
	wg.Wait()
	if n := s.calls.Load(); n != 1 {
		t.Errorf("%d token calls for 8 concurrent requests, want 1", n)
	}
}

// @spec REG-CFG-008
func TestAnECRTokenThatExpiresDuringAPullIsRefreshedOnce(t *testing.T) {
	s := &ecrStub{token: func(n int) (string, time.Time) {
		return map[int]string{1: "token-1", 2: "token-2", 3: "token-3"}[n], time.Now().Add(time.Hour)
	}}
	r := newECRRig(t, s, ecrHost, "", nil)
	b := r.reg.image("team/app", "1", imgOpts{})
	var switched atomic.Bool
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/blobs/") && switched.CompareAndSwap(false, true) {
			r.reg.basicPass = "token-2" // the first token has expired by now
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	})
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Fatalf("the pull did not survive a token expiring: %v", err)
	}
	if n := s.calls.Load(); n != 2 {
		t.Errorf("%d token calls, want one refresh", n)
	}
}

// @spec REG-CFG-009
func TestAnAnonymousRegistryGetsNoCredential(t *testing.T) {
	r := newRig(t, func(o *rigOpts) { o.kind = "anonymous" })
	r.reg.image("team/app", "1", imgOpts{})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if n := r.reg.count(func(s seen) bool { return s.Auth != "" }); n != 0 {
		t.Errorf("%d requests carried credentials, want none", n)
	}
}

// @spec REG-CFG-010
func TestARegistryThatSpeaksOnlyPlainHTTPIsNotUsed(t *testing.T) {
	r := newRig(t, func(o *rigOpts) { o.kind = "anonymous" })
	var requests atomic.Int32
	plain := httptestPlain(t, &requests)
	r.routes.add("registry.test", plain)
	if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d plain HTTP requests were made, want none", n)
	}
}

// @spec REG-CFG-011
func TestABasicRegistryThatRefusesTheCredentialIsNotAskedAgain(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.basicPass = "other-password"
	if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
	if n := r.reg.count(func(s seen) bool { return strings.Contains(s.Path, "/manifests/") }); n > 1 {
		t.Errorf("%d manifest requests after a refusal, want no repeat", n)
	}
	if n := r.reg.count(func(s seen) bool { return strings.Contains(s.Path, "/manifests/") }); n == 0 {
		return
	}
	if len(r.slept()) != 0 {
		t.Errorf("waited %v before giving up on a refusal, want no retry", r.slept())
	}
}

// @spec REG-CFG-013
func TestLimitsComeFromTheEnvironmentWithDefaults(t *testing.T) {
	got := registry.ReadLimits(envconf.New(func(string) string { return "" }))
	if got.MaxLayers != 256 || got.MaxLayerBytes != 5<<30 || got.MaxImageBytes != 20<<30 || got.Concurrency != 4 {
		t.Errorf("defaults are %+v, want 256 layers, 5 GiB, 20 GiB, 4 at once", got)
	}
	env := map[string]string{
		"WHALEWATCH_REGISTRY_MAX_LAYERS":       "10",
		"WHALEWATCH_REGISTRY_MAX_LAYER_BYTES":  "1000",
		"WHALEWATCH_REGISTRY_MAX_IMAGE_BYTES":  "5000",
		"WHALEWATCH_REGISTRY_PULL_CONCURRENCY": "2",
	}
	reader := envconf.New(func(k string) string { return env[k] })
	got = registry.ReadLimits(reader)
	if got.MaxLayers != 10 || got.MaxLayerBytes != 1000 || got.MaxImageBytes != 5000 || got.Concurrency != 2 {
		t.Errorf("read %+v from the environment", got)
	}
	if err := reader.Err(); err != nil {
		t.Errorf("good values were refused: %v", err)
	}
	for _, bad := range []string{"0", "-1", "ten", ""} {
		if bad == "" {
			continue
		}
		env["WHALEWATCH_REGISTRY_MAX_LAYERS"] = bad
		reader := envconf.New(func(k string) string { return env[k] })
		registry.ReadLimits(reader)
		if reader.Err() == nil {
			t.Errorf("%q was accepted as a limit, want the process refused", bad)
		}
	}
}
