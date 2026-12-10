package registry_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"go/build"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

// loopback is a client that uses the transport the processes use, against
// in-process registries on the loopback address. The registry named reg is
// configured, by its address; any other server is a host only a registry names.
type loopback struct {
	t      *testing.T
	reg    *fake
	host   string
	client *registry.Client
	pool   *x509.CertPool
}

func newLoopback(t *testing.T, tokenHosts ...string) *loopback {
	t.Helper()
	l := &loopback{t: t, pool: x509.NewCertPool()}
	l.reg = newFake(t, &routes{}, "unused.test")
	l.host = l.reg.srv.Listener.Addr().String()
	l.pool.AddCert(l.reg.srv.Certificate())
	entry := map[string]any{"host": l.host, "kind": "anonymous"}
	if tokenHosts != nil {
		entry["token_hosts"] = tokenHosts
	}
	dir := t.TempDir()
	b, _ := json.Marshal(map[string]any{"registries": []any{entry}})
	path := filepath.Join(dir, "registries.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := registry.LoadConfig(path)
	if err != nil {
		t.Fatalf("the configuration was refused: %v", err)
	}
	transport := registry.NewTransport(cfg)
	transport.TLSClientConfig = &tls.Config{RootCAs: l.pool, MinVersion: tls.VersionTLS12}
	l.client = registry.New(registry.Options{
		Config: cfg, Transport: transport, Log: logging.New(logging.Config{Out: &syncBuffer{}, Service: logging.ServiceWorker}),
		Sleep: func(context.Context, time.Duration) {},
	})
	return l
}

// other starts a server on the loopback address that the configuration does not name.
func (l *loopback) other() *fake {
	l.t.Helper()
	f := newFake(l.t, &routes{}, "unused.test")
	l.pool.AddCert(f.srv.Certificate())
	return f
}

func (l *loopback) pull(b *built) error {
	l.t.Helper()
	dir := filepath.Join(l.t.TempDir(), "layout")
	if err := os.Mkdir(dir, 0o755); err != nil {
		l.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return l.client.Pull(ctx, jobs.Target{Registry: l.host, Repository: "team/app", Reference: "tag", Digest: b.digest, Platform: "linux/amd64"}, dir)
}

// @spec REG-SEC-008, REG-TEST-002
func TestAConfiguredRegistryIsReachedAtAnAddressInsideTheNetwork(t *testing.T) {
	l := newLoopback(t)
	b := l.reg.image("team/app", "1", imgOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := l.client.Resolve(ctx, image.Reference{Registry: l.host, Repository: "team/app", Tag: "1"}, "")
	if err != nil {
		t.Fatalf("a configured registry on a loopback address could not be resolved from: %v", err)
	}
	if got.Digest != b.digest {
		t.Errorf("resolved %s, want %s", got.Digest, b.digest)
	}
	if err := l.pull(b); err != nil {
		t.Errorf("a configured registry on a loopback address could not be pulled from: %v", err)
	}
}

// @spec REG-SEC-008, REG-TEST-002
func TestAListedTokenHostIsReachedAtAnAddressInsideTheNetwork(t *testing.T) {
	auth := newFake(t, &routes{}, "unused.test")
	authHost := auth.srv.Listener.Addr().String()
	l := newLoopback(t, authHost)
	l.pool.AddCert(auth.srv.Certificate())
	l.reg.bearer, l.reg.realm = "tok", "https://"+authHost+"/token"
	l.reg.image("team/app", "1", imgOpts{})
	auth.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = w.Write([]byte(`{"token":"tok"}`))
		return true
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := l.client.Resolve(ctx, image.Reference{Registry: l.host, Repository: "team/app", Tag: "1"}, ""); err != nil {
		t.Errorf("a listed token host on a loopback address was not used: %v", err)
	}
}

// @spec REG-SEC-003, REG-TEST-002
func TestARedirectToAnAddressInsideTheNetworkIsRefused(t *testing.T) {
	l := newLoopback(t)
	cdn := l.other()
	b := l.reg.image("team/app", "1", imgOpts{})
	d := b.layerDigests[0]
	cdn.putBlob(b.layers[0].data)
	l.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, d) {
			http.Redirect(w, req, "https://"+cdn.srv.Listener.Addr().String()+"/v2/x/blobs/"+d, http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	wantPull(t, l.pull(b), image.PullFailed, "REGISTRY_UNAVAILABLE")
	if n := cdn.conns.Load(); n != 0 {
		t.Errorf("%d connections were made to a loopback host that only a redirect named", n)
	}
}

// @spec REG-SEC-003
func TestAddressesThatCarryAnInsideAddressAreRefused(t *testing.T) {
	for _, bad := range []string{
		"100.64.0.1", "100.100.100.200", "100.127.255.254", "192.0.0.192", "192.0.0.8",
		"::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::6440:1",
		"224.0.0.1", "ff02::1", "::",
	} {
		if registry.AddressAllowed(net.ParseIP(bad)) {
			t.Errorf("%s is allowed", bad)
		}
	}
	for _, good := range []string{"100.63.255.255", "100.128.0.1", "192.0.1.1", "64:ff9b::808:808", "::ffff:8.8.8.8"} {
		if !registry.AddressAllowed(net.ParseIP(good)) {
			t.Errorf("%s is refused", good)
		}
	}
}

// @spec REG-CFG-010
func TestNoProxyIsUsedWhateverTheEnvironmentSays(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	if registry.NewTransport(nil).Proxy != nil {
		t.Error("the transport has a proxy setting, want none")
	}
	l := newLoopback(t)
	l.reg.image("team/app", "1", imgOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := l.client.Resolve(ctx, image.Reference{Registry: l.host, Repository: "team/app", Tag: "1"}, ""); err != nil {
		t.Errorf("with a proxy in the environment the registry was not reached directly: %v", err)
	}
}

// @spec REG-TEST-003
func TestRegistryAccessImportsNeitherOfItsConsumers(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range pkg.Imports {
		if strings.HasSuffix(imp, "/internal/api") || strings.HasSuffix(imp, "/internal/worker") {
			t.Errorf("internal/registry imports %s", imp)
		}
	}
}
