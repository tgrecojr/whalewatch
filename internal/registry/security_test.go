package registry_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

// @spec REG-SEC-001, REG-CFG-012
func TestCredentialsGoOnlyToTheRegistryAndAllowedTokenHosts(t *testing.T) {
	setup := func(t *testing.T, tokenHosts []string) (*rig, *fake) {
		r := newRig(t, func(o *rigOpts) { o.tokenHosts = tokenHosts })
		auth := newFake(t, r.routes, "auth.test")
		r.reg.basicUser = "" // the registry wants a token from the token service
		r.reg.bearer, r.reg.realm = "tok", "https://auth.test/token"
		r.reg.image("team/app", "1", imgOpts{})
		auth.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"tok"}`))
			return true
		})
		return r, auth
	}
	t.Run("a token host that is listed", func(t *testing.T) {
		r, auth := setup(t, []string{"auth.test"})
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Fatal(err)
		}
		if n := auth.count(func(s seen) bool { return s.Auth != "" }); n == 0 {
			t.Error("the token service was not given the credentials it needs")
		}
	})
	t.Run("a token host that is not listed", func(t *testing.T) {
		r, auth := setup(t, nil)
		if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "unavailable" {
			t.Errorf("answered %s, want unavailable", got)
		}
		if n := auth.count(func(seen) bool { return true }); n != 0 {
			t.Errorf("an unlisted token service got %d requests, want none", n)
		}
	})
	t.Run("the registry's own host", func(t *testing.T) {
		r := newRig(t)
		r.reg.basicUser = ""
		r.reg.bearer, r.reg.realm = "tok", "https://registry.test/token"
		r.reg.image("team/app", "1", imgOpts{})
		prev := r.reg.intercept
		r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
			if req.URL.Path == "/token" {
				_, _ = w.Write([]byte(`{"token":"tok"}`))
				return true
			}
			return prev != nil && prev(w, req)
		})
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Errorf("a token service on the registry's own host: %v", err)
		}
	})
}

// @spec REG-SEC-002
func TestARedirectedDownloadCarriesNoCredential(t *testing.T) {
	r := newRig(t)
	cdn := newFake(t, r.routes, "cdn.test")
	b := r.reg.image("team/app", "1", imgOpts{})
	d := b.layerDigests[0]
	cdn.blobs[d] = b.layers[0].data
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, d) {
			http.Redirect(w, req, "https://cdn.test/x/blobs/"+d, http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Fatal(err)
	}
	if n := cdn.count(func(s seen) bool { return s.Auth != "" }); n != 0 {
		t.Errorf("the download host got %d requests with credentials", n)
	}
	if n := cdn.count(func(seen) bool { return true }); n == 0 {
		t.Error("the redirect was not followed")
	}
}

// @spec REG-SEC-003
func TestNoMoreThanFiveRedirectsAreFollowed(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	d := b.layerDigests[0]
	var hops atomic.Int32
	hop := newFake(t, r.routes, "hop.test")
	hop.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		n := hops.Add(1)
		http.Redirect(w, req, "https://hop.test/h"+string(rune('a'+n)), http.StatusTemporaryRedirect)
		return true
	})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, d) {
			http.Redirect(w, req, "https://hop.test/start", http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
	if n := hops.Load(); n > 5 {
		t.Errorf("%d redirected requests were made, want at most 5 redirects followed", n)
	}
}

// @spec REG-SEC-003
func TestAddressesInsideTheClusterAreNotConnectedTo(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254", "::1", "fe80::1", "fd00:ec2::254", "0.0.0.0"} {
		if registry.AddressAllowed(net.ParseIP(bad)) {
			t.Errorf("%s is allowed", bad)
		}
	}
	for _, good := range []string{"8.8.8.8", "140.82.112.4", "2606:4700::1111"} {
		if !registry.AddressAllowed(net.ParseIP(good)) {
			t.Errorf("%s is refused", good)
		}
	}
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer srv.Close()
	client := &http.Client{Transport: registry.NewTransport(nil)}
	if resp, err := client.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("the real transport connected to a loopback address")
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests reached a loopback server", n)
	}
}

// @spec REG-SEC-004
func TestNothingIsFollowedOverPlainHTTP(t *testing.T) {
	r := newRig(t)
	var plainRequests atomic.Int32
	r.routes.add("plain.test:80", httptestPlain(t, &plainRequests))
	b := r.reg.image("team/app", "1", imgOpts{})
	d := b.layerDigests[0]
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, d) {
			http.Redirect(w, req, "http://plain.test/blob", http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
	if n := plainRequests.Load(); n != 0 {
		t.Errorf("%d plain HTTP requests were made", n)
	}
}

// @spec REG-SEC-005, REG-SEC-007
func TestNoCredentialOrRegistryTextAppearsInAnErrorOrALog(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") || strings.Contains(req.URL.Path, "/blobs/") {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+registryText+`"`)
			http.Error(w, registryText+" "+password, http.StatusInternalServerError)
			return true
		}
		return false
	})
	_, resolveErr := r.resolve("team/app", "1", "")
	_, pullErr := r.pull("team/app", b, "")
	r.reg.basicPass = "changed"
	r.reg.setIntercept(nil)
	_, refusedErr := r.pull("team/app", b, "")
	r.reg.mu.Lock()
	r.reg.manifests = map[string]stored{}
	r.reg.mu.Unlock()
	r.reg.basicPass = password
	_, missingErr := r.resolve("team/app", "1", "")
	all := strings.Join([]string{
		resolveErr.Error(), pullErr.Error(), refusedErr.Error(), missingErr.Error(), r.out.String(),
	}, "\n")
	for _, secret := range []string{password, registryText, "svc:" + password, basic("svc", password)} {
		if strings.Contains(all, secret) {
			t.Errorf("%q appears in an error or the log", secret)
		}
	}
}

// @spec REG-SEC-006
func TestAManifestIsReadOnlyWithinItsLimit(t *testing.T) {
	r := newRig(t)
	var sent atomic.Int64
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") {
			w.Header().Set("Content-Type", ociManifest)
			chunk := make([]byte, 64<<10)
			for i := 0; i < 2048; i++ { // 128 MiB
				if _, err := w.Write(chunk); err != nil {
					return true
				}
				sent.Add(int64(len(chunk)))
			}
			return true
		}
		return false
	})
	_ = r.resolveWith(context.Background())
	if got := sent.Load(); got > 48<<20 {
		t.Errorf("the registry managed to send %d bytes of a manifest, want reading to stop near the 4 MiB limit", got)
	}
}
