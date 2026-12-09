//go:build integration

package toolfetch_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater/toolfetch"
)

// The real tools report versions that can be recorded in a manifest. (Their
// downloads are made by the same fetcher in scripts/fetch-databases, which
// scripts/integration-test.sh runs before the scanning tests.)
//
// @spec DIST-TEST-007, DIST-UPD-026
func TestTheRealToolsReportTheirVersions(t *testing.T) {
	tools, err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Versions(context.Background())
	if err != nil || tools.Grype == "" || tools.Trivy == "" {
		t.Fatalf("versions %+v, %v", tools, err)
	}
	t.Logf("grype %s, trivy %s", tools.Grype, tools.Trivy)
}

// registry is a registry stand-in on a loopback address that answers every request
// with a demand for a login, and records the login of each request.
type registry struct {
	addr string

	mu     sync.Mutex
	logins []string // "user:password" of each request that had one
	asked  int      // requests with none
}

func newRegistry(t *testing.T) *registry {
	t.Helper()
	r := &registry{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		if user, pass, ok := req.BasicAuth(); ok {
			r.logins = append(r.logins, user+":"+pass)
		} else {
			r.asked++
		}
		r.mu.Unlock()
		w.Header().Set("Www-Authenticate", `Basic realm="mirror"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	r.addr = strings.TrimPrefix(srv.URL, "http://")
	return r
}

func (r *registry) seen() (logins []string, asked int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.logins), r.asked
}

// The real Trivy presents the login to the repository it is told to read, and
// presents none when it is given none. The stand-in refuses every request, so the
// download fails; what is checked is what Trivy sent.
//
// @spec DIST-TEST-009, DIST-UPD-030
func TestTheRealTrivyPresentsTheMirrorLoginToTheRepositoryItNames(t *testing.T) {
	for _, name := range []string{snapshot.Trivy, snapshot.TrivyJava} {
		t.Run(name, func(t *testing.T) {
			reg := newRegistry(t)
			cfg := toolfetch.Config{
				Scratch: t.TempDir(), Limit: 2 * time.Minute,
				TrivyDBRepository: reg.addr + "/trivy-db:2", TrivyJavaDBRepository: reg.addr + "/trivy-java-db:1",
				TrivyUsername: "robot$ci", TrivyPassword: fakePassword,
			}
			if err := toolfetch.New(cfg).Fetch(context.Background(), name, t.TempDir()); err == nil {
				t.Fatal("the stand-in refuses everything, yet a database was fetched")
			}
			logins, _ := reg.seen()
			if len(logins) == 0 {
				t.Fatalf("Trivy presented no login (%d requests without one)", func() int { _, n := reg.seen(); return n }())
			}
			for _, l := range logins {
				if l != "robot$ci:"+fakePassword {
					t.Errorf("Trivy presented %q", l)
				}
			}

			plain := newRegistry(t)
			cfg.TrivyDBRepository, cfg.TrivyJavaDBRepository = plain.addr+"/trivy-db:2", plain.addr+"/trivy-java-db:1"
			cfg.TrivyUsername, cfg.TrivyPassword = "", ""
			_ = toolfetch.New(cfg).Fetch(context.Background(), name, t.TempDir()) //nolint:errcheck // refused by the stand-in
			logins, asked := plain.seen()
			if len(logins) != 0 || asked == 0 {
				t.Errorf("with no login Trivy presented %v after %d requests with none", logins, asked)
			}
		})
	}
}
