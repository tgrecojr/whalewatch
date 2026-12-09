package registry_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/registry"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

var _ worker.Puller = (*registry.Client)(nil)

// @spec REG-PULL-004, REG-PULL-008, REG-PULL-009, REG-PULL-018
func TestAPullLeavesOneImageAsACompleteLayout(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	other := r.reg.image("team/app", "", imgOpts{platform: "linux/arm64", layers: []layer{gzLayer("arm")}})
	r.reg.index("team/app", "multi", ociIndex, entry(b, "linux/amd64"), idxEntry{
		digest: other.digest, mediaType: ociManifest, platform: "linux/arm64", size: len(other.manifest),
		annotations: map[string]string{"registry.note": "x"},
	})
	dir, err := r.pull("team/app", b, "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	l := readLayout(t, dir)
	if len(l.index.Manifests) != 1 {
		t.Fatalf("index.json names %d manifests, want 1", len(l.index.Manifests))
	}
	m := l.index.Manifests[0]
	if m.Digest != b.digest || m.MediaType != ociManifest || m.Size != int64(len(b.manifest)) {
		t.Errorf("index.json names %+v, want the image manifest %s with its type and size", m, b.digest)
	}
	if m.Platform["os"] != "linux" || m.Platform["architecture"] != "amd64" {
		t.Errorf("platform %v, want linux/amd64", m.Platform)
	}
	if len(m.Annotations) != 0 {
		t.Errorf("annotations %v were copied from the registry", m.Annotations)
	}
	want := append([]string{b.digest, b.configDigest}, b.layerDigests...)
	for _, d := range want {
		if _, ok := l.blobs[d]; !ok {
			t.Errorf("blob %s is missing from the layout", d)
		}
	}
	if len(l.blobs) != len(want) {
		t.Errorf("%d blobs in the layout, want %d", len(l.blobs), len(want))
	}
	for _, d := range other.layerDigests {
		if r.reg.blobRequests(d) != 0 {
			t.Errorf("a layer of another platform was fetched")
		}
	}
	for _, d := range append([]string{b.configDigest}, b.layerDigests...) {
		if n := r.reg.blobRequests(d); n != 1 {
			t.Errorf("blob %s requested %d times, want once", d, n)
		}
	}
}

// @spec REG-PULL-004, REG-PULL-015
func TestLayersAreFetchedSeveralAtATimeUpToTheLimit(t *testing.T) {
	var layers []layer
	for i := 0; i < 8; i++ {
		layers = append(layers, gzLayer(string(rune('a'+i))))
	}
	r := newRig(t, func(o *rigOpts) { o.limits = registry.Limits{Concurrency: 3} })
	b := r.reg.image("team/app", "1", imgOpts{layers: layers})
	var now, peak atomic.Int32
	isLayer := func(p string) bool {
		for _, d := range b.layerDigests {
			if strings.HasSuffix(p, d) {
				return true
			}
		}
		return false
	}
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if isLayer(req.URL.Path) {
			n := now.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(100 * time.Millisecond)
			now.Add(-1)
		}
		return false
	})
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Fatal(err)
	}
	if got := peak.Load(); got != 3 {
		t.Errorf("at most %d layers were in flight, want 3", got)
	}
}

// @spec REG-PULL-005
func TestBlobsAreWrittenSafely(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	dir := filepath.Join(t.TempDir(), "layout")
	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(blobs, strings.TrimPrefix(b.layerDigests[0], "sha256:"))
	if err := os.Symlink(outside, planted); err != nil {
		t.Fatal(err)
	}
	_ = r.client.Pull(context.Background(), r.target("team/app", b, ""), dir)
	if got, _ := os.ReadFile(outside); string(got) != "keep" {
		t.Errorf("a link planted in the layout was followed: %q was written through it", got)
	}
}

// @spec REG-PULL-001, REG-PULL-006, REG-PULL-010, REG-PULL-017
func TestABlobWithTheWrongDigestIsRemovedAndReportedAsWrongContent(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.mu.Lock()
	r.reg.blobs[b.layerDigests[0]] = gz(tarFile("evil", "not what the digest names"))
	r.reg.mu.Unlock()
	dir, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_CONTENT_INVALID")
	if !isEmptyDir(t, dir) {
		t.Error("a failed pull left files in the scratch directory")
	}
	if n := r.reg.blobRequests(b.layerDigests[0]); n != 4 {
		t.Errorf("the blob was requested %d times, want 1 and 3 retries", n)
	}
}

// @spec REG-PULL-001, REG-PULL-017
func TestAManifestWhoseContentIsNotItsDigestIsWrongContent(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "", imgOpts{})
	other := r.reg.image("team/other", "", imgOpts{layers: []layer{gzLayer("x")}})
	r.reg.mu.Lock()
	r.reg.manifests["team/app|"+b.digest] = stored{ociManifest, other.manifest}
	r.reg.mu.Unlock()
	dir, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_CONTENT_INVALID")
	if !isEmptyDir(t, dir) {
		t.Error("files left behind")
	}
	if r.reg.anyBlobRequests() != 0 {
		t.Error("blobs were fetched under a manifest that is not the one asked for")
	}
}

// @spec REG-PULL-003, REG-PULL-017
func TestAnImageOfAnotherPlatformThanTheJobsIsWrongContent(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{platform: "linux/arm64"})
	_, err := r.pull("team/app", b, "linux/amd64")
	wantPull(t, err, image.PullFailed, "REGISTRY_CONTENT_INVALID")

	// a default variant is the same as none
	if _, err := r.pull("team/app", b, "linux/arm64"); err != nil {
		t.Errorf("the job's linux/arm64 for an image that states arm64/v8: %v", err)
	}
}

// @spec REG-PULL-002, REG-PULL-014, REG-PULL-017
func TestAnImageOverALimitIsStoppedBeforeAnyLayerIsFetched(t *testing.T) {
	r := newRig(t, func(o *rigOpts) { o.limits = registry.Limits{MaxLayers: 1} })
	b := r.reg.image("team/app", "1", imgOpts{})
	dir, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullLimitExceeded, "IMAGE_LIMIT_EXCEEDED")
	for _, d := range b.layerDigests {
		if r.reg.blobRequests(d) != 0 {
			t.Error("a layer was fetched for an image over a limit")
		}
	}
	if !isEmptyDir(t, dir) {
		t.Error("files left behind")
	}
}

// @spec REG-PULL-002, REG-PULL-017
func TestAnImageThatCannotBeScannedIsUnsupportedAtPullToo(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{layers: []layer{{gz(tarFile("a", "x")), "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"}}})
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFormatUnsupported, "IMAGE_FORMAT_UNSUPPORTED")
	w := r.reg.image("team/win", "1", imgOpts{platform: "windows/amd64", configExtra: map[string]any{"os.version": "10.0.1"}})
	_, err = r.pull("team/win", w, "windows/amd64")
	wantPull(t, err, image.PullFormatUnsupported, "IMAGE_FORMAT_UNSUPPORTED")
}

// @spec REG-PULL-007, REG-PULL-017
func TestALayerThatIsNotWhatItsTypeSaysIsUnsupported(t *testing.T) {
	r := newRig(t)
	fake := []byte("this is not gzip data at all, whatever the label says")
	b := r.reg.image("team/app", "1", imgOpts{layers: []layer{{fake, ociLayerGzip}}})
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFormatUnsupported, "IMAGE_FORMAT_UNSUPPORTED")

	ok := r.reg.image("team/app", "ok", imgOpts{layers: []layer{
		{tarFile("a", "x"), ociLayerTar}, {gz(tarFile("b", "x")), ociLayerGzip}, {zst(tarFile("c", "x")), ociLayerZstd},
	}})
	if _, err := r.pull("team/app", ok, ""); err != nil {
		t.Errorf("layers that are what their types say: %v", err)
	}
}

// @spec REG-PULL-011
func TestARequestThatFailsIsRetriedFromItsBeginning(t *testing.T) {
	faults := map[string]func(w http.ResponseWriter, req *http.Request){
		"503": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, registryText, http.StatusServiceUnavailable)
		},
		"429": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) },
		"cut off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10000")
			_, _ = w.Write([]byte("half"))
			panic(http.ErrAbortHandler)
		},
	}
	for name, fault := range faults {
		for _, what := range []string{"manifest", "config", "layer"} {
			t.Run(name+" "+what, func(t *testing.T) {
				r := newRig(t)
				b := r.reg.image("team/app", "1", imgOpts{})
				var failed atomic.Bool
				match := map[string]string{"manifest": "/manifests/" + b.digest, "config": b.configDigest, "layer": b.layerDigests[0]}[what]
				r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
					if strings.HasSuffix(req.URL.Path, match) && failed.CompareAndSwap(false, true) {
						fault(w, req)
						return true
					}
					return false
				})
				dir, err := r.pull("team/app", b, "")
				if err != nil {
					t.Fatalf("one failure was not survived: %v", err)
				}
				readLayout(t, dir)
			})
		}
	}
}

// @spec REG-PULL-011, REG-PULL-017
func TestARegistryThatKeepsFailingIsReportedUnavailable(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, b.layerDigests[1]) {
			http.Error(w, registryText, http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	dir, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
	if !isEmptyDir(t, dir) {
		t.Error("a failed pull left files behind")
	}
	if n := r.reg.blobRequests(b.layerDigests[1]); n != 4 {
		t.Errorf("%d requests, want 1 and 3 retries", n)
	}
	if err != nil && strings.Contains(err.Error(), registryText) {
		t.Errorf("the registry's text is in the error %q", err)
	}
}

// @spec REG-PULL-012
func TestADownloadLinkThatExpiresIsRequestedAgainOnce(t *testing.T) {
	r := newRig(t)
	cdn := newFake(t, r.routes, "cdn.test")
	b := r.reg.image("team/app", "1", imgOpts{})
	layerD := b.layerDigests[0]
	cdn.blobs[layerD] = b.layers[0].data
	var links atomic.Int32
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, layerD) {
			http.Redirect(w, req, "https://cdn.test/v2/x/blobs/"+layerD+"?sig="+string(rune('a'+links.Add(1))), http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	var expired atomic.Bool
	cdn.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if expired.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	})
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Fatalf("an expired link was not requested again: %v", err)
	}
	if n := links.Load(); n != 2 {
		t.Errorf("%d links were given, want 2", n)
	}

	// a link that keeps expiring is not requested endlessly
	cdn.setIntercept(func(w http.ResponseWriter, req *http.Request) bool { w.WriteHeader(http.StatusForbidden); return true })
	links.Store(0)
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_UNAVAILABLE")
	if n := links.Load(); n != 2 {
		t.Errorf("%d links were given for a link that always fails, want 2", n)
	}
}

// @spec REG-PULL-013
func TestABlobLargerThanDeclaredIsWrongContent(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	var sent atomic.Int64
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, b.layerDigests[0]) {
			_, _ = w.Write(b.layers[0].data) // what it should be, and then more
			chunk := make([]byte, 64<<10)
			for i := 0; i < 400; i++ {
				if _, err := w.Write(chunk); err != nil {
					return true
				}
				sent.Add(int64(len(chunk)))
			}
			return true
		}
		return false
	})
	_, err := r.pull("team/app", b, "")
	wantPull(t, err, image.PullFailed, "REGISTRY_CONTENT_INVALID")
	if got := sent.Load(); got > 80<<20 {
		t.Errorf("the registry sent %d bytes of a %d byte blob before reading stopped", got, len(b.layers[0].data))
	}
}

// @spec REG-PULL-016
func TestAPullThatIsCutShortReturnsTheContextsErrorNotAPullError(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, b.layerDigests[0]) {
			<-req.Context().Done()
			return true
		}
		return false
	})
	dir := filepath.Join(t.TempDir(), "layout")
	_ = os.Mkdir(dir, 0o755)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	began := time.Now()
	err := r.client.Pull(ctx, r.target("team/app", b, ""), dir)
	if err == nil {
		t.Fatal("the pull succeeded")
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("took %v to stop", d)
	}
	var pe *image.PullError
	if asPullError(err, &pe) {
		t.Errorf("the pull returned a PullError (%d) for a context that ended, want the context's error", pe.Kind)
	}
	if ctx.Err() == nil || !isContextErr(err) {
		t.Errorf("error %v is not the context's", err)
	}
	if !isEmptyDir(t, dir) {
		t.Error("files left behind")
	}
}

// @spec REG-PULL-017
func TestWhatTheRegistrySaysDecidesTheKindAndCodeOfAFailedPull(t *testing.T) {
	cases := []struct {
		name string
		do   func(r *rig, b *built)
		kind image.PullKind
		code string
	}{
		{"manifest not found", func(r *rig, b *built) {
			r.reg.mu.Lock()
			delete(r.reg.manifests, "team/app|"+b.digest)
			r.reg.mu.Unlock()
		}, image.PullNotFound, "IMAGE_NOT_FOUND"},
		{"blob not found", func(r *rig, b *built) {
			r.reg.mu.Lock()
			delete(r.reg.blobs, b.layerDigests[0])
			r.reg.mu.Unlock()
		}, image.PullNotFound, "IMAGE_NOT_FOUND"},
		{"credentials refused", func(r *rig, b *built) { r.reg.basicPass = "changed" }, image.PullFailed, "REGISTRY_UNAVAILABLE"},
		{"forbidden", func(r *rig, b *built) {
			r.reg.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(403); return true })
		}, image.PullFailed, "REGISTRY_UNAVAILABLE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			b := r.reg.image("team/app", "1", imgOpts{})
			c.do(r, b)
			_, err := r.pull("team/app", b, "")
			wantPull(t, err, c.kind, logCode(c.code))
		})
	}
}

// @spec REG-PULL-017
func TestADiskThatCannotBeWrittenIsAFailureOfTheWorker(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := r.client.Pull(context.Background(), r.target("team/app", b, ""), filepath.Join(file, "layout")) // a directory under a file
	wantPull(t, err, image.PullLocalFailure, "INTERNAL_ERROR")
}

// @spec REG-PULL-019
func TestPullsAndResolvesShareConnections(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	for i := 0; i < 3; i++ {
		if _, err := r.resolve("team/app", "1", ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.reg.conns.Load(); n > 2 {
		t.Errorf("%d connections for three sequential resolves, want them kept and shared", n)
	}
}
